"""Core forensic verification engine for PurgeProof."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

from purgeproof import __version__
from purgeproof.core import delta, iceberg, remediation
from purgeproof.findings import AuditReport, FindingCode, TableFormat, Verdict
from purgeproof.storage import ReadOnlyStorage


class CoreError(Exception):
    """Base error for PurgeProof core forensic verification."""


class UnknownTableFormatError(CoreError):
    """Raised when neither Iceberg metadata nor _delta_log is found."""


class MetadataParseError(CoreError):
    """Raised when table metadata JSON/Avro/Parquet cannot be parsed."""


def detect_table_format(storage: ReadOnlyStorage) -> TableFormat:
    """Auto-detect whether a location contains an Apache Iceberg or Delta Lake table."""
    if storage.list_prefix("_delta_log/"):
        return TableFormat.DELTA

    iceberg_entries = storage.list_prefix("metadata/")
    if any(entry.path.endswith(".metadata.json") for entry in iceberg_entries):
        return TableFormat.ICEBERG

    raise UnknownTableFormatError("no _delta_log/ or metadata/*.metadata.json found")


def lint_table(
    storage: ReadOnlyStorage,
    table_uri: str,
    explicit_format: TableFormat | None = None,
    *,
    check_storage: bool = True,
    pii_columns: Iterable[str] | None = None,
    target_subjects: Iterable[str] | None = None,
) -> AuditReport:
    """Run Phase 0 read-only posture linting against an Iceberg or Delta table."""
    table_format = explicit_format or detect_table_format(storage)
    if table_format is TableFormat.ICEBERG:
        findings = iceberg.lint_iceberg_metadata(
            storage,
            pii_columns=pii_columns,
            target_subjects=target_subjects,
        )
    else:
        findings = delta.lint_delta_log(
            storage,
            pii_columns=pii_columns,
            target_subjects=target_subjects,
        )

    retention: dict[str, Any]
    if check_storage:
        retention = storage.inspect_bucket_retention()
        findings.extend(remediation.evaluate_retention_posture(retention))
    else:
        retention = {"kind": "SKIPPED"}

    if not findings:
        verdict = Verdict.CLEAN_ZERO_RESIDUAL
    elif all(f.code is FindingCode.OPAQUE_MANAGED_STORAGE_BOUNDARY for f in findings):
        verdict = Verdict.INCOMPLETE_OPAQUE_STORAGE
    else:
        verdict = Verdict.RESIDUAL_DETECTED

    return AuditReport(
        tool_version=__version__,
        table_uri=table_uri,
        table_format=table_format,
        evaluated_at_utc=datetime.now(UTC).isoformat(),
        retention_posture=retention,
        verdict=verdict,
        findings=tuple(findings),
    )
