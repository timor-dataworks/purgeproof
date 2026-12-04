"""Core forensic verification engine for PurgeProof."""

from __future__ import annotations

from datetime import datetime, timezone

from purgeproof import __version__
from purgeproof.core import delta, iceberg, remediation
from purgeproof.findings import AuditReport, TableFormat, Verdict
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
) -> AuditReport:
    """Run Phase 0 read-only posture linting against an Iceberg or Delta table."""
    table_format = explicit_format or detect_table_format(storage)
    if table_format is TableFormat.ICEBERG:
        findings = iceberg.lint_iceberg_metadata(storage)
    else:
        findings = delta.lint_delta_log(storage)

    retention = storage.inspect_bucket_retention()
    findings.extend(remediation.evaluate_retention_posture(retention))

    verdict = Verdict.CLEAN_ZERO_RESIDUAL if not findings else Verdict.RESIDUAL_DETECTED
    return AuditReport(
        tool_version=__version__,
        table_uri=table_uri,
        table_format=table_format,
        evaluated_at_utc=datetime.now(timezone.utc).isoformat(),
        retention_posture=retention,
        verdict=verdict,
        findings=tuple(findings),
    )
