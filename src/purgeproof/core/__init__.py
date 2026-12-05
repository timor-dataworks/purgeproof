"""Core forensic verification engine for PurgeProof."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import asdict
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

from purgeproof import __version__
from purgeproof.core import delta, iceberg, parquet_scan, remediation, shadow_retention
from purgeproof.findings import (
    AuditReport,
    Finding,
    FindingCode,
    LeakLayer,
    Severity,
    TableFormat,
    Verdict,
)
from purgeproof.matcher import SubjectLookup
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


def _compute_verdict(findings: list[Finding]) -> Verdict:
    if not findings:
        return Verdict.CLEAN_ZERO_RESIDUAL
    if all(f.code is FindingCode.OPAQUE_MANAGED_STORAGE_BOUNDARY for f in findings):
        return Verdict.INCOMPLETE_OPAQUE_STORAGE
    return Verdict.RESIDUAL_DETECTED


def _extract_cloud_prefix(table_uri: str) -> str:
    parsed = urlparse(table_uri)
    if parsed.scheme.lower() in ("s3", "s3a", "gs", "abfss", "abfs"):
        return parsed.path.strip("/")
    return ""


def _parquet_match_to_finding(
    match: parquet_scan.ParquetResidualMatch,
    active_paths: set[str],
) -> Finding:
    is_orphan = bool(active_paths) and match.file_path not in active_paths
    layer = LeakLayer.ORPHAN_FILE if is_orphan else LeakLayer.PARQUET_ACTIVE
    origin = "unreferenced/orphan" if is_orphan else "active"
    action = (
        "Run remove_orphan_files / VACUUM to delete unreferenced Parquet files containing "
        "erased subject bytes."
        if is_orphan
        else (
            "Physically rewrite the affected Parquet file (rewrite_data_files / REORG APPLY "
            "(PURGE)) followed by expire_snapshots / VACUUM."
        )
    )
    return Finding(
        code=FindingCode.PARQUET_ACTIVE_RESIDUAL,
        severity=Severity.CRITICAL,
        layer=layer,
        artifact_path=match.file_path,
        subject_sha256=match.subject_sha256,
        detail=(
            f"Physical bytes for erased subject digest found in {origin} Parquet "
            f"row_group={match.row_group_idx}, column='{match.column_name}' "
            f"({match.match_count} matching row(s))."
        ),
        remediation_hint=action,
    )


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

    retention: dict[str, Any] = (
        storage.inspect_bucket_retention() if check_storage else {"kind": "SKIPPED"}
    )
    if check_storage:
        findings.extend(remediation.evaluate_retention_posture(retention))

    return AuditReport(
        tool_version=__version__,
        table_uri=table_uri,
        table_format=table_format,
        evaluated_at_utc=datetime.now(UTC).isoformat(),
        retention_posture=retention,
        verdict=_compute_verdict(findings),
        findings=tuple(findings),
    )


def verify_table(
    storage: ReadOnlyStorage,
    table_uri: str,
    subjects: SubjectLookup,
    explicit_format: TableFormat | None = None,
    *,
    check_storage: bool = True,
    pii_columns: Iterable[str] | None = None,
    scan_config: parquet_scan.ParquetScanConfig | None = None,
    modified_after_utc: str | None = None,
    modified_before_utc: str | None = None,
    inventory_storage: ReadOnlyStorage | None = None,
) -> AuditReport:
    """Run deterministic subject-level zero-residual verification across Layers 1-4."""
    table_format = explicit_format or detect_table_format(storage)
    raw_targets = None if subjects.prehashed else subjects.raw_values
    pii_tuple = tuple(pii_columns) if pii_columns is not None else None

    # Layers 1 & 2: Metadata, Avro Manifests / Delta Logs, Delete-File Integrity
    if table_format is TableFormat.ICEBERG:
        findings = iceberg.lint_iceberg_metadata(
            storage, pii_columns=pii_tuple, target_subjects=raw_targets
        )
        candidates, active_paths = iceberg.discover_iceberg_data_files(storage)
        removed_paths = iceberg.discover_iceberg_removed_files(storage)
    else:
        findings = delta.lint_delta_log(storage, pii_columns=pii_tuple, target_subjects=raw_targets)
        candidates, active_paths = delta.discover_delta_data_files(storage)
        removed_paths = delta.discover_delta_removed_files(storage)

    # Layer 3: 4-Tier Zero-False-Negative Parquet Byte-Range Scanner
    scan_result = parquet_scan.scan_parquet_candidates(
        storage,
        candidates,
        subjects,
        pii_columns=pii_tuple,
        config=scan_config,
        modified_after_utc=modified_after_utc,
        modified_before_utc=modified_before_utc,
    )
    findings.extend(_parquet_match_to_finding(m, active_paths) for m in scan_result.matches)

    # Layer 4: Cloud Shadow-Retention Posture + Targeted/Inventory Version & Soft-Delete Sweep
    retention: dict[str, Any] = (
        storage.inspect_bucket_retention() if check_storage else {"kind": "SKIPPED"}
    )
    if check_storage:
        findings.extend(remediation.evaluate_retention_posture(retention))
        findings.extend(
            shadow_retention.sweep_shadow_retention(
                storage,
                retention,
                removed_paths=removed_paths,
                table_prefix=_extract_cloud_prefix(table_uri),
                inventory_storage=inventory_storage,
            )
        )

    scan_summary: dict[str, Any] = {
        "subject_count": subjects.count,
        "subject_set_sha256": subjects.subject_set_sha256,
        "prehashed_lookup": subjects.prehashed,
        **asdict(scan_result.stats),
    }

    return AuditReport(
        tool_version=__version__,
        table_uri=table_uri,
        table_format=table_format,
        evaluated_at_utc=datetime.now(UTC).isoformat(),
        retention_posture=retention,
        verdict=_compute_verdict(findings),
        findings=tuple(findings),
        scan_summary=scan_summary,
    )
