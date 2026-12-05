"""Strongly typed, privacy-safe forensic findings and audit report models.

INVARIANT: Finding and AuditReport MUST NEVER store raw customer PII values —
only SHA-256 digests, file paths, metadata keys, and structured finding codes.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import StrEnum
from typing import Any


class TableFormat(StrEnum):
    ICEBERG = "iceberg"
    DELTA = "delta"


class Severity(StrEnum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class LeakLayer(StrEnum):
    PARQUET_ACTIVE = "PARQUET_ACTIVE"
    DELETION_VECTOR = "DELETION_VECTOR"
    ICEBERG_MANIFEST_BOUNDS = "ICEBERG_MANIFEST_BOUNDS"
    ICEBERG_MANIFEST_LIST = "ICEBERG_MANIFEST_LIST"
    ICEBERG_METADATA_HISTORY = "ICEBERG_METADATA_HISTORY"
    DELTA_LOG_STATS = "DELTA_LOG_STATS"
    DELTA_SIDECAR = "DELTA_SIDECAR"
    DELTA_COMMIT_INFO = "DELTA_COMMIT_INFO"
    ORPHAN_FILE = "ORPHAN_FILE"
    CLOUD_NONCURRENT_VERSION = "CLOUD_NONCURRENT_VERSION"
    CLOUD_SOFT_DELETE = "CLOUD_SOFT_DELETE"
    DELETE_MANIFEST_INTEGRITY = "DELETE_MANIFEST_INTEGRITY"


class FindingCode(StrEnum):
    ICEBERG_METADATA_DELETE_AFTER_COMMIT_DISABLED = "ICEBERG_METADATA_DELETE_AFTER_COMMIT_DISABLED"
    ICEBERG_DEFAULT_TRUNCATE_METRICS_ON_TABLE = "ICEBERG_DEFAULT_TRUNCATE_METRICS_ON_TABLE"
    ICEBERG_PINNED_REF_BLOCKS_EXPIRY = "ICEBERG_PINNED_REF_BLOCKS_EXPIRY"
    ICEBERG_GC_DISABLED = "ICEBERG_GC_DISABLED"
    ICEBERG_MANIFEST_BOUNDS_LEAK = "ICEBERG_MANIFEST_BOUNDS_LEAK"
    ICEBERG_FIXED_EQUALITY_DELETE_BUG = "ICEBERG_FIXED_EQUALITY_DELETE_BUG"
    INVERTED_DELETE_MANIFEST_BOUNDS = "INVERTED_DELETE_MANIFEST_BOUNDS"
    DELTA_LOG_RETENTION_RETAINS_STATS = "DELTA_LOG_RETENTION_RETAINS_STATS"
    DELTA_COMMIT_INFO_PREDICATE_LEAK = "DELTA_COMMIT_INFO_PREDICATE_LEAK"
    DELTA_CHECKPOINT_STATS_RETAINED = "DELTA_CHECKPOINT_STATS_RETAINED"
    DELTA_SIDECAR_STATS_LEAK = "DELTA_SIDECAR_STATS_LEAK"
    DELTA_ACTIVE_DELETION_VECTORS = "DELTA_ACTIVE_DELETION_VECTORS"
    DELTA_MISSING_DV_FILE_RISK = "DELTA_MISSING_DV_FILE_RISK"
    LIQUID_CLUSTERING_REORG_NOOP_RISK = "LIQUID_CLUSTERING_REORG_NOOP_RISK"
    LOGICAL_ONLY_NOT_PURGED = "LOGICAL_ONLY_NOT_PURGED"
    PARQUET_ACTIVE_RESIDUAL = "PARQUET_ACTIVE_RESIDUAL"
    S3_VERSIONING_WITHOUT_EXPIRATION = "S3_VERSIONING_WITHOUT_EXPIRATION"
    S3_NONCURRENT_PARQUET_VERSION = "S3_NONCURRENT_PARQUET_VERSION"
    AZURE_SOFT_DELETE_WINDOW_ACTIVE = "AZURE_SOFT_DELETE_WINDOW_ACTIVE"
    AZURE_SOFT_DELETED_PARQUET = "AZURE_SOFT_DELETED_PARQUET"
    GCS_SOFT_DELETE_WINDOW_ACTIVE = "GCS_SOFT_DELETE_WINDOW_ACTIVE"
    GCS_SOFT_DELETED_PARQUET = "GCS_SOFT_DELETED_PARQUET"
    OPAQUE_MANAGED_STORAGE_BOUNDARY = "OPAQUE_MANAGED_STORAGE_BOUNDARY"


class Verdict(StrEnum):
    CLEAN_ZERO_RESIDUAL = "CLEAN_ZERO_RESIDUAL"
    RESIDUAL_DETECTED = "RESIDUAL_DETECTED"
    INCOMPLETE_OPAQUE_STORAGE = "INCOMPLETE_OPAQUE_STORAGE"


@dataclass(frozen=True)
class Finding:
    code: FindingCode
    severity: Severity
    layer: LeakLayer
    artifact_path: str
    detail: str
    remediation_hint: str
    subject_sha256: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code.value,
            "severity": self.severity.value,
            "layer": self.layer.value,
            "artifact_path": self.artifact_path,
            "subject_sha256": self.subject_sha256,
            "detail": self.detail,
            "remediation_hint": self.remediation_hint,
        }


@dataclass(frozen=True)
class AuditReport:
    tool_version: str
    table_uri: str
    table_format: TableFormat
    evaluated_at_utc: str
    retention_posture: dict[str, Any]
    verdict: Verdict
    findings: tuple[Finding, ...]
    scan_summary: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "tool_version": self.tool_version,
            "table_uri": self.table_uri,
            "table_format": self.table_format.value,
            "evaluated_at_utc": self.evaluated_at_utc,
            "retention_posture": self.retention_posture,
            "verdict": self.verdict.value,
            "findings": [f.to_dict() for f in self.findings],
        }
        if self.scan_summary is not None:
            payload["scan_summary"] = self.scan_summary
        return payload

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AuditReport:
        findings = tuple(
            Finding(
                code=FindingCode(item["code"]),
                severity=Severity(item["severity"]),
                layer=LeakLayer(item["layer"]),
                artifact_path=str(item["artifact_path"]),
                subject_sha256=item.get("subject_sha256"),
                detail=str(item["detail"]),
                remediation_hint=str(item["remediation_hint"]),
            )
            for item in data.get("findings", [])
        )
        raw_summary = data.get("scan_summary")
        return cls(
            tool_version=str(data["tool_version"]),
            table_uri=str(data["table_uri"]),
            table_format=TableFormat(data["table_format"]),
            evaluated_at_utc=str(data["evaluated_at_utc"]),
            retention_posture=dict(data.get("retention_posture", {})),
            verdict=Verdict(data["verdict"]),
            findings=findings,
            scan_summary=dict(raw_summary) if isinstance(raw_summary, dict) else None,
        )


def dataclass_to_plain(obj: Any) -> dict[str, Any]:
    return asdict(obj)
