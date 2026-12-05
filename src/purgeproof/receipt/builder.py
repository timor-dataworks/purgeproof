"""Build zero-PII Art. 17 signed receipts and auditor bundles directly from AuditReports."""

from __future__ import annotations

from typing import Any

from purgeproof.core.remediation import build_surgical_plan
from purgeproof.findings import AuditReport, FindingCode, TableFormat
from purgeproof.receipt import ReceiptPayload, ReceiptVerdict, SignedReceipt
from purgeproof.receipt.canonical import sha256_hex, to_canonical_json_bytes
from purgeproof.receipt.ed25519 import sign_receipt

RECEIPT_SCHEMA_VERSION = "1.0.0"
BUNDLE_SCHEMA_VERSION = "1.0.0"

_ICEBERG_LAYERS = (
    "iceberg_metadata_history",
    "iceberg_manifest_list",
    "iceberg_manifest_bounds",
    "deletion_vector",
)
_DELTA_LAYERS = (
    "delta_log_stats",
    "delta_sidecar",
    "delta_commit_info",
    "deletion_vector",
)


def _derive_layers_checked(report: AuditReport) -> tuple[str, ...]:
    layers = list(_ICEBERG_LAYERS if report.table_format is TableFormat.ICEBERG else _DELTA_LAYERS)
    if report.scan_summary is not None:
        layers.extend(("parquet_active", "orphan_file"))
    retention_kind = str(report.retention_posture.get("kind", ""))
    if retention_kind not in ("", "SKIPPED", "LOCAL_FILESYSTEM"):
        layers.append(f"cloud_shadow_retention:{retention_kind.lower()}")
    return tuple(layers)


def _derive_opaque_boundaries(report: AuditReport) -> tuple[str, ...]:
    return tuple(
        sorted(
            {
                f.artifact_path
                for f in report.findings
                if f.code is FindingCode.OPAQUE_MANAGED_STORAGE_BOUNDARY
            }
        )
    )


def build_receipt_payload_from_report(
    report: AuditReport,
    *,
    snapshot_or_version_id: str = "latest",
) -> ReceiptPayload:
    """Create a deterministic, zero-raw-PII ReceiptPayload from an AuditReport."""
    canonical_report = to_canonical_json_bytes(report.to_dict())
    report_digest = sha256_hex(canonical_report)

    summary = report.scan_summary or {}
    subject_set_sha256 = str(summary.get("subject_set_sha256") or sha256_hex(b""))
    subject_count = int(summary.get("subject_count") or 0)

    return ReceiptPayload(
        schema_version=RECEIPT_SCHEMA_VERSION,
        tool_version=report.tool_version,
        table_uri=report.table_uri,
        table_format=report.table_format.value,
        snapshot_or_version_id=snapshot_or_version_id,
        evaluated_at_utc=report.evaluated_at_utc,
        subject_set_sha256=subject_set_sha256,
        subject_count=subject_count,
        layers_checked=_derive_layers_checked(report),
        opaque_boundaries_noted=_derive_opaque_boundaries(report),
        finding_count=len(report.findings),
        verdict=ReceiptVerdict(report.verdict.value),
        report_sha256=report_digest,
    )


def sign_report_receipt(
    report: AuditReport,
    private_key_hex: str,
    *,
    snapshot_or_version_id: str = "latest",
) -> SignedReceipt:
    """Sign an AuditReport offline with Ed25519 (zero network, zero raw PII)."""
    payload = build_receipt_payload_from_report(
        report,
        snapshot_or_version_id=snapshot_or_version_id,
    )
    return sign_receipt(payload, private_key_hex)


def build_auditor_bundle(
    report: AuditReport,
    signed_receipt: SignedReceipt,
    *,
    table_name: str = "<table>",
) -> dict[str, Any]:
    """Assemble a self-contained, zero-PII GDPR Art. 17 auditor evidence bundle."""
    plan = build_surgical_plan(report, table_name=table_name)
    return {
        "bundle_schema_version": BUNDLE_SCHEMA_VERSION,
        "gdpr_article": "Art. 17 (Right to Erasure)",
        "signed_receipt": signed_receipt.to_dict(),
        "audit_report": report.to_dict(),
        "remediation_plan": plan.to_dict(),
    }
