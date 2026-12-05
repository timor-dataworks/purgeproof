"""Cloud-accurate retention posture evaluation & surgical remediation plan renderer."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from purgeproof.findings import AuditReport, Finding, FindingCode, LeakLayer, Severity


def _eval_s3_posture(posture: dict[str, Any]) -> list[Finding]:
    if not posture.get("versioning_enabled") or posture.get("has_noncurrent_expiration_rule"):
        return []
    return [
        Finding(
            code=FindingCode.S3_VERSIONING_WITHOUT_EXPIRATION,
            severity=Severity.CRITICAL,
            layer=LeakLayer.CLOUD_NONCURRENT_VERSION,
            artifact_path="bucket://versioning-config",
            detail=(
                "S3 Bucket Versioning is enabled with NO NoncurrentVersionExpiration "
                "lifecycle rule; expire_snapshots/VACUUM leaves erased Parquet files "
                "readable forever as noncurrent versions."
            ),
            remediation_hint=(
                "Add an S3 Lifecycle NoncurrentVersionExpiration rule and surgically purge "
                "affected VersionIds with `aws s3api delete-object --version-id`."
            ),
        )
    ]


def _eval_azure_posture(posture: dict[str, Any]) -> list[Finding]:
    if not posture.get("soft_delete_enabled"):
        return []
    days = posture.get("retention_days", 7)
    can_purge = bool(posture.get("manual_hard_purge_supported", False))
    hint = (
        "Hard-purge soft-deleted paths or align retention window with Art. 17 SLA."
        if can_purge
        else (
            "Manual hard-purge is NOT supported on this Azure/OneLake tier; document exact "
            "UTC expiry timestamp and adjust workspace soft-delete policy for future erasures."
        )
    )
    return [
        Finding(
            code=FindingCode.AZURE_SOFT_DELETE_WINDOW_ACTIVE,
            severity=Severity.HIGH,
            layer=LeakLayer.CLOUD_SOFT_DELETE,
            artifact_path="azure://soft-delete-policy",
            detail=(
                f"Azure ADLS Gen2 / OneLake Soft Delete retains deleted Parquet files "
                f"for {days} days after VACUUM/expire_snapshots."
            ),
            remediation_hint=hint,
        )
    ]


def _eval_gcs_posture(posture: dict[str, Any]) -> list[Finding]:
    if not posture.get("soft_delete_enabled"):
        return []
    days = posture.get("retention_days", 7)
    return [
        Finding(
            code=FindingCode.GCS_SOFT_DELETE_WINDOW_ACTIVE,
            severity=Severity.HIGH,
            layer=LeakLayer.CLOUD_SOFT_DELETE,
            artifact_path="gcs://soft-delete-policy",
            detail=(
                f"GCS Soft Delete retains deleted Parquet files for {days} days; GCS "
                "explicitly forbids early permanent deletion of already soft-deleted objects."
            ),
            remediation_hint=(
                "Document exact UTC expiry timestamp for current objects and run "
                "`gcloud storage buckets update gs://<bucket> --clear-soft-delete` for "
                "future erasures."
            ),
        )
    ]


def _eval_opaque_posture(posture: dict[str, Any]) -> list[Finding]:
    provider = str(posture.get("provider", "managed-storage"))
    reason = str(posture.get("reason", "raw object version APIs unavailable"))
    return [
        Finding(
            code=FindingCode.OPAQUE_MANAGED_STORAGE_BOUNDARY,
            severity=Severity.INFO,
            layer=LeakLayer.CLOUD_NONCURRENT_VERSION,
            artifact_path=f"managed://{provider}",
            detail=(
                f"Opaque managed storage ({provider}): {reason}. Byte-level noncurrent "
                "object version verification is unavailable."
            ),
            remediation_hint=(
                "Audit table retention/branch configs and document provider SLA coverage "
                "for internal storage layers."
            ),
        )
    ]


_POSTURE_EVALUATORS: dict[str, Callable[[dict[str, Any]], list[Finding]]] = {
    "S3_VERSIONING": _eval_s3_posture,
    "AZURE_SOFT_DELETE": _eval_azure_posture,
    "GCS_SOFT_DELETE": _eval_gcs_posture,
    "OPAQUE_MANAGED_STORAGE": _eval_opaque_posture,
}


def evaluate_retention_posture(posture: dict[str, Any]) -> list[Finding]:
    """Evaluate cloud object-storage shadow retention posture with cloud-accurate rules."""
    kind = posture.get("kind")
    if not isinstance(kind, str):
        return []
    evaluator = _POSTURE_EVALUATORS.get(kind)
    return evaluator(posture) if evaluator is not None else []


def render_remediation_markdown(report: AuditReport) -> str:
    """Render a concise declarative remediation plan from an AuditReport."""
    lines = [
        "# Surgical Remediation Plan",
        "",
        f"- **Table:** `{report.table_uri}`",
        f"- **Format:** `{report.table_format.value}`",
        f"- **Verdict:** `{report.verdict.value}`",
        f"- **Findings:** `{len(report.findings)}`",
    ]
    if report.scan_summary is not None:
        s = report.scan_summary
        lines.append(
            f"- **Subjects Audited:** `{s.get('subject_count', 0)}` "
            f"(set SHA-256: `{str(s.get('subject_set_sha256', ''))[:16]}...`)"
        )
        lines.append(
            f"- **4-Tier Parquet Scan:** `{s.get('files_total', 0)}` files "
            f"(Tier 1 pruned: `{s.get('files_pruned_tier1', 0)}`, "
            f"Bloom pruned RGs: `{s.get('row_groups_pruned_bloom', 0)}`, "
            f"Dict pruned RGs: `{s.get('row_groups_pruned_dictionary', 0)}`, "
            f"Data-page RGs: `{s.get('row_groups_scanned_data_pages', 0)}`, "
            f"Bytes read: `{s.get('bytes_read', 0)}`)"
        )
    lines.append("")

    if not report.findings:
        lines.append("No remediation actions required (zero findings).")
        return "\n".join(lines) + "\n"

    for idx, finding in enumerate(report.findings, start=1):
        lines.append(
            f"{idx}. **[{finding.severity.value} · {finding.code.value}]** "
            f"`{finding.artifact_path}`"
        )
        lines.append(f"   - *Issue:* {finding.detail}")
        lines.append(f"   - *Action:* {finding.remediation_hint}")
    return "\n".join(lines) + "\n"
