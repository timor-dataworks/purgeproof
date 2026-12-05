"""Cloud-accurate retention posture evaluation & Phase 2 surgical remediation planner."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from purgeproof.findings import AuditReport, Finding, FindingCode, LeakLayer, Severity, TableFormat


@dataclass(frozen=True)
class RemediationStep:
    """Single declarative remediation action (PurgeProof NEVER executes mutations)."""

    order: int
    phase: str
    kind: str  # "sql" | "shell" | "iac_json" | "note"
    title: str
    command: str
    affected_artifacts: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "order": self.order,
            "phase": self.phase,
            "kind": self.kind,
            "title": self.title,
            "command": self.command,
            "affected_artifacts": list(self.affected_artifacts),
        }


@dataclass(frozen=True)
class SurgicalRemediationPlan:
    """Ordered minimal surgical remediation plan targeting only affected lakehouse layers."""

    table_uri: str
    table_name: str
    table_format: str
    verdict: str
    steps: tuple[RemediationStep, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "table_uri": self.table_uri,
            "table_name": self.table_name,
            "table_format": self.table_format,
            "verdict": self.verdict,
            "step_count": len(self.steps),
            "steps": [s.to_dict() for s in self.steps],
        }


# ---------------------------------------------------------------------------
# Cloud Shadow-Retention Posture Evaluators (Strictly Cloud-Accurate)
# ---------------------------------------------------------------------------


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


# ---------------------------------------------------------------------------
# Phase 2 Surgical Minimal Remediation Planner
# ---------------------------------------------------------------------------


def _build_iceberg_sql_steps(report: AuditReport, table_name: str) -> list[RemediationStep]:
    codes = {f.code for f in report.findings}
    steps: list[RemediationStep] = []

    if FindingCode.ICEBERG_METADATA_DELETE_AFTER_COMMIT_DISABLED in codes:
        steps.append(
            RemediationStep(
                order=0,
                phase="1_METADATA_HARDENING",
                kind="sql",
                title="Enable Iceberg metadata cleanup after commit",
                command=(
                    f"ALTER TABLE {table_name} SET TBLPROPERTIES (\n"
                    "  'write.metadata.delete-after-commit.enabled' = 'true',\n"
                    "  'write.metadata.previous-versions-max' = '5'\n"
                    ");"
                ),
            )
        )

    if FindingCode.ICEBERG_GC_DISABLED in codes:
        steps.append(
            RemediationStep(
                order=0,
                phase="1_METADATA_HARDENING",
                kind="sql",
                title="Re-enable Iceberg snapshot garbage collection",
                command=f"ALTER TABLE {table_name} SET TBLPROPERTIES ('gc.enabled' = 'true');",
            )
        )

    if codes & {
        FindingCode.ICEBERG_DEFAULT_TRUNCATE_METRICS_ON_TABLE,
        FindingCode.ICEBERG_MANIFEST_BOUNDS_LEAK,
    }:
        steps.append(
            RemediationStep(
                order=0,
                phase="1_METADATA_HARDENING",
                kind="sql",
                title="Disable Avro manifest min/max bounds on PII columns",
                command=(
                    f"ALTER TABLE {table_name} SET TBLPROPERTIES (\n"
                    "  'write.metadata.metrics.column.<pii_col>' = 'none'\n"
                    ");"
                ),
            )
        )

    active_parquet = sorted(
        {
            f.artifact_path
            for f in report.findings
            if f.code is FindingCode.PARQUET_ACTIVE_RESIDUAL and f.layer is LeakLayer.PARQUET_ACTIVE
        }
    )
    needs_rewrite = bool(active_parquet) or bool(
        codes
        & {
            FindingCode.LOGICAL_ONLY_NOT_PURGED,
            FindingCode.INVERTED_DELETE_MANIFEST_BOUNDS,
            FindingCode.ICEBERG_FIXED_EQUALITY_DELETE_BUG,
        }
    )
    if needs_rewrite:
        steps.append(
            RemediationStep(
                order=0,
                phase="2_PHYSICAL_REWRITE",
                kind="sql",
                title="Surgically rewrite affected Iceberg data files & purge DVs",
                command=(
                    f"CALL system.rewrite_data_files(\n"
                    f"  table => '{table_name}',\n"
                    "  options => map('delete-file-threshold', '1', 'rewrite-all', 'true')\n"
                    ");"
                ),
                affected_artifacts=tuple(active_parquet),
            )
        )

    if codes & {
        FindingCode.ICEBERG_MANIFEST_BOUNDS_LEAK,
        FindingCode.INVERTED_DELETE_MANIFEST_BOUNDS,
        FindingCode.ICEBERG_DEFAULT_TRUNCATE_METRICS_ON_TABLE,
    }:
        steps.append(
            RemediationStep(
                order=0,
                phase="2_PHYSICAL_REWRITE",
                kind="sql",
                title="Rewrite Avro manifests to scrub historical PII bounds",
                command=f"CALL system.rewrite_manifests('{table_name}');",
            )
        )

    if needs_rewrite or bool(
        codes & {FindingCode.ICEBERG_PINNED_REF_BLOCKS_EXPIRY, FindingCode.ICEBERG_GC_DISABLED}
    ):
        steps.append(
            RemediationStep(
                order=0,
                phase="2_PHYSICAL_REWRITE",
                kind="sql",
                title="Expire historical Iceberg snapshots",
                command=(
                    f"CALL system.expire_snapshots(\n"
                    f"  table => '{table_name}',\n"
                    "  older_than => current_timestamp(),\n"
                    "  retain_last => 1\n"
                    ");"
                ),
            )
        )

    orphan_files = sorted(
        {f.artifact_path for f in report.findings if f.layer is LeakLayer.ORPHAN_FILE}
    )
    if orphan_files:
        steps.append(
            RemediationStep(
                order=0,
                phase="2_PHYSICAL_REWRITE",
                kind="sql",
                title="Remove unreferenced orphan Parquet files",
                command=(
                    f"CALL system.remove_orphan_files(\n"
                    f"  table => '{table_name}',\n"
                    "  older_than => current_timestamp()\n"
                    ");"
                ),
                affected_artifacts=tuple(orphan_files),
            )
        )

    return steps


def _build_delta_sql_steps(report: AuditReport, table_name: str) -> list[RemediationStep]:
    codes = {f.code for f in report.findings}
    steps: list[RemediationStep] = []

    if codes & {
        FindingCode.DELTA_LOG_RETENTION_RETAINS_STATS,
        FindingCode.DELTA_CHECKPOINT_STATS_RETAINED,
        FindingCode.DELTA_SIDECAR_STATS_LEAK,
        FindingCode.DELTA_COMMIT_INFO_PREDICATE_LEAK,
    }:
        steps.append(
            RemediationStep(
                order=0,
                phase="1_METADATA_HARDENING",
                kind="sql",
                title="Exclude PII from Delta data-skipping stats & tighten log retention",
                command=(
                    f"ALTER TABLE {table_name} SET TBLPROPERTIES (\n"
                    "  'delta.dataSkippingStatsColumns' = '<non_pii_cols>',\n"
                    "  'delta.logRetentionDuration' = 'interval 1 day'\n"
                    ");"
                ),
            )
        )

    if FindingCode.LIQUID_CLUSTERING_REORG_NOOP_RISK in codes:
        steps.append(
            RemediationStep(
                order=0,
                phase="2_PHYSICAL_REWRITE",
                kind="sql",
                title="Force physical Liquid Clustering rewrite (mitigates delta-io/delta #8082)",
                command=f"OPTIMIZE {table_name} FULL;",
            )
        )
    elif codes & {
        FindingCode.DELTA_ACTIVE_DELETION_VECTORS,
        FindingCode.DELTA_MISSING_DV_FILE_RISK,
        FindingCode.PARQUET_ACTIVE_RESIDUAL,
    }:
        affected = sorted(
            {
                f.artifact_path
                for f in report.findings
                if f.code is FindingCode.PARQUET_ACTIVE_RESIDUAL
                and f.layer is LeakLayer.PARQUET_ACTIVE
            }
        )
        steps.append(
            RemediationStep(
                order=0,
                phase="2_PHYSICAL_REWRITE",
                kind="sql",
                title="Physically purge Delta Deletion Vectors",
                command=f"REORG TABLE {table_name} APPLY (PURGE);",
                affected_artifacts=tuple(affected),
            )
        )

    orphan_files = sorted(
        {f.artifact_path for f in report.findings if f.layer is LeakLayer.ORPHAN_FILE}
    )
    if orphan_files or bool(
        codes
        & {
            FindingCode.DELTA_ACTIVE_DELETION_VECTORS,
            FindingCode.LIQUID_CLUSTERING_REORG_NOOP_RISK,
            FindingCode.PARQUET_ACTIVE_RESIDUAL,
        }
    ):
        steps.append(
            RemediationStep(
                order=0,
                phase="2_PHYSICAL_REWRITE",
                kind="sql",
                title="Vacuum obsolete/unreferenced Delta Parquet files",
                command=f"VACUUM {table_name} RETAIN 0 HOURS;",
                affected_artifacts=tuple(orphan_files),
            )
        )

    return steps


def _build_cloud_shadow_steps(report: AuditReport) -> list[RemediationStep]:
    steps: list[RemediationStep] = []
    codes = {f.code for f in report.findings}
    posture = report.retention_posture

    s3_noncurrent = [
        f for f in report.findings if f.code is FindingCode.S3_NONCURRENT_PARQUET_VERSION
    ]
    if s3_noncurrent:
        cmds = "\n".join(f.remediation_hint for f in s3_noncurrent)
        steps.append(
            RemediationStep(
                order=0,
                phase="3_CLOUD_SHADOW_CLEANUP",
                kind="shell",
                title=f"Surgically purge {len(s3_noncurrent)} noncurrent S3 Parquet version(s)",
                command=cmds,
                affected_artifacts=tuple(f.artifact_path for f in s3_noncurrent),
            )
        )

    if FindingCode.S3_VERSIONING_WITHOUT_EXPIRATION in codes:
        lifecycle_policy = json.dumps(
            {
                "Rules": [
                    {
                        "ID": "purgeproof-noncurrent-expiration",
                        "Status": "Enabled",
                        "Filter": {"Prefix": ""},
                        "NoncurrentVersionExpiration": {"NoncurrentDays": 1},
                    }
                ]
            },
            indent=2,
        )
        steps.append(
            RemediationStep(
                order=0,
                phase="3_CLOUD_SHADOW_CLEANUP",
                kind="iac_json",
                title="Attach S3 NoncurrentVersionExpiration lifecycle rule (IaC / CLI)",
                command=lifecycle_policy,
            )
        )

    if codes & {
        FindingCode.GCS_SOFT_DELETE_WINDOW_ACTIVE,
        FindingCode.GCS_SOFT_DELETED_PARQUET,
    }:
        bucket = str(posture.get("bucket", "<bucket>"))
        steps.append(
            RemediationStep(
                order=0,
                phase="3_CLOUD_SHADOW_CLEANUP",
                kind="shell",
                title=(
                    "Disable GCS Soft Delete for future Art. 17 erasures "
                    "(cannot force-purge existing)"
                ),
                command=f"gcloud storage buckets update gs://{bucket} --clear-soft-delete",
                affected_artifacts=tuple(
                    f.artifact_path
                    for f in report.findings
                    if f.code is FindingCode.GCS_SOFT_DELETED_PARQUET
                ),
            )
        )

    if codes & {
        FindingCode.AZURE_SOFT_DELETE_WINDOW_ACTIVE,
        FindingCode.AZURE_SOFT_DELETED_PARQUET,
    }:
        steps.append(
            RemediationStep(
                order=0,
                phase="3_CLOUD_SHADOW_CLEANUP",
                kind="note",
                title="Align Azure ADLS Gen2 HNS / OneLake Soft Delete window with Art. 17 SLA",
                command=(
                    "Review soft-deleted Parquet expiry timestamps and configure Blob/Workspace "
                    "Soft Delete policy (ADLS Gen2 HNS uses Soft Delete, not Blob Versioning)."
                ),
                affected_artifacts=tuple(
                    f.artifact_path
                    for f in report.findings
                    if f.code is FindingCode.AZURE_SOFT_DELETED_PARQUET
                ),
            )
        )

    if FindingCode.OPAQUE_MANAGED_STORAGE_BOUNDARY in codes:
        steps.append(
            RemediationStep(
                order=0,
                phase="4_AUDIT_NOTES",
                kind="note",
                title="Document opaque managed-storage SLA boundary",
                command=(
                    "Provider blocks raw object-version listing; retain provider retention SLA "
                    "documentation alongside the PurgeProof metadata & Parquet audit report."
                ),
            )
        )

    return steps


def build_surgical_plan(
    report: AuditReport,
    *,
    table_name: str = "<table>",
) -> SurgicalRemediationPlan:
    """Build a minimal, ordered, read-only surgical remediation plan from an AuditReport."""
    format_steps = (
        _build_iceberg_sql_steps(report, table_name)
        if report.table_format is TableFormat.ICEBERG
        else _build_delta_sql_steps(report, table_name)
    )
    cloud_steps = _build_cloud_shadow_steps(report)
    ordered = tuple(
        RemediationStep(
            order=idx,
            phase=step.phase,
            kind=step.kind,
            title=step.title,
            command=step.command,
            affected_artifacts=step.affected_artifacts,
        )
        for idx, step in enumerate([*format_steps, *cloud_steps], start=1)
    )
    return SurgicalRemediationPlan(
        table_uri=report.table_uri,
        table_name=table_name,
        table_format=report.table_format.value,
        verdict=report.verdict.value,
        steps=ordered,
    )


def render_plan_sql(plan: SurgicalRemediationPlan) -> str:
    """Render SQL remediation steps as an executable SQL script."""
    lines = [
        f"-- PurgeProof Surgical SQL Remediation Plan for {plan.table_uri}",
        f"-- Format: {plan.table_format} | Verdict: {plan.verdict}",
        "",
    ]
    sql_steps = [s for s in plan.steps if s.kind == "sql"]
    if not sql_steps:
        lines.append("-- No SQL remediation actions required.")
        return "\n".join(lines) + "\n"
    for step in sql_steps:
        lines.append(f"-- Step {step.order} [{step.phase}]: {step.title}")
        if step.affected_artifacts:
            preview = ", ".join(step.affected_artifacts[:5])
            lines.append(f"-- Affected files ({len(step.affected_artifacts)}): {preview}")
        lines.append(step.command)
        lines.append("")
    return "\n".join(lines)


def render_plan_shell(plan: SurgicalRemediationPlan) -> str:
    """Render cloud CLI remediation steps as a bash script."""
    lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        f"# PurgeProof Cloud Shadow-Retention Remediation Script for {plan.table_uri}",
        "",
    ]
    shell_steps = [s for s in plan.steps if s.kind == "shell"]
    if not shell_steps:
        lines.append("# No cloud CLI remediation commands required.")
        return "\n".join(lines) + "\n"
    for step in shell_steps:
        lines.append(f"# Step {step.order} [{step.phase}]: {step.title}")
        lines.append(step.command)
        lines.append("")
    return "\n".join(lines)


def render_plan_json(plan: SurgicalRemediationPlan) -> str:
    """Render a SurgicalRemediationPlan as deterministic JSON."""
    return json.dumps(plan.to_dict(), indent=2) + "\n"


def render_remediation_markdown(report: AuditReport, *, table_name: str = "<table>") -> str:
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

    plan = build_surgical_plan(report, table_name=table_name)
    if plan.steps:
        lines.extend(["", "## Consolidated Execution Steps", ""])
        for step in plan.steps:
            fence = "sql" if step.kind == "sql" else "bash" if step.kind == "shell" else "json"
            lines.append(f"### {step.order}. {step.title} (`{step.phase}`)")
            if step.kind == "note":
                lines.append(step.command)
            else:
                lines.extend([f"```{fence}", step.command, "```"])
            lines.append("")

    return "\n".join(lines).rstrip() + "\n"
