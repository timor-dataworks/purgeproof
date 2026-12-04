"""Read-only Delta Lake (3.x/4.x) _delta_log forensic posture auditor."""

from __future__ import annotations

import json
from typing import Any

from purgeproof.findings import Finding, FindingCode, LeakLayer, Severity
from purgeproof.storage import ReadOnlyStorage


def lint_delta_log(storage: ReadOnlyStorage) -> list[Finding]:
    """Run Phase 0 posture linting over _delta_log/*.json commit files.

    Phase 1 extends this with pyarrow Parquet .checkpoint.parquet and V2
    _delta_log/_sidecars/*.parquet scanning per `.agents/skills/iceberg-delta-forensics/SKILL.md`.
    """
    from purgeproof.core import MetadataParseError, UnknownTableFormatError

    entries = storage.list_prefix("_delta_log/")
    json_commits = [e for e in entries if e.path.endswith(".json")]
    if not json_commits:
        raise UnknownTableFormatError("no _delta_log/*.json commits found")

    findings: list[Finding] = []
    active_dv_count = 0
    is_liquid_clustered = False
    saw_noop_reorg = False
    log_retention_configured: str | None = None

    for commit in json_commits:
        raw_text = storage.get_bytes(commit.path).decode("utf-8", errors="replace")
        for line in raw_text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            try:
                action: dict[str, Any] = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise MetadataParseError(f"{commit.path}: {exc}") from exc

            meta = action.get("metaData")
            if isinstance(meta, dict):
                cfg = meta.get("configuration")
                if isinstance(cfg, dict) and "delta.logRetentionDuration" in cfg:
                    log_retention_configured = str(cfg["delta.logRetentionDuration"])

            domain = action.get("domainMetadata")
            if isinstance(domain, dict) and domain.get("domain") == "delta.clustering":
                is_liquid_clustered = True

            add = action.get("add")
            if isinstance(add, dict) and add.get("deletionVector") is not None:
                active_dv_count += 1

            ci = action.get("commitInfo")
            if isinstance(ci, dict):
                op = str(ci.get("operation", ""))
                params = ci.get("operationParameters")
                if op.upper() == "DELETE" and isinstance(params, dict):
                    if params.get("predicate") is not None:
                        findings.append(
                            Finding(
                                code=FindingCode.DELTA_COMMIT_INFO_PREDICATE_LEAK,
                                severity=Severity.HIGH,
                                layer=LeakLayer.DELTA_COMMIT_INFO,
                                artifact_path=commit.path,
                                detail=(
                                    "DELETE commitInfo records operationParameters.predicate in "
                                    "_delta_log JSON (persists beyond VACUUM until "
                                    "delta.logRetentionDuration expires)."
                                ),
                                remediation_hint=(
                                    "Avoid literal PII predicates (use surrogate/batch join "
                                    "tables) and shorten delta.logRetentionDuration followed by "
                                    "checkpoint cleanup."
                                ),
                            )
                        )
                if "REORG" in op.upper():
                    metrics = ci.get("operationMetrics")
                    if isinstance(metrics, dict):
                        added = str(metrics.get("numAddedFiles", "1"))
                        removed = str(metrics.get("numRemovedFiles", "1"))
                        if added == "0" and removed == "0":
                            saw_noop_reorg = True

    if active_dv_count > 0:
        findings.append(
            Finding(
                code=FindingCode.DELTA_ACTIVE_DELETION_VECTORS,
                severity=Severity.HIGH,
                layer=LeakLayer.DELETION_VECTOR,
                artifact_path="_delta_log/",
                detail=(
                    f"Found {active_dv_count} AddFile actions with active Deletion Vectors; "
                    f"soft-deleted bytes remain physically inside Parquet files."
                ),
                remediation_hint=(
                    "Run REORG TABLE <table> APPLY (PURGE) followed by VACUUM to physically "
                    "rewrite DV-backed Parquet files."
                ),
            )
        )

    if is_liquid_clustered and saw_noop_reorg and active_dv_count > 0:
        findings.append(
            Finding(
                code=FindingCode.LIQUID_CLUSTERING_REORG_NOOP_RISK,
                severity=Severity.CRITICAL,
                layer=LeakLayer.DELETION_VECTOR,
                artifact_path="_delta_log/",
                detail=(
                    "Liquid Clustered Delta table shows a REORG commit with 0 added/removed "
                    "files while Deletion Vectors remain active (delta-io/delta #8082 silent "
                    "purge no-op pattern)."
                ),
                remediation_hint=(
                    "Verify physical row purge directly with `purgeproof verify`; force rewrite "
                    "via OPTIMIZE FULL or explicit rewrite before VACUUM."
                ),
            )
        )

    retention_label = log_retention_configured or "interval 30 days (default)"
    if log_retention_configured is None or "30" in retention_label:
        findings.append(
            Finding(
                code=FindingCode.DELTA_LOG_RETENTION_RETAINS_STATS,
                severity=Severity.MEDIUM,
                layer=LeakLayer.DELTA_LOG_STATS,
                artifact_path="_delta_log/",
                detail=(
                    f"delta.logRetentionDuration is '{retention_label}'; VACUUM never cleans "
                    f"_delta_log JSON/checkpoint/_sidecars minValues/maxValues."
                ),
                remediation_hint=(
                    "Exclude PII columns via delta.dataSkippingStatsColumns and align "
                    "delta.logRetentionDuration + checkpoint cadence with your Art. 17 SLA."
                ),
            )
        )

    return findings
