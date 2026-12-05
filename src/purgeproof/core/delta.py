"""Read-only Delta Lake (3.x/4.x) _delta_log, checkpoint & V2 _sidecars forensic auditor."""

from __future__ import annotations

import io
import json
import re
from collections.abc import Iterable
from typing import Any

from purgeproof.findings import Finding, FindingCode, LeakLayer, Severity
from purgeproof.matcher import is_pii_column_name, subject_sha256_hex
from purgeproof.storage import ObjectNotFoundError, ReadOnlyStorage

_RETENTION_DAYS_RE = re.compile(r"interval\s+(\d+)\s+day", re.IGNORECASE)


def _extract_pii_columns_from_stats(
    stats_obj: Any,
    explicit_pii: tuple[str, ...] | None,
    target_subjects: tuple[str, ...],
) -> tuple[set[str], set[str]]:
    """Inspect Delta stats dict (`minValues`/`maxValues`) without ever exposing raw PII."""
    if isinstance(stats_obj, str):
        try:
            stats_obj = json.loads(stats_obj)
        except json.JSONDecodeError:
            return set(), set()

    if not isinstance(stats_obj, dict):
        return set(), set()

    leaked_cols: set[str] = set()
    matched_hashes: set[str] = set()

    min_vals = stats_obj.get("minValues")
    max_vals = stats_obj.get("maxValues")
    min_map = min_vals if isinstance(min_vals, dict) else {}
    max_map = max_vals if isinstance(max_vals, dict) else {}

    all_cols = set(min_map) | set(max_map)
    for col in all_cols:
        if not isinstance(col, str) or not is_pii_column_name(col, explicit_pii):
            continue
        low = min_map.get(col)
        high = max_map.get(col)
        if low is None and high is None:
            continue
        leaked_cols.add(col)

        if target_subjects:
            low_str = str(low) if low is not None else None
            high_str = str(high) if high is not None else None
            for subject in target_subjects:
                if low_str is not None and subject < low_str:
                    continue
                if high_str is not None and subject > high_str:
                    continue
                matched_hashes.add(subject_sha256_hex(subject))

    return leaked_cols, matched_hashes


def _inspect_parquet_actions(
    storage: ReadOnlyStorage,
    parquet_path: str,
    explicit_pii: tuple[str, ...] | None,
    target_subjects: tuple[str, ...],
) -> tuple[int, set[str], set[str]]:
    """Read only the `add` column from a Delta checkpoint or V2 _sidecar Parquet file."""
    from purgeproof.core import MetadataParseError

    try:
        import pyarrow.parquet as pq
    except ImportError as exc:
        raise MetadataParseError(
            f"Parsing Delta Parquet log artifact '{parquet_path}' requires the `parquet` "
            "extra (`pyarrow`): install via `uv sync --extra parquet`."
        ) from exc

    try:
        raw = storage.get_bytes(parquet_path)
    except ObjectNotFoundError:
        return 0, set(), set()

    try:
        pf = pq.ParquetFile(io.BytesIO(raw))
        schema_names = set(pf.schema_arrow.names)
        if "add" not in schema_names:
            return 0, set(), set()
        table = pf.read(columns=["add"])
    except Exception as exc:
        raise MetadataParseError(f"{parquet_path}: invalid Delta Parquet file ({exc})") from exc

    dv_count = 0
    leaked_cols: set[str] = set()
    matched_hashes: set[str] = set()

    for add_val in table.column("add").to_pylist():
        if not isinstance(add_val, dict):
            continue
        if add_val.get("deletionVector") is not None:
            dv_count += 1
        for key in ("stats", "stats_parsed"):
            cols, hashes = _extract_pii_columns_from_stats(
                add_val.get(key), explicit_pii, target_subjects
            )
            leaked_cols.update(cols)
            matched_hashes.update(hashes)

    return dv_count, leaked_cols, matched_hashes


def _is_long_log_retention(retention_value: str | None) -> bool:
    """Return True if delta.logRetentionDuration is unset (30d default) or >= 7 days."""
    if retention_value is None:
        return True
    match = _RETENTION_DAYS_RE.search(retention_value)
    if match is not None:
        return int(match.group(1)) >= 7
    return "30" in retention_value


def lint_delta_log(
    storage: ReadOnlyStorage,
    *,
    pii_columns: Iterable[str] | None = None,
    target_subjects: Iterable[str] | None = None,
) -> list[Finding]:
    """Run read-only Delta Lake forensic linting over JSON logs, checkpoints & V2 _sidecars."""
    from purgeproof.core import MetadataParseError, UnknownTableFormatError

    entries = storage.list_prefix("_delta_log/")
    json_commits = sorted(
        (e for e in entries if e.path.endswith(".json") and not e.path.endswith(".crc")),
        key=lambda e: e.path,
    )
    checkpoint_parquets = sorted(
        (e for e in entries if e.path.endswith(".parquet") and ".checkpoint" in e.path),
        key=lambda e: e.path,
    )
    sidecar_parquets = sorted(
        (
            e
            for e in entries
            if e.path.startswith("_delta_log/_sidecars/") and e.path.endswith(".parquet")
        ),
        key=lambda e: e.path,
    )
    if not json_commits and not checkpoint_parquets:
        raise UnknownTableFormatError("no _delta_log/*.json commits found")

    explicit_pii = tuple(pii_columns) if pii_columns is not None else None
    subjects_tuple = tuple(target_subjects) if target_subjects is not None else ()

    findings: list[Finding] = []
    active_dv_count = 0
    missing_dv_files: list[str] = []
    is_liquid_clustered = False
    saw_noop_reorg = False
    log_retention_configured: str | None = None
    json_leaked_stats_cols: set[str] = set()
    json_leaked_stats_files: list[str] = []
    json_matched_hashes: set[str] = set()

    for commit in json_commits:
        raw_text = storage.get_bytes(commit.path).decode("utf-8", errors="replace")
        commit_leaked_cols: set[str] = set()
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
            if isinstance(add, dict):
                dv = add.get("deletionVector")
                if dv is not None:
                    active_dv_count += 1
                    # delta-io/delta #4838: verify explicit path-based DV files still exist
                    if isinstance(dv, dict) and dv.get("storageType") == "p":
                        dv_path = str(dv.get("pathOrInlineDv", "")).strip()
                        if dv_path:
                            try:
                                storage.head_object(dv_path)
                            except ObjectNotFoundError:
                                missing_dv_files.append(dv_path)

                cols, hashes = _extract_pii_columns_from_stats(
                    add.get("stats"), explicit_pii, subjects_tuple
                )
                if cols:
                    commit_leaked_cols.update(cols)
                    json_leaked_stats_cols.update(cols)
                    json_matched_hashes.update(hashes)

            ci = action.get("commitInfo")
            if isinstance(ci, dict):
                op = str(ci.get("operation", ""))
                params = ci.get("operationParameters")
                if (
                    op.upper() == "DELETE"
                    and isinstance(params, dict)
                    and params.get("predicate") is not None
                ):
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

        if commit_leaked_cols:
            json_leaked_stats_files.append(commit.path)

    # Audit Delta V1/V2 .checkpoint*.parquet files
    for ckpt in checkpoint_parquets:
        ckpt_dvs, ckpt_cols, ckpt_hashes = _inspect_parquet_actions(
            storage, ckpt.path, explicit_pii, subjects_tuple
        )
        active_dv_count += ckpt_dvs
        if ckpt_cols:
            cols_text = ", ".join(sorted(ckpt_cols))
            subject_hash = sorted(ckpt_hashes)[0] if ckpt_hashes else None
            findings.append(
                Finding(
                    code=FindingCode.DELTA_CHECKPOINT_STATS_RETAINED,
                    severity=Severity.HIGH,
                    layer=LeakLayer.DELTA_LOG_STATS,
                    artifact_path=ckpt.path,
                    subject_sha256=subject_hash,
                    detail=(
                        f"Delta checkpoint Parquet retains AddFile minValues/maxValues stats "
                        f"for PII column(s) [{cols_text}] (VACUUM never removes checkpoints)."
                    ),
                    remediation_hint=(
                        "Exclude PII columns via delta.dataSkippingStatsColumns, run a fresh "
                        "checkpoint after log expiration, and purge obsolete checkpoint files."
                    ),
                )
            )

    # Audit Delta V2 _delta_log/_sidecars/*.parquet files
    for sidecar in sidecar_parquets:
        sc_dvs, sc_cols, sc_hashes = _inspect_parquet_actions(
            storage, sidecar.path, explicit_pii, subjects_tuple
        )
        active_dv_count += sc_dvs
        if sc_cols or sc_dvs > 0:
            cols_text = ", ".join(sorted(sc_cols)) if sc_cols else "none"
            subject_hash = sorted(sc_hashes)[0] if sc_hashes else None
            findings.append(
                Finding(
                    code=FindingCode.DELTA_SIDECAR_STATS_LEAK,
                    severity=Severity.HIGH,
                    layer=LeakLayer.DELTA_SIDECAR,
                    artifact_path=sidecar.path,
                    subject_sha256=subject_hash,
                    detail=(
                        f"Delta V2 checkpoint sidecar Parquet retains AddFile PII stats "
                        f"[{cols_text}] (active DVs in sidecar: {sc_dvs}); VACUUM never cleans "
                        "_delta_log/_sidecars/."
                    ),
                    remediation_hint=(
                        "Exclude PII columns via delta.dataSkippingStatsColumns, purge DVs via "
                        "REORG TABLE <table> APPLY (PURGE), and rotate V2 checkpoints."
                    ),
                )
            )

    if active_dv_count > 0:
        findings.append(
            Finding(
                code=FindingCode.DELTA_ACTIVE_DELETION_VECTORS,
                severity=Severity.HIGH,
                layer=LeakLayer.DELETION_VECTOR,
                artifact_path="_delta_log/",
                detail=(
                    f"Found {active_dv_count} AddFile action(s) with active Deletion Vectors; "
                    "soft-deleted bytes remain physically inside Parquet files."
                ),
                remediation_hint=(
                    "Run REORG TABLE <table> APPLY (PURGE) followed by VACUUM to physically "
                    "rewrite DV-backed Parquet files."
                ),
            )
        )

    for dv_path in sorted(set(missing_dv_files)):
        findings.append(
            Finding(
                code=FindingCode.DELTA_MISSING_DV_FILE_RISK,
                severity=Severity.CRITICAL,
                layer=LeakLayer.DELETION_VECTOR,
                artifact_path=dv_path,
                detail=(
                    "Live AddFile references a Deletion Vector file that is missing on storage "
                    "(delta-io/delta #4838 pattern); deleted rows may silently resurrect."
                ),
                remediation_hint=(
                    "Do NOT run VACUUM FULL while DVs are active; restore or immediately rewrite "
                    "affected Parquet data files and re-verify with `purgeproof verify`."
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
    if json_leaked_stats_cols:
        cols_text = ", ".join(sorted(json_leaked_stats_cols))
        subject_hash = sorted(json_matched_hashes)[0] if json_matched_hashes else None
        findings.append(
            Finding(
                code=FindingCode.DELTA_LOG_RETENTION_RETAINS_STATS,
                severity=Severity.HIGH,
                layer=LeakLayer.DELTA_LOG_STATS,
                artifact_path=json_leaked_stats_files[-1],
                subject_sha256=subject_hash,
                detail=(
                    f"_delta_log JSON retains AddFile minValues/maxValues for PII column(s) "
                    f"[{cols_text}] under delta.logRetentionDuration='{retention_label}' "
                    "(VACUUM never deletes _delta_log)."
                ),
                remediation_hint=(
                    "Exclude PII columns via delta.dataSkippingStatsColumns and align "
                    "delta.logRetentionDuration + checkpoint cleanup with your Art. 17 SLA."
                ),
            )
        )
    elif _is_long_log_retention(log_retention_configured):
        findings.append(
            Finding(
                code=FindingCode.DELTA_LOG_RETENTION_RETAINS_STATS,
                severity=Severity.MEDIUM,
                layer=LeakLayer.DELTA_LOG_STATS,
                artifact_path="_delta_log/",
                detail=(
                    f"delta.logRetentionDuration is '{retention_label}'; VACUUM never cleans "
                    "_delta_log JSON/checkpoint/_sidecars minValues/maxValues."
                ),
                remediation_hint=(
                    "Exclude PII columns via delta.dataSkippingStatsColumns and align "
                    "delta.logRetentionDuration + checkpoint cadence with your Art. 17 SLA."
                ),
            )
        )

    return findings


def discover_delta_data_files(
    storage: ReadOnlyStorage,
) -> tuple[list[Any], set[str]]:
    """Discover candidate Delta Parquet data files (active + un-vacuumed/orphan) with stats.

    Returns `(candidates: list[CandidateDataFile], active_paths: set[str])`.
    """
    from purgeproof.core.parquet_scan import CandidateDataFile

    all_objects = storage.list_prefix("")
    parquet_objects = {
        e.path: e
        for e in all_objects
        if e.path.endswith(".parquet") and not e.path.startswith("_delta_log/")
    }
    known_parquet_paths = set(parquet_objects)

    active_paths: set[str] = set()
    active_bounds: dict[str, tuple[dict[str, str], dict[str, str]]] = {}

    def _record_add(add_obj: dict[str, Any]) -> None:
        raw_path = str(add_obj.get("path", "")).strip().lstrip("/")
        if not raw_path:
            return
        if raw_path in known_parquet_paths:
            active_paths.add(raw_path)
            stats_raw = add_obj.get("stats")
            if isinstance(stats_raw, str):
                try:
                    stats_obj = json.loads(stats_raw)
                except json.JSONDecodeError:
                    stats_obj = None
            elif isinstance(stats_raw, dict):
                stats_obj = stats_raw
            else:
                stats_obj = None
            if isinstance(stats_obj, dict):
                mins = stats_obj.get("minValues")
                maxs = stats_obj.get("maxValues")
                lb_map = (
                    {str(k): str(v) for k, v in mins.items() if v is not None}
                    if isinstance(mins, dict)
                    else {}
                )
                ub_map = (
                    {str(k): str(v) for k, v in maxs.items() if v is not None}
                    if isinstance(maxs, dict)
                    else {}
                )
                active_bounds[raw_path] = (lb_map, ub_map)

    json_commits = sorted(
        (
            e
            for e in all_objects
            if e.path.startswith("_delta_log/")
            and e.path.endswith(".json")
            and not e.path.endswith(".crc")
        ),
        key=lambda e: e.path,
    )
    for commit in json_commits:
        raw_text = storage.get_bytes(commit.path).decode("utf-8", errors="replace")
        for line in raw_text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            try:
                action = json.loads(stripped)
            except json.JSONDecodeError:
                continue
            add = action.get("add")
            if isinstance(add, dict):
                _record_add(add)
            rem = action.get("remove")
            if isinstance(rem, dict):
                rem_path = str(rem.get("path", "")).strip().lstrip("/")
                active_paths.discard(rem_path)
                active_bounds.pop(rem_path, None)

    candidates: list[CandidateDataFile] = []
    for path in sorted(known_parquet_paths):
        meta = parquet_objects[path]
        bounds = active_bounds.get(path)
        candidates.append(
            CandidateDataFile(
                path=path,
                size_bytes=meta.size,
                lower_bounds=bounds[0] if bounds and bounds[0] else None,
                upper_bounds=bounds[1] if bounds and bounds[1] else None,
                last_modified_utc=meta.last_modified_utc,
            )
        )
    return candidates, active_paths
