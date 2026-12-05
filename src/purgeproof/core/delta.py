"""Read-only Delta Lake (3.x/4.x) _delta_log, checkpoint & V2 _sidecars forensic auditor."""

from __future__ import annotations

import io
import json
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any

from purgeproof.findings import Finding, FindingCode, LeakLayer, Severity
from purgeproof.matcher import is_pii_column_name, subject_sha256_hex
from purgeproof.storage import ObjectMeta, ObjectNotFoundError, ReadOnlyStorage

_RETENTION_DAYS_RE = re.compile(r"interval\s+(\d+)\s+day", re.IGNORECASE)


@dataclass
class _DeltaAuditAcc:
    findings: list[Finding] = field(default_factory=list)
    active_dv_count: int = 0
    missing_dv_files: set[str] = field(default_factory=set)
    is_liquid_clustered: bool = False
    saw_noop_reorg: bool = False
    log_retention_configured: str | None = None
    json_leaked_stats_cols: set[str] = field(default_factory=set)
    json_leaked_stats_files: list[str] = field(default_factory=list)
    json_matched_hashes: set[str] = field(default_factory=set)


def _parse_stats_dict(stats_obj: Any) -> dict[str, Any] | None:
    if isinstance(stats_obj, str):
        try:
            parsed = json.loads(stats_obj)
        except json.JSONDecodeError:
            return None
        return parsed if isinstance(parsed, dict) else None
    return stats_obj if isinstance(stats_obj, dict) else None


def _extract_pii_columns_from_stats(
    stats_obj: Any,
    explicit_pii: tuple[str, ...] | None,
    target_subjects: tuple[str, ...],
) -> tuple[set[str], set[str]]:
    """Inspect Delta stats dict (`minValues`/`maxValues`) without ever exposing raw PII."""
    stats = _parse_stats_dict(stats_obj)
    if stats is None:
        return set(), set()

    min_map = stats["minValues"] if isinstance(stats.get("minValues"), dict) else {}
    max_map = stats["maxValues"] if isinstance(stats.get("maxValues"), dict) else {}

    leaked_cols: set[str] = set()
    matched_hashes: set[str] = set()

    for col in set(min_map) | set(max_map):
        if not isinstance(col, str) or not is_pii_column_name(col, explicit_pii):
            continue
        low, high = min_map.get(col), max_map.get(col)
        if low is None and high is None:
            continue
        leaked_cols.add(col)
        if not target_subjects:
            continue
        low_s = str(low) if low is not None else None
        high_s = str(high) if high is not None else None
        for subject in target_subjects:
            if (low_s is None or subject >= low_s) and (high_s is None or subject <= high_s):
                matched_hashes.add(subject_sha256_hex(subject))

    return leaked_cols, matched_hashes


def _read_parquet_add_actions(storage: ReadOnlyStorage, parquet_path: str) -> list[dict[str, Any]]:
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
        return []

    try:
        pf = pq.ParquetFile(io.BytesIO(raw))
        if "add" not in set(pf.schema_arrow.names):
            return []
        table = pf.read(columns=["add"])
    except Exception as exc:
        raise MetadataParseError(f"{parquet_path}: invalid Delta Parquet file ({exc})") from exc

    return [val for val in table.column("add").to_pylist() if isinstance(val, dict)]


def _inspect_parquet_actions(
    storage: ReadOnlyStorage,
    parquet_path: str,
    explicit_pii: tuple[str, ...] | None,
    target_subjects: tuple[str, ...],
) -> tuple[int, set[str], set[str]]:
    dv_count = 0
    leaked_cols: set[str] = set()
    matched_hashes: set[str] = set()

    for add_val in _read_parquet_add_actions(storage, parquet_path):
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


def _iter_jsonl_actions(storage: ReadOnlyStorage, commit_path: str) -> Iterator[dict[str, Any]]:
    from purgeproof.core import MetadataParseError

    raw_text = storage.get_bytes(commit_path).decode("utf-8", errors="replace")
    for line in raw_text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            action = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise MetadataParseError(f"{commit_path}: {exc}") from exc
        if isinstance(action, dict):
            yield action


def _inspect_commit_info(ci: dict[str, Any], commit_path: str, acc: _DeltaAuditAcc) -> None:
    op_upper = str(ci.get("operation", "")).upper()
    params = ci.get("operationParameters")
    if op_upper == "DELETE" and isinstance(params, dict) and params.get("predicate") is not None:
        acc.findings.append(
            Finding(
                code=FindingCode.DELTA_COMMIT_INFO_PREDICATE_LEAK,
                severity=Severity.HIGH,
                layer=LeakLayer.DELTA_COMMIT_INFO,
                artifact_path=commit_path,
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

    metrics = ci.get("operationMetrics")
    if "REORG" not in op_upper or not isinstance(metrics, dict):
        return
    if (
        str(metrics.get("numAddedFiles", "1")) == "0"
        and str(metrics.get("numRemovedFiles", "1")) == "0"
    ):
        acc.saw_noop_reorg = True


def _inspect_add_action(
    add: dict[str, Any],
    storage: ReadOnlyStorage,
    explicit_pii: tuple[str, ...] | None,
    target_subjects: tuple[str, ...],
    acc: _DeltaAuditAcc,
) -> set[str]:
    dv = add.get("deletionVector")
    if dv is not None:
        acc.active_dv_count += 1
        if isinstance(dv, dict) and dv.get("storageType") == "p":
            dv_path = str(dv.get("pathOrInlineDv", "")).strip()
            if dv_path:
                try:
                    storage.head_object(dv_path)
                except ObjectNotFoundError:
                    acc.missing_dv_files.add(dv_path)

    cols, hashes = _extract_pii_columns_from_stats(add.get("stats"), explicit_pii, target_subjects)
    if cols:
        acc.json_leaked_stats_cols.update(cols)
        acc.json_matched_hashes.update(hashes)
    return cols


def _audit_json_commits(
    storage: ReadOnlyStorage,
    json_commits: list[ObjectMeta],
    explicit_pii: tuple[str, ...] | None,
    target_subjects: tuple[str, ...],
    acc: _DeltaAuditAcc,
) -> None:
    for commit in json_commits:
        commit_leaked = False
        for action in _iter_jsonl_actions(storage, commit.path):
            meta = action.get("metaData")
            if isinstance(meta, dict):
                cfg = meta.get("configuration")
                if isinstance(cfg, dict) and "delta.logRetentionDuration" in cfg:
                    acc.log_retention_configured = str(cfg["delta.logRetentionDuration"])

            domain = action.get("domainMetadata")
            if isinstance(domain, dict) and domain.get("domain") == "delta.clustering":
                acc.is_liquid_clustered = True

            add = action.get("add")
            if isinstance(add, dict) and _inspect_add_action(
                add, storage, explicit_pii, target_subjects, acc
            ):
                commit_leaked = True

            ci = action.get("commitInfo")
            if isinstance(ci, dict):
                _inspect_commit_info(ci, commit.path, acc)

        if commit_leaked:
            acc.json_leaked_stats_files.append(commit.path)


def _audit_checkpoints_and_sidecars(
    storage: ReadOnlyStorage,
    checkpoint_parquets: list[ObjectMeta],
    sidecar_parquets: list[ObjectMeta],
    explicit_pii: tuple[str, ...] | None,
    target_subjects: tuple[str, ...],
    acc: _DeltaAuditAcc,
) -> None:
    for ckpt in checkpoint_parquets:
        ckpt_dvs, ckpt_cols, ckpt_hashes = _inspect_parquet_actions(
            storage, ckpt.path, explicit_pii, target_subjects
        )
        acc.active_dv_count += ckpt_dvs
        if not ckpt_cols:
            continue
        acc.findings.append(
            Finding(
                code=FindingCode.DELTA_CHECKPOINT_STATS_RETAINED,
                severity=Severity.HIGH,
                layer=LeakLayer.DELTA_LOG_STATS,
                artifact_path=ckpt.path,
                subject_sha256=sorted(ckpt_hashes)[0] if ckpt_hashes else None,
                detail=(
                    f"Delta checkpoint Parquet retains AddFile minValues/maxValues stats "
                    f"for PII column(s) [{', '.join(sorted(ckpt_cols))}] "
                    "(VACUUM never removes checkpoints)."
                ),
                remediation_hint=(
                    "Exclude PII columns via delta.dataSkippingStatsColumns, run a fresh "
                    "checkpoint after log expiration, and purge obsolete checkpoint files."
                ),
            )
        )

    for sidecar in sidecar_parquets:
        sc_dvs, sc_cols, sc_hashes = _inspect_parquet_actions(
            storage, sidecar.path, explicit_pii, target_subjects
        )
        acc.active_dv_count += sc_dvs
        if not sc_cols and sc_dvs == 0:
            continue
        cols_text = ", ".join(sorted(sc_cols)) if sc_cols else "none"
        acc.findings.append(
            Finding(
                code=FindingCode.DELTA_SIDECAR_STATS_LEAK,
                severity=Severity.HIGH,
                layer=LeakLayer.DELTA_SIDECAR,
                artifact_path=sidecar.path,
                subject_sha256=sorted(sc_hashes)[0] if sc_hashes else None,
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


def _append_summary_findings(acc: _DeltaAuditAcc) -> None:
    if acc.active_dv_count > 0:
        acc.findings.append(
            Finding(
                code=FindingCode.DELTA_ACTIVE_DELETION_VECTORS,
                severity=Severity.HIGH,
                layer=LeakLayer.DELETION_VECTOR,
                artifact_path="_delta_log/",
                detail=(
                    f"Found {acc.active_dv_count} AddFile action(s) with active Deletion Vectors; "
                    "soft-deleted bytes remain physically inside Parquet files."
                ),
                remediation_hint=(
                    "Run REORG TABLE <table> APPLY (PURGE) followed by VACUUM to physically "
                    "rewrite DV-backed Parquet files."
                ),
            )
        )

    for dv_path in sorted(acc.missing_dv_files):
        acc.findings.append(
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

    if acc.is_liquid_clustered and acc.saw_noop_reorg and acc.active_dv_count > 0:
        acc.findings.append(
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

    retention_label = acc.log_retention_configured or "interval 30 days (default)"
    if acc.json_leaked_stats_cols:
        acc.findings.append(
            Finding(
                code=FindingCode.DELTA_LOG_RETENTION_RETAINS_STATS,
                severity=Severity.HIGH,
                layer=LeakLayer.DELTA_LOG_STATS,
                artifact_path=acc.json_leaked_stats_files[-1],
                subject_sha256=sorted(acc.json_matched_hashes)[0]
                if acc.json_matched_hashes
                else None,
                detail=(
                    f"_delta_log JSON retains AddFile minValues/maxValues for PII column(s) "
                    f"[{', '.join(sorted(acc.json_leaked_stats_cols))}] under "
                    f"delta.logRetentionDuration='{retention_label}' "
                    "(VACUUM never deletes _delta_log)."
                ),
                remediation_hint=(
                    "Exclude PII columns via delta.dataSkippingStatsColumns and align "
                    "delta.logRetentionDuration + checkpoint cleanup with your Art. 17 SLA."
                ),
            )
        )
    elif _is_long_log_retention(acc.log_retention_configured):
        acc.findings.append(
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


def lint_delta_log(
    storage: ReadOnlyStorage,
    *,
    pii_columns: Iterable[str] | None = None,
    target_subjects: Iterable[str] | None = None,
) -> list[Finding]:
    """Run read-only Delta Lake forensic linting over JSON logs, checkpoints & V2 _sidecars."""
    from purgeproof.core import UnknownTableFormatError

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
    acc = _DeltaAuditAcc()

    _audit_json_commits(storage, json_commits, explicit_pii, subjects_tuple, acc)
    _audit_checkpoints_and_sidecars(
        storage, checkpoint_parquets, sidecar_parquets, explicit_pii, subjects_tuple, acc
    )
    _append_summary_findings(acc)
    return acc.findings


def _extract_stats_bounds(add_obj: dict[str, Any]) -> tuple[dict[str, str], dict[str, str]]:
    stats = _parse_stats_dict(add_obj.get("stats")) or _parse_stats_dict(
        add_obj.get("stats_parsed")
    )
    if stats is None:
        return {}, {}
    mins = stats.get("minValues")
    maxs = stats.get("maxValues")
    lb = (
        {str(k): str(v) for k, v in mins.items() if v is not None} if isinstance(mins, dict) else {}
    )
    ub = (
        {str(k): str(v) for k, v in maxs.items() if v is not None} if isinstance(maxs, dict) else {}
    )
    return lb, ub


def _record_delta_add_file(
    add_obj: dict[str, Any],
    known_parquet_paths: set[str],
    active_paths: set[str],
    active_bounds: dict[str, tuple[dict[str, str], dict[str, str]]],
) -> None:
    raw_path = str(add_obj.get("path", "")).strip().lstrip("/")
    if not raw_path or raw_path not in known_parquet_paths:
        return
    active_paths.add(raw_path)
    lb, ub = _extract_stats_bounds(add_obj)
    if lb or ub:
        active_bounds[raw_path] = (lb, ub)


def discover_delta_data_files(
    storage: ReadOnlyStorage,
) -> tuple[list[Any], set[str]]:
    """Discover candidate Delta Parquet files (active from logs/checkpoints/sidecars + orphans)."""
    from purgeproof.core.parquet_scan import CandidateDataFile

    all_objects = storage.list_prefix("")
    parquet_objects = {
        e.path: e
        for e in all_objects
        if e.path.endswith(".parquet") and not e.path.startswith("_delta_log/")
    }
    known_paths = set(parquet_objects)
    active_paths: set[str] = set()
    active_bounds: dict[str, tuple[dict[str, str], dict[str, str]]] = {}

    # 1. Replay Parquet checkpoints & V2 _sidecars first (covers expired JSON history)
    log_parquets = sorted(
        (
            e
            for e in all_objects
            if e.path.startswith("_delta_log/")
            and e.path.endswith(".parquet")
            and (".checkpoint" in e.path or e.path.startswith("_delta_log/_sidecars/"))
        ),
        key=lambda e: e.path,
    )
    for pq_entry in log_parquets:
        try:
            add_actions = _read_parquet_add_actions(storage, pq_entry.path)
        except Exception:
            continue
        for add_obj in add_actions:
            _record_delta_add_file(add_obj, known_paths, active_paths, active_bounds)

    # 2. Replay JSON commits in chronological order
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
        for action in _iter_jsonl_actions(storage, commit.path):
            add = action.get("add")
            if isinstance(add, dict):
                _record_delta_add_file(add, known_paths, active_paths, active_bounds)
            rem = action.get("remove")
            if isinstance(rem, dict):
                rem_path = str(rem.get("path", "")).strip().lstrip("/")
                active_paths.discard(rem_path)
                active_bounds.pop(rem_path, None)

    candidates = [
        CandidateDataFile(
            path=path,
            size_bytes=parquet_objects[path].size,
            lower_bounds=(b[0] or None) if (b := active_bounds.get(path)) else None,
            upper_bounds=(b[1] or None) if (b := active_bounds.get(path)) else None,
            last_modified_utc=parquet_objects[path].last_modified_utc,
        )
        for path in sorted(parquet_objects)
    ]
    return candidates, active_paths


def discover_delta_removed_files(storage: ReadOnlyStorage) -> list[str]:
    """Extract `remove` Parquet file paths from `_delta_log/*.json` commits."""
    removed: set[str] = set()
    json_commits = sorted(
        (
            e
            for e in storage.list_prefix("_delta_log/")
            if e.path.endswith(".json") and not e.path.endswith(".crc")
        ),
        key=lambda e: e.path,
    )
    for commit in json_commits:
        for action in _iter_jsonl_actions(storage, commit.path):
            rem = action.get("remove")
            if not isinstance(rem, dict):
                continue
            rem_path = str(rem.get("path", "")).strip().lstrip("/")
            if rem_path.lower().endswith(".parquet"):
                removed.add(rem_path)
    return sorted(removed)
