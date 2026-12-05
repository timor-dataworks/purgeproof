"""Read-only Apache Iceberg (v1/v2/v3) metadata, manifest & Puffin DV forensic auditor."""

from __future__ import annotations

import io
import json
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from purgeproof.findings import Finding, FindingCode, LeakLayer, Severity
from purgeproof.matcher import (
    bound_leaks_truncated_subject,
    is_pii_column_name,
    string_may_exist_in_iceberg_bounds,
    subject_sha256_hex,
)
from purgeproof.storage import ObjectNotFoundError, ReadOnlyStorage

# Iceberg metadata field ID for position-delete `file_path` column (ClickHouse #118113).
ICEBERG_DELETE_FILE_PATH_FIELD_ID = 2147483546


@dataclass(frozen=True)
class _SchemaField:
    field_id: int
    name: str
    field_type: str


def _extract_schema_fields(doc: dict[str, Any]) -> dict[int, _SchemaField]:
    """Extract active Iceberg schema fields mapped by immutable Iceberg field_id."""
    schemas = doc.get("schemas")
    current_schema_id = doc.get("current-schema-id")
    selected: dict[str, Any] | None = None

    if isinstance(schemas, list):
        for schema in schemas:
            if isinstance(schema, dict) and schema.get("schema-id") == current_schema_id:
                selected = schema
                break
        if selected is None and schemas and isinstance(schemas[-1], dict):
            selected = schemas[-1]
    elif isinstance(doc.get("schema"), dict):
        selected = doc["schema"]

    fields_map: dict[int, _SchemaField] = {}
    if not isinstance(selected, dict):
        return fields_map

    def _walk(fields: Any) -> None:
        if not isinstance(fields, list):
            return
        for item in fields:
            if not isinstance(item, dict):
                continue
            fid = item.get("id")
            name = item.get("name")
            ftype = item.get("type")
            if isinstance(fid, int) and isinstance(name, str):
                type_str = ftype if isinstance(ftype, str) else str(ftype)
                fields_map[fid] = _SchemaField(field_id=fid, name=name, field_type=type_str)
            if isinstance(ftype, dict) and isinstance(ftype.get("fields"), list):
                _walk(ftype["fields"])

    _walk(selected.get("fields"))
    return fields_map


def _extract_partition_source_ids(doc: dict[str, Any]) -> list[int]:
    """Extract ordered partition field source-ids for the default partition spec."""
    specs = doc.get("partition-specs")
    default_spec_id = doc.get("default-spec-id")
    selected: dict[str, Any] | None = None
    if isinstance(specs, list):
        for spec in specs:
            if isinstance(spec, dict) and spec.get("spec-id") == default_spec_id:
                selected = spec
                break
        if selected is None and specs and isinstance(specs[-1], dict):
            selected = specs[-1]
    if not isinstance(selected, dict):
        return []
    result: list[int] = []
    for field in selected.get("fields", []):
        if isinstance(field, dict) and isinstance(field.get("source-id"), int):
            result.append(field["source-id"])
    return result


def _parse_bounds_map(raw_bounds: Any) -> dict[int, bytes]:
    """Normalize Iceberg Avro bounds (map<int, bytes> or list[{key, value}]) into dict."""
    parsed: dict[int, bytes] = {}
    if isinstance(raw_bounds, dict):
        for k, v in raw_bounds.items():
            if isinstance(v, (bytes, bytearray)):
                try:
                    parsed[int(k)] = bytes(v)
                except (TypeError, ValueError):
                    continue
    elif isinstance(raw_bounds, list):
        for entry in raw_bounds:
            if not isinstance(entry, dict):
                continue
            k = entry.get("key")
            v = entry.get("value")
            if isinstance(k, int) and isinstance(v, (bytes, bytearray)):
                parsed[k] = bytes(v)
    return parsed


def _resolve_metadata_path(raw_path: str, known_paths: set[str]) -> str | None:
    """Resolve an Iceberg URI/path to a storage-relative key without external lookups."""
    cleaned = raw_path.strip()
    if not cleaned:
        return None
    if cleaned in known_paths:
        return cleaned
    stripped = cleaned.lstrip("/")
    if stripped in known_paths:
        return stripped
    idx = cleaned.find("metadata/")
    if idx != -1:
        candidate = cleaned[idx:]
        if candidate in known_paths:
            return candidate
    basename = cleaned.rsplit("/", maxsplit=1)[-1]
    for path in sorted(known_paths):
        if path.rsplit("/", maxsplit=1)[-1] == basename:
            return path
    return None


def _read_avro_records(raw: bytes, artifact_path: str) -> list[dict[str, Any]]:
    """Parse an Avro OCF payload via fastavro (lazy optional dependency)."""
    from purgeproof.core import MetadataParseError

    try:
        import fastavro
    except ImportError as exc:
        raise MetadataParseError(
            f"Parsing Iceberg binary Avro manifest '{artifact_path}' requires the `parquet` "
            "extra (`fastavro`): install via `uv sync --extra parquet`."
        ) from exc

    try:
        reader = fastavro.reader(io.BytesIO(raw))
        return [dict(rec) for rec in reader if isinstance(rec, dict)]
    except Exception as exc:
        raise MetadataParseError(f"{artifact_path}: invalid Avro stream ({exc})") from exc


def _audit_manifest_list(
    storage: ReadOnlyStorage,
    manifest_list_path: str,
    known_meta_paths: set[str],
    schema_fields: dict[int, _SchemaField],
    partition_source_ids: list[int],
    pii_field_ids: set[int],
    findings: list[Finding],
) -> list[str]:
    """Audit a snap-*.avro Manifest List and return referenced manifest storage paths."""
    referenced_manifests: list[str] = []
    try:
        raw = storage.get_bytes(manifest_list_path)
    except ObjectNotFoundError:
        return referenced_manifests

    records = _read_avro_records(raw, manifest_list_path)
    leaked_partition_cols: set[str] = set()

    for rec in records:
        mpath = rec.get("manifest_path")
        if isinstance(mpath, str):
            resolved = _resolve_metadata_path(mpath, known_meta_paths)
            if resolved is not None:
                referenced_manifests.append(resolved)

        partitions = rec.get("partitions")
        if isinstance(partitions, list):
            for idx, summary in enumerate(partitions):
                if not isinstance(summary, dict):
                    continue
                if idx >= len(partition_source_ids):
                    continue
                src_id = partition_source_ids[idx]
                if src_id not in pii_field_ids:
                    continue
                has_bounds = (
                    summary.get("lower_bound") is not None or summary.get("upper_bound") is not None
                )
                if has_bounds and src_id in schema_fields:
                    leaked_partition_cols.add(schema_fields[src_id].name)

    if leaked_partition_cols:
        col_list = ", ".join(sorted(leaked_partition_cols))
        findings.append(
            Finding(
                code=FindingCode.ICEBERG_MANIFEST_BOUNDS_LEAK,
                severity=Severity.HIGH,
                layer=LeakLayer.ICEBERG_MANIFEST_LIST,
                artifact_path=manifest_list_path,
                detail=(
                    f"Manifest List partition field_summary retains lower_bound/upper_bound "
                    f"values for PII partition column(s): {col_list}."
                ),
                remediation_hint=(
                    "Avoid partitioning directly on raw PII columns (use bucket/hash transforms) "
                    "and run expire_snapshots to remove historical snap-*.avro manifest lists."
                ),
            )
        )

    return referenced_manifests


def _audit_manifest_file(
    storage: ReadOnlyStorage,
    manifest_path: str,
    schema_fields: dict[int, _SchemaField],
    pii_field_ids: set[int],
    target_subjects: tuple[str, ...],
    findings: list[Finding],
) -> None:
    """Audit an Iceberg Avro manifest (*.avro) for DVs, inverted bounds, and PII bounds."""
    try:
        raw = storage.get_bytes(manifest_path)
    except ObjectNotFoundError:
        return

    records = _read_avro_records(raw, manifest_path)
    active_pos_deletes = 0
    active_puffin_dvs = 0
    active_eq_deletes = 0
    saw_inverted_delete_bounds = False
    fixed_eq_delete_cols: set[str] = set()
    leaked_bound_fields: set[int] = set()
    matched_subject_hashes: set[str] = set()

    for rec in records:
        status = rec.get("status", 1)
        data_file = rec.get("data_file")
        if not isinstance(data_file, dict):
            continue

        content = int(data_file.get("content", 0))
        file_format = str(data_file.get("file_format", "")).upper()
        file_path = str(data_file.get("file_path", ""))
        lower_bounds = _parse_bounds_map(data_file.get("lower_bounds"))
        upper_bounds = _parse_bounds_map(data_file.get("upper_bounds"))

        # 1. Active logical deletes (v2 pos/eq deletes & v3 Puffin DVs) -> never physically purged
        if status in (0, 1):
            if content == 1:
                if file_format == "PUFFIN" or file_path.lower().endswith(".puffin"):
                    active_puffin_dvs += 1
                else:
                    active_pos_deletes += 1
            elif content == 2:
                active_eq_deletes += 1
                eq_ids = data_file.get("equality_ids")
                if isinstance(eq_ids, list):
                    for eq_id in eq_ids:
                        if isinstance(eq_id, int) and eq_id in schema_fields:
                            ftype = schema_fields[eq_id].field_type.lower()
                            if ftype.startswith("fixed["):
                                fixed_eq_delete_cols.add(schema_fields[eq_id].name)

        # 2. ClickHouse #118113: inverted file_path bounds (field_id=2147483546) on delete files
        if content == 1:
            fp_low = lower_bounds.get(ICEBERG_DELETE_FILE_PATH_FIELD_ID)
            fp_high = upper_bounds.get(ICEBERG_DELETE_FILE_PATH_FIELD_ID)
            if fp_low is not None and fp_high is not None and fp_low > fp_high:
                saw_inverted_delete_bounds = True

        # 3. Manifest lower_bounds / upper_bounds on PII field_ids (survives column renames)
        for fid in pii_field_ids:
            low_bytes = lower_bounds.get(fid)
            high_bytes = upper_bounds.get(fid)
            if low_bytes is None and high_bytes is None:
                continue
            leaked_bound_fields.add(fid)

            if target_subjects:
                low_str = low_bytes.decode("utf-8", errors="ignore") if low_bytes else None
                high_str = high_bytes.decode("utf-8", errors="ignore") if high_bytes else None
                for subject in target_subjects:
                    leaks_prefix = (
                        low_str is not None and bound_leaks_truncated_subject(subject, low_str)
                    ) or (high_str is not None and bound_leaks_truncated_subject(subject, high_str))
                    in_range = string_may_exist_in_iceberg_bounds(subject, low_str, high_str)
                    if leaks_prefix or in_range:
                        matched_subject_hashes.add(subject_sha256_hex(subject))

    if active_pos_deletes or active_puffin_dvs or active_eq_deletes:
        parts: list[str] = []
        if active_puffin_dvs:
            parts.append(f"{active_puffin_dvs} Iceberg v3 Puffin DV(s)")
        if active_pos_deletes:
            parts.append(f"{active_pos_deletes} v2 position-delete file(s)")
        if active_eq_deletes:
            parts.append(f"{active_eq_deletes} v2 equality-delete file(s)")
        summary = ", ".join(parts)
        findings.append(
            Finding(
                code=FindingCode.LOGICAL_ONLY_NOT_PURGED,
                severity=Severity.HIGH,
                layer=LeakLayer.DELETION_VECTOR,
                artifact_path=manifest_path,
                detail=(
                    f"Manifest references {summary}; logically suppressed rows remain physically "
                    "present inside underlying Parquet data files."
                ),
                remediation_hint=(
                    "Run CALL system.rewrite_data_files(table => '<table>', "
                    "options => map('delete-file-threshold', '1')) followed by expire_snapshots."
                ),
            )
        )

    if saw_inverted_delete_bounds:
        findings.append(
            Finding(
                code=FindingCode.INVERTED_DELETE_MANIFEST_BOUNDS,
                severity=Severity.CRITICAL,
                layer=LeakLayer.DELETE_MANIFEST_INTEGRITY,
                artifact_path=manifest_path,
                detail=(
                    "Position-delete manifest has inverted file_path bounds "
                    f"(field_id={ICEBERG_DELETE_FILE_PATH_FIELD_ID}: lower_bound > upper_bound), "
                    "matching ClickHouse #118113; engines may skip delete files and resurrect rows."
                ),
                remediation_hint=(
                    "Immediately run rewrite_manifests and rewrite_data_files on the affected "
                    "partitions to repair corrupted delete-manifest bounds."
                ),
            )
        )

    if fixed_eq_delete_cols:
        col_list = ", ".join(sorted(fixed_eq_delete_cols))
        findings.append(
            Finding(
                code=FindingCode.ICEBERG_FIXED_EQUALITY_DELETE_BUG,
                severity=Severity.HIGH,
                layer=LeakLayer.DELETE_MANIFEST_INTEGRITY,
                artifact_path=manifest_path,
                detail=(
                    f"Equality delete targets fixed[N] column(s) ({col_list}), matching "
                    "apache/iceberg #18618 where fixed-length equality deletes can fail to apply."
                ),
                remediation_hint=(
                    "Rewrite affected data files with Copy-on-Write or position deletes and "
                    "verify physical row removal via `purgeproof verify`."
                ),
            )
        )

    if matched_subject_hashes:
        col_desc = ", ".join(
            f"{schema_fields[fid].name}(id={fid})"
            for fid in sorted(leaked_bound_fields)
            if fid in schema_fields
        )
        for digest in sorted(matched_subject_hashes):
            findings.append(
                Finding(
                    code=FindingCode.ICEBERG_MANIFEST_BOUNDS_LEAK,
                    severity=Severity.HIGH,
                    layer=LeakLayer.ICEBERG_MANIFEST_BOUNDS,
                    artifact_path=manifest_path,
                    subject_sha256=digest,
                    detail=(
                        f"Avro manifest lower_bounds/upper_bounds on PII column(s) [{col_desc}] "
                        "match or leak truncated prefix for erased subject digest."
                    ),
                    remediation_hint=(
                        "Set 'write.metadata.metrics.column.<pii_col>'='none' and run "
                        "rewrite_manifests + expire_snapshots to scrub existing Avro manifests."
                    ),
                )
            )
    elif leaked_bound_fields:
        col_desc = ", ".join(
            f"{schema_fields[fid].name}(id={fid})"
            for fid in sorted(leaked_bound_fields)
            if fid in schema_fields
        )
        findings.append(
            Finding(
                code=FindingCode.ICEBERG_MANIFEST_BOUNDS_LEAK,
                severity=Severity.HIGH,
                layer=LeakLayer.ICEBERG_MANIFEST_BOUNDS,
                artifact_path=manifest_path,
                detail=(
                    f"Avro manifest retains non-null lower_bounds/upper_bounds on PII column(s) "
                    f"[{col_desc}]; truncated PII prefixes persist in manifest metadata."
                ),
                remediation_hint=(
                    "Set 'write.metadata.metrics.column.<pii_col>'='none' and run "
                    "rewrite_manifests + expire_snapshots to scrub existing Avro manifests."
                ),
            )
        )


def lint_iceberg_metadata(
    storage: ReadOnlyStorage,
    *,
    pii_columns: Iterable[str] | None = None,
    target_subjects: Iterable[str] | None = None,
) -> list[Finding]:
    """Run read-only Iceberg forensic posture linting across metadata JSON, lists, and manifests."""
    from purgeproof.core import MetadataParseError, UnknownTableFormatError

    entries = storage.list_prefix("metadata/")
    known_meta_paths = {e.path for e in entries}
    meta_files = sorted(
        (e for e in entries if e.path.endswith(".metadata.json")),
        key=lambda e: e.path,
    )
    if not meta_files:
        raise UnknownTableFormatError("no Iceberg metadata/*.metadata.json found")

    latest = meta_files[-1]
    raw = storage.get_bytes(latest.path)
    try:
        doc: dict[str, Any] = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MetadataParseError(f"{latest.path}: {exc}") from exc

    findings: list[Finding] = []
    props = doc.get("properties")
    props_dict: dict[str, Any] = props if isinstance(props, dict) else {}

    schema_fields = _extract_schema_fields(doc)
    partition_source_ids = _extract_partition_source_ids(doc)
    explicit_pii = tuple(pii_columns) if pii_columns is not None else None
    pii_fields = {
        fid: field
        for fid, field in schema_fields.items()
        if is_pii_column_name(field.name, explicit_pii)
    }
    subjects_tuple = tuple(target_subjects) if target_subjects is not None else ()

    # 1. write.metadata.delete-after-commit.enabled (defaults to false!)
    delete_after_commit = (
        str(props_dict.get("write.metadata.delete-after-commit.enabled", "false")).lower() == "true"
    )
    if not delete_after_commit:
        findings.append(
            Finding(
                code=FindingCode.ICEBERG_METADATA_DELETE_AFTER_COMMIT_DISABLED,
                severity=Severity.MEDIUM,
                layer=LeakLayer.ICEBERG_METADATA_HISTORY,
                artifact_path=latest.path,
                detail=(
                    f"write.metadata.delete-after-commit.enabled is false/unset "
                    f"({len(meta_files)} metadata.json files present); historical metadata "
                    "files persist on storage."
                ),
                remediation_hint=(
                    "ALTER TABLE <table> SET TBLPROPERTIES "
                    "('write.metadata.delete-after-commit.enabled'='true', "
                    "'write.metadata.previous-versions-max'='5');"
                ),
            )
        )

    # 2. gc.enabled=false (silently blocks expire_snapshots & AWS S3 Tables managed expiry)
    if str(props_dict.get("gc.enabled", "true")).lower() == "false":
        findings.append(
            Finding(
                code=FindingCode.ICEBERG_GC_DISABLED,
                severity=Severity.HIGH,
                layer=LeakLayer.ICEBERG_METADATA_HISTORY,
                artifact_path=latest.path,
                detail=(
                    "Table property gc.enabled='false' disables snapshot expiration and orphan "
                    "file cleanup (and silently aborts AWS S3 Tables managed expiry)."
                ),
                remediation_hint=(
                    "ALTER TABLE <table> SET TBLPROPERTIES ('gc.enabled'='true'); then run "
                    "expire_snapshots."
                ),
            )
        )

    # 3. write.metadata.metrics.default (defaults to truncate(16), leaking PII prefixes)
    metrics_default = str(props_dict.get("write.metadata.metrics.default", "truncate(16)"))
    if metrics_default.lower() != "none":
        if pii_fields:
            unprotected_pii = sorted(
                field.name
                for field in pii_fields.values()
                if str(props_dict.get(f"write.metadata.metrics.column.{field.name}", "")).lower()
                != "none"
            )
            if unprotected_pii:
                cols_text = ", ".join(unprotected_pii)
                props_sql = ", ".join(
                    f"'write.metadata.metrics.column.{col}'='none'" for col in unprotected_pii
                )
                findings.append(
                    Finding(
                        code=FindingCode.ICEBERG_DEFAULT_TRUNCATE_METRICS_ON_TABLE,
                        severity=Severity.HIGH,
                        layer=LeakLayer.ICEBERG_MANIFEST_BOUNDS,
                        artifact_path=latest.path,
                        detail=(
                            f"Table uses default metrics mode '{metrics_default}' without 'none' "
                            f"override on PII column(s) [{cols_text}]; prefixes leak into Avro "
                            "lower_bounds/upper_bounds."
                        ),
                        remediation_hint=(
                            f"ALTER TABLE <table> SET TBLPROPERTIES ({props_sql}); then run "
                            "rewrite_manifests + expire_snapshots."
                        ),
                    )
                )
        else:
            has_column_none = any(
                k.startswith("write.metadata.metrics.column.") and str(v).lower() == "none"
                for k, v in props_dict.items()
            )
            if not has_column_none:
                findings.append(
                    Finding(
                        code=FindingCode.ICEBERG_DEFAULT_TRUNCATE_METRICS_ON_TABLE,
                        severity=Severity.HIGH,
                        layer=LeakLayer.ICEBERG_MANIFEST_BOUNDS,
                        artifact_path=latest.path,
                        detail=(
                            f"Table uses default metrics mode '{metrics_default}' with no "
                            "per-column 'none' overrides; PII prefixes leak verbatim into Avro "
                            "lower_bounds/upper_bounds."
                        ),
                        remediation_hint=(
                            "Set 'write.metadata.metrics.column.<pii_col>'='none' and run "
                            "rewrite_manifests + expire_snapshots to scrub existing Avro manifests."
                        ),
                    )
                )

    # 4. Non-main branches/tags pinning snapshots (also silently aborts AWS S3 Tables expiry!)
    refs = doc.get("refs")
    if isinstance(refs, dict):
        for ref_name in sorted(refs):
            if ref_name != "main":
                findings.append(
                    Finding(
                        code=FindingCode.ICEBERG_PINNED_REF_BLOCKS_EXPIRY,
                        severity=Severity.HIGH,
                        layer=LeakLayer.ICEBERG_METADATA_HISTORY,
                        artifact_path=latest.path,
                        detail=(
                            f"Non-main Iceberg ref '{ref_name}' pins historical snapshots from "
                            "expire_snapshots (and silently aborts AWS S3 Tables managed expiry)."
                        ),
                        remediation_hint=(
                            f"Audit whether ref '{ref_name}' retains erased subjects; drop stale "
                            f"refs via ALTER TABLE <table> DROP TAG/BRANCH `{ref_name}`."
                        ),
                    )
                )

    # 5. Iceberg v3 Puffin deletion-vector statistics entries in metadata.json
    stats_list = doc.get("statistics")
    if isinstance(stats_list, list):
        for stat in stats_list:
            if not isinstance(stat, dict):
                continue
            blobs = stat.get("blob-metadata")
            if not isinstance(blobs, list):
                continue
            has_dv_blob = any(
                isinstance(b, dict) and "deletion-vector" in str(b.get("type", "")).lower()
                for b in blobs
            )
            if has_dv_blob:
                stat_path = str(stat.get("statistics-path", latest.path))
                findings.append(
                    Finding(
                        code=FindingCode.LOGICAL_ONLY_NOT_PURGED,
                        severity=Severity.HIGH,
                        layer=LeakLayer.DELETION_VECTOR,
                        artifact_path=stat_path,
                        detail=(
                            "Iceberg v3 Puffin statistics file contains deletion-vector blobs; "
                            "deleted rows remain physically inside Parquet data files."
                        ),
                        remediation_hint=(
                            "Run rewrite_data_files to physically purge DV-masked rows, then "
                            "expire_snapshots."
                        ),
                    )
                )

    # 6. Binary Manifest Lists (snap-*.avro) and Avro Manifests (*.avro)
    manifest_lists: list[str] = []
    snapshots = doc.get("snapshots")
    if isinstance(snapshots, list):
        for snap in snapshots:
            if isinstance(snap, dict) and isinstance(snap.get("manifest-list"), str):
                resolved = _resolve_metadata_path(snap["manifest-list"], known_meta_paths)
                if resolved is not None and resolved not in manifest_lists:
                    manifest_lists.append(resolved)

    for entry in entries:
        basename = entry.path.rsplit("/", maxsplit=1)[-1]
        if (
            entry.path.endswith(".avro")
            and basename.startswith("snap-")
            and entry.path not in manifest_lists
        ):
            manifest_lists.append(entry.path)

    manifest_files: list[str] = []
    manifest_list_set = set(manifest_lists)
    for mlist in sorted(manifest_lists):
        refs_from_list = _audit_manifest_list(
            storage,
            mlist,
            known_meta_paths,
            schema_fields,
            partition_source_ids,
            set(pii_fields),
            findings,
        )
        for mpath in refs_from_list:
            if mpath not in manifest_files and mpath not in manifest_list_set:
                manifest_files.append(mpath)

    for entry in entries:
        if (
            entry.path.endswith(".avro")
            and entry.path not in manifest_list_set
            and entry.path not in manifest_files
        ):
            manifest_files.append(entry.path)

    for mpath in sorted(manifest_files):
        _audit_manifest_file(
            storage,
            mpath,
            schema_fields,
            set(pii_fields),
            subjects_tuple,
            findings,
        )

    return findings


def discover_iceberg_data_files(
    storage: ReadOnlyStorage,
) -> tuple[list[Any], set[str]]:
    """Discover candidate Iceberg Parquet data files (referenced + orphan) with manifest bounds.

    Returns `(candidates: list[CandidateDataFile], active_paths: set[str])`.
    """
    from purgeproof.core.parquet_scan import CandidateDataFile

    all_objects = storage.list_prefix("")
    parquet_objects = {
        e.path: e
        for e in all_objects
        if e.path.endswith(".parquet") and not e.path.startswith("metadata/")
    }
    known_parquet_paths = set(parquet_objects)

    meta_entries = [e for e in all_objects if e.path.startswith("metadata/")]
    meta_files = sorted(
        (e for e in meta_entries if e.path.endswith(".metadata.json")),
        key=lambda e: e.path,
    )
    schema_fields: dict[int, _SchemaField] = {}
    if meta_files:
        try:
            doc: dict[str, Any] = json.loads(storage.get_bytes(meta_files[-1].path).decode("utf-8"))
            schema_fields = _extract_schema_fields(doc)
        except Exception:
            schema_fields = {}

    active_bounds: dict[str, tuple[dict[str, str], dict[str, str]]] = {}
    active_paths: set[str] = set()

    for entry in meta_entries:
        basename = entry.path.rsplit("/", maxsplit=1)[-1]
        if not entry.path.endswith(".avro") or basename.startswith("snap-"):
            continue
        try:
            records = _read_avro_records(storage.get_bytes(entry.path), entry.path)
        except Exception:
            continue
        for rec in records:
            if rec.get("status", 1) not in (0, 1):
                continue
            df = rec.get("data_file")
            if not isinstance(df, dict) or int(df.get("content", 0)) != 0:
                continue
            raw_fp = str(df.get("file_path", "")).strip()
            if not raw_fp or not raw_fp.lower().endswith(".parquet"):
                continue
            resolved = _resolve_metadata_path(raw_fp, known_parquet_paths)
            if resolved is None:
                continue
            active_paths.add(resolved)
            lb_raw = _parse_bounds_map(df.get("lower_bounds"))
            ub_raw = _parse_bounds_map(df.get("upper_bounds"))
            lb_map: dict[str, str] = {}
            ub_map: dict[str, str] = {}
            for fid, field in schema_fields.items():
                if field.field_type.lower() != "string":
                    continue
                if fid in lb_raw:
                    lb_map[field.name] = lb_raw[fid].decode("utf-8", errors="ignore")
                if fid in ub_raw:
                    ub_map[field.name] = ub_raw[fid].decode("utf-8", errors="ignore")
            active_bounds[resolved] = (lb_map, ub_map)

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
