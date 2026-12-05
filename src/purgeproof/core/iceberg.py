"""Read-only Apache Iceberg (v1/v2/v3) metadata, manifest & Puffin DV forensic auditor."""

from __future__ import annotations

import io
import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from purgeproof.findings import Finding, FindingCode, LeakLayer, Severity
from purgeproof.matcher import (
    bound_leaks_truncated_subject,
    is_pii_column_name,
    string_may_exist_in_iceberg_bounds,
    subject_sha256_hex,
)
from purgeproof.storage import ObjectMeta, ObjectNotFoundError, ReadOnlyStorage

# Iceberg metadata field ID for position-delete `file_path` column (ClickHouse #118113).
ICEBERG_DELETE_FILE_PATH_FIELD_ID = 2147483546


@dataclass(frozen=True)
class _SchemaField:
    field_id: int
    name: str
    field_type: str


@dataclass
class _ManifestAuditAcc:
    active_pos_deletes: int = 0
    active_puffin_dvs: int = 0
    active_eq_deletes: int = 0
    saw_inverted_delete_bounds: bool = False
    fixed_eq_delete_cols: set[str] = field(default_factory=set)
    leaked_bound_fields: set[int] = field(default_factory=set)
    matched_subject_hashes: set[str] = field(default_factory=set)


def _select_active_schema(doc: dict[str, Any]) -> dict[str, Any] | None:
    schemas = doc.get("schemas")
    if not isinstance(schemas, list):
        raw = doc.get("schema")
        return raw if isinstance(raw, dict) else None

    current_id = doc.get("current-schema-id")
    for schema in schemas:
        if isinstance(schema, dict) and schema.get("schema-id") == current_id:
            return schema
    if schemas and isinstance(schemas[-1], dict):
        return schemas[-1]
    return None


def _collect_schema_fields(fields: Any, out: dict[int, _SchemaField]) -> None:
    if not isinstance(fields, list):
        return
    for item in fields:
        if not isinstance(item, dict):
            continue
        fid, name, ftype = item.get("id"), item.get("name"), item.get("type")
        if isinstance(fid, int) and isinstance(name, str):
            type_str = ftype if isinstance(ftype, str) else str(ftype)
            out[fid] = _SchemaField(field_id=fid, name=name, field_type=type_str)
        if isinstance(ftype, dict):
            _collect_schema_fields(ftype.get("fields"), out)


def _extract_schema_fields(doc: dict[str, Any]) -> dict[int, _SchemaField]:
    """Extract active Iceberg schema fields mapped by immutable Iceberg field_id."""
    selected = _select_active_schema(doc)
    if selected is None:
        return {}
    fields_map: dict[int, _SchemaField] = {}
    _collect_schema_fields(selected.get("fields"), fields_map)
    return fields_map


def _select_default_partition_spec(doc: dict[str, Any]) -> dict[str, Any] | None:
    specs = doc.get("partition-specs")
    if not isinstance(specs, list) or not specs:
        return None
    default_id = doc.get("default-spec-id")
    for spec in specs:
        if isinstance(spec, dict) and spec.get("spec-id") == default_id:
            return spec
    return specs[-1] if isinstance(specs[-1], dict) else None


def _extract_partition_source_ids(doc: dict[str, Any]) -> list[int]:
    """Extract ordered partition field source-ids for the default partition spec."""
    selected = _select_default_partition_spec(doc)
    if selected is None:
        return []
    return [
        field["source-id"]
        for field in selected.get("fields", [])
        if isinstance(field, dict) and isinstance(field.get("source-id"), int)
    ]


def _parse_bounds_map(raw_bounds: Any) -> dict[int, bytes]:
    """Normalize Iceberg Avro bounds (map<int, bytes> or list[{key, value}]) into dict."""
    if isinstance(raw_bounds, dict):
        parsed: dict[int, bytes] = {}
        for k, v in raw_bounds.items():
            if not isinstance(v, (bytes, bytearray)):
                continue
            try:
                parsed[int(k)] = bytes(v)
            except (TypeError, ValueError):
                continue
        return parsed

    if not isinstance(raw_bounds, list):
        return {}
    return {
        entry["key"]: bytes(entry["value"])
        for entry in raw_bounds
        if isinstance(entry, dict)
        and isinstance(entry.get("key"), int)
        and isinstance(entry.get("value"), (bytes, bytearray))
    }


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
    if idx != -1 and cleaned[idx:] in known_paths:
        return cleaned[idx:]
    basename = cleaned.rsplit("/", maxsplit=1)[-1]
    return next((p for p in sorted(known_paths) if p.rsplit("/", maxsplit=1)[-1] == basename), None)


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
        return [dict(rec) for rec in fastavro.reader(io.BytesIO(raw)) if isinstance(rec, dict)]
    except Exception as exc:
        raise MetadataParseError(f"{artifact_path}: invalid Avro stream ({exc})") from exc


def _extract_leaked_partition_cols(
    partitions: Any,
    partition_source_ids: list[int],
    pii_field_ids: set[int],
    schema_fields: dict[int, _SchemaField],
) -> set[str]:
    if not isinstance(partitions, list):
        return set()
    leaked: set[str] = set()
    for idx, summary in enumerate(partitions):
        if not isinstance(summary, dict) or idx >= len(partition_source_ids):
            continue
        src_id = partition_source_ids[idx]
        if src_id not in pii_field_ids or src_id not in schema_fields:
            continue
        if summary.get("lower_bound") is not None or summary.get("upper_bound") is not None:
            leaked.add(schema_fields[src_id].name)
    return leaked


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
    try:
        raw = storage.get_bytes(manifest_list_path)
    except ObjectNotFoundError:
        return []

    records = _read_avro_records(raw, manifest_list_path)
    referenced: list[str] = []
    leaked_cols: set[str] = set()

    for rec in records:
        mpath = rec.get("manifest_path")
        if isinstance(mpath, str):
            resolved = _resolve_metadata_path(mpath, known_meta_paths)
            if resolved is not None:
                referenced.append(resolved)
        leaked_cols.update(
            _extract_leaked_partition_cols(
                rec.get("partitions"), partition_source_ids, pii_field_ids, schema_fields
            )
        )

    if leaked_cols:
        col_list = ", ".join(sorted(leaked_cols))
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
    return referenced


def _record_delete_entry(
    data_file: dict[str, Any],
    content: int,
    schema_fields: dict[int, _SchemaField],
    acc: _ManifestAuditAcc,
) -> None:
    file_format = str(data_file.get("file_format", "")).upper()
    file_path = str(data_file.get("file_path", ""))
    if content == 1:
        if file_format == "PUFFIN" or file_path.lower().endswith(".puffin"):
            acc.active_puffin_dvs += 1
        else:
            acc.active_pos_deletes += 1
        return

    if content != 2:
        return
    acc.active_eq_deletes += 1
    eq_ids = data_file.get("equality_ids")
    if not isinstance(eq_ids, list):
        return
    for eq_id in eq_ids:
        if not isinstance(eq_id, int) or eq_id not in schema_fields:
            continue
        if schema_fields[eq_id].field_type.lower().startswith("fixed["):
            acc.fixed_eq_delete_cols.add(schema_fields[eq_id].name)


def _match_subjects_against_bounds(
    low_bytes: bytes | None,
    high_bytes: bytes | None,
    target_subjects: tuple[str, ...],
) -> set[str]:
    if not target_subjects:
        return set()
    low_str = low_bytes.decode("utf-8", errors="ignore") if low_bytes else None
    high_str = high_bytes.decode("utf-8", errors="ignore") if high_bytes else None
    matched: set[str] = set()
    for subject in target_subjects:
        leaks_low = low_str is not None and bound_leaks_truncated_subject(subject, low_str)
        leaks_high = high_str is not None and bound_leaks_truncated_subject(subject, high_str)
        if (
            leaks_low
            or leaks_high
            or string_may_exist_in_iceberg_bounds(subject, low_str, high_str)
        ):
            matched.add(subject_sha256_hex(subject))
    return matched


def _process_manifest_entry(
    rec: dict[str, Any],
    schema_fields: dict[int, _SchemaField],
    pii_field_ids: set[int],
    target_subjects: tuple[str, ...],
    acc: _ManifestAuditAcc,
) -> None:
    data_file = rec.get("data_file")
    if not isinstance(data_file, dict):
        return

    status = rec.get("status", 1)
    content = int(data_file.get("content", 0))
    lower_bounds = _parse_bounds_map(data_file.get("lower_bounds"))
    upper_bounds = _parse_bounds_map(data_file.get("upper_bounds"))

    if status in (0, 1) and content in (1, 2):
        _record_delete_entry(data_file, content, schema_fields, acc)

    if content == 1:
        fp_low = lower_bounds.get(ICEBERG_DELETE_FILE_PATH_FIELD_ID)
        fp_high = upper_bounds.get(ICEBERG_DELETE_FILE_PATH_FIELD_ID)
        if fp_low is not None and fp_high is not None and fp_low > fp_high:
            acc.saw_inverted_delete_bounds = True

    for fid in pii_field_ids:
        low_b, high_b = lower_bounds.get(fid), upper_bounds.get(fid)
        if low_b is None and high_b is None:
            continue
        acc.leaked_bound_fields.add(fid)
        acc.matched_subject_hashes.update(
            _match_subjects_against_bounds(low_b, high_b, target_subjects)
        )


def _emit_delete_findings(manifest_path: str, acc: _ManifestAuditAcc) -> list[Finding]:
    out: list[Finding] = []
    parts = [
        label
        for count, label in (
            (acc.active_puffin_dvs, f"{acc.active_puffin_dvs} Iceberg v3 Puffin DV(s)"),
            (acc.active_pos_deletes, f"{acc.active_pos_deletes} v2 position-delete file(s)"),
            (acc.active_eq_deletes, f"{acc.active_eq_deletes} v2 equality-delete file(s)"),
        )
        if count > 0
    ]
    if parts:
        out.append(
            Finding(
                code=FindingCode.LOGICAL_ONLY_NOT_PURGED,
                severity=Severity.HIGH,
                layer=LeakLayer.DELETION_VECTOR,
                artifact_path=manifest_path,
                detail=(
                    f"Manifest references {', '.join(parts)}; logically suppressed rows remain "
                    "physically present inside underlying Parquet data files."
                ),
                remediation_hint=(
                    "Run CALL system.rewrite_data_files(table => '<table>', "
                    "options => map('delete-file-threshold', '1')) followed by expire_snapshots."
                ),
            )
        )

    if acc.saw_inverted_delete_bounds:
        out.append(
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

    if acc.fixed_eq_delete_cols:
        col_list = ", ".join(sorted(acc.fixed_eq_delete_cols))
        out.append(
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
    return out


def _emit_bounds_findings(
    manifest_path: str,
    schema_fields: dict[int, _SchemaField],
    acc: _ManifestAuditAcc,
) -> list[Finding]:
    if not acc.leaked_bound_fields and not acc.matched_subject_hashes:
        return []

    col_desc = ", ".join(
        f"{schema_fields[fid].name}(id={fid})"
        for fid in sorted(acc.leaked_bound_fields)
        if fid in schema_fields
    )
    hint = (
        "Set 'write.metadata.metrics.column.<pii_col>'='none' and run "
        "rewrite_manifests + expire_snapshots to scrub existing Avro manifests."
    )

    if acc.matched_subject_hashes:
        return [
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
                remediation_hint=hint,
            )
            for digest in sorted(acc.matched_subject_hashes)
        ]

    return [
        Finding(
            code=FindingCode.ICEBERG_MANIFEST_BOUNDS_LEAK,
            severity=Severity.HIGH,
            layer=LeakLayer.ICEBERG_MANIFEST_BOUNDS,
            artifact_path=manifest_path,
            detail=(
                f"Avro manifest retains non-null lower_bounds/upper_bounds on PII column(s) "
                f"[{col_desc}]; truncated PII prefixes persist in manifest metadata."
            ),
            remediation_hint=hint,
        )
    ]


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

    acc = _ManifestAuditAcc()
    for rec in _read_avro_records(raw, manifest_path):
        _process_manifest_entry(rec, schema_fields, pii_field_ids, target_subjects, acc)

    findings.extend(_emit_delete_findings(manifest_path, acc))
    findings.extend(_emit_bounds_findings(manifest_path, schema_fields, acc))


def _check_metrics_default_property(
    props_dict: dict[str, Any],
    latest_path: str,
    pii_fields: dict[int, _SchemaField],
) -> list[Finding]:
    metrics_default = str(props_dict.get("write.metadata.metrics.default", "truncate(16)"))
    if metrics_default.lower() == "none":
        return []

    if pii_fields:
        unprotected = sorted(
            f.name
            for f in pii_fields.values()
            if str(props_dict.get(f"write.metadata.metrics.column.{f.name}", "")).lower() != "none"
        )
        if not unprotected:
            return []
        props_sql = ", ".join(f"'write.metadata.metrics.column.{c}'='none'" for c in unprotected)
        return [
            Finding(
                code=FindingCode.ICEBERG_DEFAULT_TRUNCATE_METRICS_ON_TABLE,
                severity=Severity.HIGH,
                layer=LeakLayer.ICEBERG_MANIFEST_BOUNDS,
                artifact_path=latest_path,
                detail=(
                    f"Table uses default metrics mode '{metrics_default}' without 'none' "
                    f"override on PII column(s) [{', '.join(unprotected)}]; prefixes leak into "
                    "Avro lower_bounds/upper_bounds."
                ),
                remediation_hint=(
                    f"ALTER TABLE <table> SET TBLPROPERTIES ({props_sql}); then run "
                    "rewrite_manifests + expire_snapshots."
                ),
            )
        ]

    has_column_none = any(
        k.startswith("write.metadata.metrics.column.") and str(v).lower() == "none"
        for k, v in props_dict.items()
    )
    if has_column_none:
        return []

    return [
        Finding(
            code=FindingCode.ICEBERG_DEFAULT_TRUNCATE_METRICS_ON_TABLE,
            severity=Severity.HIGH,
            layer=LeakLayer.ICEBERG_MANIFEST_BOUNDS,
            artifact_path=latest_path,
            detail=(
                f"Table uses default metrics mode '{metrics_default}' with no per-column 'none' "
                "overrides; PII prefixes leak verbatim into Avro lower_bounds/upper_bounds."
            ),
            remediation_hint=(
                "Set 'write.metadata.metrics.column.<pii_col>'='none' and run "
                "rewrite_manifests + expire_snapshots to scrub existing Avro manifests."
            ),
        )
    ]


def _check_metadata_properties(
    props_dict: dict[str, Any],
    latest_path: str,
    meta_file_count: int,
    pii_fields: dict[int, _SchemaField],
) -> list[Finding]:
    findings: list[Finding] = []
    delete_after_commit = (
        str(props_dict.get("write.metadata.delete-after-commit.enabled", "false")).lower() == "true"
    )
    if not delete_after_commit:
        findings.append(
            Finding(
                code=FindingCode.ICEBERG_METADATA_DELETE_AFTER_COMMIT_DISABLED,
                severity=Severity.MEDIUM,
                layer=LeakLayer.ICEBERG_METADATA_HISTORY,
                artifact_path=latest_path,
                detail=(
                    f"write.metadata.delete-after-commit.enabled is false/unset "
                    f"({meta_file_count} metadata.json files present); historical metadata "
                    "files persist on storage."
                ),
                remediation_hint=(
                    "ALTER TABLE <table> SET TBLPROPERTIES "
                    "('write.metadata.delete-after-commit.enabled'='true', "
                    "'write.metadata.previous-versions-max'='5');"
                ),
            )
        )

    if str(props_dict.get("gc.enabled", "true")).lower() == "false":
        findings.append(
            Finding(
                code=FindingCode.ICEBERG_GC_DISABLED,
                severity=Severity.HIGH,
                layer=LeakLayer.ICEBERG_METADATA_HISTORY,
                artifact_path=latest_path,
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

    findings.extend(_check_metrics_default_property(props_dict, latest_path, pii_fields))
    return findings


def _check_pinned_refs(doc: dict[str, Any], latest_path: str) -> list[Finding]:
    refs = doc.get("refs")
    if not isinstance(refs, dict):
        return []
    return [
        Finding(
            code=FindingCode.ICEBERG_PINNED_REF_BLOCKS_EXPIRY,
            severity=Severity.HIGH,
            layer=LeakLayer.ICEBERG_METADATA_HISTORY,
            artifact_path=latest_path,
            detail=(
                f"Non-main Iceberg ref '{ref_name}' pins historical snapshots from "
                "expire_snapshots (and silently aborts AWS S3 Tables managed expiry)."
            ),
            remediation_hint=(
                f"Audit whether ref '{ref_name}' retains erased subjects; drop stale "
                f"refs via ALTER TABLE <table> DROP TAG/BRANCH `{ref_name}`."
            ),
        )
        for ref_name in sorted(refs)
        if ref_name != "main"
    ]


def _check_puffin_statistics(doc: dict[str, Any], latest_path: str) -> list[Finding]:
    stats_list = doc.get("statistics")
    if not isinstance(stats_list, list):
        return []
    findings: list[Finding] = []
    for stat in stats_list:
        if not isinstance(stat, dict):
            continue
        blobs = stat.get("blob-metadata")
        if not isinstance(blobs, list):
            continue
        has_dv = any(
            isinstance(b, dict) and "deletion-vector" in str(b.get("type", "")).lower()
            for b in blobs
        )
        if not has_dv:
            continue
        findings.append(
            Finding(
                code=FindingCode.LOGICAL_ONLY_NOT_PURGED,
                severity=Severity.HIGH,
                layer=LeakLayer.DELETION_VECTOR,
                artifact_path=str(stat.get("statistics-path", latest_path)),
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
    return findings


def _collect_manifest_lists(
    doc: dict[str, Any],
    entries: list[ObjectMeta],
    known_meta_paths: set[str],
) -> list[str]:
    found: set[str] = set()
    snapshots = doc.get("snapshots")
    if isinstance(snapshots, list):
        for snap in snapshots:
            if not isinstance(snap, dict) or not isinstance(snap.get("manifest-list"), str):
                continue
            resolved = _resolve_metadata_path(snap["manifest-list"], known_meta_paths)
            if resolved is not None:
                found.add(resolved)

    for entry in entries:
        basename = entry.path.rsplit("/", maxsplit=1)[-1]
        if entry.path.endswith(".avro") and basename.startswith("snap-"):
            found.add(entry.path)
    return sorted(found)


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
    try:
        doc: dict[str, Any] = json.loads(storage.get_bytes(latest.path).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MetadataParseError(f"{latest.path}: {exc}") from exc

    props = doc.get("properties")
    props_dict: dict[str, Any] = props if isinstance(props, dict) else {}
    schema_fields = _extract_schema_fields(doc)
    explicit_pii = tuple(pii_columns) if pii_columns is not None else None
    pii_fields = {
        fid: f for fid, f in schema_fields.items() if is_pii_column_name(f.name, explicit_pii)
    }

    findings: list[Finding] = []
    findings.extend(
        _check_metadata_properties(props_dict, latest.path, len(meta_files), pii_fields)
    )
    findings.extend(_check_pinned_refs(doc, latest.path))
    findings.extend(_check_puffin_statistics(doc, latest.path))

    manifest_lists = _collect_manifest_lists(doc, entries, known_meta_paths)
    manifest_list_set = set(manifest_lists)
    partition_source_ids = _extract_partition_source_ids(doc)
    manifest_files: set[str] = {
        e.path for e in entries if e.path.endswith(".avro") and e.path not in manifest_list_set
    }

    for mlist in manifest_lists:
        refs = _audit_manifest_list(
            storage,
            mlist,
            known_meta_paths,
            schema_fields,
            partition_source_ids,
            set(pii_fields),
            findings,
        )
        manifest_files.update(p for p in refs if p not in manifest_list_set)

    subjects_tuple = tuple(target_subjects) if target_subjects is not None else ()
    for mpath in sorted(manifest_files):
        _audit_manifest_file(
            storage, mpath, schema_fields, set(pii_fields), subjects_tuple, findings
        )

    return findings


def _decode_string_bounds_for_file(
    df: dict[str, Any],
    schema_fields: dict[int, _SchemaField],
) -> tuple[dict[str, str], dict[str, str]]:
    lb_raw = _parse_bounds_map(df.get("lower_bounds"))
    ub_raw = _parse_bounds_map(df.get("upper_bounds"))
    lb_map: dict[str, str] = {}
    ub_map: dict[str, str] = {}
    for fid, field_info in schema_fields.items():
        if field_info.field_type.lower() != "string":
            continue
        if fid in lb_raw:
            lb_map[field_info.name] = lb_raw[fid].decode("utf-8", errors="ignore")
        if fid in ub_raw:
            ub_map[field_info.name] = ub_raw[fid].decode("utf-8", errors="ignore")
    return lb_map, ub_map


def _collect_active_iceberg_bounds(
    storage: ReadOnlyStorage,
    meta_entries: list[ObjectMeta],
    schema_fields: dict[int, _SchemaField],
    known_parquet_paths: set[str],
) -> tuple[set[str], dict[str, tuple[dict[str, str], dict[str, str]]]]:
    active_paths: set[str] = set()
    active_bounds: dict[str, tuple[dict[str, str], dict[str, str]]] = {}

    for entry in meta_entries:
        basename = entry.path.rsplit("/", maxsplit=1)[-1]
        if not entry.path.endswith(".avro") or basename.startswith("snap-"):
            continue
        try:
            records = _read_avro_records(storage.get_bytes(entry.path), entry.path)
        except Exception:
            continue
        for rec in records:
            df = rec.get("data_file")
            if rec.get("status", 1) not in (0, 1) or not isinstance(df, dict):
                continue
            if int(df.get("content", 0)) != 0:
                continue
            raw_fp = str(df.get("file_path", "")).strip()
            if not raw_fp.lower().endswith(".parquet"):
                continue
            resolved = _resolve_metadata_path(raw_fp, known_parquet_paths)
            if resolved is None:
                continue
            active_paths.add(resolved)
            active_bounds[resolved] = _decode_string_bounds_for_file(df, schema_fields)

    return active_paths, active_bounds


def discover_iceberg_data_files(
    storage: ReadOnlyStorage,
) -> tuple[list[Any], set[str]]:
    """Discover candidate Iceberg Parquet data files (referenced + orphan) with manifest bounds."""
    from purgeproof.core.parquet_scan import CandidateDataFile

    all_objects = storage.list_prefix("")
    parquet_objects = {
        e.path: e
        for e in all_objects
        if e.path.endswith(".parquet") and not e.path.startswith("metadata/")
    }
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

    active_paths, active_bounds = _collect_active_iceberg_bounds(
        storage, meta_entries, schema_fields, set(parquet_objects)
    )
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


def _normalize_data_path(raw_path: str) -> str:
    cleaned = raw_path.strip()
    idx = cleaned.find("data/")
    if idx != -1:
        return cleaned[idx:]
    return cleaned.lstrip("/")


def discover_iceberg_removed_files(storage: ReadOnlyStorage) -> list[str]:
    """Extract DELETED (status=2) Parquet data file paths from Iceberg Avro manifests."""
    removed: set[str] = set()
    for entry in storage.list_prefix("metadata/"):
        basename = entry.path.rsplit("/", maxsplit=1)[-1]
        if not entry.path.endswith(".avro") or basename.startswith("snap-"):
            continue
        try:
            records = _read_avro_records(storage.get_bytes(entry.path), entry.path)
        except Exception:
            continue
        for rec in records:
            df = rec.get("data_file")
            if rec.get("status") != 2 or not isinstance(df, dict):
                continue
            raw_fp = str(df.get("file_path", "")).strip()
            if raw_fp.lower().endswith(".parquet"):
                removed.add(_normalize_data_path(raw_fp))
    return sorted(removed)
