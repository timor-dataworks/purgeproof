"""Parallel synthetic multi-GB Iceberg, Delta, Bloom & S3 Inventory dataset generator.

STRICT PRIVACY RULE: Uses ONLY synthetic RFC 2606 domains (`@example.invalid`),
synthetic test IBANs (`DE00TEST...`), and synthetic UUIDs. Zero real PII.
"""

from __future__ import annotations

import base64
import json
import random
import struct
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from purgeproof.core.iceberg import ICEBERG_DELETE_FILE_PATH_FIELD_ID
from purgeproof.matcher import iceberg_truncate_lower, iceberg_truncate_upper

# Planted synthetic erased subjects ("needles in the multi-GB haystack")
NEEDLE_DICT_EMAIL = "erased.dict.needle001@example.invalid"
NEEDLE_PLAIN_EMAIL = "erased.plain.needle002@example.invalid"
NEEDLE_ORPHAN_EMAIL = "erased.orphan.needle003@example.invalid"
NEEDLE_BLOOM_EMAIL = "erased.bloom.needle004@example.invalid"
NEEDLE_DELTA_EMAIL = "erased.delta.needle005@example.invalid"
NEEDLE_MANIFEST_EMAIL = "erased.manifest.needle006@example.invalid"
NEEDLE_IBAN = "DE00TEST99990000000001"

ALL_PLANTED_SUBJECTS: tuple[str, ...] = (
    NEEDLE_DICT_EMAIL,
    NEEDLE_PLAIN_EMAIL,
    NEEDLE_ORPHAN_EMAIL,
    NEEDLE_BLOOM_EMAIL,
    NEEDLE_DELTA_EMAIL,
    NEEDLE_MANIFEST_EMAIL,
)


@dataclass(frozen=True)
class ScalePreset:
    name: str
    iceberg_files: int
    rows_per_file: int
    distinct_customers_per_file: int
    bloom_files: int
    bloom_rows_per_file: int
    delta_files: int
    delta_rows_per_file: int
    inventory_rows: int
    telemetry_bytes_per_col: int = 44


PRESETS: dict[str, ScalePreset] = {
    "ci": ScalePreset(
        name="ci",
        iceberg_files=6,
        rows_per_file=5_000,
        distinct_customers_per_file=200,
        bloom_files=4,
        bloom_rows_per_file=2_000,
        delta_files=4,
        delta_rows_per_file=4_000,
        inventory_rows=2_000,
        telemetry_bytes_per_col=24,
    ),
    "quick": ScalePreset(
        name="quick",
        iceberg_files=12,
        rows_per_file=40_000,
        distinct_customers_per_file=1_500,
        bloom_files=6,
        bloom_rows_per_file=25_000,
        delta_files=6,
        delta_rows_per_file=25_000,
        inventory_rows=50_000,
    ),
    "standard": ScalePreset(
        name="standard",
        iceberg_files=64,
        rows_per_file=100_000,
        distinct_customers_per_file=2_000,
        bloom_files=16,
        bloom_rows_per_file=60_000,
        delta_files=12,
        delta_rows_per_file=60_000,
        inventory_rows=100_000,
    ),
    "large": ScalePreset(
        name="large",
        iceberg_files=240,
        rows_per_file=100_000,
        distinct_customers_per_file=2_000,
        bloom_files=40,
        bloom_rows_per_file=80_000,
        delta_files=24,
        delta_rows_per_file=80_000,
        inventory_rows=500_000,
    ),
}


@dataclass(frozen=True)
class BuiltDataset:
    preset: ScalePreset
    root: Path
    iceberg_dir: Path
    iceberg_total_bytes: int
    iceberg_total_rows: int
    bloom_dir: Path
    bloom_total_bytes: int
    bloom_total_rows: int
    delta_dir: Path
    delta_total_bytes: int
    delta_total_rows: int
    inventory_dir: Path
    inventory_total_bytes: int
    subjects_file: Path


_MANIFEST_LIST_SCHEMA: dict[str, Any] = {
    "type": "record",
    "name": "manifest_file",
    "fields": [
        {"name": "manifest_path", "type": "string"},
        {"name": "content", "type": "int"},
        {"name": "added_files_count", "type": "int"},
        {
            "name": "partitions",
            "type": ["null", {"type": "array", "items": "string"}],
            "default": None,
        },
    ],
}

_MANIFEST_SCHEMA: dict[str, Any] = {
    "type": "record",
    "name": "manifest_entry",
    "fields": [
        {"name": "status", "type": "int"},
        {
            "name": "data_file",
            "type": {
                "type": "record",
                "name": "data_file_rec",
                "fields": [
                    {"name": "content", "type": "int"},
                    {"name": "file_path", "type": "string"},
                    {"name": "file_format", "type": "string"},
                    {"name": "record_count", "type": "long"},
                    {
                        "name": "equality_ids",
                        "type": ["null", {"type": "array", "items": "int"}],
                        "default": None,
                    },
                    {
                        "name": "lower_bounds",
                        "type": [
                            "null",
                            {
                                "type": "array",
                                "items": {
                                    "type": "record",
                                    "name": "kv_lo",
                                    "fields": [
                                        {"name": "key", "type": "int"},
                                        {"name": "value", "type": "bytes"},
                                    ],
                                },
                            },
                        ],
                        "default": None,
                    },
                    {
                        "name": "upper_bounds",
                        "type": [
                            "null",
                            {
                                "type": "array",
                                "items": {
                                    "type": "record",
                                    "name": "kv_hi",
                                    "fields": [
                                        {"name": "key", "type": "int"},
                                        {"name": "value", "type": "bytes"},
                                    ],
                                },
                            },
                        ],
                        "default": None,
                    },
                ],
            },
        },
    ],
}


def _fast_fixed_string_array(rng: random.Random, n_rows: int, raw_width: int) -> Any:
    """Build a high-entropy fixed-width ASCII string Arrow array in C without Python row loops."""
    import pyarrow as pa

    # Base64 expands 3 bytes -> 4 ASCII chars; keep width multiple of 3 for exact fixed stride.
    unit_raw = max(3, (raw_width // 3) * 3)
    b64_width = (unit_raw // 3) * 4
    data_bytes = base64.b64encode(rng.randbytes(n_rows * unit_raw))
    offsets = struct.pack(f"<{n_rows + 1}i", *(i * b64_width for i in range(n_rows + 1)))
    return pa.Array.from_buffers(
        pa.string(),
        n_rows,
        [None, pa.py_buffer(offsets), pa.py_buffer(data_bytes)],
    )


def _fast_int64_array(rng: random.Random, n_rows: int) -> Any:
    import pyarrow as pa

    buf = pa.py_buffer(rng.randbytes(n_rows * 8))
    return pa.Array.from_buffers(pa.int64(), n_rows, [None, buf])


def _fast_float64_array(rng: random.Random, n_rows: int) -> Any:
    import pyarrow as pa

    raw = rng.randbytes(n_rows * 4)
    return pa.Array.from_buffers(pa.int32(), n_rows, [None, pa.py_buffer(raw)]).cast(pa.float64())


def _build_repeated_pii_columns(
    file_idx: int,
    n_rows: int,
    distinct: int,
    *,
    planted_email: str | None = None,
    planted_iban: str | None = None,
) -> dict[str, Any]:
    """Build realistic repeating-customer PII columns for dictionary-encoded fact tables."""
    import pyarrow as pa

    count = max(1, min(distinct, n_rows))
    base_uuids = [f"00000000-{file_idx:04x}-4000-8000-{i:012x}" for i in range(count)]
    base_emails = [f"cust.f{file_idx:04d}.u{i:05d}@example.invalid" for i in range(count)]
    base_ibans = [f"DE00TEST{file_idx:04d}{i:010d}" for i in range(count)]

    reps = (n_rows + count - 1) // count
    uuids = (base_uuids * reps)[:n_rows]
    emails = (base_emails * reps)[:n_rows]
    ibans = (base_ibans * reps)[:n_rows]

    if planted_email is not None:
        emails[n_rows // 2] = planted_email
        emails[n_rows - 1] = planted_email
    if planted_iban is not None:
        ibans[n_rows // 2] = planted_iban

    day = (file_idx % 28) + 1
    dates = [f"2026-11-{day:02d}"] * n_rows
    return {
        "customer_uuid": pa.array(uuids, type=pa.string()),
        "email": pa.array(emails, type=pa.string()),
        "iban": pa.array(ibans, type=pa.string()),
        "event_date": pa.array(dates, type=pa.string()),
    }


def _build_unique_pii_columns(
    file_idx: int,
    n_rows: int,
    *,
    planted_email: str | None = None,
) -> dict[str, Any]:
    """Build 1:1 unique high-cardinality PII columns for PLAIN + Bloom Filter tables."""
    import pyarrow as pa

    emails = [f"uniq.f{file_idx:04d}.r{i:07d}@example.invalid" for i in range(n_rows)]
    if planted_email is not None:
        emails[n_rows // 2] = planted_email
    day = (file_idx % 28) + 1
    return {
        "customer_uuid": pa.array([f"u-{file_idx:04d}-{i:07d}" for i in range(n_rows)]),
        "email": pa.array(emails, type=pa.string()),
        "iban": pa.array([f"DE00UNIQ{file_idx:04d}{i:010d}" for i in range(n_rows)]),
        "event_date": pa.array([f"2026-11-{day:02d}"] * n_rows),
    }


def _build_wide_analytics_columns(
    seed: int,
    n_rows: int,
    telemetry_bytes: int,
) -> dict[str, Any]:
    """Build 28 realistic non-PII columns so PII represents ~3% of wide table storage."""
    import pyarrow as pa

    rng = random.Random(seed)
    cols: dict[str, Any] = {}

    for idx in range(10):
        cols[f"metric_i64_{idx:02d}"] = _fast_int64_array(rng, n_rows)
    for idx in range(4):
        cols[f"metric_f64_{idx:02d}"] = _fast_float64_array(rng, n_rows)

    code_pools = (
        ["DE", "AT", "CH", "NL", "FR"],
        ["EUR", "CHF", "GBP", "USD"],
        ["WEB", "IOS", "ANDROID", "API"],
        ["RETAIL", "FINTECH", "MOBILITY", "INSURANCE"],
        ["SETTLED", "PENDING", "AUTHORIZED"],
        ["SEPA", "CARD", "INSTANT", "WIRE"],
    )
    for idx, pool in enumerate(code_pools):
        reps = (n_rows + len(pool) - 1) // len(pool)
        cols[f"dim_code_{idx:02d}"] = pa.array((pool * reps)[:n_rows], type=pa.string())

    for idx in range(8):
        cols[f"telemetry_payload_{idx:02d}"] = _fast_fixed_string_array(
            rng, n_rows, telemetry_bytes
        )
    return cols


def _write_wide_parquet(
    out_path: Path,
    pii_cols: dict[str, Any],
    seed: int,
    n_rows: int,
    telemetry_bytes: int,
    *,
    use_dictionary: bool | list[str] = True,
    bloom_ndv: int | None = None,
) -> int:
    import pyarrow as pa
    import pyarrow.parquet as pq

    columns = {**pii_cols, **_build_wide_analytics_columns(seed, n_rows, telemetry_bytes)}
    table = pa.table(columns)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    kwargs: dict[str, Any] = {"use_dictionary": use_dictionary, "compression": "snappy"}
    if bloom_ndv is not None:
        kwargs["bloom_filter_options"] = {"email": {"ndv": bloom_ndv, "fpp": 0.01}}
    pq.write_table(table, out_path, **kwargs)
    return out_path.stat().st_size


def _write_avro(path: Path, schema: dict[str, Any], records: list[dict[str, Any]]) -> None:
    import fastavro

    parsed = fastavro.parse_schema(schema)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as fh:
        fastavro.writer(fh, parsed, records)


def _write_iceberg_metadata(
    iceberg_dir: Path,
    active_files: list[tuple[str, int]],
) -> None:
    meta_dir = iceberg_dir / "metadata"
    meta_dir.mkdir(parents=True, exist_ok=True)

    # Active data manifest (metrics=none on PII, except 1 historical leaked entry for Needle 3)
    lower = iceberg_truncate_lower(NEEDLE_MANIFEST_EMAIL, 16).encode("utf-8")
    upper_val = iceberg_truncate_upper(NEEDLE_MANIFEST_EMAIL, 16)
    assert upper_val is not None
    upper = upper_val.encode("utf-8")

    data_entries: list[dict[str, Any]] = []
    for idx, (rel_path, rows) in enumerate(active_files):
        include_leaked_bound = idx == 0
        data_entries.append(
            {
                "status": 1,
                "data_file": {
                    "content": 0,
                    "file_path": rel_path,
                    "file_format": "PARQUET",
                    "record_count": rows,
                    "equality_ids": None,
                    "lower_bounds": [{"key": 2, "value": lower}] if include_leaked_bound else None,
                    "upper_bounds": [{"key": 2, "value": upper}] if include_leaked_bound else None,
                },
            }
        )
    _write_avro(meta_dir / "m-data-0001.avro", _MANIFEST_SCHEMA, data_entries)

    # Delete manifest with ClickHouse #118113 inverted bounds + Iceberg v3 Puffin DV
    delete_entries = [
        {
            "status": 1,
            "data_file": {
                "content": 1,
                "file_path": "data/pos-del-0001.parquet",
                "file_format": "PARQUET",
                "record_count": 2,
                "equality_ids": None,
                "lower_bounds": [
                    {"key": ICEBERG_DELETE_FILE_PATH_FIELD_ID, "value": b"data/part-0999.parquet"}
                ],
                "upper_bounds": [
                    {"key": ICEBERG_DELETE_FILE_PATH_FIELD_ID, "value": b"data/part-0001.parquet"}
                ],
            },
        },
        {
            "status": 1,
            "data_file": {
                "content": 1,
                "file_path": "data/00001-dv.puffin",
                "file_format": "PUFFIN",
                "record_count": 1,
                "equality_ids": None,
                "lower_bounds": None,
                "upper_bounds": None,
            },
        },
    ]
    _write_avro(meta_dir / "m-del-0001.avro", _MANIFEST_SCHEMA, delete_entries)
    _write_avro(
        meta_dir / "snap-100.avro",
        _MANIFEST_LIST_SCHEMA,
        [
            {
                "manifest_path": "metadata/m-data-0001.avro",
                "content": 0,
                "added_files_count": len(active_files),
                "partitions": None,
            },
            {
                "manifest_path": "metadata/m-del-0001.avro",
                "content": 1,
                "added_files_count": 2,
                "partitions": None,
            },
        ],
    )

    schema_doc = {
        "schema-id": 0,
        "type": "struct",
        "fields": [
            {"id": 1, "name": "customer_uuid", "required": True, "type": "string"},
            {"id": 2, "name": "email", "required": False, "type": "string"},
            {"id": 3, "name": "iban", "required": False, "type": "string"},
            {"id": 4, "name": "event_date", "required": False, "type": "string"},
        ],
    }
    metadata_doc = {
        "format-version": 3,
        "current-schema-id": 0,
        "schemas": [schema_doc],
        "properties": {
            "write.metadata.delete-after-commit.enabled": "true",
            "write.metadata.metrics.default": "none",
        },
        "snapshots": [{"snapshot-id": 100, "manifest-list": "metadata/snap-100.avro"}],
        "refs": {"main": {"snapshot-id": 100}},
    }
    (meta_dir / "v100.metadata.json").write_text(json.dumps(metadata_doc), encoding="utf-8")


def _build_iceberg_table(root: Path, preset: ScalePreset, workers: int) -> tuple[int, int]:
    data_dir = root / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    dict_hit_idx = preset.iceberg_files // 2
    plain_hit_idx = preset.iceberg_files - 1

    def _make_one(idx: int) -> tuple[str, int, int]:
        rel = f"data/part-{idx:04d}.parquet"
        is_dict_hit = idx == dict_hit_idx
        is_plain_hit = idx == plain_hit_idx
        pii = _build_repeated_pii_columns(
            idx,
            preset.rows_per_file,
            preset.distinct_customers_per_file,
            planted_email=(
                NEEDLE_DICT_EMAIL if is_dict_hit else NEEDLE_PLAIN_EMAIL if is_plain_hit else None
            ),
            planted_iban=NEEDLE_IBAN if is_dict_hit else None,
        )
        use_dict: bool | list[str] = (
            False if is_plain_hit else ["customer_uuid", "email", "iban", "event_date"]
        )
        size = _write_wide_parquet(
            root / rel,
            pii,
            seed=10_000 + idx,
            n_rows=preset.rows_per_file,
            telemetry_bytes=preset.telemetry_bytes_per_col,
            use_dictionary=use_dict,
        )
        return rel, preset.rows_per_file, size

    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(_make_one, range(preset.iceberg_files)))

    active_files = [(rel, rows) for rel, rows, _ in results]
    total_bytes = sum(sz for _, _, sz in results)
    total_rows = sum(rows for _, rows, _ in results)

    # Plant 1 unreferenced orphan Parquet file containing NEEDLE_ORPHAN_EMAIL
    orphan_pii = _build_repeated_pii_columns(
        9999,
        min(10_000, preset.rows_per_file),
        200,
        planted_email=NEEDLE_ORPHAN_EMAIL,
    )
    orphan_rows = min(10_000, preset.rows_per_file)
    total_bytes += _write_wide_parquet(
        data_dir / "part-orphan-9999.parquet",
        orphan_pii,
        seed=99_999,
        n_rows=orphan_rows,
        telemetry_bytes=preset.telemetry_bytes_per_col,
        use_dictionary=["customer_uuid", "email", "iban", "event_date"],
    )
    total_rows += orphan_rows

    _write_iceberg_metadata(root, active_files)
    return total_bytes, total_rows


def _build_bloom_dataset(root: Path, preset: ScalePreset, workers: int) -> tuple[int, int]:
    root.mkdir(parents=True, exist_ok=True)
    hit_idx = preset.bloom_files - 1

    def _make_one(idx: int) -> int:
        pii = _build_unique_pii_columns(
            5_000 + idx,
            preset.bloom_rows_per_file,
            planted_email=NEEDLE_BLOOM_EMAIL if idx == hit_idx else None,
        )
        return _write_wide_parquet(
            root / f"bloom-{idx:04d}.parquet",
            pii,
            seed=50_000 + idx,
            n_rows=preset.bloom_rows_per_file,
            telemetry_bytes=preset.telemetry_bytes_per_col,
            use_dictionary=False,
            bloom_ndv=preset.bloom_rows_per_file,
        )

    with ThreadPoolExecutor(max_workers=workers) as pool:
        sizes = list(pool.map(_make_one, range(preset.bloom_files)))
    return sum(sizes), preset.bloom_files * preset.bloom_rows_per_file


def _build_delta_table(root: Path, preset: ScalePreset, workers: int) -> tuple[int, int]:
    import pyarrow as pa
    import pyarrow.parquet as pq

    dlog = root / "_delta_log"
    sidecars = dlog / "_sidecars"
    sidecars.mkdir(parents=True, exist_ok=True)
    hit_idx = preset.delta_files // 2

    def _make_one(idx: int) -> tuple[str, int]:
        rel = f"part-delta-{idx:04d}.parquet"
        pii = _build_repeated_pii_columns(
            8_000 + idx,
            preset.delta_rows_per_file,
            preset.distinct_customers_per_file,
            planted_email=NEEDLE_DELTA_EMAIL if idx == hit_idx else None,
        )
        size = _write_wide_parquet(
            root / rel,
            pii,
            seed=80_000 + idx,
            n_rows=preset.delta_rows_per_file,
            telemetry_bytes=preset.telemetry_bytes_per_col,
            use_dictionary=["customer_uuid", "email", "iban", "event_date"],
        )
        return rel, size

    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(_make_one, range(preset.delta_files)))

    total_bytes = sum(sz for _, sz in results)
    total_rows = preset.delta_files * preset.delta_rows_per_file

    # Un-vacuumed orphan Parquet file
    orphan_rows = min(5_000, preset.delta_rows_per_file)
    total_bytes += _write_wide_parquet(
        root / "part-delta-orphan.parquet",
        _build_repeated_pii_columns(8999, orphan_rows, 100, planted_email=NEEDLE_ORPHAN_EMAIL),
        seed=89_999,
        n_rows=orphan_rows,
        telemetry_bytes=preset.telemetry_bytes_per_col,
        use_dictionary=["customer_uuid", "email", "iban", "event_date"],
    )
    total_rows += orphan_rows

    # V2 sidecar Parquet referencing active files + leaking PII stats
    add_struct_type = pa.struct(
        [
            pa.field("path", pa.string()),
            pa.field("stats", pa.string()),
            pa.field("deletionVector", pa.string()),
        ]
    )
    sidecar_rows = [
        {
            "path": rel,
            "stats": (json.dumps({"minValues": {"email": NEEDLE_DELTA_EMAIL}}) if i == 0 else None),
            "deletionVector": None,
        }
        for i, (rel, _) in enumerate(results)
    ]
    pq.write_table(
        pa.table({"add": pa.array(sidecar_rows, type=add_struct_type)}),
        sidecars / "00000000-sidecar-0001.parquet",
    )

    # JSON commit with Liquid Clustering #8082 + DELETE commitInfo predicate + active DV
    commit_lines = [
        json.dumps({"metaData": {"id": "bench-delta", "configuration": {}}}),
        json.dumps({"domainMetadata": {"domain": "delta.clustering", "configuration": "{}"}}),
        json.dumps(
            {
                "add": {
                    "path": results[0][0],
                    "deletionVector": {"storageType": "u"},
                }
            }
        ),
        json.dumps(
            {
                "commitInfo": {
                    "operation": "DELETE",
                    "operationParameters": {"predicate": f"email = '{NEEDLE_DELTA_EMAIL}'"},
                }
            }
        ),
        json.dumps(
            {
                "commitInfo": {
                    "operation": "REORG TABLE",
                    "operationMetrics": {"numAddedFiles": "0", "numRemovedFiles": "0"},
                }
            }
        ),
    ]
    (dlog / "00000000000000000000.json").write_text("\n".join(commit_lines), encoding="utf-8")
    return total_bytes, total_rows


def _build_s3_inventory_parquet(root: Path, preset: ScalePreset) -> int:
    import pyarrow as pa
    import pyarrow.parquet as pq

    root.mkdir(parents=True, exist_ok=True)
    n = preset.inventory_rows
    buckets = ["eu-lake-prod"] * n
    keys = [f"silver/customers/data/part-{i:06d}.parquet" for i in range(n)]
    version_ids = [f"vid-{i:08d}" for i in range(n)]
    is_latest = [True] * n
    is_delete_marker = [False] * n
    sizes = [40_000_000] * n
    last_mod = ["2026-12-01T00:00:00Z"] * n

    # Plant 5 hidden noncurrent erased Parquet versions across the inventory
    for rank, pos in enumerate((10, n // 4, n // 2, (3 * n) // 4, n - 5)):
        keys[pos] = f"silver/customers/data/part-erased-shadow-{rank:02d}.parquet"
        version_ids[pos] = f"vid-shadow-noncurrent-{rank:02d}"
        is_latest[pos] = False
        is_delete_marker[pos] = False

    table = pa.table(
        {
            "bucket": pa.array(buckets),
            "key": pa.array(keys),
            "version_id": pa.array(version_ids),
            "is_latest": pa.array(is_latest),
            "is_delete_marker": pa.array(is_delete_marker),
            "size": pa.array(sizes),
            "last_modified_date": pa.array(last_mod),
        }
    )
    out = root / "inventory-0001.parquet"
    pq.write_table(table, out, compression="snappy")
    return out.stat().st_size


def build_benchmark_datasets(root: Path, preset_name: str, *, workers: int = 8) -> BuiltDataset:
    """Materialize all 4 synthetic benchmark workloads under `root`."""
    if preset_name not in PRESETS:
        raise ValueError(f"unknown preset '{preset_name}'; choose from {sorted(PRESETS)}")
    preset = PRESETS[preset_name]
    root.mkdir(parents=True, exist_ok=True)

    iceberg_dir = root / "iceberg_wide"
    bloom_dir = root / "bloom_plain"
    delta_dir = root / "delta_wide"
    inventory_dir = root / "s3_inventory"

    ice_bytes, ice_rows = _build_iceberg_table(iceberg_dir, preset, workers)
    bloom_bytes, bloom_rows = _build_bloom_dataset(bloom_dir, preset, workers)
    delta_bytes, delta_rows = _build_delta_table(delta_dir, preset, workers)
    inv_bytes = _build_s3_inventory_parquet(inventory_dir, preset)

    subjects_file = root / "erased_subjects.txt"
    subjects_file.write_text("\n".join(ALL_PLANTED_SUBJECTS) + "\n", encoding="utf-8")

    return BuiltDataset(
        preset=preset,
        root=root,
        iceberg_dir=iceberg_dir,
        iceberg_total_bytes=ice_bytes,
        iceberg_total_rows=ice_rows,
        bloom_dir=bloom_dir,
        bloom_total_bytes=bloom_bytes,
        bloom_total_rows=bloom_rows,
        delta_dir=delta_dir,
        delta_total_bytes=delta_bytes,
        delta_total_rows=delta_rows,
        inventory_dir=inventory_dir,
        inventory_total_bytes=inv_bytes,
        subjects_file=subjects_file,
    )
