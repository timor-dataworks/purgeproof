"""Deterministic, 100% synthetic, offline Iceberg & Delta Lake leak fixture builders.

STRICT PRIVACY RULE: Uses ONLY synthetic RFC 2606 domains (`@example.invalid`),
synthetic test IBANs (`DE00TEST...`), and synthetic UUIDs. Zero real PII.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

SYNTHETIC_EMAIL = "anna.mueller.test001@example.invalid"
SYNTHETIC_IBAN = "DE00TEST00000000000001"
SYNTHETIC_UUID = "00000000-0000-4000-8000-000000000001"

_ICEBERG_MANIFEST_LIST_SCHEMA: dict[str, Any] = {
    "type": "record",
    "name": "manifest_file",
    "fields": [
        {"name": "manifest_path", "type": "string"},
        {"name": "content", "type": "int"},
        {"name": "added_files_count", "type": "int"},
        {
            "name": "partitions",
            "type": [
                "null",
                {
                    "type": "array",
                    "items": {
                        "type": "record",
                        "name": "field_summary",
                        "fields": [
                            {"name": "contains_null", "type": "boolean"},
                            {"name": "lower_bound", "type": ["null", "bytes"]},
                            {"name": "upper_bound", "type": ["null", "bytes"]},
                        ],
                    },
                },
            ],
            "default": None,
        },
    ],
}

_ICEBERG_MANIFEST_SCHEMA: dict[str, Any] = {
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
                                    "name": "k_v_lower",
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
                                    "name": "k_v_upper",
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


def _write_avro(path: Path, schema: dict[str, Any], records: list[dict[str, Any]]) -> None:
    import fastavro

    parsed = fastavro.parse_schema(schema)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as fh:
        fastavro.writer(fh, parsed, records)


def _base_iceberg_schema() -> dict[str, Any]:
    return {
        "schema-id": 0,
        "type": "struct",
        "fields": [
            {"id": 1, "name": "customer_uuid", "required": True, "type": "fixed[16]"},
            {"id": 2, "name": "email", "required": False, "type": "string"},
            {"id": 3, "name": "iban", "required": False, "type": "string"},
            {"id": 4, "name": "event_date", "required": False, "type": "date"},
        ],
    }


def build_fx_iceberg_truncate16(root: Path) -> Path:
    """Iceberg v2: erased email appears in Avro lower_bounds & incremented upper_bounds."""
    from purgeproof.matcher import iceberg_truncate_lower, iceberg_truncate_upper

    meta = root / "metadata"
    meta.mkdir(parents=True, exist_ok=True)

    lower = iceberg_truncate_lower(SYNTHETIC_EMAIL, 16).encode("utf-8")
    upper_val = iceberg_truncate_upper(SYNTHETIC_EMAIL, 16)
    assert upper_val is not None
    upper = upper_val.encode("utf-8")

    _write_avro(
        meta / "m-0001.avro",
        _ICEBERG_MANIFEST_SCHEMA,
        [
            {
                "status": 1,
                "data_file": {
                    "content": 0,
                    "file_path": "data/part-0001.parquet",
                    "file_format": "PARQUET",
                    "record_count": 100,
                    "equality_ids": None,
                    "lower_bounds": [{"key": 2, "value": lower}],
                    "upper_bounds": [{"key": 2, "value": upper}],
                },
            }
        ],
    )
    _write_avro(
        meta / "snap-1.avro",
        _ICEBERG_MANIFEST_LIST_SCHEMA,
        [
            {
                "manifest_path": "metadata/m-0001.avro",
                "content": 0,
                "added_files_count": 1,
                "partitions": None,
            }
        ],
    )
    (meta / "v1.metadata.json").write_text(
        json.dumps(
            {
                "format-version": 2,
                "current-schema-id": 0,
                "schemas": [_base_iceberg_schema()],
                "properties": {"write.metadata.delete-after-commit.enabled": "true"},
                "snapshots": [{"snapshot-id": 1, "manifest-list": "metadata/snap-1.avro"}],
                "refs": {"main": {"snapshot-id": 1}},
            }
        ),
        encoding="utf-8",
    )
    return root


def build_fx_iceberg_inverted_del(root: Path) -> Path:
    """Iceberg v2: position-delete manifest has inverted file_path bounds (ClickHouse #118113)."""
    from purgeproof.core.iceberg import ICEBERG_DELETE_FILE_PATH_FIELD_ID

    meta = root / "metadata"
    meta.mkdir(parents=True, exist_ok=True)

    _write_avro(
        meta / "del-0001.avro",
        _ICEBERG_MANIFEST_SCHEMA,
        [
            {
                "status": 1,
                "data_file": {
                    "content": 1,
                    "file_path": "data/pos-del-0001.parquet",
                    "file_format": "PARQUET",
                    "record_count": 3,
                    "equality_ids": None,
                    "lower_bounds": [
                        {
                            "key": ICEBERG_DELETE_FILE_PATH_FIELD_ID,
                            "value": b"data/part-999.parquet",
                        }
                    ],
                    "upper_bounds": [
                        {
                            "key": ICEBERG_DELETE_FILE_PATH_FIELD_ID,
                            "value": b"data/part-001.parquet",
                        }
                    ],
                },
            }
        ],
    )
    (meta / "v1.metadata.json").write_text(
        json.dumps(
            {
                "format-version": 2,
                "current-schema-id": 0,
                "schemas": [_base_iceberg_schema()],
                "properties": {
                    "write.metadata.delete-after-commit.enabled": "true",
                    "write.metadata.metrics.default": "none",
                },
                "refs": {"main": {"snapshot-id": 1}},
            }
        ),
        encoding="utf-8",
    )
    return root


def build_fx_iceberg_active_dv(root: Path) -> Path:
    """Iceberg v3: active Puffin Deletion Vector suppresses rows without physical purge."""
    meta = root / "metadata"
    meta.mkdir(parents=True, exist_ok=True)

    _write_avro(
        meta / "dv-manifest.avro",
        _ICEBERG_MANIFEST_SCHEMA,
        [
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
            }
        ],
    )
    (meta / "v1.metadata.json").write_text(
        json.dumps(
            {
                "format-version": 3,
                "current-schema-id": 0,
                "schemas": [_base_iceberg_schema()],
                "properties": {
                    "write.metadata.delete-after-commit.enabled": "true",
                    "write.metadata.metrics.default": "none",
                },
                "statistics": [
                    {
                        "snapshot-id": 1,
                        "statistics-path": "metadata/00001-dv.puffin",
                        "blob-metadata": [{"type": "deletion-vector-v1", "snapshot-id": 1}],
                    }
                ],
                "refs": {"main": {"snapshot-id": 1}},
            }
        ),
        encoding="utf-8",
    )
    return root


def build_fx_delta_log_30d(root: Path) -> Path:
    """Delta 3.x: VACUUMed table still holds synthetic email in _delta_log stats & commitInfo."""
    dlog = root / "_delta_log"
    dlog.mkdir(parents=True, exist_ok=True)
    lines = [
        json.dumps({"metaData": {"id": "fx-delta-30d", "configuration": {}}}),
        json.dumps(
            {
                "add": {
                    "path": "part-0000.parquet",
                    "size": 1024,
                    "stats": json.dumps(
                        {
                            "numRecords": 10,
                            "minValues": {"email": SYNTHETIC_EMAIL},
                            "maxValues": {"email": "zoe.test@example.invalid"},
                        }
                    ),
                }
            }
        ),
        json.dumps(
            {
                "commitInfo": {
                    "operation": "DELETE",
                    "operationParameters": {"predicate": f"email = '{SYNTHETIC_EMAIL}'"},
                }
            }
        ),
    ]
    (dlog / "00000000000000000001.json").write_text("\n".join(lines), encoding="utf-8")
    return root


def build_fx_delta_v2_sidecar(root: Path) -> Path:
    """Delta 4.x: V2 checkpoint stores AddFile minValues/maxValues in _delta_log/_sidecars/."""
    import pyarrow as pa
    import pyarrow.parquet as pq

    dlog = root / "_delta_log"
    sidecars = dlog / "_sidecars"
    sidecars.mkdir(parents=True, exist_ok=True)

    (dlog / "00000000000000000000.json").write_text(
        json.dumps(
            {
                "metaData": {
                    "id": "fx-delta-sidecar",
                    "configuration": {"delta.logRetentionDuration": "interval 1 day"},
                }
            }
        ),
        encoding="utf-8",
    )

    stats_json = json.dumps(
        {
            "numRecords": 5,
            "minValues": {"email": SYNTHETIC_EMAIL, "iban": SYNTHETIC_IBAN},
            "maxValues": {"email": "zoe.test@example.invalid", "iban": "DE99TEST00000000000099"},
        }
    )
    add_struct_type = pa.struct(
        [
            pa.field("path", pa.string()),
            pa.field("stats", pa.string()),
            pa.field("deletionVector", pa.string()),
        ]
    )
    table = pa.table(
        {
            "add": pa.array(
                [{"path": "part-0000.parquet", "stats": stats_json, "deletionVector": None}],
                type=add_struct_type,
            )
        }
    )
    pq.write_table(table, sidecars / "00000000-sidecar-0001.parquet")
    return root


def build_fx_delta_lc_8082(root: Path) -> Path:
    """Delta 4.x: Liquid Clustered table with 0-file REORG commit and active Deletion Vector."""
    dlog = root / "_delta_log"
    dlog.mkdir(parents=True, exist_ok=True)
    lines = [
        json.dumps({"metaData": {"id": "fx-lc-8082", "configuration": {}}}),
        json.dumps({"domainMetadata": {"domain": "delta.clustering", "configuration": "{}"}}),
        json.dumps({"add": {"path": "part-000.parquet", "deletionVector": {"storageType": "u"}}}),
        json.dumps(
            {
                "commitInfo": {
                    "operation": "REORG TABLE",
                    "operationMetrics": {"numAddedFiles": "0", "numRemovedFiles": "0"},
                }
            }
        ),
    ]
    (dlog / "00000000000000000000.json").write_text("\n".join(lines), encoding="utf-8")
    return root


def build_fx_parquet_metrics_none(root: Path) -> Path:
    """Iceberg table with metrics=none + dictionary-encoded Parquet file holding synthetic PII."""
    import pyarrow as pa
    import pyarrow.parquet as pq

    meta = root / "metadata"
    data = root / "data"
    meta.mkdir(parents=True, exist_ok=True)
    data.mkdir(parents=True, exist_ok=True)

    table = pa.table(
        {
            "customer_uuid": pa.array([SYNTHETIC_UUID, "00000000-0000-4000-8000-000000000002"]),
            "email": pa.array([SYNTHETIC_EMAIL, "bob.clean@example.invalid"]),
            "iban": pa.array([SYNTHETIC_IBAN, "DE00TEST00000000000002"]),
        }
    )
    pq.write_table(table, data / "part-0001.parquet", use_dictionary=["email", "iban"])

    (meta / "v1.metadata.json").write_text(
        json.dumps(
            {
                "format-version": 2,
                "current-schema-id": 0,
                "schemas": [_base_iceberg_schema()],
                "properties": {
                    "write.metadata.delete-after-commit.enabled": "true",
                    "write.metadata.metrics.default": "none",
                },
                "refs": {"main": {"snapshot-id": 1}},
            }
        ),
        encoding="utf-8",
    )
    return root


def build_fx_clean_purged_iceberg(root: Path) -> Path:
    """Clean, rewritten, expired Iceberg v2 fixture producing zero findings."""
    meta = root / "metadata"
    meta.mkdir(parents=True, exist_ok=True)

    _write_avro(
        meta / "m-clean.avro",
        _ICEBERG_MANIFEST_SCHEMA,
        [
            {
                "status": 1,
                "data_file": {
                    "content": 0,
                    "file_path": "data/part-clean.parquet",
                    "file_format": "PARQUET",
                    "record_count": 50,
                    "equality_ids": None,
                    "lower_bounds": [{"key": 4, "value": b"\x01\x00\x00\x00"}],
                    "upper_bounds": [{"key": 4, "value": b"\x02\x00\x00\x00"}],
                },
            }
        ],
    )
    (meta / "v2.metadata.json").write_text(
        json.dumps(
            {
                "format-version": 2,
                "current-schema-id": 0,
                "schemas": [_base_iceberg_schema()],
                "properties": {
                    "write.metadata.delete-after-commit.enabled": "true",
                    "write.metadata.metrics.default": "truncate(16)",
                    "write.metadata.metrics.column.email": "none",
                    "write.metadata.metrics.column.iban": "none",
                },
                "refs": {"main": {"snapshot-id": 2}},
            }
        ),
        encoding="utf-8",
    )
    return root


def build_fx_clean_purged_delta(root: Path) -> Path:
    """Clean, rewritten, expired Delta fixture producing zero findings."""
    dlog = root / "_delta_log"
    dlog.mkdir(parents=True, exist_ok=True)
    lines = [
        json.dumps(
            {
                "metaData": {
                    "id": "fx-clean-delta",
                    "configuration": {
                        "delta.logRetentionDuration": "interval 1 day",
                        "delta.dataSkippingStatsColumns": "event_date",
                    },
                }
            }
        ),
        json.dumps(
            {
                "add": {
                    "path": "part-clean.parquet",
                    "stats": json.dumps(
                        {
                            "numRecords": 50,
                            "minValues": {"event_date": "2026-01-01"},
                            "maxValues": {"event_date": "2026-01-02"},
                        }
                    ),
                }
            }
        ),
    ]
    (dlog / "00000000000000000000.json").write_text("\n".join(lines), encoding="utf-8")
    return root


def generate_all(base_dir: Path) -> dict[str, Path]:
    """Generate the full 8-fixture offline synthetic leak matrix under `base_dir`."""
    return {
        "fx_iceberg_truncate16": build_fx_iceberg_truncate16(base_dir / "fx_iceberg_truncate16"),
        "fx_iceberg_inverted_del": build_fx_iceberg_inverted_del(
            base_dir / "fx_iceberg_inverted_del"
        ),
        "fx_iceberg_active_dv": build_fx_iceberg_active_dv(base_dir / "fx_iceberg_active_dv"),
        "fx_delta_log_30d": build_fx_delta_log_30d(base_dir / "fx_delta_log_30d"),
        "fx_delta_v2_sidecar": build_fx_delta_v2_sidecar(base_dir / "fx_delta_v2_sidecar"),
        "fx_delta_lc_8082": build_fx_delta_lc_8082(base_dir / "fx_delta_lc_8082"),
        "fx_parquet_metrics_none": build_fx_parquet_metrics_none(
            base_dir / "fx_parquet_metrics_none"
        ),
        "fx_clean_purged_iceberg": build_fx_clean_purged_iceberg(
            base_dir / "fx_clean_purged_iceberg"
        ),
        "fx_clean_purged_delta": build_fx_clean_purged_delta(base_dir / "fx_clean_purged_delta"),
    }


if __name__ == "__main__":
    out_dir = Path(__file__).resolve().parent / "generated"
    created = generate_all(out_dir)
    for name, path in created.items():
        print(f"generated {name} -> {path}")
