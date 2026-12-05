"""Offline forensic integration tests for Iceberg Avro manifests, Delta Parquet sidecars & DVs."""

from __future__ import annotations

import importlib.util
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any

from purgeproof.cli import main as cli_main
from purgeproof.core import lint_table
from purgeproof.core.remediation import render_remediation_markdown
from purgeproof.findings import FindingCode, LeakLayer, Severity, Verdict
from purgeproof.matcher import (
    decode_iceberg_float_or_double_bound,
    decode_iceberg_int_or_long_bound,
    subject_sha256_hex,
)
from purgeproof.storage.local import LocalStorage

HAS_FASTAVRO = importlib.util.find_spec("fastavro") is not None
HAS_PYARROW = importlib.util.find_spec("pyarrow") is not None

_FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"
if str(_FIXTURES_DIR) not in sys.path:
    sys.path.insert(0, str(_FIXTURES_DIR))

import generate_fixtures as fx  # noqa: E402


class TestBinaryForensics(unittest.TestCase):
    def _assert_zero_raw_pii_in_report(self, report: Any) -> None:
        raw_json = json.dumps(report.to_dict())
        raw_md = render_remediation_markdown(report)
        for forbidden in (fx.SYNTHETIC_EMAIL, fx.SYNTHETIC_EMAIL[:16], fx.SYNTHETIC_IBAN):
            self.assertNotIn(forbidden, raw_json)
            self.assertNotIn(forbidden, raw_md)

    @unittest.skipUnless(HAS_FASTAVRO, "requires optional parquet extra (fastavro)")
    def test_fx_iceberg_truncate16_detects_leak_without_exposing_raw_pii(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = fx.build_fx_iceberg_truncate16(Path(tmp))
            report = lint_table(
                LocalStorage(root),
                f"file://{root}",
                target_subjects=[fx.SYNTHETIC_EMAIL],
            )
            codes = {f.code for f in report.findings}
            self.assertEqual(report.verdict, Verdict.RESIDUAL_DETECTED)
            self.assertIn(FindingCode.ICEBERG_MANIFEST_BOUNDS_LEAK, codes)
            self.assertIn(FindingCode.ICEBERG_DEFAULT_TRUNCATE_METRICS_ON_TABLE, codes)

            bounds_findings = [
                f for f in report.findings if f.code is FindingCode.ICEBERG_MANIFEST_BOUNDS_LEAK
            ]
            self.assertEqual(bounds_findings[0].severity, Severity.HIGH)
            self.assertEqual(
                bounds_findings[0].subject_sha256, subject_sha256_hex(fx.SYNTHETIC_EMAIL)
            )
            self._assert_zero_raw_pii_in_report(report)

    @unittest.skipUnless(HAS_FASTAVRO, "requires optional parquet extra (fastavro)")
    def test_fx_iceberg_inverted_del_clickhouse_118113(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = fx.build_fx_iceberg_inverted_del(Path(tmp))
            report = lint_table(LocalStorage(root), f"file://{root}")
            codes = {f.code for f in report.findings}
            self.assertIn(FindingCode.INVERTED_DELETE_MANIFEST_BOUNDS, codes)
            self.assertIn(FindingCode.LOGICAL_ONLY_NOT_PURGED, codes)
            inv = next(
                f for f in report.findings if f.code is FindingCode.INVERTED_DELETE_MANIFEST_BOUNDS
            )
            self.assertEqual(inv.severity, Severity.CRITICAL)
            self.assertEqual(inv.layer, LeakLayer.DELETE_MANIFEST_INTEGRITY)

    @unittest.skipUnless(HAS_FASTAVRO, "requires optional parquet extra (fastavro)")
    def test_fx_iceberg_active_dv_puffin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = fx.build_fx_iceberg_active_dv(Path(tmp))
            report = lint_table(LocalStorage(root), f"file://{root}")
            codes = {f.code for f in report.findings}
            self.assertIn(FindingCode.LOGICAL_ONLY_NOT_PURGED, codes)
            dv_findings = [
                f for f in report.findings if f.code is FindingCode.LOGICAL_ONLY_NOT_PURGED
            ]
            self.assertGreaterEqual(len(dv_findings), 2)

    @unittest.skipUnless(HAS_FASTAVRO, "requires optional parquet extra (fastavro)")
    def test_iceberg_fixed_equality_delete_18618_gc_disabled_and_manifest_list_bounds(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            meta = root / "metadata"
            meta.mkdir()

            fx._write_avro(
                meta / "eq-del.avro",
                fx._ICEBERG_MANIFEST_SCHEMA,
                [
                    {
                        "status": 1,
                        "data_file": {
                            "content": 2,
                            "file_path": "data/eq-del-0001.parquet",
                            "file_format": "PARQUET",
                            "record_count": 2,
                            "equality_ids": [1],
                            "lower_bounds": None,
                            "upper_bounds": None,
                        },
                    }
                ],
            )
            fx._write_avro(
                meta / "snap-9.avro",
                fx._ICEBERG_MANIFEST_LIST_SCHEMA,
                [
                    {
                        "manifest_path": "metadata/eq-del.avro",
                        "content": 1,
                        "added_files_count": 1,
                        "partitions": [
                            {
                                "contains_null": False,
                                "lower_bound": fx.SYNTHETIC_EMAIL.encode("utf-8"),
                                "upper_bound": fx.SYNTHETIC_EMAIL.encode("utf-8"),
                            }
                        ],
                    }
                ],
            )
            (meta / "v1.metadata.json").write_text(
                json.dumps(
                    {
                        "format-version": 2,
                        "current-schema-id": 0,
                        "schemas": [fx._base_iceberg_schema()],
                        "default-spec-id": 0,
                        "partition-specs": [
                            {"spec-id": 0, "fields": [{"source-id": 2, "name": "email"}]}
                        ],
                        "properties": {
                            "write.metadata.delete-after-commit.enabled": "true",
                            "write.metadata.metrics.default": "none",
                            "gc.enabled": "false",
                        },
                        "snapshots": [{"snapshot-id": 9, "manifest-list": "metadata/snap-9.avro"}],
                        "refs": {"main": {"snapshot-id": 9}},
                    }
                ),
                encoding="utf-8",
            )

            report = lint_table(LocalStorage(root), f"file://{root}")
            codes = {f.code for f in report.findings}
            self.assertIn(FindingCode.ICEBERG_GC_DISABLED, codes)
            self.assertIn(FindingCode.ICEBERG_FIXED_EQUALITY_DELETE_BUG, codes)
            self.assertIn(FindingCode.LOGICAL_ONLY_NOT_PURGED, codes)
            self.assertTrue(
                any(f.layer is LeakLayer.ICEBERG_MANIFEST_LIST for f in report.findings)
            )
            self._assert_zero_raw_pii_in_report(report)

    def test_fx_delta_log_30d_and_missing_dv_4838(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = fx.build_fx_delta_log_30d(Path(tmp))
            report = lint_table(
                LocalStorage(root),
                f"file://{root}",
                target_subjects=[fx.SYNTHETIC_EMAIL],
            )
            codes = {f.code for f in report.findings}
            self.assertIn(FindingCode.DELTA_LOG_RETENTION_RETAINS_STATS, codes)
            self.assertIn(FindingCode.DELTA_COMMIT_INFO_PREDICATE_LEAK, codes)
            stats_finding = next(
                f
                for f in report.findings
                if f.code is FindingCode.DELTA_LOG_RETENTION_RETAINS_STATS
            )
            self.assertEqual(stats_finding.severity, Severity.HIGH)
            self.assertEqual(stats_finding.subject_sha256, subject_sha256_hex(fx.SYNTHETIC_EMAIL))
            self._assert_zero_raw_pii_in_report(report)

        # delta-io/delta #4838 missing DV file check
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dlog = root / "_delta_log"
            dlog.mkdir()
            (dlog / "00000000000000000000.json").write_text(
                json.dumps(
                    {
                        "add": {
                            "path": "part-000.parquet",
                            "deletionVector": {
                                "storageType": "p",
                                "pathOrInlineDv": "deletion_vector_missing.bin",
                            },
                        }
                    }
                ),
                encoding="utf-8",
            )
            report = lint_table(LocalStorage(root), f"file://{root}")
            codes = {f.code for f in report.findings}
            self.assertIn(FindingCode.DELTA_MISSING_DV_FILE_RISK, codes)

    @unittest.skipUnless(HAS_PYARROW, "requires optional parquet extra (pyarrow)")
    def test_fx_delta_v2_sidecar_and_checkpoint_parquet(self) -> None:
        import pyarrow as pa
        import pyarrow.parquet as pq

        with tempfile.TemporaryDirectory() as tmp:
            root = fx.build_fx_delta_v2_sidecar(Path(tmp))
            # Also add a V1/V2 .checkpoint.parquet with retained PII stats
            ckpt_table = pa.table(
                {
                    "add": pa.array(
                        [
                            {
                                "path": "part-ckpt.parquet",
                                "stats": json.dumps(
                                    {
                                        "minValues": {"email": fx.SYNTHETIC_EMAIL},
                                        "maxValues": {"email": "zoe.test@example.invalid"},
                                    }
                                ),
                                "deletionVector": None,
                            }
                        ],
                        type=pa.struct(
                            [
                                pa.field("path", pa.string()),
                                pa.field("stats", pa.string()),
                                pa.field("deletionVector", pa.string()),
                            ]
                        ),
                    )
                }
            )
            pq.write_table(
                ckpt_table, root / "_delta_log" / "00000000000000000001.checkpoint.parquet"
            )

            report = lint_table(
                LocalStorage(root),
                f"file://{root}",
                target_subjects=[fx.SYNTHETIC_EMAIL],
            )
            codes = {f.code for f in report.findings}
            self.assertIn(FindingCode.DELTA_SIDECAR_STATS_LEAK, codes)
            self.assertIn(FindingCode.DELTA_CHECKPOINT_STATS_RETAINED, codes)
            self.assertTrue(any(f.layer is LeakLayer.DELTA_SIDECAR for f in report.findings))
            self._assert_zero_raw_pii_in_report(report)

    def test_fx_delta_lc_8082(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = fx.build_fx_delta_lc_8082(Path(tmp))
            report = lint_table(LocalStorage(root), f"file://{root}")
            codes = {f.code for f in report.findings}
            self.assertIn(FindingCode.LIQUID_CLUSTERING_REORG_NOOP_RISK, codes)
            self.assertIn(FindingCode.DELTA_ACTIVE_DELETION_VECTORS, codes)

    @unittest.skipUnless(HAS_PYARROW, "requires optional parquet extra (pyarrow)")
    def test_fx_parquet_metrics_none_fixture_builds_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = fx.build_fx_parquet_metrics_none(Path(tmp))
            self.assertTrue((root / "data" / "part-0001.parquet").is_file())
            report = lint_table(LocalStorage(root), f"file://{root}")
            self.assertEqual(report.verdict, Verdict.CLEAN_ZERO_RESIDUAL)

    @unittest.skipUnless(HAS_FASTAVRO, "requires optional parquet extra (fastavro)")
    def test_fx_clean_purged_iceberg_and_delta_return_zero_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ice_root = fx.build_fx_clean_purged_iceberg(Path(tmp) / "iceberg")
            ice_report = lint_table(LocalStorage(ice_root), f"file://{ice_root}")
            self.assertEqual(ice_report.verdict, Verdict.CLEAN_ZERO_RESIDUAL)
            self.assertEqual(len(ice_report.findings), 0)

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["lint", str(ice_root), "--output", "json"])
            self.assertEqual(rc, 0)

            delta_root = fx.build_fx_clean_purged_delta(Path(tmp) / "delta")
            delta_report = lint_table(LocalStorage(delta_root), f"file://{delta_root}")
            self.assertEqual(delta_report.verdict, Verdict.CLEAN_ZERO_RESIDUAL)
            self.assertEqual(len(delta_report.findings), 0)

    def test_iceberg_byte_length_numeric_bound_decoders(self) -> None:
        self.assertEqual(
            decode_iceberg_int_or_long_bound((42).to_bytes(4, "little", signed=True)), 42
        )
        self.assertEqual(
            decode_iceberg_int_or_long_bound((2**40).to_bytes(8, "little", signed=True)),
            2**40,
        )
        self.assertIsNone(decode_iceberg_int_or_long_bound(b"\x01\x02"))
        import struct

        self.assertAlmostEqual(
            decode_iceberg_float_or_double_bound(struct.pack("<f", 3.5)) or 0.0, 3.5
        )
        self.assertAlmostEqual(
            decode_iceberg_float_or_double_bound(struct.pack("<d", 9.25)) or 0.0, 9.25
        )


if __name__ == "__main__":
    unittest.main()
