"""Phase 1 tests: 4-tier Parquet byte-range scanner, subject hygiene, and `purgeproof verify`."""

from __future__ import annotations

import importlib.util
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from purgeproof.cli import main as cli_main
from purgeproof.core import verify_table
from purgeproof.core.parquet_scan import (
    CandidateDataFile,
    ParquetScanConfig,
    build_split_block_bloom_filter,
    scan_parquet_candidates,
    should_prune_candidate_file,
    split_block_bloom_might_contain,
)
from purgeproof.core.remediation import render_remediation_markdown
from purgeproof.findings import FindingCode, LeakLayer, Severity, Verdict
from purgeproof.matcher import SubjectLookup, load_subjects_file, subject_sha256_hex
from purgeproof.storage.local import LocalStorage

HAS_PYARROW = importlib.util.find_spec("pyarrow") is not None
HAS_FASTAVRO = importlib.util.find_spec("fastavro") is not None

_FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"
if str(_FIXTURES_DIR) not in sys.path:
    sys.path.insert(0, str(_FIXTURES_DIR))

import generate_fixtures as fx  # noqa: E402


class TestSubjectHygieneAndBloom(unittest.TestCase):
    def test_subject_lookup_repr_never_leaks_raw_pii(self) -> None:
        lookup = SubjectLookup.from_raw_subjects([fx.SYNTHETIC_EMAIL, fx.SYNTHETIC_IBAN])
        self.assertEqual(lookup.count, 2)
        self.assertNotIn(fx.SYNTHETIC_EMAIL, repr(lookup))
        self.assertNotIn(fx.SYNTHETIC_IBAN, str(lookup))

    def test_load_subjects_newline_csv_and_prehashed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            txt = root / "subjects.txt"
            txt.write_text(
                f"# synthetic erased users\n\n{fx.SYNTHETIC_EMAIL}\n{fx.SYNTHETIC_IBAN}\n",
                encoding="utf-8",
            )
            loaded = load_subjects_file(txt)
            self.assertEqual(loaded.count, 2)
            self.assertEqual(
                loaded.match_value(fx.SYNTHETIC_EMAIL), subject_sha256_hex(fx.SYNTHETIC_EMAIL)
            )

            csv_file = root / "subjects.csv"
            csv_file.write_text(
                f"ticket_id,customer_email\nT-1,{fx.SYNTHETIC_EMAIL}\n",
                encoding="utf-8",
            )
            csv_loaded = load_subjects_file(csv_file, column="customer_email")
            self.assertEqual(csv_loaded.count, 1)
            self.assertEqual(
                csv_loaded.match_value(fx.SYNTHETIC_EMAIL),
                subject_sha256_hex(fx.SYNTHETIC_EMAIL),
            )

            digest = subject_sha256_hex(fx.SYNTHETIC_EMAIL)
            hashed_file = root / "hashes.txt"
            hashed_file.write_text(f"{digest}\n", encoding="utf-8")
            prehashed = load_subjects_file(hashed_file, prehashed=True)
            self.assertTrue(prehashed.prehashed)
            self.assertEqual(prehashed.match_value(fx.SYNTHETIC_EMAIL), digest)
            self.assertEqual(prehashed.match_value(digest.upper()), digest)
            self.assertIsNone(prehashed.match_value("other@example.invalid"))

    def test_split_block_bloom_filter_has_zero_false_negatives(self) -> None:
        present = [f"user_{i:04d}@example.invalid".encode() for i in range(64)]
        bitset = build_split_block_bloom_filter(present, num_blocks=16)
        for item in present:
            self.assertTrue(split_block_bloom_might_contain(bitset, item))

        absent = [f"absent_{i:04d}@example.invalid".encode() for i in range(64)]
        false_positives = sum(1 for item in absent if split_block_bloom_might_contain(bitset, item))
        self.assertLess(false_positives, 5)

    def test_tier1_pruning_rules_are_conservative(self) -> None:
        lookup = SubjectLookup.from_raw_subjects([fx.SYNTHETIC_EMAIL])
        excluded = CandidateDataFile(
            path="data/part-z.parquet",
            lower_bounds={"email": "m_user@example.invalid"},
            upper_bounds={"email": "z_user@example.invalid"},
        )
        self.assertTrue(should_prune_candidate_file(excluded, lookup, pii_columns=["email"]))

        missing_bounds = CandidateDataFile(path="data/part-none.parquet")
        self.assertFalse(should_prune_candidate_file(missing_bounds, lookup, pii_columns=["email"]))

        prehashed = SubjectLookup.from_prehashed_digests([subject_sha256_hex(fx.SYNTHETIC_EMAIL)])
        self.assertFalse(should_prune_candidate_file(excluded, prehashed, pii_columns=["email"]))

        old_file = CandidateDataFile(
            path="data/part-old.parquet",
            last_modified_utc="2025-01-01T00:00:00+00:00",
        )
        self.assertTrue(
            should_prune_candidate_file(
                old_file,
                lookup,
                modified_after_utc="2026-01-01T00:00:00+00:00",
            )
        )


@unittest.skipUnless(HAS_PYARROW, "requires optional parquet extra (pyarrow)")
class TestParquetFourTierScanner(unittest.TestCase):
    def test_tier3_dictionary_page_first_skips_wide_file_on_miss_and_catches_hit(self) -> None:
        import pyarrow as pa
        import pyarrow.parquet as pq

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Build a realistic wide Parquet file (~600 KB): small dict `email` + wide `payload`
            n_rows = 4000
            emails = [f"clean_{i % 20:02d}@example.invalid" for i in range(n_rows)]
            wide_blobs = [f"non_pii_blob_{i:06d}_" + ("X" * 150) for i in range(n_rows)]
            table = pa.table({"email": emails, "payload_blob": wide_blobs})
            pq_path = root / "wide_clean.parquet"
            pq.write_table(
                table,
                pq_path,
                use_dictionary=["email"],
                compression="NONE",
            )
            file_size = pq_path.stat().st_size

            storage = LocalStorage(root)
            subjects = SubjectLookup.from_raw_subjects([fx.SYNTHETIC_EMAIL])
            cfg = ParquetScanConfig(footer_fetch_bytes=64 * 1024, dictionary_page_first=True)

            # Dictionary MISS: skips data pages completely and reads only footer + dict page!
            miss_res = scan_parquet_candidates(
                storage,
                [CandidateDataFile(path="wide_clean.parquet", size_bytes=file_size)],
                subjects,
                pii_columns=["email"],
                config=cfg,
            )
            self.assertEqual(len(miss_res.matches), 0)
            self.assertEqual(miss_res.stats.row_groups_pruned_dictionary, 1)
            self.assertEqual(miss_res.stats.row_groups_scanned_data_pages, 0)
            self.assertLess(miss_res.stats.bytes_read, file_size // 5)

            # Dictionary HIT: falls through to Tier 4 on ONLY `email` column, never reading blob!
            hit_emails = [*emails[:-2], fx.SYNTHETIC_EMAIL, fx.SYNTHETIC_EMAIL]
            hit_path = root / "wide_hit.parquet"
            pq.write_table(
                pa.table({"email": hit_emails, "payload_blob": wide_blobs}),
                hit_path,
                use_dictionary=["email"],
                compression="NONE",
            )
            hit_size = hit_path.stat().st_size
            hit_res = scan_parquet_candidates(
                storage,
                [CandidateDataFile(path="wide_hit.parquet", size_bytes=hit_size)],
                subjects,
                pii_columns=["email"],
                config=cfg,
            )
            self.assertEqual(len(hit_res.matches), 1)
            self.assertEqual(hit_res.matches[0].match_count, 2)
            self.assertEqual(
                hit_res.matches[0].subject_sha256, subject_sha256_hex(fx.SYNTHETIC_EMAIL)
            )
            self.assertEqual(hit_res.stats.row_groups_scanned_data_pages, 1)
            self.assertLess(hit_res.stats.bytes_read, hit_size // 4)

    def test_tier4_plain_encoded_fallback_has_zero_false_negatives(self) -> None:
        import pyarrow as pa
        import pyarrow.parquet as pq

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            table = pa.table(
                {"email": ["clean@example.invalid", fx.SYNTHETIC_EMAIL, "other@example.invalid"]}
            )
            pq.write_table(table, root / "plain.parquet", use_dictionary=False)

            res = scan_parquet_candidates(
                LocalStorage(root),
                [CandidateDataFile(path="plain.parquet")],
                SubjectLookup.from_raw_subjects([fx.SYNTHETIC_EMAIL]),
                pii_columns=["email"],
            )
            self.assertEqual(res.stats.row_groups_pruned_dictionary, 0)
            self.assertEqual(res.stats.row_groups_scanned_data_pages, 1)
            self.assertEqual(len(res.matches), 1)
            self.assertEqual(res.matches[0].match_count, 1)

    def test_verify_fx_parquet_metrics_none_and_cli_zero_pii(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            table_dir = fx.build_fx_parquet_metrics_none(root / "table")
            subj_file = root / "erased.txt"
            subj_file.write_text(f"{fx.SYNTHETIC_EMAIL}\n", encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(
                    [
                        "verify",
                        str(table_dir),
                        "--subjects",
                        str(subj_file),
                        "--pii-columns",
                        "email",
                        "--output",
                        "json",
                    ]
                )
            self.assertEqual(rc, 2)
            output_json = buf.getvalue()
            # Strict zero-raw-PII invariant on CLI output
            self.assertNotIn(fx.SYNTHETIC_EMAIL, output_json)
            self.assertNotIn(fx.SYNTHETIC_IBAN, output_json)

            parsed = json.loads(output_json)
            self.assertEqual(parsed["verdict"], Verdict.RESIDUAL_DETECTED.value)
            self.assertEqual(parsed["scan_summary"]["subject_count"], 1)
            self.assertTrue(
                any(
                    f["code"] == FindingCode.PARQUET_ACTIVE_RESIDUAL.value
                    and f["severity"] == Severity.CRITICAL.value
                    and f["subject_sha256"] == subject_sha256_hex(fx.SYNTHETIC_EMAIL)
                    for f in parsed["findings"]
                )
            )

    def test_verify_detects_unvacuumed_orphan_delta_parquet_residual(self) -> None:
        import pyarrow as pa
        import pyarrow.parquet as pq

        with tempfile.TemporaryDirectory() as tmp:
            root = fx.build_fx_clean_purged_delta(Path(tmp))
            # Active file is clean; removed/un-vacuumed orphan file still holds erased email!
            pq.write_table(
                pa.table({"email": ["clean@example.invalid"]}),
                root / "part-clean.parquet",
            )
            pq.write_table(
                pa.table({"email": [fx.SYNTHETIC_EMAIL]}),
                root / "part-orphan-removed.parquet",
            )
            report = verify_table(
                LocalStorage(root),
                f"file://{root}",
                SubjectLookup.from_raw_subjects([fx.SYNTHETIC_EMAIL]),
                pii_columns=["email"],
            )
            self.assertEqual(report.verdict, Verdict.RESIDUAL_DETECTED)
            orphan_findings = [
                f for f in report.findings if f.code is FindingCode.PARQUET_ACTIVE_RESIDUAL
            ]
            self.assertEqual(len(orphan_findings), 1)
            self.assertEqual(orphan_findings[0].layer, LeakLayer.ORPHAN_FILE)
            self.assertEqual(orphan_findings[0].artifact_path, "part-orphan-removed.parquet")
            md = render_remediation_markdown(report)
            self.assertNotIn(fx.SYNTHETIC_EMAIL, md)
            self.assertIn("4-Tier Parquet Scan", md)

    @unittest.skipUnless(HAS_FASTAVRO, "requires optional parquet extra (fastavro)")
    def test_verify_clean_purged_iceberg_exits_zero(self) -> None:
        import pyarrow as pa
        import pyarrow.parquet as pq

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ice_dir = fx.build_fx_clean_purged_iceberg(root / "iceberg")
            (ice_dir / "data").mkdir(exist_ok=True)
            pq.write_table(
                pa.table({"email": ["alive.customer@example.invalid"]}),
                ice_dir / "data" / "part-clean.parquet",
            )
            subj_file = root / "erased.txt"
            subj_file.write_text(f"{fx.SYNTHETIC_EMAIL}\n", encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(
                    [
                        "verify",
                        str(ice_dir),
                        "--subjects",
                        str(subj_file),
                        "--pii-columns",
                        "email",
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertIn("CLEAN_ZERO_RESIDUAL", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
