"""Fast offline smoke test ensuring the real-world benchmark harness stays green in CI."""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

HAS_BENCHMARK_DEPS = all(
    importlib.util.find_spec(mod) is not None
    for mod in ("pyarrow", "fastavro", "cryptography", "boto3", "moto")
)


@unittest.skipUnless(HAS_BENCHMARK_DEPS, "requires parquet, crypto, and moto[s3] extras")
class TestBenchmarkSmoke(unittest.TestCase):
    def test_ci_scale_benchmark_proves_io_reduction_bloom_recall_and_zero_pii(self) -> None:
        from benchmarks.run_benchmark import render_benchmark_markdown, run_benchmark

        report = run_benchmark("ci", workers=4)

        naive, col_only, dict_first = report.iceberg_modes
        self.assertTrue(naive.recall_ok)
        self.assertTrue(col_only.recall_ok)
        self.assertTrue(dict_first.recall_ok)
        self.assertLess(col_only.bytes_read, naive.bytes_read)
        self.assertLess(dict_first.bytes_read, col_only.bytes_read)
        self.assertGreaterEqual(dict_first.row_groups_pruned_dictionary, 3)

        bloom_naive, bloom_tier2 = report.bloom_modes
        self.assertTrue(bloom_naive.recall_ok)
        self.assertTrue(bloom_tier2.recall_ok)
        self.assertGreaterEqual(bloom_tier2.row_groups_pruned_bloom, 3)
        self.assertLess(bloom_tier2.bytes_read, bloom_naive.bytes_read)

        self.assertTrue(report.delta_recall_ok)
        self.assertEqual(report.inventory_noncurrent_found, 5)
        self.assertTrue(report.moto_s3_cycle_ok)
        self.assertTrue(report.receipt_verified)
        self.assertTrue(report.zero_raw_pii_verified)
        self.assertLess(report.isolated_scanner_rss_mib, 1536.0)

        md = render_benchmark_markdown(report)
        self.assertIn("Extrapolated 50 TB", md)


if __name__ == "__main__":
    unittest.main()
