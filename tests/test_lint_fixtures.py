"""End-to-end synthetic fixture tests for Iceberg & Delta posture linting and CLI."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from purgeproof.cli import main as cli_main
from purgeproof.core import lint_table
from purgeproof.core.remediation import evaluate_retention_posture
from purgeproof.findings import FindingCode, Verdict
from purgeproof.receipt import ReceiptPayload, ReceiptVerdict
from purgeproof.receipt.canonical import sha256_hex, to_canonical_json_bytes
from purgeproof.storage.local import LocalStorage


class TestLintFixtures(unittest.TestCase):
    def test_iceberg_posture_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            meta = root / "metadata"
            meta.mkdir()
            (meta / "v1.metadata.json").write_text(
                json.dumps(
                    {
                        "format-version": 2,
                        "properties": {},
                        "refs": {"main": {"snapshot-id": 1}, "audit_tag": {"snapshot-id": 1}},
                    }
                ),
                encoding="utf-8",
            )
            report = lint_table(LocalStorage(root), f"file://{root}")
            codes = {f.code for f in report.findings}
            self.assertEqual(report.verdict, Verdict.RESIDUAL_DETECTED)
            self.assertIn(FindingCode.ICEBERG_METADATA_DELETE_AFTER_COMMIT_DISABLED, codes)
            self.assertIn(FindingCode.ICEBERG_DEFAULT_TRUNCATE_METRICS_ON_TABLE, codes)
            self.assertIn(FindingCode.ICEBERG_PINNED_REF_BLOCKS_EXPIRY, codes)

            # CLI returns exit code 2 when residuals/posture risks exist
            self.assertEqual(cli_main(["lint", str(root), "--output", "json"]), 2)

    def test_delta_liquid_clustering_8082_and_predicate_leak(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dlog = root / "_delta_log"
            dlog.mkdir()
            lines = [
                json.dumps({"metaData": {"id": "t1", "configuration": {}}}),
                json.dumps(
                    {"domainMetadata": {"domain": "delta.clustering", "configuration": "{}"}}
                ),
                json.dumps(
                    {"add": {"path": "part-000.parquet", "deletionVector": {"storageType": "u"}}}
                ),
                json.dumps(
                    {
                        "commitInfo": {
                            "operation": "DELETE",
                            "operationParameters": {"predicate": "email = 'test@example.invalid'"},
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
            (dlog / "00000000000000000000.json").write_text("\n".join(lines), encoding="utf-8")

            report = lint_table(LocalStorage(root), f"file://{root}")
            codes = {f.code for f in report.findings}
            self.assertIn(FindingCode.DELTA_ACTIVE_DELETION_VECTORS, codes)
            self.assertIn(FindingCode.LIQUID_CLUSTERING_REORG_NOOP_RISK, codes)
            self.assertIn(FindingCode.DELTA_COMMIT_INFO_PREDICATE_LEAK, codes)
            self.assertIn(FindingCode.DELTA_LOG_RETENTION_RETAINS_STATS, codes)

    def test_cloud_retention_rules_and_canonical_receipt_digest(self) -> None:
        s3_findings = evaluate_retention_posture(
            {
                "kind": "S3_VERSIONING",
                "versioning_enabled": True,
                "has_noncurrent_expiration_rule": False,
            }
        )
        self.assertEqual(s3_findings[0].code, FindingCode.S3_VERSIONING_WITHOUT_EXPIRATION)

        gcs_findings = evaluate_retention_posture(
            {"kind": "GCS_SOFT_DELETE", "soft_delete_enabled": True, "retention_days": 7}
        )
        self.assertEqual(gcs_findings[0].code, FindingCode.GCS_SOFT_DELETE_WINDOW_ACTIVE)
        self.assertIn("forbids early permanent deletion", gcs_findings[0].detail)

        payload = ReceiptPayload(
            schema_version="1.0.0",
            tool_version="0.1.0",
            table_uri="s3://eu-lake-prod/silver/customers",
            table_format="iceberg",
            snapshot_or_version_id="snap-42",
            evaluated_at_utc="2026-12-04T18:00:00Z",
            subject_set_sha256="a" * 64,
            subject_count=5,
            layers_checked=("iceberg_manifest_bounds",),
            opaque_boundaries_noted=(),
            finding_count=0,
            verdict=ReceiptVerdict.CLEAN_ZERO_RESIDUAL,
            report_sha256="b" * 64,
        )
        canon_a = to_canonical_json_bytes(payload.to_dict())
        canon_b = to_canonical_json_bytes(ReceiptPayload.from_dict(payload.to_dict()).to_dict())
        self.assertEqual(sha256_hex(canon_a), sha256_hex(canon_b))


if __name__ == "__main__":
    unittest.main()
