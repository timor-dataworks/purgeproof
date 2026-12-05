"""End-to-end offline AWS S3 integration tests using moto + real boto3 S3 calls."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any

from purgeproof.cli import main as cli_main
from purgeproof.core import verify_table
from purgeproof.findings import FindingCode, LeakLayer, Severity, Verdict
from purgeproof.matcher import SubjectLookup, subject_sha256_hex
from purgeproof.storage.s3 import S3ReadOnlyConfig, S3ReadOnlyStorage

HAS_MOTO_S3 = all(
    importlib.util.find_spec(mod) is not None for mod in ("boto3", "moto", "pyarrow", "fastavro")
)

_FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"
if str(_FIXTURES_DIR) not in sys.path:
    sys.path.insert(0, str(_FIXTURES_DIR))

import generate_fixtures as fx  # noqa: E402


def _set_dummy_aws_env() -> dict[str, str | None]:
    keys = (
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SECURITY_TOKEN",
        "AWS_SESSION_TOKEN",
        "AWS_DEFAULT_REGION",
    )
    previous = {k: os.environ.get(k) for k in keys}
    os.environ["AWS_ACCESS_KEY_ID"] = "testing"
    os.environ["AWS_SECRET_ACCESS_KEY"] = "testing"
    os.environ["AWS_SECURITY_TOKEN"] = "testing"
    os.environ["AWS_SESSION_TOKEN"] = "testing"
    os.environ["AWS_DEFAULT_REGION"] = "eu-central-1"
    return previous


def _restore_env(previous: dict[str, str | None]) -> None:
    for key, val in previous.items():
        if val is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = val


def _create_versioned_bucket(s3_client: Any, bucket: str, *, region: str = "eu-central-1") -> None:
    s3_client.create_bucket(
        Bucket=bucket,
        CreateBucketConfiguration={"LocationConstraint": region},
    )
    s3_client.put_bucket_versioning(
        Bucket=bucket,
        VersioningConfiguration={"Status": "Enabled"},
    )


def _upload_directory(s3_client: Any, local_dir: Path, bucket: str, prefix: str) -> int:
    total_bytes = 0
    clean_prefix = prefix.strip("/")
    for file_path in sorted(local_dir.rglob("*")):
        if not file_path.is_file():
            continue
        rel = file_path.relative_to(local_dir).as_posix()
        key = f"{clean_prefix}/{rel}" if clean_prefix else rel
        data = file_path.read_bytes()
        s3_client.put_object(Bucket=bucket, Key=key, Body=data)
        total_bytes += len(data)
    return total_bytes


def _write_wide_clean_parquet(path: Path) -> int:
    import pyarrow as pa
    import pyarrow.parquet as pq

    n_rows = 4000
    table = pa.table(
        {
            "email": [f"clean_{i % 20:02d}@example.invalid" for i in range(n_rows)],
            "payload_blob": [f"blob_{i:06d}_" + ("X" * 150) for i in range(n_rows)],
        }
    )
    pq.write_table(table, path, use_dictionary=["email"], compression="NONE")
    return path.stat().st_size


@unittest.skipUnless(HAS_MOTO_S3, "requires boto3, moto[s3], pyarrow, and fastavro")
class TestMotoS3Integration(unittest.TestCase):
    def setUp(self) -> None:
        self._prev_env = _set_dummy_aws_env()

    def tearDown(self) -> None:
        _restore_env(self._prev_env)

    def test_cli_verify_iceberg_on_moto_s3_with_range_pruning_and_zero_pii(self) -> None:
        import boto3
        from moto import mock_aws

        bucket = "eu-lake-prod"
        prefix = "silver/customers"

        with mock_aws(), tempfile.TemporaryDirectory() as tmp:
            s3 = boto3.client("s3", region_name="eu-central-1")
            _create_versioned_bucket(s3, bucket)

            root = Path(tmp)
            table_dir = fx.build_fx_parquet_metrics_none(root / "table")
            _write_wide_clean_parquet(table_dir / "data" / "part-wide-clean.parquet")
            total_uploaded = _upload_directory(s3, table_dir, bucket, prefix)

            subj_file = root / "subjects.txt"
            subj_file.write_text(f"{fx.SYNTHETIC_EMAIL}\n", encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(
                    [
                        "verify",
                        f"s3://{bucket}/{prefix}",
                        "--subjects",
                        str(subj_file),
                        "--pii-columns",
                        "email",
                        "--output",
                        "json",
                    ]
                )

            self.assertEqual(rc, 2)
            raw_json = buf.getvalue()
            self.assertNotIn(fx.SYNTHETIC_EMAIL, raw_json)
            self.assertNotIn(fx.SYNTHETIC_IBAN, raw_json)

            parsed = json.loads(raw_json)
            codes = {f["code"] for f in parsed["findings"]}
            self.assertIn(FindingCode.PARQUET_ACTIVE_RESIDUAL.value, codes)
            self.assertIn(FindingCode.S3_VERSIONING_WITHOUT_EXPIRATION.value, codes)

            summary = parsed["scan_summary"]
            self.assertEqual(summary["files_total"], 2)
            self.assertGreaterEqual(summary["row_groups_pruned_dictionary"], 1)
            self.assertLess(summary["bytes_read"], total_uploaded // 4)

    def test_s3_noncurrent_versions_delete_markers_and_lifecycle_remediation(self) -> None:
        import boto3
        import pyarrow as pa
        import pyarrow.parquet as pq
        from moto import mock_aws

        bucket = "eu-gdpr-versions"
        prefix = "gold/users"

        with mock_aws(), tempfile.TemporaryDirectory() as tmp:
            s3 = boto3.client("s3", region_name="eu-central-1")
            _create_versioned_bucket(s3, bucket)

            root = Path(tmp)
            ice_dir = fx.build_fx_clean_purged_iceberg(root / "iceberg")
            (ice_dir / "data").mkdir(exist_ok=True)
            pq.write_table(
                pa.table({"email": ["alive@example.invalid"]}),
                ice_dir / "data" / "part-clean.parquet",
            )
            _upload_directory(s3, ice_dir, bucket, prefix)

            # Simulate DELETE + VACUUM on a versioned bucket: object removed -> delete marker!
            removed_key = f"{prefix}/data/part-erased-old.parquet"
            s3.put_object(Bucket=bucket, Key=removed_key, Body=b"synthetic-old-parquet-bytes")
            s3.delete_object(Bucket=bucket, Key=removed_key)

            storage = S3ReadOnlyStorage(
                S3ReadOnlyConfig(bucket=bucket, prefix=prefix, region="eu-central-1")
            )
            versions = storage.list_versions_for_prefix("data/part-erased-old.parquet")
            self.assertEqual(len(versions), 2)
            self.assertTrue(any(v.is_delete_marker and v.is_latest for v in versions))
            self.assertTrue(any(not v.is_delete_marker and not v.is_latest for v in versions))

            # Add NoncurrentVersionExpiration lifecycle rule -> clean table now verifies CLEAN!
            s3.put_bucket_lifecycle_configuration(
                Bucket=bucket,
                LifecycleConfiguration={
                    "Rules": [
                        {
                            "ID": "expire-noncurrent-1d",
                            "Status": "Enabled",
                            "Filter": {"Prefix": ""},
                            "NoncurrentVersionExpiration": {"NoncurrentDays": 1},
                        }
                    ]
                },
            )
            posture = storage.inspect_bucket_retention()
            self.assertTrue(posture["has_noncurrent_expiration_rule"])
            self.assertEqual(posture["noncurrent_expiration_days"], 1)

            # Before purging the readable noncurrent VersionId, Phase 2 flags it CRITICAL!
            pre_purge = verify_table(
                storage,
                f"s3://{bucket}/{prefix}",
                SubjectLookup.from_raw_subjects([fx.SYNTHETIC_EMAIL]),
                pii_columns=["email"],
            )
            self.assertEqual(pre_purge.verdict, Verdict.RESIDUAL_DETECTED)
            self.assertEqual(
                [f.code for f in pre_purge.findings],
                [FindingCode.S3_NONCURRENT_PARQUET_VERSION],
            )
            noncurrent_vid = next(
                v.version_id for v in versions if not v.is_delete_marker and not v.is_latest
            )
            self.assertIn(noncurrent_vid, pre_purge.findings[0].remediation_hint)

            # Surgically purge that exact noncurrent VersionId -> table now verifies CLEAN!
            s3.delete_object(Bucket=bucket, Key=removed_key, VersionId=noncurrent_vid)
            post_purge = verify_table(
                storage,
                f"s3://{bucket}/{prefix}",
                SubjectLookup.from_raw_subjects([fx.SYNTHETIC_EMAIL]),
                pii_columns=["email"],
            )
            self.assertEqual(post_purge.verdict, Verdict.CLEAN_ZERO_RESIDUAL)
            self.assertEqual(len(post_purge.findings), 0)

    def test_delta_v2_sidecar_and_orphan_detection_on_moto_s3(self) -> None:
        import boto3
        import pyarrow as pa
        import pyarrow.parquet as pq
        from moto import mock_aws

        bucket = "eu-delta-lake"
        prefix = "bronze/events"

        with mock_aws(), tempfile.TemporaryDirectory() as tmp:
            s3 = boto3.client("s3", region_name="eu-central-1")
            s3.create_bucket(
                Bucket=bucket,
                CreateBucketConfiguration={"LocationConstraint": "eu-central-1"},
            )

            root = Path(tmp)
            delta_dir = fx.build_fx_delta_v2_sidecar(root / "delta")
            # part-0000.parquet is referenced ONLY via the V2 sidecar Parquet (active & clean)
            pq.write_table(
                pa.table({"email": ["clean@example.invalid"]}),
                delta_dir / "part-0000.parquet",
            )
            # part-orphan.parquet is unreferenced on S3 and holds the erased subject
            pq.write_table(
                pa.table({"email": [fx.SYNTHETIC_EMAIL]}),
                delta_dir / "part-orphan.parquet",
            )
            _upload_directory(s3, delta_dir, bucket, prefix)

            storage = S3ReadOnlyStorage(
                S3ReadOnlyConfig(bucket=bucket, prefix=prefix, region="eu-central-1")
            )
            report = verify_table(
                storage,
                f"s3://{bucket}/{prefix}",
                SubjectLookup.from_raw_subjects([fx.SYNTHETIC_EMAIL]),
                pii_columns=["email"],
            )
            self.assertEqual(report.verdict, Verdict.RESIDUAL_DETECTED)
            codes = {f.code for f in report.findings}
            self.assertIn(FindingCode.DELTA_SIDECAR_STATS_LEAK, codes)
            self.assertIn(FindingCode.PARQUET_ACTIVE_RESIDUAL, codes)

            orphan = next(
                f for f in report.findings if f.code is FindingCode.PARQUET_ACTIVE_RESIDUAL
            )
            self.assertEqual(orphan.severity, Severity.CRITICAL)
            self.assertEqual(orphan.layer, LeakLayer.ORPHAN_FILE)
            self.assertEqual(orphan.artifact_path, "part-orphan.parquet")
            self.assertEqual(orphan.subject_sha256, subject_sha256_hex(fx.SYNTHETIC_EMAIL))


if __name__ == "__main__":
    unittest.main()
