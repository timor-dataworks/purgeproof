"""Phase 2 tests: hybrid S3 Inventory + cloud shadow-retention sweeps & surgical planner."""

from __future__ import annotations

import importlib.util
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from purgeproof.cli import main as cli_main
from purgeproof.core.delta import discover_delta_removed_files
from purgeproof.core.iceberg import discover_iceberg_removed_files
from purgeproof.core.remediation import (
    build_surgical_plan,
    render_plan_json,
    render_plan_shell,
    render_plan_sql,
)
from purgeproof.core.shadow_retention import (
    sweep_s3_inventory_parquet,
    sweep_shadow_retention,
)
from purgeproof.findings import (
    AuditReport,
    Finding,
    FindingCode,
    LeakLayer,
    Severity,
    TableFormat,
    Verdict,
)
from purgeproof.storage.azure import AzureReadOnlyConfig, AzureReadOnlyStorage
from purgeproof.storage.gcs import GcsReadOnlyConfig, GcsReadOnlyStorage
from purgeproof.storage.local import LocalStorage

HAS_PYARROW = importlib.util.find_spec("pyarrow") is not None
HAS_FASTAVRO = importlib.util.find_spec("fastavro") is not None

_FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"
if str(_FIXTURES_DIR) not in sys.path:
    sys.path.insert(0, str(_FIXTURES_DIR))

import generate_fixtures as fx  # noqa: E402


@dataclass
class _FakeAzureBlob:
    name: str
    size: int = 2048
    last_modified: datetime = datetime(2026, 12, 1, tzinfo=UTC)
    deleted: bool = True
    version_id: str | None = None
    remaining_retention_days: str | None = "6"


class _FakeAzureService:
    def get_service_properties(self) -> dict[str, Any]:
        return {"delete_retention_policy": {"enabled": True, "days": 7}}

    def get_container_client(self, container: str) -> Any:
        _ = container
        return self

    def list_blobs(self, *, name_starts_with: str, include: list[str] | None = None) -> list[Any]:
        _ = (name_starts_with, include)
        return [_FakeAzureBlob(name="silver/customers/data/part-removed.parquet")]


@dataclass
class _FakeGcsBlob:
    name: str
    generation: str = "1700000099"
    size: int = 4096
    updated: datetime = datetime(2026, 12, 1, tzinfo=UTC)
    soft_delete_time: datetime = datetime(2026, 12, 1, tzinfo=UTC)
    hard_delete_time: datetime = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)


class _FakeGcsBucket:
    def __init__(self) -> None:
        self.soft_delete_policy = {"retention_duration_seconds": 7 * 86400}


class _FakeGcsClient:
    def get_bucket(self, bucket_name: str) -> _FakeGcsBucket:
        _ = bucket_name
        return _FakeGcsBucket()

    def list_blobs(
        self,
        bucket_name: str,
        *,
        prefix: str = "",
        soft_deleted: bool = False,
    ) -> list[_FakeGcsBlob]:
        _ = (bucket_name, prefix, soft_deleted)
        return [_FakeGcsBlob(name="silver/customers/data/part-softdel.parquet")]


class TestPhase2ShadowRetentionAndPlan(unittest.TestCase):
    @unittest.skipUnless(HAS_PYARROW, "requires optional parquet extra (pyarrow)")
    def test_hybrid_s3_inventory_parquet_sweep_with_eu_sovereign_endpoint(self) -> None:
        import pyarrow as pa
        import pyarrow.parquet as pq

        with tempfile.TemporaryDirectory() as tmp:
            inv_dir = Path(tmp)
            table = pa.table(
                {
                    "bucket": ["eu-lake", "eu-lake", "eu-lake", "eu-lake", "eu-lake"],
                    "key": [
                        "silver/customers/data/part-old.parquet",
                        "silver/customers/data/part-old.parquet",
                        "silver/customers/data/part-live.parquet",
                        "silver/customers/metadata/v1.metadata.json",
                        "other/table/data/part-other.parquet",
                    ],
                    "version_id": ["v-noncurrent-1", "v-dm-2", "v-live-3", "v-meta-4", "v-other-5"],
                    "is_latest": [False, True, True, False, False],
                    "is_delete_marker": [False, True, False, False, False],
                    "size": [1024, 0, 2048, 512, 4096],
                    "last_modified_date": ["2026-12-01T00:00:00Z"] * 5,
                }
            )
            pq.write_table(table, inv_dir / "inventory-0001.parquet")

            findings = sweep_s3_inventory_parquet(
                LocalStorage(inv_dir),
                table_prefix="silver/customers",
                endpoint_url="https://fsn1.your-objectstorage.com",
            )
            self.assertEqual(len(findings), 1)
            f = findings[0]
            self.assertEqual(f.code, FindingCode.S3_NONCURRENT_PARQUET_VERSION)
            self.assertEqual(f.severity, Severity.CRITICAL)
            self.assertEqual(f.artifact_path, "data/part-old.parquet?versionId=v-noncurrent-1")
            self.assertIn("--endpoint-url https://fsn1.your-objectstorage.com", f.remediation_hint)
            self.assertIn("--version-id v-noncurrent-1", f.remediation_hint)

    def test_azure_onelake_and_gcs_soft_delete_sweeps_are_cloud_accurate(self) -> None:
        onelake = AzureReadOnlyStorage(
            AzureReadOnlyConfig(
                account="onelake",
                container="workspace",
                prefix="silver/customers",
                is_hns_enabled=True,
                is_onelake=True,
            ),
            service_client=_FakeAzureService(),
        )
        ol_findings = sweep_shadow_retention(
            onelake,
            onelake.inspect_bucket_retention(),
            removed_paths=["data/part-removed.parquet"],
        )
        self.assertEqual(len(ol_findings), 1)
        self.assertEqual(ol_findings[0].code, FindingCode.AZURE_SOFT_DELETED_PARQUET)
        self.assertNotIn("Versioning", ol_findings[0].detail)
        self.assertIn("NOT supported", ol_findings[0].remediation_hint)

        gcs = GcsReadOnlyStorage(
            GcsReadOnlyConfig(bucket="eu-gcs-prod", prefix="silver/customers"),
            client=_FakeGcsClient(),
        )
        gcs_findings = sweep_shadow_retention(
            gcs,
            gcs.inspect_bucket_retention(),
            removed_paths=["data/part-softdel.parquet"],
        )
        self.assertEqual(len(gcs_findings), 1)
        self.assertEqual(gcs_findings[0].code, FindingCode.GCS_SOFT_DELETED_PARQUET)
        self.assertIn("2026-12-08T12:00:00+00:00", gcs_findings[0].detail)
        self.assertIn("forbids early permanent deletion", gcs_findings[0].detail)
        self.assertIn("--clear-soft-delete", gcs_findings[0].remediation_hint)

    @unittest.skipUnless(HAS_FASTAVRO, "requires optional parquet extra (fastavro)")
    def test_removed_file_discovery_for_iceberg_and_delta(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ice_root = Path(tmp) / "iceberg"
            meta = ice_root / "metadata"
            meta.mkdir(parents=True)
            fx._write_avro(
                meta / "m-deleted.avro",
                fx._ICEBERG_MANIFEST_SCHEMA,
                [
                    {
                        "status": 2,
                        "data_file": {
                            "content": 0,
                            "file_path": "s3://eu-lake/silver/data/part-deleted.parquet",
                            "file_format": "PARQUET",
                            "record_count": 10,
                            "equality_ids": None,
                            "lower_bounds": None,
                            "upper_bounds": None,
                        },
                    }
                ],
            )
            self.assertEqual(
                discover_iceberg_removed_files(LocalStorage(ice_root)),
                ["data/part-deleted.parquet"],
            )

            delta_root = Path(tmp) / "delta"
            dlog = delta_root / "_delta_log"
            dlog.mkdir(parents=True)
            (dlog / "00000000000000000001.json").write_text(
                json.dumps({"remove": {"path": "part-removed-001.parquet"}}),
                encoding="utf-8",
            )
            self.assertEqual(
                discover_delta_removed_files(LocalStorage(delta_root)),
                ["part-removed-001.parquet"],
            )

    def test_surgical_remediation_plan_and_cli_formats(self) -> None:
        report = AuditReport(
            tool_version="0.1.0",
            table_uri="s3://eu-lake/silver/customers",
            table_format=TableFormat.ICEBERG,
            evaluated_at_utc="2026-12-05T07:00:00Z",
            retention_posture={"kind": "S3_VERSIONING", "bucket": "eu-lake"},
            verdict=Verdict.RESIDUAL_DETECTED,
            findings=(
                Finding(
                    code=FindingCode.ICEBERG_DEFAULT_TRUNCATE_METRICS_ON_TABLE,
                    severity=Severity.HIGH,
                    layer=LeakLayer.ICEBERG_MANIFEST_BOUNDS,
                    artifact_path="metadata/v1.metadata.json",
                    detail="truncate(16) enabled",
                    remediation_hint="set none",
                ),
                Finding(
                    code=FindingCode.PARQUET_ACTIVE_RESIDUAL,
                    severity=Severity.CRITICAL,
                    layer=LeakLayer.PARQUET_ACTIVE,
                    artifact_path="data/part-0001.parquet",
                    subject_sha256="a" * 64,
                    detail="residual found",
                    remediation_hint="rewrite",
                ),
                Finding(
                    code=FindingCode.S3_NONCURRENT_PARQUET_VERSION,
                    severity=Severity.CRITICAL,
                    layer=LeakLayer.CLOUD_NONCURRENT_VERSION,
                    artifact_path="data/part-0000.parquet?versionId=vid-99",
                    detail="noncurrent version readable",
                    remediation_hint=(
                        "aws s3api delete-object --bucket eu-lake "
                        "--key silver/customers/data/part-0000.parquet --version-id vid-99"
                    ),
                ),
                Finding(
                    code=FindingCode.S3_VERSIONING_WITHOUT_EXPIRATION,
                    severity=Severity.CRITICAL,
                    layer=LeakLayer.CLOUD_NONCURRENT_VERSION,
                    artifact_path="bucket://versioning-config",
                    detail="versioning without expiration",
                    remediation_hint="add lifecycle",
                ),
            ),
        )
        plan = build_surgical_plan(report, table_name="prod.customers")
        sql_out = render_plan_sql(plan)
        sh_out = render_plan_shell(plan)
        json_out = render_plan_json(plan)

        self.assertIn("ALTER TABLE prod.customers SET TBLPROPERTIES", sql_out)
        self.assertIn("CALL system.rewrite_data_files", sql_out)
        self.assertIn("CALL system.rewrite_manifests('prod.customers')", sql_out)
        self.assertIn("CALL system.expire_snapshots", sql_out)
        self.assertIn("aws s3api delete-object --bucket eu-lake", sh_out)
        self.assertIn("--version-id vid-99", sh_out)
        parsed_plan = json.loads(json_out)
        self.assertEqual(parsed_plan["table_name"], "prod.customers")
        self.assertGreaterEqual(parsed_plan["step_count"], 5)

        # Verify CLI `purgeproof plan --format sql|shell|json`
        with tempfile.TemporaryDirectory() as tmp:
            report_path = Path(tmp) / "report.json"
            report_path.write_text(json.dumps(report.to_dict()), encoding="utf-8")
            for fmt, marker in (
                ("sql", "CALL system.rewrite_data_files"),
                ("shell", "#!/usr/bin/env bash"),
                ("json", '"table_name": "prod.customers"'),
                ("markdown", "## Consolidated Execution Steps"),
            ):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = cli_main(
                        [
                            "plan",
                            str(report_path),
                            "--format",
                            fmt,
                            "--table-name",
                            "prod.customers",
                        ]
                    )
                self.assertEqual(rc, 0)
                self.assertIn(marker, buf.getvalue())


if __name__ == "__main__":
    unittest.main()
