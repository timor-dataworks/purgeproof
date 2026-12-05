"""Offline unit tests for strictly read-only S3, Azure ADLS Gen2 / OneLake & GCS adapters."""

from __future__ import annotations

import io
import json
import unittest
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from purgeproof.core import lint_table
from purgeproof.findings import FindingCode, Verdict
from purgeproof.storage import open_readonly_storage
from purgeproof.storage.azure import AzureReadOnlyConfig, AzureReadOnlyStorage
from purgeproof.storage.gcs import GcsReadOnlyConfig, GcsReadOnlyStorage
from purgeproof.storage.local import LocalStorage
from purgeproof.storage.s3 import S3ReadOnlyConfig, S3ReadOnlyStorage


class _MockS3Error(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


class _MockS3Client:
    def __init__(
        self,
        objects: dict[str, bytes],
        *,
        versioning_status: str = "Enabled",
        lifecycle_rules: list[dict[str, Any]] | None = None,
    ) -> None:
        self._objects = objects
        self._versioning_status = versioning_status
        self._lifecycle_rules = lifecycle_rules

    def head_object(self, *, Bucket: str, Key: str) -> dict[str, Any]:
        _ = Bucket
        if Key not in self._objects:
            raise _MockS3Error("404")
        return {"ContentLength": len(self._objects[Key]), "LastModified": datetime.now(UTC)}

    def get_object(self, *, Bucket: str, Key: str, Range: str | None = None) -> dict[str, Any]:
        _ = Bucket
        if Key not in self._objects:
            raise _MockS3Error("NoSuchKey")
        data = self._objects[Key]
        if Range is not None:
            bounds = Range.removeprefix("bytes=").split("-")
            start, end = int(bounds[0]), int(bounds[1])
            data = data[start : end + 1]
        return {"Body": io.BytesIO(data)}

    def list_objects_v2(self, *, Bucket: str, Prefix: str) -> dict[str, Any]:
        _ = Bucket
        contents = [
            {"Key": k, "Size": len(v), "LastModified": datetime.now(UTC)}
            for k, v in self._objects.items()
            if k.startswith(Prefix)
        ]
        return {"Contents": contents, "IsTruncated": False}

    def list_object_versions(self, *, Bucket: str, Prefix: str) -> dict[str, Any]:
        _ = Bucket
        return {
            "Versions": [
                {
                    "Key": f"{Prefix}part-000.parquet",
                    "VersionId": "v-old-123",
                    "IsLatest": False,
                    "Size": 512,
                    "LastModified": datetime.now(UTC),
                }
            ],
            "DeleteMarkers": [
                {
                    "Key": f"{Prefix}part-000.parquet",
                    "VersionId": "dm-456",
                    "IsLatest": True,
                    "LastModified": datetime.now(UTC),
                }
            ],
            "IsTruncated": False,
        }

    def get_bucket_versioning(self, *, Bucket: str) -> dict[str, Any]:
        _ = Bucket
        return {"Status": self._versioning_status}

    def get_bucket_lifecycle_configuration(self, *, Bucket: str) -> dict[str, Any]:
        _ = Bucket
        if self._lifecycle_rules is None:
            raise _MockS3Error("NoSuchLifecycleConfiguration")
        return {"Rules": self._lifecycle_rules}


@dataclass
class _MockAzureBlobItem:
    name: str
    size: int = 128
    last_modified: datetime = datetime(2026, 12, 1, tzinfo=UTC)
    deleted: bool = False
    version_id: str | None = None
    remaining_retention_days: str | None = "6"


class _MockAzureServiceClient:
    def __init__(self, *, soft_delete_enabled: bool, days: int) -> None:
        self._enabled = soft_delete_enabled
        self._days = days

    def get_service_properties(self) -> dict[str, Any]:
        return {
            "delete_retention_policy": {
                "enabled": self._enabled,
                "days": self._days,
            }
        }

    def get_container_client(self, container: str) -> Any:
        _ = container
        return self

    def list_blobs(self, *, name_starts_with: str, include: list[str] | None = None) -> list[Any]:
        _ = include
        return [_MockAzureBlobItem(name=f"{name_starts_with}part-0.parquet", deleted=True)]


@dataclass
class _MockGcsBlob:
    name: str
    generation: str = "1700000001"
    size: int = 256
    updated: datetime = datetime(2026, 12, 1, tzinfo=UTC)
    soft_delete_time: datetime = datetime(2026, 12, 1, tzinfo=UTC)
    hard_delete_time: datetime = datetime(2026, 12, 8, tzinfo=UTC)


class _MockGcsBucket:
    def __init__(self, retention_seconds: int) -> None:
        self.soft_delete_policy = {"retention_duration_seconds": retention_seconds}


class _MockGcsClient:
    def __init__(self, retention_seconds: int = 7 * 86400) -> None:
        self._retention_seconds = retention_seconds

    def get_bucket(self, bucket_name: str) -> _MockGcsBucket:
        _ = bucket_name
        return _MockGcsBucket(self._retention_seconds)

    def list_blobs(
        self,
        bucket_name: str,
        *,
        prefix: str = "",
        soft_deleted: bool = False,
    ) -> list[_MockGcsBlob]:
        _ = (bucket_name, soft_deleted)
        return [_MockGcsBlob(name=f"{prefix}part-0.parquet")]


class TestCloudStorage(unittest.TestCase):
    def test_strictly_readonly_protocol_has_no_mutating_methods(self) -> None:
        forbidden_prefixes = ("put", "delete", "write", "upload", "patch", "remove", "create")
        for cls in (LocalStorage, S3ReadOnlyStorage, AzureReadOnlyStorage, GcsReadOnlyStorage):
            public_methods = [m for m in dir(cls) if not m.startswith("_")]
            for method in public_methods:
                self.assertFalse(
                    method.lower().startswith(forbidden_prefixes),
                    f"{cls.__name__}.{method} violates strictly read-only invariant!",
                )

    def test_s3_versioning_without_expiration_and_eu_sovereign_endpoint(self) -> None:
        clean_meta = json.dumps(
            {
                "format-version": 2,
                "properties": {
                    "write.metadata.delete-after-commit.enabled": "true",
                    "write.metadata.metrics.default": "none",
                },
                "refs": {"main": {"snapshot-id": 1}},
            }
        ).encode("utf-8")
        client = _MockS3Client(
            {"warehouse/customers/metadata/v1.metadata.json": clean_meta},
            versioning_status="Enabled",
            lifecycle_rules=None,
        )
        storage = S3ReadOnlyStorage(
            S3ReadOnlyConfig(
                bucket="eu-prod",
                prefix="warehouse/customers",
                endpoint_url="https://fsn1.your-objectstorage.com",
            ),
            client=client,
        )
        self.assertEqual(storage.get_range("metadata/v1.metadata.json", 0, 1), b"{")

        versions = storage.list_versions_for_prefix("data/")
        self.assertEqual(len(versions), 2)
        self.assertTrue(any(v.is_delete_marker for v in versions))
        self.assertTrue(any(not v.is_latest and not v.is_delete_marker for v in versions))

        report = lint_table(storage, "s3://eu-prod/warehouse/customers")
        self.assertEqual(report.verdict, Verdict.RESIDUAL_DETECTED)
        self.assertEqual(
            [f.code for f in report.findings], [FindingCode.S3_VERSIONING_WITHOUT_EXPIRATION]
        )

        # Now add an active NoncurrentVersionExpiration lifecycle rule -> CLEAN
        clean_client = _MockS3Client(
            {"warehouse/customers/metadata/v1.metadata.json": clean_meta},
            versioning_status="Enabled",
            lifecycle_rules=[
                {"Status": "Enabled", "NoncurrentVersionExpiration": {"NoncurrentDays": 1}}
            ],
        )
        clean_storage = S3ReadOnlyStorage(
            S3ReadOnlyConfig(bucket="eu-prod", prefix="warehouse/customers"),
            client=clean_client,
        )
        clean_report = lint_table(clean_storage, "s3://eu-prod/warehouse/customers")
        self.assertEqual(clean_report.verdict, Verdict.CLEAN_ZERO_RESIDUAL)

    def test_s3_tables_reports_opaque_boundary_honestly(self) -> None:
        clean_meta = json.dumps(
            {
                "format-version": 2,
                "properties": {
                    "write.metadata.delete-after-commit.enabled": "true",
                    "write.metadata.metrics.default": "none",
                },
                "refs": {"main": {"snapshot-id": 1}},
            }
        ).encode("utf-8")
        storage = S3ReadOnlyStorage(
            S3ReadOnlyConfig(bucket="s3-tables-bucket", is_s3_tables=True),
            client=_MockS3Client({"metadata/v1.metadata.json": clean_meta}),
        )
        report = lint_table(storage, "s3://s3-tables-bucket")
        self.assertEqual(report.verdict, Verdict.INCOMPLETE_OPAQUE_STORAGE)
        self.assertEqual(
            [f.code for f in report.findings], [FindingCode.OPAQUE_MANAGED_STORAGE_BOUNDARY]
        )

    def test_azure_hns_and_onelake_soft_delete_posture(self) -> None:
        adls = AzureReadOnlyStorage(
            AzureReadOnlyConfig(account="euprod", container="lake", is_hns_enabled=True),
            service_client=_MockAzureServiceClient(soft_delete_enabled=True, days=7),
        )
        posture = adls.inspect_bucket_retention()
        self.assertEqual(posture["kind"], "AZURE_SOFT_DELETE")
        self.assertTrue(posture["soft_delete_enabled"])
        self.assertTrue(posture["manual_hard_purge_supported"])

        onelake = AzureReadOnlyStorage(
            AzureReadOnlyConfig(
                account="onelake",
                container="workspace",
                is_hns_enabled=True,
                is_onelake=True,
            ),
            service_client=_MockAzureServiceClient(soft_delete_enabled=False, days=0),
        )
        ol_posture = onelake.inspect_bucket_retention()
        self.assertTrue(ol_posture["soft_delete_enabled"])
        self.assertEqual(ol_posture["retention_days"], 7)
        self.assertFalse(ol_posture["manual_hard_purge_supported"])

    def test_gcs_soft_delete_posture_and_expiry_timestamp(self) -> None:
        gcs = GcsReadOnlyStorage(
            GcsReadOnlyConfig(bucket="eu-gcs-lake", prefix="silver/users"),
            client=_MockGcsClient(retention_seconds=7 * 86400),
        )
        posture = gcs.inspect_bucket_retention()
        self.assertEqual(posture["kind"], "GCS_SOFT_DELETE")
        self.assertTrue(posture["soft_delete_enabled"])
        self.assertEqual(posture["retention_days"], 7)
        self.assertFalse(posture["early_permanent_deletion_supported"])

        soft_deleted = gcs.list_versions_for_prefix("data/")
        self.assertEqual(len(soft_deleted), 1)
        self.assertIsNotNone(soft_deleted[0].expires_at_utc)

    def test_open_readonly_storage_uri_parsing(self) -> None:
        s3_store, _ = open_readonly_storage(
            "s3://my-bucket/path/to/table",
            endpoint_url="https://s3.hetzner.invalid",
            table_s3=True,
        )
        self.assertIsInstance(s3_store, S3ReadOnlyStorage)

        gcs_store, _ = open_readonly_storage("gs://my-gcs-bucket/table")
        self.assertIsInstance(gcs_store, GcsReadOnlyStorage)

        az_store, _ = open_readonly_storage(
            "abfss://lake@myacct.dfs.core.windows.net/silver/customers"
        )
        self.assertIsInstance(az_store, AzureReadOnlyStorage)

        ol_store, _ = open_readonly_storage(
            "abfss://ws@onelake.dfs.fabric.microsoft.com/lh.Lakehouse/Tables/customers"
        )
        self.assertIsInstance(ol_store, AzureReadOnlyStorage)


if __name__ == "__main__":
    unittest.main()
