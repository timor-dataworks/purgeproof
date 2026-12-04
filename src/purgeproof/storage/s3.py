"""Read-only AWS S3 & EU Sovereign S3-compatible (Hetzner, STACKIT, OVH, Ceph, MinIO) config.

Phase 2 implementation target using boto3 (strictly read-only):
- Hybrid S3 Inventory Parquet reader + targeted list_object_versions(Prefix=<removed_key>).
- NEVER calls put_object, delete_object, or put_bucket_lifecycle_configuration.
"""

from __future__ import annotations

from dataclasses import dataclass

from purgeproof.storage import InvalidPathError


@dataclass(frozen=True)
class S3ReadOnlyConfig:
    bucket: str
    region: str = "eu-central-1"
    endpoint_url: str | None = None

    def validate(self) -> None:
        if not self.bucket.strip():
            raise InvalidPathError("S3 bucket name cannot be empty")
