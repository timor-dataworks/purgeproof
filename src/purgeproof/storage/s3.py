"""Read-only AWS S3 & EU Sovereign S3-compatible (Hetzner, STACKIT, OVH, Ceph, MinIO) adapter.

STRICTLY READ-ONLY: NEVER imports or invokes put_object, delete_object,
delete_objects, or put_bucket_lifecycle_configuration.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from purgeproof.storage import (
    InvalidPathError,
    InvalidRangeError,
    ObjectMeta,
    ObjectNotFoundError,
    ObjectVersionInfo,
    StorageError,
)


@dataclass(frozen=True)
class S3ReadOnlyConfig:
    bucket: str
    prefix: str = ""
    region: str = "eu-central-1"
    endpoint_url: str | None = None
    is_s3_tables: bool = False

    def validate(self) -> None:
        if not self.bucket.strip():
            raise InvalidPathError("S3 bucket name cannot be empty")


def _iso_or_none(value: Any) -> str | None:
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, str):
        return value
    return None


def _is_not_found_error(exc: Exception) -> bool:
    resp = getattr(exc, "response", None)
    if isinstance(resp, dict):
        err = resp.get("Error", {})
        code = str(err.get("Code", ""))
        if code in {"404", "NoSuchKey", "NotFound"}:
            return True
    return False


def _is_no_lifecycle_error(exc: Exception) -> bool:
    resp = getattr(exc, "response", None)
    if not isinstance(resp, dict):
        return False
    return str(resp.get("Error", {}).get("Code", "")) == "NoSuchLifecycleConfiguration"


def _extract_noncurrent_days(rule: Any) -> int | None:
    if not isinstance(rule, dict) or rule.get("Status") != "Enabled":
        return None
    nc = rule.get("NoncurrentVersionExpiration")
    if not isinstance(nc, dict):
        return None
    if "NoncurrentDays" not in nc and "NewerNoncurrentVersions" not in nc:
        return None
    days = nc.get("NoncurrentDays")
    return days if isinstance(days, int) else 0


def _inspect_noncurrent_expiration(client: Any, bucket: str) -> tuple[bool, int | None]:
    try:
        lc_resp = client.get_bucket_lifecycle_configuration(Bucket=bucket)
    except Exception as exc:
        if _is_no_lifecycle_error(exc):
            return False, None
        raise StorageError(f"S3 get_bucket_lifecycle_configuration failed: {exc}") from exc

    matched_days = [
        days
        for rule in lc_resp.get("Rules", [])
        if (days := _extract_noncurrent_days(rule)) is not None
    ]
    if not matched_days:
        return False, None
    positive_days = [d for d in matched_days if d > 0]
    return True, (min(positive_days) if positive_days else None)


class S3ReadOnlyStorage:
    """Strictly read-only S3 / EU Sovereign S3 adapter implementing ReadOnlyStorage."""

    def __init__(self, config: S3ReadOnlyConfig, *, client: Any | None = None) -> None:
        config.validate()
        self._config = config
        self._base_prefix = config.prefix.strip("/")
        self._client = client

    def _get_client(self) -> Any:
        if self._client is not None:
            return self._client
        try:
            import boto3
        except ImportError as exc:
            raise StorageError(
                "S3 auditing requires the `s3` extra (`boto3`): "
                "install via `uv sync --extra s3` or `pip install 'purgeproof[s3]'`."
            ) from exc
        self._client = boto3.client(
            "s3",
            region_name=self._config.region,
            endpoint_url=self._config.endpoint_url,
        )
        return self._client

    def _full_key(self, rel_path: str) -> str:
        cleaned = rel_path.lstrip("/")
        if ".." in cleaned.split("/"):
            raise InvalidPathError(f"path traversal denied: {rel_path}")
        if not self._base_prefix:
            return cleaned
        if not cleaned:
            return self._base_prefix
        return f"{self._base_prefix}/{cleaned}"

    def _strip_base(self, key: str) -> str:
        if not self._base_prefix:
            return key
        prefix_slash = f"{self._base_prefix}/"
        if key.startswith(prefix_slash):
            return key[len(prefix_slash) :]
        return key

    def head_object(self, path: str) -> ObjectMeta:
        client = self._get_client()
        key = self._full_key(path)
        try:
            resp = client.head_object(Bucket=self._config.bucket, Key=key)
        except Exception as exc:
            if _is_not_found_error(exc):
                raise ObjectNotFoundError(path) from exc
            raise StorageError(f"S3 head_object failed for {path}: {exc}") from exc
        return ObjectMeta(
            path=path.lstrip("/"),
            size=int(resp.get("ContentLength", 0)),
            last_modified_utc=_iso_or_none(resp.get("LastModified")),
        )

    def get_bytes(self, path: str) -> bytes:
        client = self._get_client()
        key = self._full_key(path)
        try:
            resp = client.get_object(Bucket=self._config.bucket, Key=key)
            body = resp["Body"]
            return bytes(body.read())
        except Exception as exc:
            if _is_not_found_error(exc):
                raise ObjectNotFoundError(path) from exc
            raise StorageError(f"S3 get_object failed for {path}: {exc}") from exc

    def get_range(self, path: str, start: int, end: int) -> bytes:
        if start < 0 or end < start:
            raise InvalidRangeError(f"invalid range {start}..{end}")
        if start == end:
            return b""
        client = self._get_client()
        key = self._full_key(path)
        try:
            resp = client.get_object(
                Bucket=self._config.bucket,
                Key=key,
                Range=f"bytes={start}-{end - 1}",
            )
            return bytes(resp["Body"].read())
        except Exception as exc:
            if _is_not_found_error(exc):
                raise ObjectNotFoundError(path) from exc
            raise StorageError(f"S3 range get_object failed for {path}: {exc}") from exc

    def list_prefix(self, prefix: str) -> list[ObjectMeta]:
        client = self._get_client()
        full_prefix = self._full_key(prefix)
        results: list[ObjectMeta] = []
        token: str | None = None

        while True:
            kwargs: dict[str, Any] = {"Bucket": self._config.bucket, "Prefix": full_prefix}
            if token is not None:
                kwargs["ContinuationToken"] = token
            resp = client.list_objects_v2(**kwargs)
            for item in resp.get("Contents", []):
                key = str(item.get("Key", ""))
                if not key or key.endswith("/"):
                    continue
                results.append(
                    ObjectMeta(
                        path=self._strip_base(key),
                        size=int(item.get("Size", 0)),
                        last_modified_utc=_iso_or_none(item.get("LastModified")),
                    )
                )
            if not resp.get("IsTruncated"):
                break
            token = resp.get("NextContinuationToken")
            if not token:
                break

        results.sort(key=lambda m: m.path)
        return results

    def list_versions_for_prefix(self, prefix: str) -> list[ObjectVersionInfo]:
        if self._config.is_s3_tables:
            return []
        client = self._get_client()
        full_prefix = self._full_key(prefix)
        versions: list[ObjectVersionInfo] = []
        key_marker: str | None = None
        version_marker: str | None = None

        while True:
            kwargs: dict[str, Any] = {"Bucket": self._config.bucket, "Prefix": full_prefix}
            if key_marker:
                kwargs["KeyMarker"] = key_marker
            if version_marker:
                kwargs["VersionIdMarker"] = version_marker
            resp = client.list_object_versions(**kwargs)

            for v in resp.get("Versions", []):
                versions.append(
                    ObjectVersionInfo(
                        path=self._strip_base(str(v.get("Key", ""))),
                        version_id=str(v.get("VersionId", "")),
                        is_latest=bool(v.get("IsLatest", False)),
                        is_delete_marker=False,
                        size=int(v.get("Size", 0)),
                        last_modified_utc=_iso_or_none(v.get("LastModified")),
                    )
                )
            for dm in resp.get("DeleteMarkers", []):
                versions.append(
                    ObjectVersionInfo(
                        path=self._strip_base(str(dm.get("Key", ""))),
                        version_id=str(dm.get("VersionId", "")),
                        is_latest=bool(dm.get("IsLatest", False)),
                        is_delete_marker=True,
                        size=0,
                        last_modified_utc=_iso_or_none(dm.get("LastModified")),
                    )
                )

            if not resp.get("IsTruncated"):
                break
            key_marker = resp.get("NextKeyMarker")
            version_marker = resp.get("NextVersionIdMarker")
            if not key_marker:
                break

        return versions

    def inspect_bucket_retention(self) -> dict[str, Any]:
        if self._config.is_s3_tables:
            return {
                "kind": "OPAQUE_MANAGED_STORAGE",
                "provider": "aws-s3-tables",
                "bucket": self._config.bucket,
                "reason": (
                    "AWS S3 Tables uses service-managed object versioning (default "
                    "nonCurrentDays=10, hard min 1d) and blocks raw ListObjectVersions APIs."
                ),
            }

        client = self._get_client()
        ver_resp = client.get_bucket_versioning(Bucket=self._config.bucket)
        status = str(ver_resp.get("Status", "Disabled"))
        has_noncurrent_rule, min_noncurrent_days = _inspect_noncurrent_expiration(
            client, self._config.bucket
        )

        return {
            "kind": "S3_VERSIONING",
            "bucket": self._config.bucket,
            "endpoint_url": self._config.endpoint_url,
            "versioning_status": status,
            "versioning_enabled": status == "Enabled",
            "has_noncurrent_expiration_rule": has_noncurrent_rule,
            "noncurrent_expiration_days": min_noncurrent_days,
        }
