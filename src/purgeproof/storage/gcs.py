"""Read-only Google Cloud Storage (GCS) adapter.

IMPORTANT: GCS enforces a default 7-day Soft Delete policy and explicitly forbids
early permanent deletion of soft-deleted objects. Audit soft-deleted generations,
report exact UTC expiry timestamps, and flag bucket soft_delete_policy config.
STRICTLY READ-ONLY: NEVER calls upload, delete, or bucket.patch.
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
class GcsReadOnlyConfig:
    bucket: str
    prefix: str = ""

    def validate(self) -> None:
        if not self.bucket.strip():
            raise InvalidPathError("GCS bucket name cannot be empty")


def _iso_or_none(value: Any) -> str | None:
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, str):
        return value
    return None


class GcsReadOnlyStorage:
    """Strictly read-only Google Cloud Storage adapter implementing ReadOnlyStorage."""

    def __init__(self, config: GcsReadOnlyConfig, *, client: Any | None = None) -> None:
        config.validate()
        self._config = config
        self._base_prefix = config.prefix.strip("/")
        self._client = client

    def _get_client(self) -> Any:
        if self._client is not None:
            return self._client
        try:
            from google.cloud import storage as gcs_storage
        except ImportError as exc:
            raise StorageError(
                "GCS auditing requires the `gcs` extra (`google-cloud-storage`): "
                "install via `uv sync --extra gcs`."
            ) from exc
        self._client = gcs_storage.Client()
        return self._client

    def _bucket(self) -> Any:
        return self._get_client().bucket(self._config.bucket)

    def _full_name(self, rel_path: str) -> str:
        cleaned = rel_path.lstrip("/")
        if ".." in cleaned.split("/"):
            raise InvalidPathError(f"path traversal denied: {rel_path}")
        if not self._base_prefix:
            return cleaned
        if not cleaned:
            return self._base_prefix
        return f"{self._base_prefix}/{cleaned}"

    def _strip_base(self, name: str) -> str:
        if not self._base_prefix:
            return name
        prefix_slash = f"{self._base_prefix}/"
        if name.startswith(prefix_slash):
            return name[len(prefix_slash) :]
        return name

    def head_object(self, path: str) -> ObjectMeta:
        blob = self._bucket().get_blob(self._full_name(path))
        if blob is None:
            raise ObjectNotFoundError(path)
        return ObjectMeta(
            path=path.lstrip("/"),
            size=int(getattr(blob, "size", 0) or 0),
            last_modified_utc=_iso_or_none(getattr(blob, "updated", None)),
        )

    def get_bytes(self, path: str) -> bytes:
        blob = self._bucket().blob(self._full_name(path))
        try:
            return bytes(blob.download_as_bytes())
        except Exception as exc:
            if "NotFound" in type(exc).__name__ or "404" in str(exc):
                raise ObjectNotFoundError(path) from exc
            raise StorageError(f"GCS download_as_bytes failed for {path}: {exc}") from exc

    def get_range(self, path: str, start: int, end: int) -> bytes:
        if start < 0 or end < start:
            raise InvalidRangeError(f"invalid range {start}..{end}")
        if start == end:
            return b""
        blob = self._bucket().blob(self._full_name(path))
        try:
            return bytes(blob.download_as_bytes(start=start, end=end - 1))
        except Exception as exc:
            if "NotFound" in type(exc).__name__ or "404" in str(exc):
                raise ObjectNotFoundError(path) from exc
            raise StorageError(f"GCS range download failed for {path}: {exc}") from exc

    def list_prefix(self, prefix: str) -> list[ObjectMeta]:
        full_prefix = self._full_name(prefix)
        results: list[ObjectMeta] = []
        for blob in self._get_client().list_blobs(self._config.bucket, prefix=full_prefix):
            name = str(getattr(blob, "name", ""))
            if not name or name.endswith("/"):
                continue
            results.append(
                ObjectMeta(
                    path=self._strip_base(name),
                    size=int(getattr(blob, "size", 0) or 0),
                    last_modified_utc=_iso_or_none(getattr(blob, "updated", None)),
                )
            )
        results.sort(key=lambda m: m.path)
        return results

    def list_versions_for_prefix(self, prefix: str) -> list[ObjectVersionInfo]:
        full_prefix = self._full_name(prefix)
        results: list[ObjectVersionInfo] = []
        for blob in self._get_client().list_blobs(
            self._config.bucket,
            prefix=full_prefix,
            soft_deleted=True,
        ):
            results.append(
                ObjectVersionInfo(
                    path=self._strip_base(str(getattr(blob, "name", ""))),
                    version_id=str(getattr(blob, "generation", "")),
                    is_latest=False,
                    is_delete_marker=True,
                    size=int(getattr(blob, "size", 0) or 0),
                    last_modified_utc=_iso_or_none(getattr(blob, "soft_delete_time", None)),
                    expires_at_utc=_iso_or_none(getattr(blob, "hard_delete_time", None)),
                )
            )
        return results

    def inspect_bucket_retention(self) -> dict[str, Any]:
        bucket = self._get_client().get_bucket(self._config.bucket)
        policy = getattr(bucket, "soft_delete_policy", None)
        retention_seconds = 0
        if isinstance(policy, dict):
            retention_seconds = int(policy.get("retention_duration_seconds") or 0)
        elif policy is not None:
            retention_seconds = int(getattr(policy, "retention_duration_seconds", 0) or 0)
        return {
            "kind": "GCS_SOFT_DELETE",
            "bucket": self._config.bucket,
            "soft_delete_enabled": retention_seconds > 0,
            "retention_days": retention_seconds // 86400,
            "retention_seconds": retention_seconds,
            "early_permanent_deletion_supported": False,
        }
