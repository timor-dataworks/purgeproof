"""Read-only Azure ADLS Gen2 (HNS) & Microsoft Fabric OneLake adapter.

IMPORTANT: Blob Versioning is UNSUPPORTED on ADLS Gen2 accounts with Hierarchical
Namespace (HNS) enabled. On HNS & OneLake, inspect Blob/Container Soft Delete only.
STRICTLY READ-ONLY: NEVER calls upload_blob, delete_blob, or set_service_properties.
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
class AzureReadOnlyConfig:
    account: str
    container: str
    prefix: str = ""
    is_hns_enabled: bool = True
    is_onelake: bool = False

    def validate(self) -> None:
        if not self.account.strip() or not self.container.strip():
            raise InvalidPathError("Azure account and container must be non-empty")


def _iso_or_none(value: Any) -> str | None:
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, str):
        return value
    return None


class AzureReadOnlyStorage:
    """Strictly read-only Azure ADLS Gen2 HNS / Fabric OneLake adapter."""

    def __init__(
        self,
        config: AzureReadOnlyConfig,
        *,
        service_client: Any | None = None,
    ) -> None:
        config.validate()
        self._config = config
        self._base_prefix = config.prefix.strip("/")
        self._service_client = service_client

    def _get_service_client(self) -> Any:
        if self._service_client is not None:
            return self._service_client
        try:
            from azure.identity import DefaultAzureCredential
            from azure.storage.blob import BlobServiceClient
        except ImportError as exc:
            raise StorageError(
                "Azure ADLS Gen2 / OneLake auditing requires the `azure` extra "
                "(`azure-storage-blob`): install via `uv sync --extra azure`."
            ) from exc
        host = (
            "onelake.dfs.fabric.microsoft.com"
            if self._config.is_onelake
            else f"{self._config.account}.blob.core.windows.net"
        )
        self._service_client = BlobServiceClient(
            account_url=f"https://{host}",
            credential=DefaultAzureCredential(),
        )
        return self._service_client

    def _container_client(self) -> Any:
        return self._get_service_client().get_container_client(self._config.container)

    def _full_blob_name(self, rel_path: str) -> str:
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
        blob = self._container_client().get_blob_client(self._full_blob_name(path))
        try:
            props = blob.get_blob_properties()
        except Exception as exc:
            if "BlobNotFound" in str(exc) or "404" in str(exc):
                raise ObjectNotFoundError(path) from exc
            raise StorageError(f"Azure get_blob_properties failed for {path}: {exc}") from exc
        return ObjectMeta(
            path=path.lstrip("/"),
            size=int(getattr(props, "size", 0)),
            last_modified_utc=_iso_or_none(getattr(props, "last_modified", None)),
        )

    def get_bytes(self, path: str) -> bytes:
        blob = self._container_client().get_blob_client(self._full_blob_name(path))
        try:
            return bytes(blob.download_blob().readall())
        except Exception as exc:
            if "BlobNotFound" in str(exc) or "404" in str(exc):
                raise ObjectNotFoundError(path) from exc
            raise StorageError(f"Azure download_blob failed for {path}: {exc}") from exc

    def get_range(self, path: str, start: int, end: int) -> bytes:
        if start < 0 or end < start:
            raise InvalidRangeError(f"invalid range {start}..{end}")
        if start == end:
            return b""
        blob = self._container_client().get_blob_client(self._full_blob_name(path))
        try:
            return bytes(blob.download_blob(offset=start, length=end - start).readall())
        except Exception as exc:
            if "BlobNotFound" in str(exc) or "404" in str(exc):
                raise ObjectNotFoundError(path) from exc
            raise StorageError(f"Azure range download_blob failed for {path}: {exc}") from exc

    def list_prefix(self, prefix: str) -> list[ObjectMeta]:
        container = self._container_client()
        full_prefix = self._full_blob_name(prefix)
        results: list[ObjectMeta] = []
        for item in container.list_blobs(name_starts_with=full_prefix):
            name = str(getattr(item, "name", ""))
            if not name or name.endswith("/"):
                continue
            results.append(
                ObjectMeta(
                    path=self._strip_base(name),
                    size=int(getattr(item, "size", 0)),
                    last_modified_utc=_iso_or_none(getattr(item, "last_modified", None)),
                )
            )
        results.sort(key=lambda m: m.path)
        return results

    def list_versions_for_prefix(self, prefix: str) -> list[ObjectVersionInfo]:
        container = self._container_client()
        full_prefix = self._full_blob_name(prefix)
        include = (
            ["deleted"]
            if (self._config.is_hns_enabled or self._config.is_onelake)
            else [
                "deleted",
                "versions",
            ]
        )
        results: list[ObjectVersionInfo] = []
        for item in container.list_blobs(name_starts_with=full_prefix, include=include):
            deleted = bool(getattr(item, "deleted", False))
            version_id = str(getattr(item, "version_id", None) or "")
            if not deleted and not version_id:
                continue
            results.append(
                ObjectVersionInfo(
                    path=self._strip_base(str(getattr(item, "name", ""))),
                    version_id=version_id or "soft-deleted",
                    is_latest=not deleted,
                    is_delete_marker=deleted,
                    size=int(getattr(item, "size", 0)),
                    last_modified_utc=_iso_or_none(getattr(item, "last_modified", None)),
                    expires_at_utc=_iso_or_none(getattr(item, "remaining_retention_days", None)),
                )
            )
        return results

    def inspect_bucket_retention(self) -> dict[str, Any]:
        props = self._get_service_client().get_service_properties()
        policy = (
            props.get("delete_retention_policy")
            if isinstance(props, dict)
            else getattr(props, "delete_retention_policy", None)
        )
        if isinstance(policy, dict):
            enabled = bool(policy.get("enabled", False))
            days = int(policy.get("days") or 0)
        elif policy is not None:
            enabled = bool(getattr(policy, "enabled", False))
            days = int(getattr(policy, "days", 0) or 0)
        else:
            enabled = False
            days = 0

        if self._config.is_onelake and not enabled and days == 0:
            # Fabric OneLake defaults to a 7-day soft-delete policy when policy metadata is opaque.
            enabled = True
            days = 7

        return {
            "kind": "AZURE_SOFT_DELETE",
            "account": self._config.account,
            "container": self._config.container,
            "is_hns_enabled": self._config.is_hns_enabled,
            "is_onelake": self._config.is_onelake,
            "soft_delete_enabled": enabled,
            "retention_days": days,
            "manual_hard_purge_supported": not self._config.is_onelake,
        }
