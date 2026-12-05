"""Strictly read-only storage abstraction for PurgeProof.

By construction, ReadOnlyStorage exposes ZERO write, put, delete, or mutating
lifecycle methods so PurgeProof can never modify customer lakehouse tables.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlparse


class StorageError(Exception):
    """Base exception for read-only storage errors."""


class ObjectNotFoundError(StorageError):
    """Raised when a requested object does not exist."""


class InvalidPathError(StorageError):
    """Raised when a path escapes the root or is malformed."""


class InvalidRangeError(StorageError):
    """Raised when a byte range is out of bounds."""


@dataclass(frozen=True)
class ObjectMeta:
    path: str
    size: int
    last_modified_utc: str | None = None


@dataclass(frozen=True)
class ObjectVersionInfo:
    path: str
    version_id: str
    is_latest: bool
    is_delete_marker: bool
    size: int
    last_modified_utc: str | None = None
    expires_at_utc: str | None = None


class ReadOnlyStorage(Protocol):
    """Strictly read-only object storage protocol."""

    def head_object(self, path: str) -> ObjectMeta: ...

    def get_bytes(self, path: str) -> bytes: ...

    def get_range(self, path: str, start: int, end: int) -> bytes: ...

    def list_prefix(self, prefix: str) -> list[ObjectMeta]: ...

    def list_versions_for_prefix(self, prefix: str) -> list[ObjectVersionInfo]: ...

    def inspect_bucket_retention(self) -> dict[str, Any]: ...


def open_readonly_storage(
    uri_or_path: str,
    *,
    region: str = "eu-central-1",
    endpoint_url: str | None = None,
    table_s3: bool = False,
) -> tuple[ReadOnlyStorage, str]:
    """Open a strictly read-only storage adapter from a local path or cloud table URI."""
    from purgeproof.storage.azure import AzureReadOnlyConfig, AzureReadOnlyStorage
    from purgeproof.storage.gcs import GcsReadOnlyConfig, GcsReadOnlyStorage
    from purgeproof.storage.local import LocalStorage
    from purgeproof.storage.s3 import S3ReadOnlyConfig, S3ReadOnlyStorage

    raw = uri_or_path.strip()
    if not raw:
        raise InvalidPathError("table path or URI cannot be empty")

    parsed = urlparse(raw)
    scheme = parsed.scheme.lower()

    if scheme in ("", "file"):
        local_path = Path(parsed.path if scheme == "file" else raw).resolve()
        return LocalStorage(local_path), f"file://{local_path}"

    if scheme in ("s3", "s3a"):
        cfg = S3ReadOnlyConfig(
            bucket=parsed.netloc,
            prefix=parsed.path.strip("/"),
            region=region,
            endpoint_url=endpoint_url,
            is_s3_tables=table_s3,
        )
        return S3ReadOnlyStorage(cfg), raw

    if scheme == "gs":
        gcs_cfg = GcsReadOnlyConfig(bucket=parsed.netloc, prefix=parsed.path.strip("/"))
        return GcsReadOnlyStorage(gcs_cfg), raw

    if scheme in ("abfss", "abfs"):
        container = parsed.username or ""
        host = parsed.hostname or ""
        is_onelake = "onelake.dfs.fabric.microsoft.com" in host.lower()
        account = host.split(".", maxsplit=1)[0] if host else ""
        az_cfg = AzureReadOnlyConfig(
            account=account,
            container=container,
            prefix=parsed.path.strip("/"),
            is_hns_enabled=True,
            is_onelake=is_onelake,
        )
        return AzureReadOnlyStorage(az_cfg), raw

    raise InvalidPathError(f"unsupported storage scheme: '{scheme}'")
