"""Strictly read-only storage abstraction for PurgeProof.

By construction, ReadOnlyStorage exposes ZERO write, put, delete, or mutating
lifecycle methods so PurgeProof can never modify customer lakehouse tables.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol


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
