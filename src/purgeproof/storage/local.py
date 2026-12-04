"""Strictly read-only local filesystem adapter for offline tests and fixtures."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from purgeproof.storage import (
    InvalidPathError,
    InvalidRangeError,
    ObjectMeta,
    ObjectNotFoundError,
    ObjectVersionInfo,
)


class LocalStorage:
    """Read-only filesystem storage rooted at a single directory."""

    def __init__(self, root: Path | str) -> None:
        self._root = Path(root).resolve()

    @property
    def root(self) -> Path:
        return self._root

    def _resolve(self, rel_path: str) -> Path:
        cleaned = rel_path.lstrip("/")
        if ".." in Path(cleaned).parts:
            raise InvalidPathError(f"path traversal denied: {rel_path}")
        candidate = (self._root / cleaned).resolve()
        try:
            candidate.relative_to(self._root)
        except ValueError as exc:
            raise InvalidPathError(f"path escapes root: {rel_path}") from exc
        return candidate

    def head_object(self, path: str) -> ObjectMeta:
        full = self._resolve(path)
        if not full.is_file():
            raise ObjectNotFoundError(path)
        stat = full.stat()
        mtime = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat()
        return ObjectMeta(path=path.lstrip("/"), size=stat.st_size, last_modified_utc=mtime)

    def get_bytes(self, path: str) -> bytes:
        full = self._resolve(path)
        if not full.is_file():
            raise ObjectNotFoundError(path)
        return full.read_bytes()

    def get_range(self, path: str, start: int, end: int) -> bytes:
        full = self._resolve(path)
        if not full.is_file():
            raise ObjectNotFoundError(path)
        size = full.stat().st_size
        if start < 0 or end < start or end > size:
            raise InvalidRangeError(f"invalid range {start}..{end} for size {size}")
        with full.open("rb") as fh:
            fh.seek(start)
            return fh.read(end - start)

    def list_prefix(self, prefix: str) -> list[ObjectMeta]:
        normalized = prefix.lstrip("/")
        results: list[ObjectMeta] = []
        if not self._root.exists():
            return results
        for file_path in self._root.rglob("*"):
            if not file_path.is_file():
                continue
            rel = file_path.relative_to(self._root).as_posix()
            if rel.startswith(normalized):
                stat = file_path.stat()
                mtime = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat()
                results.append(ObjectMeta(path=rel, size=stat.st_size, last_modified_utc=mtime))
        results.sort(key=lambda item: item.path)
        return results

    def list_versions_for_prefix(self, prefix: str) -> list[ObjectVersionInfo]:
        _ = prefix
        return []

    def inspect_bucket_retention(self) -> dict[str, Any]:
        return {"kind": "LOCAL_FILESYSTEM"}
