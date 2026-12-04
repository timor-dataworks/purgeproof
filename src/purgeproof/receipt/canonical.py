"""Deterministic canonical JSON serialization and SHA-256 digesting."""

from __future__ import annotations

import hashlib
import json
from typing import Any


def to_canonical_json_bytes(data: dict[str, Any]) -> bytes:
    """Serialize a dict deterministically with recursively sorted keys and no whitespace."""
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def sha256_hex(payload: bytes) -> str:
    """Return lowercase hex SHA-256 digest of bytes."""
    return hashlib.sha256(payload).hexdigest()
