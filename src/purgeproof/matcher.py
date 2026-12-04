"""Privacy-safe subject hashing and zero-false-negative Iceberg truncate(N) bounds matching."""

from __future__ import annotations

import hashlib
from collections.abc import Iterable


def subject_sha256_hex(raw_subject: str) -> str:
    """Return deterministic lowercase SHA-256 hex digest for a raw subject identifier."""
    return hashlib.sha256(raw_subject.encode("utf-8")).hexdigest()


def subject_set_digest_hex(raw_subjects: Iterable[str]) -> str:
    """Return order-independent SHA-256 digest of a deduplicated set of subject hashes."""
    hashes = sorted({subject_sha256_hex(s) for s in raw_subjects})
    hasher = hashlib.sha256()
    for digest in hashes:
        hasher.update(digest.encode("ascii"))
        hasher.update(b"\n")
    return hasher.hexdigest()


def iceberg_truncate_lower(value: str, max_chars: int = 16) -> str:
    """Apply Iceberg's truncate(N) lower-bound rule: exact first N Unicode scalar values."""
    return value[:max_chars]


def iceberg_truncate_upper(value: str, max_chars: int = 16) -> str | None:
    """Apply Iceberg's truncate(N) upper-bound rule.

    Takes the first `max_chars` Unicode scalar values and increments the last scalar
    value by +1, skipping the UTF-16 surrogate range (0xD800..=0xDFFF) and rolling
    backward if maxed at U+10FFFF. Returns None on overflow.
    """
    if len(value) <= max_chars:
        return value

    chars = list(value[:max_chars])
    while chars:
        last_cp = ord(chars.pop())
        nxt = last_cp + 1
        if 0xD800 <= nxt <= 0xDFFF:
            nxt = 0xE000
        if nxt <= 0x10FFFF:
            chars.append(chr(nxt))
            return "".join(chars)
    return None


def string_may_exist_in_iceberg_bounds(
    target: str,
    lower_bound: str | None,
    upper_bound: str | None,
) -> bool:
    """Conservatively test whether `target` could fall within an Iceberg string range.

    Missing bounds never prune a file (guarantees zero false negatives).
    """
    target_bytes = target.encode("utf-8")
    if lower_bound is not None and target_bytes < lower_bound.encode("utf-8"):
        return False
    if upper_bound is not None and target_bytes > upper_bound.encode("utf-8"):
        return False
    return True


def bound_leaks_truncated_subject(
    target: str,
    bound: str,
    truncate_len: int = 16,
) -> bool:
    """Return True if a manifest lower/upper bound directly leaks a truncate(N) prefix of target."""
    if not bound:
        return False
    if bound == iceberg_truncate_lower(target, truncate_len):
        return True
    upper = iceberg_truncate_upper(target, truncate_len)
    return upper is not None and bound == upper
