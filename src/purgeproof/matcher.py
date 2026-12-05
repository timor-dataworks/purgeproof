"""Privacy-safe subject hashing and zero-false-negative Iceberg truncate(N) bounds matching."""

from __future__ import annotations

import csv
import hashlib
import re
import struct
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_COMMON_SUBJECT_HEADERS: frozenset[str] = frozenset(
    {
        "subject",
        "subject_id",
        "subject_sha256",
        "sha256",
        "email",
        "e_mail",
        "iban",
        "customer_id",
        "user_id",
        "id",
        "uuid",
        "phone",
    }
)

DEFAULT_PII_COLUMN_TOKENS: frozenset[str] = frozenset(
    {
        "email",
        "e_mail",
        "mail",
        "iban",
        "phone",
        "phone_number",
        "mobile",
        "ssn",
        "tax_id",
        "national_id",
        "passport",
        "customer_id",
        "user_id",
        "subject_id",
        "full_name",
        "first_name",
        "last_name",
        "surname",
        "address",
        "street",
        "ip_address",
    }
)


def is_pii_column_name(
    column_name: str,
    explicit_pii_columns: Iterable[str] | None = None,
) -> bool:
    """Return True if `column_name` matches explicit PII columns or default PII heuristics."""
    lowered = column_name.strip().lower()
    if not lowered:
        return False
    if explicit_pii_columns is not None:
        explicit = {c.strip().lower() for c in explicit_pii_columns if c.strip()}
        if explicit:
            return lowered in explicit
    if lowered in DEFAULT_PII_COLUMN_TOKENS:
        return True
    return any(
        token in lowered
        for token in ("email", "iban", "phone", "ssn", "passport", "national_id", "tax_id")
    )


def decode_iceberg_int_or_long_bound(raw: bytes) -> int | None:
    """Decode Iceberg int/date (4-byte LE) or long/timestamp (8-byte LE) by actual byte length."""
    if len(raw) == 4:
        return int(struct.unpack("<i", raw)[0])
    if len(raw) == 8:
        return int(struct.unpack("<q", raw)[0])
    return None


def decode_iceberg_float_or_double_bound(raw: bytes) -> float | None:
    """Decode Iceberg float (4-byte LE) or double (8-byte LE) by actual byte length."""
    if len(raw) == 4:
        return float(struct.unpack("<f", raw)[0])
    if len(raw) == 8:
        return float(struct.unpack("<d", raw)[0])
    return None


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
    return not (upper_bound is not None and target_bytes > upper_bound.encode("utf-8"))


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


@dataclass(frozen=True)
class SubjectLookup:
    """Transient in-memory subject lookup set with strict zero-PII repr/logging hygiene.

    NEVER exposes raw subject values via __repr__ or __str__.
    """

    raw_values: frozenset[str]
    raw_bytes: frozenset[bytes]
    sha256_digests: frozenset[str]
    subject_set_sha256: str
    prehashed: bool = False

    def __repr__(self) -> str:
        return (
            f"SubjectLookup(count={len(self.sha256_digests)}, "
            f"prehashed={self.prehashed}, "
            f"subject_set_sha256={self.subject_set_sha256[:16]}...)"
        )

    def __str__(self) -> str:
        return repr(self)

    @property
    def count(self) -> int:
        return len(self.sha256_digests)

    @classmethod
    def from_raw_subjects(cls, raw_subjects: Iterable[str]) -> SubjectLookup:
        cleaned = frozenset(s.strip() for s in raw_subjects if s and s.strip())
        if not cleaned:
            raise ValueError("subject list cannot be empty")
        raw_bytes = frozenset(s.encode("utf-8") for s in cleaned)
        digests = frozenset(subject_sha256_hex(s) for s in cleaned)
        set_digest = _digest_of_sorted_hashes(digests)
        return cls(
            raw_values=cleaned,
            raw_bytes=raw_bytes,
            sha256_digests=digests,
            subject_set_sha256=set_digest,
            prehashed=False,
        )

    @classmethod
    def from_prehashed_digests(cls, digests: Iterable[str]) -> SubjectLookup:
        cleaned: set[str] = set()
        for item in digests:
            val = item.strip().lower()
            if not val:
                continue
            if not _SHA256_HEX_RE.match(val):
                raise ValueError("prehashed subject entries must be 64-char hex SHA-256 digests")
            cleaned.add(val)
        if not cleaned:
            raise ValueError("prehashed subject list cannot be empty")
        frozen_digests = frozenset(cleaned)
        return cls(
            raw_values=frozenset(),
            raw_bytes=frozenset(),
            sha256_digests=frozen_digests,
            subject_set_sha256=_digest_of_sorted_hashes(frozen_digests),
            prehashed=True,
        )

    def match_bytes(self, raw: bytes) -> str | None:
        """Return matching subject SHA-256 hex digest for raw UTF-8 bytes, or None."""
        if not self.prehashed:
            if raw in self.raw_bytes:
                return hashlib.sha256(raw).hexdigest()
            return None
        # In prehashed mode, match either columns storing raw values (hashed on the fly)
        # or columns already storing lowercase/uppercase hex SHA-256 digests.
        digest = hashlib.sha256(raw).hexdigest()
        if digest in self.sha256_digests:
            return digest
        if len(raw) == 64:
            try:
                as_hex = raw.decode("ascii").lower()
            except UnicodeDecodeError:
                return None
            if as_hex in self.sha256_digests:
                return as_hex
        return None

    def match_value(self, value: Any) -> str | None:
        """Return matching subject SHA-256 hex digest for any Parquet scalar, or None."""
        if value is None:
            return None
        if isinstance(value, (bytes, bytearray)):
            return self.match_bytes(bytes(value))
        if isinstance(value, str):
            return self.match_bytes(value.encode("utf-8"))
        return self.match_bytes(str(value).encode("utf-8"))


def _digest_of_sorted_hashes(digests: Iterable[str]) -> str:
    hasher = hashlib.sha256()
    for digest in sorted(set(digests)):
        hasher.update(digest.encode("ascii"))
        hasher.update(b"\n")
    return hasher.hexdigest()


def _read_csv_subjects(text: str, column: str | None) -> list[str]:
    rows = [
        row
        for row in csv.reader(line for line in text.splitlines() if line.strip())
        if row and not row[0].lstrip().startswith("#")
    ]
    if not rows:
        raise ValueError("subjects CSV file is empty")

    header = [cell.strip() for cell in rows[0]]
    col_idx = 0
    start_row = 0

    if column is not None:
        lowered_header = [h.lower() for h in header]
        target = column.strip().lower()
        if target not in lowered_header:
            raise ValueError(f"subject column '{column}' not found in CSV header")
        col_idx = lowered_header.index(target)
        start_row = 1
    elif header and header[0].lower() in _COMMON_SUBJECT_HEADERS:
        start_row = 1

    return [
        row[col_idx].strip()
        for row in rows[start_row:]
        if col_idx < len(row) and row[col_idx].strip()
    ]


def _read_newline_subjects(text: str) -> list[str]:
    return [
        stripped
        for line in text.splitlines()
        if (stripped := line.strip()) and not stripped.startswith("#")
    ]


def load_subjects_file(
    path: Path,
    *,
    column: str | None = None,
    prehashed: bool = False,
) -> SubjectLookup:
    """Load erased subject identifiers from a local newline or CSV file (in-VPC only)."""
    if not path.is_file():
        raise FileNotFoundError(f"subjects file not found: {path}")

    text = path.read_text(encoding="utf-8")
    use_csv = path.suffix.lower() == ".csv" or column is not None
    values = _read_csv_subjects(text, column) if use_csv else _read_newline_subjects(text)
    if prehashed:
        return SubjectLookup.from_prehashed_digests(values)
    return SubjectLookup.from_raw_subjects(values)
