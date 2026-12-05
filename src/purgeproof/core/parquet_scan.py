"""4-Tier Zero-False-Negative Parquet Byte-Range Scanner (Phase 1).

Uses PyArrow (C++ backend) + ReadOnlyStorage.get_range so 50 TB unsorted-UUID scans
only read Parquet footers, optional Split Block Bloom Filters, and Dictionary Pages
(~150-300 GB, ~1-2 min, ~$0.22 in S3 eu-central-1 GETs) with zero false negatives.

See `docs/ADR/ADR-002-dictionary-page-first-scanning.md` and
`.agents/skills/parquet-byte-scanner/SKILL.md`.
"""

from __future__ import annotations

import io
import struct
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any

from purgeproof.matcher import (
    SubjectLookup,
    is_pii_column_name,
    string_may_exist_in_iceberg_bounds,
)
from purgeproof.storage import ObjectNotFoundError, ReadOnlyStorage

# Parquet Thrift enum constants (parquet.thrift)
_PAGE_TYPE_DATA_PAGE = 0
_PAGE_TYPE_DICTIONARY_PAGE = 2
_PAGE_TYPE_DATA_PAGE_V2 = 3

_ENC_PLAIN_DICTIONARY = 2
_ENC_RLE_DICTIONARY = 8
_DICTIONARY_DATA_ENCODINGS = frozenset({_ENC_PLAIN_DICTIONARY, _ENC_RLE_DICTIONARY})

# Parquet Split Block Bloom Filter salt constants (parquet-format BloomFilter.md)
_SBBF_SALT: tuple[int, ...] = (
    0x47B6137B,
    0x44974D91,
    0x8824AD5B,
    0xA2B7289D,
    0x705495C7,
    0x2DF1424B,
    0x9EFC4947,
    0x5C6BFB31,
)

# XXH64 constants
_PRIME64_1 = 0x9E3779B185EBCA87
_PRIME64_2 = 0xC2B2AE3D27D4EB4F
_PRIME64_3 = 0x165667B19E3779F9
_PRIME64_4 = 0x85EBCA77C2B2AE63
_PRIME64_5 = 0x27D4EB2F165667C5
_MASK64 = 0xFFFFFFFFFFFFFFFF
_MASK32 = 0xFFFFFFFF

_COMPRESSION_MAP: dict[str, str | None] = {
    "UNCOMPRESSED": None,
    "SNAPPY": "snappy",
    "GZIP": "gzip",
    "ZSTD": "zstd",
    "LZ4": "lz4",
    "LZ4_RAW": "lz4",
    "BROTLI": "brotli",
}


@dataclass(frozen=True)
class ParquetScanConfig:
    """Bounded-memory configuration for 4-tier Parquet scanning."""

    max_concurrency: int = 32
    footer_fetch_bytes: int = 64 * 1024
    dictionary_page_first: bool = True
    bloom_filter_enabled: bool = True


@dataclass(frozen=True)
class CandidateDataFile:
    """Metadata describing a candidate Parquet file for Tier 1-4 scanning."""

    path: str
    size_bytes: int | None = None
    lower_bounds: dict[str, str] | None = None
    upper_bounds: dict[str, str] | None = None
    last_modified_utc: str | None = None


@dataclass(frozen=True)
class ParquetResidualMatch:
    """Privacy-safe physical residual match (ZERO raw PII)."""

    file_path: str
    row_group_idx: int
    column_name: str
    subject_sha256: str
    match_count: int


@dataclass(frozen=True)
class ParquetScanStats:
    """Observability counters proving byte-range pruning efficiency."""

    files_total: int
    files_pruned_tier1: int
    row_groups_scanned: int
    row_groups_pruned_bloom: int
    row_groups_pruned_dictionary: int
    row_groups_scanned_data_pages: int
    bytes_read: int
    range_requests: int


@dataclass(frozen=True)
class ParquetScanResult:
    """Aggregated physical Parquet scan findings and telemetry."""

    matches: tuple[ParquetResidualMatch, ...]
    stats: ParquetScanStats


@dataclass
class _FileScanAcc:
    matches: list[ParquetResidualMatch]
    rg_scanned: int = 0
    rg_pruned_bloom: int = 0
    rg_pruned_dict: int = 0
    rg_scanned_data: int = 0
    bytes_read: int = 0
    range_requests: int = 0


# ---------------------------------------------------------------------------
# Pure-Python XXH64 + Parquet Split Block Bloom Filter (Tier 2)
# ---------------------------------------------------------------------------


def _rotl64(val: int, bits: int) -> int:
    return ((val << bits) & _MASK64) | (val >> (64 - bits))


def _xxh64_round(acc: int, lane: int) -> int:
    acc = (acc + lane * _PRIME64_2) & _MASK64
    acc = _rotl64(acc, 31)
    return (acc * _PRIME64_1) & _MASK64


def _xxh64_merge_round(acc: int, val: int) -> int:
    acc ^= _xxh64_round(0, val)
    return ((acc * _PRIME64_1) + _PRIME64_4) & _MASK64


def _xxh64_stripe_loop(data: bytes) -> tuple[int, int]:
    v1 = (_PRIME64_1 + _PRIME64_2) & _MASK64
    v2 = _PRIME64_2
    v3 = 0
    v4 = (-_PRIME64_1) & _MASK64
    pos = 0
    limit = len(data) - 32
    while pos <= limit:
        k1, k2, k3, k4 = struct.unpack_from("<QQQQ", data, pos)
        v1 = _xxh64_round(v1, k1)
        v2 = _xxh64_round(v2, k2)
        v3 = _xxh64_round(v3, k3)
        v4 = _xxh64_round(v4, k4)
        pos += 32
    h64 = (_rotl64(v1, 1) + _rotl64(v2, 7) + _rotl64(v3, 12) + _rotl64(v4, 18)) & _MASK64
    for v in (v1, v2, v3, v4):
        h64 = _xxh64_merge_round(h64, v)
    return h64, pos


def xxh64_seed0(data: bytes) -> int:
    """Compute exact XXH64 hash with seed=0 per Parquet BloomFilter.md."""
    length = len(data)
    h64, pos = _xxh64_stripe_loop(data) if length >= 32 else (_PRIME64_5, 0)
    h64 = (h64 + length) & _MASK64

    while pos + 8 <= length:
        k1 = _xxh64_round(0, struct.unpack_from("<Q", data, pos)[0])
        h64 ^= k1
        h64 = ((_rotl64(h64, 27) * _PRIME64_1) + _PRIME64_4) & _MASK64
        pos += 8

    if pos + 4 <= length:
        h64 ^= (struct.unpack_from("<I", data, pos)[0] * _PRIME64_1) & _MASK64
        h64 = ((_rotl64(h64, 23) * _PRIME64_2) + _PRIME64_3) & _MASK64
        pos += 4

    while pos < length:
        h64 ^= (data[pos] * _PRIME64_5) & _MASK64
        h64 = (_rotl64(h64, 11) * _PRIME64_1) & _MASK64
        pos += 1

    h64 ^= h64 >> 33
    h64 = (h64 * _PRIME64_2) & _MASK64
    h64 ^= h64 >> 29
    h64 = (h64 * _PRIME64_3) & _MASK64
    h64 ^= h64 >> 32
    return h64


def build_split_block_bloom_filter(values: Iterable[bytes], num_blocks: int = 8) -> bytes:
    """Build a spec-compliant Parquet Split Block Bloom Filter bitset (32 bytes per block)."""
    blocks = max(1, num_blocks)
    words = [0] * (blocks * 8)
    for item in values:
        h = xxh64_seed0(item)
        block_idx = ((h >> 32) * blocks) >> 32
        key = h & _MASK32
        base = block_idx * 8
        for i, salt in enumerate(_SBBF_SALT):
            words[base + i] |= 1 << (((key * salt) & _MASK32) >> 27)
    return struct.pack(f"<{len(words)}I", *words)


def split_block_bloom_might_contain(bitset: bytes, value: bytes) -> bool:
    """Return False iff `value` is definitely absent from the Split Block Bloom Filter."""
    if len(bitset) < 32 or len(bitset) % 32 != 0:
        return True
    num_blocks = len(bitset) // 32
    h = xxh64_seed0(value)
    block_idx = ((h >> 32) * num_blocks) >> 32
    key = h & _MASK32
    block_words = struct.unpack_from("<8I", bitset, block_idx * 32)
    return all(
        word & (1 << (((key * salt) & _MASK32) >> 27))
        for word, salt in zip(block_words, _SBBF_SALT, strict=True)
    )


# ---------------------------------------------------------------------------
# Minimal Thrift Compact Protocol decoder for Parquet Footer & Headers
# ---------------------------------------------------------------------------


def _read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    res = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        res |= (b & 0x7F) << shift
        if not (b & 0x80):
            return res, pos
        shift += 7


def _decode_zigzag(val: int) -> int:
    return (val >> 1) ^ -(val & 1)


def _skip_thrift_varint(buf: bytes, pos: int) -> int:
    _, next_pos = _read_varint(buf, pos)
    return next_pos


def _skip_thrift_binary(buf: bytes, pos: int) -> int:
    ln, next_pos = _read_varint(buf, pos)
    return next_pos + ln


def _skip_thrift_list(buf: bytes, pos: int) -> int:
    header = buf[pos]
    pos += 1
    size = (header >> 4) & 0xF
    elem_type = header & 0xF
    if size == 15:
        size, pos = _read_varint(buf, pos)
    for _ in range(size):
        pos = _skip_thrift(buf, pos, elem_type)
    return pos


def _skip_thrift_map(buf: bytes, pos: int) -> int:
    size, pos = _read_varint(buf, pos)
    if size == 0:
        return pos
    kv = buf[pos]
    pos += 1
    kt, vt = (kv >> 4) & 0xF, kv & 0xF
    for _ in range(size):
        pos = _skip_thrift(buf, pos, kt)
        pos = _skip_thrift(buf, pos, vt)
    return pos


def _skip_thrift_struct(buf: bytes, pos: int) -> int:
    while True:
        b = buf[pos]
        pos += 1
        if b == 0:
            return pos
        if ((b >> 4) & 0xF) == 0:
            _, pos = _read_varint(buf, pos)
        pos = _skip_thrift(buf, pos, b & 0xF)


_THRIFT_SKIPPERS: dict[int, Callable[[bytes, int], int]] = {
    1: lambda _b, p: p,
    2: lambda _b, p: p,
    3: lambda _b, p: p + 1,
    4: _skip_thrift_varint,
    5: _skip_thrift_varint,
    6: _skip_thrift_varint,
    7: lambda _b, p: p + 8,
    8: _skip_thrift_binary,
    9: _skip_thrift_list,
    10: _skip_thrift_list,
    11: _skip_thrift_map,
    12: _skip_thrift_struct,
}


def _skip_thrift(buf: bytes, pos: int, ttype: int) -> int:
    skipper = _THRIFT_SKIPPERS.get(ttype)
    if skipper is None:
        raise ValueError(f"unsupported Thrift compact type {ttype}")
    return skipper(buf, pos)


def _read_thrift_struct(buf: bytes, pos: int) -> tuple[dict[int, tuple[int, int, int]], int]:
    fields: dict[int, tuple[int, int, int]] = {}
    last_id = 0
    while True:
        b = buf[pos]
        pos += 1
        if b == 0:
            return fields, pos
        delta = (b >> 4) & 0xF
        ft = b & 0xF
        if delta == 0:
            zz, pos = _read_varint(buf, pos)
            fid = _decode_zigzag(zz)
        else:
            fid = last_id + delta
        last_id = fid
        start = pos
        pos = _skip_thrift(buf, pos, ft)
        fields[fid] = (ft, start, pos)


def _iter_thrift_list(buf: bytes, start: int) -> Iterator[tuple[int, int, int]]:
    header = buf[start]
    pos = start + 1
    size = (header >> 4) & 0xF
    elem_type = header & 0xF
    if size == 15:
        size, pos = _read_varint(buf, pos)
    for _ in range(size):
        item_start = pos
        pos = _skip_thrift(buf, pos, elem_type)
        yield elem_type, item_start, pos


def _read_thrift_i32(buf: bytes, start: int) -> int:
    zz, _ = _read_varint(buf, start)
    return _decode_zigzag(zz)


def _parse_column_encoding_stats(footer: bytes, col_chunk_start: int) -> list[tuple[int, int, int]]:
    cc_struct, _ = _read_thrift_struct(footer, col_chunk_start)
    if 3 not in cc_struct:
        return []
    cm_struct, _ = _read_thrift_struct(footer, cc_struct[3][1])
    if 13 not in cm_struct:
        return []
    stats: list[tuple[int, int, int]] = []
    for _, ps_start, _ in _iter_thrift_list(footer, cm_struct[13][1]):
        ps, _ = _read_thrift_struct(footer, ps_start)
        if 1 in ps and 2 in ps and 3 in ps:
            stats.append(
                (
                    _read_thrift_i32(footer, ps[1][1]),
                    _read_thrift_i32(footer, ps[2][1]),
                    _read_thrift_i32(footer, ps[3][1]),
                )
            )
    return stats


def _parse_row_group_encoding_stats(
    footer: bytes, rg_start: int
) -> list[list[tuple[int, int, int]]]:
    rg_struct, _ = _read_thrift_struct(footer, rg_start)
    if 1 not in rg_struct:
        return []
    return [
        _parse_column_encoding_stats(footer, cc_start)
        for _, cc_start, _ in _iter_thrift_list(footer, rg_struct[1][1])
    ]


def _parse_footer_encoding_stats(footer_bytes: bytes) -> list[list[list[tuple[int, int, int]]]]:
    """Extract ColumnMetaData.encoding_stats (field 13) for every (row_group, col_idx)."""
    if not footer_bytes:
        return []
    try:
        fmd, _ = _read_thrift_struct(footer_bytes, 0)
        if 4 not in fmd:
            return []
        return [
            _parse_row_group_encoding_stats(footer_bytes, rg_start)
            for _, rg_start, _ in _iter_thrift_list(footer_bytes, fmd[4][1])
        ]
    except Exception:
        return []


def _is_pure_dictionary_encoded(col_encoding_stats: list[tuple[int, int, int]]) -> bool:
    """Return True iff encoding_stats proves ALL data pages use dictionary encoding."""
    data_encodings = [
        encoding
        for page_type, encoding, count in col_encoding_stats
        if count > 0 and page_type in (_PAGE_TYPE_DATA_PAGE, _PAGE_TYPE_DATA_PAGE_V2)
    ]
    return bool(data_encodings) and all(enc in _DICTIONARY_DATA_ENCODINGS for enc in data_encodings)


def _parse_bloom_filter_header(raw: bytes) -> tuple[int, int] | None:
    """Parse Thrift BloomFilterHeader; return (num_bytes, bitset_offset) if supported SBBF."""
    try:
        hdr, bitset_offset = _read_thrift_struct(raw, 0)
        if not ({1, 2, 3, 4} <= hdr.keys()):
            return None
        num_bytes = _read_thrift_i32(raw, hdr[1][1])
        algo_struct, _ = _read_thrift_struct(raw, hdr[2][1])
        hash_struct, _ = _read_thrift_struct(raw, hdr[3][1])
        comp_struct, _ = _read_thrift_struct(raw, hdr[4][1])
        if 1 not in algo_struct or 1 not in hash_struct or 1 not in comp_struct:
            return None
        if num_bytes <= 0 or num_bytes % 32 != 0:
            return None
        return num_bytes, bitset_offset
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Streaming Dictionary-Page Decoder (Tier 3 — Zero Unnecessary Allocations)
# ---------------------------------------------------------------------------


def _decompress_dictionary_page(page_bytes: bytes, compression: str) -> tuple[bytes, int] | None:
    """Parse DICTIONARY_PAGE header and decompress payload; return (payload, num_values)."""
    import pyarrow as pa

    try:
        hdr, payload_start = _read_thrift_struct(page_bytes, 0)
        if not ({1, 2, 3, 7} <= hdr.keys()):
            return None
        if _read_thrift_i32(page_bytes, hdr[1][1]) != _PAGE_TYPE_DICTIONARY_PAGE:
            return None

        uncompressed_size = _read_thrift_i32(page_bytes, hdr[2][1])
        compressed_size = _read_thrift_i32(page_bytes, hdr[3][1])
        dict_hdr, _ = _read_thrift_struct(page_bytes, hdr[7][1])
        if 1 not in dict_hdr:
            return None
        num_values = _read_thrift_i32(page_bytes, dict_hdr[1][1])
        if num_values < 0 or uncompressed_size < 0 or compressed_size < 0:
            return None

        compressed_payload = page_bytes[payload_start : payload_start + compressed_size]
        if len(compressed_payload) < compressed_size:
            return None

        comp_upper = compression.upper()
        if comp_upper == "UNCOMPRESSED":
            return compressed_payload, num_values
        codec_name = _COMPRESSION_MAP.get(comp_upper)
        if codec_name is None:
            return None
        payload = bytes(
            pa.Codec(codec_name).decompress(
                compressed_payload,
                decompressed_size=uncompressed_size,
            )
        )
        return payload, num_values
    except Exception:
        return None


def _iter_byte_array_dict(payload: bytes, num_values: int) -> Iterator[bytes]:
    pos = 0
    total = len(payload)
    for _ in range(num_values):
        if pos + 4 > total:
            raise ValueError("truncated BYTE_ARRAY dictionary length")
        ln = struct.unpack_from("<I", payload, pos)[0]
        pos += 4
        if pos + ln > total:
            raise ValueError("truncated BYTE_ARRAY dictionary value")
        yield payload[pos : pos + ln]
        pos += ln


def _iter_fixed_len_dict(payload: bytes, num_values: int, type_length: int) -> Iterator[bytes]:
    if type_length <= 0 or num_values * type_length > len(payload):
        raise ValueError("invalid FIXED_LEN_BYTE_ARRAY dictionary")
    for idx in range(num_values):
        start = idx * type_length
        yield payload[start : start + type_length]


def _iter_int_dict(payload: bytes, num_values: int, fmt: str, width: int) -> Iterator[bytes]:
    if num_values * width > len(payload):
        raise ValueError("truncated integer dictionary")
    for (val,) in struct.iter_unpack(fmt, memoryview(payload)[: num_values * width]):
        yield str(val).encode("ascii")


def _dictionary_contains_any_subject(
    page_bytes: bytes,
    physical_type: str,
    compression: str,
    subjects: SubjectLookup,
    type_length: int | None = None,
) -> bool | None:
    """Return False iff dictionary proves zero subjects exist, True on hit, None if unsupported."""
    decoded = _decompress_dictionary_page(page_bytes, compression)
    if decoded is None:
        return None
    payload, num_values = decoded

    try:
        if physical_type == "BYTE_ARRAY":
            entries = _iter_byte_array_dict(payload, num_values)
        elif physical_type == "FIXED_LEN_BYTE_ARRAY" and type_length is not None:
            entries = _iter_fixed_len_dict(payload, num_values, type_length)
        elif physical_type == "INT32":
            entries = _iter_int_dict(payload, num_values, "<i", 4)
        elif physical_type == "INT64":
            entries = _iter_int_dict(payload, num_values, "<q", 8)
        else:
            return None
        return any(subjects.match_bytes(entry) is not None for entry in entries)
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# Seekable Byte-Range File Adapter over ReadOnlyStorage.get_range
# ---------------------------------------------------------------------------


class _RangeBackedParquetFile(io.RawIOBase):
    """Seekable read-only file backed strictly by ReadOnlyStorage.get_range."""

    def __init__(
        self,
        storage: ReadOnlyStorage,
        path: str,
        *,
        size_hint: int | None = None,
        footer_fetch_bytes: int = 64 * 1024,
    ) -> None:
        super().__init__()
        self._storage = storage
        self._path = path
        self._size = size_hint if size_hint is not None else storage.head_object(path).size
        self._pos = 0
        self.bytes_read = 0
        self.range_requests = 0

        tail_len = min(self._size, max(64 * 1024, footer_fetch_bytes))
        self._tail_start = self._size - tail_len
        self._tail_buf = self._fetch_range(self._tail_start, self._size)
        self._footer_bytes = self._extract_footer_bytes()

    def _fetch_range(self, start: int, end: int) -> bytes:
        if end <= start:
            return b""
        chunk = self._storage.get_range(self._path, start, end)
        self.bytes_read += len(chunk)
        self.range_requests += 1
        return chunk

    def _extract_footer_bytes(self) -> bytes:
        if self._size < 12 or len(self._tail_buf) < 8 or self._tail_buf[-4:] != b"PAR1":
            return b""
        footer_len = int(struct.unpack("<I", self._tail_buf[-8:-4])[0])
        footer_start = self._size - 8 - footer_len
        if footer_start < 0:
            return b""
        if footer_start < self._tail_start:
            prefix = self._fetch_range(footer_start, self._tail_start)
            self._tail_buf = prefix + self._tail_buf
            self._tail_start = footer_start
        rel_start = footer_start - self._tail_start
        return self._tail_buf[rel_start : rel_start + footer_len]

    @property
    def footer_bytes(self) -> bytes:
        return self._footer_bytes

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._pos

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence == io.SEEK_SET:
            new_pos = offset
        elif whence == io.SEEK_CUR:
            new_pos = self._pos + offset
        elif whence == io.SEEK_END:
            new_pos = self._size + offset
        else:
            raise ValueError(f"invalid whence: {whence}")
        if new_pos < 0:
            raise ValueError("negative seek position")
        self._pos = min(new_pos, self._size)
        return self._pos

    def read(self, size: int = -1) -> bytes:
        if self._pos >= self._size:
            return b""
        end = self._size if size < 0 else min(self._size, self._pos + size)
        if end <= self._pos:
            return b""
        if self._pos >= self._tail_start:
            rel_s = self._pos - self._tail_start
            data = self._tail_buf[rel_s : end - self._tail_start]
        else:
            data = self._fetch_range(self._pos, end)
        self._pos += len(data)
        return data

    def fetch_exact_range(self, start: int, end: int) -> bytes:
        """Fetch an explicit byte slice (e.g., Bloom Filter or Dictionary Page)."""
        clamped_end = min(self._size, end)
        if start < 0 or clamped_end <= start:
            return b""
        if start >= self._tail_start:
            return self._tail_buf[start - self._tail_start : clamped_end - self._tail_start]
        return self._fetch_range(start, clamped_end)


# ---------------------------------------------------------------------------
# Tier 1 Pruning + Flat Tiers 2-4 File & Batch Scanner
# ---------------------------------------------------------------------------


def should_prune_candidate_file(
    candidate: CandidateDataFile,
    subjects: SubjectLookup,
    pii_columns: Iterable[str] | None = None,
    *,
    modified_after_utc: str | None = None,
    modified_before_utc: str | None = None,
) -> bool:
    """Tier 1 conservative prune: NEVER prunes when bounds are missing or ambiguous."""
    if candidate.last_modified_utc is not None:
        if modified_after_utc is not None and candidate.last_modified_utc < modified_after_utc:
            return True
        if modified_before_utc is not None and candidate.last_modified_utc > modified_before_utc:
            return True

    if subjects.prehashed or not subjects.raw_values:
        return False

    explicit = [c.strip() for c in pii_columns if c.strip()] if pii_columns is not None else []
    if not explicit:
        return False

    lower_map = candidate.lower_bounds or {}
    upper_map = candidate.upper_bounds or {}
    for col in explicit:
        low, high = lower_map.get(col), upper_map.get(col)
        if low is None and high is None:
            return False
        if any(string_may_exist_in_iceberg_bounds(subj, low, high) for subj in subjects.raw_values):
            return False
    return True


def _try_prune_with_bloom(
    rfile: _RangeBackedParquetFile,
    col_meta: Any,
    subjects: SubjectLookup,
    config: ParquetScanConfig,
) -> bool:
    """Tier 2: Return True iff Split Block Bloom Filter proves definite negative."""
    if not config.bloom_filter_enabled or subjects.prehashed:
        return False
    if col_meta.bloom_filter_offset is None:
        return False

    bf_off = int(col_meta.bloom_filter_offset)
    bf_len = (
        int(col_meta.bloom_filter_length) if col_meta.bloom_filter_length is not None else 64 * 1024
    )
    bf_raw = rfile.fetch_exact_range(bf_off, bf_off + bf_len)
    parsed_bf = _parse_bloom_filter_header(bf_raw)
    if parsed_bf is None:
        return False
    num_bytes, bitset_off = parsed_bf
    if bitset_off + num_bytes > len(bf_raw):
        return False
    bitset = bf_raw[bitset_off : bitset_off + num_bytes]
    return not any(split_block_bloom_might_contain(bitset, b) for b in subjects.raw_bytes)


def _try_prune_with_dictionary(
    rfile: _RangeBackedParquetFile,
    col_meta: Any,
    col_enc_stats: list[tuple[int, int, int]],
    type_length: int | None,
    subjects: SubjectLookup,
    config: ParquetScanConfig,
) -> bool:
    """Tier 3: Return True iff Dictionary Page proves zero subjects exist in pure-dict chunk."""
    if not config.dictionary_page_first or not col_meta.has_dictionary_page:
        return False
    if col_meta.dictionary_page_offset is None:
        return False
    dict_off = int(col_meta.dictionary_page_offset)
    data_off = int(col_meta.data_page_offset)
    if data_off <= dict_off or not _is_pure_dictionary_encoded(col_enc_stats):
        return False

    dict_raw = rfile.fetch_exact_range(dict_off, data_off)
    has_match = _dictionary_contains_any_subject(
        dict_raw,
        str(col_meta.physical_type),
        str(col_meta.compression),
        subjects,
        type_length=type_length,
    )
    return has_match is False


def _scan_column_data_pages(
    pf: Any,
    file_path: str,
    rg_idx: int,
    col_name: str,
    subjects: SubjectLookup,
) -> list[ParquetResidualMatch]:
    """Tier 4: Read only the target PII column's data pages for one row group."""
    col_table = pf.read_row_group(rg_idx, columns=[col_name])
    hit_counts: Counter[str] = Counter()
    for val in col_table.column(0).to_pylist():
        digest = subjects.match_value(val)
        if digest is not None:
            hit_counts[digest] += 1
    return [
        ParquetResidualMatch(
            file_path=file_path,
            row_group_idx=rg_idx,
            column_name=col_name,
            subject_sha256=digest,
            match_count=count,
        )
        for digest, count in sorted(hit_counts.items())
    ]


def _scan_column_chunk(
    pf: Any,
    rfile: _RangeBackedParquetFile,
    file_path: str,
    rg_idx: int,
    col_idx: int,
    col_name: str,
    col_enc_stats: list[tuple[int, int, int]],
    subjects: SubjectLookup,
    config: ParquetScanConfig,
    acc: _FileScanAcc,
) -> None:
    acc.rg_scanned += 1
    col_meta = pf.metadata.row_group(rg_idx).column(col_idx)

    if _try_prune_with_bloom(rfile, col_meta, subjects, config):
        acc.rg_pruned_bloom += 1
        return

    parquet_schema = pf.metadata.schema
    raw_len = (
        getattr(parquet_schema.column(col_idx), "length", None)
        if col_idx < len(parquet_schema)
        else None
    )
    type_len = int(raw_len) if isinstance(raw_len, int) and raw_len > 0 else None

    if _try_prune_with_dictionary(rfile, col_meta, col_enc_stats, type_len, subjects, config):
        acc.rg_pruned_dict += 1
        return

    acc.rg_scanned_data += 1
    acc.matches.extend(_scan_column_data_pages(pf, file_path, rg_idx, col_name, subjects))


def _scan_single_parquet_file(
    storage: ReadOnlyStorage,
    candidate: CandidateDataFile,
    subjects: SubjectLookup,
    pii_columns: tuple[str, ...] | None,
    config: ParquetScanConfig,
) -> _FileScanAcc:
    """Run Tiers 2-4 against a single Parquet file without full-file download."""
    from purgeproof.core import MetadataParseError

    try:
        import pyarrow.parquet as pq
    except ImportError as exc:
        raise MetadataParseError(
            "4-tier Parquet scanning requires the `parquet` extra (`pyarrow`): "
            "install via `uv sync --extra parquet`."
        ) from exc

    acc = _FileScanAcc(matches=[])
    try:
        rfile = _RangeBackedParquetFile(
            storage,
            candidate.path,
            size_hint=candidate.size_bytes,
            footer_fetch_bytes=config.footer_fetch_bytes,
        )
    except ObjectNotFoundError:
        return acc

    try:
        pf = pq.ParquetFile(rfile)
    except Exception as exc:
        raise MetadataParseError(
            f"{candidate.path}: failed to read Parquet footer ({exc})"
        ) from exc

    target_cols = [
        (idx, name)
        for idx, name in enumerate(pf.schema_arrow.names)
        if is_pii_column_name(name, pii_columns)
    ]
    encoding_matrix = _parse_footer_encoding_stats(rfile.footer_bytes) if target_cols else []

    for rg_idx in range(pf.metadata.num_row_groups):
        rg_enc = encoding_matrix[rg_idx] if rg_idx < len(encoding_matrix) else []
        for col_idx, col_name in target_cols:
            col_enc = rg_enc[col_idx] if col_idx < len(rg_enc) else []
            _scan_column_chunk(
                pf, rfile, candidate.path, rg_idx, col_idx, col_name, col_enc, subjects, config, acc
            )

    acc.bytes_read = rfile.bytes_read
    acc.range_requests = rfile.range_requests
    return acc


def scan_parquet_candidates(
    storage: ReadOnlyStorage,
    candidates: Iterable[CandidateDataFile],
    subjects: SubjectLookup,
    *,
    pii_columns: Iterable[str] | None = None,
    config: ParquetScanConfig | None = None,
    modified_after_utc: str | None = None,
    modified_before_utc: str | None = None,
) -> ParquetScanResult:
    """Scan candidate Parquet files across Tiers 1-4 with bounded concurrency."""
    cfg = config or ParquetScanConfig()
    pii_tuple = tuple(pii_columns) if pii_columns is not None else None
    all_candidates = list(candidates)

    to_scan = [
        cand
        for cand in all_candidates
        if not should_prune_candidate_file(
            cand,
            subjects,
            pii_tuple,
            modified_after_utc=modified_after_utc,
            modified_before_utc=modified_before_utc,
        )
    ]
    pruned_tier1 = len(all_candidates) - len(to_scan)

    total = _FileScanAcc(matches=[])
    workers = max(1, min(cfg.max_concurrency, len(to_scan) or 1))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [
            pool.submit(_scan_single_parquet_file, storage, cand, subjects, pii_tuple, cfg)
            for cand in to_scan
        ]
        for fut in futures:
            part = fut.result()
            total.matches.extend(part.matches)
            total.rg_scanned += part.rg_scanned
            total.rg_pruned_bloom += part.rg_pruned_bloom
            total.rg_pruned_dict += part.rg_pruned_dict
            total.rg_scanned_data += part.rg_scanned_data
            total.bytes_read += part.bytes_read
            total.range_requests += part.range_requests

    total.matches.sort(
        key=lambda x: (x.file_path, x.row_group_idx, x.column_name, x.subject_sha256)
    )
    return ParquetScanResult(
        matches=tuple(total.matches),
        stats=ParquetScanStats(
            files_total=len(all_candidates),
            files_pruned_tier1=pruned_tier1,
            row_groups_scanned=total.rg_scanned,
            row_groups_pruned_bloom=total.rg_pruned_bloom,
            row_groups_pruned_dictionary=total.rg_pruned_dict,
            row_groups_scanned_data_pages=total.rg_scanned_data,
            bytes_read=total.bytes_read,
            range_requests=total.range_requests,
        ),
    )
