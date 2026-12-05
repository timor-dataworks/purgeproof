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
from collections.abc import Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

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
    val = _xxh64_round(0, val)
    acc ^= val
    return ((acc * _PRIME64_1) + _PRIME64_4) & _MASK64


def xxh64_seed0(data: bytes) -> int:
    """Compute exact XXH64 hash with seed=0 per Parquet BloomFilter.md."""
    length = len(data)
    pos = 0

    if length >= 32:
        v1 = (_PRIME64_1 + _PRIME64_2) & _MASK64
        v2 = _PRIME64_2
        v3 = 0
        v4 = (-_PRIME64_1) & _MASK64
        limit = length - 32
        while pos <= limit:
            k1, k2, k3, k4 = struct.unpack_from("<QQQQ", data, pos)
            v1 = _xxh64_round(v1, k1)
            v2 = _xxh64_round(v2, k2)
            v3 = _xxh64_round(v3, k3)
            v4 = _xxh64_round(v4, k4)
            pos += 32
        h64 = (_rotl64(v1, 1) + _rotl64(v2, 7) + _rotl64(v3, 12) + _rotl64(v4, 18)) & _MASK64
        h64 = _xxh64_merge_round(h64, v1)
        h64 = _xxh64_merge_round(h64, v2)
        h64 = _xxh64_merge_round(h64, v3)
        h64 = _xxh64_merge_round(h64, v4)
    else:
        h64 = _PRIME64_5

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
            bit_pos = ((key * salt) & _MASK32) >> 27
            words[base + i] |= 1 << bit_pos
    return struct.pack(f"<{len(words)}I", *words)


def split_block_bloom_might_contain(bitset: bytes, value: bytes) -> bool:
    """Return False iff `value` is definitely absent from the Split Block Bloom Filter."""
    if len(bitset) < 32 or len(bitset) % 32 != 0:
        return True  # Malformed bitset -> conservative True (zero false negatives)
    num_blocks = len(bitset) // 32
    h = xxh64_seed0(value)
    block_idx = ((h >> 32) * num_blocks) >> 32
    key = h & _MASK32
    block_words = struct.unpack_from("<8I", bitset, block_idx * 32)
    for word, salt in zip(block_words, _SBBF_SALT, strict=True):
        bit_pos = ((key * salt) & _MASK32) >> 27
        if not (word & (1 << bit_pos)):
            return False
    return True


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


def _skip_thrift(buf: bytes, pos: int, ttype: int) -> int:
    if ttype in (1, 2):  # BOOLEAN true/false
        return pos
    if ttype == 3:  # BYTE
        return pos + 1
    if ttype in (4, 5, 6):  # I16, I32, I64
        _, pos = _read_varint(buf, pos)
        return pos
    if ttype == 7:  # DOUBLE
        return pos + 8
    if ttype == 8:  # BINARY / STRING
        ln, pos = _read_varint(buf, pos)
        return pos + ln
    if ttype in (9, 10):  # LIST / SET
        header = buf[pos]
        pos += 1
        size = (header >> 4) & 0xF
        elem_type = header & 0xF
        if size == 15:
            size, pos = _read_varint(buf, pos)
        for _ in range(size):
            pos = _skip_thrift(buf, pos, elem_type)
        return pos
    if ttype == 11:  # MAP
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
    if ttype == 12:  # STRUCT
        while True:
            b = buf[pos]
            pos += 1
            if b == 0:
                return pos
            delta = (b >> 4) & 0xF
            ft = b & 0xF
            if delta == 0:
                _, pos = _read_varint(buf, pos)
            pos = _skip_thrift(buf, pos, ft)
    raise ValueError(f"unsupported Thrift compact type {ttype}")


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


def _parse_footer_encoding_stats(footer_bytes: bytes) -> list[list[list[tuple[int, int, int]]]]:
    """Extract ColumnMetaData.encoding_stats (field 13) for every (row_group, col_idx).

    Returns `[row_group][col_idx] -> list[(page_type, encoding, count)]`.
    """
    try:
        fmd, _ = _read_thrift_struct(footer_bytes, 0)
        if 4 not in fmd:
            return []
        result: list[list[list[tuple[int, int, int]]]] = []
        for _, rg_start, _ in _iter_thrift_list(footer_bytes, fmd[4][1]):
            rg_struct, _ = _read_thrift_struct(footer_bytes, rg_start)
            rg_cols: list[list[tuple[int, int, int]]] = []
            if 1 in rg_struct:
                for _, cc_start, _ in _iter_thrift_list(footer_bytes, rg_struct[1][1]):
                    cc_struct, _ = _read_thrift_struct(footer_bytes, cc_start)
                    col_stats: list[tuple[int, int, int]] = []
                    if 3 in cc_struct:
                        cm_struct, _ = _read_thrift_struct(footer_bytes, cc_struct[3][1])
                        if 13 in cm_struct:
                            for _, ps_start, _ in _iter_thrift_list(footer_bytes, cm_struct[13][1]):
                                ps, _ = _read_thrift_struct(footer_bytes, ps_start)
                                if 1 in ps and 2 in ps and 3 in ps:
                                    col_stats.append(
                                        (
                                            _read_thrift_i32(footer_bytes, ps[1][1]),
                                            _read_thrift_i32(footer_bytes, ps[2][1]),
                                            _read_thrift_i32(footer_bytes, ps[3][1]),
                                        )
                                    )
                    rg_cols.append(col_stats)
            result.append(rg_cols)
        return result
    except Exception:
        return []


def _is_pure_dictionary_encoded(col_encoding_stats: list[tuple[int, int, int]]) -> bool:
    """Return True iff encoding_stats proves ALL data pages use dictionary encoding."""
    if not col_encoding_stats:
        return False
    saw_data_page = False
    for page_type, encoding, count in col_encoding_stats:
        if count <= 0:
            continue
        if page_type in (_PAGE_TYPE_DATA_PAGE, _PAGE_TYPE_DATA_PAGE_V2):
            saw_data_page = True
            if encoding not in _DICTIONARY_DATA_ENCODINGS:
                return False
    return saw_data_page


def _parse_bloom_filter_header(raw: bytes) -> tuple[int, int] | None:
    """Parse Thrift BloomFilterHeader; return (num_bytes, bitset_offset) if supported SBBF."""
    try:
        hdr, bitset_offset = _read_thrift_struct(raw, 0)
        if 1 not in hdr or 2 not in hdr or 3 not in hdr or 4 not in hdr:
            return None
        num_bytes = _read_thrift_i32(raw, hdr[1][1])
        algo_struct, _ = _read_thrift_struct(raw, hdr[2][1])
        hash_struct, _ = _read_thrift_struct(raw, hdr[3][1])
        comp_struct, _ = _read_thrift_struct(raw, hdr[4][1])
        # Field 1 in each union: SPLIT_BLOCK, XXHASH, UNCOMPRESSED
        if 1 not in algo_struct or 1 not in hash_struct or 1 not in comp_struct:
            return None
        if num_bytes <= 0 or num_bytes % 32 != 0:
            return None
        return num_bytes, bitset_offset
    except Exception:
        return None


def _decode_dictionary_page_values(
    page_bytes: bytes,
    physical_type: str,
    compression: str,
    type_length: int | None = None,
) -> list[bytes] | None:
    """Parse a Parquet DICTIONARY_PAGE and return raw byte representations of its entries.

    Returns None if the page format/codec is unsupported so the caller safely falls back to Tier 4.
    """
    import pyarrow as pa

    try:
        hdr, payload_start = _read_thrift_struct(page_bytes, 0)
        if 1 not in hdr or 2 not in hdr or 3 not in hdr or 7 not in hdr:
            return None
        page_type = _read_thrift_i32(page_bytes, hdr[1][1])
        if page_type != _PAGE_TYPE_DICTIONARY_PAGE:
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

        codec_name = _COMPRESSION_MAP.get(compression.upper())
        if codec_name is None:
            if compression.upper() != "UNCOMPRESSED":
                return None
            payload = compressed_payload
        else:
            payload = bytes(
                pa.Codec(codec_name).decompress(
                    compressed_payload,
                    decompressed_size=uncompressed_size,
                )
            )

        values: list[bytes] = []
        pos = 0
        if physical_type == "BYTE_ARRAY":
            for _ in range(num_values):
                if pos + 4 > len(payload):
                    return None
                ln = struct.unpack_from("<I", payload, pos)[0]
                pos += 4
                if pos + ln > len(payload):
                    return None
                values.append(payload[pos : pos + ln])
                pos += ln
            return values

        if physical_type == "FIXED_LEN_BYTE_ARRAY" and type_length and type_length > 0:
            for _ in range(num_values):
                if pos + type_length > len(payload):
                    return None
                values.append(payload[pos : pos + type_length])
                pos += type_length
            return values

        if physical_type == "INT32":
            for _ in range(num_values):
                if pos + 4 > len(payload):
                    return None
                val = struct.unpack_from("<i", payload, pos)[0]
                values.append(str(val).encode("ascii"))
                pos += 4
            return values

        if physical_type == "INT64":
            for _ in range(num_values):
                if pos + 8 > len(payload):
                    return None
                val = struct.unpack_from("<q", payload, pos)[0]
                values.append(str(val).encode("ascii"))
                pos += 8
            return values

        return None
    except Exception:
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

        # Pre-fetch tail bytes for Arrow's 64 KiB footer read in a single range GET.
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
        if self._size < 12 or len(self._tail_buf) < 8:
            return b""
        if self._tail_buf[-4:] != b"PAR1":
            return b""
        footer_len = int(struct.unpack("<I", self._tail_buf[-8:-4])[0])
        footer_start = self._size - 8 - footer_len
        if footer_start < 0:
            return b""
        if footer_start < self._tail_start:
            # Footer exceeded initial tail fetch; fetch exact missing prefix once.
            prefix = self._fetch_range(footer_start, self._tail_start)
            self._tail_buf = prefix + self._tail_buf
            self._tail_start = footer_start
        rel_start = footer_start - self._tail_start
        return self._tail_buf[rel_start : rel_start + footer_len]

    @property
    def footer_bytes(self) -> bytes:
        return self._footer_bytes

    @property
    def file_size(self) -> int:
        return self._size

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
        # Serve from cached tail/footer buffer when possible.
        if self._pos >= self._tail_start:
            rel_s = self._pos - self._tail_start
            rel_e = end - self._tail_start
            data = self._tail_buf[rel_s:rel_e]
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
# Tier 1 Pruning + 4-Tier File & Batch Scanner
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

    # Cannot prune plaintext manifest bounds in prehashed mode (zero false negatives).
    if subjects.prehashed or not subjects.raw_values:
        return False

    explicit = [c.strip() for c in pii_columns if c.strip()] if pii_columns is not None else []
    if not explicit:
        return False

    lower_map = candidate.lower_bounds or {}
    upper_map = candidate.upper_bounds or {}

    # Every targeted PII column MUST have explicit bounds AND strictly exclude all subjects.
    for col in explicit:
        low = lower_map.get(col)
        high = upper_map.get(col)
        if low is None and high is None:
            return False
        if any(string_may_exist_in_iceberg_bounds(subj, low, high) for subj in subjects.raw_values):
            return False
    return True


def _scan_single_parquet_file(
    storage: ReadOnlyStorage,
    candidate: CandidateDataFile,
    subjects: SubjectLookup,
    pii_columns: tuple[str, ...] | None,
    config: ParquetScanConfig,
) -> tuple[list[ParquetResidualMatch], int, int, int, int, int, int]:
    """Run Tiers 2-4 against a single Parquet file without full-file download."""
    from purgeproof.core import MetadataParseError

    try:
        import pyarrow.parquet as pq
    except ImportError as exc:
        raise MetadataParseError(
            "4-tier Parquet scanning requires the `parquet` extra (`pyarrow`): "
            "install via `uv sync --extra parquet`."
        ) from exc

    try:
        rfile = _RangeBackedParquetFile(
            storage,
            candidate.path,
            size_hint=candidate.size_bytes,
            footer_fetch_bytes=config.footer_fetch_bytes,
        )
    except ObjectNotFoundError:
        return [], 0, 0, 0, 0, 0, 0

    try:
        pf = pq.ParquetFile(rfile)
    except Exception as exc:
        raise MetadataParseError(
            f"{candidate.path}: failed to read Parquet footer ({exc})"
        ) from exc

    schema = pf.schema_arrow
    target_cols = [
        (idx, name)
        for idx, name in enumerate(schema.names)
        if is_pii_column_name(name, pii_columns)
    ]
    if not target_cols:
        return [], 0, 0, 0, 0, rfile.bytes_read, rfile.range_requests

    encoding_stats_matrix = _parse_footer_encoding_stats(rfile.footer_bytes)
    parquet_schema = pf.metadata.schema

    matches: list[ParquetResidualMatch] = []
    rg_scanned = 0
    rg_pruned_bloom = 0
    rg_pruned_dict = 0
    rg_scanned_data = 0

    for rg_idx in range(pf.metadata.num_row_groups):
        rg_meta = pf.metadata.row_group(rg_idx)
        for col_idx, col_name in target_cols:
            rg_scanned += 1
            col_meta = rg_meta.column(col_idx)

            # Tier 2: Split Block Bloom Filter byte-range check (if present & raw subjects)
            if (
                config.bloom_filter_enabled
                and not subjects.prehashed
                and col_meta.bloom_filter_offset is not None
            ):
                bf_off = int(col_meta.bloom_filter_offset)
                bf_len = (
                    int(col_meta.bloom_filter_length)
                    if col_meta.bloom_filter_length is not None
                    else 64 * 1024
                )
                bf_raw = rfile.fetch_exact_range(bf_off, bf_off + bf_len)
                parsed_bf = _parse_bloom_filter_header(bf_raw)
                if parsed_bf is not None:
                    num_bytes, bitset_off = parsed_bf
                    if bitset_off + num_bytes <= len(bf_raw):
                        bitset = bf_raw[bitset_off : bitset_off + num_bytes]
                        if not any(
                            split_block_bloom_might_contain(bitset, raw_b)
                            for raw_b in subjects.raw_bytes
                        ):
                            rg_pruned_bloom += 1
                            continue

            # Tier 3: Dictionary-Page-First byte-range scan (zero false negatives)
            col_enc_stats = (
                encoding_stats_matrix[rg_idx][col_idx]
                if rg_idx < len(encoding_stats_matrix)
                and col_idx < len(encoding_stats_matrix[rg_idx])
                else []
            )
            if (
                config.dictionary_page_first
                and col_meta.has_dictionary_page
                and col_meta.dictionary_page_offset is not None
                and int(col_meta.data_page_offset) > int(col_meta.dictionary_page_offset)
                and _is_pure_dictionary_encoded(col_enc_stats)
            ):
                dict_off = int(col_meta.dictionary_page_offset)
                data_off = int(col_meta.data_page_offset)
                dict_raw = rfile.fetch_exact_range(dict_off, data_off)
                raw_len = (
                    getattr(parquet_schema.column(col_idx), "length", None)
                    if col_idx < len(parquet_schema)
                    else None
                )
                type_len = int(raw_len) if isinstance(raw_len, int) and raw_len > 0 else None
                dict_values = _decode_dictionary_page_values(
                    dict_raw,
                    str(col_meta.physical_type),
                    str(col_meta.compression),
                    type_length=type_len,
                )
                if dict_values is not None and not any(
                    subjects.match_bytes(entry) is not None for entry in dict_values
                ):
                    rg_pruned_dict += 1
                    continue

            # Tier 4: Targeted single-column Data Page fallback (only this PII column)
            rg_scanned_data += 1
            col_table = pf.read_row_group(rg_idx, columns=[col_name])
            hit_counts: Counter[str] = Counter()
            for val in col_table.column(0).to_pylist():
                digest = subjects.match_value(val)
                if digest is not None:
                    hit_counts[digest] += 1

            for digest, count in sorted(hit_counts.items()):
                matches.append(
                    ParquetResidualMatch(
                        file_path=candidate.path,
                        row_group_idx=rg_idx,
                        column_name=col_name,
                        subject_sha256=digest,
                        match_count=count,
                    )
                )

    return (
        matches,
        rg_scanned,
        rg_pruned_bloom,
        rg_pruned_dict,
        rg_scanned_data,
        rfile.bytes_read,
        rfile.range_requests,
    )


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

    to_scan: list[CandidateDataFile] = []
    pruned_tier1 = 0
    for cand in all_candidates:
        if should_prune_candidate_file(
            cand,
            subjects,
            pii_tuple,
            modified_after_utc=modified_after_utc,
            modified_before_utc=modified_before_utc,
        ):
            pruned_tier1 += 1
        else:
            to_scan.append(cand)

    all_matches: list[ParquetResidualMatch] = []
    rg_scanned = 0
    rg_pruned_bloom = 0
    rg_pruned_dict = 0
    rg_scanned_data = 0
    bytes_read = 0
    range_requests = 0

    workers = max(1, min(cfg.max_concurrency, len(to_scan) or 1))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [
            pool.submit(_scan_single_parquet_file, storage, cand, subjects, pii_tuple, cfg)
            for cand in to_scan
        ]
        for fut in futures:
            m, rgs, bf_p, d_p, dp_s, b_rd, r_req = fut.result()
            all_matches.extend(m)
            rg_scanned += rgs
            rg_pruned_bloom += bf_p
            rg_pruned_dict += d_p
            rg_scanned_data += dp_s
            bytes_read += b_rd
            range_requests += r_req

    all_matches.sort(key=lambda x: (x.file_path, x.row_group_idx, x.column_name, x.subject_sha256))
    return ParquetScanResult(
        matches=tuple(all_matches),
        stats=ParquetScanStats(
            files_total=len(all_candidates),
            files_pruned_tier1=pruned_tier1,
            row_groups_scanned=rg_scanned,
            row_groups_pruned_bloom=rg_pruned_bloom,
            row_groups_pruned_dictionary=rg_pruned_dict,
            row_groups_scanned_data_pages=rg_scanned_data,
            bytes_read=bytes_read,
            range_requests=range_requests,
        ),
    )
