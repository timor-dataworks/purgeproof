"""4-Tier Zero-False-Negative Parquet Byte-Range Scanner (Phase 1 implementation target).

Uses PyArrow (C++ backend) via ReadOnlyStorage.get_range so 50 TB unsorted-UUID scans
only read Parquet footers, optional Split Block Bloom Filters, and Dictionary Pages
(~150-300 GB, ~1-2 min, ~$0.22 in S3 eu-central-1 GETs) with zero false negatives.

See `docs/ADR/ADR-002-dictionary-page-first-scanning.md` and
`.agents/skills/parquet-byte-scanner/SKILL.md`.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ParquetScanConfig:
    """Bounded-memory configuration for 4-tier Parquet scanning."""

    max_concurrency: int = 32
    footer_fetch_bytes: int = 64 * 1024
    dictionary_page_first: bool = True
