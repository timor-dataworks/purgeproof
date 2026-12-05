---
name: parquet-byte-scanner
description: >-
  Runbook for implementing bounded-memory, zero-false-negative Parquet
  byte-range scanning in Python using PyArrow (Manifest prune, Split Block Bloom
  Filters, Dictionary-Page-First decoding, and column-only Data Page fallback) to
  scan multi-terabyte lakehouses without Spark or full-file downloads. Activate
  when editing src/purgeproof/core/parquet_scan.py.
---

# Parquet Byte-Range Scanner Skill

Use this skill when implementing or optimizing `src/purgeproof/core/parquet_scan.py`.

## Why Naive Scanning Fails on 50 TB Lakes
When `write.metadata.metrics.column.<pii> = 'none'` is set (or UUID/email columns are unsorted), manifest min/max bounds AND Parquet page-level `ColumnIndex` bounds overlap 90–100% of files. Downloading full 50 TB Parquet files takes ~5 hours on a single 25 Gbps VPC node.

## Mandatory 4-Tier Pruning Ladder (Zero False Negatives)

1. **Tier 1 — Manifest, Partition & Time-Window Prune:**
   - Apply partition filters (e.g., customer-supplied `created_at..deleted_at` window) and valid manifest min/max bounds when present. Never skip a file if bounds are missing or ambiguous.
2. **Tier 2 — Footer-Only Byte-Range Fetch + Split Block Bloom Filter:**
   - Fetch only the last `64 KiB` (or exact footer length from last 8 bytes) via `ReadOnlyStorage.get_range` and parse with `pyarrow.parquet.ParquetFile` (C++ backend).
   - If a Split Block Bloom filter exists for the target PII column, fetch ONLY the Bloom byte range and skip the row group **only** if ALL target subjects return definite negative.
3. **Tier 3 — Dictionary-Page-First Scan (Key Physics Win):**
   - If `dictionary_page_offset` is present in `ColumnChunkMetaData`:
     - Fetch ONLY `[dictionary_page_offset .. data_page_offset)` via `get_range`.
     - Decode the dictionary page and check membership against the target subject `set[str]`.
     - **If zero targets appear in the dictionary AND all pages in the column chunk are dictionary-encoded (no `PLAIN` fallback pages), SKIP the entire data page chunk with ZERO false negatives!**
     - Across 250k files (50 TB), this reduces reads to `~150–300 GB` (`~1–2 min`, `~$0.22` in S3 `eu-central-1` GETs).
4. **Tier 4 — Targeted Column Data-Page Fallback:**
   - Only when a row group has `PLAIN` fallback pages, lacks a dictionary page, or hits a dictionary match: fetch ONLY that PII column chunk's data pages (`~3%` of a wide table) via `pyarrow.parquet` to verify exact row presence.

## Safety & Memory Rules
- Bound concurrent byte-range reads (default `32`–`64` worker threads/tasks) so RSS stays `< 1.5 GB`.
- Never log matched subject values; emit only `(file_path, row_group_idx, column_name, subject_sha256, match_count)`.

## Validation Steps
- Test against synthetic Parquet fixtures covering dictionary hit/miss, `PLAIN` fallback hit, Bloom filter skip, and `metrics=none`.
- Run `PYTHONPATH=src python3 -m unittest discover -s tests -v`.
