# ADR-002: 4-Tier Dictionary-Page-First Parquet Byte-Range Scanning

- **Status:** Accepted
- **Date:** 2026-12-04

## Context
Fixing Iceberg/Delta metadata PII leaks by setting `write.metadata.metrics.column.<pii> = 'none'` (or excluding PII from Delta `dataSkippingStatsColumns`) eliminates manifest min/max pruning. Similarly, unsorted UUIDs or email addresses span the full lexicographic range inside almost every Parquet file and every `ColumnIndex` page. Naively downloading 50 TB of wide Parquet files across 250,000 files takes ~5 hours on a 25 Gbps VPC node.

## Decision
Implement a **4-tier zero-false-negative byte-range scanner** in `purgeproof-core::parquet_scan`:
1. **Tier 1 (Manifest & Time-Window Prune):** Skip files strictly outside valid manifest/partition bounds or customer-supplied subject lifetime windows.
2. **Tier 2 (Footer & Split Block Bloom Filter):** Fetch only the Parquet footer; if a Split Block Bloom Filter exists for the target PII column, fetch only the Bloom range and skip definite negatives.
3. **Tier 3 (Dictionary-Page-First Scan):** Fetch only `[dictionary_page_offset .. data_page_offset)` for the PII column. If zero target values exist in the dictionary and all data pages in the row group are dictionary-encoded, skip the entire column chunk with **zero false negatives**.
4. **Tier 4 (Targeted Column Data-Page Fallback):** Fetch only the PII column's data pages (~3% of a wide table) for `PLAIN`-encoded row groups or dictionary hits.

## Consequences
- **Positive:** Cuts 50 TB unsorted-UUID verification from ~5 hours (`50 TB`) down to **~1–2 minutes (`150–300 GB`, `~$0.22` in `eu-central-1` S3 GETs)** with zero Spark clusters and zero false negatives.
- **Trade-off:** Requires strict bounded concurrency (Tokio semaphore) and careful verification of column-chunk encoding flags (`RLE_DICTIONARY`/`PLAIN_DICTIONARY` vs `PLAIN` fallback pages) to guarantee zero false negatives.
