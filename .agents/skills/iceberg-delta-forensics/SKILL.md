---
name: iceberg-delta-forensics
description: >-
  Binary and metadata forensic parsing rules for Apache Iceberg (v1-v3, Avro
  manifests, Manifest Lists, Puffin DVs, truncate(16) bounds) and Delta Lake
  (3.x/4.x _delta_log JSON, V2 _sidecars Parquet, commitInfo, Deletion Vectors).
  Activate whenever implementing or debugging Iceberg or Delta metadata parsers,
  bounds matchers, or delete-file integrity checks.
---

# Iceberg & Delta Lake Forensics Skill

Use this skill when writing or modifying code in `src/purgeproof/core/{iceberg.py,delta.py}` or `src/purgeproof/matcher.py`.

Detailed bug signatures and binary field layouts live in [references/format_leak_matrix.md](./references/format_leak_matrix.md).

## Mandatory Verification Checklist

### 1. Apache Iceberg (`v1` / `v2` / `v3`)
1. **Metadata History (`v*.metadata.json`):**
   - Check `write.metadata.delete-after-commit.enabled` (defaults to `false`, retaining up to `write.metadata.previous-versions-max = 100` old metadata JSON files).
   - Flag any active non-`main` branches or version tags (`refs`) pinning expired snapshots indefinitely.
2. **Manifest Lists (`snap-*.avro`) & Avro Manifests (`*.avro`) via `fastavro`:**
   - Inspect Manifest List `partitions` (`field_summary`) `lower_bound` / `upper_bound` bytes.
   - Decode manifest `lower_bounds` / `upper_bounds` (`map<int, binary>`) by **Iceberg `field_id`**, NOT column name (handles column renames).
   - Decode numeric types by **actual byte length** (4 bytes `int`/`float` vs 8 bytes `long`/`double`) to survive schema evolution type promotion.
   - Match UTF-8 strings using `purgeproof.matcher.string_may_exist_in_iceberg_bounds` and `bound_leaks_truncated_subject` (handles `truncate(N)` exact prefix on `lower_bounds` and incremented last Unicode code point on `upper_bounds`).
3. **Delete Files & Integrity Bugs:**
   - Treat ANY active v2 position delete, v2 equality delete, or v3 Puffin Deletion Vector referencing a data file as **`LOGICAL_ONLY_NOT_PURGED`** (underlying Parquet still contains raw bytes).
   - **ClickHouse #118113 Integrity Check:** Inspect delete-manifest `file_path` (`field_id = 2147483546`) `lower_bounds` and `upper_bounds`; if `lower > upper`, emit `CRITICAL: INVERTED_DELETE_MANIFEST_BOUNDS`.
   - Flag dangling equality delete files and `fixed[N]` equality deletes (`apache/iceberg #18618`).

### 2. Delta Lake (`3.x` / `4.x`)
1. **Transaction Log Persistence (`_delta_log/`):**
   - Remember `VACUUM` **never** deletes `_delta_log/*.json`, `.checkpoint.parquet`, or V2 `_sidecars/*.parquet`.
   - Parse `add.stats` (`minValues`/`maxValues`, first 32 columns by default) across ALL retained `*.json` commits, V1 `.checkpoint.parquet`, and **V2 `_delta_log/_sidecars/*.parquet`** via `pyarrow.parquet`.
   - Inspect `commitInfo.operationParameters.predicate` for literal PII strings.
2. **Deletion Vectors & Liquid Clustering (`delta-io/delta #8082`):**
   - Any `AddFile` with a non-null `deletionVector` means erased rows sit physically inside Parquet (`DELTA_ACTIVE_DELETION_VECTORS`).
   - If the table uses Liquid Clustering (`delta.clustering` domain metadata) AND retains active DVs after a `REORG` commit with `numAddedFiles=0, numRemovedFiles=0`, emit `CRITICAL: LIQUID_CLUSTERING_REORG_NOOP_RISK`.

## Validation Steps
- Add/update offline fixture tests in `tests/` covering positive leak detection and zero-false-negative bounds matching.
- Run `PYTHONPATH=src python3 -m unittest discover -s tests -v` (or `uv run pytest`).
