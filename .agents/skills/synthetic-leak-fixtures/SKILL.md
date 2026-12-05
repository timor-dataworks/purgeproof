---
name: synthetic-leak-fixtures
description: >-
  Procedure for creating deterministic, zero-PII-real, offline synthetic Apache
  Iceberg and Delta Lake leak fixtures (un-purged DVs, truncate(16) manifest
  bounds, Delta _sidecars and commitInfo leaks, inverted delete bounds, mock S3
  noncurrent versions) for automated Python integration testing without cloud
  accounts. Activate when adding or updating tests in fixtures/ or tests/.
---

# Synthetic Leak Fixtures Skill

Use this skill whenever adding test coverage for a new leak vector in `fixtures/` or `tests/`.

## Rules for Test Data
1. **100% Synthetic Identities Only:** Use deterministic RFC 2606 / synthetic values (`anna.mueller.test001@example.invalid`, `DE00TEST00000000000001`, UUIDs `00000000-0000-4000-8000-000000000001`). Never commit real personal data.
2. **Deterministic & Self-Contained:** Fixtures must run completely offline via `purgeproof.storage.local.LocalStorage` with zero AWS/Azure/GCP credentials.

## Required Fixture Matrix (Build One Per Leak Vector)

| Fixture ID | Format | Intentional Leak Injected | Expected `PurgeProof` Finding |
| :--- | :--- | :--- | :--- |
| `fx_iceberg_truncate16` | Iceberg v2 | Erased email appears in Avro `lower_bounds` (`anna.mueller.tes`) and incremented `upper_bounds`. | `ICEBERG_MANIFEST_BOUNDS_LEAK` (`HIGH`) |
| `fx_iceberg_inverted_del` | Iceberg v2 | Position-delete manifest `file_path` has `lower_bound > upper_bound` (ClickHouse `#118113`). | `INVERTED_DELETE_MANIFEST_BOUNDS` (`CRITICAL`) |
| `fx_iceberg_active_dv` | Iceberg v3 | Active Puffin Deletion Vector suppresses row logically while raw Parquet still contains subject bytes. | `LOGICAL_ONLY_NOT_PURGED` (`HIGH`) |
| `fx_delta_log_30d` | Delta 3.x | `VACUUM`ed table still holds subject email in `_delta_log/00000000000000000001.json` `add.stats.minValues` and `commitInfo.operationParameters.predicate`. | `DELTA_LOG_RETENTION_RETAINS_STATS` + `DELTA_COMMIT_INFO_PREDICATE_LEAK` (`HIGH`) |
| `fx_delta_v2_sidecar` | Delta 4.x | V2 checkpoint stores `AddFile` `minValues`/`maxValues` inside `_delta_log/_sidecars/*.parquet`. | `DELTA_SIDECAR` finding (`HIGH`) |
| `fx_delta_lc_8082` | Delta 4.x | Liquid Clustered table with `REORG` commit (`numAddedFiles=0, numRemovedFiles=0`) and active `deletionVector`. | `LIQUID_CLUSTERING_REORG_NOOP_RISK` (`CRITICAL`) |
| `fx_parquet_metrics_none` | Parquet | Table with `metrics=none` + dictionary-encoded PII column containing target subject. | `PARQUET_ACTIVE_RESIDUAL` (`CRITICAL`) via Dictionary-Page-First scan |
| `fx_clean_purged` | Iceberg & Delta | Fully rewritten, expired, and clean fixture. | `0` findings (`CLEAN_ZERO_RESIDUAL`) |

## Validation Steps
- Run `PYTHONPATH=src python3 -m unittest discover -s tests -v` (or `uv run pytest`).
