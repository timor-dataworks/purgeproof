# Changelog

All notable changes to `PurgeProof` are documented in this file.

## [0.1.1] - 2026-12-06

### Added
- Multi-arch (`linux/amd64`, `linux/arm64`) non-root Docker release workflow publishing to GHCR (`ghcr.io/timor-dataworks/purgeproof`) plus offline air-gapped `.docker.tar.gz` release tarball and `SHA256SUMS.txt`.
- 5-layer automated Zero-Mutation-Liability security test suite (`tests/test_zero_mutation_invariant.py`) covering static AST checks, protocol surface, OS read-only filesystem (`0555`/`0444`), runtime `moto` S3 read-only allowlist proxy, and IAM/Helm policies.
- Public OSS launch documentation (`SECURITY.md`, `CONTRIBUTING.md`, `docs/ROADMAP.md`).

## [0.1.0] - 2026-12-06

### Added
- **Phase 0 (`purgeproof lint`):**
  - Strictly read-only Apache Iceberg (v1–v3) forensic linter: `v*.metadata.json` history retention, `gc.enabled=false`, non-`main` refs, `truncate(16)` PII column metrics, Avro Manifest List & Manifest binary `field_id` parsing, active v2 position/equality deletes & v3 Puffin DVs (`LOGICAL_ONLY_NOT_PURGED`), ClickHouse `#118113` inverted delete-manifest bounds, and `apache/iceberg #18618` `fixed[N]` equality deletes.
  - Strictly read-only Delta Lake (3.x/4.x) forensic linter: `_delta_log/*.json`, `.checkpoint*.parquet`, V2 `_delta_log/_sidecars/*.parquet` PII stats, `commitInfo` DELETE literal predicate leaks, active Deletion Vectors, Liquid Clustering `delta-io/delta #8082` silent REORG no-op detection, and `delta-io/delta #4838` missing DV file detection.
  - Strictly read-only storage adapters for Local FS, AWS S3 & EU Sovereign S3 (Hetzner, STACKIT, OVH, Ceph, MinIO), AWS S3 Tables (`--table-s3` opaque boundary), Azure ADLS Gen2 HNS / Fabric OneLake Soft Delete, and GCS Soft Delete.
- **Phase 1 (`purgeproof verify`):**
  - 4-tier zero-false-negative Parquet byte-range scanner (`pyarrow` + `ReadOnlyStorage.get_range`): Manifest/Time-Window Prune → Footer & Native Parquet Split Block Bloom Filter (`XXH64`) → Streaming Dictionary-Page-First (`encoding_stats` Thrift guard) → Single-Column Data Page Fallback.
  - Zero-PII subject loader (newline, CSV `--subject-column`, and `--prehashed` SHA-256 mode) and un-vacuumed orphan Parquet detection.
- **Phase 2 (Cloud Shadow Retention & Surgical `purgeproof plan`):**
  - Hybrid targeted `list_object_versions(Prefix=...)` + column-projected S3 Inventory Parquet bulk sweeper; Azure HNS / OneLake and GCS soft-deleted Parquet sweeps with exact UTC expiry timestamps.
  - Declarative surgical minimal remediation planner emitting `markdown`, `sql`, `shell`, and `json` plans.
- **Phase 3 (Signed Art. 17 Receipts, Integrations & Air-Gapped Packaging):**
  - Offline canonical JSON + SHA-256 + Ed25519 receipt signing/verification (`purgeproof verify --receipt-out --bundle-out`, `purgeproof receipt keygen|sign|verify|export-grc`) and offline Ed25519 license validator (zero phone-home).
  - Zero-dependency Airflow & Dagster post-DSAR verification gate factories and German GRC zero-PII evidence adapters (`kertos`, `heydata`, `dataguard`, `fides`).
  - Hardened non-root Dockerfile and Kubernetes/Helm CronJob chart (`deploy/helm/purgeproof`).
- **Benchmarks (`benchmarks/` & `docs/BENCHMARKS.md`):**
  - Multi-GB real-world benchmark proof suite verified at `4.47 GiB` (`standard`) and `16.09 GiB` (`large`): `13.22 GiB` wide Iceberg scanned in `0.435s` (`0.13%` I/O, `30.41 GiB/s`, `95.1 MiB` isolated Peak RSS, `100%` recall, `0` raw PII).
