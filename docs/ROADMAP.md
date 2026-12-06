# PurgeProof Public Roadmap

`PurgeProof` is an Apache 2.0, strictly read-only, Spark-free Python engine verifying GDPR Art. 17 physical erasure across **Apache Iceberg** and **Delta Lake** storage layers.

## Shipped (`v0.1.x`)

- **Table Posture Linting (`purgeproof lint`):** Iceberg v1–v3 metadata JSON, Avro Manifest Lists & Manifests (by `field_id`), v2 position/equality deletes, v3 Puffin DVs, ClickHouse `#118113`, `apache/iceberg #18618`, Delta `_delta_log/*.json`, `.checkpoint*.parquet`, V2 `_sidecars/*.parquet`, `commitInfo` DELETE predicates, Liquid Clustering `delta-io/delta #8082`, and `delta-io/delta #4838`.
- **4-Tier Zero-False-Negative Parquet Scanner (`purgeproof verify`):** Conservative Tier 1 manifest/time-window prune → Tier 2 Footer & Native Parquet Split Block Bloom Filter (`XXH64`) → Tier 3 Streaming Dictionary-Page-First (`encoding_stats` Thrift guard) → Tier 4 Single-Column Data Page fallback.
- **Hybrid Cloud Shadow-Retention Sweeper:** AWS S3 & EU Sovereign S3 (targeted `list_object_versions` + S3 Inventory Parquet), AWS S3 Tables (`--table-s3` opaque boundary), Azure ADLS Gen2 HNS / Fabric OneLake Soft Delete, and Google Cloud Storage Soft Delete.
- **Surgical Minimal Remediation Planner (`purgeproof plan`):** Declarative `markdown`, `sql`, `shell`, and `json` scripts targeting only affected files & versions.
- **Offline Ed25519 Receipts & Integrations:** Canonical JSON + SHA-256 + air-gapped Ed25519 receipts, auditor bundles, Airflow & Dagster post-DSAR gates, Kertos / heyData / DataGuard / Ethyca Fides zero-PII evidence adapters, and hardened non-root Docker / Helm CronJob packaging.
- **Verified Multi-GB Benchmarks & 5-Layer Zero-Mutation Tests:** `13.22 GiB` wide Iceberg scanned in `0.435s` (`0.13%` I/O, `95.1 MiB` isolated RSS, `100%` recall, `0` raw PII).

## Next Milestones (`v0.2.x`+)

- **Read-Only Multi-Catalog Discovery:** Native `--catalog rest|polaris|lakekeeper|glue|unity` namespace & warehouse sweeps without passing raw bucket prefixes.
- **Printable DPO Audit Certificates (HTML/PDF):** Self-contained zero-PII GDPR Art. 17 compliance certificates rendered directly from verified `SignedReceipt` bundles.
- **Live Cloud & Real-Engine E2E Parity Suite:** Automated integration tests against PyIceberg, DuckDB, and live S3-compatible (MinIO / EU S3) endpoints.
- **Expanded Format Support:** Iceberg v3 deletion-vector bitmap row-level cross-checking and Apache Hudi metadata timeline auditing.

For architecture reviews or enterprise diagnostics, contact [timor@timor-dataworks.com](mailto:timor@timor-dataworks.com) or visit [purgeproof.timor-dataworks.com](https://purgeproof.timor-dataworks.com).
