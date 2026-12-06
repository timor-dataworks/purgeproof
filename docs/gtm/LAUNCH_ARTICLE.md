# 6 Ways `DELETE` + `VACUUM` Still Leave Erased GDPR Data in Your Iceberg & Delta Lakehouse

*Engineering deep-dive for `r/dataengineering`, Hacker News (`Show HN`), and DACH Data Engineering LinkedIn.*

---

## Full Technical Article (Blog / Substack / Dev.to / LinkedIn Article)

Most GDPR Article 17 (Right to Erasure) pipelines on modern lakehouses end with the same three lines:

```sql
DELETE FROM prod.customers WHERE email = 'anna.mueller@example.invalid';
-- Iceberg: expire_snapshots(...)
-- Delta:   VACUUM prod.customers RETAIN 0 HOURS;
```

Then the pipeline runs `SELECT COUNT(*) FROM prod.customers WHERE email = ...`, sees `0`, and closes the DSAR ticket.

**`0` rows returned by SQL does not mean the customer's bytes are gone from storage.**

When we audited Apache Iceberg (v2/v3), Delta Lake (3.x/4.x), and cloud object-storage layers across AWS S3, Azure ADLS Gen2 / Fabric OneLake, and GCS, we found six recurring places where erased personal data survives `DELETE` + `VACUUM` / `expire_snapshots` — silently, for weeks, months, or forever.

---

### 1. Logical Deletes ≠ Physical Scrub (and Liquid Clustering `delta-io/delta #8082`)

On modern Merge-on-Read (MoR) tables, `DELETE` rarely rewrites the underlying Parquet file:
- **Iceberg v2/v3** writes position delete files, equality delete files, or v3 Puffin Deletion Vectors (`deletion-vector-v1`). The erased customer's raw UTF-8 bytes sit untouched inside the original Parquet file until `rewrite_data_files` compacts them out.
- **Delta Lake 3.x/4.x** writes Deletion Vectors (`.bin` roaring bitmaps). `VACUUM` does **not** rewrite DV-backed Parquet files — you must run `REORG TABLE ... APPLY (PURGE)` first.
- Worse, production engine bugs silently break even explicit purge jobs:
  - **`delta-io/delta #8082`:** On Liquid Clustered Delta tables, `REORG TABLE ... APPLY (PURGE)` can commit with `numAddedFiles=0, numRemovedFiles=0` while active DVs remain untouched.
  - **ClickHouse `#118113`:** Corrupted position-delete manifests can record inverted `file_path` bounds (`field_id=2147483546`, `lower_bound > upper_bound`), causing query engines to skip delete files and resurrect rows.
  - **`apache/iceberg #18618`:** Equality deletes targeting `fixed[N]` columns (such as `fixed[16]` UUIDs) can fail to apply cleanly.

---

### 2. Iceberg Avro Manifests Leak `truncate(16)` PII Prefixes Verbatim

By default, Iceberg sets `write.metadata.metrics.default = truncate(16)`. Every Avro manifest (`*.avro`) stores `lower_bounds` and `upper_bounds` (`map<int, binary>` keyed by immutable `field_id`) containing the first 16 Unicode scalar values of every string column — e.g. `anna.mueller@gma` in `lower_bounds` and the Unicode code-point-incremented `anna.mueller@gmb` in `upper_bounds`.

Two common traps:
1. Setting `write.metadata.metrics.column.email = 'none'` is **prospective only** — existing Avro manifests and historical Manifest Lists (`snap-*.avro`) retain old bounds until `rewrite_manifests` + `expire_snapshots` run.
2. `write.metadata.delete-after-commit.enabled` defaults to **`false`**, leaving up to 100 historical `v*.metadata.json` files on object storage. And any forgotten non-`main` branch or tag (`refs`) silently pins old snapshots indefinitely (and silently aborts AWS S3 Tables managed snapshot expiry).

---

### 3. Delta `VACUUM` Never Touches `_delta_log/` — Including V2 `_sidecars/` & `commitInfo`

In Delta Lake, **`VACUUM` never deletes `_delta_log/`**. Three separate log artifacts preserve erased PII for `delta.logRetentionDuration` (default **30 days**, or indefinitely on low-write tables that don't trigger checkpoint cleanup):
1. `_delta_log/*.json`: `AddFile.stats` records `minValues` and `maxValues` for the first 32 columns by default.
2. `_delta_log/*.checkpoint.parquet` and **Delta 4.x V2 `_delta_log/_sidecars/*.parquet`**: carry `AddFile` min/max stats inside Parquet sidecar files.
3. **`commitInfo.operationParameters.predicate`:** If your erasure pipeline ran `DELETE FROM t WHERE email = 'anna.mueller@...'`, the literal email address sits in plain JSON inside `_delta_log/` even after `VACUUM`.

---

### 4. AWS S3 Versioning Turns `VACUUM` into a Permanent Shadow Copy

On any versioned AWS S3 or S3-compatible bucket (Hetzner, STACKIT, OVH, Ceph RGW, MinIO), `expire_snapshots` / `VACUUM` issues `DeleteObject`. S3 creates a **Delete Marker** (`IsLatest=true`) and quietly keeps the full Parquet file readable forever as a noncurrent version (`IsLatest=false`) unless an explicit `NoncurrentVersionExpiration` lifecycle rule exists.

Even native DSPM tools miss this — Amazon Macie explicitly scans only the latest object version.

---

### 5. Azure ADLS Gen2 (HNS), Fabric OneLake & GCS Have Completely Different Shadow-Retention Rules

A surprising number of compliance checklists copy AWS S3 assumptions onto Azure and GCP:
- **Azure ADLS Gen2 (Hierarchical Namespace):** **Blob Versioning is not supported on HNS accounts.** Shadow retention comes from **Blob Soft Delete & Container Soft Delete**.
- **Microsoft Fabric OneLake:** Ships with a **7-day default file soft-delete** with **no manual hard-purge API** for already soft-deleted files.
- **Google Cloud Storage (GCS):** Ships with a **7-day default Soft Delete policy** and **explicitly forbids early permanent deletion** of already soft-deleted generations. You cannot force-purge them; you must document exact `hard_delete_time` UTC expiry for current audits and run `--clear-soft-delete` for future erasures.

---

### 6. Why Nobody Scans 50 TB of `metrics=none` Parquet Files (and How Dictionary-Page-First Fixes the Physics)

Once you fix metadata leaks (`write.metadata.metrics.column.email = 'none'`), you lose manifest min/max pruning. Naively downloading 50 TB of wide 32-column Parquet files across 250,000 files takes ~5 hours on a 25 Gbps VPC node — or requires spinning up an expensive Spark cluster.

You don't need Spark or full-file downloads. **PurgeProof** uses a **4-tier zero-false-negative byte-range ladder** over `ReadOnlyStorage.get_range` + PyArrow C++:

1. **Tier 1 — Conservative Manifest & Time-Window Prune:** Never skips when bounds are missing or ambiguous.
2. **Tier 2 — Footer-Only Range GET + Native Parquet Split Block Bloom Filter (`XXH64`):** Skips definite negative high-cardinality `PLAIN` row groups without touching data pages.
3. **Tier 3 — Streaming Dictionary-Page-First Scan:** Reads `ColumnMetaData.encoding_stats` (Thrift field `13`) from the cached footer to verify **zero `PLAIN` fallback data pages**, fetches **only** `[dictionary_page_offset .. data_page_offset)` via `get_range`, and short-circuits clean row groups with **zero false negatives**.
4. **Tier 4 — Single-Column Data Page Fallback:** Reads only the targeted PII column chunk (`~3%` of a wide table) for `PLAIN` row groups or dictionary hits.

---

### Real Measured Benchmark (`16.09 GiB` Local Multi-Table Run)

On a 32-column wide Iceberg v3 table (`metrics=none`, 24.01M rows, `13.22 GiB`, planted dictionary hit + `PLAIN` fallback hit + orphan file + manifest leaks):

| Scan Strategy | Bytes Read (% of Table) | Wall-Clock (Speedup) | Effective Throughput | Isolated Peak RSS | 100% Recall |
| :--- | ---: | ---: | ---: | ---: | :---: |
| Naive Full-File Scan (all 32 cols) | `13,535.2 MiB` (`100%`) | `6.256s` (`1.0x`) | `2.11 GiB/s` | — | `PASS` |
| Column-Only Range Scan (Tier 4) | `23.8 MiB` (`0.18%`) | `3.450s` (`1.8x`) | `3.83 GiB/s` | — | `PASS` |
| **PurgeProof 4-Tier (Dict-Page-First)** | **`17.9 MiB` (`0.13%`)** | **`0.435s` (`14.4x`)** | **`30.41 GiB/s` (`55.2M rows/s`)** | **`95.1 MiB`** | **`PASS`** |

On high-cardinality `PLAIN`-encoded files with native PyArrow Split Block Bloom Filters (`1.81 GiB`, 3.2M rows): **`8.7 MiB` (`0.47%`) in `0.088s` (`9.7x` faster, `100%` recall)**.

Extrapolated to a **50 TB S3 `eu-central-1` lakehouse** (modeling both 25 Gbps bandwidth and `~20 ms` S3 per-GET RTT): **`~1.5–2.5 minutes`** on 1 In-VPC node (`~$0.20` in S3 GETs, `$0` data transfer, `< 250 MiB` RSS) — vs `~4.5–5.0 hours` for a naive full scan.

---

### Introducing PurgeProof (Apache 2.0)

I built **PurgeProof** as a **strictly read-only, Spark-free Python CLI** (`pyarrow`, `fastavro`, `cryptography`):
- **Zero mutation liability:** No `put`, `delete`, or `write` methods exist anywhere in the storage layer.
- **Zero raw PII in outputs:** Reports, surgical SQL/CLI plans, and offline Ed25519 Art. 17 receipts contain only SHA-256 subject digests.
- **Runs 100% air-gapped inside your EU VPC** (Python package, non-root `--read-only --network none` Docker image, and Kubernetes Helm CronJob).

```bash
uv sync --extra dev --extra parquet
uv run purgeproof lint s3://your-bucket/warehouse/customers --pii-columns email,iban
```

Repo & full benchmark methodology: https://github.com/timor-dataworks/purgeproof

---

## Short-Form Distribution Posts

### Hacker News (`Show HN`)
**Title:** `Show HN: PurgeProof – Read-only, Spark-free GDPR Art. 17 verifier for Iceberg & Delta`

**Body:**
> Most GDPR Right-to-Erasure jobs on Iceberg and Delta run `DELETE` + `VACUUM` / `expire_snapshots`, verify `SELECT COUNT(*) = 0`, and close the ticket. In reality, erased PII still lingers in 6 places: active MoR/Deletion Vectors (plus bugs like `delta-io/delta #8082` and `ClickHouse #118113`), Iceberg Avro `truncate(16)` manifest bounds, Delta `_delta_log/` JSON + V2 `_sidecars/*.parquet` + literal `commitInfo` DELETE predicates (`VACUUM` never cleans `_delta_log`), and S3 noncurrent object versions / ADLS Gen2 & GCS soft-delete windows.
>
> I built PurgeProof (Apache 2.0, Python + PyArrow/fastavro/cryptography) to verify physical zero-residual erasure without Spark and without any write/delete permissions.
>
> The interesting engineering trick is a 4-tier byte-range Parquet scanner: we parse Thrift `ColumnMetaData.encoding_stats` (field 13) straight from the footer to verify a column chunk has zero `PLAIN` fallback pages, then fetch only `[dictionary_page_offset .. data_page_offset)` via `get_range` (or native Split Block Bloom Filter ranges via pure-Python XXH64 for `PLAIN` high-cardinality columns). On a 13.22 GiB wide 32-column Iceberg table (`metrics=none`, 24M rows), it reads 17.9 MiB (0.13%), finishes in 0.435s (14.4x faster than full scan) at 95.1 MiB peak RSS with 100% recall across planted dict, `PLAIN`, orphan, and metadata needles, and emits zero raw PII (SHA-256 digests + offline Ed25519 receipts).
>
> Happy to answer questions on Parquet internals, Iceberg/Delta forensic edge cases, or EU GDPR Art. 17 mechanics.

### `r/dataengineering`
**Title:** `6 ways DELETE + VACUUM still leave erased GDPR PII in Iceberg/Delta (and a read-only, Spark-free verifier I built)`

**Body:** Use the 6-point technical breakdown + benchmark table above, ending with an open question: *"How are your teams currently proving physical Art. 17 erasure across `_delta_log/_sidecars`, Iceberg Avro manifests, and S3 versioning during audits?"*

### DACH LinkedIn (German)
> **„SELECT COUNT(*) = 0“ beweist unter DSGVO Art. 17 leider nicht, dass Kundendaten im Lakehouse physisch gelöscht wurden.**
>
> In fast jedem Iceberg- oder Delta-Lake-Setup nach `DELETE` + `VACUUM` / `expire_snapshots` bleiben gelöschte Daten an bis zu 6 Stellen liegen:
> 1. Aktive Deletion Vectors / Puffin DVs (inkl. `delta-io/delta #8082` No-Op bei Liquid Clustering)
> 2. Iceberg Avro-Manifeste (`truncate(16)` speichert E-Mail-/IBAN-Präfixe im Klartext)
> 3. Delta `_delta_log/` & V2 `_sidecars/*.parquet` + `commitInfo`-DELETE-Prädikate (`VACUUM` fasst `_delta_log` nie an)
> 4. AWS/EU-S3 Versioning (Noncurrent Versions hinter Delete Markers)
> 5. Azure ADLS Gen2 / OneLake & GCS 7-Tage Soft-Delete-Fenster
> 6. Verwaiste Parquet-Dateien ohne `remove_orphan_files`
>
> Deshalb habe ich **PurgeProof** (Apache 2.0) gebaut: ein rein lesendes, Spark-freies Python-CLI für In-VPC / Air-Gapped-Umgebungen — ohne Write/Delete-Rechte, ohne rohe PII in Logs oder signierten Ed25519-Nachweisen.
>
> Im Benchmark auf einer 13,22 GiB großen 32-Spalten-Iceberg-Tabelle (`metrics=none`, 24 Mio. Zeilen): **0,435s Laufzeit, 0,13 % gelesene Bytes (17,9 MiB), 95,1 MiB RAM, 100 % Trefferquote** (inkl. `PLAIN`-Fallback und nativer Parquet Bloom Filter).
>
> Wie prüft ihr heute im Data-Engineering-Team oder mit eurem DSB die physische Löschung nach Art. 17? (Link zum Repo + Benchmarks im ersten Kommentar.)
