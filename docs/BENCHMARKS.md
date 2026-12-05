# PurgeProof Real-World Large-Dataset Benchmarks & Verification Proof

Empirical proof of PurgeProof's claimed I/O reduction, scan throughput, bounded RSS memory (`< 1.5 GiB`), zero-false-negative recall, and zero-raw-PII GDPR Art. 17 compliance across multi-gigabyte **Apache Iceberg v2/v3**, **Delta Lake 4.x**, **native Parquet Split Block Bloom Filter**, and **S3 shadow-retention** workloads.

## Methodology & Reproducibility

Every workload uses **100% synthetic RFC 2606 (`@example.invalid`) / `DE00TEST...`** data on a realistic **32-column wide enterprise schema** (4 PII/key columns + 28 high-entropy numeric, categorical, and telemetry payload columns, Snappy-compressed) with `write.metadata.metrics.default = 'none'` (zero manifest min/max pruning).

Planted GDPR Art. 17 leak needles verified on every run (`100%` recall required, `0` false negatives allowed):
1. **Dictionary-encoded active Parquet residual** (`metrics=none`, 1 file out of `N`)
2. **`PLAIN`-encoded fallback Parquet residual** (`use_dictionary=False`, proving Tier 3 never skips `PLAIN` pages)
3. **Unreferenced orphan Parquet residual** (detected under `LeakLayer.ORPHAN_FILE`)
4. **Iceberg metadata leaks:** `truncate(16)` Avro manifest bounds leak, ClickHouse `#118113` inverted delete bounds, and Iceberg v3 Puffin Deletion Vector
5. **High-cardinality `PLAIN` + native PyArrow Split Block Bloom Filter hit** (proving Tier 2 Bloom pruning skips clean high-cardinality files while catching planted hits)
6. **Delta Lake 4.x leaks:** V2 `_delta_log/_sidecars/*.parquet` PII stats, `commitInfo` DELETE predicate, Liquid Clustering `delta-io/delta #8082` stall, active DV, active residual, and un-vacuumed orphan residual
7. **Cloud shadow retention:** 100k–500k-row S3 Inventory Parquet sweep (5 planted noncurrent Parquet versions) + versioned `moto` S3 bucket sweep (20 hidden noncurrent Parquet versions → surgical purge → `CLEAN_ZERO_RESIDUAL`)
8. **Art. 17 cryptographic proof:** Air-gapped Ed25519 receipt sign/verify + byte-level zero-raw-PII verification across JSON report, Markdown/SQL/Shell plans, signed receipt, auditor bundle, and all 4 GRC payloads (Kertos, heyData, DataGuard, Ethyca Fides)

### Reproduce Locally

```bash
uv sync --extra dev --extra parquet
make benchmark        # ~4.5 GiB standard workload (~15s)
make benchmark-large  # ~16.1 GiB large workload (~45s)
```

---

## Executive Summary (`standard` vs `large`)

| Metric | `standard` (4.47 GiB total) | `large` (16.09 GiB total) | Architecture Target |
| :--- | ---: | ---: | :--- |
| **Iceberg Wide 32-Col Table** | `3.53 GiB` (`6.41M` rows) | `13.22 GiB` (`24.01M` rows) | Wide table, `metrics=none` |
| **PurgeProof Bytes Read** | **`5.2 MiB` (`0.14%`)** | **`17.9 MiB` (`0.13%`)** | `< 1%` of table bytes |
| **PurgeProof Scan Wall-Clock** | **`0.135s` (`15.6x` vs naive)** | **`0.435s` (`14.4x` vs naive)** | Spark-free sub-second/GiB |
| **Effective Table Throughput** | **`26.08 GiB/s` (`47.4M rows/s`)** | **`30.41 GiB/s` (`55.2M rows/s`)** | Zero full-file downloads |
| **Native Bloom (`PLAIN`) Speedup** | **`0.031s` (`8.4x` · `0.59%` I/O)** | **`0.088s` (`9.7x` · `0.47%` I/O)** | Zero false negatives |
| **PurgeProof Isolated Peak RSS** | **`90.8 MiB`** | **`95.1 MiB`** | `< 1,536 MiB` (`PASS`) |
| **500k-Row S3 Inventory Sweep** | `0.049s` (`100k` rows) | **`0.266s` (`500k` rows)** | Bulk multi-TB sweep |
| **Planted Needle Recall & Zero PII** | **`100%` Recall · `0` Raw PII** | **`100%` Recall · `0` Raw PII** | Zero false negatives |

### Estimated Production Execution Times on AWS S3 (In-VPC `eu-central-1`)

Modeled directly from our `large`-scale measurements (`0.132%` I/O ratio, `~2.01` range GETs/file for Dictionary-Page-First; `0.47%` I/O ratio, `~2.08` GETs/file for `PLAIN` + native Bloom Filters) assuming a single In-VPC EC2 node (`25 Gbps` NIC via S3 VPC Gateway Endpoint @ `$0/GB`), `200 MB` avg Parquet file size, `20 ms` median same-region S3 range-GET RTT, and `64`–`128` concurrent workers across partitioned S3 prefixes (`5,500 GET/s` per prefix):

| S3 Lakehouse Size (Parquet Files) | Naive Full-File S3 Scan (`100%` I/O) | PurgeProof Bytes Read (`0.13%–0.6%` I/O) | S3 Range GETs (API Cost) | **PurgeProof Est. Wall-Clock (1 Node)** |
| :--- | ---: | ---: | ---: | ---: |
| **1 TB** (`5,000` files) | `~5.5 min` | `~1.4–6 GiB` | `~10,050` (`<$0.01`) | **`~3–6 sec`** (`concurrency=64`) |
| **10 TB** (`50,000` files) | `~55 min` | `~14–60 GiB` | `~100,500` (`~$0.04`) | **`~30–45 sec`** (`concurrency=64`) |
| **50 TB** (`250,000` files) | `~4.5–5.0 hrs` | `~68–300 GiB` | `~502,000` (`~$0.20`) | **`~1.5–2.5 min`** (`~1 min` @ `128`) |
| **200 TB** (`1,000,000` files) | `~18–20 hrs` | `~270–1,200 GiB` | `~2,010,000` (`~$0.80`) | **`~5–8 min`** (`concurrency=128`) |

> **Additional S3 workloads (measured ratios):**
> - **High-Cardinality `PLAIN` + Native Bloom Filter (50 TB):** `~240 GiB` read, `~520k` GETs (`~$0.21`), **`~2–3 min`** on 1 node.
> - **Targeted S3 Shadow-Retention Sweep (`list_object_versions` on 5,000 removed files):** `< 10 MiB` transferred, `~$0.01`, **`< 2 sec`**.
> - **Bandwidth vs. RTT note:** On S3, `PurgeProof` is **GET-RTT bound rather than bandwidth bound** (on 50 TB, raw 25 Gbps transfer of `68 GiB` takes only `~23s`; total wall-clock is `~1.5–2.5 min` at `64` workers due to `~20 ms` S3 per-GET RTT). Increasing `--max-concurrency` to `128` across partitioned prefixes cuts 50 TB wall-clock to `~1 min` while keeping RSS `< 250 MiB`.

---

## Scale: `standard` (3.53 GiB Iceberg + 0.54 GiB Bloom PLAIN + 0.40 GiB Delta)

- **Executed:** `2026-12-05T07:20:19.476491+00:00` · `Darwin arm64 · Python 3.14.6` (`10` CPUs)
- **Dataset Generation Time:** `9.98s`
- **PurgeProof Isolated Peak RSS:** `90.8 MiB` (invariant `< 1,536 MiB`: `PASS`; combined harness+generator+naive RSS: `1849.7 MiB`)

### 1. Wide 32-Column Iceberg Lakehouse (`65` files · `6,410,000` rows · `3.53 GiB`, `metrics=none`)

| Scan Strategy | Bytes Read (% of Table) | Range GETs | Wall-Clock (Speedup) | Effective Throughput | Pruned (Bloom / Dict / Data-Page) | 100% Recall |
| :--- | ---: | ---: | ---: | ---: | :---: | :---: |
| Naive Full-File Scan (all 32 cols) | `3614.5 MiB` (`100.00%`) | `65` | `2.115s` (`1.0x`) | `1.67 GiB/s` (`3.0M rows/s`) | `0` / `0` / `65` | `PASS` |
| Column-Only Range Scan (Tier 4) | `6.7 MiB` (`0.19%`) | `130` | `0.900s` (`2.4x`) | `3.92 GiB/s` (`7.1M rows/s`) | `0` / `0` / `65` | `PASS` |
| PurgeProof 4-Tier (Dict-Page-First) | `5.2 MiB` (`0.14%`) | `132` | `0.135s` (`15.6x`) | `26.08 GiB/s` (`47.4M rows/s`) | `0` / `62` / `3` | `PASS` |

### 2. High-Cardinality `PLAIN`-Encoded Table with Native Parquet Split Block Bloom Filters (`16` files · `960,000` rows · `0.54 GiB`)

| Scan Strategy | Bytes Read (% of Table) | Range GETs | Wall-Clock (Speedup) | Effective Throughput | Pruned (Bloom / Dict / Data-Page) | 100% Recall |
| :--- | ---: | ---: | ---: | ---: | :---: | :---: |
| Naive Full-File Scan (all 32 cols) | `556.6 MiB` (`100.00%`) | `16` | `0.259s` (`1.0x`) | `2.10 GiB/s` (`3.7M rows/s`) | `0` / `0` / `16` | `PASS` |
| PurgeProof Tier 2 (Native Bloom Filter) | `3.3 MiB` (`0.59%`) | `33` | `0.031s` (`8.4x`) | `17.55 GiB/s` (`31.0M rows/s`) | `15` / `0` / `1` | `PASS` |

### 3. Delta Lake 4.x, Cloud Shadow Retention & Art. 17 Compliance Proof

| Verification Check | Measured Result | Status |
| :--- | :--- | :---: |
| Delta 4.x (`408.8 MiB`: V2 `_sidecars`, `commitInfo`, LC `#8082`, orphan + active Parquet) | `0.033s` · `7` findings | `PASS` |
| Bulk S3 Inventory Parquet sweep (`100,000` rows, 5 planted noncurrent versions) | `0.049s` · `5/5` found | `PASS` |
| Versioned `moto` S3 targeted sweep (20 hidden noncurrent Parquet versions → surgical purge → CLEAN) | `0.016s` | `PASS` |
| Air-gapped Ed25519 receipt sign/verify + Zero raw PII across JSON/MD/SQL/Shell/Bundle/4 GRC payloads | Receipt valid=`True` · Zero PII=`True` | `PASS` |

### 4. Extrapolated 50 TB `eu-central-1` VPC Economics (from Measured I/O Ratio)

- **Measured I/O Ratio (`bytes_read / table_bytes`):** `0.144%`
- **Projected 50 TB Bytes Transferred (Same-Region VPC `$0/GB`):** `~73.5 GiB`
- **Projected S3 GET Requests (`250,000` files @ 200 MB avg):** `507,692` (`~$0.20`)
- **Projected Network Transfer Time @ 25 Gbps VPC Node:** `~25.3s` (`~0.42 min`)

---

## Scale: `large` (13.22 GiB Iceberg + 1.81 GiB Bloom PLAIN + 1.06 GiB Delta)

- **Executed:** `2026-12-05T07:21:08.223318+00:00` · `Darwin arm64 · Python 3.14.6` (`10` CPUs)
- **Dataset Generation Time:** `35.61s`
- **PurgeProof Isolated Peak RSS:** `95.1 MiB` (invariant `< 1,536 MiB`: `PASS`; combined harness+generator+naive RSS: `1869.2 MiB`)

### 1. Wide 32-Column Iceberg Lakehouse (`241` files · `24,010,000` rows · `13.22 GiB`, `metrics=none`)

| Scan Strategy | Bytes Read (% of Table) | Range GETs | Wall-Clock (Speedup) | Effective Throughput | Pruned (Bloom / Dict / Data-Page) | 100% Recall |
| :--- | ---: | ---: | ---: | ---: | :---: | :---: |
| Naive Full-File Scan (all 32 cols) | `13535.2 MiB` (`100.00%`) | `241` | `6.256s` (`1.0x`) | `2.11 GiB/s` (`3.8M rows/s`) | `0` / `0` / `241` | `PASS` |
| Column-Only Range Scan (Tier 4) | `23.8 MiB` (`0.18%`) | `482` | `3.450s` (`1.8x`) | `3.83 GiB/s` (`7.0M rows/s`) | `0` / `0` / `241` | `PASS` |
| PurgeProof 4-Tier (Dict-Page-First) | `17.9 MiB` (`0.13%`) | `484` | `0.435s` (`14.4x`) | `30.41 GiB/s` (`55.2M rows/s`) | `0` / `238` / `3` | `PASS` |

### 2. High-Cardinality `PLAIN`-Encoded Table with Native Parquet Split Block Bloom Filters (`40` files · `3,200,000` rows · `1.81 GiB`)

| Scan Strategy | Bytes Read (% of Table) | Range GETs | Wall-Clock (Speedup) | Effective Throughput | Pruned (Bloom / Dict / Data-Page) | 100% Recall |
| :--- | ---: | ---: | ---: | ---: | :---: | :---: |
| Naive Full-File Scan (all 32 cols) | `1853.7 MiB` (`100.00%`) | `40` | `0.849s` (`1.0x`) | `2.13 GiB/s` (`3.8M rows/s`) | `0` / `0` / `40` | `PASS` |
| PurgeProof Tier 2 (Native Bloom Filter) | `8.7 MiB` (`0.47%`) | `83` | `0.088s` (`9.7x`) | `20.63 GiB/s` (`36.5M rows/s`) | `37` / `0` / `3` | `PASS` |

### 3. Delta Lake 4.x, Cloud Shadow Retention & Art. 17 Compliance Proof

| Verification Check | Measured Result | Status |
| :--- | :--- | :---: |
| Delta 4.x (`1085.3 MiB`: V2 `_sidecars`, `commitInfo`, LC `#8082`, orphan + active Parquet) | `0.063s` · `7` findings | `PASS` |
| Bulk S3 Inventory Parquet sweep (`500,000` rows, 5 planted noncurrent versions) | `0.266s` · `5/5` found | `PASS` |
| Versioned `moto` S3 targeted sweep (20 hidden noncurrent Parquet versions → surgical purge → CLEAN) | `0.016s` | `PASS` |
| Air-gapped Ed25519 receipt sign/verify + Zero raw PII across JSON/MD/SQL/Shell/Bundle/4 GRC payloads | Receipt valid=`True` · Zero PII=`True` | `PASS` |

### 4. Extrapolated 50 TB `eu-central-1` VPC Economics (from Measured I/O Ratio)

- **Measured I/O Ratio (`bytes_read / table_bytes`):** `0.132%`
- **Projected 50 TB Bytes Transferred (Same-Region VPC `$0/GB`):** `~67.7 GiB`
- **Projected S3 GET Requests (`250,000` files @ 200 MB avg):** `502,075` (`~$0.20`)
- **Projected Network Transfer Time @ 25 Gbps VPC Node:** `~23.3s` (`~0.39 min`)
