# Forensic Market, Hyperscaler & Technical Research Summary (Dec 2026)

*Distilled from the 3-agent live forensic verification conducted on December 4, 2026 across native formats, cloud hyperscalers, open-source repositories, DSPM/privacy-ops vendors, and EU GDPR Art. 17 enforcement.*

---

## 1. Why Native Formats & Hyperscalers Do Not Solve This (`0%` Verification Overlap)

| Platform | Native Execution Capabilities | Verified Blind Spots Solved by `PurgeProof` |
| :--- | :--- | :--- |
| **Apache Iceberg (v2/v3/v4) + Polaris / Lakekeeper** | `DELETE`, `rewrite_data_files`, `rewrite_manifests`, `expire_snapshots`, `remove_orphan_files`, `write.metadata.metrics.column.<col>=none` | `metrics=none` is prospective only (existing manifests & old snapshots retain `truncate(16)` bounds); `delete-after-commit` defaults to `false`; `expire_snapshots` leaves S3 noncurrent versions behind delete markers; zero post-erasure subject verification command. |
| **Delta Lake (3.x/4.x) + Databricks** | `DELETE`, Deletion Vectors, `REORG TABLE ... APPLY (PURGE)`, `VACUUM` / `VACUUM LITE`, Predictive Optimization (UC Managed only) | **`VACUUM` never deletes `_delta_log/*.json`, checkpoints, or V2 `_sidecars/*.parquet`** (`minValues`/`maxValues` & `commitInfo` linger 30+ days, or forever on low-write tables); `VACUUM LITE` skips bucket listing (misses orphans); **`delta-io/delta #8082`** silently no-ops `REORG APPLY (PURGE)` on Liquid Clustered tables. |
| **AWS (S3, S3 Tables, Macie)** | S3 Tables auto-maintenance (`nonCurrentDays=10`, min 1d+1d); Amazon Macie; S3 Inventory / Storage Lens | **Amazon Macie** explicitly scans **only latest S3 object versions** (zero noncurrent versions, delete markers, Puffin DVs, or Iceberg Avro binary `field_id` decoding). S3 Tables silently aborts snapshot expiry if non-`main` branches/tags or Spark retention properties exist. *(Opaque `--table-s3` storage limits raw version APIs; audit config/SLA only.)* |
| **Azure / Fabric OneLake / Purview** | Purview DSPM & M365 DSR; Fabric Delta `REORG`/`VACUUM` | **Microsoft Purview** does not parse Iceberg/Delta and advises excluding `*_delta_log*`. **ADLS Gen2 HNS** does not support Blob Versioning (only Soft Delete). **OneLake** enforces 7-day default file soft-delete with **no manual hard-purge API**. |
| **Snowflake (Horizon, Iceberg)** | Horizon classification/`ACCESS_HISTORY`; External-Volume Iceberg GC | Horizon tracks query access, not residual bytes. External-Volume Iceberg files persist **7–14 days *after*** snapshot expiration; Version Tags block expiry indefinitely. |

---

## 2. Why Open-Source, DSPM & EU Privacy Vendors Do Not Overlap (`0` Direct Kills)

- **Open Source:** `awslabs/amazon-s3-find-and-forget` (~248★) corrupts Iceberg/Delta if pointed at table files; `ethyca/fides` (~480★) stops at logical SQL connectors; `lakeFS`, `Lakekeeper`, `Nimtable`, and `Apache Amoro` perform operational GC/compaction, not deterministic subject-ID zero-residual auditing.
- **$12B+ DSPM Giants (`Cyera`, `Wiz`/$32B, `Sentra`, `Proofpoint`):** Built for **statistical sampling** (e.g., Cyera *"Smart Representation"*). Sampling is mathematically incapable of proving deterministic zero-residual Art. 17 erasure for a specific subject ID.
- **Privacy-Ops & German GRC (`OneTrust`, `BigID`, `Securiti/Veeam`, `Transcend`, `Ketch`, `Kertos` €14M DE, `heyData` $16.5M DE, `DataGuard`):** Operate at ticket/SQL-connector layer and trust engine `0 rows` returns. **Kertos, heyData, and DataGuard are prime EU GTM/integration partners**, not rivals.
- **DATPROF (NL):** Strictly non-production Test Data Management (TDM) on Databricks Delta requiring Spark (zero Iceberg, zero production Art. 17 verification).

---

## 3. Verified Regulatory & Production-Bug Drivers

- **EDPB Coordinated Enforcement Framework (CEF) 2025 Report (Published Feb 18, 2026):** 32 EEA DPAs audited 764 controllers specifically on **GDPR Article 17 (Right to Erasure)**, calling out fragmented storage, backups/archives, and flawed anonymization as top failures.
- **CJEU Case C-413/23 P (*EDPS v. SRB*, Sept 4, 2025):** Confirms pseudonymized lakehouse data containing quasi-identifiers (IPs, device IDs, VINs, GPS, nested CDC JSON, free text) remains personal data for the controller.
- **6 Verified 2024–2026 Engine Deletion/Resurrection Bugs:** `delta-io/delta #8082` (Nov 2026), `apache/iceberg #18618` (Oct 2026), `apache/iceberg-python #4291` (Nov 2026), `apache/iceberg-go #2042` (Sept 2026), `ClickHouse #118113`, and `delta-io/delta #4838`.

---

## 4. Target EU / DACH ICP
1. **BaFin-Regulated FinTech, Banking, InsurTech & Payments** (GDPR Art. 17 + DORA + 6–10 yr HGB/AO selective retention on Databricks Delta / Iceberg).
2. **High-Volume B2C E-Commerce, Retail, Mobility & Telco** (raw CDC Bronze/Silver tables where schema drift leaks addresses, emails, IPs, and support notes).
3. **Connected Automotive, HealthTech & Enterprise AI/RAG Lakehouses** (VINs, GPS, and text corpora where per-user crypto-shredding breaks compression, joins, and ML).
