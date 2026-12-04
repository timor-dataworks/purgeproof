# PurgeProof — Phased Engineering & Stage 6 Validation Execution Plan

**Operating Model:** Solo Senior Cloud Data & AI Architect (Germany · "4+1" cadence: 12–15 hrs/week R&D · €0 upfront cash burn).  
**Core Rule:** Validate demand with the **Phase 0 OSS CLI (`purgeproof lint`)** and **15 DACH buyer interviews** before investing in full enterprise features.

---

## Phase 0 — OSS Smoke Test & Zero-Budget Validation (Weeks 1–2)

### Engineering Deliverables (`purgeproof lint` — Apache 2.0)
1. **Local & S3 Read-Only Table Posture Linter:**
   - Auto-detect Iceberg (`metadata/v*.metadata.json`) vs. Delta Lake (`_delta_log/00000000000000000000.json`).
   - **Iceberg checks:**
     - Flag `write.metadata.metrics.default = truncate(16)` on PII-named or user-specified columns.
     - Flag `write.metadata.delete-after-commit.enabled = false` (retained old `v*.metadata.json` history).
     - Detect active v2 position/equality deletes & v3 Puffin DVs (`LOGICAL_ONLY_NOT_PURGED`).
     - Detect ClickHouse `#118113` inverted `file_path` bounds (`lower > upper`) in position-delete manifests.
     - Detect non-`main` branches/tags pinning old snapshots indefinitely.
   - **Delta Lake checks:**
     - Flag `delta.logRetentionDuration` (`30d` default) + retained `_delta_log/*.json` and V2 `_delta_log/_sidecars/*.parquet` stats on PII columns.
     - Detect literal PII strings in `commitInfo.operationParameters.predicate`.
     - Detect active `deletionVector` descriptors and flag Liquid Clustering `delta-io/delta #8082` stalls (`REORG` with `0` files rewritten while DVs persist).
   - **Cloud Shadow-Retention checks (optional `--check-storage`):**
     - AWS S3 / EU S3: flag enabled Bucket Versioning without `NoncurrentVersionExpiration`.
     - Azure ADLS Gen2 HNS / Fabric OneLake: flag active soft-delete retention windows.
     - GCS: flag active 7-day Soft Delete policy.
2. **Offline Synthetic Leak Fixtures (`fixtures/`):** Deterministic local Iceberg & Delta tables reproducing every check above.
3. **Output Formats:** Clean terminal summary + deterministic JSON report (`--output json`).

### Stage 6 GTM Validation Gates (Parallel with Weeks 1–2)
- Publish `purgeproof-lint` on GitHub + post technical write-up (*"6 Ways `DELETE` + `VACUUM` Still Leave Erased GDPR Data in Your Iceberg/Delta Lakehouse"*) on `r/dataengineering`, Hacker News, and DACH Data Engineering LinkedIn.
- Run **15 Mom-Test interviews** with Heads of Data / Staff Data Architects / DPOs at German FinTechs, InsurTechs, B2C E-Commerce, and HealthTechs.
- **Go/No-Go Threshold for Phase 1–3:** `>= 5/15` confirm active pain unprompted AND `>= 1` design partner signs an LOI or paid diagnostic audit (`€3.5k` → converting into `€6.9k/yr` Team or `€18k–€36k/yr` Enterprise license).

---

## Phase 1 — Deterministic Subject-Level Verification Engine (Weeks 3–6)

### Deliverables (`purgeproof verify`)
1. **Exact Metadata Bounds Engine (`purgeproof-core`):**
   - Full Iceberg Avro manifest (`*.avro`) & Manifest List (`snap-*.avro`) binary reader decoding by `field_id` and raw byte length (survives column renames & type promotions).
   - Iceberg `truncate(N)` exact prefix + Unicode code-point-decrement matcher (zero false negatives).
   - Full Delta `_delta_log/*.json`, `.checkpoint.parquet`, `_delta_log/_sidecars/*.parquet`, and `commitInfo` scanner.
2. **4-Tier Zero-False-Negative Parquet Scanner (`parquet_scan.rs`):**
   - Tier 1: Manifest, partition & customer-supplied `created_at..deleted_at` time-window prune.
   - Tier 2: Footer byte-range fetch + Parquet Split Block Bloom Filter check (when present).
   - Tier 3: **Dictionary-Page-First** byte-range scan on PII columns only (`~150–300 GB` / `~1–2 min` / `~$0.22` on a 50 TB unsorted-UUID lakehouse).
   - Tier 4: Targeted column Data Page fallback for `PLAIN`-encoded row groups or dictionary hits.
3. **Subject Input Hygiene:** Accept local newline/CSV subject files or pre-hashed lookup sets; enforce zero raw PII in logs, stdout, or reports (SHA-256 digests only).

---

## Phase 2 — Cloud Shadow-Retention & Surgical Remediation Planner (Weeks 7–9)

### Deliverables (`purgeproof-storage` cloud features + `purgeproof plan`)
1. **AWS S3 & EU Sovereign S3 (`--features s3`):**
   - Hybrid **S3 Inventory Parquet** reader (bulk orphan/version discovery) + targeted **`ListObjectVersions(Prefix=<removed_key>)`** on exact files removed between pre/post erasure snapshots (`<2s`, zero 24–48h lag).
   - Support custom endpoints for Hetzner, STACKIT, OVHcloud, IONOS, Ceph RGW, and MinIO.
2. **Azure ADLS Gen2 HNS / Fabric OneLake (`--features azure`):**
   - Read storage service `DeleteRetentionPolicy` and list soft-deleted paths (`include=deleted`); flat Blob Versioning only on non-HNS accounts.
3. **Google Cloud Storage (`--features gcs`):**
   - List soft-deleted object generations + compute exact UTC purge-expiry timestamps (honestly noting GCS forbids early permanent deletion).
4. **Surgical Minimal Remediation Planner (`purgeproof plan`):**
   - Emits exact minimal SQL / CLI remediation scripts targeting `<1%` affected files (`rewrite_data_files`, `rewrite_manifests`, `expire_snapshots`, `REORG TABLE ... APPLY (PURGE)`, `VACUUM`, `aws s3api delete-object --version-id`, `write.metadata.metrics.column.<pii>=none`, GCS `soft_delete_policy=0`).

---

## Phase 3 — Signed Art. 17 Receipts & Commercial Packaging (Weeks 10–12)

### Deliverables (`purgeproof-receipt` + Enterprise Tier)
1. **Cryptographic Art. 17 Zero-Residual Receipts:**
   - RFC 8785 canonical JSON + SHA-256 report digest + offline Ed25519 signature (`purgeproof receipt verify` runs 100% air-gapped for DPOs & external auditors).
2. **Orchestrator & German GRC Integrations:**
   - Thin Airflow / Dagster task wrappers running `purgeproof verify` as a post-DSAR CI/pipeline gate.
   - Clean webhook/JSON adapter for German GRC platforms (**Kertos**, **heyData**, **DataGuard**) and **Ethyca Fides**.
3. **Packaging & Commercial Tiers:**
   - Air-gapped Docker / Helm chart + offline Ed25519 license validator (no phone-home!).
   - **Tier 0 (OSS):** `purgeproof lint` (Apache 2.0).
   - **Tier 1 (Team — `€6,900/yr`):** Sub-€10k German PO limit; unlimited tables, `verify` + `plan` + Airflow/Dagster operators + signed JSON receipts.
   - **Tier 2 (In-VPC Enterprise — `€18,000–€36,000/yr`):** Air-gapped Docker/Helm, multi-catalog (Unity + Polaris + Lakekeeper + Glue), multi-cloud shadow retention, PDF/JSON Art. 17 auditor bundles & GRC partner connectors.
