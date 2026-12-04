# PurgeProof — Agent Engineering Rules & Architectural Invariants

You are working on **`PurgeProof` (`PurgeProof Verify`)**, a strictly read-only, Spark-free Python In-VPC tool (using C++/C/Rust native backends via `pyarrow`, `fastavro`, `duckdb`, and `cryptography`) that verifies whether deleted customer records (GDPR Art. 17 / RTBF) are physically scrubbed across **Apache Iceberg** and **Delta Lake** storage layers, emits minimal surgical remediation plans, and signs offline Ed25519 zero-residual proof receipts.

Read [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md) and [docs/EXECUTION_PLAN.md](./docs/EXECUTION_PLAN.md) before making structural changes. Activate the relevant skill under `.agents/skills/` whenever touching format parsing, Parquet byte-range scanning, cloud shadow-retention APIs, synthetic fixtures, or cryptographic receipts.

---

## 1. Non-Negotiable Architectural Invariants

1. **Strictly Read-Only Engine (Zero Mutation Liability):**
   - `PurgeProof` MUST NEVER mutate customer tables, write snapshots, rewrite Parquet files, or delete cloud objects/versions.
   - The `ReadOnlyStorage` protocol in `src/purgeproof/storage/__init__.py` MUST NEVER expose write, put, delete, or lifecycle-mutation methods.
   - All fixes are emitted purely as declarative remediation plans (`purgeproof plan`) for the customer's own compute engine or IaC/ops team to execute.

2. **Zero Raw PII Leakage in Outputs, Logs & Receipts:**
   - NEVER print, log, embed in exception messages, or write raw customer PII (emails, IBANs, phone numbers, names, raw subject IDs) into `stdout`, `stderr`, JSON reports, or signed Ed25519 receipts.
   - Reference erased subjects exclusively by deterministic SHA-256 hex digests (`purgeproof.matcher.subject_sha256_hex`), alongside table URIs, file paths, column IDs, row-group indices, and structured finding codes.

3. **Zero False Negatives on Metadata Bounds & Logs:**
   - **Iceberg:** `write.metadata.metrics.default` defaults to `truncate(16)`. Always match `lower_bounds` via UTF-8 prefix logic and `upper_bounds` via Iceberg's exact Unicode code-point-decrement rule (`purgeproof.matcher`). Also inspect Manifest List partition `field_summary` bounds, retained `v*.metadata.json` files (`write.metadata.delete-after-commit.enabled` defaults to `false`), and schema-evolved type promotions by raw byte length (4 vs 8 bytes).
   - **Delta Lake:** `VACUUM` never deletes `_delta_log`. Always inspect `_delta_log/*.json`, `.checkpoint.parquet`, **V2 `_delta_log/_sidecars/*.parquet`**, and **`commitInfo`** operation predicates (which can contain literal `WHERE email = '...'` strings for 30+ days).
   - **Logical Deletes ≠ Physical Scrub:** Active Iceberg v2 position/equality deletes, Iceberg v3 Puffin DVs, and Delta Deletion Vectors (including Liquid Clustering `delta-io/delta #8082` stalls) MUST be reported as `LOGICAL_ONLY_NOT_PURGED` / `DELTA_ACTIVE_DELETION_VECTORS`, never as clean.

4. **Cloud-Accurate Shadow-Retention Semantics:**
   - **AWS S3:** Audit noncurrent versions & delete markers via hybrid S3 Inventory + targeted `list_object_versions(Prefix=<removed_key>)`.
   - **Azure ADLS Gen2 (HNS):** **Blob Versioning is NOT supported on HNS accounts.** Audit **Blob Soft Delete & Container Soft Delete** on HNS accounts; check Blob Versioning only on flat-namespace Azure Blob accounts. On **Microsoft Fabric OneLake**, flag non-purgeable 7-day soft-deleted paths with exact expiry timestamps.
   - **Google Cloud Storage (GCS):** GCS forbids early permanent deletion of objects in its 7-day default Soft Delete state. Never emit a fake "purge soft-deleted GCS object" command; report the exact expiry timestamp and emit bucket config remediation (`soft_delete_policy = 0`) for future erasures.
   - **Opaque Managed Storage:** On AWS S3 Tables (`--table-s3`) and Snowflake-managed permanent FDN tables where raw object-version APIs are blocked, report the opaque storage boundary transparently and audit metadata/config/retention SLAs only.

5. **50 TB Zero-False-Negative Scan Discipline:**
   - Never download full multi-column Parquet files when scanning wide tables.
   - Always follow the 4-tier pruning ladder via `pyarrow.parquet` + `ReadOnlyStorage.get_range`: (1) Manifest/Partition/Time-Window prune → (2) Parquet Split Block Bloom filter (if present) → (3) **Dictionary-Page-First** byte-range scan on PII columns only → (4) targeted column Data Page fallback for `PLAIN`-encoded row groups or dictionary hits.

---

## 2. Repository Layout

| Path | Responsibility |
| :--- | :--- |
| `src/purgeproof/findings.py` | Frozen dataclasses for `Finding`, `AuditReport`, `LeakLayer`, `FindingCode`, `Verdict` (zero raw PII). |
| `src/purgeproof/matcher.py` | Privacy-safe SHA-256 subject hashing + Iceberg `truncate(N)` Unicode bounds matcher. |
| `src/purgeproof/storage/` | Strictly read-only `ReadOnlyStorage` protocol + `local`, `s3`, `azure`, `gcs` adapters. |
| `src/purgeproof/core/` | Iceberg/Delta forensic parsers, Parquet 4-tier scanner, cloud retention evaluator, remediation planner. |
| `src/purgeproof/receipt/` | Deterministic canonical JSON + SHA-256 + offline Ed25519 receipt signer/verifier (`cryptography`). |
| `src/purgeproof/cli.py` | CLI binary (`purgeproof lint | verify | plan | receipt`). |
| `tests/` | Offline `unittest` / `pytest` test suite with zero cloud credentials required. |
| `fixtures/` | Deterministic synthetic Iceberg/Delta leak fixtures. |
| `deploy/` | Air-gapped non-root Python Dockerfile + least-privilege read-only IAM policy templates. |
| `docs/` | `EXECUTION_PLAN.md`, `ARCHITECTURE.md`, `FORENSIC_RESEARCH.md`, `THREAT_MODEL_AND_SAFETY.md`, `ADR/`. |

---

## 3. Coding & Verification Standards

- **Typing & Style:** Python `>=3.11`, `from __future__ import annotations`, strict `mypy` typing, `ruff check` + `ruff format --check` clean, frozen dataclasses for domain models.
- **Testing:** Every leak detection rule and parser edge case MUST have a deterministic offline test (zero live cloud credentials required).
- **Required Verification Commands Before Finishing Any Task:**
  ```bash
  PYTHONPATH=src python3 -m unittest discover -s tests -v
  # When dev extras are synced via `uv sync --extra dev`:
  uv run ruff check src tests
  uv run mypy src
  uv run pytest
  ```
- **Progressive Skills:** Check `.agents/skills/` before implementing format parsers (`iceberg-delta-forensics`), Parquet byte-range readers (`parquet-byte-scanner`), cloud retention adapters (`cloud-shadow-retention`), test fixtures (`synthetic-leak-fixtures`), or Ed25519 receipts (`ed25519-receipt-audit`).
