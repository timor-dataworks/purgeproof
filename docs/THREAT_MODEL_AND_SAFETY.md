# Threat Model, Zero-PII Hygiene & Safety Boundaries

## 1. Core Security Guarantees

| Threat / Risk | Architectural Control in `PurgeProof` |
| :--- | :--- |
| **Accidental production data corruption or deletion** | `ReadOnlyStorage` trait contains zero write/delete methods; deployed with least-privilege read-only IAM policies (`deploy/iam/*.json`) explicitly denying `Put*`/`Delete*`/`Write*`. |
| **PII exfiltration outside EU customer VPC** | Single static binary / air-gapped Docker container with zero outbound telemetry, zero license phone-home (offline Ed25519 keys), and zero external SaaS dependencies. |
| **PII leaking into CI logs, stdout, or audit receipts** | Subject values are loaded into transient memory solely for matching and immediately hashed via SHA-256 for all findings, logs, and signed receipts. Raw PII strings MUST NEVER appear in serialized output structs. |
| **False-negative certification ("certified clean" when bytes remain)** | Conservative matching: ambiguous/missing bounds force Parquet Dictionary-Page-First scanning; active DVs/delete files always emit `LOGICAL_ONLY_NOT_PURGED`; opaque managed storage (S3 Tables `--table-s3`, Snowflake FDN) emits `INCOMPLETE_OPAQUE_STORAGE` instead of `CLEAN_ZERO_RESIDUAL`. |
| **Tampered audit receipts** | Receipts are canonicalized (deterministic sorted JSON), SHA-256 digested, and signed offline with customer-controlled Ed25519 keys (`purgeproof receipt verify`). |

---

## 2. Legal & GDPR Art. 17 Positioning (Germany / EU)

- **Technical Proof Engine, Not Legal Counsel:** `PurgeProof` produces verifiable engineering evidence (file-layer, metadata-layer, and object-version-layer physical erasure audit results) supporting the customer's Art. 5(2) accountability and DIN 66398 / ISO/IEC 27555 *Löschkonzept*.
- **German DPA Backup Nuance:** German DPAs (BayLDA, LfD Niedersachsen, DSK) permit short-retention, strictly isolated rolling DR backups ("beyond use" + restore re-deletion). `PurgeProof` explicitly separates **active/queryable/unbounded leaks** (active Parquet DVs, live Time-Travel snapshots, `_delta_log`/Avro metadata stats, orphan files, unbounded S3 noncurrent versions) from **time-bounded cloud soft-delete windows** (e.g., GCS 7-day soft-delete, OneLake 7-day soft-delete), reporting exact UTC expiry timestamps so DPOs can document proportionality cleanly.
