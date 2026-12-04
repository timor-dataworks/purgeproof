# PurgeProof System Architecture

## 1. Design Philosophy

`PurgeProof` is built around three non-negotiable engineering principles:
1. **Strictly Read-Only by Construction:** The storage abstraction (`purgeproof.storage.ReadOnlyStorage`) contains *no* write, put, delete, or mutating catalog APIs. A bug in `PurgeProof` can never corrupt a production lakehouse table or trigger accidental data loss.
2. **Spark-Free Native-Backed Python Package (`uv` / Air-Gapped Docker):** Ships as a lightweight Python `>=3.11` package (`pip`/`uvx`) or ~120 MB non-root Docker image using native C++/C/Rust libraries (`pyarrow`, `fastavro`, `duckdb`, `cryptography`) with bounded memory (`< 1.5 GB` RSS) and zero JVM/Spark cluster startup cost.
3. **Zero Raw PII Egress & Zero PII in Logs:** All bytes stay inside the customer's VPC. Subject values exist only in transient process memory; outputs and cryptographic receipts contain only SHA-256 digests, file paths, row-group indices, and structured finding codes.

---

## 2. End-to-End Verification Pipeline

```mermaid
flowchart LR
    Sub["Subject Lookup Set<br/>(Local File / Stdin · In-VPC Only)"] --> Core
    Cat["Table Metadata<br/>(Iceberg metadata.json + Avro<br/>or Delta _delta_log + _sidecars)"] --> Store["purgeproof.storage<br/>ReadOnlyStorage Protocol<br/>(local · s3 · azure · gcs)"]
    Obj["Object Store<br/>(Parquet · Puffin DVs<br/>S3 Versions · Soft-Deletes)"] --> Store

    Store --> Core["purgeproof.core"]

    subgraph Engine["4-Tier Zero-False-Negative Verification Engine"]
        M1["Layer 1: Metadata & Log Forensics<br/>Iceberg truncate(16) + Manifest Lists + v*.metadata.json<br/>Delta _delta_log/*.json + _sidecars/*.parquet + commitInfo"]
        M2["Layer 2: Delete-File Integrity<br/>Active Puffin/Delta DVs · Liquid Clustering #8082<br/>ClickHouse #118113 Inverted Delete Bounds"]
        M3["Layer 3: Parquet Byte-Range Scanner (PyArrow C++)<br/>Bloom Filter → Dictionary-Page-First → Column Data Page"]
        M4["Layer 4: Cloud Shadow Retention<br/>S3 list_object_versions / Inventory<br/>ADLS Gen2 & OneLake Soft-Delete · GCS Soft-Delete"]
        M1 --> M2 --> M3 --> M4
    end

    Core --> Engine
    Engine --> Rep["AuditReport (JSON / Markdown)<br/>Zero Raw PII · SHA-256 Digests Only"]
    Rep --> Plan["Remediation Planner<br/>Minimal SQL / CLI / IaC Commands"]
    Rep --> Rec["purgeproof.receipt<br/>Canonical JSON + SHA-256 + Ed25519 Signature"]
```

---

## 3. Package Boundaries & Responsibilities

| Module | Purpose | Allowed Dependencies | Forbidden Dependencies |
| :--- | :--- | :--- | :--- |
| **`purgeproof.findings` & `matcher`** | Frozen dataclasses (`Finding`, `AuditReport`), SHA-256 subject redaction, Iceberg `truncate(N)` Unicode matcher. | Python stdlib only. | Network, cloud SDKs, CLI. |
| **`purgeproof.storage`** | Strictly read-only `ReadOnlyStorage` protocol + `LocalStorage` + optional `s3` (`boto3`), `azure` (`azure-storage-blob`), `gcs` (`google-cloud-storage`). | Optional read-only cloud SDK extras. | Any mutating cloud SDK calls (`put_object`, `delete_object`, `delete_blob`). |
| **`purgeproof.core`** | Iceberg/Delta forensic parsers, PyArrow 4-tier byte-range scanner, cloud retention evaluator, remediation planner. | `purgeproof.storage`, optional `pyarrow`, `fastavro`, `duckdb`. | Any table-mutating writes or Spark sessions. |
| **`purgeproof.receipt`** | Deterministic canonical JSON, SHA-256 digesting, offline Ed25519 sign/verify (`cryptography`). | Optional `cryptography` (Rust-backed Ed25519). | Network/HTTP libraries (must remain 100% air-gapped). |
| **`purgeproof.cli`** | CLI (`lint`, `verify`, `plan`, `receipt`) emitting JSON/Markdown and CI exit codes (`0` = clean, `2` = findings, `1` = error). | Python stdlib `argparse` + internal modules. | Direct storage/parsing logic. |

---

## 4. 50 TB Lakehouse Scan Economics (`eu-central-1` Baseline)

On a 50 TB wide table (`250,000` Parquet files @ 200 MB avg, PII columns = ~3% of table width) with `write.metadata.metrics.column.<pii> = 'none'` (zero manifest pruning) and unsorted UUID/email keys:

| Strategy | S3 API Cost (`eu-central-1`) | Same-Region VPC Bytes (`$0/GB`) | Wall-Clock (1× 25 Gbps Node) | False Negatives |
| :--- | :--- | :--- | :--- | :--- |
| Naive full Parquet download | `$0.11` | `50,000 GB` | `~5.0 hours` | Zero |
| Column-only range projection | `$0.22` | `~1,500 GB` | `~9 minutes` | Zero |
| **Dictionary-Page-First + fallback** *(PurgeProof default)* | **`$0.22`** | **`~150–300 GB`** | **`~1–2 minutes`** | **Zero** |
| Hybrid targeted `list_object_versions(Prefix=...)` (5k removed files) | **`$0.01`** | `< 10 MB` | **`< 2 seconds`** | **Zero** |

See [ADR-002-dictionary-page-first-scanning.md](./ADR/ADR-002-dictionary-page-first-scanning.md) for the exact Parquet byte-range algorithm.
