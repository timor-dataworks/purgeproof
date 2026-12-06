# PurgeProof

**Read-only, Spark-free Python verifier (C++/Rust native backends via PyArrow, fastavro, DuckDB, and cryptography) proving deleted GDPR Art. 17 records are physically scrubbed from Apache Iceberg and Delta Lake files, snapshots, deletion vectors, metadata stats, and cloud shadow-retention layers.**

> **Zero mutation liability:** `PurgeProof` is read-only by construction (no `put`/`delete` calls anywhere in the package) and runs 100% inside your EU VPC / air-gapped environment with zero raw PII in logs, reports, or signed receipts.

## Verified Performance ([docs/BENCHMARKS.md](./docs/BENCHMARKS.md))

Measured on a 32-column wide Iceberg v3 lakehouse (`write.metadata.metrics.default = 'none'`, zero manifest pruning) + native Parquet Split Block Bloom Filters + Delta Lake 4.x + 500k-row S3 Inventory:

| Workload (`large`: 16.09 GiB total) | Bytes Read | Wall-Clock | Throughput | Isolated Peak RSS | Recall / Raw PII |
| :--- | ---: | ---: | ---: | ---: | :---: |
| **Iceberg 32-Col (`13.22 GiB`, 24M rows)** | **`17.9 MiB` (`0.13%`)** | **`0.435s` (`14.4x` vs naive)** | **`30.41 GiB/s`** | **`95.1 MiB`** | `100%` / `0` |
| **`PLAIN` + Native Bloom (`1.81 GiB`, 3.2M rows)** | **`8.7 MiB` (`0.47%`)** | **`0.088s` (`9.7x` vs naive)** | **`20.63 GiB/s`** | `< 100 MiB` | `100%` / `0` |
| **500k-Row S3 Inventory Parquet Sweep** | Projected cols | **`0.266s`** | `1.88M rows/s` | `< 100 MiB` | `5/5` / `0` |
| **Projected 50 TB S3 `eu-central-1` (1 Node)** | `~68–300 GiB` | **`~1.5–2.5 min`** (`~$0.20` GETs) | — | `< 250 MiB` | Zero FN |

## Quick Start

```bash
# Install with uv (dev + binary Avro/Parquet + moto S3 integration tests)
uv sync --extra dev --extra parquet

# Run lint, complexity (C901 <= 10), strict mypy, and full test suite
uv run ruff check src tests fixtures
uv run ruff format --check src tests fixtures
uv run mypy src
uv run pytest -v

# Zero-dependency stdlib unit test subset (Python >= 3.11)
PYTHONPATH=src python3.12 -m unittest discover -s tests -v
```

## CLI Usage

Exit codes across `lint` and `verify`: `0` = `CLEAN_ZERO_RESIDUAL`, `2` = residual or opaque boundary detected, `1` = error.

### 1. Table Posture Linting (`purgeproof lint`)
Audit Iceberg (`v*.metadata.json`, Manifest Lists, Avro manifests, Puffin DVs, ClickHouse `#118113`, `apache/iceberg #18618`) and Delta Lake (`_delta_log/*.json`, `.checkpoint*.parquet`, V2 `_sidecars/*.parquet`, `commitInfo` predicates, Liquid Clustering `delta-io/delta #8082`, `#4838`):

```bash
# Local table or cloud URI (s3://, gs://, abfss://)
uv run purgeproof lint ./path/to/table --pii-columns email,iban --output markdown

# AWS S3 or EU Sovereign S3 (Hetzner, STACKIT, OVH, Ceph, MinIO)
uv run purgeproof lint s3://eu-lake-prod/silver/customers \
  --region eu-central-1 \
  --endpoint-url https://fsn1.your-objectstorage.com \
  --output json
```

### 2. Subject-Level Zero-Residual Verification (`purgeproof verify`)
Runs the 4-tier zero-false-negative Parquet byte-range scanner (Manifest/Time-Window Prune → Footer & Split Block Bloom Filter → Dictionary-Page-First → Targeted Single-Column Data Page Fallback) plus hybrid cloud shadow-retention sweeps (targeted `list_object_versions` + optional S3 Inventory Parquet):

```bash
# Generate an offline Ed25519 keypair (never leaves your VPC)
uv run purgeproof receipt keygen

# Verify erased subjects (raw newline/CSV or --prehashed SHA-256) and emit signed Art. 17 receipt + auditor bundle
uv run purgeproof verify s3://eu-lake-prod/silver/customers \
  --subjects ./erased_subjects.csv --subject-column email \
  --pii-columns email,iban \
  --s3-inventory s3://eu-lake-inventory/customers/ \
  --signing-key-file ./ed25519.key \
  --receipt-out ./art17.receipt.json \
  --bundle-out ./art17.bundle.json \
  --table-name prod.customers \
  --output json > ./audit_report.json
```

### 3. Surgical Minimal Remediation Plans (`purgeproof plan`)
Render minimal, ordered remediation scripts targeting only affected files and versions:

```bash
uv run purgeproof plan ./audit_report.json --table-name prod.customers --format markdown
uv run purgeproof plan ./audit_report.json --table-name prod.customers --format sql
uv run purgeproof plan ./audit_report.json --table-name prod.customers --format shell
uv run purgeproof plan ./audit_report.json --table-name prod.customers --format json
```

### 4. Air-Gapped Receipt Verification & GRC Evidence Export (`purgeproof receipt`)
Verify receipts offline (for DPOs / external auditors) and export zero-PII payloads for **Kertos**, **heyData**, **DataGuard**, or **Ethyca Fides**:

```bash
# Air-gapped Ed25519 verification
uv run purgeproof receipt verify ./art17.receipt.json --pubkey <64-hex-char-pubkey>

# Export zero-PII GRC evidence JSON
uv run purgeproof receipt export-grc ./audit_report.json \
  --receipt ./art17.receipt.json \
  --provider kertos \
  --request-id DSAR-2026-0042
```

### 5. Airflow / Dagster Post-DSAR Gate

```python
from purgeproof.integrations import build_airflow_callable, build_dagster_op_callable

airflow_gate = build_airflow_callable(
    "s3://eu-lake-prod/silver/customers",
    "/var/run/purgeproof/subjects/erased.txt",
    pii_columns=["email", "iban"],
    fail_on_residual=True,
)

dagster_gate = build_dagster_op_callable(
    "s3://eu-lake-prod/silver/customers",
    "/var/run/purgeproof/subjects/erased.txt",
    pii_columns=["email", "iban"],
)
```

## Air-Gapped Container & Helm Deployment

```bash
# Build non-root read-only container image
docker build -f deploy/Dockerfile -t purgeproof:0.1.0 .

# Validate & render air-gapped Kubernetes CronJob Helm chart
helm lint deploy/helm/purgeproof
helm template purgeproof deploy/helm/purgeproof
```

## Synthetic Leak Fixtures

Generate the full 8-fixture offline synthetic leak matrix (zero real PII; RFC 2606 `@example.invalid` only):

```bash
uv run python fixtures/generate_fixtures.py
```

## Project Layout

- `AGENTS.md` & `.agents/skills/` — Engineering invariants and 5 progressive-disclosure domain skills.
- `docs/` — [Roadmap](./docs/ROADMAP.md), [Architecture](./docs/ARCHITECTURE.md), [Benchmarks](./docs/BENCHMARKS.md), [Forensic Research](./docs/FORENSIC_RESEARCH.md), [Threat Model](./docs/THREAT_MODEL_AND_SAFETY.md), and ADRs.
- `site/` — Static zero-cookie info, interactive demo & blog deployed to [purgeproof.timor-dataworks.com](https://purgeproof.timor-dataworks.com).
- `src/purgeproof/core/` — Iceberg/Delta forensic parsers, 4-tier Parquet byte-range scanner, hybrid cloud shadow-retention sweeper, and surgical remediation planner.
- `src/purgeproof/storage/` — Strictly read-only `ReadOnlyStorage` protocol + `local`, `s3`, `azure`, `gcs` adapters.
- `src/purgeproof/receipt/` — Canonical JSON, SHA-256, offline Ed25519 receipt signer/verifier, auditor bundle builder, and offline license validator.
- `src/purgeproof/integrations/` — Airflow/Dagster post-DSAR verification gates and German GRC (`kertos`, `heydata`, `dataguard`, `fides`) zero-PII evidence adapters.
- `src/purgeproof/cli.py` — CLI (`purgeproof lint | verify | plan | receipt`).
- `deploy/` — Air-gapped non-root Dockerfile, Kubernetes/Helm CronJob chart (`deploy/helm/purgeproof`), and least-privilege read-only IAM policies (`aws-s3-readonly.json`, `azure-adls-readonly.json`, `gcs-readonly.json`).
- `fixtures/` & `tests/` — Offline synthetic leak fixture generator and unit/integration tests (including `moto` S3 end-to-end tests).

## License

Apache License 2.0 (see [LICENSE-APACHE](./LICENSE-APACHE)).
