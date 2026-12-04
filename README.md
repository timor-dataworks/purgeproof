# PurgeProof

**Read-only, Spark-free Python verifier (C++/Rust native backends via PyArrow, fastavro, DuckDB, and cryptography) proving deleted GDPR Art. 17 records are physically scrubbed from Apache Iceberg and Delta Lake files, snapshots, deletion vectors, metadata stats, and cloud shadow-retention layers.**

> **Zero mutation liability:** `PurgeProof` is read-only by construction (no `put`/`delete` calls anywhere in the package) and runs 100% inside your EU VPC / air-gapped environment with zero raw PII in logs or signed receipts.

## Quick Start

```bash
# Run offline unit tests immediately (Python >= 3.11, zero external deps required)
PYTHONPATH=src python3.12 -m unittest discover -s tests -v

# Or install with uv + dev/crypto extras
uv sync --extra dev
uv run pytest
uv run ruff check src tests
uv run mypy src

# Lint a local Iceberg or Delta table for GDPR Art. 17 posture leaks
PYTHONPATH=src python3.12 -m purgeproof lint ./path/to/table --output markdown
```

## Project Layout

- `AGENTS.md` & `.agents/skills/` — Antigravity agentic engineering rules and 5 progressive-disclosure domain skills.
- `docs/` — [Execution Plan](./docs/EXECUTION_PLAN.md), [Architecture](./docs/ARCHITECTURE.md), [Forensic Research](./docs/FORENSIC_RESEARCH.md), [Threat Model](./docs/THREAT_MODEL_AND_SAFETY.md), and ADRs.
- `src/purgeproof/core/` — Iceberg/Delta forensic parsers, Parquet 4-tier byte-range scanner, cloud retention evaluator, remediation planner.
- `src/purgeproof/storage/` — Strictly read-only `ReadOnlyStorage` protocol + `local`, `s3`, `azure`, `gcs` adapters.
- `src/purgeproof/receipt/` — Canonical JSON + SHA-256 + offline Ed25519 receipt signer & verifier.
- `src/purgeproof/cli.py` — CLI (`purgeproof lint | verify | plan | receipt`).
- `deploy/` — Air-gapped non-root Python Dockerfile and least-privilege read-only IAM policies (`aws-s3-readonly.json`, `azure-adls-readonly.json`, `gcs-readonly.json`).
- `fixtures/` & `tests/` — Offline synthetic leak fixture specs and unit/integration tests.

## License

Apache License 2.0 (see [LICENSE-APACHE](./LICENSE-APACHE)).
