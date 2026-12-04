# ADR-001: Strictly Read-Only Python Package (`uv` + Native C++/Rust Backends)

- **Status:** Accepted (Supersedes initial Rust-only workspace draft)
- **Date:** 2026-12-04

## Context
`PurgeProof` targets EU data-engineering and DPO teams requiring zero data egress, zero production mutation risk, air-gapped Docker/CLI deployment, `< 1.5 GB` RAM footprint, and native cloud object-versioning / soft-delete APIs (`boto3` `list_object_versions`, Azure ADLS Gen2 `include=['deleted']`, GCS `soft_deleted=True`). Simultaneously, the solo founder's primary stack is Python/Data Architecture, and Data Engineering buyers expect frictionless `uvx`/`pip` CLI trials plus native Airflow/Dagster operators.

## Decision
1. Build `PurgeProof` as a modern **Python `>=3.11` `src/` package** managed by **`uv`** (`pyproject.toml`, `hatchling`, `ruff`, strict `mypy`, `pytest`/`unittest`).
2. Keep the Phase 0 core zero-bloat (stdlib-only base + optional extras `[crypto]`, `[parquet]`, `[s3]`, `[azure]`, `[gcs]`, `[dev]`), relying on native C++/C/Rust wheels (`pyarrow`, `fastavro`, `duckdb`, `cryptography`) for all compute-heavy Parquet, Avro, and Ed25519 operations.
3. Enforce **read-only safety at the `ReadOnlyStorage` protocol boundary** (`src/purgeproof/storage/__init__.py`) and via copy-paste least-privilege IAM policies (`deploy/iam/*.json`).
4. Retain a clean escape hatch: if Year-2 single-node concurrency ever saturates Python thread coordination on >500k files, swap only `parquet_scan.py` with a small PyO3/Rust extension while keeping 90% of the product and Airflow/Dagster integrations in Python.

## Consequences
- **Positive:** 3× faster solo MVP velocity, first-class AWS/Azure/GCS version & soft-delete SDKs, 5-second `uvx purgeproof lint` OSS smoke test, native Airflow/Dagster operators, ~120 MB air-gapped Docker deployment.
- **Trade-off:** Larger runtime container (~120 MB Python slim image vs ~15 MB static binary), negligible for VPC/K8s/CI workloads.
