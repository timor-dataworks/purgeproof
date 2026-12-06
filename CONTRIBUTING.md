# Contributing to PurgeProof

Thank you for helping make GDPR Art. 17 physical erasure verification deterministic and transparent across Apache Iceberg and Delta Lake.

## Non-Negotiable Engineering Rules

1. **Strictly Read-Only:** Never add write, put, delete, or table/bucket mutation calls anywhere in `src/purgeproof/`. All fixes are emitted declaratively via `purgeproof plan`.
2. **Zero Raw PII:** Never log, print, raise, or serialize raw subject identifiers in outputs, exceptions, reports, or receipts. Reference subjects strictly by SHA-256 hex digest.
3. **Zero Real PII in Tests & Fixtures:** Use only synthetic RFC 2606 (`@example.invalid`), test IBANs (`DE00TEST...`), and synthetic UUIDs.
4. **Zero False Negatives:** Ambiguous or missing bounds must fall back conservatively to scanning; active logical deletes / Deletion Vectors must always be reported as un-purged (`LOGICAL_ONLY_NOT_PURGED` / `DELTA_ACTIVE_DELETION_VECTORS`).
5. **Clean, Flat Python:** Maintain `from __future__ import annotations`, strict `mypy` typing, Ruff formatting, and flat guard-clause structure (`C901 max-complexity <= 10`).

## Local Setup & Verification

```bash
uv sync --extra dev --extra parquet

# Required checks before opening a PR
uv run ruff check src tests fixtures benchmarks
uv run ruff format --check src tests fixtures benchmarks
uv run mypy src benchmarks
uv run pytest -v
PYTHONPATH=src python3.12 -m unittest discover -s tests -v
```

For architectural invariants and format bug signatures, read [AGENTS.md](./AGENTS.md), [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md), and [docs/FORENSIC_RESEARCH.md](./docs/FORENSIC_RESEARCH.md).
