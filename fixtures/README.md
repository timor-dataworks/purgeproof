# Synthetic Leak Fixtures (`fixtures/`)

Deterministic, offline, **100% synthetic** Iceberg and Delta Lake leak fixtures used by integration tests.

> **Strict Privacy Rule:** Never commit real customer PII or real production tables here. Use only RFC 2606 domains (`@example.invalid`), test IBANs (`DE00TEST...`), and synthetic UUIDs.

See `.agents/skills/synthetic-leak-fixtures/SKILL.md` for the full 8-fixture test matrix (`fx_iceberg_truncate16`, `fx_iceberg_inverted_del`, `fx_iceberg_active_dv`, `fx_delta_log_30d`, `fx_delta_v2_sidecar`, `fx_delta_lc_8082`, `fx_parquet_metrics_none`, `fx_clean_purged`).
