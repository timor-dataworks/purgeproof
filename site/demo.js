/* Interactive zero-backend synthetic demo for purgeproof.timor-dataworks.com (0 cookies, 0 PII). */
(function () {
  "use strict";

  var SCENARIOS = {
    iceberg: {
      command:
        "$ purgeproof verify s3://eu-lake-prod/silver/customers --subjects erased.txt --pii-columns email --output json",
      json: JSON.stringify(
        {
          tool_version: "0.1.1",
          table_uri: "s3://eu-lake-prod/silver/customers",
          table_format: "iceberg",
          verdict: "RESIDUAL_DETECTED",
          scan_summary: {
            subject_count: 1,
            subject_set_sha256: "8d49b8e1a187b729c3f1a4e0...",
            files_total: 241,
            row_groups_pruned_dictionary: 238,
            row_groups_scanned_data_pages: 3,
            bytes_read: 18769510,
          },
          findings: [
            {
              code: "ICEBERG_MANIFEST_BOUNDS_LEAK",
              severity: "HIGH",
              layer: "ICEBERG_MANIFEST_BOUNDS",
              artifact_path: "metadata/m-data-0001.avro",
              subject_sha256: "6b3a9f1d0e8c... (zero raw PII)",
              detail:
                "Avro manifest lower_bounds/upper_bounds on PII column [email(id=2)] leak truncate(16) prefix.",
            },
            {
              code: "INVERTED_DELETE_MANIFEST_BOUNDS",
              severity: "CRITICAL",
              layer: "DELETE_MANIFEST_INTEGRITY",
              artifact_path: "metadata/m-del-0001.avro",
              detail:
                "Position-delete manifest has inverted file_path bounds (ClickHouse #118113).",
            },
            {
              code: "PARQUET_ACTIVE_RESIDUAL",
              severity: "CRITICAL",
              layer: "PARQUET_ACTIVE",
              artifact_path: "data/part-0120.parquet",
              subject_sha256: "6b3a9f1d0e8c... (zero raw PII)",
              detail: "Physical bytes found in active Parquet row_group=0, column='email' (2 rows).",
            },
          ],
        },
        null,
        2
      ),
      plan: [
        "-- PurgeProof Surgical SQL Remediation Plan (targets <1% affected files)",
        "ALTER TABLE prod.customers SET TBLPROPERTIES (",
        "  'write.metadata.metrics.column.email' = 'none',",
        "  'write.metadata.delete-after-commit.enabled' = 'true'",
        ");",
        "",
        "CALL system.rewrite_data_files(",
        "  table => 'prod.customers',",
        "  options => map('delete-file-threshold', '1', 'rewrite-all', 'true')",
        ");",
        "CALL system.rewrite_manifests('prod.customers');",
        "CALL system.expire_snapshots(table => 'prod.customers', older_than => current_timestamp(), retain_last => 1);",
      ].join("\n"),
      receipt: JSON.stringify(
        {
          payload: {
            schema_version: "1.0.0",
            tool_version: "0.1.1",
            table_uri: "s3://eu-lake-prod/silver/customers",
            table_format: "iceberg",
            subject_set_sha256: "8d49b8e1a187b729c3f1a4e0...",
            subject_count: 1,
            finding_count: 3,
            verdict: "RESIDUAL_DETECTED",
          },
          key_id: "c41e90ab72f108de",
          signature_hex: "ed25519_offline_signature_verified_airgapped...",
        },
        null,
        2
      ),
    },
    delta: {
      command:
        "$ purgeproof verify s3://eu-lake-prod/bronze/events --subjects erased.txt --pii-columns email",
      json: JSON.stringify(
        {
          tool_version: "0.1.1",
          table_uri: "s3://eu-lake-prod/bronze/events",
          table_format: "delta",
          verdict: "RESIDUAL_DETECTED",
          findings: [
            {
              code: "DELTA_SIDECAR_STATS_LEAK",
              severity: "HIGH",
              layer: "DELTA_SIDECAR",
              artifact_path: "_delta_log/_sidecars/00000000-sidecar-0001.parquet",
              detail:
                "Delta V2 checkpoint sidecar retains AddFile minValues/maxValues for PII column [email]; VACUUM never cleans _delta_log/_sidecars/.",
            },
            {
              code: "DELTA_COMMIT_INFO_PREDICATE_LEAK",
              severity: "HIGH",
              layer: "DELTA_COMMIT_INFO",
              artifact_path: "_delta_log/00000000000000000000.json",
              detail: "DELETE commitInfo records literal predicate in _delta_log JSON.",
            },
            {
              code: "LIQUID_CLUSTERING_REORG_NOOP_RISK",
              severity: "CRITICAL",
              layer: "DELETION_VECTOR",
              artifact_path: "_delta_log/",
              detail:
                "Liquid Clustered table shows REORG with 0 files rewritten while DVs remain active (delta-io/delta #8082).",
            },
          ],
        },
        null,
        2
      ),
      plan: [
        "-- PurgeProof Surgical Delta Lake 4.x Remediation Plan",
        "ALTER TABLE prod.events SET TBLPROPERTIES (",
        "  'delta.dataSkippingStatsColumns' = 'event_date,country',",
        "  'delta.logRetentionDuration' = 'interval 1 day'",
        ");",
        "",
        "-- Mitigates delta-io/delta #8082 Liquid Clustering REORG no-op",
        "OPTIMIZE prod.events FULL;",
        "VACUUM prod.events RETAIN 0 HOURS;",
      ].join("\n"),
      receipt: JSON.stringify(
        {
          payload: {
            table_uri: "s3://eu-lake-prod/bronze/events",
            table_format: "delta",
            finding_count: 3,
            verdict: "RESIDUAL_DETECTED",
          },
          key_id: "c41e90ab72f108de",
          signature_hex: "ed25519_offline_signature_verified_airgapped...",
        },
        null,
        2
      ),
    },
    s3shadow: {
      command:
        "$ purgeproof verify s3://eu-lake-prod/gold/users --subjects erased.txt --s3-inventory s3://eu-inv/users/",
      json: JSON.stringify(
        {
          tool_version: "0.1.1",
          table_uri: "s3://eu-lake-prod/gold/users",
          table_format: "iceberg",
          retention_posture: {
            kind: "S3_VERSIONING",
            versioning_enabled: true,
            has_noncurrent_expiration_rule: false,
          },
          verdict: "RESIDUAL_DETECTED",
          findings: [
            {
              code: "S3_VERSIONING_WITHOUT_EXPIRATION",
              severity: "CRITICAL",
              layer: "CLOUD_NONCURRENT_VERSION",
              artifact_path: "bucket://versioning-config",
              detail:
                "S3 Versioning enabled with NO NoncurrentVersionExpiration rule; VACUUM leaves deleted Parquet readable forever.",
            },
            {
              code: "S3_NONCURRENT_PARQUET_VERSION",
              severity: "CRITICAL",
              layer: "CLOUD_NONCURRENT_VERSION",
              artifact_path: "data/part-erased-old.parquet?versionId=vid-shadow-01",
              detail:
                "Noncurrent S3 Parquet version remains readable behind a Delete Marker.",
            },
          ],
        },
        null,
        2
      ),
      plan: [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        "# Surgical per-version S3 purge (run by customer ops / IaC)",
        "aws s3api delete-object --bucket eu-lake-prod \\",
        "  --key gold/users/data/part-erased-old.parquet \\",
        "  --version-id vid-shadow-01",
        "",
        "# Plus attach S3 Lifecycle NoncurrentVersionExpiration (NoncurrentDays: 1)",
      ].join("\n"),
      receipt: JSON.stringify(
        {
          payload: {
            table_uri: "s3://eu-lake-prod/gold/users",
            layers_checked: ["iceberg_manifest_bounds", "parquet_active", "cloud_shadow_retention:s3_versioning"],
            finding_count: 2,
            verdict: "RESIDUAL_DETECTED",
          },
          key_id: "c41e90ab72f108de",
          signature_hex: "ed25519_offline_signature_verified_airgapped...",
        },
        null,
        2
      ),
    },
    clean: {
      command:
        "$ purgeproof verify s3://eu-lake-prod/gold/users --subjects erased.txt --receipt-out art17.receipt.json && purgeproof receipt verify art17.receipt.json --pubkey <pub>",
      json: JSON.stringify(
        {
          tool_version: "0.1.1",
          table_uri: "s3://eu-lake-prod/gold/users",
          table_format: "iceberg",
          verdict: "CLEAN_ZERO_RESIDUAL",
          scan_summary: {
            subject_count: 1,
            files_total: 240,
            row_groups_pruned_dictionary: 240,
            row_groups_scanned_data_pages: 0,
            bytes_read: 16908288,
          },
          findings: [],
        },
        null,
        2
      ),
      plan: "-- No remediation actions required (CLEAN_ZERO_RESIDUAL · exit code 0).",
      receipt: JSON.stringify(
        {
          verification: "VALID Ed25519 receipt (verified 100% air-gapped)",
          payload: {
            schema_version: "1.0.0",
            tool_version: "0.1.1",
            table_uri: "s3://eu-lake-prod/gold/users",
            table_format: "iceberg",
            subject_set_sha256: "8d49b8e1a187b729c3f1a4e0...",
            subject_count: 1,
            finding_count: 0,
            verdict: "CLEAN_ZERO_RESIDUAL",
          },
          key_id: "c41e90ab72f108de",
          signature_hex: "a91f4c08d2e7b139... (0 raw PII)",
        },
        null,
        2
      ),
    },
  };

  var state = { scenario: "iceberg", view: "json" };

  function render() {
    var s = SCENARIOS[state.scenario];
    var cmdEl = document.getElementById("demo-cmd");
    var outEl = document.getElementById("demo-output");
    if (cmdEl) cmdEl.textContent = s.command;
    if (outEl) outEl.textContent = s[state.view];

    document.querySelectorAll("[data-scenario]").forEach(function (btn) {
      btn.classList.toggle("active", btn.getAttribute("data-scenario") === state.scenario);
    });
    document.querySelectorAll("[data-view]").forEach(function (btn) {
      btn.classList.toggle("active", btn.getAttribute("data-view") === state.view);
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll("[data-scenario]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        state.scenario = btn.getAttribute("data-scenario") || "iceberg";
        render();
      });
    });
    document.querySelectorAll("[data-view]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        state.view = btn.getAttribute("data-view") || "json";
        render();
      });
    });
    render();
  });
})();
