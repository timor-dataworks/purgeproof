"""Read-only Apache Iceberg (v1/v2/v3) metadata & manifest posture auditor."""

from __future__ import annotations

import json
from typing import Any

from purgeproof.findings import Finding, FindingCode, LeakLayer, Severity
from purgeproof.storage import ReadOnlyStorage


def lint_iceberg_metadata(storage: ReadOnlyStorage) -> list[Finding]:
    """Run Phase 0 posture linting over Iceberg metadata/*.metadata.json files.

    Phase 1 extends this with fastavro Avro manifest (*.avro), Manifest List (snap-*.avro),
    and Puffin Deletion Vector parsing per `.agents/skills/iceberg-delta-forensics/SKILL.md`.
    """
    from purgeproof.core import MetadataParseError, UnknownTableFormatError

    entries = storage.list_prefix("metadata/")
    meta_files = sorted(
        (e for e in entries if e.path.endswith(".metadata.json")),
        key=lambda e: e.path,
    )
    if not meta_files:
        raise UnknownTableFormatError("no Iceberg metadata/*.metadata.json found")

    latest = meta_files[-1]
    raw = storage.get_bytes(latest.path)
    try:
        doc: dict[str, Any] = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MetadataParseError(f"{latest.path}: {exc}") from exc

    findings: list[Finding] = []
    props = doc.get("properties")
    props_dict: dict[str, Any] = props if isinstance(props, dict) else {}

    # 1. write.metadata.delete-after-commit.enabled (defaults to false!)
    delete_after_commit = str(
        props_dict.get("write.metadata.delete-after-commit.enabled", "false")
    ).lower() == "true"
    if not delete_after_commit:
        findings.append(
            Finding(
                code=FindingCode.ICEBERG_METADATA_DELETE_AFTER_COMMIT_DISABLED,
                severity=Severity.MEDIUM,
                layer=LeakLayer.ICEBERG_METADATA_HISTORY,
                artifact_path=latest.path,
                detail=(
                    f"write.metadata.delete-after-commit.enabled is false/unset "
                    f"({len(meta_files)} metadata.json files present); historical metadata "
                    f"files persist on storage."
                ),
                remediation_hint=(
                    "ALTER TABLE <table> SET TBLPROPERTIES "
                    "('write.metadata.delete-after-commit.enabled'='true', "
                    "'write.metadata.previous-versions-max'='5');"
                ),
            )
        )

    # 2. write.metadata.metrics.default (defaults to truncate(16), leaking PII prefixes)
    metrics_default = str(props_dict.get("write.metadata.metrics.default", "truncate(16)"))
    has_column_none = any(
        k.startswith("write.metadata.metrics.column.") and str(v).lower() == "none"
        for k, v in props_dict.items()
    )
    if metrics_default.lower() != "none" and not has_column_none:
        findings.append(
            Finding(
                code=FindingCode.ICEBERG_DEFAULT_TRUNCATE_METRICS_ON_TABLE,
                severity=Severity.HIGH,
                layer=LeakLayer.ICEBERG_MANIFEST_BOUNDS,
                artifact_path=latest.path,
                detail=(
                    f"Table uses default metrics mode '{metrics_default}' with no per-column "
                    f"'none' overrides; PII prefixes leak verbatim into Avro lower_bounds/upper_bounds."
                ),
                remediation_hint=(
                    "Set 'write.metadata.metrics.column.<pii_col>'='none' and run "
                    "rewrite_manifests + expire_snapshots to scrub existing Avro manifests."
                ),
            )
        )

    # 3. Non-main branches/tags pinning snapshots (also silently aborts AWS S3 Tables expiry!)
    refs = doc.get("refs")
    if isinstance(refs, dict):
        for ref_name in sorted(refs):
            if ref_name != "main":
                findings.append(
                    Finding(
                        code=FindingCode.ICEBERG_PINNED_REF_BLOCKS_EXPIRY,
                        severity=Severity.HIGH,
                        layer=LeakLayer.ICEBERG_METADATA_HISTORY,
                        artifact_path=latest.path,
                        detail=(
                            f"Non-main Iceberg ref '{ref_name}' pins historical snapshots from "
                            f"expire_snapshots (and silently aborts AWS S3 Tables managed expiry)."
                        ),
                        remediation_hint=(
                            f"Audit whether ref '{ref_name}' retains erased subjects; drop stale "
                            f"refs via ALTER TABLE <table> DROP TAG/BRANCH `{ref_name}`."
                        ),
                    )
                )

    return findings
