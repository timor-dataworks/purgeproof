"""Hybrid cloud shadow-retention sweeper (Phase 2).

Combines:
1. Targeted `list_versions_for_prefix(removed_key)` (<2s, zero inventory lag) across
   AWS S3, EU Sovereign S3 (Hetzner, STACKIT, OVH, Ceph, MinIO), Azure ADLS Gen2 HNS /
   Fabric OneLake, and Google Cloud Storage.
2. Bulk S3 Inventory Parquet scanning via PyArrow column projection for multi-TB sweeps.

STRICTLY READ-ONLY: Never mutates buckets, versions, or lifecycle policies.
"""

from __future__ import annotations

import io
from collections.abc import Iterable
from typing import Any

from purgeproof.findings import Finding, FindingCode, LeakLayer, Severity
from purgeproof.storage import ObjectNotFoundError, ObjectVersionInfo, ReadOnlyStorage

_INVENTORY_COLUMNS = (
    "bucket",
    "key",
    "version_id",
    "is_latest",
    "is_delete_marker",
    "size",
    "last_modified_date",
)


def _format_s3_delete_cmd(
    bucket: str,
    full_key: str,
    version_id: str,
    endpoint_url: str | None = None,
) -> str:
    endpoint_flag = f" --endpoint-url {endpoint_url}" if endpoint_url else ""
    return (
        f"aws s3api delete-object{endpoint_flag} "
        f"--bucket {bucket} --key {full_key} --version-id {version_id}"
    )


def _full_s3_key(table_prefix: str, rel_path: str) -> str:
    base = table_prefix.strip("/")
    rel = rel_path.lstrip("/")
    if not base:
        return rel
    if rel.startswith(f"{base}/"):
        return rel
    return f"{base}/{rel}"


def _build_s3_version_finding(
    version: ObjectVersionInfo,
    *,
    bucket: str,
    table_prefix: str,
    endpoint_url: str | None,
) -> Finding:
    full_key = _full_s3_key(table_prefix, version.path)
    cmd = _format_s3_delete_cmd(bucket, full_key, version.version_id, endpoint_url)
    return Finding(
        code=FindingCode.S3_NONCURRENT_PARQUET_VERSION,
        severity=Severity.CRITICAL,
        layer=LeakLayer.CLOUD_NONCURRENT_VERSION,
        artifact_path=f"{version.path}?versionId={version.version_id}",
        detail=(
            f"Noncurrent S3 Parquet version ({version.size} bytes, "
            f"versionId={version.version_id}) remains readable on storage after table deletion."
        ),
        remediation_hint=cmd,
    )


def _build_azure_soft_delete_finding(
    version: ObjectVersionInfo,
    *,
    is_onelake: bool,
) -> Finding:
    tier = "Microsoft Fabric OneLake" if is_onelake else "Azure ADLS Gen2 (HNS)"
    expiry_note = (
        f"remaining/expiry={version.expires_at_utc}" if version.expires_at_utc else "active"
    )
    hint = (
        "Manual hard-purge is NOT supported on Fabric OneLake; record expiry window and adjust "
        "workspace soft-delete policy for future Art. 17 erasures."
        if is_onelake
        else (
            "Purge soft-deleted blob path or shorten Blob Soft Delete retention window on the "
            "ADLS Gen2 HNS storage account."
        )
    )
    return Finding(
        code=FindingCode.AZURE_SOFT_DELETED_PARQUET,
        severity=Severity.HIGH,
        layer=LeakLayer.CLOUD_SOFT_DELETE,
        artifact_path=version.path,
        detail=(
            f"{tier} retains soft-deleted Parquet file ({version.size} bytes, {expiry_note}) "
            "after table vacuum/expiry."
        ),
        remediation_hint=hint,
    )


def _build_gcs_soft_delete_finding(
    version: ObjectVersionInfo,
    *,
    bucket: str,
) -> Finding:
    expiry = version.expires_at_utc or "unknown-expiry-utc"
    return Finding(
        code=FindingCode.GCS_SOFT_DELETED_PARQUET,
        severity=Severity.HIGH,
        layer=LeakLayer.CLOUD_SOFT_DELETE,
        artifact_path=f"{version.path}#{version.version_id}",
        detail=(
            f"GCS retains soft-deleted Parquet generation={version.version_id} "
            f"({version.size} bytes) until hard_delete_time={expiry}; GCS explicitly forbids "
            "early permanent deletion of already soft-deleted objects."
        ),
        remediation_hint=(
            f"Document UTC expiry ({expiry}) for audit trail; run "
            f"`gcloud storage buckets update gs://{bucket} --clear-soft-delete` "
            "for future erasures."
        ),
    )


def _collect_unique_versions(
    storage: ReadOnlyStorage,
    prefixes: Iterable[str],
) -> list[ObjectVersionInfo]:
    seen: set[tuple[str, str, bool]] = set()
    collected: list[ObjectVersionInfo] = []
    for prefix in sorted(set(prefixes)):
        for ver in storage.list_versions_for_prefix(prefix):
            key = (ver.path, ver.version_id, ver.is_delete_marker)
            if key in seen:
                continue
            seen.add(key)
            collected.append(ver)
    return collected


def _sweep_s3_versions(
    versions: list[ObjectVersionInfo],
    posture: dict[str, Any],
    table_prefix: str,
) -> list[Finding]:
    bucket = str(posture.get("bucket", "<bucket>"))
    endpoint_raw = posture.get("endpoint_url")
    endpoint_url = str(endpoint_raw) if isinstance(endpoint_raw, str) and endpoint_raw else None
    return [
        _build_s3_version_finding(
            v,
            bucket=bucket,
            table_prefix=table_prefix,
            endpoint_url=endpoint_url,
        )
        for v in versions
        if not v.is_latest and not v.is_delete_marker and v.path.lower().endswith(".parquet")
    ]


def _sweep_azure_soft_deletes(
    versions: list[ObjectVersionInfo],
    posture: dict[str, Any],
) -> list[Finding]:
    is_onelake = bool(posture.get("is_onelake", False))
    return [
        _build_azure_soft_delete_finding(v, is_onelake=is_onelake)
        for v in versions
        if v.is_delete_marker and v.path.lower().endswith(".parquet")
    ]


def _sweep_gcs_soft_deletes(
    versions: list[ObjectVersionInfo],
    posture: dict[str, Any],
) -> list[Finding]:
    bucket = str(posture.get("bucket", "<bucket>"))
    return [
        _build_gcs_soft_delete_finding(v, bucket=bucket)
        for v in versions
        if v.is_delete_marker and v.path.lower().endswith(".parquet")
    ]


def _strip_table_prefix(key: str, table_prefix: str) -> str:
    clean = table_prefix.strip("/")
    if not clean:
        return key.lstrip("/")
    prefix_slash = f"{clean}/"
    if key.startswith(prefix_slash):
        return key[len(prefix_slash) :]
    return key


def _read_inventory_rows(
    inventory_storage: ReadOnlyStorage,
    parquet_path: str,
) -> list[dict[str, Any]]:
    from purgeproof.core import MetadataParseError

    try:
        import pyarrow.parquet as pq
    except ImportError as exc:
        raise MetadataParseError(
            "Reading S3 Inventory Parquet requires the `parquet` extra (`pyarrow`): "
            "install via `uv sync --extra parquet`."
        ) from exc

    try:
        raw = inventory_storage.get_bytes(parquet_path)
    except ObjectNotFoundError:
        return []

    try:
        pf = pq.ParquetFile(io.BytesIO(raw))
        available = [c for c in _INVENTORY_COLUMNS if c in set(pf.schema_arrow.names)]
        if "key" not in available or "version_id" not in available:
            return []
        table = pf.read(columns=available)
    except Exception as exc:
        raise MetadataParseError(f"{parquet_path}: invalid S3 Inventory Parquet ({exc})") from exc

    return list(table.to_pylist())


def _row_to_noncurrent_version(
    row: dict[str, Any],
    table_prefix: str,
) -> tuple[str, ObjectVersionInfo] | None:
    key = str(row.get("key") or "")
    if not key.lower().endswith(".parquet"):
        return None
    clean_prefix = table_prefix.strip("/")
    if clean_prefix and not key.startswith(f"{clean_prefix}/"):
        return None
    if bool(row.get("is_latest", True)) or bool(row.get("is_delete_marker", False)):
        return None
    version_id = str(row.get("version_id") or "").strip()
    if not version_id:
        return None
    bucket = str(row.get("bucket") or "<bucket>")
    last_mod = row.get("last_modified_date")
    ver = ObjectVersionInfo(
        path=_strip_table_prefix(key, table_prefix),
        version_id=version_id,
        is_latest=False,
        is_delete_marker=False,
        size=int(row.get("size") or 0),
        last_modified_utc=str(last_mod) if last_mod is not None else None,
    )
    return bucket, ver


def sweep_s3_inventory_parquet(
    inventory_storage: ReadOnlyStorage,
    *,
    table_prefix: str = "",
    endpoint_url: str | None = None,
) -> list[Finding]:
    """Bulk-discover noncurrent S3 Parquet versions from S3 Inventory Parquet files."""
    parquet_files = [
        entry.path
        for entry in inventory_storage.list_prefix("")
        if entry.path.lower().endswith(".parquet")
    ]
    seen: set[tuple[str, str]] = set()
    findings: list[Finding] = []

    for inv_path in sorted(parquet_files):
        for row in _read_inventory_rows(inventory_storage, inv_path):
            parsed = _row_to_noncurrent_version(row, table_prefix)
            if parsed is None:
                continue
            bucket, ver = parsed
            dedup_key = (ver.path, ver.version_id)
            if dedup_key in seen:
                continue
            seen.add(dedup_key)
            findings.append(
                _build_s3_version_finding(
                    ver,
                    bucket=bucket,
                    table_prefix=table_prefix,
                    endpoint_url=endpoint_url,
                )
            )
    return findings


def sweep_shadow_retention(
    storage: ReadOnlyStorage,
    retention_posture: dict[str, Any],
    *,
    removed_paths: Iterable[str] = (),
    table_prefix: str = "",
    inventory_storage: ReadOnlyStorage | None = None,
) -> list[Finding]:
    """Sweep cloud object-storage shadow layers (noncurrent versions & soft-deleted Parquet)."""
    kind = str(retention_posture.get("kind", ""))
    if kind in ("LOCAL_FILESYSTEM", "SKIPPED", "OPAQUE_MANAGED_STORAGE", ""):
        return []

    prefixes = [p.lstrip("/") for p in removed_paths if p and p.strip()]
    if not prefixes:
        prefixes = [""]
    versions = _collect_unique_versions(storage, prefixes)

    findings: list[Finding] = []
    if kind == "S3_VERSIONING":
        findings.extend(_sweep_s3_versions(versions, retention_posture, table_prefix))
        if inventory_storage is not None:
            endpoint_raw = retention_posture.get("endpoint_url")
            endpoint_url = (
                str(endpoint_raw) if isinstance(endpoint_raw, str) and endpoint_raw else None
            )
            inv_findings = sweep_s3_inventory_parquet(
                inventory_storage,
                table_prefix=table_prefix,
                endpoint_url=endpoint_url,
            )
            existing_artifacts = {f.artifact_path for f in findings}
            findings.extend(f for f in inv_findings if f.artifact_path not in existing_artifacts)
        return findings

    if kind == "AZURE_SOFT_DELETE":
        return _sweep_azure_soft_deletes(versions, retention_posture)

    if kind == "GCS_SOFT_DELETE":
        return _sweep_gcs_soft_deletes(versions, retention_posture)

    return []
