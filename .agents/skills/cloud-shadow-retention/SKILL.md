---
name: cloud-shadow-retention
description: >-
  Cloud-accurate read-only auditing rules for object-storage shadow retention
  across AWS S3 Versioning, Azure ADLS Gen2 HNS Soft-Delete, Microsoft Fabric
  OneLake, Google Cloud Storage Soft-Delete, and EU Sovereign S3 (Hetzner,
  STACKIT, OVH, Ceph, MinIO). Activate when editing src/purgeproof/storage/ or
  src/purgeproof/core/remediation.py.
---

# Cloud Shadow-Retention Auditing Skill

Use this skill when implementing or modifying `src/purgeproof/storage/` or `src/purgeproof/core/remediation.py`.

## Cloud-Specific Truth Table (Never Violate These Facts)

| Cloud / Store | Shadow-Retention Mechanism | Read-Only Audit Method | Valid Remediation Guidance |
| :--- | :--- | :--- | :--- |
| **AWS S3 & EU Sovereign S3** (Hetzner, STACKIT, OVH, Ceph RGW, MinIO) | **Bucket Versioning** (`DeleteObject` creates a Delete Marker; underlying Parquet remains readable as noncurrent version `IsLatest=false`). | Hybrid: **S3 Inventory** Parquet (queried via `duckdb`/`pyarrow`) for bulk historical sweeps + targeted **`boto3` `list_object_versions(Prefix=<removed_key>)`** on exact files removed by the erasure run (`<2s`, zero 24–48h lag). | Emit surgical `aws s3api delete-object --bucket B --key K --version-id V` commands + S3 Lifecycle `NoncurrentVersionExpiration` Terraform/JSON. |
| **AWS S3 Tables (`--table-s3`)** | Service-managed versioning (`nonCurrentDays=10` default, hard min `1d`). Raw `ListObjectVersions` blocked. | Audit table maintenance config + flag non-`main` branches/tags or Spark `gc.enabled=false` properties that silently abort automated expiry. | Report opaque managed-storage boundary honestly; emit config fix to clear blocking branches/properties. |
| **Azure ADLS Gen2 (HNS)** | **Blob Soft Delete & Container Soft Delete ONLY.** *(Blob Versioning is **UNSUPPORTED** on HNS accounts!)* | Read storage account service properties (`delete_retention_policy`) and list soft-deleted paths (`include=['deleted']`) via `azure-storage-blob`. | Never mention "ADLS Gen2 noncurrent versions"; report soft-delete retention window and soft-deleted Parquet paths. |
| **Microsoft Fabric OneLake** | **Mandatory/default 7-day file soft-delete** (workspace-configurable 1–365d or off). **No manual hard-purge API** exists for already soft-deleted files. | Inspect workspace soft-delete policy + list soft-deleted paths with exact expiry timestamp. | Report exact remaining retention expiry timestamp; advise disabling soft-delete on GDPR-strict workspaces if policy permits. |
| **Google Cloud Storage (GCS)** | **Default 7-day Soft Delete policy** (3–90d, or `0` to disable). **Early permanent deletion is explicitly impossible.** | List soft-deleted generations (`soft_deleted=True`) and read `bucket.soft_delete_policy` via `google-cloud-storage`. | Never emit a fake "force purge soft-deleted GCS file" command; report exact expiry UTC timestamp + emit `gcloud storage buckets update --clear-soft-delete` for future erasures. |

## Strict Read-Only Guardrail
- Never import or call mutating SDK methods (`put_object`, `delete_object`, `delete_blob`, `bucket.patch`, etc.) anywhere in `src/purgeproof/storage/`.
- Keep all cloud SDK dependencies in optional `pyproject.toml` extras (`[s3]`, `[azure]`, `[gcs]`) so offline tests run with zero cloud SDK installs.
