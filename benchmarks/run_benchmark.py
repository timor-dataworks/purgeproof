"""Real-world large-dataset benchmark runner & end-to-end GDPR Art. 17 proof suite."""

from __future__ import annotations

import argparse
import json
import os
import platform
import resource
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from benchmarks.dataset_builder import (
    ALL_PLANTED_SUBJECTS,
    NEEDLE_BLOOM_EMAIL,
    NEEDLE_DELTA_EMAIL,
    NEEDLE_DICT_EMAIL,
    NEEDLE_IBAN,
    NEEDLE_MANIFEST_EMAIL,
    NEEDLE_ORPHAN_EMAIL,
    NEEDLE_PLAIN_EMAIL,
    PRESETS,
    BuiltDataset,
    build_benchmark_datasets,
)
from purgeproof.core import verify_table
from purgeproof.core.parquet_scan import (
    CandidateDataFile,
    ParquetScanConfig,
    scan_parquet_candidates,
)
from purgeproof.core.remediation import (
    build_surgical_plan,
    render_plan_shell,
    render_plan_sql,
    render_remediation_markdown,
)
from purgeproof.core.shadow_retention import sweep_s3_inventory_parquet
from purgeproof.findings import AuditReport, FindingCode, LeakLayer, Verdict
from purgeproof.integrations.grc import GrcProvider, format_grc_evidence
from purgeproof.matcher import SubjectLookup, load_subjects_file, subject_sha256_hex
from purgeproof.receipt.builder import build_auditor_bundle, sign_report_receipt
from purgeproof.receipt.ed25519 import generate_keypair_hex, verify_receipt
from purgeproof.storage.local import LocalStorage
from purgeproof.storage.s3 import S3ReadOnlyConfig, S3ReadOnlyStorage

_MIB = 1024 * 1024
_GIB = 1024 * 1024 * 1024
_FIFTY_TB_BYTES = 50 * 1024 * 1024 * 1024 * 1024
_VPC_25GBPS_BYTES_PER_SEC = (25 * 1_000_000_000) / 8
_S3_GET_COST_PER_1K_USD = 0.0004


@dataclass(frozen=True)
class ScanModeBenchmark:
    mode: str
    dataset_bytes: int
    dataset_rows: int
    files_total: int
    elapsed_seconds: float
    bytes_read: int
    bytes_read_pct: float
    range_requests: int
    throughput_gb_per_sec: float
    throughput_mrows_per_sec: float
    row_groups_pruned_bloom: int
    row_groups_pruned_dictionary: int
    row_groups_scanned_data_pages: int
    matches_found: int
    recall_ok: bool


@dataclass(frozen=True)
class BenchmarkReport:
    scale: str
    executed_at_utc: str
    platform_info: str
    cpu_count: int
    build_seconds: float
    peak_rss_mib: float
    isolated_scanner_rss_mib: float
    iceberg_modes: tuple[ScanModeBenchmark, ...]
    bloom_modes: tuple[ScanModeBenchmark, ...]
    delta_elapsed_seconds: float
    delta_dataset_bytes: int
    delta_findings_count: int
    delta_recall_ok: bool
    inventory_rows: int
    inventory_elapsed_seconds: float
    inventory_noncurrent_found: int
    moto_s3_sweep_seconds: float
    moto_s3_cycle_ok: bool
    receipt_verified: bool
    zero_raw_pii_verified: bool
    projection_50tb: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "scale": self.scale,
            "executed_at_utc": self.executed_at_utc,
            "platform_info": self.platform_info,
            "cpu_count": self.cpu_count,
            "build_seconds": round(self.build_seconds, 3),
            "peak_rss_mib": round(self.peak_rss_mib, 1),
            "isolated_scanner_rss_mib": round(self.isolated_scanner_rss_mib, 1),
            "iceberg_modes": [asdict(m) for m in self.iceberg_modes],
            "bloom_modes": [asdict(m) for m in self.bloom_modes],
            "delta_elapsed_seconds": round(self.delta_elapsed_seconds, 3),
            "delta_dataset_bytes": self.delta_dataset_bytes,
            "delta_findings_count": self.delta_findings_count,
            "delta_recall_ok": self.delta_recall_ok,
            "inventory_rows": self.inventory_rows,
            "inventory_elapsed_seconds": round(self.inventory_elapsed_seconds, 3),
            "inventory_noncurrent_found": self.inventory_noncurrent_found,
            "moto_s3_sweep_seconds": round(self.moto_s3_sweep_seconds, 3),
            "moto_s3_cycle_ok": self.moto_s3_cycle_ok,
            "receipt_verified": self.receipt_verified,
            "zero_raw_pii_verified": self.zero_raw_pii_verified,
            "projection_50tb": self.projection_50tb,
        }


def _peak_rss_mib() -> float:
    raw = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return raw / _MIB if sys.platform == "darwin" else raw / 1024.0


def _measure_isolated_scanner_rss_mib(iceberg_dir: Path, subjects_file: Path) -> float:
    """Measure PurgeProof's isolated Peak RSS in a fresh subprocess (excluding generator RAM)."""
    script = (
        "import resource, sys; from pathlib import Path; "
        "from purgeproof.core import verify_table; "
        "from purgeproof.matcher import load_subjects_file; "
        "from purgeproof.storage.local import LocalStorage; "
        "d = Path(sys.argv[1]); s = load_subjects_file(Path(sys.argv[2])); "
        "verify_table(LocalStorage(d), f'file://{d}', s, pii_columns=['email']); "
        "raw = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss; "
        "print(raw / (1024 * 1024) if sys.platform == 'darwin' else raw / 1024.0)"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script, str(iceberg_dir), str(subjects_file)],
        check=True,
        capture_output=True,
        text=True,
    )
    return float(proc.stdout.strip())


def _benchmark_naive_full_scan(
    parquet_dir: Path,
    subjects: SubjectLookup,
    dataset_bytes: int,
    dataset_rows: int,
    expected_hashes: set[str],
    workers: int,
) -> ScanModeBenchmark:
    """Baseline A: Naive full-file PyArrow Parquet read across all 32 columns."""
    import pyarrow.parquet as pq

    files = sorted(parquet_dir.rglob("*.parquet"))

    def _read_full(path: Path) -> set[str]:
        table = pq.read_table(path)
        hits: set[str] = set()
        for val in table.column("email").to_pylist():
            digest = subjects.match_value(val)
            if digest is not None:
                hits.add(digest)
        return hits

    t0 = time.perf_counter()
    found: set[str] = set()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for file_hits in pool.map(_read_full, files):
            found.update(file_hits)
    elapsed = max(1e-6, time.perf_counter() - t0)

    return ScanModeBenchmark(
        mode="Naive Full-File Scan (all 32 cols)",
        dataset_bytes=dataset_bytes,
        dataset_rows=dataset_rows,
        files_total=len(files),
        elapsed_seconds=elapsed,
        bytes_read=dataset_bytes,
        bytes_read_pct=100.0,
        range_requests=len(files),
        throughput_gb_per_sec=(dataset_bytes / _GIB) / elapsed,
        throughput_mrows_per_sec=(dataset_rows / 1_000_000) / elapsed,
        row_groups_pruned_bloom=0,
        row_groups_pruned_dictionary=0,
        row_groups_scanned_data_pages=len(files),
        matches_found=len(found),
        recall_ok=expected_hashes.issubset(found),
    )


def _benchmark_purgeproof_scan(
    label: str,
    storage_root: Path,
    prefix: str,
    subjects: SubjectLookup,
    dataset_bytes: int,
    dataset_rows: int,
    expected_hashes: set[str],
    config: ParquetScanConfig,
) -> ScanModeBenchmark:
    storage = LocalStorage(storage_root)
    candidates = [
        CandidateDataFile(path=m.path, size_bytes=m.size)
        for m in storage.list_prefix(prefix)
        if m.path.endswith(".parquet")
    ]
    t0 = time.perf_counter()
    res = scan_parquet_candidates(
        storage,
        candidates,
        subjects,
        pii_columns=["email"],
        config=config,
    )
    elapsed = max(1e-6, time.perf_counter() - t0)
    found_hashes = {m.subject_sha256 for m in res.matches}
    pct = (res.stats.bytes_read / dataset_bytes * 100.0) if dataset_bytes else 0.0

    return ScanModeBenchmark(
        mode=label,
        dataset_bytes=dataset_bytes,
        dataset_rows=dataset_rows,
        files_total=res.stats.files_total,
        elapsed_seconds=elapsed,
        bytes_read=res.stats.bytes_read,
        bytes_read_pct=pct,
        range_requests=res.stats.range_requests,
        throughput_gb_per_sec=(dataset_bytes / _GIB) / elapsed,
        throughput_mrows_per_sec=(dataset_rows / 1_000_000) / elapsed,
        row_groups_pruned_bloom=res.stats.row_groups_pruned_bloom,
        row_groups_pruned_dictionary=res.stats.row_groups_pruned_dictionary,
        row_groups_scanned_data_pages=res.stats.row_groups_scanned_data_pages,
        matches_found=len(found_hashes),
        recall_ok=expected_hashes.issubset(found_hashes),
    )


def _verify_iceberg_and_artifacts(
    ds: BuiltDataset,
    subjects: SubjectLookup,
) -> tuple[bool, bool]:
    """Run full verify_table on Iceberg + sign Ed25519 receipt + scan all outputs for raw PII."""
    report = verify_table(
        LocalStorage(ds.iceberg_dir),
        f"file://{ds.iceberg_dir}",
        subjects,
        pii_columns=["email"],
    )
    codes = {f.code for f in report.findings}
    expected_codes = {
        FindingCode.PARQUET_ACTIVE_RESIDUAL,
        FindingCode.ICEBERG_MANIFEST_BOUNDS_LEAK,
        FindingCode.INVERTED_DELETE_MANIFEST_BOUNDS,
        FindingCode.LOGICAL_ONLY_NOT_PURGED,
    }
    if not expected_codes.issubset(codes):
        raise AssertionError(f"Iceberg missing expected codes: {expected_codes - codes}")

    found_hashes = {f.subject_sha256 for f in report.findings if f.subject_sha256}
    expected_hashes = {
        subject_sha256_hex(NEEDLE_DICT_EMAIL),
        subject_sha256_hex(NEEDLE_PLAIN_EMAIL),
        subject_sha256_hex(NEEDLE_ORPHAN_EMAIL),
        subject_sha256_hex(NEEDLE_MANIFEST_EMAIL),
    }
    if not expected_hashes.issubset(found_hashes):
        raise AssertionError("Iceberg verify_table missed one or more planted subject needles!")
    if not any(f.layer is LeakLayer.ORPHAN_FILE for f in report.findings):
        raise AssertionError("Iceberg verify_table missed orphan Parquet residual!")

    return _verify_receipt_and_zero_pii(report)


def _verify_receipt_and_zero_pii(report: AuditReport) -> tuple[bool, bool]:
    priv_hex, pub_hex = generate_keypair_hex()
    signed = sign_report_receipt(report, priv_hex, snapshot_or_version_id="snap-100")
    verify_receipt(signed, pub_hex)

    bundle = build_auditor_bundle(report, signed, table_name="prod.customers")
    plan = build_surgical_plan(report, table_name="prod.customers")
    grc_blobs = [
        json.dumps(format_grc_evidence(p, report, signed, request_id="DSAR-BENCH-001"))
        for p in GrcProvider
    ]
    all_outputs = [
        json.dumps(report.to_dict()),
        render_remediation_markdown(report, table_name="prod.customers"),
        render_plan_sql(plan),
        render_plan_shell(plan),
        json.dumps(signed.to_dict()),
        json.dumps(bundle),
        *grc_blobs,
    ]
    forbidden = [*ALL_PLANTED_SUBJECTS, NEEDLE_IBAN, NEEDLE_MANIFEST_EMAIL[:16]]
    zero_pii = all(secret not in blob for blob in all_outputs for secret in forbidden)
    return True, zero_pii


def _benchmark_delta_workload(
    ds: BuiltDataset,
    subjects: SubjectLookup,
) -> tuple[float, int, bool]:
    t0 = time.perf_counter()
    report = verify_table(
        LocalStorage(ds.delta_dir),
        f"file://{ds.delta_dir}",
        subjects,
        pii_columns=["email"],
    )
    elapsed = max(1e-6, time.perf_counter() - t0)
    codes = {f.code for f in report.findings}
    expected_codes = {
        FindingCode.DELTA_SIDECAR_STATS_LEAK,
        FindingCode.DELTA_COMMIT_INFO_PREDICATE_LEAK,
        FindingCode.LIQUID_CLUSTERING_REORG_NOOP_RISK,
        FindingCode.DELTA_ACTIVE_DELETION_VECTORS,
        FindingCode.PARQUET_ACTIVE_RESIDUAL,
    }
    found_hashes = {f.subject_sha256 for f in report.findings if f.subject_sha256}
    expected_hashes = {
        subject_sha256_hex(NEEDLE_DELTA_EMAIL),
        subject_sha256_hex(NEEDLE_ORPHAN_EMAIL),
    }
    recall_ok = (
        expected_codes.issubset(codes)
        and expected_hashes.issubset(found_hashes)
        and any(f.layer is LeakLayer.ORPHAN_FILE for f in report.findings)
    )
    return elapsed, len(report.findings), recall_ok


def _benchmark_moto_s3_shadow_cycle(subjects: SubjectLookup) -> tuple[float, bool]:
    """Benchmark targeted list_object_versions + purge cycle on a versioned moto S3 bucket."""
    import boto3
    import pyarrow as pa
    import pyarrow.parquet as pq
    from moto import mock_aws

    env_keys = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_DEFAULT_REGION")
    prev = {k: os.environ.get(k) for k in env_keys}
    os.environ["AWS_ACCESS_KEY_ID"] = "testing"
    os.environ["AWS_SECRET_ACCESS_KEY"] = "testing"
    os.environ["AWS_DEFAULT_REGION"] = "eu-central-1"

    try:
        with mock_aws(), tempfile.TemporaryDirectory() as tmp:
            s3 = boto3.client("s3", region_name="eu-central-1")
            bucket, prefix = "bench-eu-lake", "silver/customers"
            s3.create_bucket(
                Bucket=bucket,
                CreateBucketConfiguration={"LocationConstraint": "eu-central-1"},
            )
            s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
            s3.put_bucket_lifecycle_configuration(
                Bucket=bucket,
                LifecycleConfiguration={
                    "Rules": [
                        {
                            "ID": "nc-1d",
                            "Status": "Enabled",
                            "Filter": {"Prefix": ""},
                            "NoncurrentVersionExpiration": {"NoncurrentDays": 1},
                        }
                    ]
                },
            )
            meta = {
                "format-version": 2,
                "properties": {
                    "write.metadata.delete-after-commit.enabled": "true",
                    "write.metadata.metrics.default": "none",
                },
                "refs": {"main": {"snapshot-id": 1}},
            }
            s3.put_object(
                Bucket=bucket,
                Key=f"{prefix}/metadata/v1.metadata.json",
                Body=json.dumps(meta).encode("utf-8"),
            )
            clean_pq = Path(tmp) / "clean.parquet"
            pq.write_table(pa.table({"email": ["alive@example.invalid"]}), clean_pq)
            s3.put_object(
                Bucket=bucket, Key=f"{prefix}/data/clean.parquet", Body=clean_pq.read_bytes()
            )
            # Upload & delete 20 removed Parquet files -> 20 hidden noncurrent versions
            removed_keys: list[str] = []
            for idx in range(20):
                key = f"{prefix}/data/removed-{idx:03d}.parquet"
                s3.put_object(Bucket=bucket, Key=key, Body=b"PAR1-synthetic-noncurrent")
                s3.delete_object(Bucket=bucket, Key=key)
                removed_keys.append(key)

            storage = S3ReadOnlyStorage(
                S3ReadOnlyConfig(bucket=bucket, prefix=prefix, region="eu-central-1")
            )
            t0 = time.perf_counter()
            pre = verify_table(storage, f"s3://{bucket}/{prefix}", subjects, pii_columns=["email"])
            elapsed = max(1e-6, time.perf_counter() - t0)

            nc_findings = [
                f for f in pre.findings if f.code is FindingCode.S3_NONCURRENT_PARQUET_VERSION
            ]
            # Purge all 20 noncurrent versions and re-verify CLEAN
            for ver in storage.list_versions_for_prefix("data/"):
                if not ver.is_delete_marker and not ver.is_latest:
                    s3.delete_object(
                        Bucket=bucket, Key=f"{prefix}/{ver.path}", VersionId=ver.version_id
                    )
            post = verify_table(storage, f"s3://{bucket}/{prefix}", subjects, pii_columns=["email"])
            ok = len(nc_findings) == 20 and post.verdict is Verdict.CLEAN_ZERO_RESIDUAL
            return elapsed, ok
    finally:
        for k, val in prev.items():
            if val is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = val


def _project_50tb(dict_mode: ScanModeBenchmark) -> dict[str, Any]:
    """Project 50 TB eu-central-1 VPC bytes, S3 GET cost, and time from measured ratios."""
    byte_ratio = dict_mode.bytes_read / max(1, dict_mode.dataset_bytes)
    projected_bytes = _FIFTY_TB_BYTES * byte_ratio
    projected_gb = projected_bytes / _GIB
    gets_per_file = dict_mode.range_requests / max(1, dict_mode.files_total)
    # 50 TB @ 200 MB avg Parquet file = 250,000 files
    files_50tb = 250_000
    projected_gets = round(files_50tb * gets_per_file)
    projected_s3_cost_usd = (projected_gets / 1000.0) * _S3_GET_COST_PER_1K_USD
    projected_25gbps_sec = projected_bytes / _VPC_25GBPS_BYTES_PER_SEC
    return {
        "measured_io_ratio_pct": round(byte_ratio * 100.0, 3),
        "projected_bytes_read_gb": round(projected_gb, 1),
        "projected_gets_250k_files": projected_gets,
        "projected_s3_get_cost_usd": round(projected_s3_cost_usd, 3),
        "projected_25gbps_vpc_seconds": round(projected_25gbps_sec, 1),
    }


def run_benchmark(scale: str, *, workdir: Path | None = None, workers: int = 8) -> BenchmarkReport:
    """Build synthetic multi-GB datasets and execute the complete 4-workload proof suite."""
    tmp_ctx = tempfile.TemporaryDirectory() if workdir is None else None
    target_root = Path(tmp_ctx.name) if tmp_ctx is not None else workdir
    assert target_root is not None

    try:
        t_build = time.perf_counter()
        ds = build_benchmark_datasets(target_root, scale, workers=workers)
        build_seconds = time.perf_counter() - t_build
        subjects = load_subjects_file(ds.subjects_file)

        ice_expected = {
            subject_sha256_hex(NEEDLE_DICT_EMAIL),
            subject_sha256_hex(NEEDLE_PLAIN_EMAIL),
            subject_sha256_hex(NEEDLE_ORPHAN_EMAIL),
        }
        ice_naive = _benchmark_naive_full_scan(
            ds.iceberg_dir / "data",
            subjects,
            ds.iceberg_total_bytes,
            ds.iceberg_total_rows,
            ice_expected,
            workers,
        )
        ice_col_only = _benchmark_purgeproof_scan(
            "Column-Only Range Scan (Tier 4)",
            ds.iceberg_dir,
            "data/",
            subjects,
            ds.iceberg_total_bytes,
            ds.iceberg_total_rows,
            ice_expected,
            ParquetScanConfig(
                max_concurrency=workers,
                dictionary_page_first=False,
                bloom_filter_enabled=False,
            ),
        )
        ice_dict_first = _benchmark_purgeproof_scan(
            "PurgeProof 4-Tier (Dict-Page-First)",
            ds.iceberg_dir,
            "data/",
            subjects,
            ds.iceberg_total_bytes,
            ds.iceberg_total_rows,
            ice_expected,
            ParquetScanConfig(
                max_concurrency=workers,
                dictionary_page_first=True,
                bloom_filter_enabled=True,
            ),
        )

        bloom_expected = {subject_sha256_hex(NEEDLE_BLOOM_EMAIL)}
        bloom_naive = _benchmark_naive_full_scan(
            ds.bloom_dir,
            subjects,
            ds.bloom_total_bytes,
            ds.bloom_total_rows,
            bloom_expected,
            workers,
        )
        bloom_tier2 = _benchmark_purgeproof_scan(
            "PurgeProof Tier 2 (Native Bloom Filter)",
            ds.bloom_dir,
            "",
            subjects,
            ds.bloom_total_bytes,
            ds.bloom_total_rows,
            bloom_expected,
            ParquetScanConfig(
                max_concurrency=workers,
                dictionary_page_first=False,
                bloom_filter_enabled=True,
            ),
        )

        receipt_ok, zero_pii_ok = _verify_iceberg_and_artifacts(ds, subjects)
        delta_sec, delta_count, delta_ok = _benchmark_delta_workload(ds, subjects)

        t_inv = time.perf_counter()
        inv_findings = sweep_s3_inventory_parquet(
            LocalStorage(ds.inventory_dir), table_prefix="silver/customers"
        )
        inv_sec = max(1e-6, time.perf_counter() - t_inv)

        moto_sec, moto_ok = _benchmark_moto_s3_shadow_cycle(subjects)
        isolated_rss_mib = _measure_isolated_scanner_rss_mib(ds.iceberg_dir, ds.subjects_file)

        plat_info = f"{platform.system()} {platform.machine()} · Python {platform.python_version()}"
        return BenchmarkReport(
            scale=scale,
            executed_at_utc=datetime.now(UTC).isoformat(),
            platform_info=plat_info,
            cpu_count=os.cpu_count() or 1,
            build_seconds=build_seconds,
            peak_rss_mib=_peak_rss_mib(),
            isolated_scanner_rss_mib=isolated_rss_mib,
            iceberg_modes=(ice_naive, ice_col_only, ice_dict_first),
            bloom_modes=(bloom_naive, bloom_tier2),
            delta_elapsed_seconds=delta_sec,
            delta_dataset_bytes=ds.delta_total_bytes,
            delta_findings_count=delta_count,
            delta_recall_ok=delta_ok,
            inventory_rows=ds.preset.inventory_rows,
            inventory_elapsed_seconds=inv_sec,
            inventory_noncurrent_found=len(inv_findings),
            moto_s3_sweep_seconds=moto_sec,
            moto_s3_cycle_ok=moto_ok,
            receipt_verified=receipt_ok,
            zero_raw_pii_verified=zero_pii_ok,
            projection_50tb=_project_50tb(ice_dict_first),
        )
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


def _format_mode_rows(modes: tuple[ScanModeBenchmark, ...]) -> list[str]:
    naive_sec = modes[0].elapsed_seconds
    rows: list[str] = []
    for m in modes:
        speedup = naive_sec / max(1e-6, m.elapsed_seconds)
        rows.append(
            f"| {m.mode} | `{m.bytes_read / _MIB:.1f} MiB` (`{m.bytes_read_pct:.2f}%`) "
            f"| `{m.range_requests}` | `{m.elapsed_seconds:.3f}s` (`{speedup:.1f}x`) "
            f"| `{m.throughput_gb_per_sec:.2f} GiB/s` (`{m.throughput_mrows_per_sec:.1f}M rows/s`) "
            f"| `{m.row_groups_pruned_bloom}` / `{m.row_groups_pruned_dictionary}` / "
            f"`{m.row_groups_scanned_data_pages}` | `{'PASS' if m.recall_ok else 'FAIL'}` |"
        )
    return rows


def render_benchmark_markdown(report: BenchmarkReport) -> str:
    """Render a BenchmarkReport into a publication-ready Markdown section."""
    ice = report.iceberg_modes[0]
    bf = report.bloom_modes[0]
    proj = report.projection_50tb
    table_header = (
        "| Scan Strategy | Bytes Read (% of Table) | Range GETs | "
        "Wall-Clock (Speedup) | Effective Throughput | "
        "Pruned (Bloom / Dict / Data-Page) | 100% Recall |"
    )
    table_sep = "| :--- | ---: | ---: | ---: | ---: | :---: | :---: |"
    rss_status = "PASS" if report.isolated_scanner_rss_mib < 1536 else "WARN"
    delta_status = "PASS" if report.delta_recall_ok else "FAIL"
    inv_status = "PASS" if report.inventory_noncurrent_found == 5 else "FAIL"
    moto_status = "PASS" if report.moto_s3_cycle_ok else "FAIL"
    art17_status = "PASS" if report.receipt_verified and report.zero_raw_pii_verified else "FAIL"

    lines = [
        f"## Scale: `{report.scale}` ({ice.dataset_bytes / _GIB:.2f} GiB Iceberg + "
        f"{bf.dataset_bytes / _GIB:.2f} GiB Bloom PLAIN + "
        f"{report.delta_dataset_bytes / _GIB:.2f} GiB Delta)",
        "",
        f"- **Executed:** `{report.executed_at_utc}` · "
        f"`{report.platform_info}` (`{report.cpu_count}` CPUs)",
        f"- **Dataset Generation Time:** `{report.build_seconds:.2f}s`",
        f"- **PurgeProof Isolated Peak RSS:** `{report.isolated_scanner_rss_mib:.1f} MiB` "
        f"(invariant `< 1,536 MiB`: `{rss_status}`; combined harness+generator+naive RSS: "
        f"`{report.peak_rss_mib:.1f} MiB`)",
        "",
        f"### 1. Wide 32-Column Iceberg Lakehouse (`{ice.files_total}` files · "
        f"`{ice.dataset_rows:,}` rows · `{ice.dataset_bytes / _GIB:.2f} GiB`, `metrics=none`)",
        "",
        table_header,
        table_sep,
        *_format_mode_rows(report.iceberg_modes),
        "",
        "### 2. High-Cardinality `PLAIN`-Encoded Table with Native Parquet Split Block Bloom "
        f"Filters (`{bf.files_total}` files · `{bf.dataset_rows:,}` rows · "
        f"`{bf.dataset_bytes / _GIB:.2f} GiB`)",
        "",
        table_header,
        table_sep,
        *_format_mode_rows(report.bloom_modes),
        "",
        "### 3. Delta Lake 4.x, Cloud Shadow Retention & Art. 17 Compliance Proof",
        "",
        "| Verification Check | Measured Result | Status |",
        "| :--- | :--- | :---: |",
        f"| Delta 4.x (`{report.delta_dataset_bytes / _MIB:.1f} MiB`: V2 `_sidecars`, "
        "`commitInfo`, LC `#8082`, orphan + active Parquet) | "
        f"`{report.delta_elapsed_seconds:.3f}s` · `{report.delta_findings_count}` findings "
        f"| `{delta_status}` |",
        f"| Bulk S3 Inventory Parquet sweep (`{report.inventory_rows:,}` rows, 5 planted "
        "noncurrent versions) | "
        f"`{report.inventory_elapsed_seconds:.3f}s` · `{report.inventory_noncurrent_found}/5` "
        f"found | `{inv_status}` |",
        "| Versioned `moto` S3 targeted sweep (20 hidden noncurrent Parquet versions → "
        f"surgical purge → CLEAN) | `{report.moto_s3_sweep_seconds:.3f}s` | `{moto_status}` |",
        "| Air-gapped Ed25519 receipt sign/verify + Zero raw PII across "
        "JSON/MD/SQL/Shell/Bundle/4 GRC payloads | "
        f"Receipt valid=`{report.receipt_verified}` · Zero PII=`{report.zero_raw_pii_verified}` "
        f"| `{art17_status}` |",
        "",
        "### 4. Extrapolated 50 TB `eu-central-1` VPC Economics (from Measured I/O Ratio)",
        "",
        f"- **Measured I/O Ratio (`bytes_read / table_bytes`):** "
        f"`{proj['measured_io_ratio_pct']:.3f}%`",
        "- **Projected 50 TB Bytes Transferred (Same-Region VPC `$0/GB`):** "
        f"`~{proj['projected_bytes_read_gb']} GiB`",
        "- **Projected S3 GET Requests (`250,000` files @ 200 MB avg):** "
        f"`{proj['projected_gets_250k_files']:,}` (`~${proj['projected_s3_get_cost_usd']:.2f}`)",
        "- **Projected Network Transfer Time @ 25 Gbps VPC Node:** "
        f"`~{proj['projected_25gbps_vpc_seconds']}s` "
        f"(`~{proj['projected_25gbps_vpc_seconds'] / 60:.2f} min`)",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="PurgeProof real-world large-dataset benchmark")
    parser.add_argument("--scale", choices=sorted(PRESETS), default="standard")
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--workdir", type=Path, default=None)
    parser.add_argument("--json-out", type=Path, default=None)
    parser.add_argument("--markdown-out", type=Path, default=None)
    args = parser.parse_args(argv)

    report = run_benchmark(args.scale, workdir=args.workdir, workers=max(1, args.workers))
    md = render_benchmark_markdown(report)
    print(md)

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report.to_dict(), indent=2) + "\n", encoding="utf-8")
    if args.markdown_out is not None:
        args.markdown_out.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_out.write_text(md, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
