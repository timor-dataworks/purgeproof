"""Thin Airflow / Dagster post-DSAR verification gate wrappers (zero external SDK deps)."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from purgeproof.core import verify_table
from purgeproof.core.parquet_scan import ParquetScanConfig
from purgeproof.findings import TableFormat, Verdict
from purgeproof.matcher import load_subjects_file
from purgeproof.receipt.builder import build_auditor_bundle, sign_report_receipt
from purgeproof.receipt.canonical import sha256_hex, to_canonical_json_bytes
from purgeproof.storage import open_readonly_storage


class VerificationGateError(RuntimeError):
    """Raised when a post-DSAR verification gate detects un-purged residual data."""


@dataclass(frozen=True)
class GateResult:
    """Zero-PII XCom / Dagster AssetMaterialization metadata returned by the post-DSAR gate."""

    table_uri: str
    table_format: str
    verdict: str
    finding_count: int
    subject_count: int
    subject_set_sha256: str
    report_sha256: str
    receipt_path: str | None = None
    bundle_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "table_uri": self.table_uri,
            "table_format": self.table_format,
            "verdict": self.verdict,
            "finding_count": self.finding_count,
            "subject_count": self.subject_count,
            "subject_set_sha256": self.subject_set_sha256,
            "report_sha256": self.report_sha256,
            "receipt_path": self.receipt_path,
            "bundle_path": self.bundle_path,
        }


def _write_optional_artifacts(
    report: Any,
    *,
    signing_key_hex: str | None,
    receipt_out: Path | None,
    bundle_out: Path | None,
    table_name: str,
) -> tuple[str | None, str | None]:
    if receipt_out is None and bundle_out is None:
        return None, None
    if not signing_key_hex:
        raise ValueError("signing_key_hex is required when receipt_out or bundle_out is specified")

    signed = sign_report_receipt(report, signing_key_hex)
    written_receipt: str | None = None
    written_bundle: str | None = None

    if receipt_out is not None:
        receipt_out.parent.mkdir(parents=True, exist_ok=True)
        receipt_out.write_text(json.dumps(signed.to_dict(), indent=2) + "\n", encoding="utf-8")
        written_receipt = str(receipt_out)

    if bundle_out is not None:
        bundle = build_auditor_bundle(report, signed, table_name=table_name)
        bundle_out.parent.mkdir(parents=True, exist_ok=True)
        bundle_out.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
        written_bundle = str(bundle_out)

    return written_receipt, written_bundle


def run_post_dsar_gate(
    table_uri: str,
    subjects_path: Path | str,
    *,
    pii_columns: Iterable[str] | None = None,
    prehashed: bool = False,
    subject_column: str | None = None,
    explicit_format: TableFormat | None = None,
    check_storage: bool = True,
    fail_on_residual: bool = True,
    signing_key_hex: str | None = None,
    receipt_out: Path | str | None = None,
    bundle_out: Path | str | None = None,
    table_name: str = "<table>",
    region: str = "eu-central-1",
    endpoint_url: str | None = None,
    scan_config: ParquetScanConfig | None = None,
) -> GateResult:
    """Execute a read-only post-DSAR verification gate suitable for Airflow/Dagster/CI."""
    subjects = load_subjects_file(
        Path(subjects_path),
        column=subject_column,
        prehashed=prehashed,
    )
    storage, canonical_uri = open_readonly_storage(
        table_uri,
        region=region,
        endpoint_url=endpoint_url,
    )
    report = verify_table(
        storage,
        canonical_uri,
        subjects,
        explicit_format=explicit_format,
        check_storage=check_storage,
        pii_columns=pii_columns,
        scan_config=scan_config,
    )

    written_receipt, written_bundle = _write_optional_artifacts(
        report,
        signing_key_hex=signing_key_hex,
        receipt_out=Path(receipt_out) if receipt_out is not None else None,
        bundle_out=Path(bundle_out) if bundle_out is not None else None,
        table_name=table_name,
    )

    result = GateResult(
        table_uri=canonical_uri,
        table_format=report.table_format.value,
        verdict=report.verdict.value,
        finding_count=len(report.findings),
        subject_count=subjects.count,
        subject_set_sha256=subjects.subject_set_sha256,
        report_sha256=sha256_hex(to_canonical_json_bytes(report.to_dict())),
        receipt_path=written_receipt,
        bundle_path=written_bundle,
    )

    if fail_on_residual and report.verdict is not Verdict.CLEAN_ZERO_RESIDUAL:
        raise VerificationGateError(
            f"PurgeProof gate failed for {canonical_uri}: verdict={report.verdict.value}, "
            f"findings={len(report.findings)}, report_sha256={result.report_sha256[:16]}..."
        )
    return result


def build_airflow_callable(
    table_uri: str,
    subjects_path: Path | str,
    **gate_kwargs: Any,
) -> Callable[..., dict[str, Any]]:
    """Return a zero-PII `python_callable` for Airflow PythonOperator / @task (XCom-safe dict)."""

    def _task_callable(**_airflow_context: Any) -> dict[str, Any]:
        return run_post_dsar_gate(table_uri, subjects_path, **gate_kwargs).to_dict()

    return _task_callable


def build_dagster_op_callable(
    table_uri: str,
    subjects_path: Path | str,
    **gate_kwargs: Any,
) -> Callable[[Any], dict[str, Any]]:
    """Return a Dagster `@op` / `@asset` body callable logging zero-PII summary to context."""

    def _op_callable(context: Any = None) -> dict[str, Any]:
        result = run_post_dsar_gate(table_uri, subjects_path, **gate_kwargs).to_dict()
        log = getattr(context, "log", None)
        if log is not None and hasattr(log, "info"):
            log.info(
                "PurgeProof verified %s: verdict=%s findings=%d report_sha256=%s",
                result["table_uri"],
                result["verdict"],
                result["finding_count"],
                result["report_sha256"],
            )
        return result

    return _op_callable
