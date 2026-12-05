"""CLI entrypoint for PurgeProof (`purgeproof lint | verify | plan | receipt`)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING

from purgeproof import __version__
from purgeproof.core import lint_table, remediation, verify_table
from purgeproof.core.parquet_scan import ParquetScanConfig
from purgeproof.findings import AuditReport, TableFormat, Verdict
from purgeproof.integrations.grc import GrcProvider, format_grc_evidence
from purgeproof.matcher import load_subjects_file
from purgeproof.receipt import SignedReceipt
from purgeproof.receipt.builder import build_auditor_bundle, sign_report_receipt
from purgeproof.receipt.ed25519 import generate_keypair_hex, verify_receipt
from purgeproof.storage import ReadOnlyStorage, open_readonly_storage

_SIGNING_KEY_ENV = "PURGEPROOF_SIGNING_KEY_HEX"


def _add_common_table_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--format",
        choices=["auto", "iceberg", "delta"],
        default="auto",
        help="Explicit table format or auto-detect",
    )
    parser.add_argument(
        "--output",
        choices=["markdown", "json"],
        default="markdown",
        help="Report output format",
    )
    parser.add_argument(
        "--pii-columns",
        default="",
        help="Comma-separated PII column names to target",
    )
    parser.add_argument(
        "--check-storage",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Audit bucket/container shadow-retention posture (default: enabled)",
    )
    parser.add_argument("--region", default="eu-central-1", help="S3 region name")
    parser.add_argument(
        "--endpoint-url",
        default=None,
        help="Custom S3-compatible endpoint URL (Hetzner, STACKIT, OVH, Ceph, MinIO)",
    )
    parser.add_argument(
        "--table-s3",
        action="store_true",
        help="Flag AWS S3 Tables managed storage (reports opaque version boundary honestly)",
    )


def _add_verify_subparser(sub: AnySubparsers) -> None:
    p_verify = sub.add_parser(
        "verify",
        help="Verify zero residual bytes across metadata, Parquet & cloud shadow retention",
    )
    p_verify.add_argument(
        "table_uri",
        help="Local directory path or cloud table URI (s3://, gs://, abfss://)",
    )
    p_verify.add_argument(
        "--subjects",
        type=Path,
        required=True,
        help="Local newline or CSV subject list file (stays strictly in-VPC)",
    )
    p_verify.add_argument("--subject-column", default=None, help="CSV subject column name")
    p_verify.add_argument(
        "--prehashed",
        action="store_true",
        help="Treat subject entries as 64-hex-char SHA-256 digests",
    )
    p_verify.add_argument("--max-concurrency", type=int, default=32, help="Max worker threads")
    p_verify.add_argument(
        "--dictionary-page-first",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Use Tier 3 Dictionary-Page-First pruning (default: enabled)",
    )
    p_verify.add_argument("--modified-after", default=None, help="Tier 1 ISO-8601 UTC lower bound")
    p_verify.add_argument("--modified-before", default=None, help="Tier 1 ISO-8601 UTC upper bound")
    p_verify.add_argument(
        "--s3-inventory",
        default=None,
        help="Optional local path or s3:// URI containing S3 Inventory Parquet files",
    )
    p_verify.add_argument(
        "--receipt-out",
        type=Path,
        default=None,
        help="Optional path to write offline Ed25519 signed Art. 17 receipt JSON",
    )
    p_verify.add_argument(
        "--bundle-out",
        type=Path,
        default=None,
        help="Optional path to write self-contained zero-PII Art. 17 auditor bundle JSON",
    )
    p_verify.add_argument(
        "--signing-key-file",
        type=Path,
        default=None,
        help=f"Path to 64-hex-char Ed25519 private key file (or set {_SIGNING_KEY_ENV})",
    )
    p_verify.add_argument(
        "--table-name",
        default="<table>",
        help="Logical SQL table identifier for remediation plans & auditor bundles",
    )
    _add_common_table_args(p_verify)


def _add_receipt_subparser(sub: AnySubparsers) -> None:
    p_receipt = sub.add_parser("receipt", help="Offline Ed25519 receipt & GRC evidence utilities")
    rsub = p_receipt.add_subparsers(dest="receipt_action", required=True)
    rsub.add_parser("keygen", help="Generate an offline Ed25519 keypair (hex)")

    p_sign = rsub.add_parser("sign", help="Sign an existing AuditReport JSON offline")
    p_sign.add_argument("report", type=Path, help="Path to JSON AuditReport")
    p_sign.add_argument(
        "--signing-key-file",
        type=Path,
        default=None,
        help=f"Path to 64-hex-char Ed25519 private key file (or set {_SIGNING_KEY_ENV})",
    )
    p_sign.add_argument("--out", type=Path, required=True, help="Output path for signed receipt")
    p_sign.add_argument("--snapshot-id", default="latest", help="Snapshot or Delta version ID")

    p_rver = rsub.add_parser("verify", help="Verify a signed receipt JSON offline")
    p_rver.add_argument("receipt", type=Path, help="Path to signed receipt JSON")
    p_rver.add_argument("--pubkey", required=True, help="Trusted Ed25519 public key (64 hex chars)")

    p_grc = rsub.add_parser(
        "export-grc",
        help="Export zero-PII Art. 17 evidence JSON for Kertos, heyData, DataGuard, or Fides",
    )
    p_grc.add_argument("report", type=Path, help="Path to JSON AuditReport")
    p_grc.add_argument("--receipt", type=Path, required=True, help="Path to signed receipt JSON")
    p_grc.add_argument(
        "--provider",
        choices=[p.value for p in GrcProvider],
        required=True,
        help="Target GRC platform schema",
    )
    p_grc.add_argument("--request-id", required=True, help="DSAR / Privacy Request ticket ID")


if TYPE_CHECKING:
    AnySubparsers = argparse._SubParsersAction[argparse.ArgumentParser]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="purgeproof",
        description=(
            "Read-only Spark-free Iceberg & Delta Lake GDPR Art. 17 zero-residual verifier."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_lint = sub.add_parser("lint", help="Run read-only table posture linting (Phase 0 OSS wedge)")
    p_lint.add_argument(
        "path",
        help="Local directory path or cloud table URI (s3://, gs://, abfss://)",
    )
    _add_common_table_args(p_lint)

    _add_verify_subparser(sub)

    p_plan = sub.add_parser("plan", help="Render a surgical remediation plan from a JSON report")
    p_plan.add_argument("report", type=Path, help="Path to JSON AuditReport")
    p_plan.add_argument(
        "--format",
        choices=["markdown", "sql", "shell", "json"],
        default="markdown",
        help="Remediation plan output format (default: markdown)",
    )
    p_plan.add_argument(
        "--table-name",
        default="<table>",
        help="Logical SQL table identifier for generated ALTER/CALL/VACUUM statements",
    )

    _add_receipt_subparser(sub)
    return parser


def _parse_pii_columns(raw: str) -> list[str] | None:
    cols = [c.strip() for c in raw.split(",") if c.strip()]
    return cols or None


def _load_signing_key_hex(key_file: Path | None) -> str:
    if key_file is not None:
        return key_file.read_text(encoding="utf-8").strip()
    env_val = os.environ.get(_SIGNING_KEY_ENV, "").strip()
    if env_val:
        return env_val
    raise ValueError(f"signing key required: pass --signing-key-file or set {_SIGNING_KEY_ENV}")


def _emit_report(report: AuditReport, output_format: str, *, table_name: str = "<table>") -> int:
    if output_format == "json":
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(remediation.render_remediation_markdown(report, table_name=table_name), end="")
    return 0 if report.verdict is Verdict.CLEAN_ZERO_RESIDUAL else 2


def _write_verify_receipt_artifacts(report: AuditReport, args: argparse.Namespace) -> None:
    if args.receipt_out is None and args.bundle_out is None:
        return
    key_hex = _load_signing_key_hex(args.signing_key_file)
    signed = sign_report_receipt(report, key_hex)
    if args.receipt_out is not None:
        args.receipt_out.parent.mkdir(parents=True, exist_ok=True)
        args.receipt_out.write_text(json.dumps(signed.to_dict(), indent=2) + "\n", encoding="utf-8")
    if args.bundle_out is not None:
        bundle = build_auditor_bundle(report, signed, table_name=str(args.table_name))
        args.bundle_out.parent.mkdir(parents=True, exist_ok=True)
        args.bundle_out.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")


def _cmd_lint(args: argparse.Namespace) -> int:
    storage, canonical_uri = open_readonly_storage(
        str(args.path),
        region=args.region,
        endpoint_url=args.endpoint_url,
        table_s3=bool(args.table_s3),
    )
    explicit = None if args.format == "auto" else TableFormat(args.format)
    report = lint_table(
        storage,
        canonical_uri,
        explicit_format=explicit,
        check_storage=bool(args.check_storage),
        pii_columns=_parse_pii_columns(str(args.pii_columns)),
    )
    return _emit_report(report, str(args.output))


def _cmd_verify(args: argparse.Namespace) -> int:
    subjects = load_subjects_file(
        args.subjects,
        column=args.subject_column,
        prehashed=bool(args.prehashed),
    )
    storage, canonical_uri = open_readonly_storage(
        str(args.table_uri),
        region=args.region,
        endpoint_url=args.endpoint_url,
        table_s3=bool(args.table_s3),
    )
    inv_storage: ReadOnlyStorage | None = None
    if args.s3_inventory:
        inv_storage, _ = open_readonly_storage(
            str(args.s3_inventory),
            region=args.region,
            endpoint_url=args.endpoint_url,
        )
    explicit = None if args.format == "auto" else TableFormat(args.format)
    scan_cfg = ParquetScanConfig(
        max_concurrency=max(1, int(args.max_concurrency)),
        dictionary_page_first=bool(args.dictionary_page_first),
    )
    report = verify_table(
        storage,
        canonical_uri,
        subjects,
        explicit_format=explicit,
        check_storage=bool(args.check_storage),
        pii_columns=_parse_pii_columns(str(args.pii_columns)),
        scan_config=scan_cfg,
        modified_after_utc=args.modified_after,
        modified_before_utc=args.modified_before,
        inventory_storage=inv_storage,
    )
    _write_verify_receipt_artifacts(report, args)
    return _emit_report(report, str(args.output), table_name=str(args.table_name))


def _cmd_plan(args: argparse.Namespace) -> int:
    raw = json.loads(args.report.read_text(encoding="utf-8"))
    parsed = AuditReport.from_dict(raw)
    table_name = str(args.table_name)
    fmt = str(args.format)

    if fmt == "markdown":
        print(remediation.render_remediation_markdown(parsed, table_name=table_name), end="")
        return 0

    plan = remediation.build_surgical_plan(parsed, table_name=table_name)
    renderers: dict[str, Callable[[remediation.SurgicalRemediationPlan], str]] = {
        "sql": remediation.render_plan_sql,
        "shell": remediation.render_plan_shell,
        "json": remediation.render_plan_json,
    }
    print(renderers[fmt](plan), end="")
    return 0


def _receipt_keygen(_args: argparse.Namespace) -> int:
    priv_hex, pub_hex = generate_keypair_hex()
    print(f"PRIVATE_KEY_HEX={priv_hex}")
    print(f"PUBLIC_KEY_HEX={pub_hex}")
    return 0


def _receipt_sign(args: argparse.Namespace) -> int:
    report = AuditReport.from_dict(json.loads(args.report.read_text(encoding="utf-8")))
    key_hex = _load_signing_key_hex(args.signing_key_file)
    signed = sign_report_receipt(report, key_hex, snapshot_or_version_id=str(args.snapshot_id))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(signed.to_dict(), indent=2) + "\n", encoding="utf-8")
    print(f"SIGNED Ed25519 receipt -> {args.out} (key_id={signed.key_id})")
    return 0


def _receipt_verify(args: argparse.Namespace) -> int:
    signed = SignedReceipt.from_dict(json.loads(args.receipt.read_text(encoding="utf-8")))
    verify_receipt(signed, str(args.pubkey))
    print(
        f"VALID Ed25519 receipt (key_id={signed.key_id}, "
        f"verdict={signed.payload.verdict.value}, "
        f"findings={signed.payload.finding_count})"
    )
    return 0


def _receipt_export_grc(args: argparse.Namespace) -> int:
    report = AuditReport.from_dict(json.loads(args.report.read_text(encoding="utf-8")))
    signed = SignedReceipt.from_dict(json.loads(args.receipt.read_text(encoding="utf-8")))
    payload = format_grc_evidence(
        str(args.provider),
        report,
        signed,
        request_id=str(args.request_id),
    )
    print(json.dumps(payload, indent=2))
    return 0


_RECEIPT_ACTIONS: dict[str, Callable[[argparse.Namespace], int]] = {
    "keygen": _receipt_keygen,
    "sign": _receipt_sign,
    "verify": _receipt_verify,
    "export-grc": _receipt_export_grc,
}


def _cmd_receipt(args: argparse.Namespace) -> int:
    handler = _RECEIPT_ACTIONS.get(str(args.receipt_action))
    return handler(args) if handler is not None else 1


_COMMANDS: dict[str, Callable[[argparse.Namespace], int]] = {
    "lint": _cmd_lint,
    "verify": _cmd_verify,
    "plan": _cmd_plan,
    "receipt": _cmd_receipt,
}


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    handler = _COMMANDS.get(str(args.command))
    if handler is None:
        return 1
    try:
        return handler(args)
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
