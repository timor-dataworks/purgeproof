"""CLI entrypoint for PurgeProof (`purgeproof lint | verify | plan | receipt`)."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable
from pathlib import Path

from purgeproof import __version__
from purgeproof.core import lint_table, remediation, verify_table
from purgeproof.core.parquet_scan import ParquetScanConfig
from purgeproof.findings import AuditReport, TableFormat, Verdict
from purgeproof.matcher import load_subjects_file
from purgeproof.receipt import SignedReceipt
from purgeproof.receipt.ed25519 import generate_keypair_hex, verify_receipt
from purgeproof.storage import ReadOnlyStorage, open_readonly_storage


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
    parser.add_argument(
        "--region",
        default="eu-central-1",
        help="S3 region name (default: eu-central-1)",
    )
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
    p_verify.add_argument(
        "--subject-column",
        default=None,
        help="CSV column name containing subject identifiers",
    )
    p_verify.add_argument(
        "--prehashed",
        action="store_true",
        help="Treat subject entries as 64-hex-char SHA-256 digests",
    )
    p_verify.add_argument(
        "--max-concurrency",
        type=int,
        default=32,
        help="Maximum bounded worker threads for byte-range Parquet scanning (default: 32)",
    )
    p_verify.add_argument(
        "--dictionary-page-first",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Use Tier 3 Dictionary-Page-First pruning (default: enabled)",
    )
    p_verify.add_argument(
        "--modified-after",
        default=None,
        help="Tier 1 ISO-8601 UTC lower bound on file last_modified_utc",
    )
    p_verify.add_argument(
        "--modified-before",
        default=None,
        help="Tier 1 ISO-8601 UTC upper bound on file last_modified_utc",
    )
    p_verify.add_argument(
        "--s3-inventory",
        default=None,
        help="Optional local path or s3:// URI containing S3 Inventory Parquet files",
    )
    _add_common_table_args(p_verify)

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

    p_receipt = sub.add_parser("receipt", help="Offline Ed25519 receipt utilities")
    receipt_sub = p_receipt.add_subparsers(dest="receipt_action", required=True)
    receipt_sub.add_parser("keygen", help="Generate an offline Ed25519 keypair (hex)")
    p_rver = receipt_sub.add_parser("verify", help="Verify a signed receipt JSON offline")
    p_rver.add_argument("receipt", type=Path, help="Path to signed receipt JSON")
    p_rver.add_argument("--pubkey", required=True, help="Trusted Ed25519 public key (64 hex chars)")

    return parser


def _parse_pii_columns(raw: str) -> list[str] | None:
    cols = [c.strip() for c in raw.split(",") if c.strip()]
    return cols or None


def _emit_report(report: AuditReport, output_format: str) -> int:
    if output_format == "json":
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(remediation.render_remediation_markdown(report), end="")
    return 0 if report.verdict is Verdict.CLEAN_ZERO_RESIDUAL else 2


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
    return _emit_report(report, str(args.output))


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


def _cmd_receipt(args: argparse.Namespace) -> int:
    if args.receipt_action == "keygen":
        priv_hex, pub_hex = generate_keypair_hex()
        print(f"PRIVATE_KEY_HEX={priv_hex}")
        print(f"PUBLIC_KEY_HEX={pub_hex}")
        return 0
    raw = json.loads(args.receipt.read_text(encoding="utf-8"))
    signed = SignedReceipt.from_dict(raw)
    verify_receipt(signed, args.pubkey)
    print(
        f"VALID Ed25519 receipt (key_id={signed.key_id}, "
        f"verdict={signed.payload.verdict.value}, "
        f"findings={signed.payload.finding_count})"
    )
    return 0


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
