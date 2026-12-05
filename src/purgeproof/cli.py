"""CLI entrypoint for PurgeProof (`purgeproof lint | verify | plan | receipt`)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from purgeproof import __version__
from purgeproof.core import lint_table, remediation
from purgeproof.findings import AuditReport, TableFormat, Verdict
from purgeproof.receipt import SignedReceipt
from purgeproof.receipt.ed25519 import generate_keypair_hex, verify_receipt
from purgeproof.storage import open_readonly_storage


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
    p_lint.add_argument(
        "--format",
        choices=["auto", "iceberg", "delta"],
        default="auto",
        help="Explicit table format or auto-detect",
    )
    p_lint.add_argument(
        "--output",
        choices=["markdown", "json"],
        default="markdown",
        help="Report output format",
    )
    p_lint.add_argument(
        "--pii-columns",
        default="",
        help="Comma-separated PII column names to enforce metrics/stats exclusion on",
    )
    p_lint.add_argument(
        "--check-storage",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Audit bucket/container shadow-retention posture (default: enabled)",
    )
    p_lint.add_argument(
        "--region",
        default="eu-central-1",
        help="S3 region name (default: eu-central-1)",
    )
    p_lint.add_argument(
        "--endpoint-url",
        default=None,
        help="Custom S3-compatible endpoint URL (Hetzner, STACKIT, OVH, Ceph, MinIO)",
    )
    p_lint.add_argument(
        "--table-s3",
        action="store_true",
        help="Flag AWS S3 Tables managed storage (reports opaque version boundary honestly)",
    )

    p_verify = sub.add_parser(
        "verify", help="Verify zero residual bytes for a subject list (Phase 1)"
    )
    p_verify.add_argument("table_uri", help="Table path or cloud URI")
    p_verify.add_argument("--subjects", type=Path, required=True, help="Local subject list file")

    p_plan = sub.add_parser("plan", help="Render a surgical remediation plan from a JSON report")
    p_plan.add_argument("report", type=Path, help="Path to JSON AuditReport")

    p_receipt = sub.add_parser("receipt", help="Offline Ed25519 receipt utilities")
    receipt_sub = p_receipt.add_subparsers(dest="receipt_action", required=True)
    receipt_sub.add_parser("keygen", help="Generate an offline Ed25519 keypair (hex)")
    p_rver = receipt_sub.add_parser("verify", help="Verify a signed receipt JSON offline")
    p_rver.add_argument("receipt", type=Path, help="Path to signed receipt JSON")
    p_rver.add_argument("--pubkey", required=True, help="Trusted Ed25519 public key (64 hex chars)")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "lint":
            storage, canonical_uri = open_readonly_storage(
                str(args.path),
                region=args.region,
                endpoint_url=args.endpoint_url,
                table_s3=bool(args.table_s3),
            )
            explicit = None if args.format == "auto" else TableFormat(args.format)
            pii_cols = [c.strip() for c in str(args.pii_columns).split(",") if c.strip()] or None
            report = lint_table(
                storage,
                canonical_uri,
                explicit_format=explicit,
                check_storage=bool(args.check_storage),
                pii_columns=pii_cols,
            )
            if args.output == "json":
                print(json.dumps(report.to_dict(), indent=2))
            else:
                print(remediation.render_remediation_markdown(report), end="")
            return 0 if report.verdict is Verdict.CLEAN_ZERO_RESIDUAL else 2

        if args.command == "verify":
            print(
                f"error: `purgeproof verify` for '{args.table_uri}' "
                f"(subjects: {args.subjects}) is scheduled for Phase 1 "
                "(see docs/EXECUTION_PLAN.md)",
                file=sys.stderr,
            )
            return 1

        if args.command == "plan":
            raw = json.loads(args.report.read_text(encoding="utf-8"))
            parsed = AuditReport.from_dict(raw)
            print(remediation.render_remediation_markdown(parsed), end="")
            return 0

        if args.command == "receipt":
            if args.receipt_action == "keygen":
                priv_hex, pub_hex = generate_keypair_hex()
                print(f"PRIVATE_KEY_HEX={priv_hex}")
                print(f"PUBLIC_KEY_HEX={pub_hex}")
                return 0
            if args.receipt_action == "verify":
                raw = json.loads(args.receipt.read_text(encoding="utf-8"))
                signed = SignedReceipt.from_dict(raw)
                verify_receipt(signed, args.pubkey)
                print(
                    f"VALID Ed25519 receipt (key_id={signed.key_id}, "
                    f"verdict={signed.payload.verdict.value}, "
                    f"findings={signed.payload.finding_count})"
                )
                return 0
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
