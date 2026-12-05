"""Phase 3 tests: verify-to-receipt pipeline, auditor bundle, GRC adapters, gates & licenses."""

from __future__ import annotations

import dataclasses
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from purgeproof.cli import main as cli_main
from purgeproof.integrations import (
    GrcProvider,
    VerificationGateError,
    build_airflow_callable,
    build_dagster_op_callable,
    run_post_dsar_gate,
)
from purgeproof.receipt import InvalidSignatureError, ReceiptVerdict, SignedReceipt
from purgeproof.receipt.ed25519 import generate_keypair_hex, verify_receipt
from purgeproof.receipt.license import (
    LicenseExpiredError,
    LicensePayload,
    LicenseTier,
    SignedLicense,
    sign_license,
    verify_license,
)

HAS_PHASE3_DEPS = all(
    importlib.util.find_spec(mod) is not None for mod in ("cryptography", "pyarrow", "fastavro")
)
HAS_CRYPTO = importlib.util.find_spec("cryptography") is not None

_FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"
if str(_FIXTURES_DIR) not in sys.path:
    sys.path.insert(0, str(_FIXTURES_DIR))

import generate_fixtures as fx  # noqa: E402


class _FakeDagsterLog:
    def __init__(self) -> None:
        self.messages: list[str] = []

    def info(self, msg: str, *args: Any) -> None:
        self.messages.append(msg % args if args else msg)


class _FakeDagsterContext:
    def __init__(self) -> None:
        self.log = _FakeDagsterLog()


class TestPhase3ReceiptsAndIntegrations(unittest.TestCase):
    @unittest.skipUnless(HAS_PHASE3_DEPS, "requires cryptography, pyarrow, and fastavro")
    def test_verify_emits_signed_receipt_auditor_bundle_and_grc_payloads_zero_pii(self) -> None:
        import pyarrow as pa
        import pyarrow.parquet as pq

        priv_hex, pub_hex = generate_keypair_hex()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ice_dir = fx.build_fx_clean_purged_iceberg(root / "iceberg")
            (ice_dir / "data").mkdir(exist_ok=True)
            pq.write_table(
                pa.table({"email": ["alive@example.invalid"]}),
                ice_dir / "data" / "part-clean.parquet",
            )
            subj_file = root / "subjects.txt"
            subj_file.write_text(f"{fx.SYNTHETIC_EMAIL}\n", encoding="utf-8")
            key_file = root / "ed25519.key"
            key_file.write_text(priv_hex, encoding="utf-8")

            report_path = root / "report.json"
            receipt_path = root / "art17.receipt.json"
            bundle_path = root / "art17.bundle.json"

            out_buf = io.StringIO()
            with redirect_stdout(out_buf):
                rc = cli_main(
                    [
                        "verify",
                        str(ice_dir),
                        "--subjects",
                        str(subj_file),
                        "--pii-columns",
                        "email",
                        "--signing-key-file",
                        str(key_file),
                        "--receipt-out",
                        str(receipt_path),
                        "--bundle-out",
                        str(bundle_path),
                        "--table-name",
                        "prod.customers",
                        "--output",
                        "json",
                    ]
                )
            self.assertEqual(rc, 0)
            report_text = out_buf.getvalue()
            report_path.write_text(report_text, encoding="utf-8")

            receipt_text = receipt_path.read_text(encoding="utf-8")
            bundle_text = bundle_path.read_text(encoding="utf-8")
            for blob in (report_text, receipt_text, bundle_text):
                self.assertNotIn(fx.SYNTHETIC_EMAIL, blob)
                self.assertNotIn(fx.SYNTHETIC_IBAN, blob)

            signed = SignedReceipt.from_dict(json.loads(receipt_text))
            verify_receipt(signed, pub_hex)
            self.assertEqual(signed.payload.verdict, ReceiptVerdict.CLEAN_ZERO_RESIDUAL)
            self.assertEqual(signed.payload.subject_count, 1)

            # Offline CLI receipt sign & export-grc for all 4 GRC providers
            resigned_path = root / "resigned.receipt.json"
            with redirect_stdout(io.StringIO()):
                rc_sign = cli_main(
                    [
                        "receipt",
                        "sign",
                        str(report_path),
                        "--signing-key-file",
                        str(key_file),
                        "--out",
                        str(resigned_path),
                        "--snapshot-id",
                        "snap-2",
                    ]
                )
            self.assertEqual(rc_sign, 0)

            for provider in GrcProvider:
                grc_buf = io.StringIO()
                with redirect_stdout(grc_buf):
                    rc_grc = cli_main(
                        [
                            "receipt",
                            "export-grc",
                            str(report_path),
                            "--receipt",
                            str(receipt_path),
                            "--provider",
                            provider.value,
                            "--request-id",
                            "DSAR-2026-0042",
                        ]
                    )
                self.assertEqual(rc_grc, 0)
                grc_raw = grc_buf.getvalue()
                self.assertNotIn(fx.SYNTHETIC_EMAIL, grc_raw)
                grc_obj = json.loads(grc_raw)
                self.assertEqual(grc_obj["provider"], provider.value)
                self.assertIn("signed_receipt", grc_obj)

    @unittest.skipUnless(HAS_PHASE3_DEPS, "requires cryptography, pyarrow, and fastavro")
    def test_airflow_and_dagster_post_dsar_gates(self) -> None:
        import pyarrow as pa
        import pyarrow.parquet as pq

        priv_hex, _ = generate_keypair_hex()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subj_file = root / "subjects.txt"
            subj_file.write_text(f"{fx.SYNTHETIC_EMAIL}\n", encoding="utf-8")

            # Clean table -> Airflow & Dagster callables succeed with zero-PII metadata
            clean_dir = fx.build_fx_clean_purged_iceberg(root / "clean")
            (clean_dir / "data").mkdir(exist_ok=True)
            pq.write_table(
                pa.table({"email": ["alive@example.invalid"]}),
                clean_dir / "data" / "part-clean.parquet",
            )
            receipt_out = root / "gate.receipt.json"
            airflow_fn = build_airflow_callable(
                str(clean_dir),
                subj_file,
                pii_columns=["email"],
                signing_key_hex=priv_hex,
                receipt_out=receipt_out,
            )
            xcom = airflow_fn(ds="2026-12-05")
            self.assertEqual(xcom["verdict"], "CLEAN_ZERO_RESIDUAL")
            self.assertEqual(xcom["finding_count"], 0)
            self.assertTrue(receipt_out.is_file())

            ctx = _FakeDagsterContext()
            dagster_fn = build_dagster_op_callable(str(clean_dir), subj_file, pii_columns=["email"])
            dagster_out = dagster_fn(ctx)
            self.assertEqual(dagster_out["verdict"], "CLEAN_ZERO_RESIDUAL")
            self.assertEqual(len(ctx.log.messages), 1)
            self.assertNotIn(fx.SYNTHETIC_EMAIL, ctx.log.messages[0])

            # Dirty table -> gate raises VerificationGateError without leaking raw PII
            dirty_dir = fx.build_fx_parquet_metrics_none(root / "dirty")
            with self.assertRaises(VerificationGateError) as err_ctx:
                run_post_dsar_gate(str(dirty_dir), subj_file, pii_columns=["email"])
            self.assertNotIn(fx.SYNTHETIC_EMAIL, str(err_ctx.exception))

    @unittest.skipUnless(HAS_CRYPTO, "requires optional crypto extra (cryptography)")
    def test_offline_ed25519_license_sign_verify_expiry_and_tamper(self) -> None:
        priv_hex, pub_hex = generate_keypair_hex()
        payload = LicensePayload(
            license_id="LIC-DE-2026-001",
            customer="Example FinTech GmbH",
            tier=LicenseTier.TEAM,
            issued_at_utc="2026-01-01T00:00:00Z",
            expires_at_utc="2027-01-01T00:00:00Z",
            max_tables=100,
        )
        signed = sign_license(payload, priv_hex)
        restored = SignedLicense.from_dict(json.loads(json.dumps(signed.to_dict())))

        verified = verify_license(
            restored,
            pub_hex,
            now_utc=datetime(2026, 6, 1, tzinfo=UTC),
        )
        self.assertEqual(verified.tier, LicenseTier.TEAM)

        with self.assertRaises(LicenseExpiredError):
            verify_license(
                restored,
                pub_hex,
                now_utc=datetime(2027, 2, 1, tzinfo=UTC),
            )

        tampered = dataclasses.replace(
            restored,
            payload=dataclasses.replace(restored.payload, tier=LicenseTier.ENTERPRISE),
        )
        with self.assertRaises(InvalidSignatureError):
            verify_license(tampered, pub_hex, now_utc=datetime(2026, 6, 1, tzinfo=UTC))


if __name__ == "__main__":
    unittest.main()
