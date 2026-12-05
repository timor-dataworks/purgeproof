"""Offline Ed25519 receipt signing, tamper detection, and CLI round-trip tests."""

from __future__ import annotations

import dataclasses
import importlib.util
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from purgeproof.cli import main as cli_main
from purgeproof.receipt import (
    InvalidSignatureError,
    ReceiptPayload,
    ReceiptVerdict,
    SignedReceipt,
)
from purgeproof.receipt.ed25519 import generate_keypair_hex, sign_receipt, verify_receipt

HAS_CRYPTO = importlib.util.find_spec("cryptography") is not None


def _sample_payload() -> ReceiptPayload:
    return ReceiptPayload(
        schema_version="1.0.0",
        tool_version="0.1.0",
        table_uri="s3://eu-lake-prod/silver/customers",
        table_format="iceberg",
        snapshot_or_version_id="snap-42",
        evaluated_at_utc="2026-12-04T18:00:00Z",
        subject_set_sha256="a" * 64,
        subject_count=3,
        layers_checked=("iceberg_manifest_bounds", "parquet_active"),
        opaque_boundaries_noted=(),
        finding_count=0,
        verdict=ReceiptVerdict.CLEAN_ZERO_RESIDUAL,
        report_sha256="b" * 64,
    )


@unittest.skipUnless(HAS_CRYPTO, "requires optional crypto extra (cryptography)")
class TestEd25519Receipt(unittest.TestCase):
    def test_sign_serialize_deserialize_verify_roundtrip(self) -> None:
        priv_hex, pub_hex = generate_keypair_hex()
        payload = _sample_payload()

        signed = sign_receipt(payload, priv_hex)
        self.assertEqual(len(signed.key_id), 16)
        self.assertEqual(signed.public_key_hex, pub_hex)

        raw = json.dumps(signed.to_dict())
        restored = SignedReceipt.from_dict(json.loads(raw))
        verify_receipt(restored, pub_hex)

    def test_tampering_any_field_or_wrong_key_raises_invalid_signature(self) -> None:
        priv_hex, pub_hex = generate_keypair_hex()
        _, other_pub = generate_keypair_hex()
        signed = sign_receipt(_sample_payload(), priv_hex)

        # Mutate payload field
        tampered_payload = dataclasses.replace(signed.payload, finding_count=1)
        tampered = dataclasses.replace(signed, payload=tampered_payload)
        with self.assertRaises(InvalidSignatureError):
            verify_receipt(tampered, pub_hex)

        # Wrong public key
        with self.assertRaises(InvalidSignatureError):
            verify_receipt(signed, other_pub)

        # Corrupted signature hex
        bad_sig = dataclasses.replace(signed, signature_hex="00" * 64)
        with self.assertRaises(InvalidSignatureError):
            verify_receipt(bad_sig, pub_hex)

    def test_cli_receipt_keygen_verify_and_plan(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["receipt", "keygen"])
        self.assertEqual(rc, 0)
        lines = dict(line.split("=", maxsplit=1) for line in buf.getvalue().strip().splitlines())
        priv_hex = lines["PRIVATE_KEY_HEX"]
        pub_hex = lines["PUBLIC_KEY_HEX"]

        signed = sign_receipt(_sample_payload(), priv_hex)
        with tempfile.TemporaryDirectory() as tmp:
            receipt_path = Path(tmp) / "art17.receipt.json"
            receipt_path.write_text(json.dumps(signed.to_dict(), indent=2), encoding="utf-8")

            verify_buf = io.StringIO()
            with redirect_stdout(verify_buf):
                rc = cli_main(["receipt", "verify", str(receipt_path), "--pubkey", pub_hex])
            self.assertEqual(rc, 0)
            self.assertIn("VALID Ed25519 receipt", verify_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
