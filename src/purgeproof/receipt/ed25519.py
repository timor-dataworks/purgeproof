"""Offline Ed25519 key generation, signing, and verification for Zero-Residual Receipts."""

from __future__ import annotations

from typing import TYPE_CHECKING

from purgeproof.receipt import (
    InvalidSignatureError,
    MissingCryptoDependencyError,
    ReceiptPayload,
    SignedReceipt,
)
from purgeproof.receipt.canonical import sha256_hex, to_canonical_json_bytes

if TYPE_CHECKING:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
        PublicFormat,
    )


def _import_ed25519() -> tuple[
    type[Ed25519PrivateKey],
    type[Ed25519PublicKey],
    type[Encoding],
    type[PrivateFormat],
    type[PublicFormat],
    type[NoEncryption],
    type[InvalidSignature],
]:
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
            Ed25519PublicKey,
        )
        from cryptography.hazmat.primitives.serialization import (
            Encoding,
            NoEncryption,
            PrivateFormat,
            PublicFormat,
        )
    except ImportError as exc:
        raise MissingCryptoDependencyError(
            "Ed25519 receipt signing requires the `crypto` extra: "
            "install via `uv sync --extra crypto` or `pip install 'purgeproof[crypto]'`."
        ) from exc
    return (
        Ed25519PrivateKey,
        Ed25519PublicKey,
        Encoding,
        PrivateFormat,
        PublicFormat,
        NoEncryption,
        InvalidSignature,
    )


def generate_keypair_hex() -> tuple[str, str]:
    """Generate a fresh offline Ed25519 keypair returned as (private_hex, public_hex)."""
    priv_cls, _, encoding, priv_fmt, pub_fmt, no_enc, _ = _import_ed25519()
    priv = priv_cls.generate()
    priv_raw = priv.private_bytes(
        encoding=encoding.Raw,
        format=priv_fmt.Raw,
        encryption_algorithm=no_enc(),
    )
    pub_raw = priv.public_key().public_bytes(
        encoding=encoding.Raw,
        format=pub_fmt.Raw,
    )
    return priv_raw.hex(), pub_raw.hex()


def sign_receipt(payload: ReceiptPayload, private_key_hex: str) -> SignedReceipt:
    """Sign a ReceiptPayload offline with a 32-byte raw Ed25519 private key (hex)."""
    priv_cls, _, encoding, _, pub_fmt, _, _ = _import_ed25519()
    priv = priv_cls.from_private_bytes(bytes.fromhex(private_key_hex.strip()))
    pub_raw = priv.public_key().public_bytes(
        encoding=encoding.Raw,
        format=pub_fmt.Raw,
    )
    canonical = to_canonical_json_bytes(payload.to_dict())
    payload_digest = sha256_hex(canonical)
    signature = priv.sign(canonical)
    return SignedReceipt(
        payload=payload,
        payload_sha256=payload_digest,
        key_id=sha256_hex(pub_raw)[:16],
        public_key_hex=pub_raw.hex(),
        signature_hex=signature.hex(),
    )


def verify_receipt(receipt: SignedReceipt, expected_public_key_hex: str) -> None:
    """Verify a SignedReceipt offline against a trusted 32-byte raw Ed25519 public key (hex)."""
    _, pub_cls, _, _, _, _, invalid_sig_exc = _import_ed25519()
    try:
        pub = pub_cls.from_public_bytes(bytes.fromhex(expected_public_key_hex.strip()))
        sig = bytes.fromhex(receipt.signature_hex.strip())
    except ValueError as exc:
        raise InvalidSignatureError(f"malformed hex key or signature: {exc}") from exc

    canonical = to_canonical_json_bytes(receipt.payload.to_dict())
    if sha256_hex(canonical) != receipt.payload_sha256:
        raise InvalidSignatureError("payload SHA-256 mismatch")

    try:
        pub.verify(sig, canonical)
    except invalid_sig_exc as exc:
        raise InvalidSignatureError("Ed25519 signature verification failed") from exc
