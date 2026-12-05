"""Offline Ed25519 commercial license signing & verification (zero phone-home)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from purgeproof.receipt import InvalidSignatureError, ReceiptError
from purgeproof.receipt.canonical import sha256_hex, to_canonical_json_bytes
from purgeproof.receipt.ed25519 import _import_ed25519


class LicenseError(ReceiptError):
    """Raised when an offline PurgeProof license is invalid or expired."""


class LicenseExpiredError(LicenseError):
    """Raised when a cryptographically valid license has passed its expiry timestamp."""


class LicenseTier(StrEnum):
    OSS = "OSS"
    TEAM = "TEAM"
    ENTERPRISE = "ENTERPRISE"


@dataclass(frozen=True)
class LicensePayload:
    license_id: str
    customer: str
    tier: LicenseTier
    issued_at_utc: str
    expires_at_utc: str
    max_tables: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "license_id": self.license_id,
            "customer": self.customer,
            "tier": self.tier.value,
            "issued_at_utc": self.issued_at_utc,
            "expires_at_utc": self.expires_at_utc,
            "max_tables": self.max_tables,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> LicensePayload:
        return cls(
            license_id=str(data["license_id"]),
            customer=str(data["customer"]),
            tier=LicenseTier(data["tier"]),
            issued_at_utc=str(data["issued_at_utc"]),
            expires_at_utc=str(data["expires_at_utc"]),
            max_tables=int(data["max_tables"]),
        )


@dataclass(frozen=True)
class SignedLicense:
    payload: LicensePayload
    payload_sha256: str
    key_id: str
    signature_hex: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "payload": self.payload.to_dict(),
            "payload_sha256": self.payload_sha256,
            "key_id": self.key_id,
            "signature_hex": self.signature_hex,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SignedLicense:
        return cls(
            payload=LicensePayload.from_dict(data["payload"]),
            payload_sha256=str(data["payload_sha256"]),
            key_id=str(data["key_id"]),
            signature_hex=str(data["signature_hex"]),
        )


def _parse_iso_utc(raw: str) -> datetime:
    normalized = raw.strip().replace("Z", "+00:00")
    dt = datetime.fromisoformat(normalized)
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def sign_license(payload: LicensePayload, private_key_hex: str) -> SignedLicense:
    """Sign an offline PurgeProof commercial license with a raw 32-byte Ed25519 private key."""
    priv_cls, _, encoding, _, pub_fmt, _, _ = _import_ed25519()
    priv = priv_cls.from_private_bytes(bytes.fromhex(private_key_hex.strip()))
    pub_raw = priv.public_key().public_bytes(encoding=encoding.Raw, format=pub_fmt.Raw)

    canonical = to_canonical_json_bytes(payload.to_dict())
    return SignedLicense(
        payload=payload,
        payload_sha256=sha256_hex(canonical),
        key_id=sha256_hex(pub_raw)[:16],
        signature_hex=priv.sign(canonical).hex(),
    )


def verify_license(
    signed: SignedLicense,
    trusted_public_key_hex: str,
    *,
    now_utc: datetime | None = None,
) -> LicensePayload:
    """Verify an offline SignedLicense without any network calls; checks signature and expiry."""
    _, pub_cls, _, _, _, _, invalid_sig_exc = _import_ed25519()
    try:
        pub = pub_cls.from_public_bytes(bytes.fromhex(trusted_public_key_hex.strip()))
        sig = bytes.fromhex(signed.signature_hex.strip())
    except ValueError as exc:
        raise InvalidSignatureError(f"malformed license key or signature: {exc}") from exc

    canonical = to_canonical_json_bytes(signed.payload.to_dict())
    if sha256_hex(canonical) != signed.payload_sha256:
        raise InvalidSignatureError("license payload SHA-256 mismatch")

    try:
        pub.verify(sig, canonical)
    except invalid_sig_exc as exc:
        raise InvalidSignatureError("license Ed25519 signature verification failed") from exc

    current = now_utc or datetime.now(UTC)
    expires = _parse_iso_utc(signed.payload.expires_at_utc)
    if current > expires:
        raise LicenseExpiredError(
            f"license {signed.payload.license_id} expired at {expires.isoformat()}"
        )

    return signed.payload
