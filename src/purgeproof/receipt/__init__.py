"""Offline canonical JSON + Ed25519 zero-residual verification receipts.

Receipts NEVER store raw customer PII — only SHA-256 digests of the subject set
and the audit report.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Any


class ReceiptError(Exception):
    """Base error for cryptographic receipt generation or verification."""


class InvalidSignatureError(ReceiptError):
    """Raised when a receipt's digest or Ed25519 signature fails verification."""


class MissingCryptoDependencyError(ReceiptError):
    """Raised when Ed25519 signing/verification is invoked without the `crypto` extra."""


class ReceiptVerdict(StrEnum):
    CLEAN_ZERO_RESIDUAL = "CLEAN_ZERO_RESIDUAL"
    RESIDUAL_DETECTED = "RESIDUAL_DETECTED"
    INCOMPLETE_OPAQUE_STORAGE = "INCOMPLETE_OPAQUE_STORAGE"


@dataclass(frozen=True)
class ReceiptPayload:
    schema_version: str
    tool_version: str
    table_uri: str
    table_format: str
    snapshot_or_version_id: str
    evaluated_at_utc: str
    subject_set_sha256: str
    subject_count: int
    layers_checked: tuple[str, ...]
    opaque_boundaries_noted: tuple[str, ...]
    finding_count: int
    verdict: ReceiptVerdict
    report_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "tool_version": self.tool_version,
            "table_uri": self.table_uri,
            "table_format": self.table_format,
            "snapshot_or_version_id": self.snapshot_or_version_id,
            "evaluated_at_utc": self.evaluated_at_utc,
            "subject_set_sha256": self.subject_set_sha256,
            "subject_count": self.subject_count,
            "layers_checked": list(self.layers_checked),
            "opaque_boundaries_noted": list(self.opaque_boundaries_noted),
            "finding_count": self.finding_count,
            "verdict": self.verdict.value,
            "report_sha256": self.report_sha256,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ReceiptPayload:
        return cls(
            schema_version=str(data["schema_version"]),
            tool_version=str(data["tool_version"]),
            table_uri=str(data["table_uri"]),
            table_format=str(data["table_format"]),
            snapshot_or_version_id=str(data["snapshot_or_version_id"]),
            evaluated_at_utc=str(data["evaluated_at_utc"]),
            subject_set_sha256=str(data["subject_set_sha256"]),
            subject_count=int(data["subject_count"]),
            layers_checked=tuple(data.get("layers_checked", [])),
            opaque_boundaries_noted=tuple(data.get("opaque_boundaries_noted", [])),
            finding_count=int(data["finding_count"]),
            verdict=ReceiptVerdict(data["verdict"]),
            report_sha256=str(data["report_sha256"]),
        )


@dataclass(frozen=True)
class SignedReceipt:
    payload: ReceiptPayload
    payload_sha256: str
    key_id: str
    public_key_hex: str
    signature_hex: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "payload": self.payload.to_dict(),
            "payload_sha256": self.payload_sha256,
            "key_id": self.key_id,
            "public_key_hex": self.public_key_hex,
            "signature_hex": self.signature_hex,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SignedReceipt:
        return cls(
            payload=ReceiptPayload.from_dict(data["payload"]),
            payload_sha256=str(data["payload_sha256"]),
            key_id=str(data["key_id"]),
            public_key_hex=str(data["public_key_hex"]),
            signature_hex=str(data["signature_hex"]),
        )
