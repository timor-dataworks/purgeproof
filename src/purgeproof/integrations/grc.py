"""Zero-PII GDPR Art. 17 evidence adapters for German GRC platforms & Ethyca Fides.

Builds deterministic, strictly read-only, zero-PII webhook/evidence payloads for:
- Kertos
- heyData
- DataGuard
- Ethyca Fides

INVARIANT: Never includes raw customer PII — only SHA-256 digests, table URIs,
verdicts, finding codes, and offline-verifiable Ed25519 signed receipts.
"""

from __future__ import annotations

from collections.abc import Callable
from enum import StrEnum
from typing import Any

from purgeproof.findings import AuditReport, Verdict
from purgeproof.receipt import SignedReceipt


class GrcProvider(StrEnum):
    KERTOS = "kertos"
    HEYDATA = "heydata"
    DATAGUARD = "dataguard"
    FIDES = "fides"


def _common_proof_block(report: AuditReport, receipt: SignedReceipt) -> dict[str, Any]:
    return {
        "table_uri": report.table_uri,
        "table_format": report.table_format.value,
        "verdict": report.verdict.value,
        "finding_count": len(report.findings),
        "finding_codes": sorted({f.code.value for f in report.findings}),
        "evaluated_at_utc": report.evaluated_at_utc,
        "subject_set_sha256": receipt.payload.subject_set_sha256,
        "subject_count": receipt.payload.subject_count,
        "report_sha256": receipt.payload.report_sha256,
        "ed25519_key_id": receipt.key_id,
        "ed25519_signature_hex": receipt.signature_hex,
    }


def to_kertos_evidence(
    report: AuditReport,
    receipt: SignedReceipt,
    *,
    request_id: str,
) -> dict[str, Any]:
    """Build a zero-PII Kertos DSAR Art. 17 deletion-verification webhook payload."""
    is_clean = report.verdict is Verdict.CLEAN_ZERO_RESIDUAL
    return {
        "provider": GrcProvider.KERTOS.value,
        "schema": "kertos.dsar.erasure_proof.v1",
        "dsar_request_id": request_id,
        "status": "VERIFIED_ERASED" if is_clean else "ACTION_REQUIRED",
        "proof": _common_proof_block(report, receipt),
        "signed_receipt": receipt.to_dict(),
    }


def to_heydata_evidence(
    report: AuditReport,
    receipt: SignedReceipt,
    *,
    request_id: str,
) -> dict[str, Any]:
    """Build a zero-PII heyData GDPR Art. 17 compliance evidence payload."""
    is_clean = report.verdict is Verdict.CLEAN_ZERO_RESIDUAL
    return {
        "provider": GrcProvider.HEYDATA.value,
        "schema": "heydata.gdpr.art17_evidence.v1",
        "ticket_id": request_id,
        "compliance_state": "COMPLIANT" if is_clean else "NON_COMPLIANT_RESIDUAL",
        "evidence": _common_proof_block(report, receipt),
        "signed_receipt": receipt.to_dict(),
    }


def to_dataguard_evidence(
    report: AuditReport,
    receipt: SignedReceipt,
    *,
    request_id: str,
) -> dict[str, Any]:
    """Build a zero-PII DataGuard Privacy Platform Art. 17 attestation payload."""
    is_clean = report.verdict is Verdict.CLEAN_ZERO_RESIDUAL
    return {
        "provider": GrcProvider.DATAGUARD.value,
        "schema": "dataguard.rtbf.attestation.v1",
        "case_reference": request_id,
        "attestation_outcome": "ZERO_RESIDUAL_CONFIRMED" if is_clean else "RESIDUAL_FOUND",
        "verification": _common_proof_block(report, receipt),
        "signed_receipt": receipt.to_dict(),
    }


def to_fides_evidence(
    report: AuditReport,
    receipt: SignedReceipt,
    *,
    request_id: str,
) -> dict[str, Any]:
    """Build a zero-PII Ethyca Fides privacy-request erasure verification payload."""
    is_clean = report.verdict is Verdict.CLEAN_ZERO_RESIDUAL
    return {
        "provider": GrcProvider.FIDES.value,
        "schema": "fides.privacy_request.erasure_verification.v1",
        "privacy_request_id": request_id,
        "execution_status": "complete" if is_clean else "requires_input",
        "verification_metadata": _common_proof_block(report, receipt),
        "signed_receipt": receipt.to_dict(),
    }


_GRC_BUILDERS: dict[GrcProvider, Callable[..., dict[str, Any]]] = {
    GrcProvider.KERTOS: to_kertos_evidence,
    GrcProvider.HEYDATA: to_heydata_evidence,
    GrcProvider.DATAGUARD: to_dataguard_evidence,
    GrcProvider.FIDES: to_fides_evidence,
}


def format_grc_evidence(
    provider: GrcProvider | str,
    report: AuditReport,
    receipt: SignedReceipt,
    *,
    request_id: str,
) -> dict[str, Any]:
    """Format a zero-PII Art. 17 evidence payload for a supported GRC provider."""
    resolved = provider if isinstance(provider, GrcProvider) else GrcProvider(provider.lower())
    return _GRC_BUILDERS[resolved](report, receipt, request_id=request_id)
