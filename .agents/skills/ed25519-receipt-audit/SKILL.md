---
name: ed25519-receipt-audit
description: >-
  Runbook for canonical JSON serialization, SHA-256 evidence digesting, offline
  Ed25519 signing (via cryptography), and air-gapped verification of GDPR Art.
  17 Zero-Residual Verification Receipts without leaking raw PII. Activate when
  editing src/purgeproof/receipt/ or CLI receipt subcommands.
---

# Ed25519 Zero-Residual Receipt Skill

Use this skill when implementing or modifying `src/purgeproof/receipt/` or `purgeproof receipt`.

## Receipt Security & Privacy Rules
1. **Zero Raw PII Inside Receipts:**
   - `ReceiptPayload` MUST only store `subject_set_sha256` (digest of sorted SHA-256 subject hashes) and `subject_count: int` — NEVER raw emails, names, or IDs.
2. **Deterministic Canonical Payload:**
   - Serialize `payload.to_dict()` via `to_canonical_json_bytes` (`sort_keys=True, separators=(",", ":"), ensure_ascii=False`) and digest with SHA-256 before signing or verifying.
3. **Offline Ed25519 Key Handling:**
   - Uses Rust-backed `cryptography` (`Ed25519PrivateKey` / `Ed25519PublicKey`) completely offline with zero network calls.
   - Embed `key_id` (first 16 hex chars of `SHA-256(public_key_bytes)`) so DPOs & external auditors can verify receipts air-gapped via `purgeproof receipt verify`.

## Validation Steps
- Verify round-trip sign → JSON serialize → deserialize → verify succeeds.
- Verify mutating ANY single field of `ReceiptPayload` raises `InvalidSignatureError`.
- Run `PYTHONPATH=src python3 -m unittest discover -s tests -v` (and `uv run pytest` with `--extra crypto`).
