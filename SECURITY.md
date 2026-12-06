# Security Policy

## Core Security Invariants

`PurgeProof` is engineered for regulated EU lakehouses (BaFin, GDPR Art. 17, DORA, ISO/IEC 27555):

1. **Strictly Read-Only by Construction:** `ReadOnlyStorage` (`src/purgeproof/storage/`) contains zero write, put, delete, or lifecycle-mutation methods. Automated tests enforce that no storage adapter exposes mutating methods.
2. **Zero Raw PII Leakage:** Erased subject identifiers stay transiently in process memory and are immediately hashed via SHA-256 for all findings, reports, logs, remediation plans, GRC payloads, and Ed25519 receipts.
3. **Zero Outbound Telemetry / Air-Gapped Execution:** `PurgeProof` makes zero phone-home or telemetry calls. Ed25519 receipt signing, receipt verification, and license verification run 100% offline.
4. **Hardened Runtime:** The container image (`deploy/Dockerfile`) and Kubernetes Helm chart (`deploy/helm/purgeproof`) enforce `runAsNonRoot` (UID `10001`), `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, and `capabilities.drop: ["ALL"]`.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities, false-negative bypasses, or PII-leak bugs.

Instead, report vulnerabilities privately via GitHub Security Advisories (**Security → Advisories → Report a vulnerability**) or direct maintainer contact, including:
- Affected version / commit SHA
- Minimal synthetic reproduction (RFC 2606 `@example.invalid` data only — never attach real customer PII)
- Expected vs. actual finding or privacy behavior

We aim to acknowledge reports within 48 hours and publish a fix + regression test promptly.
