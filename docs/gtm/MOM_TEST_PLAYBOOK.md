# Stage 6 Validation Playbook — 15 DACH Buyer Interviews & Fixed-Scope Diagnostic

**Goal (per `docs/EXECUTION_PLAN.md`):** Validate real, budgeted pain before building custom Enterprise connectors.
- **Target:** 15 Mom-Test interviews with Heads of Data, Staff Data Architects, Platform Leads, and DPOs at German/DACH FinTechs, InsurTechs, B2C E-Commerce, and HealthTechs running Iceberg or Delta Lake.
- **Go / No-Go Threshold:** `>= 5 / 15` confirm active Art. 17 physical-erasure / audit pain unprompted **AND** `>= 1` design partner signs an LOI or **€3,500 Fixed-Scope Forensic Diagnostic Audit**.

---

## 1. Cold Outreach Templates (Zero Pitch, High Reply Rate)

### German (LinkedIn DM / Email — Staff Architect / Head of Data)
> Hallo [Vorname],
>
> ich forsche gerade zu DSGVO Art. 17 Löschprozessen auf Apache Iceberg / Delta Lake (konkret: was nach `DELETE` + `VACUUM` noch in `_delta_log/_sidecars`, Avro-Manifesten oder S3-Versioning liegen bleibt).
>
> Ich habe dazu ein kleines, rein lesendes Open-Source-Linter-Tool veröffentlicht — will dir aber nichts verkaufen. Mich interessiert schlicht, wie ihr das bei [Firma] in der Praxis löst (oder ob es für euch überhaupt ein Thema in Audits ist).
>
> Hättest du diese oder nächste Woche 15 Minuten für einen kurzen fachlichen Austausch?
>
> Viele Grüße, Timor

### English (LinkedIn DM / Email)
> Hi [First Name],
>
> I've been researching GDPR Art. 17 physical erasure edge cases on Iceberg & Delta Lake (specifically what survives `DELETE` + `VACUUM` inside `_delta_log/_sidecars`, Avro `truncate(16)` bounds, DVs, and S3 versioning).
>
> I'm not pitching anything — just talking to 15 DACH data platform leads to understand how teams actually handle and prove Art. 17 erasure during audits today. Would you be open to a 15-minute peer chat next week?
>
> Best, Timor

---

## 2. 15-Minute Mom-Test Interview Script (Do NOT Pitch First)

**Golden Rules:** Talk about their life and past events, not your idea. Ask for specifics ("Walk me through the last time..."). Only mention `PurgeProof` in the last 3 minutes if genuine pain surfaces.

### Part A — Current Reality & Past Behavior (8 min)
1. *"Walk me through what happened the last time your team processed a GDPR Art. 17 erasure request (or an auditor/DPO asked for proof of deletion) on your lakehouse."*
   - (DE: *"Kannst du mich kurz durch das letzte Mal führen, als ihr eine Art.-17-Löschanfrage im Lakehouse umgesetzt oder gegenüber DSB/Prüfer nachgewiesen habt?"*)
2. *"Which storage stack are you on today — Iceberg or Delta, and AWS S3 / Azure ADLS Gen2 / GCS / EU S3?"*
3. *"How do you verify today that the bytes are actually gone — not just logically deleted behind Deletion Vectors, `_delta_log`, Avro stats, or bucket versioning?"*
4. *"When was the last time an erasure job broke, timed out, cost way too much Spark compute, or got flagged in a BaFin / ISO 27001 / DPO review?"*

### Part B — Pain Severity & Existing Workarounds (4 min)
5. *"How many engineering hours per month (or per audit cycle) go into maintaining RTBF jobs and collecting audit evidence?"*
6. *"Have you tried solving this with native tools (Databricks, Macie, Purview, OneTrust, Kertos, heyData, DataGuard) or custom scripts? Where did those stop?"*
7. *"If an auditor asked tomorrow for cryptographic proof that 500 erased customer IDs are physically gone across Parquet, manifests/logs, and S3 versions, what would your team have to do?"*

### Part C — Closing & Signal Test (3 min — Only if Pain Confirmed)
8. *"If there were a read-only CLI you could run inside your own VPC in 2 minutes (zero write IAM permissions, zero PII leaving your network) that outputs a minimal remediation SQL/S3 script and an offline Ed25519 receipt — would you want to run the Apache 2.0 linter on one staging table this week?"*
9. **Commitment escalation (real signal, not compliments):**
   - Level 1: Runs `purgeproof lint` on a staging table and shares sanitized finding codes.
   - Level 2: Introduces their DPO / Security Lead for a 20-min review.
   - Level 3: Signs a **€3,500 Fixed-Scope Diagnostic Audit** or Design Partner LOI.

---

## 3. Fixed-Scope Paid Diagnostic Offer Sheet (€3,500)

- **Title:** *GDPR Art. 17 Lakehouse Zero-Residual Forensic Diagnostic (Fixed Scope · 5 Days)*
- **Price:** **€3,500** (100% credited toward Year-1 Team `€6,900/yr` or Enterprise `€18,000–€36,000/yr` license upon conversion).
- **Zero Risk / Security Guarantee:** Strictly read-only execution inside customer's own EU VPC (least-privilege IAM policy from `deploy/iam/`), zero write/delete permissions, zero raw PII egress.
- **Deliverables:**
  1. Full 4-layer forensic audit (`lint` + `verify`) across up to 5 production Iceberg/Delta tables & bucket shadow-retention layers.
  2. Minimal surgical SQL + S3/Azure/GCS remediation scripts targeting only affected `<1%` files.
  3. Post-remediation re-verification run + air-gapped Ed25519 signed Art. 17 auditor bundle (plus Kertos / heyData / DataGuard / Fides JSON export if used).
  4. 60-minute executive readout with Data Platform Lead + DPO.

---

## 4. 15-Interview Tracking Scorecard

| # | Company / Vertical | Role | Stack (Format / Cloud) | Unprompted Art. 17 Pain? (Y/N) | Current Gap / Bug Hit | Commitment Level (0–3) | Notes |
| :---: | :--- | :--- | :--- | :---: | :--- | :---: | :--- |
| 1 | | | | | | | |
| 2 | | | | | | | |
| 3 | | | | | | | |
| 4 | | | | | | | |
| 5 | | | | | | | |
| 6 | | | | | | | |
| 7 | | | | | | | |
| 8 | | | | | | | |
| 9 | | | | | | | |
| 10 | | | | | | | |
| 11 | | | | | | | |
| 12 | | | | | | | |
| 13 | | | | | | | |
| 14 | | | | | | | |
| 15 | | | | | | | |
