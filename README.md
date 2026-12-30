# NovaSuite Technologies — Showcase Architecture

Public sanitized showcase for **NovaSuite Technologies** (MSP / Cybersecurity & Compliance Automation).
This repository documents the engineering methodology, verification milestones, and architectural boundaries **without exposing private telemetry, credentials, or local vault artifacts**.

---

## Architecture: Sanitized Showcase vs. Encrypted Vault

- **Public Showcase (this repo):** High-level documentation, governance alignment, verification protocol, and sanitized summaries.
- **Private Local Vault (excluded via `.gitignore`):** Raw chained telemetry logs, sealed archives, off-host backups, keys, and local environment paths.

## Campaign Status (v37.0 – v48.0)

- **Status:** Sealed and closed (49/49 chained telemetry entries verified offline).
- **Hardware Root of Trust:** TPM 2.0 (`0x81010002`) attestation anchor.
- **Compliance Alignment:** Designed around **Loi 25 (Québec)**, **NIST CSF 2.0**, **ISO 27001**, and **NIS2** hygiene principles.

## Service Offerings

- **Audit Express:** Focused entry-level assessment (exposed ports, basic access hygiene, and Loi 25 readiness summary).
- **Aegis Monitoring:** Ongoing monitoring, drift checks, and structured reporting cadence.

## Known Scope & Limitations (Transparency)

- Current automated tooling focuses on **vulnerability scanning, port analysis, and guided remediation** — it is **not** marketed as a full real-time autonomous EDR/XDR replacement.
- Production hardening, adversarial dry-runs with documented rollback, and external peer review are the active next phase prior to broader client rollout.

## Next Milestones

1. Complete isolated dry-run validation (with documented rollback procedures) for local LLM-assisted analysis.
2. Publish anonymized sample compliance report outputs (FR/EN).
3. Record a reproducible 3-minute demonstration workflow.
