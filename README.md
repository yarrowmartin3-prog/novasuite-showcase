# NovaSuite Technologies — Deterministic Port Audit & Compliance POC

Local-first port inventory classification and bilingual compliance reporting (Loi 25, NIST CSF 2.0, ISO 27001, NIS2) with mandatory human-in-the-loop approval.

## Architecture
- **Deterministic Parser (`v2/parse_ports.py`)**: parses `ss -tulnp`, checks `allowlist.json`, sorts by exposure severity.
- **Audit Trail (`v2/log_audit.py`)**: appends UTC execution records with SHA-256 digests.
- **60s Compliance POC (`v2/report_60s.py` & `v2/api_audit_60s.py`)**: weighted exposure score, FR/EN reports, bounded API input.

## Guardrails
- Local LLMs never execute firewall or service changes.
- Unprivileged `ss -tulnp` may omit process names.
- Validate SSH (`TCP/22`) exposure before restricting access.
