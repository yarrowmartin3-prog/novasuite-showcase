#!/usr/bin/env python3
"""NovaSuite V2.2 - Generate JSON & Markdown attestation (human-in-the-loop)."""
from __future__ import annotations
from datetime import date, datetime
import json
from typing import Any

FRAMEWORKS = ["Loi 25", "NIST CSF 2.0", "ISO 27001", "NIS2"]

def check_expirations(allowlist: dict[str, Any], today: date | None = None) -> list[dict[str, Any]]:
    ref = today or date.today()
    alerts: list[dict[str, Any]] = []
    for item in allowlist.get("entries", []):
        exp = item.get("expires_at")
        if not exp:
            continue
        exp_date = datetime.strptime(exp, "%Y-%m-%d").date()
        days_left = (exp_date - ref).days
        if days_left <= 14:
            alerts.append({
                "proto": item.get("proto"),
                "port": item.get("port"),
                "expires_at": exp,
                "days_left": days_left,
                "window": "EXPIRED" if days_left < 0 else "J-7" if days_left <= 7 else "J-14",
            })
    return alerts

def build_attestation(
    findings: list[dict[str, Any]],
    allowlist: dict[str, Any] | None = None,
    chain_fingerprint: str = "UNSEALED",
    reviewer_required: bool = True,
) -> dict[str, Any]:
    exp_alerts = check_expirations(allowlist or {})
    return {
        "mode": "read_only_human_in_the_loop",
        "automated_remediation": False,
        "frameworks": FRAMEWORKS,
        "chain_fingerprint": chain_fingerprint,
        "reviewer_approval_required": reviewer_required,
        "findings_count": len(findings),
        "expiration_alerts": exp_alerts,
        "findings": findings,
    }

def render_markdown(att: dict[str, Any]) -> str:
    lines = [
        "# Attestation NovaSuite V2.2",
        f"- Mode : `{att['mode']}` (remédiation auto : **NON**)",
        f"- Référentiels : {', '.join(att['frameworks'])}",
        f"- Empreinte chaîne : `{att['chain_fingerprint']}`",
        f"- Écarts relevés : **{att['findings_count']}**",
        f"- Alertes expiration allowlist : **{len(att['expiration_alerts'])}**",
    ]
    for a in att["expiration_alerts"]:
        lines.append(f"  - [{a['window']}] {a['proto']}:{a['port']} expire le {a['expires_at']} ({a['days_left']} j)")
    return "\n".join(lines) + "\n"
