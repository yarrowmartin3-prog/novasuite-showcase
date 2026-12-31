#!/usr/bin/env python3
"""NovaSuite V2.2 - Deterministic exposure correlation & risk scoring (read-only)."""
from __future__ import annotations
import json
import sys
from pathlib import Path
from typing import Any

HIGH_RISK_PORTS = {22, 23, 135, 139, 445, 3389, 5432, 6379, 27017}

def score_entry(entry: dict[str, Any], widened_history: dict[str, int] | None = None) -> dict[str, Any]:
    port_raw = entry.get("port", 0)
    port = int(port_raw) if str(port_raw).isdigit() else 0
    if not (0 <= port <= 65535):
        port = 0

    proto = str(entry.get("proto", "tcp")).strip().lower() or "tcp"
    addr = str(entry.get("address", "")).strip()
    key = f"{proto}:{port}:{addr}"
    history = widened_history or {}
    prior_widened = max(0, int(history.get(key, 0)))

    is_wildcard = addr in {"0.0.0.0", "::", "*", ""}
    reasons: list[str] = []
    score = 0

    if is_wildcard:
        score += 3
        reasons.append("wildcard_bind")
    if port in HIGH_RISK_PORTS:
        score += 4
        reasons.append("sensitive_port")
    if port >= 1024 and is_wildcard:
        score += 1
        reasons.append("exposed_ephemeral_or_app")
    if prior_widened > 0:
        score += min(3, prior_widened)
        reasons.append("repeated_widened_drift")

    severity = "HIGH" if score >= 6 else "MEDIUM" if score >= 3 else "LOW"
    return {
        **entry,
        "proto": proto,
        "port": port,
        "wildcard": is_wildcard,
        "prior_widened_count": prior_widened,
        "risk_score": score,
        "severity": severity,
        "reasons": reasons,
    }

def correlate(snapshot: list[dict[str, Any]], widened_history: dict[str, int] | None = None) -> list[dict[str, Any]]:
    if not isinstance(snapshot, list):
        return []
    return sorted(
        (score_entry(e, widened_history) for e in snapshot if isinstance(e, dict)),
        key=lambda x: (-x["risk_score"], x.get("port", 0), x.get("proto", "")),
    )

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: correlate_exposure.py <snapshot.json>", file=sys.stderr)
        sys.exit(2)
    path = Path(sys.argv[1])
    if not path.exists():
        print("[]")
        sys.exit(0)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        print("[]")
        sys.exit(0)
    print(json.dumps(correlate(data), indent=2, ensure_ascii=False))
