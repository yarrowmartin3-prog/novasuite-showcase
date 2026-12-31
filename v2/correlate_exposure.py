#!/usr/bin/env python3
"""NovaSuite V2.1 - Deterministic exposure correlation & risk scoring (read-only)."""
from __future__ import annotations
import json
import sys
from pathlib import Path
from typing import Any

HIGH_RISK_PORTS = {22, 23, 135, 139, 445, 3389, 5432, 6379, 27017}

def score_entry(entry: dict[str, Any]) -> dict[str, Any]:
    port = int(entry.get("port", 0))
    addr = str(entry.get("address", "")).strip()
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

    severity = "HIGH" if score >= 6 else "MEDIUM" if score >= 3 else "LOW"
    return {
        **entry,
        "wildcard": is_wildcard,
        "risk_score": score,
        "severity": severity,
        "reasons": reasons,
    }

def correlate(snapshot: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted((score_entry(e) for e in snapshot), key=lambda x: (-x["risk_score"], x.get("port", 0)))

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: correlate_exposure.py <snapshot.json>", file=sys.stderr)
        sys.exit(2)
    data = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    print(json.dumps(correlate(data), indent=2, ensure_ascii=False))
