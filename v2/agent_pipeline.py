#!/usr/bin/env python3
"""NovaSuite V2.3 - Supervised local-first multi-agent pipeline (zero auto-remediation)."""
from __future__ import annotations
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import urllib.error
import urllib.request
from typing import Any

from v2.audit_attestation import build_attestation, render_markdown
from v2.correlate_exposure import correlate

ALLOWED_DECISIONS = {"approve", "defer", "reject"}

@dataclass
class ApprovalRecord:
    finding_key: str
    decision: str
    reviewer: str
    justification: str
    timestamp_utc: str

def agent_collector(snapshot: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Read-only collector agent: normalizes input without touching OS/network."""
    if not isinstance(snapshot, list):
        return []
    return [dict(item) for item in snapshot if isinstance(item, dict)]

def agent_correlator(
    entries: list[dict[str, Any]],
    widened_history: dict[str, int] | None = None,
) -> list[dict[str, Any]]:
    """Correlator agent: deterministic risk scoring."""
    return correlate(entries, widened_history=widened_history)

def _ollama_summary(findings: list[dict[str, Any]], model: str = "llama3", timeout_s: float = 2.0) -> str | None:
    """Optional local Ollama call; returns None if unreachable (deterministic fallback)."""
    payload = json.dumps({
        "model": model,
        "stream": False,
        "prompt": (
            "Summarize these read-only exposure findings in 2 concise French sentences, "
            "no remediation commands: " + json.dumps(findings[:10])
        ),
    }).encode("utf-8")
    req = urllib.request.Request(
        "http://127.0.0.1:11434/api/generate",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            text = str(body.get("response", "")).strip()
            return text or None
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        return None

def agent_evidence_writer(
    findings: list[dict[str, Any]],
    allowlist: dict[str, Any] | None = None,
    chain_fingerprint: str = "UNSEALED",
    use_ollama: bool = True,
) -> dict[str, Any]:
    """Evidence writer agent: produces attestation + optional Ollama summary with fallback."""
    att = build_attestation(findings, allowlist=allowlist, chain_fingerprint=chain_fingerprint)
    md = render_markdown(att)
    ollama_note = _ollama_summary(findings) if use_ollama else None
    summary = ollama_note or (
        f"Repli déterministe : {len(findings)} écart(s) corrélé(s), approbation humaine requise."
    )
    return {
        "attestation": att,
        "markdown": md,
        "summary": summary,
        "llm_used": "ollama:llama3" if ollama_note else "deterministic_fallback",
    }

def record_human_approval(
    finding_key: str,
    decision: str,
    reviewer: str,
    justification: str,
) -> dict[str, Any]:
    """Explicit human-in-the-loop review queue entry (no auto-execution)."""
    norm = decision.strip().lower()
    if norm not in ALLOWED_DECISIONS:
        raise ValueError(f"Invalid decision '{decision}'; expected one of {sorted(ALLOWED_DECISIONS)}")
    if not justification.strip():
        raise ValueError("Justification is mandatory for human approval")
    rec = ApprovalRecord(
        finding_key=finding_key,
        decision=norm,
        reviewer=reviewer.strip() or "reviewer",
        justification=justification.strip(),
        timestamp_utc=datetime.now(timezone.utc).isoformat(),
    )
    return rec.__dict__

def run_pipeline(
    snapshot: list[dict[str, Any]],
    widened_history: dict[str, int] | None = None,
    allowlist: dict[str, Any] | None = None,
    chain_fingerprint: str = "UNSEALED",
    use_ollama: bool = False,
) -> dict[str, Any]:
    collected = agent_collector(snapshot)
    correlated = agent_correlator(collected, widened_history=widened_history)
    evidence = agent_evidence_writer(
        correlated,
        allowlist=allowlist,
        chain_fingerprint=chain_fingerprint,
        use_ollama=use_ollama,
    )
    return {
        "automated_remediation": False,
        "collected_count": len(collected),
        "correlated": correlated,
        "evidence": evidence,
        "approval_queue": [],
    }
