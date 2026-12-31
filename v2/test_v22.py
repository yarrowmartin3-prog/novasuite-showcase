from datetime import date
from pathlib import Path
from v2.audit_attestation import build_attestation, check_expirations, render_markdown
from v2.correlate_exposure import correlate
from v2.manifest_v22 import build_manifest

def test_widened_history_increases_score():
    snap = [{"proto": "tcp", "port": 8080, "address": "0.0.0.0"}]
    base = correlate(snap, {})[0]["risk_score"]
    boosted = correlate(snap, {"tcp:8080:0.0.0.0": 2})[0]["risk_score"]
    assert boosted > base

def test_correlate_handles_empty_and_invalid_ports():
    assert correlate([]) == []
    res = correlate([{"proto": "TCP", "port": "999999", "address": "127.0.0.1"}])
    assert res[0]["port"] == 0
    assert res[0]["proto"] == "tcp"

def test_expiration_alerts_j14_j7_expired():
    allow = {
        "entries": [
            {"proto": "tcp", "port": 443, "expires_at": "2027-01-04"},
            {"proto": "tcp", "port": 8443, "expires_at": "2027-01-12"},
            {"proto": "tcp", "port": 9000, "expires_at": "2026-12-20"},
            {"proto": "tcp", "port": 22, "expires_at": "2027-06-01"},
        ]
    }
    alerts = check_expirations(allow, today=date(2026, 12, 30))
    windows = {a["port"]: a["window"] for a in alerts}
    assert windows[443] == "J-7"
    assert windows[8443] == "J-14"
    assert windows[9000] == "EXPIRED"
    assert 22 not in windows

def test_attestation_markdown_and_manifest():
    att = build_attestation([], chain_fingerprint="SHA256_TEST")
    md = render_markdown(att)
    assert "Loi 25" in md and "NIS2" in md and "SHA256_TEST" in md
    m = build_manifest([Path("v2/demo_60s_snapshot.json")])
    assert "demo_60s_snapshot.json" in m and len(m["demo_60s_snapshot.json"]) == 64
