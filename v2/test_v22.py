from datetime import date
from v2.audit_attestation import build_attestation, check_expirations, render_markdown
from v2.correlate_exposure import correlate

def test_widened_history_increases_score():
    snap = [{"proto": "tcp", "port": 8080, "address": "0.0.0.0"}]
    base = correlate(snap, {})[0]["risk_score"]
    boosted = correlate(snap, {"tcp:8080:0.0.0.0": 2})[0]["risk_score"]
    assert boosted > base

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

def test_attestation_markdown():
    att = build_attestation([], chain_fingerprint="SHA256_TEST")
    md = render_markdown(att)
    assert "Loi 25" in md and "NIS2" in md and "SHA256_TEST" in md
