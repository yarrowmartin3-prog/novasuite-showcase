import importlib.util
import json
from datetime import date
from pathlib import Path


def _load_validator():
    path = Path(__file__).resolve().parent / "validate_allowlist.py"
    spec = importlib.util.spec_from_file_location("validate_allowlist", path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


def test_allowlist_v2_valid_and_expiration(tmp_path):
    mod = _load_validator()
    payload = {
        "version": "2.0",
        "rules": [
            {
                "proto": "tcp",
                "port": 22,
                "bind": "127.0.0.1",
                "process": "sshd",
                "reason": "SSH local admin",
                "justification": "Maintenance locale via boucle loopback uniquement",
                "expires_at": "2026-12-01",
                "reviewed_by": "YM",
            },
            {
                "proto": "tcp",
                "port": 443,
                "bind": "0.0.0.0",
                "process": "nginx",
                "reason": "TLS ingress",
                "justification": "Point d'entree HTTPS audite pour la vitrine",
                "expires_at": "2027-06-30",
                "reviewed_by": "YM",
            },
        ],
    }
    p = tmp_path / "allowlist.v2.json"
    p.write_text(json.dumps(payload), encoding="utf-8")

    active, expired = mod.load_and_validate_allowlist(p, as_of=date(2026, 12, 30))
    assert [r["port"] for r in active] == [443]
    assert [r["port"] for r in expired] == [22]


def test_allowlist_v2_rejects_invalid_fields():
    mod = _load_validator()
    bad_payload = {
        "version": "1.0",
        "rules": [
            {
                "proto": "icmp",
                "port": 70000,
                "reason": "short",
                "extra_field": "nope",
            }
        ],
    }
    errors = mod.validate_allowlist_data(bad_payload)
    assert len(errors) >= 4
