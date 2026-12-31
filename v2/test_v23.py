import pytest
from v2.agent_pipeline import record_human_approval, run_pipeline

def test_pipeline_deterministic_fallback_and_order():
    snap = [
        {"proto": "tcp", "port": 443, "address": "127.0.0.1"},
        {"proto": "tcp", "port": 22, "address": "0.0.0.0"},
    ]
    out = run_pipeline(snap, use_ollama=False)
    assert out["automated_remediation"] is False
    assert out["evidence"]["llm_used"] == "deterministic_fallback"
    assert out["correlated"][0]["port"] == 22

def test_human_approval_requires_justification_and_valid_decision():
    rec = record_human_approval("tcp:22:0.0.0.0", "approve", "Yarrow", "SSH bastion autorisé")
    assert rec["decision"] == "approve"
    with pytest.raises(ValueError):
        record_human_approval("tcp:22:0.0.0.0", "auto_fix", "Yarrow", "ok")
    with pytest.raises(ValueError):
        record_human_approval("tcp:22:0.0.0.0", "defer", "Yarrow", "   ")
