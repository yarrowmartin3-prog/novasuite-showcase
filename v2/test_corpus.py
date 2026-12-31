import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
CORPUS_DIR = ROOT / "corpus"
ALLOWLIST = ROOT / "allowlist.json"

def test_corpus_files_exist():
    files = sorted(CORPUS_DIR.glob("*.txt"))
    assert len(files) == 10

def test_empty_snapshot_returns_empty_buckets(tmp_path):
    summary_path = tmp_path / "empty_summary.json"
    summary_path.write_text('{"review": [], "unknown": []}', encoding="utf-8")
    out = subprocess.check_output(
        [sys.executable, str(ROOT / "llm_router.py"), str(summary_path), "--timeout", "1"],
        text=True,
    )
    data = json.loads(out)
    assert data["source"] == "deterministic_fallback"
    assert data["items"] == []

def test_ssh_fixture_present():
    content = (CORPUS_DIR / "01_ssh_exposed.txt").read_text(encoding="utf-8")
    assert "0.0.0.0:22" in content and "[::]:22" in content
