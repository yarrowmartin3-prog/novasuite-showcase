import json
import subprocess
import sys
from pathlib import Path

def test_summary_counts():
    v2 = Path(__file__).parent
    sample = Path.home() / "novasuite-ai/runs/dryrun_2026-12-30_1743/ports_before.txt"
    if not sample.exists():
        return
    proc = subprocess.run(
        [sys.executable, str(v2 / "parse_ports.py"), str(sample), str(v2 / "allowlist.json"), "--summary-only"],
        capture_output=True,
        text=True,
        check=True,
    )
    data = json.loads(proc.stdout)
    assert len(data["review"]) == 2
    assert any(item["port"] == 37717 for item in data["unknown"])
