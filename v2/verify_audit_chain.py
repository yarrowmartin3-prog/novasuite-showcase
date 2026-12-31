#!/usr/bin/env python3
import hashlib
import json
import sys
from pathlib import Path

def main():
    log_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path.home() / "novasuite-ai/runs/audit_log.jsonl"
    if not log_path.exists():
        print("MISSING_LOG")
        sys.exit(1)

    lines = [ln for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not lines:
        print("EMPTY_LOG")
        sys.exit(0)

    for idx, line in enumerate(lines):
        rec = json.loads(line)
        if idx == 0:
            continue
        expected = hashlib.sha256(lines[idx - 1].encode("utf-8")).hexdigest()
        actual = rec.get("prev_hash")
        if actual != expected:
            print(f"BROKEN_CHAIN at line {idx + 1}: expected={expected[:12]} actual={str(actual)[:12]}")
            sys.exit(2)

    print(f"CHAIN_OK: {len(lines)} entries verified")

if __name__ == "__main__":
    main()
