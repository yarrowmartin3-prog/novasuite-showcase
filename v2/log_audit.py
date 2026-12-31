#!/usr/bin/env python3
import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()

def last_line_hash(log_file: Path) -> str:
    if not log_file.exists():
        return "GENESIS"
    lines = [ln for ln in log_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not lines:
        return "GENESIS"
    return hashlib.sha256(lines[-1].encode("utf-8")).hexdigest()

def main():
    parser = argparse.ArgumentParser(description="Journal d'audit append-only chaïné SHA-256")
    parser.add_argument("ports_file", type=Path)
    parser.add_argument("allowlist_file", type=Path)
    parser.add_argument("summary_json", type=Path)
    parser.add_argument("--log-file", type=Path, default=Path.home() / "novasuite-ai/runs/audit_log.jsonl")
    parser.add_argument("--approved-by", default=None)
    parser.add_argument("--ticket-ref", default=None)
    args = parser.parse_args()

    summary_data = json.loads(args.summary_json.read_text(encoding="utf-8"))
    args.log_file.parent.mkdir(parents=True, exist_ok=True)

    approved = bool(args.approved_by)
    entry = {
        "ts_utc": datetime.now(timezone.utc).isoformat(),
        "prev_hash": last_line_hash(args.log_file),
        "ports_file": str(args.ports_file),
        "ports_sha256": sha256_file(args.ports_file),
        "allowlist_sha256": sha256_file(args.allowlist_file),
        "review_count": len(summary_data.get("review", [])),
        "unknown_count": len(summary_data.get("unknown", [])),
        "human_approval_required": not approved,
        "approved_by": args.approved_by,
        "approval_ts_utc": datetime.now(timezone.utc).isoformat() if approved else None,
        "ticket_ref": args.ticket_ref,
    }

    with args.log_file.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")

    print(json.dumps(entry, ensure_ascii=False))

if __name__ == "__main__":
    main()
