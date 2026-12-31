#!/usr/bin/env python3
"""NovaSuite V2.1 - Local-first Windows port watcher (read-only, human-in-the-loop)."""
from __future__ import annotations
import json
import subprocess
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
BASELINE_FILE = BASE_DIR / "baseline_win.json"
REPORT_FILE = BASE_DIR / "last_alert.txt"

def capture_listening_ports() -> list[dict[str, object]]:
    out = subprocess.check_output(["netstat", "-ano"], text=True, errors="ignore")
    entries: dict[tuple[str, int, str], dict[str, object]] = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0] in {"TCP", "UDP"}:
            state = parts[3] if parts[0] == "TCP" else "LISTEN"
            if parts[0] == "TCP" and state != "LISTENING":
                continue
            local = parts[1]
            if ":" not in local:
                continue
            addr, port_s = local.rsplit(":", 1)
            if not port_s.isdigit():
                continue
            pid = parts[-1] if parts[-1].isdigit() else ""
            key = (parts[0].lower(), int(port_s), addr)
            entries[key] = {"proto": key[0], "port": key[1], "address": addr, "pid": pid}
    return sorted(entries.values(), key=lambda x: (x["proto"], x["port"], x["address"]))

def main() -> int:
    current = capture_listening_ports()
    if not BASELINE_FILE.exists():
        BASELINE_FILE.write_text(json.dumps(current, indent=2), encoding="utf-8")
        return 0

    baseline = json.loads(BASELINE_FILE.read_text(encoding="utf-8"))
    base_keys = {(e["proto"], e["port"], e["address"]) for e in baseline}
    curr_keys = {(e["proto"], e["port"], e["address"]) for e in current}

    added = sorted(curr_keys - base_keys)
    removed = sorted(base_keys - curr_keys)

    if added or removed:
        lines = ["=== ALERTE NOVASUITE (LECTURE SEULE - VALIDATION HUMAINE REQUISE) ==="]
        for a in added:
            lines.append(f"[ADDED]   {a[0]}:{a[1]} ({a[2]})")
        for r in removed:
            lines.append(f"[REMOVED] {r[0]}:{r[1]} ({r[2]})")
        REPORT_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
        if sys.platform == "win32":
            subprocess.Popen(["cmd", "/c", "start", "NovaSuite Alert", "cmd", "/k", f"type \"{REPORT_FILE}\""])
        return 1
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
