#!/usr/bin/env python3
import argparse
import json
import re
import sys
from pathlib import Path

def load_allowlist(path: Path):
    with path.open("r", encoding="utf-8") as f:
        return json.load(f).get("rules", [])

def parse_ss_line(line: str):
    parts = line.split()
    if len(parts) < 5 or parts[0] not in ("tcp", "udp"):
        return None
    proto, state, local = parts[0], parts[1], parts[4]
    if ":" not in local:
        return None
    bind, port_str = local.rsplit(":", 1)
    if not port_str.isdigit():
        return None

    proc_match = re.search(r'\("([^"]+)",pid=(\d+)', line)
    return {
        "proto": proto,
        "state": state,
        "bind": bind,
        "port": int(port_str),
        "process": proc_match.group(1) if proc_match else "unknown",
        "pid": int(proc_match.group(2)) if proc_match else None,
    }

def classify(entry, rules):
    for r in rules:
        if r["proto"] != entry["proto"] or r["port"] != entry["port"]:
            continue
        bind_ok = r.get("bind", "*") in ("*", entry["bind"])
        proc_ok = r.get("process", "*") in ("*", entry["process"])
        if bind_ok and proc_ok:
            status = "review" if "qualifier" in r["reason"].lower() else "allowed"
            return status, r["reason"]
    return "unknown", "Non present dans l'allowlist"


def severity_rank(entry: dict) -> int:
    bind = entry.get("bind", "")
    if bind in ("0.0.0.0", "[::]", "*"):
        return 1 if entry.get("port") == 22 or entry.get("proto") == "tcp" else 2
    if bind in ("127.0.0.1", "::1"):
        return 2
    return 3

def main():
    parser = argparse.ArgumentParser(description="Parseur deterministe ss -tulnp")
    parser.add_argument("ports_file", type=Path)
    parser.add_argument("allowlist", nargs="?", type=Path, default=Path(__file__).with_name("allowlist.json"))
    parser.add_argument("--summary-only", action="store_true", help="Exporte uniquement review et unknown pour le LLM")
    args = parser.parse_args()

    rules = load_allowlist(args.allowlist)
    results = {"allowed": [], "review": [], "unknown": []}

    for raw in args.ports_file.read_text(encoding="utf-8").splitlines():
        entry = parse_ss_line(raw)
        if not entry:
            continue
        status, reason = classify(entry, rules)
        entry["reason"] = reason
        results[status].append(entry)

    results["review"].sort(key=lambda e: (severity_rank(e), e["port"]))
    results["unknown"].sort(key=lambda e: (severity_rank(e), e["port"]))
    payload = {"review": results["review"], "unknown": results["unknown"]} if args.summary_only else results
    print(json.dumps(payload, indent=2, ensure_ascii=False))

if __name__ == "__main__":
    main()
