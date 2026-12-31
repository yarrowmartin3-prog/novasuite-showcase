#!/usr/bin/env python3
import argparse
import json
from pathlib import Path

from parse_ports import classify, load_allowlist, parse_ss_line

WIDE_BINDS = {"0.0.0.0", "[::]", "*"}

def snapshot_map(path: Path, rules: dict) -> dict:
    entries = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        entry = parse_ss_line(line)
        if not entry:
            continue
        status, reason = classify(entry, rules)
        key = (entry["proto"], entry["port"], entry["bind"])
        entries[key] = {
            **entry,
            "status": status,
            "reason": reason,
            "wide": entry["bind"] in WIDE_BINDS,
        }
    return entries

def compute_diff(before_path: Path, after_path: Path, allowlist_path: Path) -> dict:
    rules = load_allowlist(allowlist_path)
    before = snapshot_map(before_path, rules)
    after = snapshot_map(after_path, rules)

    added = [v for k, v in sorted(after.items()) if k not in before]
    removed = [v for k, v in sorted(before.items()) if k not in after]
    widened = [
        {"before": before[k], "after": after[k]}
        for k in sorted(set(before) & set(after))
        if not before[k]["wide"] and after[k]["wide"]
    ]
    return {
        "added_count": len(added),
        "removed_count": len(removed),
        "widened_count": len(widened),
        "added": added,
        "removed": removed,
        "widened": widened,
    }

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("before_ports", type=Path)
    parser.add_argument("after_ports", type=Path)
    parser.add_argument("--allowlist", type=Path, default=Path(__file__).with_name("allowlist.json"))
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()

    result = compute_diff(args.before_ports, args.after_ports, args.allowlist)
    rendered = json.dumps(result, indent=2, ensure_ascii=False)
    if args.out:
        args.out.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)

if __name__ == "__main__":
    main()
