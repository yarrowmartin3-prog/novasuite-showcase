#!/usr/bin/env python3
"""NovaSuite V2.2 - Hygiene & leak check on repo files (read-only)."""
from __future__ import annotations
import re
import sys
from pathlib import Path

FORBIDDEN = [
    re.compile(r"/home/[a-zA-Z0-9_-]+"),
    re.compile(r"RAVEN_USB"),
    re.compile(r"0x81010002"),
    re.compile(r"BEGIN (RSA|OPENSSH|PGP) PRIVATE KEY"),
]

def scan_repo(root: Path) -> list[str]:
    hits: list[str] = []
    for p in sorted(root.rglob("*")):
        if not p.is_file() or any(part in {".git", "__pycache__", ".pytest_cache"} for part in p.parts):
            continue
        if p.name == "check_hygiene.py":
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for pat in FORBIDDEN:
            if pat.search(text):
                hits.append(f"{p}: matched {pat.pattern}")
    return hits

if __name__ == "__main__":
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    findings = scan_repo(root)
    if findings:
        for f in findings:
            print(f, file=sys.stderr)
        sys.exit(1)
    print("HYGIENE_OK")
