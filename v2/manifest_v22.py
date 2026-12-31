#!/usr/bin/env python3
"""NovaSuite V2.2 - Deterministic SHA-256 manifest builder (read-only)."""
from __future__ import annotations
import hashlib
import json
import sys
from pathlib import Path

def build_manifest(files: list[Path]) -> dict[str, str]:
    manifest: dict[str, str] = {}
    for p in sorted(files, key=lambda x: x.name):
        if p.is_file():
            digest = hashlib.sha256(p.read_bytes()).hexdigest()
            manifest[p.name] = digest
    return manifest

if __name__ == "__main__":
    targets = [Path(a) for a in sys.argv[1:]] or list(Path(__file__).resolve().parent.glob("*.py"))
    print(json.dumps(build_manifest(targets), indent=2, ensure_ascii=False))
