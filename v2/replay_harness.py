#!/usr/bin/env python3
"""NovaSuite V2.1 - Deterministic synthetic replay harness (read-only)."""
from __future__ import annotations
import json
import sys
from pathlib import Path
from typing import Any

from correlate_exposure import correlate

def replay_diff(baseline: list[dict[str, Any]], candidate: list[dict[str, Any]]) -> dict[str, Any]:
    base_map = {(e["proto"], int(e["port"]), e.get("address", "")): e for e in baseline}
    cand_map = {(e["proto"], int(e["port"]), e.get("address", "")): e for e in candidate}

    added = [cand_map[k] for k in sorted(cand_map.keys() - base_map.keys())]
    removed = [base_map[k] for k in sorted(base_map.keys() - cand_map.keys())]
    scored_added = correlate(added)

    return {
        "added_count": len(added),
        "removed_count": len(removed),
        "high_risk_added": [x for x in scored_added if x["severity"] == "HIGH"],
        "added": scored_added,
        "removed": removed,
    }

if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("Usage: replay_harness.py <baseline.json> <candidate.json>", file=sys.stderr)
        sys.exit(2)
    b = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    c = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
    print(json.dumps(replay_diff(b, c), indent=2, ensure_ascii=False))
