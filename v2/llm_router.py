#!/usr/bin/env python3
import argparse
import json
import subprocess
import sys
from pathlib import Path

def deterministic_fallback(summary: dict, reason: str) -> dict:
    prioritized = []
    for item in summary.get("review", []):
        prioritized.append({
            "bucket": "review",
            "proto": item.get("proto"),
            "port": item.get("port"),
            "bind": item.get("bind"),
            "action": "human_review_required",
        })
    for item in summary.get("unknown", []):
        prioritized.append({
            "bucket": "unknown",
            "proto": item.get("proto"),
            "port": item.get("port"),
            "bind": item.get("bind"),
            "action": "verify_process_and_allowlist",
        })
    return {
        "source": "deterministic_fallback",
        "fallback_reason": reason,
        "items": prioritized,
    }

def allowed_keys(summary: dict) -> set:
    keys = set()
    for bucket in ("review", "unknown"):
        for item in summary.get(bucket, []):
            keys.add((item.get("proto"), item.get("port"), item.get("bind")))
    return keys

def route_summary(summary: dict, model: str, timeout_s: int) -> dict:
    valid = allowed_keys(summary)
    prompt = (
        "Return ONLY valid JSON with key 'items': list of {bucket,proto,port,bind,action}. "
        "Do not invent ports or categories. Input: " + json.dumps(summary, ensure_ascii=False)
    )
    try:
        proc = subprocess.run(
            ["ollama", "run", model, prompt],
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=True,
        )
        data = json.loads(proc.stdout.strip())
        items = data.get("items")
        if not isinstance(items, list):
            return deterministic_fallback(summary, "invalid_json_shape")
        clean = []
        for entry in items:
            key = (entry.get("proto"), entry.get("port"), entry.get("bind"))
            if key in valid and entry.get("bucket") in ("review", "unknown"):
                clean.append(entry)
        if len(clean) != len(items) or (valid and not clean):
            return deterministic_fallback(summary, "hallucinated_or_filtered_items")
        return {"source": f"ollama:{model}", "fallback_reason": None, "items": clean}
    except subprocess.TimeoutExpired:
        return deterministic_fallback(summary, f"timeout_{timeout_s}s")
    except Exception as exc:
        return deterministic_fallback(summary, f"error:{type(exc).__name__}")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("summary_json", type=Path)
    parser.add_argument("--model", default="llama3.2:3b")
    parser.add_argument("--timeout", type=int, default=25)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()

    summary = json.loads(args.summary_json.read_text(encoding="utf-8"))
    result = route_summary(summary, args.model, args.timeout)
    rendered = json.dumps(result, indent=2, ensure_ascii=False)
    if args.out:
        args.out.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)

if __name__ == "__main__":
    main()
