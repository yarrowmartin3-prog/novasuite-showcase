#!/usr/bin/env python3
import argparse
import json
import re
import sys
from datetime import date
from pathlib import Path

DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def parse_iso_date(value: str, field: str) -> date:
    if not isinstance(value, str) or not DATE_RE.match(value):
        raise ValueError(f"{field} must be YYYY-MM-DD, got: {value!r}")
    return date.fromisoformat(value)


def validate_allowlist_data(data: object) -> list[str]:
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["root must be an object"]

    allowed_root_keys = {"version", "rules"}
    extra_root = set(data.keys()) - allowed_root_keys
    if extra_root:
        errors.append(f"unexpected root keys: {sorted(extra_root)}")

    if data.get("version") != "2.0":
        errors.append("version must be '2.0'")

    rules = data.get("rules")
    if not isinstance(rules, list):
        errors.append("rules must be a list")
        return errors

    allowed_rule_keys = {
        "proto",
        "port",
        "bind",
        "process",
        "reason",
        "justification",
        "expires_at",
        "reviewed_by",
    }

    for idx, rule in enumerate(rules):
        prefix = f"rules[{idx}]"
        if not isinstance(rule, dict):
            errors.append(f"{prefix} must be an object")
            continue

        extra = set(rule.keys()) - allowed_rule_keys
        if extra:
            errors.append(f"{prefix} unexpected keys: {sorted(extra)}")

        for req in ("proto", "port", "reason"):
            if req not in rule:
                errors.append(f"{prefix} missing required field '{req}'")

        proto = rule.get("proto")
        if proto not in ("tcp", "udp"):
            errors.append(f"{prefix}.proto must be 'tcp' or 'udp'")

        port = rule.get("port")
        if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
            errors.append(f"{prefix}.port must be an int in 1..65535")

        for str_field, min_len in (
            ("bind", 1),
            ("process", 1),
            ("reason", 8),
            ("justification", 12),
            ("reviewed_by", 2),
        ):
            if str_field in rule and rule[str_field] is not None:
                val = rule[str_field]
                if not isinstance(val, str) or len(val) < min_len:
                    errors.append(f"{prefix}.{str_field} must be str of len >= {min_len}")

        if "expires_at" in rule and rule["expires_at"] is not None:
            try:
                parse_iso_date(rule["expires_at"], f"{prefix}.expires_at")
            except ValueError as exc:
                errors.append(str(exc))

    return errors


def filter_active_rules(rules: list[dict], as_of: date | None = None) -> tuple[list[dict], list[dict]]:
    ref_date = as_of or date.today()
    active: list[dict] = []
    expired: list[dict] = []

    for rule in rules:
        exp = rule.get("expires_at")
        if exp:
            exp_date = parse_iso_date(exp, "expires_at")
            if exp_date < ref_date:
                expired.append(rule)
                continue
        active.append(rule)

    return active, expired


def load_and_validate_allowlist(path: Path, as_of: date | None = None) -> tuple[list[dict], list[dict]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    errors = validate_allowlist_data(data)
    if errors:
        raise ValueError("Allowlist v2 validation failed: " + "; ".join(errors))
    return filter_active_rules(data["rules"], as_of=as_of)


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate NovaSuite allowlist v2.0")
    parser.add_argument("path", type=Path)
    parser.add_argument("--as-of", default=None, help="Reference date YYYY-MM-DD")
    args = parser.parse_args()

    ref = parse_iso_date(args.as_of, "--as-of") if args.as_of else None
    active, expired = load_and_validate_allowlist(args.path, as_of=ref)
    print(f"ALLOWLIST_V2_OK: active={len(active)} expired={len(expired)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
