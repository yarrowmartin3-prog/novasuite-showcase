#!/usr/bin/env python3
"""NovaSuite V2.1 - Normalized multi-OS socket parser (Linux ss / Windows netstat)."""
from __future__ import annotations
import re
from typing import Any

_ADDR_PORT_RE = re.compile(r"^(?:\[([^\]]+)\]|([^:\s]+)):(\d+)$")

def _split_addr_port(token: str) -> tuple[str, int] | None:
    m = _ADDR_PORT_RE.match(token.strip())
    if not m:
        return None
    addr = m.group(1) or m.group(2)
    port = int(m.group(3))
    return addr, port

def parse_netstat_windows(text: str) -> list[dict[str, Any]]:
    entries: dict[tuple[str, int, str], dict[str, Any]] = {}
    for raw in text.splitlines():
        parts = raw.split()
        if len(parts) < 4 or parts[0].upper() not in {"TCP", "UDP"}:
            continue
        proto = parts[0].lower()
        if proto == "tcp" and parts[3].upper() != "LISTENING":
            continue
        parsed = _split_addr_port(parts[1])
        if not parsed:
            continue
        addr, port = parsed
        pid = parts[-1] if parts[-1].isdigit() else None
        key = (proto, port, addr)
        entries[key] = {"proto": proto, "port": port, "address": addr, "pid": pid, "source": "netstat_win"}
    return sorted(entries.values(), key=lambda x: (x["proto"], x["port"], x["address"]))

def parse_ss_linux(text: str) -> list[dict[str, Any]]:
    entries: dict[tuple[str, int, str], dict[str, Any]] = {}
    for raw in text.splitlines():
        parts = raw.split()
        if len(parts) < 5 or parts[0].lower() not in {"tcp", "udp"}:
            continue
        proto = parts[0].lower()
        local = parts[4]
        parsed = _split_addr_port(local)
        if not parsed:
            continue
        addr, port = parsed
        pid_match = re.search(r"pid=(\d+)", raw)
        pid = pid_match.group(1) if pid_match else None
        key = (proto, port, addr)
        entries[key] = {"proto": proto, "port": port, "address": addr, "pid": pid, "source": "ss_linux"}
    return sorted(entries.values(), key=lambda x: (x["proto"], x["port"], x["address"]))

def parse_auto(text: str) -> list[dict[str, Any]]:
    if "LISTENING" in text or "Proto  Local Address" in text:
        return parse_netstat_windows(text)
    return parse_ss_linux(text)
