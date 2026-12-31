import importlib.util
import json
from pathlib import Path


def _load_module(name: str, filename: str):
    module_path = Path(__file__).resolve().parent / filename
    spec = importlib.util.spec_from_file_location(name, module_path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def test_parse_ss_line_format():
    parse_mod = _load_module("parse_ports", "parse_ports.py")
    line = 'tcp LISTEN 0 128 127.0.0.1:22 0.0.0.0:* users:(("sshd",pid=412,fd=3))'
    parsed = parse_mod.parse_ss_line(line)
    assert parsed == {
        "proto": "tcp",
        "state": "LISTEN",
        "bind": "127.0.0.1",
        "port": 22,
        "process": "sshd",
        "pid": 412,
    }


def test_diff_added_removed_and_mirror(tmp_path):
    diff_mod = _load_module("diff_snapshots", "diff_snapshots.py")

    allowlist_file = tmp_path / "allowlist.json"
    allowlist_file.write_text(json.dumps({"rules": []}), encoding="utf-8")

    snap_a = tmp_path / "snap_a.txt"
    snap_b = tmp_path / "snap_b.txt"

    snap_a.write_text(
        "\n".join([
            'tcp LISTEN 0 128 127.0.0.1:22 0.0.0.0:* users:(("sshd",pid=412,fd=3))',
            'tcp LISTEN 0 128 127.0.0.1:8080 0.0.0.0:* users:(("python3",pid=900,fd=4))',
        ]) + "\n",
        encoding="utf-8",
    )
    snap_b.write_text(
        "\n".join([
            'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=412,fd=3))',
            'tcp LISTEN 0 128 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=901,fd=5))',
        ]) + "\n",
        encoding="utf-8",
    )

    diff_ab = diff_mod.compute_diff(snap_a, snap_b, allowlist_file)
    assert diff_ab["added_count"] == 1
    assert diff_ab["removed_count"] == 1
    assert {e["port"] for e in diff_ab["added"]} == {443}
    assert {e["port"] for e in diff_ab["removed"]} == {8080}
    assert diff_ab["widened_count"] == 1
    assert diff_ab["widened"][0]["after"]["port"] == 22

    diff_mirror = diff_mod.compute_diff(snap_b, snap_b, allowlist_file)
    assert diff_mirror["added_count"] == 0
    assert diff_mirror["removed_count"] == 0
    assert diff_mirror["widened_count"] == 0
