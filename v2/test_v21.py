from v2.parse_multi import parse_auto, parse_netstat_windows, parse_ss_linux
from v2.replay_harness import replay_diff

def test_parse_netstat_windows_ipv4_ipv6():
    sample = """
  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING       4
  TCP    [::]:3389              [::]:0                 LISTENING       1234
  UDP    127.0.0.1:5353         *:*                                    888
"""
    res = parse_netstat_windows(sample)
    keys = {(x["proto"], x["port"], x["address"]) for x in res}
    assert ("tcp", 445, "0.0.0.0") in keys
    assert ("tcp", 3389, "::") in keys
    assert ("udp", 5353, "127.0.0.1") in keys

def test_parse_ss_linux_pid():
    sample = """
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   LISTEN 0      128    0.0.0.0:22         0.0.0.0:*         users:(("sshd",pid=512,fd=3))
tcp   LISTEN 0      128    [::]:8080          [::]:*
"""
    res = parse_ss_linux(sample)
    assert len(res) == 2
    assert res[0]["pid"] == "512"
    assert res[1]["address"] == "::"

def test_replay_detects_high_risk():
    base = [{"proto": "tcp", "port": 80, "address": "127.0.0.1"}]
    cand = base + [{"proto": "tcp", "port": 445, "address": "0.0.0.0"}]
    out = replay_diff(base, cand)
    assert out["added_count"] == 1
    assert out["removed_count"] == 0
    assert len(out["high_risk_added"]) == 1
    assert out["high_risk_added"][0]["port"] == 445
