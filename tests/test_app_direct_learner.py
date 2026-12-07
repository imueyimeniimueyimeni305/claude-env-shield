import ipaddress
import json
from pathlib import Path

from claude_env_shield.app_direct import AppDirectPolicy, TrustedBinary
from claude_env_shield.app_direct_learner import (
    init_app_direct_policy,
    parse_blocked_dial_log_event,
    parse_live_connection_event,
    resolve_preset_process_names,
    run_learning_cycle,
)
from claude_env_shield.backup import sha256_file


class _FakeClashClient:
    def __init__(self, connections):
        self._connections = connections

    def get_connections(self):
        return {"connections": self._connections}


def test_presets_and_init_discovers_and_pins_binaries(tmp_path: Path):
    names = resolve_preset_process_names(["wechat", "todesk", "sunlogin"])
    assert "Weixin.exe" in names and "ToDesk.exe" in names and "AweSun.exe" in names

    app_dir = tmp_path / "Apps" / "Tencent"
    app_dir.mkdir(parents=True)
    wx = app_dir / "Weixin.exe"
    wx.write_bytes(b"wechat-v1")
    td = app_dir / "ToDesk.exe"
    td.write_bytes(b"todesk-v1")

    pol_path = tmp_path / "policy.json"
    res = init_app_direct_policy(
        presets=["wechat", "todesk"],
        policy_path=pol_path,
        search_roots=[tmp_path / "Apps"],
        include_running_processes=False,
    )
    assert res["pinned_count"] == 2
    loaded = AppDirectPolicy.load(pol_path)
    assert {b.name for b in loaded.trusted_binaries} == {"Weixin.exe", "ToDesk.exe"}


def _pub_ip(last: int) -> str:
    return str(ipaddress.IPv4Address((93 << 24) | (184 << 16) | (216 << 8) | last))


def test_parse_live_connection_and_mixed_ipv4_ipv6_multiline_blocked_log(tmp_path: Path):
    wx = tmp_path / "Weixin.exe"
    wx.write_bytes(b"wx")
    sun = tmp_path / "AweSun.exe"
    sun.write_bytes(b"sun")
    policy = AppDirectPolicy(
        trusted_binaries=[
            TrustedBinary(name="Weixin.exe", full_path=str(wx), sha256=sha256_file(wx)),
            TrustedBinary(name="AweSun.exe", full_path=str(sun), sha256=sha256_file(sun)),
        ]
    )

    ip1, ip2 = _pub_ip(21), _pub_ip(22)
    # 1. Valid live connection via ProcessPath
    conn = {
        "chains": ["DIRECT"],
        "rule": "ProcessPath",
        "rulePayload": str(wx),
        "metadata": {
            "process": "Weixin.exe",
            "processPath": str(wx),
            "network": "tcp",
            "destinationIP": ip1,
            "destinationPort": "443",
        },
    }
    t = parse_live_connection_event(conn, policy)
    assert t is not None and t.address == ip1 and t.port == 443 and t.protocol == "TCP"

    # 2. Fake-IP must be rejected
    fake_conn = json.loads(json.dumps(conn))
    fake_conn["metadata"]["destinationIP"] = "198.18.0.25"
    assert parse_live_connection_event(fake_conn, policy) is None

    # 3. Multi-line (>16 lines) mixed IPv4 + IPv6 denied burst from remote desktop
    denied = "connectex: An attempt was made to access a socket in a way forbidden by its access permissions."
    extra_lines = [f"dial tcp [2001:db8::{i}]:443: {denied}" for i in range(1, 20)]
    extra_lines.append(f"dial tcp {ip2}:443: {denied}")
    payload = (
        f"[TCP] dial DIRECT (match ProcessPath/{sun}) 127.0.0.1:50000(AweSun.exe) --> api.example.com:443 error: "
        f"dial tcp [2001:db8::99]:443: {denied}\n"
        + "\n".join(extra_lines)
    )
    parsed = parse_blocked_dial_log_event({"type": "warning", "payload": payload}, policy)
    assert len(parsed) == 1
    assert parsed[0].address == ip2
    assert parsed[0].port == 443


def test_run_learning_cycle_syncs_firewall_and_pauses_on_hash_drift(tmp_path: Path):
    wx = tmp_path / "Weixin.exe"
    wx.write_bytes(b"wechat-v1")
    pol_path = tmp_path / "policy.json"
    status_path = tmp_path / "status.json"
    AppDirectPolicy(
        trusted_binaries=[TrustedBinary(name="Weixin.exe", full_path=str(wx), sha256=sha256_file(wx))]
    ).save(pol_path)

    fw_calls = []

    def fake_fw(**kwargs):
        fw_calls.append(kwargs)
        return {"firewall_updated": True, "added_rules": len(kwargs["new_tuples"])}

    ip3 = _pub_ip(23)
    fake_client = _FakeClashClient(
        [
            {
                "chains": ["DIRECT"],
                "rule": "ProcessPath",
                "rulePayload": str(wx),
                "metadata": {
                    "process": "Weixin.exe",
                    "processPath": str(wx),
                    "network": "udp",
                    "destinationIP": ip3,
                    "destinationPort": "8000",
                },
            }
        ]
    )

    res = run_learning_cycle(
        policy_path=pol_path,
        runtime_yaml=tmp_path / "unused.yaml",
        first_hop_ips=["203.0.113.10"],
        core_exe_path="C:\\Program Files\\Clash Verge\\verge-mihomo.exe",
        status_path=status_path,
        apply_firewall=True,
        client=fake_client,
        firewall_applier=fake_fw,
    )
    assert res["state"] == "running"
    assert res["accepted_new_tuples"] == 1
    assert res["firewall_synced"] is True
    assert len(fw_calls) == 1
    assert ip3 not in status_path.read_text(encoding="utf-8")  # Zero raw IPs in public status!

    # Now tamper/upgrade binary -> learner MUST pause automatically
    wx.write_bytes(b"wechat-v2-upgraded")
    paused = run_learning_cycle(
        policy_path=pol_path,
        runtime_yaml=tmp_path / "unused.yaml",
        first_hop_ips=["203.0.113.10"],
        status_path=status_path,
        apply_firewall=True,
        client=fake_client,
        firewall_applier=fake_fw,
    )
    assert paused["state"] == "paused"
    assert paused["reason"] == "trusted_binary_hash_changed_or_missing"
    assert len(fw_calls) == 1  # Firewall untouched while paused
