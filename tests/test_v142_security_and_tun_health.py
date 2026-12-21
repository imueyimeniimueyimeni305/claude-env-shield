"""Regression tests for v1.4.2: Windows TUN mixed-stack WFP 5157 fix, SYSTEM task 3-level ACL LPE audit,
per-executable IPv4 firewall coverage audit, third-party ANTHROPIC_BASE_URL notice, and daily doctor UX.
"""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import yaml

from claude_env_shield import __version__
from claude_env_shield.clash_client import (
    _evaluate_windows_tun_live_health,
    inspect_clash_runtime_state,
    inspect_os_tun_route,
)
from claude_env_shield.env_check import (
    _audit_firewall_executable_coverage,
    _evaluate_windows_task_security,
    _extract_ps_script_from_task_args,
    _inspect_anthropic_base_url,
    run_doctor,
)
from claude_env_shield.manual_gen import write_manual_html


REPO_ROOT = Path(__file__).resolve().parent.parent


def _setup_clean_home(tmp_path: Path) -> Path:
    home = tmp_path / "home"
    claude_dir = home / ".claude"
    claude_dir.mkdir(parents=True)
    from claude_env_shield.privacy import DEFAULT_CLAUDE_DENY_RULES, OFFICIAL_PRIVACY_ENV_FLAGS

    (claude_dir / "settings.json").write_text(
        json.dumps(
            {
                "env": dict(OFFICIAL_PRIVACY_ENV_FLAGS),
                "permissions": {"deny": list(DEFAULT_CLAUDE_DENY_RULES)},
            }
        ),
        encoding="utf-8",
    )
    return home


def test_v142_version_consistency():
    assert tuple(int(x) for x in __version__.split(".")[:3]) >= (1, 4, 2)
    plugin_json = json.loads((REPO_ROOT / "cage-plugin" / "claude-env-shield" / "plugin.json").read_text(encoding="utf-8"))
    assert plugin_json["version"] == __version__
    server_src = (REPO_ROOT / "cage-plugin" / "claude-env-shield" / "server.py").read_text(encoding="utf-8")
    assert f'"version": "{__version__}"' in server_src


def test_v142_firewall_coverage_catches_uncovered_claude_and_browsers(tmp_path: Path):
    home = _setup_clean_home(tmp_path)
    claude_exe = r"C:\Users\test\.local\bin\claude.exe"
    chrome_exe = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
    edge_exe = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"

    # Case 1: claude.exe installed AFTER firewall deployment -> must NOT score 100!
    fw_missing_claude = {
        "available": True,
        "guard_mode": "claude-scoped",
        "all_profiles_enabled": True,
        "ipv6_block_active": True,
        "claude_guard_block_count": 2,
        "claude_guard_active": True,
        "ipv4_claude_isolation_active": True,
        "guarded_programs": [chrome_exe, edge_exe],
        "tun_mixed_inbound_allowed": True,
    }
    doc = run_doctor(
        home=home,
        platform_name="win32",
        skip_clash=True,
        check_residues=False,
        fw_guard_override=fw_missing_claude,
        task_security_override={"available": True, "tasks": [], "lpe_risk_count": 0, "lpe_findings": []},
        expected_claude_exes=[claude_exe],
        expected_browser_exes=[chrome_exe, edge_exe],
        location_override={"available": True, "location_enabled": False},
        domestic_audit_override={},
        conflict_override={},
    )
    assert "firewall_missing_claude_executable" in doc["findings"]
    assert "firewall_missing_browser_executables" not in doc["findings"]
    assert doc["health"]["score"] == 80
    assert doc["firewall_guard"]["coverage_audit"]["all_covered"] is False

    # Case 2: All executables covered (different casing / slashes) -> full 100!
    fw_complete = dict(fw_missing_claude)
    fw_complete["guarded_programs"] = [
        r"c:/users/test/.local/bin/CLAUDE.EXE",
        chrome_exe.lower(),
        edge_exe.upper(),
    ]
    doc_ok = run_doctor(
        home=home,
        platform_name="win32",
        skip_clash=True,
        check_residues=False,
        fw_guard_override=fw_complete,
        task_security_override={"available": True, "tasks": [], "lpe_risk_count": 0, "lpe_findings": []},
        expected_claude_exes=[claude_exe],
        expected_browser_exes=[chrome_exe, edge_exe],
        location_override={"available": True, "location_enabled": False},
        domestic_audit_override={},
        conflict_override={},
    )
    assert doc_ok["findings"] == []
    assert doc_ok["health"]["score"] == 100
    assert doc_ok["firewall_guard"]["coverage_audit"]["all_covered"] is True

    # Case 3: Missing browser binary also caught (-10)
    cov_br = _audit_firewall_executable_coverage(
        fw_missing_claude,
        expected_claude_exes=[],
        expected_browser_exes=[chrome_exe, r"C:\Program Files\Mozilla Firefox\firefox.exe"],
    )
    assert cov_br["checked"] is True
    assert len(cov_br["missing_browser_exes"]) == 1

    # Case 4: Legacy mock without guarded_programs field remains backward-compatible
    legacy_cov = _audit_firewall_executable_coverage(
        {"guard_mode": "claude-scoped", "available": True},
        expected_claude_exes=[claude_exe],
    )
    assert legacy_cov["checked"] is False


def test_v142_scheduled_task_lpe_audit_catches_user_dir_and_parent_acl(tmp_path: Path):
    assert (
        _extract_ps_script_from_task_args(
            '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\\Users\\test\\repo\\ipv4-guard.ps1" -Mode sync-interfaces'
        )
        == r"C:\Users\test\repo\ipv4-guard.ps1"
    )

    # User-profile script + parent folder writable by Authenticated Users (S-1-5-11)
    bad_eval = _evaluate_windows_task_security(
        [
            {
                "task_name": "CES-Sync-Firewall-Interfaces",
                "principal_user": "SYSTEM",
                "run_level": "Highest",
                "script_path": r"C:\Users\test\scratch\scripts\windows\ipv4-guard.ps1",
                "writable_paths": [],
            },
            {
                "task_name": "CES-AppDirect-AutoRefresh",
                "principal_user": "NT AUTHORITY\\SYSTEM",
                "run_level": "Highest",
                "script_path": r"D:\ProgramData\ClaudeEnvShield\scripts\app-direct-daemon.ps1",
                "writable_paths": [
                    {
                        "path": r"D:\ProgramData\ClaudeEnvShield",
                        "non_admin_sids": ["S-1-5-11"],
                    }
                ],
            },
        ]
    )
    assert bad_eval["lpe_risk_count"] == 2
    assert "script_inside_user_profile_directory" in bad_eval["lpe_findings"][0]["reasons"]
    assert any("non_admin_writable_acl" in r for r in bad_eval["lpe_findings"][1]["reasons"])

    # Hardened ProgramData script with ONLY SYSTEM / Administrators write -> 0 LPE findings
    good_eval = _evaluate_windows_task_security(
        [
            {
                "task_name": "CES-Sync-Firewall-Interfaces",
                "principal_user": "SYSTEM",
                "run_level": "Highest",
                "script_path": r"D:\ProgramData\ClaudeEnvShield\scripts\ipv4-guard.ps1",
                "writable_paths": [],
            }
        ]
    )
    assert good_eval["lpe_risk_count"] == 0

    # Doctor deducts -15 when task LPE risk exists
    home = _setup_clean_home(tmp_path)
    doc = run_doctor(
        home=home,
        platform_name="win32",
        skip_clash=True,
        check_residues=False,
        fw_guard_override={
            "available": True,
            "guard_mode": "claude-scoped",
            "ipv6_block_active": True,
            "ipv4_claude_isolation_active": True,
        },
        task_security_override=bad_eval,
        location_override={"available": True, "location_enabled": False},
        domestic_audit_override={},
        conflict_override={},
    )
    assert "scheduled_task_script_writable_lpe_risk" in doc["findings"]
    assert doc["health"]["score"] == 85


def test_v142_windows_tun_live_health_detects_wfp5157_drift_and_dead_probe(tmp_path: Path):
    # Degraded case: Meta 198.18.0.2 Unreachable + Fake-IP 198.18.0.161 routed to WLAN + route Probe
    degraded = _evaluate_windows_tun_live_health(
        {
            "tun_alias": "Meta",
            "tun_ifindex": 37,
            "fake_ip_probe_iface": "WLAN",
            "fake_ip_probe_ifindex": 12,
            "fake_ip_probe_nexthop": "172.20.10.1",
            "fake_ip_probe_state": "Alive",
            "default_probe_iface": "WLAN",
            "default_probe_state": "Alive",
            "tun_default_route_state": "Probe",
            "tun_neighbor_state": "Unreachable",
        }
    )
    assert degraded["tun_route_degraded"] is True
    assert degraded["fake_ip_routed_to_tun"] is False
    assert "fake_ip_routed_to_non_tun:WLAN" in degraded["tun_degraded_reasons"]
    assert "tun_gateway_neighbor_unreachable" in degraded["tun_degraded_reasons"]
    assert "tun_default_route_probe" in degraded["tun_degraded_reasons"]

    # Healthy case: Meta Alive + Reachable + 198.18.0.161 routed to Meta
    healthy = _evaluate_windows_tun_live_health(
        {
            "tun_alias": "Meta",
            "tun_ifindex": 37,
            "fake_ip_probe_iface": "Meta",
            "fake_ip_probe_ifindex": 37,
            "fake_ip_probe_nexthop": "0.0.0.0",
            "fake_ip_probe_state": "Alive",
            "default_probe_iface": "Meta",
            "default_probe_state": "Alive",
            "tun_default_route_state": "Alive",
            "tun_neighbor_state": "Reachable",
        }
    )
    assert healthy["tun_route_degraded"] is False
    assert healthy["fake_ip_routed_to_tun"] is True

    # End-to-end inspect_clash_runtime_state emits kernel_tun_route_degraded_or_drifted
    rt_yaml = tmp_path / "clash-verge.yaml"
    rt_yaml.write_text(
        yaml.safe_dump(
            {
                "mode": "rule",
                "tun": {"enable": True, "auto-route": True, "stack": "mixed"},
                "dns": {"enable": True, "ipv6": False, "nameserver": ["https://1.1.1.1/dns-query#ProxyExit"]},
                "rules": [
                    "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT",
                    "AND,((NETWORK,UDP),(DST-PORT,3478)),REJECT",
                    "MATCH,ProxyExit",
                ],
            }
        ),
        encoding="utf-8",
    )
    with patch(
        "claude_env_shield.clash_client.inspect_os_tun_route",
        return_value={
            "checked": True,
            "platform": "win32",
            "kernel_tun_route_active": True,
            **degraded,
        },
    ):
        state = inspect_clash_runtime_state(
            runtime_yaml=rt_yaml,
            residential_group="ProxyExit",
            expected_listener_port=None,
            check_kernel_tun=True,
            platform_name="win32",
        )
    assert state["runtime_file"]["tun_stack"] == "mixed"
    assert "kernel_tun_route_degraded_or_drifted" in state["drift_findings"]


def test_v142_third_party_anthropic_base_url_transparent_zero_penalty_note(tmp_path: Path):
    home = _setup_clean_home(tmp_path)

    # Third-party relay in process env
    res_env = _inspect_anthropic_base_url(
        home=home,
        env={"ANTHROPIC_BASE_URL": "https://relay.example.com/v1"},
    )
    assert res_env["configured"] is True
    assert res_env["is_third_party"] is True
    assert res_env["host"] == "relay.example.com"
    assert res_env["source"] == "process_env"

    # Official Anthropic endpoint -> not flagged as third-party
    res_off = _inspect_anthropic_base_url(
        home=home,
        env={"ANTHROPIC_BASE_URL": "https://api.anthropic.com"},
    )
    assert res_off["configured"] is True
    assert res_off["is_third_party"] is False

    # Doctor emits transparent 0-pt note for third-party relay
    doc = run_doctor(
        home=home,
        platform_name="linux",
        skip_clash=True,
        skip_firewall=True,
        check_residues=False,
        env_override={"ANTHROPIC_BASE_URL": "https://relay.example.com/v1"},
    )
    assert doc["health"]["score"] == 100
    assert any("relay.example.com" in n and "NO_PROXY" in n for n in doc["notes"])


def test_v142_daily_doctor_residue_hint_and_manual_and_ps1_hardening(tmp_path: Path):
    # 1. local_claude_residue_present fix_hint distinguishes daily --skip-residue-check vs post-ban reset
    home = _setup_clean_home(tmp_path)
    (home / ".claude" / "projects" / "demo").mkdir(parents=True)
    (home / ".claude" / "projects" / "demo" / "session.jsonl").write_text("{}\n", encoding="utf-8")
    doc = run_doctor(home=home, platform_name="linux", skip_clash=True, skip_firewall=True, check_residues=True)
    res_ded = next(d for d in doc["health"]["deductions"] if d["code"] == "local_claude_residue_present")
    assert "--skip-residue-check" in res_ded["fix_hint"]

    # 2. Offline HTML manual includes daily --skip-residue-check AND WFP 5157 FAQ in both ZH & EN
    zh_out = tmp_path / "manual-zh.html"
    en_out = tmp_path / "manual-en.html"
    write_manual_html(output_path=zh_out, lang="zh", home=home, platform_name="win32")
    write_manual_html(output_path=en_out, lang="en", home=home, platform_name="win32")
    zh_html = zh_out.read_text(encoding="utf-8")
    en_html = en_out.read_text(encoding="utf-8")
    assert "--skip-residue-check" in zh_html
    assert "5157" in zh_html and "198.18.0.0/15" in zh_html
    assert "--skip-residue-check" in en_html
    assert "CES-Allow-Mihomo-TUN-Mixed-Inbound" in en_html

    # 3. Windows scripts contain 3-level SID ACL locks & TUN mixed-stack inbound rule
    v4_src = (REPO_ROOT / "scripts" / "windows" / "ipv4-guard.ps1").read_text(encoding="utf-8")
    assert "CES-Allow-Mihomo-TUN-Mixed-Inbound" in v4_src
    assert "Sync-TunInterfaceRouting" in v4_src
    assert "Merge-NoProxyValue" in v4_src
    assert "T3 Code (Beta).exe" in v4_src
    assert "Codex.exe" in v4_src

    rep_src = (REPO_ROOT / "scripts" / "windows" / "replicate-protection.ps1").read_text(encoding="utf-8")
    assert "Lock-AdminOnlyAcl" in rep_src
    assert "*S-1-5-18:(OI)(CI)F" in rep_src
    assert "*S-1-5-32-544:(OI)(CI)F" in rep_src
    assert "*S-1-5-32-545:(OI)(CI)RX" in rep_src
    assert "$stagedV4Script" in rep_src

    ad_src = (REPO_ROOT / "scripts" / "windows" / "app-direct-daemon.ps1").read_text(encoding="utf-8")
    assert "Lock-AdminOnlyAcl" in ad_src
    assert "$stagedDaemonScript" in ad_src


def test_v142_windows_route_exclude_complement_split_routes_detected_as_active():
    """Verify Mihomo route-exclude-address complement-split routes (0.0.0.0/2, 192.0.0.0/2 via 198.18.0.2) are recognized."""
    from types import SimpleNamespace

    sample_route_out = (
        "IPv4 Route Table\n"
        "Active Routes:\n"
        "Network Destination        Netmask          Gateway       Interface  Metric\n"
        "          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.103     25\n"
        "          0.0.0.0        192.0.0.0       198.18.0.2       198.18.0.1      0\n"
        "        192.0.0.0        192.0.0.0       198.18.0.2       198.18.0.1      0\n"
        "       198.18.0.0  255.255.255.252         On-link        198.18.0.1    256\n"
    )
    with patch("claude_env_shield.clash_client.subprocess.run", return_value=SimpleNamespace(returncode=0, stdout=sample_route_out)), patch(
        "claude_env_shield.clash_client._inspect_windows_live_tun_health", return_value=None
    ):
        res = inspect_os_tun_route(platform_name="win32")
    assert res["checked"] is True
    assert res["kernel_tun_route_active"] is True
    assert res["default_split_route_active"] is True

