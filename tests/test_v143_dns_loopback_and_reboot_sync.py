"""Regression tests for v1.4.3:
- Loopback dns.listen tightening (127.0.0.1:1053 when allow-lan is false) in Python + JS + dns_config.yaml
- Strict Public/Any profile verification for Mihomo mixed-stack inbound rule + broad Private/Any inbound audit
- Truthful Windows sync-interfaces TUN readiness wait (-WaitForTunSeconds 60), Find-NetRoute post-verification,
  and removal of silent NUD false-greens.
"""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess

import pytest
import yaml

from claude_env_shield import __version__
from claude_env_shield.clash_client import inspect_clash_runtime_state
from claude_env_shield.clash_patcher import build_hardening_js_block, inject_js_hardening_block
from claude_env_shield.env_check import (
    _is_broad_inbound_rule_fields,
    _parse_windows_fw_rule_value,
    _rule_profiles_cover_public,
    run_doctor,
)
from claude_env_shield.guard_config import harden_clash_config, harden_clash_dns_config_yaml


REPO_ROOT = Path(__file__).resolve().parent.parent


def test_v143_version_consistency():
    assert tuple(int(x) for x in __version__.split(".")[:3]) >= (1, 4, 3)
    plugin_json = json.loads((REPO_ROOT / "cage-plugin" / "claude-env-shield" / "plugin.json").read_text(encoding="utf-8"))
    assert plugin_json["version"] == __version__


def test_v143_dns_listen_tightened_to_loopback_when_allow_lan_false_in_python_and_js():
    base_cfg = {
        "allow-lan": False,
        "proxies": [{"name": "Res1", "type": "socks5", "server": "198.51.100.10", "port": 1080}],
        "proxy-groups": [{"name": "ResGroup", "type": "select", "proxies": ["Res1"]}],
        "dns": {"enable": True, "listen": "0.0.0.0:1053"},
        "rules": ["MATCH,ResGroup"],
    }
    h1 = harden_clash_config(base_cfg, residential_group="ResGroup")
    assert h1["dns"]["listen"] == "127.0.0.1:1053"

    # IPv6 wildcard [::]:5353 also tightened to 127.0.0.1:5353 when allow-lan is false
    cfg_v6 = dict(base_cfg, dns={"enable": True, "listen": "[::]:5353"})
    h2 = harden_clash_config(cfg_v6, residential_group="ResGroup")
    assert h2["dns"]["listen"] == "127.0.0.1:5353"

    # Empty listen defaults to 127.0.0.1:1053 when allow-lan is false
    cfg_empty = dict(base_cfg, dns={"enable": True})
    h3 = harden_clash_config(cfg_empty, residential_group="ResGroup")
    assert h3["dns"]["listen"] == "127.0.0.1:1053"

    # Preserves wildcard listen when user explicitly enabled allow-lan: true
    cfg_lan = dict(base_cfg, **{"allow-lan": True}, dns={"enable": True, "listen": "0.0.0.0:1053"})
    h4 = harden_clash_config(cfg_lan, residential_group="ResGroup")
    assert h4["dns"]["listen"] == "0.0.0.0:1053"

    # Standalone dns_config.yaml also tightens wildcard -> 127.0.0.1
    hdns = harden_clash_dns_config_yaml({"enable": True, "listen": "[::]:1053", "ipv6": True})
    assert hdns["listen"] == "127.0.0.1:1053"
    assert hdns["ipv6"] is False

    # Verify JS override wrapper executes identically in Node.js
    if shutil.which("node"):
        js_block = build_hardening_js_block(residential_group="ResGroup")
        wrapped = inject_js_hardening_block("function main(config) { return config; }\n", js_block)
        runner = (
            "const vm = require('vm');\n"
            f"const code = {json.dumps(wrapped)};\n"
            "const ctx = {}; vm.createContext(ctx); vm.runInContext(code, ctx);\n"
            "const r1 = ctx.main({ 'allow-lan': false, proxies: [{name:'Res1',server:'198.51.100.10'}], 'proxy-groups': [{name:'ResGroup',proxies:['Res1']}], dns: { listen: '0.0.0.0:1053' }, rules: ['MATCH,ResGroup'] });\n"
            "const r2 = ctx.main({ 'allow-lan': false, proxies: [{name:'Res1',server:'198.51.100.10'}], 'proxy-groups': [{name:'ResGroup',proxies:['Res1']}], dns: { listen: '[::]:1053' }, rules: ['MATCH,ResGroup'] });\n"
            "const r3 = ctx.main({ 'allow-lan': true, proxies: [{name:'Res1',server:'198.51.100.10'}], 'proxy-groups': [{name:'ResGroup',proxies:['Res1']}], dns: { listen: '0.0.0.0:1053' }, rules: ['MATCH,ResGroup'] });\n"
            "console.log(JSON.stringify([r1.dns.listen, r2.dns.listen, r3.dns.listen]));\n"
        )
        proc = subprocess.run(["node", "-e", runner], capture_output=True, text=True, check=True)
        assert json.loads(proc.stdout.strip()) == ["127.0.0.1:1053", "127.0.0.1:1053", "0.0.0.0:1053"]


def test_v143_public_profile_filter_and_broad_inbound_and_wildcard_dns_doctor_notes(tmp_path: Path):
    # Private-only rule does NOT satisfy Public-profile Meta TUN inbound!
    assert _rule_profiles_cover_public(["Private"]) is False
    assert _rule_profiles_cover_public(["Domain", "Private"]) is False
    assert _rule_profiles_cover_public(["Public"]) is True
    assert _rule_profiles_cover_public(["Private", "Public"]) is True
    assert _rule_profiles_cover_public(["Any"]) is True
    assert _rule_profiles_cover_public([]) is True  # Omitted Profile= in Windows registry means All Profiles

    # Broad vs scoped inbound rule parsing
    broad_raw = "v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Private|App=C:\\Program Files\\Clash\\verge-mihomo.exe|Name=verge-mihomo.exe|"
    scoped_raw = "v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LA4=198.18.0.1|RA4=198.18.0.0/15|App=C:\\Program Files\\Clash\\verge-mihomo.exe|Name=CES Allow Mihomo TUN|"
    assert _is_broad_inbound_rule_fields(_parse_windows_fw_rule_value(broad_raw)) is True
    assert _is_broad_inbound_rule_fields(_parse_windows_fw_rule_value(scoped_raw)) is False

    # Inspect runtime YAML flags wildcard dns.listen when allow-lan is false
    clash_dir = tmp_path / "clash"
    clash_dir.mkdir()
    rt_yaml = clash_dir / "clash-verge.yaml"
    rt_yaml.write_text(
        yaml.safe_dump(
            {
                "allow-lan": False,
                "mode": "rule",
                "tun": {"enable": True, "auto-route": True, "stack": "mixed"},
                "dns": {"enable": True, "listen": "[::]:1053", "ipv6": False, "nameserver": ["https://1.1.1.1/dns-query#ResGroup"]},
                "listeners": [{"name": "ces", "type": "mixed", "port": 7898, "proxy": "ResGroup"}],
                "rules": [
                    "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT",
                    "AND,((NETWORK,UDP),(DST-PORT,3478)),REJECT",
                    "MATCH,ResGroup",
                ],
            }
        ),
        encoding="utf-8",
    )
    st = inspect_clash_runtime_state(
        runtime_yaml=rt_yaml,
        residential_group="ResGroup",
        expected_listener_port=7898,
        check_kernel_tun=False,
        platform_name="win32",
    )
    assert st["runtime_file"]["allow_lan"] is False
    assert st["runtime_file"]["dns_listen"] == "[::]:1053"
    assert st["runtime_file"]["dns_listen_wildcard"] is True

    # Doctor emits honest informational notes for BOTH broad inbound rules and wildcard dns.listen
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    from claude_env_shield.privacy import DEFAULT_CLAUDE_DENY_RULES, OFFICIAL_PRIVACY_ENV_FLAGS

    (home / ".claude" / "settings.json").write_text(
        json.dumps({"env": dict(OFFICIAL_PRIVACY_ENV_FLAGS), "permissions": {"deny": list(DEFAULT_CLAUDE_DENY_RULES)}}),
        encoding="utf-8",
    )
    doc = run_doctor(
        home=home,
        platform_name="win32",
        clash_dir=clash_dir,
        residential_group="ResGroup",
        expected_listener_port=7898,
        check_residues=False,
        fw_guard_override={
            "available": True,
            "guard_mode": "claude-scoped",
            "ipv6_block_active": True,
            "ipv4_claude_isolation_active": True,
            "tun_mixed_inbound_allowed": True,
            "broad_core_inbound_rules": ["verge-mihomo.exe (Private)"],
        },
        task_security_override={"available": True, "tasks": [], "lpe_risk_count": 0, "lpe_findings": []},
        location_override={"available": True, "location_enabled": False},
        domestic_audit_override={},
        conflict_override={},
    )
    notes_joined = "\n".join(doc["notes"])
    assert "verge-mihomo.exe (Private)" in notes_joined
    assert "127.0.0.1:1053" in notes_joined
    assert "[::]:1053" in notes_joined


def test_v143_windows_scripts_wait_for_tun_and_never_fabricate_nud_disabled():
    v4_src = (REPO_ROOT / "scripts" / "windows" / "ipv4-guard.ps1").read_text(encoding="utf-8")
    assert "[int]$WaitForTunSeconds = 0" in v4_src
    assert "Sync-TunInterfaceRouting" in v4_src
    assert "Find-BroadProxyCoreInboundRules" in v4_src
    assert "Find-NetRoute -RemoteIPAddress '198.18.0.161'" in v4_src
    assert "tun_nud_state" in v4_src
    assert "tun_fake_ip_probe_iface" in v4_src
    # Must NEVER silently try to disable NUD on Wintun or fabricate nud_disabled = true!
    assert "NeighborUnreachabilityDetection Disabled" not in v4_src
    assert "nud_disabled" not in v4_src

    rep_src = (REPO_ROOT / "scripts" / "windows" / "replicate-protection.ps1").read_text(encoding="utf-8")
    assert "-WaitForTunSeconds 60" in rep_src
