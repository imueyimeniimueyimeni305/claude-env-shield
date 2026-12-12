"""v1.3.0 regression tests: ONE unified fail-closed standard for Windows & Clash.

Verifies:
  1. Clash hardening (Python + JS) enforces tun.stack='mixed' and preserves GEOIP,CN / GEOSITE,cn /
     CN RULE-SET DIRECT rules strictly below pinned Claude/anti-fraud/STUN residential rules, while
     still rewriting non-LAN non-CN DIRECT/COMPATIBLE and scrubbing DIRECT from proxy-groups.
  2. Doctor & Preflight recognize the unified Claude-scoped firewall (DefaultOutboundAction=Allow +
     CES-ClaudeGuard-Block-* + IPv6 block) for a full 100/A score & ready=True, and penalize
     firewall_claude_ipv4_guard_inactive (-25) when missing.
  3. Windows ipv4-guard.ps1 and replicate-protection.ps1 implement the unified Claude-scoped
     physical-NIC block standard with automatic migration from legacy v1.2.x host-wide blocks
     and zero 5-second App-Direct learning daemon requirement.
"""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess

import pytest

from claude_env_shield import __version__, ban_ledger, env_check, privacy
from claude_env_shield.clash_patcher import build_hardening_js_block, inject_js_hardening_block
from claude_env_shield.guard_config import harden_clash_config

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_v130_unified_clash_mixed_stack_and_cn_direct_in_python_and_js() -> None:
    assert tuple(int(x) for x in __version__.split(".")[:3]) >= (1, 3, 0)

    cfg = {
        "proxies": [{"name": "Up1", "type": "socks5", "server": "203.0.113.10", "port": 1080}],
        "proxy-groups": [
            {"name": "Upstream-Relay", "type": "select", "proxies": ["Up1"]},
            {"name": "Residential-Exit", "type": "select", "proxies": ["Res1", "DIRECT"]},
            {"name": "Daily-Proxy", "type": "select", "proxies": ["Up1", "DIRECT"]},
        ],
        "tun": {"enable": True, "stack": "gvisor", "auto-route": False},
        "rules": [
            "GEOIP,LAN,DIRECT,no-resolve",
            "GEOSITE,cn,DIRECT",
            "GEOIP,CN,DIRECT",
            "RULE-SET,cncidr,DIRECT",
            "DOMAIN-SUFFIX,example.org,DIRECT",
            "PROCESS-NAME,FakeApp.exe,DIRECT",
            "MATCH,DIRECT",
        ],
    }

    hard = harden_clash_config(
        cfg,
        residential_group="Residential-Exit",
        upstream_group="Upstream-Relay",
    )
    assert hard["tun"]["stack"] == "mixed"
    assert hard["tun"]["auto-route"] is True
    assert hard["tun"]["strict-route"] is True

    # Domestic rules preserved as DIRECT strictly BELOW pinned Claude/Anthropic/STUN residential domains
    rules = hard["rules"]
    assert "GEOSITE,cn,DIRECT" in rules
    assert "GEOIP,CN,DIRECT" in rules
    assert "RULE-SET,cncidr,DIRECT" in rules
    assert rules.index("DOMAIN-SUFFIX,claude.ai,Residential-Exit") < rules.index("GEOIP,CN,DIRECT")
    assert rules.index("DOMAIN-SUFFIX,stun.cloudflare.com,Residential-Exit") < rules.index("GEOIP,CN,DIRECT")

    # Non-LAN, non-CN DIRECT rules & spoofable PROCESS-NAME STILL rewritten to Residential-Exit!
    assert "DOMAIN-SUFFIX,example.org,Residential-Exit" in rules
    assert "PROCESS-NAME,FakeApp.exe,Residential-Exit" in rules
    assert "MATCH,Residential-Exit" in rules

    # Proxy groups STILL have DIRECT stripped
    res_g = next(g for g in hard["proxy-groups"] if g["name"] == "Residential-Exit")
    assert res_g["proxies"] == ["Res1"]

    # JS override block produces the exact same mixed stack + CN DIRECT + Claude lock in Node VM
    if shutil.which("node"):
        block = build_hardening_js_block(
            residential_group="Residential-Exit",
            upstream_group="Upstream-Relay",
        )
        js_src = inject_js_hardening_block("function main(config) { return config; }\n", block)
        proc = subprocess.run(
            [
                "node",
                "-e",
                "const vm=require('vm'); const ctx={}; vm.createContext(ctx);"
                "vm.runInContext(process.argv[1], ctx);"
                "console.log(JSON.stringify(ctx.main(JSON.parse(process.argv[2]))));",
                js_src,
                json.dumps(cfg),
            ],
            capture_output=True,
            text=True,
            check=True,
            timeout=15,
        )
        js_out = json.loads(proc.stdout)
        assert js_out["tun"]["stack"] == "mixed"
        assert "GEOIP,CN,DIRECT" in js_out["rules"]
        assert "GEOSITE,cn,DIRECT" in js_out["rules"]
        assert "MATCH,Residential-Exit" in js_out["rules"]
        assert js_out["rules"].index("DOMAIN-SUFFIX,claude.ai,Residential-Exit") < js_out["rules"].index("GEOIP,CN,DIRECT")


def test_v130_doctor_and_preflight_score_100_on_claude_scoped_firewall(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    privacy.apply_privacy_flags(home=home)

    monkeypatch.setattr(
        env_check,
        "inspect_os_locale_and_timezone",
        lambda *a, **kw: {"platform": "win32", "windows": {"timezone": "Pacific Standard Time", "culture": "en-US", "system_locale": "en-US", "ui_languages": ["en-US"]}},
    )
    monkeypatch.setattr(env_check, "inspect_browsers", lambda *a, **kw: {"chrome": {"profiles": []}, "firefox": {"profiles": []}})

    # Simulate unified Claude-scoped firewall (DefaultOutboundAction=Allow + CES-ClaudeGuard-Block-* + IPv6 block)
    claude_scoped_fw = {
        "available": True,
        "guard_mode": "claude-scoped",
        "all_profiles_enabled": True,
        "ipv6_block_active": True,
        "claude_guard_block_count": 8,
        "claude_guard_active": True,
        "ipv4_default_outbound_block": False,
        "ces_ipv4_physical_nobypass_active": False,
        "ipv4_claude_isolation_active": True,
    }
    monkeypatch.setattr(env_check, "inspect_windows_firewall_guard", lambda *a, **kw: claude_scoped_fw)

    clean_probes = {
        "http_proxy_probe": {"ok": True, "egress_hash": "clean_v130", "egress_subnet24_hash": "clean_v130_24"},
        "webrtc_udp_matches_proxy": True,
        "direct_ipv6_probe": {"direct_ipv6_reached": False},
        "egress_metadata": {
            "ok": True,
            "country_code": "US",
            "iana_timezone": "America/Los_Angeles",
            "network_type": "isp_or_residential",
        },
        "anthropic_endpoints": {
            "api_anthropic": {"url": "https://api.anthropic.com", "reachable": True, "blocked": False},
            "claude_web": {"url": "https://claude.ai", "reachable": True, "blocked": False},
        },
        "dns_leak_probe": {"direct_udp53_reached": False},
        "quic_udp443_probe": {"quic_udp443_reached": False},
    }

    # Test with real-host firewall inspection path mocked (home=None would hit host, so monkeypatch audit/clash cleanly)
    # Directly verify run_doctor when fw_guard has claude_guard_active=True
    monkeypatch.setattr(env_check, "inspect_os_location_services", lambda *a, **kw: {"available": True, "location_enabled": False})
    monkeypatch.setattr(env_check, "audit_installed_domestic_apps", lambda *a, **kw: {"installed_presets": ["wechat", "uuremote"], "uncovered_presets": ["wechat", "uuremote"], "needs_attention": True})
    monkeypatch.setattr(env_check, "audit_conflicting_domestic_apps", lambda *a, **kw: {"running_accelerators": [], "running_domestic_browsers": [], "running_security_suites": []})

    # Verify with synthetic home + explicit firewall mock by checking both pass & missing-guard failure
    doc_ok = env_check.run_doctor(
        expected_tz_substring="America/Los_Angeles",
        skip_clash=True,
        skip_firewall=False,
        home=home,
        platform_name="win32",
        probe_override=clean_probes,
        location_override={"available": True, "location_enabled": False},
    )
    assert doc_ok["health"]["score"] == 100
    assert doc_ok["health"]["grade"] == "A"
    assert "domestic_apps_missing_app_direct" not in doc_ok["findings"]

    # When firewall guard is genuinely inactive on Windows (home=None simulated via patched audit_environment & privacy)
    monkeypatch.setattr(env_check, "audit_privacy_flags", lambda *a, **kw: privacy.audit_privacy_flags(home=home))
    monkeypatch.setattr(env_check, "audit_environment", lambda *a, **kw: type("A", (), {"findings": []})())
    doc_active_fw = env_check.run_doctor(
        expected_tz_substring="America/Los_Angeles",
        skip_clash=True,
        skip_firewall=False,
        home=None,
        platform_name="win32",
        probe_override=clean_probes,
    )
    assert doc_active_fw["health"]["score"] == 100
    assert doc_active_fw["firewall_guard"]["guard_mode"] == "claude-scoped"
    assert "firewall_claude_ipv4_guard_inactive" not in doc_active_fw["findings"]

    # Now simulate missing Claude-scoped firewall -> MUST deduct 25 points!
    inactive_fw = dict(claude_scoped_fw, guard_mode="none", claude_guard_block_count=0, claude_guard_active=False, ipv4_claude_isolation_active=False)
    monkeypatch.setattr(env_check, "inspect_windows_firewall_guard", lambda *a, **kw: inactive_fw)
    doc_missing_fw = env_check.run_doctor(
        expected_tz_substring="America/Los_Angeles",
        skip_clash=True,
        skip_firewall=False,
        home=None,
        platform_name="win32",
        probe_override=clean_probes,
    )
    assert "firewall_claude_ipv4_guard_inactive" in doc_missing_fw["findings"]
    assert doc_missing_fw["health"]["score"] == 75


def test_v130_unified_windows_script_invariants() -> None:
    v4 = (REPO_ROOT / "scripts" / "windows" / "ipv4-guard.ps1").read_text(encoding="utf-8")
    assert "Find-ClaudeProtectedExecutables" in v4
    assert "Get-PublicIPv4Ranges" in v4
    assert "CES-ClaudeGuard-Block-" in v4
    assert "CES-ClaudeGuard-Block-LANDNS-" in v4
    assert "-DefaultOutboundAction Allow" in v4
    assert "Restore-LegacyDisabledAllowRules" in v4
    assert "CES-AppDirect-AutoRefresh" in v4  # auto-removes legacy 5s daemon on migration
    for exe in ("claude.exe", "chrome.exe", "msedge.exe", "firefox.exe", "node.exe", "bun.exe", "Code.exe", "Cursor.exe"):
        assert exe in v4
    assert "ipv4-apply.nonce" in v4
    assert "198.18.0.0/15" in v4
    assert "Wintun|WireGuard" not in v4

    rep = (REPO_ROOT / "scripts" / "windows" / "replicate-protection.ps1").read_text(encoding="utf-8")
    assert "CES-Sync-Firewall-Interfaces" in rep
    assert "disable-location" in rep
    assert "app-direct-daemon.ps1" not in rep  # unified standard needs ZERO 5-second learning daemon!
    assert "tun.stack=mixed" in rep
