"""Regression tests for v1.5.0:
- Mihomo `udp: false` STUN dual-layer fall-through fix (`<group>` + immediate `REJECT` backstop) & audit
- Global `NETWORK,UDP,REJECT` recognition for QUIC UDP/443 (eliminating false `-12` deduction)
- Zero-NTP HTTP/HTTPS UTC clock-skew probe, `ces align --sync-clock`, and Windows boot/logon HTTP clock sync
- Exit IP shared-pool (`HTTP 429`) & abuser/proxy reputation probe (`api.ipapi.is`)
- Isolated native Firefox launcher (`ces browser launch --browser firefox`)
- Semantic third-party Windows physical-NIC IPv4 firewall recognition (`custom-physical-block`)
- Enhanced 403 triage & offline HTML manual ban red-lines.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import email.utils
import json
from pathlib import Path
from unittest.mock import patch

import yaml

from claude_env_shield import __version__
from claude_env_shield.align import sync_os_clock_via_http
from claude_env_shield.browser_ops import (
    build_isolated_firefox_launch_command,
    launch_isolated_browser,
    prepare_isolated_firefox_profile,
)
from claude_env_shield.clash_client import inspect_clash_runtime_state
from claude_env_shield.env_check import run_doctor
from claude_env_shield.guard_config import build_stun_egress_rules, harden_clash_config
from claude_env_shield.manual_gen import write_manual_html
from claude_env_shield.probes import probe_clock_skew, probe_ip_reputation_signals
from claude_env_shield.triage import triage_error


REPO_ROOT = Path(__file__).resolve().parent.parent


def _setup_clean_home(tmp_path: Path) -> Path:
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    from claude_env_shield.privacy import DEFAULT_CLAUDE_DENY_RULES, OFFICIAL_PRIVACY_ENV_FLAGS

    (home / ".claude" / "settings.json").write_text(
        json.dumps(
            {
                "env": dict(OFFICIAL_PRIVACY_ENV_FLAGS),
                "permissions": {"deny": list(DEFAULT_CLAUDE_DENY_RULES)},
            }
        ),
        encoding="utf-8",
    )
    return home


def test_v150_version_consistency():
    ver_parts = tuple(int(x) for x in __version__.split(".")[:3])
    assert ver_parts >= (1, 5, 0)
    plugin_json = json.loads((REPO_ROOT / "cage-plugin" / "claude-env-shield" / "plugin.json").read_text(encoding="utf-8"))
    assert plugin_json["version"] == __version__
    server_src = (REPO_ROOT / "cage-plugin" / "claude-env-shield" / "server.py").read_text(encoding="utf-8")
    assert f'"version": "{__version__}"' in server_src


def test_v150_mihomo_udp_false_stun_dual_layer_backstop_and_network_udp_reject(tmp_path: Path):
    stun_rules = build_stun_egress_rules("ResGroup")
    assert "DOMAIN-KEYWORD,stun,ResGroup" in stun_rules
    assert "AND,((NETWORK,UDP),(DOMAIN-KEYWORD,stun)),REJECT" in stun_rules
    assert r"AND,((NETWORK,UDP),(DOMAIN-REGEX,^(stun|turn)[0-9.-]*\.)),REJECT" in stun_rules
    assert "AND,((NETWORK,UDP),(DST-PORT,3478)),ResGroup" in stun_rules
    assert "AND,((NETWORK,UDP),(DST-PORT,3478)),REJECT" in stun_rules
    # Backstop REJECT sits immediately after the <group> rule
    assert stun_rules.index("AND,((NETWORK,UDP),(DST-PORT,3478)),REJECT") == (
        stun_rules.index("AND,((NETWORK,UDP),(DST-PORT,3478)),ResGroup") + 1
    )

    # 1. Vulnerable config: udp:false node + STUN routed to ResGroup WITHOUT REJECT backstop above qq.com DIRECT
    vuln_yaml = tmp_path / "vuln.yaml"
    vuln_yaml.write_text(
        yaml.safe_dump(
            {
                "mode": "rule",
                "proxies": [{"name": "Res1", "type": "vless", "server": "198.51.100.10", "port": 443, "udp": False}],
                "proxy-groups": [{"name": "ResGroup", "type": "select", "proxies": ["Res1"]}],
                "tun": {"enable": True, "auto-route": True, "stack": "mixed"},
                "dns": {"enable": True, "ipv6": False, "nameserver": ["https://1.1.1.1/dns-query#ResGroup"]},
                "rules": [
                    "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT",
                    "DOMAIN-KEYWORD,stun,ResGroup",
                    "AND,((NETWORK,UDP),(DST-PORT,3478)),ResGroup",
                    "DOMAIN-SUFFIX,qq.com,DIRECT",
                    "MATCH,ResGroup",
                ],
            }
        ),
        encoding="utf-8",
    )
    st_vuln = inspect_clash_runtime_state(
        runtime_yaml=vuln_yaml,
        residential_group="ResGroup",
        expected_listener_port=None,
        check_kernel_tun=False,
    )
    assert st_vuln["runtime_file"]["residential_has_udp_disabled"] is True
    assert "stun_udp_fallthrough_leak_risk" in st_vuln["drift_findings"]

    # 2. After harden_clash_config: dual-layer REJECT backstop closes the fall-through completely!
    hardened = harden_clash_config(
        yaml.safe_load(vuln_yaml.read_text(encoding="utf-8")),
        residential_group="ResGroup",
        preserve_custom_domestic_direct=True,
    )
    fixed_yaml = tmp_path / "fixed.yaml"
    fixed_yaml.write_text(yaml.safe_dump(hardened), encoding="utf-8")
    st_fixed = inspect_clash_runtime_state(
        runtime_yaml=fixed_yaml,
        residential_group="ResGroup",
        expected_listener_port=None,
        check_kernel_tun=False,
    )
    assert "stun_udp_fallthrough_leak_risk" not in st_fixed["drift_findings"]
    assert st_fixed["runtime_file"]["has_stun_reject_backstop"] is True

    # 3. Rule #0 `NETWORK,UDP,REJECT` satisfies BOTH QUIC UDP/443 AND STUN backstop (zero false -12!)
    strict_udp_yaml = tmp_path / "strict-udp.yaml"
    strict_udp_yaml.write_text(
        yaml.safe_dump(
            {
                "mode": "rule",
                "proxies": [{"name": "Res1", "type": "vless", "server": "198.51.100.10", "port": 443, "udp": False}],
                "proxy-groups": [{"name": "ResGroup", "type": "select", "proxies": ["Res1"]}],
                "tun": {"enable": True, "auto-route": True, "stack": "mixed"},
                "dns": {"enable": True, "ipv6": False, "nameserver": ["https://1.1.1.1/dns-query#ResGroup"]},
                "rules": [
                    "NETWORK,UDP,REJECT",
                    "DOMAIN-SUFFIX,qq.com,DIRECT",
                    "MATCH,ResGroup",
                ],
            }
        ),
        encoding="utf-8",
    )
    st_strict = inspect_clash_runtime_state(
        runtime_yaml=strict_udp_yaml,
        residential_group="ResGroup",
        expected_listener_port=None,
        check_kernel_tun=False,
    )
    assert st_strict["runtime_file"]["has_quic_udp443_reject"] is True
    assert "quic_udp443_reject_missing" not in st_strict["drift_findings"]
    assert "stun_udp_fallthrough_leak_risk" not in st_strict["drift_findings"]


def test_v150_zero_ntp_clock_skew_probe_sync_and_doctor_penalty(tmp_path: Path):
    # Simulate server time 600s behind local clock (local clock is +600s / 10 min fast!)
    fake_server_dt = datetime.now(timezone.utc) - timedelta(seconds=600)
    fake_date_hdr = email.utils.format_datetime(fake_server_dt, usegmt=True)

    with patch(
        "claude_env_shield.probes._http_request_via_proxy",
        return_value=(200, {"date": fake_date_hdr}, ""),
    ):
        ck = probe_clock_skew("http://127.0.0.1:7898")
    assert ck["ok"] is True
    assert ck["status"] == "severe"
    assert 595.0 <= ck["abs_skew_seconds"] <= 605.0
    assert ck["skew_seconds"] > 595.0

    # Dry-run Windows sync command MUST flush .NET TimeZoneInfo cache before Set-Date!
    plan_win = sync_os_clock_via_http(apply=False, platform_name="win32", probe_override=ck)
    assert plan_win["dry_run"] is True
    assert "[TimeZoneInfo]::ClearCachedData()" in plan_win["command"]
    assert "Set-Date" in plan_win["command"]

    # Refuse sync if sources disagree wildly (captive portal safety)
    bad_consensus = dict(ck, samples_collected=2, consensus_spread_seconds=25.0)
    refused = sync_os_clock_via_http(apply=False, platform_name="win32", probe_override=bad_consensus)
    assert refused["ok"] is False
    assert refused["status"] == "clock_sources_disagree"

    # Doctor penalizes -15 for >5s clock skew
    home = _setup_clean_home(tmp_path)
    doc = run_doctor(
        home=home,
        platform_name="linux",
        skip_clash=True,
        skip_firewall=True,
        check_residues=False,
        probe_override={
            "http_proxy_probe": {"ok": True, "egress_hash": "a" * 16, "egress_subnet24_hash": "b" * 16},
            "clock_skew": ck,
        },
    )
    assert "os_clock_skew_detected" in doc["findings"]
    assert doc["health"]["score"] == 85

    # Windows ipv4-guard.ps1 includes zero-NTP HTTP clock calibration
    v4_src = (REPO_ROOT / "scripts" / "windows" / "ipv4-guard.ps1").read_text(encoding="utf-8")
    assert "Sync-SystemClockViaHttp" in v4_src
    assert "[TimeZoneInfo]::ClearCachedData()" in v4_src
    assert "--noproxy" in v4_src
    assert "SkipClockSync" in v4_src


def test_v150_ip_reputation_probe_and_doctor_scoring(tmp_path: Path):
    # Case 1: HTTP 429 on first request -> shared resold residential pool quota exhausted!
    with patch("claude_env_shield.probes._http_request_via_proxy", return_value=(429, {}, "")):
        r429 = probe_ip_reputation_signals("http://127.0.0.1:7898")
    assert r429["shared_pool_quota_exhausted"] is True
    assert r429["status"] == "shared_pool_rate_limited_429"

    # Case 2: Abuser/Proxy flagged JSON (must NOT leak raw IP!)
    fake_json = json.dumps(
        {
            "ip": "198.51.100.77",
            "is_abuser": True,
            "is_proxy": True,
            "is_vpn": False,
            "is_tor": False,
            "is_datacenter": False,
            "company": {"type": "isp", "abuser_score": "0.05 (High)"},
            "asn": {"type": "isp"},
        }
    )
    with patch("claude_env_shield.probes._http_request_via_proxy", return_value=(200, {}, fake_json)):
        r_ab = probe_ip_reputation_signals("http://127.0.0.1:7898")
    assert r_ab["flagged_risky"] is True
    assert r_ab["is_abuser"] is True
    assert "198.51.100.77" not in json.dumps(r_ab)

    home = _setup_clean_home(tmp_path)
    doc_429 = run_doctor(
        home=home,
        platform_name="linux",
        skip_clash=True,
        skip_firewall=True,
        check_residues=False,
        probe_override={
            "http_proxy_probe": {"ok": True, "egress_hash": "a" * 16, "egress_subnet24_hash": "b" * 16},
            "ip_reputation": r429,
        },
    )
    assert "egress_ip_shared_pool_abused" in doc_429["findings"]
    assert doc_429["health"]["score"] == 88

    doc_ab = run_doctor(
        home=home,
        platform_name="linux",
        skip_clash=True,
        skip_firewall=True,
        check_residues=False,
        probe_override={
            "http_proxy_probe": {"ok": True, "egress_hash": "a" * 16, "egress_subnet24_hash": "b" * 16},
            "ip_reputation": r_ab,
        },
    )
    assert "egress_ip_abused_or_proxy_flagged" in doc_ab["findings"]
    assert doc_ab["health"]["score"] == 85


def test_v150_isolated_firefox_launcher_and_custom_firewall_and_triage(tmp_path: Path):
    # 1. Isolated Firefox profile & launch command (HTTP + SOCKS5)
    pdir = prepare_isolated_firefox_profile(
        "slot-ff",
        lang="en-US",
        proxy_url="http://127.0.0.1:7898",
        profiles_root=tmp_path / "profiles",
    )
    user_js = (pdir / "user.js").read_text(encoding="utf-8")
    assert 'user_pref("intl.accept_languages", "en-US, en");' in user_js
    assert 'user_pref("geo.enabled", false);' in user_js
    assert 'user_pref("network.trr.mode", 5);' in user_js
    assert 'user_pref("network.http.http3.enable", false);' in user_js
    assert 'user_pref("network.proxy.type", 1);' in user_js
    assert 'user_pref("network.proxy.http_port", 7898);' in user_js

    cmd = build_isolated_firefox_launch_command(
        executable=Path("/usr/bin/firefox"),
        profile_dir=pdir,
        url="https://claude.ai",
    )
    assert "-no-remote" in cmd and "-profile" in cmd and "https://claude.ai" in cmd

    with patch("claude_env_shield.browser_ops.find_browser_executable", return_value=Path("/usr/bin/firefox")):
        res_ff = launch_isolated_browser(
            "slot-ff2",
            browser="firefox",
            proxy_url="socks5://127.0.0.1:1080",
            lang="en-US",
            home=tmp_path / "home",
            profiles_root=tmp_path / "profiles",
            dry_run=True,
            platform_name="linux",
        )
    assert res_ff["dry_run"] is True
    assert "-no-remote" in res_ff["command"]
    assert any("VPN" in w for w in res_ff["warnings"])
    socks_js = (Path(res_ff["profile_dir"]) / "user.js").read_text(encoding="utf-8")
    assert 'user_pref("network.proxy.socks_remote_dns", true);' in socks_js

    # 2. Semantic custom physical-NIC firewall does NOT trigger false -35 penalty!
    home = _setup_clean_home(tmp_path)
    doc_custom_fw = run_doctor(
        home=home,
        platform_name="win32",
        skip_clash=True,
        check_residues=False,
        fw_guard_override={
            "available": True,
            "guard_mode": "custom-physical-block",
            "all_profiles_enabled": True,
            "ipv6_block_active": True,
            "custom_physical_guard_active": True,
            "custom_physical_block_count": 39,
            "ipv4_claude_isolation_active": True,
        },
        task_security_override={"available": True, "tasks": [], "lpe_risk_count": 0, "lpe_findings": []},
        location_override={"available": True, "location_enabled": False},
        domestic_audit_override={},
        conflict_override={},
        probe_override={
            "http_proxy_probe": {"ok": True, "egress_hash": "a" * 16, "egress_subnet24_hash": "b" * 16},
            "stun_udp_probes": [{"ok": False, "status": "timeout"}],
            "webrtc_udp_matches_proxy": False,
            "webrtc_udp_ip_mismatch_leak": False,
        },
    )
    assert doc_custom_fw["findings"] == []
    assert doc_custom_fw["health"]["score"] == 100
    assert any("39 rule(s)" in n for n in doc_custom_fw["notes"])

    # 3. 403 triage surfaces clock skew, ip reputation, and Firefox engine switch
    tri = triage_error(
        403,
        home=home,
        probe_report={
            "clock_skew": {"ok": True, "skew_seconds": 12.5, "abs_skew_seconds": 12.5},
            "ip_reputation": {"shared_pool_quota_exhausted": True, "flagged_risky": False},
            "egress_metadata": {"network_type": "isp_or_residential"},
            "direct_ipv6_probe": {"direct_ipv6_reached": False},
            "webrtc_udp_matches_proxy": True,
        },
    )
    all_actions = "\n".join(h["action"] for h in tri["hypotheses"])
    assert "--sync-clock --apply" in all_actions
    assert "--browser firefox" in all_actions
    assert any("429" in h["cause"] for h in tri["hypotheses"])

    # 4. Offline manuals include 4 red lines, --sync-clock, and --browser firefox
    zh_out = tmp_path / "m-zh.html"
    en_out = tmp_path / "m-en.html"
    write_manual_html(output_path=zh_out, lang="zh", home=home, platform_name="win32")
    write_manual_html(output_path=en_out, lang="en", home=home, platform_name="win32")
    assert "--sync-clock --apply" in zh_out.read_text(encoding="utf-8")
    assert "--browser firefox" in zh_out.read_text(encoding="utf-8")
    assert "4 条服务端封号红线" in zh_out.read_text(encoding="utf-8")
    assert "--sync-clock --apply" in en_out.read_text(encoding="utf-8")
    assert "4 Server-Side Ban Red Lines" in en_out.read_text(encoding="utf-8")
