"""v1.3.5 regression tests: WebRTC STUN-vs-DIRECT leak hardening & anti-blindspot verification.

Covers:
  1. Version bump to 1.3.5 and expanded DEFAULT_STUN_SERVERS with domestic CN STUN leak canaries
     (`stun.qq.com:3478`, `stun.miwifi.com:3478`).
  2. Clash Layer-4 STUN rules (`DOMAIN-KEYWORD,stun` + UDP 3478/3479/5349/19302/19305 -> residential)
     placed strictly BELOW trusted Windows/macOS/Linux domestic/remote PROCESS-NAME rules
     (e.g. macOS `WeChat`, `QQ`, `Feishu`, `DingTalk`) and strictly ABOVE all broad website/geo
     DIRECT rules (`GEOSITE,cn,DIRECT`, `DOMAIN-SUFFIX,cn,DIRECT`, `GEOIP,CN,DIRECT`, `qq.com`),
     verified identically in BOTH hardened YAML and Node VM JS override (100% idempotent).
  3. `clash_client.inspect_clash_runtime_state()` detects `stun_preceded_by_direct_rules` and
     `stun_udp_guard_missing_with_direct_rules`, while passing cleanly with 0 drift on v1.3.5 configs.
  4. `probes.run_network_probes()` catches a domestic STUN canary leak even when overseas STUN
     times out on a TCP-only (`udp: false`) proxy node.
  5. `browser_ops.prepare_isolated_profile()` persists `webrtc.ip_handling_policy = "disable_non_proxied_udp"`
     into `Default/Preferences`, audited by `env_check.inspect_browsers()`.
  6. `env_check.run_doctor()` penalizes `webrtc_stun_unverified_without_firewall` (-10) when OS
     firewall is inactive and STUN times out, while preserving 100/A when OS firewall IS active.
"""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess

import pytest
import yaml

from claude_env_shield import (
    __version__,
    browser_ops,
    clash_client,
    clash_patcher,
    env_check,
    guard_config,
    privacy,
    probes,
)


def _eval_js_main(js_path: Path, input_cfg: dict) -> dict:
    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js not available for JS override evaluation")
    script = (
        "const fs=require('fs'),vm=require('vm');"
        "const code=fs.readFileSync(process.argv[1],'utf8');"
        "const ctx={};vm.createContext(ctx);vm.runInContext(code,ctx);"
        "const out=ctx.main(JSON.parse(process.argv[2]));"
        "console.log(JSON.stringify(out));"
    )
    proc = subprocess.run(
        [node, "-e", script, str(js_path), json.dumps(input_cfg)],
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    )
    return json.loads(proc.stdout)


def test_v135_version_and_clash_stun_precedence_python_and_js(tmp_path: Path) -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (1, 3, 5)

    stun_hosts = {h for h, _ in probes.DEFAULT_STUN_SERVERS}
    assert {"stun.cloudflare.com", "stun.l.google.com", "stun.qq.com", "stun.miwifi.com"}.issubset(stun_hosts)

    # Simulate a macOS Clash profile with 408-style domestic rules + macOS WeChat/QQ/Feishu/DingTalk
    cdir = tmp_path / "clash_mac"
    prof_dir = cdir / "profiles"
    prof_dir.mkdir(parents=True)
    (prof_dir / "override.js").write_text("function main(config) { return config; }\n", encoding="utf-8")
    (cdir / "profiles.yaml").write_text(
        yaml.safe_dump(
            {
                "current": "p1",
                "items": [
                    {"uid": "p1", "type": "remote", "option": {"script": "s1"}},
                    {"uid": "s1", "type": "script", "file": "override.js"},
                ],
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    (cdir / "geosite.dat").write_bytes(b"mock-geosite")
    (cdir / "geoip.dat").write_bytes(b"mock-geoip")

    raw_cfg = {
        "mixed-port": 7897,
        "proxies": [{"name": "Relay-1", "type": "vless", "server": "198.51.100.10", "port": 443, "udp": False}],
        "proxy-groups": [
            {"name": "Upstream-Relay", "type": "select", "proxies": ["Relay-1"]},
            {"name": "Residential-Exit", "type": "select", "proxies": ["Relay-1"]},
        ],
        "rules": [
            "PROCESS-NAME,WeChat,DIRECT",
            "PROCESS-NAME,QQ,DIRECT",
            "PROCESS-NAME,Feishu,DIRECT",
            "PROCESS-NAME,DingTalk,DIRECT",
            "GEOIP,LAN,DIRECT",
            "GEOSITE,cn,DIRECT",
            "GEOIP,CN,DIRECT",
            "MATCH,Residential-Exit",
        ],
        "tun": {"enable": True, "auto-route": True},
    }
    (cdir / "clash-verge.yaml").write_text(yaml.safe_dump(raw_cfg, sort_keys=False), encoding="utf-8")

    clash_patcher.hot_harden_clash_verge(
        clash_dir=cdir,
        backup_root=tmp_path / "backups",
        residential_group="Residential-Exit",
        upstream_group="Upstream-Relay",
        apply=True,
        hot_reload=False,
    )
    rt = yaml.safe_load((cdir / "clash-verge.yaml").read_text(encoding="utf-8"))
    rules = rt["rules"]

    # Verify strict 5-layer ordering:
    # Layer 2 (claude.ai) < Layer 3 (macOS WeChat/QQ/Feishu/DingTalk) < Layer 4 (QUIC + STUN 3478/19302/keyword) < Layer 5 (GEOSITE,cn / GEOIP,CN / MATCH)
    idx_claude = rules.index("DOMAIN-SUFFIX,claude.ai,Residential-Exit")
    idx_wechat = rules.index("PROCESS-NAME,WeChat,DIRECT")
    idx_qq = rules.index("PROCESS-NAME,QQ,DIRECT")
    idx_feishu = rules.index("PROCESS-NAME,Feishu,DIRECT")
    idx_ding = rules.index("PROCESS-NAME,DingTalk,DIRECT")
    idx_quic = rules.index(guard_config.QUIC_REJECT_RULE)
    idx_stun_kw = rules.index("DOMAIN-KEYWORD,stun,Residential-Exit")
    idx_stun_3478 = rules.index("AND,((NETWORK,UDP),(DST-PORT,3478)),Residential-Exit")
    idx_stun_19302 = rules.index("AND,((NETWORK,UDP),(DST-PORT,19302)),Residential-Exit")
    idx_geosite_cn = rules.index("GEOSITE,cn,DIRECT")
    idx_geoip_cn = rules.index("GEOIP,CN,DIRECT")
    idx_match = rules.index("MATCH,Residential-Exit")

    assert idx_claude < idx_wechat < idx_quic < idx_stun_kw < idx_stun_3478 < idx_stun_19302 < idx_geosite_cn < idx_geoip_cn < idx_match
    assert idx_claude < idx_qq < idx_quic
    assert idx_claude < idx_feishu < idx_quic
    assert idx_claude < idx_ding < idx_quic

    # Runtime Clash audit MUST report 0 drift & has_global_stun_guard=True on the hardened YAML!
    audit = clash_client.inspect_clash_runtime_state(
        runtime_yaml=cdir / "clash-verge.yaml",
        residential_group="Residential-Exit",
        expected_listener_port=7898,
    )
    assert audit["runtime_file"]["has_global_stun_guard"] is True
    assert audit["runtime_file"]["direct_rules_before_stun_guard"] == 0
    assert audit["drift_findings"] == []

    # Verify identical rule ordering & idempotency in Node VM evaluated JS override
    js_path = cdir / "profiles" / "override.js"
    js_out = _eval_js_main(js_path, raw_cfg)
    jrules = js_out["rules"]
    assert jrules.index("PROCESS-NAME,WeChat,DIRECT") < jrules.index("AND,((NETWORK,UDP),(DST-PORT,3478)),Residential-Exit")
    assert jrules.index("AND,((NETWORK,UDP),(DST-PORT,3478)),Residential-Exit") < jrules.index("GEOSITE,cn,DIRECT")
    assert jrules.index("DOMAIN-KEYWORD,stun,Residential-Exit") < jrules.index("GEOIP,CN,DIRECT")

    js_out2 = _eval_js_main(js_path, js_out)
    assert js_out2["rules"].count("AND,((NETWORK,UDP),(DST-PORT,3478)),Residential-Exit") == 1
    assert js_out2["rules"].count("DOMAIN-KEYWORD,stun,Residential-Exit") == 1


def test_v135_clash_audit_detects_direct_rules_before_stun_and_missing_stun_guard(tmp_path: Path) -> None:
    base_cfg = {
        "mixed-port": 7897,
        "tun": {"enable": True, "auto-route": True},
        "dns": {
            "enable": True,
            "ipv6": False,
            "nameserver": ["https://1.1.1.1/dns-query#Upstream-Relay"],
            "nameserver-policy": {},
        },
        "sniffer": {"enable": True},
    }

    # Case 1: Broad CN DIRECT rules appear BEFORE STUN reject/proxy rule (reproduces real Mac leak!)
    rt_bad_order = tmp_path / "bad_order.yaml"
    rt_bad_order.write_text(
        yaml.safe_dump(
            {
                **base_cfg,
                "rules": [
                    "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT",
                    "DOMAIN-SUFFIX,qq.com,DIRECT",
                    "GEOSITE,cn,DIRECT",
                    "GEOIP,CN,DIRECT",
                    "AND,((NETWORK,UDP),(DST-PORT,3478)),REJECT",
                    "MATCH,Residential-Exit",
                ],
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    st1 = clash_client.inspect_clash_runtime_state(runtime_yaml=rt_bad_order, expected_listener_port=None)
    assert "stun_preceded_by_direct_rules" in st1["drift_findings"]
    assert st1["runtime_file"]["direct_rules_before_stun_guard"] == 3

    # Case 2: Broad CN DIRECT rules exist with NO global STUN guard at all (only cloudflare domain pinned)
    rt_missing = tmp_path / "missing_stun.yaml"
    rt_missing.write_text(
        yaml.safe_dump(
            {
                **base_cfg,
                "rules": [
                    "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT",
                    "DOMAIN-SUFFIX,stun.cloudflare.com,Residential-Exit",
                    "GEOSITE,cn,DIRECT",
                    "GEOIP,CN,DIRECT",
                    "MATCH,Residential-Exit",
                ],
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    st2 = clash_client.inspect_clash_runtime_state(runtime_yaml=rt_missing, expected_listener_port=None)
    assert "stun_udp_guard_missing_with_direct_rules" in st2["drift_findings"]
    assert st2["runtime_file"]["has_global_stun_guard"] is False


def test_v135_domestic_stun_canary_catches_tcp_only_direct_leak(monkeypatch: pytest.MonkeyPatch) -> None:
    # Proxy egress is US residential (TEST-NET-2); overseas STUN times out on TCP-only node,
    # BUT domestic STUN canary stun.qq.com hits DIRECT and returns domestic IP (TEST-NET-3)!
    monkeypatch.setattr(
        probes,
        "probe_http_proxy_egress",
        lambda *a, **kw: ("198.51.100.77", {"ok": True, "egress_hash": "us_hash", "egress_subnet24_hash": "us_24"}),
    )

    def _fake_stun(host: str, port: int, *, expected_proxy_ip=None, timeout=3.5, retries=1):
        if host == "stun.qq.com":
            return {
                "ok": True,
                "server": f"{host}:{port}",
                "status": "mapped_address_received",
                "egress_hash": "cn_direct_leak_hash",
                "matches_proxy_egress": False,
            }
        return {"ok": False, "server": f"{host}:{port}", "status": "timeout"}

    monkeypatch.setattr(probes, "probe_stun_udp", _fake_stun)
    res = probes.run_network_probes(
        proxy_url="http://127.0.0.1:7898",
        check_direct_ipv6=False,
        include_metadata=False,
        include_anthropic=False,
        check_dns_and_quic=False,
    )
    assert res["webrtc_udp_ip_mismatch_leak"] is True
    assert res["webrtc_udp_matches_proxy"] is False
    qq_entry = next(r for r in res["stun_udp_probes"] if r["server"] == "stun.qq.com:3478")
    assert qq_entry["canary"] == "domestic_direct_leak_check"
    assert qq_entry["matches_proxy_egress"] is False


def test_v135_isolated_browser_webrtc_prefs_and_doctor_unverified_stun_without_firewall(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    privacy.apply_privacy_flags(home=home)

    # 1. Isolated browser profile writes persistent webrtc.ip_handling_policy = disable_non_proxied_udp
    prof_root = browser_ops.prepare_isolated_profile("slot-clean", lang="en-US", profiles_root=home / ".ces-browser-profiles")
    prefs = json.loads((prof_root / "Default" / "Preferences").read_text(encoding="utf-8"))
    assert prefs["webrtc"]["ip_handling_policy"] == "disable_non_proxied_udp"
    assert prefs["webrtc"]["nonproxied_udp_enabled"] is False

    # Even if an older pre-existing slot lacks `webrtc`, re-preparing upgrades it in place!
    prefs.pop("webrtc", None)
    (prof_root / "Default" / "Preferences").write_text(json.dumps(prefs), encoding="utf-8")
    browser_ops.prepare_isolated_profile("slot-clean", lang="en-US", profiles_root=home / ".ces-browser-profiles")
    prefs_after = json.loads((prof_root / "Default" / "Preferences").read_text(encoding="utf-8"))
    assert prefs_after["webrtc"]["ip_handling_policy"] == "disable_non_proxied_udp"

    br = env_check.inspect_browsers(home=home, platform_name="darwin", target_browser_slot="slot-clean")
    assert br["target_slot"]["webrtc_policy"] == "disable_non_proxied_udp"
    assert br["target_slot"]["webrtc_nonproxied_udp_disabled"] is True

    # 2. Doctor anti-blindspot: when OS firewall is INACTIVE and STUN all time out -> penalize -10!
    monkeypatch.setattr(
        env_check,
        "inspect_os_locale_and_timezone",
        lambda *a, **kw: {"platform": "darwin", "macos_timezone": "America/Los_Angeles", "unix_iana_timezone": "America/Los_Angeles"},
    )
    monkeypatch.setattr(env_check, "inspect_browsers", lambda *a, **kw: {"chrome": {"profiles": []}, "firefox": {"profiles": []}})
    monkeypatch.setattr(env_check, "inspect_os_location_services", lambda *a, **kw: {"available": True, "location_enabled": False})
    monkeypatch.setattr(env_check, "audit_privacy_flags", lambda *a, **kw: privacy.audit_privacy_flags(home=home))
    monkeypatch.setattr(env_check, "audit_environment", lambda *a, **kw: type("A", (), {"findings": []})())

    unverified_stun_probes = {
        "http_proxy_probe": {"ok": True, "egress_hash": "us_res", "egress_subnet24_hash": "us_24"},
        "stun_udp_probes": [{"server": "stun.cloudflare.com:3478", "ok": False, "status": "timeout"}],
        "webrtc_udp_matches_proxy": False,
        "webrtc_udp_ip_mismatch_leak": False,
        "direct_ipv6_probe": {"direct_ipv6_reached": False},
        "egress_metadata": {"ok": True, "country_code": "US", "iana_timezone": "America/Los_Angeles", "network_type": "isp_or_residential"},
        "anthropic_endpoints": {
            "api_anthropic": {"url": "https://api.anthropic.com", "reachable": True, "blocked": False},
            "claude_web": {"url": "https://claude.ai", "reachable": True, "blocked": False, "headless_challenge": True},
        },
        "dns_leak_probe": {"direct_udp53_reached": False},
        "quic_udp443_probe": {"quic_udp443_reached": False},
    }

    # Firewall INACTIVE -> -15 (firewall) + -10 (unverified STUN without firewall) = 75 (C), NOT misleading 85 (B)!
    monkeypatch.setattr(
        env_check,
        "inspect_unix_firewall_guard",
        lambda platform_name=None: {
            "available": False,
            "platform": "darwin",
            "pf_enabled": False,
            "ces_anchor_active": False,
            "requires_root": True,
        },
    )
    doc_unprot = env_check.run_doctor(
        expected_tz_substring="America/Los_Angeles",
        skip_clash=True,
        skip_firewall=False,
        home=None,
        platform_name="darwin",
        probe_override=unverified_stun_probes,
    )
    assert "webrtc_stun_unverified_without_firewall" in doc_unprot["findings"]
    assert doc_unprot["health"]["score"] == 75

    # Firewall ACTIVE -> TCP-only node STUN timeout stays 0-pt note and scores 100 / A!
    monkeypatch.setattr(
        env_check,
        "inspect_unix_firewall_guard",
        lambda platform_name=None: {
            "available": True,
            "platform": "darwin",
            "pf_enabled": True,
            "ces_anchor_active": True,
            "requires_root": True,
            "detected_via": "committed_launchdaemon",
        },
    )
    doc_prot = env_check.run_doctor(
        expected_tz_substring="America/Los_Angeles",
        skip_clash=True,
        skip_firewall=False,
        home=None,
        platform_name="darwin",
        probe_override=unverified_stun_probes,
    )
    assert "webrtc_stun_unverified_without_firewall" not in doc_prot["findings"]
    assert doc_prot["health"]["score"] == 100
    assert doc_prot["health"]["grade"] == "A"
