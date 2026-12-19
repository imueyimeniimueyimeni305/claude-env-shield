"""Comprehensive regression tests for v1.4.0:
  1. Clash custom domestic DIRECT preservation (5-layer Python + JS + hot_harden)
  2. Windows `route print -4` TUN route detection (default/split + explicit fake-ip)
  3. browser_sqlite.py SQL three-valued NULL handling + visited_links audit coverage
  4. Edge & Chrome Local State inspection, smart --target-slot doctor scoring,
     Safe Plan-A OS locale alignment, and browser language alignment
  5. Standalone redacted offline interactive HTML manual generator + Web UI /api/manual
  6. CC Cage (Lee-xeo/Claude-Cage) dual-engine bridge, cross-boundary doctor/preflight/reset,
     and official-spec sidebar plugin + stdio MCP server validation
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import threading
import urllib.request

import pytest
import yaml

from claude_env_shield.align import align_os_locale, resolve_windows_geoid
from claude_env_shield.ban_ledger import (
    record_ban_event,
    run_preflight_gate,
    run_reset_wizard,
)
from claude_env_shield.browser_ops import align_browser_languages, prepare_isolated_profile
from claude_env_shield.browser_sqlite import audit_browser_sqlite_traces, clean_browser_sqlite_traces
from claude_env_shield.cage_bridge import (
    audit_cage_host_coexistence,
    build_cage_install_plan,
    detect_cage,
    extract_clash_nodes_for_cage,
    find_sensitive_shared_projects,
    install_cage_plugin,
    locate_bundled_cage_plugin,
    sync_proxy_to_cage,
)
from claude_env_shield.clash_client import inspect_os_tun_route
from claude_env_shield.clash_patcher import (
    build_hardening_js_block,
    hot_harden_clash_verge,
    inject_js_hardening_block,
)
from claude_env_shield.cleanup import apply_cleanup, audit_environment
from claude_env_shield.env_check import inspect_browsers, run_doctor
from claude_env_shield.guard_config import QUIC_REJECT_RULE, harden_clash_config
from claude_env_shield.manual_gen import generate_manual_html, write_manual_html
from claude_env_shield.redaction import hash_ip, hash_ipv4_subnet24
from claude_env_shield.web_ui import start_dashboard_server


# ---------------------------------------------------------------------------
# 1. Clash custom domestic DIRECT preservation (Python + Node.js JS + hot_harden)
# ---------------------------------------------------------------------------
def test_clash_harden_preserves_custom_domestic_direct_while_blocking_forbidden(tmp_path: Path):
    cfg = {
        "proxies": [{"name": "Relay-1", "type": "socks5", "server": "203.0.113.10", "port": 1080}],
        "proxy-groups": [
            {"name": "Upstream-Relay", "type": "select", "proxies": ["Relay-1"]},
            {"name": "Residential-Exit", "type": "select", "proxies": ["Relay-1"]},
        ],
        "dns": {"enable": True, "ipv6": False, "nameserver": ["https://1.1.1.1/dns-query"]},
        "tun": {"enable": True, "auto-route": True},
        "rules": [
            "PROCESS-NAME,Doubao.exe,DIRECT",
            "PROCESS-NAME,CustomDomesticApp.exe,DIRECT",
            "PROCESS-NAME,chrome.exe,DIRECT",
            "PROCESS-NAME,WeChatAppEx.exe,DIRECT",
            "PROCESS-NAME,Cursor.exe,DIRECT",
            "PROCESS-NAME,claude.exe,DIRECT",
            "DOMAIN-SUFFIX,baidu.com,DIRECT",
            "DOMAIN-SUFFIX,bilibili.com,DIRECT",
            "DOMAIN-SUFFIX,taobao.com,DIRECT",
            "DOMAIN-SUFFIX,claude.ai,DIRECT",
            "DOMAIN-SUFFIX,stripe.com,DIRECT",
            "DOMAIN-SUFFIX,stun.qq.com,DIRECT",
            "DOMAIN-SUFFIX,ipify.org,DIRECT",
            "GEOIP,CN,DIRECT",
            "MATCH,DIRECT",
        ],
    }

    hard = harden_clash_config(
        cfg,
        residential_group="Residential-Exit",
        upstream_group="Upstream-Relay",
        preserve_custom_domestic_direct=True,
    )
    rules = hard["rules"]

    # Safe custom domestic processes preserved in Layer 3 (below claude.ai, above global QUIC & STUN)
    for ok_proc in ("PROCESS-NAME,Doubao.exe,DIRECT", "PROCESS-NAME,CustomDomesticApp.exe,DIRECT"):
        assert ok_proc in rules
        assert rules.index("DOMAIN-SUFFIX,claude.ai,Residential-Exit") < rules.index(ok_proc)
        assert rules.index(ok_proc) < rules.index(QUIC_REJECT_RULE)

    # Safe custom domestic websites preserved in Layer 5 (strictly BELOW global QUIC & STUN!)
    for ok_dom in (
        "DOMAIN-SUFFIX,baidu.com,DIRECT",
        "DOMAIN-SUFFIX,bilibili.com,DIRECT",
        "DOMAIN-SUFFIX,taobao.com,DIRECT",
    ):
        assert ok_dom in rules
        assert rules.index("DOMAIN-KEYWORD,stun,Residential-Exit") < rules.index(ok_dom)
        assert rules.index(QUIC_REJECT_RULE) < rules.index(ok_dom)

    # Forbidden binaries, sensitive domains, and MATCH MUST NEVER stay DIRECT
    for rewritten in (
        "PROCESS-NAME,chrome.exe,Residential-Exit",
        "PROCESS-NAME,WeChatAppEx.exe,Residential-Exit",
        "PROCESS-NAME,Cursor.exe,Residential-Exit",
        "PROCESS-NAME,claude.exe,Residential-Exit",
        "DOMAIN-SUFFIX,stripe.com,Residential-Exit",
        "DOMAIN-SUFFIX,stun.qq.com,Residential-Exit",
        "DOMAIN-SUFFIX,ipify.org,Residential-Exit",
        "MATCH,Residential-Exit",
    ):
        assert rewritten in rules
    assert "DOMAIN-SUFFIX,claude.ai,DIRECT" not in rules
    assert "MATCH,DIRECT" not in rules

    # Verify identical behavior in Node.js JS override wrapper!
    js_block = build_hardening_js_block(
        residential_group="Residential-Exit",
        upstream_group="Upstream-Relay",
        preserve_custom_domestic_direct=True,
    )
    patched_js = inject_js_hardening_block("function main(c) { return c; }\n", js_block)
    node_code = (
        "const vm=require('vm');const ctx={};vm.createContext(ctx);"
        "vm.runInContext(process.env.SRC,ctx);"
        "const out=ctx.main(JSON.parse(process.env.CFG));"
        "process.stdout.write(JSON.stringify(out));"
    )
    proc = subprocess.run(
        ["node", "-e", node_code],
        env={**os.environ, "SRC": patched_js, "CFG": json.dumps(cfg)},
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert proc.returncode == 0, proc.stderr
    js_rules = json.loads(proc.stdout)["rules"]
    assert "PROCESS-NAME,CustomDomesticApp.exe,DIRECT" in js_rules
    assert "DOMAIN-SUFFIX,baidu.com,DIRECT" in js_rules
    assert "DOMAIN-SUFFIX,bilibili.com,DIRECT" in js_rules
    assert js_rules.index("DOMAIN-KEYWORD,stun,Residential-Exit") < js_rules.index("DOMAIN-SUFFIX,baidu.com,DIRECT")
    assert "PROCESS-NAME,chrome.exe,Residential-Exit" in js_rules
    assert "PROCESS-NAME,Cursor.exe,Residential-Exit" in js_rules
    assert "DOMAIN-SUFFIX,stun.qq.com,Residential-Exit" in js_rules
    assert "MATCH,Residential-Exit" in js_rules

    # hot_harden_clash_verge defaults preserve_custom_domestic_direct=True
    cdir = tmp_path / "clash"
    cdir.mkdir()
    (cdir / "clash-verge.yaml").write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")
    res = hot_harden_clash_verge(clash_dir=cdir, backup_root=tmp_path / "bak", apply=True, hot_reload=False)
    assert res["preserve_custom_domestic_direct"] is True
    rt = yaml.safe_load((cdir / "clash-verge.yaml").read_text(encoding="utf-8"))
    assert "DOMAIN-SUFFIX,baidu.com,DIRECT" in rt["rules"]
    assert "PROCESS-NAME,CustomDomesticApp.exe,DIRECT" in rt["rules"]
    assert "PROCESS-NAME,chrome.exe,Residential-Exit" in rt["rules"]


# ---------------------------------------------------------------------------
# 2. Windows `route print -4` TUN route detection (fixes false-red)
# ---------------------------------------------------------------------------
def test_windows_inspect_os_tun_route_recognizes_split_and_default_tun_routes(monkeypatch):
    class _FakeProc:
        def __init__(self, stdout: str, rc: int = 0):
            self.stdout = stdout
            self.returncode = rc

    # Case A: Mihomo Windows auto-route default/split route via 198.18.0.1 WITHOUT explicit 198.18.0.0/15 line
    split_out = (
        "IPv4 Route Table\n"
        "Active Routes:\n"
        "Network Destination        Netmask          Gateway       Interface  Metric\n"
        "          0.0.0.0          0.0.0.0         On-link       198.18.0.1      5\n"
        "          0.0.0.0        128.0.0.0         On-link       198.18.0.1      5\n"
        "        128.0.0.0        128.0.0.0         On-link       198.18.0.1      5\n"
    )
    monkeypatch.setattr("claude_env_shield.clash_client.subprocess.run", lambda *a, **kw: _FakeProc(split_out))
    r_split = inspect_os_tun_route(platform_name="win32")
    assert r_split["checked"] is True
    assert r_split["kernel_tun_route_active"] is True
    assert r_split["default_split_route_active"] is True

    # Case B: Explicit 198.18.0.0/15 fake-ip route only
    fakeip_out = "       198.18.0.0      255.254.0.0         On-link       198.18.0.1      5\n"
    monkeypatch.setattr("claude_env_shield.clash_client.subprocess.run", lambda *a, **kw: _FakeProc(fakeip_out))
    r_fake = inspect_os_tun_route(platform_name="win32")
    assert r_fake["kernel_tun_route_active"] is True
    assert r_fake["fake_ip_route_active"] is True

    # Case C: Dead TUN (physical LAN default route only)
    dead_out = "          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.25     25\n"
    monkeypatch.setattr("claude_env_shield.clash_client.subprocess.run", lambda *a, **kw: _FakeProc(dead_out))
    r_dead = inspect_os_tun_route(platform_name="win32")
    assert r_dead["checked"] is True
    assert r_dead["kernel_tun_route_active"] is False


# ---------------------------------------------------------------------------
# 3. browser_sqlite.py SQL NULL three-valued logic & visited_links coverage
# ---------------------------------------------------------------------------
def test_browser_sqlite_handles_null_columns_and_audits_visited_links(tmp_path: Path):
    home = tmp_path / "home"
    prof = home / ".config" / "google-chrome" / "Default"
    prof.mkdir(parents=True)
    hdb = prof / "History"

    conn = sqlite3.connect(str(hdb))
    try:
        conn.execute("CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT)")
        conn.execute("CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER)")
        conn.execute("CREATE TABLE downloads (id INTEGER PRIMARY KEY, tab_url TEXT, site_url TEXT, tab_referrer_url TEXT)")
        conn.execute("CREATE TABLE visited_links (id INTEGER PRIMARY KEY, top_level_url TEXT, frame_url TEXT)")

        conn.execute("INSERT INTO urls VALUES (1, 'https://example.org/docs')")
        conn.execute("INSERT INTO downloads VALUES (1, 'https://example.org/file.zip', NULL, NULL)")
        conn.execute("INSERT INTO downloads VALUES (2, 'https://claude.ai/download/x', NULL, NULL)")
        conn.execute("INSERT INTO visited_links VALUES (1, 'https://example.org/home', NULL)")
        conn.execute("INSERT INTO visited_links VALUES (2, 'https://claude.ai/chat/123', NULL)")
        conn.commit()
    finally:
        conn.close()

    aud = audit_browser_sqlite_traces(home=home, platform_name="linux")
    assert aud["total_rows"] == 2  # 1 download + 1 visited_link

    res = clean_browser_sqlite_traces(
        backup_root=tmp_path / "bak",
        home=home,
        platform_name="linux",
        use_os_trash=False,
        allow_running_browsers=True,
    )
    assert res["total_deleted_rows"] == 2
    assert res["errors"] == []
    assert all(db.get("non_target_integrity_verified", True) for db in res["cleaned_databases"])

    # Confirm benign rows with NULL columns survived untouched!
    conn2 = sqlite3.connect(str(hdb))
    try:
        assert conn2.execute("SELECT COUNT(*) FROM downloads").fetchone()[0] == 1
        assert conn2.execute("SELECT COUNT(*) FROM visited_links").fetchone()[0] == 1
        assert conn2.execute("SELECT tab_url FROM downloads").fetchone()[0] == "https://example.org/file.zip"
    finally:
        conn2.close()

    # Re-audit MUST be 0 rows!
    aud_after = audit_browser_sqlite_traces(home=home, platform_name="linux")
    assert aud_after["total_rows"] == 0


# ---------------------------------------------------------------------------
# 4. Edge + Chrome Local State, smart --target-slot doctor, Plan-A locale & browser align-lang
# ---------------------------------------------------------------------------
def test_edge_audit_smart_target_slot_doctor_and_locale_alignment(tmp_path: Path):
    home = tmp_path / "home"
    # Seed host Chrome (Default + Profile 1 with zh-CN) and Edge (Default with zh-CN)
    chrome_root = home / ".config" / "google-chrome"
    (chrome_root / "Default").mkdir(parents=True)
    (chrome_root / "Profile 1").mkdir(parents=True)
    (chrome_root / "Local State").write_text(json.dumps({"intl": {"app_locale": "zh-CN"}}), encoding="utf-8")
    (chrome_root / "Default" / "Preferences").write_text(
        json.dumps({"intl": {"accept_languages": "en-US,en", "selected_languages": "en-US,en"}}), encoding="utf-8"
    )
    (chrome_root / "Profile 1" / "Preferences").write_text(
        json.dumps({"intl": {"accept_languages": "en-US,zh-CN,zh", "selected_languages": "en-US,zh-CN,zh"}}),
        encoding="utf-8",
    )

    edge_root = home / ".config" / "microsoft-edge"
    (edge_root / "Default").mkdir(parents=True)
    (edge_root / "Local State").write_text(json.dumps({"intl": {"app_locale": "zh-CN"}}), encoding="utf-8")
    (edge_root / "Default" / "Preferences").write_text(
        json.dumps({"intl": {"accept_languages": "zh-CN,en-US", "selected_languages": "zh-CN,en-US"}}),
        encoding="utf-8",
    )

    # Seed clean isolated browser slot
    prepare_isolated_profile("slot-clean", lang="en-US", profiles_root=home / ".ces-browser-profiles")

    br = inspect_browsers(home=home, platform_name="linux", target_browser_slot="slot-clean")
    assert br["chrome"]["app_locale"] == "zh-CN"
    assert br["edge"]["found"] is True
    assert br["edge"]["app_locale"] == "zh-CN"
    assert br["edge"]["profiles"][0]["has_zh"] is True
    assert br["target_slot"]["exists"] is True
    assert br["target_slot"]["has_zh"] is False

    # Doctor WITHOUT --target-slot penalizes chrome_profiles_with_zh_language
    doc_no_slot = run_doctor(home=home, platform_name="linux", skip_clash=True, skip_firewall=True)
    assert "chrome_profiles_with_zh_language" in doc_no_slot["findings"]

    # Doctor WITH clean --target-slot demotes host Chrome zh to 0-pt note!
    doc_with_slot = run_doctor(
        home=home,
        platform_name="linux",
        target_browser_slot="slot-clean",
        skip_clash=True,
        skip_firewall=True,
    )
    assert "chrome_profiles_with_zh_language" not in doc_with_slot["findings"]
    assert any("slot-clean" in n for n in doc_with_slot["notes"])

    # Safe Plan-A OS locale alignment preview (never mutates SystemLocale!)
    assert resolve_windows_geoid("en-US") == 244
    loc_preview = align_os_locale("en-US", apply=False, platform_name="win32")
    assert loc_preview["mutates_system_locale"] is False
    assert "Set-Culture" in loc_preview["command"]
    assert "Set-WinHomeLocation -GeoId 244" in loc_preview["command"]
    assert "Set-WinSystemLocale" not in loc_preview["command"]

    # align_browser_languages aligns Chrome Profile 1, Chrome Local State, and Edge Default cleanly
    align_res = align_browser_languages(
        lang="en-US",
        browser="all",
        apply=True,
        backup_root=tmp_path / "bak",
        home=home,
        platform_name="linux",
    )
    assert align_res["updated_count"] == 4  # Chrome Local State + Chrome Profile 1 + Edge Local State + Edge Default
    br_after = inspect_browsers(home=home, platform_name="linux")
    assert all(not p["has_zh"] for p in br_after["chrome"]["profiles"])
    assert all(not p["has_zh"] for p in br_after["edge"]["profiles"])
    assert br_after["chrome"]["app_locale"] == "en-US"
    assert br_after["edge"]["app_locale"] == "en-US"


# ---------------------------------------------------------------------------
# 5. Standalone Offline Interactive HTML Manual Generator + Web UI /api/manual
# ---------------------------------------------------------------------------
def test_offline_html_manual_generator_and_web_ui_endpoint(tmp_path: Path):
    home = tmp_path / "alice_home"
    home.mkdir()
    out_zh = tmp_path / "manual_zh.html"
    res = write_manual_html(
        out_zh,
        lang="zh",
        home=home,
        platform_name="win32",
        portable=True,
        target_slot="slot-us",
        doctor_override={"health": {"score": 100, "grade": "A", "deductions": []}, "notes": []},
        cage_override={"installed": True, "cli_path": str(home / "Cage" / "cage.exe"), "config_dir": str(home / ".claude-cage"), "ces_plugin_installed": True},
    )
    assert res["generated"] is True
    assert out_zh.is_file()
    html_zh = out_zh.read_text(encoding="utf-8")
    assert "<!doctype html>" in html_zh.lower()
    assert "sec-overview" in html_zh and "sec-rollback" in html_zh and "sec-faq" in html_zh
    assert "copy-btn" in html_zh and "searchInput" in html_zh and "@media print" in html_zh
    assert "slot-us" in html_zh
    assert "magic-link" in html_zh
    # Zero external CDN script/stylesheet links
    assert "<script src=" not in html_zh.lower()
    assert "<link rel=\"stylesheet\" href=\"http" not in html_zh.lower()
    # Portable mode masks local home path
    assert "alice_home" not in html_zh

    html_en = generate_manual_html(
        lang="en",
        home=home,
        platform_name="darwin",
        portable=True,
        doctor_override={"health": {"score": 95, "grade": "A", "deductions": []}, "notes": []},
        cage_override={"installed": False, "config_dir": str(home / ".claude-cage"), "ces_plugin_installed": False},
    )
    assert "pf-guard.sh rollback" in html_en
    assert "Offline Interactive Manual" in html_en

    # Live loopback Web UI /api/manual & /api/cage
    srv = start_dashboard_server(port=0, home=home)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/manual?lang=zh&portable=1", timeout=10) as resp:
            assert resp.status == 200
            assert "attachment" in (resp.headers.get("Content-Disposition") or "")
            body = resp.read().decode("utf-8")
            assert "<!doctype html>" in body.lower()
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/cage", timeout=10) as resp2:
            assert resp2.status == 200
            cage_json = json.loads(resp2.read().decode("utf-8"))
            assert "installed" in cage_json
    finally:
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# 6. CC Cage Dual-Engine Bridge, Cross-Boundary Doctor/Preflight/Reset & Official Plugin
# ---------------------------------------------------------------------------
def test_cc_cage_bridge_sync_coexistence_and_cross_boundary_gates(tmp_path: Path):
    home = tmp_path / "home"
    (home / ".claude-cage").mkdir(parents=True)
    (home / ".claude-cage" / "config.json").write_text("{}", encoding="utf-8")
    fake_cli = tmp_path / "Cage" / "resources" / "cage.exe"
    fake_cli.parent.mkdir(parents=True)
    fake_cli.write_text("stub", encoding="utf-8")
    (fake_cli.parent / "mihomo.exe").write_text("stub", encoding="utf-8")

    det = detect_cage(home=home, platform_name="win32", cli_override=fake_cli)
    assert det["installed"] is True
    assert det["config_exists"] is True
    assert any(p.lower().endswith("mihomo.exe") for p in det["firewall_exempt_executables"])

    # Read-only audit spots ~/.claude-cage as manual-review and NEVER deletes it in apply_cleanup
    aud = audit_environment(scopes=["third-party"], home=home, platform_name="linux", check_processes=False)
    cage_findings = [f for f in aud.findings if f.kind == "cage-vm-env"]
    assert len(cage_findings) == 1
    assert cage_findings[0].action == "manual-review"
    apply_cleanup(
        scopes=["third-party"],
        backup_root=tmp_path / "bak",
        home=home,
        platform_name="linux",
        allow_running_claude=True,
    )
    assert (home / ".claude-cage" / "config.json").is_file()

    # Official verified install plan
    plan = build_cage_install_plan(platform_name="win32")
    assert plan["cage_target"] == "win32-amd64"
    assert any("agent-bootstrap.mjs" in c for c in plan["commands"])

    # Clash -> Cage node extraction skips 127.0.0.1 loopback and extracts relay + residential chain
    clash_cfg = {
        "proxies": [
            {"name": "Local-Loopback-Bad", "type": "http", "server": "127.0.0.1", "port": 7897},
            {"name": "Relay-A", "type": "vless", "server": "203.0.113.20", "port": 443, "uuid": "00000000-0000-0000-0000-000000000000"},
            {"name": "Home-US", "type": "socks5", "server": "198.51.100.44", "port": 1080, "dialer-proxy": "Upstream-Relay"},
        ],
        "proxy-groups": [
            {"name": "Upstream-Relay", "type": "select", "proxies": ["Relay-A"]},
            {"name": "Residential-Exit", "type": "select", "proxies": ["Home-US"]},
        ],
    }
    ext = extract_clash_nodes_for_cage(clash_cfg, residential_group="Residential-Exit", upstream_group="Upstream-Relay")
    assert ext["eligible_count"] == 2
    assert ext["skipped_count"] == 1
    assert ext["selected_exit_name"] == "Home-US"
    assert ext["relay_names"] == ["Relay-A"]
    assert ext["is_chained"] is True

    clash_yaml = tmp_path / "clash-verge.yaml"
    clash_yaml.write_text(yaml.safe_dump(clash_cfg, sort_keys=False), encoding="utf-8")

    # Apply sync via mocked `cage agent` verifying stdin-only credential passing!
    captured_calls = []

    class _FakeProc:
        def __init__(self, payload: dict):
            self.returncode = 0
            self.stdout = json.dumps(payload)
            self.stderr = ""

    def _fake_runner(cmd, input=None, **kwargs):
        captured_calls.append((list(cmd), input))
        if "proxy.import" in cmd:
            assert input is not None and "Home-US" in input
            # Credentials NEVER appear in argv!
            assert "198.51.100.44" not in " ".join(cmd)
            return _FakeProc({"protocol": 1, "status": "completed", "data": {"imported": 2}})
        if "proxy.status" in cmd:
            return _FakeProc(
                {
                    "protocol": 1,
                    "status": "completed",
                    "data": {
                        "sources": [
                            {
                                "id": "src-1",
                                "nodes": [
                                    {"id": "n-relay", "name": "Relay-A"},
                                    {"id": "n-exit", "name": "Home-US"},
                                ],
                            }
                        ]
                    },
                }
            )
        if "proxy.route" in cmd:
            body = json.loads(input)
            assert body == {"node_ids": ["n-relay", "n-exit"]}
            return _FakeProc({"protocol": 1, "status": "completed", "data": {}})
        return _FakeProc({"protocol": 1, "status": "completed", "data": {}})

    sync_res = sync_proxy_to_cage(
        clash_yaml=clash_yaml,
        residential_group="Residential-Exit",
        upstream_group="Upstream-Relay",
        apply=True,
        home=home,
        platform_name="win32",
        cli_override=fake_cli,
        runner=_fake_runner,
    )
    assert sync_res["import_ok"] is True
    assert sync_res["route_applied"] is True
    assert "eligible_proxies" not in sync_res

    # Sensitive shared folder detection & coexistence audit
    assert len(find_sensitive_shared_projects(["/home/user/.ssh", "/home/user/projects/app"])) == 1
    clean_ip = "203.0.113.88"
    banned_ip = "198.51.100.77"
    record_ban_event(
        egress_hash=hash_ip(banned_ip),
        egress_subnet24_hash=hash_ipv4_subnet24(banned_ip),
        home=home,
    )

    clean_cage_live = {
        "installed": True,
        "service_reachable": True,
        "account_locked": False,
        "vm_running": True,
        "ready": True,
        "network_open": True,
        "egress_hash": hash_ip(clean_ip),
        "egress_subnet24_hash": hash_ipv4_subnet24(clean_ip),
        "egress_country": "US",
        "egress_timezone": "America/Los_Angeles",
        "shared_projects": ["/home/user/projects/demo"],
        "sensitive_shared_projects": [],
        "warnings": [],
    }
    coex_warn = audit_cage_host_coexistence(cage_live=clean_cage_live, clash_tun_enabled=True, platform_name="win32")
    assert coex_warn["ok"] is True
    assert any("TUN" in w for w in coex_warn["warnings"])

    # Clean Cage doctor -> 100/A (does not penalize host OS!)
    doc_cage = run_doctor(isolation_mode="cage", cage_override=clean_cage_live, home=home, platform_name="win32")
    assert doc_cage["health"]["score"] == 100
    assert doc_cage["health"]["grade"] == "A"

    # Clean Cage preflight -> ready=True
    pf_ok = run_preflight_gate(isolation_mode="cage", cage_override=clean_cage_live, home=home, platform_name="win32")
    assert pf_ok["ready"] is True

    # Banned egress IP or shared ~/.ssh -> Cage preflight MUST block!
    bad_cage_live = {
        **clean_cage_live,
        "egress_hash": hash_ip(banned_ip),
        "egress_subnet24_hash": hash_ipv4_subnet24(banned_ip),
        "sensitive_shared_projects": ["/home/user/.ssh"],
    }
    pf_bad = run_preflight_gate(isolation_mode="cage", cage_override=bad_cage_live, home=home, platform_name="win32")
    assert pf_bad["ready"] is False
    assert "cage_egress_ip_matches_banned_ledger" in pf_bad["blockers"]
    assert "cage_sensitive_host_dirs_shared" in pf_bad["blockers"]

    # Cage reset-wizard preserves ~/.claude-cage and outputs Cage machine-reset guidance
    rw = run_reset_wizard(
        backup_root=tmp_path / "rw_bak",
        isolation_mode="cage",
        cage_override=clean_cage_live,
        apply=True,
        use_os_trash=False,
        home=home,
        platform_name="linux",
        allow_running_processes=True,
    )
    assert rw["isolation_mode"] == "cage"
    assert (home / ".claude-cage" / "config.json").is_file()
    assert any("One-Click Machine & Fingerprint Reset" in s for s in rw["next_steps_required"])


def test_bundled_cage_plugin_schema_installer_and_mcp_stdio(tmp_path: Path):
    src = locate_bundled_cage_plugin()
    assert src is not None and (src / "plugin.json").is_file()

    # Validate strict Cage plugin.json schema (no unknown top-level keys)
    manifest = json.loads((src / "plugin.json").read_text(encoding="utf-8"))
    allowed_top = {
        "name",
        "displayName",
        "version",
        "description",
        "icon",
        "engines",
        "kind",
        "platforms",
        "permissions",
        "categories",
        "contributes",
    }
    assert set(manifest.keys()).issubset(allowed_top)
    assert manifest["name"] == src.name
    assert manifest["kind"] == "host"
    assert set(manifest["categories"]).issubset({"desktop", "developer", "system", "network", "files", "productivity", "example"})

    i18n = json.loads((src / "i18n.json").read_text(encoding="utf-8"))
    assert "zh-CN" in i18n and "description" in i18n["zh-CN"]

    # Install into synthetic home and confirm zero symlinks
    home = tmp_path / "home"
    inst = install_cage_plugin(apply=True, home=home)
    assert inst["installed"] is True
    dest = Path(inst["destination"])
    assert (dest / "plugin.json").is_file()
    assert (dest / "server.py").is_file()
    assert (dest / "view" / "index.html").is_file()
    assert (dest / "view" / "app.js").is_file()

    # Exercise stdio MCP server directly (`initialize` + `tools/list`) and verify ZERO forbidden Cage words!
    reqs = (
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}) + "\n"
        + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}) + "\n"
    )
    proc = subprocess.run(
        [sys.executable, str(dest / "server.py")],
        input=reqs,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert proc.returncode == 0, proc.stderr
    lines = [json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip()]
    assert len(lines) == 2
    assert lines[0]["id"] == 1 and "serverInfo" in lines[0]["result"]
    tools_list = lines[1]["result"]["tools"]
    assert len(tools_list) >= 4
    # Cage rejects MCP tool schemas mentioning "cage", "vm", or "guest"
    tools_blob = json.dumps(tools_list).lower()
    for forbidden_word in ("cage", "guest", "virtual machine"):
        assert forbidden_word not in tools_blob
