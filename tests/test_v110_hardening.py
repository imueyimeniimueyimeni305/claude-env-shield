"""v1.1.0 comprehensive 3-AI deep-audit regression test suite.

Covers all 11 P0 & core P1 fixes across:
  1. Circular DNS deadlock prevention for domain-based proxies + hosts: materialization,
     CN rule preservation off Residential-Exit, payload-safe rule rewriting, mixed-port collision guard,
     Mihomo Party work/config.yaml discovery order, FlClash no-controller persistence without rollback,
     and explicit dedicated listener topology precedence.
  2. Probe accuracy: DNS A-record validation, VPN/external-proxy non-deadlocking probes,
     direct IPv4 fail-open bypass when proxy is down, Anthropic all-unreachable blocking,
     and rootless Unix strict firewall fail-closed vs advisory mode.
  3. Fail-closed reset-wizard (aborts before wipe when egress probe fails), Europe/Prague TZ alignment,
     country-derived browser default lang, dynamic --host-resolver-rules proxy host exclusion,
     pre-launch live egress ban-ledger block, and unpurged ~/.ces-backups preflight blocking + --shred.
  4. Forensic hygiene: real Firefox places.sqlite Gecko SQL triggers (drop+restore DDL),
     Chromium Login Data & Preferences site-exception scrubbing, macOS Safari hashed WebsiteData + History.db,
     Windows WSL UTF-16LE BOM stripping & UTF-8 handling, HKCU\\Environment CLAUDE_CONFIG_DIR extraction,
     nested .mcp.json mcpServers env/headers scrubbing, and stable identity fingerprinting + projects isolation.
  5. Localized Windows WSAEACCES log learning + cross-platform firewall script structural invariants.
"""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
import sqlite3
import struct
import subprocess

import pytest
import yaml

from claude_env_shield import (
    align,
    app_direct,
    app_direct_learner,
    backup,
    ban_ledger,
    browser_ops,
    browser_sqlite,
    clash_client,
    clash_patcher,
    cli,
    discovery,
    env_check,
    guard_config,
    identity,
    privacy,
    probes,
    uninstaller,
)


def test_v110_circular_dns_deadlock_cn_rules_mihomo_party_and_flclash_no_controller(tmp_path: Path) -> None:
    # 1. Domain-based first-hop proxy + provider override.dialer-proxy + CN rule + payload keyword 'direct'
    prov_dir = tmp_path / "providers"
    prov_dir.mkdir()
    (prov_dir / "second_hop.yaml").write_text(
        "proxies:\n  - name: Prov-Res\n    type: socks5\n    server: 198.51.100.77\n    port: 1080\n",
        encoding="utf-8",
    )
    cfg = {
        "mixed-port": 7898,  # Collides with default listener_port=7898 -> MUST NOT inject duplicate port 7898!
        "proxies": [
            {"name": "Sub-Domain-Relay", "type": "vless", "server": "relay.example.invalid", "port": 443, "udp": True},
            {
                "name": "Static-Res",
                "type": "socks5",
                "server": "198.51.100.20",
                "port": 1080,
                "dialer-proxy": "Upstream-Relay",
            },
        ],
        "proxy-providers": {
            "res-prov": {
                "type": "file",
                "path": "providers/second_hop.yaml",
                "override": {"dialer-proxy": "Upstream-Relay"},
            }
        },
        "proxy-groups": [
            {"name": "Daily-Proxy", "type": "select", "proxies": ["Static-Res", "Sub-Domain-Relay"]},
            {"name": "Upstream-Relay", "type": "select", "proxies": ["Sub-Domain-Relay"]},
            {"name": "Residential-Exit", "type": "select", "proxies": ["Static-Res"]},
        ],
        "listeners": [
            {"name": "ded", "type": "mixed", "port": 8898, "listen": "127.0.0.1", "proxy": "Residential-Exit"}
        ],
        "rules": [
            "DOMAIN-KEYWORD,direct,Daily-Proxy",
            "GEOIP,CN,DIRECT",
            "GEOIP,LAN,DIRECT,no-resolve",
            "MATCH,DIRECT",
        ],
    }

    # Explicit dedicated listener targeting Residential-Exit beats earlier Daily-Proxy!
    topo = discovery.infer_clash_topology(cfg)
    assert topo["residential_group"] == "Residential-Exit"
    assert topo["listener_port"] == 8898

    plan = guard_config.build_guard_plan(
        cfg,
        residential_group="Residential-Exit",
        upstream_group="Upstream-Relay",
        resolve_domain_hops=True,
        resolver=lambda host: ["203.0.113.42"],
        clash_dir=tmp_path,
    )
    # Provider with override.dialer-proxy MUST NOT be treated as a first hop!
    hop_ips = {h["address"] for h in plan["first_hops"]}
    assert hop_ips == {"203.0.113.42"}

    hard = plan["hardened_config"]
    # Circular DNS deadlock prevention: nameserver stays pinned #Upstream-Relay, proxy-server-nameserver is unpinned,
    # AND resolved first-hop domain is materialized in hosts: with use-hosts: True!
    assert all("#Upstream-Relay" in s for s in hard["dns"]["nameserver"])
    assert all("#" not in s for s in hard["dns"]["proxy-server-nameserver"])
    assert hard["dns"]["use-hosts"] is True
    assert hard["hosts"]["relay.example.invalid"] == "203.0.113.42"
    # Payload 'direct' in DOMAIN-KEYWORD MUST NOT be corrupted; GEOIP,CN stays DIRECT (below pinned Claude domains)!
    assert "DOMAIN-KEYWORD,direct,Daily-Proxy" in hard["rules"]
    assert "GEOIP,CN,DIRECT" in hard["rules"]
    assert "MATCH,Residential-Exit" in hard["rules"]
    assert "DOMAIN-SUFFIX,funcaptcha.com,Residential-Exit" in hard["rules"]
    # Listener port 7898 MUST NOT be duplicated over mixed-port: 7898
    assert all(l.get("port") != 7898 for l in (hard.get("listeners") or []))

    # Literal IPv6 first hop raises clear IPv6 error (NOT misreported as domain name)
    v6_cfg = {"proxies": [{"name": "V6", "type": "socks5", "server": "2001:db8::1", "port": 1080}]}
    with pytest.raises(ValueError, match="IPv6"):
        guard_config.extract_first_hop_endpoints(v6_cfg, resolve_domain_hops=True)

    # 2. Mihomo Party explicit clash_dir MUST select work/config.yaml over top-level config.yaml!
    mp_dir = tmp_path / "mihomo-party"
    (mp_dir / "work").mkdir(parents=True)
    (mp_dir / "config.yaml").write_text("mixed-port: 7890\n", encoding="utf-8")
    (mp_dir / "work" / "config.yaml").write_text(
        "mixed-port: 7897\nproxy-groups:\n  - name: My-Res\n    type: select\n    proxies: [P1]\nrules:\n  - MATCH,My-Res\n",
        encoding="utf-8",
    )
    disc_mp = discovery.discover_proxy_installation(clash_dir=mp_dir)
    assert disc_mp["proxy_client"] == "mihomo-party"
    assert Path(disc_mp["runtime_yaml"]) == mp_dir / "work" / "config.yaml"

    # 3. FlClash with NO external-controller MUST succeed & save hardened YAML (NO rollback crash!)
    fl_dir = tmp_path / "com.follow.clash"
    fl_dir.mkdir()
    (fl_dir / "config.yaml").write_text(
        "mixed-port: 7890\nproxy-groups:\n  - name: Residential-Exit\n    type: select\n    proxies: [P1]\nrules:\n  - MATCH,Residential-Exit\n",
        encoding="utf-8",
    )
    hres = clash_patcher.hot_harden_clash_verge(
        clash_dir=fl_dir,
        backup_root=tmp_path / "bak_fl",
        residential_group="Residential-Exit",
        upstream_group=None,
        apply=True,
        hot_reload=True,
    )
    assert hres["mode"] == "apply"
    assert hres["hot_reloaded"] is False
    assert hres["manual_reload_required"] is True
    assert any("No external-controller" in w for w in hres["warnings"])
    fl_after = yaml.safe_load((fl_dir / "config.yaml").read_text(encoding="utf-8"))
    assert fl_after["tun"]["strict-route"] is True


def test_v110_probes_dns_answer_validation_vpn_mode_direct_ipv4_and_strict_unix_fw(tmp_path: Path, monkeypatch) -> None:
    # 1. DNS A-record parser accurately reads fake-ip vs real IP from raw DNS response
    def _build_dns_resp(ip_str: str) -> bytes:
        hdr = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
        q = b"\x07example\x03com\x00\x00\x01\x00\x01"
        ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + ipaddress.IPv4Address(ip_str).packed
        return hdr + q + ans

    assert probes._parse_dns_a_records(_build_dns_resp("198.18.0.42")) == ["198.18.0.42"]
    assert probes._parse_dns_a_records(_build_dns_resp("203.0.113.9")) == ["203.0.113.9"]

    # 2. VPN & external-proxy modes do NOT false-block on Clash-only fake-ip check
    vpn_dns = probes.probe_dns_leak(proxy_mode="vpn")
    assert vpn_dns["direct_udp53_reached"] is False
    assert "vpn" in vpn_dns["status"]

    # 3. probe_direct_ipv4_bypass when proxy is DOWN (expected_proxy_ip=None) MUST flag direct leak!
    monkeypatch.setattr(
        probes,
        "probe_http_proxy_egress",
        lambda url, timeout=4.0: ("203.0.113.88", {"ok": True}),
    )
    bp = probes.probe_direct_ipv4_bypass(expected_proxy_ip=None)
    assert bp["direct_ipv4_reached"] is True
    assert bp["direct_ipv4_bypass_detected"] is True
    assert bp["status"] == "direct_fail_open_while_proxy_down"

    # 4. Anthropic all-unreachable MUST penalize doctor & block preflight (no false green!)
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    privacy.apply_privacy_flags(home=fake_home)
    monkeypatch.setattr(env_check, "inspect_browsers", lambda *a, **kw: {"chrome": {"profiles": []}, "firefox": {"profiles": []}})
    monkeypatch.setattr(
        env_check,
        "inspect_os_locale_and_timezone",
        lambda *a, **kw: {"platform": "linux", "unix_iana_timezone": "America/New_York", "tz_name": ["EST", "EDT"]},
    )
    pf_unreach = ban_ledger.run_preflight_gate(
        proxy_url="direct",
        proxy_mode="vpn",
        firewall_mode="advisory",
        target_browser_slot="slot-ny",
        skip_clash=True,
        home=fake_home,
        platform_name="linux",
        ledger_path=tmp_path / "ledger.json",
        probe_override={
            "http_proxy_probe": {"ok": True, "egress_hash": "clean_ny", "egress_subnet24_hash": "ny24"},
            "webrtc_udp_matches_proxy": True,
            "direct_ipv6_probe": {"direct_ipv6_reached": False},
            "egress_metadata": {"ok": True, "country_code": "US", "iana_timezone": "America/New_York", "network_type": "isp_or_residential"},
            "anthropic_endpoints": {
                "api_anthropic": {"url": "https://api.anthropic.com/", "reachable": False, "blocked": False},
                "claude_web": {"url": "https://claude.ai/", "reachable": False, "blocked": False},
            },
        },
    )
    assert pf_unreach["ready"] is False
    assert "anthropic_endpoints_unreachable" in pf_unreach["blockers"]


def test_v110_reset_wizard_fail_closed_browser_gate_backups_shred_and_prague_tz(tmp_path: Path, monkeypatch) -> None:
    # 1. Europe/Prague Windows TZ self-contradiction FIXED!
    prague_align = align.align_os_timezone("Europe/Prague", apply=False, platform_name="win32")
    assert prague_align["target_timezone"] == "Central Europe Standard Time"
    assert env_check._tz_matches("Central Europe Standard Time", "Europe/Prague") is True
    assert env_check._tz_matches("Central Europe Standard Time", "Europe/Warsaw") is True
    assert align.recommended_lang_for_country("JP") == "ja-JP"
    assert align.recommended_lang_for_country("GB") == "en-GB"

    # 2. Fail-closed reset-wizard: MUST abort BEFORE wiping when egress probe fails!
    home = tmp_path / "banned_home"
    home.mkdir()
    (home / ".claude.json").write_text('{"userID":"keep-if-aborted"}', encoding="utf-8")
    aborted = ban_ledger.run_reset_wizard(
        backup_root=tmp_path / "bak",
        proxy_url="",
        apply=True,
        home=home,
        platform_name="linux",
        allow_running_processes=True,
    )
    assert aborted["mode"] == "aborted"
    assert aborted["aborted"] is True
    assert aborted["error"] == "egress_probe_failed"
    assert (home / ".claude.json").is_file()  # Local state NOT wiped before ban IP was recorded!

    # 3. Dynamic --host-resolver-rules excludes proxy host + live ban-ledger egress block in browser launch
    rules_lan = browser_ops._build_default_host_resolver_rules("http://192.168.1.50:7898")
    assert rules_lan == "MAP * ~NOTFOUND , EXCLUDE 127.0.0.1,localhost,192.168.1.50"

    banned_eh = "e" * 64
    ban_ledger.record_ban_event(egress_hash=banned_eh, home=home)
    # First, uncleaned banned .claude.json blocks launch immediately before touching network
    with pytest.raises(RuntimeError, match="banned_identity_fingerprint_present"):
        browser_ops.launch_isolated_browser(
            "fresh-slot",
            proxy_url="http://127.0.0.1:7898",
            home=home,
            dry_run=False,
            platform_name="linux",
        )
    # After wiping .claude.json, live pre-launch egress probe STILL blocks a banned egress IP
    (home / ".claude.json").unlink()
    monkeypatch.setattr(
        probes,
        "probe_http_proxy_egress",
        lambda url, timeout=6.0: ("203.0.113.10", {"ok": True, "egress_hash": banned_eh, "egress_subnet24_hash": "s" * 64}),
    )
    with pytest.raises(RuntimeError, match="banned_egress_ip_reused"):
        browser_ops.launch_isolated_browser(
            "fresh-slot",
            proxy_url="http://127.0.0.1:7898",
            home=home,
            dry_run=False,
            platform_name="linux",
        )

    # 4. Unpurged ~/.ces-backups blocks preflight until shredded (or --allow-plaintext-backups)
    bak_run = home / ".ces-backups" / "20261207-000000-ces-uninstall"
    bak_run.mkdir(parents=True)
    (bak_run / "manifest.json").write_text("{}", encoding="utf-8")
    privacy.apply_privacy_flags(home=home)
    monkeypatch.setattr(env_check, "inspect_browsers", lambda *a, **kw: {"chrome": {"profiles": []}, "firefox": {"profiles": []}})
    monkeypatch.setattr(
        env_check,
        "inspect_os_locale_and_timezone",
        lambda *a, **kw: {"platform": "linux", "unix_iana_timezone": "Europe/London", "tz_name": ["GMT", "BST"]},
    )
    clean_probe = {
        "http_proxy_probe": {"ok": True, "egress_hash": "clean_gb_hash", "egress_subnet24_hash": "gb24"},
        "webrtc_udp_matches_proxy": True,
        "direct_ipv6_probe": {"direct_ipv6_reached": False},
        "egress_metadata": {"ok": True, "country_code": "GB", "iana_timezone": "Europe/London", "network_type": "isp_or_residential"},
    }
    pf_bak = ban_ledger.run_preflight_gate(
        proxy_url="direct",
        proxy_mode="vpn",
        firewall_mode="advisory",
        target_browser_slot="gb-slot",
        skip_clash=True,
        home=home,
        platform_name="linux",
        probe_override=clean_probe,
    )
    assert pf_bak["ready"] is False
    assert any("unpurged_plaintext_backups" in b for b in pf_bak["blockers"])

    shred_res = backup.purge_backup_runs(home / ".ces-backups", apply=True, shred=True)
    assert shred_res["removed_count"] == 1
    assert not bak_run.exists()

    pf_clean = ban_ledger.run_preflight_gate(
        proxy_url="direct",
        proxy_mode="vpn",
        firewall_mode="advisory",
        target_browser_slot="gb-slot",
        skip_clash=True,
        home=home,
        platform_name="linux",
        probe_override=clean_probe,
    )
    assert pf_clean["ready"] is True


def test_v110_firefox_gecko_triggers_safari_hkcu_wsl_bom_mcp_and_identity(tmp_path: Path) -> None:
    # 1. Real Firefox places.sqlite with Gecko custom SQL function trigger -> MUST scrub cleanly & restore trigger!
    home = tmp_path / "forensic_home"
    ff_prof = home / ".mozilla" / "firefox" / "real.default-release"
    ff_prof.mkdir(parents=True)
    places = ff_prof / "places.sqlite"
    conn = sqlite3.connect(str(places))
    conn.execute("CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT)")
    conn.execute("CREATE TABLE moz_origins (id INTEGER PRIMARY KEY, host TEXT)")
    conn.execute("CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER)")
    conn.execute(
        "CREATE TRIGGER moz_places_afterdelete_trigger AFTER DELETE ON moz_places "
        "BEGIN SELECT gecko_custom_frecency_fn(OLD.id); END;"
    )
    conn.execute("INSERT INTO moz_places VALUES (1, 'https://claude.ai/chat/1')")
    conn.execute("INSERT INTO moz_places VALUES (2, 'https://example.org/keep')")
    conn.execute("INSERT INTO moz_origins VALUES (1, 'claude.ai')")
    conn.execute("INSERT INTO moz_origins VALUES (2, 'example.org')")
    conn.commit()
    conn.close()

    # Chromium Login Data + Preferences site exceptions
    cr_prof = home / ".config" / "google-chrome" / "Default"
    cr_prof.mkdir(parents=True)
    ldb = cr_prof / "Login Data"
    lc = sqlite3.connect(str(ldb))
    lc.execute("CREATE TABLE logins (origin_url TEXT, action_url TEXT, signon_realm TEXT, username_value TEXT)")
    lc.execute("INSERT INTO logins VALUES ('https://claude.ai/login', '', 'https://claude.ai/', 'old@example.com')")
    lc.execute("INSERT INTO logins VALUES ('https://github.com/login', '', 'https://github.com/', 'dev')")
    lc.commit()
    lc.close()
    (cr_prof / "Preferences").write_text(
        json.dumps(
            {
                "profile": {
                    "content_settings": {
                        "exceptions": {
                            "notifications": {
                                "https://claude.ai:443,*": {"setting": 1},
                                "https://github.com:443,*": {"setting": 1},
                            }
                        }
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    sq_res = browser_sqlite.clean_browser_sqlite_traces(
        backup_root=tmp_path / "bak_sql",
        home=home,
        platform_name="linux",
        use_os_trash=False,
        allow_running_browsers=True,
    )
    assert sq_res["errors"] == []
    assert sq_res["total_deleted_rows"] == 3  # 1 moz_places + 1 moz_origins + 1 Login Data
    # Confirm Gecko trigger DDL was restored intact AND example.org survived!
    c2 = sqlite3.connect(str(places))
    assert c2.execute("SELECT url FROM moz_places").fetchall() == [("https://example.org/keep",)]
    trigs = [r[0] for r in c2.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall()]
    assert "moz_places_afterdelete_trigger" in trigs
    c2.close()
    lc2 = sqlite3.connect(str(ldb))
    assert lc2.execute("SELECT origin_url FROM logins").fetchall() == [("https://github.com/login",)]
    lc2.close()

    # Clean deep caches scrubs Preferences site exceptions while keeping github.com!
    browser_ops.clean_claude_browser_site_data(
        backup_root=tmp_path / "bak_sites",
        purge_deep_shared_caches=True,
        home=home,
        platform_name="linux",
        use_os_trash=False,
        allow_running_browsers=True,
    )
    prefs_after = json.loads((cr_prof / "Preferences").read_text(encoding="utf-8"))
    notifs = prefs_after["profile"]["content_settings"]["exceptions"]["notifications"]
    assert "https://claude.ai:443,*" not in notifs
    assert "https://github.com:443,*" in notifs

    # 2. macOS Safari hashed WebsiteData origin file + History.db scrubbing
    mac_home = tmp_path / "mac_home"
    hashed_dir = mac_home / "Library" / "Containers" / "com.apple.Safari" / "Data" / "Library" / "WebKit" / "WebsiteData" / "Default" / "deadbeef01"
    hashed_dir.mkdir(parents=True)
    (hashed_dir / "origin").write_bytes(b"\x00https://claude.ai\x00")
    saf_hist = mac_home / "Library" / "Safari" / "History.db"
    saf_hist.parent.mkdir(parents=True)
    sc = sqlite3.connect(str(saf_hist))
    sc.execute("CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT)")
    sc.execute("CREATE TABLE history_visits (id INTEGER PRIMARY KEY, history_item INTEGER)")
    sc.execute("INSERT INTO history_items VALUES (1, 'https://claude.ai/chats')")
    sc.execute("INSERT INTO history_items VALUES (2, 'https://apple.com/')")
    sc.execute("INSERT INTO history_visits VALUES (10, 1)")
    sc.execute("INSERT INTO history_visits VALUES (11, 2)")
    sc.commit()
    sc.close()

    saf_sites = browser_ops.audit_claude_browser_site_data(home=mac_home, platform_name="darwin")
    assert any(h["kind"] == "WebKit/WebsiteData/hashed-origin" for h in saf_sites["hits"])
    saf_sq = browser_sqlite.clean_browser_sqlite_traces(
        backup_root=tmp_path / "bak_mac",
        home=mac_home,
        platform_name="darwin",
        use_os_trash=False,
        allow_running_browsers=True,
    )
    assert saf_sq["total_deleted_rows"] == 1
    sc2 = sqlite3.connect(str(saf_hist))
    assert sc2.execute("SELECT url FROM history_items").fetchall() == [("https://apple.com/",)]
    sc2.close()

    # 3. WSL UTF-16LE BOM stripping & UTF-8 decoding
    utf16_bom = b"\xff\xfe" + "Ubuntu\r\nDebian\r\n".encode("utf-16-le")
    assert uninstaller._decode_wsl_list_output(utf16_bom) == ["Ubuntu", "Debian"]
    assert uninstaller._decode_wsl_list_output(b"Ubuntu-24.04\n") == ["Ubuntu-24.04"]

    # 4. Windows HKCU\Environment CLAUDE_CONFIG_DIR schema fix
    alt_claude = tmp_path / "alt_claude_cfg"
    alt_claude.mkdir()
    extracted = uninstaller._extract_claude_config_dirs_from_env_overrides(
        [{"source": "win_hkcu_environment", "variables": ["CLAUDE_CONFIG_DIR"], "claude_config_dir": str(alt_claude)}]
    )
    assert extracted == [alt_claude]

    # 5. Nested .mcp.json mcpServers.env & headers scrubbing
    ws = tmp_path / "ws"
    ws.mkdir()
    mcp_f = ws / ".mcp.json"
    mcp_f.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "my-srv": {
                        "command": "node",
                        "env": {"ANTHROPIC_API_KEY": "dummy_val", "NODE_ENV": "prod"},
                        "headers": {"Authorization": "Bearer dummy", "Accept": "application/json"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    ws_hits = uninstaller.scan_workspace_auth_files([ws])
    assert len(ws_hits) == 1
    tx = backup.BackupTransaction(tmp_path / "bak_ws", label="ws-test")
    removed_k = uninstaller.scrub_workspace_auth_file(mcp_f, tx, use_os_trash=False)
    assert "mcpServers.my-srv.env.ANTHROPIC_API_KEY" in removed_k
    assert "mcpServers.my-srv.headers.Authorization" in removed_k
    mcp_after = json.loads(mcp_f.read_text(encoding="utf-8"))
    assert mcp_after["mcpServers"]["my-srv"]["env"] == {"NODE_ENV": "prod"}
    assert mcp_after["mcpServers"]["my-srv"]["headers"] == {"Accept": "application/json"}

    # 6. Stable identity fingerprint (ignores numStartups) & projects quarantine on slot switch
    id_home = tmp_path / "id_home"
    (id_home / ".claude" / "projects" / "old-proj").mkdir(parents=True)
    (id_home / ".claude" / "projects" / "old-proj" / "s.jsonl").write_text("{}", encoding="utf-8")
    cj = id_home / ".claude.json"
    cj.write_text(json.dumps({"userID": "u-stable", "numStartups": 1}), encoding="utf-8")
    fp1 = identity._fingerprint_claude_json(cj)
    identity.save_identity_slot("slot-1", home=id_home, include_sessions=False)
    cj.write_text(json.dumps({"userID": "u-stable", "numStartups": 99}), encoding="utf-8")
    assert identity._fingerprint_claude_json(cj) == fp1
    identity.switch_identity_slot("slot-1", home=id_home, allow_running_claude=True)
    assert not (id_home / ".claude" / "projects").exists()


def test_v110_localized_winsock_and_firewall_script_invariants(tmp_path: Path) -> None:
    # 1. Localized Simplified Chinese Windows WSAEACCES blocked dial parsing
    exe = tmp_path / "Weixin.exe"
    exe.write_bytes(b"wx")
    pol = app_direct.AppDirectPolicy(
        trusted_binaries=[app_direct.TrustedBinary(name="Weixin.exe", full_path=str(exe), sha256=backup.sha256_file(exe))]
    )
    ok_ip = str(ipaddress.IPv4Address((93 << 24) | (184 << 16) | (216 << 8) | 77))
    zh_wsaeacces = "\u4ee5\u4e00\u79cd\u8bbf\u95ee\u6743\u9650\u4e0d\u5141\u8bb8\u7684\u65b9\u5f0f\u505a\u4e86\u4e00\u4e2a\u8bbf\u95ee\u5957\u63a5\u5b57\u7684\u5c1d\u8bd5\u3002"
    evt = {
        "type": "warning",
        "payload": f"[TCP] dial DIRECT (match ProcessPath/{exe}) 198.18.0.1:5000(Weixin.exe) --> api.example.com:443 error: dial tcp {ok_ip}:443: connectex: {zh_wsaeacces}",
    }
    parsed = app_direct_learner.parse_blocked_dial_log_event(evt, pol)
    assert len(parsed) == 1 and parsed[0].address == ok_ip
    # Timeouts MUST still be rejected!
    timeout_evt = {
        "type": "warning",
        "payload": f"[TCP] dial DIRECT (match ProcessPath/{exe}) 198.18.0.1:5000(Weixin.exe) --> api.example.com:443 error: dial tcp {ok_ip}:443: connectex: i/o timeout",
    }
    assert app_direct_learner.parse_blocked_dial_log_event(timeout_evt, pol) == []

    # 2. Firewall script structural invariants across Windows, macOS & Linux
    root = Path(__file__).resolve().parent.parent
    v4_ps = (root / "scripts" / "windows" / "ipv4-guard.ps1").read_text(encoding="utf-8")
    assert "'sync-interfaces'" in v4_ps
    assert "CES-ClaudeGuard-Block-" in v4_ps
    # Claude-scoped physical block rules must be scoped to $PhysAdapters ($phys)
    idx_cg = v4_ps.index("CES-ClaudeGuard-Block-LANDNS-")
    assert "-InterfaceAlias $PhysAdapters" in v4_ps[idx_cg : idx_cg + 450]

    v6_ps = (root / "scripts" / "windows" / "ipv6-guard.ps1").read_text(encoding="utf-8")
    assert "socks5h://" in v6_ps
    assert "-not (Test-Path -LiteralPath $backupPath)" in v6_ps

    daem_ps = (root / "scripts" / "windows" / "app-direct-daemon.ps1").read_text(encoding="utf-8")
    assert daem_ps.index("Stop-ScheduledTask -TaskName $TaskName") < daem_ps.index("Register-ScheduledTask")

    fa_ps = (root / "scripts" / "windows" / "fault-acceptance.ps1").read_text(encoding="utf-8")
    assert "Find-RunningProxyCoreProcess" in fa_ps
    assert "FlClashCore.exe" in fa_ps

    pf_sh = (root / "scripts" / "macos" / "pf-guard.sh").read_text(encoding="utf-8")
    assert "<key>StartInterval</key><integer>10</integer>" in pf_sh
    assert "/var/db/claude-env-shield" in pf_sh
    assert "Active public IPv6 SSH session" in pf_sh

    nft_sh = (root / "scripts" / "linux" / "nft-guard.sh").read_text(encoding="utf-8")
    assert "refresh-tun)" in nft_sh
    assert "Active public IPv6 SSH session" in nft_sh
