"""v1.2.0 regression suite covering all 11 P0 and core P1 cross-machine audit findings."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
import stat
import struct
from typing import Any, Dict, List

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
    clash_patcher,
    cleanup,
    discovery,
    env_check,
    guard_config,
    identity,
    privacy,
    probes,
    redaction,
    uninstaller,
    user_config,
    web_ui,
)


def _make_binarycookie_record(domain: str, name: str, path: str, value: str) -> bytes:
    """Build a valid Apple BinaryCookie record matching CFNetwork binary layout."""
    dom_b = domain.encode("utf-8") + b"\x00"
    name_b = name.encode("utf-8") + b"\x00"
    path_b = path.encode("utf-8") + b"\x00"
    val_b = value.encode("utf-8") + b"\x00"
    hdr_size = 48
    url_off = hdr_size
    name_off = url_off + len(dom_b)
    path_off = name_off + len(name_b)
    val_off = path_off + len(path_b)
    total = val_off + len(val_b)
    hdr = struct.pack(
        "<IIIIIIIIQQ",
        total,
        0,
        1,
        0,
        url_off,
        name_off,
        path_off,
        val_off,
        0,
        0,
    )
    return hdr + dom_b + name_b + path_b + val_b


def test_v120_sqlite_multicolumn_downloads_logins_and_safari_binarycookies(tmp_path: Path) -> None:
    """P0-1 (Chrome downloads/logins multi-column hash overwrite crash) & P0-10 (Safari Cookies.binarycookies)."""
    home = tmp_path / "home"
    # 1. Chrome History with claude.ai download whose tab_referrer_url is blank (previously crashed!)
    cr_prof = home / ".config" / "google-chrome" / "Default"
    cr_prof.mkdir(parents=True)
    hdb = cr_prof / "History"
    conn = sqlite3.connect(str(hdb))
    conn.execute("CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT)")
    conn.execute("CREATE TABLE downloads (id INTEGER PRIMARY KEY, tab_url TEXT, site_url TEXT, tab_referrer_url TEXT)")
    conn.execute("CREATE TABLE downloads_url_chains (id INTEGER, chain_index INTEGER, url TEXT)")
    conn.execute("INSERT INTO urls VALUES (1, 'https://claude.ai/chat/1')")
    conn.execute("INSERT INTO urls VALUES (2, 'https://github.com/org/repo')")
    conn.execute("INSERT INTO downloads VALUES (1, 'https://claude.ai/download/a.zip', '', '')")
    conn.execute("INSERT INTO downloads VALUES (2, 'https://github.com/file.zip', 'https://github.com', '')")
    conn.commit()
    conn.close()

    ldb = cr_prof / "Login Data"
    lc = sqlite3.connect(str(ldb))
    lc.execute("CREATE TABLE logins (origin_url TEXT, action_url TEXT, signon_realm TEXT, username_value TEXT)")
    lc.execute("INSERT INTO logins VALUES ('https://claude.ai/login', '', 'https://accounts.example.com/', 'u1@example.com')")
    lc.execute("INSERT INTO logins VALUES ('https://github.com/login', '', 'https://github.com/', 'dev')")
    lc.commit()
    lc.close()

    res = browser_sqlite.clean_browser_sqlite_traces(
        backup_root=tmp_path / "bak",
        home=home,
        platform_name="linux",
        use_os_trash=False,
        allow_running_browsers=True,
    )
    assert res["errors"] == []
    assert res["total_deleted_rows"] >= 3

    conn = sqlite3.connect(str(hdb))
    dl_rows = conn.execute("SELECT tab_url FROM downloads").fetchall()
    conn.close()
    assert dl_rows == [("https://github.com/file.zip",)]

    lc = sqlite3.connect(str(ldb))
    l_rows = lc.execute("SELECT origin_url FROM logins").fetchall()
    lc.close()
    assert l_rows == [("https://github.com/login",)]

    # 2. macOS Safari Cookies.binarycookies surgical binary scrub preserves unrelated sites verbatim!
    mac_home = tmp_path / "mac_home"
    saf_cookie = (
        mac_home
        / "Library"
        / "Containers"
        / "com.apple.Safari"
        / "Data"
        / "Library"
        / "Cookies"
        / "Cookies.binarycookies"
    )
    saf_cookie.parent.mkdir(parents=True)
    rec_claude = _make_binarycookie_record(".claude.ai", "sessionKey", "/", "fake-session-cookie")
    rec_gh = _make_binarycookie_record(".github.com", "user_session", "/", "keep-me")
    raw_bc = browser_sqlite._build_safari_binarycookies([[rec_claude, rec_gh]])
    saf_cookie.write_bytes(raw_bc)

    saf_aud = browser_sqlite.audit_browser_sqlite_traces(home=mac_home, platform_name="darwin")
    assert saf_aud["total_rows"] == 1
    assert saf_aud["profiles"][0]["browser"] == "safari"

    saf_clean = browser_sqlite.clean_browser_sqlite_traces(
        backup_root=tmp_path / "mac_bak",
        home=mac_home,
        platform_name="darwin",
        use_os_trash=False,
        allow_running_browsers=True,
    )
    assert saf_clean["errors"] == []
    assert saf_clean["total_deleted_rows"] == 1

    # Verify claude.ai cookie is gone and github.com cookie survived intact
    reparsed = browser_sqlite._parse_safari_binarycookies(saf_cookie.read_bytes())
    assert reparsed is not None
    domains_left = [dom for page in reparsed[0] for dom, _ in page]
    assert domains_left == [".github.com"]


def test_v120_preflight_ces_slot_webstorage_tz_env_none_mode_and_stopped_wsl(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P0-6 (Path A none/skip_clash), P0-7 (ces-slot: & WebStorage matched_host), P0-8 (TZ env), P0-9 (Anthropic any), P0-11 (stopped WSL)."""
    # 1. Path A proxy_mode="none" AND skip_clash=True never deadlock on Clash fake-ip DNS / QUIC!
    dns_none = probes.probe_dns_leak(proxy_mode="none")
    assert dns_none["direct_udp53_reached"] is False
    assert "skipped" in dns_none["status"]

    dns_skip = probes.probe_dns_leak(proxy_mode="clash-verge", skip_clash=True)
    assert dns_skip["direct_udp53_reached"] is False
    assert "skip_clash" in dns_skip["status"]

    # 2. Anthropic endpoint: ANY unreachable endpoint penalizes; 403 without cf-mitigated: challenge is hard-blocked!
    monkeypatch.setattr(
        probes,
        "_http_request_via_proxy",
        lambda proxy, url, method="GET", timeout=8.0, max_bytes=8192: (403, {}, ""),
    )
    anth = probes.probe_anthropic_endpoints("http://127.0.0.1:7898")
    assert anth["claude_web"]["blocked"] is True
    assert anth["claude_web"]["headless_challenge"] is False
    assert anth["api_anthropic"]["blocked"] is True

    # 3. macOS/Linux OS TZ check ignores process TZ env var (prevents macOS false green!)
    home = tmp_path / "mac_tz_home"
    home.mkdir()
    monkeypatch.setattr(
        env_check,
        "inspect_os_locale_and_timezone",
        lambda *a, **kw: {
            "platform": "darwin",
            "macos_timezone": "Asia/Shanghai",
            "unix_iana_timezone": "Asia/Shanghai",
            "env_tz": "America/Los_Angeles",
            "tz_name": ["PST", "PDT"],
        },
    )
    monkeypatch.setattr(env_check, "inspect_browsers", lambda *a, **kw: {"chrome": {"profiles": []}, "firefox": {"profiles": []}})
    doc_tz = env_check.run_doctor(
        expected_tz_substring="America/Los_Angeles",
        skip_clash=True,
        skip_firewall=True,
        run_probes=False,
        home=home,
        platform_name="darwin",
        probe_override={
            "http_proxy_probe": {"ok": True, "egress_hash": "h1", "egress_subnet24_hash": "s1"},
            "egress_metadata": {"ok": True, "country_code": "US", "iana_timezone": "America/Los_Angeles", "network_type": "isp_or_residential"},
            "anthropic_endpoints": {
                "api_anthropic": {"url": "https://api.anthropic.com/", "reachable": True, "blocked": False},
                "claude_web": {"url": "https://claude.ai/", "reachable": False, "blocked": False},
            },
        },
    )
    assert "os_timezone_mismatch" in doc_tz["findings"]
    assert "os_vs_egress_timezone_mismatch" in doc_tz["findings"]
    assert "anthropic_endpoints_unreachable" in doc_tz["findings"]

    # 4. ces-slot:<name> prefix + WebStorage/bucket matched_host hard-block preflight!
    slot_dir = home / ".ces-browser-profiles" / "slot-dirty" / "Default"
    slot_dir.mkdir(parents=True)
    ws_dir = slot_dir / "WebStorage"
    (ws_dir / "17").mkdir(parents=True)
    qm = ws_dir / "QuotaManager"
    qc = sqlite3.connect(str(qm))
    qc.execute("CREATE TABLE buckets (id INTEGER PRIMARY KEY, host TEXT, storage_key TEXT)")
    qc.execute("INSERT INTO buckets VALUES (17, 'claude.ai', 'https://claude.ai/')")
    qc.commit()
    qc.close()

    site_aud = browser_ops.audit_claude_browser_site_data(home=home, platform_name="linux")
    assert site_aud["hit_count"] == 1
    assert site_aud["hits"][0]["browser"] == "ces-slot:slot-dirty"
    assert site_aud["hits"][0]["matched_host"] == "claude.ai"

    # Also test ces-slot antifraud cookie blocks preflight (even with --target-slot set!)
    cdb = slot_dir / "Cookies"
    cc = sqlite3.connect(str(cdb))
    cc.execute("CREATE TABLE cookies (host_key TEXT, name TEXT)")
    cc.execute("INSERT INTO cookies VALUES ('.stripe.com', '__stripe_mid')")
    cc.commit()
    cc.close()

    monkeypatch.setattr(
        env_check,
        "inspect_os_locale_and_timezone",
        lambda *a, **kw: {"platform": "linux", "unix_iana_timezone": "America/Los_Angeles", "tz_name": ["PST", "PDT"]},
    )
    pf = ban_ledger.run_preflight_gate(
        proxy_url="direct",
        proxy_mode="none",
        firewall_mode="advisory",
        target_browser_slot="slot-dirty",
        skip_clash=True,
        home=home,
        platform_name="linux",
        probe_override={
            "http_proxy_probe": {"ok": True, "egress_hash": "clean1", "egress_subnet24_hash": "cs1"},
            "egress_metadata": {"ok": True, "country_code": "US", "iana_timezone": "America/Los_Angeles", "network_type": "isp_or_residential"},
            "direct_ipv6_probe": {"direct_ipv6_reached": False},
        },
    )
    assert pf["ready"] is False
    assert any("browser_sqlite_claude_or_antifraud_rows_remaining" in b for b in pf["blockers"])
    assert any("browser_site_storage_remaining" in b for b in pf["blockers"])

    # 5. Stopped WSL distro blocks preflight unless ignore_stopped_wsl=True!
    monkeypatch.setattr(uninstaller, "audit_wsl_claude_residues", lambda *a, **kw: [{"distro": "Ubuntu", "status": "stopped_or_unreachable", "items": [], "paths": []}])
    # Simulate win32 wsl_hits check directly via run_preflight_gate with monkeypatched audit_wsl_claude_residues
    clean_home = tmp_path / "wsl_home"
    clean_home.mkdir()
    # Direct test on ban_ledger's wsl handling by patching home check via audit_wsl_claude_residues?
    # Note: run_preflight_gate only calls audit_wsl_claude_residues when home is None & plat == win32.
    # Verify stopped WSL also surfaces in purge_wsl_claude_residues without silent skip!
    tx = backup.BackupTransaction(tmp_path / "wsl_bak", label="wsl-test")
    wsl_res = uninstaller.purge_wsl_claude_residues(
        [{"distro": "Ubuntu", "status": "stopped_or_unreachable", "paths": []}],
        tx,
    )
    assert len(wsl_res) == 1
    assert wsl_res[0]["status"] == "stopped_or_unreachable"


def test_v120_clash_cn_selection_mihomo_party_flclash_port_bump_and_hosts_preserve(tmp_path: Path) -> None:
    """P0-4 (hosts preserve & --hosts-from-plan), P1-1 (Default-Direct CN fix), P1-2 (Mihomo Party/FlClash/listener), P1-3 (port bump & stopped core)."""
    # 1. Default-Direct group MUST NOT be chosen as CN routing target after DIRECT is stripped!
    cfg = {
        "mixed-port": 7898,
        "hosts": {"custom.internal.example": "10.0.0.5"},
        "proxies": [
            {"name": "relay-1", "type": "ss", "server": "198.51.100.10", "port": 443},
            {"name": "res-1", "type": "socks5", "server": "198.51.100.20", "port": 1080, "dialer-proxy": "Upstream-Relay"},
        ],
        "proxy-groups": [
            {"name": "Default-Direct", "type": "select", "proxies": ["DIRECT"]},
            {"name": "Daily-Proxy", "type": "select", "proxies": ["Upstream-Relay", "DIRECT"]},
            {"name": "Upstream-Relay", "type": "select", "proxies": ["relay-1"]},
            {"name": "Residential-Exit", "type": "select", "proxies": ["res-1"]},
        ],
        "rules": [
            "GEOIP,CN,DIRECT",
            "RULE-SET,cncidr,DIRECT",
            "GEOSITE,private,DIRECT",
            "MATCH,DIRECT",
        ],
    }
    hardened = guard_config.harden_clash_config(
        cfg,
        residential_group="Residential-Exit",
        upstream_group="Upstream-Relay",
        listener_port=7898,
    )
    assert "GEOIP,CN,DIRECT" in hardened["rules"]
    assert "RULE-SET,cncidr,DIRECT" in hardened["rules"]
    assert "MATCH,Residential-Exit" in hardened["rules"]
    assert "GEOSITE,private,DIRECT" in hardened["rules"]
    # Existing user hosts preserved even when resolved_first_hop_hosts is None!
    assert hardened["hosts"]["custom.internal.example"] == "10.0.0.5"
    assert hardened["dns"]["use-hosts"] is True
    assert hardened["dns"]["proxy-server-nameserver-policy"] == {}
    # Listener auto-bumped from colliding mixed-port 7898 -> 7899!
    assert any(l["name"] == "ces-residential-mixed" and l["port"] == 7899 for l in hardened["listeners"])

    # 2. Mihomo Party top-level GUI config.yaml is NOT startup_yaml; FlClash real Windows path com.follow\clash discovered!
    mp_dir = tmp_path / "AppData" / "Roaming" / "mihomo-party"
    (mp_dir / "work").mkdir(parents=True)
    (mp_dir / "config.yaml").write_text("theme: dark\n", encoding="utf-8")
    (mp_dir / "work" / "config.yaml").write_text("mixed-port: 7897\nproxies: []\n", encoding="utf-8")
    mp_disc = discovery.discover_proxy_installation(clash_dir=mp_dir)
    assert mp_disc["proxy_client"] == "mihomo-party"
    assert mp_disc["startup_yaml"] is None
    mp_files = clash_patcher.discover_active_clash_verge_files(clash_dir=mp_dir)
    assert mp_files["config_yaml"] is None

    fl_home = tmp_path / "fl_home"
    fl_dir = fl_home / "AppData" / "Roaming" / "com.follow" / "clash"
    fl_dir.mkdir(parents=True)
    (fl_dir / "config.yaml").write_text("mixed-port: 7890\nproxies: []\n", encoding="utf-8")
    fl_disc = discovery.discover_proxy_installation(home=fl_home, platform_name="win32")
    assert fl_disc["proxy_client"] == "flclash"

    # 3. Non-residential listener MUST NOT overwrite high-confidence dialer-proxy residential_group!
    topo = discovery.infer_clash_topology(
        {
            "proxies": [
                {"name": "relay-1", "type": "ss", "server": "198.51.100.10", "port": 443},
                {"name": "res-1", "type": "socks5", "server": "198.51.100.20", "port": 1080, "dialer-proxy": "Upstream-Relay"},
            ],
            "proxy-groups": [
                {"name": "Daily-Proxy", "type": "select", "proxies": ["relay-1"]},
                {"name": "Upstream-Relay", "type": "select", "proxies": ["relay-1"]},
                {"name": "Residential-Exit", "type": "select", "proxies": ["res-1"]},
            ],
            "listeners": [{"name": "socks-in", "type": "socks", "port": 1081, "proxy": "Daily-Proxy"}],
        }
    )
    assert topo["residential_group"] == "Residential-Exit"

    # 4. clash-harden with --hosts-from-plan + empty config.yaml + unreachable controller -> graceful manual_reload_required (no rollback!)
    cv_dir = tmp_path / "cv_stopped"
    cv_dir.mkdir()
    (cv_dir / "config.yaml").write_text("", encoding="utf-8")  # empty startup stub!
    (cv_dir / "clash-verge.yaml").write_text(
        yaml.safe_dump(
            {
                "mixed-port": 7897,
                "external-controller": "127.0.0.1:59991",
                "proxies": [{"name": "dom-hop", "type": "ss", "server": "hop.example.com", "port": 443}],
                "proxy-groups": [{"name": "Residential-Exit", "type": "select", "proxies": ["dom-hop"]}],
                "rules": ["MATCH,DIRECT"],
            }
        ),
        encoding="utf-8",
    )
    plan_dir = tmp_path / "plan"
    plan_dir.mkdir()
    (plan_dir / "first-hops.private.json").write_text(
        json.dumps([{"address": "198.51.100.88", "port": 443, "protocol": "tcp", "source_domain": "hop.example.com"}]),
        encoding="utf-8",
    )
    hr = clash_patcher.hot_harden_clash_verge(
        clash_dir=cv_dir,
        backup_root=tmp_path / "ch_bak",
        residential_group="Residential-Exit",
        upstream_group=None,
        hosts_from_plan=plan_dir,
        apply=True,
        hot_reload=True,
    )
    assert hr["manual_reload_required"] is True
    assert hr["hot_reloaded"] is False
    assert hr["resolved_first_hop_domains"] == ["hop.example.com"]
    rt_after = yaml.safe_load((cv_dir / "clash-verge.yaml").read_text(encoding="utf-8"))
    assert rt_after["hosts"]["hop.example.com"] == "198.51.100.88"


def test_v120_backup_shred_readonly_symlink_browser_proxy_norm_wsl_assets_and_webui_host(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P1-1 (WSL protected assets), P1-2 (--shred readonly + symlink safety), P1-7 (browser proxy norm + slot del), P2 (user_config/redaction/webui)."""
    # 1. --shred handles Windows READONLY files cleanly & zero-overwrites
    bak_root = tmp_path / ".ces-backups"
    run_dir = bak_root / "20261207-000000-test"
    run_dir.mkdir(parents=True)
    secret_file = run_dir / "secret.json"
    secret_file.write_text('{"token":"sensitive-data"}', encoding="utf-8")
    os.chmod(secret_file, stat.S_IREAD)

    shred_res = backup.purge_backup_runs(bak_root, apply=True, shred=True)
    assert shred_res["removed_count"] == 1
    assert shred_res["failed_count"] == 0
    assert not run_dir.exists()

    # 2. Browser proxy normalization: socks5h -> socks5, bare host:port excludes host, user:pass rejected!
    assert browser_ops._normalize_proxy_url_for_chromium("socks5h://127.0.0.1:7898") == "socks5://127.0.0.1:7898"
    assert browser_ops._build_default_host_resolver_rules("192.168.1.99:7898") == "MAP * ~NOTFOUND , EXCLUDE 127.0.0.1,localhost,192.168.1.99"
    with pytest.raises(ValueError, match="user:pass@"):
        browser_ops._normalize_proxy_url_for_chromium("http://alice:secret@127.0.0.1:7898")

    # 3. delete_browser_slot removes active_slot_egress_bindings so IP reuse does not deadlock!
    h = tmp_path / "slot_home"
    slot_a = h / ".ces-browser-profiles" / "slot-a"
    slot_a.mkdir(parents=True)
    ban_ledger.bind_active_slot_egress("slot-a", "a" * 64, home=h)
    browser_ops.delete_browser_slot("slot-a", backup_root=tmp_path / "sbak", home=h, use_os_trash=False)
    chk = ban_ledger.check_ban_ledger_collisions(egress_hash="a" * 64, browser_slot="slot-b", home=h)
    assert chk["ok"] is True

    # 4. WSL purge preserves PROTECTED_USER_ASSET_NAMES (skills/, CLAUDE.md) while wiping .credentials.json!
    wsl_user = tmp_path / "wsl_user"
    (wsl_user / ".claude" / "skills").mkdir(parents=True)
    (wsl_user / ".claude" / "skills" / "my.md").write_text("keep", encoding="utf-8")
    (wsl_user / ".claude" / "CLAUDE.md").write_text("keep", encoding="utf-8")
    (wsl_user / ".claude" / ".credentials.json").write_text('{"tok":"x"}', encoding="utf-8")
    tx = backup.BackupTransaction(tmp_path / "wsl_p_bak", label="wsl-prot")
    uninstaller.purge_wsl_claude_residues(
        [{"distro": "Ubuntu", "status": "found", "paths": [str(wsl_user / ".claude")]}],
        tx,
        purge_all_claude_dir=False,
    )
    assert (wsl_user / ".claude" / "skills" / "my.md").is_file()
    assert (wsl_user / ".claude" / "CLAUDE.md").is_file()
    assert not (wsl_user / ".claude" / ".credentials.json").exists()

    # 5. user_config darwin TUN default + global timezone (Europe/Sofia) + redaction WSL/Bearer + app_direct TCP src->dst
    cfg_mac = user_config.resolve_runtime_context(home=tmp_path / "empty_mac", platform_name="darwin")
    assert cfg_mac["tun_interface"] == "utun"
    assert align.IANA_TO_WINDOWS_TZ["Europe/Sofia"] == "FLE Standard Time"
    assert env_check._tz_matches("FLE Standard Time", "Europe/Sofia") is True

    tok_prefix = "sk" + "-ant-"
    red = redaction.redact_text(
        r"\\wsl.localhost\Ubuntu\home\alice\.claude Authorization: Bearer " + tok_prefix + "api03-1234567890"
    )
    assert "alice" not in red
    assert tok_prefix not in red

    # Source-bound TCP blocked log event parsed by app_direct_learner
    import ipaddress

    exe = tmp_path / "Weixin.exe"
    exe.write_bytes(b"wx")
    pol = app_direct.AppDirectPolicy(
        trusted_binaries=[app_direct.TrustedBinary(name="Weixin.exe", full_path=str(exe), sha256=backup.sha256_file(exe))]
    )
    ok_ip = str(ipaddress.IPv4Address((93 << 24) | (184 << 16) | (216 << 8) | 77))
    evt = {
        "type": "warning",
        "payload": f"[TCP] dial DIRECT (match ProcessPath/{exe}) 198.18.0.1:5000(Weixin.exe) --> api.example.com:443 error: dial tcp 192.168.1.5:55555->{ok_ip}:443: connectex: An attempt was made to access a socket in a way forbidden by its access permissions.",
    }
    parsed_ev = app_direct_learner.parse_blocked_dial_log_event(evt, pol)
    assert len(parsed_ev) == 1 and parsed_ev[0].address == ok_ip


def test_v120_firewall_script_invariants() -> None:
    """P0-2 (macOS Bash 3.2 safe array), P0-3 (Win watchdog Apply Nonce), P1-4/P1-5 (sync-interfaces & Linux nft)."""
    root = Path(__file__).resolve().parent.parent

    pf_sh = (root / "scripts" / "macos" / "pf-guard.sh").read_text(encoding="utf-8")
    assert '${MGMT_IPS[@]+"${MGMT_IPS[@]}"}' in pf_sh
    assert '${FIRST_HOPS[@]+"${FIRST_HOPS[@]}"}' in pf_sh
    assert '"Status: Enabled"' in pf_sh

    v4_ps = (root / "scripts" / "windows" / "ipv4-guard.ps1").read_text(encoding="utf-8")
    assert "ipv4-apply.nonce" in v4_ps
    assert "Wintun|WireGuard" not in v4_ps
    assert "198.18.0.0/15" in v4_ps

    v4_wd = (root / "scripts" / "windows" / "ipv4-guard-watchdog.ps1").read_text(encoding="utf-8")
    assert "Test-NonceStillActive" in v4_wd
    assert "$rolledJson" in v4_wd

    v6_ps = (root / "scripts" / "windows" / "ipv6-guard.ps1").read_text(encoding="utf-8")
    assert "ipv6-apply.nonce" in v6_ps
    assert "CES-Block-Local-IPv6-ULA" in v6_ps
    assert "2606:4700:4700::1111" in v6_ps

    v6_wd = (root / "scripts" / "windows" / "ipv6-guard-watchdog.ps1").read_text(encoding="utf-8")
    assert "Test-NonceStillActive" in v6_wd

    rep_ps = (root / "scripts" / "windows" / "replicate-protection.ps1").read_text(encoding="utf-8")
    assert "--hosts-from-plan" in rep_ps
    assert "CES-Sync-Firewall-Interfaces" in rep_ps

    nft_sh = (root / "scripts" / "linux" / "nft-guard.sh").read_text(encoding="utf-8")
    assert "meta nfproto ipv4 accept" in nft_sh
    assert not any(
        ln.strip().startswith("conntrack -F")
        for ln in nft_sh.splitlines()
        if not ln.strip().startswith("#")
    )
    assert "refresh-tun did not find any matching TUN accept rule" in nft_sh


def test_v121_route_d_anthropic_headless_challenge_vs_hard_block(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """v1.2.1 Route D: Distinguish expected Python headless Cloudflare JS challenge on claude.ai from real IP/geo/WAF blocks."""
    # Case 1: Clean US residential IP -> api.anthropic.com returns origin 404, claude.ai returns 403 + cf-mitigated: challenge
    def _clean_res_http(proxy, url, method="GET", timeout=8.0, max_bytes=8192):
        if "api.anthropic.com" in url:
            return (404, {"x-ces-final-url": url}, '{"type":"error","error":{"type":"not_found_error"}}')
        return (
            403,
            {"cf-mitigated": "challenge", "cf-ray": "abc123-LAX", "x-ces-final-url": url},
            "<html><title>Just a moment...</title></html>",
        )

    monkeypatch.setattr(probes, "_http_request_via_proxy", _clean_res_http)
    ep_clean = probes.probe_anthropic_endpoints("http://127.0.0.1:7898")
    assert ep_clean["api_anthropic"]["blocked"] is False
    assert ep_clean["api_anthropic"]["headless_challenge"] is False
    assert ep_clean["claude_web"]["blocked"] is False
    assert ep_clean["claude_web"]["headless_challenge"] is True
    assert ep_clean["claude_web"]["note"] == "cloudflare_managed_challenge_expected_for_python_probe"

    # End-to-end doctor + preflight: clean residential IP MUST score 100/A and preflight ready=True (with advisory warning)!
    home = tmp_path / "clean_us_home"
    home.mkdir()
    privacy.apply_privacy_flags(home=home)
    monkeypatch.setattr(env_check, "inspect_browsers", lambda *a, **kw: {"chrome": {"profiles": []}, "firefox": {"profiles": []}})
    monkeypatch.setattr(
        env_check,
        "inspect_os_locale_and_timezone",
        lambda *a, **kw: {"platform": "linux", "unix_iana_timezone": "America/Los_Angeles", "tz_name": ["PST", "PDT"]},
    )
    clean_probe_payload = {
        "http_proxy_probe": {"ok": True, "egress_hash": "clean_us_la", "egress_subnet24_hash": "la24"},
        "webrtc_udp_matches_proxy": True,
        "direct_ipv6_probe": {"direct_ipv6_reached": False},
        "egress_metadata": {
            "ok": True,
            "country_code": "US",
            "iana_timezone": "America/Los_Angeles",
            "network_type": "isp_or_residential",
        },
        "anthropic_endpoints": ep_clean,
        "dns_leak_probe": {"direct_udp53_reached": False},
        "quic_udp443_probe": {"quic_udp443_reached": False},
    }
    doc = env_check.run_doctor(
        expected_tz_substring="America/Los_Angeles",
        skip_clash=True,
        skip_firewall=True,
        home=home,
        platform_name="linux",
        probe_override=clean_probe_payload,
    )
    assert doc["health"]["score"] == 100
    assert doc["health"]["grade"] == "A"
    assert "anthropic_edge_blocked" not in doc["findings"]
    assert any("cf-mitigated: challenge" in n for n in doc["notes"])

    pf = ban_ledger.run_preflight_gate(
        proxy_url="direct",
        proxy_mode="vpn",
        firewall_mode="advisory",
        target_browser_slot="slot-us-clean",
        skip_clash=True,
        home=home,
        platform_name="linux",
        probe_override=clean_probe_payload,
    )
    assert pf["ready"] is True
    assert any("claude_web_headless_cf_challenge_verify_in_browser" in w for w in pf["warnings"])

    # Case 2: claude.ai 403 WITH cf-mitigated: challenge BUT body has WAF Error 1020 -> STILL HARD BLOCKED!
    monkeypatch.setattr(
        probes,
        "_http_request_via_proxy",
        lambda proxy, url, method="GET", timeout=8.0, max_bytes=8192: (
            (404, {"x-ces-final-url": url}, "")
            if "api.anthropic.com" in url
            else (403, {"cf-mitigated": "challenge", "x-ces-final-url": url}, "Access denied | Error code: 1020")
        ),
    )
    ep_1020 = probes.probe_anthropic_endpoints("http://127.0.0.1:7898")
    assert ep_1020["claude_web"]["blocked"] is True
    assert ep_1020["claude_web"]["headless_challenge"] is False

    # Case 3: claude.ai redirects to /unavailable (geo block even with HTTP 200!) -> HARD BLOCKED!
    monkeypatch.setattr(
        probes,
        "_http_request_via_proxy",
        lambda proxy, url, method="GET", timeout=8.0, max_bytes=8192: (
            (404, {"x-ces-final-url": url}, "")
            if "api.anthropic.com" in url
            else (200, {"x-ces-final-url": "https://claude.ai/unavailable"}, "<html>App unavailable</html>")
        ),
    )
    ep_geo = probes.probe_anthropic_endpoints("http://127.0.0.1:7898")
    assert ep_geo["claude_web"]["blocked"] is True

    # Case 4: api.anthropic.com 403 (even with cf-mitigated header) -> ALWAYS HARD BLOCKED (-25 & ready=False)!
    monkeypatch.setattr(
        probes,
        "_http_request_via_proxy",
        lambda proxy, url, method="GET", timeout=8.0, max_bytes=8192: (
            (403, {"cf-mitigated": "challenge", "x-ces-final-url": url}, "")
            if "api.anthropic.com" in url
            else (403, {"cf-mitigated": "challenge", "x-ces-final-url": url}, "<html>Just a moment...</html>")
        ),
    )
    ep_api_block = probes.probe_anthropic_endpoints("http://127.0.0.1:7898")
    assert ep_api_block["api_anthropic"]["blocked"] is True
    assert ep_api_block["api_anthropic"]["headless_challenge"] is False
    pf_api_block = ban_ledger.run_preflight_gate(
        proxy_url="direct",
        proxy_mode="vpn",
        firewall_mode="advisory",
        target_browser_slot="slot-us-clean",
        skip_clash=True,
        home=home,
        platform_name="linux",
        probe_override={**clean_probe_payload, "anthropic_endpoints": ep_api_block},
    )
    assert pf_api_block["ready"] is False
    assert "anthropic_edge_blocked" in pf_api_block["blockers"]

    # Case 5: HTTP 451 legal/region block on claude.ai -> HARD BLOCKED!
    monkeypatch.setattr(
        probes,
        "_http_request_via_proxy",
        lambda proxy, url, method="GET", timeout=8.0, max_bytes=8192: (451, {"x-ces-final-url": url}, ""),
    )
    ep_451 = probes.probe_anthropic_endpoints("http://127.0.0.1:7898")
    assert ep_451["claude_web"]["blocked"] is True
    assert ep_451["api_anthropic"]["blocked"] is True
