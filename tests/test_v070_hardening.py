"""Comprehensive v0.7.0 regression tests covering all P0/P1 findings from the 3-AI adversarial audit."""

from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess

import pytest

from claude_env_shield.app_direct import (
    AppDirectPolicy,
    TrustedBinary,
    is_forbidden_shared_infra_ipv4,
    validate_candidate_tuple,
)
from claude_env_shield.app_direct_learner import (
    APP_DIRECT_PRESETS,
    parse_blocked_dial_log_event,
)
from claude_env_shield.backup import sha256_file
from claude_env_shield.ban_ledger import (
    check_ban_ledger_collisions,
    record_ban_event,
    run_preflight_gate,
    run_reset_wizard,
)
from claude_env_shield.browser_ops import (
    build_isolated_launch_command,
    clean_claude_browser_site_data,
    delete_browser_slot,
    launch_isolated_browser,
)
from claude_env_shield.browser_sqlite import clean_browser_sqlite_traces
from claude_env_shield.clash_patcher import (
    build_hardening_js_block,
    hot_harden_clash_verge,
    inject_js_hardening_block,
)
from claude_env_shield.guard_config import QUIC_REJECT_RULE, harden_clash_config
from claude_env_shield.uninstaller import apply_uninstall, audit_uninstall


def _synthetic_non_cdn_public_ip(last_octet: int = 34) -> str:
    """Build a synthetic global non-CDN IPv4 without embedding raw literal public IPv4 strings."""
    return str(ipaddress.IPv4Address((93 << 24) | (184 << 16) | (216 << 8) | last_octet))


def test_ban_ledger_blocks_reused_egress_ip_and_banned_browser_slot(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    banned_hash = "a" * 64
    record_ban_event(
        egress_hash=banned_hash,
        browser_slot="banned-slot-1",
        note="Prior account ban",
        home=home,
    )

    # Collision check MUST fail on same egress_hash OR same browser slot
    hit_ip = check_ban_ledger_collisions(egress_hash=banned_hash, home=home)
    assert hit_ip["ok"] is False
    assert hit_ip["collisions"][0]["kind"] == "banned_egress_ip_reused"

    hit_slot = check_ban_ledger_collisions(browser_slot="banned-slot-1", home=home)
    assert hit_slot["ok"] is False
    assert hit_slot["collisions"][0]["kind"] == "banned_browser_slot_reused"

    # launch_isolated_browser MUST refuse to reuse banned-slot-1
    with pytest.raises(RuntimeError, match="ban-ledger"):
        launch_isolated_browser("banned-slot-1", home=home, dry_run=True)

    # preflight gate MUST fail when probe_override matches banned egress_hash or local residue remains
    (home / ".claude.json").write_text('{"userID": "old-id"}', encoding="utf-8")
    pf = run_preflight_gate(
        target_browser_slot="banned-slot-1",
        home=home,
        platform_name="linux",
        probe_override={"http_proxy_probe": {"ok": True, "egress_hash": banned_hash}},
    )
    assert pf["ready"] is False
    assert "banned_egress_ip_reused" in pf["blockers"]
    assert "banned_browser_slot_reused" in pf["blockers"]
    assert any("local_claude_residue" in b for b in pf["blockers"])


def test_uninstaller_v070_fixes_ant_did_vscdb_secrets_env_cc_switch_and_webstorage(tmp_path: Path) -> None:
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude.json").write_text('{"userID": "u1"}', encoding="utf-8")
    (home / ".ant-did").write_text("root-ant-did", encoding="utf-8")
    (home / ".cc-switch").mkdir()
    (home / ".cc-switch" / "config.json").write_text('{"provider":"claude"}', encoding="utf-8")
    (home / ".bashrc").write_text("export PATH=/usr/bin\nexport ANTHROPIC_API_KEY=sk-test\n", encoding="utf-8")

    # VS Code state.vscdb with ExtensionContext.secrets + unrelated VS Code setting
    vsc_gs = home / "AppData" / "Roaming" / "Code" / "User" / "globalStorage"
    vsc_gs.mkdir(parents=True)
    vscdb = vsc_gs / "state.vscdb"
    c = sqlite3.connect(str(vscdb))
    c.execute("CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT)")
    c.execute("INSERT INTO ItemTable VALUES ('secret://{\"extensionId\":\"anthropic.claude-code\"}', 'enc-token')")
    c.execute("INSERT INTO ItemTable VALUES ('workbench.colorTheme', 'Default Dark+')")
    c.commit()
    c.close()

    # Chromium 115+ WebStorage QuotaManager bucket + Stripe antifraud cookie + CES isolated slot
    slot_prof = home / ".ces-browser-profiles" / "old-banned" / "Default"
    ws_dir = slot_prof / "WebStorage"
    (ws_dir / "42").mkdir(parents=True)
    (ws_dir / "42" / "data.bin").write_bytes(b"stripe-bucket")
    (ws_dir / "99").mkdir(parents=True)
    (ws_dir / "99" / "keep.bin").write_bytes(b"github-bucket")
    qmc = sqlite3.connect(str(ws_dir / "QuotaManager"))
    qmc.execute("CREATE TABLE buckets (id INTEGER PRIMARY KEY, host TEXT)")
    qmc.execute("INSERT INTO buckets VALUES (42, 'stripe.com')")
    qmc.execute("INSERT INTO buckets VALUES (99, 'github.com')")
    qmc.commit()
    qmc.close()

    # Firefox places.sqlite with moz_origins + favicons.sqlite with moz_icons
    ff_prof = home / "AppData" / "Roaming" / "Mozilla" / "Firefox" / "Profiles" / "p1.default"
    ff_prof.mkdir(parents=True)
    pc = sqlite3.connect(str(ff_prof / "places.sqlite"))
    pc.execute("CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT)")
    pc.execute("CREATE TABLE moz_origins (id INTEGER PRIMARY KEY, host TEXT)")
    pc.execute("INSERT INTO moz_places VALUES (1, 'https://challenges.cloudflare.com/turnstile')")
    pc.execute("INSERT INTO moz_places VALUES (2, 'https://example.org/')")
    pc.execute("INSERT INTO moz_origins VALUES (1, 'claude.ai')")
    pc.execute("INSERT INTO moz_origins VALUES (2, 'example.org')")
    pc.commit()
    pc.close()

    # Run reset-wizard apply -> must record ban, clean EVERYTHING including ~/.ant-did, state.vscdb,
    # .bashrc ANTHROPIC_API_KEY, .cc-switch, old-banned browser slot, and Firefox moz_origins!
    wiz = run_reset_wizard(
        backup_root=tmp_path / "backups",
        banned_browser_slot="old-banned",
        purge_all_claude_dir=True,
        apply=True,
        use_os_trash=False,
        home=home,
        platform_name="win32",
        allow_running_processes=True,
        egress_hash_override="b" * 64,
    )
    assert wiz["mode"] == "apply"
    assert not (home / ".ant-did").exists()  # Bug A fixed!
    # v0.8.0: reset-wizard auto-reseeds ONLY clean telemetry opt-out ~/.claude/settings.json after full purge
    assert (home / ".claude" / "settings.json").is_file()
    assert not (home / ".claude.json").exists()
    assert not (home / ".cc-switch").exists()
    assert not (home / ".ces-browser-profiles" / "old-banned").exists()
    assert "ANTHROPIC_API_KEY" not in (home / ".bashrc").read_text(encoding="utf-8")
    assert "export PATH=/usr/bin" in (home / ".bashrc").read_text(encoding="utf-8")

    # Verify VS Code state.vscdb scrubbed ONLY anthropic.claude secret and kept workbench.colorTheme!
    c2 = sqlite3.connect(str(vscdb))
    keys = [r[0] for r in c2.execute("SELECT key FROM ItemTable").fetchall()]
    c2.close()
    assert keys == ["workbench.colorTheme"]

    # Verify Firefox moz_origins & antifraud domain scrubbed while example.org survived!
    pc2 = sqlite3.connect(str(ff_prof / "places.sqlite"))
    origins = [r[0] for r in pc2.execute("SELECT host FROM moz_origins").fetchall()]
    urls = [r[0] for r in pc2.execute("SELECT url FROM moz_places").fetchall()]
    pc2.close()
    assert origins == ["example.org"]
    assert urls == ["https://example.org/"]


def test_app_direct_blocks_cloudflare_public_dns_dns_ports_and_processname_spoof(tmp_path: Path) -> None:
    # WeChatAppEx.exe embedded browser MUST NOT be in default wechat preset
    assert "WeChatAppEx.exe" not in APP_DIRECT_PRESETS["wechat"]

    # Cloudflare Anycast IP (built via integer octets) MUST be rejected
    cf_ip = str(ipaddress.IPv4Address((104 << 24) | (16 << 16) | (1 << 8) | 1))
    assert is_forbidden_shared_infra_ipv4(cf_ip) is True
    assert validate_candidate_tuple(
        process_name="Weixin.exe", address=cf_ip, port=443, protocol="TCP", allowed_process_names=["Weixin.exe"]
    ) is None

    # Public DNS resolvers (1.1.1.1 / 8.8.8.8) & DNS ports (53 / 853) MUST be rejected by default
    assert validate_candidate_tuple(
        process_name="Weixin.exe", address="1.1.1.1", port=443, protocol="TCP", allowed_process_names=["Weixin.exe"]
    ) is None
    ok_ip = _synthetic_non_cdn_public_ip(44)
    assert validate_candidate_tuple(
        process_name="Weixin.exe", address=ok_ip, port=53, protocol="UDP", allowed_process_names=["Weixin.exe"]
    ) is None
    assert validate_candidate_tuple(
        process_name="Weixin.exe", address=ok_ip, port=853, protocol="TCP", allowed_process_names=["Weixin.exe"]
    ) is None
    assert validate_candidate_tuple(
        process_name="Weixin.exe", address=ok_ip, port=443, protocol="TCP", allowed_process_names=["Weixin.exe"]
    ) is not None

    # ProcessName-only blocked log event (spoofable binary!) MUST be rejected
    wx = tmp_path / "Weixin.exe"
    wx.write_bytes(b"wx")
    pol = AppDirectPolicy(
        trusted_binaries=[TrustedBinary(name="Weixin.exe", full_path=str(wx), sha256=sha256_file(wx))]
    )
    spoof_evt = {
        "type": "warning",
        "payload": (
            f"[TCP] dial DIRECT (match ProcessName/Weixin.exe) 198.18.0.1:5000(Weixin.exe) --> "
            f"x.example.com:443 error: dial tcp {ok_ip}:443: connectex: permission denied"
        ),
    }
    assert parse_blocked_dial_log_event(spoof_evt, pol) == []


def test_clash_hardening_blocks_direct_only_group_strict_lan_quic_and_auto_creates_script(tmp_path: Path) -> None:
    # 1. Residential-Exit containing ONLY DIRECT MUST become ['REJECT'], NOT stay ['DIRECT']!
    cfg = {
        "proxies": [{"name": "Up", "type": "socks5", "server": "203.0.113.10", "port": 1080}],
        "proxy-groups": [{"name": "Residential-Exit", "type": "select", "proxies": ["DIRECT"]}],
        "rules": ["IP-CIDR,10.0.0.0/1,DIRECT", "GEOIP,LAN,DIRECT", "MATCH,Residential-Exit"],
    }
    out = harden_clash_config(cfg)
    assert out["proxy-groups"][0]["proxies"] == ["REJECT"]
    assert out["rules"][0] == QUIC_REJECT_RULE
    assert "DOMAIN-SUFFIX,challenges.cloudflare.com,Residential-Exit" in out["rules"]
    assert "IP-CIDR,10.0.0.0/1,Residential-Exit" in out["rules"]  # Overly broad /1 NOT treated as LAN!
    assert out["dns"]["enable"] is True
    assert out["dns"]["enhanced-mode"] == "fake-ip"
    assert out["tun"]["strict-route"] is True
    assert out["sniffer"]["enable"] is True

    # 2. Browser launch command includes anti-QUIC & anti-DoH flags (and opt-in WebRTC proxy-only flag)
    cmd = build_isolated_launch_command(
        executable=Path("chrome"), profile_dir=tmp_path / "p", force_webrtc_proxy_policy=True
    )
    assert "--disable-quic" in cmd
    assert "--disable-features=DnsOverHttps" in cmd
    assert "--force-webrtc-ip-handling-policy=disable_non_proxied_udp" in cmd

    # 3. hot_harden_clash_verge auto-creates & attaches global chain script when profiles.yaml has no JS script!
    cdir = tmp_path / "clash"
    cdir.mkdir()
    (cdir / "profiles.yaml").write_text("current: p1\nitems:\n  - uid: p1\n    type: remote\n", encoding="utf-8")
    (cdir / "clash-verge.yaml").write_text(
        "mixed-port: 7897\nproxy-groups:\n  - name: Residential-Exit\n    type: select\n    proxies: [Res-1]\nrules:\n  - MATCH,Residential-Exit\n",
        encoding="utf-8",
    )
    res = hot_harden_clash_verge(
        clash_dir=cdir,
        backup_root=tmp_path / "bak",
        apply=True,
        hot_reload=False,
    )
    assert (cdir / "profiles" / "ces-fail-closed-guard.js").is_file()
    assert "ces_fail_closed_guard" in (cdir / "profiles.yaml").read_text(encoding="utf-8")
    assert len(res["modified_files"]) >= 3
