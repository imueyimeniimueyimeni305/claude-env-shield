"""End-to-end & regression test suite for v0.8.0 (Round-2 3-AI adversarial audit fixes).

Covers:
  1. Full E2E post-ban reset -> IP rotation -> `ces preflight` actually achieving `ready: True`!
     Includes Windows Claude-Data, ~/.ces-identities auto-ban & switch block, settings.local.json,
     Opera root profile, Chromium CHIPS top_frame_site_key, QuotaManager storage_key, Trust Tokens,
     Cursor cursorDiskKV, case-insensitive env purge, /24 warning, unsupported country block,
     active-slot IP collision, and zero false-red deadlock when host Chrome has zh-CN.
  2. Locked-browser SQLite P0-1 regression (NEVER returns false empty / ready=True!).
  3. Clash full proxy-group + COMPATIBLE + sub-rules + direct-nameserver + unified JS wrapper +
     App-Direct cold-start burst chunking + domestic HTTPDNS block + ProcessName empty-path reject.
  4. macOS pf-guard.sh mandatory PF section order & IPv6 closure + Linux nft-guard.sh container-safe
     forward chain, boot ordering & scoped DHCP structural verification.
"""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
import sqlite3
import subprocess
from unittest.mock import patch

import pytest
import yaml

from claude_env_shield.app_direct import (
    AppDirectLimits,
    AppDirectPolicy,
    TrustedBinary,
    is_forbidden_shared_infra_ipv4,
    merge_candidate_tuples,
    validate_candidate_tuple,
)
from claude_env_shield.app_direct_learner import parse_live_connection_event
from claude_env_shield.backup import sha256_file
from claude_env_shield.ban_ledger import (
    load_ban_ledger,
    run_preflight_gate,
    run_reset_wizard,
)
from claude_env_shield.browser_ops import (
    audit_claude_browser_site_data,
    launch_isolated_browser,
    prepare_isolated_profile,
)
from claude_env_shield.browser_sqlite import clean_browser_sqlite_traces
from claude_env_shield.clash_patcher import build_hardening_js_block, inject_js_hardening_block
from claude_env_shield.guard_config import (
    QUIC_8443_REJECT_RULE,
    QUIC_REJECT_RULE,
    build_js_override_wrapper,
    harden_clash_config,
)
from claude_env_shield.identity import save_identity_slot, switch_identity_slot
from claude_env_shield.redaction import hash_ip, hash_ipv4_subnet24


def _syn_ip(a: int, b: int, c: int, d: int) -> str:
    return str(ipaddress.IPv4Address(bytes((a, b, c, d))))


def test_e2e_post_ban_reset_reaches_ready_true_without_false_greens_or_deadlocks(tmp_path: Path) -> None:
    """Proves full E2E lifecycle: dirty banned env -> reset-wizard --apply -> rotate IP -> preflight ready=True!"""
    home = tmp_path / "home"
    home.mkdir()
    backup_root = tmp_path / "backups"

    # 1. Seed a heavily polluted banned environment across CLI, Desktop, IDE, Browser, Identity Slot, Shell RC
    claude_dir = home / ".claude"
    (claude_dir / "plans").mkdir(parents=True)
    (claude_dir / "plans" / "old.md").write_text("plan", encoding="utf-8")
    (claude_dir / "mcp-needs-auth-cache.json").write_text('{"x":1}', encoding="utf-8")
    (claude_dir / ".credentials.json").write_text('{"claudeAiOauth":{}}', encoding="utf-8")
    (claude_dir / "settings.local.json").write_text(
        json.dumps({"env": {"CLAUDE_CODE_OAUTH_TOKEN": "tok-old"}, "theme": "dark"}),
        encoding="utf-8",
    )
    (home / ".claude.json").write_text(
        json.dumps(
            {
                "userID": "banned-user-id",
                "machineID": "banned-machine-id",
                "projects": {"/work": {"history": ["old prompt"], "lastSessionId": "s1"}},
            }
        ),
        encoding="utf-8",
    )
    (home / ".ant-did").write_text("old-did", encoding="utf-8")

    # Save an identity slot in ~/.ces-identities (P0-2)
    save_identity_slot("banned-id-slot", home=home)

    # Seed Windows-like Opera root profile (no Default/ subdir!) + CHIPS top_frame_site_key + Trust Tokens
    opera_root = home / ".config" / "opera"
    (opera_root / "Network").mkdir(parents=True)
    (opera_root / "Preferences").write_text('{"intl":{"accept_languages":"en-US,en"}}', encoding="utf-8")
    (opera_root / "Network" / "Trust Tokens").write_bytes(b"pst-token")
    c_conn = sqlite3.connect(str(opera_root / "Network" / "Cookies"))
    c_conn.execute("CREATE TABLE cookies (host_key TEXT, top_frame_site_key TEXT, name TEXT)")
    c_conn.execute("INSERT INTO cookies VALUES ('challenges.cloudflare.com', 'https://claude.ai', 'cf_clearance')")
    c_conn.execute("INSERT INTO cookies VALUES ('github.com', '', 'gh_sess')")
    c_conn.commit()
    c_conn.close()

    # Seed Chromium 115+ WebStorage QuotaManager matching via storage_key
    chrome_prof = home / ".config" / "google-chrome" / "Default"
    (chrome_prof / "WebStorage" / "77").mkdir(parents=True)
    (chrome_prof / "WebStorage" / "77" / "data.bin").write_bytes(b"ws")
    # Host default Chrome intentionally has Chinese language — MUST NOT deadlock isolated-slot preflight!
    (chrome_prof / "Preferences").write_text(
        json.dumps({"intl": {"accept_languages": "zh-CN,zh,en-US", "selected_languages": "zh-CN"}}),
        encoding="utf-8",
    )
    qm = sqlite3.connect(str(chrome_prof / "WebStorage" / "QuotaManager"))
    qm.execute("CREATE TABLE buckets (id INTEGER, host TEXT, storage_key TEXT)")
    qm.execute("INSERT INTO buckets VALUES (77, 'cdn.example.net', 'https://claude.ai/^0')")
    qm.commit()
    qm.close()

    # Seed Cursor state.vscdb with BOTH ItemTable and cursorDiskKV
    cursor_gs = home / ".config" / "Cursor" / "User" / "globalStorage"
    cursor_gs.mkdir(parents=True)
    vconn = sqlite3.connect(str(cursor_gs / "state.vscdb"))
    vconn.execute("CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT)")
    vconn.execute("CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value TEXT)")
    vconn.execute("INSERT INTO ItemTable VALUES ('anthropic.claude-code.auth', 'old')")
    vconn.execute("INSERT INTO cursorDiskKV VALUES ('anthropic.claude-code.session', 'old-kv')")
    vconn.execute("INSERT INTO cursorDiskKV VALUES ('cursor.theme', 'dark')")
    vconn.commit()
    vconn.close()

    # Seed banned isolated browser slot + lowercase shell RC override
    prepare_isolated_profile("banned-br-slot", lang="en-US", profiles_root=home / ".ces-browser-profiles")
    (home / ".bashrc").write_text("export anthropic_api_key=sk-old\nexport EDITOR=vim\n", encoding="utf-8")

    # Seed valid clean Clash Verge runtime YAML
    clash_dir = home / ".config" / "io.github.clash-verge-rev.clash-verge-rev"
    clash_dir.mkdir(parents=True)
    (clash_dir / "clash-verge.yaml").write_text(
        yaml.safe_dump(
            {
                "tun": {"enable": True, "auto-route": True},
                "dns": {
                    "ipv6": False,
                    "nameserver": ["https://1.1.1.1/dns-query#Upstream-Relay"],
                    "nameserver-policy": {},
                },
                "listeners": [{"port": 7898, "proxy": "Residential-Exit"}],
            }
        ),
        encoding="utf-8",
    )

    # Synthetic banned IP (198.51.100.10) vs adjacent same-/24 IP (198.51.100.11) vs brand-new /24 IP (203.0.113.55)
    banned_ip = "198.51.100.10"
    same24_ip = "198.51.100.11"
    fresh_ip = "203.0.113.55"

    # Verify site-data audit catches storage_key bucket 77 before reset
    pre_sites = audit_claude_browser_site_data(include_antifraud_domains=True, home=home, platform_name="linux")
    assert any("77" in h["path"] for h in pre_sites["hits"])

    # 2. Execute full one-command reset-wizard --apply!
    rw = run_reset_wizard(
        backup_root=backup_root,
        banned_browser_slot="banned-br-slot",
        purge_all_claude_dir=True,
        purge_deep_browser_caches=True,
        apply=True,
        use_os_trash=False,
        home=home,
        platform_name="linux",
        allow_running_processes=True,
        egress_hash_override=hash_ip(banned_ip),
        egress_subnet24_hash_override=hash_ipv4_subnet24(banned_ip),
    )
    assert rw["mode"] == "apply"
    assert rw["privacy_opt_out_reseeded"]["applied"] is True
    assert not (home / ".ces-browser-profiles" / "banned-br-slot").exists()
    assert not (home / ".ces-identities" / "banned-id-slot").exists()
    assert not (opera_root / "Network" / "Trust Tokens").exists()
    assert not (chrome_prof / "WebStorage" / "77").exists()
    assert "anthropic_api_key" not in (home / ".bashrc").read_text(encoding="utf-8")
    assert "EDITOR=vim" in (home / ".bashrc").read_text(encoding="utf-8")

    # Verify cursorDiskKV non-Claude data preserved while Claude key scrubbed
    vcheck = sqlite3.connect(str(cursor_gs / "state.vscdb"))
    assert vcheck.execute("SELECT key FROM cursorDiskKV").fetchall() == [("cursor.theme",)]
    vcheck.close()

    # Verify Opera non-Claude cookie preserved while CHIPS/antifraud row scrubbed
    ccheck = sqlite3.connect(str(opera_root / "Network" / "Cookies"))
    assert ccheck.execute("SELECT host_key FROM cookies").fetchall() == [("github.com",)]
    ccheck.close()

    # Verify ban-ledger blocks banned identity slot & browser slot reuse
    ledger = load_ban_ledger(home=home)
    assert "banned-br-slot" in ledger["banned_browser_slots"]
    assert "banned-id-slot" in ledger["banned_identity_slots"]
    assert hash_ipv4_subnet24(banned_ip) in ledger["banned_egress_subnet24_hashes"]
    with pytest.raises(RuntimeError, match="ban-ledger"):
        launch_isolated_browser("banned-br-slot", home=home, dry_run=True)

    # Even if someone manually restores the banned identity slot dir, switch_identity_slot MUST refuse!
    (home / ".ces-identities" / "banned-id-slot").mkdir(parents=True)
    (home / ".ces-identities" / "banned-id-slot" / "slot-meta.json").write_text(
        json.dumps({"slot": "banned-id-slot"}), encoding="utf-8"
    )
    with pytest.raises(RuntimeError, match="banned identity slot"):
        switch_identity_slot("banned-id-slot", home=home, allow_running_claude=True)
    # Remove the recreated test dir before running clean preflight
    (home / ".ces-identities" / "banned-id-slot" / "slot-meta.json").unlink()
    (home / ".ces-identities" / "banned-id-slot").rmdir()

    # 3. Preflight MUST block on: offline skip-probes, unsupported country (CN), WebRTC leak, or reused banned IP
    pf_offline = run_preflight_gate(
        target_browser_slot="fresh-slot-1",
        run_probes=False,
        clash_dir=clash_dir,
        home=home,
        platform_name="linux",
        expected_tz="",
    )
    assert pf_offline["ready"] is False
    assert "network_probes_skipped_cannot_verify_egress" in pf_offline["blockers"]

    pf_cn = run_preflight_gate(
        target_browser_slot="fresh-slot-1",
        clash_dir=clash_dir,
        home=home,
        platform_name="linux",
        expected_tz="",
        probe_override={
            "http_proxy_probe": {"ok": True, "egress_hash": hash_ip(fresh_ip), "egress_subnet24_hash": hash_ipv4_subnet24(fresh_ip)},
            "webrtc_udp_matches_proxy": True,
            "webrtc_udp_ip_mismatch_leak": False,
            "direct_ipv6_probe": {"direct_ipv6_reached": False},
            "egress_metadata": {"ok": True, "country_code": "CN", "network_type": "residential_or_isp"},
        },
    )
    assert pf_cn["ready"] is False
    assert "egress_unsupported_country_or_region" in pf_cn["blockers"]

    # 4. Brand-new US clean residential IP + brand-new isolated slot -> MUST reach `ready: True`!!
    prepare_isolated_profile("fresh-slot-1", lang="en-US", profiles_root=home / ".ces-browser-profiles")
    pf_ready = run_preflight_gate(
        target_browser_slot="fresh-slot-1",
        bind_active_slot=True,
        clash_dir=clash_dir,
        home=home,
        platform_name="linux",
        expected_tz="",
        probe_override={
            "http_proxy_probe": {
                "ok": True,
                "egress_hash": hash_ip(fresh_ip),
                "egress_subnet24_hash": hash_ipv4_subnet24(fresh_ip),
            },
            "stun_udp_probes": [{"ok": True, "matches_proxy_egress": True}],
            "webrtc_udp_matches_proxy": True,
            "webrtc_udp_ip_mismatch_leak": False,
            "direct_ipv6_probe": {"direct_ipv6_reached": False},
            "egress_metadata": {
                "ok": True,
                "country_code": "US",
                "iana_timezone": "America/Los_Angeles",
                "network_type": "residential_or_isp",
            },
        },
    )
    assert pf_ready["ready"] is True, f"Unexpected blockers: {pf_ready['blockers']}"
    assert pf_ready["blocker_count"] == 0
    # Host Chrome zh-CN appears ONLY as advisory warning, NEVER deadlocking the isolated slot!
    assert "chrome_profiles_with_zh_language" in pf_ready["warnings"]
    assert pf_ready["active_slot_binding"]["bound"] is True

    # 5. Another active slot trying to share fresh_ip MUST be blocked by active_slot_egress_ip_collision!
    pf_share = run_preflight_gate(
        target_browser_slot="fresh-slot-2",
        clash_dir=clash_dir,
        home=home,
        platform_name="linux",
        expected_tz="",
        probe_override={
            "http_proxy_probe": {
                "ok": True,
                "egress_hash": hash_ip(fresh_ip),
                "egress_subnet24_hash": hash_ipv4_subnet24(fresh_ip),
            },
            "webrtc_udp_matches_proxy": True,
            "direct_ipv6_probe": {"direct_ipv6_reached": False},
            "egress_metadata": {"ok": True, "country_code": "US", "network_type": "residential_or_isp"},
        },
    )
    assert pf_share["ready"] is False
    assert "active_slot_egress_ip_collision" in pf_share["blockers"]

    # 6. Adjacent IP in the SAME /24 as banned_ip triggers advisory warning!
    pf_same24 = run_preflight_gate(
        target_browser_slot="fresh-slot-3",
        clash_dir=clash_dir,
        home=home,
        platform_name="linux",
        expected_tz="",
        probe_override={
            "http_proxy_probe": {
                "ok": True,
                "egress_hash": hash_ip(same24_ip),
                "egress_subnet24_hash": hash_ipv4_subnet24(same24_ip),
            },
            "webrtc_udp_matches_proxy": True,
            "direct_ipv6_probe": {"direct_ipv6_reached": False},
            "egress_metadata": {"ok": True, "country_code": "US", "network_type": "residential_or_isp"},
        },
    )
    assert "banned_egress_subnet24_reused" in pf_same24["warnings"]


def test_locked_browser_sqlite_never_false_greens_uninstall_or_preflight(tmp_path: Path) -> None:
    """P0-1 regression: locked browser SQLite profile MUST raise in cleaner and block in preflight."""
    fake_locked_audit = {
        "domains": ["claude.ai"],
        "profile_hit_count": 0,
        "locked_profile_count": 1,
        "locked_profiles": [{"browser": "chrome", "profile": "Default", "locked_dbs": ["Network/Cookies"]}],
        "total_rows": 0,
        "profiles": [],
    }
    with patch("claude_env_shield.browser_sqlite.audit_browser_sqlite_traces", return_value=fake_locked_audit), patch(
        "claude_env_shield.browser_sqlite.detect_running_browsers", return_value={"chrome": ["chrome"]}
    ):
        with pytest.raises(RuntimeError, match="running|locked"):
            clean_browser_sqlite_traces(backup_root=tmp_path / "bak", allow_running_browsers=False)

    home = tmp_path / "h2"
    home.mkdir()
    with patch("claude_env_shield.browser_sqlite.audit_browser_sqlite_traces", return_value=fake_locked_audit):
        pf = run_preflight_gate(
            home=home,
            platform_name="linux",
            expected_tz="",
            probe_override={
                "http_proxy_probe": {"ok": True, "egress_hash": "b" * 64},
                "webrtc_udp_matches_proxy": True,
                "direct_ipv6_probe": {"direct_ipv6_reached": False},
                "egress_metadata": {"ok": True, "country_code": "US", "network_type": "residential_or_isp"},
            },
        )
    assert pf["ready"] is False
    assert any(b.startswith("browser_sqlite_locked_profiles") for b in pf["blockers"])


def test_clash_full_group_compatible_subrules_and_app_direct_chunking_httpdns(tmp_path: Path) -> None:
    """P0-1/2/3/4/6: all groups cleaned, COMPATIBLE/sub-rules/direct-nameserver scrubbed, burst chunked, HTTPDNS blocked."""
    cfg = {
        "proxy-groups": [
            {"name": "Residential-Exit", "type": "select", "proxies": ["DIRECT", "COMPATIBLE"]},
            {"name": "Upstream-Relay", "type": "select", "proxies": ["node-a", "DIRECT"]},
            {"name": "Daily-Proxy", "type": "select", "proxies": ["node-a", "COMPATIBLE"]},
            {"name": "ProviderGroup", "type": "select", "use": ["my-provider"], "proxies": ["DIRECT"]},
        ],
        "listeners": [{"name": "old", "type": "mixed", "port": 7898, "listen": "0.0.0.0", "proxy": "DIRECT"}],
        "dns": {
            "direct-nameserver": [_syn_ip(223, 5, 5, 5)],
            "respect-rules": True,
            "fake-ip-filter": ["*", "localhost"],
        },
        "rules": [
            "PROCESS-NAME,UnknownSpoof.exe,DIRECT",
            "DOMAIN-SUFFIX,example.org,COMPATIBLE",
            "MATCH,DIRECT",
        ],
        "sub-rules": {
            "sub1": ["DOMAIN-SUFFIX,leak.example,DIRECT", "MATCH,COMPATIBLE"],
        },
    }
    hard = harden_clash_config(cfg)
    gmap = {g["name"]: g["proxies"] for g in hard["proxy-groups"]}
    assert gmap["Residential-Exit"] == ["REJECT"]
    assert gmap["Upstream-Relay"] == ["node-a"]
    assert gmap["Daily-Proxy"] == ["node-a"]
    # Provider group with `use:` must NOT be corrupted with ["REJECT"]
    assert gmap["ProviderGroup"] == []
    # Listener on 7898 must be forcefully repinned to Residential-Exit
    l7898 = next(l for l in hard["listeners"] if l["port"] == 7898)
    assert l7898["proxy"] == "Residential-Exit"
    assert l7898["listen"] == "127.0.0.1"
    # Rules: QUIC 443 + 8443 top, PROCESS-NAME rewritten, COMPATIBLE rewritten, sub-rules rewritten
    assert hard["rules"][0] == QUIC_REJECT_RULE
    assert hard["rules"][1] == QUIC_8443_REJECT_RULE
    assert "PROCESS-NAME,UnknownSpoof.exe,Residential-Exit" in hard["rules"]
    assert "DOMAIN-SUFFIX,example.org,Residential-Exit" in hard["rules"]
    assert hard["sub-rules"]["sub1"] == [
        "DOMAIN-SUFFIX,leak.example,Residential-Exit",
        "MATCH,Residential-Exit",
    ]
    assert hard["dns"]["direct-nameserver"] == []
    assert hard["dns"]["respect-rules"] is False
    assert "*" not in hard["dns"]["fake-ip-filter"]

    # Unified JS wrapper from guard_config matches clash_patcher hardening & executes cleanly in Node VM
    wrapper = build_js_override_wrapper()
    full_js = inject_js_hardening_block(
        "function main(config, profileName) { return config; }\n",
        build_hardening_js_block(),
    )
    assert "direct-nameserver" in wrapper
    (tmp_path / "t.js").write_text(full_js, encoding="utf-8")
    proc = subprocess.run(
        [
            "node",
            "-e",
            "const fs=require('fs'),vm=require('vm'); "
            f"const code=fs.readFileSync({json.dumps(str(tmp_path / 't.js'))},'utf8'); "
            "const ctx={}; vm.createContext(ctx); vm.runInContext(code,ctx); "
            f"const out=ctx.main({json.dumps(cfg)}, 'p1'); "
            "console.log(JSON.stringify({groups:out['proxy-groups'],dns:out.dns,sub:out['sub-rules'],l:out.listeners}));",
        ],
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    js_out = json.loads(proc.stdout)
    assert js_out["dns"]["direct-nameserver"] == []
    assert js_out["l"][0]["proxy"] == "Residential-Exit"
    assert js_out["sub"]["sub1"] == [
        "DOMAIN-SUFFIX,leak.example,Residential-Exit",
        "MATCH,Residential-Exit",
    ]

    # Domestic HTTPDNS IPs (DNSPod + AliDNS) MUST be rejected
    assert is_forbidden_shared_infra_ipv4(_syn_ip(119, 29, 29, 29)) is True
    assert is_forbidden_shared_infra_ipv4(_syn_ip(223, 5, 5, 5)) is True

    # ProcessName rule with empty processPath MUST be rejected
    exe = tmp_path / "Weixin.exe"
    exe.write_bytes(b"real")
    pol = AppDirectPolicy(
        trusted_binaries=[TrustedBinary(name="Weixin.exe", full_path=str(exe), sha256=sha256_file(exe))],
        limits=AppDirectLimits(max_per_batch=4, max_per_hour=64, max_addresses=64, max_tuples=64),
    )
    spoof_conn = {
        "chains": ["DIRECT"],
        "rule": "ProcessName",
        "rulePayload": "Weixin.exe",
        "metadata": {
            "network": "tcp",
            "process": "Weixin.exe",
            "processPath": "",
            "destinationIP": _syn_ip(93, 184, 216, 40),
            "destinationPort": "443",
        },
    }
    assert parse_live_connection_event(spoof_conn, pol) is None

    # Cold-start burst (10 > max_per_batch=4) chunks cleanly with chunk_to_batch_cap=True instead of deadlocking!
    cands = [
        validate_candidate_tuple(
            process_name="Weixin.exe",
            address=_syn_ip(93, 184, 216, 50 + i),
            port=443,
            protocol="TCP",
            allowed_process_names=["Weixin.exe"],
        )
        for i in range(10)
    ]
    cands_clean = [c for c in cands if c is not None]
    tick1 = merge_candidate_tuples(pol, cands_clean, chunk_to_batch_cap=True)
    assert tick1["paused"] is False and tick1["accepted"] == 4 and tick1["deferred"] == 6
    tick2 = merge_candidate_tuples(pol, cands_clean, chunk_to_batch_cap=True)
    assert tick2["paused"] is False and tick2["accepted"] == 4 and tick2["deferred"] == 2
    tick3 = merge_candidate_tuples(pol, cands_clean, chunk_to_batch_cap=True)
    assert tick3["paused"] is False and tick3["accepted"] == 2 and tick3["deferred"] == 0


def test_macos_pf_and_linux_nft_structural_invariants() -> None:
    """P0-10 & P0-11 regression: PF section order + IPv6 closure; nftables container forward & boot order."""
    repo = Path(__file__).resolve().parents[1]
    pf_text = (repo / "scripts" / "macos" / "pf-guard.sh").read_text(encoding="utf-8")
    # PF section ordering: scrub-anchor / nat-anchor / rdr-anchor / dummynet-anchor MUST precede filter anchor!
    assert pf_text.index("scrub-anchor") < pf_text.index('echo "anchor \\"${ANCHOR_NAME}\\""')
    assert pf_text.index("nat-anchor") < pf_text.index('echo "anchor \\"${ANCHOR_NAME}\\""')
    assert pf_text.index("dummynet-anchor") < pf_text.index('echo "anchor \\"${ANCHOR_NAME}\\""')
    # TUN rule MUST precede LAN 53/853 block so dns-hijack works; IPv6 must close with block out log quick inet6 all
    assert pf_text.index("pass out quick on ${TUN_IF}") < pf_text.index("port { 53, 853 }")
    assert "block out log quick inet6 all" in pf_text
    assert "ALLOW_WILDCARD_UTUN" in pf_text

    nft_text = (repo / "scripts" / "linux" / "nft-guard.sh").read_text(encoding="utf-8")
    assert "ct state established,related accept" in nft_text
    assert "After=network-pre.target nftables.service ufw.service firewalld.service" in nft_text
    assert 'oifname != \\"${TUN_IF}\\" ip daddr { 255.255.255.255' in nft_text
    assert "command -v nft" in nft_text
