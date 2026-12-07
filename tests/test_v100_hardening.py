"""v1.0.0 3-AI deep-audit regression & cross-machine post-ban E2E hardening tests."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import subprocess
import sys

import pytest

from claude_env_shield import (
    backup,
    ban_ledger,
    browser_ops,
    clash_client,
    clash_patcher,
    cli,
    discovery,
    env_check,
    guard_config,
    privacy,
    probes,
    uninstaller,
    user_config,
)


def test_v100_single_hop_doh_provider_expansion_udp_fakeip_and_multi_client_harden(tmp_path: Path) -> None:
    # 1. Local proxy-providers expansion + udp:true TCP+UDP emission + fake-ip rejection
    clash_dir = tmp_path / "mihomo-party"
    work_dir = clash_dir / "work"
    prov_dir = work_dir / "providers"
    prov_dir.mkdir(parents=True)
    (prov_dir / "sub.yaml").write_text(
        """
proxies:
  - name: Provider-SS-UDP
    type: ss
    server: 203.0.113.55
    port: 8388
    udp: true
  - name: Fake-IP-Node
    type: vless
    server: fake.example.invalid
    port: 443
""".strip()
        + "\n",
        encoding="utf-8",
    )
    cfg = {
        "mixed-port": 7890,
        "proxies": [],
        "proxy-providers": {"my-sub": {"type": "http", "path": "providers/sub.yaml"}},
        "proxy-groups": [{"name": "UK-Residential", "type": "select", "use": ["my-sub"]}],
        "rules": ["DOMAIN-SUFFIX,claude.ai,UK-Residential", "MATCH,UK-Residential"],
    }

    # Resolver returns Mihomo fake-ip (198.18.0.5) -> MUST be rejected, leaving valid provider IPv4 TCP+UDP!
    plan = guard_config.build_guard_plan(
        cfg,
        residential_group="UK-Residential",
        upstream_group=None,
        resolve_domain_hops=True,
        resolver=lambda host: ["198.18.0.5"],
        clash_dir=work_dir,
    )
    protos = {(h["address"], h["port"], h["protocol"]) for h in plan["first_hops"]}
    assert ("203.0.113.55", 8388, "TCP") in protos
    assert ("203.0.113.55", 8388, "UDP") in protos
    assert all(not h["address"].startswith("198.18.") for h in plan["first_hops"])

    # Single-hop hardened config passes clash_client runtime DNS drift check with ZERO dns_plaintext_or_unpinned_nameserver!
    rt_yaml = work_dir / "config.yaml"
    import yaml

    rt_yaml.write_text(yaml.safe_dump(plan["hardened_config"], allow_unicode=True, sort_keys=False), encoding="utf-8")
    drift = clash_client.inspect_clash_runtime_state(
        runtime_yaml=rt_yaml,
        residential_group="UK-Residential",
        expected_listener_port=7898,
    )
    assert "dns_plaintext_or_unpinned_nameserver" not in drift["drift_findings"]

    # 2. Multi-client clash_patcher works on Mihomo Party (work/config.yaml) without requiring clash-verge.yaml!
    hres = clash_patcher.hot_harden_clash_verge(
        clash_dir=clash_dir,
        backup_root=tmp_path / "backups",
        residential_group="UK-Residential",
        upstream_group=None,
        apply=True,
        hot_reload=False,
    )
    assert hres["mode"] == "apply"
    assert any(p.endswith("config.yaml") for p in hres["modified_files"])


def test_v100_preflight_blocks_tz_mismatch_anthropic_403_dns_leak_and_rootless_unix(tmp_path: Path, monkeypatch) -> None:
    # 1. Exact non-overlapping timezone matching (zero cross-continent collisions!)
    assert env_check._tz_matches("Pacific Standard Time", "America/Los_Angeles") is True
    assert env_check._tz_matches("Pacific/Auckland", "Pacific") is False
    assert env_check._tz_matches("AUS Eastern Standard Time", "Eastern") is False
    assert env_check._tz_matches("Central European Standard Time", "Central") is False
    assert env_check._tz_matches("Tokyo Standard Time", "Asia/Tokyo") is True
    assert env_check._tz_matches("GMT Standard Time", "Europe/London") is True
    assert env_check._tz_matches("FLE Standard Time", "Europe/Helsinki") is True

    # 2. Preflight on Windows MUST hard-block OS-vs-exit timezone mismatch (Asia/Shanghai vs America/Los_Angeles)!
    fake_home = tmp_path / "home"
    fake_home.mkdir(parents=True)
    privacy.apply_privacy_flags(home=fake_home)
    monkeypatch.setattr(
        env_check,
        "inspect_browsers",
        lambda *a, **kw: {"chrome": {"profiles": []}, "firefox": {"profiles": []}},
    )
    monkeypatch.setattr(
        env_check,
        "inspect_os_locale_and_timezone",
        lambda *a, **kw: {
            "platform": "win32",
            "windows": {"timezone": "China Standard Time", "culture": "zh-CN"},
        },
    )
    probe_us = {
        "http_proxy_probe": {"ok": True, "egress_hash": "clean_us_h", "egress_subnet24_hash": "clean_us_24"},
        "webrtc_udp_matches_proxy": True,
        "direct_ipv6_probe": {"direct_ipv6_reached": False},
        "egress_metadata": {"ok": True, "egress_hash": "clean_us_h", "country_code": "US", "iana_timezone": "America/Los_Angeles", "network_type": "isp_or_residential"},
        "anthropic_endpoints": {"api_anthropic": {"url": "https://api.anthropic.com/", "reachable": True, "http_status": 401, "blocked": False}},
        "dns_leak_probe": {"direct_udp53_reached": False},
        "quic_udp443_probe": {"quic_udp443_reached": False},
    }
    pf_bad_tz = ban_ledger.run_preflight_gate(
        proxy_url="direct",
        proxy_mode="vpn",
        target_browser_slot="slot-us-1",
        skip_clash=True,
        skip_firewall=True,
        home=fake_home,
        platform_name="win32",
        ledger_path=tmp_path / "ledger.json",
        probe_override=probe_us,
    )
    assert pf_bad_tz["ready"] is False
    assert "os_vs_egress_timezone_mismatch" in pf_bad_tz["blockers"]

    # Explicit --allow-tz-mismatch demotes TZ mismatch cleanly
    pf_override = ban_ledger.run_preflight_gate(
        proxy_url="direct",
        proxy_mode="vpn",
        target_browser_slot="slot-us-1",
        skip_clash=True,
        skip_firewall=True,
        allow_tz_mismatch=True,
        home=fake_home,
        platform_name="win32",
        ledger_path=tmp_path / "ledger.json",
        probe_override=probe_us,
    )
    assert pf_override["ready"] is True

    # Anthropic 403/451 edge block & direct UDP/53 DNS leak MUST hard-block preflight!
    probe_blocked = {
        **probe_us,
        "anthropic_endpoints": {"api_anthropic": {"url": "https://api.anthropic.com/", "reachable": True, "http_status": 403, "blocked": True}},
        "dns_leak_probe": {"direct_udp53_reached": True},
    }
    pf_blocked = ban_ledger.run_preflight_gate(
        proxy_url="direct",
        proxy_mode="vpn",
        target_browser_slot="slot-us-2",
        skip_clash=True,
        skip_firewall=True,
        allow_tz_mismatch=True,
        home=fake_home,
        platform_name="win32",
        ledger_path=tmp_path / "ledger.json",
        probe_override=probe_blocked,
    )
    assert pf_blocked["ready"] is False
    assert "anthropic_edge_blocked" in pf_blocked["blockers"]
    assert "direct_udp_dns_leak_detected" in pf_blocked["blockers"]

    # 3. Rootless Linux nftables inspection falls back cleanly to `systemctl is-active ces-nft-guard.service`
    def _fake_run(cmd, **kw):
        if cmd[0] == "nft":
            return subprocess.CompletedProcess(cmd, 1, "", "Operation not permitted (you must be root)")
        if cmd[0] == "systemctl":
            return subprocess.CompletedProcess(cmd, 0, "active\n", "")
        return subprocess.CompletedProcess(cmd, 1, "", "")

    monkeypatch.setattr(env_check.subprocess, "run", _fake_run)
    ux = env_check.inspect_unix_firewall_guard(platform_name="linux")
    assert ux["requires_root"] is True
    assert ux["nft_ces_guard_active"] is True
    assert ux["detected_via"] == "systemd_service"

    # 4. `ces init --save` before Clash exists does NOT freeze "none" or dead :7898 over "auto"
    monkeypatch.setattr(user_config, "default_user_config_path", lambda home=None: tmp_path / "state" / "config.json")
    monkeypatch.setattr(discovery, "candidate_proxy_client_dirs", lambda **kw: [])
    monkeypatch.delenv("CES_CLASH_DIR", raising=False)
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    monkeypatch.delenv("HTTP_PROXY", raising=False)
    rc = cli.main(["init", "--save"])
    assert rc == 0
    saved = user_config.load_user_config()
    assert saved["proxy_mode"] == "auto"
    assert saved["proxy_url"] == "auto"
    assert saved["firewall_mode"] == "auto"


def test_v100_browser_real_doh_disable_os_cache_roots_and_sidecars(tmp_path: Path) -> None:
    # 1. Real Chromium flags (--disable-features=DnsOverHttps, --accept-lang, -AppleLanguages on macOS) + Local State merge
    pdir = browser_ops.prepare_isolated_profile("slot-uk", lang="en-GB", profiles_root=tmp_path / "slots")
    ls = json.loads((pdir / "Local State").read_text(encoding="utf-8"))
    assert ls["dns_over_https"]["mode"] == "off"
    assert ls["async_dns"]["enabled"] is False
    assert ls["intl"]["app_locale"] == "en-GB"

    # Re-calling with updated lang updates existing Local State too!
    browser_ops.prepare_isolated_profile("slot-uk", lang="ja-JP", profiles_root=tmp_path / "slots")
    ls2 = json.loads((pdir / "Local State").read_text(encoding="utf-8"))
    assert ls2["intl"]["app_locale"] == "ja-JP"
    assert ls2["dns_over_https"]["mode"] == "off"

    cmd_mac = browser_ops.build_isolated_launch_command(
        executable=Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
        profile_dir=pdir,
        proxy_url="http://127.0.0.1:7898",
        lang="en-GB",
        host_resolver_rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
        platform_name="darwin",
    )
    assert "--dns-over-https-mode=off" not in cmd_mac
    assert "--disable-features=DnsOverHttps" in cmd_mac
    assert "--accept-lang=en-GB,en" in cmd_mac
    assert "-AppleLanguages" in cmd_mac
    assert "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1" in cmd_mac

    # 2. Real OS Firefox cache2 root + SQLite -wal/-shm sidecars + macOS Safari WebsiteData cleanup
    fake_home = tmp_path / "mac_home"
    ff_cache = fake_home / "Library" / "Caches" / "Firefox" / "Profiles" / "abc.default" / "cache2"
    ff_cache.mkdir(parents=True)
    (ff_cache / "entries.dat").write_bytes(b"cached")

    chrome_prof = fake_home / "Library" / "Application Support" / "Google" / "Chrome" / "Default"
    (chrome_prof / "Network").mkdir(parents=True)
    (chrome_prof / "Network" / "Trust Tokens").write_bytes(b"sqlite")
    (chrome_prof / "Network" / "Trust Tokens-wal").write_bytes(b"wal")
    (chrome_prof / "Network" / "Trust Tokens-shm").write_bytes(b"shm")

    safari_hit = fake_home / "Library" / "Containers" / "com.apple.Safari" / "Data" / "Library" / "WebKit" / "WebsiteData" / "claude.ai"
    safari_hit.mkdir(parents=True)
    (safari_hit / "data.bin").write_bytes(b"safari")

    res = browser_ops.clean_claude_browser_site_data(
        backup_root=tmp_path / "bak",
        include_antifraud_domains=True,
        purge_deep_shared_caches=True,
        home=fake_home,
        platform_name="darwin",
        use_os_trash=False,
        allow_running_browsers=True,
    )
    assert not ff_cache.exists()
    assert not (chrome_prof / "Network" / "Trust Tokens").exists()
    assert not (chrome_prof / "Network" / "Trust Tokens-wal").exists()
    assert not (chrome_prof / "Network" / "Trust Tokens-shm").exists()
    assert not safari_hit.exists()
    assert res["cleaned_count"] >= 5


def test_v100_uninstaller_hidden_claude_dir_jetbrains_zed_mcp_and_backups_purge(tmp_path: Path) -> None:
    fake_home = tmp_path / "linux_home"
    fake_home.mkdir()
    hidden_claude = tmp_path / "custom_claude_cfg"
    hidden_claude.mkdir()
    (hidden_claude / ".credentials.json").write_text('{"token":"x"}', encoding="utf-8")
    (fake_home / ".bashrc").write_text(f'export CLAUDE_CONFIG_DIR="{hidden_claude}"\n', encoding="utf-8")

    # JetBrains plugin + Zed extension + remote vscode-server state.vscdb + workspace .mcp.json
    jb_plug = fake_home / ".local" / "share" / "JetBrains" / "PyCharm2025.1" / "plugins" / "claude-code-plugin"
    jb_plug.mkdir(parents=True)
    (jb_plug / "plugin.jar").write_bytes(b"jar")
    zed_ext = fake_home / ".local" / "share" / "zed" / "extensions" / "installed" / "anthropic-claude"
    zed_ext.mkdir(parents=True)
    (zed_ext / "ext.wasm").write_bytes(b"wasm")

    vsc_srv = fake_home / ".vscode-server" / "data" / "User" / "globalStorage" / "state.vscdb"
    vsc_srv.parent.mkdir(parents=True)
    conn = sqlite3.connect(str(vsc_srv))
    conn.execute("CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT)")
    conn.execute("INSERT INTO ItemTable VALUES ('anthropic.claude-code.session', 'secret')")
    conn.commit()
    conn.close()

    ws_root = tmp_path / "proj"
    ws_root.mkdir()
    (ws_root / ".mcp.json").write_text('{"env": {"ANTHROPIC_API_KEY": "test_dummy"}}', encoding="utf-8")

    bak_root = tmp_path / "backups"
    res = uninstaller.apply_uninstall(
        backup_root=bak_root,
        home=fake_home,
        platform_name="linux",
        workspace_roots=[ws_root],
        purge_all_claude_dir=True,
        purge_env_overrides=True,
        use_os_trash=False,
        allow_running_processes=True,
    )
    assert not hidden_claude.exists()
    assert not jb_plug.exists()
    assert not zed_ext.exists()
    # Remote state.vscdb key scrubbed cleanly
    conn2 = sqlite3.connect(str(vsc_srv))
    assert conn2.execute("SELECT COUNT(*) FROM ItemTable").fetchone()[0] == 0
    conn2.close()
    # .mcp.json auth key scrubbed cleanly
    mcp_after = json.loads((ws_root / ".mcp.json").read_text(encoding="utf-8"))
    assert "ANTHROPIC_API_KEY" not in (mcp_after.get("env") or {})

    # Backups purge removes plaintext backup folders cleanly
    listed = backup.list_backup_runs(bak_root)
    assert listed["run_count"] >= 1
    purged = backup.purge_backup_runs(bak_root, apply=True)
    assert purged["removed_count"] >= 1
    assert backup.list_backup_runs(bak_root)["run_count"] == 0


def test_v100_probes_asn_and_unix_scripts_python39_safe(tmp_path: Path) -> None:
    for provider in ("Contabo GmbH", "DMIT Cloud Services", "RackNerd LLC", "Mullvad VPN", "NordVPN"):
        assert probes.classify_asn_org(provider) == "datacenter_suspected"
    assert probes.classify_asn_org("Comcast Cable Communications", hosting_flag=True) == "datacenter_suspected"
    assert probes.classify_asn_org("Comcast Cable Communications") == "isp_or_residential"

    # Verify the exact python3 inline parser inside pf-guard.sh & nft-guard.sh executes cleanly on Python 3.9+!
    root = Path(__file__).resolve().parent.parent
    hops_file = tmp_path / "first-hops.private.json"
    hops_file.write_text(
        json.dumps([{"address": "203.0.113.10", "port": 1080, "protocol": "TCP"}]),
        encoding="utf-8",
    )
    for rel in ("scripts/macos/pf-guard.sh", "scripts/linux/nft-guard.sh"):
        text = (root / rel).read_text(encoding="utf-8")
        assert "refresh-tun" in text if "pf-guard" in rel else "icmpv6 accept" in text
        assert 'Malformed --first-hop' in text
        marker = "python3 -c '"
        idx = text.index(marker) + len(marker)
        end = text.index("'", idx)
        snippet = text[idx:end]
        proc = subprocess.run([sys.executable, "-c", snippet, str(hops_file)], capture_output=True, text=True, timeout=10)
        assert proc.returncode == 0, f"{rel} python3 snippet failed: {proc.stderr}"
        assert proc.stdout.strip() == "203.0.113.10:1080/tcp"
