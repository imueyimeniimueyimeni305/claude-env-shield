"""v1.3.7 regression tests: Mainland China DNS deadlock fix, post-apply instant rollback
self-tests, and all 6 macOS/cross-platform forensic deep-uninstall blindspot closures.
"""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import sqlite3
import subprocess

import pytest
import yaml

from claude_env_shield import (
    __version__,
    ban_ledger,
    browser_ops,
    browser_sqlite,
    clash_patcher,
    cli,
    guard_config,
    privacy,
    probes,
    uninstaller,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _eval_js_main(js_path: Path, input_cfg: dict) -> dict:
    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js not available")
    script = (
        "const fs=require('fs'),vm=require('vm');"
        "const code=fs.readFileSync(process.argv[1],'utf8');"
        "const ctx={};vm.createContext(ctx);vm.runInContext(code,ctx);"
        "console.log(JSON.stringify(ctx.main(JSON.parse(process.argv[2]))));"
    )
    proc = subprocess.run(
        [node, "-e", script, str(js_path), json.dumps(input_cfg)],
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    )
    return json.loads(proc.stdout)


def test_v137_part_a_china_bootstrap_doh_and_firewall_self_test_invariants(tmp_path: Path) -> None:
    assert tuple(int(x) for x in __version__.split(".")[:3]) >= (1, 3, 7)

    # CLI exposes --skip-connectivity-check on clash-harden
    parser = cli.build_parser()
    ns = parser.parse_args(["clash-harden", "--skip-connectivity-check"])
    assert ns.skip_connectivity_check is True

    # Domain-based proxy node -> proxy-server-nameserver includes China-reachable DoH (223.5.5.5, doh.pub)
    # while user nameserver stays 100% overseas DoH pinned through proxy!
    cfg = {
        "mixed-port": 7897,
        "proxies": [{"name": "Node-1", "type": "vless", "server": "relay.example.com", "port": 443}],
        "proxy-groups": [
            {"name": "Upstream-Relay", "type": "select", "proxies": ["Node-1"]},
            {"name": "Residential-Exit", "type": "select", "proxies": ["Node-1"]},
        ],
        "rules": ["GEOIP,LAN,DIRECT", "MATCH,Residential-Exit"],
    }
    hard = guard_config.harden_clash_config(
        cfg, residential_group="Residential-Exit", upstream_group="Upstream-Relay"
    )
    assert "https://223.5.5.5/dns-query" in hard["dns"]["proxy-server-nameserver"]
    assert "https://doh.pub/dns-query" in hard["dns"]["proxy-server-nameserver"]
    assert all("#" not in s for s in hard["dns"]["proxy-server-nameserver"])
    assert "https://223.5.5.5/dns-query" in hard["dns"]["default-nameserver"]
    assert "https://doh.pub/dns-query" not in hard["dns"]["default-nameserver"]
    assert hard["dns"]["nameserver"] == [
        "https://1.1.1.1/dns-query#Upstream-Relay",
        "https://8.8.8.8/dns-query#Upstream-Relay",
    ]
    assert hard["dns"]["direct-nameserver"] == []

    # Verify identical bootstrap DoH inside JS override via Node VM
    js_block = clash_patcher.build_hardening_js_block(
        residential_group="Residential-Exit", upstream_group="Upstream-Relay"
    )
    js_file = tmp_path / "override.js"
    js_file.write_text("function main(config) { return config; }\n" + js_block, encoding="utf-8")
    js_out = _eval_js_main(js_file, cfg)
    assert "https://223.5.5.5/dns-query" in js_out["dns"]["proxy-server-nameserver"]
    assert "https://doh.pub/dns-query" in js_out["dns"]["proxy-server-nameserver"]
    assert "https://223.5.5.5/dns-query" in js_out["dns"]["default-nameserver"]
    assert js_out["dns"]["nameserver"] == [
        "https://1.1.1.1/dns-query#Upstream-Relay",
        "https://8.8.8.8/dns-query#Upstream-Relay",
    ]

    # Verify pf-guard.sh & nft-guard.sh carry instant desktop connectivity self-test + auto-rollback
    for rel in ("scripts/macos/pf-guard.sh", "scripts/linux/nft-guard.sh"):
        raw = (REPO_ROOT / rel).read_bytes()
        assert b"\r" not in raw
        text = raw.decode("utf-8")
        assert "run_desktop_curl_probe()" in text
        assert "--skip-self-test)" in text
        assert "PRE_CN_OK" in text
        assert "Instant connectivity self-test failed" in text


def test_v137_part_a_clash_harden_auto_rolls_back_when_post_reload_probe_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cdir = tmp_path / "clash_verge"
    cdir.mkdir()
    orig_yaml_text = yaml.safe_dump(
        {
            "mixed-port": 7897,
            "external-controller": "127.0.0.1:9097",
            "proxies": [{"name": "Node-1", "type": "ss", "server": "198.51.100.10", "port": 443}],
            "proxy-groups": [{"name": "Residential-Exit", "type": "select", "proxies": ["Node-1"]}],
            "rules": ["GEOIP,LAN,DIRECT", "MATCH,Residential-Exit"],
            "tun": {"enable": True, "auto-route": True},
        },
        sort_keys=False,
    )
    rt = cdir / "clash-verge.yaml"
    rt.write_text(orig_yaml_text, encoding="utf-8")

    reloads: list[str] = []

    class _FakeLiveCtl:
        def reload_config(self, p: Path):
            reloads.append(str(p))
            return {}

    monkeypatch.setattr(clash_patcher.ClashClient, "from_runtime_yaml", classmethod(lambda cls, p: _FakeLiveCtl()))
    monkeypatch.setattr(clash_patcher.time, "sleep", lambda *_: None)

    probe_calls = {"n": 0}

    def _fake_probe(proxy_url, timeout=4.0):
        probe_calls["n"] += 1
        if probe_calls["n"] == 1:
            return ("198.51.100.55", {"ok": True})  # Worked BEFORE harden!
        return (None, {"ok": False, "status": "timeout"})  # Broke AFTER reload!

    monkeypatch.setattr(probes, "probe_http_proxy_egress", _fake_probe)

    with pytest.raises(RuntimeError, match="automatically rolled back"):
        clash_patcher.hot_harden_clash_verge(
            clash_dir=cdir,
            backup_root=tmp_path / "backups",
            residential_group="Residential-Exit",
            upstream_group=None,
            apply=True,
            hot_reload=True,
        )

    # Original working YAML MUST be restored on disk AND live core reloaded twice (apply + rollback)!
    assert rt.read_text(encoding="utf-8") == orig_yaml_text
    assert len(reloads) == 2


def test_v137_part_b_all_six_uninstall_and_residue_audit_closures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "mac_home"
    app_sup = home / "Library" / "Application Support"

    # 1. All-browser NativeMessagingHosts (Arc, Brave, Vivaldi, Chrome Canary, Edge Beta)
    for rel_nmh in (
        app_sup / "Arc" / "User Data" / "NativeMessagingHosts" / "com.anthropic.claude_browser.json",
        app_sup / "BraveSoftware" / "Brave-Browser" / "NativeMessagingHosts" / "com.anthropic.claude_browser.json",
        app_sup / "Vivaldi" / "NativeMessagingHosts" / "com.anthropic.claude_browser.json",
        app_sup / "Google" / "Chrome Canary" / "NativeMessagingHosts" / "com.anthropic.claude_browser.json",
    ):
        rel_nmh.parent.mkdir(parents=True, exist_ok=True)
        rel_nmh.write_text('{"name":"com.anthropic.claude_browser"}\n', encoding="utf-8")

    nmh_hits = privacy.audit_native_messaging_hosts(home=home, platform_name="darwin")
    assert len(nmh_hits) == 4

    # 2. Electron embedded browser (Codex root + Partitions/web) surgical Claude-only SQLite + IndexedDB scrub!
    codex_root = app_sup / "Codex"
    codex_root.mkdir(parents=True, exist_ok=True)
    codex_cookies = codex_root / "Cookies"
    conn = sqlite3.connect(str(codex_cookies))
    try:
        conn.execute("CREATE TABLE cookies (host_key TEXT, name TEXT, value TEXT)")
        conn.execute("INSERT INTO cookies VALUES ('.claude.ai', 'sessionKey', 'secret-claude')")
        conn.execute("INSERT INTO cookies VALUES ('.openai.com', 'oai_session', 'keep-codex-login')")
        conn.commit()
    finally:
        conn.close()
    codex_idb = codex_root / "IndexedDB" / "https_claude.ai_0.indexeddb.leveldb"
    codex_idb.mkdir(parents=True, exist_ok=True)
    (codex_idb / "000001.ldb").write_bytes(b"claude-idb-data")

    codex_part_cookies = codex_root / "Partitions" / "webview" / "Network" / "Cookies"
    codex_part_cookies.parent.mkdir(parents=True, exist_ok=True)
    conn2 = sqlite3.connect(str(codex_part_cookies))
    try:
        conn2.execute("CREATE TABLE cookies (host_key TEXT, name TEXT, value TEXT)")
        conn2.execute("INSERT INTO cookies VALUES ('.anthropic.com', 'cf_clearance', 'drop-me')")
        conn2.execute("INSERT INTO cookies VALUES ('chatgpt.com', 'stay', 'keep-me')")
        conn2.commit()
    finally:
        conn2.close()

    sql_aud = browser_sqlite.audit_browser_sqlite_traces(home=home, platform_name="darwin")
    codex_profiles = [p for p in sql_aud["profiles"] if p["browser"] == "electron:codex"]
    assert len(codex_profiles) == 2
    assert sum(p["cookies"] for p in codex_profiles) == 2

    site_aud = browser_ops.audit_claude_browser_site_data(home=home, platform_name="darwin")
    assert any(h["browser"] == "electron:codex" and "claude.ai" in h["path"] for h in site_aud["hits"])

    # Clean ONLY Claude rows inside Codex -> openai.com & chatgpt.com MUST survive 100%!
    clean_res = browser_sqlite.clean_browser_sqlite_traces(
        backup_root=tmp_path / "bak_sql",
        home=home,
        platform_name="darwin",
        use_os_trash=False,
        allow_running_browsers=True,
    )
    assert clean_res["total_deleted_rows"] == 2
    with sqlite3.connect(str(codex_cookies)) as c_check:
        remaining = [r[0] for r in c_check.execute("SELECT host_key FROM cookies").fetchall()]
        assert remaining == [".openai.com"]
    with sqlite3.connect(str(codex_part_cookies)) as c_check2:
        remaining2 = [r[0] for r in c_check2.execute("SELECT host_key FROM cookies").fetchall()]
        assert remaining2 == ["chatgpt.com"]

    # 3. Leftover empty Node.js @anthropic-ai directory in nvm / bun / npm-global
    nvm_ant = home / ".nvm" / "versions" / "node" / "v22.12.0" / "lib" / "node_modules" / "@anthropic-ai"
    nvm_ant.mkdir(parents=True, exist_ok=True)
    bun_ant = home / ".bun" / "install" / "global" / "node_modules" / "@anthropic-ai"
    bun_ant.mkdir(parents=True, exist_ok=True)
    node_res = uninstaller.discover_node_anthropic_residues(home=home, platform_name="darwin")
    assert nvm_ant in node_res and bun_ant in node_res

    # 4. OS Trash lingering uninstall backups detected in audit_uninstall & preflight blocker
    trash_dir = home / ".Trash"
    trash_dir.mkdir(parents=True, exist_ok=True)
    (trash_dir / "ces-uninstall-20261214").mkdir()
    (trash_dir / "unrelated_photo.jpg").write_bytes(b"keep")
    trash_aud = uninstaller.audit_os_trash_claude_residues(home=home, platform_name="darwin")
    assert trash_aud["count"] == 1
    assert trash_aud["items"] == ["ces-uninstall-20261214"]

    # 5. Downloads Claude.dmg surfaced as manual_review ONLY and NEVER deleted by apply_uninstall!
    dl_dir = home / "Downloads"
    dl_dir.mkdir(parents=True, exist_ok=True)
    dmg = dl_dir / "Claude.dmg"
    dmg.write_bytes(b"installer-bytes")

    full_aud = uninstaller.audit_uninstall(home=home, platform_name="darwin", check_processes=False)
    assert str(nvm_ant) in full_aud["cli_caches"]
    assert full_aud["os_trash_residues"]["count"] == 1
    assert str(dmg) in full_aud["download_installers_manual_review"]

    uninstaller.apply_uninstall(
        backup_root=tmp_path / "bak_uninst",
        home=home,
        platform_name="darwin",
        use_os_trash=False,
        allow_running_processes=True,
    )
    assert not nvm_ant.exists()
    assert not bun_ant.exists()
    assert dmg.is_file()  # NEVER auto-deleted from ~/Downloads!

    # 6. macOS Keychain audit matches "acct" / "desc" / "svce" (e.g. Claude Safe Storage)
    fake_kc_out = (
        'keychain: "/Users/test/Library/Keychains/login.keychain-db"\n'
        '    "acct"<blob>="Claude Safe Storage"\n'
        '    "svce"<blob>="Claude Code-credentials"\n'
    )
    monkeypatch.setattr(
        privacy.subprocess,
        "run",
        lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, fake_kc_out, ""),
    )
    kc = privacy.audit_os_credential_store(platform_name="darwin")
    assert kc["entry_count"] == 2
    assert "Claude Safe Storage" in kc["target_labels"]
    assert "Claude Code-credentials" in kc["target_labels"]
