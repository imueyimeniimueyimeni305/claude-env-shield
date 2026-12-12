"""Regression tests verifying all 14 real-world bugs discovered during full-repo audit."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import threading
import urllib.error
import urllib.request

import pytest

from claude_env_shield.app_direct import AppDirectLimits, AppDirectPolicy, TrustedBinary
from claude_env_shield.app_direct_learner import run_learning_cycle
from claude_env_shield.backup import BackupTransaction, sha256_file
from claude_env_shield.browser_ops import audit_claude_browser_site_data
from claude_env_shield.browser_sqlite import clean_browser_sqlite_traces
from claude_env_shield.clash_client import ClashClient
from claude_env_shield.clash_patcher import build_hardening_js_block, inject_js_hardening_block
from claude_env_shield.guard_config import build_guard_plan
from claude_env_shield.identity import save_identity_slot, switch_identity_slot
from claude_env_shield.uninstaller import apply_uninstall, audit_uninstall
from claude_env_shield.web_ui import start_dashboard_server


def test_wal_mode_sqlite_checkpoint_persists_deletions_and_edge_favicons(tmp_path: Path) -> None:
    """Deletions on WAL-mode Firefox places.sqlite & Chrome Favicons must survive WAL removal."""
    home = tmp_path / "home"
    ff_prof = home / "AppData" / "Roaming" / "Mozilla" / "Firefox" / "Profiles" / "wal.default"
    ff_prof.mkdir(parents=True)
    places = ff_prof / "places.sqlite"
    conn = sqlite3.connect(str(places))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT)")
    conn.execute("CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER)")
    conn.execute("INSERT INTO moz_places VALUES (1, 'https://claude.ai:443/chat')")
    conn.execute("INSERT INTO moz_places VALUES (2, 'https://claude.ai?ref=home')")
    conn.execute("INSERT INTO moz_places VALUES (3, 'https://github.com/org/repo')")
    conn.execute("INSERT INTO moz_historyvisits VALUES (10, 1)")
    conn.execute("INSERT INTO moz_historyvisits VALUES (11, 3)")
    conn.commit()
    conn.close()

    # Edge Favicons DB + Edge IndexedDB site storage
    edge_prof = home / "AppData" / "Local" / "Microsoft" / "Edge" / "User Data" / "Default"
    (edge_prof / "IndexedDB" / "https_claude.ai_0.indexeddb.leveldb").mkdir(parents=True)
    fav = edge_prof / "Favicons"
    conn2 = sqlite3.connect(str(fav))
    conn2.execute("PRAGMA journal_mode=WAL")
    conn2.execute("CREATE TABLE icon_mapping (id INTEGER PRIMARY KEY, page_url TEXT)")
    conn2.execute("INSERT INTO icon_mapping VALUES (1, 'https://claude.ai/new')")
    conn2.execute("INSERT INTO icon_mapping VALUES (2, 'https://docs.python.org/3/')")
    conn2.commit()
    conn2.close()

    # Edge site-data audit must also discover Edge IndexedDB
    site_aud = audit_claude_browser_site_data(home=home, platform_name="win32")
    assert any(h["browser"] == "edge" for h in site_aud["hits"])

    res = clean_browser_sqlite_traces(
        backup_root=tmp_path / "backups",
        home=home,
        platform_name="win32",
        use_os_trash=False,
        allow_running_browsers=True,
    )
    assert res["total_deleted_rows"] == 3

    # Reopen primary files directly (no -wal/-shm) and prove WAL was checkpointed!
    assert not places.with_name("places.sqlite-wal").exists()
    c1 = sqlite3.connect(str(places))
    urls = [r[0] for r in c1.execute("SELECT url FROM moz_places").fetchall()]
    c1.close()
    assert urls == ["https://github.com/org/repo"]

    c2 = sqlite3.connect(str(fav))
    fav_urls = [r[0] for r in c2.execute("SELECT page_url FROM icon_mapping").fetchall()]
    c2.close()
    assert fav_urls == ["https://docs.python.org/3/"]


def test_clash_patcher_handles_const_main_strips_direct_and_adds_listener() -> None:
    """`const main = (config) => ...` must wrap without TypeError, strip DIRECT, and add :7898."""
    orig = (
        "const main = (config) => ({\n"
        "  ...config,\n"
        "  'proxy-groups': [{ name: 'Residential-Exit', type: 'select', proxies: ['Res-1', 'DIRECT'] }],\n"
        "  rules: ['GEOIP,CN,DIRECT', 'GEOIP,LAN,DIRECT', 'MATCH,Residential-Exit'],\n"
        "});\n"
    )
    block = build_hardening_js_block(
        residential_group="Residential-Exit",
        upstream_group="Upstream-Relay",
        management_ips=["198.51.100.7"],
        app_direct_paths=[r"C:\Apps\Weixin.exe"],
        listener_port=7898,
    )
    patched = inject_js_hardening_block(orig, block)
    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js not installed")

    harness = (
        "const vm = require('vm');\n"
        "const ctx = {};\n"
        "vm.createContext(ctx);\n"
        "vm.runInContext(process.env.SRC, ctx);\n"
        "const out = ctx.main({ proxies: [{ name: 'Up-1', server: '203.0.113.10', port: 443 }] });\n"
        "console.log(JSON.stringify(out));\n"
    )
    proc = subprocess.run(
        [node, "-e", harness],
        env={**os.environ, "SRC": patched},
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout)
    res_grp = next(g for g in out["proxy-groups"] if g["name"] == "Residential-Exit")
    assert res_grp["proxies"] == ["Res-1"]
    assert any(l["port"] == 7898 and l["proxy"] == "Residential-Exit" for l in out["listeners"])
    assert "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,claude.ai)),REJECT" in out["rules"]
    assert "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT" in out["rules"]
    assert r"PROCESS-PATH,C:\Apps\Weixin.exe,DIRECT" in out["rules"]
    assert out["rules"].index("DOMAIN-SUFFIX,claude.ai,Residential-Exit") < out["rules"].index(r"PROCESS-PATH,C:\Apps\Weixin.exe,DIRECT")
    assert out["rules"].index(r"PROCESS-PATH,C:\Apps\Weixin.exe,DIRECT") < out["rules"].index("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT")
    assert "GEOIP,CN,DIRECT" in out["rules"]
    assert out["rules"].index("DOMAIN-SUFFIX,claude.ai,Residential-Exit") < out["rules"].index("GEOIP,CN,DIRECT")


def test_guard_plan_does_not_exhaust_generator_iterables() -> None:
    cfg = {
        "proxies": [{"name": "Up", "type": "socks5", "server": "203.0.113.10", "port": 1080}],
        "proxy-groups": [{"name": "Residential-Exit", "type": "select", "proxies": ["Res-1", "DIRECT"]}],
        "dns": {"enable": True, "nameserver": ["192.0.2.53"]},
        "rules": ["GEOIP,CN,DIRECT", "MATCH,Residential-Exit"],
    }
    plan = build_guard_plan(
        cfg,
        management_ips=(ip for ip in ["198.51.100.5"]),
        app_direct_ips=(ip for ip in ["192.0.2.88"]),
    )
    assert plan["management_count"] == 1
    assert plan["app_direct_count"] == 1
    assert "198.51.100.5/32" in plan["hardened_config"]["tun"]["route-exclude-address"]
    assert plan["hardened_config"]["proxy-groups"][0]["proxies"] == ["Res-1"]
    assert any(l["port"] == 7898 for l in plan["hardened_config"]["listeners"])


def test_learner_polls_live_http_logs_stream_and_enforces_hourly_cap(tmp_path: Path) -> None:
    """Learner must capture first-dial WSAEACCES events from live Mihomo /logs stream."""
    wx = tmp_path / "Weixin.exe"
    wx.write_bytes(b"wechat-bin")
    pol_path = tmp_path / "policy.json"
    pol = AppDirectPolicy(
        trusted_binaries=[TrustedBinary(name="Weixin.exe", full_path=str(wx), sha256=sha256_file(wx))],
        limits=AppDirectLimits(max_per_batch=16, max_per_hour=1),
    )
    pol.save(pol_path)

    import ipaddress as _ipa
    ip_a = str(_ipa.IPv4Address((93 << 24) | (184 << 16) | (216 << 8) | 44))
    ip_b = str(_ipa.IPv4Address((93 << 24) | (184 << 16) | (216 << 8) | 45))
    log_payload = json.dumps(
        {
            "type": "warning",
            "payload": (
                f"[TCP] dial DIRECT (match ProcessPath/{wx}) 198.18.0.1:50000(Weixin.exe) --> "
                f"example.com:443 error: dial tcp {ip_a}:443: connectex: "
                "An attempt was made to access a socket in a way forbidden by its access permissions."
            ),
        }
    ) + "\n"

    class MockMihomo(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_GET(self):
            if self.path.startswith("/connections"):
                body = b'{"connections":[]}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path.startswith("/logs"):
                # Serve using HTTP/1.1 Transfer-Encoding: chunked just like real Mihomo /logs!
                raw = log_payload.encode("utf-8")
                self.protocol_version = "HTTP/1.1"
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                self.wfile.write(f"{len(raw):x}\r\n".encode("ascii") + raw + b"\r\n0\r\n\r\n")

    srv = HTTPServer(("127.0.0.1", 0), MockMihomo)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        client = ClashClient(http_controller=f"127.0.0.1:{port}")
        rt = tmp_path / "clash-verge.yaml"
        rt.write_text("mixed-port: 7897\n", encoding="utf-8")

        st1 = run_learning_cycle(
            policy_path=pol_path,
            runtime_yaml=rt,
            first_hop_ips=["203.0.113.10"],
            poll_logs=True,
            log_burst_seconds=0.5,
            client=client,
        )
        assert st1["state"] == "running"
        assert st1["accepted_new_tuples"] == 1
        assert AppDirectPolicy.load(pol_path).endpoints[0]["address"] == ip_a

        # Second cycle adding another IP within same hour must pause due to max_per_hour=1!
        st2 = run_learning_cycle(
            policy_path=pol_path,
            runtime_yaml=rt,
            first_hop_ips=["203.0.113.10"],
            extra_log_events=[
                {
                    "type": "warning",
                    "payload": (
                        f"[TCP] dial DIRECT (match ProcessPath/{wx}) 198.18.0.1:50001(Weixin.exe) --> "
                        f"example.org:443 error: dial tcp {ip_b}:443: connectex: "
                        "An attempt was made to access a socket in a way forbidden by its access permissions."
                    ),
                }
            ],
            client=client,
        )
        assert st2["state"] == "paused"
        assert st2["reason"] == "hourly_limit_exceeded"
    finally:
        srv.shutdown()
        srv.server_close()


def test_identity_overwrite_backs_up_and_isolates_ant_did(tmp_path: Path) -> None:
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude.json").write_text('{"userID": "u1"}', encoding="utf-8")
    (home / ".claude" / "ant-did").write_text("did-slot-a", encoding="utf-8")

    save_identity_slot("slot-a", home=home)
    # Overwrite must back up previous slot into ~/.ces-backups instead of hard-deleting
    save_identity_slot("slot-a", home=home, overwrite=True)
    assert any(p.name.startswith("ces-identity-overwrite-slot-a") for p in (home / ".ces-backups").iterdir())

    # Save slot-b without ant-did, then switch -> live ant-did must be cleared (no bleed!)
    (home / ".claude" / "ant-did").unlink()
    (home / ".claude.json").write_text('{"userID": "u2"}', encoding="utf-8")
    save_identity_slot("slot-b", home=home)

    switch_identity_slot("slot-a", home=home, allow_running_claude=True)
    assert (home / ".claude" / "ant-did").read_text(encoding="utf-8") == "did-slot-a"

    switch_identity_slot("slot-b", home=home, allow_running_claude=True)
    assert not (home / ".claude" / "ant-did").exists()


def test_uninstall_catches_corrupted_json_and_proxy_logs_and_webui_bad_triage_code(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(parents=True)
    corrupted = home / ".claude.json.corrupted.170000"
    corrupted.write_text("{broken", encoding="utf-8")
    log_dir = home / ".config" / "clash-verge" / "logs"
    log_dir.mkdir(parents=True)
    lf = log_dir / "service.log"
    lf.write_text("log line", encoding="utf-8")

    aud = audit_uninstall(home=home, platform_name="linux", check_processes=False)
    assert str(corrupted) in aud["claude_json_backups"]
    assert str(lf) in aud["proxy_log_files"]

    res = apply_uninstall(
        backup_root=tmp_path / "backups",
        home=home,
        platform_name="linux",
        include_proxy_logs=True,
        use_os_trash=False,
        allow_running_processes=True,
    )
    assert not corrupted.exists()
    assert not lf.exists()
    assert any(a["category"] == "proxy-logs" for a in res["actions"])

    # BackupTransaction same-second uniqueness
    tx1 = BackupTransaction(tmp_path / "same", label="dup")
    tx1.ensure_dirs()
    tx2 = BackupTransaction(tmp_path / "same", label="dup")
    assert tx1.run_dir != tx2.run_dir

    # Web UI invalid ?code=abc must return clean 400 JSON instead of 500
    srv = start_dashboard_server(port=0, home=home)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/api/triage?code=abc", timeout=5)
        assert exc_info.value.code == 400
    finally:
        srv.shutdown()
        srv.server_close()


def test_v060_msix_ide_globalstorage_claude_21x_fields_and_persistent_env(tmp_path: Path) -> None:
    """Verify MSIX Packages\\Claude_*, IDE globalStorage, Claude Code 2.1.x fields/daemon, and shell RC env audit."""
    home = tmp_path / "home"
    claude_dir = home / ".claude"
    (claude_dir / "sessions").mkdir(parents=True)
    (claude_dir / "sessions" / "s1.json").write_text("{}", encoding="utf-8")
    (claude_dir / "daemon").mkdir(parents=True)
    (claude_dir / "daemon-auth-status.json").write_text('{"authed": true}', encoding="utf-8")
    (claude_dir / "plugins").mkdir(parents=True)
    (claude_dir / "plugins" / "my-plugin.json").write_text("{}", encoding="utf-8")
    (claude_dir / "keybindings.json").write_text("{}", encoding="utf-8")

    # Claude Code 2.1.x real ~/.claude.json account/org/usage tracking keys
    (home / ".claude.json").write_text(
        json.dumps(
            {
                "theme": "dark",
                "userID": "u-1",
                "passesLastSeenByOrg": {"org-abc": 123},
                "orgModelDefaultCache": {"org-abc": "sonnet"},
                "claudeCodeFirstTokenDate": "2026-01-01",
                "cachedUsageUtilization": {"pct": 42},
            }
        ),
        encoding="utf-8",
    )

    # Windows MSIX Claude Desktop package + VS Code globalStorage
    msix = home / "AppData" / "Local" / "Packages" / "Claude_pzs8sxrjxfjjc"
    (msix / "LocalCache" / "Roaming" / "Claude").mkdir(parents=True)
    (msix / "LocalCache" / "Roaming" / "Claude" / "state.db").write_bytes(b"msix")
    ide_gs = home / "AppData" / "Roaming" / "Code" / "User" / "globalStorage" / "anthropic.claude-code"
    ide_gs.mkdir(parents=True)
    (ide_gs / "cache.json").write_text("{}", encoding="utf-8")

    # Persistent shell profile with ANTHROPIC_BASE_URL
    (home / ".bashrc").write_text("export ANTHROPIC_BASE_URL=https://relay.example.com\n", encoding="utf-8")

    aud = audit_uninstall(home=home, platform_name="win32", check_processes=False)
    assert str(msix) in aud["desktop_and_vm_caches"]
    assert any(e["kind"] == "globalStorage" and e["name"] == "anthropic.claude-code" for e in aud["ide_extensions"])
    assert "passesLastSeenByOrg" in aud["claude_json_identity_fields"]
    assert "claudeCodeFirstTokenDate" in aud["claude_json_identity_fields"]
    assert any(
        item["source"] == "shell_profile" and "ANTHROPIC_BASE_URL" in item["variables"]
        for item in aud["persistent_env_overrides"]
    )

    apply_uninstall(
        backup_root=tmp_path / "backups",
        home=home,
        platform_name="win32",
        use_os_trash=False,
        allow_running_processes=True,
    )
    assert not msix.exists()
    assert not ide_gs.exists()
    assert not (claude_dir / "daemon-auth-status.json").exists()
    assert not (claude_dir / "sessions").exists()
    # User assets (plugins, keybindings.json, harmless theme pref) MUST stay intact!
    assert (claude_dir / "plugins" / "my-plugin.json").is_file()
    assert (claude_dir / "keybindings.json").is_file()
    scrubbed = json.loads((home / ".claude.json").read_text(encoding="utf-8"))
    assert scrubbed == {"theme": "dark"}


def test_v060_domain_hop_opt_in_and_service_exe_parser(tmp_path: Path) -> None:
    from claude_env_shield.app_direct_learner import _extract_exe_from_commandline

    cfg = {
        "proxies": [{"name": "UpDomain", "type": "vmess", "server": "node.example.com", "port": 443}],
        "proxy-groups": [{"name": "Residential-Exit", "type": "select", "proxies": ["Res-1"]}],
        "rules": ["MATCH,Residential-Exit"],
    }
    # Default MUST reject domain-based first hop
    with pytest.raises(ValueError, match="domain name"):
        build_guard_plan(cfg)

    # Explicit opt-in resolves via provided resolver into pinned /32 IPv4
    plan = build_guard_plan(
        cfg,
        resolve_domain_hops=True,
        resolver=lambda host: ["203.0.113.55"],
    )
    assert plan["first_hops"][0]["address"] == "203.0.113.55"
    assert plan["first_hops"][0]["resolved_from_domain"] is True

    # Windows service PathName parser handles quoted paths with flags
    svc_exe = tmp_path / "ToDesk_Service.exe"
    svc_exe.write_bytes(b"svc")
    parsed = _extract_exe_from_commandline(f'"{svc_exe}" -service -run')
    assert parsed == svc_exe


def test_final_pass_reconcile_existing_dns_drift_and_project_session_scrub(tmp_path: Path) -> None:
    """Verify firewall reconciliation for pre-existing tuples, DNS leak drift flags, and nested projects scrub."""
    from claude_env_shield.clash_client import inspect_clash_runtime_state
    from claude_env_shield.cleanup import scrub_claude_json_fields

    # 1. Nested projects.*.lastSessionId scrubbed while harmless trust flag survives
    cleaned, removed = scrub_claude_json_fields(
        {
            "theme": "dark",
            "projects": {
                "/repo/a": {
                    "hasTrustDialogAccepted": True,
                    "lastSessionId": "sess-old-123",
                    "lastCost": 1.23,
                }
            },
        }
    )
    assert any(r.startswith("projects.*.lastSessionId") for r in removed)
    assert cleaned["projects"]["/repo/a"] == {"hasTrustDialogAccepted": True}

    # 2. Clash DNS posture flags ipv6=true, unpinned plaintext DNS, and non-empty nameserver-policy
    rt = tmp_path / "clash-verge.yaml"
    rt.write_text(
        "tun:\n  enable: true\n  auto-route: true\n"
        "dns:\n  ipv6: true\n  nameserver:\n    - 1.1.1.1\n  nameserver-policy:\n    'geosite:cn': 1.1.1.1\n",
        encoding="utf-8",
    )
    st = inspect_clash_runtime_state(runtime_yaml=rt, expected_listener_port=None)
    assert "dns_ipv6_enabled_leak_risk" in st["drift_findings"]
    assert "dns_plaintext_or_unpinned_nameserver" in st["drift_findings"]
    assert "dns_nameserver_policy_split_risk" in st["drift_findings"]

    # 3. reconcile_existing=True syncs pre-existing endpoints even when 0 new connections arrive
    wx = tmp_path / "Weixin.exe"
    wx.write_bytes(b"bin")
    pol_path = tmp_path / "pol.json"
    pol = AppDirectPolicy(
        trusted_binaries=[TrustedBinary(name="Weixin.exe", full_path=str(wx), sha256=sha256_file(wx))],
        endpoints=[{"address": "8.8.8.8", "port": 443, "protocol": "TCP", "process_name": "Weixin.exe"}],
    )
    pol.save(pol_path)

    synced_calls = []

    class EmptyClient:
        def get_connections(self):
            return {"connections": []}

    def fake_fw(**kwargs):
        synced_calls.append(kwargs)
        return {"firewall_updated": True, "added_rules": len(kwargs["new_tuples"])}

    res = run_learning_cycle(
        policy_path=pol_path,
        runtime_yaml=rt,
        first_hop_ips=["203.0.113.10"],
        core_exe_path=r"C:\Program Files\Clash Verge\verge-mihomo.exe",
        apply_firewall=True,
        reconcile_existing=True,
        client=EmptyClient(),
        firewall_applier=fake_fw,
    )
    assert res["firewall_synced"] is True
    assert len(synced_calls) == 1
    assert synced_calls[0]["new_tuples"][0].address == "8.8.8.8"


