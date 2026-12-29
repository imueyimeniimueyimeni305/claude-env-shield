"""Regression tests for v1.5.2 real-world field hardening fixes:
1. Windows Scheduled Task ACL audit pure-write bitmask (never flagging Users:(RX) via composite Modify).
2. Admin Windows Firewall ActiveStore audit fast inbound filter + graceful registry fallback on timeout.
3. Blackout-proof `direct-nameserver` when domestic DIRECT rules are preserved (YAML + Node.js JS wrapper).
4. Mihomo hot-reload redacted HTTP error details, automatic `{"payload": ...}` fallback on HTTP 400,
   and sibling `config.yaml` controller discovery.
5. Case-insensitive PROCESS-NAME deduplication in JS wrapper & `--randomize-listener-port` (keeping mixed-port).
6. `replicate-protection.ps1` `-SkipClashHarden`, `-CleanBrowserResidues`, security suite warning & full location check.
"""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any, Dict, List

import pytest
import yaml

from claude_env_shield import __version__
from claude_env_shield.clash_client import ClashClient
from claude_env_shield.clash_patcher import (
    build_hardening_js_block,
    hot_harden_clash_verge,
    inject_js_hardening_block,
)
from claude_env_shield.env_check import inspect_windows_firewall_guard
from claude_env_shield.guard_config import (
    DEFAULT_DIRECT_DOH_SERVERS,
    harden_clash_config,
    harden_clash_dns_config_yaml,
)


def test_version_at_least_1_5_2() -> None:
    parts = tuple(int(p) for p in __version__.split(".")[:3])
    assert parts >= (1, 5, 2)


def test_direct_nameserver_preserved_for_domestic_direct_and_empty_in_strict_mode() -> None:
    base_cfg = {
        "mixed-port": 7897,
        "allow-lan": False,
        "proxies": [{"name": "Home-US", "type": "vless", "server": "198.51.100.10", "port": 443, "udp": False}],
        "proxy-groups": [{"name": "Residential-Exit", "type": "select", "proxies": ["Home-US"]}],
        "rules": ["PROCESS-NAME,Weixin.exe,DIRECT", "DOMAIN-SUFFIX,baidu.com,DIRECT", "MATCH,Residential-Exit"],
    }

    # Default unified mode (preserve_custom_domestic_direct=True): domestic DIRECT uses encrypted direct-nameserver
    unified = harden_clash_config(
        base_cfg,
        residential_group="Residential-Exit",
        upstream_group=None,
        preserve_custom_domestic_direct=True,
    )
    assert unified["dns"]["direct-nameserver"] == list(DEFAULT_DIRECT_DOH_SERVERS)
    assert unified["dns"]["direct-nameserver-follow-policy"] is False
    assert unified["dns"]["nameserver-policy"] == {}
    assert all("#Residential-Exit" in s for s in unified["dns"]["nameserver"])
    assert any("223.5.5.5" in s for s in unified["dns"]["proxy-server-nameserver"])

    # Strict zero-CN mode (preserve_custom_domestic_direct=False): direct-nameserver cleared
    strict = harden_clash_config(
        base_cfg,
        residential_group="Residential-Exit",
        upstream_group=None,
        preserve_custom_domestic_direct=False,
    )
    assert strict["dns"]["direct-nameserver"] == []

    # Standalone dns_config.yaml helper
    dns_only = harden_clash_dns_config_yaml({"ipv6": True, "listen": "0.0.0.0:1053"})
    assert dns_only["direct-nameserver"] == list(DEFAULT_DIRECT_DOH_SERVERS)
    assert dns_only["listen"] == "127.0.0.1:1053"
    dns_strict = harden_clash_dns_config_yaml({}, preserve_domestic_direct_dns=False)
    assert dns_strict["direct-nameserver"] == []


@pytest.mark.skipif(not shutil.which("node"), reason="Node.js required to execute Clash JS override")
def test_js_override_populates_direct_nameserver_and_deduplicates_process_names() -> None:
    block = build_hardening_js_block(
        residential_group="Residential-Exit",
        upstream_group=None,
        listener_port=28798,
        preserve_custom_domestic_direct=True,
    )
    js_code = inject_js_hardening_block("function main(config) { return config; }\n", block)
    sample_cfg = {
        "mixed-port": 7897,
        "allow-lan": False,
        "proxies": [{"name": "Home-US", "type": "vless", "server": "198.51.100.10", "port": 443, "udp": False}],
        "proxy-groups": [{"name": "Residential-Exit", "type": "select", "proxies": ["Home-US"]}],
        "rules": [
            "PROCESS-NAME,Weixin.exe,DIRECT",
            "PROCESS-NAME,weixin.exe,DIRECT",
            "PROCESS-NAME,WEIXIN.EXE,DIRECT",
            "PROCESS-NAME,DingTalk.exe,DIRECT",
            "DOMAIN-SUFFIX,baidu.com,DIRECT",
            "MATCH,Residential-Exit",
        ],
    }
    runner = (
        "const vm=require('vm');"
        "const ctx={}; vm.createContext(ctx);"
        "vm.runInContext(process.argv[1], ctx);"
        "const out = ctx.main(JSON.parse(process.argv[2]));"
        "process.stdout.write(JSON.stringify(out));"
    )
    proc = subprocess.run(
        ["node", "-e", runner, js_code, json.dumps(sample_cfg)],
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    )
    out = json.loads(proc.stdout)
    assert out["dns"]["direct-nameserver"] == list(DEFAULT_DIRECT_DOH_SERVERS)
    assert out["dns"]["nameserver-policy"] == {}
    weixin_rules = [r for r in out["rules"] if r.lower() == "process-name,weixin.exe,direct"]
    assert len(weixin_rules) == 1, f"Expected deduplicated Weixin.exe rule, got: {weixin_rules}"


def test_clash_client_format_http_error_redacts_ips_and_payload_fallback(tmp_path: Path) -> None:
    msg = ClashClient._format_http_error(
        400,
        json.dumps({"message": "invalid path near 203.0.113.42:443"}).encode("utf-8"),
        "Controller",
    )
    assert "HTTP 400" in msg
    assert "invalid path near [REDACTED_IP]:443" in msg
    assert "203.0.113.42" not in msg

    rt_yaml = tmp_path / "clash-verge.yaml"
    rt_yaml.write_text("mixed-port: 7897\nrules:\n  - MATCH,DIRECT\n", encoding="utf-8")

    calls: List[Dict[str, Any]] = []

    class _FakeClient(ClashClient):
        def request(self, method: str, path: str, payload: Any = None) -> Dict[str, Any]:
            calls.append({"method": method, "path": path, "payload": payload})
            if isinstance(payload, dict) and "path" in payload:
                raise RuntimeError("Controller returned HTTP 400: path not allowed")
            return {}

    fc = _FakeClient(http_controller="127.0.0.1:9097")
    fc.reload_config(rt_yaml)
    assert len(calls) == 2
    assert "path" in calls[0]["payload"]
    assert "payload" in calls[1]["payload"]
    assert "mixed-port: 7897" in calls[1]["payload"]["payload"]


def test_randomize_listener_port_preserves_mixed_port_and_sibling_controller(tmp_path: Path) -> None:
    clash_dir = tmp_path / "clash"
    clash_dir.mkdir()
    backup_root = tmp_path / "backups"
    (clash_dir / "config.yaml").write_text(
        yaml.safe_dump({"mixed-port": 7897, "external-controller": "127.0.0.1:9097"}),
        encoding="utf-8",
    )
    (clash_dir / "clash-verge.yaml").write_text(
        yaml.safe_dump(
            {
                "mixed-port": 7897,
                "allow-lan": False,
                "external-controller": "",
                "proxies": [{"name": "Home-US", "type": "vless", "server": "198.51.100.10", "port": 443}],
                "proxy-groups": [{"name": "Residential-Exit", "type": "select", "proxies": ["Home-US"]}],
                "rules": ["MATCH,Residential-Exit"],
            }
        ),
        encoding="utf-8",
    )

    reloaded_paths: List[Path] = []

    class _StubClient:
        def reload_config(self, p: Path) -> Dict[str, Any]:
            reloaded_paths.append(p)
            return {}

    res = hot_harden_clash_verge(
        clash_dir=clash_dir,
        backup_root=backup_root,
        residential_group="Residential-Exit",
        upstream_group=None,
        randomize_listener_port=True,
        skip_connectivity_check=True,
        apply=True,
        hot_reload=True,
        client=_StubClient(),  # type: ignore[arg-type]
    )
    assert res["mixed_port"] is None
    assert res["randomized_listener_port"] is True
    assert 18000 <= int(res["listener_port"]) <= 48999
    assert len(reloaded_paths) == 1

    rt_after = yaml.safe_load((clash_dir / "clash-verge.yaml").read_text(encoding="utf-8"))
    assert rt_after["mixed-port"] == 7897
    assert any(l.get("port") == res["listener_port"] for l in rt_after.get("listeners") or [])


def test_admin_firewall_guard_falls_back_to_registry_on_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    import claude_env_shield.env_check as ec

    monkeypatch.setattr(ec.sys, "platform", "win32")
    monkeypatch.setattr(ec, "_is_windows_admin", lambda: True)

    def _boom(*args: Any, **kwargs: Any) -> str:
        raise subprocess.TimeoutExpired(cmd="powershell", timeout=20)

    monkeypatch.setattr(ec, "_run_ps", _boom)
    monkeypatch.setattr(
        ec,
        "_inspect_windows_firewall_registry_non_admin",
        lambda ipv6_rule_name="CES-Block-Public-IPv6-Direct": {
            "available": True,
            "guard_mode": "claude-scoped",
            "ipv6_block_active": True,
            "claude_guard_active": True,
            "ipv4_claude_isolation_active": True,
        },
    )
    res = inspect_windows_firewall_guard()
    assert res["available"] is True
    assert res["guard_mode"] == "claude-scoped"
    assert res["detected_via"] == "persistent_registry_admin_fallback"
    assert res["admin_active_store_error"] == "TimeoutExpired"


def test_windows_task_acl_bitmask_excludes_composite_modify() -> None:
    env_check_src = (
        Path(__file__).resolve().parents[1] / "src" / "claude_env_shield" / "env_check.py"
    ).read_text(encoding="utf-8")
    assert "FileSystemRights]::Modify" not in env_check_src
    assert "FileSystemRights]::WriteData" in env_check_src

    if sys.platform == "win32":
        # Verify in live .NET / PowerShell that ReadAndExecute does NOT match our pure write bitmask,
        # while Modify / Write DO match!
        ps_test = (
            "$m = [int]([Security.AccessControl.FileSystemRights]::Write "
            "-bor [Security.AccessControl.FileSystemRights]::WriteData "
            "-bor [Security.AccessControl.FileSystemRights]::AppendData "
            "-bor [Security.AccessControl.FileSystemRights]::WriteExtendedAttributes "
            "-bor [Security.AccessControl.FileSystemRights]::WriteAttributes "
            "-bor [Security.AccessControl.FileSystemRights]::Delete "
            "-bor [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles "
            "-bor [Security.AccessControl.FileSystemRights]::ChangePermissions "
            "-bor [Security.AccessControl.FileSystemRights]::TakeOwnership); "
            "$rx = [int][Security.AccessControl.FileSystemRights]::ReadAndExecute; "
            "$mod = [int][Security.AccessControl.FileSystemRights]::Modify; "
            "Write-Output (($rx -band $m) -eq 0); "
            "Write-Output (($mod -band $m) -ne 0)"
        )
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", ps_test],
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        )
        lines = [l.strip() for l in proc.stdout.splitlines() if l.strip()]
        assert lines == ["True", "True"], f"Unexpected bitmask evaluation: {lines}"


def test_replicate_protection_ps1_has_v152_switches_and_security_suite_reminder() -> None:
    ps1 = (
        Path(__file__).resolve().parents[1] / "scripts" / "windows" / "replicate-protection.ps1"
    ).read_text(encoding="utf-8")
    assert "[switch]$SkipClashHarden" in ps1
    assert "[switch]$CleanBrowserResidues" in ps1
    assert "running_security_suites" in ps1
    assert "lfsvc_start_type" in ps1
