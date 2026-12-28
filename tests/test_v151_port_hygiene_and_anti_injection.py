"""Regression tests for v1.5.1:
- Well-known default proxy port exposure audit (`7890/7891/1080/10808/10809` -> `-8`, `7897/7898` -> 0-pt note)
- `pick_non_default_high_port()`, `harden_clash_config(..., mixed_port=...)`, JS override parity in real Node.js
- `hot_harden_clash_verge(..., randomize_ports=True)` + CLI auto-sync of settings.json & config.json
- Unsigned client-injection / spoofing mod detector (`NODE_OPTIONS --require`, `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `LiteLoaderCC`)
- Third-party `ANTHROPIC_BASE_URL` relay telemetry leak escalation (`third_party_relay_telemetry_leak_risk`, `-10` & preflight blocker)
- Offline ZH & EN HTML manuals include v1.5.1 port/injection/telemetry guidance.
"""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess

import pytest
import yaml

from claude_env_shield import __version__
from claude_env_shield.ban_ledger import _ADVISORY_DOCTOR_FINDINGS
from claude_env_shield.clash_client import inspect_clash_runtime_state
from claude_env_shield.clash_patcher import build_hardening_js_block, hot_harden_clash_verge
from claude_env_shield.cli import main as cli_main
from claude_env_shield.env_check import (
    inspect_client_injection_risks,
    inspect_local_proxy_port_exposure,
    run_doctor,
)
from claude_env_shield.guard_config import (
    ALL_WELL_KNOWN_PROXY_PORTS,
    HIGH_RISK_DEFAULT_PROXY_PORTS,
    harden_clash_config,
    pick_non_default_high_port,
)
from claude_env_shield.manual_gen import write_manual_html
from claude_env_shield.privacy import DEFAULT_CLAUDE_DENY_RULES, OFFICIAL_PRIVACY_ENV_FLAGS


REPO_ROOT = Path(__file__).resolve().parent.parent


def _setup_clean_home(tmp_path: Path, *, include_privacy: bool = True, extra_env: dict | None = None) -> Path:
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True, exist_ok=True)
    env_dict = dict(OFFICIAL_PRIVACY_ENV_FLAGS) if include_privacy else {}
    if extra_env:
        env_dict.update(extra_env)
    (home / ".claude" / "settings.json").write_text(
        json.dumps(
            {
                "env": env_dict,
                "permissions": {"deny": list(DEFAULT_CLAUDE_DENY_RULES)},
            }
        ),
        encoding="utf-8",
    )
    return home


def test_v151_version_consistency():
    assert __version__ == "1.5.1"
    plugin_json = json.loads((REPO_ROOT / "cage-plugin" / "claude-env-shield" / "plugin.json").read_text(encoding="utf-8"))
    assert plugin_json["version"] == "1.5.1"
    server_src = (REPO_ROOT / "cage-plugin" / "claude-env-shield" / "server.py").read_text(encoding="utf-8")
    assert '"version": "1.5.1"' in server_src


def test_v151_pick_non_default_high_port_and_yaml_js_parity():
    p1 = pick_non_default_high_port()
    p2 = pick_non_default_high_port(exclude=[p1])
    assert 18000 <= p1 <= 48999
    assert 18000 <= p2 <= 48999
    assert p1 != p2
    assert p1 not in ALL_WELL_KNOWN_PROXY_PORTS
    assert p2 not in ALL_WELL_KNOWN_PROXY_PORTS

    raw_cfg = {
        "port": 7890,
        "socks-port": 7891,
        "mixed-port": 7890,
        "mode": "rule",
        "proxies": [{"name": "Res1", "type": "socks5", "server": "198.51.100.10", "port": 1080, "udp": True}],
        "proxy-groups": [{"name": "ResGroup", "type": "select", "proxies": ["Res1"]}],
        "rules": ["MATCH,ResGroup"],
    }
    hardened = harden_clash_config(raw_cfg, residential_group="ResGroup", listener_port=28523, mixed_port=28522)
    assert hardened["mixed-port"] == 28522
    assert "port" not in hardened
    assert "socks-port" not in hardened
    assert any(l.get("port") == 28523 for l in hardened["listeners"])

    if shutil.which("node"):
        js_block = build_hardening_js_block(
            residential_group="ResGroup",
            listener_port=28523,
            mixed_port=28522,
        )
        harness = (
            "function main(config){ return config; }\n"
            + js_block
            + "\nconst out = main("
            + json.dumps(raw_cfg)
            + ");\nconsole.log(JSON.stringify({mixed: out['mixed-port'], port: out.port || null, "
            "socks: out['socks-port'] || null, listeners: out.listeners}));\n"
        )
        proc = subprocess.run(["node", "-e", harness], capture_output=True, text=True, check=True, timeout=10)
        js_out = json.loads(proc.stdout.strip())
        assert js_out["mixed"] == 28522
        assert js_out["port"] is None
        assert js_out["socks"] is None
        assert any(l.get("port") == 28523 for l in js_out["listeners"])


def test_v151_hot_harden_randomize_ports_and_cli_sync(tmp_path: Path, monkeypatch):
    home = _setup_clean_home(
        tmp_path,
        include_privacy=True,
        extra_env={"HTTP_PROXY": "http://127.0.0.1:7890", "HTTPS_PROXY": "http://127.0.0.1:7890"},
    )
    clash_dir = tmp_path / "clash"
    (clash_dir / "profiles").mkdir(parents=True)
    (clash_dir / "profiles" / "override.js").write_text("function main(config) { return config; }\n", encoding="utf-8")
    (clash_dir / "profiles.yaml").write_text(
        yaml.safe_dump({"current": "p1", "items": [{"uid": "p1", "option": {"script": "override"}}]}),
        encoding="utf-8",
    )
    (clash_dir / "clash-verge.yaml").write_text(
        yaml.safe_dump(
            {
                "port": 7890,
                "socks-port": 7891,
                "mixed-port": 7890,
                "mode": "rule",
                "proxies": [{"name": "Res1", "type": "socks5", "server": "198.51.100.10", "port": 1080, "udp": True}],
                "proxy-groups": [{"name": "ResGroup", "type": "select", "proxies": ["Res1"]}],
                "rules": ["MATCH,ResGroup"],
            }
        ),
        encoding="utf-8",
    )
    (clash_dir / "config.yaml").write_text(yaml.safe_dump({"mixed-port": 7890}), encoding="utf-8")

    # Save existing ~/.ces-state/config.json to verify CLI auto-sync
    state_dir = home / ".ces-state"
    state_dir.mkdir(parents=True)
    (state_dir / "config.json").write_text(
        json.dumps({"listener_port": 7898, "proxy_url": "http://127.0.0.1:7898"}),
        encoding="utf-8",
    )

    res = hot_harden_clash_verge(
        clash_dir=clash_dir,
        backup_root=tmp_path / "backups",
        residential_group="ResGroup",
        randomize_ports=True,
        apply=True,
        hot_reload=False,
    )
    assert res["mode"] == "apply"
    assert len(res["modified_files"]) >= 2
    assert res["randomized_ports"] is True
    mport = res["mixed_port"]
    lport = res["listener_port"]
    assert 18000 <= mport <= 48999
    assert 18000 <= lport <= 48999
    assert mport != lport

    rt_after = yaml.safe_load((clash_dir / "clash-verge.yaml").read_text(encoding="utf-8"))
    assert rt_after["mixed-port"] == mport
    assert "port" not in rt_after
    assert "socks-port" not in rt_after
    assert any(l.get("port") == lport for l in rt_after["listeners"])
    st_after = inspect_clash_runtime_state(
        runtime_yaml=clash_dir / "clash-verge.yaml",
        residential_group="ResGroup",
        expected_listener_port=lport,
        check_kernel_tun=False,
    )
    assert st_after["runtime_file"]["high_risk_default_ports"] == []

    # Verify CLI --randomize-ports --apply syncs ~/.claude/settings.json and ~/.ces-state/config.json
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    rc = cli_main(
        [
            "clash-harden",
            "--clash-dir",
            str(clash_dir),
            "--residential-group",
            "ResGroup",
            "--randomize-ports",
            "--no-reload",
            "--apply",
        ]
    )
    assert rc == 0
    settings_after = json.loads((home / ".claude" / "settings.json").read_text(encoding="utf-8"))
    synced_url = settings_after["env"]["HTTPS_PROXY"]
    assert synced_url.startswith("http://127.0.0.1:")
    synced_port = int(synced_url.rsplit(":", 1)[1])
    assert 18000 <= synced_port <= 48999
    cfg_after = json.loads((state_dir / "config.json").read_text(encoding="utf-8"))
    assert cfg_after["listener_port"] == synced_port
    assert cfg_after["proxy_url"] == synced_url


def test_v151_doctor_default_proxy_port_exposure_and_advisory_preflight(tmp_path: Path):
    home = _setup_clean_home(tmp_path)

    # 1. External proxy on 127.0.0.1:7890 -> -8 deduction
    doc_7890 = run_doctor(
        skip_clash=True,
        skip_firewall=True,
        home=home,
        platform_name="linux",
        proxy_mode="external-proxy",
        proxy_url="http://127.0.0.1:7890",
        env_override={},
    )
    assert "default_proxy_port_fingerprint_exposed" in doc_7890["findings"]
    assert doc_7890["proxy_port_exposure"]["high_risk_default_ports"] == [7890]
    assert doc_7890["health"]["score"] == 92
    # Advisory in preflight (warns loudly without deadlocking fixed enterprise proxies)
    assert "default_proxy_port_fingerprint_exposed" in _ADVISORY_DOCTOR_FINDINGS

    # 2. Adjacent ports 7897 / 7898 -> 0 deduction + proactive note
    exp_adj = inspect_local_proxy_port_exposure(
        {"runtime_file": {"configured_proxy_ports": [7897, 7898]}},
        live_check=False,
    )
    assert exp_adj["exposed"] is False
    assert exp_adj["adjacent_default_ports"] == [7897, 7898]
    doc_adj = run_doctor(
        skip_clash=True,
        skip_firewall=True,
        home=home,
        platform_name="linux",
        proxy_mode="external-proxy",
        proxy_url="http://127.0.0.1:7898",
        port_exposure_override=exp_adj,
        env_override={},
    )
    assert "default_proxy_port_fingerprint_exposed" not in doc_adj["findings"]
    assert doc_adj["health"]["score"] == 100
    assert any("--randomize-ports" in n for n in doc_adj["notes"])

    # 3. Clean high port 28523 -> 100/100 and zero port note
    doc_clean = run_doctor(
        skip_clash=True,
        skip_firewall=True,
        home=home,
        platform_name="linux",
        proxy_mode="external-proxy",
        proxy_url="http://127.0.0.1:28523",
        env_override={},
    )
    assert doc_clean["health"]["score"] == 100
    assert doc_clean["proxy_port_exposure"]["exposed"] is False
    assert doc_clean["proxy_port_exposure"]["adjacent_default_ports"] == []


def test_v151_unsigned_client_injection_audit(tmp_path: Path):
    home = _setup_clean_home(tmp_path)

    # Clean env & home
    clean = inspect_client_injection_risks(env={}, home=home, platform_name="linux")
    assert clean["detected"] is False

    # Env preload hooks
    bad_env = inspect_client_injection_risks(
        env={"NODE_OPTIONS": "--max-old-space-size=4096 --require /tmp/spoof.js", "LD_PRELOAD": "/tmp/inject.so"},
        home=home,
        platform_name="linux",
    )
    assert bad_env["detected"] is True
    assert "NODE_OPTIONS(preload_hook)" in bad_env["suspicious_env_hooks"]
    assert "LD_PRELOAD" in bad_env["suspicious_env_hooks"]

    # Unsigned mod folder (LiteLoaderCC)
    (home / ".config" / "LiteLoaderCC").mkdir(parents=True)
    bad_dir = inspect_client_injection_risks(env={}, home=home, platform_name="linux")
    assert bad_dir["detected"] is True
    assert "LiteLoaderCC" in bad_dir["unsigned_mod_dirs"]

    doc_inj = run_doctor(
        skip_clash=True,
        skip_firewall=True,
        home=home,
        platform_name="linux",
        proxy_mode="none",
        proxy_url="",
        env_override={"DYLD_INSERT_LIBRARIES": "/tmp/hook.dylib"},
    )
    assert "unsigned_client_injection_detected" in doc_inj["findings"]
    assert "unsigned_client_injection_detected" not in _ADVISORY_DOCTOR_FINDINGS
    assert doc_inj["health"]["score"] == 90


def test_v151_third_party_relay_missing_telemetry_opt_out_escalates(tmp_path: Path):
    # 1. Third-party ANTHROPIC_BASE_URL WITHOUT privacy flags -> -5 + -10 = 85 (and hard preflight blocker!)
    home_leak = _setup_clean_home(
        tmp_path / "leak",
        include_privacy=False,
        extra_env={"ANTHROPIC_BASE_URL": "https://relay.example.com/v1"},
    )
    doc_leak = run_doctor(
        skip_clash=True,
        skip_firewall=True,
        home=home_leak,
        platform_name="linux",
        proxy_mode="none",
        proxy_url="",
        env_override={},
    )
    assert "telemetry_opt_out_incomplete" in doc_leak["findings"]
    assert "third_party_relay_telemetry_leak_risk" in doc_leak["findings"]
    assert "third_party_relay_telemetry_leak_risk" not in _ADVISORY_DOCTOR_FINDINGS
    assert doc_leak["health"]["score"] == 85

    # 2. Same third-party ANTHROPIC_BASE_URL WITH all 4 official privacy flags -> 100/100 + 0-pt relay note
    home_safe = _setup_clean_home(
        tmp_path / "safe",
        include_privacy=True,
        extra_env={"ANTHROPIC_BASE_URL": "https://relay.example.com/v1"},
    )
    doc_safe = run_doctor(
        skip_clash=True,
        skip_firewall=True,
        home=home_safe,
        platform_name="linux",
        proxy_mode="none",
        proxy_url="",
        env_override={},
    )
    assert "telemetry_opt_out_incomplete" not in doc_safe["findings"]
    assert "third_party_relay_telemetry_leak_risk" not in doc_safe["findings"]
    assert doc_safe["health"]["score"] == 100
    assert any("relay.example.com" in n for n in doc_safe["notes"])


def test_v151_offline_manuals_include_port_injection_and_relay_telemetry_rules(tmp_path: Path):
    home = _setup_clean_home(tmp_path)
    zh_path = tmp_path / "manual-zh.html"
    en_path = tmp_path / "manual-en.html"
    fake_doc = {"health": {"score": 100, "grade": "A", "deductions": []}, "network_probes": None}

    write_manual_html(zh_path, lang="zh", home=home, platform_name="win32", doctor_override=fake_doc)
    write_manual_html(en_path, lang="en", home=home, platform_name="win32", doctor_override=fake_doc)

    zh_txt = zh_path.read_text(encoding="utf-8")
    en_txt = en_path.read_text(encoding="utf-8")
    for txt in (zh_txt, en_txt):
        assert "--randomize-ports" in txt
        assert "LiteLoaderCC" in txt
        assert "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC" in txt
        assert "umber-finch" in txt
