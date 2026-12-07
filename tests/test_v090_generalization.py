"""v0.9.0 generalization, auto-discovery, cross-region, single-hop, and sanitizer tests."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

from claude_env_shield import align, ban_ledger, cli, discovery, env_check, guard_config, privacy, probes, user_config
from claude_env_shield.clash_patcher import hot_harden_clash_verge


def test_user_config_and_multi_client_topology_discovery(tmp_path: Path, monkeypatch) -> None:
    # 1. Custom Mihomo Party layout with custom group names, custom port 8898, custom TUN name
    mp_root = tmp_path / "mihomo-party"
    mp_work = mp_root / "work"
    mp_work.mkdir(parents=True)
    runtime_yaml = mp_work / "config.yaml"
    runtime_yaml.write_text(
        """
mixed-port: 7890
external-controller: 127.0.0.1:9090
tun:
  enable: true
  device: MihomoTun
listeners:
  - name: uk-dedicated
    type: mixed
    port: 8898
    listen: 127.0.0.1
    proxy: My-UK-Static
proxies:
  - name: Relay-London-01
    type: socks5
    server: 203.0.113.10
    port: 1080
  - name: Static-London-Home
    type: socks5
    server: 198.51.100.20
    port: 1080
    dialer-proxy: My-Relay-Pool
proxy-groups:
  - name: My-Relay-Pool
    type: select
    proxies: [Relay-London-01]
  - name: My-UK-Static
    type: select
    proxies: [Static-London-Home]
rules:
  - DOMAIN-SUFFIX,anthropic.com,My-UK-Static
  - MATCH,My-Relay-Pool
""".strip()
        + "\n",
        encoding="utf-8",
    )

    monkeypatch.setenv("CES_CLASH_DIR", str(mp_root))
    monkeypatch.setattr(user_config, "default_user_config_path", lambda home=None: tmp_path / "state" / "config.json")

    client_info = discovery.discover_proxy_installation(clash_dir=mp_root)
    assert client_info["proxy_mode"] == "mihomo"
    assert Path(client_info["runtime_yaml"]) == runtime_yaml

    ctx = user_config.resolve_runtime_context()
    assert ctx["residential_group"] == "My-UK-Static"
    assert ctx["upstream_group"] == "My-Relay-Pool"
    assert ctx["listener_port"] == 8898
    assert ctx["proxy_url"] == "http://127.0.0.1:8898"
    assert ctx["tun_interface"] == "MihomoTun"
    assert "My-UK-Static" in ctx["discovered_groups"]

    # Saved user config overrides auto-discovery; CLI overrides saved config
    user_config.save_user_config({"expected_tz": "Europe/London", "expected_lang": "en-GB"})
    ctx2 = user_config.resolve_runtime_context(cli_expected_tz="Asia/Tokyo")
    assert ctx2["expected_lang"] == "en-GB"
    assert ctx2["expected_tz"] == "Asia/Tokyo"

    # Non-Clash external proxy discovery via HTTPS_PROXY when no Clash dir exists
    monkeypatch.delenv("CES_CLASH_DIR", raising=False)
    monkeypatch.setattr(discovery, "candidate_proxy_client_dirs", lambda **kw: [])
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:10809")
    ext_client = discovery.discover_proxy_installation()
    assert ext_client["proxy_mode"] == "external-proxy"
    assert ext_client["proxy_url"] == "http://127.0.0.1:10809"


def test_single_hop_guard_plan_and_clash_harden_without_upstream_group(tmp_path: Path) -> None:
    cfg = {
        "mixed-port": 7897,
        "proxies": [
            {"name": "Info-Expire-Notice", "type": "ss", "server": "status.example.invalid", "port": 443},
            {"name": "Direct-UK-Res", "type": "socks5", "server": "198.51.100.44", "port": 1080, "udp": True},
        ],
        "proxy-groups": [
            {"name": "UK-Residential", "type": "select", "proxies": ["Direct-UK-Res"]},
            {"name": "Default-Out", "type": "select", "proxies": ["UK-Residential"]},
        ],
        "rules": [
            "DOMAIN-SUFFIX,claude.ai,UK-Residential",
            "MATCH,Default-Out",
        ],
    }

    topo = discovery.infer_clash_topology(cfg)
    assert topo["residential_group"] == "UK-Residential"
    assert topo["upstream_group"] is None

    def _dead_info_resolver(host: str):
        raise OSError(f"NXDOMAIN: {host}")

    # With resolve_domain_hops=True, unresolvable info node is skipped cleanly because a valid IPv4 hop exists
    plan = guard_config.build_guard_plan(
        cfg,
        residential_group="UK-Residential",
        upstream_group=None,
        resolve_domain_hops=True,
        resolver=_dead_info_resolver,
    )
    assert len(plan["first_hops"]) == 2  # TCP + UDP for socks5 with udp=True
    assert all(h["address"] == "198.51.100.44" for h in plan["first_hops"])
    # Single-hop MUST pin DoH to #UK-Residential (NEVER bare unpinned DoH that leaks or gets firewall-blocked!)
    doh = plan["hardened_config"]["dns"]["nameserver"]
    assert doh == ["https://1.1.1.1/dns-query#UK-Residential", "https://8.8.8.8/dns-query#UK-Residential"]
    assert "#None" not in "".join(doh)

    # Single-hop JS hot-hardening compiles cleanly without "#Upstream-Relay"
    clash_dir = tmp_path / "clash-single-hop"
    profiles_dir = clash_dir / "profiles"
    profiles_dir.mkdir(parents=True)
    (profiles_dir / "merge.js").write_text("function main(config) { return config; }\n", encoding="utf-8")
    (clash_dir / "profiles.yaml").write_text(
        "current: base\nitems:\n  - uid: base\n    file: base.yaml\n    option:\n      script: sc1\n  - uid: sc1\n    type: script\n    file: merge.js\n",
        encoding="utf-8",
    )
    (clash_dir / "clash-verge.yaml").write_text("mixed-port: 7897\n", encoding="utf-8")

    res = hot_harden_clash_verge(
        clash_dir=clash_dir,
        backup_root=tmp_path / "backups",
        residential_group="UK-Residential",
        upstream_group=None,
        apply=True,
        hot_reload=False,
    )
    assert res["mode"] == "apply"
    assert len(res["modified_files"]) >= 1
    patched_js = (profiles_dir / "merge.js").read_text(encoding="utf-8")
    assert "const UPSTREAM_GROUP = null;" in patched_js
    assert "dohGroup" in patched_js
    assert "#None" not in patched_js


def test_non_clash_vpn_and_external_proxy_modes_never_deadlock(tmp_path: Path, monkeypatch) -> None:
    # Verify probes opener handles "direct" and None for transparent VPN mode
    assert probes._build_proxy_opener("direct") is not None
    assert probes._build_proxy_opener(None) is not None

    # Doctor in hygiene-only / non-Clash mode skips Clash & firewall checks cleanly
    monkeypatch.setattr(
        env_check,
        "inspect_browsers",
        lambda *a, **kw: {"chrome": {"profiles": []}, "firefox": {"profiles": []}},
    )
    monkeypatch.setattr(
        env_check,
        "inspect_os_locale_and_timezone",
        lambda *a, **kw: {
            "platform": "linux",
            "unix_iana_timezone": "Europe/London",
            "tz_name": ["GMT", "BST"],
        },
    )
    fake_home = tmp_path / "home"
    fake_home.mkdir(parents=True)
    privacy.apply_privacy_flags(home=fake_home)
    doc = env_check.run_doctor(
        expected_lang="en-GB",
        expected_tz_substring="Europe/London",
        clash_dir=tmp_path / "nonexistent-clash",
        home=fake_home,
        skip_clash=True,
        skip_firewall=True,
        check_residues=False,
    )
    assert doc["overall_ok"] is True
    assert doc["clash"]["skipped"] is True
    assert doc["firewall_guard"]["skipped"] is True

    # Real E2E Preflight with skip_clash + skip_firewall + global UK/EU exit reaches ready=True
    pre = ban_ledger.run_preflight_gate(
        proxy_url="direct",
        proxy_mode="vpn",
        target_browser_slot="uk-slot-1",
        skip_clash=True,
        skip_firewall=True,
        bind_active_slot=True,
        clash_dir=tmp_path / "nonexistent-clash",
        home=fake_home,
        platform_name="linux",
        ledger_path=tmp_path / "ban-ledger.json",
        probe_override={
            "http_proxy_probe": {"ok": True, "egress_hash": "uk_clean_hash", "egress_subnet24_hash": "uk_sub24"},
            "webrtc_udp_matches_proxy": True,
            "direct_ipv6_probe": {"direct_ipv6_reached": False},
            "egress_metadata": {
                "ok": True,
                "country_code": "GB",
                "iana_timezone": "Europe/London",
                "asn_classification": "residential_or_isp",
            },
        },
    )
    assert pre["ready"] is True
    assert pre["blockers"] == []


def test_global_timezone_alignment_and_cli_init_and_opt_in_app_direct(tmp_path: Path, monkeypatch, capsys) -> None:
    for iana_tz, expected_win in [
        ("Europe/London", "GMT Standard Time"),
        ("Europe/Paris", "Romance Standard Time"),
        ("Asia/Tokyo", "Tokyo Standard Time"),
        ("Asia/Singapore", "Singapore Standard Time"),
        ("Australia/Sydney", "AUS Eastern Standard Time"),
        ("America/New_York", "Eastern Standard Time"),
    ]:
        res = align.align_os_timezone(iana_tz, apply=False, platform_name="win32")
        assert res["target_timezone"] == expected_win
        assert "already_aligned" in res

    # CLI `ces init --save` + `ces config show`
    monkeypatch.setattr(user_config, "default_user_config_path", lambda home=None: tmp_path / "ces-state" / "config.json")
    monkeypatch.setattr(discovery, "candidate_proxy_client_dirs", lambda **kw: [])
    monkeypatch.delenv("CES_CLASH_DIR", raising=False)
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    monkeypatch.delenv("HTTP_PROXY", raising=False)

    rc = cli.main(["init", "--proxy-mode", "vpn", "--proxy-url", "direct", "--expected-tz", "Europe/London", "--save"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["saved"] is True
    assert out["resolved"]["proxy_mode"] == "vpn"
    assert out["resolved"]["proxy_url"] == "direct"
    assert out["resolved"]["expected_tz"] == "Europe/London"

    rc_show = cli.main(["config", "show"])
    assert rc_show == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["saved_config"]["proxy_mode"] == "vpn"

    # CLI `ces app-direct init` defaults to empty opt-in presets (zero apps auto-scanned)
    pol_path = tmp_path / "policy.json"
    rc_ad = cli.main(["app-direct", "init", "--policy", str(pol_path)])
    assert rc_ad == 0
    ad_out = json.loads(capsys.readouterr().out)
    assert ad_out["requested_names"] == []
    assert ad_out["pinned_count"] == 0


def test_unix_scripts_guard_plan_ssh_safety_and_strict_repo_sanitizer(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parent.parent
    pf_text = (root / "scripts" / "macos" / "pf-guard.sh").read_text(encoding="utf-8")
    nft_text = (root / "scripts" / "linux" / "nft-guard.sh").read_text(encoding="utf-8")
    for text in (pf_text, nft_text):
        assert "--from-guard-plan" in text
        assert "check_ssh_lockout" in text
        assert "--allow-ssh-drop" in text
    assert 'TUN_IF="auto"' in nft_text
    assert "ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } accept" in nft_text

    # Load scripts/verify_clean_repo.py and verify it catches synthetic localized leaks
    script_path = root / "scripts" / "verify_clean_repo.py"
    spec = importlib.util.spec_from_file_location("verify_clean_repo_v090", script_path)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)

    dirty = tmp_path / "dirty_repo"
    (dirty / "docs").mkdir(parents=True)
    # Assemble synthetic test samples dynamically so this test file stays 100% clean
    emoji_group = chr(0x1F3E0) + " Static-Home"
    bad_domain = "net" + "." + "coffee"
    bad_drive = "D:" + "\\" + "projects"
    bad_sys = "C:" + "\\" + "ProgramData" + "\\" + "ClaudeEnvShield"
    bad_unix = "/" + "Users" + "/" + "johndoe" + "/file"
    bad_token = "github_" + "pat_" + "A" * 24
    bad_proxy = "http://" + "alice" + ":" + "s3cr3t@" + "198.51.100.10:8080"

    (dirty / "docs" / "bad.md").write_text(
        "\n".join([emoji_group, bad_domain, bad_drive, bad_sys, bad_unix, bad_token, bad_proxy]) + "\n",
        encoding="utf-8",
    )
    findings = mod.scan_repository(dirty)
    joined = "\n".join(msg for _, _, msg in findings)
    assert len(findings) >= 7
    assert "Author-specific/localized residue" in joined
    assert "Hardcoded Windows system install/data path" in joined
    assert "Hardcoded Unix personal home path" in joined
    assert "Potential live API/PAT/cloud secret token" in joined
    assert "Embedded credentials inside proxy URL" in joined
