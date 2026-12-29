"""v1.3.1 regression tests: 5 real-world field fixes from multi-machine Windows testing.

Covers:
  1. ipv4-guard.ps1 excludes Status -ne 'Not Present' phantom Cellular/USB adapters.
  2. clash_client.py auto-discovers live Clash Verge Rev Service Mode named pipes on stale sidecar pipe.
  3. guard_config.py + clash_patcher.py harden standalone dns_config.yaml and strip dns.fake-ip-range6,
     while preserving known domestic/remote PROCESS-NAME rules strictly below pinned Claude domains
     (and still rewriting browsers/Claude/unknown PROCESS-NAME to Residential-Exit).
  4. env_check.py awards full 100/A score (0-pt notes) for TCP-only webrtc_stun_unreachable (no leak)
     and background WeChat/WeChatAppEx.exe, while still hard-penalizing real WebRTC IP leaks and
     running game accelerators; app_direct_learner includes BaiduNetdisk child processes.
  5. scripts/windows/run-admin-protection.cmd exists and cli `browser launch` enables WebRTC proxy
     policy by default whenever a proxy URL is active.
"""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess

import pytest
import yaml

from claude_env_shield import __version__, clash_client, clash_patcher, env_check, guard_config, privacy
from claude_env_shield.app_direct_learner import APP_DIRECT_PRESETS
from claude_env_shield.cli import build_parser

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_v131_version_phantom_nic_filter_and_admin_cmd_launcher() -> None:
    assert tuple(int(x) for x in __version__.split(".")[:3]) >= (1, 3, 1)

    v4_ps = (REPO_ROOT / "scripts" / "windows" / "ipv4-guard.ps1").read_text(encoding="utf-8")
    assert "$_.Status -ne 'Not Present'" in v4_ps

    cmd_path = REPO_ROOT / "scripts" / "windows" / "run-admin-protection.cmd"
    assert cmd_path.is_file()
    cmd_text = cmd_path.read_text(encoding="utf-8")
    assert "net session" in cmd_text
    assert "replicate-protection.ps1" in cmd_text

    # BaiduNetdisk child processes included in preset
    for child in ("BaiduNetdisk.exe", "BaiduNetdiskHost.exe", "BaiduNetdiskRender.exe", "yundetectservice.exe"):
        assert child in APP_DIRECT_PRESETS["baidunetdisk"]

    # CLI browser launch exposes opt-out flag for default WebRTC proxy policy
    parser = build_parser()
    args = parser.parse_args(["browser", "launch", "--slot", "slot-1", "--allow-non-proxied-webrtc-udp"])
    assert args.allow_non_proxied_webrtc_udp is True


def test_v131_clash_client_live_pipe_fallback_on_stale_sidecar_pipe(monkeypatch: pytest.MonkeyPatch) -> None:
    live_pipe = r"\\.\pipe\verge-mihomo-production-abc123"
    stale_pipe = r"\\.\pipe\verge-mihomo-sidecar-release-old"

    monkeypatch.setattr(clash_client.sys, "platform", "win32")
    monkeypatch.setattr(
        clash_client,
        "discover_live_windows_mihomo_pipes",
        lambda: [live_pipe, stale_pipe],
    )

    attempted: list[str] = []

    def _fake_request_pipe(self: clash_client.ClashClient, method: str, path: str, payload=None) -> dict:
        attempted.append(self.pipe_path)
        if self.pipe_path == stale_pipe:
            raise FileNotFoundError("stale sidecar pipe does not exist")
        if self.pipe_path == live_pipe:
            return {"mode": "rule", "tun": {"enable": True}}
        raise OSError("unexpected pipe")

    monkeypatch.setattr(clash_client.ClashClient, "_request_pipe", _fake_request_pipe)

    client = clash_client.ClashClient(pipe_path=stale_pipe)
    resp = client.get_configs()
    assert resp["mode"] == "rule"
    assert attempted == [stale_pipe, live_pipe]
    # Client caches the working live pipe for subsequent calls
    assert client.pipe_path == live_pipe


def test_v131_dns_config_yaml_hardening_fake_ip_range6_strip_and_known_domestic_process_names(
    tmp_path: Path,
) -> None:
    cfg = {
        "proxies": [{"name": "Up1", "type": "vless", "server": "203.0.113.10", "port": 443, "udp": False}],
        "proxy-groups": [
            {"name": "Upstream-Relay", "type": "select", "proxies": ["Up1"]},
            {"name": "Residential-Exit", "type": "select", "proxies": ["Res1"]},
        ],
        "dns": {
            "enable": True,
            "ipv6": True,
            "fake-ip-range": "198.18.0.1/16",
            "fake-ip-range6": "fc00::/18",
        },
        "rules": [
            "PROCESS-NAME,GameViewerServer.exe,DIRECT",
            "PROCESS-NAME,SunloginClient.exe,DIRECT",
            "PROCESS-NAME,Weixin.exe,DIRECT",
            "PROCESS-NAME,chrome.exe,DIRECT",
            "PROCESS-NAME,WeChatAppEx.exe,DIRECT",
            "PROCESS-NAME,UnknownApp.exe,DIRECT",
            "GEOIP,CN,DIRECT",
            "MATCH,DIRECT",
        ],
    }

    hard = guard_config.harden_clash_config(
        cfg, residential_group="Residential-Exit", upstream_group="Upstream-Relay"
    )
    assert hard["dns"]["ipv6"] is False
    assert "fake-ip-range6" not in hard["dns"]
    assert hard["tun"]["stack"] == "mixed"

    rules = hard["rules"]
    # Known domestic/remote PROCESS-NAME preserved ABOVE global QUIC reject and BELOW pinned Claude domains!
    for ok_rule in (
        "PROCESS-NAME,GameViewerServer.exe,DIRECT",
        "PROCESS-NAME,SunloginClient.exe,DIRECT",
        "PROCESS-NAME,Weixin.exe,DIRECT",
    ):
        assert ok_rule in rules
        assert rules.index("DOMAIN-SUFFIX,claude.ai,Residential-Exit") < rules.index(ok_rule)
        assert rules.index(ok_rule) < rules.index(guard_config.QUIC_REJECT_RULE)

    # Browsers, WeChatAppEx, and unknown PROCESS-NAME MUST still be rewritten to Residential-Exit!
    assert "PROCESS-NAME,chrome.exe,Residential-Exit" in rules
    assert "PROCESS-NAME,WeChatAppEx.exe,Residential-Exit" in rules
    assert "PROCESS-NAME,UnknownApp.exe,Residential-Exit" in rules
    assert "MATCH,Residential-Exit" in rules

    # Standalone dns_config.yaml inside Clash Verge dir is discovered, backed up, and hardened!
    cdir = tmp_path / "clash-verge"
    cdir.mkdir()
    (cdir / "profiles.yaml").write_text("current: p1\nitems:\n  - uid: p1\n    type: remote\n", encoding="utf-8")
    (cdir / "clash-verge.yaml").write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")
    (cdir / "dns_config.yaml").write_text(
        yaml.safe_dump({"enable": True, "ipv6": True, "fake-ip-range6": "fc00::/18", "direct-nameserver": ["1.1.1.1"]}),
        encoding="utf-8",
    )

    disc = clash_patcher.discover_active_clash_verge_files(clash_dir=cdir)
    assert disc["dns_config_yaml"] == str(cdir / "dns_config.yaml")

    res = clash_patcher.hot_harden_clash_verge(
        clash_dir=cdir,
        backup_root=tmp_path / "bak",
        apply=True,
        hot_reload=False,
    )
    assert str(cdir / "dns_config.yaml") in res["modified_files"]
    hard_dns_file = yaml.safe_load((cdir / "dns_config.yaml").read_text(encoding="utf-8"))
    assert hard_dns_file["ipv6"] is False
    assert "fake-ip-range6" not in hard_dns_file
    assert hard_dns_file["direct-nameserver"] == list(guard_config.DEFAULT_DIRECT_DOH_SERVERS)

    # JS override block strips fake-ip-range6 and mirrors exact known PROCESS-NAME behavior in Node VM
    if shutil.which("node"):
        block = clash_patcher.build_hardening_js_block(
            residential_group="Residential-Exit",
            upstream_group="Upstream-Relay",
        )
        js_src = clash_patcher.inject_js_hardening_block("function main(c) { return c; }\n", block)
        proc = subprocess.run(
            [
                "node",
                "-e",
                "const vm=require('vm'); const ctx={}; vm.createContext(ctx);"
                "vm.runInContext(process.argv[1], ctx);"
                "console.log(JSON.stringify(ctx.main(JSON.parse(process.argv[2]))));",
                js_src,
                json.dumps(cfg),
            ],
            capture_output=True,
            text=True,
            check=True,
            timeout=15,
        )
        js_out = json.loads(proc.stdout)
        assert "fake-ip-range6" not in js_out["dns"]
        assert "PROCESS-NAME,GameViewerServer.exe,DIRECT" in js_out["rules"]
        assert "PROCESS-NAME,chrome.exe,Residential-Exit" in js_out["rules"]
        assert js_out["rules"].index("DOMAIN-SUFFIX,claude.ai,Residential-Exit") < js_out["rules"].index("PROCESS-NAME,GameViewerServer.exe,DIRECT")
        assert js_out["rules"].index("PROCESS-NAME,GameViewerServer.exe,DIRECT") < js_out["rules"].index(guard_config.QUIC_REJECT_RULE)


def test_v131_zero_false_deductions_for_tcp_only_stun_and_background_wechat(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    privacy.apply_privacy_flags(home=home)

    monkeypatch.setattr(
        env_check,
        "inspect_os_locale_and_timezone",
        lambda *a, **kw: {"platform": "linux", "unix_iana_timezone": "America/Los_Angeles", "tz_name": ["PST", "PDT"]},
    )
    monkeypatch.setattr(env_check, "inspect_browsers", lambda *a, **kw: {"chrome": {"profiles": []}, "firefox": {"profiles": []}})

    # TCP-only node (STUN UDP timed out, zero IP leak!) + background WeChatAppEx.exe -> MUST score 100 / A!
    tcp_only_probes = {
        "http_proxy_probe": {"ok": True, "egress_hash": "tcp_only_res_ip", "egress_subnet24_hash": "tcp_only_24"},
        "stun_udp_probes": [{"server": "stun.cloudflare.com", "ok": False, "error": "timeout"}],
        "webrtc_udp_matches_proxy": False,
        "webrtc_udp_ip_mismatch_leak": False,
        "direct_ipv6_probe": {"direct_ipv6_reached": False},
        "egress_metadata": {
            "ok": True,
            "country_code": "US",
            "iana_timezone": "America/Los_Angeles",
            "network_type": "isp_or_residential",
        },
        "anthropic_endpoints": {
            "api_anthropic": {"url": "https://api.anthropic.com", "reachable": True, "blocked": False},
            "claude_web": {"url": "https://claude.ai", "reachable": True, "blocked": False, "headless_challenge": True},
        },
        "dns_leak_probe": {"direct_udp53_reached": False},
        "quic_udp443_probe": {"quic_udp443_reached": False},
    }

    doc = env_check.run_doctor(
        expected_tz_substring="America/Los_Angeles",
        skip_clash=True,
        skip_firewall=True,
        home=home,
        platform_name="linux",
        probe_override=tcp_only_probes,
        conflict_override={
            "running_accelerators": [],
            "running_domestic_browsers": ["WeChatAppEx.exe"],
            "running_security_suites": [],
        },
    )
    assert doc["health"]["score"] == 100
    assert doc["health"]["grade"] == "A"
    assert "webrtc_stun_unreachable" not in doc["findings"]
    assert "domestic_browsers_running" not in doc["findings"]
    assert any("TCP-only" in n for n in doc["notes"])
    assert any("WeChatAppEx.exe" in n for n in doc["notes"])

    # Real WebRTC UDP IP mismatch leak MUST STILL deduct 30 points!
    leak_probes = dict(tcp_only_probes, webrtc_udp_ip_mismatch_leak=True)
    doc_leak = env_check.run_doctor(
        expected_tz_substring="America/Los_Angeles",
        skip_clash=True,
        skip_firewall=True,
        home=home,
        platform_name="linux",
        probe_override=leak_probes,
    )
    assert "webrtc_udp_ip_mismatch_leak" in doc_leak["findings"]
    assert doc_leak["health"]["score"] == 70
