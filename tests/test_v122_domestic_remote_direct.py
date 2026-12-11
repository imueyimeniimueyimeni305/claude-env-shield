"""v1.2.2 regression tests: domestic App-Direct presets, forbidden binary denylist,
5-layer Clash rule precedence (App-Direct UDP/443 above global QUIC reject while pinned
Claude/anti-fraud domains stay locked above App-Direct), live TCP/UDP endpoint seeding,
config persistence, and Windows remote-safe zero-lockout scripts.
"""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
import shutil
import subprocess

import pytest

from claude_env_shield import __version__
from claude_env_shield.app_direct import (
    AppDirectPolicy,
    FORBIDDEN_APP_DIRECT_BINARIES,
    TrustedBinary,
    UDP_NON_DNS_PORT_RANGES,
    is_forbidden_app_direct_binary,
    validate_candidate_tuple,
)
from claude_env_shield.app_direct_learner import (
    APP_DIRECT_PRESETS,
    APP_DIRECT_PRESET_ALIASES,
    REMOTE_CONTROL_PRESETS,
    init_app_direct_policy,
    resolve_preset_process_names,
    seed_live_endpoints_for_policy,
)
from claude_env_shield.backup import sha256_file
from claude_env_shield.clash_patcher import build_hardening_js_block, inject_js_hardening_block
from claude_env_shield.cli import main as cli_main
from claude_env_shield.guard_config import (
    QUIC_8443_REJECT_RULE,
    QUIC_REJECT_RULE,
    build_pinned_domain_quic_reject_rules,
    harden_clash_config,
)
from claude_env_shield.user_config import (
    build_savable_init_config,
    load_user_config,
    resolve_runtime_context,
    save_user_config,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _syn_ip(a: int, b: int, c: int, d: int) -> str:
    return str(ipaddress.IPv4Address((a << 24) | (b << 16) | (c << 8) | d))


def test_v122_version_and_domestic_remote_presets_and_denylist() -> None:
    assert tuple(int(x) for x in __version__.split(".")[:3]) >= (1, 2, 2)

    # UU Remote (NetEase GameViewer) and core domestic presets exist
    assert "uuremote" in APP_DIRECT_PRESETS
    assert "uuremote" in REMOTE_CONTROL_PRESETS
    assert "GameViewerServer.exe" in APP_DIRECT_PRESETS["uuremote"]
    assert "GameViewer.exe" in APP_DIRECT_PRESETS["uuremote"]
    assert "WXWork.exe" in APP_DIRECT_PRESETS["wecom"]
    assert "wemeetapp.exe" in APP_DIRECT_PRESETS["wemeet"]
    assert "TIM.exe" in APP_DIRECT_PRESETS["qq"]

    # Group aliases expand cleanly
    cn_names = resolve_preset_process_names(["cn-common"])
    for expected in ("GameViewerServer.exe", "Weixin.exe", "WXWork.exe", "QQ.exe", "DingTalk.exe", "Feishu.exe", "wemeetapp.exe"):
        assert expected in cn_names
    china_all = resolve_preset_process_names(["china-apps"])
    for expected in ("wps.exe", "BaiduNetdisk.exe", "aDrive.exe", "cloudmusic.exe"):
        assert expected in china_all

    # Forbidden browser / Claude / shell / webview binaries MUST be rejected everywhere
    for bad in ("chrome.exe", "msedge.exe", "firefox.exe", "WeChatAppEx.exe", "claude.exe", "node.exe", "python.exe", "powershell.exe"):
        assert is_forbidden_app_direct_binary(bad) is True
        assert is_forbidden_app_direct_binary(f"C:\\Program Files\\Vendor\\{bad}") is True
        with pytest.raises(ValueError):
            resolve_preset_process_names([], [bad])
        assert (
            validate_candidate_tuple(
                process_name=bad,
                address=_syn_ip(202, 96, 128, 10),
                port=443,
                protocol="TCP",
                allowed_process_names=[bad],
            )
            is None
        )

    assert "chrome.exe" in FORBIDDEN_APP_DIRECT_BINARIES
    assert UDP_NON_DNS_PORT_RANGES == ("1-52", "54-852", "854-65535")


def test_v122_five_layer_clash_rule_precedence_python_and_js() -> None:
    uu_path = r"C:\Program Files\NetEase\GameViewer\GameViewerServer.exe"
    wx_path = r"C:\Program Files\Tencent\Weixin\Weixin.exe"
    bad_browser_path = r"C:\Program Files\Google\Chrome\Application\chrome.exe"

    cfg = {
        "proxies": [{"name": "Up1", "type": "socks5", "server": "203.0.113.10", "port": 1080}],
        "proxy-groups": [
            {"name": "Upstream-Relay", "type": "select", "proxies": ["Up1"]},
            {"name": "Residential-Exit", "type": "select", "proxies": ["Res1"]},
            {"name": "Daily-Proxy", "type": "select", "proxies": ["Up1"]},
        ],
        "rules": [
            f"PROCESS-PATH,{bad_browser_path},DIRECT",
            "GEOIP,CN,DIRECT",
            "GEOIP,LAN,DIRECT",
            "MATCH,Daily-Proxy",
        ],
    }

    # 1. Python harden_clash_config: 5-layer precedence when App-Direct binaries are present
    out = harden_clash_config(
        cfg,
        residential_group="Residential-Exit",
        upstream_group="Upstream-Relay",
        app_direct_paths=[uu_path, wx_path, bad_browser_path],
    )
    rules = out["rules"]

    # Forbidden chrome.exe MUST NOT stay DIRECT
    assert f"PROCESS-PATH,{bad_browser_path},DIRECT" not in rules
    assert f"PROCESS-PATH,{bad_browser_path},Residential-Exit" in rules

    # Verified domestic/remote apps MUST be present as DIRECT
    uu_rule = f"PROCESS-PATH,{uu_path},DIRECT"
    wx_rule = f"PROCESS-PATH,{wx_path},DIRECT"
    claude_quic = "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,claude.ai)),REJECT"
    claude_dom = "DOMAIN-SUFFIX,claude.ai,Residential-Exit"
    assert claude_quic in build_pinned_domain_quic_reject_rules()
    assert claude_quic in rules
    assert claude_dom in rules
    assert uu_rule in rules
    assert wx_rule in rules
    assert QUIC_REJECT_RULE in rules
    assert QUIC_8443_REJECT_RULE in rules

    # Exact 5-layer ordering invariant:
    # Layer 1 (pinned domain QUIC reject) < Layer 2 (pinned residential domains)
    #   < Layer 3 (verified App-Direct PROCESS-PATH) < Layer 4 (global QUIC UDP/443 & 8443 reject)
    #   < Layer 5 (rewritten remaining rules)
    assert rules.index(claude_quic) < rules.index(claude_dom)
    assert rules.index(claude_dom) < rules.index(uu_rule)
    assert rules.index(uu_rule) < rules.index(QUIC_REJECT_RULE)
    assert rules.index(wx_rule) < rules.index(QUIC_REJECT_RULE)
    assert rules.index(QUIC_REJECT_RULE) < rules.index(QUIC_8443_REJECT_RULE)
    assert rules.index(QUIC_8443_REJECT_RULE) < rules.index("GEOIP,CN,Daily-Proxy")

    # 2. JS override block produces the IDENTICAL 5-layer ordering in Node VM (and is idempotent!)
    if shutil.which("node"):
        block = build_hardening_js_block(
            residential_group="Residential-Exit",
            upstream_group="Upstream-Relay",
            app_direct_paths=[uu_path, wx_path, bad_browser_path],
        )
        full_js = inject_js_hardening_block("function main(config) { return config; }\n", block)
        proc = subprocess.run(
            [
                "node",
                "-e",
                "const vm=require('vm'); const ctx={}; vm.createContext(ctx);"
                "vm.runInContext(process.argv[1], ctx);"
                "const r1 = ctx.main(JSON.parse(process.argv[2]));"
                "const r2 = ctx.main(r1);"
                "console.log(JSON.stringify({r1: r1.rules, r2: r2.rules}));",
                full_js,
                json.dumps(cfg),
            ],
            capture_output=True,
            text=True,
            check=True,
            timeout=15,
        )
        js_res = json.loads(proc.stdout)
        r1 = js_res["r1"]
        assert f"PROCESS-PATH,{bad_browser_path},DIRECT" not in r1
        assert r1.index(claude_quic) < r1.index(claude_dom)
        assert r1.index(claude_dom) < r1.index(uu_rule)
        assert r1.index(uu_rule) < r1.index(QUIC_REJECT_RULE)
        assert r1.index(QUIC_REJECT_RULE) < r1.index(QUIC_8443_REJECT_RULE)
        # Re-running main() on already-hardened output is 100% idempotent
        assert r1 == js_res["r2"]


def test_v122_live_endpoint_seeding_preserves_udp_tcp_and_filters_unsafe(tmp_path: Path) -> None:
    uu_exe = tmp_path / "GameViewerServer.exe"
    uu_exe.write_bytes(b"uu-remote-binary")
    wx_exe = tmp_path / "Weixin.exe"
    wx_exe.write_bytes(b"wechat-binary")
    chrome_exe = tmp_path / "chrome.exe"
    chrome_exe.write_bytes(b"chrome-binary")

    relay_udp_ip = _syn_ip(118, 24, 55, 10)
    wx_tcp_ip = _syn_ip(101, 226, 103, 20)
    cf_ip = _syn_ip(104, 16, 1, 1)

    class _FakeClashClient:
        def get_connections(self) -> dict:
            return {
                "connections": [
                    # Active UU Remote UDP relay (even if currently routed through proxy before harden!)
                    {
                        "chains": ["Daily-Proxy"],
                        "metadata": {
                            "process": "GameViewerServer.exe",
                            "processPath": str(uu_exe),
                            "network": "udp",
                            "destinationIP": relay_udp_ip,
                            "destinationPort": "443",
                            "host": "",
                        },
                    },
                    # Active WeChat TCP connection
                    {
                        "chains": ["DIRECT"],
                        "metadata": {
                            "process": "Weixin.exe",
                            "processPath": str(wx_exe),
                            "network": "tcp",
                            "destinationIP": wx_tcp_ip,
                            "destinationPort": "443",
                            "host": "szshort.weixin.qq.com",
                        },
                    },
                    # MUST BE REJECTED: pinned residential domain (claude.ai) even from pinned Weixin.exe!
                    {
                        "chains": ["DIRECT"],
                        "metadata": {
                            "process": "Weixin.exe",
                            "processPath": str(wx_exe),
                            "network": "tcp",
                            "destinationIP": _syn_ip(118, 24, 55, 99),
                            "destinationPort": "443",
                            "host": "api.claude.ai",
                        },
                    },
                    # MUST BE REJECTED: Cloudflare Anycast IP
                    {
                        "chains": ["DIRECT"],
                        "metadata": {
                            "process": "GameViewerServer.exe",
                            "processPath": str(uu_exe),
                            "network": "udp",
                            "destinationIP": cf_ip,
                            "destinationPort": "443",
                            "host": "",
                        },
                    },
                    # MUST BE REJECTED: DNS port 53
                    {
                        "chains": ["DIRECT"],
                        "metadata": {
                            "process": "GameViewerServer.exe",
                            "processPath": str(uu_exe),
                            "network": "udp",
                            "destinationIP": relay_udp_ip,
                            "destinationPort": "53",
                            "host": "",
                        },
                    },
                    # MUST BE REJECTED: fake-ip 198.18.x.x
                    {
                        "chains": ["DIRECT"],
                        "metadata": {
                            "process": "Weixin.exe",
                            "processPath": str(wx_exe),
                            "network": "tcp",
                            "destinationIP": "198.18.0.42",
                            "destinationPort": "443",
                            "host": "",
                        },
                    },
                    # MUST BE REJECTED: unpinned browser chrome.exe
                    {
                        "chains": ["DIRECT"],
                        "metadata": {
                            "process": "chrome.exe",
                            "processPath": str(chrome_exe),
                            "network": "tcp",
                            "destinationIP": _syn_ip(118, 24, 55, 88),
                            "destinationPort": "443",
                            "host": "",
                        },
                    },
                ]
            }

    pol_path = tmp_path / "app-direct-policy.json"
    init_res = init_app_direct_policy(
        presets=["uuremote", "wechat"],
        policy_path=pol_path,
        search_roots=[tmp_path],
        include_running_processes=False,
        client=_FakeClashClient(),  # type: ignore[arg-type]
        include_os_tcp_seed=False,
    )
    assert init_res["pinned_count"] == 2
    assert init_res["seeded_endpoints"] == 2
    pol = AppDirectPolicy.load(pol_path)
    seeded_keys = {(e["address"], int(e["port"]), e["protocol"], e["process_name"]) for e in pol.endpoints}
    assert seeded_keys == {
        (relay_udp_ip, 443, "UDP", "GameViewerServer.exe"),
        (wx_tcp_ip, 443, "TCP", "Weixin.exe"),
    }

    # Re-running init_app_direct_policy preserves existing learned endpoints!
    init_res2 = init_app_direct_policy(
        presets=["uuremote", "wechat"],
        policy_path=pol_path,
        search_roots=[tmp_path],
        include_running_processes=False,
        include_os_tcp_seed=False,
    )
    assert init_res2["preserved_endpoints"] == 2
    assert init_res2["total_endpoints"] == 2


def test_v122_user_config_preserves_app_direct_presets_and_cli_config_set(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)

    # 1. `ces config set app_direct_presets cn-common` persists list and rejects invalid presets/browsers
    assert cli_main(["config", "set", "app_direct_presets", "cn-common,wps"]) == 0
    out1 = json.loads(capsys.readouterr().out)
    assert out1["value"] == ["cn-common", "wps"]

    assert cli_main(["config", "set", "app_direct_extra_exes", "CustomCNApp.exe"]) == 0
    out2 = json.loads(capsys.readouterr().out)
    assert out2["value"] == ["CustomCNApp.exe"]

    with pytest.raises(ValueError):
        cli_main(["config", "set", "app_direct_extra_exes", "chrome.exe"])

    # 2. Fresh `ces init --save` WITHOUT `--app-direct-presets` MUST preserve saved presets & extra exes!
    ctx = resolve_runtime_context(ignore_saved_config=True, home=tmp_path)
    assert ctx["app_direct_presets"] == ["cn-common", "wps"]
    assert ctx["app_direct_extra_exes"] == ["CustomCNApp.exe"]
    savable = build_savable_init_config(ctx)
    assert savable["app_direct_presets"] == ["cn-common", "wps"]
    assert savable["app_direct_extra_exes"] == ["CustomCNApp.exe"]
    save_user_config(savable, home=tmp_path)
    reloaded = load_user_config(home=tmp_path)
    assert reloaded["app_direct_presets"] == ["cn-common", "wps"]
    assert reloaded["app_direct_extra_exes"] == ["CustomCNApp.exe"]


def test_v122_windows_scripts_atomic_app_direct_and_remote_commit_gate() -> None:
    v4_text = (REPO_ROOT / "scripts" / "windows" / "ipv4-guard.ps1").read_text(encoding="utf-8")
    assert "[string]$AppDirectPolicyPath = ''" in v4_text
    assert "CES-AppDirect-UDP-" in v4_text
    assert "CES-AppDirect-TCP-" in v4_text
    assert "@('1-52', '54-852', '854-65535')" in v4_text
    # Atomic App-Direct rule creation MUST appear BEFORE DefaultOutboundAction Block
    assert v4_text.index("CES-AppDirect-UDP-") < v4_text.index("-DefaultOutboundAction Block")

    rep_text = (REPO_ROOT / "scripts" / "windows" / "replicate-protection.ps1").read_text(encoding="utf-8")
    assert "Find-RunningRemoteControl" in rep_text
    assert "GameViewerServer.exe" in rep_text
    assert "[switch]$NoAutoProtectRemoteControl" in rep_text
    assert "[switch]$AutoCommit" in rep_text
    assert "--auto-detect-remote" in rep_text
    assert "--seed-from-runtime-yaml" in rep_text
    assert "AppDirectPolicyPath = $policyPath" in rep_text
    assert "REMOTE-CONTROL SAFETY GATE" in rep_text
    assert "if ($confirmToken -cne 'COMMIT')" in rep_text
    # Pre-commit App-Direct daemon & safety gate MUST appear BEFORE ipv4-guard commit
    assert rep_text.index("REMOTE-CONTROL SAFETY GATE") < rep_text.index("& $v4Script -Mode commit")
    assert rep_text.index("daemonStartedPreCommit = $true") < rep_text.index("REMOTE-CONTROL SAFETY GATE")
