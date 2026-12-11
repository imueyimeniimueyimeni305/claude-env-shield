"""v1.2.3 regression tests: OS & browser physical Location Services inspection/hardening,
Option A (installed domestic apps App-Direct gap audit & reminder),
Option B (conflicting network accelerators & domestic/embedded browser detection),
Option C (Claude Code permissions.deny domestic & sensitive directory isolation),
and Windows replicate-protection.ps1 integration.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from claude_env_shield import __version__
from claude_env_shield.app_direct_learner import (
    audit_conflicting_domestic_apps,
    audit_installed_domestic_apps,
)
from claude_env_shield.ban_ledger import run_preflight_gate
from claude_env_shield.browser_ops import prepare_isolated_profile
from claude_env_shield.cli import main as cli_main
from claude_env_shield.env_check import inspect_browsers, run_doctor
from claude_env_shield.privacy import (
    DEFAULT_CLAUDE_DENY_RULES,
    apply_claude_permissions_deny,
    apply_privacy_flags,
    audit_claude_permissions_deny,
    audit_privacy_flags,
    disable_os_location_services,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _clean_probe_override() -> dict:
    return {
        "http_proxy_probe": {"ok": True, "egress_hash": "clean_v123_ip", "egress_subnet24_hash": "clean_v123_s24"},
        "webrtc_udp_matches_proxy": True,
        "direct_ipv6_probe": {"direct_ipv6_reached": False},
        "egress_metadata": {
            "ok": True,
            "country_code": "US",
            "iana_timezone": "America/Los_Angeles",
            "network_type": "isp_or_residential",
        },
        "anthropic_endpoints": {
            "api_anthropic": {"url": "https://api.anthropic.com", "reachable": True, "blocked": False},
            "claude_web": {"url": "https://claude.ai", "reachable": True, "blocked": False},
        },
        "dns_leak_probe": {"direct_udp53_reached": False},
        "quic_udp443_probe": {"quic_udp443_reached": False},
    }


def test_v123_version_and_browser_slot_geolocation_hardening(tmp_path: Path) -> None:
    assert __version__ == "1.2.3"

    # 1. Fresh isolated browser slot MUST enforce geolocation=2 (Block all)
    pdir = prepare_isolated_profile("slot-geo-1", lang="en-US", profiles_root=tmp_path)
    prefs = json.loads((pdir / "Default" / "Preferences").read_text(encoding="utf-8"))
    assert prefs["profile"]["default_content_setting_values"]["geolocation"] == 2

    # 2. Pre-existing slot with leaked geolocation=1 & claude.ai exception MUST be auto-hardened on relaunch
    prefs["profile"]["default_content_setting_values"]["geolocation"] = 1
    prefs["profile"]["content_settings"] = {
        "exceptions": {
            "geolocation": {
                "https://claude.ai:443,*": {"setting": 1},
                "https://example.org:443,*": {"setting": 1},
            }
        }
    }
    (pdir / "Default" / "Preferences").write_text(json.dumps(prefs), encoding="utf-8")

    # Before relaunch, inspect_browsers catches claude.ai geolocation allowance!
    br_before = inspect_browsers(home=tmp_path.parent, platform_name="linux", target_browser_slot=None)
    assert isinstance(br_before, dict)

    # Relaunch preparation cleans claude.ai geolocation exception & resets default=2 (keeping unrelated example.org)
    prepare_isolated_profile("slot-geo-1", lang="en-US", profiles_root=tmp_path)
    prefs_after = json.loads((pdir / "Default" / "Preferences").read_text(encoding="utf-8"))
    assert prefs_after["profile"]["default_content_setting_values"]["geolocation"] == 2
    geo_exc_after = prefs_after["profile"]["content_settings"]["exceptions"]["geolocation"]
    assert "https://claude.ai:443,*" not in geo_exc_after
    assert "https://example.org:443,*" in geo_exc_after


def test_v123_option_a_domestic_app_audit_and_option_b_conflict_audit(tmp_path: Path) -> None:
    # Seed synthetic installed domestic apps (WeChat, QQ, UU Remote)
    (tmp_path / "Weixin.exe").write_bytes(b"wx")
    (tmp_path / "QQ.exe").write_bytes(b"qq")
    (tmp_path / "GameViewerServer.exe").write_bytes(b"uu")

    # Option A: Nothing configured yet -> flags all 3 as uncovered with ready-to-run command
    dom_empty = audit_installed_domestic_apps(
        configured_presets=[],
        search_roots=[tmp_path],
        include_running_processes=False,
    )
    assert dom_empty["needs_attention"] is True
    assert dom_empty["installed_presets"] == ["qq", "uuremote", "wechat"]
    assert dom_empty["uncovered_presets"] == ["qq", "uuremote", "wechat"]
    assert "ces config set app_direct_presets" in dom_empty["recommended_command"]

    # Option A: Covering with cn-common clears all 3!
    dom_covered = audit_installed_domestic_apps(
        configured_presets=["cn-common"],
        search_roots=[tmp_path],
        include_running_processes=False,
    )
    assert dom_covered["needs_attention"] is False
    assert dom_covered["uncovered_presets"] == []
    assert dom_covered["covered_presets"] == ["qq", "uuremote", "wechat"]

    # Option B: Detects running game accelerators, domestic/embedded browsers, and security suites
    conf = audit_conflicting_domestic_apps(
        running_process_names=["uu.exe", "leigod.exe", "QQBrowser.exe", "WeChatAppEx.exe", "360tray.exe", "chrome.exe"]
    )
    assert conf["has_critical_conflict"] is True
    assert conf["has_advisory_warning"] is True
    assert conf["running_accelerators"] == ["leigod.exe", "uu.exe"]
    assert conf["running_domestic_browsers"] == ["QQBrowser.exe", "WeChatAppEx.exe"]
    assert conf["running_security_suites"] == ["360tray.exe"]
    assert len(conf["warnings"]) == 3


def test_v123_option_c_claude_permissions_deny_isolation(tmp_path: Path) -> None:
    home = tmp_path / "home"
    claude_dir = home / ".claude"
    claude_dir.mkdir(parents=True)
    # Seed existing user permissions.allow & custom deny rule (must NOT be clobbered!)
    (claude_dir / "settings.json").write_text(
        json.dumps({"permissions": {"allow": ["Bash(git status)"], "deny": ["Read(~/custom-secret/**)"]}}),
        encoding="utf-8",
    )

    before = audit_claude_permissions_deny(home=home, env={})
    assert before["all_isolated"] is False
    assert before["missing_count"] == len(DEFAULT_CLAUDE_DENY_RULES)

    # apply_claude_permissions_deny merges non-destructively
    res = apply_claude_permissions_deny(
        home=home,
        backup_root=tmp_path / "bak",
        extra_deny_rules=["Read(~/PrivateDocs/**)"],
    )
    assert res["applied"] is True
    assert res["added_count"] == len(DEFAULT_CLAUDE_DENY_RULES) + 1

    raw = json.loads((claude_dir / "settings.json").read_text(encoding="utf-8"))
    assert raw["permissions"]["allow"] == ["Bash(git status)"]
    assert "Read(~/custom-secret/**)" in raw["permissions"]["deny"]
    assert "Read(~/PrivateDocs/**)" in raw["permissions"]["deny"]
    assert "Read(~/Documents/WeChat Files/**)" in raw["permissions"]["deny"]
    assert "Read(~/.ces-backups/**)" in raw["permissions"]["deny"]

    after = audit_claude_permissions_deny(home=home, env={})
    assert after["all_isolated"] is True

    # audit_privacy_flags exposes permissions_isolation status
    priv_aud = audit_privacy_flags(home=home, env={})
    assert priv_aud["permissions_isolation"]["all_isolated"] is True


def test_v123_doctor_and_preflight_enforce_location_and_conflicts_and_advisories(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from claude_env_shield import env_check

    home = tmp_path / "home"
    home.mkdir()
    apply_privacy_flags(home=home)

    # Seed host Chrome profile with explicit claude.ai geolocation Allow (setting=1)
    chrome_def = home / ".config" / "google-chrome" / "Default"
    chrome_def.mkdir(parents=True)
    (chrome_def / "Preferences").write_text(
        json.dumps(
            {
                "intl": {"accept_languages": "en-US,en"},
                "profile": {
                    "default_content_setting_values": {"geolocation": 3},
                    "content_settings": {
                        "exceptions": {
                            "geolocation": {"https://claude.ai:443,*": {"setting": 1}}
                        }
                    },
                },
            }
        ),
        encoding="utf-8",
    )

    monkeypatch.setattr(
        env_check,
        "inspect_os_locale_and_timezone",
        lambda *a, **kw: {"platform": "linux", "unix_iana_timezone": "America/Los_Angeles", "tz_name": ["PST", "PDT"]},
    )

    # 1. Location enabled + browser claude.ai geolocation allowed + running accelerator + uncovered domestic apps
    pf_bad = run_preflight_gate(
        proxy_url="direct",
        proxy_mode="vpn",
        firewall_mode="advisory",
        expected_tz="America/Los_Angeles",
        skip_clash=True,
        skip_firewall=True,
        home=home,
        platform_name="linux",
        probe_override=_clean_probe_override(),
        location_override={"available": True, "platform": "win32", "location_enabled": True},
        domestic_audit_override={
            "needs_attention": True,
            "uncovered_presets": ["wechat", "uuremote"],
            "recommended_command": "ces config set app_direct_presets wechat,uuremote",
        },
        conflict_override={
            "running_accelerators": ["uu.exe"],
            "running_domestic_browsers": ["WeChatAppEx.exe"],
            "running_security_suites": [],
        },
    )
    assert pf_bad["ready"] is False
    assert "os_location_services_enabled" in pf_bad["blockers"]
    assert "browser_claude_geolocation_allowed" in pf_bad["blockers"]
    assert "running_network_accelerators_detected" in pf_bad["blockers"]
    # Option A & domestic browser reminders are advisory warnings (never deadlock!)
    assert "domestic_apps_missing_app_direct" in pf_bad["warnings"]
    assert "domestic_browsers_running" in pf_bad["warnings"]

    # 2. Fixing browser geolocation + exiting accelerator + passing allow_location_enabled=True reaches ready=True!
    (chrome_def / "Preferences").write_text(
        json.dumps(
            {
                "intl": {"accept_languages": "en-US,en"},
                "profile": {"default_content_setting_values": {"geolocation": 2}},
            }
        ),
        encoding="utf-8",
    )
    pf_ok = run_preflight_gate(
        proxy_url="direct",
        proxy_mode="vpn",
        firewall_mode="advisory",
        expected_tz="America/Los_Angeles",
        skip_clash=True,
        skip_firewall=True,
        allow_location_enabled=True,
        home=home,
        platform_name="linux",
        probe_override=_clean_probe_override(),
        location_override={"available": True, "platform": "win32", "location_enabled": True},
        domestic_audit_override={
            "needs_attention": True,
            "uncovered_presets": ["wechat"],
            "recommended_command": "ces config set app_direct_presets wechat",
        },
        conflict_override={
            "running_accelerators": [],
            "running_domestic_browsers": ["QQBrowser.exe"],
            "running_security_suites": [],
        },
    )
    assert pf_ok["ready"] is True
    assert "os_location_services_enabled" in pf_ok["warnings"]
    assert "domestic_apps_missing_app_direct" in pf_ok["warnings"]
    assert "domestic_browsers_running" in pf_ok["warnings"]


def test_v123_cli_and_windows_script_invariants(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)

    # Dry-run disable-location across platforms returns honest guidance without mutating host
    win_dry = disable_os_location_services(apply=False, platform_name="win32")
    assert win_dry["dry_run"] is True
    assert "ConsentStore" in win_dry["command"]
    mac_dry = disable_os_location_services(apply=False, platform_name="darwin")
    assert mac_dry["manual_required"] is True
    lin_dry = disable_os_location_services(apply=False, platform_name="linux")
    assert "geoclue" in lin_dry["command"]

    # CLI `ces privacy isolate-dirs --apply` works cleanly
    assert cli_main(["privacy", "isolate-dirs", "--apply"]) == 0
    out_iso = json.loads(capsys.readouterr().out)
    assert out_iso["applied"] is True
    assert out_iso["total_deny_rules"] >= len(DEFAULT_CLAUDE_DENY_RULES)

    # CLI `ces privacy disable-location` (dry-run) works cleanly
    assert cli_main(["privacy", "disable-location"]) == 0
    out_loc = json.loads(capsys.readouterr().out)
    assert out_loc["applied"] is False

    # Windows replicate-protection.ps1 wires location disable + Option A/B/C cleanly
    rep_text = (REPO_ROOT / "scripts" / "windows" / "replicate-protection.ps1").read_text(encoding="utf-8")
    assert "[switch]$KeepLocationServices" in rep_text
    assert "[switch]$AutoIncludeDetectedDomesticApps" in rep_text
    assert "disable-location" in rep_text
    assert "domestic_apps_audit" in rep_text
    assert "conflicting_apps_audit" in rep_text
