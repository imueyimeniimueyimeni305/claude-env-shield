"""v1.3.2 regression tests: Windows 10 compatibility & non-admin accuracy fixes.

Covers:
  1. ipv4-guard.ps1 guards Get-NetFirewallHyperVVMSetting & Set-NetFirewallHyperVVMSetting
     with Get-Command checks so Windows 10 never crashes in inventory/apply/rollback.
  2. .gitattributes pins *.cmd to CRLF and *.sh to LF; run-admin-protection.cmd uses CRLF
     bytes on disk and sets PYTHONPATH=%REPO_ROOT%\\src for zero-install ZIP execution.
  3. env_check.py uses pure-Python winreg fallback for non-admin Windows firewall inspection
     (no false -45 red on deployed hosts, no false green on undeployed hosts, honest
     requires_admin finding if registry is unreadable).
  4. uninstaller.py checks wsl.exe -l -q returncode == 0 and filters localized stub help text
     so Windows machines without installed WSL distros never false-block preflight.
"""

from __future__ import annotations

from pathlib import Path
import subprocess

import pytest

from claude_env_shield import __version__, env_check, privacy, uninstaller

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_v132_version_win10_hyperv_guard_gitattributes_and_cmd_crlf() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (1, 3, 2)

    v4_ps = (REPO_ROOT / "scripts" / "windows" / "ipv4-guard.ps1").read_text(encoding="utf-8")
    assert "Get-Command Get-NetFirewallHyperVVMSetting" in v4_ps
    assert "Get-Command Set-NetFirewallHyperVVMSetting" in v4_ps

    gitattr = (REPO_ROOT / ".gitattributes").read_text(encoding="utf-8")
    assert "*.sh text eol=lf" in gitattr
    assert "*.cmd text eol=crlf" in gitattr

    cmd_raw = (REPO_ROOT / "scripts" / "windows" / "run-admin-protection.cmd").read_bytes()
    assert b"\r\n" in cmd_raw
    cmd_text = cmd_raw.decode("utf-8")
    assert r'set "PYTHONPATH=%REPO_ROOT%\src;%PYTHONPATH%"' in cmd_text

    rep_ps = (REPO_ROOT / "scripts" / "windows" / "replicate-protection.ps1").read_text(encoding="utf-8")
    assert "$env:PYTHONPATH" in rep_ps


def test_v132_non_admin_windows_firewall_registry_parser_and_doctor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Registry rule value parser handles multi-valued pipe fields cleanly
    parsed = env_check._parse_windows_fw_rule_value(
        "v2.33|Action=Block|Active=TRUE|Dir=Out|RA6=2000::/3|RA6=64:ff9b::/96|Name=CES-Block-Public-IPv6-Direct|"
    )
    assert parsed["action"] == ["Block"]
    assert parsed["active"] == ["TRUE"]
    assert parsed["dir"] == ["Out"]
    assert "2000::/3" in parsed["ra6"]

    # 2. When non-admin winreg detects deployed rules -> doctor scores 100 / A with informational note!
    home = tmp_path / "home"
    home.mkdir()
    privacy.apply_privacy_flags(home=home)

    monkeypatch.setattr(env_check, "_is_windows_admin", lambda: False)
    monkeypatch.setattr(
        env_check,
        "_inspect_windows_firewall_registry_non_admin",
        lambda **kw: {
            "available": True,
            "requires_admin": True,
            "kernel_verified": False,
            "detected_via": "persistent_registry_non_admin",
            "guard_mode": "claude-scoped",
            "all_profiles_enabled": True,
            "ipv6_block_active": True,
            "claude_guard_block_count": 6,
            "claude_guard_active": True,
            "ipv4_default_outbound_block": False,
            "ces_ipv4_physical_nobypass_active": False,
            "ipv4_claude_isolation_active": True,
        },
    )
    monkeypatch.setattr(
        env_check,
        "inspect_os_locale_and_timezone",
        lambda *a, **kw: {
            "platform": "win32",
            "windows": {"timezone": "Pacific Standard Time", "culture": "en-US", "system_locale": "en-US", "ui_languages": ["en-US"]},
        },
    )
    monkeypatch.setattr(env_check, "inspect_browsers", lambda *a, **kw: {"chrome": {"profiles": []}, "firefox": {"profiles": []}})
    monkeypatch.setattr(env_check, "inspect_os_location_services", lambda *a, **kw: {"available": True, "location_enabled": False})
    monkeypatch.setattr(env_check, "audit_installed_domestic_apps", lambda *a, **kw: {"installed_presets": [], "uncovered_presets": [], "needs_attention": False})
    monkeypatch.setattr(env_check, "audit_conflicting_domestic_apps", lambda *a, **kw: {"running_accelerators": [], "running_domestic_browsers": [], "running_security_suites": []})
    monkeypatch.setattr(env_check, "audit_privacy_flags", lambda *a, **kw: privacy.audit_privacy_flags(home=home))
    monkeypatch.setattr(env_check, "audit_environment", lambda *a, **kw: type("A", (), {"findings": []})())

    doc_ok = env_check.run_doctor(
        expected_tz_substring="America/Los_Angeles",
        skip_clash=True,
        skip_firewall=False,
        home=None,
        platform_name="win32",
    )
    assert doc_ok["health"]["score"] == 100
    assert doc_ok["firewall_guard"]["detected_via"] == "persistent_registry_non_admin"
    assert any("PersistentStore registry" in n for n in doc_ok["notes"])

    # 3. When non-admin registry is unreadable -> honest firewall_windows_unverified_requires_admin (-15, NOT -45!)
    monkeypatch.setattr(
        env_check,
        "_inspect_windows_firewall_registry_non_admin",
        lambda **kw: {
            "available": False,
            "requires_admin": True,
            "kernel_verified": False,
            "reason": "firewall_rules_registry_unreadable",
        },
    )
    doc_unver = env_check.run_doctor(
        expected_tz_substring="America/Los_Angeles",
        skip_clash=True,
        skip_firewall=False,
        home=None,
        platform_name="win32",
    )
    assert "firewall_windows_unverified_requires_admin" in doc_unver["findings"]
    assert "firewall_ipv6_block_inactive" not in doc_unver["findings"]
    assert doc_unver["health"]["score"] == 85


def test_v132_wsl_stub_nonzero_exit_and_copyright_text_never_false_block(monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. _decode_wsl_list_output rejects Windows stub copyright/help lines while preserving real distros
    stub_sample = (
        "\ufeffCopyright (c) Microsoft Corporation. All rights reserved.\r\n"
        "For help visit https://aka.ms/wslinstall\r\n"
        "Usage: wsl.exe --install\r\n"
        "Ubuntu-22.04\r\n"
        "Debian\r\n"
    ).encode("utf-16-le")
    assert uninstaller._decode_wsl_list_output(stub_sample) == ["Ubuntu-22.04", "Debian"]

    # 2. audit_wsl_claude_residues returns [] cleanly when wsl.exe -l -q exits non-zero (no WSL installed)
    monkeypatch.setattr(uninstaller.shutil, "which", lambda cmd: r"C:\Windows\System32\wsl.exe" if cmd == "wsl.exe" else None)

    def _fake_wsl_nonzero(*args, **kwargs):
        return subprocess.CompletedProcess(
            args=args[0],
            returncode=1,
            stdout=b"Windows Subsystem for Linux has no installed distributions.\r\n",
            stderr=b"",
        )

    monkeypatch.setattr(uninstaller.subprocess, "run", _fake_wsl_nonzero)
    assert uninstaller.audit_wsl_claude_residues(platform_name="win32") == []
