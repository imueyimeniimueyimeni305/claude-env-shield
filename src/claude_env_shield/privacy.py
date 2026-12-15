"""Privacy/telemetry opt-out, Native Messaging bridge audit, OS credential audit, and CC-Switch inspection.

Deep residual auditing capabilities:
  - Official Claude Code telemetry opt-out flags in ~/.claude/settings.json
  - Chrome/Edge NativeMessagingHosts registry & manifest scan (com.anthropic.* / claude)
  - Read-only Windows Credential Manager / macOS Keychain / Linux Secret Service label check (never prints secrets)
  - Fine-grained CC-Switch / claude-code-router Claude entry audit (redacted)
"""

from __future__ import annotations

import json
import locale
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .backup import BackupTransaction, atomic_write_text

OFFICIAL_PRIVACY_ENV_FLAGS: Dict[str, str] = {
    "DISABLE_TELEMETRY": "1",
    "DISABLE_ERROR_REPORTING": "1",
    "DISABLE_BUG_COMMAND": "1",
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
}

# Cross-platform official Claude Code `permissions.deny` rules preventing Claude Code from
# reading or modifying sensitive credential vaults, CES backups/state, browser profiles,
# and domestic messaging/office/cloud-drive local data directories.
DEFAULT_CLAUDE_DENY_PATHS: Tuple[str, ...] = (
    # Core credentials & CES isolation state
    "~/.ssh/**",
    "~/.aws/**",
    "~/.gnupg/**",
    "~/.ces-backups/**",
    "~/.ces-state/**",
    "~/.ces-identities/**",
    # Domestic messaging, office & cloud-drive local data (Windows / macOS / Linux)
    "~/Documents/WeChat Files/**",
    "~/Documents/Tencent Files/**",
    "~/Documents/WXWork/**",
    "~/Documents/DingTalk/**",
    "~/Documents/Feishu/**",
    "~/Documents/Lark/**",
    "~/AppData/Roaming/Tencent/**",
    "~/AppData/Local/Tencent/**",
    "~/AppData/Roaming/WeChat/**",
    "~/AppData/Roaming/DingTalk/**",
    "~/AppData/Roaming/Feishu/**",
    "~/AppData/Roaming/BaiduNetdisk/**",
    "~/AppData/Roaming/aDrive/**",
    "~/AppData/Roaming/Netease/**",
    "~/AppData/Roaming/Kingsoft/**",
    "~/Library/Containers/com.tencent.xinWeChat/**",
    "~/Library/Containers/com.tencent.qq/**",
    "~/Library/Containers/com.tencent.WeWorkMac/**",
    # Host browser profiles (prevent cross-browser cookie/profile inspection)
    "~/AppData/Local/Google/Chrome/User Data/**",
    "~/AppData/Local/Microsoft/Edge/User Data/**",
    "~/Library/Application Support/Google/Chrome/**",
    "~/.config/google-chrome/**",
)

DEFAULT_CLAUDE_DENY_RULES: Tuple[str, ...] = tuple(
    rule
    for pattern in DEFAULT_CLAUDE_DENY_PATHS
    for rule in (f"Read({pattern})", f"Edit({pattern})")
)


def audit_claude_permissions_deny(
    *, home: Optional[Path] = None, env: Optional[Dict[str, str]] = None
) -> Dict[str, Any]:
    """Audit ~/.claude/settings.json `permissions.deny` coverage for domestic & sensitive directories."""
    from .cleanup import resolve_claude_config_dir

    explicit_home = home is not None
    home = home or Path.home()
    env_map = env if env is not None else dict(os.environ)
    claude_dir = resolve_claude_config_dir(home=home if explicit_home else None, env=env_map)
    settings_path = claude_dir / "settings.json"

    configured_deny: List[str] = []
    if settings_path.is_file():
        try:
            raw = json.loads(settings_path.read_text(encoding="utf-8-sig"))
            if isinstance(raw, dict):
                perms = raw.get("permissions")
                if isinstance(perms, dict) and isinstance(perms.get("deny"), list):
                    configured_deny = [str(x).strip() for x in perms["deny"] if str(x).strip()]
        except Exception:
            pass

    existing_set = set(configured_deny)
    missing = [r for r in DEFAULT_CLAUDE_DENY_RULES if r not in existing_set]
    return {
        "settings_path": str(settings_path),
        "all_isolated": len(missing) == 0,
        "configured_deny_count": len(configured_deny),
        "recommended_count": len(DEFAULT_CLAUDE_DENY_RULES),
        "missing_count": len(missing),
        "missing_rules": missing,
    }


def apply_claude_permissions_deny(
    *,
    home: Optional[Path] = None,
    backup_root: Optional[Path] = None,
    extra_deny_rules: Sequence[str] = (),
) -> Dict[str, Any]:
    """Backup ~/.claude/settings.json and merge default + custom `permissions.deny` rules non-destructively."""
    from .cleanup import resolve_claude_config_dir

    explicit_home = home is not None
    home = home or Path.home()
    claude_dir = resolve_claude_config_dir(home=home if explicit_home else None)
    settings_path = claude_dir / "settings.json"
    settings_path.parent.mkdir(parents=True, exist_ok=True)

    backup_dir: Optional[str] = None
    existing: Dict[str, Any] = {}
    if settings_path.is_file():
        tx = BackupTransaction(backup_root or (home / ".ces-backups"), label="ces-privacy-deny-rules")
        tx.snapshot_copy(settings_path, scope="telemetry", note="Pre-permissions-deny backup")
        backup_dir = str(tx.run_dir)
        try:
            parsed = json.loads(settings_path.read_text(encoding="utf-8-sig"))
            if isinstance(parsed, dict):
                existing = parsed
        except Exception:
            existing = {}

    perms = dict(existing.get("permissions") or {}) if isinstance(existing.get("permissions"), dict) else {}
    cur_deny = [str(x).strip() for x in (perms.get("deny") or []) if str(x).strip()] if isinstance(perms.get("deny"), list) else []
    added: List[str] = []
    for rule in list(DEFAULT_CLAUDE_DENY_RULES) + [str(r).strip() for r in extra_deny_rules if str(r).strip()]:
        if rule not in cur_deny:
            cur_deny.append(rule)
            added.append(rule)
    perms["deny"] = cur_deny
    existing["permissions"] = perms
    atomic_write_text(settings_path, json.dumps(existing, ensure_ascii=False, indent=2) + "\n")
    return {
        "applied": True,
        "settings_path": str(settings_path),
        "backup_dir": backup_dir,
        "added_count": len(added),
        "total_deny_rules": len(cur_deny),
    }


def inspect_os_location_services(platform_name: Optional[str] = None) -> Dict[str, Any]:
    """Read-only inspection of OS physical Location Services (Windows / macOS / Linux)."""
    plat = platform_name or sys.platform

    if plat == "win32":
        if sys.platform != "win32":
            return {"available": False, "platform": "win32", "reason": "non_windows_host"}
        import winreg

        def _read_reg(hive: int, subkey: str, val_name: str) -> Any:
            try:
                with winreg.OpenKey(hive, subkey) as k:
                    val, _ = winreg.QueryValueEx(k, val_name)
                    return val
            except OSError:
                return None

        machine_val = _read_reg(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location",
            "Value",
        )
        user_val = _read_reg(
            winreg.HKEY_CURRENT_USER,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location",
            "Value",
        )
        lfsvc_start = _read_reg(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Services\lfsvc",
            "Start",
        )
        m_low = str(machine_val or "").strip().lower()
        u_low = str(user_val or "").strip().lower()
        # Windows Location Services is OFF if the machine master switch is Deny, OR user switch is Deny, OR lfsvc is Disabled (4)
        disabled = (m_low == "deny") or (u_low == "deny") or (lfsvc_start == 4)
        return {
            "available": True,
            "platform": "win32",
            "location_enabled": not disabled,
            "machine_consent": str(machine_val) if machine_val is not None else "(unset)",
            "user_consent": str(user_val) if user_val is not None else "(unset)",
            "lfsvc_start_type": int(lfsvc_start) if isinstance(lfsvc_start, int) else None,
            "fix_hint": "Run `ces privacy disable-location --apply` in Administrator PowerShell (or turn off Location in Windows Settings -> Privacy & security -> Location).",
        }

    if plat == "darwin":
        try:
            proc = subprocess.run(
                [
                    "defaults",
                    "read",
                    "/var/db/locationd/Library/Preferences/ByHost/com.apple.locationd",
                    "LocationServicesEnabled",
                ],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if proc.returncode == 0:
                val = proc.stdout.strip()
                enabled = val in ("1", "true", "YES")
                return {
                    "available": True,
                    "platform": "darwin",
                    "location_enabled": enabled,
                    "raw_value": val,
                    "fix_hint": "Turn off Location Services in macOS System Settings -> Privacy & Security -> Location Services.",
                }
            return {
                "available": False,
                "platform": "darwin",
                "unverified": True,
                "reason": "locationd_pref_unreadable_without_root_or_fda",
                "fix_hint": "Verify Location Services is OFF in macOS System Settings -> Privacy & Security -> Location Services.",
            }
        except Exception as exc:
            return {"available": False, "platform": "darwin", "error_type": type(exc).__name__}

    # Linux (geoclue service)
    if shutil.which("systemctl"):
        try:
            proc = subprocess.run(
                ["systemctl", "is-active", "geoclue.service"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            state = proc.stdout.strip().lower()
            return {
                "available": True,
                "platform": plat,
                "location_enabled": state == "active",
                "geoclue_state": state or "inactive",
                "fix_hint": "Run `sudo systemctl mask --now geoclue.service` to disable Linux geolocation.",
            }
        except Exception as exc:
            return {"available": False, "platform": plat, "error_type": type(exc).__name__}
    return {"available": False, "platform": plat, "reason": "no_location_service_manager"}


def disable_os_location_services(*, apply: bool = False, platform_name: Optional[str] = None) -> Dict[str, Any]:
    """Preview or disable OS physical Location Services to prevent Wi-Fi BSSID coordinate leaks."""
    plat = platform_name or sys.platform

    if plat == "win32":
        ps_cmd = (
            "New-Item -Path 'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\location' -Force | Out-Null; "
            "Set-ItemProperty -Path 'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\location' -Name 'Value' -Value 'Deny' -Type String; "
            "New-Item -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\location' -Force | Out-Null; "
            "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\location' -Name 'Value' -Value 'Deny' -Type String; "
            "Stop-Service -Name lfsvc -Force -ErrorAction SilentlyContinue; "
            "Set-Service -Name lfsvc -StartupType Disabled -ErrorAction SilentlyContinue"
        )
        if not apply:
            return {
                "applied": False,
                "dry_run": True,
                "platform": "win32",
                "requires_admin": True,
                "command": ps_cmd,
                "note": "Dry-run only. Re-run with --apply in Administrator PowerShell to disable Windows Location Services.",
            }
        if sys.platform != "win32":
            raise RuntimeError("Cannot apply Windows location disable on a non-Windows host.")
        import winreg

        user_updated = False
        machine_updated = False
        service_disabled = False
        warnings: List[str] = []
        try:
            with winreg.CreateKey(
                winreg.HKEY_CURRENT_USER,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location",
            ) as k:
                winreg.SetValueEx(k, "Value", 0, winreg.REG_SZ, "Deny")
                user_updated = True
        except OSError as exc:
            warnings.append(f"HKCU location update failed: {exc}")

        try:
            with winreg.CreateKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location",
            ) as k:
                winreg.SetValueEx(k, "Value", 0, winreg.REG_SZ, "Deny")
                machine_updated = True
        except PermissionError:
            warnings.append("Administrator privileges required to update HKLM location master switch and disable lfsvc.")
        except OSError as exc:
            warnings.append(f"HKLM location update failed: {exc}")

        if machine_updated:
            try:
                proc = subprocess.run(
                    [
                        "powershell.exe",
                        "-NoProfile",
                        "-NonInteractive",
                        "-Command",
                        "Stop-Service -Name lfsvc -Force -ErrorAction SilentlyContinue; "
                        "Set-Service -Name lfsvc -StartupType Disabled -ErrorAction SilentlyContinue",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                service_disabled = proc.returncode == 0
            except Exception as exc:
                warnings.append(f"Could not disable lfsvc service: {exc}")

        return {
            "applied": user_updated or machine_updated,
            "platform": "win32",
            "user_consent_denied": user_updated,
            "machine_consent_denied": machine_updated,
            "lfsvc_disabled": service_disabled,
            "warnings": warnings,
            "post_check": inspect_os_location_services(platform_name="win32"),
        }

    if plat == "darwin":
        return {
            "applied": False,
            "platform": "darwin",
            "manual_required": True,
            "command": "open 'x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices'",
            "note": "On modern macOS (SIP), disable Location Services in System Settings -> Privacy & Security -> Location Services.",
        }

    return {
        "applied": False,
        "platform": plat,
        "requires_root": True,
        "command": "sudo systemctl mask --now geoclue.service",
        "note": "Run the command above with sudo to disable Linux geoclue location service.",
    }


def audit_privacy_flags(
    *, home: Optional[Path] = None, env: Optional[Dict[str, str]] = None
) -> Dict[str, Any]:
    """Check whether official Claude Code telemetry opt-out flags are active."""
    from .cleanup import resolve_claude_config_dir

    explicit_home = home is not None
    home = home or Path.home()
    env_map = env if env is not None else dict(os.environ)
    claude_dir = resolve_claude_config_dir(home=home if explicit_home else None, env=env_map)
    settings_path = claude_dir / "settings.json"
    settings_env: Dict[str, Any] = {}
    if settings_path.is_file():
        try:
            raw = json.loads(settings_path.read_text(encoding="utf-8-sig"))
            if isinstance(raw, dict) and isinstance(raw.get("env"), dict):
                settings_env = raw["env"]
        except Exception:
            pass

    status: Dict[str, Any] = {}
    missing: List[str] = []
    for key, expected in OFFICIAL_PRIVACY_ENV_FLAGS.items():
        in_env = str(env_map.get(key, "")) == expected
        in_settings = str(settings_env.get(key, "")) == expected
        active = in_env or in_settings
        status[key] = {
            "expected": expected,
            "in_process_env": in_env,
            "in_claude_settings": in_settings,
            "active": active,
        }
        if not active:
            missing.append(key)

    return {
        "settings_path": str(settings_path),
        "all_enabled": len(missing) == 0,
        "missing_flags": missing,
        "flags": status,
        "permissions_isolation": audit_claude_permissions_deny(home=home if explicit_home else None, env=env_map),
    }


def apply_privacy_flags(
    *,
    home: Optional[Path] = None,
    backup_root: Optional[Path] = None,
    proxy_url: Optional[str] = None,
    include_deny_isolation: bool = True,
    extra_deny_rules: Sequence[str] = (),
) -> Dict[str, Any]:
    """Backup ~/.claude/settings.json (honoring CLAUDE_CONFIG_DIR) and write official telemetry opt-out + directory isolation rules."""
    from .cleanup import resolve_claude_config_dir

    explicit_home = home is not None
    home = home or Path.home()
    claude_dir = resolve_claude_config_dir(home=home if explicit_home else None)
    settings_path = claude_dir / "settings.json"
    settings_path.parent.mkdir(parents=True, exist_ok=True)

    backup_dir: Optional[str] = None
    existing: Dict[str, Any] = {}
    if settings_path.is_file():
        tx = BackupTransaction(backup_root or (home / ".ces-backups"), label="ces-privacy-settings")
        tx.snapshot_copy(settings_path, scope="telemetry", note="Pre-privacy-flags backup")
        backup_dir = str(tx.run_dir)
        try:
            parsed = json.loads(settings_path.read_text(encoding="utf-8-sig"))
            if isinstance(parsed, dict):
                existing = parsed
        except Exception:
            existing = {}

    env_block = dict(existing.get("env") or {})
    for k, v in OFFICIAL_PRIVACY_ENV_FLAGS.items():
        env_block[k] = v
    if proxy_url:
        env_block["HTTPS_PROXY"] = proxy_url
        env_block["HTTP_PROXY"] = proxy_url
        env_block.setdefault("NO_PROXY", "localhost,127.0.0.1,::1")

    existing["env"] = env_block
    deny_added = 0
    if include_deny_isolation:
        perms = dict(existing.get("permissions") or {}) if isinstance(existing.get("permissions"), dict) else {}
        cur_deny = [str(x).strip() for x in (perms.get("deny") or []) if str(x).strip()] if isinstance(perms.get("deny"), list) else []
        for rule in list(DEFAULT_CLAUDE_DENY_RULES) + [str(r).strip() for r in extra_deny_rules if str(r).strip()]:
            if rule not in cur_deny:
                cur_deny.append(rule)
                deny_added += 1
        perms["deny"] = cur_deny
        existing["permissions"] = perms

    atomic_write_text(settings_path, json.dumps(existing, ensure_ascii=False, indent=2) + "\n")
    return {
        "applied": True,
        "settings_path": str(settings_path),
        "backup_dir": backup_dir,
        "written_keys": sorted(OFFICIAL_PRIVACY_ENV_FLAGS.keys())
        + (["HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY"] if proxy_url else []),
        "deny_rules_added": deny_added,
    }


def audit_native_messaging_hosts(
    *, home: Optional[Path] = None, platform_name: Optional[str] = None
) -> List[Dict[str, Any]]:
    """Audit browser NativeMessagingHosts manifests/registry keys referencing Claude/Anthropic."""
    explicit_home = home is not None
    home = home or Path.home()
    plat = platform_name or sys.platform
    findings: List[Dict[str, Any]] = []

    if plat == "win32":
        if sys.platform == "win32":
            import winreg

            hives = [
                ("HKCU:\\", winreg.HKEY_CURRENT_USER),
                ("HKLM:\\", winreg.HKEY_LOCAL_MACHINE),
            ]
            subkeys = [
                r"Software\Google\Chrome\NativeMessagingHosts",
                r"Software\Chromium\NativeMessagingHosts",
                r"Software\Microsoft\Edge\NativeMessagingHosts",
                r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts",
                r"Software\Vivaldi\NativeMessagingHosts",
                r"Software\Opera Software\NativeMessagingHosts",
                r"Software\Mozilla\NativeMessagingHosts",
                r"Software\WOW6432Node\Google\Chrome\NativeMessagingHosts",
                r"Software\WOW6432Node\Microsoft\Edge\NativeMessagingHosts",
                r"Software\WOW6432Node\Mozilla\NativeMessagingHosts",
            ]
            for hive_prefix, hive in hives:
                for sub in subkeys:
                    try:
                        with winreg.OpenKey(hive, sub) as parent:
                            idx = 0
                            while True:
                                try:
                                    name = winreg.EnumKey(parent, idx)
                                    idx += 1
                                except OSError:
                                    break
                                if not re.search(r"claude|anthropic", name, re.I):
                                    continue
                                manifest_val = ""
                                try:
                                    with winreg.OpenKey(parent, name) as child:
                                        val, _ = winreg.QueryValueEx(child, "")
                                        manifest_val = str(val or "")
                                except OSError:
                                    pass
                                findings.append(
                                    {
                                        "platform": "win32",
                                        "source": "registry",
                                        "location": hive_prefix + sub,
                                        "name": name,
                                        "manifest_path": manifest_val,
                                    }
                                )
                    except OSError:
                        continue
        return findings
    else:
        if plat == "darwin":
            app_sup = home / "Library" / "Application Support"
            dirs = [
                app_sup / "Google" / "Chrome" / "NativeMessagingHosts",
                app_sup / "Google" / "Chrome Beta" / "NativeMessagingHosts",
                app_sup / "Google" / "Chrome Canary" / "NativeMessagingHosts",
                app_sup / "Chromium" / "NativeMessagingHosts",
                app_sup / "Microsoft Edge" / "NativeMessagingHosts",
                app_sup / "Microsoft Edge Beta" / "NativeMessagingHosts",
                app_sup / "Microsoft Edge Canary" / "NativeMessagingHosts",
                app_sup / "BraveSoftware" / "Brave-Browser" / "NativeMessagingHosts",
                app_sup / "Arc" / "User Data" / "NativeMessagingHosts",
                app_sup / "Vivaldi" / "NativeMessagingHosts",
                app_sup / "com.operasoftware.Opera" / "NativeMessagingHosts",
                app_sup / "Mozilla" / "NativeMessagingHosts",
            ]
            if not explicit_home:
                dirs.extend(
                    [
                        Path("/Library/Google/Chrome/NativeMessagingHosts"),
                        Path("/Library/Application Support/Google/Chrome/NativeMessagingHosts"),
                        Path("/Library/Application Support/Microsoft Edge/NativeMessagingHosts"),
                        Path("/Library/Application Support/Mozilla/NativeMessagingHosts"),
                    ]
                )
        else:
            xdg = home / ".config" if explicit_home else Path(os.environ.get("XDG_CONFIG_HOME", str(home / ".config")))
            dirs = [
                xdg / "google-chrome" / "NativeMessagingHosts",
                xdg / "google-chrome-beta" / "NativeMessagingHosts",
                xdg / "chromium" / "NativeMessagingHosts",
                xdg / "microsoft-edge" / "NativeMessagingHosts",
                xdg / "BraveSoftware" / "Brave-Browser" / "NativeMessagingHosts",
                xdg / "vivaldi" / "NativeMessagingHosts",
                xdg / "opera" / "NativeMessagingHosts",
                home / ".mozilla" / "native-messaging-hosts",
            ]
        seen_mf: set[str] = set()
        for d in dirs:
            if not d.is_dir():
                continue
            try:
                candidates = sorted(d.glob("*.json"))
            except OSError:
                continue
            for mf in candidates:
                mkey = str(mf)
                if mkey in seen_mf:
                    continue
                if re.search(r"claude|anthropic", mf.name, re.I):
                    seen_mf.add(mkey)
                    findings.append(
                        {
                            "platform": plat,
                            "source": "manifest_file",
                            "name": mf.stem,
                            "manifest_path": mkey,
                        }
                    )

    return findings


def _win32_enumerate_claude_credentials() -> Optional[List[str]]:
    """Enumerate Windows Credential Manager target names via native Win32 CredEnumerateW (locale-independent)."""
    if sys.platform != "win32":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        class _CREDENTIALW(ctypes.Structure):
            _fields_ = [
                ("Flags", wintypes.DWORD),
                ("Type", wintypes.DWORD),
                ("TargetName", wintypes.LPWSTR),
                ("Comment", wintypes.LPWSTR),
                ("LastWritten", wintypes.FILETIME),
                ("CredentialBlobSize", wintypes.DWORD),
                ("CredentialBlob", ctypes.c_void_p),
                ("Persist", wintypes.DWORD),
                ("AttributeCount", wintypes.DWORD),
                ("Attributes", ctypes.c_void_p),
                ("TargetAlias", wintypes.LPWSTR),
                ("UserName", wintypes.LPWSTR),
            ]

        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        advapi32.CredEnumerateW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(ctypes.POINTER(ctypes.POINTER(_CREDENTIALW))),
        ]
        advapi32.CredEnumerateW.restype = wintypes.BOOL
        advapi32.CredFree.argtypes = [ctypes.c_void_p]

        count = wintypes.DWORD(0)
        creds_ptr = ctypes.POINTER(ctypes.POINTER(_CREDENTIALW))()
        if not advapi32.CredEnumerateW(None, 0, ctypes.byref(count), ctypes.byref(creds_ptr)):
            err = ctypes.get_last_error()
            if err == 1168:  # ERROR_NOT_FOUND (empty vault)
                return []
            return None
        try:
            hits: List[str] = []
            for i in range(count.value):
                c = creds_ptr[i].contents
                tname = c.TargetName or ""
                uname = c.UserName or ""
                comment = c.Comment or ""
                if re.search(r"claude|anthropic", f"{tname} {uname} {comment}", re.I) and tname:
                    hits.append(tname)
            return sorted(set(hits))
        finally:
            advapi32.CredFree(creds_ptr)
    except Exception:
        return None


def audit_os_credential_store(platform_name: Optional[str] = None) -> Dict[str, Any]:
    """Read-only scan of OS credential store labels for Claude/Anthropic entries (never reads secrets)."""
    plat = platform_name or sys.platform
    targets: List[str] = []

    if plat == "win32":
        native_hits = _win32_enumerate_claude_credentials()
        if native_hits is not None:
            targets = native_hits
        else:
            try:
                oem_enc = locale.getpreferredencoding(False) or "utf-8"
                proc = subprocess.run(
                    ["cmdkey.exe", "/list"],
                    capture_output=True,
                    text=True,
                    encoding=oem_enc,
                    errors="replace",
                    timeout=10,
                )
                for line in proc.stdout.splitlines():
                    m = re.search(r"(?:Target|目标|ターゲット|대상)\s*:\s*(.+)", line, re.I)
                    if m and re.search(r"claude|anthropic", m.group(1), re.I):
                        targets.append(m.group(1).strip())
            except Exception:
                pass
        targets = sorted(set(targets))
        return {
            "store": "Windows Credential Manager",
            "entry_count": len(targets),
            "target_labels": targets,
            "removal_hint": "Run `ces uninstall --purge-os-credentials --apply` or `cmdkey /delete:<TargetLabel>`.",
        }

    if plat == "darwin":
        mac_unverified = False
        mac_reason: Optional[str] = None
        try:
            proc = subprocess.run(
                ["security", "dump-keychain"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
            )
            if proc.returncode != 0:
                mac_unverified = True
                mac_reason = f"security_dump_keychain_exit_{proc.returncode}"
            for line in proc.stdout.splitlines():
                if not any(
                    tag in line
                    for tag in ('"svce"<blob>=', '"srvr"<blob>=', '"acct"<blob>=', '"desc"<blob>=', "0x00000007 <blob>=")
                ):
                    continue
                rhs = line.split("=", 1)[-1].strip()
                label = ""
                m_q = re.search(r'"([^"]+)"\s*$', rhs)
                if m_q:
                    label = m_q.group(1)
                elif rhs.startswith("0x"):
                    hex_part = rhs.split()[0][2:]
                    try:
                        label = bytes.fromhex(hex_part).decode("utf-8", errors="ignore").rstrip("\x00").strip()
                    except ValueError:
                        label = ""
                else:
                    label = rhs.strip('"')
                label = label.replace("\x00", "").strip()
                if label and re.search(r"claude|anthropic", label, re.I):
                    targets.append(label)
        except Exception:
            mac_unverified = True
            mac_reason = "security_dump_keychain_unavailable"
        targets = sorted(set(targets))
        return {
            "store": "macOS Keychain",
            "entry_count": len(targets),
            "target_labels": targets,
            "keyring_unverified": mac_unverified,
            "reason": mac_reason,
            "removal_hint": (
                "Remove via `ces uninstall --purge-os-credentials --apply` or Keychain Access "
                "(note: Apple Data Protection / iCloud Keychain items require Keychain Access / Passwords app)."
            ),
        }

    # Linux Secret Service (GNOME Keyring / libsecret via secret-tool) + KWallet detection:
    # Enumerate schemas broadly and explicitly report unverified state on headless/no-D-Bus sessions!
    st_exe = shutil.which("secret-tool")
    linux_entries: List[Dict[str, Any]] = []
    keyring_unverified = False
    unverified_reason: Optional[str] = None
    kwallet_present = any((Path.home() / ".local" / "share" / "kwalletd").glob("*.kwl")) if (Path.home() / ".local" / "share" / "kwalletd").is_dir() else False
    if st_exe:
        seen_sig = set()
        dbus_errors = 0
        schemas = (
            "org.freedesktop.Secret.Generic",
            "chrome_libsecret_os_crypt_password_v2",
            "chrome_libsecret_os_crypt_password_v1",
            "org.gnome.keyring.NetworkPassword",
        )
        for schema_name in schemas:
            try:
                r = subprocess.run(
                    [st_exe, "search", "--all", "xdg:schema", schema_name],
                    capture_output=True,
                    text=True,
                    timeout=8,
                )
                err_low = (r.stderr or "").lower()
                if r.returncode != 0 and any(tok in err_low for tok in ("dbus", "d-bus", "cannot autolaunch", "session bus", "locked", "no such")):
                    dbus_errors += 1
                    continue
                cur_label = ""
                cur_attrs: Dict[str, str] = {}

                def _flush_block() -> None:
                    if not cur_label and not cur_attrs:
                        return
                    hay = cur_label + " " + " ".join(f"{k}={v}" for k, v in cur_attrs.items())
                    if re.search(r"claude|anthropic", hay, re.I):
                        sig = (cur_label, tuple(sorted(cur_attrs.items())))
                        if sig not in seen_sig:
                            seen_sig.add(sig)
                            targets.append(cur_label or ",".join(f"{k}={v}" for k, v in sorted(cur_attrs.items())))
                            linux_entries.append({"label": cur_label, "attributes": dict(cur_attrs)})

                for raw_line in r.stdout.splitlines():
                    line = raw_line.strip()
                    if line.startswith("[") and line.endswith("]"):
                        _flush_block()
                        cur_label = ""
                        cur_attrs = {}
                    elif line.lower().startswith("label ="):
                        cur_label = line.split("=", 1)[1].strip()
                    elif line.lower().startswith("attribute.") and "=" in line:
                        kpart, vpart = line.split("=", 1)
                        akey = kpart.strip()[len("attribute.") :].strip()
                        aval = vpart.strip()
                        if akey and aval:
                            cur_attrs[akey] = aval
                _flush_block()
            except Exception:
                dbus_errors += 1
        if dbus_errors == len(schemas):
            keyring_unverified = True
            unverified_reason = "dbus_or_keyring_locked_unavailable"
        targets = sorted(set(targets))
    if kwallet_present:
        keyring_unverified = True
        unverified_reason = (
            f"{unverified_reason}+kde_kwallet_detected"
            if unverified_reason
            else "kde_kwallet_detected_manual_check_required"
        )
    return {
        "store": "Linux Secret Service",
        "entry_count": len(targets),
        "target_labels": targets,
        "linux_entries": linux_entries,
        "kwallet_detected": kwallet_present,
        "keyring_unverified": keyring_unverified,
        "reason": unverified_reason,
        "removal_hint": "Run `ces uninstall --purge-os-credentials --apply` or clear matching entries with `secret-tool clear` (or KWalletManager).",
    }


def purge_os_credential_store(
    *, platform_name: Optional[str] = None, target_labels: Optional[List[str]] = None
) -> Dict[str, Any]:
    """Explicit opt-in purge of verified Claude/Anthropic OS credential labels (never touches unrelated entries)."""
    plat = platform_name or sys.platform
    audit = audit_os_credential_store(platform_name=plat) if target_labels is None else {"store": plat, "target_labels": target_labels}
    candidates = [
        lbl for lbl in (audit.get("target_labels") or []) if re.search(r"claude|anthropic", str(lbl), re.I)
    ]
    removed: List[Dict[str, Any]] = []

    if plat == "win32":
        cred_delete = None
        try:
            import ctypes

            advapi32 = ctypes.windll.advapi32  # type: ignore[attr-defined]
            advapi32.CredDeleteW.argtypes = [ctypes.c_wchar_p, ctypes.c_ulong, ctypes.c_ulong]
            advapi32.CredDeleteW.restype = ctypes.c_bool
            cred_delete = advapi32.CredDeleteW
        except Exception:
            cred_delete = None
        for lbl in candidates:
            clean_target = re.sub(r"^[^=]+target=", "", lbl, flags=re.I).strip()
            deleted_ok = False
            if cred_delete is not None:
                # Try ALL Windows credential types (Generic=1, DomainPassword=2, DomainVisiblePassword=4) without early break
                for cred_type in (1, 2, 4):
                    if cred_delete(clean_target, cred_type, 0):
                        deleted_ok = True
            if not deleted_ok:
                r = subprocess.run(["cmdkey.exe", f"/delete:{clean_target}"], capture_output=True, timeout=10)
                deleted_ok = r.returncode == 0
            removed.append({"label": lbl, "deleted": deleted_ok})
    elif plat == "darwin":
        for lbl in candidates:
            clean_lbl = str(lbl).replace("\x00", "").strip()
            if not clean_lbl:
                continue
            deleted_any = False
            # Loop to delete duplicate generic & internet keychain entries by service (-s), label (-l), or account (-a)
            for cmd in (
                ["security", "delete-generic-password", "-s", clean_lbl],
                ["security", "delete-generic-password", "-l", clean_lbl],
                ["security", "delete-generic-password", "-a", clean_lbl],
                ["security", "delete-internet-password", "-s", clean_lbl],
                ["security", "delete-internet-password", "-l", clean_lbl],
                ["security", "delete-internet-password", "-a", clean_lbl],
            ):
                for _ in range(10):
                    r = subprocess.run(cmd, capture_output=True, timeout=10)
                    if r.returncode != 0:
                        break
                    deleted_any = True
            removed.append({"label": lbl, "deleted": deleted_any})
    else:
        st_exe = shutil.which("secret-tool")
        if st_exe:
            entries = audit.get("linux_entries") or []
            if entries:
                for ent in entries:
                    attrs = ent.get("attributes") or {}
                    if not attrs:
                        continue
                    cmd = [st_exe, "clear"]
                    for k, v in attrs.items():
                        cmd.extend([str(k), str(v)])
                    r = subprocess.run(cmd, capture_output=True, timeout=10)
                    removed.append({"label": ent.get("label") or str(attrs), "deleted": r.returncode == 0})
            else:
                for attr, val in (
                    ("service", "Claude Code-credentials"),
                    ("application", "Claude"),
                    ("service", "claude"),
                    ("service", "anthropic"),
                ):
                    r = subprocess.run([st_exe, "clear", attr, val], capture_output=True, timeout=10)
                    removed.append({"label": f"{attr}={val}", "deleted": r.returncode == 0})

    return {
        "store": audit.get("store", plat),
        "attempted": len(candidates) if plat in ("win32", "darwin") else len(removed),
        "deleted_count": sum(1 for item in removed if item["deleted"]),
        "results": removed,
    }


def audit_cc_switch_entries(*, home: Optional[Path] = None, platform_name: Optional[str] = None) -> Dict[str, Any]:
    """Inspect CC-Switch / claude-code-router configuration files for Claude entries without printing secrets."""
    explicit_home = home is not None
    home = home or Path.home()
    plat = platform_name or sys.platform
    if plat == "win32":
        appdata = (
            home / "AppData" / "Roaming"
            if explicit_home
            else Path(os.environ.get("APPDATA", str(home / "AppData" / "Roaming")))
        )
        local = (
            home / "AppData" / "Local"
            if explicit_home
            else Path(os.environ.get("LOCALAPPDATA", str(home / "AppData" / "Local")))
        )
        tauri_dirs = sorted(local.glob("com.ccswitch*")) if local.is_dir() else []
        dirs = [home / ".cc-switch", home / ".claude-code-router", appdata / "cc-switch", local / "cc-switch", *tauri_dirs]
    elif plat == "darwin":
        dirs = [
            home / ".cc-switch",
            home / ".claude-code-router",
            home / "Library" / "Application Support" / "cc-switch",
        ]
    else:
        xdg = home / ".config" if explicit_home else Path(os.environ.get("XDG_CONFIG_HOME", str(home / ".config")))
        dirs = [home / ".cc-switch", home / ".claude-code-router", xdg / "cc-switch"]

    found_files: List[Dict[str, Any]] = []
    for d in dirs:
        if not d.is_dir():
            continue
        for f in sorted(d.rglob("*")):
            if not f.is_file() or f.suffix.lower() not in (".json", ".yaml", ".yml", ".toml", ".db", ".sqlite"):
                continue
            claude_hits = 0
            if f.suffix.lower() == ".json":
                try:
                    raw = f.read_text(encoding="utf-8", errors="ignore")
                    claude_hits = len(re.findall(r"claude|anthropic", raw, re.I))
                except OSError:
                    pass
            found_files.append(
                {
                    "path": str(f),
                    "kind": f.suffix.lower().lstrip("."),
                    "size_bytes": f.stat().st_size,
                    "claude_reference_hits": claude_hits,
                }
            )

    return {
        "detected": len(found_files) > 0,
        "file_count": len(found_files),
        "files": found_files,
    }
