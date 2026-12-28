"""Cross-platform OS timezone alignment helper and Claude Code CLI runtime inspector."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any, Dict, List, Optional


# Global IANA -> Windows tzutil ID mappings (North America, Europe, APAC, LATAM, MEA, UTC + legacy aliases)
IANA_TO_WINDOWS_TZ: Dict[str, str] = {
    "America/Los_Angeles": "Pacific Standard Time",
    "US/Pacific": "Pacific Standard Time",
    "America/Vancouver": "Pacific Standard Time",
    "America/Tijuana": "Pacific Standard Time (Mexico)",
    "America/Anchorage": "Alaskan Standard Time",
    "Pacific/Honolulu": "Hawaiian Standard Time",
    "America/Denver": "Mountain Standard Time",
    "US/Mountain": "Mountain Standard Time",
    "America/Edmonton": "Mountain Standard Time",
    "America/Boise": "Mountain Standard Time",
    "America/Phoenix": "US Mountain Standard Time",
    "America/Chicago": "Central Standard Time",
    "US/Central": "Central Standard Time",
    "America/Winnipeg": "Central Standard Time",
    "America/Regina": "Canada Central Standard Time",
    "America/Mexico_City": "Central Standard Time (Mexico)",
    "America/New_York": "Eastern Standard Time",
    "US/Eastern": "Eastern Standard Time",
    "America/Detroit": "Eastern Standard Time",
    "America/Kentucky/Louisville": "Eastern Standard Time",
    "America/Indiana/Indianapolis": "US Eastern Standard Time",
    "America/Toronto": "Eastern Standard Time",
    "America/Montreal": "Eastern Standard Time",
    "America/Halifax": "Atlantic Standard Time",
    "America/St_Johns": "Newfoundland Standard Time",
    "America/Bogota": "SA Pacific Standard Time",
    "America/Lima": "SA Pacific Standard Time",
    "America/Santiago": "Pacific SA Standard Time",
    "America/Sao_Paulo": "E. South America Standard Time",
    "America/Buenos_Aires": "Argentina Standard Time",
    "Atlantic/Reykjavik": "Greenwich Standard Time",
    "Europe/London": "GMT Standard Time",
    "Europe/Dublin": "GMT Standard Time",
    "Europe/Lisbon": "GMT Standard Time",
    "Europe/Paris": "Romance Standard Time",
    "Europe/Madrid": "Romance Standard Time",
    "Europe/Brussels": "Romance Standard Time",
    "Europe/Copenhagen": "Romance Standard Time",
    "Europe/Berlin": "W. Europe Standard Time",
    "Europe/Amsterdam": "W. Europe Standard Time",
    "Europe/Zurich": "W. Europe Standard Time",
    "Europe/Rome": "W. Europe Standard Time",
    "Europe/Stockholm": "W. Europe Standard Time",
    "Europe/Oslo": "W. Europe Standard Time",
    "Europe/Vienna": "W. Europe Standard Time",
    "Europe/Luxembourg": "W. Europe Standard Time",
    "Europe/Warsaw": "Central European Standard Time",
    "Europe/Zagreb": "Central European Standard Time",
    "Europe/Prague": "Central Europe Standard Time",
    "Europe/Budapest": "Central Europe Standard Time",
    "Europe/Bratislava": "Central Europe Standard Time",
    "Europe/Belgrade": "Central Europe Standard Time",
    "Europe/Athens": "GTB Standard Time",
    "Europe/Bucharest": "GTB Standard Time",
    "Europe/Helsinki": "FLE Standard Time",
    "Europe/Sofia": "FLE Standard Time",
    "Europe/Tallinn": "FLE Standard Time",
    "Europe/Riga": "FLE Standard Time",
    "Europe/Vilnius": "FLE Standard Time",
    "Europe/Kyiv": "FLE Standard Time",
    "Europe/Kiev": "FLE Standard Time",
    "Europe/Istanbul": "Turkey Standard Time",
    "Africa/Cairo": "Egypt Standard Time",
    "Africa/Nairobi": "E. Africa Standard Time",
    "Africa/Johannesburg": "South Africa Standard Time",
    "Asia/Jerusalem": "Israel Standard Time",
    "Asia/Riyadh": "Arab Standard Time",
    "Asia/Dubai": "Arabian Standard Time",
    "Asia/Kolkata": "India Standard Time",
    "Asia/Calcutta": "India Standard Time",
    "Asia/Bangkok": "SE Asia Standard Time",
    "Asia/Jakarta": "SE Asia Standard Time",
    "Asia/Ho_Chi_Minh": "SE Asia Standard Time",
    "Asia/Singapore": "Singapore Standard Time",
    "Asia/Kuala_Lumpur": "Singapore Standard Time",
    "Asia/Manila": "Singapore Standard Time",
    "Asia/Taipei": "Taipei Standard Time",
    "Asia/Tokyo": "Tokyo Standard Time",
    "Asia/Seoul": "Korea Standard Time",
    "Australia/Sydney": "AUS Eastern Standard Time",
    "Australia/Melbourne": "AUS Eastern Standard Time",
    "Australia/Hobart": "Tasmania Standard Time",
    "Australia/Brisbane": "E. Australia Standard Time",
    "Australia/Adelaide": "Cen. Australia Standard Time",
    "Australia/Darwin": "AUS Central Standard Time",
    "Australia/Perth": "W. Australia Standard Time",
    "Pacific/Auckland": "New Zealand Standard Time",
    "UTC": "UTC",
    "Etc/UTC": "UTC",
}

# Recommended default BCP-47 browser language per exit IP ISO-3166 country code
COUNTRY_TO_DEFAULT_LANG: Dict[str, str] = {
    "US": "en-US",
    "GB": "en-GB",
    "UK": "en-GB",
    "CA": "en-CA",
    "AU": "en-AU",
    "NZ": "en-NZ",
    "IE": "en-IE",
    "SG": "en-SG",
    "JP": "ja-JP",
    "KR": "ko-KR",
    "DE": "de-DE",
    "AT": "de-AT",
    "CH": "de-CH",
    "FR": "fr-FR",
    "BE": "fr-BE",
    "ES": "es-ES",
    "IT": "it-IT",
    "NL": "nl-NL",
    "PL": "pl-PL",
    "CZ": "cs-CZ",
    "HU": "hu-HU",
    "SE": "sv-SE",
    "NO": "nb-NO",
    "DK": "da-DK",
    "FI": "fi-FI",
    "PT": "pt-PT",
    "BR": "pt-BR",
    "MX": "es-MX",
    "AR": "es-AR",
    "CL": "es-CL",
    "CO": "es-CO",
    "TW": "zh-TW",
    "IN": "en-IN",
    "TH": "th-TH",
    "ID": "id-ID",
    "VN": "vi-VN",
    "PH": "en-PH",
    "MY": "en-MY",
    "AE": "en-AE",
    "IL": "he-IL",
    "ZA": "en-ZA",
    "TR": "tr-TR",
    "GR": "el-GR",
    "RO": "ro-RO",
    "UA": "uk-UA",
}


# Windows GeoID values (Set-WinHomeLocation) for safe Plan-A regional alignment
COUNTRY_TO_WIN_GEOID: Dict[str, int] = {
    "US": 244,
    "GB": 242,
    "UK": 242,
    "CA": 39,
    "AU": 12,
    "NZ": 183,
    "IE": 68,
    "SG": 215,
    "JP": 122,
    "KR": 134,
    "DE": 94,
    "AT": 14,
    "CH": 223,
    "FR": 84,
    "NL": 176,
    "ES": 217,
    "IT": 118,
    "SE": 221,
    "NO": 177,
    "DK": 61,
    "FI": 77,
    "PL": 191,
    "PT": 193,
    "BR": 32,
    "MX": 166,
    "TW": 237,
    "IN": 113,
    "TH": 227,
    "MY": 167,
    "PH": 201,
    "AE": 224,
}


def recommended_lang_for_country(country_code: Optional[str], default: str = "en-US") -> str:
    """Return a region-aligned BCP-47 language tag for an exit IP ISO-3166 country code."""
    cc = str(country_code or "").strip().upper()
    return COUNTRY_TO_DEFAULT_LANG.get(cc, default)


def resolve_windows_geoid(lang_or_country: str) -> Optional[int]:
    """Resolve a Windows GeoID from an ISO-3166 country code or BCP-47 tag (e.g. en-US -> 244)."""
    raw = str(lang_or_country or "").strip()
    if not raw:
        return None
    up = raw.upper()
    if up in COUNTRY_TO_WIN_GEOID:
        return COUNTRY_TO_WIN_GEOID[up]
    if "-" in raw:
        cc = raw.rsplit("-", 1)[-1].upper()
        return COUNTRY_TO_WIN_GEOID.get(cc)
    return None


def resolve_windows_timezone_id(tz_input: str) -> str:
    cleaned = tz_input.strip()
    return IANA_TO_WINDOWS_TZ.get(cleaned, cleaned)


def _read_unix_current_tz(*, platform_name: Optional[str] = None) -> str:
    """Read the actual OS-level Unix timezone (ignoring process TZ env var so OS checks are honest)."""
    plat = platform_name or sys.platform
    try:
        lt = Path("/etc/localtime")
        if lt.is_symlink():
            target = str(os.readlink(lt)).replace("\\", "/")
            if "/zoneinfo/" in target:
                return target.split("/zoneinfo/", 1)[1]
    except OSError:
        pass
    try:
        etc_tz = Path("/etc/timezone")
        if etc_tz.is_file():
            val = etc_tz.read_text(encoding="utf-8", errors="ignore").strip()
            if val:
                return val
    except OSError:
        pass
    if plat.startswith("linux") and shutil.which("timedatectl"):
        try:
            p = subprocess.run(
                ["timedatectl", "show", "-p", "Timezone", "--value"],
                capture_output=True,
                text=True,
                timeout=4,
            )
            if p.returncode == 0 and p.stdout.strip():
                return p.stdout.strip()
        except Exception:
            pass
    if plat == "darwin" and shutil.which("systemsetup"):
        try:
            p = subprocess.run(["systemsetup", "-gettimezone"], capture_output=True, text=True, timeout=4)
            if p.returncode == 0 and "time zone:" in p.stdout.lower():
                return p.stdout.split(":", 1)[1].strip()
        except Exception:
            pass
    return ""


def align_os_timezone(
    target_tz: str,
    *,
    apply: bool = False,
    platform_name: Optional[str] = None,
) -> Dict[str, Any]:
    """Preview or apply OS timezone alignment cleanly across Windows, macOS, and Linux."""
    plat = platform_name or sys.platform
    if plat == "win32":
        win_tz = resolve_windows_timezone_id(target_tz)
        current = ""
        try:
            cur = subprocess.run(["tzutil.exe", "/g"], capture_output=True, text=True, timeout=5)
            current = cur.stdout.strip()
        except Exception:
            pass
        cmd = ["tzutil.exe", "/s", win_tz]
        if not apply:
            return {
                "platform": "win32",
                "mode": "dry-run",
                "current_timezone": current,
                "target_timezone": win_tz,
                "already_aligned": current.lower() == win_tz.lower(),
                "command": " ".join(f'"{c}"' if " " in c else c for c in cmd),
            }
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        if proc.returncode != 0:
            raise RuntimeError(f"tzutil failed (exit {proc.returncode}). Administrator privileges may be required.")
        after = subprocess.run(["tzutil.exe", "/g"], capture_output=True, text=True, timeout=5).stdout.strip()
        return {
            "platform": "win32",
            "mode": "apply",
            "before_timezone": current,
            "after_timezone": after,
            "aligned": after.lower() == win_tz.lower(),
        }

    current_unix = _read_unix_current_tz(platform_name=plat)
    if plat == "darwin":
        cmd = ["systemsetup", "-settimezone", target_tz]
        if not apply:
            return {
                "platform": "darwin",
                "mode": "guided",
                "current_timezone": current_unix,
                "target_timezone": target_tz,
                "already_aligned": bool(current_unix and current_unix.lower() == target_tz.strip().lower()),
                "command": f"sudo systemsetup -settimezone {target_tz}",
            }
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        if proc.returncode != 0:
            raise RuntimeError(
                f"systemsetup failed (exit {proc.returncode}). Run with sudo: sudo systemsetup -settimezone {target_tz}"
            )
        after = _read_unix_current_tz(platform_name=plat)
        aligned_ok = bool(after and after.strip().lower() == target_tz.strip().lower())
        return {
            "platform": "darwin",
            "mode": "apply",
            "before_timezone": current_unix,
            "after_timezone": after,
            "aligned": aligned_ok,
        }

    cmd_linux = ["timedatectl", "set-timezone", target_tz]
    if not apply:
        return {
            "platform": plat,
            "mode": "guided",
            "current_timezone": current_unix,
            "target_timezone": target_tz,
            "already_aligned": bool(current_unix and current_unix.lower() == target_tz.strip().lower()),
            "command": f"sudo timedatectl set-timezone {target_tz}",
        }
    proc = subprocess.run(cmd_linux, capture_output=True, text=True, timeout=10)
    if proc.returncode != 0:
        raise RuntimeError(
            f"timedatectl failed (exit {proc.returncode}). Run with sudo: sudo timedatectl set-timezone {target_tz}"
        )
    after = _read_unix_current_tz(platform_name=plat)
    aligned_ok = bool(after and after.strip().lower() == target_tz.strip().lower())
    return {
        "platform": plat,
        "mode": "apply",
        "before_timezone": current_unix,
        "after_timezone": after,
        "aligned": aligned_ok,
    }


def align_os_locale(
    target_lang: str,
    *,
    country_code: Optional[str] = None,
    apply: bool = False,
    platform_name: Optional[str] = None,
) -> Dict[str, Any]:
    """Safe Plan-A OS regional format & home location alignment (NEVER mutates Windows SystemLocale).

    Aligns Windows Culture (Set-Culture) and HomeLocation (Set-WinHomeLocation) without changing
    SystemLocale (non-Unicode code page), so legacy domestic apps never garble and no reboot is required.
    """
    plat = platform_name or sys.platform
    clean_lang = str(target_lang or "en-US").strip()
    if not clean_lang or any(ch in clean_lang for ch in " ;&|\"'`$<>"):
        raise ValueError(f"Invalid BCP-47 language tag: {target_lang!r}")

    if plat == "win32":
        geoid = resolve_windows_geoid(country_code or clean_lang)
        ps_cmds = [f"Set-Culture -CultureInfo '{clean_lang}'"]
        if geoid is not None:
            ps_cmds.append(f"Set-WinHomeLocation -GeoId {geoid}")
        # Prepend target_lang to user language list while preserving existing IME/keyboards
        ps_cmds.append(
            f"$list = Get-WinUserLanguageList; "
            f"$filtered = @($list | Where-Object {{ $_.LanguageTag -ne '{clean_lang}' }}); "
            f"$newList = New-WinUserLanguageList '{clean_lang}'; "
            f"foreach ($item in $filtered) {{ $newList.Add($item) }}; "
            f"Set-WinUserLanguageList $newList -Force"
        )
        script = "; ".join(ps_cmds)
        if not apply:
            return {
                "platform": "win32",
                "mode": "dry-run",
                "plan": "safe-plan-a (Culture + HomeLocation + Preferred Language top; preserves SystemLocale & IME)",
                "target_lang": clean_lang,
                "target_geoid": geoid,
                "mutates_system_locale": False,
                "command": script,
            }
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            text=True,
            timeout=20,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Safe locale alignment failed (exit {proc.returncode}): {proc.stderr.strip()}")
        verify = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "$c=(Get-Culture).Name; $g=(Get-WinHomeLocation).GeoId; Write-Output \"$c|$g\"",
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        parts = verify.stdout.strip().split("|") if verify.returncode == 0 else ["", ""]
        after_culture = parts[0] if len(parts) > 0 else ""
        after_geoid = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None
        return {
            "platform": "win32",
            "mode": "apply",
            "plan": "safe-plan-a",
            "target_lang": clean_lang,
            "target_geoid": geoid,
            "after_culture": after_culture,
            "after_geoid": after_geoid,
            "mutates_system_locale": False,
            "aligned": after_culture.lower() == clean_lang.lower() and (geoid is None or after_geoid == geoid),
        }

    if plat == "darwin":
        mac_locale = clean_lang.replace("-", "_")
        cmd = f"defaults write NSGlobalDomain AppleLocale -string '{mac_locale}' && defaults write NSGlobalDomain AppleLanguages -array '{clean_lang}'"
        return {
            "platform": "darwin",
            "mode": "guided",
            "target_lang": clean_lang,
            "mutates_system_locale": False,
            "command": cmd,
            "note": "Run in Terminal and restart browsers/apps (or prefer `ces browser launch --slot <name>` / CC Cage).",
        }

    linux_locale = f"{clean_lang.replace('-', '_')}.UTF-8"
    return {
        "platform": plat,
        "mode": "guided",
        "target_lang": clean_lang,
        "mutates_system_locale": False,
        "command": f"sudo localectl set-locale LANG={linux_locale}",
        "note": "Ensure the locale is generated (`locale -a`) before applying, or launch isolated browser slots.",
    }


def sync_os_clock_via_http(
    *,
    proxy_url: Optional[str] = "direct",
    apply: bool = False,
    min_skew_seconds: float = 1.5,
    platform_name: Optional[str] = None,
    probe_override: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Calibrate OS UTC system clock via HTTP/HTTPS Date headers (zero UDP/123 NTP required).

    Fixes VLESS/Reality Timeout/Error and hCaptcha/Cloudflare 403s caused by hardware RTC drift
    when NTP UDP/123 is blocked. Always calls [TimeZoneInfo]::ClearCachedData() on Windows so
    recent timezone changes never trigger stale .NET timezone-cache jumps.
    """
    from .probes import probe_clock_skew

    plat = platform_name or sys.platform
    probe = dict(probe_override) if probe_override is not None else probe_clock_skew(proxy_url=proxy_url)
    if not probe.get("ok") or not probe.get("server_utc_iso"):
        return {
            "applied": False,
            "ok": False,
            "platform": plat,
            "status": "clock_probe_unavailable",
            "probe": probe,
        }

    spread = probe.get("consensus_spread_seconds")
    if isinstance(spread, (int, float)) and probe.get("samples_collected", 0) >= 2 and spread > 10.0:
        return {
            "applied": False,
            "ok": False,
            "platform": plat,
            "status": "clock_sources_disagree",
            "note": f"HTTP Date headers differed by {spread}s across sources (possible captive portal); refusing to alter OS clock.",
            "probe": probe,
        }

    abs_skew = float(probe.get("abs_skew_seconds") or 0.0)
    skew_s = float(probe.get("skew_seconds") or 0.0)
    target_iso = str(probe["server_utc_iso"])

    if abs_skew <= min_skew_seconds:
        return {
            "applied": False,
            "ok": True,
            "already_synced": True,
            "platform": plat,
            "skew_seconds": skew_s,
            "abs_skew_seconds": abs_skew,
            "server_utc_iso": target_iso,
            "sources": probe.get("sources") or [],
        }

    if plat == "win32":
        ps_cmd = (
            "[TimeZoneInfo]::ClearCachedData(); "
            f"$utc = [DateTimeOffset]::Parse('{target_iso}').UtcDateTime; "
            "Set-Date -Date $utc.ToLocalTime(); "
            "[DateTime]::UtcNow.ToString('o')"
        )
        if not apply:
            return {
                "applied": False,
                "ok": True,
                "dry_run": True,
                "platform": "win32",
                "requires_admin": True,
                "skew_seconds": skew_s,
                "abs_skew_seconds": abs_skew,
                "target_utc_iso": target_iso,
                "command": ps_cmd,
                "note": "Dry-run only. Re-run with --apply in Administrator PowerShell to sync OS clock without UDP/123 NTP.",
            }
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"Failed to set Windows system clock (Administrator privileges required; exit {proc.returncode}): {proc.stderr.strip()}"
            )
        return {
            "applied": True,
            "ok": True,
            "platform": "win32",
            "skew_before_seconds": skew_s,
            "target_utc_iso": target_iso,
            "after_utc_iso": proc.stdout.strip().splitlines()[-1] if proc.stdout.strip() else target_iso,
            "sources": probe.get("sources") or [],
        }

    # macOS / Linux POSIX `date -u` format (YYYY-MM-DD HH:MM:SS for GNU/Linux; mmddHHMMYYYY.SS for BSD/macOS)
    if plat == "darwin":
        # target_iso is YYYY-MM-DDTHH:MM:SSZ -> BSD date -u mmddHHMMYYYY.SS
        yyyy, mm, dd = target_iso[0:4], target_iso[5:7], target_iso[8:10]
        hh, mi, ss = target_iso[11:13], target_iso[14:16], target_iso[17:19]
        bsd_arg = f"{mm}{dd}{hh}{mi}{yyyy}.{ss}"
        cmd_str = f"sudo date -u {bsd_arg}"
    else:
        gnu_arg = target_iso.replace("T", " ").rstrip("Z")
        cmd_str = f"sudo date -u -s '{gnu_arg}'"

    return {
        "applied": False,
        "ok": True,
        "mode": "guided",
        "platform": plat,
        "requires_root": True,
        "skew_seconds": skew_s,
        "abs_skew_seconds": abs_skew,
        "target_utc_iso": target_iso,
        "command": cmd_str,
        "note": "Run the command above with sudo to calibrate OS UTC clock without UDP/123 NTP.",
    }


def _detect_install_method(exe_path: str) -> str:
    low = exe_path.lower().replace("\\", "/")
    if "/.bun/" in low or "bun" in low:
        return "bun"
    if "/npm" in low or "node_modules" in low or "nvm" in low:
        return "npm"
    if "/homebrew/" in low or "/opt/homebrew/" in low or "/linuxbrew/" in low:
        return "homebrew"
    if "winget" in low:
        return "winget"
    if "/.local/bin/" in low or "/.claude/local/" in low:
        return "native"
    return "unknown"


def inspect_claude_cli(*, env: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """Detect Claude Code CLI binary, install method, version, Node.js runtime, and routing env vars."""
    env_map = env if env is not None else dict(os.environ)
    claude_bin = shutil.which("claude")
    node_bin = shutil.which("node")

    claude_version: Optional[str] = None
    if claude_bin:
        try:
            proc = subprocess.run(
                [claude_bin, "--version"],
                capture_output=True,
                text=True,
                timeout=8,
            )
            if proc.returncode == 0:
                claude_version = proc.stdout.strip().splitlines()[0]
        except Exception:
            pass

    node_version: Optional[str] = None
    if node_bin:
        try:
            proc = subprocess.run([node_bin, "--version"], capture_output=True, text=True, timeout=5)
            if proc.returncode == 0:
                node_version = proc.stdout.strip()
        except Exception:
            pass

    active_env_flags: Dict[str, bool] = {
        key: bool(env_map.get(key))
        for key in (
            "HTTPS_PROXY",
            "HTTP_PROXY",
            "NO_PROXY",
            "ANTHROPIC_BASE_URL",
            "ANTHROPIC_API_KEY",
            "CLAUDE_CONFIG_DIR",
            "DISABLE_TELEMETRY",
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
        )
    }

    return {
        "claude_installed": bool(claude_bin),
        "claude_path": claude_bin,
        "install_method": _detect_install_method(claude_bin) if claude_bin else None,
        "claude_version": claude_version,
        "node_installed": bool(node_bin),
        "node_version": node_version,
        "active_env_flags": active_env_flags,
    }
