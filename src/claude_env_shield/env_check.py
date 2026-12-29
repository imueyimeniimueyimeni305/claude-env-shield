"""Cross-platform OS, browser, Clash drift, privacy, and 0-100 health score doctor."""

from __future__ import annotations

import json
import locale
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple
import urllib.parse

from .align import inspect_claude_cli
from .app_direct_learner import audit_conflicting_domestic_apps, audit_installed_domestic_apps
from .ban_ledger import check_ban_ledger_collisions
from .browser_ops import default_browser_profiles_dir
from .clash_client import default_clash_verge_dir, inspect_clash_runtime_state
from .cleanup import audit_environment, platform_paths
from .privacy import audit_privacy_flags, inspect_os_location_services
from .probes import run_network_probes
from .redaction import redact_structure

UNSUPPORTED_COUNTRY_CODES = frozenset({"CN", "HK", "MO", "RU", "BY", "KP", "IR", "SY", "CU"})

# Exact, non-overlapping regional timezone alias groups (v1.1.0: expanded global coverage & Prague fix!)
_TZ_ALIAS_GROUPS = (
    ("pacific standard time", "pacific daylight time", "pacific standard time (mexico)", "america/los_angeles", "us/pacific", "america/vancouver", "america/tijuana", "los_angeles", "los angeles", "pst", "pdt", "vancouver"),
    ("alaskan standard time", "america/anchorage", "anchorage"),
    ("hawaiian standard time", "pacific/honolulu", "honolulu"),
    ("mountain standard time", "us mountain standard time", "america/denver", "us/mountain", "america/edmonton", "america/boise", "america/phoenix", "denver", "phoenix", "edmonton", "boise", "mst", "mdt"),
    ("central standard time", "central daylight time", "central standard time (mexico)", "canada central standard time", "america/chicago", "us/central", "america/winnipeg", "america/regina", "america/mexico_city", "chicago", "winnipeg", "regina", "cst", "cdt"),
    ("eastern standard time", "us eastern standard time", "eastern daylight time", "america/new_york", "us/eastern", "america/detroit", "america/kentucky/louisville", "america/indiana/indianapolis", "america/toronto", "america/montreal", "new_york", "new york", "detroit", "louisville", "indianapolis", "est", "edt", "toronto", "montreal"),
    ("atlantic standard time", "america/halifax", "halifax"),
    ("newfoundland standard time", "america/st_johns", "st_johns"),
    ("sa pacific standard time", "america/bogota", "america/lima", "bogota", "lima"),
    ("pacific sa standard time", "america/santiago", "santiago"),
    ("etc/utc", "coordinated universal time", "utc"),
    ("greenwich standard time", "atlantic/reykjavik", "reykjavik"),
    ("gmt standard time", "europe/london", "europe/dublin", "europe/lisbon", "london", "dublin", "lisbon", "bst"),
    ("romance standard time", "europe/paris", "europe/madrid", "europe/brussels", "europe/copenhagen", "paris", "madrid", "brussels", "copenhagen"),
    ("w. europe standard time", "europe/berlin", "europe/amsterdam", "europe/zurich", "europe/rome", "europe/stockholm", "europe/oslo", "europe/vienna", "europe/luxembourg", "berlin", "frankfurt", "amsterdam", "zurich", "rome", "stockholm", "oslo", "vienna", "luxembourg", "cet", "cest"),
    ("central european standard time", "central europe standard time", "europe/warsaw", "europe/prague", "europe/budapest", "europe/bratislava", "europe/belgrade", "europe/zagreb", "warsaw", "prague", "budapest", "bratislava", "belgrade", "zagreb"),
    ("gtb standard time", "europe/athens", "europe/bucharest", "athens", "bucharest"),
    ("fle standard time", "europe/helsinki", "europe/sofia", "europe/tallinn", "europe/riga", "europe/vilnius", "europe/kyiv", "europe/kiev", "helsinki", "sofia", "tallinn", "riga", "vilnius", "kyiv", "kiev"),
    ("turkey standard time", "europe/istanbul", "istanbul"),
    ("egypt standard time", "africa/cairo", "cairo"),
    ("e. africa standard time", "africa/nairobi", "nairobi"),
    ("south africa standard time", "africa/johannesburg", "johannesburg"),
    ("israel standard time", "asia/jerusalem", "jerusalem"),
    ("arab standard time", "asia/riyadh", "riyadh"),
    ("tokyo standard time", "asia/tokyo", "tokyo", "jst"),
    ("korea standard time", "asia/seoul", "seoul", "kst"),
    ("singapore standard time", "asia/singapore", "asia/kuala_lumpur", "asia/manila", "singapore", "kuala_lumpur", "manila", "sgt"),
    ("taipei standard time", "asia/taipei", "taipei"),
    ("china standard time", "asia/shanghai", "shanghai", "beijing"),
    ("aus eastern standard time", "tasmania standard time", "australia/sydney", "australia/melbourne", "australia/hobart", "sydney", "melbourne", "hobart", "aest", "aedt"),
    ("cen. australia standard time", "aus central standard time", "australia/adelaide", "australia/darwin", "adelaide", "darwin"),
    ("e. australia standard time", "australia/brisbane", "brisbane"),
    ("w. australia standard time", "australia/perth", "perth"),
    ("new zealand standard time", "pacific/auckland", "auckland", "nzst", "nzdt"),
    ("e. south america standard time", "america/sao_paulo", "sao_paulo"),
    ("argentina standard time", "america/buenos_aires", "buenos_aires"),
    ("india standard time", "asia/kolkata", "asia/calcutta", "kolkata", "calcutta", "ist"),
    ("arabian standard time", "asia/dubai", "dubai"),
    ("se asia standard time", "asia/bangkok", "asia/jakarta", "asia/ho_chi_minh", "bangkok", "jakarta", "ho_chi_minh"),
)

_SHORT_TZ_REMAP = {
    "pacific": "pacific standard time",
    "eastern": "eastern standard time",
    "central": "central standard time",
    "mountain": "mountain standard time",
}


def _tz_matches(observed: str, expected: str) -> bool:
    obs = observed.strip().lower()
    exp = expected.strip().lower()
    if not exp:
        return True
    exp_norm = _SHORT_TZ_REMAP.get(exp, exp)
    if exp_norm == obs:
        return True
    if "/" in exp_norm and exp_norm in obs:
        return True

    def _group_index(val: str) -> Optional[int]:
        # Check most specific (longest) tokens first so "aus eastern standard time" wins over "eastern standard time"!
        best_idx: Optional[int] = None
        best_len = 0
        for idx, group in enumerate(_TZ_ALIAS_GROUPS):
            for tok in group:
                if tok == val or (len(tok) >= 4 and tok in val):
                    if len(tok) > best_len:
                        best_len = len(tok)
                        best_idx = idx
        return best_idx

    g_exp = _group_index(exp_norm)
    g_obs = _group_index(obs)
    if g_exp is not None and g_obs is not None:
        return g_exp == g_obs
    if "/" not in exp_norm and "/" not in obs and exp_norm in obs:
        return True
    return False


def inspect_unix_firewall_guard(platform_name: Optional[str] = None) -> Dict[str, Any]:
    """Read-only inspection of macOS pf anchor or Linux nftables ces_guard table (rootless-safe)."""
    plat = platform_name or sys.platform
    if plat == "darwin":
        out: Dict[str, Any] = {
            "available": True,
            "platform": "darwin",
            "pf_enabled": False,
            "ces_anchor_active": False,
            "requires_root": False,
        }
        try:
            r1 = subprocess.run(["pfctl", "-s", "info"], capture_output=True, text=True, timeout=5)
            comb1 = (r1.stdout + r1.stderr).lower()
            if r1.returncode != 0 and ("permission denied" in comb1 or "operation not permitted" in comb1):
                out["requires_root"] = True
                out["kernel_verified"] = False
                plist = Path("/Library/LaunchDaemons/com.claude-env-shield.pf.plist")
                anchor_conf = Path("/etc/pf.anchors/com.claude-env-shield.main.conf")
                daemon_loaded = False
                try:
                    lr = subprocess.run(
                        ["launchctl", "print", "system/com.claude-env-shield.pf"],
                        capture_output=True,
                        text=True,
                        timeout=4,
                    )
                    daemon_loaded = lr.returncode == 0
                except Exception:
                    pass
                if plist.is_file() and anchor_conf.is_file() and daemon_loaded:
                    out["pf_enabled"] = True
                    out["ces_anchor_active"] = True
                    out["detected_via"] = "committed_launchdaemon"
                else:
                    out["persistence_files_present"] = bool(plist.is_file() and anchor_conf.is_file())
                    out["available"] = False
                return out
            out["kernel_verified"] = True
            out["pf_enabled"] = "status: enabled" in comb1
            r2 = subprocess.run(
                ["pfctl", "-a", "com.claude-env-shield", "-s", "rules"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            out["ces_anchor_active"] = r2.returncode == 0 and bool(r2.stdout.strip())
        except Exception as exc:
            out["available"] = False
            out["error_type"] = type(exc).__name__
        return out
    if plat.startswith("linux"):
        out = {
            "available": True,
            "platform": "linux",
            "nft_ces_guard_active": False,
            "requires_root": False,
        }
        try:
            r = subprocess.run(["nft", "list", "table", "inet", "ces_guard"], capture_output=True, text=True, timeout=5)
            comb = (r.stdout + r.stderr).lower()
            if r.returncode != 0 and ("operation not permitted" in comb or "permission denied" in comb or "must be root" in comb):
                out["requires_root"] = True
                out["kernel_verified"] = False
                try:
                    sr = subprocess.run(
                        ["systemctl", "is-active", "ces-nft-guard.service"],
                        capture_output=True,
                        text=True,
                        timeout=4,
                    )
                    if sr.returncode == 0 and sr.stdout.strip() == "active":
                        out["nft_ces_guard_active"] = True
                        out["detected_via"] = "systemd_service"
                        return out
                except Exception:
                    pass
                out["available"] = False
                return out
            out["kernel_verified"] = True
            out["nft_ces_guard_active"] = r.returncode == 0 and "chain output" in r.stdout
        except Exception as exc:
            out["available"] = False
            out["error_type"] = type(exc).__name__
        return out
    return {"available": False}


def _run_ps(script: str, timeout: int = 12) -> str:
    wrapped = "[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false); " + script
    proc = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", wrapped],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    return proc.stdout.strip()


def _is_windows_admin() -> bool:
    """Return True if the current Windows process has Administrator privileges."""
    if sys.platform != "win32":
        return False
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except Exception:
        return False


def _parse_windows_fw_rule_value(raw_val: str) -> Dict[str, List[str]]:
    """Parse pipe-delimited Windows Firewall registry rule value into lowercase key -> [values]."""
    fields: Dict[str, List[str]] = {}
    for part in str(raw_val or "").split("|"):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        fields.setdefault(k.strip().lower(), []).append(v.strip())
    return fields


def _rule_profiles_cover_public(profile_values: Sequence[str]) -> bool:
    """Return True if a Windows Firewall rule's Profile list covers Public (omitted Profile means ALL profiles)."""
    vals = [str(v).strip().lower() for v in profile_values if str(v).strip()]
    if not vals:
        return True
    return any("public" in v or "any" in v for v in vals)


def _is_broad_inbound_rule_fields(fields: Dict[str, List[str]]) -> bool:
    """Return True if a Windows Firewall registry inbound rule imposes no LocalAddress or RemoteAddress restriction."""
    local_vals = list(fields.get("la4") or ()) + list(fields.get("la6") or ())
    remote_vals = list(fields.get("ra4") or ()) + list(fields.get("ra6") or ())
    has_local = any(str(v).strip().lower() not in ("", "any", "*") for v in local_vals)
    has_remote = any(str(v).strip().lower() not in ("", "any", "*") for v in remote_vals)
    return not has_local and not has_remote


def _inspect_windows_firewall_registry_non_admin(
    *, ipv6_rule_name: str = "CES-Block-Public-IPv6-Direct"
) -> Dict[str, Any]:
    """Read-only non-admin inspection of Windows Firewall profiles & rules via HKLM FirewallPolicy registry."""
    import winreg

    base = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"
    prof_enabled: List[bool] = []
    prof_def_block: List[bool] = []
    for prof in ("DomainProfile", "StandardProfile", "PublicProfile"):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, f"{base}\\{prof}") as pk:
                try:
                    en_val, _ = winreg.QueryValueEx(pk, "EnableFirewall")
                    prof_enabled.append(int(en_val) == 1)
                except OSError:
                    prof_enabled.append(True)
                try:
                    def_out, _ = winreg.QueryValueEx(pk, "DefaultOutboundAction")
                    prof_def_block.append(int(def_out) == 1)
                except OSError:
                    prof_def_block.append(False)
        except OSError:
            return {
                "available": False,
                "requires_admin": True,
                "kernel_verified": False,
                "reason": "firewall_profile_registry_unreadable",
            }

    all_profs_enabled = bool(prof_enabled) and all(prof_enabled)
    legacy_def_block = bool(prof_def_block) and all(prof_def_block)

    ipv6_block_active = False
    claude_guard_block_count = 0
    legacy_no_bypass = False
    custom_phys_ipv4_block_count = 0
    guarded_programs_set: set[str] = set()
    tun_mixed_inbound_allowed = False
    broad_core_inbound_rules: List[str] = []

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, f"{base}\\FirewallRules") as rk:
            val_count = winreg.QueryInfoKey(rk)[1]
            for i in range(val_count):
                rname, rval, _ = winreg.EnumValue(rk, i)
                fields = _parse_windows_fw_rule_value(str(rval))
                is_active = any(v.upper() == "TRUE" for v in fields.get("active", ()))
                if not is_active:
                    continue
                is_in = any(v.upper() == "IN" for v in fields.get("dir", ()))
                is_allow = any(v.upper() == "ALLOW" for v in fields.get("action", ()))
                if is_in and is_allow:
                    protos = [p.strip().upper() for p in fields.get("protocol", ())]
                    covers_tcp = (not protos) or any(p in ("6", "TCP", "ANY") for p in protos)
                    covers_public = _rule_profiles_cover_public(fields.get("profile", ()))
                    if rname == "CES-Allow-Mihomo-TUN-Mixed-Inbound" and covers_public:
                        tun_mixed_inbound_allowed = True
                    else:
                        for app_val in fields.get("app", ()):
                            if re.search(r"(?i)(verge-mihomo|mihomo|flclashcore)[^\\]*\.exe$", app_val):
                                if covers_public and covers_tcp:
                                    tun_mixed_inbound_allowed = True
                                if _is_broad_inbound_rule_fields(fields):
                                    disp = (fields.get("name") or [rname])[0]
                                    prof_lbl = ",".join(fields.get("profile") or ["Any"])
                                    broad_core_inbound_rules.append(f"{disp} ({prof_lbl})")
                                break
                is_out = any(v.upper() == "OUT" for v in fields.get("dir", ()))
                is_block = any(v.upper() == "BLOCK" for v in fields.get("action", ()))
                if not (is_out and is_block):
                    continue
                if rname == ipv6_rule_name or any(v.lower() == "2000::/3" for v in fields.get("ra6", ())):
                    ipv6_block_active = True
                if rname.startswith("CES-ClaudeGuard-Block-") and not rname.startswith("CES-ClaudeGuard-Block-LANDNS-"):
                    claude_guard_block_count += 1
                    for app_val in fields.get("app", ()):
                        expanded = os.path.expandvars(app_val).strip()
                        if expanded and expanded.lower() != "any":
                            guarded_programs_set.add(expanded)
                elif rname == "CES-IPv4-Physical-NoBypass":
                    legacy_no_bypass = True
                elif not rname.startswith("CES-"):
                    # Semantic recognition of equivalent third-party/custom physical-NIC IPv4 outbound block rules
                    has_ra4 = bool(fields.get("ra4"))
                    has_dns_or_udp = any(p in ("53", "853") for p in fields.get("rport", ())) or any(
                        p.upper() in ("17", "UDP") for p in fields.get("protocol", ())
                    )
                    has_non_tun_if = bool(fields.get("if")) or bool(fields.get("iftype"))
                    if has_non_tun_if and (has_ra4 or has_dns_or_udp):
                        custom_phys_ipv4_block_count += 1
    except OSError:
        return {
            "available": False,
            "requires_admin": True,
            "kernel_verified": False,
            "reason": "firewall_rules_registry_unreadable",
        }

    claude_guard_active = all_profs_enabled and claude_guard_block_count > 0
    legacy_active = legacy_def_block and legacy_no_bypass
    custom_phys_active = (not claude_guard_active and not legacy_active) and all_profs_enabled and custom_phys_ipv4_block_count >= 3
    guard_mode = (
        "claude-scoped"
        if claude_guard_active
        else ("legacy-host-block" if legacy_active else ("custom-physical-block" if custom_phys_active else "none"))
    )
    return {
        "available": True,
        "requires_admin": True,
        "kernel_verified": False,
        "detected_via": "persistent_registry_non_admin",
        "guard_mode": guard_mode,
        "all_profiles_enabled": all_profs_enabled,
        "ipv6_block_active": ipv6_block_active,
        "claude_guard_block_count": claude_guard_block_count,
        "claude_guard_active": claude_guard_active,
        "custom_physical_guard_active": custom_phys_active,
        "custom_physical_block_count": custom_phys_ipv4_block_count,
        "guarded_programs": sorted(guarded_programs_set),
        "tun_mixed_inbound_allowed": tun_mixed_inbound_allowed,
        "broad_core_inbound_rules": sorted(set(broad_core_inbound_rules)),
        "ipv4_default_outbound_block": legacy_def_block,
        "ces_ipv4_physical_nobypass_active": legacy_no_bypass,
        "ipv4_claude_isolation_active": claude_guard_active or legacy_active or custom_phys_active,
    }


def inspect_windows_firewall_guard(
    *,
    ipv6_rule_name: str = "CES-Block-Public-IPv6-Direct",
    status_file: Optional[Path] = None,
) -> Dict[str, Any]:
    """Read-only inspection of Windows Fail-Closed Firewall rules (Admin ActiveStore + non-admin registry fallback)."""
    out: Dict[str, Any] = {"available": False}
    if sys.platform != "win32":
        return out
    if status_file is None:
        prog_data = Path(os.environ.get("ProgramData") or os.environ.get("ALLUSERSPROFILE") or "ProgramData")
        status_file = prog_data / "ClaudeEnvShieldStatus" / "status.json"

    if not _is_windows_admin():
        out.update(_inspect_windows_firewall_registry_non_admin(ipv6_rule_name=ipv6_rule_name))
    else:
        try:
            raw = _run_ps(
                "$v6 = Get-NetFirewallRule -PolicyStore ActiveStore -Name '"
                + ipv6_rule_name
                + "' -ErrorAction SilentlyContinue; "
                "$v6DirectOk = [bool]($v6 -and $v6.Enabled -eq 'True' -and $v6.Action -eq 'Block'); "
                "$anyV6Block = $v6DirectOk; "
                "if (-not $anyV6Block) { "
                "  $anyV6Block = @(Get-NetFirewallRule -PolicyStore ActiveStore -Enabled True -Direction Outbound -Action Block -ErrorAction SilentlyContinue | "
                "    Where-Object { (@(Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $_ -ErrorAction SilentlyContinue).RemoteAddress) -contains '2000::/3' }).Count -gt 0 "
                "}; "
                "$profs = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction SilentlyContinue); "
                "$allProfsEnabled = ($profs.Count -gt 0 -and @($profs | Where-Object { $_.Enabled -ne 'True' }).Count -eq 0); "
                "$cgBlocks = @(Get-NetFirewallRule -PolicyStore ActiveStore -Group 'CES IPv4 Guard' -Enabled True -Direction Outbound -Action Block -ErrorAction SilentlyContinue | "
                "  Where-Object { $_.Name -like 'CES-ClaudeGuard-Block-*' -and $_.Name -notlike 'CES-ClaudeGuard-Block-LANDNS-*' }); "
                "$guardedProgs = @(); "
                "foreach ($r in $cgBlocks) { "
                "  $af = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $r -ErrorAction SilentlyContinue; "
                "  if ($af -and $af.Program -and $af.Program -ne 'Any') { $guardedProgs += [string]$af.Program } "
                "}; "
                "$tunIn = Get-NetFirewallRule -PolicyStore ActiveStore -Name 'CES-Allow-Mihomo-TUN-Mixed-Inbound' -ErrorAction SilentlyContinue; "
                "$tunInOk = [bool]($tunIn -and $tunIn.Enabled -eq 'True' -and $tunIn.Action -eq 'Allow' -and $tunIn.Direction -eq 'Inbound' -and ([string]$tunIn.Profile -match 'Any|Public')); "
                "$broadCoreIn = @(); "
                "$inAllowRules = @(Get-NetFirewallRule -PolicyStore ActiveStore -Enabled True -Direction Inbound -Action Allow -ErrorAction SilentlyContinue); "
                "foreach ($cr in $inAllowRules) { "
                "  $caf = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $cr -ErrorAction SilentlyContinue; "
                "  if (-not $caf -or -not ($caf.Program -match '(?i)(verge-mihomo|mihomo|flclashcore)[^\\\\]*\\.exe$')) { continue } "
                "  $pf = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $cr -ErrorAction SilentlyContinue; "
                "  $coversTcp = (-not $pf -or [string]$pf.Protocol -match '^(TCP|Any|6)$'); "
                "  if (-not $tunInOk -and $coversTcp -and ([string]$cr.Profile -match 'Any|Public')) { $tunInOk = $true } "
                "  if ($cr.Name -ne 'CES-Allow-Mihomo-TUN-Mixed-Inbound') { "
                "    $adf = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $cr -ErrorAction SilentlyContinue; "
                "    $la = if ($adf) { (@($adf.LocalAddress) -join ',') } else { 'Any' }; "
                "    $ra = if ($adf) { (@($adf.RemoteAddress) -join ',') } else { 'Any' }; "
                "    if ($la -eq 'Any' -and $ra -eq 'Any') { $broadCoreIn += ([string]$cr.DisplayName + ' (' + [string]$cr.Profile + ')') } "
                "  } "
                "}; "
                "$v4blk = Get-NetFirewallRule -PolicyStore ActiveStore -Name 'CES-IPv4-Physical-NoBypass' -ErrorAction SilentlyContinue; "
                "$legacyDefBlock = ($profs.Count -gt 0 -and @($profs | Where-Object { $_.DefaultOutboundAction -ne 'Block' }).Count -eq 0); "
                "$legacyNoBypass = [bool]($v4blk -and $v4blk.Enabled -eq 'True' -and $v4blk.Action -eq 'Block'); "
                "$claudeGuardActive = ($allProfsEnabled -and $cgBlocks.Count -gt 0); "
                "$customPhysCount = 0; "
                "if (-not $claudeGuardActive -and -not ($legacyDefBlock -and $legacyNoBypass) -and $allProfsEnabled) { "
                "  $otherOut = @(Get-NetFirewallRule -PolicyStore ActiveStore -Enabled True -Direction Outbound -Action Block -ErrorAction SilentlyContinue | Where-Object { $_.Name -notlike 'CES-*' }); "
                "  foreach ($orule in $otherOut) { "
                "    $iff = Get-NetFirewallInterfaceFilter -AssociatedNetFirewallRule $orule -ErrorAction SilentlyContinue; "
                "    $ifAliases = @($iff.InterfaceAlias | Where-Object { $_ -and $_ -ne 'Any' -and $_ -notmatch '^(Meta|Mihomo|FlClash|Clash)' }); "
                "    if ($ifAliases.Count -gt 0) { $customPhysCount++ } "
                "  } "
                "}; "
                "$customPhysActive = (-not $claudeGuardActive -and -not ($legacyDefBlock -and $legacyNoBypass) -and $allProfsEnabled -and $customPhysCount -ge 3); "
                "$res = [ordered]@{"
                "  guard_mode = $(if ($claudeGuardActive) { 'claude-scoped' } elseif ($legacyDefBlock -and $legacyNoBypass) { 'legacy-host-block' } elseif ($customPhysActive) { 'custom-physical-block' } else { 'none' });"
                "  all_profiles_enabled = $allProfsEnabled;"
                "  ipv6_block_active = $anyV6Block;"
                "  claude_guard_block_count = $cgBlocks.Count;"
                "  claude_guard_active = $claudeGuardActive;"
                "  custom_physical_guard_active = $customPhysActive;"
                "  custom_physical_block_count = $customPhysCount;"
                "  guarded_programs = @($guardedProgs | Sort-Object -Unique);"
                "  tun_mixed_inbound_allowed = $tunInOk;"
                "  broad_core_inbound_rules = @($broadCoreIn | Sort-Object -Unique);"
                "  ipv4_default_outbound_block = $legacyDefBlock;"
                "  ces_ipv4_physical_nobypass_active = $legacyNoBypass;"
                "  ipv4_claude_isolation_active = ($claudeGuardActive -or ($legacyDefBlock -and $legacyNoBypass) -or $customPhysActive);"
                "}; $res | ConvertTo-Json -Compress",
                timeout=20,
            )
            if raw:
                out.update(json.loads(raw))
                out["available"] = True
                out["requires_admin"] = False
                out["kernel_verified"] = True
                out["detected_via"] = "active_store_admin"
        except Exception as exc:
            reg_fb = _inspect_windows_firewall_registry_non_admin(ipv6_rule_name=ipv6_rule_name)
            if reg_fb.get("available"):
                out.update(reg_fb)
                out["requires_admin"] = False
                out["detected_via"] = "persistent_registry_admin_fallback"
                out["admin_active_store_error"] = type(exc).__name__
            else:
                out["error_type"] = type(exc).__name__

    if status_file.is_file():
        try:
            out["app_direct_daemon"] = json.loads(status_file.read_text(encoding="utf-8-sig"))
        except Exception:
            out["app_direct_daemon"] = {"state": "unreadable"}
    return out


_ADMIN_TRUSTED_SIDS = frozenset(
    {
        "S-1-5-18",  # NT AUTHORITY\SYSTEM
        "S-1-5-32-544",  # BUILTIN\Administrators
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",  # NT SERVICE\TrustedInstaller
    }
)


def _normalize_win_exe_path(raw: str) -> str:
    """Normalize a Windows executable path for case-insensitive coverage comparison."""
    s = os.path.expandvars(str(raw or "").strip().strip('"'))
    return s.replace("/", "\\").lower()


def _discover_windows_installed_claude_and_browsers(
    cli_info: Dict[str, Any],
) -> Tuple[List[str], List[str]]:
    """Discover installed Windows Claude executables and major browser binaries on disk."""
    if sys.platform != "win32":
        return [], []

    claude_exes: List[str] = []
    seen_c: set[str] = set()

    def _add_c(p: Optional[str]) -> None:
        if not p:
            return
        pp = Path(p)
        if pp.suffix.lower() != ".exe" or not pp.is_file():
            return
        norm = _normalize_win_exe_path(str(pp))
        if norm not in seen_c:
            seen_c.add(norm)
            claude_exes.append(str(pp))

    _add_c(cli_info.get("claude_path"))
    userprofile = os.environ.get("USERPROFILE") or str(Path.home())
    local_app = os.environ.get("LOCALAPPDATA") or ""
    roam_app = os.environ.get("APPDATA") or ""
    for cand in (
        Path(userprofile) / ".local" / "bin" / "claude.exe",
        Path(userprofile) / ".claude" / "local" / "claude.exe",
        Path(roam_app) / "npm" / "claude.exe" if roam_app else None,
        Path(local_app) / "AnthropicClaude" / "claude.exe" if local_app else None,
    ):
        if cand is not None:
            _add_c(str(cand))
    if local_app:
        anth_dir = Path(local_app) / "AnthropicClaude"
        if anth_dir.is_dir():
            for sub in sorted(anth_dir.glob("app-*")):
                _add_c(str(sub / "claude.exe"))

    browser_exes: List[str] = []
    seen_b: set[str] = set()
    pf = os.environ.get("ProgramFiles") or ""
    pf86 = os.environ.get("ProgramFiles(x86)") or ""
    for bcand in (
        Path(pf) / "Google" / "Chrome" / "Application" / "chrome.exe" if pf else None,
        Path(pf86) / "Google" / "Chrome" / "Application" / "chrome.exe" if pf86 else None,
        Path(local_app) / "Google" / "Chrome" / "Application" / "chrome.exe" if local_app else None,
        Path(pf86) / "Microsoft" / "Edge" / "Application" / "msedge.exe" if pf86 else None,
        Path(pf) / "Microsoft" / "Edge" / "Application" / "msedge.exe" if pf else None,
        Path(pf) / "Mozilla Firefox" / "firefox.exe" if pf else None,
        Path(pf86) / "Mozilla Firefox" / "firefox.exe" if pf86 else None,
    ):
        if bcand is not None and bcand.is_file():
            norm = _normalize_win_exe_path(str(bcand))
            if norm not in seen_b:
                seen_b.add(norm)
                browser_exes.append(str(bcand))

    return claude_exes, browser_exes


def _audit_firewall_executable_coverage(
    fw_guard: Dict[str, Any],
    *,
    expected_claude_exes: Sequence[str] = (),
    expected_browser_exes: Sequence[str] = (),
) -> Dict[str, Any]:
    """Cross-check installed Claude & browser binaries against active CES IPv4 firewall guarded programs."""
    raw_guarded = fw_guard.get("guarded_programs")
    if fw_guard.get("guard_mode") != "claude-scoped" or not isinstance(raw_guarded, list):
        return {
            "checked": False,
            "guarded_count": 0,
            "missing_claude_exes": [],
            "missing_browser_exes": [],
        }

    guarded_norm = {_normalize_win_exe_path(p) for p in raw_guarded if str(p).strip()}
    missing_claude = [
        str(p)
        for p in expected_claude_exes
        if str(p).strip() and _normalize_win_exe_path(p) not in guarded_norm
    ]
    missing_browsers = [
        str(p)
        for p in expected_browser_exes
        if str(p).strip() and _normalize_win_exe_path(p) not in guarded_norm
    ]
    return {
        "checked": True,
        "guarded_count": len(guarded_norm),
        "expected_claude_count": len(expected_claude_exes),
        "expected_browser_count": len(expected_browser_exes),
        "missing_claude_exes": missing_claude,
        "missing_browser_exes": missing_browsers,
        "all_covered": not missing_claude and not missing_browsers,
    }


def _extract_ps_script_from_task_args(arguments: str) -> Optional[str]:
    """Extract the target PowerShell script path after -File from Scheduled Task arguments."""
    text = str(arguments or "")
    m = re.search(r'(?i)(?:^|\s)-File\s+(?:"([^"]+\.ps1)"|\'([^\']+\.ps1)\'|([^\s"]+\.ps1))', text)
    if not m:
        return None
    return next((g.strip() for g in m.groups() if g and g.strip()), None)


def _evaluate_windows_task_security(tasks: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Evaluate Windows Scheduled Tasks for SYSTEM/Highest-privilege script & parent-dir LPE risks."""
    findings: List[Dict[str, Any]] = []
    checked_tasks: List[Dict[str, Any]] = []
    for t in tasks:
        tname = str(t.get("task_name") or "").strip()
        principal = str(t.get("principal_user") or "").strip()
        run_level = str(t.get("run_level") or "").strip()
        script_path = str(t.get("script_path") or "").strip()
        writable_paths = list(t.get("writable_paths") or [])
        is_high_priv = (
            principal.upper() in ("SYSTEM", "NT AUTHORITY\\SYSTEM", "S-1-5-18")
            or run_level.lower() == "highest"
        )
        reasons: List[str] = []
        if is_high_priv and script_path:
            low_path = script_path.replace("/", "\\").lower()
            if "\\users\\" in low_path:
                reasons.append("script_inside_user_profile_directory")
            for wp in writable_paths:
                if not isinstance(wp, dict):
                    continue
                identities = [
                    str(x)
                    for x in (wp.get("non_admin_sids") or wp.get("non_admin_identities") or [])
                    if str(x).strip() and str(x).strip().upper() not in _ADMIN_TRUSTED_SIDS
                ]
                if identities:
                    reasons.append(f"non_admin_writable_acl:{wp.get('path') or 'target'}")
        entry = {
            "task_name": tname,
            "principal_user": principal,
            "run_level": run_level,
            "script_path": script_path or None,
            "lpe_risk": len(reasons) > 0,
            "reasons": reasons,
        }
        checked_tasks.append(entry)
        if reasons:
            findings.append(entry)
    return {
        "available": True,
        "tasks": checked_tasks,
        "lpe_risk_count": len(findings),
        "lpe_findings": findings,
    }


def inspect_windows_scheduled_task_security() -> Dict[str, Any]:
    """Read-only inspection of CES SYSTEM Scheduled Tasks for writable script / parent-dir LPE risks."""
    if sys.platform != "win32":
        return {"available": False, "tasks": [], "lpe_risk_count": 0, "lpe_findings": []}
    ps_cmd = (
        "$trusted = @('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'); "
        # Pure mutation/ACL bits ONLY — NEVER include composite Modify/FullControl (Modify includes ReadAndExecute bits and falsely flags Users:(RX)!)
        "$writeMask = [int]([Security.AccessControl.FileSystemRights]::Write -bor [Security.AccessControl.FileSystemRights]::WriteData -bor [Security.AccessControl.FileSystemRights]::AppendData -bor [Security.AccessControl.FileSystemRights]::WriteExtendedAttributes -bor [Security.AccessControl.FileSystemRights]::WriteAttributes -bor [Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership); "
        "$stopRoots = @($env:ProgramData, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:SystemRoot) | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\\').ToLowerInvariant() }; "
        "$rows = @(); "
        "foreach ($tn in @('CES-Sync-Firewall-Interfaces','CES-AppDirect-AutoRefresh')) { "
        "  $tk = Get-ScheduledTask -TaskName $tn -ErrorAction SilentlyContinue; "
        "  if (-not $tk) { continue } "
        "  $argStr = ($tk.Actions | Select-Object -First 1).Arguments; "
        "  $sp = ''; "
        "  if ($argStr -match '(?i)-File\\s+\"([^\"]+\\.ps1)\"') { $sp = $Matches[1] } "
        "  elseif ($argStr -match '(?i)-File\\s+([^\\s\"]+\\.ps1)') { $sp = $Matches[1] }; "
        "  $badPaths = @(); "
        "  if ($sp -and (Test-Path -LiteralPath $sp)) { "
        "    $cur = [IO.Path]::GetFullPath($sp); "
        "    while ($cur) { "
        "      $low = $cur.TrimEnd('\\').ToLowerInvariant(); "
        "      if ($stopRoots -contains $low -or $low -match '^[a-z]:$') { break } "
        "      try { "
        "        $acl = Get-Acl -LiteralPath $cur -ErrorAction Stop; "
        "        $nonAdm = @(); "
        "        foreach ($ace in $acl.Access) { "
        "          if ($ace.AccessControlType -ne 'Allow') { continue } "
        "          if (([int]$ace.FileSystemRights -band $writeMask) -eq 0) { continue } "
        "          $sid = ''; "
        "          try { $sid = $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { $sid = [string]$ace.IdentityReference }; "
        "          if ($trusted -notcontains $sid) { $nonAdm += $sid } "
        "        } "
        "        if ($nonAdm.Count -gt 0) { $badPaths += [ordered]@{ path = $cur; non_admin_sids = @($nonAdm | Sort-Object -Unique) } } "
        "      } catch { } "
        "      $parent = Split-Path -Parent $cur; "
        "      if (-not $parent -or $parent -eq $cur) { break } "
        "      $cur = $parent "
        "    } "
        "  } "
        "  $rows += [ordered]@{ "
        "    task_name = $tn; "
        "    principal_user = [string]$tk.Principal.UserId; "
        "    run_level = [string]$tk.Principal.RunLevel; "
        "    script_path = $sp; "
        "    writable_paths = $badPaths "
        "  } "
        "}; "
        "ConvertTo-Json -InputObject @($rows) -Depth 6 -Compress"
    )
    try:
        raw = _run_ps(ps_cmd, timeout=10)
        if not raw:
            return {"available": True, "tasks": [], "lpe_risk_count": 0, "lpe_findings": []}
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            parsed = [parsed]
        return _evaluate_windows_task_security(parsed if isinstance(parsed, list) else [])
    except Exception as exc:
        return {"available": False, "error_type": type(exc).__name__, "tasks": [], "lpe_risk_count": 0, "lpe_findings": []}


def _inspect_anthropic_base_url(
    *, home: Optional[Path] = None, env: Optional[Dict[str, str]] = None
) -> Dict[str, Any]:
    """Detect whether ANTHROPIC_BASE_URL points to a non-official third-party relay host (redacted to hostname)."""
    from .cleanup import resolve_claude_config_dir

    env_map = env if env is not None else dict(os.environ)
    raw_url = str(env_map.get("ANTHROPIC_BASE_URL") or "").strip()
    source = "process_env" if raw_url else ""
    if not raw_url:
        claude_dir = resolve_claude_config_dir(home=home if home is not None else None, env=env_map)
        settings_path = claude_dir / "settings.json"
        if settings_path.is_file():
            try:
                parsed = json.loads(settings_path.read_text(encoding="utf-8-sig"))
                if isinstance(parsed, dict) and isinstance(parsed.get("env"), dict):
                    raw_url = str(parsed["env"].get("ANTHROPIC_BASE_URL") or "").strip()
                    if raw_url:
                        source = "claude_settings"
            except Exception:
                pass
    if not raw_url:
        return {"configured": False, "is_third_party": False, "host": None, "source": None}
    try:
        candidate = raw_url if "://" in raw_url else f"https://{raw_url}"
        host = (urllib.parse.urlparse(candidate).hostname or "").strip().lower()
    except Exception:
        host = ""
    official_suffixes = ("anthropic.com", "claude.ai", "claude.com")
    is_official = bool(host) and any(host == s or host.endswith(f".{s}") for s in official_suffixes)
    return {
        "configured": True,
        "is_third_party": bool(host) and not is_official,
        "host": host or None,
        "source": source,
    }


def _query_os_listening_local_ports(platform_name: Optional[str] = None) -> List[int]:
    """Read-only lookup of local TCP LISTEN ports via OS tables (zero active socket probes)."""
    plat = platform_name or sys.platform
    ports: set[int] = set()
    try:
        if plat == "win32" and sys.platform == "win32":
            raw = _run_ps(
                "@(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | "
                "Select-Object -ExpandProperty LocalPort -Unique) | ConvertTo-Json -Compress",
                timeout=6,
            )
            if raw:
                parsed = json.loads(raw)
                if isinstance(parsed, int):
                    parsed = [parsed]
                if isinstance(parsed, list):
                    for p in parsed:
                        try:
                            ports.add(int(p))
                        except (TypeError, ValueError):
                            pass
        elif plat == "darwin" and sys.platform == "darwin":
            proc = subprocess.run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"], capture_output=True, text=True, timeout=6)
            for m in re.finditer(r":(\d+)\s+\(LISTEN\)", proc.stdout):
                ports.add(int(m.group(1)))
        elif plat.startswith("linux") and sys.platform.startswith("linux"):
            proc = subprocess.run(["ss", "-ltnH"], capture_output=True, text=True, timeout=6)
            for line in proc.stdout.splitlines():
                toks = line.split()
                if len(toks) >= 4 and ":" in toks[3]:
                    p_str = toks[3].rsplit(":", 1)[-1]
                    if p_str.isdigit():
                        ports.add(int(p_str))
    except Exception:
        pass
    return sorted(ports)


def inspect_local_proxy_port_exposure(
    clash_info: Dict[str, Any],
    *,
    live_check: bool = False,
    platform_name: Optional[str] = None,
    proxy_url: str = "",
) -> Dict[str, Any]:
    """Audit well-known default proxy ports (7890/7891/1080/10808/10809) fingerprinted by client anti-fraud modules."""
    from .guard_config import ADJACENT_DEFAULT_PROXY_PORTS, HIGH_RISK_DEFAULT_PROXY_PORTS

    rt_f = (clash_info.get("runtime_file") or {}) if isinstance(clash_info, dict) else {}
    cfg_ports = [int(p) for p in (rt_f.get("configured_proxy_ports") or []) if isinstance(p, int)]
    if proxy_url and proxy_url.strip().lower() not in ("direct", "auto", "none"):
        try:
            u = urllib.parse.urlparse(proxy_url if "://" in proxy_url else f"http://{proxy_url}")
            if (u.hostname or "").strip().lower() in ("127.0.0.1", "localhost", "::1") and u.port:
                cfg_ports.append(int(u.port))
        except Exception:
            pass
    live_ports = _query_os_listening_local_ports(platform_name=platform_name) if live_check else []

    high_risk_cfg = sorted(p for p in cfg_ports if p in HIGH_RISK_DEFAULT_PROXY_PORTS)
    high_risk_live = sorted(p for p in live_ports if p in HIGH_RISK_DEFAULT_PROXY_PORTS)
    high_risk_all = sorted(set(high_risk_cfg) | set(high_risk_live))
    adjacent_all = sorted(p for p in cfg_ports if p in ADJACENT_DEFAULT_PROXY_PORTS)
    return {
        "live_checked": bool(live_check),
        "configured_proxy_ports": sorted(set(cfg_ports)),
        "high_risk_default_ports": high_risk_all,
        "high_risk_listening_ports": high_risk_live,
        "adjacent_default_ports": adjacent_all,
        "exposed": len(high_risk_all) > 0,
    }


def inspect_client_injection_risks(
    *,
    env: Optional[Dict[str, str]] = None,
    home: Optional[Path] = None,
    platform_name: Optional[str] = None,
) -> Dict[str, Any]:
    """Read-only check for active process-injection env hooks or unsigned client-mod directories."""
    plat = platform_name or sys.platform
    env_map = env if env is not None else dict(os.environ)
    h_eff = home or Path.home()

    suspicious_env: List[str] = []
    node_opts = str(env_map.get("NODE_OPTIONS") or "")
    if re.search(r"(?i)(?:^|\s)(?:--require|-r|--import|--loader)(?:\s|=)", node_opts):
        suspicious_env.append("NODE_OPTIONS(preload_hook)")
    if str(env_map.get("LD_PRELOAD") or "").strip():
        suspicious_env.append("LD_PRELOAD")
    if str(env_map.get("DYLD_INSERT_LIBRARIES") or "").strip():
        suspicious_env.append("DYLD_INSERT_LIBRARIES")

    mod_dirs_found: List[str] = []
    mod_candidates: List[Path] = []
    if plat == "win32":
        appdata = Path(os.environ.get("APPDATA", str(h_eff / "AppData" / "Roaming"))) if home is None else (h_eff / "AppData" / "Roaming")
        localapp = Path(os.environ.get("LOCALAPPDATA", str(h_eff / "AppData" / "Local"))) if home is None else (h_eff / "AppData" / "Local")
        mod_candidates = [
            appdata / "LiteLoaderCC",
            localapp / "LiteLoaderCC",
            h_eff / ".liteloader-cc",
        ]
    elif plat == "darwin":
        mod_candidates = [
            h_eff / "Library" / "Application Support" / "LiteLoaderCC",
            h_eff / ".liteloader-cc",
        ]
    else:
        mod_candidates = [
            h_eff / ".config" / "LiteLoaderCC",
            h_eff / ".liteloader-cc",
        ]
    for cand in mod_candidates:
        if cand.exists():
            mod_dirs_found.append(cand.name)

    return {
        "suspicious_env_hooks": suspicious_env,
        "unsigned_mod_dirs": sorted(set(mod_dirs_found)),
        "detected": bool(suspicious_env or mod_dirs_found),
    }


def inspect_os_locale_and_timezone(platform_name: Optional[str] = None) -> Dict[str, Any]:
    """Collect OS display language, culture/locale, timezone, and home region (read-only)."""
    plat = platform_name or sys.platform
    info: Dict[str, Any] = {
        "platform": plat,
        "python_locale": list(locale.getlocale()),
        "tz_name": list(time.tzname),
    }

    if plat == "win32":
        try:
            raw = _run_ps(
                "$out = [ordered]@{"
                "  timezone = (tzutil /g);"
                "  culture = (Get-Culture).Name;"
                "  system_locale = (Get-WinSystemLocale).Name;"
                "  home_location = (Get-WinHomeLocation).HomeLocation;"
                "  ui_languages = @((Get-ItemProperty 'HKCU:\\Control Panel\\Desktop' -ErrorAction SilentlyContinue).PreferredUILanguages);"
                "  user_profile_languages = @((Get-ItemProperty 'HKCU:\\Control Panel\\International\\User Profile' -ErrorAction SilentlyContinue).Languages);"
                "}; $out | ConvertTo-Json -Compress"
            )
            if raw:
                info["windows"] = json.loads(raw)
        except Exception as exc:
            info["windows_error"] = type(exc).__name__
    else:
        info["env_lang"] = os.environ.get("LANG")
        info["env_tz"] = os.environ.get("TZ")
        # Read canonical IANA timezone from /etc/localtime symlink or /etc/timezone (fixes CET/JST/AEST false mismatches)
        iana_tz = ""
        try:
            lt = Path("/etc/localtime")
            if lt.is_symlink():
                target = str(os.readlink(lt)).replace("\\", "/")
                if "/zoneinfo/" in target:
                    iana_tz = target.split("/zoneinfo/", 1)[1]
        except OSError:
            pass
        if not iana_tz:
            try:
                etc_tz = Path("/etc/timezone")
                if etc_tz.is_file():
                    iana_tz = etc_tz.read_text(encoding="utf-8", errors="ignore").strip()
            except OSError:
                pass
        if not iana_tz and plat.startswith("linux"):
            try:
                p_td = subprocess.run(
                    ["timedatectl", "show", "-p", "Timezone", "--value"],
                    capture_output=True,
                    text=True,
                    timeout=4,
                )
                if p_td.returncode == 0 and p_td.stdout.strip():
                    iana_tz = p_td.stdout.strip()
            except Exception:
                pass
        if iana_tz:
            info["unix_iana_timezone"] = iana_tz
        if plat == "darwin":
            try:
                p = subprocess.run(["systemsetup", "-gettimezone"], capture_output=True, text=True, timeout=5)
                if p.returncode == 0 and "time zone:" in p.stdout.lower() and "administrator" not in p.stdout.lower():
                    info["macos_timezone"] = p.stdout.split(":", 1)[1].strip()
            except Exception:
                pass
    return info


def _extract_chromium_geolocation(prefs: Dict[str, Any]) -> Dict[str, Any]:
    """Extract default geolocation policy (2=Block, 1=Allow) and any allowed Claude/antifraud origins."""
    prof = prefs.get("profile") if isinstance(prefs.get("profile"), dict) else {}
    dcsv = prof.get("default_content_setting_values") if isinstance(prof.get("default_content_setting_values"), dict) else {}
    geo_default = dcsv.get("geolocation")
    allowed_claude_origins: List[str] = []
    cs = prof.get("content_settings") if isinstance(prof.get("content_settings"), dict) else {}
    excs = cs.get("exceptions") if isinstance(cs.get("exceptions"), dict) else {}
    geo_exc = excs.get("geolocation") if isinstance(excs.get("geolocation"), dict) else {}
    for origin_key, entry in geo_exc.items():
        if not isinstance(entry, dict):
            continue
        if entry.get("setting") != 1:
            continue
        low_k = str(origin_key).lower()
        if any(dom in low_k for dom in ("claude.ai", "anthropic.com", "claude.com", "stripe.com", "cloudflare.com")):
            allowed_claude_origins.append(str(origin_key))
    return {
        "geolocation_default": geo_default,
        "geolocation_blocked": geo_default == 2 and len(allowed_claude_origins) == 0,
        "claude_geolocation_allowed_origins": sorted(allowed_claude_origins),
    }


def _extract_chromium_webrtc(prefs: Dict[str, Any]) -> Dict[str, Any]:
    """Extract Chromium WebRTC IP handling policy from Preferences."""
    wrtc = prefs.get("webrtc") if isinstance(prefs.get("webrtc"), dict) else {}
    policy = str(wrtc.get("ip_handling_policy") or "").strip()
    nonproxied_udp = wrtc.get("nonproxied_udp_enabled")
    disabled = policy == "disable_non_proxied_udp" or nonproxied_udp is False
    return {
        "webrtc_policy": policy or "(default)",
        "webrtc_nonproxied_udp_disabled": disabled,
    }


def inspect_browsers(
    *,
    home: Optional[Path] = None,
    platform_name: Optional[str] = None,
    target_browser_slot: Optional[str] = None,
) -> Dict[str, Any]:
    """Read-only inspection of Chrome, optional CES isolated slot, and Firefox language & WebRTC settings."""
    paths = platform_paths(home=home, platform_name=platform_name)
    chrome_summary: Dict[str, Any] = {"found": False, "app_locale": None, "profiles": []}

    for root in paths["chrome_roots"]:
        if not root.is_dir():
            continue
        chrome_summary["found"] = True
        local_state = root / "Local State"
        if local_state.is_file():
            try:
                ls = json.loads(local_state.read_text(encoding="utf-8"))
                chrome_summary["app_locale"] = (ls.get("intl") or {}).get("app_locale")
                chrome_summary["variations_country"] = ls.get("variations_country")
            except Exception:
                pass
        for sub in sorted(root.iterdir()):
            if not sub.is_dir() or (sub.name != "Default" and not sub.name.startswith("Profile ")):
                continue
            pref_file = sub / "Preferences"
            if not pref_file.is_file():
                continue
            try:
                prefs = json.loads(pref_file.read_text(encoding="utf-8"))
            except Exception:
                continue
            intl = prefs.get("intl") or {}
            accept_lang = str(intl.get("accept_languages") or "")
            selected_lang = str(intl.get("selected_languages") or "")
            geo_info = _extract_chromium_geolocation(prefs)
            webrtc_info = _extract_chromium_webrtc(prefs)
            chrome_summary["profiles"].append(
                {
                    "profile": sub.name,
                    "accept_languages": accept_lang or "(default)",
                    "selected_languages": selected_lang,
                    "has_zh": ("zh" in accept_lang.lower()) or ("zh" in selected_lang.lower()),
                    **geo_info,
                    **webrtc_info,
                }
            )

    firefox_summary: Dict[str, Any] = {"found": False, "profiles": []}
    for root in paths["firefox_roots"]:
        if not root.is_dir():
            continue
        firefox_summary["found"] = True
        for sub in sorted(root.iterdir()):
            if not sub.is_dir():
                continue
            proxy_only_hits: List[str] = []
            ff_al = ""
            ff_req = ""
            for fname in ("prefs.js", "user.js"):
                fpath = sub / fname
                if not fpath.is_file():
                    continue
                try:
                    txt = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                if "media.peerconnection.ice.proxy_only" in txt and "true" in txt:
                    proxy_only_hits.append(fname)
                m_al = re.findall(r'user_pref\(\s*"intl\.accept_languages"\s*,\s*"([^"]*)"\s*\)\s*;', txt)
                if m_al:
                    ff_al = m_al[-1]
                m_req = re.findall(r'user_pref\(\s*"intl\.locale\.requested"\s*,\s*"([^"]*)"\s*\)\s*;', txt)
                if m_req:
                    ff_req = m_req[-1]
            ff_has_zh = ("zh" in ff_al.lower()) or ("zh" in ff_req.lower())
            ff_explicit_en = ff_al.lower().startswith("en") and ff_req.lower().startswith("en")
            firefox_summary["profiles"].append(
                {
                    "profile": sub.name,
                    "webrtc_proxy_only_true_in": proxy_only_hits,
                    "accept_languages": ff_al or "(follows OS)",
                    "locale_requested": ff_req or "(follows OS)",
                    "has_zh": ff_has_zh,
                    "explicit_english_aligned": ff_explicit_en,
                }
            )

    edge_summary: Dict[str, Any] = {"found": False, "app_locale": None, "profiles": []}
    other_chromium: Dict[str, Dict[str, Any]] = {}
    from .browser_ops import all_chromium_user_data_roots

    for bkey, root in all_chromium_user_data_roots(home=home, platform_name=platform_name):
        if bkey.startswith("electron:") or bkey.startswith("ces-slot:") or bkey == "chrome":
            continue
        if not root.is_dir():
            continue
        if bkey == "edge":
            target_sum = edge_summary
        else:
            target_sum = other_chromium.setdefault(bkey, {"found": False, "app_locale": None, "profiles": []})
        target_sum["found"] = True
        local_state = root / "Local State"
        if local_state.is_file():
            try:
                ls = json.loads(local_state.read_text(encoding="utf-8-sig"))
                target_sum["app_locale"] = (ls.get("intl") or {}).get("app_locale")
            except Exception:
                pass
        pdirs: List[Tuple[str, Path]] = []
        for sub in sorted(root.iterdir()):
            if sub.is_dir() and (sub.name in ("Default", "Guest Profile") or sub.name.startswith("Profile ")):
                pdirs.append((sub.name, sub))
        if (root / "Preferences").is_file() and not any(d == root for _, d in pdirs):
            pdirs.append(("Root", root))
        for pname, pdir in pdirs:
            pref_file = pdir / "Preferences"
            if not pref_file.is_file():
                continue
            try:
                prefs = json.loads(pref_file.read_text(encoding="utf-8-sig"))
            except Exception:
                continue
            intl = prefs.get("intl") or {}
            accept_lang = str(intl.get("accept_languages") or "")
            selected_lang = str(intl.get("selected_languages") or "")
            geo_info = _extract_chromium_geolocation(prefs)
            webrtc_info = _extract_chromium_webrtc(prefs)
            target_sum["profiles"].append(
                {
                    "profile": pname,
                    "accept_languages": accept_lang or "(default)",
                    "selected_languages": selected_lang,
                    "has_zh": ("zh" in accept_lang.lower()) or ("zh" in selected_lang.lower()),
                    **geo_info,
                    **webrtc_info,
                }
            )

    slot_summary: Optional[Dict[str, Any]] = None
    if target_browser_slot:
        slot_dir = default_browser_profiles_dir(home) / target_browser_slot.strip()
        pref_f = slot_dir / "Default" / "Preferences"
        slot_summary = {"slot": target_browser_slot, "exists": slot_dir.is_dir(), "has_zh": False}
        if pref_f.is_file():
            try:
                sp = json.loads(pref_f.read_text(encoding="utf-8-sig"))
                intl = sp.get("intl") or {}
                al = str(intl.get("accept_languages") or "")
                sl = str(intl.get("selected_languages") or "")
                slot_summary["accept_languages"] = al or "(default)"
                slot_summary["has_zh"] = ("zh" in al.lower()) or ("zh" in sl.lower())
                slot_summary.update(_extract_chromium_geolocation(sp))
                slot_summary.update(_extract_chromium_webrtc(sp))
            except Exception:
                pass

    return {
        "chrome": chrome_summary,
        "edge": edge_summary,
        "firefox": firefox_summary,
        "other_chromium": other_chromium,
        "target_slot": slot_summary,
    }


def compute_health_score(deductions: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Compute a deterministic 0-100 health score and A-F grade from itemized deductions."""
    total_penalty = sum(int(d.get("points", 0)) for d in deductions)
    score = max(0, min(100, 100 - total_penalty))
    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"
    return {
        "score": score,
        "grade": grade,
        "deduction_count": len(deductions),
        "deductions": deductions,
    }


def run_doctor(
    *,
    expected_lang: str = "",
    expected_tz_substring: str = "",
    clash_dir: Optional[Path] = None,
    residential_group: str = "auto",
    expected_listener_port: Optional[int] = None,
    target_browser_slot: Optional[str] = None,
    run_probes: bool = False,
    proxy_url: str = "auto",
    proxy_mode: str = "auto",
    skip_clash: bool = False,
    skip_firewall: bool = False,
    home: Optional[Path] = None,
    platform_name: Optional[str] = None,
    check_residues: bool = True,
    ledger_path: Optional[Path] = None,
    probe_override: Optional[Dict[str, Any]] = None,
    configured_app_direct_presets: Optional[Sequence[str]] = None,
    configured_app_direct_extra_exes: Optional[Sequence[str]] = None,
    location_override: Optional[Dict[str, Any]] = None,
    domestic_audit_override: Optional[Dict[str, Any]] = None,
    conflict_override: Optional[Dict[str, Any]] = None,
    isolation_mode: str = "host",
    cage_override: Optional[Dict[str, Any]] = None,
    fw_guard_override: Optional[Dict[str, Any]] = None,
    task_security_override: Optional[Dict[str, Any]] = None,
    expected_claude_exes: Optional[Sequence[str]] = None,
    expected_browser_exes: Optional[Sequence[str]] = None,
    env_override: Optional[Dict[str, str]] = None,
    port_exposure_override: Optional[Dict[str, Any]] = None,
    injection_audit_override: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Run a full read-only environment health, alignment, and 0-100 scoring check.

    Globally generalized (`v0.9.0`): auto-discovers proxy client/topology/port when set to
    'auto', skips Clash drift cleanly for non-Clash users, and never hardcodes US-Pacific.
    """
    from .discovery import discover_proxy_installation, infer_clash_topology
    from .clash_client import load_yaml_file
    from .cage_bridge import audit_cage_host_coexistence, detect_cage, inspect_cage_live

    plat = platform_name or sys.platform
    eff_isolation = (isolation_mode or "host").strip().lower()
    if eff_isolation == "auto":
        c_det = dict(cage_override) if cage_override is not None else detect_cage(home=home, platform_name=plat)
        eff_isolation = "cage" if c_det.get("installed") and c_det.get("config_exists") else "host"

    if eff_isolation == "cage":
        cage_live = (
            dict(cage_override)
            if cage_override is not None
            else inspect_cage_live(home=home, platform_name=plat)
        )
        findings_c: List[str] = []
        deductions_c: List[Dict[str, Any]] = []
        notes_c: List[str] = [
            "Running in Claude Cage VM isolation mode: host locale, host timezone, host daily browser profiles, "
            "and host Clash/firewall are NOT penalized because Claude runs inside the isolated Debian 13 VM."
        ]

        def _pen_c(code: str, points: int, summary: str, fix_hint: str) -> None:
            findings_c.append(code)
            deductions_c.append({"code": code, "points": points, "summary": summary, "fix_hint": fix_hint})

        if not cage_live.get("installed"):
            _pen_c(
                "cage_not_installed",
                50,
                "Claude Cage CLI was not detected on this machine.",
                "Run `ces cage install-plan` to install the official verified Claude Cage release.",
            )
        else:
            if not cage_live.get("service_reachable"):
                _pen_c(
                    "cage_service_unreachable",
                    30,
                    "Claude Cage background service is not reachable via `cage agent call status`.",
                    "Start Claude Cage (`cage start` or open the Cage desktop app).",
                )
            elif cage_live.get("account_locked"):
                _pen_c(
                    "cage_account_locked",
                    15,
                    "Claude Cage account is locked; live network and egress state could not be verified.",
                    "Unlock Claude Cage in the desktop window and re-run `ces doctor --mode cage`.",
                )
            else:
                if not cage_live.get("vm_running") or not cage_live.get("ready"):
                    _pen_c(
                        "cage_vm_not_ready",
                        25,
                        "Claude Cage Debian 13 VM environment is not running or not ready.",
                        "Run `cage start` or start the environment in Claude Cage.",
                    )
                if not cage_live.get("network_open"):
                    _pen_c(
                        "cage_network_closed",
                        25,
                        "Claude Cage network gate is closed (fail-closed offline or checks pending).",
                        "Verify your upstream/residential proxy chain inside Cage and run `cage agent call network.check --wait 5m`.",
                    )
                cc_c = str(cage_live.get("egress_country") or "").strip().upper()
                if cc_c in UNSUPPORTED_COUNTRY_CODES:
                    _pen_c(
                        "cage_egress_unsupported_country",
                        35,
                        f"Claude Cage exit IP geolocates to unsupported region '{cc_c}'.",
                        "Switch to a clean residential exit node in a supported region inside Claude Cage.",
                    )

        # Cross-boundary checks: ban-ledger collision, sensitive shared host dirs, host TUN conflict, host residues
        from .ban_ledger import load_ban_ledger

        ledger_c = load_ban_ledger(ledger_path, home=home)
        disc_c = discover_proxy_installation(home=home, platform_name=plat, clash_dir=clash_dir)
        clash_tun_on = False
        if disc_c.get("runtime_yaml") and Path(disc_c["runtime_yaml"]).is_file():
            try:
                rt_c = load_yaml_file(Path(disc_c["runtime_yaml"]))
                clash_tun_on = bool((rt_c.get("tun") or {}).get("enable"))
            except Exception:
                pass
        coex = audit_cage_host_coexistence(
            cage_live=cage_live,
            clash_tun_enabled=clash_tun_on,
            platform_name=plat,
            ban_ledger_data=ledger_c,
        )
        for blk in coex.get("blockers") or []:
            if "banned_ledger" in blk:
                _pen_c(
                    "cage_egress_ip_matches_banned_ledger",
                    40,
                    "Claude Cage current egress IP hash collides with a previously banned IP in ~/.ces-state/ban-ledger.json.",
                    "Switch to a fresh residential IP node in a different /24 subnet inside Claude Cage.",
                )
            elif "sensitive_host_dirs" in blk:
                _pen_c(
                    "cage_sensitive_host_dirs_shared",
                    20,
                    blk,
                    "Remove ~/.ssh, ~/.aws, ~/.claude, ~/.ces-backups, or host browser folders from Cage shared projects.",
                )
        for warn_msg in list(coex.get("warnings") or []) + list(cage_live.get("warnings") or []):
            if warn_msg not in notes_c:
                notes_c.append(warn_msg)

        host_res_count = 0
        if check_residues:
            aud_c = audit_environment(
                scopes=["identity", "telemetry", "sessions"],
                home=home,
                platform_name=plat,
                check_processes=home is None,
            )
            actionable_c = [f for f in aud_c.findings if f.action != "manual-review"]
            host_res_count = len(actionable_c)
            if host_res_count > 0:
                _pen_c(
                    "host_claude_residue_remaining_with_cage",
                    10,
                    f"{host_res_count} residual host-side Claude file(s) still exist outside Cage.",
                    "Clean host residues with `ces clean --scopes identity,telemetry,sessions --apply` (never touches ~/.claude-cage).",
                )

        cage_report: Dict[str, Any] = {
            "isolation_mode": "cage",
            "proxy_mode": "cage-vm",
            "cage": cage_live,
            "coexistence": coex,
            "host_residue_count": host_res_count,
            "findings": findings_c,
            "notes": notes_c,
            "health": compute_health_score(deductions_c),
            "overall_ok": len(findings_c) == 0,
        }
        return redact_structure(cage_report)

    os_info = inspect_os_locale_and_timezone(platform_name=plat)
    browsers = inspect_browsers(home=home, platform_name=plat, target_browser_slot=target_browser_slot)
    privacy = audit_privacy_flags(home=home, env=env_override)
    cli_info = inspect_claude_cli(env=env_override)
    base_url_check = _inspect_anthropic_base_url(home=home, env=env_override)
    cli_info["anthropic_base_url_check"] = base_url_check

    disc = discover_proxy_installation(home=home, platform_name=plat, clash_dir=clash_dir)
    eff_mode = disc["proxy_mode"] if proxy_mode == "auto" else proxy_mode

    topo: Dict[str, Any] = {}
    rt_yaml_path = Path(disc["runtime_yaml"]) if disc.get("runtime_yaml") else None
    st_yaml_path = Path(disc["startup_yaml"]) if disc.get("startup_yaml") else None
    if rt_yaml_path and rt_yaml_path.is_file():
        try:
            topo = infer_clash_topology(load_yaml_file(rt_yaml_path))
        except Exception:
            topo = {}

    eff_res_group = (
        topo.get("residential_group") or "Residential-Exit"
        if not residential_group or residential_group == "auto"
        else residential_group
    )
    eff_lport = expected_listener_port if expected_listener_port is not None else topo.get("listener_port")
    if proxy_url == "auto":
        if disc.get("proxy_url"):
            eff_proxy_url = disc["proxy_url"]
        elif eff_lport is not None:
            lscheme = topo.get("listener_scheme") or "http"
            eff_proxy_url = f"{lscheme}://127.0.0.1:{eff_lport}"
        elif topo.get("mixed_port"):
            mscheme = topo.get("mixed_scheme") or "http"
            eff_proxy_url = f"{mscheme}://127.0.0.1:{topo['mixed_port']}"
        elif eff_mode == "vpn":
            eff_proxy_url = "direct"
        elif eff_mode == "none":
            eff_proxy_url = ""
        else:
            eff_proxy_url = "http://127.0.0.1:7898"
    else:
        eff_proxy_url = proxy_url

    clash_info: Dict[str, Any]
    if skip_clash or eff_mode in ("external-proxy", "vpn", "none"):
        clash_info = {
            "skipped": True,
            "proxy_mode": eff_mode,
            "runtime_yaml_exists": bool(rt_yaml_path and rt_yaml_path.is_file()),
            "drift_findings": [],
        }
    else:
        resolved_clash_dir = clash_dir or (Path(disc["clash_dir"]) if disc.get("clash_dir") else default_clash_verge_dir(home=home, platform_name=plat))
        rt_target = rt_yaml_path or (resolved_clash_dir / "clash-verge.yaml")
        st_target = st_yaml_path or (resolved_clash_dir / "config.yaml")
        clash_info = inspect_clash_runtime_state(
            runtime_yaml=rt_target,
            startup_yaml=st_target if st_target != rt_target else None,
            residential_group=eff_res_group,
            expected_listener_port=eff_lport,
            check_kernel_tun=(home is None),
            platform_name=plat,
        )

    eff_lang = "" if expected_lang.strip().lower() == "auto" else expected_lang.strip()
    eff_tz = "" if expected_tz_substring.strip().lower() == "auto" else expected_tz_substring.strip()

    findings: List[str] = []
    deductions: List[Dict[str, Any]] = []

    def penalize(code: str, points: int, summary: str, fix_hint: str) -> None:
        findings.append(code)
        deductions.append({"code": code, "points": points, "summary": summary, "fix_hint": fix_hint})

    os_tz_combined = ""
    win = os_info.get("windows")
    if isinstance(win, dict):
        os_tz_combined = str(win.get("timezone", ""))
        if eff_tz and not _tz_matches(os_tz_combined, eff_tz):
            penalize(
                "os_timezone_mismatch",
                12,
                f"OS timezone ({win.get('timezone')}) does not match expected '{eff_tz}'.",
                f"Run `ces align --tz \"{eff_tz}\" --apply` in Admin PowerShell.",
            )
        if eff_lang and str(win.get("culture", "")).lower() != eff_lang.lower():
            penalize(
                "os_culture_mismatch",
                10,
                f"OS regional format ({win.get('culture')}) does not match '{eff_lang}'.",
                f"Update Windows Regional Format & Display Language to {eff_lang} and sign out/in.",
            )
        if eff_lang and not eff_lang.lower().startswith("zh"):
            sys_loc = str(win.get("system_locale") or "").lower()
            ui_langs = [str(x).lower() for x in (win.get("ui_languages") or []) if x]
            if "zh" in sys_loc or any("zh" in u for u in ui_langs):
                penalize(
                    "os_ui_or_system_locale_mismatch",
                    8,
                    f"Windows SystemLocale ({win.get('system_locale')}) or UI languages conflict with target '{eff_lang}'.",
                    f"Align Windows Display Language and System Locale to {eff_lang} (or isolate inside a locale-aligned VM).",
                )
    else:
        # Use ONLY true OS-level timezone (NEVER mix process TZ env var, which native macOS Chrome ignores!)
        unix_os_tz = " ".join(
            str(x)
            for x in [
                os_info.get("macos_timezone") or "",
                os_info.get("unix_iana_timezone") or "",
            ]
            if x
        )
        if not unix_os_tz:
            unix_os_tz = " ".join(str(x) for x in (os_info.get("tz_name") or []) if x)
        os_tz_combined = unix_os_tz
        if eff_tz and unix_os_tz and not _tz_matches(unix_os_tz, eff_tz):
            penalize(
                "os_timezone_mismatch",
                12,
                f"OS timezone ({unix_os_tz}) does not match expected '{eff_tz}'.",
                f"Run `ces align --tz \"{eff_tz}\"` to view the OS timezone alignment command.",
            )

    zh_chrome = [p["profile"] for p in browsers["chrome"]["profiles"] if p.get("has_zh")]
    if "zh" in str((browsers.get("chrome") or {}).get("app_locale") or "").lower() and "Local State" not in zh_chrome:
        zh_chrome.append("Local State")

    other_non_en: List[str] = []
    edge_data = browsers.get("edge") or {}
    if "zh" in str(edge_data.get("app_locale") or "").lower():
        other_non_en.append("edge:Local State")
    for ep in edge_data.get("profiles") or []:
        if ep.get("has_zh"):
            other_non_en.append(f"edge:{ep.get('profile')}")
    for ob_name, ob_data in sorted((browsers.get("other_chromium") or {}).items()):
        if "zh" in str(ob_data.get("app_locale") or "").lower():
            other_non_en.append(f"{ob_name}:Local State")
        for op in ob_data.get("profiles") or []:
            if op.get("has_zh"):
                other_non_en.append(f"{ob_name}:{op.get('profile')}")
    for fp in (browsers.get("firefox") or {}).get("profiles") or []:
        if fp.get("has_zh"):
            other_non_en.append(f"firefox:{fp.get('profile')}")

    tslot = browsers.get("target_slot")
    clean_isolated_slot = isinstance(tslot, dict) and bool(tslot.get("exists")) and not tslot.get("has_zh")
    early_notes: List[str] = []

    if zh_chrome and (not eff_lang or not eff_lang.lower().startswith("zh")):
        if clean_isolated_slot:
            early_notes.append(
                f"Host daily Chrome ({', '.join(zh_chrome)}) includes Chinese locale, "
                f"but isolated slot '{tslot.get('slot')}' is clean — zero score penalty."
            )
        else:
            penalize(
                "chrome_profiles_with_zh_language",
                6,
                f"Chrome ({', '.join(zh_chrome)}) includes Chinese in Accept-Language or Local State.",
                "Close browsers and run `ces browser align-lang --lang en-US --apply` to align ALL browsers to English.",
            )
    if other_non_en and (not eff_lang or not eff_lang.lower().startswith("zh")):
        if clean_isolated_slot:
            early_notes.append(
                f"Other host browser(s) ({', '.join(other_non_en[:6])}) include Chinese locale; "
                "run `ces browser align-lang --lang en-US --apply` to align ALL browsers to English."
            )
        else:
            penalize(
                "other_browsers_with_zh_language",
                6,
                f"{len(other_non_en)} non-Chrome browser profile(s)/Local State include Chinese locale ({', '.join(other_non_en[:6])}).",
                "Close browsers and run `ces browser align-lang --lang en-US --apply` to align ALL browsers (Chrome, Edge, Firefox, Brave, Vivaldi, Opera, Arc) to English.",
            )
    if isinstance(tslot, dict) and tslot.get("has_zh") and (not eff_lang or not eff_lang.lower().startswith("zh")):
        target_lang_hint = eff_lang or "en-US"
        penalize(
            "target_browser_slot_has_zh_language",
            15,
            f"Target isolated browser slot '{tslot.get('slot')}' contains conflicting language prefs.",
            f"Re-run `ces browser launch --slot <name> --lang {target_lang_hint}` or recreate the slot.",
        )

    # Physical OS Location Services & Browser HTML5 Geolocation inspection
    location_info: Dict[str, Any] = (
        dict(location_override)
        if location_override is not None
        else (inspect_os_location_services(platform_name=plat) if home is None else {"available": False, "skipped_synthetic_home": True})
    )
    if location_info.get("available") and location_info.get("location_enabled"):
        penalize(
            "os_location_services_enabled",
            10,
            "OS physical Location Services is ENABLED (Wi-Fi BSSID scanning can leak true physical coordinates even behind a proxy).",
            str(location_info.get("fix_hint") or "Run `ces privacy disable-location --apply` or disable OS Location Services."),
        )

    geo_allowed_origins: List[str] = []
    for p_item in (browsers.get("chrome") or {}).get("profiles") or []:
        geo_allowed_origins.extend(p_item.get("claude_geolocation_allowed_origins") or [])
    if isinstance(tslot, dict):
        geo_allowed_origins.extend(tslot.get("claude_geolocation_allowed_origins") or [])
    if geo_allowed_origins:
        penalize(
            "browser_claude_geolocation_allowed",
            10,
            f"Browser profile explicitly allows HTML5 Geolocation on sensitive origin(s): {', '.join(sorted(set(geo_allowed_origins))[:4])}.",
            "Revoke geolocation permissions or relaunch an isolated slot via `ces browser launch --slot <name>`.",
        )
    if isinstance(tslot, dict) and tslot.get("exists") and tslot.get("geolocation_default") is not None and tslot.get("geolocation_default") != 2:
        penalize(
            "target_slot_geolocation_not_blocked",
            6,
            f"Target isolated browser slot '{tslot.get('slot')}' does not enforce default geolocation=2 (Block).",
            "Re-run `ces browser launch --slot <name>` to enforce block-all geolocation in Preferences.",
        )

    ff_proxy_only = [
        p["profile"] for p in browsers["firefox"]["profiles"] if p.get("webrtc_proxy_only_true_in")
    ]
    if ff_proxy_only:
        penalize(
            "firefox_webrtc_proxy_only_enabled",
            10,
            "Firefox sets media.peerconnection.ice.proxy_only=true (suppresses WebRTC instead of routing UDP).",
            "Remove proxy_only=true and route UDP through your proxy TUN (`tun.auto-route: true`).",
        )

    if not privacy.get("all_enabled"):
        penalize(
            "telemetry_opt_out_incomplete",
            5,
            f"Missing official Claude Code privacy flags: {', '.join(privacy.get('missing_flags', []))}.",
            "Run `ces privacy apply` to write opt-out flags into ~/.claude/settings.json.",
        )
        if base_url_check.get("is_third_party"):
            penalize(
                "third_party_relay_telemetry_leak_risk",
                10,
                f"Third-party ANTHROPIC_BASE_URL ('{base_url_check.get('host')}') is active while CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 is missing: "
                "Claude Code still transmits ~100+ background telemetry/Statsig/Sentry events directly to Anthropic official servers!",
                "Run `ces privacy apply` immediately and ensure CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 is exported in your shell/IDE wrapper.",
            )
    perms_iso = privacy.get("permissions_isolation") or {}
    if isinstance(perms_iso, dict) and not perms_iso.get("all_isolated"):
        penalize(
            "claude_permissions_deny_incomplete",
            4,
            f"Claude Code ~/.claude/settings.json is missing {perms_iso.get('missing_count', 0)} recommended permissions.deny directory isolation rule(s) (domestic app data / browser profiles / credentials).",
            "Run `ces privacy apply` (or `ces privacy isolate-dirs --apply`) to isolate domestic & sensitive directories from Claude Code.",
        )

    # Option A: Informational audit of installed domestic apps (under the unified standard,
    # GEOIP,CN,DIRECT + DefaultOutboundAction=Allow route domestic apps DIRECT automatically with zero penalty!)
    domestic_audit: Optional[Dict[str, Any]] = None
    if domestic_audit_override is not None:
        domestic_audit = dict(domestic_audit_override)
    elif home is None and plat == "win32" and eff_mode in ("clash-verge", "mihomo") and not skip_clash:
        eff_ad_presets = list(configured_app_direct_presets or ())
        eff_ad_extras = list(configured_app_direct_extra_exes or ())
        if configured_app_direct_presets is None:
            try:
                from .user_config import load_user_config

                ucfg = load_user_config()
                eff_ad_presets = list(ucfg.get("app_direct_presets") or [])
                eff_ad_extras = list(ucfg.get("app_direct_extra_exes") or [])
            except Exception:
                pass
        domestic_audit = audit_installed_domestic_apps(
            configured_presets=eff_ad_presets,
            configured_extra_exes=eff_ad_extras,
        )

    # Option B: Conflicting network accelerators (HARD penalty) & domestic/embedded browsers (0-pt note)
    conflict_audit: Optional[Dict[str, Any]] = None
    extra_notes: List[str] = list(early_notes)
    if base_url_check.get("is_third_party"):
        extra_notes.append(
            f"ANTHROPIC_BASE_URL is configured to a non-official host '{base_url_check.get('host')}' "
            f"(source: {base_url_check.get('source')}). Confirm this third-party/self-hosted API relay is authorized; "
            "if it is your own direct relay, add its domain to NO_PROXY and Clash Layer-5 DIRECT so it bypasses overseas residential proxies."
        )
    if conflict_override is not None:
        conflict_audit = dict(conflict_override)
    elif home is None and plat == "win32":
        conflict_audit = audit_conflicting_domestic_apps()
    if isinstance(conflict_audit, dict):
        run_accels = conflict_audit.get("running_accelerators") or []
        if run_accels:
            penalize(
                "running_network_accelerators_detected",
                12,
                f"Active network/game accelerator(s) detected ({', '.join(run_accels)}); they can hijack Clash TUN/LSP routing and cause IP/DNS leaks.",
                "Exit all game/network accelerators before using Clash TUN or Claude.",
            )
        run_dom_br = conflict_audit.get("running_domestic_browsers") or []
        if run_dom_br:
            extra_notes.append(
                f"Domestic or embedded browser(s) detected in background ({', '.join(run_dom_br)}); "
                "this does NOT deduct score, but NEVER open claude.ai inside them — always use `ces browser launch --slot <name>`."
            )

    for drift in clash_info.get("drift_findings", []):
        pts = (
            20
            if (
                "direct_fallback" in drift
                or "tun_disabled" in drift
                or "mode_not_rule" in drift
                or "kernel_tun_route_inactive" in drift
                or "kernel_tun_route_degraded_or_drifted" in drift
            )
            else 12
        )
        if drift == "kernel_tun_route_inactive":
            drift_summary = (
                "Clash YAML says tun.enable=true, but the live OS kernel routing table has NO active Clash TUN route "
                "(only HTTP System Proxy is active; WebRTC UDP, DNS, and direct TCP will bypass Clash!)."
            )
            drift_fix = (
                "Enable Clash Verge Rev Service Mode and toggle TUN off/on; verify with `netstat -rn -f inet | grep -E '198\\.18|utun'`."
                if plat == "darwin"
                else "Enable Clash Service Mode and toggle TUN off/on so the kernel TUN route (198.18.0.0/15) is active."
            )
        elif drift == "kernel_tun_route_degraded_or_drifted":
            ktun_info = clash_info.get("kernel_tun") or {}
            reasons_txt = ", ".join(ktun_info.get("tun_degraded_reasons") or ["tun_route_degraded"])
            drift_summary = (
                f"Windows TUN route is degraded or drifted ({reasons_txt}): Fake-IP 198.18.x.x traffic may fail over to a physical NIC or time out "
                "(often caused by Windows Public firewall blocking Mihomo `stack: mixed` local TUN inbound TCP — WFP Event 5157 — or Wintun NUD marking 198.18.0.2 Unreachable)."
            )
            drift_fix = (
                "Run `scripts/windows/ipv4-guard.ps1 -Mode sync-interfaces -RunDir \"$env:ProgramData\\ClaudeEnvShield\"` as Administrator "
                "(adds scoped `CES-Allow-Mihomo-TUN-Mixed-Inbound`, disables Meta NUD, ensures `198.18.0.0/15` route), then toggle Clash TUN Off -> On once."
            )
        elif drift in ("stun_preceded_by_direct_rules", "stun_udp_guard_missing_with_direct_rules"):
            drift_summary = (
                f"Clash WebRTC STUN leak risk ({drift}): broad domestic/domain DIRECT rules can capture domestic STUN UDP before STUN guard rules."
            )
            drift_fix = "Run `ces clash-harden --apply` (v1.5.0+ pins dual-layer STUN <group>+REJECT backstop ABOVE website DIRECT rules while preserving WeChat/QQ/Feishu/DingTalk)."
        elif drift == "stun_udp_fallthrough_leak_risk":
            pts = 15
            drift_summary = (
                "Residential proxy has `udp: false` (TCP-only), but Layer 4 STUN rules lack an immediate `REJECT` backstop above domestic DIRECT rules: "
                "Mihomo skips UDP rules pointing to a `udp: false` node, letting `stun.qq.com:3478` fall through to `DOMAIN-SUFFIX,qq.com,DIRECT`!"
            )
            drift_fix = "Run `ces clash-harden --apply` (v1.5.0+ places fail-closed STUN/TURN REJECT backstops strictly above Layer 5 DIRECT rules)."
        elif drift == "live_core_unreachable" and (clash_info.get("live_core") or {}).get("socket_requires_root"):
            drift_summary = "Clash Unix controller socket exists but denied non-root access (Service Mode socket permissions)."
            drift_fix = "Enable localhost `external-controller: 127.0.0.1:9097` in Clash config.yaml or re-run `ces doctor` with sudo."
        else:
            drift_summary = f"Clash runtime configuration drift detected: {drift}."
            drift_fix = "Re-synthesize/reload your Clash/Mihomo config (e.g. `ces clash-harden --apply`) and verify with `ces doctor`."
        penalize(f"clash:{drift}", pts, drift_summary, drift_fix)

    rt_f_all = clash_info.get("runtime_file") or {}
    if rt_f_all.get("dns_listen_wildcard") and not rt_f_all.get("allow_lan"):
        extra_notes.append(
            f"Clash dns.listen is bound to wildcard '{rt_f_all.get('dns_listen')}' while allow-lan is false, which can expose DNS port 1053 on LAN interfaces. "
            "Re-run `ces clash-harden --apply` (v1.4.3+) to bind dns.listen strictly to 127.0.0.1:1053."
        )

    port_exposure = (
        dict(port_exposure_override)
        if port_exposure_override is not None
        else inspect_local_proxy_port_exposure(
            clash_info,
            live_check=(home is None),
            platform_name=plat,
            proxy_url=eff_proxy_url,
        )
    )
    if port_exposure.get("exposed"):
        hr_ports = ", ".join(str(p) for p in (port_exposure.get("high_risk_default_ports") or []))
        penalize(
            "default_proxy_port_fingerprint_exposed",
            8,
            f"Well-known default proxy port(s) ({hr_ports}) are configured or listening on localhost (directly scanned/labeled as 'clash' or proxy by client anti-fraud modules such as umber-finch).",
            "Move Clash mixed-port & residential listener to unused non-default high ports (18000-48999) via `ces clash-harden --randomize-ports --apply`.",
        )
    elif port_exposure.get("adjacent_default_ports"):
        adj_ports = ", ".join(str(p) for p in port_exposure["adjacent_default_ports"])
        extra_notes.append(
            f"Proxy uses adjacent default port(s) ({adj_ports}). For extra local port-scan hygiene, you can randomize to unused high ports (18000-48999) via `ces clash-harden --randomize-ports --apply`."
        )

    injection_audit = (
        dict(injection_audit_override)
        if injection_audit_override is not None
        else inspect_client_injection_risks(env=env_override, home=home, platform_name=plat)
    )
    if injection_audit.get("detected"):
        inj_items = ", ".join(
            list(injection_audit.get("suspicious_env_hooks") or [])
            + list(injection_audit.get("unsigned_mod_dirs") or [])
        )
        penalize(
            "unsigned_client_injection_detected",
            10,
            f"Active process-injection env hook or unsigned client-mod folder detected ({inj_items}); desktop anti-tamper checks scan for DLL/ASAR injection and spoofing mods can trigger bans.",
            "Remove unsigned spoofing/injection plugins and unset NODE_OPTIONS/LD_PRELOAD/DYLD_INSERT_LIBRARIES hooks; rely on clean OS/network isolation instead.",
        )

    fw_guard: Optional[Dict[str, Any]] = {"skipped": True} if skip_firewall else None
    if not skip_firewall:
        if fw_guard_override is not None:
            fw_guard = dict(fw_guard_override)
        elif home is None:
            if plat == "win32":
                fw_guard = inspect_windows_firewall_guard()
            else:
                fw_guard = inspect_unix_firewall_guard(platform_name=plat)
    fw_actively_enforced = False
    if isinstance(fw_guard, dict) and fw_guard.get("available"):
        if plat == "win32":
            v6_ok = bool(fw_guard.get("ipv6_block_active"))
            if not v6_ok:
                penalize(
                    "firewall_ipv6_block_inactive",
                    20,
                    "Windows Firewall public IPv6 outbound block rule is inactive.",
                    "Run `scripts/windows/ipv6-guard.ps1 -Mode apply -RunDir .\\runs\\guard-01` (or `replicate-protection.ps1`).",
                )
            v4_iso_ok = bool(
                fw_guard.get("ipv4_claude_isolation_active")
                or fw_guard.get("claude_guard_active")
                or (fw_guard.get("ipv4_default_outbound_block") and fw_guard.get("ces_ipv4_physical_nobypass_active"))
            )
            if not v4_iso_ok:
                penalize(
                    "firewall_claude_ipv4_guard_inactive",
                    25,
                    "Windows Firewall Claude/browser physical-NIC IPv4 block rules (CES-ClaudeGuard-Block-*) are not active.",
                    "Run `scripts/windows/replicate-protection.ps1` in Administrator PowerShell to protect Claude, browsers, Node/Bun, and IDEs without blocking domestic apps.",
                )
            else:
                if fw_guard.get("detected_via") == "persistent_registry_non_admin":
                    extra_notes.append(
                        "Windows Firewall rules verified via non-admin PersistentStore registry; run in Administrator PowerShell for live ActiveStore kernel verification."
                    )
                if fw_guard.get("guard_mode") == "custom-physical-block":
                    extra_notes.append(
                        f"Custom/third-party physical-NIC IPv4 outbound block rules detected ({fw_guard.get('custom_physical_block_count', 0)} rule(s)); "
                        "recognized semantically without requiring CES-ClaudeGuard-* names. Do NOT stack competing Clash/firewall managers blindly."
                    )
                if expected_claude_exes is not None or expected_browser_exes is not None:
                    exp_c = list(expected_claude_exes or ())
                    exp_b = list(expected_browser_exes or ())
                elif home is None:
                    exp_c, exp_b = _discover_windows_installed_claude_and_browsers(cli_info)
                else:
                    exp_c, exp_b = [], []
                cov_audit = _audit_firewall_executable_coverage(
                    fw_guard,
                    expected_claude_exes=exp_c,
                    expected_browser_exes=exp_b,
                )
                fw_guard["coverage_audit"] = cov_audit
                if cov_audit.get("checked") and cov_audit.get("missing_claude_exes"):
                    miss_c_names = ", ".join(Path(p).name for p in cov_audit["missing_claude_exes"])
                    penalize(
                        "firewall_missing_claude_executable",
                        20,
                        f"Installed Claude executable(s) are NOT covered by CES IPv4 physical-NIC block rules ({miss_c_names}).",
                        "Run `scripts/windows/ipv4-guard.ps1 -Mode sync-interfaces -RunDir \"$env:ProgramData\\ClaudeEnvShield\"` in Administrator PowerShell to cover newly installed Claude binaries.",
                    )
                if cov_audit.get("checked") and cov_audit.get("missing_browser_exes"):
                    miss_b_names = ", ".join(Path(p).name for p in cov_audit["missing_browser_exes"])
                    penalize(
                        "firewall_missing_browser_executables",
                        10,
                        f"Installed browser executable(s) are NOT covered by CES IPv4 physical-NIC block rules ({miss_b_names}).",
                        "Run `scripts/windows/ipv4-guard.ps1 -Mode sync-interfaces -RunDir \"$env:ProgramData\\ClaudeEnvShield\"` in Administrator PowerShell.",
                    )
                rt_f = clash_info.get("runtime_file") or {}
                if (
                    rt_f.get("tun_enable")
                    and rt_f.get("tun_stack") in ("mixed", "system")
                    and fw_guard.get("tun_mixed_inbound_allowed") is False
                ):
                    extra_notes.append(
                        "Windows Clash TUN uses stack=mixed/system, but no Public/Any-profile inbound TCP allow rule for Mihomo (CES-Allow-Mihomo-TUN-Mixed-Inbound) was detected; "
                        "Windows Public profile may drop local TUN TCP (WFP Event 5157) causing timeouts. Run `ipv4-guard.ps1 -Mode sync-interfaces` as Administrator."
                    )
                broad_in = fw_guard.get("broad_core_inbound_rules") or []
                if broad_in and not rt_f.get("allow_lan"):
                    extra_notes.append(
                        f"Pre-existing broad Windows Firewall inbound allow rule(s) detected for proxy core ({', '.join(broad_in[:4])}; LocalAddress=Any, RemoteAddress=Any). "
                        "If LAN sharing is not required, disable those broad rules (keeping scoped CES-Allow-Mihomo-TUN-Mixed-Inbound) and bind dns.listen to 127.0.0.1:1053."
                    )
            fw_actively_enforced = v6_ok and v4_iso_ok
        elif plat == "darwin":
            fw_actively_enforced = bool(fw_guard.get("pf_enabled") and fw_guard.get("ces_anchor_active"))
            if not fw_actively_enforced:
                penalize(
                    "firewall_macos_pf_inactive",
                    20,
                    "macOS pf fail-closed anchor `com.claude-env-shield` is not active.",
                    "Run `sudo bash scripts/macos/pf-guard.sh apply` (then `commit` after verifying Baidu & Claude).",
                )
        elif plat.startswith("linux"):
            fw_actively_enforced = bool(fw_guard.get("nft_ces_guard_active"))
            if not fw_actively_enforced:
                penalize(
                    "firewall_linux_nft_inactive",
                    20,
                    "Linux nftables table `inet ces_guard` is not active.",
                    "Run `sudo bash scripts/linux/nft-guard.sh apply` (then `commit` after verifying domestic DIRECT & Claude).",
                )
    elif not skip_firewall and isinstance(fw_guard, dict) and fw_guard.get("requires_admin") and not fw_guard.get("available"):
        penalize(
            "firewall_windows_unverified_requires_admin",
            15,
            "Could not verify Windows Firewall ActiveStore or registry rules without Administrator privileges.",
            "Re-run `ces doctor` from Administrator PowerShell (or pass --skip-firewall for non-admin hygiene checks).",
        )
    elif not skip_firewall and isinstance(fw_guard, dict) and fw_guard.get("requires_root") and not fw_guard.get("available"):
        penalize(
            "firewall_unix_unverified_or_not_installed",
            15,
            f"Could not verify active {plat} kill-switch firewall without root and no committed guard service is loaded.",
            (
                "Run `sudo bash scripts/macos/pf-guard.sh apply` & `commit` (or run check with sudo / --skip-firewall)."
                if plat == "darwin"
                else "Run `sudo bash scripts/linux/nft-guard.sh apply` & `commit` (or run check with sudo / --skip-firewall)."
            ),
        )

    task_security: Optional[Dict[str, Any]] = None
    if plat == "win32" and not skip_firewall:
        if task_security_override is not None:
            task_security = dict(task_security_override)
        elif home is None:
            task_security = inspect_windows_scheduled_task_security()
    if isinstance(task_security, dict) and task_security.get("lpe_risk_count", 0) > 0:
        lpe_names = ", ".join(
            str(x.get("task_name") or "CES-Task") for x in (task_security.get("lpe_findings") or [])
        )
        penalize(
            "scheduled_task_script_writable_lpe_risk",
            15,
            f"High-privilege Windows Scheduled Task ({lpe_names}) references a script or parent directory writable by non-admin users (Local Privilege Escalation risk).",
            "Re-run v1.4.2+ `scripts/windows/replicate-protection.ps1` as Administrator to stage scripts in ACL-locked `%ProgramData%\\ClaudeEnvShield\\scripts\\` (SYSTEM/Administrators write only).",
        )

    residue_summary: Optional[Dict[str, Any]] = None
    if check_residues:
        res_aud = audit_environment(
            scopes=["identity", "telemetry", "sessions"],
            home=home,
            platform_name=plat,
            check_processes=False,
        )
        actionable_res = [f for f in res_aud.findings if f.action != "manual-review"]
        residue_summary = {
            "actionable_count": len(actionable_res),
            "scopes_with_residue": sorted({f.scope for f in actionable_res}),
        }
        if actionable_res:
            penalize(
                "local_claude_residue_present",
                15,
                f"{len(actionable_res)} actionable local Claude residue item(s) remain on disk ({', '.join(residue_summary['scopes_with_residue'])}).",
                "Active daily use: re-run with `--skip-residue-check` to inspect network/firewall without clearing your live session. Post-ban / fresh registration: close Claude & run `ces reset-wizard --apply` (or `ces clean --scopes identity,telemetry,sessions,proxy-logs --apply`).",
            )

    report: Dict[str, Any] = {
        "proxy_mode": eff_mode,
        "proxy_url": eff_proxy_url,
        "os": os_info,
        "location_services": location_info,
        "browsers": browsers,
        "privacy": privacy,
        "domestic_apps_audit": domestic_audit,
        "conflicting_apps_audit": conflict_audit,
        "claude_cli": cli_info,
        "clash": clash_info,
        "proxy_port_exposure": port_exposure,
        "client_injection_audit": injection_audit,
        "firewall_guard": fw_guard,
        "scheduled_task_security": task_security,
        "local_residues": residue_summary,
        "notes": [
            "Webmail/account UIs (such as Outlook or Google Account) store their own cloud display language "
            "independent of browser Accept-Language. Verify cloud account language if a logged-in page still shows another language.",
            *extra_notes,
        ],
        "findings": findings,
    }

    if run_probes or probe_override is not None:
        should_check_direct_v4 = eff_mode in ("clash-verge", "mihomo") and not skip_firewall
        probe_res = (
            probe_override
            if probe_override is not None
            else run_network_probes(
                proxy_url=eff_proxy_url,
                proxy_mode=eff_mode,
                skip_clash=skip_clash,
                check_direct_ipv4=should_check_direct_v4,
            )
        )
        report["network_probes"] = probe_res
        http_probe = probe_res.get("http_proxy_probe") or {}
        http_ok = bool(http_probe.get("ok"))
        if not http_ok:
            penalize(
                "http_proxy_probe_failed",
                25,
                f"Configured proxy/egress ({eff_proxy_url}) failed egress verification.",
                "Verify your proxy listener / VPN connectivity and upstream exit.",
            )
        else:
            egress_hash = http_probe.get("egress_hash")
            subnet24_hash = http_probe.get("egress_subnet24_hash")
            bl_check = check_ban_ledger_collisions(
                egress_hash=egress_hash,
                egress_subnet24_hash=subnet24_hash,
                browser_slot=target_browser_slot,
                home=home,
                ledger_path=ledger_path,
            )
            report["ban_ledger_check"] = bl_check
            for col in (bl_check.get("collisions") or []) + (bl_check.get("warnings") or []):
                if col["kind"] == "banned_egress_ip_reused":
                    penalize(
                        "banned_egress_ip_reused",
                        50,
                        col["detail"],
                        "STOP immediately and rotate to a BRAND-NEW clean static residential exit IP.",
                    )
                elif col["kind"] == "banned_egress_subnet24_reused":
                    penalize(
                        "banned_egress_subnet24_reused",
                        20,
                        col["detail"],
                        "Prefer a residential IP from a different /24 subnet than previously banned accounts.",
                    )
                elif col["kind"] == "active_slot_egress_ip_collision":
                    penalize(
                        "active_slot_egress_ip_collision",
                        35,
                        col["detail"],
                        "Assign a separate dedicated static residential IP per active account slot.",
                    )
            if probe_res.get("webrtc_udp_ip_mismatch_leak"):
                penalize(
                    "webrtc_udp_ip_mismatch_leak",
                    30,
                    "CRITICAL: WebRTC/STUN UDP returned a DIFFERENT public IP than HTTP proxy (real IP leak!).",
                    "Run `ces clash-harden --apply` (pins STUN UDP/3478 & DOMAIN-KEYWORD,stun ABOVE DIRECT rules), enable OS firewall guard, and use `ces browser launch --slot <name>`.",
                )
            elif probe_res.get("stun_udp_probes") is not None and not probe_res.get("webrtc_udp_matches_proxy"):
                if not skip_firewall and not fw_actively_enforced:
                    penalize(
                        "webrtc_stun_unverified_without_firewall",
                        10,
                        "All WebRTC/STUN UDP probes timed out while OS firewall kill-switch is inactive; browser WebRTC UDP leaks via physical NICs or domestic DIRECT rules cannot be ruled out.",
                        "Enable the OS firewall guard (`pf-guard.sh` / `nft-guard.sh` / `replicate-protection.ps1`), run `ces clash-harden --apply`, and open Claude only via `ces browser launch --slot <name>`.",
                    )
                else:
                    report["notes"].append(
                        "WebRTC/STUN UDP probes timed out (normal for TCP-only proxy nodes or UDP-blocked rules; zero real IP leak detected). "
                        "`ces browser launch` automatically enforces --force-webrtc-ip-handling-policy=disable_non_proxied_udp."
                    )
        if probe_res.get("direct_ipv6_probe", {}).get("direct_ipv6_reached"):
            v6_hint = (
                "Apply `scripts/windows/ipv6-guard.ps1 -Mode apply -RunDir .\\runs\\guard-01`."
                if plat == "win32"
                else (
                    "Apply `sudo bash scripts/macos/pf-guard.sh apply`."
                    if plat == "darwin"
                    else "Apply `sudo bash scripts/linux/nft-guard.sh apply`."
                )
            )
            penalize(
                "direct_public_ipv6_leak_detected",
                25,
                "Direct public IPv6 egress succeeded outside proxy.",
                v6_hint,
            )
        meta = probe_res.get("egress_metadata") or {}
        if meta.get("ok"):
            meta_hash = meta.get("egress_hash")
            http_hash = http_probe.get("egress_hash")
            if meta_hash and http_hash and meta_hash != http_hash:
                penalize(
                    "egress_metadata_ip_mismatch",
                    15,
                    "Metadata lookup returned a different exit IP hash than the primary HTTP proxy probe (split-egress routing!).",
                    "Ensure ipwho.is, ipapi.co, and ipify.org all route through the same residential exit group.",
                )
            cc = str(meta.get("country_code") or "").strip().upper()
            if cc in UNSUPPORTED_COUNTRY_CODES:
                penalize(
                    "egress_unsupported_country_or_region",
                    30,
                    f"Current exit IP geolocates to unsupported region '{cc}'.",
                    "Switch your proxy/VPN to a clean residential IP in a supported region.",
                )
            iana_tz = str(meta.get("iana_timezone") or "").strip()
            if iana_tz and os_tz_combined and not _tz_matches(os_tz_combined, iana_tz):
                penalize(
                    "os_vs_egress_timezone_mismatch",
                    15,
                    f"OS timezone ({os_tz_combined}) does not align with exit IP timezone ({iana_tz}).",
                    f"Run `ces align --tz {iana_tz} --apply` to align OS timezone with your exit IP.",
                )
            if meta.get("network_type") == "datacenter_suspected":
                penalize(
                    "datacenter_asn_suspected",
                    15,
                    f"Egress ASN organization ({meta.get('asn_org')}) resembles a datacenter/cloud/VPN range.",
                    "Consider a dedicated static residential ISP exit for lower risk scoring.",
                )
        elif "egress_metadata" in probe_res and not meta.get("skipped"):
            penalize(
                "egress_metadata_unavailable",
                8,
                "Could not verify exit country, ASN, or timezone (all metadata providers failed or timed out).",
                "Check proxy connectivity and re-run `ces probe` before creating a new account.",
            )

        anth_eps = probe_res.get("anthropic_endpoints")
        anth_rows = list(anth_eps.values()) if isinstance(anth_eps, dict) else (anth_eps if isinstance(anth_eps, list) else [])
        blocked_anth = [
            str(ep.get("url") or "anthropic")
            for ep in anth_rows
            if isinstance(ep, dict) and ep.get("blocked")
        ]
        challenged_anth = [
            str(ep.get("url") or "claude.ai")
            for ep in anth_rows
            if isinstance(ep, dict) and ep.get("headless_challenge") and not ep.get("blocked")
        ]
        if blocked_anth:
            penalize(
                "anthropic_edge_blocked",
                25,
                f"Anthropic edge returned hard HTTP 403/451 or region block on current exit IP ({', '.join(blocked_anth)}).",
                "Your current exit IP is hard-blocked or region-restricted by Cloudflare/Anthropic; rotate to a clean residential IP.",
            )
        elif anth_rows and any(isinstance(ep, dict) and not ep.get("reachable") for ep in anth_rows):
            unreachable = [
                str(ep.get("url") or "anthropic")
                for ep in anth_rows
                if isinstance(ep, dict) and not ep.get("reachable")
            ]
            penalize(
                "anthropic_endpoints_unreachable",
                20,
                f"Anthropic endpoint(s) unreachable through current proxy/egress ({', '.join(unreachable)}).",
                "Verify your proxy exit connectivity and upstream node stability before creating or logging into an account.",
            )
        elif challenged_anth:
            if isinstance(meta, dict) and meta.get("network_type") == "datacenter_suspected":
                report["notes"].append(
                    "claude.ai returned Cloudflare managed challenge while egress ASN looks datacenter/cloud; "
                    "real browsers may encounter repeated Turnstile loops — prefer a clean residential ISP IP."
                )
            else:
                report["notes"].append(
                    "claude.ai returned Cloudflare managed JS challenge (cf-mitigated: challenge) to the Python headless probe "
                    "(expected for non-browser TLS fingerprints even on clean residential IPs), while api.anthropic.com responded cleanly. "
                    "Verify https://claude.ai renders normally in your isolated native browser."
                )

        dns_leak = probe_res.get("dns_leak_probe") or {}
        if dns_leak.get("direct_udp53_reached"):
            penalize(
                "direct_udp_dns_leak_detected",
                20,
                "Direct outbound UDP/53 DNS query reached a public resolver outside TUN/proxy.",
                "Enable Clash TUN dns-hijack and apply OS firewall kill-switch rules.",
            )
        elif (
            eff_mode in ("clash-verge", "mihomo")
            and not skip_clash
            and dns_leak.get("os_dns_resolved_real_ip")
            and not dns_leak.get("clash_fake_ip_detected")
        ):
            penalize(
                "clash_os_dns_not_using_fake_ip",
                15,
                "OS DNS resolved claude.ai to a real IP instead of Clash fake-ip (198.18.0.0/15); local ISP/router DNS may be leaking.",
                "Ensure Clash TUN dns-hijack is active and OS DNS is not bypassing Clash.",
            )

        quic_probe = probe_res.get("quic_udp443_probe") or {}
        if quic_probe.get("quic_udp443_reached"):
            penalize(
                "quic_udp443_bypass_detected",
                15,
                "Outbound UDP/443 (QUIC/HTTP3) handshake succeeded; ensure UDP/443 is rejected so browsers use proxied TCP.",
                "Re-run `ces clash-harden --apply` to enforce AND,((NETWORK,UDP),(DST-PORT,443)),REJECT.",
            )

        direct_v4 = probe_res.get("direct_ipv4_probe") or {}
        if direct_v4.get("direct_ipv4_bypass_detected"):
            penalize(
                "direct_ipv4_bypass_detected",
                25,
                "Non-proxied direct IPv4 HTTP request succeeded with a DIFFERENT IP than your configured proxy.",
                "Apply fail-closed OS firewall kill-switch (ipv4-guard.ps1 / pf-guard.sh / nft-guard.sh).",
            )

        clock_p = probe_res.get("clock_skew") or {}
        if clock_p.get("ok") and clock_p.get("abs_skew_seconds") is not None:
            abs_sk = float(clock_p["abs_skew_seconds"])
            signed_sk = float(clock_p.get("skew_seconds") or 0.0)
            direction = "fast" if signed_sk >= 0 else "slow"
            if abs_sk > 5.0:
                penalize(
                    "os_clock_skew_detected",
                    15,
                    f"OS UTC clock is {abs_sk:.1f}s {direction} (skew > 5s breaks VLESS/Reality handshakes and causes hCaptcha/Cloudflare/magic-link HTTP 403 when UDP/123 NTP is blocked).",
                    "Run `ces align --sync-clock --apply` (zero-NTP HTTP/HTTPS calibration; works even when UDP/123 is blocked).",
                )
            elif abs_sk > 2.0:
                report["notes"].append(
                    f"OS UTC clock is {abs_sk:.1f}s {direction} (approaching anti-bot/VLESS drift threshold). Run `ces align --sync-clock --apply` to calibrate below 1s."
                )

        ip_rep = probe_res.get("ip_reputation") or {}
        if ip_rep.get("flagged_risky"):
            flags_hit = [
                lbl
                for key, lbl in (
                    ("is_abuser", "abuser"),
                    ("is_proxy", "proxy"),
                    ("is_vpn", "vpn"),
                    ("is_tor", "tor"),
                )
                if ip_rep.get(key)
            ]
            penalize(
                "egress_ip_abused_or_proxy_flagged",
                15,
                f"Exit IP reputation intelligence (ipapi.is) flagged current exit as {', '.join(flags_hit) or 'risky'} (score: {ip_rep.get('abuser_score') or 'flagged'}).",
                "Rotate to a clean, dedicated static residential ISP IP before logging in or registering a new account.",
            )
        elif ip_rep.get("shared_pool_quota_exhausted"):
            penalize(
                "egress_ip_shared_pool_abused",
                12,
                "Exit IP immediately returned HTTP 429 on api.ipapi.is (1,000/day free quota already exhausted by other users sharing the same resold/shared residential IP!).",
                "Test Google search for `/sorry/index` CAPTCHA walls; prefer a truly dedicated unshared static residential IP.",
            )

    report["health"] = compute_health_score(deductions)
    report["overall_ok"] = len(findings) == 0
    return redact_structure(report)
