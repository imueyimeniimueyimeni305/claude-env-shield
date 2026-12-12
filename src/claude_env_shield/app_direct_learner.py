"""Real-time, signed-binary exact App-Direct auto-learner & optional app presets.

Captures real-world Mihomo telemetry directly from the authenticated local
controller (Windows Named Pipe, Unix socket, or localhost HTTP) — never from editable logs:
  1. Optional opt-in presets for messaging & remote-control apps (slack, discord,
     zoom, teams, telegram, rustdesk, anydesk, wechat, todesk, sunlogin, qq, dingtalk, feishu).
  2. Auto-discovers installed executables from active processes & standard OS
     install paths (env-derived), pins exact normalized full path + SHA-256 digest.
  3. Parses live Mihomo `/connections` AND `/logs` denied-dial bursts:
     - Handles multi-line bursts (27+ lines for remote-desktop services)
     - Handles mixed IPv4/IPv6 denied socket lines (skips IPv6 without dropping
       valid IPv4 candidates from the same authenticated event!)
     - Rejects RFC1918, loopback, fake-IP (198.18.0.0/15), IPv6, multicast,
       public DNS/HTTPDNS, Cloudflare Anycast, and DNS guesses.
  4. Atomically updates Windows Firewall Allow + non-TUN Block subtraction rules
     via temp .ps1 file (no 32KB CLI overflow) and rolls back on any failure.
  5. Writes ONLY redacted counts/state to status.json (zero raw IPs).
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from .app_direct import (
    AppDirectPolicy,
    DirectTuple,
    TrustedBinary,
    UDP_NON_DNS_PORT_RANGES,
    is_forbidden_app_direct_binary,
    merge_candidate_tuples,
    recompute_block_prefixes_for_policy,
    validate_candidate_tuple,
    verify_trusted_binaries,
)
from .backup import atomic_write_text, sha256_file
from .clash_client import ClashClient
from .guard_config import RESIDENTIAL_PINNED_DOMAINS
from .redaction import is_public_ipv4

# Optional opt-in Windows process-name presets for messaging, productivity & remote-control apps.
# Note: Browsers & embedded browser helpers (e.g. WeChatAppEx.exe, msedgewebview2.exe) are
# strictly forbidden via FORBIDDEN_APP_DIRECT_BINARIES so web links never bypass proxy isolation.
APP_DIRECT_PRESETS: Dict[str, Tuple[str, ...]] = {
    # Global messaging & conferencing
    "slack": ("slack.exe",),
    "discord": ("Discord.exe",),
    "zoom": ("Zoom.exe",),
    "teams": ("ms-teams.exe", "Teams.exe"),
    "telegram": ("Telegram.exe",),
    # Remote desktop / remote control (global & domestic)
    "uuremote": (
        "GameViewer.exe",
        "GameViewerServer.exe",
        "GameViewerService.exe",
        "GameViewerHealth.exe",
        "UURemote.exe",
        "UURemoteService.exe",
    ),
    "todesk": ("ToDesk.exe", "ToDesk_Service.exe"),
    "sunlogin": ("AweSun.exe", "awesun_guard.exe", "SunloginClient.exe"),
    "rustdesk": ("rustdesk.exe",),
    "anydesk": ("AnyDesk.exe",),
    "teamviewer": ("TeamViewer.exe", "TeamViewer_Service.exe"),
    "parsec": ("parsecd.exe", "pservice.exe"),
    "sunshine": ("sunshine.exe",),
    # Domestic messaging, office, cloud drives & media
    "wechat": ("Weixin.exe", "WeChat.exe"),
    "wecom": ("WXWork.exe",),
    "qq": ("QQ.exe", "TIM.exe"),
    "dingtalk": ("DingTalk.exe",),
    "feishu": ("Feishu.exe", "Lark.exe"),
    "wemeet": ("wemeetapp.exe", "TencentMeeting.exe"),
    "wps": ("wps.exe", "wpsoffice.exe"),
    "baidunetdisk": ("BaiduNetdisk.exe", "BaiduNetdiskHost.exe", "BaiduNetdiskRender.exe", "yundetectservice.exe"),
    "aliyundrive": ("aDrive.exe",),
    "cloudmusic": ("cloudmusic.exe",),
}

REMOTE_CONTROL_PRESETS = frozenset(
    {"uuremote", "todesk", "sunlogin", "rustdesk", "anydesk", "teamviewer", "parsec", "sunshine"}
)

APP_DIRECT_PRESET_ALIASES: Dict[str, Tuple[str, ...]] = {
    "remote-control": tuple(sorted(REMOTE_CONTROL_PRESETS)),
    "cn-common": (
        "uuremote",
        "todesk",
        "sunlogin",
        "wechat",
        "wecom",
        "qq",
        "dingtalk",
        "feishu",
        "wemeet",
    ),
    "china-apps": (
        "uuremote",
        "todesk",
        "sunlogin",
        "wechat",
        "wecom",
        "qq",
        "dingtalk",
        "feishu",
        "wemeet",
        "wps",
        "baidunetdisk",
        "aliyundrive",
        "cloudmusic",
    ),
}


def _default_win_search_roots() -> List[Path]:
    """Derive standard Windows program search roots dynamically from environment variables."""
    roots: List[Path] = []
    pf = os.environ.get("ProgramFiles")
    pf86 = os.environ.get("ProgramFiles(x86)")
    subfolders = (
        "Tencent",
        "WXWork",
        "NetEase",
        "ToDesk",
        "Oray",
        "RustDesk",
        "AnyDesk",
        "TeamViewer",
        "Parsec",
        "Sunshine",
        "Slack",
        "Zoom",
        "Telegram Desktop",
        "DingTalk",
        "ByteDance",
        "Kingsoft",
        "Baidu",
        "Aliyun",
    )
    for base in (pf, pf86):
        if not base:
            continue
        bp = Path(base)
        for sf in subfolders:
            cand = bp / sf
            if cand.is_dir():
                roots.append(cand)
    return roots

_BLOCKED_HEADER_RE = re.compile(
    r"^\[(TCP|UDP)\] dial DIRECT \(match (ProcessName|ProcessPath)/(.+?)\) "
    r"\S+\(([^)]*)\) --> [^\s]+:(\d+) error: (.*)$"
)

# Match English & localized Windows WSAEACCES / POSIX permission-denied errors (Simplified/Traditional Chinese,
# Japanese, German, French, Spanish, Korean, Russian) using pure ASCII Unicode escapes while rejecting timeouts/refused.
_WINSOCK_DENIED_TAIL = (
    r"(?:connectex|wsasendto|sendto|bind|recvfrom|read|write): "
    r"(?:An attempt was made to access a socket in a way forbidden by its access permissions\.|"
    r"permission denied|"
    + "\u4ee5\u4e00\u79cd\u8bbf\u95ee\u6743\u9650\u4e0d\u5141\u8bb8\u7684\u65b9\u5f0f\u505a\u4e86\u4e00\u4e2a\u8bbf\u95ee\u5957\u63a5\u5b57\u7684\u5c1d\u8bd5\u3002|"
    + "\u4ee5\u4e00\u7a2e\u5b58\u53d6\u6b0a\u9650\u4e0d\u5141\u8a31\u7684\u65b9\u5f0f\u5617\u8a66\u5b58\u53d6\u901a\u8a0a\u7aef\u3002|"
    + "\u30a2\u30af\u30bb\u30b9\u8a31\u53ef\u3067\u7981\u3058\u3089\u308c\u305f\u65b9\u6cd5\u3067\u30bd\u30b1\u30c3\u30c8\u306b\u30a2\u30af\u30bb\u30b9\u3057\u3088\u3046\u3068\u3057\u307e\u3057\u305f\u3002|"
    + r"Der Zugriff auf einen Socket war aufgrund der Zugriffsrechte des Sockets unzul\u00e4ssig\.|"
    + r"Une tentative d'acc\u00e8s \u00e0 un socket de mani\u00e8re interdite par ses autorisations d'acc\u00e8s a \u00e9t\u00e9 effectu\u00e9e\.|"
    + r"Intento de acceso a un socket no permitido por sus permisos de acceso\.|"
    + "\uc561\uc138\uc2a4 \uad8c\ud55c\uc5d0 \uc758\ud574 \uc228\uaca8\uc9c4 \uc18c\ucf13\uc5d0 \uc561\uc138\uc2a4\ub97c \uc2dc\ub3c4\ud588\uc2b5\ub2c8\ub2e4\\.|"
    + "\u0421\u0434\u0435\u043b\u0430\u043d\u0430 \u043f\u043e\u043f\u044b\u0442\u043a\u0430 \u0434\u043e\u0441\u0442\u0443\u043f\u0430 \u043a \u0441\u043e\u043a\u0435\u0442\u0443 \u043c\u0435\u0442\u043e\u0434\u043e\u043c, \u0437\u0430\u043f\u0440\u0435\u0449\u0435\u043d\u043d\u044b\u043c \u043f\u0440\u0430\u0432\u0430\u043c\u0438 \u0434\u043e\u0441\u0442\u0443\u043f\u0430\\.)"
)


def resolve_preset_process_names(presets: Iterable[str], extra_names: Iterable[str] = ()) -> List[str]:
    """Expand preset names & group aliases (e.g. 'cn-common', 'remote-control', 'uuremote,wechat') plus custom exe names."""
    expanded_presets: List[str] = []
    for p in presets:
        key = p.strip().lower()
        if not key:
            continue
        if key in APP_DIRECT_PRESET_ALIASES:
            expanded_presets.extend(APP_DIRECT_PRESET_ALIASES[key])
        elif key in APP_DIRECT_PRESETS:
            expanded_presets.append(key)
        else:
            valid = sorted(set(APP_DIRECT_PRESETS) | set(APP_DIRECT_PRESET_ALIASES))
            raise ValueError(f"Unknown preset '{p}'. Valid presets/groups: {', '.join(valid)}")

    resolved: List[str] = []
    seen = set()
    for key in expanded_presets:
        for exe in APP_DIRECT_PRESETS[key]:
            if is_forbidden_app_direct_binary(exe):
                continue
            if exe.lower() not in seen:
                seen.add(exe.lower())
                resolved.append(exe)
    for raw in extra_names:
        name = raw.strip()
        if not name:
            continue
        if is_forbidden_app_direct_binary(name):
            raise ValueError(
                f"Refusing to add forbidden browser/Claude/runtime binary '{name}' to App-Direct "
                "(would bypass fail-closed residential proxy isolation)."
            )
        if name.lower() not in seen:
            seen.add(name.lower())
            resolved.append(name)
    return resolved


def detect_running_remote_control_presets() -> Dict[str, Any]:
    """Detect currently running Windows remote-control apps (UU Remote, ToDesk, Sunlogin, RustDesk, AnyDesk, etc.)."""
    if sys.platform != "win32":
        return {"detected_presets": [], "detected_processes": []}

    exe_to_preset: Dict[str, str] = {}
    for preset in sorted(REMOTE_CONTROL_PRESETS):
        for exe in APP_DIRECT_PRESETS.get(preset, ()):
            exe_to_preset[exe.lower()] = preset

    detected_presets: set[str] = set()
    detected_procs: List[str] = []
    seen_procs: set[str] = set()
    try:
        proc = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false); "
                "@(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name -Unique) | ConvertTo-Json -Compress",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
        raw = proc.stdout.strip()
        if raw:
            names = json.loads(raw)
            if isinstance(names, str):
                names = [names]
            for name in names or []:
                s = str(name or "").strip()
                low = s.lower()
                if low in exe_to_preset:
                    detected_presets.add(exe_to_preset[low])
                    if low not in seen_procs:
                        seen_procs.add(low)
                        detected_procs.append(s)
    except Exception:
        pass

    return {
        "detected_presets": sorted(detected_presets),
        "detected_processes": sorted(detected_procs),
    }


# Domestic app preset keys scanned for Option A (remind user to pin to App-Direct rather than routing via residential exit)
DOMESTIC_APP_PRESET_NAMES: Tuple[str, ...] = (
    "uuremote",
    "todesk",
    "sunlogin",
    "wechat",
    "wecom",
    "qq",
    "dingtalk",
    "feishu",
    "wemeet",
    "wps",
    "baidunetdisk",
    "aliyundrive",
    "cloudmusic",
)

# Option B: Network/game accelerators that inject TUN/LSP hooks and conflict with Clash TUN routing
CONFLICTING_NETWORK_ACCELERATORS = frozenset(
    {
        "uu.exe",
        "uu_launcher.exe",
        "uubooster.exe",
        "leigod.exe",
        "leigod_launcher.exe",
        "nn.exe",
        "biubiu.exe",
        "qiyou.exe",
        "xunyou.exe",
        "xunyou_accelerator.exe",
        "tapbooster.exe",
        "tencentaccelerator.exe",
        "qmproxyaccel.exe",
    }
)

# Option B: Domestic & embedded browsers that MUST NEVER be used to access claude.ai / Anthropic
DOMESTIC_BROWSERS_FORBIDDEN_FOR_CLAUDE = frozenset(
    {
        "360chrome.exe",
        "360se.exe",
        "qqbrowser.exe",
        "sogouexplorer.exe",
        "quark.exe",
        "ucbrowser.exe",
        "2345explorer.exe",
        "baidubrowser.exe",
        "wechatappex.exe",
    }
)

# Option B: Advisory security suites that may hook SSL/WFP/proxy traffic
DOMESTIC_SECURITY_SUITES = frozenset(
    {
        "360tray.exe",
        "360safe.exe",
        "qqpctray.exe",
        "hipstray.exe",
        "kxetray.exe",
    }
)


def audit_installed_domestic_apps(
    *,
    configured_presets: Sequence[str] = (),
    configured_extra_exes: Sequence[str] = (),
    search_roots: Optional[Sequence[Path]] = None,
    include_running_processes: bool = True,
) -> Dict[str, Any]:
    """Scan installed domestic desktop apps and highlight any not yet covered by App-Direct presets."""
    exe_to_preset: Dict[str, str] = {}
    all_domestic_exes: List[str] = []
    for preset in DOMESTIC_APP_PRESET_NAMES:
        for exe in APP_DIRECT_PRESETS.get(preset, ()):
            low = exe.lower()
            exe_to_preset[low] = preset
            if exe not in all_domestic_exes:
                all_domestic_exes.append(exe)

    covered_exes: set[str] = set()
    try:
        covered_exes = {n.lower() for n in resolve_preset_process_names(configured_presets, configured_extra_exes)}
    except ValueError:
        for raw in configured_extra_exes:
            if str(raw).strip():
                covered_exes.add(str(raw).strip().lower())

    discovered = discover_installed_binaries(
        all_domestic_exes,
        search_roots=search_roots,
        include_running_processes=include_running_processes,
    )

    installed_presets_set: set[str] = set()
    covered_presets_set: set[str] = set()
    uncovered_presets_set: set[str] = set()
    uncovered_binaries: List[Dict[str, str]] = []

    for tb in discovered:
        low = tb.name.lower()
        preset = exe_to_preset.get(low)
        if not preset:
            continue
        installed_presets_set.add(preset)
        if low in covered_exes:
            covered_presets_set.add(preset)
        else:
            uncovered_presets_set.add(preset)
            uncovered_binaries.append({"preset": preset, "name": tb.name, "full_path": tb.full_path})

    installed_presets = sorted(installed_presets_set)
    covered_presets = sorted(covered_presets_set)
    uncovered_presets = sorted(uncovered_presets_set)

    merged_recommended: List[str] = []
    for tok in list(configured_presets) + uncovered_presets:
        s = str(tok).strip().lower()
        if s and s not in merged_recommended:
            merged_recommended.append(s)

    rec_cmd = (
        f"ces config set app_direct_presets {','.join(merged_recommended)}"
        if merged_recommended
        else "ces config set app_direct_presets cn-common"
    )
    return {
        "installed_presets": installed_presets,
        "covered_presets": covered_presets,
        "uncovered_presets": uncovered_presets,
        "uncovered_count": len(uncovered_presets),
        "uncovered_binaries": uncovered_binaries,
        "needs_attention": len(uncovered_presets) > 0,
        "recommended_presets": merged_recommended,
        "recommended_command": rec_cmd,
    }


def _list_running_process_names() -> List[str]:
    """Return unique currently running process basenames across Windows / POSIX."""
    if sys.platform == "win32":
        try:
            proc = subprocess.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false); "
                    "@(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name -Unique) | ConvertTo-Json -Compress",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
            )
            raw = proc.stdout.strip()
            if raw:
                parsed = json.loads(raw)
                if isinstance(parsed, str):
                    return [parsed]
                if isinstance(parsed, list):
                    return [str(x).strip() for x in parsed if str(x or "").strip()]
        except Exception:
            return []
        return []
    try:
        proc = subprocess.run(["ps", "-eo", "comm="], capture_output=True, text=True, timeout=5)
        if proc.returncode == 0:
            return sorted({Path(ln.strip()).name for ln in proc.stdout.splitlines() if ln.strip()})
    except Exception:
        pass
    return []


def audit_conflicting_domestic_apps(
    *,
    running_process_names: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Detect active TUN/LSP-conflicting accelerators, domestic/embedded browsers, and security hooks."""
    procs = list(running_process_names) if running_process_names is not None else _list_running_process_names()
    accels: List[str] = []
    browsers: List[str] = []
    suites: List[str] = []
    seen_a: set[str] = set()
    seen_b: set[str] = set()
    seen_s: set[str] = set()

    for raw in procs:
        name = str(raw or "").strip()
        low = name.lower()
        if not low:
            continue
        if low in CONFLICTING_NETWORK_ACCELERATORS and low not in seen_a:
            seen_a.add(low)
            accels.append(name)
        if low in DOMESTIC_BROWSERS_FORBIDDEN_FOR_CLAUDE and low not in seen_b:
            seen_b.add(low)
            browsers.append(name)
        if low in DOMESTIC_SECURITY_SUITES and low not in seen_s:
            seen_s.add(low)
            suites.append(name)

    accels.sort(key=str.lower)
    browsers.sort(key=str.lower)
    suites.sort(key=str.lower)

    warnings: List[str] = []
    if accels:
        warnings.append(
            f"Running network/game accelerator(s) ({', '.join(accels)}) can conflict with Clash TUN/DNS and leak real IP; exit them before using Claude."
        )
    if browsers:
        warnings.append(
            f"Domestic or embedded browser(s) detected ({', '.join(browsers)}); NEVER open claude.ai or log in inside them — always use `ces browser launch --slot <name>`."
        )
    if suites:
        warnings.append(
            f"Domestic security suite(s) active ({', '.join(suites)}); verify they do not intercept HTTPS/proxy traffic or reset Clash TUN / Windows Firewall rules."
        )

    return {
        "running_accelerators": accels,
        "running_domestic_browsers": browsers,
        "running_security_suites": suites,
        "has_critical_conflict": len(accels) > 0,
        "has_advisory_warning": len(browsers) > 0 or len(suites) > 0,
        "warnings": warnings,
    }


def _extract_exe_from_commandline(raw_cmd: str) -> Optional[Path]:
    """Parse executable path from a Windows service PathName / DisplayIcon string."""
    s = (raw_cmd or "").strip()
    if not s:
        return None
    if s.startswith('"'):
        end = s.find('"', 1)
        cand = s[1:end] if end > 1 else s.strip('"')
    else:
        m = re.match(r"^(.+?\.exe)\b", s, re.I)
        cand = m.group(1) if m else s.split(",")[0].strip()
    p = Path(cand)
    return p if p.is_file() else None


def discover_installed_binaries(
    process_names: Sequence[str],
    *,
    search_roots: Optional[Sequence[Path]] = None,
    include_running_processes: bool = True,
) -> List[TrustedBinary]:
    """Locate actually installed executables for target process names and pin SHA-256 digests.

    Checks (in priority order):
      1. Currently running Win32 processes (+ their immediate sibling install folders!)
      2. Windows services (`Win32_Service` PathName — finds SYSTEM services like ToDesk_Service.exe
         even on non-C drives and even when run non-elevated!)
      3. Standard OS install roots (+ Registry Uninstall InstallLocation when scanning real host)
    """
    want = {n.lower(): n for n in process_names if not is_forbidden_app_direct_binary(n)}
    found_paths: Dict[str, Path] = {}
    extra_sibling_roots: List[Path] = []

    def _record(fp: Path) -> None:
        if is_forbidden_app_direct_binary(fp.name):
            return
        try:
            resolved = fp.resolve()
        except OSError:
            resolved = fp
        if not resolved.is_file():
            return
        norm = os.path.normcase(str(resolved))
        found_paths.setdefault(norm, resolved)

    # 1. Inspect currently running processes & Windows services (authoritative paths on any drive)
    if include_running_processes and sys.platform == "win32":
        try:
            proc = subprocess.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false); "
                    "$procs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | "
                    "  Where-Object { $_.ExecutablePath } | Select-Object Name, ExecutablePath); "
                    "$svcs = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | "
                    "  Where-Object { $_.PathName } | Select-Object Name, PathName); "
                    "@{ procs=$procs; svcs=$svcs } | ConvertTo-Json -Depth 4 -Compress",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
            )
            raw = proc.stdout.strip()
            if raw:
                blob = json.loads(raw)
                procs = blob.get("procs") or []
                if isinstance(procs, dict):
                    procs = [procs]
                for row in procs:
                    name_low = str(row.get("Name") or "").lower()
                    exe_path = str(row.get("ExecutablePath") or "")
                    if name_low in want and exe_path:
                        ep = Path(exe_path)
                        if ep.is_file():
                            _record(ep)
                            extra_sibling_roots.append(ep.parent)

                svcs = blob.get("svcs") or []
                if isinstance(svcs, dict):
                    svcs = [svcs]
                for row in svcs:
                    ep = _extract_exe_from_commandline(str(row.get("PathName") or ""))
                    if ep and ep.name.lower() in want:
                        _record(ep)
                        extra_sibling_roots.append(ep.parent)
        except Exception:
            pass

    # 2. Scan standard install roots + discovered sibling directories (skipping temp/staging dirs)
    roots = list(search_roots) if search_roots is not None else _default_win_search_roots()
    if search_roots is None and sys.platform == "win32":
        local = os.environ.get("LOCALAPPDATA")
        if local:
            for sub in (
                "Programs",
                "Tencent",
                "WXWork",
                "WeMeet",
                "NetEase",
                "Feishu",
                "Lark",
                "DingTalk",
                "ByteDance",
                "Kingsoft",
                "Baidu",
                "aDrive",
                "CloudMusic",
            ):
                cand = Path(local) / sub
                if cand.is_dir():
                    roots.append(cand)
        for sib in extra_sibling_roots:
            if sib.is_dir():
                roots.append(sib)

    skip_dir_names = {"temp", "tmp", "staging", "installer", "cache", "logs", "backup", "backups"}
    seen_roots = set()
    for root in roots:
        if not root.is_dir():
            continue
        rkey = os.path.normcase(str(root.resolve()))
        if rkey in seen_roots:
            continue
        seen_roots.add(rkey)
        base_depth = len(root.resolve().parts)
        for cur, dirs, files in os.walk(root):
            depth = len(Path(cur).resolve().parts) - base_depth
            if depth >= 4:
                dirs[:] = []
            else:
                dirs[:] = [d for d in dirs if d.lower() not in skip_dir_names]
            for fname in files:
                if fname.lower() in want:
                    _record(Path(cur) / fname)

    pinned: List[TrustedBinary] = []
    for _, fp in sorted(found_paths.items()):
        try:
            digest = sha256_file(fp)
        except OSError:
            continue
        pinned.append(TrustedBinary(name=fp.name, full_path=str(fp), sha256=digest))
    return pinned


def _is_pinned_residential_host(host: str) -> bool:
    """Return True if host matches any anti-split-brain residential domain (never seed to App-Direct)."""
    clean = str(host or "").strip().lower().rstrip(".")
    if not clean:
        return False
    return any(clean == d or clean.endswith("." + d) for d in RESIDENTIAL_PINNED_DOMAINS)


def seed_live_endpoints_for_policy(
    policy: AppDirectPolicy,
    *,
    runtime_yaml: Optional[Path] = None,
    client: Optional[ClashClient] = None,
    include_os_tcp: bool = True,
) -> Dict[str, Any]:
    """Pre-seed active TCP/UDP endpoints for pinned binaries BEFORE strict firewall apply.

    Reads:
      1. Live Mihomo `/connections` matching exact pinned `metadata.processPath` (captures active
         TCP AND UDP relay IPs for UU Remote, WeChat, ToDesk, Tencent Meeting, etc. even while
         they are transitioning from proxy to DIRECT — while rejecting any pinned residential domain,
         Cloudflare Anycast, public DNS, fake-IP, private IP, or forbidden port!).
      2. Live Windows `Get-NetTCPConnection -State Established` for PIDs whose `ExecutablePath`
         matches a pinned binary (captures direct signaling sockets before Clash TUN activates).
    """
    by_path, by_name = _build_trust_index(policy)
    if not by_path:
        return {"seeded": 0, "sources": []}

    candidates: List[DirectTuple] = []
    sources: List[str] = []

    ctl = client
    if ctl is None and runtime_yaml is not None and Path(runtime_yaml).is_file():
        try:
            ctl = ClashClient.from_runtime_yaml(Path(runtime_yaml))
        except Exception:
            ctl = None

    if ctl is not None:
        try:
            conns = ctl.get_connections().get("connections") or []
            sources.append("clash_connections")
            for conn in conns:
                if not isinstance(conn, dict):
                    continue
                meta = conn.get("metadata") or {}
                proc_path = str(meta.get("processPath") or "").strip()
                if not proc_path:
                    continue
                norm_proc = os.path.normcase(str(Path(proc_path)))
                if norm_proc not in by_path:
                    continue
                canonical_name = by_path[norm_proc]
                host = str(meta.get("host") or "").strip()
                if _is_pinned_residential_host(host):
                    continue
                network = str(meta.get("network") or "").upper()
                dest_ip = str(meta.get("destinationIP") or "").strip()
                dest_port = meta.get("destinationPort")
                if not dest_ip and conn.get("chains") == ["DIRECT"]:
                    peer = meta.get("remoteDestination")
                    if isinstance(peer, str) and peer.strip():
                        if peer.count(":") == 1:
                            addr_p, port_p = peer.split(":", 1)
                            if port_p == str(dest_port):
                                dest_ip = addr_p.strip()
                        else:
                            dest_ip = peer.strip()
                cand = validate_candidate_tuple(
                    process_name=canonical_name,
                    address=dest_ip,
                    port=dest_port,
                    protocol=network,
                    allowed_process_names=by_name.keys(),
                )
                if cand is not None:
                    candidates.append(cand)
        except Exception:
            pass

    if include_os_tcp and sys.platform == "win32":
        try:
            proc = subprocess.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false); "
                    "$pmap = @{}; "
                    "Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.ExecutablePath } | "
                    "  ForEach-Object { $pmap[[string]$_.ProcessId] = $_.ExecutablePath }; "
                    "$rows = @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | ForEach-Object { "
                    "  $ep = $pmap[[string]$_.OwningProcess]; "
                    "  if ($ep) { [pscustomobject]@{ path=$ep; ip=$_.RemoteAddress; port=$_.RemotePort } } "
                    "}); "
                    "$rows | ConvertTo-Json -Compress",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=12,
            )
            raw = proc.stdout.strip()
            if raw:
                sources.append("os_tcp")
                rows = json.loads(raw)
                if isinstance(rows, dict):
                    rows = [rows]
                for row in rows or []:
                    ep = str(row.get("path") or "").strip()
                    if not ep:
                        continue
                    norm_ep = os.path.normcase(str(Path(ep)))
                    if norm_ep not in by_path:
                        continue
                    cand = validate_candidate_tuple(
                        process_name=by_path[norm_ep],
                        address=str(row.get("ip") or ""),
                        port=row.get("port"),
                        protocol="TCP",
                        allowed_process_names=by_name.keys(),
                    )
                    if cand is not None:
                        candidates.append(cand)
        except Exception:
            pass

    # Merge in batch-sized chunks up to initial cap (64) so multi-app hosts seed cleanly without deadlock
    total_seeded = 0
    chunk_size = max(1, policy.limits.max_per_batch)
    max_initial = min(policy.limits.max_per_hour, 64)
    dedup_cands: List[DirectTuple] = []
    seen_k = set()
    for c in candidates:
        if c.key() not in seen_k:
            seen_k.add(c.key())
            dedup_cands.append(c)
    for idx in range(0, min(len(dedup_cands), max_initial), chunk_size):
        chunk = dedup_cands[idx : idx + chunk_size]
        res = merge_candidate_tuples(policy, chunk, recent_hour_added=total_seeded)
        if res.get("paused"):
            break
        total_seeded += int(res.get("accepted", 0))

    return {"seeded": total_seeded, "sources": sources}


def init_app_direct_policy(
    *,
    presets: Sequence[str],
    extra_exes: Sequence[str] = (),
    policy_path: Path,
    search_roots: Optional[Sequence[Path]] = None,
    include_running_processes: bool = True,
    auto_detect_remote: bool = False,
    seed_runtime_yaml: Optional[Path] = None,
    preserve_existing_endpoints: bool = True,
    client: Optional[ClashClient] = None,
    include_os_tcp_seed: bool = True,
) -> Dict[str, Any]:
    """Discover installed preset binaries, pin SHA-256 digests, preserve/seed live endpoints, and write policy JSON."""
    eff_presets = list(presets)
    auto_remote: Dict[str, Any] = {"detected_presets": [], "detected_processes": []}
    if auto_detect_remote:
        auto_remote = detect_running_remote_control_presets()
        for rp in auto_remote["detected_presets"]:
            if rp not in [p.strip().lower() for p in eff_presets]:
                eff_presets.append(rp)

    names = resolve_preset_process_names(eff_presets, extra_exes)
    pinned = discover_installed_binaries(
        names,
        search_roots=search_roots,
        include_running_processes=include_running_processes,
    )
    policy = AppDirectPolicy(schema_version=1, trusted_binaries=pinned)

    preserved_count = 0
    if preserve_existing_endpoints and policy_path.is_file() and pinned:
        try:
            old_pol = AppDirectPolicy.load(policy_path)
            allowed_names = {b.name.lower() for b in pinned}
            for ep in old_pol.endpoints:
                cand = validate_candidate_tuple(
                    process_name=str(ep.get("process_name") or ""),
                    address=str(ep.get("address") or ""),
                    port=ep.get("port"),
                    protocol=str(ep.get("protocol") or ""),
                    allowed_process_names=allowed_names,
                )
                if cand is not None:
                    row = cand.to_dict()
                    if ep.get("added_utc"):
                        row["added_utc"] = ep["added_utc"]
                    policy.endpoints.append(row)
                    preserved_count += 1
            policy.preserved_addresses = [
                addr for addr in old_pol.preserved_addresses if is_public_ipv4(str(addr))
            ]
        except Exception:
            pass

    seed_info: Dict[str, Any] = {"seeded": 0, "sources": []}
    if pinned and (seed_runtime_yaml is not None or client is not None):
        seed_info = seed_live_endpoints_for_policy(
            policy,
            runtime_yaml=seed_runtime_yaml,
            client=client,
            include_os_tcp=include_os_tcp_seed,
        )

    policy.save(policy_path)
    return {
        "policy_path": str(policy_path),
        "effective_presets": eff_presets,
        "auto_detected_remote_presets": auto_remote["detected_presets"],
        "auto_detected_remote_processes": auto_remote["detected_processes"],
        "requested_names": names,
        "pinned_count": len(pinned),
        "pinned_binaries": [{"name": b.name, "sha256_prefix": b.sha256[:12]} for b in pinned],
        "preserved_endpoints": preserved_count,
        "seeded_endpoints": seed_info["seeded"],
        "seed_sources": seed_info["sources"],
        "total_endpoints": len(policy.endpoints),
    }


def _build_trust_index(policy: AppDirectPolicy) -> Tuple[Dict[str, str], Dict[str, List[str]]]:
    """Return (norm_path -> canonical_name, lower_name -> [norm_paths])."""
    by_path: Dict[str, str] = {}
    by_name: Dict[str, List[str]] = {}
    for b in policy.trusted_binaries:
        norm = os.path.normcase(str(Path(b.full_path)))
        by_path[norm] = b.name
        by_name.setdefault(b.name.lower(), []).append(norm)
    return by_path, by_name


def parse_live_connection_event(
    connection: Dict[str, Any],
    policy: AppDirectPolicy,
) -> Optional[DirectTuple]:
    """Extract a validated DirectTuple from a live Mihomo `/connections` entry.

    Requires chains == ['DIRECT'], exact pinned binary path match when ProcessPath
    is present, and valid global public IPv4 + port + TCP/UDP.
    """
    if connection.get("chains") != ["DIRECT"]:
        return None
    meta = connection.get("metadata") or {}
    if _is_pinned_residential_host(str(meta.get("host") or "")):
        return None
    proc_name = str(meta.get("process") or "")
    proc_path = str(meta.get("processPath") or "")
    network = str(meta.get("network") or "").upper()
    dest_ip = str(meta.get("destinationIP") or "").strip()
    dest_port = meta.get("destinationPort")

    by_path, by_name = _build_trust_index(policy)
    if proc_name.lower() not in by_name:
        return None

    rule_kind = str(connection.get("rule") or "")
    rule_payload = str(connection.get("rulePayload") or "")
    if rule_kind == "ProcessPath":
        norm_payload = os.path.normcase(str(Path(rule_payload))) if rule_payload else ""
        norm_proc = os.path.normcase(str(Path(proc_path))) if proc_path else ""
        if norm_payload not in by_path or (norm_proc and norm_proc != norm_payload):
            return None
    elif rule_kind == "ProcessName":
        if rule_payload.lower() != proc_name.lower():
            return None
        # Require verified full ProcessPath (reject empty/missing path so spoofed binaries cannot punch /32 holes!)
        if not proc_path:
            return None
        norm_proc = os.path.normcase(str(Path(proc_path)))
        if norm_proc not in by_path:
            return None
    else:
        return None

    # Domain dials may leave destinationIP empty; fall back to verified connected remoteDestination
    if not dest_ip:
        peer = meta.get("remoteDestination")
        if (
            isinstance(peer, str)
            and isinstance(connection.get("upload"), int)
            and isinstance(connection.get("download"), int)
            and connection["upload"] > 0
            and connection["download"] > 0
        ):
            if peer.count(":") == 1:
                addr_part, port_part = peer.split(":", 1)
                if port_part == str(dest_port):
                    dest_ip = addr_part
            else:
                dest_ip = peer

    return validate_candidate_tuple(
        process_name=proc_name,
        address=dest_ip,
        port=dest_port,
        protocol=network,
        allowed_process_names=by_name.keys(),
    )


def parse_blocked_dial_log_event(
    log_event: Dict[str, Any],
    policy: AppDirectPolicy,
    *,
    max_lines: int = 64,
) -> List[DirectTuple]:
    """Parse authenticated Mihomo `/logs` denied DIRECT dial bursts (supports mixed IPv4/IPv6 & multi-line).

    Specifically handles:
      - Multi-line service dial bursts (up to max_lines=64, avoiding the 16-line drop bug!)
      - Mixed IPv4/IPv6 denied sockets inside one event (skips `[ipv6]:port` without discarding IPv4s)
      - Exact Winsock WSAEACCES / permission-denied socket messages (no DNS expansion)
    """
    if log_event.get("type") not in ("warning", "error"):
        return []
    text = log_event.get("payload")
    if not isinstance(text, str) or len(text) > 32000 or "\x00" in text:
        return []
    text = text.replace("\r\n", "\n")
    if "\r" in text:
        return []
    lines = [ln for ln in text.split("\n") if ln.strip()]
    if not lines or len(lines) > max_lines:
        return []

    header = _BLOCKED_HEADER_RE.fullmatch(lines[0])
    if not header:
        return []
    protocol, rule_kind, rule_payload, process_name, dest_port_str, first_err = header.groups()

    by_path, by_name = _build_trust_index(policy)
    if process_name.lower() not in by_name:
        return []
    if rule_kind == "ProcessPath":
        if os.path.normcase(str(Path(rule_payload))) not in by_path:
            return []
    else:
        # Reject unverified ProcessName-only blocked log events so spoofed binaries
        # (e.g. %TEMP%\Weixin.exe) can NEVER trigger firewall /32 holes.
        return []

    net_prefix = r"dial tcp4? (?:[^\s]+->)?" if protocol == "TCP" else r"(?:dial udp4? |write udp4? [^\s]+->)"
    peer_re = re.compile(
        r"^" + net_prefix + r"(\d+\.\d+\.\d+\.\d+|\[[0-9A-Fa-f:.]+\]):(\d+): " + _WINSOCK_DENIED_TAIL + r"$"
    )

    dedup: Dict[Tuple[str, int, str], DirectTuple] = {}
    for msg in [first_err, *lines[1:]]:
        m = peer_re.fullmatch(msg.strip())
        if not m:
            continue
        raw_addr, port_s = m.group(1), m.group(2)
        if port_s != dest_port_str:
            continue
        if raw_addr.startswith("["):
            # Skip denied IPv6 attempts cleanly while keeping IPv4 candidates from the same event
            try:
                ipaddress.IPv6Address(raw_addr[1:-1])
            except ValueError:
                pass
            continue
        cand = validate_candidate_tuple(
            process_name=process_name,
            address=raw_addr,
            port=int(port_s),
            protocol=protocol,
            allowed_process_names=by_name.keys(),
        )
        if cand is not None:
            dedup[cand.key()] = cand

    return list(dedup.values())


def _apply_windows_firewall_app_direct(
    *,
    new_tuples: Sequence[DirectTuple],
    updated_block_prefixes: Sequence[str],
    core_exe_path: str,
    group_name: str = "CES IPv4 Guard",
    block_rule_name: str = "CES-IPv4-Physical-NoBypass",
    tun_interface_alias: str = "Meta",
) -> Dict[str, Any]:
    """Transactionally add exact Mihomo Allow rules and shrink the physical Block rule on Windows.

    Writes script + payload to a temporary .ps1 file (avoids Windows CreateProcessW 32,767-char CLI limit!)
    and rolls back ONLY newly created rules on failure.
    """
    if sys.platform != "win32":
        raise RuntimeError("Windows Firewall sync is only supported on Windows.")

    import tempfile

    def _q(val: str) -> str:
        return "'" + str(val).replace("'", "''") + "'"

    # Build canonical rule list:
    # - TCP tuples get exact /32 + exact port Allow rules (CES-AppDirect-TCP-<ip>-<port>)
    # - UDP tuples deduplicate by /32 IP and get non-DNS UDP Allow rules (CES-AppDirect-UDP-<ip>,
    #   ports 1-52, 54-852, 854-65535) so remote-control & VoIP/messaging UDP port-hopping on
    #   verified relay IPs never drops frames while strictly blocking DNS ports 53 & 853.
    rule_specs: List[Dict[str, Any]] = []
    seen_rule_names: set[str] = set()
    for t in new_tuples:
        ip_tok = t.address.replace(".", "_")
        if t.protocol.upper() == "UDP":
            rname = f"CES-AppDirect-UDP-{ip_tok}"
            if rname in seen_rule_names:
                continue
            seen_rule_names.add(rname)
            rule_specs.append(
                {
                    "name": rname,
                    "protocol": "UDP",
                    "address": t.address,
                    "ports": list(UDP_NON_DNS_PORT_RANGES),
                }
            )
        else:
            rname = f"CES-AppDirect-TCP-{ip_tok}-{int(t.port)}"
            if rname in seen_rule_names:
                continue
            seen_rule_names.add(rname)
            rule_specs.append(
                {
                    "name": rname,
                    "protocol": "TCP",
                    "address": t.address,
                    "ports": [str(int(t.port))],
                }
            )

    payload = {
        "group_name": group_name,
        "block_rule_name": block_rule_name,
        "core_exe_path": core_exe_path,
        "block_prefixes": list(updated_block_prefixes),
        "tuples": rule_specs,
    }

    with tempfile.TemporaryDirectory(prefix="ces-fw-sync-") as td:
        tdp = Path(td)
        data_file = tdp / "payload.json"
        ps_file = tdp / "sync.ps1"
        data_file.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        ps_file.write_text(
            "\n".join(
                [
                    "$ErrorActionPreference = 'Stop'",
                    f"$cfg = Get-Content -LiteralPath {_q(str(data_file))} -Raw -Encoding UTF8 | ConvertFrom-Json",
                    "$blk = Get-NetFirewallRule -PolicyStore PersistentStore -Name $cfg.block_rule_name",
                    "$oldAddr = @((Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $blk).RemoteAddress)",
                    "$existingRuleNames = @((Get-NetFirewallRule -PolicyStore PersistentStore -Group $cfg.group_name -ErrorAction SilentlyContinue).Name)",
                    "$newlyCreated = @()",
                    "try {",
                    "  foreach ($t in @($cfg.tuples)) {",
                    "    if ($existingRuleNames -notcontains $t.name) {",
                    "      New-NetFirewallRule -PolicyStore PersistentStore -Name $t.name -DisplayName $t.name -Group $cfg.group_name -Direction Outbound -Action Allow -Profile Any -Program $cfg.core_exe_path -Protocol $t.protocol -RemoteAddress $t.address -RemotePort @($t.ports) | Out-Null",
                    "      $newlyCreated += $t.name",
                    "    }",
                    "  }",
                    "  Set-NetFirewallRule -PolicyStore PersistentStore -Name $cfg.block_rule_name -RemoteAddress @($cfg.block_prefixes) | Out-Null",
                    "} catch {",
                    "  Set-NetFirewallRule -PolicyStore PersistentStore -Name $cfg.block_rule_name -RemoteAddress $oldAddr -ErrorAction SilentlyContinue | Out-Null",
                    "  foreach ($rn in $newlyCreated) { Remove-NetFirewallRule -PolicyStore PersistentStore -Name $rn -ErrorAction SilentlyContinue }",
                    "  throw",
                    "}",
                ]
            ),
            encoding="utf-8",
        )
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(ps_file)],
            capture_output=True,
            text=True,
            timeout=180,
        )
    if proc.returncode != 0:
        raise RuntimeError("Windows Firewall App-Direct transaction failed and was rolled back.")
    return {"firewall_updated": True, "added_rules": len(rule_specs), "block_prefix_count": len(updated_block_prefixes)}


def _count_recent_hour_added(policy: AppDirectPolicy) -> int:
    """Count endpoints added within the last 3600 seconds to enforce max_per_hour across cycles."""
    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=1)
    count = 0
    for ep in policy.endpoints:
        raw_ts = ep.get("added_utc")
        if not raw_ts:
            continue
        try:
            ts = dt.datetime.fromisoformat(str(raw_ts).replace("Z", "+00:00"))
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=dt.timezone.utc)
            if ts >= cutoff:
                count += 1
        except ValueError:
            continue
    return count


def run_learning_cycle(
    *,
    policy_path: Path,
    runtime_yaml: Path,
    first_hop_ips: Sequence[str],
    management_ips: Sequence[str] = (),
    core_exe_path: Optional[str] = None,
    status_path: Optional[Path] = None,
    extra_log_events: Sequence[Dict[str, Any]] = (),
    poll_logs: bool = False,
    log_burst_seconds: float = 1.5,
    apply_firewall: bool = False,
    reconcile_existing: bool = False,
    group_name: str = "CES IPv4 Guard",
    block_rule_name: str = "CES-IPv4-Physical-NoBypass",
    tun_interface_alias: str = "Meta",
    client: Optional[ClashClient] = None,
    firewall_applier: Optional[Callable[..., Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Execute one complete, transactional App-Direct learning pass.

    Steps:
      1. Load policy and verify SHA-256 of every pinned binary (pauses immediately on drift).
      2. Read live Mihomo `/connections` AND optional `/logs?level=warning` burst (capturing
         first-dial WSAEACCES blocked attempts on fresh firewalls!).
      3. Filter & merge validated exact public IPv4 tuples under batch/hourly/total caps.
      4. Recompute physical-NIC Block prefixes & optionally apply atomically to Windows Firewall.
      5. Save updated policy and redacted status.json (zero raw IPs in status).
    """
    policy = AppDirectPolicy.load(policy_path)
    verify = verify_trusted_binaries(policy)
    now_iso = dt.datetime.now(dt.timezone.utc).isoformat()

    if not verify["ok"]:
        status = {
            "state": "paused",
            "reason": "trusted_binary_hash_changed_or_missing",
            "verified_count": verify["verified_count"],
            "mismatch_count": verify["mismatch_count"],
            "accepted_new_tuples": 0,
            "total_tuples": len(policy.endpoints),
            "utc": now_iso,
        }
        if status_path:
            atomic_write_text(status_path, json.dumps(status, ensure_ascii=False, indent=2) + "\n")
        return status

    ctl = client or ClashClient.from_runtime_yaml(runtime_yaml)
    conns_resp = ctl.get_connections()
    candidates: List[DirectTuple] = []
    for conn in conns_resp.get("connections") or []:
        t = parse_live_connection_event(conn, policy)
        if t is not None:
            candidates.append(t)

    live_log_events: List[Dict[str, Any]] = list(extra_log_events)
    if poll_logs and hasattr(ctl, "read_log_burst"):
        try:
            live_log_events.extend(
                ctl.read_log_burst(level="warning", duration_seconds=log_burst_seconds, max_events=64)
            )
        except Exception:
            pass
    for evt in live_log_events:
        candidates.extend(parse_blocked_dial_log_event(evt, policy))

    before_count = len(policy.endpoints)
    recent_hour = _count_recent_hour_added(policy)
    merge_res = merge_candidate_tuples(
        policy, candidates, recent_hour_added=recent_hour, chunk_to_batch_cap=True
    )
    if merge_res.get("paused"):
        status = {
            "state": "paused",
            "reason": merge_res.get("reason"),
            "verified_count": verify["verified_count"],
            "accepted_new_tuples": 0,
            "total_tuples": before_count,
            "utc": now_iso,
        }
        if status_path:
            atomic_write_text(status_path, json.dumps(status, ensure_ascii=False, indent=2) + "\n")
        return status

    new_count = int(merge_res.get("accepted", 0))
    fw_result: Optional[Dict[str, Any]] = None
    need_fw_sync = new_count > 0 or (
        reconcile_existing and apply_firewall and (len(policy.endpoints) > 0 or len(policy.preserved_addresses) > 0)
    )
    if need_fw_sync:
        rows_to_sync = policy.endpoints if reconcile_existing else policy.endpoints[before_count:]
        tuples_to_sync = [
            DirectTuple(
                address=r["address"],
                port=int(r["port"]),
                protocol=r["protocol"],
                process_name=r["process_name"],
            )
            for r in rows_to_sync
        ]
        updated_prefixes = recompute_block_prefixes_for_policy(
            policy,
            first_hop_ips=first_hop_ips,
            management_ips=management_ips,
        )
        if apply_firewall:
            if not core_exe_path:
                raise ValueError("core_exe_path is required when apply_firewall=True.")
            if firewall_applier is not None:
                fw_result = firewall_applier(
                    new_tuples=tuples_to_sync,
                    updated_block_prefixes=updated_prefixes,
                    core_exe_path=core_exe_path,
                    group_name=group_name,
                    block_rule_name=block_rule_name,
                )
            else:
                fw_result = _apply_windows_firewall_app_direct(
                    new_tuples=tuples_to_sync,
                    updated_block_prefixes=updated_prefixes,
                    core_exe_path=core_exe_path,
                    group_name=group_name,
                    block_rule_name=block_rule_name,
                    tun_interface_alias=tun_interface_alias,
                )
        if new_count > 0:
            policy.save(policy_path)

    status = {
        "state": "running",
        "reason": None,
        "verified_count": verify["verified_count"],
        "accepted_new_tuples": new_count,
        "total_tuples": len(policy.endpoints),
        "total_addresses": len({e["address"] for e in policy.endpoints} | set(policy.preserved_addresses)),
        "firewall_synced": bool(fw_result and fw_result.get("firewall_updated")),
        "utc": now_iso,
    }
    if status_path:
        atomic_write_text(status_path, json.dumps(status, ensure_ascii=False, indent=2) + "\n")
    return status


def run_learning_daemon(
    *,
    policy_path: Path,
    runtime_yaml: Path,
    first_hop_ips: Sequence[str],
    management_ips: Sequence[str] = (),
    core_exe_path: Optional[str] = None,
    status_path: Optional[Path] = None,
    tun_interface_alias: str = "Meta",
    apply_firewall: bool = True,
    interval_seconds: float = 5.0,
    max_iterations: Optional[int] = None,
) -> Dict[str, Any]:
    """Run the continuous App-Direct learning loop (designed for SYSTEM Scheduled Task).

    Tracks first successful Mihomo connection so pre-existing policy endpoints are reconciled
    even when the SYSTEM task boots before Clash Verge GUI starts!
    """
    iterations = 0
    reconciled = False
    last: Dict[str, Any] = {}
    while max_iterations is None or iterations < max_iterations:
        iterations += 1
        try:
            last = run_learning_cycle(
                policy_path=policy_path,
                runtime_yaml=runtime_yaml,
                first_hop_ips=first_hop_ips,
                management_ips=management_ips,
                core_exe_path=core_exe_path,
                status_path=status_path,
                tun_interface_alias=tun_interface_alias,
                poll_logs=True,
                log_burst_seconds=min(2.0, max(0.4, interval_seconds * 0.4)),
                apply_firewall=apply_firewall,
                reconcile_existing=not reconciled,
            )
            if last.get("state") == "running":
                reconciled = True
        except Exception as exc:
            last = {
                "state": "paused",
                "reason": f"cycle_error:{type(exc).__name__}",
                "utc": dt.datetime.now(dt.timezone.utc).isoformat(),
            }
            if status_path:
                atomic_write_text(status_path, json.dumps(last, ensure_ascii=False, indent=2) + "\n")
        if max_iterations is not None and iterations >= max_iterations:
            break
        time.sleep(interval_seconds)
    return last
