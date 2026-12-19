"""Decoupled, backup-first local environment audit & cleanup engine.

Core guarantees:
  1. Read-only audit by default; mutations require explicit apply=True.
  2. Refuses to mutate while active Claude / Claude Code processes are running.
  3. Granular scopes: identity, telemetry, sessions, third-party, proxy-logs, browser.
  4. Field-level scrubbing for ~/.claude.json so harmless preferences survive.
  5. Hard boundary protecting user code, skills, commands, hooks, MCP configs, SSH, Codex.
  6. Backup + Recycle Bin / quarantine only (zero unconditional hard deletes).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from .backup import BackupTransaction, atomic_write_text
from .models import (
    AuditFinding,
    CLAUDE_JSON_IDENTITY_FIELDS,
    CleanupReport,
    PROTECTED_USER_ASSET_NAMES,
    VALID_CLEANUP_SCOPES,
)
from .privacy import (
    audit_cc_switch_entries,
    audit_native_messaging_hosts,
    audit_os_credential_store,
)


def _is_reparse_or_symlink(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return True
    if path.is_symlink():
        return True
    return bool(getattr(st, "st_file_attributes", 0) & 0x400)


def _dir_size_bytes(path: Path, *, max_entries: int = 25000, max_seconds: float = 1.5) -> int:
    if not path.exists() or _is_reparse_or_symlink(path):
        return 0
    if path.is_file():
        try:
            return path.stat().st_size
        except OSError:
            return 0
    total = 0
    seen = 0
    deadline = time.monotonic() + max_seconds
    for root, dirs, files in os.walk(path, followlinks=False):
        if time.monotonic() > deadline or seen >= max_entries:
            break
        dirs[:] = [d for d in dirs if not _is_reparse_or_symlink(Path(root) / d)]
        for name in files:
            seen += 1
            if seen > max_entries:
                break
            try:
                total += (Path(root) / name).stat().st_size
            except OSError:
                pass
    return total


def detect_running_claude_processes() -> List[str]:
    """Return names of active Claude Desktop, native Claude Code CLI, or Node/Bun-wrapped claude-code processes."""
    found: List[str] = []
    try:
        if sys.platform == "win32":
            proc = subprocess.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | ForEach-Object { "
                    "  $n = [string]$_.Name; $cmd = [string]$_.CommandLine; "
                    "  if ($n -match '^(claude|Claude|claude-code|Claude Helper.*)(\\.exe)?$') { $n } "
                    "  elseif ($n -match '^(node|bun)(\\.exe)?$' -and $cmd -match '(?i)(@anthropic-ai[\\\\/]claude-code|[\\\\/]claude(\\.js|\\.cmd)?\\b)') { $n + '(claude-code)' } "
                    "}",
                ],
                capture_output=True,
                text=True,
                timeout=12,
            )
            found = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
        else:
            proc = subprocess.run(
                ["ps", "-eo", "comm=,args="],
                capture_output=True,
                text=True,
                timeout=10,
            )
            for line in proc.stdout.splitlines():
                parts = line.strip().split(None, 1)
                if not parts:
                    continue
                comm = Path(parts[0]).name
                cmdline = parts[1] if len(parts) > 1 else ""
                low = comm.lower()
                if low in ("claude", "claude-code") or low.startswith("claude helper"):
                    found.append(comm)
                elif low in ("node", "bun") and (
                    "@anthropic-ai/claude-code" in cmdline.lower()
                    or "/claude-code/" in cmdline.lower()
                    or cmdline.lower().endswith("/claude")
                ):
                    found.append(f"{comm}(claude-code)")
    except Exception:
        pass
    return sorted(set(found))


def resolve_claude_config_dir(home: Optional[Path] = None, env: Optional[Dict[str, str]] = None) -> Path:
    """Resolve active Claude config directory, honoring CLAUDE_CONFIG_DIR when targeting real home."""
    explicit_home = home is not None
    h = home or Path.home()
    env_map = env if env is not None else os.environ
    custom = str(env_map.get("CLAUDE_CONFIG_DIR") or "").strip()
    if custom and (not explicit_home or h == Path.home()):
        return Path(custom)
    return h / ".claude"


def resolve_all_claude_config_dirs(home: Optional[Path] = None, env: Optional[Dict[str, str]] = None) -> List[Path]:
    """Return both active CLAUDE_CONFIG_DIR and default ~/.claude (deduplicated) so dual dirs never escape cleanup."""
    explicit_home = home is not None
    h = home or Path.home()
    primary = resolve_claude_config_dir(home=h if explicit_home else None, env=env)
    default = h / ".claude"
    dirs: List[Path] = [primary]
    if default != primary and default not in dirs:
        dirs.append(default)
    return dirs


def platform_paths(home: Optional[Path] = None, platform_name: Optional[str] = None) -> Dict[str, List[Path]]:
    """Resolve candidate paths per cleanup scope for Windows, macOS, or Linux."""
    explicit_home = home is not None
    home = home or Path.home()
    plat = platform_name or sys.platform
    claude_dirs = resolve_all_claude_config_dirs(home=home if explicit_home else None)
    claude_dir = claude_dirs[0]
    claude_json = home / ".claude.json"

    if plat == "win32":
        appdata = (
            home / "AppData" / "Roaming"
            if explicit_home
            else Path(os.environ.get("APPDATA", str(home / "AppData" / "Roaming")))
        )
        localappdata = (
            home / "AppData" / "Local"
            if explicit_home
            else Path(os.environ.get("LOCALAPPDATA", str(home / "AppData" / "Local")))
        )
        msix_pkgs = sorted((localappdata / "Packages").glob("*Claude*")) if (localappdata / "Packages").is_dir() else []
        ccsw_pkgs = sorted(localappdata.glob("com.ccswitch*")) if localappdata.is_dir() else []
        temp_claude = sorted((localappdata / "Temp").glob("claude*")) if (localappdata / "Temp").is_dir() else []
        desktop_dirs = [
            appdata / "Claude",
            appdata / "Anthropic",
            localappdata / "AnthropicClaude",
            localappdata / "Claude",
            localappdata / "Claude-Data",
            localappdata / "Programs" / "AnthropicClaude",
            localappdata / "com.anthropic.claudefordesktop",
            localappdata / "claude-desktop-updater",
            localappdata / "claude-code",
            *msix_pkgs,
            *temp_claude,
        ]
        proxy_log_dirs = [
            appdata / "io.github.clash-verge-rev.clash-verge-rev" / "logs",
            appdata / "clash-verge" / "logs",
            appdata / "clash-nyanpasu" / "logs",
            appdata / "mihomo-party" / "logs",
            appdata / "com.follow.clash" / "logs",
            home / ".config" / "mihomo" / "logs",
        ]
        third_party_dirs = [
            home / ".cc-switch",
            home / ".claude-code-router",
            appdata / "cc-switch",
            localappdata / "cc-switch",
            *ccsw_pkgs,
        ]
        chrome_roots = [localappdata / "Google" / "Chrome" / "User Data"]
        edge_roots = [localappdata / "Microsoft" / "Edge" / "User Data"]
        firefox_roots = [appdata / "Mozilla" / "Firefox" / "Profiles"]
    elif plat == "darwin":
        app_support = home / "Library" / "Application Support"
        mac_caches = sorted((home / "Library" / "Caches").glob("*anthropic*")) if (home / "Library" / "Caches").is_dir() else []
        mac_containers = (
            sorted(set(list((home / "Library" / "Containers").glob("*claude*")) + list((home / "Library" / "Containers").glob("*anthropic*"))))
            if (home / "Library" / "Containers").is_dir()
            else []
        )
        desktop_dirs = [
            app_support / "Claude",
            app_support / "Anthropic",
            app_support / "Caches" / "claude-desktop-updater",
            home / "Library" / "Caches" / "com.anthropic.claudefordesktop",
            home / "Library" / "Caches" / "com.anthropic.claudefordesktop.ShipIt",
            home / "Library" / "Caches" / "com.anthropic.claude-desktop",
            home / "Library" / "Caches" / "claude-desktop-updater",
            home / "Library" / "Preferences" / "com.anthropic.claudefordesktop.plist",
            home / "Library" / "Preferences" / "com.anthropic.claude-desktop.plist",
            home / "Library" / "HTTPStorages" / "com.anthropic.claudefordesktop",
            home / "Library" / "Logs" / "Claude",
            *mac_caches,
            *mac_containers,
        ]
        proxy_log_dirs = [
            app_support / "io.github.clash-verge-rev.clash-verge-rev" / "logs",
            home / ".config" / "clash-verge" / "logs",
            app_support / "clash-nyanpasu" / "logs",
            app_support / "mihomo-party" / "logs",
            app_support / "com.follow.clash" / "logs",
            home / ".config" / "mihomo" / "logs",
        ]
        third_party_dirs = [home / ".cc-switch", home / ".claude-code-router", app_support / "cc-switch"]
        chrome_roots = [app_support / "Google" / "Chrome"]
        edge_roots = [app_support / "Microsoft Edge"]
        firefox_roots = [app_support / "Firefox" / "Profiles"]
    else:
        xdg_cfg = home / ".config" if explicit_home else Path(os.environ.get("XDG_CONFIG_HOME", str(home / ".config")))
        xdg_cache = home / ".cache" if explicit_home else Path(os.environ.get("XDG_CACHE_HOME", str(home / ".cache")))
        xdg_state = home / ".local" / "state" if explicit_home else Path(os.environ.get("XDG_STATE_HOME", str(home / ".local" / "state")))
        flatpak_dirs = sorted((home / ".var" / "app").glob("*claude*")) if (home / ".var" / "app").is_dir() else []
        snap_dirs = sorted((home / "snap").glob("*claude*")) if (home / "snap").is_dir() else []
        desktop_dirs = [
            xdg_cfg / "Claude",
            xdg_cfg / "Anthropic",
            xdg_cfg / "claude-code",
            xdg_cache / "Claude",
            xdg_cache / "claude-code",
            xdg_state / "claude",
            xdg_state / "claude-code",
            home / ".local" / "share" / "Claude",
            home / ".local" / "share" / "claude-code",
            *flatpak_dirs,
            *snap_dirs,
        ]
        proxy_log_dirs = [
            xdg_cfg / "io.github.clash-verge-rev.clash-verge-rev" / "logs",
            xdg_cfg / "clash-verge" / "logs",
            xdg_cfg / "clash-nyanpasu" / "logs",
            xdg_cfg / "mihomo-party" / "logs",
            xdg_cfg / "com.follow.clash" / "logs",
            xdg_cfg / "mihomo" / "logs",
        ]
        third_party_dirs = [home / ".cc-switch", home / ".claude-code-router", xdg_cfg / "cc-switch"]
        chrome_roots = [xdg_cfg / "google-chrome", xdg_cfg / "chromium"]
        edge_roots = [xdg_cfg / "microsoft-edge"]
        firefox_roots = [
            home / ".mozilla" / "firefox",
            home / "snap" / "firefox" / "common" / ".mozilla" / "firefox",
            home / ".var" / "app" / "org.mozilla.firefox" / ".mozilla" / "firefox",
        ]

    json_backups: List[Path] = []
    if home.is_dir():
        seen_jb = set()
        for pat in (".claude.json.backup*", ".claude.json.bak*", ".claude.json.corrupted*"):
            for p in sorted(home.glob(pat)):
                if p.is_file() and str(p) not in seen_jb:
                    seen_jb.add(str(p))
                    json_backups.append(p)

    identity_files: List[Path] = []
    telemetry_dirs: List[Path] = []
    session_paths: List[Path] = []
    for cdir in claude_dirs:
        identity_files.extend(
            [
                cdir / ".credentials.json",
                cdir / "ant-did",
                cdir / "ant-device-registry.json",
                cdir / "daemon-auth-status.json",
                cdir / "daemon-auth-cooldown",
                cdir / "daemon.status.json",
                cdir / "daemon.lock",
                cdir / "daemon.log",
                cdir / "backups",
                cdir / "mcp-needs-auth-cache.json",
                cdir / "policy-limits.json",
                cdir / "remote-settings.json",
            ]
        )
        telemetry_dirs.extend(
            [
                cdir / "telemetry",
                cdir / "statsig",
                cdir / "debug",
                cdir / "cache",
                cdir / "file-history",
                cdir / "paste-cache",
                cdir / "shell-snapshots",
                cdir / "chrome",
                cdir / "daemon",
                cdir / "downloads",
                cdir / "feedback",
                cdir / "ide",
                cdir / "state",
                cdir / "tasks",
                cdir / "usage-data",
                cdir / "image-cache",
                cdir / "stats-cache.json",
                cdir / ".last-cleanup",
                cdir / ".last-update-result.json",
            ]
        )
        session_paths.extend(
            [
                cdir / "projects",
                cdir / "sessions",
                cdir / "history.jsonl",
                cdir / "session-env",
                cdir / "todos",
                cdir / "transcripts",
                cdir / "plans",
                cdir / "agent-memory",
                cdir / "teams",
            ]
        )
    identity_files.extend([home / ".ant-did", home / ".mcp-auth", *json_backups])
    telemetry_dirs.append(home / ".cache" / "claude-code")

    return {
        "claude_dir": claude_dirs,
        "claude_json": [claude_json],
        "identity_files": identity_files,
        "desktop_dirs": desktop_dirs,
        "telemetry_dirs": telemetry_dirs,
        "session_paths": session_paths,
        "third_party_dirs": third_party_dirs,
        "proxy_log_dirs": proxy_log_dirs,
        "chrome_roots": chrome_roots,
        "edge_roots": edge_roots,
        "firefox_roots": firefox_roots,
    }


def inspect_claude_json_identity_fields(path: Path) -> Tuple[List[str], Optional[Dict]]:
    """Return list of present cross-session identity, telemetry, or project-session keys inside ~/.claude.json."""
    if not path.is_file():
        return [], None
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception:
        return [], None
    if not isinstance(data, dict):
        return [], None
    present = [key for key in CLAUDE_JSON_IDENTITY_FIELDS if key in data]
    for extra in _TOPLEVEL_EXTRA_TELEMETRY_KEYS:
        if extra in data and extra not in present:
            present.append(extra)
    projects = data.get("projects")
    if isinstance(projects, dict):
        for proj_val in projects.values():
            if isinstance(proj_val, dict) and any(k in proj_val for k in _PROJECT_SESSION_KEYS):
                present.append("projects.*.(session-history)")
                break
    return present, data


_PROJECT_SESSION_KEYS = (
    "lastSessionId",
    "lastCost",
    "lastAPIDuration",
    "lastDuration",
    "lastTotalInputTokens",
    "lastTotalOutputTokens",
    "lastTotalCacheCreationInputTokens",
    "lastTotalCacheReadInputTokens",
    "history",
    "lastModelUsage",
    "exampleFiles",
    "mcpContextUris",
)

_TOPLEVEL_EXTRA_TELEMETRY_KEYS = (
    "hasCompletedOnboarding",
    "tipsHistory",
    "cachedChangelog",
    "skillUsage",
)


def scrub_claude_json_fields(data: Dict, fields_to_remove: Sequence[str] = CLAUDE_JSON_IDENTITY_FIELDS) -> Tuple[Dict, List[str]]:
    """Return a copy of ~/.claude.json with identity/tracking keys & nested project session telemetry removed.

    Harmless preferences (theme, editorMode, shiftEnterKeyBindingInstalled,
    project trust flags like hasTrustDialogAccepted, etc.) are preserved.
    """
    cleaned = json.loads(json.dumps(data))
    removed: List[str] = []
    for key in tuple(fields_to_remove) + _TOPLEVEL_EXTRA_TELEMETRY_KEYS:
        if key in cleaned:
            del cleaned[key]
            if key not in removed:
                removed.append(key)
    projects = cleaned.get("projects")
    if isinstance(projects, dict):
        scrubbed_proj_session = False
        for _, pval in projects.items():
            if not isinstance(pval, dict):
                continue
            for pkey in _PROJECT_SESSION_KEYS:
                if pkey in pval:
                    del pval[pkey]
                    scrubbed_proj_session = True
        if scrubbed_proj_session:
            removed.append("projects.*.lastSessionId/history/telemetry")
    return cleaned, removed


def audit_environment(
    scopes: Optional[Iterable[str]] = None,
    *,
    home: Optional[Path] = None,
    platform_name: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
    check_processes: bool = True,
) -> CleanupReport:
    """Perform a strictly read-only audit of local Claude/environment artifacts."""
    selected = list(scopes) if scopes else list(VALID_CLEANUP_SCOPES)
    unknown = [s for s in selected if s not in VALID_CLEANUP_SCOPES]
    if unknown:
        raise ValueError(f"Unknown cleanup scope(s): {', '.join(unknown)}")

    plat = platform_name or sys.platform
    paths = platform_paths(home=home, platform_name=plat)
    env_map = env if env is not None else dict(os.environ)
    running = detect_running_claude_processes() if check_processes else []
    report = CleanupReport(
        mode="audit",
        platform=plat,
        scopes=selected,
        running_claude_processes=running,
    )

    if running:
        report.warnings.append(
            "Active Claude process(es) detected. Stop all Claude / Claude Code sessions before running --apply."
        )

    # 1. identity scope (covers default ~/.claude.json + any custom CLAUDE_CONFIG_DIR/.claude.json)
    if "identity" in selected:
        cjson_cands: List[Path] = []
        seen_cj: set[str] = set()
        for cj in list(paths["claude_json"]) + [d / ".claude.json" for d in resolve_all_claude_config_dirs(home=home)]:
            if str(cj) not in seen_cj:
                seen_cj.add(str(cj))
                cjson_cands.append(cj)
        for cjson in cjson_cands:
            present_keys, _ = inspect_claude_json_identity_fields(cjson)
            if present_keys:
                report.findings.append(
                    AuditFinding(
                        scope="identity",
                        kind="json-fields",
                        target=str(cjson),
                        action="scrub-fields",
                        reason=(
                            "Cross-session device/account identifiers remain after logout "
                            "(e.g. userID/machineID/anonymousId/oauthAccount)."
                        ),
                        details={"fields": present_keys},
                        size_bytes=cjson.stat().st_size,
                    )
                )
        for item in paths["identity_files"]:
            if item.exists():
                report.findings.append(
                    AuditFinding(
                        scope="identity",
                        kind="file" if item.is_file() else "dir",
                        target=str(item),
                        action="recycle",
                        reason="Cached OAuth credentials or device identity registry file.",
                        size_bytes=_dir_size_bytes(item),
                    )
                )
        for d in paths["desktop_dirs"]:
            if d.exists():
                report.findings.append(
                    AuditFinding(
                        scope="identity",
                        kind="dir",
                        target=str(d),
                        action="quarantine",
                        reason="Claude Desktop / Anthropic local application data & session state.",
                        size_bytes=_dir_size_bytes(d),
                    )
                )
        if check_processes:
            cred_audit = audit_os_credential_store(platform_name=plat)
            if cred_audit.get("entry_count", 0) > 0:
                report.findings.append(
                    AuditFinding(
                        scope="identity",
                        kind="credential-store",
                        target=cred_audit["store"],
                        action="manual-review",
                        reason="OS credential store contains Claude/Anthropic labels; review and delete manually if resetting.",
                        details={
                            "labels": cred_audit["target_labels"],
                            "removal_hint": cred_audit["removal_hint"],
                        },
                    )
                )

    # 2. telemetry scope
    if "telemetry" in selected:
        for tdir in paths["telemetry_dirs"]:
            if tdir.exists() and tdir.name not in PROTECTED_USER_ASSET_NAMES:
                report.findings.append(
                    AuditFinding(
                        scope="telemetry",
                        kind="dir",
                        target=str(tdir),
                        action="recycle",
                        reason="Statsig experiment flags, telemetry buffers, or debug logs.",
                        size_bytes=_dir_size_bytes(tdir),
                    )
                )

    # 3. sessions scope
    if "sessions" in selected:
        for sp in paths["session_paths"]:
            if sp.exists() and sp.name not in PROTECTED_USER_ASSET_NAMES:
                report.findings.append(
                    AuditFinding(
                        scope="sessions",
                        kind="dir" if sp.is_dir() else "file",
                        target=str(sp),
                        action="quarantine",
                        reason=(
                            "Old JSONL transcripts embed prior accountUuid/organizationUuid; "
                            "quarantine prevents accidental --resume across accounts."
                        ),
                        size_bytes=_dir_size_bytes(sp),
                    )
                )

    # 4. third-party scope (CC-Switch, Native Messaging Hosts & env overrides)
    if "third-party" in selected:
        cc_switch = audit_cc_switch_entries(home=home, platform_name=plat)
        for tp in paths["third_party_dirs"]:
            if tp.exists():
                report.findings.append(
                    AuditFinding(
                        scope="third-party",
                        kind="dir",
                        target=str(tp),
                        action="manual-review",
                        reason=(
                            "Third-party switcher cache/config (e.g. CC-Switch) may contain "
                            "stale relay endpoints or old Claude credentials."
                        ),
                        details={"inspected_files": cc_switch.get("files", [])},
                        size_bytes=_dir_size_bytes(tp),
                    )
                )
        for nmh in audit_native_messaging_hosts(home=home, platform_name=plat):
            report.findings.append(
                AuditFinding(
                    scope="third-party",
                    kind="native-messaging-host",
                    target=str(nmh.get("manifest_path") or nmh.get("name")),
                    action="manual-review",
                    reason="Browser NativeMessagingHost bridge referencing Claude/Anthropic.",
                    details=nmh,
                )
            )
        for var in ("ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CONFIG_DIR"):
            if env_map.get(var):
                report.findings.append(
                    AuditFinding(
                        scope="third-party",
                        kind="env-var",
                        target=var,
                        action="manual-review",
                        reason="Active environment variable overrides default Claude Code routing/auth.",
                        details={"is_set": True},
                    )
                )
        # Read-only awareness of Claude Cage VM environment (NEVER auto-deleted by ces clean/uninstall!)
        cage_home = (home or Path.home()) / ".claude-cage"
        if cage_home.is_dir():
            report.findings.append(
                AuditFinding(
                    scope="third-party",
                    kind="cage-vm-env",
                    target=str(cage_home),
                    action="manual-review",
                    reason=(
                        "Claude Cage (CC Cage) isolated VM configuration detected (~/.claude-cage). "
                        "Preserved read-only; inspect via `ces cage status` or `ces doctor --mode cage`."
                    ),
                    details={"config_exists": (cage_home / "config.json").is_file()},
                )
            )

    # 5. proxy-logs scope
    if "proxy-logs" in selected:
        for ldir in paths["proxy_log_dirs"]:
            if ldir.is_dir():
                log_files = [p for p in list(ldir.rglob("*.log")) + list(ldir.rglob("*.txt")) if p.is_file()]
                if log_files:
                    report.findings.append(
                        AuditFinding(
                            scope="proxy-logs",
                            kind="dir",
                            target=str(ldir),
                            action="recycle",
                            reason=(
                                "Proxy client logs can retain historical direct/domestic IPs and "
                                "accidentally enter agent context during troubleshooting."
                            ),
                            details={"log_file_count": len(log_files)},
                            size_bytes=_dir_size_bytes(ldir),
                        )
                    )

    # 6. browser scope (read-only audit of language & WebRTC proxy_only conflicts)
    if "browser" in selected:
        for root in paths["chrome_roots"]:
            if not root.is_dir():
                continue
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
                intl = prefs.get("intl", {}) if isinstance(prefs, dict) else {}
                accept_lang = str(intl.get("accept_languages", ""))
                selected_lang = str(intl.get("selected_languages", ""))
                if "zh" in accept_lang.lower() or "zh" in selected_lang.lower():
                    report.findings.append(
                        AuditFinding(
                            scope="browser",
                            kind="browser-pref",
                            target=str(pref_file),
                            action="manual-review",
                            reason=(
                                "Chrome profile advertises a regional language in Accept-Language/selected_languages; "
                                "verify alignment with your exit IP region or use `ces browser launch --slot <name>`."
                            ),
                            details={
                                "profile": sub.name,
                                "accept_languages": accept_lang,
                                "selected_languages": selected_lang,
                            },
                        )
                    )

        for root in paths["firefox_roots"]:
            if not root.is_dir():
                continue
            for sub in sorted(root.iterdir()):
                if not sub.is_dir():
                    continue
                for fname in ("user.js", "prefs.js"):
                    fpath = sub / fname
                    if not fpath.is_file():
                        continue
                    try:
                        text = fpath.read_text(encoding="utf-8", errors="ignore")
                    except OSError:
                        continue
                    if "media.peerconnection.ice.proxy_only" in text and "true" in text:
                        report.findings.append(
                            AuditFinding(
                                scope="browser",
                                kind="browser-pref",
                                target=str(fpath),
                                action="manual-review",
                                reason=(
                                    "Firefox sets media.peerconnection.ice.proxy_only=true, which suppresses "
                                    "WebRTC STUN instead of routing UDP cleanly through TUN."
                                ),
                                details={"profile": sub.name, "file": fname},
                            )
                        )

    return report


def apply_cleanup(
    scopes: Sequence[str],
    *,
    backup_root: Path,
    home: Optional[Path] = None,
    platform_name: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
    use_os_trash: bool = True,
    allow_running_claude: bool = False,
) -> CleanupReport:
    """Execute backup-first cleanup for the chosen scopes.

    Items with action='manual-review' are never mutated automatically.
    """
    report = audit_environment(
        scopes=scopes,
        home=home,
        platform_name=platform_name,
        env=env,
        check_processes=not allow_running_claude,
    )
    report.mode = "apply"

    if report.running_claude_processes and not allow_running_claude:
        raise RuntimeError(
            "Refusing to run cleanup while Claude / Claude Code processes are active: "
            + ", ".join(report.running_claude_processes)
        )

    actionable = [f for f in report.findings if f.action != "manual-review"]
    if not actionable:
        return report

    tx = BackupTransaction(backup_root, label="ces-cleanup")
    report.backup_dir = str(tx.run_dir)

    for finding in actionable:
        target = Path(finding.target)
        if not target.exists():
            continue

        # Extra hard safeguard: never touch protected user asset names.
        if target.name in PROTECTED_USER_ASSET_NAMES:
            report.warnings.append(f"Skipped protected asset: {target.name}")
            continue

        if finding.action == "scrub-fields":
            present, data = inspect_claude_json_identity_fields(target)
            if data is None or not present:
                continue
            tx.snapshot_copy(target, scope=finding.scope, note="Pre-scrub backup of .claude.json")
            cleaned, removed = scrub_claude_json_fields(data)
            atomic_write_text(target, json.dumps(cleaned, ensure_ascii=False, indent=2) + "\n")
            report.applied_actions.append(
                {
                    "scope": finding.scope,
                    "target": str(target),
                    "action": "scrub-fields",
                    "removed_fields": removed,
                }
            )
        elif finding.action == "recycle":
            if finding.scope == "proxy-logs" and target.is_dir():
                # Recursively move log files inside the logs directory (incl. service/*.log), keeping dir intact.
                moved = 0
                for lf in sorted({*target.rglob("*.log"), *target.rglob("*.txt")}):
                    if not lf.is_file():
                        continue
                    try:
                        tx.quarantine_move(lf, scope=finding.scope, use_os_trash=use_os_trash)
                        moved += 1
                    except OSError:
                        pass
                report.applied_actions.append(
                    {
                        "scope": finding.scope,
                        "target": str(target),
                        "action": "recycle-log-files",
                        "moved_count": moved,
                    }
                )
            else:
                entry = tx.quarantine_move(
                    target, scope=finding.scope, use_os_trash=use_os_trash
                )
                report.applied_actions.append(
                    {
                        "scope": finding.scope,
                        "target": str(target),
                        "action": entry["operation"],
                        "backup_path": entry["backup_path"],
                    }
                )
        elif finding.action == "quarantine":
            entry = tx.quarantine_move(target, scope=finding.scope, use_os_trash=False)
            report.applied_actions.append(
                {
                    "scope": finding.scope,
                    "target": str(target),
                    "action": entry["operation"],
                    "backup_path": entry["backup_path"],
                }
            )

    return report
