"""Forensic, backup-first Claude CLI & Desktop deep uninstaller.

Covers every real-world residue vector across Windows, macOS, and Linux:
  1. Multi-channel CLI binaries & caches (native, npm, bun, winget, brew, WindowsApps alias)
  2. Claude Desktop & heavy Cowork VM / Electron caches
  3. ~/.claude.json + ~/.claude.json.backup* + ~/.claude/backups + all account/cache/session dirs
  4. IDE extensions (VS Code, VS Code Insiders, Cursor, Windsurf) + extensions.json entries
  5. Workspace project-level .claude/settings*.json auth token/URL scrubbing
  6. Chrome/Edge NativeMessagingHosts registry keys (.reg backup first) & manifest files
  7. Browser Claude/Anthropic IndexedDB + SQLite cookies/history/favicons (optional opt-in)
  8. WSL Linux-side Claude path read-only audit on Windows

Safety invariants:
  - Read-only audit by default; mutations require explicit apply=True.
  - Refuses to apply while Claude / Claude Desktop / IDE processes are running.
  - Every removed or modified item is backed up with SHA-256 manifest + Recycle Bin (zero hard deletes).
  - By default preserves user skills, commands, hooks, agents, CLAUDE.md, and mcp.json;
    pass purge_all_claude_dir=True for a 100% bare-metal wipe (still backed up to Recycle Bin).
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .backup import BackupTransaction, atomic_write_text
from .browser_ops import (
    audit_claude_browser_site_data,
    clean_claude_browser_site_data,
    default_browser_profiles_dir,
    delete_browser_slot,
)
from .browser_sqlite import (
    audit_browser_sqlite_traces,
    clean_browser_sqlite_traces,
    detect_running_browsers,
)
from .cleanup import (
    detect_running_claude_processes,
    inspect_claude_json_identity_fields,
    platform_paths,
    resolve_all_claude_config_dirs,
    resolve_claude_config_dir,
    scrub_claude_json_fields,
)
from .identity import default_identity_store, delete_identity_slot
from .models import PROTECTED_USER_ASSET_NAMES
from .privacy import (
    audit_cc_switch_entries,
    audit_native_messaging_hosts,
    audit_os_credential_store,
    purge_os_credential_store,
)

WORKSPACE_AUTH_KEYS = frozenset(
    {
        "ANTHROPIC_AUTH_TOKEN",
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_BASE_URL",
        "ANTHROPIC_CUSTOM_HEADERS",
        "ANTHROPIC_FOUNDRY_API_KEY",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "apiKeyHelper",
        "awsAuthRefresh",
        "otelHeadersHelper",
        "oauthAccount",
    }
)

CLAUDE_CACHE_AND_STATE_SUBDIRS: Sequence[str] = (
    "agent-memory",
    "backups",
    "cache",
    "chrome",
    "daemon",
    "debug",
    "downloads",
    "feedback",
    "file-history",
    "ide",
    "image-cache",
    "local",
    "paste-cache",
    "plans",
    "projects",
    "session-env",
    "sessions",
    "shell-snapshots",
    "state",
    "statsig",
    "tasks",
    "teams",
    "telemetry",
    "todos",
    "transcripts",
    "usage-data",
)

CLAUDE_ACCOUNT_AND_HISTORY_FILES: Sequence[str] = (
    ".credentials.json",
    ".last-cleanup",
    ".last-update-result.json",
    "ant-did",
    "ant-device-registry.json",
    "daemon-auth-cooldown",
    "daemon-auth-status.json",
    "daemon.lock",
    "daemon.log",
    "daemon.status.json",
    "history.jsonl",
    "mcp-needs-auth-cache.json",
    "policy-limits.json",
    "remote-settings.json",
    "stats-cache.json",
)


def _is_reparse_or_symlink(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return True
    if path.is_symlink():
        return True
    return bool(getattr(st, "st_file_attributes", 0) & 0x400)


def _dir_size(path: Path, *, max_entries: int = 25000, max_seconds: float = 1.5) -> int:
    """Bounded, junction-safe directory size estimator (never hangs on huge trees or NTFS junctions)."""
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


def detect_running_ide_processes() -> List[str]:
    """Return active VS Code / Cursor / Windsurf / Antigravity / VSCodium / JetBrains IDE process names."""
    found: List[str] = []
    targets = {
        "code",
        "code - insiders",
        "cursor",
        "windsurf",
        "antigravity",
        "codium",
        "vscodium",
        "zed",
        "idea",
        "idea64",
        "pycharm",
        "pycharm64",
        "webstorm",
        "webstorm64",
        "goland",
        "goland64",
        "clion",
        "clion64",
        "phpstorm",
        "phpstorm64",
        "rider",
        "rider64",
        "rubymine",
        "rubymine64",
        "rustrover",
        "rustrover64",
        "datagrip",
        "datagrip64",
    }
    try:
        if sys.platform == "win32":
            proc = subprocess.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-Command",
                    "Get-Process -ErrorAction SilentlyContinue | Select-Object -ExpandProperty ProcessName",
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            for line in proc.stdout.splitlines():
                n = line.strip()
                if n.lower() in targets:
                    found.append(n)
        else:
            # Inspect full args so macOS Visual Studio Code.app/Contents/MacOS/Electron is detected!
            proc = subprocess.run(["ps", "-eo", "args="], capture_output=True, text=True, timeout=10)
            for line in proc.stdout.splitlines():
                raw = line.strip()
                if not raw:
                    continue
                low = raw.lower()
                first_tok = Path(raw.split()[0]).name.lower()
                if first_tok in targets:
                    found.append(first_tok)
                elif "visual studio code.app" in low or "visual studio code - insiders.app" in low:
                    found.append("code")
                elif "cursor.app" in low:
                    found.append("cursor")
                elif "windsurf.app" in low:
                    found.append("windsurf")
                elif "antigravity.app" in low:
                    found.append("antigravity")
                elif "vscodium.app" in low:
                    found.append("vscodium")
                elif any(
                    jb in low
                    for jb in (
                        "intellij idea.app",
                        "pycharm.app",
                        "webstorm.app",
                        "goland.app",
                        "clion.app",
                        "rider.app",
                        "phpstorm.app",
                        "com.intellij.idea.main",
                    )
                ):
                    found.append("jetbrains")
                elif "zed.app" in low:
                    found.append("zed")
    except Exception:
        pass
    return sorted(set(found))


def discover_node_anthropic_residues(
    *, home: Optional[Path] = None, platform_name: Optional[str] = None
) -> List[Path]:
    """Discover leftover global Node.js / Bun / nvm / Homebrew `@anthropic-ai` directories (even when empty)."""
    explicit_home = home is not None
    h = home or Path.home()
    plat = platform_name or sys.platform
    candidates: List[Path] = [
        h / ".npm-global" / "lib" / "node_modules" / "@anthropic-ai",
        h / ".bun" / "install" / "global" / "node_modules" / "@anthropic-ai",
        h / ".volta" / "tools" / "image" / "packages" / "@anthropic-ai",
    ]
    if plat == "win32":
        appdata = (
            h / "AppData" / "Roaming"
            if explicit_home
            else Path(os.environ.get("APPDATA", str(h / "AppData" / "Roaming")))
        )
        local = (
            h / "AppData" / "Local"
            if explicit_home
            else Path(os.environ.get("LOCALAPPDATA", str(h / "AppData" / "Local")))
        )
        candidates.append(appdata / "npm" / "node_modules" / "@anthropic-ai")
        pnpm_g = local / "pnpm" / "global"
        if pnpm_g.is_dir():
            for sub in sorted(pnpm_g.iterdir()):
                candidates.append(sub / "node_modules" / "@anthropic-ai")
    else:
        if not explicit_home:
            candidates.extend(
                [
                    Path("/opt/homebrew/lib/node_modules/@anthropic-ai"),
                    Path("/usr/local/lib/node_modules/@anthropic-ai"),
                ]
            )
        for nvm_base in (h / ".nvm" / "versions" / "node",):
            if nvm_base.is_dir():
                for ver_dir in sorted(nvm_base.iterdir()):
                    candidates.append(ver_dir / "lib" / "node_modules" / "@anthropic-ai")
        for fnm_base in (h / ".fnm" / "node-versions", h / ".local" / "share" / "fnm" / "node-versions"):
            if fnm_base.is_dir():
                for ver_dir in sorted(fnm_base.iterdir()):
                    candidates.append(ver_dir / "installation" / "lib" / "node_modules" / "@anthropic-ai")

    found: List[Path] = []
    seen: set[str] = set()
    for cand in candidates:
        key = str(cand)
        if key not in seen and cand.exists():
            seen.add(key)
            found.append(cand)
    return found


def audit_os_trash_claude_residues(
    *, home: Optional[Path] = None, platform_name: Optional[str] = None
) -> Dict[str, Any]:
    """Read-only scan of OS Trash (macOS ~/.Trash, Linux ~/.local/share/Trash/files) for lingering Claude/CES backups.

    Never empties or deletes OS Trash automatically; surfaces recoverable residues clearly so users know
    to empty Trash after confirming no rollback is needed.
    """
    h = home or Path.home()
    plat = platform_name or sys.platform
    if plat == "darwin":
        trash_dir = h / ".Trash"
    elif plat.startswith("linux"):
        trash_dir = h / ".local" / "share" / "Trash" / "files"
    else:
        return {"supported": False, "platform": plat, "count": 0, "items": [], "trash_unverified": False}

    if not trash_dir.exists():
        return {"supported": True, "platform": plat, "trash_dir": str(trash_dir), "count": 0, "items": [], "trash_unverified": False}

    items: List[str] = []
    try:
        for child in sorted(trash_dir.iterdir()):
            if re.search(r"claude|anthropic|ces-uninstall|ces-clean|ces-browser|ces-reset|ces-backups", child.name, re.I):
                items.append(child.name)
    except PermissionError:
        return {
            "supported": True,
            "platform": plat,
            "trash_dir": str(trash_dir),
            "count": 0,
            "items": [],
            "trash_unverified": True,
            "reason": "os_trash_permission_denied_tcc",
        }
    except OSError:
        return {
            "supported": True,
            "platform": plat,
            "trash_dir": str(trash_dir),
            "count": 0,
            "items": [],
            "trash_unverified": True,
            "reason": "os_trash_unreadable",
        }
    return {
        "supported": True,
        "platform": plat,
        "trash_dir": str(trash_dir),
        "count": len(items),
        "items": items[:50],
        "trash_unverified": False,
        "hint": "Empty OS Trash (Finder -> Empty Trash) once you no longer need to roll back uninstall backups." if items else None,
    }


def discover_download_claude_installers(*, home: Optional[Path] = None) -> List[str]:
    """Read-only top-level scan of ~/Downloads for leftover Claude installer files/archives (manual review only)."""
    dl_dir = (home or Path.home()) / "Downloads"
    if not dl_dir.is_dir():
        return []
    hits: List[str] = []
    try:
        for child in sorted(dl_dir.iterdir()):
            if re.search(r"(?:^|[^a-z])(claude|anthropic)", child.name, re.I):
                hits.append(str(child))
    except OSError:
        pass
    return hits[:50]


def discover_cli_and_desktop_paths(
    *, home: Optional[Path] = None, platform_name: Optional[str] = None
) -> Dict[str, List[Path]]:
    """Return comprehensive OS-specific CLI binary, cache, and Desktop/Cowork VM residue paths."""
    explicit_home = home is not None
    home = home or Path.home()
    plat = platform_name or sys.platform

    cli_binaries = [home / ".local" / "bin" / "claude", home / ".local" / "bin" / "claude.exe"]
    cli_caches = [home / ".local" / "share" / "claude", home / ".cache" / "claude-code"]
    desktop_caches: List[Path] = []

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
        cli_binaries.extend(
            [
                local / "Programs" / "claude",
                local / "Microsoft" / "WindowsApps" / "claude.exe",
            ]
        )
        cli_caches.extend([local / "claude-code"])
        start_menu_dir = appdata / "Microsoft" / "Windows" / "Start Menu" / "Programs"
        start_shortcuts = sorted(start_menu_dir.glob("*Claude*.lnk")) if start_menu_dir.is_dir() else []
        msix_pkgs = sorted((local / "Packages").glob("*Claude*")) if (local / "Packages").is_dir() else []
        temp_claude = sorted((local / "Temp").glob("claude*")) if (local / "Temp").is_dir() else []
        desktop_caches.extend(
            [
                appdata / "Claude",
                appdata / "Anthropic",
                local / "AnthropicClaude",
                local / "Claude",
                local / "Claude-Data",
                local / "Programs" / "AnthropicClaude",
                local / "com.anthropic.claudefordesktop",
                local / "claude-desktop-updater",
                *temp_claude,
                *msix_pkgs,
                *start_shortcuts,
            ]
        )
    elif plat == "darwin":
        lib = home / "Library"
        containers = (
            sorted(set(list((lib / "Containers").glob("*claude*")) + list((lib / "Containers").glob("*anthropic*"))))
            if (lib / "Containers").is_dir()
            else []
        )
        grp_containers = (
            sorted(
                set(
                    list((lib / "Group Containers").glob("*anthropic*"))
                    + list((lib / "Group Containers").glob("*claude*"))
                )
            )
            if (lib / "Group Containers").is_dir()
            else []
        )
        launch_agents = (
            sorted(
                set(
                    list((lib / "LaunchAgents").glob("*claude*"))
                    + list((lib / "LaunchAgents").glob("*anthropic*"))
                )
            )
            if (lib / "LaunchAgents").is_dir()
            else []
        )
        mac_caches = (
            sorted(
                set(
                    list((lib / "Caches").glob("*anthropic*"))
                    + list((lib / "Caches").glob("*claude*"))
                )
            )
            if (lib / "Caches").is_dir()
            else []
        )
        desktop_caches.extend(
            [
                Path("/Applications/Claude.app"),
                home / "Applications" / "Claude.app",
                lib / "Application Support" / "Claude",
                lib / "Application Support" / "Anthropic",
                lib / "Application Support" / "Caches" / "claude-desktop-updater",
                lib / "Caches" / "com.anthropic.claudefordesktop",
                lib / "Caches" / "com.anthropic.claudefordesktop.ShipIt",
                lib / "Caches" / "com.anthropic.claude-desktop",
                lib / "Caches" / "claude-desktop-updater",
                lib / "Preferences" / "com.anthropic.claudefordesktop.plist",
                lib / "Preferences" / "com.anthropic.claudefordesktop.helper.plist",
                lib / "Preferences" / "com.anthropic.claude-desktop.plist",
                lib / "Cookies" / "com.anthropic.claudefordesktop.binarycookies",
                lib / "Saved Application State" / "com.anthropic.claudefordesktop.savedState",
                lib / "WebKit" / "com.anthropic.claudefordesktop",
                lib / "HTTPStorages" / "com.anthropic.claudefordesktop",
                lib / "Logs" / "Claude",
                *mac_caches,
                *containers,
                *grp_containers,
                *launch_agents,
            ]
        )
    else:
        xdg_cfg = home / ".config" if explicit_home else Path(os.environ.get("XDG_CONFIG_HOME", str(home / ".config")))
        xdg_cache = home / ".cache" if explicit_home else Path(os.environ.get("XDG_CACHE_HOME", str(home / ".cache")))
        xdg_state = home / ".local" / "state" if explicit_home else Path(os.environ.get("XDG_STATE_HOME", str(home / ".local" / "state")))
        flatpak_dirs = (
            sorted(p for p in (home / ".var" / "app").iterdir() if re.search(r"claude|anthropic", p.name, re.I))
            if (home / ".var" / "app").is_dir()
            else []
        )
        snap_dirs = (
            sorted(p for p in (home / "snap").iterdir() if re.search(r"claude|anthropic", p.name, re.I))
            if (home / "snap").is_dir()
            else []
        )
        desktop_caches.extend(
            [
                xdg_cfg / "Claude",
                xdg_cfg / "claude-code",
                xdg_cfg / "Anthropic",
                xdg_cache / "Claude",
                xdg_cache / "claude-desktop-updater",
                xdg_state / "claude",
                xdg_state / "claude-code",
                home / ".local" / "share" / "Claude",
                home / ".local" / "share" / "claude-code",
                *flatpak_dirs,
                *snap_dirs,
            ]
        )

    cli_caches.extend(discover_node_anthropic_residues(home=home if explicit_home else None, platform_name=plat))

    return {
        "cli_binaries": [p for p in cli_binaries if p.exists()],
        "cli_caches": [p for p in cli_caches if p.exists()],
        "desktop_caches": [p for p in desktop_caches if p.exists()],
    }


def discover_ide_claude_extensions(
    *, home: Optional[Path] = None, platform_name: Optional[str] = None
) -> List[Dict[str, Any]]:
    """Find installed Anthropic/Claude Code extensions AND User/globalStorage state across VS Code, Cursor, Windsurf."""
    explicit_home = home is not None
    home = home or Path.home()
    plat = platform_name or sys.platform
    roots = [
        ("vscode", home / ".vscode" / "extensions"),
        ("vscode-insiders", home / ".vscode-insiders" / "extensions"),
        ("vscodium", home / ".vscode-oss" / "extensions"),
        ("cursor", home / ".cursor" / "extensions"),
        ("windsurf", home / ".windsurf" / "extensions"),
        ("windsurf-codeium", home / ".codeium" / "windsurf" / "extensions"),
        ("antigravity", home / ".antigravity" / "extensions"),
        ("vscode-server", home / ".vscode-server" / "extensions"),
        ("cursor-server", home / ".cursor-server" / "extensions"),
        ("windsurf-server", home / ".windsurf-server" / "extensions"),
        ("antigravity-server", home / ".antigravity-server" / "extensions"),
    ]
    found: List[Dict[str, Any]] = []
    for ide, ext_root in roots:
        if not ext_root.is_dir():
            continue
        for child in sorted(ext_root.iterdir()):
            if child.is_dir() and re.match(r"^anthropic\.claude", child.name, re.I):
                found.append(
                    {
                        "ide": ide,
                        "kind": "extension",
                        "name": child.name,
                        "path": str(child),
                        "extensions_json": str(ext_root / "extensions.json")
                        if (ext_root / "extensions.json").is_file()
                        else None,
                        "size_bytes": _dir_size(child),
                    }
                )

    # Also scan IDE User/globalStorage, workspaceStorage extension folders & CachedExtensionVSIXs
    if plat == "win32":
        cfg_base = (
            home / "AppData" / "Roaming"
            if explicit_home
            else Path(os.environ.get("APPDATA", str(home / "AppData" / "Roaming")))
        )
    elif plat == "darwin":
        cfg_base = home / "Library" / "Application Support"
    else:
        cfg_base = home / ".config" if explicit_home else Path(os.environ.get("XDG_CONFIG_HOME", str(home / ".config")))

    ide_folders = (
        ("vscode", "Code"),
        ("vscode-insiders", "Code - Insiders"),
        ("vscodium", "VSCodium"),
        ("cursor", "Cursor"),
        ("windsurf", "Windsurf"),
        ("antigravity", "Antigravity"),
    )
    for ide_label, folder_name in ide_folders:
        ide_root = cfg_base / folder_name
        gs_dir = ide_root / "User" / "globalStorage"
        if gs_dir.is_dir():
            for child in sorted(gs_dir.iterdir()):
                if re.search(r"anthropic\.claude|claude-code", child.name, re.I):
                    found.append(
                        {
                            "ide": ide_label,
                            "kind": "globalStorage",
                            "name": child.name,
                            "path": str(child),
                            "extensions_json": None,
                            "size_bytes": _dir_size(child),
                        }
                    )
        ws_dir = ide_root / "User" / "workspaceStorage"
        if ws_dir.is_dir():
            for ws_sub in sorted(ws_dir.iterdir()):
                if not ws_sub.is_dir():
                    continue
                for child in sorted(ws_sub.iterdir()):
                    if child.is_dir() and re.search(r"anthropic\.claude|claude-code", child.name, re.I):
                        found.append(
                            {
                                "ide": ide_label,
                                "kind": "workspaceStorageExt",
                                "name": child.name,
                                "path": str(child),
                                "extensions_json": None,
                                "size_bytes": _dir_size(child),
                            }
                        )
        vsix_dir = ide_root / "CachedExtensionVSIXs"
        if vsix_dir.is_dir():
            for child in sorted(vsix_dir.iterdir()):
                if re.search(r"anthropic\.claude|claude-code", child.name, re.I):
                    found.append(
                        {
                            "ide": ide_label,
                            "kind": "cachedVsix",
                            "name": child.name,
                            "path": str(child),
                            "extensions_json": None,
                            "size_bytes": _dir_size(child),
                        }
                    )

    # Also scan JetBrains plugins/options & Zed extensions/conversations for Anthropic/Claude plugins
    jb_roots: List[Path] = []
    if plat == "win32":
        jb_roots.append(cfg_base / "JetBrains")
    elif plat == "darwin":
        jb_roots.append(cfg_base / "JetBrains")
    else:
        jb_roots.append(home / ".local" / "share" / "JetBrains")
        jb_roots.append(cfg_base / "JetBrains")
    seen_jb = set()
    for jbr in jb_roots:
        if not jbr.is_dir():
            continue
        for prod_dir in sorted(jbr.iterdir()):
            for sub_kind, sub_name in (("jetbrainsPlugin", "plugins"), ("jetbrainsOption", "options")):
                sub_dir = prod_dir / sub_name
                if not sub_dir.is_dir():
                    continue
                for child in sorted(sub_dir.iterdir()):
                    if re.search(r"claude|anthropic", child.name, re.I) and str(child) not in seen_jb:
                        seen_jb.add(str(child))
                        found.append(
                            {
                                "ide": f"jetbrains:{prod_dir.name}",
                                "kind": sub_kind,
                                "name": child.name,
                                "path": str(child),
                                "extensions_json": None,
                                "size_bytes": _dir_size(child),
                            }
                        )

    zed_ext_dirs: List[Path] = [
        cfg_base / "Zed" / "extensions" / "installed",
        home / ".local" / "share" / "zed" / "extensions" / "installed",
    ]
    if plat == "win32":
        local_z = (
            home / "AppData" / "Local"
            if explicit_home
            else Path(os.environ.get("LOCALAPPDATA", str(home / "AppData" / "Local")))
        )
        zed_ext_dirs.insert(0, local_z / "Zed" / "extensions" / "installed")
    seen_zed = set()
    for zdir in zed_ext_dirs:
        if not zdir.is_dir():
            continue
        for child in sorted(zdir.iterdir()):
            if re.search(r"claude|anthropic", child.name, re.I) and str(child) not in seen_zed:
                seen_zed.add(str(child))
                found.append(
                    {
                        "ide": "zed",
                        "kind": "zedExtension",
                        "name": child.name,
                        "path": str(child),
                        "extensions_json": None,
                        "size_bytes": _dir_size(child),
                    }
                )
    return found


def discover_ide_state_vscdb_files(
    *, home: Optional[Path] = None, platform_name: Optional[str] = None
) -> List[Dict[str, Any]]:
    """Find VS Code/Cursor/Windsurf/Antigravity/VSCodium state.vscdb DBs with Claude keys (ItemTable + cursorDiskKV)."""
    explicit_home = home is not None
    home = home or Path.home()
    plat = platform_name or sys.platform
    if plat == "win32":
        cfg_base = (
            home / "AppData" / "Roaming"
            if explicit_home
            else Path(os.environ.get("APPDATA", str(home / "AppData" / "Roaming")))
        )
    elif plat == "darwin":
        cfg_base = home / "Library" / "Application Support"
    else:
        cfg_base = home / ".config" if explicit_home else Path(os.environ.get("XDG_CONFIG_HOME", str(home / ".config")))

    ide_user_dirs: List[Tuple[str, Path]] = [
        (ide_label, cfg_base / folder_name / "User")
        for ide_label, folder_name in (
            ("vscode", "Code"),
            ("vscode-insiders", "Code - Insiders"),
            ("vscodium", "VSCodium"),
            ("cursor", "Cursor"),
            ("windsurf", "Windsurf"),
            ("antigravity", "Antigravity"),
        )
    ] + [
        ("vscode-server", home / ".vscode-server" / "data" / "User"),
        ("cursor-server", home / ".cursor-server" / "data" / "User"),
        ("windsurf-server", home / ".windsurf-server" / "data" / "User"),
        ("antigravity-server", home / ".antigravity-server" / "data" / "User"),
    ]
    hits: List[Dict[str, Any]] = []
    for ide_label, user_dir in ide_user_dirs:
        if not user_dir.is_dir():
            continue
        candidates: List[Path] = []
        for fn in ("state.vscdb", "state.vscdb.backup"):
            cand = user_dir / "globalStorage" / fn
            if cand.is_file():
                candidates.append(cand)
        ws_dir = user_dir / "workspaceStorage"
        if ws_dir.is_dir():
            for sub in sorted(ws_dir.iterdir()):
                if sub.is_dir():
                    for fn in ("state.vscdb", "state.vscdb.backup"):
                        cand = sub / fn
                        if cand.is_file():
                            candidates.append(cand)

        for dbp in candidates:
            try:
                with tempfile.TemporaryDirectory(prefix="ces-vscdb-") as td:
                    snap = Path(td) / dbp.name
                    shutil.copy2(dbp, snap)
                    for sfx in ("-wal", "-shm", "-journal"):
                        sc = dbp.with_name(dbp.name + sfx)
                        if sc.is_file():
                            shutil.copy2(sc, Path(td) / sc.name)
                    conn = sqlite3.connect(str(snap))
                    try:
                        total_cnt = 0
                        for tbl_name in ("ItemTable", "cursorDiskKV"):
                            tbl = conn.execute(
                                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (tbl_name,)
                            ).fetchone()
                            if tbl:
                                total_cnt += int(
                                    conn.execute(
                                        f"SELECT COUNT(*) FROM {tbl_name} "
                                        "WHERE LOWER(key) LIKE ? OR LOWER(key) LIKE ? OR LOWER(key) LIKE ? OR LOWER(key) LIKE ?",
                                        ("%anthropic.claude%", "%claude-code%", "%saoudrizwan.claude-dev%", "%rooveterinaryinc.roo-cline%"),
                                    ).fetchone()[0]
                                )
                        if total_cnt > 0:
                            hits.append({"ide": ide_label, "path": str(dbp), "matching_rows": total_cnt})
                    finally:
                        conn.close()
            except (OSError, sqlite3.Error):
                continue
    return hits


def scrub_ide_state_vscdb(
    db_path: Path, tx: BackupTransaction, *, use_os_trash: bool = True
) -> Dict[str, Any]:
    """Surgically delete anthropic.claude / claude-code keys from state.vscdb (ItemTable + cursorDiskKV)."""
    where = "LOWER(key) LIKE ? OR LOWER(key) LIKE ? OR LOWER(key) LIKE ? OR LOWER(key) LIKE ?"
    params = ("%anthropic.claude%", "%claude-code%", "%saoudrizwan.claude-dev%", "%rooveterinaryinc.roo-cline%")

    def _hash_non_matching(conn: sqlite3.Connection, tbl_name: str) -> str:
        h = hashlib.sha256()
        for row in conn.execute(f"SELECT key, value FROM {tbl_name} WHERE NOT ({where}) ORDER BY key", params):
            h.update(repr(row).encode("utf-8", errors="replace"))
            h.update(b"\n")
        return h.hexdigest()

    with tempfile.TemporaryDirectory(prefix="ces-vscdb-scrub-") as td:
        tmp = Path(td)
        staged = tmp / db_path.name
        shutil.copy2(db_path, staged)
        for sfx in ("-wal", "-shm", "-journal"):
            sc = db_path.with_name(db_path.name + sfx)
            if sc.is_file():
                shutil.copy2(sc, tmp / sc.name)
        conn = sqlite3.connect(str(staged))
        try:
            present_tables = [
                t
                for t in ("ItemTable", "cursorDiskKV")
                if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone()
            ]
            before_hashes = {t: _hash_non_matching(conn, t) for t in present_tables}
            deleted = 0
            for t in present_tables:
                cur = conn.execute(f"DELETE FROM {t} WHERE {where}", params)
                deleted += cur.rowcount if cur.rowcount and cur.rowcount > 0 else 0
            conn.commit()
            for t in present_tables:
                if _hash_non_matching(conn, t) != before_hashes[t]:
                    raise RuntimeError(f"Integrity verification failed on {db_path.name}:{t}; untouched.")
            try:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except sqlite3.Error:
                pass
        finally:
            conn.close()

        if deleted == 0:
            return {"db": str(db_path), "deleted_rows": 0, "integrity_verified": True}

        tx.quarantine_move(db_path, scope="ide-state-vscdb", use_os_trash=use_os_trash)
        for sfx in ("-wal", "-shm", "-journal"):
            sc = db_path.with_name(db_path.name + sfx)
            if sc.is_file():
                tx.quarantine_move(sc, scope="ide-state-vscdb", use_os_trash=use_os_trash)
        shutil.copy2(staged, db_path)
        return {"db": str(db_path), "deleted_rows": deleted, "integrity_verified": True}


def purge_persistent_env_overrides(
    overrides: Sequence[Dict[str, Any]], tx: BackupTransaction
) -> List[Dict[str, Any]]:
    """Back up and remove persistent ANTHROPIC_*/CLAUDE_* env overrides from shell RC files & Windows HKCU\\Environment."""
    results: List[Dict[str, Any]] = []
    line_var_re = re.compile(r"\b(?:ANTHROPIC_[A-Z0-9_]+|CLAUDE_[A-Z0-9_]+)\b", re.I)
    for item in overrides:
        src = item.get("source")
        if src == "shell_profile":
            p = Path(str(item["path"]))
            if not p.is_file():
                continue
            orig_lines = p.read_text(encoding="utf-8", errors="ignore").splitlines(keepends=True)
            kept = [ln for ln in orig_lines if not line_var_re.search(ln)]
            if len(kept) != len(orig_lines):
                tx.snapshot_copy(p, scope="persistent-env", note="Pre-scrub shell profile backup")
                atomic_write_text(p, "".join(kept))
                results.append({"source": src, "path": str(p), "removed_lines": len(orig_lines) - len(kept)})
        elif src == "win_hkcu_environment" and sys.platform == "win32":
            reg_dir = tx.run_dir / "registry-backups"
            reg_dir.mkdir(parents=True, exist_ok=True)
            bak = reg_dir / "hkcu_environment_before.reg"
            subprocess.run(["reg.exe", "export", r"HKCU\Environment", str(bak), "/y"], capture_output=True, timeout=10)
            removed_vars: List[str] = []
            for vname in item.get("variables") or []:
                if re.match(r"^(ANTHROPIC_|CLAUDE_)[A-Z0-9_]+$", str(vname), re.I):
                    r = subprocess.run(
                        ["reg.exe", "delete", r"HKCU\Environment", "/v", str(vname), "/f"],
                        capture_output=True,
                        timeout=10,
                    )
                    if r.returncode == 0:
                        removed_vars.append(str(vname))
            results.append({"source": src, "removed_variables": removed_vars, "backup_reg": str(bak)})
    return results


def audit_persistent_env_overrides(
    *, home: Optional[Path] = None, platform_name: Optional[str] = None
) -> List[Dict[str, Any]]:
    """Read-only audit of persistent OS registry & shell-profile ANTHROPIC_*/CLAUDE_* overrides (zero values printed)."""
    home = home or Path.home()
    plat = platform_name or sys.platform
    findings: List[Dict[str, Any]] = []
    var_re = re.compile(r"\b(ANTHROPIC_[A-Z0-9_]+|CLAUDE_[A-Z0-9_]+)\b", re.I)

    # 1. Shell RC / PowerShell profile files (including OneDrive-redirected Documents)
    rc_files = [
        home / ".bashrc",
        home / ".bash_profile",
        home / ".zshrc",
        home / ".zprofile",
        home / ".zshenv",
        home / ".profile",
        home / "Documents" / "PowerShell" / "Microsoft.PowerShell_profile.ps1",
        home / "Documents" / "WindowsPowerShell" / "Microsoft.PowerShell_profile.ps1",
        home / "OneDrive" / "Documents" / "PowerShell" / "Microsoft.PowerShell_profile.ps1",
        home / "OneDrive" / "Documents" / "WindowsPowerShell" / "Microsoft.PowerShell_profile.ps1",
    ]
    for rf in rc_files:
        if not rf.is_file():
            continue
        try:
            text = rf.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        matched = sorted(set(var_re.findall(text)))
        if matched:
            findings.append({"source": "shell_profile", "path": str(rf), "variables": matched})

    # 2. Windows HKCU\Environment persistent user env vars (names only — never values!)
    if plat == "win32" and home == Path.home():
        try:
            proc = subprocess.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "$p = Get-ItemProperty 'HKCU:\\Environment' -ErrorAction SilentlyContinue; "
                    "if ($p) { $p.PSObject.Properties | Where-Object { $_.Name -match '^(ANTHROPIC_|CLAUDE_)' } | "
                    "Select-Object -ExpandProperty Name }",
                ],
                capture_output=True,
                text=True,
                timeout=8,
            )
            reg_vars = sorted({ln.strip() for ln in proc.stdout.splitlines() if ln.strip()})
            if reg_vars:
                entry_obj: Dict[str, Any] = {
                    "source": "win_hkcu_environment",
                    "path": r"HKCU:\Environment",
                    "variables": reg_vars,
                }
                # Capture ONLY non-secret CLAUDE_CONFIG_DIR path value so alternate .claude dirs are scrubbed before strip!
                if "CLAUDE_CONFIG_DIR" in reg_vars and sys.platform == "win32":
                    try:
                        import winreg

                        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as ek:
                            val, _ = winreg.QueryValueEx(ek, "CLAUDE_CONFIG_DIR")
                            if val:
                                entry_obj["claude_config_dir"] = str(val).strip()
                    except OSError:
                        pass
                findings.append(entry_obj)
        except Exception:
            pass

    return findings


def discover_claude_json_backups(*, home: Optional[Path] = None) -> List[Path]:
    """Find auto-generated ~/.claude.json.backup*, .bak*, and .corrupted* files."""
    home = home or Path.home()
    if not home.is_dir():
        return []
    hits: List[Path] = []
    seen = set()
    for pat in (".claude.json.backup*", ".claude.json.bak*", ".claude.json.corrupted*"):
        for item in sorted(home.glob(pat)):
            if item.is_file() and str(item) not in seen:
                seen.add(str(item))
                hits.append(item)
    return hits


def scan_workspace_auth_files(workspace_roots: Iterable[Path], max_depth: int = 4) -> List[Dict[str, Any]]:
    """Scan workspace directories for .claude/settings*.json files holding auth tokens or relay URLs."""
    hits: List[Dict[str, Any]] = []
    seen = set()

    for root in workspace_roots:
        root_p = Path(root)
        if not root_p.is_dir():
            continue
        base_depth = len(root_p.resolve().parts)
        for cur_root, dirs, files in os.walk(root_p):
            cur_path = Path(cur_root)
            depth = len(cur_path.resolve().parts) - base_depth
            # Skip heavy irrelevant subtrees
            dirs[:] = [
                d
                for d in dirs
                if d not in (".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build")
                and (depth < max_depth or d == ".claude")
            ]
            if cur_path.name == ".claude":
                cand_files = [
                    fname
                    for fname in sorted(files)
                    if fname.lower().endswith(".json") and "settings" in fname.lower()
                ]
            else:
                cand_files = [fname for fname in sorted(files) if fname.lower() == ".mcp.json"]
            for fname in cand_files:
                fpath = cur_path / fname
                key = str(fpath.resolve())
                if key in seen:
                    continue
                seen.add(key)
                try:
                    data = json.loads(fpath.read_text(encoding="utf-8-sig"))
                except Exception:
                    continue
                if not isinstance(data, dict):
                    continue
                matched_keys: List[str] = []
                for k in WORKSPACE_AUTH_KEYS:
                    if data.get(k):
                        matched_keys.append(k)
                env_block = data.get("env")
                if isinstance(env_block, dict):
                    for k in WORKSPACE_AUTH_KEYS:
                        if env_block.get(k):
                            matched_keys.append(f"env.{k}")
                # Also scan nested mcpServers.<server>.env & .headers inside .mcp.json / settings*.json
                mcp_servers = data.get("mcpServers")
                if isinstance(mcp_servers, dict):
                    for srv_name, srv_cfg in mcp_servers.items():
                        if not isinstance(srv_cfg, dict):
                            continue
                        s_env = srv_cfg.get("env")
                        if isinstance(s_env, dict):
                            for k in WORKSPACE_AUTH_KEYS:
                                if s_env.get(k):
                                    matched_keys.append(f"mcpServers.{srv_name}.env.{k}")
                        s_hdr = srv_cfg.get("headers")
                        if isinstance(s_hdr, dict):
                            for hk in s_hdr:
                                if re.search(r"authorization|api[-_]?key|token|anthropic|claude", str(hk), re.I) and s_hdr.get(hk):
                                    matched_keys.append(f"mcpServers.{srv_name}.headers.{hk}")
                if matched_keys:
                    hits.append(
                        {
                            "path": str(fpath),
                            "matched_keys": sorted(set(matched_keys)),
                        }
                    )
    return hits


def scrub_workspace_auth_file(path: Path, tx: BackupTransaction, *, use_os_trash: bool = True) -> List[str]:
    """Backup a workspace settings/.mcp.json and strip ONLY Claude auth/relay/MCP-token keys."""
    raw = json.loads(path.read_text(encoding="utf-8-sig"))
    removed: List[str] = []
    for k in list(WORKSPACE_AUTH_KEYS):
        if k in raw:
            del raw[k]
            removed.append(k)
    if isinstance(raw.get("env"), dict):
        for k in list(WORKSPACE_AUTH_KEYS):
            if k in raw["env"]:
                del raw["env"][k]
                removed.append(f"env.{k}")
    if isinstance(raw.get("mcpServers"), dict):
        for srv_name, srv_cfg in raw["mcpServers"].items():
            if not isinstance(srv_cfg, dict):
                continue
            if isinstance(srv_cfg.get("env"), dict):
                for k in list(WORKSPACE_AUTH_KEYS):
                    if k in srv_cfg["env"]:
                        del srv_cfg["env"][k]
                        removed.append(f"mcpServers.{srv_name}.env.{k}")
            if isinstance(srv_cfg.get("headers"), dict):
                for hk in list(srv_cfg["headers"].keys()):
                    if re.search(r"authorization|api[-_]?key|token|anthropic|claude", str(hk), re.I):
                        del srv_cfg["headers"][hk]
                        removed.append(f"mcpServers.{srv_name}.headers.{hk}")
    if removed:
        tx.snapshot_copy(path, scope="workspace-auth", note="Pre-scrub workspace settings backup")
        atomic_write_text(path, json.dumps(raw, ensure_ascii=False, indent=2) + "\n")
    return sorted(set(removed))


def detect_package_manager_installs() -> List[Dict[str, Any]]:
    """Detect package-manager Claude Code installs (npm / bun / winget / brew) read-only.

    Uses resolved executable paths (e.g. npm.cmd on Windows) so subprocess calls never fail with WinError 2.
    """
    detected: List[Dict[str, Any]] = []
    npm_exe = shutil.which("npm")
    if npm_exe:
        try:
            r = subprocess.run(
                [npm_exe, "list", "-g", "@anthropic-ai/claude-code", "--depth=0"],
                capture_output=True,
                text=True,
                timeout=12,
            )
            if r.returncode == 0 and "@anthropic-ai/claude-code" in r.stdout:
                detected.append(
                    {
                        "manager": "npm",
                        "uninstall_cmd": "npm uninstall -g @anthropic-ai/claude-code",
                        "argv": [npm_exe, "uninstall", "-g", "@anthropic-ai/claude-code"],
                    }
                )
        except Exception:
            pass
    bun_exe = shutil.which("bun")
    if bun_exe:
        try:
            r = subprocess.run([bun_exe, "pm", "ls", "-g"], capture_output=True, text=True, timeout=12)
            if r.returncode == 0 and "@anthropic-ai/claude-code" in r.stdout:
                detected.append(
                    {
                        "manager": "bun",
                        "uninstall_cmd": "bun remove -g @anthropic-ai/claude-code",
                        "argv": [bun_exe, "remove", "-g", "@anthropic-ai/claude-code"],
                    }
                )
        except Exception:
            pass
    if sys.platform == "win32":
        winget_exe = shutil.which("winget")
        if winget_exe:
            for pkg_id in ("Anthropic.ClaudeCode", "Anthropic.Claude"):
                try:
                    r = subprocess.run(
                        [winget_exe, "list", "--id", pkg_id, "--exact", "--accept-source-agreements"],
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    if r.returncode == 0 and pkg_id.lower() in r.stdout.lower():
                        detected.append(
                            {
                                "manager": "winget",
                                "package_id": pkg_id,
                                "uninstall_cmd": f"winget uninstall --id {pkg_id} --exact --silent",
                                "argv": [winget_exe, "uninstall", "--id", pkg_id, "--exact", "--silent"],
                            }
                        )
                except Exception:
                    pass
        # Detect Windows MSIX / Appx Claude Desktop package (e.g. Claude_pzs8sxrjxfjjc)
        try:
            r_appx = subprocess.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "@(Get-AppxPackage -Name '*Claude*' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty PackageFullName)",
                ],
                capture_output=True,
                text=True,
                timeout=12,
            )
            for full_name in [ln.strip() for ln in r_appx.stdout.splitlines() if ln.strip()]:
                detected.append(
                    {
                        "manager": "msix-appx",
                        "package_id": full_name,
                        "uninstall_cmd": f"powershell -Command Remove-AppxPackage -Package '{full_name}'",
                        "argv": [
                            "powershell.exe",
                            "-NoProfile",
                            "-NonInteractive",
                            "-Command",
                            f"Remove-AppxPackage -Package '{full_name}'",
                        ],
                    }
                )
        except Exception:
            pass
    if sys.platform == "darwin":
        brew_exe = shutil.which("brew")
        if brew_exe:
            for cask_name in ("claude-code", "claude"):
                try:
                    r = subprocess.run([brew_exe, "list", "--cask", cask_name], capture_output=True, text=True, timeout=12)
                    if r.returncode == 0:
                        detected.append(
                            {
                                "manager": "brew",
                                "package_id": cask_name,
                                "uninstall_cmd": f"brew uninstall --cask {cask_name}",
                                "argv": [brew_exe, "uninstall", "--cask", cask_name],
                            }
                        )
                except Exception:
                    pass
    return detected


def _decode_wsl_list_output(raw_bytes: bytes) -> List[str]:
    """Decode `wsl.exe -l -q` robustly across UTF-16LE (with BOM!), UTF-8 (`WSL_UTF8=1`), and stray NULs."""
    if not raw_bytes:
        return []
    if raw_bytes.startswith(b"\xff\xfe") or b"\x00" in raw_bytes:
        text = raw_bytes.decode("utf-16-le", errors="ignore").replace("\x00", "")
    else:
        text = raw_bytes.decode("utf-8-sig", errors="ignore")
    distros: List[str] = []
    for line in text.splitlines():
        clean = line.lstrip("\ufeff").strip()
        if not clean:
            continue
        low = clean.lower()
        # Reject localized Windows WSL stub help/copyright lines (e.g. when no WSL distro is installed)
        if any(
            bad in low
            for bad in ("microsoft corporation", "(c)", "http://", "https://", "wsl.exe", "--install", "--help")
        ):
            continue
        if len(clean) > 64 or any(ch in clean for ch in ("(", ")", ":", "/", "\\")):
            continue
        distros.append(clean)
    return distros


def audit_wsl_claude_residues(*, platform_name: Optional[str] = None) -> List[Dict[str, Any]]:
    """On Windows, perform a read-only check for Claude config residues inside installed WSL distros.

    v1.1.0 fixes:
      - Strips UTF-16LE BOM (`\\ufeff`) and supports `WSL_UTF8=1` cleanly (never drops the default distro!).
      - Probes both `\\\\wsl.localhost\\<distro>` (Win11) and `\\\\wsl$\\<distro>` (Win10).
      - Reports `stopped_or_unreachable` instead of silent false-green `[]` when a distro is stopped.
      - Scans both `/home/*` and `/root` for `.claude`, `.claude.json*`, `.ant-did`, `.mcp.json`, `.mcp-auth`,
        `.cc-switch`, `.config/claude*`, `.local/share/claude`, `.local/bin/claude`, `.cache/claude-code`, and
        `.vscode-server`/`.cursor-server` Claude extensions.
    """
    if (platform_name or sys.platform) != "win32" or not shutil.which("wsl.exe"):
        return []
    hits: List[Dict[str, Any]] = []
    try:
        env = dict(os.environ)
        env["WSL_UTF8"] = "1"
        proc = subprocess.run(["wsl.exe", "-l", "-q"], capture_output=True, env=env, timeout=8)
        if proc.returncode != 0:
            return []
        distros = _decode_wsl_list_output(proc.stdout)
        wsl_targets = (
            ".claude",
            ".claude.json",
            ".ant-did",
            ".mcp.json",
            ".mcp-auth",
            ".cc-switch",
            ".local/share/claude",
            ".local/bin/claude",
            ".cache/claude-code",
            ".config/Claude",
            ".config/claude-code",
        )
        for distro in distros:
            root_unc: Optional[Path] = None
            for prefix in (f"\\\\wsl.localhost\\{distro}", f"\\\\wsl$\\{distro}"):
                cand_root = Path(prefix)
                try:
                    if cand_root.is_dir():
                        root_unc = cand_root
                        break
                except OSError:
                    continue
            if root_unc is None:
                hits.append(
                    {
                        "distro": distro,
                        "status": "stopped_or_unreachable",
                        "user_dir": None,
                        "items": [],
                        "paths": [],
                    }
                )
                continue
            user_dirs: List[Path] = []
            home_base = root_unc / "home"
            if home_base.is_dir():
                try:
                    user_dirs.extend(p for p in home_base.iterdir() if p.is_dir())
                except OSError:
                    pass
            root_home = root_unc / "root"
            if root_home.is_dir():
                user_dirs.append(root_home)
            for user_dir in user_dirs:
                found_items: List[str] = []
                found_paths: List[str] = []
                for name in wsl_targets:
                    tp = user_dir / name
                    if tp.exists():
                        found_items.append(name)
                        found_paths.append(str(tp))
                for pat in (".claude.json.backup*", ".claude.json.bak*"):
                    for bp in sorted(user_dir.glob(pat)):
                        found_items.append(bp.name)
                        found_paths.append(str(bp))
                for srv_dir in (".vscode-server", ".cursor-server", ".windsurf-server"):
                    ext_dir = user_dir / srv_dir / "extensions"
                    if ext_dir.is_dir():
                        for ch in sorted(ext_dir.iterdir()):
                            if ch.is_dir() and re.match(r"^anthropic\.claude", ch.name, re.I):
                                found_items.append(f"{srv_dir}/extensions/{ch.name}")
                                found_paths.append(str(ch))
                if found_items:
                    hits.append(
                        {
                            "distro": distro,
                            "status": "found",
                            "user_dir": str(user_dir),
                            "items": found_items,
                            "paths": found_paths,
                        }
                    )
    except Exception:
        pass
    return hits


def purge_wsl_claude_residues(
    wsl_hits: Sequence[Dict[str, Any]],
    tx: BackupTransaction,
    *,
    use_os_trash: bool = True,
    purge_all_claude_dir: bool = False,
) -> List[Dict[str, Any]]:
    """Backup and quarantine discovered Claude residues inside Windows WSL distros.

    Respects `PROTECTED_USER_ASSET_NAMES` inside WSL `.claude/` by default (unless `purge_all_claude_dir=True`),
    scrubs `.claude.json` and `.mcp.json` safely in place instead of wiping user MCP server definitions,
    and avoids Windows 9P Recycle Bin / symlink failures.
    """
    results: List[Dict[str, Any]] = []
    for hit in wsl_hits:
        if hit.get("status") == "stopped_or_unreachable":
            results.append(
                {
                    "distro": str(hit.get("distro") or ""),
                    "status": "stopped_or_unreachable",
                    "warning": "WSL distro is stopped/unreachable; start WSL and re-run `ces uninstall --purge-wsl --apply`.",
                }
            )
            continue
        distro = str(hit.get("distro") or "")
        for raw_p in hit.get("paths") or []:
            p = Path(raw_p)
            if not p.exists() and not p.is_symlink():
                continue
            try:
                # Preserve user skills/hooks/commands/agents/CLAUDE.md inside WSL .claude unless purge_all_claude_dir=True
                if p.name == ".claude" and p.is_dir() and not purge_all_claude_dir:
                    for sub_name in (*CLAUDE_ACCOUNT_AND_HISTORY_FILES, *CLAUDE_CACHE_AND_STATE_SUBDIRS):
                        if sub_name in PROTECTED_USER_ASSET_NAMES:
                            continue
                        sp = p / sub_name
                        if sp.is_symlink():
                            sp.unlink()
                            results.append({"distro": distro, "path": str(sp), "operation": "unlink_symlink"})
                        elif sp.exists():
                            entry = tx.quarantine_move(sp, scope="wsl-claude", use_os_trash=False)
                            results.append({"distro": distro, "path": str(sp), "operation": entry["operation"]})
                    for sname in ("settings.json", "settings.local.json"):
                        sf = p / sname
                        if sf.is_file():
                            rk = scrub_workspace_auth_file(sf, tx, use_os_trash=False)
                            if rk:
                                results.append({"distro": distro, "path": str(sf), "operation": "scrub_settings_auth", "removed_keys": rk})
                    continue
                if p.name == ".claude.json" and p.is_file() and not purge_all_claude_dir:
                    rk = scrub_claude_json_identity(p, tx)
                    if rk:
                        results.append({"distro": distro, "path": str(p), "operation": "scrub_identity_fields", "removed_fields": rk})
                    continue
                if p.name == ".mcp.json" and p.is_file() and not purge_all_claude_dir:
                    rk = scrub_workspace_auth_file(p, tx, use_os_trash=False)
                    if rk:
                        results.append({"distro": distro, "path": str(p), "operation": "scrub_mcp_auth", "removed_keys": rk})
                    continue
                if p.is_symlink():
                    p.unlink()
                    results.append({"distro": distro, "path": str(p), "operation": "unlink_symlink"})
                    continue
                # Never send \\wsl.localhost\ UNC paths to Windows Recycle Bin (9P share fails Recycle Bin!)
                entry = tx.quarantine_move(p, scope="wsl-claude", use_os_trash=False)
                results.append({"distro": distro, "path": str(p), "operation": entry["operation"]})
            except OSError as exc:
                results.append({"distro": distro, "path": str(p), "error": str(exc)})
    return results


def _extract_claude_config_dirs_from_env_overrides(
    overrides: Sequence[Dict[str, Any]],
) -> List[Path]:
    """Extract custom CLAUDE_CONFIG_DIR paths defined in shell profiles or Windows Registry BEFORE stripping them."""
    found: List[Path] = []
    pat = re.compile(r"CLAUDE_CONFIG_DIR\s*=\s*[\"']?([^\"'\r\n;]+)[\"']?")
    for item in overrides:
        if item.get("source") == "shell_profile" and item.get("path"):
            p = Path(str(item["path"]))
            if not p.is_file():
                continue
            try:
                for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if "CLAUDE_CONFIG_DIR" not in line or line.lstrip().startswith("#"):
                        continue
                    m = pat.search(line)
                    if m:
                        cand = Path(os.path.expandvars(os.path.expanduser(m.group(1).strip())))
                        if cand.is_dir() and cand not in found:
                            found.append(cand)
            except OSError:
                continue
        elif item.get("source") in ("win_hkcu_environment", "windows_hkcu_environment"):
            vars_list = item.get("variables") or []
            raw_v = str(item.get("claude_config_dir") or item.get("value") or "").strip()
            if not raw_v and "CLAUDE_CONFIG_DIR" in vars_list and sys.platform == "win32":
                try:
                    import winreg

                    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as ek:
                        val, _ = winreg.QueryValueEx(ek, "CLAUDE_CONFIG_DIR")
                        raw_v = str(val or "").strip()
                except OSError:
                    raw_v = ""
            if raw_v:
                cand = Path(os.path.expandvars(os.path.expanduser(raw_v)))
                if cand.is_dir() and cand not in found:
                    found.append(cand)
    return found


def _remove_native_messaging_hosts_windows(
    hosts: Sequence[Dict[str, Any]], tx: BackupTransaction, *, use_os_trash: bool = True
) -> List[Dict[str, Any]]:
    """Export .reg backup of HKCU Claude/Anthropic NativeMessagingHosts keys and remove them cleanly."""
    removed: List[Dict[str, Any]] = []
    reg_dir = tx.run_dir / "registry-backups"
    reg_dir.mkdir(parents=True, exist_ok=True)
    for idx, item in enumerate(hosts, start=1):
        loc = str(item.get("location") or "")
        name = str(item.get("name") or "")
        manifest = str(item.get("manifest_path") or "")
        if manifest and Path(manifest).is_file():
            try:
                tx.quarantine_move(Path(manifest), scope="native-messaging", use_os_trash=use_os_trash)
            except OSError as exc:
                removed.append({"manifest_path": manifest, "deleted": False, "error": str(exc)})
        if (loc.upper().startswith("HKCU:\\") or loc.upper().startswith("HKLM:\\")) and name:
            hive = "HKCU" if loc.upper().startswith("HKCU:\\") else "HKLM"
            reg_key = hive + "\\" + loc[6:] + "\\" + name
            bak_file = reg_dir / f"{idx:02d}_{hive}_{name}.reg"
            subprocess.run(["reg.exe", "export", reg_key, str(bak_file), "/y"], capture_output=True, timeout=10)
            del_res = subprocess.run(["reg.exe", "delete", reg_key, "/f"], capture_output=True, timeout=10)
            removed.append({"registry_key": reg_key, "backup_reg": str(bak_file), "deleted": del_res.returncode == 0})
    return removed


def audit_uninstall(
    *,
    home: Optional[Path] = None,
    platform_name: Optional[str] = None,
    workspace_roots: Sequence[Path] = (),
    include_browser_cookies: bool = True,
    include_antifraud_domains: bool = False,
    check_processes: bool = True,
    check_package_managers: bool = False,
    check_wsl: Optional[bool] = None,
) -> Dict[str, Any]:
    """Comprehensive read-only forensic audit of every Claude CLI, Desktop, cache, account, IDE, and browser residue."""
    explicit_home = home is not None
    home = home or Path.home()
    plat = platform_name or sys.platform
    claude_dir = resolve_claude_config_dir(home=home if explicit_home else None)
    all_claude_dirs = resolve_all_claude_config_dirs(home=home if explicit_home else None)
    claude_json = home / ".claude.json"

    paths = discover_cli_and_desktop_paths(home=home if explicit_home else None, platform_name=plat)
    p_all = platform_paths(home=home if explicit_home else None, platform_name=plat)
    proxy_log_files = [
        str(lf)
        for ldir in p_all["proxy_log_dirs"]
        if ldir.is_dir()
        for lf in sorted(list(ldir.rglob("*.log")) + list(ldir.rglob("*.txt")))
        if lf.is_file()
    ]
    ide_exts = discover_ide_claude_extensions(home=home if explicit_home else None, platform_name=plat)
    ide_vscdbs = discover_ide_state_vscdb_files(home=home if explicit_home else None, platform_name=plat)
    json_backups = discover_claude_json_backups(home=home)
    persistent_envs = audit_persistent_env_overrides(home=home, platform_name=plat)
    for hidden_cdir in _extract_claude_config_dirs_from_env_overrides(persistent_envs):
        if hidden_cdir not in all_claude_dirs:
            all_claude_dirs.append(hidden_cdir)
    cc_switch = audit_cc_switch_entries(home=home if explicit_home else None, platform_name=plat)
    workspace_hits = scan_workspace_auth_files(workspace_roots) if workspace_roots else []
    native_hosts = audit_native_messaging_hosts(home=home if explicit_home else None, platform_name=plat)
    browser_sites = audit_claude_browser_site_data(
        include_antifraud_domains=include_antifraud_domains,
        home=home if explicit_home else None,
        platform_name=plat,
    )
    browser_sql = (
        audit_browser_sqlite_traces(
            include_antifraud_domains=include_antifraud_domains,
            home=home if explicit_home else None,
            platform_name=plat,
        )
        if include_browser_cookies
        else {"profile_hit_count": 0, "total_rows": 0, "profiles": []}
    )
    os_creds = audit_os_credential_store(platform_name=plat) if check_processes else {"entry_count": 0, "target_labels": []}
    eff_check_wsl = check_processes if check_wsl is None else check_wsl
    wsl_hits = audit_wsl_claude_residues(platform_name=plat) if eff_check_wsl else []
    pkg_installs = detect_package_manager_installs() if check_package_managers else []
    os_trash = audit_os_trash_claude_residues(home=home, platform_name=plat)
    dl_installers = discover_download_claude_installers(home=home)

    iso_root = default_browser_profiles_dir(home)
    ces_browser_slots = [sub.name for sub in sorted(iso_root.iterdir()) if sub.is_dir()] if iso_root.is_dir() else []
    ident_root = default_identity_store(home)
    ces_identity_slots = [sub.name for sub in sorted(ident_root.iterdir()) if sub.is_dir()] if ident_root.is_dir() else []

    claude_subdirs_present: List[str] = []
    claude_files_present: List[str] = []
    seen_cpaths = set()
    for cdir in all_claude_dirs:
        for name in CLAUDE_CACHE_AND_STATE_SUBDIRS:
            cand = cdir / name
            if cand.exists() and str(cand) not in seen_cpaths:
                seen_cpaths.add(str(cand))
                claude_subdirs_present.append(str(cand))
        for name in CLAUDE_ACCOUNT_AND_HISTORY_FILES:
            cand = cdir / name
            if cand.exists() and str(cand) not in seen_cpaths:
                seen_cpaths.add(str(cand))
                claude_files_present.append(str(cand))
        alt_cj = cdir / ".claude.json"
        if alt_cj != claude_json and alt_cj.is_file() and str(alt_cj) not in seen_cpaths:
            seen_cpaths.add(str(alt_cj))
            claude_files_present.append(str(alt_cj))
    for extra_home_item in (home / ".ant-did", home / ".mcp-auth"):
        if extra_home_item.exists() and str(extra_home_item) not in seen_cpaths:
            seen_cpaths.add(str(extra_home_item))
            claude_files_present.append(str(extra_home_item))
    present_json_fields, parsed_cjson = inspect_claude_json_identity_fields(claude_json)
    claude_json_corrupted = claude_json.is_file() and parsed_cjson is None

    total_bytes = (
        sum(_dir_size(p) for p in paths["cli_binaries"] + paths["cli_caches"] + paths["desktop_caches"])
        + sum(e["size_bytes"] for e in ide_exts)
        + sum(_dir_size(p) for p in json_backups)
        + sum(_dir_size(Path(p)) for p in claude_subdirs_present + claude_files_present)
    )

    return {
        "mode": "audit",
        "platform": plat,
        "claude_dir": str(claude_dir),
        "all_claude_dirs": [str(d) for d in all_claude_dirs],
        "running_claude_processes": detect_running_claude_processes() if check_processes else [],
        "running_ide_processes": detect_running_ide_processes() if check_processes else [],
        "running_browser_processes": detect_running_browsers() if check_processes else {},
        "cli_binaries": [str(p) for p in paths["cli_binaries"]],
        "cli_caches": [str(p) for p in paths["cli_caches"]],
        "desktop_and_vm_caches": [str(p) for p in paths["desktop_caches"]],
        "package_manager_installs": pkg_installs,
        "claude_json_exists": claude_json.is_file(),
        "claude_json_corrupted": claude_json_corrupted,
        "claude_json_identity_fields": present_json_fields,
        "claude_json_backups": [str(p) for p in json_backups],
        "claude_cache_and_state_dirs": claude_subdirs_present,
        "claude_account_files": claude_files_present,
        "ide_extensions": ide_exts,
        "ide_state_vscdb_hits": ide_vscdbs,
        "workspace_auth_files": workspace_hits,
        "native_messaging_hosts": native_hosts,
        "cc_switch": cc_switch,
        "ces_browser_slots": ces_browser_slots,
        "ces_identity_slots": ces_identity_slots,
        "browser_site_storage": browser_sites,
        "browser_sqlite_traces": browser_sql,
        "os_credential_store": os_creds,
        "persistent_env_overrides": persistent_envs,
        "proxy_log_files": proxy_log_files,
        "wsl_residues": wsl_hits,
        "os_trash_residues": os_trash,
        "download_installers_manual_review": dl_installers,
        "estimated_reclaimable_mb": round(total_bytes / (1024 * 1024), 2),
        "manual_post_steps": [
            "CRITICAL (Post-Ban): Rotate to a BRAND-NEW static residential ISP exit IP before logging in or registering a new account (never reuse a previously banned egress IP!).",
            "Log out of all active sessions and revoke old Claude Code OAuth tokens in claude.ai Settings -> Security / Claude Code.",
            "If this physical machine suffered a severe ban, consider using a clean VM / fresh OS instance (see docs/VM_VPS_ISOLATION_GUIDE.md) plus brand-new email, phone, and payment method.",
        ],
    }


def apply_uninstall(
    *,
    backup_root: Path,
    home: Optional[Path] = None,
    platform_name: Optional[str] = None,
    workspace_roots: Sequence[Path] = (),
    purge_all_claude_dir: bool = False,
    include_browser_cookies: bool = False,
    include_antifraud_domains: bool = False,
    purge_deep_browser_caches: bool = False,
    purge_browser_slots: Sequence[str] = (),
    purge_all_browser_slots: bool = False,
    purge_identity_slots: Sequence[str] = (),
    purge_all_identity_slots: bool = False,
    purge_os_credentials: bool = False,
    purge_env_overrides: bool = False,
    purge_cc_switch: bool = False,
    purge_wsl: bool = False,
    include_proxy_logs: bool = False,
    run_pkg_uninstall: bool = False,
    use_os_trash: bool = True,
    allow_running_processes: bool = False,
) -> Dict[str, Any]:
    """Execute complete, atomic-preflight, backup-first uninstall & deep cache/account purge."""
    explicit_home = home is not None
    home = home or Path.home()
    plat = platform_name or sys.platform
    audit = audit_uninstall(
        home=home if explicit_home else None,
        platform_name=plat,
        workspace_roots=workspace_roots,
        include_browser_cookies=include_browser_cookies,
        include_antifraud_domains=include_antifraud_domains,
        check_processes=not allow_running_processes,
        check_package_managers=run_pkg_uninstall,
    )

    # PRE-FLIGHT PROCESS & LOCK CHECKS BEFORE ANY MUTATION (eliminates P0-1 locked-browser false success!)
    if not allow_running_processes:
        if audit["running_claude_processes"]:
            raise RuntimeError(
                "Stop all running Claude / Claude Desktop / node(claude-code) processes first: "
                + ", ".join(audit["running_claude_processes"])
            )
        if (audit["ide_extensions"] or audit["ide_state_vscdb_hits"]) and audit["running_ide_processes"]:
            raise RuntimeError(
                "Close IDE(s) before removing Claude Code extensions & state.vscdb entries: "
                + ", ".join(audit["running_ide_processes"])
            )
        running_br = audit.get("running_browser_processes") or {}
        sql_info = audit.get("browser_sqlite_traces") or {}
        site_info = audit.get("browser_site_storage") or {}
        if include_browser_cookies or purge_deep_browser_caches:
            active_br = [b for b, procs in sorted(running_br.items()) if procs]
            if active_br:
                raise RuntimeError(
                    "Close ALL running browser(s) (including background tray processes) BEFORE uninstall: "
                    + ", ".join(active_br)
                )
            if sql_info.get("locked_profile_count", 0) > 0:
                raise RuntimeError(
                    f"{sql_info['locked_profile_count']} browser SQLite profile(s) are locked and cannot be cleaned safely. "
                    "Close all browsers completely and retry."
                )
            if site_info.get("locked_quotamanager_count", 0) > 0:
                raise RuntimeError(
                    "Chromium WebStorage/QuotaManager DB is locked; close all browsers completely and retry."
                )

    tx = BackupTransaction(backup_root, label="ces-uninstall")
    actions: List[Dict[str, Any]] = []

    # 1. Optional package manager uninstalls (using resolved executable paths)
    if run_pkg_uninstall:
        for pkg in audit["package_manager_installs"]:
            cmd_parts = pkg.get("argv") or pkg["uninstall_cmd"].split()
            r = subprocess.run(cmd_parts, capture_output=True, text=True, timeout=90)
            actions.append({"category": "pkg-uninstall", "manager": pkg["manager"], "ok": r.returncode == 0})

    # 2. CLI binaries, CLI caches, Desktop & Cowork VM caches, .claude.json backups (per-item error tolerant)
    for cat_key in ("cli_binaries", "cli_caches", "desktop_and_vm_caches", "claude_json_backups"):
        for raw_path in audit[cat_key]:
            p = Path(raw_path)
            if p.exists():
                try:
                    entry = tx.quarantine_move(p, scope=cat_key, use_os_trash=use_os_trash)
                    actions.append({"category": cat_key, "path": str(p), "operation": entry["operation"]})
                except OSError as exc:
                    actions.append({"category": cat_key, "path": str(p), "error": str(exc)})

    # 3. Active Claude config dirs (honors BOTH CLAUDE_CONFIG_DIR and default ~/.claude!) & ~/.claude.json + ~/.ant-did
    all_claude_dirs = [Path(d) for d in audit.get("all_claude_dirs") or [audit["claude_dir"]]]
    claude_json = home / ".claude.json"
    if purge_all_claude_dir:
        if claude_json.is_file():
            entry = tx.quarantine_move(claude_json, scope="identity", use_os_trash=use_os_trash)
            actions.append({"category": "claude_json_full", "path": str(claude_json), "operation": entry["operation"]})
        for cdir in all_claude_dirs:
            if cdir.is_dir():
                entry = tx.quarantine_move(cdir, scope="claude_dir_full", use_os_trash=use_os_trash)
                actions.append({"category": "claude_dir_full", "path": str(cdir), "operation": entry["operation"]})
        for raw_path in audit["claude_account_files"]:
            p = Path(raw_path)
            if p.exists():
                entry = tx.quarantine_move(p, scope="identity", use_os_trash=use_os_trash)
                actions.append({"category": "claude_account_extra", "path": str(p), "operation": entry["operation"]})
    else:
        if audit.get("claude_json_corrupted") and claude_json.is_file():
            entry = tx.quarantine_move(claude_json, scope="identity", use_os_trash=use_os_trash)
            actions.append({"category": "claude_json_corrupted_quarantine", "path": str(claude_json), "operation": entry["operation"]})
        else:
            present_fields, data = inspect_claude_json_identity_fields(claude_json)
            if data is not None and (present_fields or isinstance(data.get("projects"), dict)):
                cleaned, removed = scrub_claude_json_fields(data)
                if removed:
                    tx.snapshot_copy(claude_json, scope="identity", note="Pre-uninstall scrub")
                    atomic_write_text(claude_json, json.dumps(cleaned, ensure_ascii=False, indent=2) + "\n")
                    actions.append({"category": "claude_json_scrub", "removed_fields": removed})
        # Scrub stale auth tokens inside BOTH settings.json and settings.local.json across all Claude dirs
        for cdir in all_claude_dirs:
            for sname in ("settings.json", "settings.local.json"):
                settings_json = cdir / sname
                if settings_json.is_file():
                    try:
                        removed_skeys = scrub_workspace_auth_file(settings_json, tx, use_os_trash=use_os_trash)
                        if removed_skeys:
                            actions.append(
                                {
                                    "category": "claude_settings_auth_scrub",
                                    "path": str(settings_json),
                                    "removed_keys": removed_skeys,
                                }
                            )
                    except Exception as exc:
                        actions.append(
                            {
                                "category": "claude_settings_auth_scrub_warning",
                                "path": str(settings_json),
                                "warning": f"Could not parse/scrub {sname}: {exc}",
                            }
                        )
        for raw_path in audit["claude_account_files"] + audit["claude_cache_and_state_dirs"]:
            p = Path(raw_path)
            if p.exists() and p.name not in PROTECTED_USER_ASSET_NAMES:
                entry = tx.quarantine_move(p, scope="claude_state", use_os_trash=use_os_trash)
                actions.append({"category": "claude_state", "path": str(p), "operation": entry["operation"]})

    # 4. IDE extensions + extensions.json + globalStorage + state.vscdb surgical SQLite secret scrub
    ext_json_touched = set()
    for ext in audit["ide_extensions"]:
        ep = Path(ext["path"])
        if ep.exists():
            entry = tx.quarantine_move(ep, scope="ide-extension", use_os_trash=use_os_trash)
            actions.append({"category": "ide-extension", "ide": ext["ide"], "kind": ext.get("kind"), "name": ext["name"], "operation": entry["operation"]})
        ejs = ext.get("extensions_json")
        if ejs and ejs not in ext_json_touched and Path(ejs).is_file():
            ext_json_touched.add(ejs)
            ejs_path = Path(ejs)
            try:
                arr = json.loads(ejs_path.read_text(encoding="utf-8-sig"))
                if isinstance(arr, list):
                    kept = [
                        row
                        for row in arr
                        if not re.match(
                            r"^anthropic\.claude",
                            str((row.get("identifier") or {}).get("id", "")),
                            re.I,
                        )
                    ]
                    if len(kept) != len(arr):
                        tx.snapshot_copy(ejs_path, scope="ide-extension", note="Pre-clean extensions.json")
                        atomic_write_text(ejs_path, json.dumps(kept, ensure_ascii=False, indent=2) + "\n")
                        actions.append(
                            {
                                "category": "ide-extensions-json",
                                "path": str(ejs_path),
                                "removed_entries": len(arr) - len(kept),
                            }
                        )
            except Exception:
                pass

    for vsc_hit in audit.get("ide_state_vscdb_hits") or []:
        vp = Path(vsc_hit["path"])
        if vp.is_file():
            vsc_res = scrub_ide_state_vscdb(vp, tx, use_os_trash=use_os_trash)
            if vsc_res.get("deleted_rows", 0) > 0:
                actions.append({"category": "ide-state-vscdb", **vsc_res})

    # 5. Workspace project-level auth token scrubbing
    for wh in audit["workspace_auth_files"]:
        wp = Path(wh["path"])
        if wp.is_file():
            removed_keys = scrub_workspace_auth_file(wp, tx, use_os_trash=use_os_trash)
            if removed_keys:
                actions.append({"category": "workspace-auth", "path": str(wp), "removed_keys": removed_keys})

    # 6. Native Messaging Hosts & Windows Claude/Anthropic HKCU app registry keys
    if audit["native_messaging_hosts"]:
        if plat == "win32":
            nmh_res = _remove_native_messaging_hosts_windows(
                audit["native_messaging_hosts"], tx, use_os_trash=use_os_trash
            )
            actions.append({"category": "native-messaging", "results": nmh_res})
        else:
            for item in audit["native_messaging_hosts"]:
                mp = Path(str(item.get("manifest_path") or ""))
                if mp.is_file():
                    try:
                        entry = tx.quarantine_move(mp, scope="native-messaging", use_os_trash=use_os_trash)
                        actions.append({"category": "native-messaging", "path": str(mp), "operation": entry["operation"]})
                    except PermissionError as exc:
                        actions.append(
                            {
                                "category": "native-messaging",
                                "path": str(mp),
                                "requires_root": True,
                                "error": str(exc),
                            }
                        )
                    except OSError as exc:
                        actions.append({"category": "native-messaging", "path": str(mp), "error": str(exc)})

    if plat == "win32" and not explicit_home and sys.platform == "win32":
        import winreg

        reg_dir = tx.run_dir / "registry-backups"
        reg_dir.mkdir(parents=True, exist_ok=True)
        static_keys = [
            r"HKCU\Software\Claude",
            r"HKCU\Software\Anthropic",
            r"HKCU\Software\AnthropicClaude",
            r"HKCU\Software\Classes\claude",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\AnthropicClaude",
        ]
        # Dynamically discover HKCU\Software\Classes\com.anthropic.* and GUID/Electron Uninstall\* keys
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Classes") as ck:
                idx = 0
                while True:
                    try:
                        subk = winreg.EnumKey(ck, idx)
                        idx += 1
                    except OSError:
                        break
                    if re.match(r"^(com\.anthropic\.|claude)", subk, re.I):
                        full_k = rf"HKCU\Software\Classes\{subk}"
                        if full_k not in static_keys:
                            static_keys.append(full_k)
        except OSError:
            pass
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall") as uk:
                idx = 0
                while True:
                    try:
                        subk = winreg.EnumKey(uk, idx)
                        idx += 1
                    except OSError:
                        break
                    matched_u = bool(re.search(r"claude|anthropic", subk, re.I))
                    if not matched_u:
                        try:
                            with winreg.OpenKey(uk, subk) as itemk:
                                for vname in ("DisplayName", "Publisher"):
                                    try:
                                        vv, _ = winreg.QueryValueEx(itemk, vname)
                                        if re.search(r"\b(claude|anthropic)\b", str(vv or ""), re.I):
                                            matched_u = True
                                            break
                                    except OSError:
                                        continue
                        except OSError:
                            pass
                    if matched_u:
                        full_k = rf"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\{subk}"
                        if full_k not in static_keys:
                            static_keys.append(full_k)
        except OSError:
            pass
        for rk_idx, rk in enumerate(static_keys, start=1):
            q = subprocess.run(["reg.exe", "query", rk], capture_output=True, timeout=6)
            if q.returncode == 0:
                safe_leaf = re.sub(r"[^A-Za-z0-9_.-]+", "_", rk.rsplit("\\", 1)[-1])[:40]
                bak = reg_dir / f"app_{rk_idx}_{safe_leaf}.reg"
                subprocess.run(["reg.exe", "export", rk, str(bak), "/y"], capture_output=True, timeout=8)
                dr = subprocess.run(["reg.exe", "delete", rk, "/f"], capture_output=True, timeout=8)
                actions.append({"category": "win-registry-app", "key": rk, "deleted": dr.returncode == 0})
        # Also remove Claude/Anthropic auto-start values from HKCU\...\Run (after exporting backup)
        try:
            run_sub = r"Software\Microsoft\Windows\CurrentVersion\Run"
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, run_sub, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE) as runk:
                to_del: List[str] = []
                idx = 0
                while True:
                    try:
                        vname, vval, _ = winreg.EnumValue(runk, idx)
                        idx += 1
                    except OSError:
                        break
                    if re.search(r"claude|anthropic", f"{vname} {vval}", re.I):
                        to_del.append(vname)
                if to_del:
                    subprocess.run(
                        ["reg.exe", "export", rf"HKCU\{run_sub}", str(reg_dir / "hkcu_run_backup.reg"), "/y"],
                        capture_output=True,
                        timeout=8,
                    )
                    for vn in to_del:
                        try:
                            winreg.DeleteValue(runk, vn)
                            actions.append({"category": "win-registry-run", "value": vn, "deleted": True})
                        except OSError:
                            actions.append({"category": "win-registry-run", "value": vn, "deleted": False})
        except OSError:
            pass

    # 7. CES identity slots, isolated browser slots, site storage & optional SQLite cookie/history scrub
    id_slots_to_purge = list(audit["ces_identity_slots"]) if purge_all_identity_slots else list(purge_identity_slots)
    for id_slot in id_slots_to_purge:
        try:
            idel = delete_identity_slot(
                id_slot, home=home, backup_root=backup_root, use_os_trash=use_os_trash
            )
            actions.append({"category": "ces-identity-slot", **idel})
        except FileNotFoundError:
            pass

    slots_to_purge = list(audit["ces_browser_slots"]) if purge_all_browser_slots else list(purge_browser_slots)
    for slot_name in slots_to_purge:
        try:
            sdel = delete_browser_slot(
                slot_name, backup_root=backup_root, home=home, use_os_trash=use_os_trash
            )
            actions.append({"category": "ces-browser-slot", **sdel})
        except FileNotFoundError:
            pass

    site_clean = clean_claude_browser_site_data(
        backup_root=backup_root,
        include_antifraud_domains=include_antifraud_domains,
        purge_deep_shared_caches=purge_deep_browser_caches,
        home=home if explicit_home else None,
        platform_name=plat,
        use_os_trash=use_os_trash,
        allow_running_browsers=allow_running_processes,
    )
    if site_clean.get("cleaned_count", 0) > 0 or site_clean.get("failed_paths"):
        actions.append(
            {
                "category": "browser-site-storage",
                "cleaned_count": site_clean["cleaned_count"],
                "failed_paths": site_clean.get("failed_paths") or [],
                "backup_dir": site_clean.get("backup_dir"),
            }
        )

    sqlite_errors: List[Dict[str, Any]] = []
    if include_browser_cookies:
        sqlite_res = clean_browser_sqlite_traces(
            backup_root=backup_root,
            include_antifraud_domains=include_antifraud_domains,
            home=home if explicit_home else None,
            platform_name=plat,
            use_os_trash=use_os_trash,
            allow_running_browsers=allow_running_processes,
        )
        sqlite_errors = list(sqlite_res.get("errors") or [])
        if sqlite_res.get("total_deleted_rows", 0) > 0 or sqlite_errors:
            actions.append(
                {
                    "category": "browser-sqlite",
                    "deleted_rows": sqlite_res["total_deleted_rows"],
                    "errors": sqlite_errors,
                    "backup_dir": sqlite_res.get("backup_dir"),
                }
            )

    wsl_unverified_distros: List[str] = []
    if purge_wsl and audit.get("wsl_residues"):
        wsl_res = purge_wsl_claude_residues(
            audit["wsl_residues"],
            tx,
            use_os_trash=use_os_trash,
            purge_all_claude_dir=purge_all_claude_dir,
        )
        wsl_unverified_distros = [
            str(r.get("distro"))
            for r in wsl_res
            if r.get("status") == "stopped_or_unreachable" and r.get("distro")
        ]
        if wsl_res:
            actions.append({"category": "wsl-claude", "results": wsl_res})

    if plat == "darwin" and not explicit_home and sys.platform == "darwin":
        for domain_id in ("com.anthropic.claudefordesktop", "com.anthropic.claude-desktop"):
            subprocess.run(["defaults", "delete", domain_id], capture_output=True, timeout=6)

    # 8. Optional OS credentials, persistent env overrides, CC-Switch & Clash proxy logs
    if purge_os_credentials:
        cred_res = purge_os_credential_store(platform_name=plat)
        actions.append({"category": "os-credentials", **cred_res})

    if purge_env_overrides and audit.get("persistent_env_overrides"):
        env_res = purge_persistent_env_overrides(audit["persistent_env_overrides"], tx)
        if env_res:
            actions.append({"category": "persistent-env-overrides", "results": env_res})

    if purge_cc_switch:
        p_all = platform_paths(home=home if explicit_home else None, platform_name=plat)
        for tp in p_all["third_party_dirs"]:
            if tp.exists():
                entry = tx.quarantine_move(tp, scope="cc-switch", use_os_trash=use_os_trash)
                actions.append({"category": "cc-switch", "path": str(tp), "operation": entry["operation"]})

    proxy_log_warnings: List[Dict[str, str]] = []
    if include_proxy_logs:
        moved_logs = 0
        for raw_lf in audit.get("proxy_log_files", []):
            lfp = Path(raw_lf)
            if lfp.is_file():
                try:
                    tx.quarantine_move(lfp, scope="proxy-logs", use_os_trash=use_os_trash)
                    moved_logs += 1
                except OSError as exc:
                    # Live Clash/Mihomo core may hold an exclusive lock on today's active .log on Windows
                    proxy_log_warnings.append({"path": str(lfp), "error": str(exc)})
        if moved_logs or proxy_log_warnings:
            actions.append(
                {
                    "category": "proxy-logs",
                    "moved_count": moved_logs,
                    "skipped_locked_count": len(proxy_log_warnings),
                }
            )

    return {
        "mode": "apply",
        "purge_all_claude_dir": purge_all_claude_dir,
        "backup_dir": str(tx.run_dir),
        "applied_count": len(actions),
        "actions": actions,
        "browser_sqlite_errors": sqlite_errors,
        "wsl_unverified_distros": wsl_unverified_distros,
        "proxy_log_warnings": proxy_log_warnings,
        "manual_post_steps": audit["manual_post_steps"],
    }
