"""Command-line interface for claude-env-shield v1.5.3."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import List, Optional

import yaml

from . import __version__
from .align import align_os_locale, align_os_timezone, inspect_claude_cli, sync_os_clock_via_http
from .app_direct import (
    AppDirectPolicy,
    recompute_block_prefixes_for_policy,
    verify_trusted_binaries,
)
from .app_direct_learner import (
    APP_DIRECT_PRESETS,
    APP_DIRECT_PRESET_ALIASES,
    audit_conflicting_domestic_apps,
    audit_installed_domestic_apps,
    init_app_direct_policy,
    resolve_preset_process_names,
    run_learning_cycle,
    run_learning_daemon,
)
from .backup import atomic_write_text, list_backup_runs, purge_backup_runs, restore_from_manifest
from .ban_ledger import (
    load_ban_ledger,
    record_ban_event,
    run_preflight_gate,
    run_reset_wizard,
)
from .browser_ops import (
    align_browser_languages,
    audit_claude_browser_site_data,
    clean_claude_browser_site_data,
    delete_browser_slot,
    launch_isolated_browser,
)
from .browser_sqlite import audit_browser_sqlite_traces, clean_browser_sqlite_traces
from .cage_bridge import (
    build_cage_install_plan,
    detect_cage,
    inspect_cage_live,
    install_cage_plugin,
    sync_proxy_to_cage,
)
from .clash_patcher import hot_harden_clash_verge
from .cleanup import apply_cleanup, audit_environment
from .env_check import run_doctor
from .guard_config import build_guard_plan, build_js_override_wrapper
from .identity import (
    delete_identity_slot,
    list_identity_slots,
    save_identity_slot,
    switch_identity_slot,
)
from .manual_gen import write_manual_html
from .models import VALID_CLEANUP_SCOPES
from .privacy import (
    apply_claude_permissions_deny,
    apply_privacy_flags,
    audit_claude_permissions_deny,
    audit_privacy_flags,
    disable_os_location_services,
    inspect_os_location_services,
)
from .probes import probe_egress_metadata, run_network_probes
from .redaction import redact_structure
from .sessions import list_sessions, prune_sessions
from .triage import triage_error
from .uninstaller import apply_uninstall, audit_uninstall
from .user_config import (
    build_savable_init_config,
    default_user_config,
    default_user_config_path,
    load_user_config,
    resolve_runtime_context,
    save_user_config,
)
from .web_ui import start_dashboard_server


def _print_json(data: object, *, redact: bool = True) -> None:
    payload = redact_structure(data) if redact else data
    print(json.dumps(payload, ensure_ascii=False, indent=2))


def _parse_scopes(raw: Optional[str]) -> List[str]:
    if not raw or raw.strip().lower() == "all":
        return list(VALID_CLEANUP_SCOPES)
    return [s.strip() for s in raw.split(",") if s.strip()]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="claude-env-shield",
        description=(
            "Cross-platform local environment hygiene, identity slot switching, "
            "fail-closed egress guard, and WebRTC/IPv6 leak verification toolkit for Claude & Claude Code."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # audit
    p_audit = sub.add_parser("audit", help="Read-only audit of local Claude/environment residue.")
    p_audit.add_argument(
        "--scopes",
        default="all",
        help=f"Comma-separated scopes ({','.join(VALID_CLEANUP_SCOPES)}) or 'all'.",
    )

    # clean
    p_clean = sub.add_parser(
        "clean",
        help="Backup-first, recycle-bin-only cleanup (dry-run unless --apply is passed).",
    )
    p_clean.add_argument(
        "--scopes",
        default="identity,telemetry,sessions",
        help=f"Comma-separated scopes ({','.join(VALID_CLEANUP_SCOPES)}).",
    )
    p_clean.add_argument("--apply", action="store_true", help="Execute backup + quarantine/recycle.")
    p_clean.add_argument(
        "--backup-dir",
        default=str(Path.home() / ".ces-backups"),
        help="Directory to store timestamped backup manifests.",
    )
    p_clean.add_argument("--no-trash", action="store_true", help="Quarantine in backup dir instead of OS Trash.")

    # restore & backups hygiene
    p_restore = sub.add_parser("restore", help="Restore files from a cleanup backup manifest.")
    p_restore.add_argument("--manifest", required=True, help="Path to manifest.json in a backup folder.")

    p_bak = sub.add_parser("backups", help="List or purge plaintext ~/.ces-backups run folders after post-ban verification.")
    bak_sub = p_bak.add_subparsers(dest="bak_command", required=True)
    p_bak_list = bak_sub.add_parser("list", help="List backup folders and disk usage.")
    p_bak_list.add_argument("--backup-dir", default=str(Path.home() / ".ces-backups"))
    p_bak_purge = bak_sub.add_parser("purge", help="Remove old backup folders (Recycle Bin by default, or --shred permanently).")
    p_bak_purge.add_argument("--backup-dir", default=str(Path.home() / ".ces-backups"))
    p_bak_purge.add_argument("--shred", action="store_true", help="Permanently delete backup runs instead of moving to OS Trash.")
    p_bak_purge.add_argument("--apply", action="store_true")

    # init / config (zero-hardcoding auto-discovery & local redacted preferences)
    p_init = sub.add_parser(
        "init",
        help="Auto-discover local proxy client, Clash groups/ports, and optional exit timezone -> ~/.ces-state/config.json.",
    )
    p_init.add_argument("--clash-dir", default=None, help="Override Clash/Mihomo config directory.")
    p_init.add_argument("--proxy-mode", default=None, choices=["auto", "clash-verge", "mihomo", "external-proxy", "vpn", "none"])
    p_init.add_argument("--firewall-mode", default=None, choices=["auto", "strict", "advisory", "off"])
    p_init.add_argument("--proxy-url", default=None, help="Explicit proxy URL (or 'direct' for transparent VPN).")
    p_init.add_argument("--residential-group", default=None, help="Explicit residential exit proxy-group name.")
    p_init.add_argument("--upstream-group", default=None, help="Explicit upstream relay proxy-group name.")
    p_init.add_argument("--expected-lang", default=None, help="Optional target locale (e.g. en-US, en-GB, ja-JP).")
    p_init.add_argument("--expected-tz", default=None, help="Optional target timezone (e.g. America/New_York, Europe/London).")
    p_init.add_argument(
        "--app-direct-presets",
        default=None,
        help="Optional comma-separated App-Direct presets/groups to persist (e.g. cn-common, china-apps, uuremote,wechat).",
    )
    p_init.add_argument(
        "--app-direct-extra-exe",
        action="append",
        default=None,
        help="Optional extra domestic/remote-control exe name(s) to persist for App-Direct (repeatable).",
    )
    p_init.add_argument("--detect-exit-tz", action="store_true", help="Probe exit IP metadata to detect expected_tz.")
    p_init.add_argument("--save", action="store_true", help="Persist discovered settings to ~/.ces-state/config.json.")

    p_cfg = sub.add_parser("config", help="Inspect or update ~/.ces-state/config.json preferences.")
    cfg_sub = p_cfg.add_subparsers(dest="cfg_command", required=True)
    cfg_sub.add_parser("show", help="Show resolved runtime context and saved user config.")
    p_cfg_set = cfg_sub.add_parser("set", help="Set a non-sensitive key in ~/.ces-state/config.json (e.g. app_direct_presets cn-common).")
    p_cfg_set.add_argument("key", help="Config key name.")
    p_cfg_set.add_argument("value", help="Value (comma-separated for list keys like app_direct_presets / app_direct_extra_exes; '' to clear).")

    # doctor
    p_doc = sub.add_parser("doctor", help="Read-only OS, browser, proxy/Clash drift, privacy & 0-100 health score.")
    p_doc.add_argument("--expected-lang", default=None, help="Optional expected OS/browser language tag (e.g. en-US, en-GB).")
    p_doc.add_argument("--expected-tz", default=None, help="Optional expected timezone name/substring (defaults to exit IP when probing).")
    p_doc.add_argument("--proxy-mode", default=None, choices=["auto", "clash-verge", "mihomo", "external-proxy", "vpn", "none"])
    p_doc.add_argument("--clash-dir", default=None, help="Override Clash/Mihomo runtime directory.")
    p_doc.add_argument("--residential-group", default=None, help="Name of residential proxy group (default: auto-discover).")
    p_doc.add_argument("--listener-port", type=int, default=None, help="Expected dedicated residential listener port (default: auto).")
    p_doc.add_argument("--run-probes", action="store_true", help="Also run HTTP proxy, STUN UDP, ASN, and IPv6 probes.")
    p_doc.add_argument("--proxy-url", default=None, help="Local proxy URL for probes (or 'direct' for VPN; default: auto).")
    p_doc.add_argument("--skip-clash", action="store_true", help="Skip Clash/Mihomo YAML inspection (hygiene-only / non-Clash mode).")
    p_doc.add_argument("--skip-firewall", action="store_true", help="Skip OS kill-switch firewall check.")
    p_doc.add_argument("--skip-residue-check", action="store_true", help="Skip checking local Claude residue files in score.")
    p_doc.add_argument("--target-slot", default=None, help="Isolated browser slot name (demotes daily host Chrome zh prefs to 0-pt note when slot is clean).")
    p_doc.add_argument("--mode", dest="isolation_mode", default="host", choices=["auto", "host", "cage"], help="Isolation mode: host (default), cage (Claude Cage VM dual-engine), or auto.")

    # probe
    p_probe = sub.add_parser("probe", help="Run privacy-safe HTTP/SOCKS5 proxy (or direct VPN), STUN UDP, DNS leak, QUIC, ASN, API, and IPv6 probes.")
    p_probe.add_argument("--proxy-url", default=None, help="Local proxy URL (or 'direct' for transparent VPN; default: auto).")
    p_probe.add_argument("--skip-ipv6", action="store_true", help="Skip direct public IPv6 probe.")
    p_probe.add_argument("--skip-metadata", action="store_true", help="Skip ASN/geo metadata lookup.")
    p_probe.add_argument("--skip-anthropic", action="store_true", help="Skip Anthropic endpoint reachability check.")
    p_probe.add_argument("--skip-dns-quic", action="store_true", help="Skip DNS leak & QUIC UDP/443 checks.")
    p_probe.add_argument("--check-direct-ipv4", action="store_true", help="Also run non-proxied direct IPv4 bypass check.")

    # triage
    p_triage = sub.add_parser("triage", help="Diagnose HTTP 401/403/429/529 errors with ranked root causes.")
    p_triage.add_argument("--code", type=int, required=True, choices=[401, 403, 429, 529], help="HTTP status code.")
    p_triage.add_argument("--run-probes", action="store_true", help="Include live network/ASN/IPv6 probes.")
    p_triage.add_argument("--proxy-url", default=None, help="Local proxy URL (default: auto).")

    # identity slots
    p_id = sub.add_parser("identity", help="Save, list, switch, or delete isolated local Claude identity slots.")
    id_sub = p_id.add_subparsers(dest="id_command", required=True)
    p_id_save = id_sub.add_parser("save", help="Save current local Claude identity into a named slot.")
    p_id_save.add_argument("slot", help="Slot name (e.g. slot-a).")
    p_id_save.add_argument("--include-sessions", action="store_true", help="Also snapshot ~/.claude/projects.")
    p_id_save.add_argument("--overwrite", action="store_true", help="Overwrite existing slot.")
    id_sub.add_parser("list", help="List saved identity slots.")
    p_id_sw = id_sub.add_parser("switch", help="Backup current state and switch to a saved slot.")
    p_id_sw.add_argument("slot", help="Target slot name.")
    p_id_sw.add_argument("--apply", action="store_true", help="Confirm switching identity.")
    p_id_del = id_sub.add_parser("delete", help="Move a saved slot to backup/Recycle Bin.")
    p_id_del.add_argument("slot", help="Slot name to delete.")
    p_id_del.add_argument("--apply", action="store_true", help="Confirm deletion.")

    # browser isolation & Claude site cleanup
    p_br = sub.add_parser("browser", help="Launch isolated browser profiles or clean Claude-only site storage.")
    br_sub = p_br.add_subparsers(dest="br_command", required=True)
    p_br_launch = br_sub.add_parser("launch", help="Launch native Chrome, Edge, or Firefox with an isolated profile directory.")
    p_br_launch.add_argument("--slot", required=True, help="Isolated browser profile slot name.")
    p_br_launch.add_argument("--browser", default="chrome", choices=["chrome", "edge", "firefox"], help="Browser engine to launch (use firefox if Chromium hits Sift/hCaptcha 403s).")
    p_br_launch.add_argument("--proxy-url", default=None, help="Proxy URL to pin (default: auto; pass '' for direct/VPN).")
    p_br_launch.add_argument("--lang", default=None, help="Language tag (e.g. en-US, en-GB; default: config or en-US).")
    p_br_launch.add_argument("--tz", default=None, help="Optional IANA timezone injected via TZ env on Linux/Unix.")
    p_br_launch.add_argument("--url", default="https://claude.ai", help="Initial URL.")
    p_br_launch.add_argument(
        "--force-webrtc-proxy-policy",
        action="store_true",
        help="Add --force-webrtc-ip-handling-policy=disable_non_proxied_udp (now enabled by default whenever a proxy is active).",
    )
    p_br_launch.add_argument(
        "--allow-non-proxied-webrtc-udp",
        action="store_true",
        help="Opt out of default --force-webrtc-ip-handling-policy=disable_non_proxied_udp when using a proxy.",
    )
    p_br_launch.add_argument("--allow-banned-slot", action="store_true", help="Override ban-ledger check (NOT recommended).")
    p_br_launch.add_argument("--allow-tz-mismatch", action="store_true", help="Allow launch on Windows/macOS even when OS timezone differs from target TZ.")
    p_br_launch.add_argument("--skip-egress-check", action="store_true", help="Skip live pre-launch egress ban-ledger & geo check.")
    p_br_launch.add_argument("--dry-run", action="store_true", help="Preview launch command without starting.")
    p_br_del = br_sub.add_parser("delete-slot", help="Backup & recycle an isolated CES browser slot.")
    p_br_del.add_argument("slot", help="Browser slot name to delete.")
    p_br_del.add_argument("--apply", action="store_true")
    p_br_del.add_argument("--backup-dir", default=str(Path.home() / ".ces-backups"))
    p_br_del.add_argument("--no-trash", action="store_true")
    p_br_as = br_sub.add_parser("audit-sites", help="Audit browser storage folders scoped to claude.ai / anthropic.com.")
    p_br_as.add_argument("--include-antifraud-domains", action="store_true")
    p_br_clean = br_sub.add_parser("clean-sites", help="Backup & recycle ONLY Claude/Anthropic site storage.")
    p_br_clean.add_argument("--apply", action="store_true", help="Actually move matched storage folders.")
    p_br_clean.add_argument("--include-antifraud-domains", action="store_true", help="Also target Stripe/Cloudflare/hCaptcha storage.")
    p_br_clean.add_argument("--purge-deep-browser-caches", action="store_true", help="Also recycle shared Local Storage/Session Storage/Service Worker/HSTS/Cache.")
    p_br_clean.add_argument("--backup-dir", default=str(Path.home() / ".ces-backups"))
    p_br_clean.add_argument("--no-trash", action="store_true")
    p_br_ac = br_sub.add_parser("audit-cookies", help="Read-only SQLite audit of Claude cookies, history, and favicons.")
    p_br_ac.add_argument("--include-antifraud-domains", action="store_true")
    p_br_sql = br_sub.add_parser(
        "clean-cookies",
        help="Surgically remove ONLY Claude/Anthropic SQLite cookies & history (with non-Claude SHA-256 proof).",
    )
    p_br_sql.add_argument("--apply", action="store_true", help="Execute surgical SQLite cleanup (browsers must be closed).")
    p_br_sql.add_argument("--include-antifraud-domains", action="store_true", help="Also scrub Stripe/Cloudflare/hCaptcha rows.")
    p_br_sql.add_argument("--backup-dir", default=str(Path.home() / ".ces-backups"))
    p_br_sql.add_argument("--no-trash", action="store_true")
    p_br_lang = br_sub.add_parser(
        "align-lang",
        help="Audit or align language to English (or target BCP-47) across ALL browsers (Chrome, Edge, Firefox, Brave, Vivaldi, Opera, Arc, Chromium, CES slots).",
    )
    p_br_lang.add_argument("--lang", default="en-US", help="Target BCP-47 language tag (default: en-US).")
    p_br_lang.add_argument(
        "--browser",
        default="all",
        choices=["all", "chrome", "edge", "firefox", "brave", "vivaldi", "opera", "arc", "chromium", "slots"],
        help="Target browser family (default: all).",
    )
    p_br_lang.add_argument("--skip-running", action="store_true", help="Skip currently open browsers instead of failing, aligning all closed browsers immediately.")
    p_br_lang.add_argument("--backup-dir", default=str(Path.home() / ".ces-backups"))
    p_br_lang.add_argument("--apply", action="store_true", help="Apply language alignment (browsers should be closed).")

    # ban-ledger, preflight hard gate, and post-ban reset-wizard
    p_br_rec = sub.add_parser("ban-record", help="Record a banned egress IP hash / browser / identity slot into redacted ban-ledger.json.")
    p_br_rec.add_argument("--proxy-url", default=None, help="Probe this proxy to record its egress SHA-256 (default: auto).")
    p_br_rec.add_argument("--egress-hash", default=None, help="Explicit egress SHA-256 hash (skips live probe).")
    p_br_rec.add_argument("--slot", default=None, help="Isolated browser slot name to mark banned.")
    p_br_rec.add_argument("--identity-slot", default=None, help="Local CES identity slot name to mark banned.")
    p_br_rec.add_argument("--skip-egress", action="store_true", help="Skip probing exit IP when only recording slot(s).")
    p_br_rec.add_argument("--note", default="", help="Optional redacted note.")
    sub.add_parser("ban-list", help="Inspect redacted ban-ledger.json entries.")

    p_pre = sub.add_parser("preflight", help="Hard pre-registration/pre-login readiness gate (residues + firewall + probes + ban-ledger).")
    p_pre.add_argument("--target-slot", default=None, help="Candidate isolated browser slot name to validate.")
    p_pre.add_argument("--proxy-mode", default=None, choices=["auto", "clash-verge", "mihomo", "external-proxy", "vpn", "none"])
    p_pre.add_argument("--firewall-mode", default=None, choices=["auto", "strict", "advisory", "off"])
    p_pre.add_argument("--proxy-url", default=None, help="Local proxy URL (or 'direct' for VPN; default: auto).")
    p_pre.add_argument("--clash-dir", default=None, help="Override Clash/Mihomo directory.")
    p_pre.add_argument("--residential-group", default=None, help="Residential proxy group (default: auto-discover).")
    p_pre.add_argument("--listener-port", type=int, default=None, help="Expected Clash listener port (default: auto).")
    p_pre.add_argument("--expected-lang", default=None, help="Optional expected language tag.")
    p_pre.add_argument("--expected-tz", default=None, help="Optional expected timezone (defaults to exit IP when probing).")
    p_pre.add_argument("--skip-clash", action="store_true", help="Skip Clash YAML validation (non-Clash users).")
    p_pre.add_argument("--skip-firewall", action="store_true", help="Skip OS kill-switch firewall validation.")
    p_pre.add_argument("--allow-tz-mismatch", action="store_true", help="Treat OS-vs-exit timezone mismatch as warning on Windows/macOS.")
    p_pre.add_argument("--allow-location-enabled", action="store_true", help="Treat enabled OS Location Services as warning instead of blocker.")
    p_pre.add_argument("--allow-plaintext-backups", action="store_true", help="Treat unpurged ~/.ces-backups folders as warning instead of blocker.")
    p_pre.add_argument("--ignore-stopped-wsl", action="store_true", help="Treat stopped/unreachable WSL distros as warning instead of blocker.")
    p_pre.add_argument("--skip-probes", action="store_true")
    p_pre.add_argument("--allow-offline", action="store_true", help="Allow ready=true when --skip-probes is set (NOT recommended).")
    p_pre.add_argument("--bind-slot", action="store_true", help="Bind --target-slot to current exit IP hash when preflight passes.")
    p_pre.add_argument("--mode", dest="isolation_mode", default="host", choices=["host", "cage"], help="Isolation mode: host (default) or cage (Claude Cage VM cross-boundary gate).")

    p_rw = sub.add_parser("reset-wizard", help="Single-command post-ban reset: record ban -> deep wipe all traces -> reseed telemetry opt-out.")
    p_rw.add_argument("--banned-slot", default=None, help="Isolated browser slot to record & recycle.")
    p_rw.add_argument("--banned-identity-slot", default=None, help="Saved ~/.ces-identities slot to record & recycle.")
    p_rw.add_argument("--proxy-url", default=None, help="Proxy URL to record banned exit IP hash (default: auto).")
    p_rw.add_argument("--purge-all-claude-dir", action="store_true")
    p_rw.add_argument("--purge-deep-browser-caches", action="store_true", default=True, help="Clean shared browser Local/Session Storage, Service Workers & caches (default: enabled).")
    p_rw.add_argument("--no-purge-deep-browser-caches", action="store_true", help="Keep shared browser Local/Session Storage & caches.")
    p_rw.add_argument("--purge-all-browser-slots", action="store_true", help="Recycle ALL isolated CES browser slots.")
    p_rw.add_argument("--no-purge-wsl", action="store_true", help="Skip purging Windows WSL Claude residues.")
    p_rw.add_argument("--run-pkg-uninstall", action="store_true", help="Also uninstall detected npm/bun/winget/brew Claude packages.")
    p_rw.add_argument("--scan-workspace", action="append", default=[])
    p_rw.add_argument("--skip-mark-egress", action="store_true", help="Do not probe/record current egress IP hash.")
    p_rw.add_argument("--backup-dir", default=str(Path.home() / ".ces-backups"))
    p_rw.add_argument("--no-trash", action="store_true")
    p_rw.add_argument("--mode", dest="isolation_mode", default="host", choices=["host", "cage"], help="Reset mode: host (default) or cage (cleans host traces + preserves ~/.claude-cage + guides Cage machine reset).")
    p_rw.add_argument("--apply", action="store_true", help="Execute full post-ban wipe (dry-run without --apply).")

    # forensic deep uninstall
    p_uninst = sub.add_parser(
        "uninstall",
        help="Forensic backup-first Claude CLI & Desktop uninstaller (dry-run unless --apply).",
    )
    p_uninst.add_argument("--apply", action="store_true", help="Execute backup + Recycle Bin removal.")
    p_uninst.add_argument(
        "--purge-all-claude-dir",
        action="store_true",
        help="Move entire ~/.claude and ~/.claude.json to backup/Recycle Bin (default preserves skills/hooks/mcp).",
    )
    p_uninst.add_argument(
        "--include-browser-cookies",
        action="store_true",
        help="Also surgically remove Claude/Anthropic SQLite cookies, history & favicons (browsers must be closed).",
    )
    p_uninst.add_argument(
        "--include-antifraud-domains",
        action="store_true",
        help="Also clean Stripe/Cloudflare/hCaptcha browser storage & SQLite traces.",
    )
    p_uninst.add_argument(
        "--purge-deep-browser-caches",
        action="store_true",
        help="Also recycle shared Chromium Local Storage/Session Storage/Service Worker/HSTS/Cache.",
    )
    p_uninst.add_argument(
        "--purge-browser-slot",
        action="append",
        default=[],
        help="Isolated CES browser slot name(s) to recycle (repeatable).",
    )
    p_uninst.add_argument(
        "--purge-all-browser-slots",
        action="store_true",
        help="Recycle all isolated CES browser slots under ~/.ces-browser-profiles.",
    )
    p_uninst.add_argument(
        "--purge-os-credentials",
        action="store_true",
        help="Also remove verified Claude/Anthropic entries from Windows Credential Manager / macOS Keychain / Linux secret-tool.",
    )
    p_uninst.add_argument(
        "--purge-env-overrides",
        action="store_true",
        help="Back up & strip persistent ANTHROPIC_*/CLAUDE_* overrides from shell profiles and Windows HKCU\\Environment.",
    )
    p_uninst.add_argument(
        "--purge-cc-switch",
        action="store_true",
        help="Back up & recycle CC-Switch configuration directories.",
    )
    p_uninst.add_argument(
        "--purge-wsl",
        action="store_true",
        help="On Windows, also back up & quarantine Claude config residues inside installed WSL distros.",
    )
    p_uninst.add_argument(
        "--include-proxy-logs",
        action="store_true",
        help="Also backup & recycle Clash/Mihomo log files containing historical IP traces.",
    )
    p_uninst.add_argument(
        "--scan-workspace",
        action="append",
        default=[],
        help="Workspace root(s) to scan & scrub project .claude/settings*.json auth tokens (repeatable).",
    )
    p_uninst.add_argument(
        "--run-pkg-uninstall",
        action="store_true",
        help="Also invoke npm/bun/brew uninstall commands when detected.",
    )
    p_uninst.add_argument("--backup-dir", default=str(Path.home() / ".ces-backups"))
    p_uninst.add_argument("--no-trash", action="store_true")

    # granular sessions explorer & pruner
    p_sess = sub.add_parser("sessions", help="Inspect or selectively prune ~/.claude/projects transcripts.")
    sess_sub = p_sess.add_subparsers(dest="sess_command", required=True)
    p_sl = sess_sub.add_parser("list", help="List session transcripts per project with size & UUID marker count.")
    p_sl.add_argument("--sort", default="size", choices=["size", "age"])
    p_sp = sess_sub.add_parser("prune", help="Selectively prune stale/large transcripts (dry-run unless --apply).")
    p_sp.add_argument("--older-than-days", type=float, default=None)
    p_sp.add_argument("--min-size-mb", type=float, default=None)
    p_sp.add_argument("--project", default=None, help="Substring match on project folder name.")
    p_sp.add_argument("--apply", action="store_true")
    p_sp.add_argument("--backup-dir", default=str(Path.home() / ".ces-backups"))
    p_sp.add_argument("--no-trash", action="store_true")

    # privacy / telemetry opt-out / location disable / Claude permissions.deny isolation
    p_priv = sub.add_parser("privacy", help="Audit or apply Claude Code telemetry opt-out, directory isolation, and OS location disable.")
    priv_sub = p_priv.add_subparsers(dest="priv_command", required=True)
    priv_sub.add_parser("audit", help="Check official telemetry opt-out flags, permissions.deny isolation, and OS Location Services.")
    p_priv_apply = priv_sub.add_parser("apply", help="Write official opt-out flags + permissions.deny directory isolation into ~/.claude/settings.json.")
    p_priv_apply.add_argument("--proxy-url", default=None, help="Optionally also pin HTTPS_PROXY/HTTP_PROXY in settings.json.")
    p_priv_apply.add_argument("--no-isolate-dirs", action="store_true", help="Skip merging recommended permissions.deny directory isolation rules.")
    p_priv_apply.add_argument("--extra-deny", action="append", default=[], help="Additional Claude Code permissions.deny rule(s) to merge (repeatable).")
    p_priv_iso = priv_sub.add_parser("isolate-dirs", help="Audit or apply Claude Code permissions.deny rules blocking domestic app & sensitive directories.")
    p_priv_iso.add_argument("--extra-deny", action="append", default=[], help="Additional permissions.deny rule(s) to add (repeatable).")
    p_priv_iso.add_argument("--apply", action="store_true", help="Write merged permissions.deny rules into ~/.claude/settings.json.")
    p_priv_loc = priv_sub.add_parser("disable-location", help="Check or disable OS physical Location Services (prevents Wi-Fi BSSID coordinate leaks).")
    p_priv_loc.add_argument("--apply", action="store_true", help="Apply OS Location Services disable (Administrator PowerShell on Windows).")

    # OS timezone, safe Plan-A regional locale & zero-NTP HTTP clock align
    p_align = sub.add_parser("align", help="Preview or apply OS timezone, safe Plan-A locale, and zero-NTP HTTP clock alignment.")
    p_align.add_argument("--tz", default=None, help="Target timezone (IANA name like Europe/London, Asia/Tokyo, or Windows tzutil ID).")
    p_align.add_argument("--from-proxy", action="store_true", help="Auto-detect target IANA timezone (and optional locale) from your current exit IP.")
    p_align.add_argument("--locale", default=None, help="Safe Plan-A OS regional format & home location target (e.g. en-US; never mutates Windows SystemLocale).")
    p_align.add_argument("--sync-clock", action="store_true", help="Calibrate OS UTC system clock via HTTP/HTTPS Date headers (zero UDP/123 NTP required).")
    p_align.add_argument("--proxy-url", default=None, help="Proxy URL used with --from-proxy / --sync-clock (default: auto).")
    p_align.add_argument("--apply", action="store_true", help="Apply timezone/locale/clock changes.")

    sub.add_parser("cli-check", help="Inspect Claude Code CLI binary, install method, version, and active proxy env.")

    # guard-plan
    p_guard = sub.add_parser(
        "guard-plan",
        help="Generate fail-closed Clash config, physical-NIC CIDR block list, and JS override snippet.",
    )
    p_guard.add_argument("--clash-yaml", required=True, help="Path to source Clash YAML file.")
    p_guard.add_argument("--out-dir", required=True, help="Directory to write generated plan & private files.")
    p_guard.add_argument("--residential-group", default="auto", help="Residential group name (default: auto-infer from YAML).")
    p_guard.add_argument("--upstream-group", default="auto", help="Upstream relay group name (default: auto-infer).")
    p_guard.add_argument("--single-hop", action="store_true", help="Explicit single-hop residential mode (no upstream relay group).")
    p_guard.add_argument("--management-ip", action="append", default=[])
    p_guard.add_argument("--app-direct-policy", default=None)
    p_guard.add_argument("--resolve-domain-hops", action="store_true", help="Resolve domain-based first-hop proxies to current IPv4 A records.")
    p_guard.add_argument("--no-auto-route", action="store_true")

    # clash-harden (zero-manual-step active JS/YAML patcher & hot-reloader)
    p_ch = sub.add_parser(
        "clash-harden",
        help="Auto-discover active Clash/Mihomo JS/YAML, inject fail-closed + PROCESS-PATH rules, and hot-reload.",
    )
    p_ch.add_argument("--clash-dir", default=None, help="Override Clash/Mihomo directory.")
    p_ch.add_argument("--residential-group", default=None, help="Residential group name (default: auto-discover).")
    p_ch.add_argument("--upstream-group", default=None, help="Upstream relay group name (default: auto-discover).")
    p_ch.add_argument("--single-hop", action="store_true", help="Explicit single-hop residential mode (pins DoH to residential group).")
    p_ch.add_argument("--management-ip", action="append", default=[])
    p_ch.add_argument("--app-direct-policy", default=None, help="Optional AppDirectPolicy JSON for PROCESS-PATH rules.")
    p_ch.add_argument("--no-auto-route", action="store_true")
    p_ch.add_argument(
        "--no-cn-direct",
        action="store_true",
        help="Skip auto-injecting GEOSITE,cn / DOMAIN-SUFFIX,cn / GEOIP,CN DIRECT rules even when local geo DBs exist.",
    )
    p_ch.add_argument(
        "--strict-rewrite-custom-direct",
        action="store_true",
        help="Rewrite custom user domestic DOMAIN-SUFFIX / PROCESS-NAME DIRECT rules to residential group (default preserves safe non-sensitive domestic DIRECT rules).",
    )
    p_ch.add_argument("--listener-port", type=int, default=None, help="Dedicated loopback residential mixed port (default: auto or 7898).")
    p_ch.add_argument("--mixed-port", type=int, default=None, help="Override Clash main mixed-port (use a non-default high port like 18523 to avoid port-7890 scanning).")
    p_ch.add_argument(
        "--randomize-ports",
        action="store_true",
        help="Automatically assign unused non-default high ports (18000-48999) for mixed-port and residential listener, avoiding well-known proxy ports (7890/1080/10808/7897/7898) and updating Claude proxy settings.",
    )
    p_ch.add_argument(
        "--randomize-listener-port",
        action="store_true",
        help="Randomize ONLY the dedicated residential listener port (18000-48999) while preserving your existing mixed-port/system proxy, and sync Claude/CES proxy settings.",
    )
    p_ch.add_argument("--resolve-domain-hops", action="store_true", help="Resolve domain-based first-hop proxies into pinned hosts: mappings.")
    p_ch.add_argument("--hosts-from-plan", default=None, help="Reuse pre-resolved first-hops.private.json (or guard-plan dir) to avoid split DNS drift.")
    p_ch.add_argument("--no-reload", action="store_true", help="Skip Mihomo API hot-reload after writing.")
    p_ch.add_argument(
        "--skip-connectivity-check",
        action="store_true",
        help="Skip post-reload live proxy connectivity self-check & automatic rollback.",
    )
    p_ch.add_argument("--backup-dir", default=str(Path.home() / ".ces-backups"))
    p_ch.add_argument("--apply", action="store_true", help="Execute backup + patch + hot-reload.")

    # app-direct
    p_ad = sub.add_parser("app-direct", help="Discover, verify, learn, and compute blocks for signed App-Direct apps.")
    ad_sub = p_ad.add_subparsers(dest="ad_command", required=True)
    p_ad_init = ad_sub.add_parser(
        "init",
        help=(
            f"Auto-discover installed apps from opt-in presets/groups "
            f"({','.join(sorted(set(APP_DIRECT_PRESETS) | set(APP_DIRECT_PRESET_ALIASES)))}) and pin SHA-256."
        ),
    )
    p_ad_init.add_argument("--presets", default="", help="Comma-separated opt-in app presets or groups (e.g. cn-common, uuremote,wechat).")
    p_ad_init.add_argument("--extra-exe", action="append", default=[], help="Additional exe name(s) to discover (browsers/Claude forbidden).")
    p_ad_init.add_argument("--auto-detect-remote", action="store_true", help="Automatically include any currently running remote-control software.")
    p_ad_init.add_argument("--seed-from-runtime-yaml", default=None, help="Optional live Clash runtime YAML to pre-seed active TCP/UDP endpoints.")
    p_ad_init.add_argument("--policy", required=True, help="Output AppDirectPolicy JSON path.")
    ad_sub.add_parser("audit", help="Scan installed domestic apps missing from App-Direct & detect conflicting accelerators/browsers.")
    p_ad_ver = ad_sub.add_parser("verify", help="Verify SHA-256 hashes of all pinned trusted binaries.")
    p_ad_ver.add_argument("--policy", required=True)
    p_ad_blk = ad_sub.add_parser("compute-blocks", help="Recompute physical-NIC block prefixes for policy.")
    p_ad_blk.add_argument("--policy", required=True)
    p_ad_blk.add_argument("--first-hop", action="append", required=True)
    p_ad_blk.add_argument("--management-ip", action="append", default=[])
    p_ad_learn = ad_sub.add_parser("learn", help="Run real-time App-Direct learner against live Mihomo controller.")
    p_ad_learn.add_argument("--policy", required=True)
    p_ad_learn.add_argument("--runtime-yaml", required=True)
    p_ad_learn.add_argument("--first-hop", action="append", required=True)
    p_ad_learn.add_argument("--management-ip", action="append", default=[])
    p_ad_learn.add_argument("--core-exe", default=None, help="Full path to Mihomo exe (required with --apply-firewall).")
    p_ad_learn.add_argument("--tun-interface", default="Meta", help="TUN adapter alias (default: Meta).")
    p_ad_learn.add_argument("--status-file", default=None, help="Optional path to write redacted status.json.")
    p_ad_learn.add_argument("--apply-firewall", action="store_true", help="Sync newly learned /32 tuples to Windows Firewall.")
    p_ad_learn.add_argument("--reconcile-firewall", action="store_true", help="Ensure all existing policy endpoints also have active Firewall Allow rules.")
    p_ad_learn.add_argument("--poll-logs", action="store_true", help="Also capture a live Mihomo /logs?level=warning burst in single-cycle mode.")
    p_ad_learn.add_argument("--daemon", action="store_true", help="Run continuously instead of a single cycle.")
    p_ad_learn.add_argument("--interval", type=float, default=5.0, help="Polling interval in seconds for --daemon.")

    # local web dashboard
    p_ui = sub.add_parser("ui", help="Start zero-dependency local read-only Web Dashboard on 127.0.0.1.")
    p_ui.add_argument("--port", type=int, default=8765, help="Loopback port (default 8765).")
    p_ui.add_argument("--proxy-url", default=None, help="Local proxy URL for live probes (default: auto).")
    p_ui.add_argument("--open", action="store_true", dest="open_browser", help="Open dashboard in default browser.")

    # standalone offline interactive HTML user manual
    p_man = sub.add_parser("manual", help="Generate a standalone, zero-dependency, redacted offline interactive HTML user manual.")
    p_man.add_argument("--output", default=str(Path.home() / ".ces-state" / "Claude-Env-Shield-Manual.html"), help="Output HTML file path.")
    p_man.add_argument("--lang", default="zh", choices=["zh", "en"], help="Manual language (default: zh).")
    p_man.add_argument("--run-probes", action="store_true", help="Include live network probes in the embedded score snapshot.")
    p_man.add_argument("--portable", action="store_true", help="Mask local home username (<USER>) for safe sharing.")
    p_man.add_argument("--mode", dest="isolation_mode", default="auto", choices=["auto", "host", "cage"], help="Isolation mode context.")
    p_man.add_argument("--slot", default="slot-a", help="Recommended isolated browser slot name to embed in commands.")
    p_man.add_argument("--run-dir", default=None, help="Optional firewall RunDir to embed into rollback commands.")
    p_man.add_argument("--open", action="store_true", dest="open_browser", help="Open generated manual in default browser.")

    # CC Cage (Lee-xeo/Claude-Cage) dual-engine bridge & sidebar plugin manager
    p_cage = sub.add_parser("cage", help="Discover, bridge Clash proxy chains, inspect, and install sidebar plugin for Claude Cage (CC Cage).")
    cage_sub = p_cage.add_subparsers(dest="cage_command", required=True)
    cage_sub.add_parser("detect", help="Detect local Claude Cage CLI, install root, config dir, and firewall exemptions.")
    cage_sub.add_parser("status", help="Query live Claude Cage capabilities, VM state, and redacted egress via `cage agent`.")
    cage_sub.add_parser("install-plan", help="Print official verified SHA256SUMS installation commands for Claude Cage.")
    cage_sub.add_parser("doctor", help="Run cross-boundary 0-100 Claude Cage + host residue + ban-ledger health check.")
    p_csync = cage_sub.add_parser("sync-proxy", help="Bridge non-loopback Clash relay + residential nodes into Claude Cage via memory stdin.")
    p_csync.add_argument("--clash-yaml", default=None, help="Source Clash YAML path (default: auto-discovered runtime YAML).")
    p_csync.add_argument("--source-name", default="CES Imported Nodes", help="Source name inside Cage (1-100 bytes).")
    p_csync.add_argument("--residential-group", default=None, help="Residential proxy group name.")
    p_csync.add_argument("--upstream-group", default=None, help="Upstream relay proxy group name.")
    p_csync.add_argument("--apply", action="store_true", help="Pipe nodes into `cage agent call proxy.import` and apply route.")
    p_cplug = cage_sub.add_parser("install-plugin", help="Install the bundled Claude Env Shield sidebar plugin into ~/.claude-cage/plugins/.")
    p_cplug.add_argument("--apply", action="store_true", help="Copy plugin files (zero symlinks) into Cage plugins directory.")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "audit":
        _print_json(audit_environment(scopes=_parse_scopes(args.scopes)).to_dict())
        return 0

    if args.command == "clean":
        scopes = _parse_scopes(args.scopes)
        if not args.apply:
            data = audit_environment(scopes=scopes).to_dict()
            data["note"] = "Dry-run only. Re-run with --apply to execute backup + quarantine/recycle."
            _print_json(data)
            return 0
        _print_json(
            apply_cleanup(
                scopes=scopes,
                backup_root=Path(args.backup_dir),
                use_os_trash=not args.no_trash,
            ).to_dict()
        )
        return 0

    if args.command == "restore":
        _print_json({"restored": restore_from_manifest(Path(args.manifest))})
        return 0

    if args.command == "backups":
        if args.bak_command == "list":
            _print_json(list_backup_runs(Path(args.backup_dir)))
            return 0
        if args.bak_command == "purge":
            _print_json(purge_backup_runs(Path(args.backup_dir), apply=args.apply, shred=args.shred))
            return 0

    if args.command == "init":
        from .align import recommended_lang_for_country

        cli_presets = (
            [p.strip() for p in args.app_direct_presets.split(",") if p.strip()]
            if args.app_direct_presets is not None
            else None
        )
        cli_extras = args.app_direct_extra_exe if args.app_direct_extra_exe is not None else None
        if cli_presets is not None or cli_extras is not None:
            resolve_preset_process_names(cli_presets or (), cli_extras or ())

        ctx = resolve_runtime_context(
            cli_proxy_mode=args.proxy_mode,
            cli_clash_dir=args.clash_dir,
            cli_proxy_url=args.proxy_url,
            cli_residential_group=args.residential_group,
            cli_upstream_group=args.upstream_group,
            cli_expected_lang=args.expected_lang,
            cli_expected_tz=args.expected_tz,
            cli_firewall_mode=args.firewall_mode,
            cli_app_direct_presets=cli_presets,
            cli_app_direct_extra_exes=cli_extras,
            ignore_saved_config=True,
        )
        detected_meta = None
        if args.detect_exit_tz:
            detected_meta = probe_egress_metadata(ctx["proxy_url"] or "direct")
            if detected_meta.get("ok"):
                if detected_meta.get("iana_timezone") and not args.expected_tz:
                    ctx["expected_tz"] = detected_meta["iana_timezone"]
                if detected_meta.get("country_code") and not args.expected_lang:
                    ctx["expected_lang"] = recommended_lang_for_country(detected_meta["country_code"])
        loc_status = inspect_os_location_services()
        dom_audit = audit_installed_domestic_apps(
            configured_presets=ctx.get("app_direct_presets") or [],
            configured_extra_exes=ctx.get("app_direct_extra_exes") or [],
        )
        conflict_audit = audit_conflicting_domestic_apps()
        out_payload = {
            "resolved": ctx,
            "exit_metadata": detected_meta,
            "location_services": loc_status,
            "domestic_apps_audit": dom_audit,
            "conflicting_apps_audit": conflict_audit,
            "saved": False,
        }
        if args.save:
            savable = build_savable_init_config(
                ctx,
                cli_proxy_mode=args.proxy_mode,
                cli_clash_dir=args.clash_dir,
                cli_proxy_url=args.proxy_url,
                cli_residential_group=args.residential_group,
                cli_upstream_group=args.upstream_group,
                cli_expected_lang=args.expected_lang or (ctx["expected_lang"] if args.detect_exit_tz else None),
                cli_expected_tz=args.expected_tz or (ctx["expected_tz"] if args.detect_exit_tz else None),
                cli_firewall_mode=args.firewall_mode,
                cli_app_direct_presets=cli_presets,
                cli_app_direct_extra_exes=cli_extras,
            )
            saved_p = save_user_config(savable)
            out_payload["saved"] = True
            out_payload["saved_config"] = savable
            out_payload["config_path"] = str(saved_p)
        else:
            out_payload["note"] = "Preview only. Re-run with --save to write ~/.ces-state/config.json."
        _print_json(out_payload)
        return 0

    if args.command == "config":
        if args.cfg_command == "show":
            _print_json({"saved_config": load_user_config(), "resolved_runtime": resolve_runtime_context()})
            return 0
        if args.cfg_command == "set":
            allowed_keys = {k for k in default_user_config() if k != "schema_version"}
            if args.key not in allowed_keys:
                raise ValueError(f"Unknown config key '{args.key}'. Valid keys: {', '.join(sorted(allowed_keys))}")
            cur = load_user_config()
            if args.key in ("app_direct_presets", "app_direct_extra_exes"):
                items = [t.strip() for t in str(args.value or "").split(",") if t.strip()]
                if args.key == "app_direct_presets":
                    resolve_preset_process_names(items, ())
                else:
                    resolve_preset_process_names((), items)
                cur[args.key] = items
            else:
                cur[args.key] = args.value
            saved_p = save_user_config(cur)
            _print_json({"updated": args.key, "value": cur[args.key], "config_path": str(saved_p)})
            return 0

    if args.command == "doctor":
        ctx = resolve_runtime_context(
            cli_proxy_mode=args.proxy_mode,
            cli_clash_dir=args.clash_dir,
            cli_proxy_url=args.proxy_url,
            cli_listener_port=args.listener_port,
            cli_residential_group=args.residential_group,
            cli_expected_lang=args.expected_lang,
            cli_expected_tz=args.expected_tz,
        )
        report = run_doctor(
            expected_lang=ctx["expected_lang"],
            expected_tz_substring=ctx["expected_tz"],
            clash_dir=Path(ctx["clash_dir"]) if ctx.get("clash_dir") else None,
            residential_group=ctx["residential_group"],
            expected_listener_port=ctx["listener_port"],
            target_browser_slot=args.target_slot,
            run_probes=args.run_probes,
            proxy_url=ctx["proxy_url"],
            proxy_mode=ctx["proxy_mode"],
            skip_clash=args.skip_clash,
            skip_firewall=args.skip_firewall or ctx["firewall_mode"] in ("off", "advisory"),
            check_residues=not args.skip_residue_check,
            configured_app_direct_presets=ctx.get("app_direct_presets"),
            configured_app_direct_extra_exes=ctx.get("app_direct_extra_exes"),
            isolation_mode=args.isolation_mode,
        )
        _print_json(report)
        return 0 if report.get("overall_ok") else 2

    if args.command == "probe":
        ctx = resolve_runtime_context(cli_proxy_url=args.proxy_url)
        _print_json(
            run_network_probes(
                proxy_url=ctx["proxy_url"] or "direct",
                proxy_mode=ctx["proxy_mode"],
                check_direct_ipv6=not args.skip_ipv6,
                include_metadata=not args.skip_metadata,
                include_anthropic=not args.skip_anthropic,
                check_dns_and_quic=not args.skip_dns_quic,
                check_direct_ipv4=args.check_direct_ipv4,
            )
        )
        return 0

    if args.command == "triage":
        ctx = resolve_runtime_context(cli_proxy_url=args.proxy_url)
        _print_json(triage_error(args.code, proxy_url=ctx["proxy_url"], run_probes=args.run_probes))
        return 0

    if args.command == "identity":
        if args.id_command == "save":
            _print_json(
                save_identity_slot(
                    args.slot,
                    include_sessions=args.include_sessions,
                    overwrite=args.overwrite,
                )
            )
            return 0
        if args.id_command == "list":
            _print_json(list_identity_slots())
            return 0
        if args.id_command == "switch":
            if not args.apply:
                _print_json({"mode": "dry-run", "target_slot": args.slot, "note": "Pass --apply to execute switch."})
                return 0
            _print_json(switch_identity_slot(args.slot))
            return 0
        if args.id_command == "delete":
            if not args.apply:
                _print_json({"mode": "dry-run", "target_slot": args.slot, "note": "Pass --apply to delete slot."})
                return 0
            _print_json(delete_identity_slot(args.slot))
            return 0

    if args.command == "browser":
        if args.br_command == "launch":
            ctx = resolve_runtime_context(cli_proxy_url=args.proxy_url if args.proxy_url not in (None, "") else None)
            if args.proxy_url == "":
                eff_proxy = None
            elif args.proxy_url:
                eff_proxy = None if args.proxy_url.lower() == "direct" else args.proxy_url
            else:
                resolved_p = ctx.get("proxy_url") or ""
                eff_proxy = None if resolved_p.lower() in ("", "direct") else resolved_p
            eff_lang = args.lang or ctx["expected_lang"] or None
            eff_tz = args.tz or ctx["expected_tz"] or None
            # Enforce --force-webrtc-ip-handling-policy=disable_non_proxied_udp by default whenever
            # a proxy URL is active (protects TCP-only nodes & non-TUN sessions with zero downside)
            auto_webrtc_block = (not args.allow_non_proxied_webrtc_udp) and (
                args.force_webrtc_proxy_policy or bool(eff_proxy)
            )
            _print_json(
                launch_isolated_browser(
                    args.slot,
                    browser=args.browser,
                    proxy_url=eff_proxy,
                    lang=eff_lang,
                    tz=eff_tz,
                    url=args.url,
                    allow_banned_slot=args.allow_banned_slot,
                    allow_tz_mismatch=args.allow_tz_mismatch,
                    verify_egress=not args.skip_egress_check,
                    force_webrtc_proxy_policy=auto_webrtc_block,
                    dry_run=args.dry_run,
                )
            )
            return 0
        if args.br_command == "delete-slot":
            if not args.apply:
                _print_json({"mode": "dry-run", "target_slot": args.slot, "note": "Pass --apply to recycle browser slot."})
                return 0
            _print_json(
                delete_browser_slot(
                    args.slot,
                    backup_root=Path(args.backup_dir),
                    use_os_trash=not args.no_trash,
                )
            )
            return 0
        if args.br_command == "audit-sites":
            _print_json(audit_claude_browser_site_data(include_antifraud_domains=args.include_antifraud_domains))
            return 0
        if args.br_command == "clean-sites":
            if not args.apply:
                res = audit_claude_browser_site_data(include_antifraud_domains=args.include_antifraud_domains)
                res["note"] = "Dry-run only. Re-run with --apply to backup and recycle matched folders."
                _print_json(res)
                return 0
            _print_json(
                clean_claude_browser_site_data(
                    backup_root=Path(args.backup_dir),
                    include_antifraud_domains=args.include_antifraud_domains,
                    purge_deep_shared_caches=args.purge_deep_browser_caches,
                    use_os_trash=not args.no_trash,
                )
            )
            return 0
        if args.br_command == "audit-cookies":
            _print_json(audit_browser_sqlite_traces(include_antifraud_domains=args.include_antifraud_domains))
            return 0
        if args.br_command == "clean-cookies":
            if not args.apply:
                res = audit_browser_sqlite_traces(include_antifraud_domains=args.include_antifraud_domains)
                res["note"] = "Dry-run only. Close browsers and re-run with --apply to surgically clean Claude rows."
                _print_json(res)
                return 0
            _print_json(
                clean_browser_sqlite_traces(
                    backup_root=Path(args.backup_dir),
                    include_antifraud_domains=args.include_antifraud_domains,
                    use_os_trash=not args.no_trash,
                )
            )
            return 0
        if args.br_command == "align-lang":
            _print_json(
                align_browser_languages(
                    lang=args.lang,
                    browser=args.browser,
                    apply=args.apply,
                    skip_running=args.skip_running,
                    backup_root=Path(args.backup_dir),
                )
            )
            return 0

    if args.command == "ban-record":
        eh = args.egress_hash
        s24 = None
        probe_warn: Optional[str] = None
        if not eh and not args.skip_egress:
            ctx = resolve_runtime_context(cli_proxy_url=args.proxy_url)
            probe_target = ctx["proxy_url"] or "direct"
            from .probes import probe_http_proxy_egress

            _, hres = probe_http_proxy_egress(probe_target)
            if hres.get("ok"):
                eh = hres.get("egress_hash")
                s24 = hres.get("egress_subnet24_hash")
            elif not args.slot and not args.identity_slot:
                _print_json(
                    {
                        "recorded": False,
                        "error": "egress_probe_failed",
                        "detail": "Could not probe current exit IP and no --egress-hash / --slot / --identity-slot was provided.",
                        "probe_result": hres,
                    }
                )
                return 2
            else:
                probe_warn = (
                    "Egress probe failed while recording slot(s); egress_hash was NOT recorded. "
                    "Re-run `ces ban-record --proxy-url <working_url>` or pass --egress-hash <hash>."
                )
        rec = record_ban_event(
            egress_hash=eh,
            egress_subnet24_hash=s24,
            browser_slot=args.slot,
            identity_slot=args.identity_slot,
            note=args.note,
        )
        if probe_warn:
            rec["warning"] = probe_warn
        _print_json(rec)
        return 0

    if args.command == "ban-list":
        _print_json(load_ban_ledger())
        return 0

    if args.command == "preflight":
        ctx = resolve_runtime_context(
            cli_proxy_mode=args.proxy_mode,
            cli_clash_dir=args.clash_dir,
            cli_proxy_url=args.proxy_url,
            cli_listener_port=args.listener_port,
            cli_residential_group=args.residential_group,
            cli_expected_lang=args.expected_lang,
            cli_expected_tz=args.expected_tz,
            cli_firewall_mode=args.firewall_mode,
        )
        res = run_preflight_gate(
            proxy_url=ctx["proxy_url"] or "direct",
            proxy_mode=ctx["proxy_mode"],
            firewall_mode=ctx["firewall_mode"],
            target_browser_slot=args.target_slot,
            residential_group=ctx["residential_group"],
            expected_listener_port=ctx["listener_port"],
            expected_lang=ctx["expected_lang"],
            expected_tz=ctx["expected_tz"],
            run_probes=not args.skip_probes,
            allow_offline_preflight=args.allow_offline,
            skip_clash=args.skip_clash,
            skip_firewall=args.skip_firewall or ctx["firewall_mode"] == "off",
            allow_tz_mismatch=args.allow_tz_mismatch,
            allow_location_enabled=args.allow_location_enabled,
            allow_plaintext_backups=args.allow_plaintext_backups,
            ignore_stopped_wsl=args.ignore_stopped_wsl,
            bind_active_slot=args.bind_slot,
            clash_dir=Path(ctx["clash_dir"]) if ctx.get("clash_dir") else None,
            configured_app_direct_presets=ctx.get("app_direct_presets"),
            configured_app_direct_extra_exes=ctx.get("app_direct_extra_exes"),
            isolation_mode=args.isolation_mode,
        )
        _print_json(res)
        return 0 if res.get("ready") else 2

    if args.command == "reset-wizard":
        ctx = resolve_runtime_context(cli_proxy_url=args.proxy_url)
        eff_rw_proxy = ctx["proxy_url"] or ("direct" if ctx["proxy_mode"] in ("vpn", "none") else "")
        res = run_reset_wizard(
            backup_root=Path(args.backup_dir),
            proxy_url=eff_rw_proxy,
            banned_browser_slot=args.banned_slot,
            banned_identity_slot=args.banned_identity_slot,
            mark_current_egress_banned=not args.skip_mark_egress,
            purge_all_claude_dir=args.purge_all_claude_dir,
            purge_deep_browser_caches=not args.no_purge_deep_browser_caches,
            purge_all_browser_slots=args.purge_all_browser_slots,
            purge_wsl=not args.no_purge_wsl,
            run_pkg_uninstall=args.run_pkg_uninstall,
            workspace_roots=[Path(p) for p in (args.scan_workspace or [])],
            apply=args.apply,
            use_os_trash=not args.no_trash,
            isolation_mode=args.isolation_mode,
        )
        _print_json(res)
        return 2 if res.get("aborted") else 0

    if args.command == "uninstall":
        ws_roots = [Path(p) for p in (args.scan_workspace or [])]
        if not args.apply:
            res = audit_uninstall(
                workspace_roots=ws_roots,
                include_browser_cookies=True,
                include_antifraud_domains=args.include_antifraud_domains,
                check_package_managers=args.run_pkg_uninstall,
            )
            res["note"] = "Dry-run forensic audit only. Re-run with --apply to execute backup + Recycle Bin uninstall."
            _print_json(res)
            return 0
        _print_json(
            apply_uninstall(
                backup_root=Path(args.backup_dir),
                workspace_roots=ws_roots,
                purge_all_claude_dir=args.purge_all_claude_dir,
                include_browser_cookies=args.include_browser_cookies,
                include_antifraud_domains=args.include_antifraud_domains,
                purge_deep_browser_caches=args.purge_deep_browser_caches,
                purge_browser_slots=args.purge_browser_slot,
                purge_all_browser_slots=args.purge_all_browser_slots,
                purge_os_credentials=args.purge_os_credentials,
                purge_env_overrides=args.purge_env_overrides,
                purge_cc_switch=args.purge_cc_switch,
                purge_wsl=args.purge_wsl,
                include_proxy_logs=args.include_proxy_logs,
                run_pkg_uninstall=args.run_pkg_uninstall,
                use_os_trash=not args.no_trash,
            )
        )
        return 0

    if args.command == "sessions":
        if args.sess_command == "list":
            _print_json(list_sessions(sort_by=args.sort))
            return 0
        if args.sess_command == "prune":
            _print_json(
                prune_sessions(
                    backup_root=Path(args.backup_dir),
                    older_than_days=args.older_than_days,
                    min_size_mb=args.min_size_mb,
                    project_filter=args.project,
                    apply=args.apply,
                    use_os_trash=not args.no_trash,
                )
            )
            return 0

    if args.command == "privacy":
        if args.priv_command == "audit":
            res = audit_privacy_flags()
            res["location_services"] = inspect_os_location_services()
            _print_json(res)
            return 0
        if args.priv_command == "apply":
            _print_json(
                apply_privacy_flags(
                    proxy_url=args.proxy_url,
                    include_deny_isolation=not args.no_isolate_dirs,
                    extra_deny_rules=args.extra_deny,
                )
            )
            return 0
        if args.priv_command == "isolate-dirs":
            if not args.apply:
                res = audit_claude_permissions_deny()
                res["note"] = "Dry-run only. Re-run with --apply to write permissions.deny rules into ~/.claude/settings.json."
                _print_json(res)
                return 0
            _print_json(apply_claude_permissions_deny(extra_deny_rules=args.extra_deny))
            return 0
        if args.priv_command == "disable-location":
            _print_json(disable_os_location_services(apply=args.apply))
            return 0

    if args.command == "align":
        target_tz = args.tz
        target_locale = args.locale
        sync_clock = bool(getattr(args, "sync_clock", False))
        detected_cc: Optional[str] = None
        ctx_proxy: Optional[str] = None
        if args.from_proxy or sync_clock:
            ctx = resolve_runtime_context(cli_proxy_url=args.proxy_url)
            ctx_proxy = ctx.get("proxy_url") or "direct"
        if args.from_proxy and (not target_tz):
            meta = probe_egress_metadata(ctx_proxy)
            if not meta.get("ok") or not meta.get("iana_timezone"):
                raise RuntimeError("Failed to detect exit IP timezone via --from-proxy; pass --tz explicitly.")
            target_tz = str(meta["iana_timezone"])
            detected_cc = str(meta.get("country_code") or "").strip().upper() or None
        if not target_tz and not target_locale and not sync_clock:
            raise ValueError("Provide --tz <IANA_or_Windows_TZ>, --from-proxy, --locale <BCP47_tag>, or --sync-clock.")
        out_align: dict = {}
        if target_tz:
            out_align["timezone"] = align_os_timezone(target_tz, apply=args.apply)
        if target_locale:
            out_align["locale"] = align_os_locale(target_locale, country_code=detected_cc, apply=args.apply)
        if sync_clock:
            out_align["clock_sync"] = sync_os_clock_via_http(proxy_url=ctx_proxy or "direct", apply=args.apply)
        _print_json(out_align if len(out_align) > 1 else next(iter(out_align.values())))
        return 0

    if args.command == "cli-check":
        _print_json(inspect_claude_cli())
        return 0

    if args.command == "guard-plan":
        from .discovery import infer_clash_topology

        yaml_path = Path(args.clash_yaml)
        cfg = yaml.safe_load(yaml_path.read_text(encoding="utf-8-sig"))
        topo = infer_clash_topology(cfg) if isinstance(cfg, dict) else {}
        res_g = (
            topo.get("residential_group") or "Residential-Exit"
            if args.residential_group == "auto"
            else args.residential_group
        )
        up_g = (
            None
            if args.single_hop
            else (topo.get("upstream_group") if args.upstream_group == "auto" else (args.upstream_group or None))
        )
        app_ips: List[str] = []
        if args.app_direct_policy:
            pol = AppDirectPolicy.load(Path(args.app_direct_policy))
            app_ips = sorted({str(e["address"]) for e in pol.endpoints} | set(pol.preserved_addresses))
        plan = build_guard_plan(
            cfg,
            residential_group=res_g,
            upstream_group=up_g,
            management_ips=args.management_ip,
            app_direct_ips=app_ips,
            enable_auto_route=not args.no_auto_route,
            resolve_domain_hops=args.resolve_domain_hops,
            clash_dir=yaml_path.parent,
        )
        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            out_dir / "first-hops.private.json",
            json.dumps(plan["first_hops"], ensure_ascii=False, indent=2) + "\n",
        )
        atomic_write_text(
            out_dir / "physical-block-prefixes.private.json",
            json.dumps(plan["physical_block_prefixes"], ensure_ascii=False, indent=2) + "\n",
        )
        atomic_write_text(
            out_dir / "hardened-clash.candidate.yaml",
            yaml.safe_dump(plan["hardened_config"], allow_unicode=True, sort_keys=False),
        )
        wrapper = build_js_override_wrapper(
            residential_group=res_g,
            upstream_group=up_g,
            management_ips=args.management_ip,
            enable_auto_route=not args.no_auto_route,
        )
        atomic_write_text(out_dir / "clash-guard-wrapper.js", wrapper)
        _print_json(
            {
                "prepared": True,
                "out_dir": str(out_dir),
                "residential_group": res_g,
                "upstream_group": up_g,
                "first_hop_count": len(plan["first_hops"]),
                "management_count": plan["management_count"],
                "app_direct_count": plan["app_direct_count"],
                "physical_block_prefix_count": plan["physical_block_prefix_count"],
                "generated_files": [
                    "first-hops.private.json",
                    "physical-block-prefixes.private.json",
                    "hardened-clash.candidate.yaml",
                    "clash-guard-wrapper.js",
                ],
            }
        )
        return 0

    if args.command == "clash-harden":
        ctx = resolve_runtime_context(
            cli_clash_dir=args.clash_dir,
            cli_residential_group=args.residential_group,
            cli_upstream_group=args.upstream_group,
            cli_listener_port=args.listener_port,
        )
        harden_res = hot_harden_clash_verge(
            clash_dir=Path(ctx["clash_dir"]) if ctx.get("clash_dir") else None,
            backup_root=Path(args.backup_dir),
            residential_group=ctx["residential_group"],
            upstream_group=None if args.single_hop else ctx["upstream_group"],
            management_ips=args.management_ip,
            app_direct_policy_path=Path(args.app_direct_policy) if args.app_direct_policy else None,
            enable_auto_route=not args.no_auto_route,
            listener_port=ctx["listener_port"] if ctx["listener_port"] is not None else 7898,
            mixed_port=args.mixed_port,
            randomize_ports=args.randomize_ports,
            randomize_listener_port=args.randomize_listener_port,
            resolve_domain_hops=args.resolve_domain_hops,
            hosts_from_plan=Path(args.hosts_from_plan) if args.hosts_from_plan else None,
            auto_cn_direct=not args.no_cn_direct,
            preserve_custom_domestic_direct=not args.strict_rewrite_custom_direct,
            skip_connectivity_check=args.skip_connectivity_check,
            apply=args.apply,
            hot_reload=not args.no_reload,
        )
        if args.apply and (args.randomize_ports or args.randomize_listener_port or args.mixed_port) and harden_res.get("listener_port"):
            new_lp = int(harden_res["listener_port"])
            new_proxy = f"http://127.0.0.1:{new_lp}"
            try:
                from .cleanup import resolve_claude_config_dir

                sp = resolve_claude_config_dir() / "settings.json"
                if sp.is_file():
                    s_raw = json.loads(sp.read_text(encoding="utf-8-sig"))
                    old_hp = str((s_raw.get("env") or {}).get("HTTPS_PROXY") or "")
                    if "127.0.0.1:" in old_hp or "localhost:" in old_hp:
                        apply_privacy_flags(proxy_url=new_proxy, include_deny_isolation=False)
                        harden_res["synced_claude_settings_proxy"] = new_proxy
            except Exception:
                pass
            try:
                cfg_p = default_user_config_path()
                if cfg_p.is_file():
                    ucfg = load_user_config(config_path=cfg_p)
                    ucfg["listener_port"] = new_lp
                    ucfg["proxy_url"] = new_proxy
                    save_user_config(ucfg, config_path=cfg_p)
                    harden_res["synced_ces_config_proxy"] = new_proxy
            except Exception:
                pass
        _print_json(harden_res)
        return 0

    if args.command == "app-direct":
        if args.ad_command == "audit":
            ctx = resolve_runtime_context()
            dom = audit_installed_domestic_apps(
                configured_presets=ctx.get("app_direct_presets") or [],
                configured_extra_exes=ctx.get("app_direct_extra_exes") or [],
            )
            conf = audit_conflicting_domestic_apps()
            _print_json({"domestic_apps": dom, "conflicting_apps": conf})
            return 0
        if args.ad_command == "init":
            presets = [p.strip() for p in args.presets.split(",") if p.strip()]
            _print_json(
                init_app_direct_policy(
                    presets=presets,
                    extra_exes=args.extra_exe,
                    policy_path=Path(args.policy),
                    auto_detect_remote=args.auto_detect_remote,
                    seed_runtime_yaml=Path(args.seed_from_runtime_yaml) if args.seed_from_runtime_yaml else None,
                )
            )
            return 0
        if args.ad_command == "learn":
            status_p = Path(args.status_file) if args.status_file else None
            if args.daemon:
                res = run_learning_daemon(
                    policy_path=Path(args.policy),
                    runtime_yaml=Path(args.runtime_yaml),
                    first_hop_ips=args.first_hop,
                    management_ips=args.management_ip,
                    core_exe_path=args.core_exe,
                    status_path=status_p,
                    tun_interface_alias=args.tun_interface,
                    apply_firewall=args.apply_firewall,
                    interval_seconds=args.interval,
                )
            else:
                res = run_learning_cycle(
                    policy_path=Path(args.policy),
                    runtime_yaml=Path(args.runtime_yaml),
                    first_hop_ips=args.first_hop,
                    management_ips=args.management_ip,
                    core_exe_path=args.core_exe,
                    status_path=status_p,
                    tun_interface_alias=args.tun_interface,
                    poll_logs=args.poll_logs,
                    apply_firewall=args.apply_firewall,
                    reconcile_existing=args.reconcile_firewall,
                )
            _print_json(res)
            return 0 if res.get("state") == "running" else 2
        pol = AppDirectPolicy.load(Path(args.policy))
        if args.ad_command == "verify":
            res = verify_trusted_binaries(pol)
            _print_json(res)
            return 0 if res["ok"] else 2
        if args.ad_command == "compute-blocks":
            prefixes = recompute_block_prefixes_for_policy(
                pol,
                first_hop_ips=args.first_hop,
                management_ips=args.management_ip,
            )
            _print_json({"prefix_count": len(prefixes), "prefixes": prefixes}, redact=False)
            return 0

    if args.command == "ui":
        ctx = resolve_runtime_context(cli_proxy_url=args.proxy_url)
        srv = start_dashboard_server(
            port=args.port,
            proxy_url=ctx["proxy_url"],
            open_browser=args.open_browser,
        )
        print(f"claude-env-shield local dashboard running at http://127.0.0.1:{srv.server_address[1]}/ (Ctrl+C to stop)")
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            srv.server_close()
        return 0

    if args.command == "manual":
        _print_json(
            write_manual_html(
                Path(args.output),
                lang=args.lang,
                run_probes=args.run_probes,
                portable=args.portable,
                isolation_mode=args.isolation_mode,
                target_slot=args.slot,
                run_dir=Path(args.run_dir) if args.run_dir else None,
                open_browser=args.open_browser,
            )
        )
        return 0

    if args.command == "cage":
        if args.cage_command == "detect":
            _print_json(detect_cage())
            return 0
        if args.cage_command == "status":
            _print_json(inspect_cage_live())
            return 0
        if args.cage_command == "install-plan":
            _print_json(build_cage_install_plan())
            return 0
        if args.cage_command == "doctor":
            rep = run_doctor(isolation_mode="cage")
            _print_json(rep)
            return 0 if rep.get("overall_ok") else 2
        if args.cage_command == "sync-proxy":
            ctx = resolve_runtime_context(
                cli_residential_group=args.residential_group,
                cli_upstream_group=args.upstream_group,
            )
            yaml_target = Path(args.clash_yaml) if args.clash_yaml else None
            if yaml_target is None:
                from .clash_patcher import discover_active_clash_verge_files

                disc = discover_active_clash_verge_files(
                    clash_dir=Path(ctx["clash_dir"]) if ctx.get("clash_dir") else None
                )
                if disc.get("runtime_yaml"):
                    yaml_target = Path(disc["runtime_yaml"])
            if yaml_target is None:
                raise FileNotFoundError("Could not auto-discover Clash runtime YAML; pass --clash-yaml <path>.")
            _print_json(
                sync_proxy_to_cage(
                    clash_yaml=yaml_target,
                    source_name=args.source_name,
                    residential_group=ctx.get("residential_group"),
                    upstream_group=ctx.get("upstream_group"),
                    apply=args.apply,
                )
            )
            return 0
        if args.cage_command == "install-plugin":
            _print_json(install_cage_plugin(apply=args.apply))
            return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
