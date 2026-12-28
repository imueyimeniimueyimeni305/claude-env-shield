"""Redacted post-ban ledger, pre-flight hard gate, and guided reset wizard (`v1.0.0`).

Stores ONLY SHA-256 digests and slot labels (NEVER raw public IPs, emails, cards, or tokens)
in `~/.ces-state/ban-ledger.json` so users can NEVER accidentally reuse a previously banned
static residential exit IP (/32 or /24 warning), banned browser/identity slot, or share the
same exit IP across two live account slots.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any, Dict, List, Optional, Sequence
import urllib.parse

from .backup import atomic_write_text, list_backup_runs
from .identity import _fingerprint_claude_json, default_identity_store, list_identity_slots


def _hash_email(email: str) -> str:
    return hashlib.sha256(email.strip().lower().encode("utf-8")).hexdigest()


def _extract_claude_email_hash(claude_json: Path) -> Optional[str]:
    if not claude_json.is_file():
        return None
    try:
        data = json.loads(claude_json.read_text(encoding="utf-8-sig"))
        if isinstance(data, dict):
            oa = data.get("oauthAccount")
            if isinstance(oa, dict) and oa.get("emailAddress"):
                return _hash_email(str(oa["emailAddress"]))
    except Exception:
        pass
    return None


def _read_git_email_hashes() -> List[str]:
    if not shutil.which("git"):
        return []
    out: List[str] = []
    for cmd in (["git", "config", "--global", "user.email"], ["git", "config", "user.email"]):
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=4)
            if proc.returncode == 0 and proc.stdout.strip():
                h = _hash_email(proc.stdout.strip())
                if h not in out:
                    out.append(h)
        except Exception:
            pass
    return out


def _resolve_all_claude_json_paths(home: Optional[Path] = None) -> List[Path]:
    from .cleanup import resolve_all_claude_config_dirs

    h_eff = home or Path.home()
    paths: List[Path] = []
    seen: set[str] = set()
    for p in [h_eff / ".claude.json", *[d / ".claude.json" for d in resolve_all_claude_config_dirs(home=home)]]:
        key = str(p)
        if key not in seen:
            seen.add(key)
            paths.append(p)
    return paths


def default_ban_ledger_path(home: Optional[Path] = None) -> Path:
    return (home or Path.home()) / ".ces-state" / "ban-ledger.json"


def load_ban_ledger(ledger_path: Optional[Path] = None, *, home: Optional[Path] = None) -> Dict[str, Any]:
    path = ledger_path or default_ban_ledger_path(home)
    if not path.is_file():
        return {
            "schema_version": 2,
            "banned_egress_hashes": [],
            "banned_egress_subnet24_hashes": [],
            "banned_browser_slots": [],
            "banned_identity_slots": [],
            "banned_identity_fingerprints": [],
            "banned_email_hashes": [],
            "active_slot_egress_bindings": {},
            "events": [],
        }
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict):
        raise ValueError("Corrupted ban-ledger.json (expected JSON object).")
    data.setdefault("schema_version", 2)
    data.setdefault("banned_egress_hashes", [])
    data.setdefault("banned_egress_subnet24_hashes", [])
    data.setdefault("banned_browser_slots", [])
    data.setdefault("banned_identity_slots", [])
    data.setdefault("banned_identity_fingerprints", [])
    data.setdefault("banned_email_hashes", [])
    data.setdefault("active_slot_egress_bindings", {})
    data.setdefault("events", [])
    return data


def save_ban_ledger(
    data: Dict[str, Any], ledger_path: Optional[Path] = None, *, home: Optional[Path] = None
) -> Path:
    path = ledger_path or default_ban_ledger_path(home)
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    if os.name == "posix":
        try:
            os.chmod(path.parent, 0o700)
            os.chmod(path, 0o600)
        except OSError:
            pass
    return path


def bind_active_slot_egress(
    slot: str,
    egress_hash: str,
    *,
    home: Optional[Path] = None,
    ledger_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Bind an active browser slot to its dedicated exit IP hash (prevents multi-account IP reuse)."""
    data = load_ban_ledger(ledger_path, home=home)
    bindings = dict(data.get("active_slot_egress_bindings") or {})
    bindings[slot.strip()] = egress_hash.strip().lower()
    data["active_slot_egress_bindings"] = bindings
    saved = save_ban_ledger(data, ledger_path, home=home)
    return {"bound": True, "slot": slot.strip(), "egress_hash": egress_hash.strip().lower(), "ledger_path": str(saved)}


def record_ban_event(
    *,
    egress_hash: Optional[str] = None,
    egress_subnet24_hash: Optional[str] = None,
    browser_slot: Optional[str] = None,
    identity_slot: Optional[str] = None,
    identity_fingerprint: Optional[str] = None,
    email_hash: Optional[str] = None,
    note: str = "",
    home: Optional[Path] = None,
    ledger_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Persist redacted SHA-256 hashes of banned environment identifiers to prevent reuse."""
    data = load_ban_ledger(ledger_path, home=home)
    now_iso = dt.datetime.now(dt.timezone.utc).isoformat()
    h_eff = home or Path.home()

    fp = identity_fingerprint
    em_h = email_hash
    for cj in _resolve_all_claude_json_paths(home=h_eff):
        if fp is None:
            fp = _fingerprint_claude_json(cj)
        if em_h is None:
            em_h = _extract_claude_email_hash(cj)
    if (fp is None or em_h is None) and identity_slot and identity_slot.strip():
        slot_cj = default_identity_store(h_eff) / identity_slot.strip() / "claude.json"
        if fp is None:
            fp = _fingerprint_claude_json(slot_cj)
        if em_h is None:
            em_h = _extract_claude_email_hash(slot_cj)

    eh = egress_hash.strip().lower() if egress_hash and egress_hash.strip() else None
    if eh and eh not in data["banned_egress_hashes"]:
        data["banned_egress_hashes"].append(eh)

    s24 = egress_subnet24_hash.strip().lower() if egress_subnet24_hash and egress_subnet24_hash.strip() else None
    if s24 and s24 not in data["banned_egress_subnet24_hashes"]:
        data["banned_egress_subnet24_hashes"].append(s24)

    bs = browser_slot.strip() if browser_slot and browser_slot.strip() else None
    if bs:
        if bs not in data["banned_browser_slots"]:
            data["banned_browser_slots"].append(bs)
        (data.get("active_slot_egress_bindings") or {}).pop(bs, None)

    isl = identity_slot.strip() if identity_slot and identity_slot.strip() else None
    if isl and isl not in data["banned_identity_slots"]:
        data["banned_identity_slots"].append(isl)

    if fp and fp not in data["banned_identity_fingerprints"]:
        data["banned_identity_fingerprints"].append(fp)

    if em_h and em_h not in data["banned_email_hashes"]:
        data["banned_email_hashes"].append(em_h)

    event = {
        "utc": now_iso,
        "egress_hash": eh,
        "egress_subnet24_hash": s24,
        "browser_slot": bs,
        "identity_slot": isl,
        "identity_fingerprint": fp,
        "email_hash": em_h,
        "note": note,
    }
    data["events"].append(event)
    saved_to = save_ban_ledger(data, ledger_path, home=home)
    return {
        "recorded": True,
        "ledger_path": str(saved_to),
        "event": event,
        "totals": {
            "banned_egress_hashes": len(data["banned_egress_hashes"]),
            "banned_egress_subnet24_hashes": len(data["banned_egress_subnet24_hashes"]),
            "banned_browser_slots": len(data["banned_browser_slots"]),
            "banned_identity_slots": len(data["banned_identity_slots"]),
            "banned_identity_fingerprints": len(data["banned_identity_fingerprints"]),
            "banned_email_hashes": len(data["banned_email_hashes"]),
        },
    }


def check_ban_ledger_collisions(
    *,
    egress_hash: Optional[str] = None,
    egress_subnet24_hash: Optional[str] = None,
    browser_slot: Optional[str] = None,
    identity_slot: Optional[str] = None,
    identity_fingerprint: Optional[str] = None,
    home: Optional[Path] = None,
    ledger_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Check whether a candidate egress IP (/32 or /24), browser/identity slot, or fingerprint collides."""
    data = load_ban_ledger(ledger_path, home=home)
    collisions: List[Dict[str, Any]] = []
    warnings: List[Dict[str, Any]] = []

    norm_eh = egress_hash.strip().lower() if egress_hash and egress_hash.strip() else None
    if norm_eh and norm_eh in set(data.get("banned_egress_hashes") or []):
        collisions.append(
            {
                "kind": "banned_egress_ip_reused",
                "severity": "critical",
                "detail": "Current exit IP SHA-256 matches a previously banned account's egress hash. Rotate to a brand-new clean residential IP!",
            }
        )
    elif norm_eh and browser_slot:
        # Check if another LIVE (still on disk) slot is already bound to the exact same residential IP
        from .browser_ops import default_browser_profiles_dir

        bp_root = default_browser_profiles_dir(home or Path.home())
        for other_slot, other_eh in (data.get("active_slot_egress_bindings") or {}).items():
            if other_slot != browser_slot.strip() and str(other_eh).lower() == norm_eh:
                if (bp_root / other_slot).is_dir():
                    collisions.append(
                        {
                            "kind": "active_slot_egress_ip_collision",
                            "severity": "critical",
                            "detail": f"Exit IP SHA-256 is already bound to another active slot '{other_slot}'. Do not share one residential IP across two accounts!",
                        }
                    )

    norm_s24 = (
        egress_subnet24_hash.strip().lower()
        if egress_subnet24_hash and egress_subnet24_hash.strip()
        else None
    )
    if norm_s24 and norm_s24 in set(data.get("banned_egress_subnet24_hashes") or []):
        if not any(c["kind"] == "banned_egress_ip_reused" for c in collisions):
            warnings.append(
                {
                    "kind": "banned_egress_subnet24_reused",
                    "severity": "warning",
                    "detail": "Current exit IP belongs to the same /24 subnet as a previously banned account. Prefer an IP from a different /24 subnet.",
                }
            )

    if browser_slot and browser_slot.strip() in set(data.get("banned_browser_slots") or []):
        collisions.append(
            {
                "kind": "banned_browser_slot_reused",
                "severity": "critical",
                "detail": f"Browser slot '{browser_slot}' was previously marked as banned. Delete it and create a brand-new slot.",
            }
        )

    if identity_slot and identity_slot.strip() in set(data.get("banned_identity_slots") or []):
        collisions.append(
            {
                "kind": "banned_identity_slot_reused",
                "severity": "critical",
                "detail": f"Identity slot '{identity_slot}' was previously marked as banned. Delete it and never switch back.",
            }
        )

    fp = identity_fingerprint
    fps_to_check: List[str] = [fp] if fp else []
    if fp is None:
        for cj in _resolve_all_claude_json_paths(home=home or Path.home()):
            c_fp = _fingerprint_claude_json(cj)
            if c_fp and c_fp not in fps_to_check:
                fps_to_check.append(c_fp)
    banned_fp_set = set(data.get("banned_identity_fingerprints") or [])
    if any(f in banned_fp_set for f in fps_to_check):
        collisions.append(
            {
                "kind": "banned_identity_fingerprint_present",
                "severity": "critical",
                "detail": "Local ~/.claude.json or target identity slot carries the exact fingerprint of a previously banned account.",
            }
        )

    return {
        "ok": len(collisions) == 0,
        "collision_count": len(collisions),
        "collisions": collisions,
        "warning_count": len(warnings),
        "warnings": warnings,
    }


HUMAN_SIGN_OFF_CHECKLIST: Sequence[str] = (
    "Rotated to a BRAND-NEW static residential ISP IP (different IP & ideally different /24 from any previously banned IP).",
    "Using a clean locale-aligned VM / fresh OS instance if this physical machine previously experienced a severe hardware/account ban.",
    "Using a BRAND-NEW email / Google / Apple account (no shared recovery email/phone/OAuth link; cloud language & region aligned to exit IP).",
    "Using a BRAND-NEW payment method (different card/BIN/billing name/Apple Pay/Google Pay & matching billing region — never a card previously declined or linked to a banned Stripe customer).",
    "Using a BRAND-NEW clean non-VoIP phone number for SMS verification.",
    "Revoked old OAuth sessions / logged out of all devices on any previous claude.ai account.",
    "NEVER pipe a personal Claude Pro/Max OAuth or session token into a third-party/VPS reverse proxy or multi-user API relay, and ALWAYS open claude.ai via your isolated CES browser slot (Chrome or Firefox) — never daily multi-profile Chrome.",
    "Confirmed OS physical Location Services are OFF and NEVER open claude.ai inside domestic/embedded browsers (WeChat, 360, QQ, Quark, Sogou).",
)

# Doctor finding codes that represent ADVISORY warnings (v1.5.0: clock skew, STUN fallthrough & ipapi.is abuser/proxy flags are HARD!)
_ADVISORY_DOCTOR_FINDINGS = frozenset(
    {
        "os_ui_or_system_locale_mismatch",
        "os_culture_mismatch",
        "telemetry_opt_out_incomplete",
        "claude_permissions_deny_incomplete",
        "domestic_apps_missing_app_direct",
        "domestic_browsers_running",
        "target_slot_geolocation_not_blocked",
        "datacenter_asn_suspected",
        "banned_egress_subnet24_reused",
        "webrtc_stun_unreachable",
        "egress_metadata_unavailable",
        "egress_ip_shared_pool_abused",
        "default_proxy_port_fingerprint_exposed",
    }
)


def _infer_port_from_proxy_url(proxy_url: str, default_port: int = 7898) -> int:
    try:
        parsed = urllib.parse.urlparse(proxy_url)
        if parsed.port:
            return int(parsed.port)
    except Exception:
        pass
    return default_port


def run_preflight_gate(
    *,
    proxy_url: str = "auto",
    proxy_mode: str = "auto",
    firewall_mode: str = "strict",
    target_browser_slot: Optional[str] = None,
    residential_group: str = "auto",
    expected_listener_port: Optional[int] = None,
    expected_lang: str = "",
    expected_tz: str = "",
    run_probes: bool = True,
    allow_offline_preflight: bool = False,
    skip_clash: bool = False,
    skip_firewall: bool = False,
    allow_tz_mismatch: bool = False,
    allow_location_enabled: bool = False,
    allow_plaintext_backups: bool = False,
    ignore_stopped_wsl: bool = False,
    bind_active_slot: bool = False,
    clash_dir: Optional[Path] = None,
    home: Optional[Path] = None,
    platform_name: Optional[str] = None,
    ledger_path: Optional[Path] = None,
    probe_override: Optional[Dict[str, Any]] = None,
    configured_app_direct_presets: Optional[Sequence[str]] = None,
    configured_app_direct_extra_exes: Optional[Sequence[str]] = None,
    location_override: Optional[Dict[str, Any]] = None,
    domestic_audit_override: Optional[Dict[str, Any]] = None,
    conflict_override: Optional[Dict[str, Any]] = None,
    isolation_mode: str = "host",
    cage_override: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Hard pre-registration/pre-login readiness gate uniting local hygiene, firewall, probes & ban-ledger.

    Clearly separates HARD `blockers` (fatal security/residue/network/timezone failures -> ready=False)
    from ADVISORY `warnings` (non-deadlocking host caveats -> ready=True when blockers==0).
    """
    from .browser_ops import DEFAULT_TARGET_DOMAINS, audit_claude_browser_site_data, default_browser_profiles_dir
    from .browser_sqlite import audit_browser_sqlite_traces, detect_running_browsers
    from .cleanup import audit_environment, detect_running_claude_processes
    from .env_check import run_doctor
    from .privacy import audit_os_credential_store
    from .uninstaller import (
        audit_os_trash_claude_residues,
        audit_persistent_env_overrides,
        audit_wsl_claude_residues,
        discover_ide_claude_extensions,
        discover_ide_state_vscdb_files,
    )

    eff_fw_mode = (firewall_mode or "strict").strip().lower()
    eff_skip_fw = bool(skip_firewall or eff_fw_mode == "off")
    eff_iso = (isolation_mode or "host").strip().lower()
    eff_port = (
        expected_listener_port
        if expected_listener_port is not None
        else (_infer_port_from_proxy_url(proxy_url) if proxy_url not in ("auto", "direct", "") else None)
    )
    doc = run_doctor(
        expected_lang=expected_lang,
        expected_tz_substring=expected_tz,
        clash_dir=clash_dir,
        residential_group=residential_group,
        expected_listener_port=eff_port,
        target_browser_slot=target_browser_slot,
        run_probes=run_probes and probe_override is None and eff_iso != "cage",
        proxy_url=proxy_url,
        proxy_mode=proxy_mode,
        skip_clash=skip_clash,
        skip_firewall=eff_skip_fw,
        home=home,
        platform_name=platform_name,
        check_residues=True,
        ledger_path=ledger_path,
        probe_override=probe_override,
        configured_app_direct_presets=configured_app_direct_presets,
        configured_app_direct_extra_exes=configured_app_direct_extra_exes,
        location_override=location_override,
        domestic_audit_override=domestic_audit_override,
        conflict_override=conflict_override,
        isolation_mode=eff_iso,
        cage_override=cage_override,
    )

    if doc.get("isolation_mode") == "cage":
        h_eff = home or Path.home()
        cage_live = doc.get("cage") or {}
        cage_eh = cage_live.get("egress_hash")
        cage_s24 = cage_live.get("egress_subnet24_hash")
        ledger_check_c = check_ban_ledger_collisions(
            egress_hash=cage_eh,
            egress_subnet24_hash=cage_s24,
            browser_slot=target_browser_slot,
            home=h_eff,
            ledger_path=ledger_path,
        )
        aud_c = audit_environment(
            scopes=["identity", "telemetry", "sessions", "third-party"],
            home=home,
            platform_name=platform_name,
            check_processes=home is None,
        )
        actionable_c = [f.to_dict() for f in aud_c.findings if f.action != "manual-review"]
        backups_c = list_backup_runs(h_eff / ".ces-backups")
        trash_c = audit_os_trash_claude_residues(home=h_eff, platform_name=platform_name)

        c_blockers: List[str] = list(doc.get("findings") or [])
        c_warnings: List[str] = list(doc.get("notes") or [])
        if actionable_c and "host_claude_residue_remaining_with_cage" not in c_blockers:
            c_blockers.append(f"local_claude_residue_remaining ({len(actionable_c)} item(s))")
        if backups_c.get("run_count", 0) > 0:
            bmsg = f"unpurged_plaintext_backups_in_ces_backups ({backups_c['run_count']} run(s), {backups_c['total_mb']} MB)"
            if allow_plaintext_backups:
                c_warnings.append(bmsg)
            else:
                c_blockers.append(bmsg)
        if trash_c.get("count", 0) > 0:
            tmsg = f"claude_uninstall_backups_still_in_os_trash ({trash_c['count']} item(s))"
            if allow_plaintext_backups:
                c_warnings.append(tmsg)
            else:
                c_blockers.append(tmsg)
        if not ledger_check_c["ok"]:
            for col in ledger_check_c["collisions"]:
                if col["kind"] not in c_blockers:
                    c_blockers.append(col["kind"])
        for w in ledger_check_c.get("warnings") or []:
            if w["kind"] not in c_warnings:
                c_warnings.append(w["kind"])
        if not cage_eh and cage_live.get("installed") and not cage_live.get("account_locked"):
            c_warnings.append("cage_egress_ip_hash_not_reported_by_status_verify_in_cage_network_panel")

        ready_c = len(c_blockers) == 0
        bound_c = None
        if ready_c and bind_active_slot and target_browser_slot and cage_eh:
            bound_c = bind_active_slot_egress(target_browser_slot, cage_eh, home=h_eff, ledger_path=ledger_path)
        return {
            "gate": "preflight",
            "isolation_mode": "cage",
            "ready": ready_c,
            "blocker_count": len(c_blockers),
            "blockers": c_blockers,
            "warning_count": len(c_warnings),
            "warnings": c_warnings,
            "health": doc.get("health"),
            "cage": cage_live,
            "ban_ledger_check": ledger_check_c,
            "active_slot_binding": bound_c,
            "local_actionable_residue_count": len(actionable_c),
            "plaintext_backups_remaining_count": backups_c.get("run_count", 0),
            "human_sign_off_required": list(HUMAN_SIGN_OFF_CHECKLIST),
        }

    aud = audit_environment(
        scopes=["identity", "telemetry", "sessions", "third-party"],
        home=home,
        platform_name=platform_name,
        check_processes=home is None,
    )
    actionable_residues = [f.to_dict() for f in aud.findings if f.action != "manual-review"]
    proxy_log_aud = audit_environment(
        scopes=["proxy-logs"],
        home=home,
        platform_name=platform_name,
        check_processes=False,
    )
    proxy_log_residues = [f.to_dict() for f in proxy_log_aud.findings if f.action != "manual-review"]
    sql_aud = audit_browser_sqlite_traces(
        include_antifraud_domains=True, home=home, platform_name=platform_name
    )
    site_aud = audit_claude_browser_site_data(
        include_antifraud_domains=True, home=home, platform_name=platform_name
    )
    ide_exts = discover_ide_claude_extensions(home=home, platform_name=platform_name)
    vscdb_hits = discover_ide_state_vscdb_files(home=home, platform_name=platform_name)
    env_overrides = audit_persistent_env_overrides(home=home, platform_name=platform_name)
    wsl_hits = audit_wsl_claude_residues() if (home is None and (platform_name or sys.platform) == "win32") else []
    os_creds = (
        audit_os_credential_store(platform_name=platform_name)
        if home is None
        else {"entry_count": 0, "target_labels": []}
    )

    running_claude = detect_running_claude_processes() if home is None else []
    running_browsers = (
        [b for b, procs in sorted(detect_running_browsers().items()) if procs]
        if home is None
        else []
    )

    egress_hash = None
    subnet24_hash = None
    probes = doc.get("network_probes")
    if isinstance(probes, dict):
        hp = probes.get("http_proxy_probe") or {}
        egress_hash = hp.get("egress_hash")
        subnet24_hash = hp.get("egress_subnet24_hash")

    h_eff = home or Path.home()
    ledger_data = load_ban_ledger(ledger_path, home=h_eff)
    ledger_check = check_ban_ledger_collisions(
        egress_hash=egress_hash,
        egress_subnet24_hash=subnet24_hash,
        browser_slot=target_browser_slot,
        home=h_eff,
        ledger_path=ledger_path,
    )

    # Check if any previously banned browser or identity slots STILL linger on disk
    lingering_banned_browser_slots = [
        s for s in (ledger_data.get("banned_browser_slots") or []) if (default_browser_profiles_dir(h_eff) / s).exists()
    ]
    lingering_banned_identity_slots = [
        s for s in (ledger_data.get("banned_identity_slots") or []) if (default_identity_store(h_eff) / s).exists()
    ]
    banned_fps = set(ledger_data.get("banned_identity_fingerprints") or [])
    for slot_info in list_identity_slots(home=h_eff).get("slots") or []:
        if slot_info.get("identity_fingerprint") in banned_fps and slot_info["slot"] not in lingering_banned_identity_slots:
            lingering_banned_identity_slots.append(slot_info["slot"])

    backups_info = list_backup_runs(h_eff / ".ces-backups")
    os_trash_info = audit_os_trash_claude_residues(home=h_eff, platform_name=platform_name)
    git_email_collision = False
    banned_emails = set(ledger_data.get("banned_email_hashes") or [])
    if home is None and banned_emails:
        git_hashes = _read_git_email_hashes()
        if any(gh in banned_emails for gh in git_hashes):
            git_email_collision = True

    blockers: List[str] = []
    warnings: List[str] = []

    if not run_probes and probe_override is None:
        if not allow_offline_preflight:
            blockers.append("network_probes_skipped_cannot_verify_egress")
        else:
            warnings.append("network_probes_skipped_offline_override")
    if running_claude:
        blockers.append(f"running_claude_processes ({', '.join(running_claude)})")
    if actionable_residues:
        blockers.append(f"local_claude_residue_remaining ({len(actionable_residues)} item(s))")
    if proxy_log_residues:
        warnings.append(
            f"proxy_logs_present ({len(proxy_log_residues)} file(s); live Clash/Mihomo logs regenerate while probing)"
        )
    if sql_aud.get("locked_profile_count", 0) > 0:
        blockers.append(
            f"browser_sqlite_locked_profiles ({sql_aud['locked_profile_count']} profile(s); close all browsers)"
        )
    if sql_aud.get("total_rows", 0) > 0:
        if target_browser_slot:
            # When using an isolated slot, hard-block on ANY Claude/Anthropic rows OR any ces-slot rows,
            # while demoting unrelated host-browser antifraud cookies (e.g. daily Chrome Google/Cloudflare) to warning!
            sql_claude_only = audit_browser_sqlite_traces(
                include_antifraud_domains=False, home=home, platform_name=platform_name
            )
            ces_slot_rows = sum(
                int(p.get("total_hits", 0))
                for p in (sql_aud.get("profiles") or [])
                if str(p.get("browser") or "").startswith("ces-slot:")
            )
            if sql_claude_only.get("total_rows", 0) > 0 or ces_slot_rows > 0:
                blockers.append(f"browser_sqlite_claude_or_antifraud_rows_remaining ({sql_aud['total_rows']} row(s))")
            else:
                warnings.append(
                    f"host_browser_antifraud_rows_remaining ({sql_aud['total_rows']} row(s) in non-CES host browsers)"
                )
        else:
            blockers.append(f"browser_sqlite_claude_or_antifraud_rows_remaining ({sql_aud['total_rows']} row(s))")
    if site_aud.get("locked_quotamanager_count", 0) > 0:
        blockers.append(f"browser_quotamanager_locked ({site_aud['locked_quotamanager_count']} db(s))")
    if site_aud.get("hit_count", 0) > 0:
        if target_browser_slot:
            hard_site_hits = [
                h
                for h in (site_aud.get("hits") or [])
                if str(h.get("browser") or "").startswith("ces-slot:")
                or any(dom in str(h.get("path") or "").lower() for dom in DEFAULT_TARGET_DOMAINS)
                or any(dom in str(h.get("matched_host") or "").lower() for dom in DEFAULT_TARGET_DOMAINS)
            ]
            if hard_site_hits:
                blockers.append(f"browser_site_storage_remaining ({len(hard_site_hits)} item(s))")
            else:
                warnings.append(
                    f"host_browser_antifraud_site_storage_remaining ({site_aud['hit_count']} item(s) in non-CES host browsers)"
                )
        else:
            blockers.append(f"browser_site_storage_remaining ({site_aud['hit_count']} item(s))")
    tcc_all = sorted(set((site_aud.get("tcc_denied_paths") or []) + (sql_aud.get("tcc_denied_paths") or [])))
    if tcc_all:
        warnings.append(
            f"safari_tcc_permission_denied ({len(tcc_all)} path(s); grant Terminal Full Disk Access or clear Safari manually)"
        )
    if ide_exts:
        blockers.append(f"ide_claude_extensions_remaining ({len(ide_exts)} item(s))")
    if vscdb_hits:
        blockers.append(f"ide_state_vscdb_claude_keys_remaining ({len(vscdb_hits)} db(s))")
    if env_overrides:
        blockers.append(f"persistent_env_overrides_remaining ({len(env_overrides)} source(s))")
    if wsl_hits:
        unverified_wsl = [w for w in wsl_hits if w.get("status") == "stopped_or_unreachable"]
        real_wsl = [w for w in wsl_hits if w.get("status") != "stopped_or_unreachable"]
        if real_wsl:
            blockers.append(f"wsl_claude_residues_present ({len(real_wsl)} item(s); run `ces uninstall --purge-wsl --apply`)")
        if unverified_wsl:
            wsl_msg = (
                f"wsl_distros_stopped_unverified ({', '.join(str(w.get('distro')) for w in unverified_wsl)}; "
                "start WSL and re-run `ces uninstall --purge-wsl --apply`, or pass --ignore-stopped-wsl)"
            )
            if ignore_stopped_wsl:
                warnings.append(wsl_msg)
            else:
                blockers.append(wsl_msg)
    if os_creds.get("entry_count", 0) > 0:
        blockers.append(f"os_credential_store_claude_entries_remaining ({os_creds['entry_count']} entry(s))")
    elif os_creds.get("keyring_unverified"):
        warnings.append(f"os_credential_store_unverified ({os_creds.get('reason') or 'keyring_unavailable'})")
    if lingering_banned_browser_slots:
        blockers.append(f"banned_browser_slots_still_on_disk ({', '.join(lingering_banned_browser_slots)})")
    if lingering_banned_identity_slots:
        blockers.append(f"banned_identity_slots_still_on_disk ({', '.join(lingering_banned_identity_slots)})")
    if backups_info.get("run_count", 0) > 0:
        msg = (
            f"unpurged_plaintext_backups_in_ces_backups ({backups_info['run_count']} run(s), "
            f"{backups_info['total_mb']} MB; run `ces backups purge --apply --shred`)"
        )
        if allow_plaintext_backups:
            warnings.append(msg)
        else:
            blockers.append(msg)
    if os_trash_info.get("count", 0) > 0:
        tmsg = (
            f"claude_uninstall_backups_still_in_os_trash ({os_trash_info['count']} item(s) in "
            f"{os_trash_info.get('trash_dir')}; empty OS Trash once rollback is no longer needed)"
        )
        if allow_plaintext_backups:
            warnings.append(tmsg)
        else:
            blockers.append(tmsg)
    elif os_trash_info.get("trash_unverified"):
        warnings.append(
            "os_trash_unverified_tcc (grant Terminal Full Disk Access or verify Finder Trash is empty manually)"
        )
    if git_email_collision:
        warnings.append("banned_email_reused_in_git_config (update `git config --global user.email` before using Claude Code)")
    if not ledger_check["ok"]:
        for c in ledger_check["collisions"]:
            if c["kind"] not in blockers:
                blockers.append(c["kind"])
    for w in ledger_check.get("warnings") or []:
        if w["kind"] not in warnings:
            warnings.append(w["kind"])

    # Classify doctor findings into hard blockers vs advisory warnings (zero false-greens AND zero false-reds!)
    plat_eff = platform_name or sys.platform
    for finding_code in doc.get("findings") or []:
        if finding_code == "local_claude_residue_present" and actionable_residues:
            continue
        # Respect firewall_mode == "advisory" (default for vpn / external-proxy / none)
        if finding_code.startswith("firewall_") and (eff_fw_mode == "advisory" or eff_skip_fw):
            if finding_code not in warnings:
                warnings.append(finding_code)
            continue
        # On Windows/macOS, native Chrome ignores TZ env -> OS-vs-exit TZ mismatch is a HARD blocker unless overridden!
        if finding_code in ("os_vs_egress_timezone_mismatch", "os_timezone_mismatch"):
            if allow_tz_mismatch or (plat_eff.startswith("linux") and target_browser_slot):
                if finding_code not in warnings:
                    warnings.append(finding_code)
            elif finding_code not in blockers:
                blockers.append(finding_code)
            continue
        # Only demote host browser Chinese warnings when an isolated target slot is being validated
        if finding_code in ("chrome_profiles_with_zh_language", "other_browsers_with_zh_language"):
            if target_browser_slot:
                if finding_code not in warnings:
                    warnings.append(finding_code)
            elif finding_code not in blockers:
                blockers.append(finding_code)
            continue
        # In non-TUN external-proxy mode, raw OS UDP STUN mismatch is mitigated by Chromium WebRTC proxy policy
        if finding_code == "webrtc_udp_ip_mismatch_leak" and proxy_mode == "external-proxy" and (eff_skip_fw or eff_fw_mode == "advisory"):
            if "webrtc_udp_external_proxy_requires_browser_policy" not in warnings:
                warnings.append("webrtc_udp_external_proxy_requires_browser_policy")
            continue
        if finding_code == "os_location_services_enabled":
            if allow_location_enabled:
                if finding_code not in warnings:
                    warnings.append(finding_code)
            elif finding_code not in blockers:
                blockers.append(finding_code)
            continue
        if finding_code in _ADVISORY_DOCTOR_FINDINGS:
            if finding_code not in warnings:
                warnings.append(finding_code)
            continue
        if finding_code not in blockers:
            blockers.append(finding_code)

    # Check if rootless Unix firewall check could not verify active rules
    fw_g = doc.get("firewall_guard") or {}
    if not eff_skip_fw and isinstance(fw_g, dict) and fw_g.get("requires_root") and not fw_g.get("available"):
        code = "firewall_unix_unverified_or_not_installed"
        if eff_fw_mode == "strict":
            if code not in blockers:
                blockers.append(code)
        elif code not in warnings:
            warnings.append(code)

    if running_browsers and not sql_aud.get("locked_profile_count"):
        warnings.append(f"browsers_currently_running ({', '.join(running_browsers)})")

    # Preserve non-blocking advisory warning when daily host Chrome has Chinese prefs while using a clean isolated slot
    if target_browser_slot and "chrome_profiles_with_zh_language" not in warnings and "chrome_profiles_with_zh_language" not in blockers:
        chrome_profs = ((doc.get("browsers") or {}).get("chrome") or {}).get("profiles") or []
        if any(p.get("has_zh") for p in chrome_profs if isinstance(p, dict)):
            warnings.append("chrome_profiles_with_zh_language")

    # Surface non-blocking advisory notice when claude.ai returned expected Cloudflare JS challenge to Python headless probe
    if isinstance(probes, dict) and "anthropic_edge_blocked" not in blockers:
        anth_eps = probes.get("anthropic_endpoints")
        anth_vals = list(anth_eps.values()) if isinstance(anth_eps, dict) else (anth_eps if isinstance(anth_eps, list) else [])
        if any(isinstance(ep, dict) and ep.get("headless_challenge") and not ep.get("blocked") for ep in anth_vals):
            warnings.append(
                "claude_web_headless_cf_challenge_verify_in_browser (expected for Python TLS; confirm https://claude.ai loads in your isolated browser)"
            )

    ready = len(blockers) == 0
    bound_info = None
    if ready and bind_active_slot and target_browser_slot and egress_hash:
        bound_info = bind_active_slot_egress(
            target_browser_slot, egress_hash, home=h_eff, ledger_path=ledger_path
        )

    return {
        "gate": "preflight",
        "ready": ready,
        "blocker_count": len(blockers),
        "blockers": blockers,
        "warning_count": len(warnings),
        "warnings": warnings,
        "health": doc.get("health"),
        "ban_ledger_check": ledger_check,
        "active_slot_binding": bound_info,
        "local_actionable_residue_count": len(actionable_residues),
        "browser_sqlite_remaining_rows": sql_aud.get("total_rows", 0),
        "browser_sqlite_locked_profiles": sql_aud.get("locked_profile_count", 0),
        "browser_site_storage_remaining": site_aud.get("hit_count", 0),
        "ide_extensions_remaining": len(ide_exts),
        "ide_state_vscdb_remaining_dbs": len(vscdb_hits),
        "persistent_env_overrides_remaining": len(env_overrides),
        "os_credentials_remaining_count": os_creds.get("entry_count", 0),
        "plaintext_backups_remaining_count": backups_info.get("run_count", 0),
        "human_sign_off_required": list(HUMAN_SIGN_OFF_CHECKLIST),
    }


def run_reset_wizard(
    *,
    backup_root: Path,
    proxy_url: str = "http://127.0.0.1:7898",
    banned_browser_slot: Optional[str] = None,
    banned_identity_slot: Optional[str] = None,
    mark_current_egress_banned: bool = True,
    purge_all_claude_dir: bool = False,
    purge_deep_browser_caches: bool = True,
    purge_all_browser_slots: bool = False,
    purge_wsl: bool = True,
    run_pkg_uninstall: bool = False,
    workspace_roots: Sequence[Path] = (),
    apply: bool = False,
    use_os_trash: bool = True,
    home: Optional[Path] = None,
    platform_name: Optional[str] = None,
    ledger_path: Optional[Path] = None,
    allow_running_processes: bool = False,
    egress_hash_override: Optional[str] = None,
    egress_subnet24_hash_override: Optional[str] = None,
    isolation_mode: str = "host",
    cage_override: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Single-command post-ban reset orchestrator: record banned IP/slots -> full deep wipe -> privacy re-seed.

    v1.1.0 fail-closed guarantees:
      - When `apply=True` and `mark_current_egress_banned=True`, ABORTS before wiping local state if the
        banned exit IP hash cannot be probed (pass `--proxy-url <working_url_or_direct>` or `--skip-mark-egress`).
      - Defaults `purge_deep_browser_caches=True` so Local Storage / Session Storage / Service Worker / Trust Tokens
        do not survive post-ban resets.
    """
    from .browser_ops import default_browser_profiles_dir
    from .privacy import apply_privacy_flags
    from .probes import probe_http_proxy_egress
    from .uninstaller import apply_uninstall, audit_uninstall

    explicit_home = home is not None
    h = home or Path.home()
    eff_iso = (isolation_mode or "host").strip().lower()

    egress_hash = egress_hash_override
    subnet24_hash = egress_subnet24_hash_override
    egress_probe_error: Optional[str] = None
    wizard_warnings: List[str] = []
    cage_live_info: Optional[Dict[str, Any]] = None
    if eff_iso == "cage":
        from .cage_bridge import inspect_cage_live

        cage_live_info = (
            dict(cage_override)
            if cage_override is not None
            else inspect_cage_live(home=h if explicit_home else None, platform_name=platform_name)
        )
        if mark_current_egress_banned and not egress_hash and cage_live_info.get("egress_hash"):
            egress_hash = cage_live_info.get("egress_hash")
            subnet24_hash = cage_live_info.get("egress_subnet24_hash")
    if mark_current_egress_banned and not egress_hash:
        if proxy_url:
            _, http_res = probe_http_proxy_egress(proxy_url)
            if http_res.get("ok"):
                egress_hash = http_res.get("egress_hash")
                subnet24_hash = http_res.get("egress_subnet24_hash")
            else:
                egress_probe_error = str(http_res.get("status") or http_res.get("error_type") or "probe_failed")
                wizard_warnings.append(
                    "CRITICAL: Could not probe current banned exit IP ("
                    + egress_probe_error
                    + "). Pass a working --proxy-url (or 'direct'), run `ces ban-record --egress-hash <hash>`, "
                    "or pass --skip-mark-egress to override."
                )
        else:
            egress_probe_error = "no_proxy_url"
            wizard_warnings.append(
                "CRITICAL: No proxy_url configured; cannot probe current banned exit IP. "
                "Pass --proxy-url <url_or_direct> or --skip-mark-egress to override."
            )

    # Auto-discover any saved ~/.ces-identities slot matching the current banned fingerprint (incl. CLAUDE_CONFIG_DIR)
    active_fp: Optional[str] = None
    active_email_hash: Optional[str] = None
    for cj in _resolve_all_claude_json_paths(home=h):
        if active_fp is None:
            active_fp = _fingerprint_claude_json(cj)
        if active_email_hash is None:
            active_email_hash = _extract_claude_email_hash(cj)
    matched_id_slots: List[str] = []
    if banned_identity_slot:
        matched_id_slots.append(banned_identity_slot.strip())
    if active_fp:
        for slot_info in list_identity_slots(home=h).get("slots") or []:
            if slot_info.get("identity_fingerprint") == active_fp and slot_info["slot"] not in matched_id_slots:
                matched_id_slots.append(slot_info["slot"])

    # Warn if existing CES browser slots exist on disk and aren't slated for ban/purge
    existing_browser_slots: List[str] = []
    bp_root = default_browser_profiles_dir(h)
    if bp_root.is_dir():
        existing_browser_slots = sorted(p.name for p in bp_root.iterdir() if p.is_dir())
    if existing_browser_slots and not banned_browser_slot and not purge_all_browser_slots:
        wizard_warnings.append(
            f"Existing isolated browser slot(s) found on disk ({', '.join(existing_browser_slots)}) without --banned-slot "
            "or --purge-all-browser-slots. Pass --banned-slot <name> or --purge-all-browser-slots to prevent accidental reuse."
        )

    if not apply:
        aud = audit_uninstall(
            home=h if explicit_home else None,
            platform_name=platform_name,
            workspace_roots=workspace_roots,
            include_browser_cookies=True,
            include_antifraud_domains=True,
            check_processes=not allow_running_processes,
        )
        return {
            "mode": "dry-run",
            "will_record_banned_egress_hash": egress_hash,
            "will_record_banned_egress_subnet24_hash": subnet24_hash,
            "will_record_banned_browser_slot": banned_browser_slot,
            "will_record_and_purge_identity_slots": matched_id_slots,
            "purge_deep_browser_caches": purge_deep_browser_caches,
            "egress_probe_error": egress_probe_error,
            "warnings": wizard_warnings,
            "audit_summary": {
                "estimated_reclaimable_mb": aud["estimated_reclaimable_mb"],
                "claude_json_identity_fields_count": len(aud["claude_json_identity_fields"]),
                "ide_extensions_count": len(aud["ide_extensions"]),
                "ide_state_vscdb_hits_count": len(aud["ide_state_vscdb_hits"]),
                "browser_site_hits": aud["browser_site_storage"]["hit_count"],
                "browser_sqlite_rows": aud["browser_sqlite_traces"]["total_rows"],
                "browser_sqlite_locked_profiles": aud["browser_sqlite_traces"].get("locked_profile_count", 0),
                "os_credentials_count": aud["os_credential_store"]["entry_count"],
                "persistent_env_overrides_count": len(aud["persistent_env_overrides"]),
                "ces_identity_slots_count": len(aud.get("ces_identity_slots") or []),
            },
            "note": "Dry-run only. Close Claude, IDEs & ALL browsers (including tray), then re-run with --apply.",
            "next_after_apply": [
                "Switch to a BRAND-NEW static residential ISP IP (different /24 preferred).",
                "Align OS timezone (`ces align --from-proxy --apply`) and verify `git config --global user.email`.",
                "Run `ces backups purge --apply --shred` once verified, then `ces preflight --target-slot <brand-new-slot> --bind-slot`.",
            ],
        }

    # Fail-closed guard: NEVER wipe local state if user wanted to record banned exit IP and probing failed!
    if mark_current_egress_banned and not egress_hash:
        return {
            "mode": "aborted",
            "aborted": True,
            "error": "egress_probe_failed",
            "egress_probe_error": egress_probe_error,
            "warnings": wizard_warnings,
            "detail": (
                "Fail-closed abort: could not probe current banned exit IP hash before wiping. "
                "Start your banned proxy (or pass --proxy-url <url_or_direct>) so ban-ledger.json records the banned IP, "
                "or explicitly pass --skip-mark-egress to proceed without recording the IP."
            ),
        }

    recorded = record_ban_event(
        egress_hash=egress_hash if mark_current_egress_banned else None,
        egress_subnet24_hash=subnet24_hash if mark_current_egress_banned else None,
        browser_slot=banned_browser_slot,
        identity_slot=matched_id_slots[0] if matched_id_slots else None,
        identity_fingerprint=active_fp,
        email_hash=active_email_hash,
        note="Recorded via ces reset-wizard before post-ban wipe",
        home=h,
        ledger_path=ledger_path,
    )
    for extra_id_slot in matched_id_slots[1:]:
        record_ban_event(
            identity_slot=extra_id_slot,
            identity_fingerprint=active_fp,
            note="Auto-matched banned identity slot",
            home=h,
            ledger_path=ledger_path,
        )

    uninst = apply_uninstall(
        backup_root=backup_root,
        home=h if explicit_home else None,
        platform_name=platform_name,
        workspace_roots=workspace_roots,
        purge_all_claude_dir=purge_all_claude_dir,
        include_browser_cookies=True,
        include_antifraud_domains=True,
        purge_deep_browser_caches=purge_deep_browser_caches,
        purge_browser_slots=[banned_browser_slot] if banned_browser_slot else (),
        purge_all_browser_slots=purge_all_browser_slots,
        purge_identity_slots=matched_id_slots,
        purge_os_credentials=True,
        purge_env_overrides=True,
        purge_cc_switch=True,
        purge_wsl=purge_wsl,
        include_proxy_logs=True,
        run_pkg_uninstall=run_pkg_uninstall,
        use_os_trash=use_os_trash,
        allow_running_processes=allow_running_processes,
    )

    # Clear stale in-process env overrides so privacy re-seed writes to the clean default ~/.claude/settings.json
    saved_env_backup: Dict[str, str] = {}
    for k in ("CLAUDE_CONFIG_DIR", "ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"):
        if k in os.environ:
            saved_env_backup[k] = os.environ.pop(k)
    try:
        privacy_seeded = apply_privacy_flags(home=h, backup_root=backup_root)
    finally:
        if explicit_home:
            os.environ.update(saved_env_backup)

    if uninst.get("browser_sqlite_errors"):
        wizard_warnings.append(
            f"Some browser SQLite databases reported cleanup errors ({len(uninst['browser_sqlite_errors'])}). Inspect uninstall.browser_sqlite_errors."
        )
    wizard_warnings.append(
        "Plaintext backup copies of scrubbed credentials/cookies remain in ~/.ces-backups/ and OS Trash for rollback safety. "
        "Before logging into a new account, verify recovery isn't needed and run `ces backups purge --apply --shred` + empty OS Recycle Bin/Trash, "
        "and check `git config --global user.email` so commits don't reuse the banned email."
    )

    preflight_proxy_flag = f" --proxy-url {proxy_url}" if proxy_url else ""
    next_steps = (
        [
            "1. Open Claude Cage -> Settings -> Environment & Recovery -> One-Click Machine & Fingerprint Reset (rotates VM UUID/MAC/SMBIOS/machine-id & browser data; preserves host projects & vault).",
            "2. Inside Claude Cage -> Settings -> Network & Proxy, switch to a BRAND-NEW static residential exit IP in a different /24 subnet.",
            "3. Run `ces backups purge --apply --shred` and empty OS Trash once host rollback is no longer needed.",
            "4. Run `ces preflight --mode cage` until ready=true, then complete every item in the human sign-off checklist.",
        ]
        if eff_iso == "cage"
        else [
            "1. Rotate your static residential exit IP to a BRAND-NEW IP (ban-ledger blocks exact IP reuse & warns on same /24!).",
            "2. Align OS timezone with your new exit IP (`ces align --from-proxy --apply`) and verify `git config --global user.email` does not reuse the banned email.",
            "3. Run `ces backups purge --apply --shred` and empty OS Trash once verified.",
            f"4. Run `ces preflight --target-slot <brand-new-slot>{preflight_proxy_flag} --bind-slot` until ready=true, then complete every item in the human sign-off checklist.",
        ]
    )
    return {
        "mode": "apply",
        "isolation_mode": eff_iso,
        "ban_ledger_recorded": recorded,
        "egress_probe_error": egress_probe_error,
        "warnings": wizard_warnings,
        "uninstall": uninst,
        "privacy_opt_out_reseeded": privacy_seeded,
        "cage": cage_live_info,
        "next_steps_required": next_steps,
    }
