"""Named Claude / Claude Code local identity slot archive & switching.

Allows users to save, inspect, switch, and safely recycle isolated local Claude
identity slots (~/.claude.json + ~/.claude/.credentials.json + optional projects
metadata) without cross-contaminating accounts or exposing raw credentials.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from pathlib import Path
import shutil
from typing import Any, Dict, List, Optional

from .backup import BackupTransaction, atomic_write_text, sha256_file
from .cleanup import detect_running_claude_processes, resolve_claude_config_dir
from .models import CLAUDE_JSON_IDENTITY_FIELDS

# Stable account/device identifiers only (excludes volatile counters like numStartups/cachedStatsigGates
# so saved banned identity slots ALWAYS remain matchable across CLI runs!).
_STABLE_IDENTITY_FP_FIELDS = (
    "userID",
    "machineID",
    "anonymousId",
    "oauthAccount",
    "accountUuid",
    "organizationUuid",
    "clientId",
)


def default_identity_store(home: Optional[Path] = None) -> Path:
    return (home or Path.home()) / ".ces-identities"


def _validate_slot_name(name: str) -> str:
    clean = name.strip()
    if not clean or any(ch in clean for ch in "/\\:*?\"<>| ") or clean in (".", ".."):
        raise ValueError(f"Invalid identity slot name: {name!r}")
    return clean


def _fingerprint_claude_json(path: Path) -> Optional[str]:
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    ident_subset = {k: data.get(k) for k in _STABLE_IDENTITY_FP_FIELDS if k in data}
    if not ident_subset:
        ident_subset = {k: data.get(k) for k in CLAUDE_JSON_IDENTITY_FIELDS if k in data}
    if not ident_subset:
        return None
    raw = json.dumps(ident_subset, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:12]


def save_identity_slot(
    slot_name: str,
    *,
    home: Optional[Path] = None,
    store_dir: Optional[Path] = None,
    include_sessions: bool = False,
    overwrite: bool = False,
) -> Dict[str, Any]:
    """Archive the currently active local Claude identity into a named slot."""
    explicit_home = home is not None
    home = home or Path.home()
    store = store_dir or default_identity_store(home)
    slot = _validate_slot_name(slot_name)
    slot_dir = store / slot
    if slot_dir.exists():
        if not overwrite:
            raise FileExistsError(f"Identity slot '{slot}' already exists. Pass overwrite=True to replace.")
        tx_ow = BackupTransaction(home / ".ces-backups", label=f"ces-identity-overwrite-{slot}")
        tx_ow.quarantine_move(slot_dir, scope="identity", use_os_trash=False, note="Pre-overwrite slot backup")

    slot_dir.mkdir(parents=True, exist_ok=True)
    claude_dir = resolve_claude_config_dir(home=home if explicit_home else None)
    claude_json = home / ".claude.json"
    creds_json = claude_dir / ".credentials.json"
    ant_did = claude_dir / "ant-did"
    ant_reg = claude_dir / "ant-device-registry.json"
    projects_dir = claude_dir / "projects"

    captured: List[Dict[str, Any]] = []
    if claude_json.is_file():
        dst = slot_dir / "claude.json"
        shutil.copy2(claude_json, dst)
        captured.append({"kind": "claude_json", "sha256": sha256_file(dst)})
    if creds_json.is_file():
        dst = slot_dir / "credentials.json"
        shutil.copy2(creds_json, dst)
        captured.append({"kind": "credentials_json", "sha256": sha256_file(dst)})
    for kind_name, src_f, dst_name in (
        ("ant_did", ant_did, "ant-did"),
        ("ant_device_registry", ant_reg, "ant-device-registry.json"),
    ):
        if src_f.is_file():
            dst = slot_dir / dst_name
            shutil.copy2(src_f, dst)
            captured.append({"kind": kind_name, "sha256": sha256_file(dst)})
    if include_sessions and projects_dir.is_dir():
        shutil.copytree(projects_dir, slot_dir / "projects", symlinks=True, ignore_dangling_symlinks=True)
        captured.append({"kind": "projects_dir", "sha256": None})

    meta = {
        "schema_version": 1,
        "slot": slot,
        "created_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "identity_fingerprint": _fingerprint_claude_json(claude_json),
        "include_sessions": include_sessions,
        "captured": captured,
    }
    atomic_write_text(slot_dir / "slot-meta.json", json.dumps(meta, ensure_ascii=False, indent=2) + "\n")
    return meta


def list_identity_slots(
    *, home: Optional[Path] = None, store_dir: Optional[Path] = None
) -> Dict[str, Any]:
    """List saved identity slots and indicate which slot matches the active environment."""
    home = home or Path.home()
    store = store_dir or default_identity_store(home)
    active_fp = _fingerprint_claude_json(home / ".claude.json")
    slots: List[Dict[str, Any]] = []
    if store.is_dir():
        for sub in sorted(store.iterdir()):
            meta_file = sub / "slot-meta.json"
            if not sub.is_dir() or not meta_file.is_file():
                continue
            try:
                meta = json.loads(meta_file.read_text(encoding="utf-8"))
            except Exception:
                continue
            slot_fp = meta.get("identity_fingerprint")
            slots.append(
                {
                    "slot": meta.get("slot", sub.name),
                    "created_utc": meta.get("created_utc"),
                    "identity_fingerprint": slot_fp,
                    "is_active": bool(active_fp and slot_fp and active_fp == slot_fp),
                    "has_credentials": (sub / "credentials.json").is_file(),
                    "has_sessions": (sub / "projects").is_dir(),
                }
            )
    return {
        "store_dir": str(store),
        "active_fingerprint": active_fp,
        "slot_count": len(slots),
        "slots": slots,
    }


def switch_identity_slot(
    slot_name: str,
    *,
    home: Optional[Path] = None,
    store_dir: Optional[Path] = None,
    backup_root: Optional[Path] = None,
    allow_running_claude: bool = False,
    allow_banned_slot: bool = False,
) -> Dict[str, Any]:
    """Back up the current active identity and atomically switch to a saved slot."""
    from .ban_ledger import check_ban_ledger_collisions

    home = home or Path.home()
    store = store_dir or default_identity_store(home)
    slot = _validate_slot_name(slot_name)
    slot_dir = store / slot
    if not (slot_dir / "slot-meta.json").is_file():
        raise FileNotFoundError(f"Identity slot not found: {slot}")

    if not allow_banned_slot:
        slot_fp = _fingerprint_claude_json(slot_dir / "claude.json")
        if slot_fp is None:
            try:
                slot_fp = json.loads((slot_dir / "slot-meta.json").read_text(encoding="utf-8")).get(
                    "identity_fingerprint"
                )
            except Exception:
                slot_fp = None
        chk = check_ban_ledger_collisions(
            identity_slot=slot,
            identity_fingerprint=slot_fp,
            home=home,
        )
        if not chk["ok"]:
            reasons = "; ".join(c["detail"] for c in chk["collisions"])
            raise RuntimeError(
                f"Refusing to switch to banned identity slot '{slot}': {reasons}"
            )

    if not allow_running_claude:
        running = detect_running_claude_processes()
        if running:
            raise RuntimeError(
                "Refusing to switch identity while Claude processes are running: " + ", ".join(running)
            )

    explicit_home = home is not None
    home = home or Path.home()
    claude_dir = resolve_claude_config_dir(home=home if explicit_home else None)
    broot = backup_root or (home / ".ces-backups")
    tx = BackupTransaction(broot, label=f"ces-identity-switch-{slot}")
    claude_json = claude_dir / ".claude.json" if (claude_dir / ".claude.json").is_file() else (home / ".claude.json")
    creds_json = claude_dir / ".credentials.json"
    projects_dir = claude_dir / "projects"

    if claude_json.is_file():
        tx.snapshot_copy(claude_json, scope="identity", note="Pre-switch backup")
    if creds_json.is_file():
        tx.snapshot_copy(creds_json, scope="identity", note="Pre-switch backup")

    swapped: List[str] = []
    src_cjson = slot_dir / "claude.json"
    if src_cjson.is_file():
        shutil.copy2(src_cjson, claude_json)
        swapped.append("claude.json")
    elif claude_json.is_file():
        tx.quarantine_move(claude_json, scope="identity", use_os_trash=False, note="Cleared absent slot claude.json")

    src_creds = slot_dir / "credentials.json"
    creds_json.parent.mkdir(parents=True, exist_ok=True)
    if src_creds.is_file():
        shutil.copy2(src_creds, creds_json)
        swapped.append("credentials.json")
    elif creds_json.is_file():
        tx.quarantine_move(creds_json, scope="identity", use_os_trash=False, note="Cleared absent slot creds")

    # Isolate device identity files across slots so old machine/device IDs never bleed across accounts
    for fname in ("ant-did", "ant-device-registry.json"):
        live_f = claude_dir / fname
        slot_f = slot_dir / fname
        if live_f.is_file():
            tx.snapshot_copy(live_f, scope="identity", note=f"Pre-switch backup of {fname}")
        if slot_f.is_file():
            shutil.copy2(slot_f, live_f)
            swapped.append(fname)
        elif live_f.is_file():
            tx.quarantine_move(live_f, scope="identity", use_os_trash=False, note=f"Cleared absent slot {fname}")

    # Isolate top-level ~/.ant-did, ~/.mcp-auth, and ~/.claude.json.backup* files
    for home_bleed in (home / ".ant-did", home / ".mcp-auth"):
        if home_bleed.exists():
            tx.quarantine_move(home_bleed, scope="identity", use_os_trash=False, note=f"Pre-switch isolate {home_bleed.name}")
    for cjb in sorted(home.glob(".claude.json.backup*")):
        if cjb.is_file():
            tx.quarantine_move(cjb, scope="identity", use_os_trash=False, note="Pre-switch isolate claude.json backup")

    # Always quarantine live session/telemetry/cache/policy state so zero cross-slot bleed occurs!
    for bleed_item in (
        "history.jsonl",
        "daemon-auth-status.json",
        "daemon-auth-cooldown",
        "daemon.status.json",
        "mcp-needs-auth-cache.json",
        "policy-limits.json",
        "remote-settings.json",
        "stats-cache.json",
        "telemetry",
        "statsig",
        "sessions",
        "session-env",
        "todos",
        "transcripts",
        "plans",
        "agent-memory",
        "teams",
        "usage-data",
        "cache",
        "file-history",
        "paste-cache",
        "shell-snapshots",
    ):
        lp = claude_dir / bleed_item
        if lp.exists():
            tx.quarantine_move(lp, scope="sessions", use_os_trash=False, note=f"Pre-switch isolate {bleed_item}")
    src_projects = slot_dir / "projects"
    if projects_dir.is_dir():
        tx.quarantine_move(projects_dir, scope="sessions", use_os_trash=False, note="Pre-switch projects")
    if src_projects.is_dir():
        shutil.copytree(src_projects, projects_dir, symlinks=True, ignore_dangling_symlinks=True)
        swapped.append("projects")

    return {
        "switched_to": slot,
        "swapped_items": swapped,
        "backup_dir": str(tx.run_dir),
        "active_fingerprint": _fingerprint_claude_json(claude_json),
    }


def delete_identity_slot(
    slot_name: str,
    *,
    home: Optional[Path] = None,
    store_dir: Optional[Path] = None,
    backup_root: Optional[Path] = None,
    use_os_trash: bool = True,
) -> Dict[str, Any]:
    """Safely remove a saved slot via backup + Recycle Bin / quarantine."""
    home = home or Path.home()
    store = store_dir or default_identity_store(home)
    slot = _validate_slot_name(slot_name)
    slot_dir = store / slot
    if not slot_dir.is_dir():
        raise FileNotFoundError(f"Identity slot not found: {slot}")
    broot = backup_root or (home / ".ces-backups")
    tx = BackupTransaction(broot, label=f"ces-identity-delete-{slot}")
    entry = tx.quarantine_move(slot_dir, scope="identity", use_os_trash=use_os_trash)
    return {"deleted_slot": slot, "operation": entry["operation"], "backup_dir": str(tx.run_dir)}
