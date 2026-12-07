"""Granular Claude Code session explorer and selective pruner.

Inspects ~/.claude/projects per project folder, reports disk usage, transcript age,
and whether JSONL files embed prior accountUuid / organizationUuid identifiers,
and supports selective pruning into a backup / Recycle Bin without touching
authentication, skills, hooks, or MCP configs.
"""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
import re
from typing import Any, Dict, List, Optional

from .backup import BackupTransaction
from .cleanup import detect_running_claude_processes

_UUID_MARKER_RE = re.compile(r'"(?:accountUuid|organizationUuid|userID|machineID)"\s*:')


def _inspect_jsonl_has_account_markers(path: Path, sample_bytes: int = 131072) -> bool:
    try:
        with path.open("rb") as fh:
            chunk = fh.read(sample_bytes).decode("utf-8", errors="ignore")
        return bool(_UUID_MARKER_RE.search(chunk))
    except OSError:
        return False


def list_sessions(
    *,
    home: Optional[Path] = None,
    sort_by: str = "size",
) -> Dict[str, Any]:
    """Summarize ~/.claude/projects (and any CLAUDE_CONFIG_DIR/projects) session transcripts."""
    from .cleanup import resolve_all_claude_config_dirs

    explicit_home = home is not None
    home_eff = home or Path.home()
    config_dirs = resolve_all_claude_config_dirs(home=home_eff if explicit_home else None)
    projects_roots = [d / "projects" for d in config_dirs]
    projects_root = projects_roots[0]
    projects: List[Dict[str, Any]] = []
    total_bytes = 0
    total_files = 0

    for pr_root in projects_roots:
        if not pr_root.is_dir():
            continue
        for proj_dir in sorted(pr_root.iterdir()):
            if not proj_dir.is_dir():
                continue
            jsonl_files = list(proj_dir.rglob("*.jsonl"))
            if not jsonl_files:
                continue
            proj_bytes = 0
            oldest_ts: Optional[float] = None
            newest_ts: Optional[float] = None
            embedded_uuid_count = 0
            for jf in jsonl_files:
                try:
                    st = jf.stat()
                except OSError:
                    continue
                proj_bytes += st.st_size
                oldest_ts = st.st_mtime if oldest_ts is None else min(oldest_ts, st.st_mtime)
                newest_ts = st.st_mtime if newest_ts is None else max(newest_ts, st.st_mtime)
                if _inspect_jsonl_has_account_markers(jf):
                    embedded_uuid_count += 1
            total_bytes += proj_bytes
            total_files += len(jsonl_files)
            projects.append(
                {
                    "project": proj_dir.name,
                    "session_files": len(jsonl_files),
                    "size_bytes": proj_bytes,
                    "size_mb": round(proj_bytes / (1024 * 1024), 3),
                    "oldest_utc": (
                        dt.datetime.fromtimestamp(oldest_ts, tz=dt.timezone.utc).isoformat()
                        if oldest_ts is not None
                        else None
                    ),
                    "newest_utc": (
                        dt.datetime.fromtimestamp(newest_ts, tz=dt.timezone.utc).isoformat()
                        if newest_ts is not None
                        else None
                    ),
                    "newest_ts": newest_ts or 0.0,
                    "files_with_account_uuid": embedded_uuid_count,
                }
            )

    if sort_by == "age":
        projects.sort(key=lambda r: r["newest_ts"])
    else:
        projects.sort(key=lambda r: r["size_bytes"], reverse=True)

    for p in projects:
        p.pop("newest_ts", None)

    return {
        "projects_dir": str(projects_root),
        "project_count": len(projects),
        "total_session_files": total_files,
        "total_size_mb": round(total_bytes / (1024 * 1024), 3),
        "projects": projects,
    }


def prune_sessions(
    *,
    home: Optional[Path] = None,
    backup_root: Optional[Path] = None,
    older_than_days: Optional[float] = None,
    min_size_mb: Optional[float] = None,
    project_filter: Optional[str] = None,
    apply: bool = False,
    use_os_trash: bool = True,
    allow_running_claude: bool = False,
) -> Dict[str, Any]:
    """Selectively prune stale or oversized JSONL transcripts without touching credentials/skills."""
    from .cleanup import resolve_all_claude_config_dirs

    explicit_home = home is not None
    home_eff = home or Path.home()
    config_dirs = resolve_all_claude_config_dirs(home=home_eff if explicit_home else None)
    projects_roots = [d / "projects" for d in config_dirs]
    if older_than_days is None and min_size_mb is None and not project_filter:
        raise ValueError(
            "Specify at least one filter (--older-than-days, --min-size-mb, or --project) to avoid wiping all sessions."
        )

    now_ts = dt.datetime.now(dt.timezone.utc).timestamp()
    cutoff_ts = (now_ts - older_than_days * 86400.0) if older_than_days is not None else None
    min_bytes = int(min_size_mb * 1024 * 1024) if min_size_mb is not None else None

    candidates: List[Dict[str, Any]] = []
    for projects_root in projects_roots:
        if not projects_root.is_dir():
            continue
        for proj_dir in sorted(projects_root.iterdir()):
            if not proj_dir.is_dir():
                continue
            if project_filter and project_filter.lower() not in proj_dir.name.lower():
                continue
            for jf in sorted(proj_dir.rglob("*.jsonl")):
                try:
                    st = jf.stat()
                except OSError:
                    continue
                if cutoff_ts is not None and st.st_mtime > cutoff_ts:
                    continue
                if min_bytes is not None and st.st_size < min_bytes:
                    continue
                candidates.append(
                    {
                        "project": proj_dir.name,
                        "path": str(jf),
                        "size_bytes": st.st_size,
                        "modified_utc": dt.datetime.fromtimestamp(
                            st.st_mtime, tz=dt.timezone.utc
                        ).isoformat(),
                    }
                )

    total_reclaim_mb = round(sum(c["size_bytes"] for c in candidates) / (1024 * 1024), 3)
    if not apply:
        return {
            "mode": "dry-run",
            "matched_count": len(candidates),
            "reclaimable_mb": total_reclaim_mb,
            "candidates": candidates,
        }

    if not allow_running_claude:
        running = detect_running_claude_processes()
        if running:
            raise RuntimeError(
                "Refusing to prune sessions while Claude processes are active: " + ", ".join(running)
            )

    if not candidates:
        return {
            "mode": "apply",
            "pruned_count": 0,
            "reclaimed_mb": 0.0,
            "backup_dir": None,
        }

    tx = BackupTransaction(backup_root or (home_eff / ".ces-backups"), label="ces-sessions-prune")
    pruned = 0
    for c in candidates:
        p = Path(c["path"])
        if p.exists():
            tx.quarantine_move(p, scope="sessions", use_os_trash=use_os_trash)
            pruned += 1

    return {
        "mode": "apply",
        "pruned_count": pruned,
        "reclaimed_mb": total_reclaim_mb,
        "backup_dir": str(tx.run_dir),
    }
