"""Backup-first quarantine and OS Recycle Bin / Trash helpers.

Safety invariant: claude-env-shield never permanently deletes user data with
unconditional unlink/rmtree. Every modified or removed path is first backed up
with SHA-256 digests and (when removed) moved to a timestamped quarantine or
the OS Recycle Bin / Trash.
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
from typing import Any, Dict, List


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.ces-tmp-{os.getpid()}")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def atomic_write_text(path: Path, text: str) -> None:
    atomic_write_bytes(path, text.encode("utf-8"))


class BackupTransaction:
    """Timestamped backup + quarantine journal supporting clean restoration."""

    def __init__(self, base_dir: Path, label: str = "cleanup") -> None:
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        candidate = base_dir / f"{label}-{stamp}"
        counter = 1
        while candidate.exists():
            candidate = base_dir / f"{label}-{stamp}-{counter:02d}"
            counter += 1
        self.run_dir = candidate
        self.files_dir = self.run_dir / "files"
        self.manifest_path = self.run_dir / "manifest.json"
        self.entries: List[Dict[str, Any]] = []

    def ensure_dirs(self) -> None:
        self.files_dir.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            for d in (self.run_dir.parent, self.run_dir, self.files_dir):
                try:
                    os.chmod(d, 0o700)
                except OSError:
                    pass

    def _dest_for(self, src: Path, index: int) -> Path:
        safe_name = src.name or "root"
        return self.files_dir / f"{index:03d}_{safe_name}"

    def snapshot_copy(self, src: Path, scope: str, note: str = "") -> Dict[str, Any]:
        """Copy an existing file/dir into backup without removing the source."""
        self.ensure_dirs()
        idx = len(self.entries) + 1
        dst = self._dest_for(src, idx)
        if src.is_dir():
            shutil.copytree(_win_long_path(src), _win_long_path(dst), symlinks=True, ignore_dangling_symlinks=True)
            digest = None
        else:
            shutil.copy2(_win_long_path(src), _win_long_path(dst))
            digest = sha256_file(src)
        entry = {
            "index": idx,
            "scope": scope,
            "operation": "snapshot_copy",
            "original_path": str(src),
            "backup_path": str(dst),
            "is_dir": src.is_dir(),
            "sha256": digest,
            "note": note,
        }
        self.entries.append(entry)
        self.flush()
        return entry

    def _estimate_size_bytes(self, src: Path, stop_after_bytes: int, max_entries: int = 10000) -> int:
        if src.is_symlink() or not src.exists():
            return 0
        try:
            if getattr(os.lstat(src), "st_file_attributes", 0) & 0x400:
                return 0
        except OSError:
            return 0
        if src.is_file():
            try:
                return src.stat().st_size
            except OSError:
                return 0
        total = 0
        seen = 0
        for root, dirs, files in os.walk(_win_long_path(src), followlinks=False):
            keep_dirs: List[str] = []
            for d in dirs:
                dp = os.path.join(root, d)
                try:
                    st_d = os.lstat(dp)
                    if not os.path.islink(dp) and not (getattr(st_d, "st_file_attributes", 0) & 0x400):
                        keep_dirs.append(d)
                except OSError:
                    pass
            dirs[:] = keep_dirs
            for fname in files:
                seen += 1
                if seen > max_entries:
                    return stop_after_bytes + 1
                try:
                    total += os.lstat(os.path.join(root, fname)).st_size
                except OSError:
                    pass
                if total > stop_after_bytes:
                    return total
        return total

    def quarantine_move(
        self,
        src: Path,
        scope: str,
        *,
        use_os_trash: bool = False,
        note: str = "",
        large_dir_direct_trash_mb: int = 256,
    ) -> Dict[str, Any]:
        """Back up src and then move it out of the active location.

        When use_os_trash=True:
          - Normal files/dirs (<= large_dir_direct_trash_mb): retain a copy in the
            backup directory (enabling 1-click `ces restore`) AND send the live item
            to the OS Recycle Bin / Trash.
          - Giant caches (> large_dir_direct_trash_mb, e.g. multi-GB Cowork VM caches):
            move directly to the OS Recycle Bin without double-copying on C: drive
            (still 100% recoverable from Recycle Bin; falls back to O(1) move into
            backup dir if OS Trash is unavailable).
        """
        self.ensure_dirs()
        idx = len(self.entries) + 1
        dst = self._dest_for(src, idx)
        is_dir = src.is_dir() and not src.is_symlink()
        digest = None
        if not is_dir:
            try:
                digest = sha256_file(src)
            except OSError:
                # e.g. WindowsApps 0-byte AppExecutionAlias reparse points cannot be opened for read
                digest = None

        if use_os_trash:
            threshold = max(1, int(large_dir_direct_trash_mb)) * 1024 * 1024
            is_giant_dir = is_dir and self._estimate_size_bytes(src, threshold) > threshold
            if is_giant_dir:
                sent_to_trash = send_to_recycle_bin(src)
                if sent_to_trash:
                    op = "recycle_bin_direct"
                    backup_ref = "(OS Recycle Bin — large cache >256MB moved directly without double-copy)"
                    note = (note + "; " if note else "") + "Restore directly from OS Recycle Bin if needed."
                else:
                    shutil.move(str(src), str(dst))
                    op = "quarantine_move"
                    backup_ref = str(dst)
            else:
                backup_copied = False
                try:
                    if is_dir:
                        def _skip_junctions(dirpath: str, names: List[str]) -> List[str]:
                            ignored: List[str] = []
                            for nm in names:
                                try:
                                    st_i = os.lstat(os.path.join(dirpath, nm))
                                    if getattr(st_i, "st_file_attributes", 0) & 0x400:
                                        ignored.append(nm)
                                except OSError:
                                    pass
                            return ignored

                        shutil.copytree(
                            _win_long_path(src),
                            _win_long_path(dst),
                            symlinks=True,
                            ignore_dangling_symlinks=True,
                            ignore=_skip_junctions,
                        )
                    elif src.is_symlink():
                        shutil.copy2(_win_long_path(src), _win_long_path(dst), follow_symlinks=False)
                    else:
                        shutil.copy2(_win_long_path(src), _win_long_path(dst))
                    backup_copied = True
                except OSError:
                    backup_copied = False

                sent_to_trash = send_to_recycle_bin(src)
                if not sent_to_trash and (src.exists() or src.is_symlink()):
                    fallback = self.run_dir / "trash_fallback" / f"{idx:03d}_{src.name}"
                    fallback.parent.mkdir(parents=True, exist_ok=True)
                    if src.is_symlink():
                        src.unlink()
                    else:
                        shutil.move(str(src), str(fallback))
                if src.exists() or src.is_symlink():
                    raise PermissionError(
                        f"Failed to remove or quarantine '{src}' (file/directory still locked on disk)."
                    )
                if not backup_copied and not dst.exists():
                    dst = self.run_dir / "trash_fallback" / f"{idx:03d}_{src.name}"
                op = "backup_and_trash" if sent_to_trash else "backup_and_quarantine"
                backup_ref = str(dst)
        else:
            shutil.move(str(src), str(dst))
            op = "quarantine_move"
            backup_ref = str(dst)

        entry = {
            "index": idx,
            "scope": scope,
            "operation": op,
            "original_path": str(src),
            "backup_path": backup_ref,
            "is_dir": is_dir,
            "sha256": digest,
            "note": note,
        }
        self.entries.append(entry)
        self.flush()
        return entry

    def flush(self) -> None:
        self.ensure_dirs()
        payload = {
            "schema_version": 1,
            "created_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
            "run_dir": str(self.run_dir),
            "entries": self.entries,
        }
        atomic_write_text(
            self.manifest_path, json.dumps(payload, ensure_ascii=False, indent=2)
        )
        if os.name != "nt":
            try:
                os.chmod(self.manifest_path, 0o600)
            except OSError:
                pass


def _is_reparse_point(path: Path) -> bool:
    if path.is_symlink():
        return True
    try:
        st = path.lstat()
        return bool(getattr(st, "st_file_attributes", 0) & 0x400)
    except OSError:
        return False


def send_to_recycle_bin(path: Path) -> bool:
    """Move a file or directory to the OS Recycle Bin / Trash without following symlinks/junctions."""
    # NEVER follow symlinks or Windows NTFS junctions with .resolve() (would delete the target instead of the link!)
    if _is_reparse_point(path):
        try:
            if path.is_dir() and not path.is_symlink():
                os.rmdir(path)
            else:
                path.unlink()
            return not path.exists() and not path.is_symlink()
        except OSError:
            return False

    resolved = path.resolve()
    if not resolved.exists():
        return False

    if sys.platform == "win32":
        escaped = str(resolved).replace("'", "''")
        if resolved.is_dir():
            ps_cmd = (
                "Add-Type -AssemblyName Microsoft.VisualBasic; "
                f"[Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory("
                f"'{escaped}', 'OnlyErrorDialogs', 'SendToRecycleBin')"
            )
        else:
            ps_cmd = (
                "Add-Type -AssemblyName Microsoft.VisualBasic; "
                f"[Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile("
                f"'{escaped}', 'OnlyErrorDialogs', 'SendToRecycleBin')"
            )
        try:
            proc = subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                timeout=180,
            )
            return proc.returncode == 0 and not resolved.exists()
        except (subprocess.TimeoutExpired, OSError):
            return False

    if sys.platform == "darwin":
        try:
            trash_dir = Path.home() / ".Trash"
            trash_dir.mkdir(parents=True, exist_ok=True)
            target = trash_dir / resolved.name
            if target.exists():
                stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d%H%M%S")
                target = trash_dir / f"{resolved.stem}_{stamp}{resolved.suffix}"
            shutil.move(str(resolved), str(target))
            return not resolved.exists()
        except OSError:
            return False

    # Freedesktop Trash on Linux (writes compliant .trashinfo metadata!)
    try:
        trash_root = Path.home() / ".local" / "share" / "Trash"
        trash_files = trash_root / "files"
        trash_info = trash_root / "info"
        trash_files.mkdir(parents=True, exist_ok=True)
        trash_info.mkdir(parents=True, exist_ok=True)
        target = trash_files / resolved.name
        if target.exists():
            stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d%H%M%S")
            target = trash_files / f"{resolved.stem}_{stamp}{resolved.suffix}"
        shutil.move(str(resolved), str(target))
        import urllib.parse

        info_file = trash_info / f"{target.name}.trashinfo"
        del_date = dt.datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
        info_file.write_text(
            f"[Trash Info]\nPath={urllib.parse.quote(str(resolved))}\nDeletionDate={del_date}\n",
            encoding="utf-8",
        )
        return not resolved.exists()
    except OSError:
        return False


def _win_long_path(path: Any) -> str:
    """Return a Windows extended-length path (`\\\\?\\...` or `\\\\?\\UNC\\...`) so >260-char
    Electron/Chromium backup paths never fail with WinError 3 during size audit, shred, or removal."""
    raw = os.fspath(path)
    if sys.platform != "win32":
        return raw
    if raw.startswith(("\\\\?\\", "\\\\.\\")):
        return raw
    abs_p = os.path.abspath(raw)
    if abs_p.startswith("\\\\"):
        return "\\\\?\\UNC\\" + abs_p.lstrip("\\")
    return "\\\\?\\" + abs_p


def list_backup_runs(backup_root: Path) -> Dict[str, Any]:
    """List timestamped ~/.ces-backups run directories with sizes (for post-ban hygiene audit)."""
    runs: List[Dict[str, Any]] = []
    total_bytes = 0
    if backup_root.is_dir():
        for child in sorted(backup_root.iterdir()):
            if not child.is_dir():
                continue
            size = 0
            for dirpath, _dirnames, filenames in os.walk(_win_long_path(child), followlinks=False):
                for fname in filenames:
                    try:
                        size += os.lstat(os.path.join(dirpath, fname)).st_size
                    except OSError:
                        pass
            total_bytes += size
            runs.append(
                {
                    "name": child.name,
                    "path": str(child),
                    "has_manifest": (child / "manifest.json").is_file(),
                    "size_bytes": size,
                }
            )
    return {
        "backup_root": str(backup_root),
        "run_count": len(runs),
        "total_mb": round(total_bytes / (1024 * 1024), 2),
        "runs": runs,
    }


def _shred_and_remove_tree(root: Path, *, shred: bool = False) -> None:
    """Remove a directory tree cleanly: handles Windows >260-char MAX_PATH (`\\\\?\\`),
    READONLY bits, avoids junction traversal, and zero-overwrites regular files before
    unlinking when `shred=True`."""
    import stat

    walk_root = _win_long_path(root)

    def _is_reparse_str(p_str: str) -> bool:
        try:
            st = os.lstat(p_str)
            if stat.S_ISLNK(st.st_mode):
                return True
            if getattr(st, "st_file_attributes", 0) & 0x400:
                return True
        except OSError:
            pass
        return False

    if shred:
        for dirpath, dirnames, filenames in os.walk(walk_root, topdown=True, followlinks=False):
            # Never recurse into symlinked or Windows junction subdirectories
            keep_dirs: List[str] = []
            for dname in dirnames:
                sub_str = os.path.join(dirpath, dname)
                if _is_reparse_str(sub_str):
                    try:
                        if os.path.isdir(sub_str) and not os.path.islink(sub_str):
                            os.rmdir(sub_str)
                        else:
                            os.unlink(sub_str)
                    except OSError:
                        pass
                else:
                    keep_dirs.append(dname)
            dirnames[:] = keep_dirs
            for fname in filenames:
                fp_str = os.path.join(dirpath, fname)
                if _is_reparse_str(fp_str):
                    continue
                try:
                    os.chmod(fp_str, stat.S_IWRITE | stat.S_IREAD)
                    size = os.lstat(fp_str).st_size
                    if size > 0:
                        with open(fp_str, "r+b") as fh:
                            remaining = size
                            chunk = b"\x00" * min(remaining, 65536)
                            while remaining > 0:
                                to_write = min(remaining, len(chunk))
                                fh.write(chunk[:to_write])
                                remaining -= to_write
                            fh.flush()
                            try:
                                os.fsync(fh.fileno())
                            except OSError:
                                pass
                except OSError:
                    pass

    def _on_rm_error(func: Any, fpath: str, exc_info: Any) -> None:
        lp = _win_long_path(fpath)
        try:
            if not _is_reparse_str(lp):
                os.chmod(lp, stat.S_IWRITE | stat.S_IREAD)
            func(lp)
        except OSError:
            raise

    shutil.rmtree(walk_root, onerror=_on_rm_error)


def purge_backup_runs(
    backup_root: Path, *, apply: bool = False, shred: bool = False
) -> Dict[str, Any]:
    """Preview or remove old ~/.ces-backups runs (Recycle Bin by default, or zero-overwrite + permanent delete with shred=True)."""
    info = list_backup_runs(backup_root)
    if not apply:
        return {
            **info,
            "mode": "dry-run",
            "shred": shred,
            "note": (
                "Preview only. Re-run with --apply --shred to zero-overwrite & permanently wipe plaintext backup folders "
                "(or --apply without --shred to move them to OS Trash)."
            ),
        }
    removed: List[str] = []
    failed: List[Dict[str, str]] = []
    for run in info["runs"]:
        p = Path(run["path"])
        if not p.is_dir():
            continue
        try:
            if shred:
                _shred_and_remove_tree(p, shred=True)
            else:
                if not send_to_recycle_bin(p) and p.exists():
                    _shred_and_remove_tree(p, shred=False)
        except OSError as exc:
            failed.append({"run": run["name"], "error": str(exc)})
        if not p.exists():
            removed.append(run["name"])
        elif not any(f["run"] == run["name"] for f in failed):
            failed.append({"run": run["name"], "error": "directory_still_exists_after_removal"})
    return {
        "mode": "apply",
        "shred": shred,
        "backup_root": str(backup_root),
        "removed_count": len(removed),
        "removed_runs": removed,
        "failed_count": len(failed),
        "failed_runs": failed,
        "note": (
            "Zero-overwrote and permanently deleted plaintext backup folders from ~/.ces-backups."
            if shred
            else "Moved backup folders to OS Recycle Bin / Trash; empty Trash to complete removal."
        ),
    }


def restore_from_manifest(manifest_path: Path) -> List[Dict[str, Any]]:
    """Restore backed-up files/directories recorded in a transaction manifest."""
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    restored: List[Dict[str, Any]] = []
    for entry in reversed(data.get("entries", [])):
        orig = Path(entry["original_path"])
        backup = Path(entry["backup_path"])
        if not backup.exists():
            restored.append({"original_path": str(orig), "status": "backup_missing"})
            continue
        orig.parent.mkdir(parents=True, exist_ok=True)
        if entry.get("is_dir"):
            if orig.exists():
                # Move colliding current folder aside instead of hard-deleting it
                stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                aside = orig.with_name(f"{orig.name}.pre-restore-{stamp}")
                cnt = 1
                while aside.exists():
                    aside = orig.with_name(f"{orig.name}.pre-restore-{stamp}-{cnt:02d}")
                    cnt += 1
                shutil.move(str(orig), str(aside))
            shutil.copytree(_win_long_path(backup), _win_long_path(orig), symlinks=True, ignore_dangling_symlinks=True)
        else:
            shutil.copy2(_win_long_path(backup), _win_long_path(orig))
        restored.append({"original_path": str(orig), "status": "restored"})
    return restored
