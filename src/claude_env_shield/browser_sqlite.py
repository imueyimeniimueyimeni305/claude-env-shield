"""Surgical, integrity-verified SQLite scrubbing for Firefox & Chromium browsers.

Deletes ONLY Claude/Anthropic rows (cookies, history, favicons) while computing
before-and-after SHA-256 digests over every NON-Claude row so unrelated websites
are mathematically guaranteed to remain 100% untouched.

Hard safety invariants:
  - Refuses to mutate any browser SQLite DB while that browser process is running.
  - Copies to a temp staging DB, performs surgical SQL DELETE, verifies non-Claude
    row digest matches 100%, backs up & recycles the original DB, then atomically
    replaces it.
  - Never prints raw cookie values, session tokens, or unrelated browsing URLs.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .backup import BackupTransaction
from .browser_ops import (
    DEFAULT_TARGET_DOMAINS,
    _iter_chromium_profiles,
    all_chromium_user_data_roots,
    resolve_target_domains,
)
from .cleanup import platform_paths


def detect_running_browsers() -> Dict[str, List[str]]:
    """Detect currently running Firefox, Chrome, Edge, Brave, Vivaldi, Opera, and Arc processes."""
    running: Dict[str, List[str]] = {
        "firefox": [],
        "chrome": [],
        "edge": [],
        "brave": [],
        "vivaldi": [],
        "opera": [],
        "arc": [],
        "safari": [],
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
            names = [line.strip().lower() for line in proc.stdout.splitlines() if line.strip()]
        else:
            proc = subprocess.run(["ps", "-eo", "comm="], capture_output=True, text=True, timeout=10)
            names = [Path(line.strip()).name.lower() for line in proc.stdout.splitlines() if line.strip()]
        for n in names:
            if "firefox" in n:
                running["firefox"].append(n)
            elif n in ("chrome", "google chrome", "google-chrome", "chromium", "chromium-browser") or n.startswith("chromium-brows") or "google chrome" in n:
                running["chrome"].append(n)
            elif n in ("msedge", "microsoft edge", "microsoft-edge") or "microsoft edge" in n:
                running["edge"].append(n)
            elif "brave" in n:
                running["brave"].append(n)
            elif "vivaldi" in n:
                running["vivaldi"].append(n)
            elif "opera" in n:
                running["opera"].append(n)
            elif n == "arc" or "arc helper" in n:
                running["arc"].append(n)
            elif n == "safari" or n.startswith("safari "):
                running["safari"].append(n)
    except Exception:
        pass
    return {k: sorted(set(v)) for k, v in running.items()}


def _domain_like_clauses(column: str, domains: Sequence[str]) -> Tuple[str, List[str]]:
    clauses: List[str] = []
    params: List[str] = []
    expr = f"LOWER(COALESCE({column}, ''))"
    for d in domains:
        clean = d.strip().lower().lstrip(".")
        clauses.append(f"{expr} = ?")
        params.append(clean)
        clauses.append(f"{expr} LIKE ?")
        params.append(f"%.{clean}")
        clauses.append(f"{expr} LIKE ?")
        params.append(f"%://{clean}/%")
        clauses.append(f"{expr} LIKE ?")
        params.append(f"%://%.{clean}/%")
        clauses.append(f"{expr} LIKE ?")
        params.append(f"%://{clean}")
        clauses.append(f"{expr} LIKE ?")
        params.append(f"%://%.{clean}")
        clauses.append(f"{expr} LIKE ?")
        params.append(f"%://{clean}?%")
        clauses.append(f"{expr} LIKE ?")
        params.append(f"%://%.{clean}?%")
        clauses.append(f"{expr} LIKE ?")
        params.append(f"%://{clean}:%")
        clauses.append(f"{expr} LIKE ?")
        params.append(f"%://%.{clean}:%")
        clauses.append(f"{expr} LIKE ?")
        params.append(f"%://{clean}#%")
        clauses.append(f"{expr} LIKE ?")
        params.append(f"%://%.{clean}#%")
    return "(" + " OR ".join(clauses) + ")", params


def _column_exists(conn: sqlite3.Connection, table: str, column: str) -> bool:
    try:
        rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
        return any(str(r[1]).lower() == column.lower() for r in rows)
    except sqlite3.Error:
        return False


def _partition_like_clauses(column: str, domains: Sequence[str]) -> Tuple[str, List[str]]:
    """Match CHIPS top_frame_site_key / Firefox originAttributes (^partitionKey=...) referencing target domains."""
    clauses: List[str] = []
    params: List[str] = []
    expr = f"LOWER(COALESCE({column}, ''))"
    for d in domains:
        clean = d.strip().lower().lstrip(".")
        clauses.append(f"{expr} LIKE ?")
        params.append(f"%{clean}%")
    return "(" + " OR ".join(clauses) + ")", params


def _hash_query_rows(conn: sqlite3.Connection, sql: str, params: Sequence[Any] = ()) -> str:
    h = hashlib.sha256()
    cur = conn.execute(sql, params)
    for row in cur:
        encoded = repr(row).encode("utf-8", errors="replace")
        h.update(encoded)
        h.update(b"\n")
    return h.hexdigest()


def _table_exists(conn: sqlite3.Connection, table: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
    ).fetchone()
    return row is not None


def _open_readonly_snapshot(db_path: Path, tmp_dir: Path) -> Path:
    """Copy a SQLite DB (and optional -wal/-shm/-journal) into tmp_dir for safe inspection."""
    dst = tmp_dir / db_path.name
    shutil.copy2(db_path, dst)
    for suffix in ("-wal", "-shm", "-journal"):
        sidecar = db_path.with_name(db_path.name + suffix)
        if sidecar.is_file():
            shutil.copy2(sidecar, tmp_dir / sidecar.name)
    return dst


def _audit_single_firefox_profile(
    prof_dir: Path, domains: Sequence[str]
) -> Dict[str, Any]:
    counts = {"cookies": 0, "history_urls": 0, "favicons": 0}
    locked_dbs: List[str] = []
    with tempfile.TemporaryDirectory(prefix="ces-ff-audit-") as td:
        tmp = Path(td)
        cookies_db = prof_dir / "cookies.sqlite"
        if cookies_db.is_file():
            try:
                snap = _open_readonly_snapshot(cookies_db, tmp)
                conn = sqlite3.connect(str(snap))
                try:
                    if _table_exists(conn, "moz_cookies"):
                        where, params = _domain_like_clauses("host", domains)
                        if _column_exists(conn, "moz_cookies", "originAttributes"):
                            p_where, p_params = _partition_like_clauses("originAttributes", domains)
                            where = f"({where} OR {p_where})"
                            params = params + p_params
                        counts["cookies"] = int(
                            conn.execute(f"SELECT COUNT(*) FROM moz_cookies WHERE {where}", params).fetchone()[0]
                        )
                finally:
                    conn.close()
            except (OSError, sqlite3.Error):
                locked_dbs.append("cookies.sqlite")

        places_db = prof_dir / "places.sqlite"
        if places_db.is_file():
            try:
                snap = _open_readonly_snapshot(places_db, tmp)
                conn = sqlite3.connect(str(snap))
                try:
                    if _table_exists(conn, "moz_places"):
                        where, params = _domain_like_clauses("url", domains)
                        counts["history_urls"] += int(
                            conn.execute(f"SELECT COUNT(*) FROM moz_places WHERE {where}", params).fetchone()[0]
                        )
                    if _table_exists(conn, "moz_origins"):
                        where_o, params_o = _domain_like_clauses("host", domains)
                        counts["history_urls"] += int(
                            conn.execute(f"SELECT COUNT(*) FROM moz_origins WHERE {where_o}", params_o).fetchone()[0]
                        )
                finally:
                    conn.close()
            except (OSError, sqlite3.Error):
                locked_dbs.append("places.sqlite")

        fav_db = prof_dir / "favicons.sqlite"
        if fav_db.is_file():
            try:
                snap = _open_readonly_snapshot(fav_db, tmp)
                conn = sqlite3.connect(str(snap))
                try:
                    if _table_exists(conn, "moz_pages_w_icons"):
                        where, params = _domain_like_clauses("page_url", domains)
                        counts["favicons"] += int(
                            conn.execute(
                                f"SELECT COUNT(*) FROM moz_pages_w_icons WHERE {where}", params
                            ).fetchone()[0]
                        )
                    if _table_exists(conn, "moz_icons"):
                        where_i, params_i = _domain_like_clauses("icon_url", domains)
                        counts["favicons"] += int(
                            conn.execute(
                                f"SELECT COUNT(*) FROM moz_icons WHERE {where_i}", params_i
                            ).fetchone()[0]
                        )
                finally:
                    conn.close()
            except (OSError, sqlite3.Error):
                locked_dbs.append("favicons.sqlite")

    return {
        "browser": "firefox",
        "profile": prof_dir.name,
        "profile_dir": str(prof_dir),
        **counts,
        "locked_dbs": locked_dbs,
        "total_hits": counts["cookies"] + counts["history_urls"] + counts["favicons"],
    }


def _audit_single_chromium_profile(
    browser_name: str, prof_dir: Path, domains: Sequence[str]
) -> Dict[str, Any]:
    counts = {"cookies": 0, "history_urls": 0, "downloads": 0, "favicons": 0, "logins": 0}
    locked_dbs: List[str] = []
    with tempfile.TemporaryDirectory(prefix="ces-cr-audit-") as td:
        tmp = Path(td)
        for rel in (Path("Network") / "Cookies", Path("Cookies")):
            cdb = prof_dir / rel
            if cdb.is_file():
                try:
                    snap = _open_readonly_snapshot(cdb, tmp)
                    conn = sqlite3.connect(str(snap))
                    try:
                        if _table_exists(conn, "cookies"):
                            where, params = _domain_like_clauses("host_key", domains)
                            if _column_exists(conn, "cookies", "top_frame_site_key"):
                                p_where, p_params = _partition_like_clauses("top_frame_site_key", domains)
                                where = f"({where} OR {p_where})"
                                params = params + p_params
                            counts["cookies"] += int(
                                conn.execute(f"SELECT COUNT(*) FROM cookies WHERE {where}", params).fetchone()[0]
                            )
                    finally:
                        conn.close()
                except (OSError, sqlite3.Error):
                    locked_dbs.append(str(rel).replace("\\", "/"))

        hdb = prof_dir / "History"
        if hdb.is_file():
            try:
                snap = _open_readonly_snapshot(hdb, tmp)
                conn = sqlite3.connect(str(snap))
                try:
                    if _table_exists(conn, "urls"):
                        where, params = _domain_like_clauses("url", domains)
                        counts["history_urls"] += int(
                            conn.execute(f"SELECT COUNT(*) FROM urls WHERE {where}", params).fetchone()[0]
                        )
                    if _table_exists(conn, "downloads_url_chains"):
                        where_d, params_d = _domain_like_clauses("url", domains)
                        counts["history_urls"] += int(
                            conn.execute(
                                f"SELECT COUNT(*) FROM downloads_url_chains WHERE {where_d}", params_d
                            ).fetchone()[0]
                        )
                    if _table_exists(conn, "downloads"):
                        d_clauses: List[str] = []
                        d_params: List[str] = []
                        for dcol in ("tab_url", "site_url", "tab_referrer_url"):
                            if _column_exists(conn, "downloads", dcol):
                                wd, pd = _domain_like_clauses(dcol, domains)
                                d_clauses.append(wd)
                                d_params.extend(pd)
                        if d_clauses:
                            counts["downloads"] += int(
                                conn.execute(
                                    f"SELECT COUNT(*) FROM downloads WHERE ({' OR '.join(d_clauses)})",
                                    d_params,
                                ).fetchone()[0]
                            )
                    if _table_exists(conn, "visited_links"):
                        vl_clauses: List[str] = []
                        vl_params: List[str] = []
                        for vcol in ("top_level_url", "frame_url"):
                            if _column_exists(conn, "visited_links", vcol):
                                wv, pv = _domain_like_clauses(vcol, domains)
                                vl_clauses.append(wv)
                                vl_params.extend(pv)
                        if vl_clauses:
                            counts["history_urls"] += int(
                                conn.execute(
                                    f"SELECT COUNT(*) FROM visited_links WHERE ({' OR '.join(vl_clauses)})",
                                    vl_params,
                                ).fetchone()[0]
                            )
                finally:
                    conn.close()
            except (OSError, sqlite3.Error):
                locked_dbs.append("History")

        fdb = prof_dir / "Favicons"
        if fdb.is_file():
            try:
                snap = _open_readonly_snapshot(fdb, tmp)
                conn = sqlite3.connect(str(snap))
                try:
                    if _table_exists(conn, "icon_mapping"):
                        where, params = _domain_like_clauses("page_url", domains)
                        counts["favicons"] += int(
                            conn.execute(f"SELECT COUNT(*) FROM icon_mapping WHERE {where}", params).fetchone()[0]
                        )
                    if _table_exists(conn, "favicons"):
                        where_f, params_f = _domain_like_clauses("url", domains)
                        counts["favicons"] += int(
                            conn.execute(f"SELECT COUNT(*) FROM favicons WHERE {where_f}", params_f).fetchone()[0]
                        )
                finally:
                    conn.close()
            except (OSError, sqlite3.Error):
                locked_dbs.append("Favicons")

        for ldb_name in ("Login Data", "Login Data For Account"):
            ldb = prof_dir / ldb_name
            if ldb.is_file():
                try:
                    snap = _open_readonly_snapshot(ldb, tmp)
                    conn = sqlite3.connect(str(snap))
                    try:
                        if _table_exists(conn, "logins"):
                            for lcol in ("origin_url", "action_url", "signon_realm"):
                                if _column_exists(conn, "logins", lcol):
                                    wl, pl = _domain_like_clauses(lcol, domains)
                                    counts["logins"] += int(
                                        conn.execute(f"SELECT COUNT(*) FROM logins WHERE {wl}", pl).fetchone()[0]
                                    )
                    finally:
                        conn.close()
                except (OSError, sqlite3.Error):
                    locked_dbs.append(ldb_name)

    return {
        "browser": browser_name,
        "profile": prof_dir.name,
        "profile_dir": str(prof_dir),
        **counts,
        "locked_dbs": locked_dbs,
        "total_hits": counts["cookies"] + counts["history_urls"] + counts["downloads"] + counts["favicons"] + counts["logins"],
    }


def _parse_safari_binarycookies(raw: bytes) -> Optional[Tuple[List[List[Tuple[str, bytes]]], bytes]]:
    """Parse Apple Safari Cookies.binarycookies without external dependencies.

    Returns (pages_of_(domain_str, raw_cookie_bytes), trailing_extra_bytes_after_checksum) or None if invalid.
    """
    import struct

    if len(raw) < 8 or raw[:4] != b"cook":
        return None
    (num_pages,) = struct.unpack_from(">I", raw, 4)
    header_end = 8 + 4 * num_pages
    if len(raw) < header_end:
        return None
    page_sizes = list(struct.unpack_from(f">{num_pages}I", raw, 8))
    pos = header_end
    pages: List[List[Tuple[str, bytes]]] = []
    for psize in page_sizes:
        if psize < 12 or pos + psize > len(raw):
            return None
        page = raw[pos : pos + psize]
        pos += psize
        (num_cookies,) = struct.unpack_from("<I", page, 4)
        off_end = 8 + 4 * num_cookies
        if len(page) < off_end:
            return None
        offsets = list(struct.unpack_from(f"<{num_cookies}I", page, 8))
        cookies_out: List[Tuple[str, bytes]] = []
        for off in offsets:
            if off + 32 > len(page):
                return None
            (csize,) = struct.unpack_from("<I", page, off)
            if csize < 32 or off + csize > len(page):
                return None
            crec = page[off : off + csize]
            (url_off,) = struct.unpack_from("<I", crec, 16)
            dom = ""
            if 0 < url_off < len(crec):
                nul = crec.find(b"\x00", url_off)
                dom_bytes = crec[url_off:nul] if nul != -1 else crec[url_off:]
                dom = dom_bytes.decode("utf-8", errors="ignore").strip()
            cookies_out.append((dom, crec))
        pages.append(cookies_out)
    # After all pages: 8-byte checksum followed by optional bplist metadata trailer
    extra_trailer = raw[pos + 8 :] if len(raw) >= pos + 8 else b""
    return pages, extra_trailer


def _build_safari_binarycookies(pages: Sequence[Sequence[bytes]], extra_trailer: bytes = b"") -> bytes:
    """Rebuild a valid Apple Cookies.binarycookies binary preserving kept cookie records verbatim."""
    import struct

    raw_pages: List[bytes] = []
    for cookie_recs in pages:
        if not cookie_recs:
            continue
        header_len = 8 + 4 * len(cookie_recs) + 4
        offsets: List[int] = []
        cur = header_len
        for rec in cookie_recs:
            offsets.append(cur)
            cur += len(rec)
        pbuf = bytearray()
        pbuf.extend(struct.pack(">I", 0x00000100))
        pbuf.extend(struct.pack("<I", len(cookie_recs)))
        for off in offsets:
            pbuf.extend(struct.pack("<I", off))
        pbuf.extend(struct.pack("<I", 0))
        for rec in cookie_recs:
            pbuf.extend(rec)
        raw_pages.append(bytes(pbuf))

    checksum = 0
    for rp in raw_pages:
        for idx in range(0, len(rp), 4):
            checksum += rp[idx]

    out = bytearray(b"cook")
    out.extend(struct.pack(">I", len(raw_pages)))
    for rp in raw_pages:
        out.extend(struct.pack(">I", len(rp)))
    for rp in raw_pages:
        out.extend(rp)
    out.extend(struct.pack(">Q", checksum))
    if extra_trailer:
        out.extend(extra_trailer)
    return bytes(out)


def _safari_cookie_paths(home: Path) -> List[Path]:
    return [
        home / "Library" / "Containers" / "com.apple.Safari" / "Data" / "Library" / "Cookies" / "Cookies.binarycookies",
        home / "Library" / "Cookies" / "Cookies.binarycookies",
    ]


def _audit_safari_binarycookies(home: Path, domains: Sequence[str]) -> Tuple[int, List[str], List[str]]:
    """Count matching target-domain cookies in Safari Cookies.binarycookies with TCC PermissionError guard."""
    matched_count = 0
    matched_files: List[str] = []
    tcc_denied: List[str] = []
    low_doms = [d.lower() for d in domains]
    for cpath in _safari_cookie_paths(home):
        try:
            if not cpath.is_file():
                continue
            raw = cpath.read_bytes()
        except PermissionError:
            tcc_denied.append(str(cpath))
            continue
        except OSError:
            continue
        parsed = _parse_safari_binarycookies(raw)
        if parsed is None:
            continue
        pages, _ = parsed
        file_hits = 0
        for page in pages:
            for dom, _ in page:
                dl = dom.lower()
                if any(td in dl for td in low_doms):
                    file_hits += 1
        if file_hits > 0:
            matched_count += file_hits
            matched_files.append(str(cpath))
    return matched_count, matched_files, tcc_denied


def _scrub_safari_binarycookies(
    cpath: Path,
    *,
    domains: Sequence[str],
    tx: BackupTransaction,
    use_os_trash: bool = True,
) -> Dict[str, Any]:
    """Surgically remove target-domain cookies from Safari Cookies.binarycookies with byte-level integrity proof."""
    raw = cpath.read_bytes()
    parsed = _parse_safari_binarycookies(raw)
    if parsed is None:
        raise RuntimeError(f"Unrecognized Safari binarycookies format: {cpath.name}")
    pages, extra_trailer = parsed
    low_doms = [d.lower() for d in domains]
    kept_pages: List[List[bytes]] = []
    kept_before_hasher = hashlib.sha256()
    deleted = 0
    for page in pages:
        kept_recs: List[bytes] = []
        for dom, crec in page:
            dl = dom.lower()
            if any(td in dl for td in low_doms):
                deleted += 1
            else:
                kept_recs.append(crec)
                kept_before_hasher.update(crec)
        if kept_recs:
            kept_pages.append(kept_recs)
    if deleted == 0:
        return {"db": str(cpath), "deleted_rows": 0, "integrity_verified": True}

    rebuilt = _build_safari_binarycookies(kept_pages, extra_trailer=extra_trailer)
    reparsed = _parse_safari_binarycookies(rebuilt)
    if reparsed is None:
        raise RuntimeError(f"Integrity verification failed rebuilding {cpath.name}; live file untouched.")
    kept_after_hasher = hashlib.sha256()
    for page in reparsed[0]:
        for _, crec in page:
            kept_after_hasher.update(crec)
    if kept_after_hasher.hexdigest() != kept_before_hasher.hexdigest():
        raise RuntimeError(f"Integrity verification mismatch on {cpath.name}; live file untouched.")

    tx.quarantine_move(cpath, scope="browser", use_os_trash=use_os_trash)
    cpath.write_bytes(rebuilt)
    return {
        "db": str(cpath),
        "deleted_rows": deleted,
        "by_table": {"safari_binarycookies": deleted},
        "integrity_verified": True,
    }


def _audit_safari_history_db(home: Path, domains: Sequence[str]) -> Tuple[Optional[Dict[str, Any]], List[str]]:
    """Audit macOS ~/Library/Safari/History.db + Cookies.binarycookies safely (handling TCC PermissionError)."""
    hdb = home / "Library" / "Safari" / "History.db"
    tcc_denied: List[str] = []
    counts = {"cookies": 0, "history_urls": 0, "favicons": 0}
    locked_dbs: List[str] = []

    saf_cookies, cookie_files, cookie_tcc = _audit_safari_binarycookies(home, domains)
    counts["cookies"] = saf_cookies
    tcc_denied.extend(cookie_tcc)

    has_hdb = False
    try:
        has_hdb = hdb.is_file()
    except PermissionError:
        tcc_denied.append(str(hdb))

    if has_hdb:
        with tempfile.TemporaryDirectory(prefix="ces-safari-audit-") as td:
            tmp = Path(td)
            try:
                snap = _open_readonly_snapshot(hdb, tmp)
                conn = sqlite3.connect(str(snap))
                try:
                    if _table_exists(conn, "history_items"):
                        where, params = _domain_like_clauses("url", domains)
                        counts["history_urls"] += int(
                            conn.execute(f"SELECT COUNT(*) FROM history_items WHERE {where}", params).fetchone()[0]
                        )
                    if _table_exists(conn, "history_tombstones"):
                        where, params = _domain_like_clauses("url", domains)
                        counts["history_urls"] += int(
                            conn.execute(f"SELECT COUNT(*) FROM history_tombstones WHERE {where}", params).fetchone()[0]
                        )
                finally:
                    conn.close()
            except PermissionError:
                tcc_denied.append(str(hdb))
            except (OSError, sqlite3.Error):
                locked_dbs.append("History.db")

    if not has_hdb and saf_cookies == 0 and not locked_dbs:
        return None, tcc_denied
    rec = {
        "browser": "safari",
        "profile": "Safari",
        "profile_dir": str(hdb.parent),
        "safari_cookie_files": cookie_files,
        **counts,
        "locked_dbs": locked_dbs,
        "total_hits": counts["cookies"] + counts["history_urls"],
    }
    return rec, tcc_denied


def audit_browser_sqlite_traces(
    *,
    domains: Sequence[str] = DEFAULT_TARGET_DOMAINS,
    include_antifraud_domains: bool = False,
    home: Optional[Path] = None,
    platform_name: Optional[str] = None,
) -> Dict[str, Any]:
    """Read-only SQLite audit of Claude/Anthropic (and optional antifraud) cookies, history, logins & favicons."""
    target_domains = resolve_target_domains(domains, include_antifraud=include_antifraud_domains)
    explicit_home = home is not None
    home = home or Path.home()
    plat = platform_name or sys.platform
    paths = platform_paths(home=home if explicit_home else None, platform_name=plat)
    profiles: List[Dict[str, Any]] = []

    locked_profile_count = 0
    locked_profiles: List[Dict[str, Any]] = []
    tcc_denied_paths: List[str] = []
    ff_roots = list(paths["firefox_roots"])
    if plat.startswith("linux"):
        for extra_ff in (
            home / "snap" / "firefox" / "common" / ".mozilla" / "firefox",
            home / ".var" / "app" / "org.mozilla.firefox" / ".mozilla" / "firefox",
        ):
            if extra_ff not in ff_roots:
                ff_roots.append(extra_ff)
    for root in ff_roots:
        if not root.is_dir():
            continue
        for sub in sorted(root.iterdir()):
            if sub.is_dir() and (
                (sub / "cookies.sqlite").is_file() or (sub / "places.sqlite").is_file()
            ):
                rec = _audit_single_firefox_profile(sub, target_domains)
                if rec.get("locked_dbs"):
                    locked_profile_count += 1
                    locked_profiles.append(
                        {"browser": "firefox", "profile": sub.name, "locked_dbs": rec["locked_dbs"]}
                    )
                if rec["total_hits"] > 0:
                    profiles.append(rec)

    for bname, root in all_chromium_user_data_roots(home=home if explicit_home else None, platform_name=plat):
        for sub in _iter_chromium_profiles(root):
            rec = _audit_single_chromium_profile(bname, sub, target_domains)
            if rec.get("locked_dbs"):
                locked_profile_count += 1
                locked_profiles.append(
                    {"browser": bname, "profile": sub.name, "locked_dbs": rec["locked_dbs"]}
                )
            if rec["total_hits"] > 0:
                profiles.append(rec)

    if plat == "darwin":
        saf_rec, saf_tcc = _audit_safari_history_db(home, target_domains)
        if saf_tcc:
            tcc_denied_paths.extend(saf_tcc)
        if saf_rec is not None:
            if saf_rec.get("locked_dbs"):
                locked_profile_count += 1
                locked_profiles.append(
                    {"browser": "safari", "profile": "Safari", "locked_dbs": saf_rec["locked_dbs"]}
                )
            if saf_rec["total_hits"] > 0:
                profiles.append(saf_rec)

    return {
        "domains": list(target_domains),
        "profile_hit_count": len(profiles),
        "locked_profile_count": locked_profile_count,
        "locked_profiles": locked_profiles,
        "tcc_denied_paths": tcc_denied_paths,
        "total_rows": sum(p["total_hits"] for p in profiles),
        "profiles": profiles,
    }


def _build_spec_where(conn: sqlite3.Connection, table: str, col: str, domains: Sequence[str]) -> Tuple[str, List[str]]:
    where, params = _domain_like_clauses(col, domains)
    if table == "cookies" and col == "host_key" and _column_exists(conn, "cookies", "top_frame_site_key"):
        pw, pp = _partition_like_clauses("top_frame_site_key", domains)
        return f"({where} OR {pw})", params + pp
    if table == "moz_cookies" and col == "host" and _column_exists(conn, "moz_cookies", "originAttributes"):
        pw, pp = _partition_like_clauses("originAttributes", domains)
        return f"({where} OR {pw})", params + pp
    return where, params


def _scrub_sqlite_with_integrity_proof(
    db_path: Path,
    *,
    tx: BackupTransaction,
    use_os_trash: bool,
    table_specs: Sequence[Tuple[str, str, str]],
    domains: Sequence[str],
    extra_cleanup_sql: Sequence[str] = (),
) -> Dict[str, Any]:
    """Surgically delete matching domain rows in a staged copy and verify non-matching rows are unchanged.

    table_specs: list of (table_name, column_name, order_by_col)
    """
    with tempfile.TemporaryDirectory(prefix="ces-sql-scrub-") as td:
        tmp = Path(td)
        staged = _open_readonly_snapshot(db_path, tmp)
        conn = sqlite3.connect(str(staged))
        removed_by_table: Dict[str, int] = {}
        try:
            # 0. Group table_specs BY TABLE so multi-column specs (e.g. downloads.tab_url/site_url/tab_referrer_url,
            #    logins.origin_url/action_url/signon_realm) combine into ONE table-level OR predicate!
            #    This guarantees before_hashes[table] NEVER gets overwritten across columns!
            grouped_specs: Dict[str, Tuple[str, List[str]]] = {}
            for table, col, order_col in table_specs:
                if not _table_exists(conn, table):
                    continue
                if not _column_exists(conn, table, col):
                    continue
                if table not in grouped_specs:
                    grouped_specs[table] = (order_col, [])
                if col not in grouped_specs[table][1]:
                    grouped_specs[table][1].append(col)

            combined_predicates: Dict[str, Tuple[str, List[str], str]] = {}
            for table, (order_col, cols) in grouped_specs.items():
                clauses: List[str] = []
                params: List[str] = []
                for col in cols:
                    w, p = _build_spec_where(conn, table, col, domains)
                    clauses.append(f"({w})")
                    params.extend(p)
                combined_predicates[table] = (" OR ".join(clauses), params, order_col)

            # 1. Hash every non-target row BEFORE deletion (once per table)
            before_hashes: Dict[str, str] = {}
            for table, (where, params, order_col) in combined_predicates.items():
                before_hashes[table] = _hash_query_rows(
                    conn,
                    f"SELECT * FROM {table} WHERE NOT ({where}) ORDER BY {order_col}",
                    params,
                )

            # 1b. Temporarily drop DB triggers (e.g. Firefox places.sqlite Gecko C++ triggers like
            #     `moz_places_afterdelete_trigger` calling `note_sync_change()`/`frecency_score()`)
            #     and restore their exact DDL after surgical DELETE so Python sqlite3 NEVER crashes!
            saved_triggers: List[Tuple[str, str]] = [
                (str(row[0]), str(row[1]))
                for row in conn.execute(
                    "SELECT name, sql FROM sqlite_master WHERE type='trigger' AND sql IS NOT NULL"
                ).fetchall()
            ]
            for tname, _ in saved_triggers:
                esc_name = tname.replace('"', '""')
                conn.execute(f'DROP TRIGGER IF EXISTS "{esc_name}"')

            # 2. Delete ONLY matching rows (once per table)
            total_deleted = 0
            for table, (where, params, _) in combined_predicates.items():
                cur = conn.execute(f"DELETE FROM {table} WHERE {where}", params)
                cnt = cur.rowcount if cur.rowcount and cur.rowcount > 0 else 0
                removed_by_table[table] = cnt
                total_deleted += cnt

            # 3. Verify 100% equality of all non-target rows BEFORE orphan FK cascade cleanup
            #    (prevents false failure when extra_cleanup_sql legitimately removes orphan child rows
            #    in a table like `visited_links` whose `link_url_id` pointed to a deleted Claude URL)
            for table, (where, params, order_col) in combined_predicates.items():
                after_hash = _hash_query_rows(
                    conn,
                    f"SELECT * FROM {table} WHERE NOT ({where}) ORDER BY {order_col}",
                    params,
                )
                if after_hash != before_hashes[table]:
                    raise RuntimeError(
                        f"Integrity verification failed on {db_path.name}:{table}; live database untouched."
                    )

            for sql in extra_cleanup_sql:
                try:
                    conn.execute(sql)
                except sqlite3.Error:
                    pass

            # Restore exact original trigger DDL before committing!
            for _, tsql in saved_triggers:
                conn.execute(tsql)
            conn.commit()

            # 3b. Run SQLite structural integrity check after cascade cleanup & trigger restoration
            ic_rows = conn.execute("PRAGMA integrity_check").fetchall()
            if ic_rows != [("ok",)]:
                raise RuntimeError(
                    f"SQLite PRAGMA integrity_check failed on {db_path.name}; live database untouched."
                )

            # Flush WAL journal frames back into the primary SQLite file BEFORE closing/copying,
            # preventing silent loss of deletions on WAL-mode DBs (Firefox places.sqlite, Chrome Cookies).
            try:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except sqlite3.Error:
                pass
        finally:
            conn.close()

        if total_deleted == 0:
            return {"db": str(db_path), "deleted_rows": 0, "integrity_verified": True}

        # 4. Stage verified copy next to live DB FIRST, quarantine sidecars, then swap safely so
        #    a locked sidecar PermissionError NEVER leaves db_path missing!
        staged_sibling = db_path.with_name(f".{db_path.name}.ces_staged")
        shutil.copy2(staged, staged_sibling)
        try:
            for suffix in ("-wal", "-shm", "-journal"):
                sidecar = db_path.with_name(db_path.name + suffix)
                if sidecar.is_file():
                    tx.quarantine_move(sidecar, scope="browser", use_os_trash=use_os_trash)
            tx.quarantine_move(db_path, scope="browser", use_os_trash=use_os_trash)
            os.replace(staged_sibling, db_path)
        except Exception:
            staged_sibling.unlink(missing_ok=True)
            raise

    return {
        "db": str(db_path),
        "deleted_rows": total_deleted,
        "by_table": removed_by_table,
        "integrity_verified": True,
    }


def clean_browser_sqlite_traces(
    *,
    backup_root: Path,
    domains: Sequence[str] = DEFAULT_TARGET_DOMAINS,
    include_antifraud_domains: bool = False,
    home: Optional[Path] = None,
    platform_name: Optional[str] = None,
    use_os_trash: bool = True,
    allow_running_browsers: bool = False,
) -> Dict[str, Any]:
    """Surgically clean Claude/Anthropic cookies, history, origins, and favicons across browsers.

    Refuses to proceed if target browsers are running OR any browser SQLite DB is locked
    unless allow_running_browsers=True (for unit tests on temp directories).
    """
    target_domains = resolve_target_domains(domains, include_antifraud=include_antifraud_domains)
    audit = audit_browser_sqlite_traces(
        domains=target_domains, home=home, platform_name=platform_name
    )

    # P0-1 FIX: NEVER silently early-return 0 when browser DBs are locked!
    if not allow_running_browsers:
        running = detect_running_browsers()
        def _map_browser_family(b: str) -> Sequence[str]:
            low = b.lower()
            if low.startswith("ces-slot:") or low in ("chrome-beta", "chrome-canary", "chromium", "chromium-snap", "chrome-flatpak"):
                return ("chrome", "edge")
            if low.startswith("edge-"):
                return ("edge",)
            if low.startswith("opera"):
                return ("opera",)
            if low.startswith("brave"):
                return ("brave",)
            return (low,)

        needed = set()
        for p in audit["profiles"]:
            needed.update(_map_browser_family(p["browser"]))
        for lp in audit.get("locked_profiles") or []:
            needed.update(_map_browser_family(lp["browser"]))
        active_blockers = [b for b in sorted(needed) if running.get(b)]
        if active_blockers:
            raise RuntimeError(
                "Refusing to modify browser SQLite databases while browser(s) are running: "
                + ", ".join(active_blockers)
                + ". Close them completely (including background tray processes) and retry."
            )
        if audit.get("locked_profile_count", 0) > 0:
            locked_desc = ", ".join(
                f"{lp['browser']}/{lp['profile']}({','.join(lp['locked_dbs'])})"
                for lp in (audit.get("locked_profiles") or [])
            )
            raise RuntimeError(
                "Browser SQLite database(s) are locked and could not be audited/cleaned: "
                + (locked_desc or str(audit["locked_profile_count"]))
                + ". Close all browsers completely and retry."
            )

    if not audit["profiles"]:
        return {**audit, "cleaned_databases": [], "errors": [], "total_deleted_rows": 0, "backup_dir": None}

    tx = BackupTransaction(backup_root, label="ces-browser-sqlite")
    cleaned: List[Dict[str, Any]] = []
    errors: List[Dict[str, Any]] = []

    def _safe_scrub(dbp: Path, table_specs: Sequence[Tuple[str, str, str]], extra_sql: Sequence[str] = ()) -> None:
        try:
            cleaned.append(
                _scrub_sqlite_with_integrity_proof(
                    dbp,
                    tx=tx,
                    use_os_trash=use_os_trash,
                    table_specs=table_specs,
                    domains=target_domains,
                    extra_cleanup_sql=extra_sql,
                )
            )
        except (sqlite3.OperationalError, RuntimeError, OSError) as exc:
            # Isolate per-DB failures so one locked/unexpected DB NEVER aborts WSL/Keychain/env cleanup!
            errors.append({"db": str(dbp), "error": f"{type(exc).__name__}: {exc}"})

    for prof in audit["profiles"]:
        pdir = Path(prof["profile_dir"])
        if prof["browser"] == "firefox":
            if (pdir / "cookies.sqlite").is_file() and prof["cookies"] > 0:
                _safe_scrub(pdir / "cookies.sqlite", [("moz_cookies", "host", "rowid")])
            if (pdir / "places.sqlite").is_file() and prof["history_urls"] > 0:
                _safe_scrub(
                    pdir / "places.sqlite",
                    [("moz_places", "url", "rowid"), ("moz_origins", "host", "rowid")],
                    extra_sql=[
                        "DELETE FROM moz_historyvisits WHERE place_id NOT IN (SELECT id FROM moz_places)",
                        "DELETE FROM moz_inputhistory WHERE place_id NOT IN (SELECT id FROM moz_places)",
                        "DELETE FROM moz_annos WHERE place_id NOT IN (SELECT id FROM moz_places)",
                        "DELETE FROM moz_places_metadata WHERE place_id NOT IN (SELECT id FROM moz_places)",
                        "DELETE FROM moz_places_metadata_snapshots WHERE place_id NOT IN (SELECT id FROM moz_places)",
                        "DELETE FROM moz_places_extra WHERE place_id NOT IN (SELECT id FROM moz_places)",
                        "DELETE FROM moz_historyvisits_extra WHERE visit_id NOT IN (SELECT id FROM moz_historyvisits)",
                        "DELETE FROM moz_keywords WHERE place_id NOT IN (SELECT id FROM moz_places)",
                        "DELETE FROM moz_bookmarks WHERE fk IS NOT NULL AND fk NOT IN (SELECT id FROM moz_places)",
                    ],
                )
            if (pdir / "favicons.sqlite").is_file() and prof["favicons"] > 0:
                _safe_scrub(
                    pdir / "favicons.sqlite",
                    [("moz_pages_w_icons", "page_url", "rowid"), ("moz_icons", "icon_url", "rowid")],
                    extra_sql=[
                        "DELETE FROM moz_icons_to_pages WHERE page_id NOT IN (SELECT id FROM moz_pages_w_icons) OR icon_id NOT IN (SELECT id FROM moz_icons)"
                    ],
                )
        elif prof["browser"] == "safari":
            shdb = pdir / "History.db"
            if shdb.is_file() and prof["history_urls"] > 0:
                _safe_scrub(
                    shdb,
                    [("history_items", "url", "rowid"), ("history_tombstones", "url", "rowid")],
                    extra_sql=[
                        "DELETE FROM history_visits WHERE history_item NOT IN (SELECT id FROM history_items)"
                    ],
                )
            for raw_cf in prof.get("safari_cookie_files") or []:
                cfp = Path(raw_cf)
                if cfp.is_file():
                    try:
                        cleaned.append(
                            _scrub_safari_binarycookies(
                                cfp, domains=target_domains, tx=tx, use_os_trash=use_os_trash
                            )
                        )
                    except (RuntimeError, OSError) as exc:
                        errors.append({"db": str(cfp), "error": f"{type(exc).__name__}: {exc}"})
        else:
            for rel in (Path("Network") / "Cookies", Path("Cookies")):
                cdb = pdir / rel
                if cdb.is_file() and prof["cookies"] > 0:
                    _safe_scrub(cdb, [("cookies", "host_key", "rowid")])
            hdb = pdir / "History"
            if hdb.is_file() and (prof["history_urls"] > 0 or prof.get("downloads", 0) > 0):
                _safe_scrub(
                    hdb,
                    [
                        ("urls", "url", "rowid"),
                        ("downloads_url_chains", "url", "rowid"),
                        ("downloads", "tab_url", "rowid"),
                        ("downloads", "site_url", "rowid"),
                        ("downloads", "tab_referrer_url", "rowid"),
                        ("visited_links", "top_level_url", "rowid"),
                        ("visited_links", "frame_url", "rowid"),
                    ],
                    extra_sql=[
                        "DELETE FROM visits WHERE url NOT IN (SELECT id FROM urls)",
                        "DELETE FROM visit_source WHERE id NOT IN (SELECT id FROM visits)",
                        "DELETE FROM context_annotations WHERE visit_id NOT IN (SELECT id FROM visits)",
                        "DELETE FROM content_annotations WHERE visit_id NOT IN (SELECT id FROM visits)",
                        "DELETE FROM segments WHERE url_id NOT IN (SELECT id FROM urls)",
                        "DELETE FROM segment_usage WHERE segment_id NOT IN (SELECT id FROM segments)",
                        "DELETE FROM keyword_search_terms WHERE url_id NOT IN (SELECT id FROM urls)",
                        "DELETE FROM visited_links WHERE link_url_id NOT IN (SELECT id FROM urls)",
                        "DELETE FROM downloads_slices WHERE download_id NOT IN (SELECT id FROM downloads)",
                    ],
                )
            for aux_name, aux_specs in (
                ("Shortcuts", [("omni_box_shortcuts", "url", "rowid"), ("omni_box_shortcuts", "contents", "rowid")]),
                ("Top Sites", [("top_sites", "url", "rowid")]),
                ("Network Action Predictor", [("network_action_predictor", "url", "rowid")]),
            ):
                adb = pdir / aux_name
                if adb.is_file():
                    _safe_scrub(adb, aux_specs)
            fdb = pdir / "Favicons"
            if fdb.is_file() and prof.get("favicons", 0) > 0:
                _safe_scrub(
                    fdb,
                    [("icon_mapping", "page_url", "rowid"), ("favicons", "url", "rowid")],
                    extra_sql=[
                        "DELETE FROM favicon_bitmaps WHERE icon_id NOT IN (SELECT id FROM favicons)"
                    ],
                )
            if prof.get("logins", 0) > 0:
                for ldb_name in ("Login Data", "Login Data For Account"):
                    ldb = pdir / ldb_name
                    if ldb.is_file():
                        _safe_scrub(
                            ldb,
                            [
                                ("logins", "origin_url", "rowid"),
                                ("logins", "action_url", "rowid"),
                                ("logins", "signon_realm", "rowid"),
                                ("stats", "origin_domain", "rowid"),
                            ],
                        )

    return {
        **audit,
        "cleaned_databases": cleaned,
        "errors": errors,
        "total_deleted_rows": sum(c.get("deleted_rows", 0) for c in cleaned),
        "backup_dir": str(tx.run_dir),
    }
