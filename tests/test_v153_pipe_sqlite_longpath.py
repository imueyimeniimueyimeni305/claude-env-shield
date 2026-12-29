"""Regression tests for v1.5.3 field reliability fixes:
1. browser_sqlite.py: Verify non-target row SHA-256 BEFORE orphan FK cascade cleanup
   (`extra_cleanup_sql` removing orphan `visited_links` rows) + post-commit `PRAGMA integrity_check`.
2. clash_client.py: Preserve HTTP 4xx/5xx RuntimeError from a discovered live Named Pipe /
   Unix Socket during fallback discovery (never swallow with broad `except Exception` into an
   unreachable HTTP port), enabling single-call `{"payload": ...}` hot-reload under Windows Service Mode.
3. backup.py: Windows extended-length path (`\\\\?\\` / `\\\\?\\UNC\\`) support across backup
   listing, shredding, and removal so >260-char Electron/Chromium cache paths never fail with WinError 3.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
import stat
import sys
from typing import Any, Dict, List

import pytest

from claude_env_shield import __version__
from claude_env_shield.backup import (
    BackupTransaction,
    _win_long_path,
    list_backup_runs,
    purge_backup_runs,
)
from claude_env_shield.browser_sqlite import clean_browser_sqlite_traces
from claude_env_shield.clash_client import ClashClient


def test_version_1_5_3_and_cage_plugin_parity() -> None:
    assert __version__ == "1.5.3"
    repo_root = Path(__file__).resolve().parents[1]
    plugin_json = json.loads(
        (repo_root / "cage-plugin" / "claude-env-shield" / "plugin.json").read_text(encoding="utf-8")
    )
    server_py = (repo_root / "cage-plugin" / "claude-env-shield" / "server.py").read_text(encoding="utf-8")
    assert plugin_json["version"] == __version__
    assert f'"version": "{__version__}"' in server_py


def test_chromium_history_visited_links_cascade_cleans_without_false_integrity_failure(
    tmp_path: Path,
) -> None:
    """Reproduce Chrome/Edge Default/History having a `visited_links` row whose `top_level_url`
    is a non-Claude site (e.g. Google search) while `link_url_id` points to a deleted Claude URL."""
    fake_home = tmp_path / "home"
    profile_dir = fake_home / "AppData" / "Local" / "Google" / "Chrome" / "User Data" / "Default"
    profile_dir.mkdir(parents=True, exist_ok=True)
    history_db = profile_dir / "History"

    conn = sqlite3.connect(str(history_db))
    try:
        conn.executescript(
            """
            CREATE TABLE urls (
                id INTEGER PRIMARY KEY,
                url LONGVARCHAR,
                title LONGVARCHAR
            );
            CREATE TABLE visits (
                id INTEGER PRIMARY KEY,
                url INTEGER NOT NULL
            );
            CREATE TABLE visited_links (
                id INTEGER PRIMARY KEY,
                link_url_id INTEGER NOT NULL,
                top_level_url LONGVARCHAR NOT NULL,
                frame_url LONGVARCHAR NOT NULL
            );
            """
        )
        conn.execute("INSERT INTO urls (id, url, title) VALUES (1, 'https://example.org/docs', 'Docs')")
        conn.execute("INSERT INTO urls (id, url, title) VALUES (2, 'https://claude.ai/chat/abc', 'Claude')")
        conn.execute("INSERT INTO urls (id, url, title) VALUES (3, 'https://www.google.com/search?q=x', 'Search')")
        conn.execute("INSERT INTO visits (id, url) VALUES (10, 1)")
        conn.execute("INSERT INTO visits (id, url) VALUES (11, 2)")
        # Row 100: legitimate non-Claude link (MUST be preserved)
        conn.execute(
            "INSERT INTO visited_links (id, link_url_id, top_level_url, frame_url) "
            "VALUES (100, 1, 'https://www.google.com/', 'https://www.google.com/')"
        )
        # Row 101: Google top_level_url linking to Claude URL id=2 -> NOT matched by direct WHERE on
        # top_level_url/frame_url, but legitimately deleted by orphan cascade
        # `DELETE FROM visited_links WHERE link_url_id NOT IN (SELECT id FROM urls)`!
        conn.execute(
            "INSERT INTO visited_links (id, link_url_id, top_level_url, frame_url) "
            "VALUES (101, 2, 'https://www.google.com/', 'https://www.google.com/')"
        )
        # Row 102: directly matched Claude top_level_url (deleted in Step 2)
        conn.execute(
            "INSERT INTO visited_links (id, link_url_id, top_level_url, frame_url) "
            "VALUES (102, 2, 'https://claude.ai/', 'https://claude.ai/')"
        )
        conn.commit()
    finally:
        conn.close()

    backup_root = tmp_path / "backups"
    res = clean_browser_sqlite_traces(
        backup_root=backup_root,
        home=fake_home,
        platform_name="win32",
        use_os_trash=False,
        allow_running_browsers=True,
    )

    assert res["errors"] == []
    assert res["total_deleted_rows"] >= 2

    verify = sqlite3.connect(str(history_db))
    try:
        assert verify.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        urls = [r[0] for r in verify.execute("SELECT url FROM urls ORDER BY id").fetchall()]
        assert urls == ["https://example.org/docs", "https://www.google.com/search?q=x"]
        vlinks = verify.execute("SELECT id, link_url_id FROM visited_links ORDER BY id").fetchall()
        assert vlinks == [(100, 1)]
        visits = verify.execute("SELECT id, url FROM visits ORDER BY id").fetchall()
        assert visits == [(10, 1)]
    finally:
        verify.close()


def test_clash_client_pipe_fallback_preserves_http_400_for_payload_reload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When YAML has a stale sidecar pipe AND a closed HTTP controller, discovering a live
    Service Mode pipe that returns HTTP 400 SAFE_PATHS must propagate RuntimeError (NOT fall
    through to HTTP WinError 10061) so reload_config() immediately succeeds via `{"payload": ...}`."""
    cfg_file = tmp_path / "clash-verge.yaml"
    cfg_file.write_text("mixed-port: 7897\n", encoding="utf-8")

    stale_pipe = r"\\.\pipe\verge-mihomo-stale-123"
    live_pipe = r"\\.\pipe\verge-mihomo"
    client = ClashClient(pipe_path=stale_pipe, http_controller="127.0.0.1:9097")

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(
        "claude_env_shield.clash_client.discover_live_windows_mihomo_pipes",
        lambda: [live_pipe],
    )

    pipe_calls: List[Dict[str, Any]] = []
    http_calls: List[Dict[str, Any]] = []

    def fake_request_pipe(method: str, path: str, payload: Any) -> Dict[str, Any]:
        pipe_calls.append({"pipe": client.pipe_path, "method": method, "path": path, "payload": payload})
        if client.pipe_path == stale_pipe:
            raise FileNotFoundError(2, "No such file or directory", stale_pipe)
        if client.pipe_path == live_pipe and isinstance(payload, dict) and "path" in payload:
            raise RuntimeError("Controller returned HTTP 400: path is not in SAFE_PATHS")
        if client.pipe_path == live_pipe and isinstance(payload, dict) and "payload" in payload:
            return {}
        raise AssertionError(f"Unexpected pipe call: {client.pipe_path} {payload}")

    def fake_request_http(method: str, path: str, payload: Any) -> Dict[str, Any]:
        http_calls.append({"method": method, "path": path, "payload": payload})
        raise ConnectionRefusedError(10061, "No connection could be made because the target machine actively refused it")

    monkeypatch.setattr(client, "_request_pipe", fake_request_pipe)
    monkeypatch.setattr(client, "_request_http", fake_request_http)

    out = client.reload_config(cfg_file)
    assert out == {}
    assert client.pipe_path == live_pipe
    assert http_calls == []
    assert len(pipe_calls) == 3
    assert pipe_calls[0]["pipe"] == stale_pipe
    assert pipe_calls[1]["pipe"] == live_pipe and "path" in pipe_calls[1]["payload"]
    assert pipe_calls[2]["pipe"] == live_pipe and pipe_calls[2]["payload"] == {"payload": "mixed-port: 7897\n"}


def test_clash_client_unix_socket_fallback_preserves_http_400_for_payload_reload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Mirror of the Windows pipe test for macOS/Linux Unix socket fallback discovery."""
    import socket as socket_mod

    monkeypatch.setattr(socket_mod, "AF_UNIX", getattr(socket_mod, "AF_UNIX", 1), raising=False)

    cfg_file = tmp_path / "clash-verge.yaml"
    cfg_file.write_text("mixed-port: 7897\n", encoding="utf-8")

    stale_sock = "/tmp/verge-mihomo-stale.sock"
    live_sock = "/tmp/verge-mihomo.sock"
    client = ClashClient(unix_socket=stale_sock, http_controller="127.0.0.1:9097")

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(
        "claude_env_shield.clash_client.discover_live_unix_mihomo_sockets",
        lambda extra_dirs=(): [live_sock],
    )

    sock_calls: List[Dict[str, Any]] = []
    http_calls: List[Dict[str, Any]] = []

    def fake_request_unix(method: str, path: str, payload: Any) -> Dict[str, Any]:
        sock_calls.append({"sock": client.unix_socket, "method": method, "path": path, "payload": payload})
        if client.unix_socket == stale_sock:
            raise FileNotFoundError(2, "No such file or directory", stale_sock)
        if client.unix_socket == live_sock and isinstance(payload, dict) and "path" in payload:
            raise RuntimeError("Clash Unix socket controller returned HTTP 400: path is not in SAFE_PATHS")
        if client.unix_socket == live_sock and isinstance(payload, dict) and "payload" in payload:
            return {}
        raise AssertionError(f"Unexpected unix call: {client.unix_socket} {payload}")

    def fake_request_http(method: str, path: str, payload: Any) -> Dict[str, Any]:
        http_calls.append({"method": method, "path": path, "payload": payload})
        raise ConnectionRefusedError(111, "Connection refused")

    monkeypatch.setattr(client, "_request_unix", fake_request_unix)
    monkeypatch.setattr(client, "_request_http", fake_request_http)

    out = client.reload_config(cfg_file)
    assert out == {}
    assert client.unix_socket == live_sock
    assert http_calls == []
    assert len(sock_calls) == 3
    assert sock_calls[2]["payload"] == {"payload": "mixed-port: 7897\n"}


def test_win_long_path_formatting_and_over_260_char_backup_shred(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify `_win_long_path` handles drive/UNC/prefixed paths and that `list_backup_runs` +
    `purge_backup_runs(..., apply=True, shred=True)` cleanly remove >260-char read-only trees."""
    monkeypatch.setattr(sys, "platform", "win32")
    assert _win_long_path(r"\\?\C:\foo\bar") == r"\\?\C:\foo\bar"
    assert _win_long_path(r"\\.\pipe\verge-mihomo") == r"\\.\pipe\verge-mihomo"
    monkeypatch.setattr(os.path, "abspath", lambda p: p)
    assert _win_long_path(r"D:\ces-backups\run") == r"\\?\D:\ces-backups\run"
    assert _win_long_path(r"\\server\share\backups\run") == r"\\?\UNC\server\share\backups\run"
    monkeypatch.undo()

    # Build a real >275-char Electron Code Cache-style backup path and verify list + shred purge
    backup_root = tmp_path / ".ces-backups"
    run_dir = backup_root / "ces-cleanup-20261229T000000Z"
    deep_dir = (
        run_dir
        / "files"
        / "001_Claude"
        / "Code Cache"
        / "electron-preload"
        / ("segment_" + "a" * 45)
        / ("segment_" + "b" * 45)
        / ("segment_" + "c" * 45)
    )
    deep_file = deep_dir / ("preload_" + "d" * 70 + ".cache")
    assert len(str(deep_file)) > 270

    os.makedirs(_win_long_path(deep_dir), exist_ok=True)
    with open(_win_long_path(deep_file), "wb") as fh:
        fh.write(b"sensitive-electron-cache-payload-" * 32)
    os.chmod(_win_long_path(deep_file), stat.S_IREAD)

    listed = list_backup_runs(backup_root)
    assert listed["run_count"] == 1
    assert listed["runs"][0]["size_bytes"] == len(b"sensitive-electron-cache-payload-" * 32)

    purged = purge_backup_runs(backup_root, apply=True, shred=True)
    assert purged["removed_count"] == 1
    assert purged["failed_count"] == 0
    assert not run_dir.exists()
    assert list_backup_runs(backup_root)["run_count"] == 0


def test_backup_transaction_snapshot_copy_long_path(tmp_path: Path) -> None:
    """Ensure BackupTransaction.snapshot_copy handles deep >260-char source trees cleanly."""
    src_root = tmp_path / "src_app"
    deep_src = (
        src_root
        / "Code Cache"
        / ("dir_" + "x" * 50)
        / ("dir_" + "y" * 50)
        / ("dir_" + "z" * 50)
    )
    deep_file = deep_src / ("blob_" + "k" * 70 + ".bin")
    assert len(str(deep_file)) > 265

    os.makedirs(_win_long_path(deep_src), exist_ok=True)
    with open(_win_long_path(deep_file), "wb") as fh:
        fh.write(b"hello-long-path")

    backup_root = tmp_path / ".ces-backups"
    tx = BackupTransaction(backup_root, label="longpath-test")
    entry = tx.snapshot_copy(src_root, scope="test")
    assert entry["is_dir"] is True
    listed = list_backup_runs(backup_root)
    assert listed["run_count"] == 1
    assert listed["runs"][0]["size_bytes"] >= len(b"hello-long-path")
    purged = purge_backup_runs(backup_root, apply=True, shred=True)
    assert purged["failed_count"] == 0
    assert purged["removed_count"] == 1
