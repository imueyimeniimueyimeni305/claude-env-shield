from pathlib import Path
import sqlite3

from claude_env_shield.backup import restore_from_manifest
from claude_env_shield.browser_sqlite import (
    audit_browser_sqlite_traces,
    clean_browser_sqlite_traces,
)


def _seed_firefox_dbs(prof: Path) -> None:
    prof.mkdir(parents=True, exist_ok=True)
    # cookies.sqlite
    c = sqlite3.connect(str(prof / "cookies.sqlite"))
    c.execute("CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, name TEXT, value TEXT, host TEXT)")
    c.executemany(
        "INSERT INTO moz_cookies (name, value, host) VALUES (?, ?, ?)",
        [
            ("anthropic-device-id", "dev-1", ".claude.ai"),
            ("ajs_anonymous_id", "anon-1", "claude.com"),
            ("cf_clearance", "cf-1", ".anthropic.com"),
            ("logged_in", "yes", ".github.com"),
            ("SID", "keep-me", ".google.com"),
        ],
    )
    c.commit()
    c.close()

    # places.sqlite
    p = sqlite3.connect(str(prof / "places.sqlite"))
    p.execute("CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT)")
    p.execute("CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER)")
    p.executemany(
        "INSERT INTO moz_places (id, url, title) VALUES (?, ?, ?)",
        [
            (1, "https://claude.ai/chat/abc", "Claude"),
            (2, "https://console.anthropic.com/settings", "Anthropic"),
            (3, "https://github.com/trending", "GitHub"),
        ],
    )
    p.executemany("INSERT INTO moz_historyvisits (place_id) VALUES (?)", [(1,), (2,), (3,)])
    p.commit()
    p.close()

    # favicons.sqlite
    f = sqlite3.connect(str(prof / "favicons.sqlite"))
    f.execute("CREATE TABLE moz_pages_w_icons (id INTEGER PRIMARY KEY, page_url TEXT)")
    f.executemany(
        "INSERT INTO moz_pages_w_icons (page_url) VALUES (?)",
        [("https://claude.ai/",), ("https://github.com/",)],
    )
    f.commit()
    f.close()


def _seed_chrome_dbs(prof: Path) -> None:
    (prof / "Network").mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(str(prof / "Network" / "Cookies"))
    c.execute("CREATE TABLE cookies (creation_utc INTEGER, host_key TEXT, name TEXT, value TEXT)")
    c.executemany(
        "INSERT INTO cookies VALUES (?, ?, ?, ?)",
        [
            (1, ".claude.ai", "sessionKey", "secret-cookie"),
            (2, ".claude.com", "ajs_anonymous_id", "anon-2"),
            (3, ".github.com", "user_session", "keep-gh"),
        ],
    )
    c.commit()
    c.close()

    h = sqlite3.connect(str(prof / "History"))
    h.execute("CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT)")
    h.execute("CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER)")
    h.executemany(
        "INSERT INTO urls VALUES (?, ?, ?)",
        [(1, "https://claude.ai/new", "Claude"), (2, "https://docs.python.org/3/", "Python")],
    )
    h.executemany("INSERT INTO visits (url) VALUES (?)", [(1,), (2,)])
    h.commit()
    h.close()


def test_surgical_browser_sqlite_scrub_preserves_other_sites_and_restores(tmp_path: Path):
    home = tmp_path / "home"
    ff_prof = home / ".mozilla" / "firefox" / "user.default-release"
    cr_prof = home / ".config" / "google-chrome" / "Default"
    _seed_firefox_dbs(ff_prof)
    _seed_chrome_dbs(cr_prof)

    aud = audit_browser_sqlite_traces(home=home, platform_name="linux")
    assert aud["profile_hit_count"] == 2
    assert aud["total_rows"] == 9  # FF: 3 cookies + 2 places + 1 favicon; CR: 2 cookies + 1 url

    res = clean_browser_sqlite_traces(
        backup_root=tmp_path / "backups",
        home=home,
        platform_name="linux",
        use_os_trash=False,
        allow_running_browsers=True,
    )
    assert res["total_deleted_rows"] == 9
    assert all(db["integrity_verified"] is True for db in res["cleaned_databases"])

    # Verify zero Claude traces remain
    after = audit_browser_sqlite_traces(home=home, platform_name="linux")
    assert after["total_rows"] == 0

    # Verify unrelated sites (GitHub, Google, Python docs) remained 100% intact
    c = sqlite3.connect(str(ff_prof / "cookies.sqlite"))
    hosts = [r[0] for r in c.execute("SELECT host FROM moz_cookies ORDER BY host")]
    c.close()
    assert hosts == [".github.com", ".google.com"]

    p = sqlite3.connect(str(ff_prof / "places.sqlite"))
    remaining_visits = p.execute("SELECT COUNT(*) FROM moz_historyvisits").fetchone()[0]
    p.close()
    assert remaining_visits == 1

    cc = sqlite3.connect(str(cr_prof / "Network" / "Cookies"))
    cr_hosts = [r[0] for r in cc.execute("SELECT host_key FROM cookies")]
    cc.close()
    assert cr_hosts == [".github.com"]

    # One-click restore brings originals back cleanly
    manifest = Path(res["backup_dir"]) / "manifest.json"
    restored = restore_from_manifest(manifest)
    assert all(item["status"] == "restored" for item in restored)
    assert audit_browser_sqlite_traces(home=home, platform_name="linux")["total_rows"] == 9
