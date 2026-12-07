import json
from pathlib import Path

from claude_env_shield.browser_ops import (
    audit_claude_browser_site_data,
    build_isolated_launch_command,
    clean_claude_browser_site_data,
    prepare_isolated_profile,
)


def test_prepare_isolated_profile_and_launch_args(tmp_path: Path):
    pdir = prepare_isolated_profile("work-us", lang="en-US", profiles_root=tmp_path)
    prefs = json.loads((pdir / "Default" / "Preferences").read_text(encoding="utf-8"))
    assert prefs["intl"]["selected_languages"] == "en-US,en"
    assert prefs["intl"]["accept_languages"] == "en-US,en"

    cmd = build_isolated_launch_command(
        executable=Path("/usr/bin/chrome"),
        profile_dir=pdir,
        proxy_url="http://127.0.0.1:7898",
        lang="en-US",
        url="https://claude.ai",
    )
    assert f"--user-data-dir={pdir}" in cmd
    assert "--proxy-server=http://127.0.0.1:7898" in cmd
    assert "--lang=en-US" in cmd


def test_targeted_claude_site_cleanup_preserves_other_sites(tmp_path: Path):
    home = tmp_path / "home"
    idb = home / ".config" / "google-chrome" / "Default" / "IndexedDB"
    (idb / "https_claude.ai_0.indexeddb.leveldb").mkdir(parents=True)
    (idb / "https_claude.ai_0.indexeddb.leveldb" / "001.ldb").write_bytes(b"data")
    (idb / "https_github.com_0.indexeddb.leveldb").mkdir(parents=True)
    (idb / "https_github.com_0.indexeddb.leveldb" / "001.ldb").write_bytes(b"keep")

    ff_store = home / ".mozilla" / "firefox" / "p1.default" / "storage" / "default"
    (ff_store / "https+++anthropic.com").mkdir(parents=True)
    (ff_store / "https+++example.org").mkdir(parents=True)

    audit = audit_claude_browser_site_data(home=home, platform_name="linux")
    assert audit["hit_count"] == 2

    res = clean_claude_browser_site_data(
        backup_root=tmp_path / "backups",
        home=home,
        platform_name="linux",
        use_os_trash=False,
    )
    assert res["cleaned_count"] == 2
    assert not (idb / "https_claude.ai_0.indexeddb.leveldb").exists()
    assert not (ff_store / "https+++anthropic.com").exists()
    # Unrelated sites MUST remain completely untouched
    assert (idb / "https_github.com_0.indexeddb.leveldb" / "001.ldb").exists()
    assert (ff_store / "https+++example.org").exists()
