import json
from pathlib import Path

from claude_env_shield.backup import restore_from_manifest
from claude_env_shield.uninstaller import apply_uninstall, audit_uninstall


def _seed_full_claude_environment(tmp_path: Path):
    home = tmp_path / "home"
    # Native CLI binary & caches
    (home / ".local" / "bin").mkdir(parents=True)
    (home / ".local" / "bin" / "claude").write_text("#!/bin/sh\n", encoding="utf-8")
    (home / ".local" / "share" / "claude").mkdir(parents=True)
    (home / ".local" / "share" / "claude" / "v1").write_bytes(b"bin")
    (home / ".cache" / "claude-code").mkdir(parents=True)
    (home / ".cache" / "claude-code" / "c.dat").write_bytes(b"cache")

    # Desktop & Electron caches (Linux layout)
    (home / ".config" / "Claude").mkdir(parents=True)
    (home / ".config" / "Claude" / "Preferences").write_text("{}", encoding="utf-8")
    (home / ".cache" / "Claude").mkdir(parents=True)
    (home / ".cache" / "Claude" / "vm.img").write_bytes(b"0" * 1024)

    # ~/.claude + backups + caches + protected user assets
    cdir = home / ".claude"
    (cdir / "skills" / "custom-skill").mkdir(parents=True)
    (cdir / "skills" / "custom-skill" / "SKILL.md").write_text("# My Skill\n", encoding="utf-8")
    for sub in ("backups", "cache", "telemetry", "statsig", "projects", "file-history", "paste-cache"):
        (cdir / sub).mkdir(parents=True)
        (cdir / sub / "item.dat").write_text("old", encoding="utf-8")
    (cdir / ".credentials.json").write_text('{"accessToken":"old"}', encoding="utf-8")
    (cdir / "history.jsonl").write_text('{"p":"old"}\n', encoding="utf-8")

    # ~/.claude.json + auto-generated backup
    (home / ".claude.json").write_text(
        json.dumps({"userID": "u-1", "machineID": "m-1", "oauthAccount": {"emailAddress": "demo@example.com"}, "theme": "dark"}),
        encoding="utf-8",
    )
    (home / ".claude.json.backup.1700000000").write_text('{"userID":"u-old"}', encoding="utf-8")

    # VS Code & Cursor Claude extensions + extensions.json
    vs_ext = home / ".vscode" / "extensions"
    (vs_ext / "anthropic.claude-code-2.1.0").mkdir(parents=True)
    (vs_ext / "anthropic.claude-code-2.1.0" / "package.json").write_text("{}", encoding="utf-8")
    (vs_ext / "ms-python.python-2026.1.0").mkdir(parents=True)
    (vs_ext / "extensions.json").write_text(
        json.dumps(
            [
                {"identifier": {"id": "anthropic.claude-code"}, "version": "2.1.0"},
                {"identifier": {"id": "ms-python.python"}, "version": "2026.1.0"},
            ]
        ),
        encoding="utf-8",
    )

    # Native Messaging Host manifest
    nmh = home / ".config" / "google-chrome" / "NativeMessagingHosts"
    nmh.mkdir(parents=True)
    (nmh / "com.anthropic.claude_browser.json").write_text("{}", encoding="utf-8")
    (nmh / "com.other.keep.json").write_text("{}", encoding="utf-8")

    # Workspace project-level .claude/settings.local.json
    ws = tmp_path / "workspace" / "proj-a" / ".claude"
    ws.mkdir(parents=True)
    (ws / "settings.local.json").write_text(
        json.dumps(
            {
                "env": {
                    "ANTHROPIC_AUTH_TOKEN": "dummy-relay-token",
                    "ANTHROPIC_BASE_URL": "https://relay.example.com",
                    "CUSTOM_VAR": "keep-me",
                },
                "permissions": {"allow": ["Bash(pytest:*)"]},
            }
        ),
        encoding="utf-8",
    )
    return home, tmp_path / "workspace"


def test_forensic_uninstall_keeps_user_assets_and_scrubs_all_caches_and_accounts(tmp_path: Path):
    home, ws_root = _seed_full_claude_environment(tmp_path)

    aud = audit_uninstall(
        home=home,
        platform_name="linux",
        workspace_roots=[ws_root],
        include_browser_cookies=False,
        check_processes=False,
    )
    assert len(aud["cli_binaries"]) == 1
    assert len(aud["desktop_and_vm_caches"]) >= 2
    assert len(aud["claude_json_backups"]) == 1
    assert len(aud["ide_extensions"]) == 1
    assert len(aud["workspace_auth_files"]) == 1
    assert len(aud["native_messaging_hosts"]) == 1

    res = apply_uninstall(
        backup_root=tmp_path / "backups",
        home=home,
        platform_name="linux",
        workspace_roots=[ws_root],
        purge_all_claude_dir=False,
        include_browser_cookies=False,
        use_os_trash=False,
        allow_running_processes=True,
    )
    assert res["applied_count"] >= 10

    # CLI binaries, Desktop caches, backups, accounts, caches, IDE extension & NativeMessaging removed
    assert not (home / ".local" / "bin" / "claude").exists()
    assert not (home / ".cache" / "claude-code").exists()
    assert not (home / ".config" / "Claude").exists()
    assert not (home / ".claude.json.backup.1700000000").exists()
    assert not (home / ".claude" / ".credentials.json").exists()
    assert not (home / ".claude" / "cache").exists()
    assert not (home / ".claude" / "backups").exists()
    assert not (home / ".claude" / "projects").exists()
    assert not (home / ".vscode" / "extensions" / "anthropic.claude-code-2.1.0").exists()
    assert not (home / ".config" / "google-chrome" / "NativeMessagingHosts" / "com.anthropic.claude_browser.json").exists()

    # Protected user assets & unrelated tools survive intact
    assert (home / ".claude" / "skills" / "custom-skill" / "SKILL.md").exists()
    assert (home / ".vscode" / "extensions" / "ms-python.python-2026.1.0").exists()
    assert (home / ".config" / "google-chrome" / "NativeMessagingHosts" / "com.other.keep.json").exists()

    ext_json = json.loads((home / ".vscode" / "extensions" / "extensions.json").read_text(encoding="utf-8"))
    assert [e["identifier"]["id"] for e in ext_json] == ["ms-python.python"]

    # ~/.claude.json scrubbed of identity fields while keeping theme
    cjson = json.loads((home / ".claude.json").read_text(encoding="utf-8"))
    assert "userID" not in cjson and "oauthAccount" not in cjson
    assert cjson["theme"] == "dark"

    # Workspace settings.local.json scrubbed of auth keys while keeping permissions & CUSTOM_VAR
    ws_cfg = json.loads((ws_root / "proj-a" / ".claude" / "settings.local.json").read_text(encoding="utf-8"))
    assert "ANTHROPIC_AUTH_TOKEN" not in ws_cfg["env"]
    assert "ANTHROPIC_BASE_URL" not in ws_cfg["env"]
    assert ws_cfg["env"]["CUSTOM_VAR"] == "keep-me"
    assert ws_cfg["permissions"] == {"allow": ["Bash(pytest:*)"]}


def test_forensic_uninstall_purge_all_and_restore(tmp_path: Path):
    home, _ = _seed_full_claude_environment(tmp_path)
    res = apply_uninstall(
        backup_root=tmp_path / "backups",
        home=home,
        platform_name="linux",
        purge_all_claude_dir=True,
        include_browser_cookies=False,
        use_os_trash=False,
        allow_running_processes=True,
    )
    assert not (home / ".claude").exists()
    assert not (home / ".claude.json").exists()

    # One-click restore brings ~/.claude and ~/.claude.json back
    manifest = Path(res["backup_dir"]) / "manifest.json"
    restored = restore_from_manifest(manifest)
    assert all(r["status"] == "restored" for r in restored)
    assert (home / ".claude" / "skills" / "custom-skill" / "SKILL.md").exists()
    assert (home / ".claude.json").exists()
