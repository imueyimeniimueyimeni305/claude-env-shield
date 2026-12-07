import json
from pathlib import Path
import pytest

from claude_env_shield.backup import restore_from_manifest
from claude_env_shield.cleanup import apply_cleanup, audit_environment


def _seed_fake_home(tmp_path: Path) -> Path:
    home = tmp_path / "home"
    claude_dir = home / ".claude"
    (claude_dir / "skills" / "my-skill").mkdir(parents=True)
    (claude_dir / "skills" / "my-skill" / "SKILL.md").write_text("# Keep me\n", encoding="utf-8")
    (claude_dir / "hooks").mkdir(parents=True)
    (claude_dir / "hooks" / "pre.sh").write_text("echo keep\n", encoding="utf-8")
    (claude_dir / "telemetry").mkdir(parents=True)
    (claude_dir / "telemetry" / "buf.json").write_text("{}", encoding="utf-8")
    (claude_dir / "statsig").mkdir(parents=True)
    (claude_dir / "statsig" / "flag.json").write_text("{}", encoding="utf-8")
    (claude_dir / "projects" / "demo").mkdir(parents=True)
    (claude_dir / "projects" / "demo" / "sess.jsonl").write_text('{"accountUuid":"old"}\n', encoding="utf-8")
    (claude_dir / ".credentials.json").write_text('{"token":"dummy"}', encoding="utf-8")
    (claude_dir / "history.jsonl").write_text('{"prompt":"hi"}\n', encoding="utf-8")

    # ~/.claude.json with both identity fields and harmless preferences
    claude_json = {
        "userID": "old-user-id",
        "machineID": "old-machine-id",
        "anonymousId": "old-anon-id",
        "oauthAccount": {"emailAddress": "demo@example.com"},
        "theme": "dark",
        "editorMode": "vim",
    }
    (home / ".claude.json").write_text(json.dumps(claude_json), encoding="utf-8")

    # Proxy logs (Linux layout used for platform-independent test)
    logs = home / ".config" / "io.github.clash-verge-rev.clash-verge-rev" / "logs"
    logs.mkdir(parents=True)
    (logs / "service.log").write_text("2026-01-01 log line\n", encoding="utf-8")
    return home


def test_audit_is_readonly_and_discovers_all_scopes(tmp_path: Path):
    home = _seed_fake_home(tmp_path)
    report = audit_environment(
        scopes=["identity", "telemetry", "sessions", "third-party", "proxy-logs"],
        home=home,
        platform_name="linux",
        env={"ANTHROPIC_BASE_URL": "https://relay.example.com"},
        check_processes=False,
    )
    assert report.mode == "audit"
    scopes_seen = {f.scope for f in report.findings}
    assert {"identity", "telemetry", "sessions", "third-party", "proxy-logs"} <= scopes_seen
    # Ensure nothing was mutated during audit
    assert (home / ".claude" / ".credentials.json").exists()
    data = json.loads((home / ".claude.json").read_text(encoding="utf-8"))
    assert data["userID"] == "old-user-id"


def test_apply_cleanup_preserves_assets_and_restores_cleanly(tmp_path: Path):
    home = _seed_fake_home(tmp_path)
    backup_root = tmp_path / "backups"

    report = apply_cleanup(
        scopes=["identity", "telemetry", "sessions", "proxy-logs"],
        backup_root=backup_root,
        home=home,
        platform_name="linux",
        env={},
        use_os_trash=False,
        allow_running_claude=True,
    )
    assert report.mode == "apply"
    assert report.backup_dir is not None
    assert len(report.applied_actions) >= 5

    # Protected user assets MUST survive untouched
    assert (home / ".claude" / "skills" / "my-skill" / "SKILL.md").read_text(encoding="utf-8") == "# Keep me\n"
    assert (home / ".claude" / "hooks" / "pre.sh").exists()

    # ~/.claude.json scrubbed at field level while preserving preferences
    cleaned_json = json.loads((home / ".claude.json").read_text(encoding="utf-8"))
    assert "userID" not in cleaned_json
    assert "machineID" not in cleaned_json
    assert "oauthAccount" not in cleaned_json
    assert cleaned_json["theme"] == "dark"
    assert cleaned_json["editorMode"] == "vim"

    # Credentials, telemetry, sessions, and proxy log files moved out
    assert not (home / ".claude" / ".credentials.json").exists()
    assert not (home / ".claude" / "telemetry").exists()
    assert not (home / ".claude" / "projects").exists()
    assert not (home / ".config" / "io.github.clash-verge-rev.clash-verge-rev" / "logs" / "service.log").exists()

    # One-click restore brings everything back identically
    manifest = Path(report.backup_dir) / "manifest.json"
    restored = restore_from_manifest(manifest)
    assert all(r["status"] == "restored" for r in restored)
    restored_json = json.loads((home / ".claude.json").read_text(encoding="utf-8"))
    assert restored_json["userID"] == "old-user-id"
    assert (home / ".claude" / ".credentials.json").exists()
    assert (home / ".claude" / "projects" / "demo" / "sess.jsonl").exists()


def test_unknown_scope_raises(tmp_path: Path):
    with pytest.raises(ValueError):
        audit_environment(scopes=["nonexistent"], home=tmp_path, check_processes=False)
