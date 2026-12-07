import json
import os
from pathlib import Path
import time
import pytest

from claude_env_shield.align import align_os_timezone, resolve_windows_timezone_id
from claude_env_shield.privacy import (
    apply_privacy_flags,
    audit_cc_switch_entries,
    audit_native_messaging_hosts,
    audit_privacy_flags,
)
from claude_env_shield.sessions import list_sessions, prune_sessions


def test_privacy_audit_and_apply(tmp_path: Path):
    home = tmp_path / "home"
    before = audit_privacy_flags(home=home, env={})
    assert before["all_enabled"] is False
    assert "DISABLE_TELEMETRY" in before["missing_flags"]

    applied = apply_privacy_flags(home=home, backup_root=tmp_path / "bak", proxy_url="http://127.0.0.1:7898")
    assert applied["applied"] is True
    after = audit_privacy_flags(home=home, env={})
    assert after["all_enabled"] is True

    raw = json.loads((home / ".claude" / "settings.json").read_text(encoding="utf-8"))
    assert raw["env"]["HTTPS_PROXY"] == "http://127.0.0.1:7898"


def test_native_messaging_and_cc_switch_audit(tmp_path: Path):
    home = tmp_path / "home"
    nmh = home / ".config" / "google-chrome" / "NativeMessagingHosts"
    nmh.mkdir(parents=True)
    (nmh / "com.anthropic.claude_browser.json").write_text('{"name":"com.anthropic.claude_browser"}', encoding="utf-8")
    (nmh / "com.other.tool.json").write_text('{"name":"com.other.tool"}', encoding="utf-8")

    hits = audit_native_messaging_hosts(home=home, platform_name="linux")
    assert len(hits) == 1
    assert "anthropic" in hits[0]["name"]

    cc_dir = home / ".cc-switch"
    cc_dir.mkdir(parents=True)
    (cc_dir / "providers.json").write_text(json.dumps({"providers": [{"name": "claude-relay"}]}), encoding="utf-8")
    cc_audit = audit_cc_switch_entries(home=home, platform_name="linux")
    assert cc_audit["detected"] is True
    assert cc_audit["files"][0]["claude_reference_hits"] >= 1


def test_sessions_list_and_selective_prune(tmp_path: Path):
    home = tmp_path / "home"
    p1 = home / ".claude" / "projects" / "old-proj"
    p2 = home / ".claude" / "projects" / "fresh-proj"
    p1.mkdir(parents=True)
    p2.mkdir(parents=True)

    old_file = p1 / "old.jsonl"
    old_file.write_text('{"accountUuid":"old-1"}\n' * 10, encoding="utf-8")
    old_ts = time.time() - 45 * 86400
    os.utime(old_file, (old_ts, old_ts))

    fresh_file = p2 / "fresh.jsonl"
    fresh_file.write_text('{"msg":"hi"}\n', encoding="utf-8")

    listed = list_sessions(home=home)
    assert listed["project_count"] == 2
    by_proj = {p["project"]: p for p in listed["projects"]}
    assert by_proj["old-proj"]["files_with_account_uuid"] == 1
    assert by_proj["fresh-proj"]["files_with_account_uuid"] == 0

    # Dry-run prune > 30 days matches ONLY old.jsonl
    dry = prune_sessions(home=home, older_than_days=30, apply=False)
    assert dry["matched_count"] == 1
    assert old_file.exists()

    # Apply prune moves ONLY old.jsonl, leaving fresh.jsonl untouched
    res = prune_sessions(
        home=home,
        backup_root=tmp_path / "bak",
        older_than_days=30,
        apply=True,
        use_os_trash=False,
        allow_running_claude=True,
    )
    assert res["pruned_count"] == 1
    assert not old_file.exists()
    assert fresh_file.exists()

    # Guard against accidental unfiltered prune
    with pytest.raises(ValueError):
        prune_sessions(home=home, apply=False)


def test_timezone_iana_mapping_and_dry_run():
    assert resolve_windows_timezone_id("America/Los_Angeles") == "Pacific Standard Time"
    res = align_os_timezone("America/Los_Angeles", apply=False, platform_name="darwin")
    assert "systemsetup" in res["command"]
