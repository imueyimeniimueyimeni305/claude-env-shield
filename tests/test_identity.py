import json
from pathlib import Path
import pytest

from claude_env_shield.identity import (
    delete_identity_slot,
    list_identity_slots,
    save_identity_slot,
    switch_identity_slot,
)


def test_identity_save_list_switch_and_delete(tmp_path: Path):
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude.json").write_text(json.dumps({"userID": "user-A", "theme": "dark"}), encoding="utf-8")
    (home / ".claude" / ".credentials.json").write_text('{"token":"a"}', encoding="utf-8")

    meta_a = save_identity_slot("slot-a", home=home)
    assert meta_a["slot"] == "slot-a"
    assert meta_a["identity_fingerprint"] is not None

    # Mutate active state to user-B and save slot-b
    (home / ".claude.json").write_text(json.dumps({"userID": "user-B", "theme": "light"}), encoding="utf-8")
    (home / ".claude" / ".credentials.json").write_text('{"token":"b"}', encoding="utf-8")
    meta_b = save_identity_slot("slot-b", home=home)
    assert meta_b["identity_fingerprint"] != meta_a["identity_fingerprint"]

    listed = list_identity_slots(home=home)
    assert listed["slot_count"] == 2
    by_name = {s["slot"]: s for s in listed["slots"]}
    assert by_name["slot-b"]["is_active"] is True
    assert by_name["slot-a"]["is_active"] is False

    # Switch back to slot-a
    sw = switch_identity_slot("slot-a", home=home, allow_running_claude=True)
    assert sw["switched_to"] == "slot-a"
    assert json.loads((home / ".claude.json").read_text(encoding="utf-8"))["userID"] == "user-A"
    assert json.loads((home / ".claude" / ".credentials.json").read_text(encoding="utf-8"))["token"] == "a"

    # Delete slot-b safely into backup
    deleted = delete_identity_slot("slot-b", home=home, use_os_trash=False)
    assert deleted["deleted_slot"] == "slot-b"
    assert list_identity_slots(home=home)["slot_count"] == 1


def test_invalid_slot_name_rejected(tmp_path: Path):
    with pytest.raises(ValueError):
        save_identity_slot("../escape", home=tmp_path)
