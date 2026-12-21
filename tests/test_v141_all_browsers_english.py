"""Regression tests for v1.4.1: ALL installed browsers aligned to English (en-US).

Covers Chrome, Edge, Firefox (user.js managed block), Brave, Vivaldi, Opera (root Preferences),
Arc, Chromium, and CES isolated slots, plus doctor enforcement and replicate-protection.ps1 wiring.
"""

from __future__ import annotations

import json
from pathlib import Path

from claude_env_shield import __version__
from claude_env_shield.browser_ops import (
    FF_LANG_MARKER_BEGIN,
    align_browser_languages,
)
from claude_env_shield.env_check import inspect_browsers, run_doctor


def test_v141_all_browsers_aligned_to_english_including_firefox_brave_vivaldi_opera_and_slots(tmp_path: Path):
    assert tuple(int(x) for x in __version__.split(".")[:3]) >= (1, 4, 1)
    home = tmp_path / "home"
    cfg = home / ".config"

    # 1. Chrome (Default en-US, Profile 1 zh-CN, Local State zh-CN)
    chrome_root = cfg / "google-chrome"
    (chrome_root / "Default").mkdir(parents=True)
    (chrome_root / "Profile 1").mkdir(parents=True)
    (chrome_root / "Local State").write_text(json.dumps({"intl": {"app_locale": "zh-CN"}}), encoding="utf-8")
    (chrome_root / "Default" / "Preferences").write_text(
        json.dumps({"intl": {"accept_languages": "en-US,en", "selected_languages": "en-US,en"}}), encoding="utf-8"
    )
    (chrome_root / "Profile 1" / "Preferences").write_text(
        json.dumps({"intl": {"accept_languages": "zh-CN,zh,en-US", "selected_languages": "zh-CN,zh"}}), encoding="utf-8"
    )

    # 2. Edge (Default zh-CN, Local State zh-CN)
    edge_root = cfg / "microsoft-edge"
    (edge_root / "Default").mkdir(parents=True)
    (edge_root / "Local State").write_text(json.dumps({"intl": {"app_locale": "zh-CN"}}), encoding="utf-8")
    (edge_root / "Default" / "Preferences").write_text(
        json.dumps({"intl": {"accept_languages": "zh-CN,en", "selected_languages": "zh-CN,en"}}), encoding="utf-8"
    )

    # 3. Brave & Vivaldi & Opera (Opera uses root Preferences directly!)
    brave_root = cfg / "BraveSoftware" / "Brave-Browser"
    (brave_root / "Default").mkdir(parents=True)
    (brave_root / "Default" / "Preferences").write_text(
        json.dumps({"intl": {"accept_languages": "zh-CN", "selected_languages": "zh-CN"}}), encoding="utf-8"
    )

    vivaldi_root = cfg / "vivaldi"
    (vivaldi_root / "Default").mkdir(parents=True)
    (vivaldi_root / "Default" / "Preferences").write_text(
        json.dumps({"intl": {"accept_languages": "zh-TW,en", "selected_languages": "zh-TW,en"}}), encoding="utf-8"
    )

    opera_root = cfg / "opera"
    opera_root.mkdir(parents=True)
    (opera_root / "Preferences").write_text(
        json.dumps({"intl": {"accept_languages": "zh-CN,en-US", "selected_languages": "zh-CN,en-US"}}), encoding="utf-8"
    )

    # 4. Firefox (prefs.js has zh-CN)
    ff_prof = home / ".mozilla" / "firefox" / "abc123.default-release"
    ff_prof.mkdir(parents=True)
    (ff_prof / "prefs.js").write_text(
        'user_pref("intl.accept_languages", "zh-CN, zh");\n', encoding="utf-8"
    )

    # 5. Pre-existing CES isolated slot with zh-CN
    slot_dir = home / ".ces-browser-profiles" / "slot-old" / "Default"
    slot_dir.mkdir(parents=True)
    (slot_dir / "Preferences").write_text(
        json.dumps({"intl": {"accept_languages": "zh-CN", "selected_languages": "zh-CN"}}), encoding="utf-8"
    )

    # Before alignment: inspect_browsers & run_doctor catch BOTH Chrome AND all other browsers!
    br_before = inspect_browsers(home=home, platform_name="linux")
    assert br_before["edge"]["profiles"][0]["has_zh"] is True
    assert br_before["firefox"]["profiles"][0]["has_zh"] is True
    assert br_before["other_chromium"]["brave"]["profiles"][0]["has_zh"] is True
    assert br_before["other_chromium"]["vivaldi"]["profiles"][0]["has_zh"] is True
    assert br_before["other_chromium"]["opera"]["profiles"][0]["has_zh"] is True

    doc_before = run_doctor(home=home, platform_name="linux", skip_clash=True, skip_firewall=True)
    assert "chrome_profiles_with_zh_language" in doc_before["findings"]
    assert "other_browsers_with_zh_language" in doc_before["findings"]

    # Align ALL browsers in one call!
    res = align_browser_languages(
        lang="en-US",
        browser="all",
        apply=True,
        backup_root=tmp_path / "bak",
        home=home,
        platform_name="linux",
    )
    # 9 items: Chrome Local State, Chrome Profile 1, Edge Local State, Edge Default,
    # Brave Default, Vivaldi Default, Opera Root, CES slot-old Default, Firefox user.js
    assert res["updated_count"] == 9
    assert res["backup_dir"] is not None

    # Idempotent re-run updates 0 files
    res2 = align_browser_languages(
        lang="en-US",
        browser="all",
        apply=True,
        backup_root=tmp_path / "bak2",
        home=home,
        platform_name="linux",
    )
    assert res2["updated_count"] == 0

    # Verify Firefox user.js contains exact managed English preferences
    ff_user = (ff_prof / "user.js").read_text(encoding="utf-8")
    assert FF_LANG_MARKER_BEGIN in ff_user
    assert 'user_pref("intl.accept_languages", "en-US, en");' in ff_user
    assert 'user_pref("intl.locale.requested", "en-US");' in ff_user

    # Verify Opera root Preferences & CES slot updated
    op_prefs = json.loads((opera_root / "Preferences").read_text(encoding="utf-8"))
    assert op_prefs["intl"]["accept_languages"] == "en-US,en"
    slot_prefs = json.loads((slot_dir / "Preferences").read_text(encoding="utf-8"))
    assert slot_prefs["intl"]["accept_languages"] == "en-US,en"

    # After alignment: BOTH Chrome & other_browsers deductions are completely gone!
    br_after = inspect_browsers(home=home, platform_name="linux")
    assert br_after["chrome"]["app_locale"] == "en-US"
    assert all(not p["has_zh"] for p in br_after["chrome"]["profiles"])
    assert br_after["edge"]["app_locale"] == "en-US"
    assert all(not p["has_zh"] for p in br_after["edge"]["profiles"])
    assert br_after["firefox"]["profiles"][0]["has_zh"] is False
    assert br_after["firefox"]["profiles"][0]["explicit_english_aligned"] is True
    for ob in br_after["other_chromium"].values():
        assert all(not p["has_zh"] for p in ob["profiles"])

    doc_after = run_doctor(home=home, platform_name="linux", skip_clash=True, skip_firewall=True)
    assert "chrome_profiles_with_zh_language" not in doc_after["findings"]
    assert "other_browsers_with_zh_language" not in doc_after["findings"]


def test_v141_replicate_protection_script_auto_aligns_all_browsers_to_english():
    ps_text = (
        Path(__file__).resolve().parent.parent / "scripts" / "windows" / "replicate-protection.ps1"
    ).read_text(encoding="utf-8")
    assert "[string]$TargetBrowserLang = 'en-US'" in ps_text
    assert "[switch]$SkipBrowserLangAlign" in ps_text
    assert "'browser', 'align-lang'" in ps_text or "browser align-lang --lang $TargetBrowserLang --browser all --skip-running --apply" in ps_text
