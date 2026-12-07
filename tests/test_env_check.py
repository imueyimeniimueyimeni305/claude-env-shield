import json
from pathlib import Path
import yaml

from claude_env_shield.clash_client import inspect_clash_runtime_state
from claude_env_shield.env_check import inspect_browsers


def test_inspect_browsers_detects_zh_chrome_and_firefox_proxy_only(tmp_path: Path):
    home = tmp_path / "home"
    # Linux browser paths for cross-platform determinism
    chrome_root = home / ".config" / "google-chrome"
    (chrome_root / "Profile 1").mkdir(parents=True)
    (chrome_root / "Local State").write_text(
        json.dumps({"intl": {"app_locale": "en-US"}, "variations_country": "us"}),
        encoding="utf-8",
    )
    (chrome_root / "Profile 1" / "Preferences").write_text(
        json.dumps({"intl": {"accept_languages": "en-US,zh-CN,zh", "selected_languages": "en-US,zh-CN"}}),
        encoding="utf-8",
    )

    ff_profile = home / ".mozilla" / "firefox" / "abc.default-release"
    ff_profile.mkdir(parents=True)
    (ff_profile / "user.js").write_text(
        'user_pref("media.peerconnection.ice.proxy_only", true);\n', encoding="utf-8"
    )

    res = inspect_browsers(home=home, platform_name="linux")
    assert res["chrome"]["found"] is True
    assert res["chrome"]["profiles"][0]["has_zh"] is True
    assert res["firefox"]["found"] is True
    assert "user.js" in res["firefox"]["profiles"][0]["webrtc_proxy_only_true_in"]


def test_inspect_clash_runtime_state_detects_auto_route_drift_and_missing_listener(tmp_path: Path):
    startup = tmp_path / "config.yaml"
    runtime = tmp_path / "clash-verge.yaml"
    startup.write_text(yaml.safe_dump({"tun": {"enable": True, "auto-route": True}}), encoding="utf-8")
    runtime.write_text(
        yaml.safe_dump({"tun": {"enable": True, "auto-route": False}, "dns": {"ipv6": False}, "listeners": []}),
        encoding="utf-8",
    )
    info = inspect_clash_runtime_state(
        runtime_yaml=runtime,
        startup_yaml=startup,
        expected_listener_port=7898,
    )
    assert "startup_vs_runtime_auto_route_mismatch" in info["drift_findings"]
    assert "listener_port_7898_missing" in info["drift_findings"]
