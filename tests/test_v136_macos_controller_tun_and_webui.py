"""v1.3.6 regression tests: macOS/Linux Unix socket controller fallback, OS kernel TUN route
verification, Clash Party discovery, and live-probed Web Dashboard scoring.
"""

from __future__ import annotations

import json
from pathlib import Path
import socket
import subprocess
import threading
import urllib.request

import pytest
import yaml

from claude_env_shield import __version__, clash_client, discovery, env_check, web_ui


def test_v136_version_and_clash_party_discovery(tmp_path: Path) -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (1, 3, 6)
    for plat in ("win32", "darwin", "linux"):
        cands = discovery.candidate_proxy_client_dirs(home=tmp_path, platform_name=plat)
        assert any("clash-party" in str(p).lower() for _, p, _ in cands)

    cp_dir = tmp_path / "clash-party"
    (cp_dir / "work").mkdir(parents=True)
    (cp_dir / "work" / "config.yaml").write_text("mixed-port: 7890\n", encoding="utf-8")
    disc = discovery.discover_proxy_installation(clash_dir=cp_dir)
    assert disc["proxy_client"] == "mihomo-party"
    assert disc["runtime_yaml"].endswith("config.yaml")


def test_v136_unix_socket_fallback_sibling_config_and_normalization(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Normalization strips unix:// prefix and expands ~
    assert clash_client._normalize_unix_socket_path("unix:///tmp/verge/verge-mihomo.sock") == "/tmp/verge/verge-mihomo.sock"

    # 2. ClashClient.from_runtime_yaml recovers sibling config.yaml HTTP controller & secret
    cdir = tmp_path / "verge"
    cdir.mkdir()
    rt = cdir / "clash-verge.yaml"
    rt.write_text(
        yaml.safe_dump(
            {"mixed-port": 7897, "external-controller-unix": "unix:///tmp/verge/stale-sidecar.sock"},
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    (cdir / "config.yaml").write_text(
        yaml.safe_dump(
            {"external-controller": "127.0.0.1:9097", "secret": "sib-secret"},
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    ctl = clash_client.ClashClient.from_runtime_yaml(rt)
    assert ctl.unix_socket == "/tmp/verge/stale-sidecar.sock"
    assert ctl.http_controller == "127.0.0.1:9097"
    assert ctl._secret == "sib-secret"

    # 3. Stale Unix socket falls back to discovered live Unix socket (on simulated POSIX)
    monkeypatch.setattr(clash_client.sys, "platform", "darwin")
    if not hasattr(socket, "AF_UNIX"):
        monkeypatch.setattr(socket, "AF_UNIX", 1, raising=False)
    monkeypatch.setattr(
        clash_client,
        "discover_live_unix_mihomo_sockets",
        lambda extra_dirs=(): ["/tmp/verge/verge-mihomo-production.sock"],
    )
    tried_sockets: list[str] = []

    def _fake_req_unix(self, method, path, payload):
        tried_sockets.append(self.unix_socket)
        if "stale" in self.unix_socket:
            raise FileNotFoundError("stale unix socket")
        return {"tun": {"enable": True}, "mode": "rule"}

    monkeypatch.setattr(clash_client.ClashClient, "_request_unix", _fake_req_unix)
    out = ctl.get_configs()
    assert out["mode"] == "rule"
    assert tried_sockets == [
        "/tmp/verge/stale-sidecar.sock",
        "/tmp/verge/verge-mihomo-production.sock",
    ]
    assert ctl.unix_socket == "/tmp/verge/verge-mihomo-production.sock"

    # 4. If all Unix sockets fail (e.g. PermissionError on root socket), falls back to sibling HTTP controller!
    def _deny_unix(self, method, path, payload):
        raise PermissionError("root-only socket")

    monkeypatch.setattr(clash_client.ClashClient, "_request_unix", _deny_unix)
    monkeypatch.setattr(
        clash_client.ClashClient,
        "_request_http",
        lambda self, m, p, pl: {"via": "http_fallback", "mode": "rule"},
    )
    out_http = ctl.get_configs()
    assert out_http["via"] == "http_fallback"


def test_v136_os_kernel_tun_route_verification_and_doctor_drift(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. macOS netstat parser: active 198.18 -> utun4 vs dead TUN (only default -> en0)
    mac_active_out = (
        "Routing tables\n"
        "Internet:\n"
        "Destination        Gateway            Flags               Netif Expire\n"
        "default            192.168.1.1        UGScg                 en0       \n"
        "0/1                utun4              USc                 utun4       \n"
        "198.18/15          utun4              USc                 utun4       \n"
    )
    mac_dead_out = (
        "Routing tables\n"
        "Internet:\n"
        "Destination        Gateway            Flags               Netif Expire\n"
        "default            192.168.1.1        UGScg                 en0       \n"
        "192.168.1          link#6             UCS                   en0       \n"
    )
    monkeypatch.setattr(
        clash_client.subprocess,
        "run",
        lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, mac_active_out, ""),
    )
    res_on = clash_client.inspect_os_tun_route(platform_name="darwin")
    assert res_on["checked"] is True
    assert res_on["kernel_tun_route_active"] is True
    assert res_on["tun_interface"] == "utun4"
    assert res_on["fake_ip_route_active"] is True

    monkeypatch.setattr(
        clash_client.subprocess,
        "run",
        lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, mac_dead_out, ""),
    )
    res_off = clash_client.inspect_os_tun_route(platform_name="darwin")
    assert res_off["checked"] is True
    assert res_off["kernel_tun_route_active"] is False

    # 2. Clash runtime audit flags `kernel_tun_route_inactive` when YAML says tun.enable=True but kernel TUN is dead!
    rt = tmp_path / "clash-verge.yaml"
    rt.write_text(
        yaml.safe_dump(
            {
                "mixed-port": 7897,
                "tun": {"enable": True, "auto-route": True},
                "dns": {
                    "enable": True,
                    "ipv6": False,
                    "nameserver": ["https://1.1.1.1/dns-query#Upstream-Relay"],
                    "nameserver-policy": {},
                },
                "sniffer": {"enable": True},
                "rules": [
                    "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT",
                    "DOMAIN-KEYWORD,stun,Residential-Exit",
                    "AND,((NETWORK,UDP),(DST-PORT,3478)),Residential-Exit",
                    "GEOIP,CN,DIRECT",
                    "MATCH,Residential-Exit",
                ],
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    st_dead = clash_client.inspect_clash_runtime_state(
        runtime_yaml=rt,
        expected_listener_port=None,
        check_kernel_tun=True,
        platform_name="darwin",
    )
    assert "kernel_tun_route_inactive" in st_dead["drift_findings"]
    assert st_dead["kernel_tun"]["kernel_tun_route_active"] is False

    # When kernel TUN route IS active -> 0 drift!
    monkeypatch.setattr(
        clash_client.subprocess,
        "run",
        lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, mac_active_out, ""),
    )
    st_live = clash_client.inspect_clash_runtime_state(
        runtime_yaml=rt,
        expected_listener_port=None,
        check_kernel_tun=True,
        platform_name="darwin",
    )
    assert "kernel_tun_route_inactive" not in st_live["drift_findings"]
    assert st_live["drift_findings"] == []


def test_v136_web_ui_supports_live_probed_doctor_and_distinguishes_offline_score(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert "Offline local score" in web_ui.DASHBOARD_HTML
    assert "loadDoctor(true)" in web_ui.DASHBOARD_HTML

    seen_run_probes: list[bool] = []

    def _fake_doctor(**kw):
        rp = bool(kw.get("run_probes"))
        seen_run_probes.append(rp)
        return {
            "health": {"score": 100 if rp else 85, "grade": "A" if rp else "B", "deductions": []},
            "network_probes": {"webrtc_udp_matches_proxy": True} if rp else None,
        }

    monkeypatch.setattr(web_ui, "run_doctor", _fake_doctor)
    srv = web_ui.start_dashboard_server(port=0, proxy_url="auto", home=tmp_path)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/doctor", timeout=5) as r1:
            d_off = json.loads(r1.read().decode("utf-8"))
        assert d_off["probes_included"] is False
        assert d_off["health"]["score"] == 85

        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/doctor?probes=1", timeout=5) as r2:
            d_live = json.loads(r2.read().decode("utf-8"))
        assert d_live["probes_included"] is True
        assert d_live["health"]["score"] == 100
        assert d_live["network_probes"]["webrtc_udp_matches_proxy"] is True
        assert seen_run_probes == [False, True]
    finally:
        srv.shutdown()
        srv.server_close()
