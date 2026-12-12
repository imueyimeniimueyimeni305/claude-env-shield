import json
import os
import subprocess
import pytest

from claude_env_shield.guard_config import (
    build_guard_plan,
    build_js_override_wrapper,
    extract_first_hop_endpoints,
    harden_clash_config,
)


def _sample_clash_cfg():
    return {
        "proxies": [
            {"name": "Upstream-01", "type": "hysteria2", "server": "203.0.113.10", "port": 443},
            {"name": "Upstream-02", "type": "socks5", "server": "203.0.113.11", "port": 1080},
            {
                "name": "Res-01",
                "type": "socks5",
                "server": "198.51.100.20",
                "port": 1080,
                "dialer-proxy": "Upstream-Relay",
            },
        ],
        "dns": {
            "enable": True,
            "ipv6": True,
            "nameserver": ["192.0.2.53"],
            "nameserver-policy": {"geosite:cn": ["192.0.2.53"]},
        },
        "tun": {"enable": True, "auto-route": False, "route-exclude-address": []},
        "rules": [
            "PROCESS-NAME,TrustedApp.exe,DIRECT",
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
            "GEOIP,LAN,DIRECT,no-resolve",
            "GEOIP,CN,DIRECT",
            "DOMAIN-SUFFIX,example.com,DIRECT",
            "MATCH,Daily-Proxy",
        ],
    }


def test_harden_clash_config_rewrites_non_lan_direct_and_pins_dns():
    hardened = harden_clash_config(
        _sample_clash_cfg(),
        residential_group="Residential-Exit",
        upstream_group="Upstream-Relay",
        management_ips=["198.51.100.99"],
        enable_auto_route=True,
    )
    # Spoofable PROCESS-NAME is now rewritten to Residential-Exit (only pinned PROCESS-PATH is preserved)
    assert "PROCESS-NAME,TrustedApp.exe,Residential-Exit" in hardened["rules"]
    assert "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve" in hardened["rules"]
    assert "GEOIP,LAN,DIRECT,no-resolve" in hardened["rules"]
    assert "GEOIP,CN,DIRECT" in hardened["rules"]
    assert hardened["rules"].index("DOMAIN-SUFFIX,claude.ai,Residential-Exit") < hardened["rules"].index("GEOIP,CN,DIRECT")
    assert hardened["tun"]["stack"] == "mixed"
    assert "DOMAIN-SUFFIX,example.com,Residential-Exit" in hardened["rules"]
    assert hardened["dns"]["ipv6"] is False
    assert hardened["dns"]["nameserver-policy"] == {}
    assert all("#Upstream-Relay" in s for s in hardened["dns"]["nameserver"])
    assert hardened["tun"]["auto-route"] is True
    assert "198.51.100.99/32" in hardened["tun"]["route-exclude-address"]


def test_extract_first_hops_infers_udp_and_tcp_and_rejects_domain():
    hops = extract_first_hop_endpoints(_sample_clash_cfg())
    assert len(hops) == 2
    assert hops[0]["protocol"] == "UDP"
    assert hops[1]["protocol"] == "TCP"

    bad = _sample_clash_cfg()
    bad["proxies"][0]["server"] = "relay.example.com"
    with pytest.raises(ValueError):
        extract_first_hop_endpoints(bad)


def test_build_guard_plan_and_js_wrapper_syntax():
    plan = build_guard_plan(
        _sample_clash_cfg(),
        management_ips=["198.51.100.99"],
        app_direct_ips=["192.0.2.55"],
    )
    assert len(plan["first_hops"]) == 2
    assert plan["physical_block_prefix_count"] > 5

    wrapper = build_js_override_wrapper(management_ips=["198.51.100.99"])
    base_js = "function main(c){ return c; }\n" + wrapper
    node_code = (
        "const vm=require('vm');const src=process.env.SRC;"
        "const ctx={};vm.createContext(ctx);vm.runInContext(src,ctx);"
        "const out=ctx.main({rules:['GEOIP,CN,DIRECT','GEOIP,LAN,DIRECT'],dns:{ipv6:true},tun:{'auto-route':false}});"
        "process.stdout.write(JSON.stringify(out));"
    )
    res = subprocess.run(
        ["node", "-e", node_code],
        env={**os.environ, "SRC": base_js},
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert res.returncode == 0, res.stderr
    out = json.loads(res.stdout)
    assert out["rules"][0] == "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT"
    assert "GEOIP,CN,DIRECT" in out["rules"]
    assert out["tun"]["stack"] == "mixed"
    assert "GEOIP,LAN,DIRECT" in out["rules"]
    assert out["dns"]["ipv6"] is False
    assert out["tun"]["auto-route"] is True
    assert "198.51.100.99/32" in out["tun"]["route-exclude-address"]
