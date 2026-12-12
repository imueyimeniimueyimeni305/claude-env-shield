import json
import os
from pathlib import Path
import subprocess
import pytest
import yaml

from claude_env_shield.app_direct import AppDirectPolicy, TrustedBinary
from claude_env_shield.clash_patcher import (
    MARKER_BEGIN,
    build_hardening_js_block,
    discover_active_clash_verge_files,
    hot_harden_clash_verge,
    inject_js_hardening_block,
)


class _FakeReloadClient:
    def __init__(self, should_fail: bool = False):
        self.should_fail = should_fail
        self.reloaded_paths = []

    def reload_config(self, path: Path):
        if self.should_fail:
            raise RuntimeError("Simulated Mihomo reload error")
        self.reloaded_paths.append(str(path))
        return {}


def _seed_fake_clash_verge(tmp_path: Path) -> Path:
    cdir = tmp_path / "clash-verge"
    (cdir / "profiles").mkdir(parents=True)
    (cdir / "profiles.yaml").write_text(
        yaml.safe_dump(
            {
                "current": "prof-main",
                "items": [
                    {"uid": "prof-main", "type": "remote", "file": "prof-main.yaml", "option": {"script": "scr-1"}},
                    {"uid": "scr-1", "type": "script", "file": "override-demo.js"},
                ],
            }
        ),
        encoding="utf-8",
    )
    (cdir / "profiles" / "override-demo.js").write_text(
        "function main(config) { return config; }\n", encoding="utf-8"
    )
    sample_cfg = {
        "proxies": [{"name": "Up-1", "type": "socks5", "server": "203.0.113.10", "port": 1080}],
        "dns": {"enable": True, "ipv6": True, "nameserver": ["192.0.2.53"]},
        "tun": {"enable": True, "auto-route": False, "route-exclude-address": []},
        "rules": ["GEOIP,LAN,DIRECT,no-resolve", "GEOIP,CN,DIRECT", "MATCH,Daily-Proxy"],
    }
    (cdir / "config.yaml").write_text(yaml.safe_dump(sample_cfg), encoding="utf-8")
    (cdir / "clash-verge.yaml").write_text(yaml.safe_dump(sample_cfg), encoding="utf-8")
    return cdir


def test_discover_and_idempotent_js_hardening_executes_cleanly(tmp_path: Path):
    cdir = _seed_fake_clash_verge(tmp_path)
    disc = discover_active_clash_verge_files(clash_dir=cdir)
    assert len(disc["active_js_scripts"]) == 1
    assert disc["active_js_scripts"][0].endswith("override-demo.js")

    block = build_hardening_js_block(
        management_ips=["198.51.100.5"],
        app_direct_paths=[r"C:\Apps\Weixin.exe"],
        enable_auto_route=True,
    )
    once = inject_js_hardening_block("function main(c){ return c; }\n", block)
    twice = inject_js_hardening_block(once, block)
    assert once == twice
    assert twice.count(MARKER_BEGIN) == 1

    # Execute patched JS in Node.js to confirm rules, DNS, and TUN behavior
    node_code = (
        "const vm=require('vm');const ctx={};vm.createContext(ctx);"
        "vm.runInContext(process.env.SRC,ctx);"
        "const out=ctx.main({rules:['GEOIP,CN,DIRECT','GEOIP,LAN,DIRECT'],dns:{ipv6:true},tun:{'auto-route':false}});"
        "process.stdout.write(JSON.stringify(out));"
    )
    proc = subprocess.run(
        ["node", "-e", node_code],
        env={**os.environ, "SRC": twice},
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout)
    assert "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,claude.ai)),REJECT" in out["rules"]
    assert "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT" in out["rules"]
    assert r"PROCESS-PATH,C:\Apps\Weixin.exe,DIRECT" in out["rules"]
    assert out["rules"].index("DOMAIN-SUFFIX,claude.ai,Residential-Exit") < out["rules"].index(r"PROCESS-PATH,C:\Apps\Weixin.exe,DIRECT")
    assert out["rules"].index(r"PROCESS-PATH,C:\Apps\Weixin.exe,DIRECT") < out["rules"].index("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT")
    assert "GEOIP,CN,DIRECT" in out["rules"]
    assert out["rules"].index("DOMAIN-SUFFIX,claude.ai,Residential-Exit") < out["rules"].index("GEOIP,CN,DIRECT")
    assert out["tun"]["stack"] == "mixed"
    assert "GEOIP,LAN,DIRECT" in out["rules"]
    assert out["dns"]["ipv6"] is False
    assert out["tun"]["auto-route"] is True
    assert "198.51.100.5/32" in out["tun"]["route-exclude-address"]


def test_hot_harden_applies_and_rolls_back_on_reload_failure(tmp_path: Path):
    cdir = _seed_fake_clash_verge(tmp_path)
    pol_path = tmp_path / "policy.json"
    AppDirectPolicy(
        trusted_binaries=[TrustedBinary(name="Weixin.exe", full_path=r"C:\Apps\Weixin.exe", sha256="a" * 64)]
    ).save(pol_path)

    # 1. Successful apply + hot reload
    ok_client = _FakeReloadClient(should_fail=False)
    res = hot_harden_clash_verge(
        clash_dir=cdir,
        backup_root=tmp_path / "bak",
        management_ips=["198.51.100.5"],
        app_direct_policy_path=pol_path,
        apply=True,
        hot_reload=True,
        client=ok_client,
    )
    assert res["hot_reloaded"] is True
    assert len(ok_client.reloaded_paths) == 1
    rt = yaml.safe_load((cdir / "clash-verge.yaml").read_text(encoding="utf-8"))
    assert rt["tun"]["auto-route"] is True
    assert "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,claude.ai)),REJECT" in rt["rules"]
    assert "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT" in rt["rules"]
    assert r"PROCESS-PATH,C:\Apps\Weixin.exe,DIRECT" in rt["rules"]
    assert rt["rules"].index("DOMAIN-SUFFIX,claude.ai,Residential-Exit") < rt["rules"].index(r"PROCESS-PATH,C:\Apps\Weixin.exe,DIRECT")
    assert rt["rules"].index(r"PROCESS-PATH,C:\Apps\Weixin.exe,DIRECT") < rt["rules"].index("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT")

    # 2. Failed hot-reload MUST roll back all modified files automatically
    cdir2 = _seed_fake_clash_verge(tmp_path / "case2")
    orig_js = (cdir2 / "profiles" / "override-demo.js").read_text(encoding="utf-8")
    orig_rt = (cdir2 / "clash-verge.yaml").read_text(encoding="utf-8")
    with pytest.raises(RuntimeError):
        hot_harden_clash_verge(
            clash_dir=cdir2,
            backup_root=tmp_path / "bak2",
            apply=True,
            hot_reload=True,
            client=_FakeReloadClient(should_fail=True),
        )
    assert (cdir2 / "profiles" / "override-demo.js").read_text(encoding="utf-8") == orig_js
    assert (cdir2 / "clash-verge.yaml").read_text(encoding="utf-8") == orig_rt
