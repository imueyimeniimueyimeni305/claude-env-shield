"""v1.3.3 regression tests: conditional auto-CN-direct rule completion in ces clash-harden.

Covers:
  1. Version bump to 1.3.3 and CLI `--no-cn-direct` opt-out flag parsing.
  2. When both `geosite.dat` and `geoip.dat` exist in Clash dir -> `hot_harden_clash_verge`
     injects `GEOSITE,cn,DIRECT`, `DOMAIN-SUFFIX,cn,DIRECT`, `GEOIP,CN,DIRECT` strictly BEFORE
     `MATCH,...` and strictly AFTER top-pinned Claude/Cloudflare/Stripe/OAuth/STUN & QUIC
     reject rules in BOTH hardened runtime YAML and the live Node.js-evaluated JS override.
  3. Idempotency: re-running `hot_harden_clash_verge` and re-running patched JS `main()`
     never duplicates CN rules.
  4. Partial geo DB safety:
     - Only `geoip.dat` (or `Country.mmdb` / `geoip.metadb`) -> injects ONLY `DOMAIN-SUFFIX,cn,DIRECT`
       and `GEOIP,CN,DIRECT` (never `GEOSITE,cn,DIRECT`).
     - Only `geosite.dat` -> injects ONLY `GEOSITE,cn,DIRECT` and `DOMAIN-SUFFIX,cn,DIRECT`
       (never `GEOIP,CN,DIRECT`).
     - Neither geo DB (or 0-byte empty stub files) -> injects ZERO CN rules.
  5. Existing variant rules (e.g. `GEOIP,CN,DIRECT,no-resolve`) are preserved without duplication.
  6. `auto_cn_direct=False` (`--no-cn-direct`) disables auto-injection even when geo DBs exist.
  7. Startup `config.yaml` (partial config without `rules`) is never polluted with `rules:`,
     and DNS stays 100% overseas encrypted DoH (`direct-nameserver: []`, `respect-rules: false`).
"""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess

import pytest
import yaml

from claude_env_shield import __version__, clash_patcher, cli


def _setup_clash_verge_fixture(
    tmp_path: Path,
    *,
    rules: list[str] | None = None,
    geo_files: dict[str, bytes] | None = None,
) -> Path:
    cdir = tmp_path / "clash_verge"
    prof_dir = cdir / "profiles"
    prof_dir.mkdir(parents=True)

    (prof_dir / "override.js").write_text(
        "function main(config) {\n  return config;\n}\n",
        encoding="utf-8",
    )
    (cdir / "profiles.yaml").write_text(
        yaml.safe_dump(
            {
                "current": "prof1",
                "items": [
                    {"uid": "prof1", "type": "remote", "option": {"script": "scr1"}},
                    {"uid": "scr1", "type": "script", "file": "override.js"},
                ],
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    (cdir / "config.yaml").write_text(
        yaml.safe_dump(
            {"mixed-port": 7897, "ipv6": False, "tun": {"enable": True, "auto-route": True}},
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    runtime_rules = (
        list(rules)
        if rules is not None
        else [
            "PROCESS-NAME,GameViewerServer.exe,DIRECT",
            "GEOIP,LAN,DIRECT",
            "MATCH,Residential-Exit",
        ]
    )
    (cdir / "clash-verge.yaml").write_text(
        yaml.safe_dump(
            {
                "mixed-port": 7897,
                "proxies": [{"name": "Relay-1", "type": "ss", "server": "198.51.100.10", "port": 443}],
                "proxy-groups": [
                    {"name": "Upstream-Relay", "type": "select", "proxies": ["Relay-1"]},
                    {"name": "Residential-Exit", "type": "select", "proxies": ["Relay-1"]},
                ],
                "rules": runtime_rules,
                "tun": {"enable": True, "auto-route": True},
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    for fname, content in (geo_files or {}).items():
        (cdir / fname).write_bytes(content)
    return cdir


def _eval_js_main(js_path: Path, input_cfg: dict) -> dict:
    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js not available for JS override evaluation")
    script = (
        "const fs=require('fs'),vm=require('vm');"
        "const code=fs.readFileSync(process.argv[1],'utf8');"
        "const ctx={};vm.createContext(ctx);vm.runInContext(code,ctx);"
        "const input=JSON.parse(process.argv[2]);"
        "const out=ctx.main(input);"
        "console.log(JSON.stringify(out));"
    )
    proc = subprocess.run(
        [node, "-e", script, str(js_path), json.dumps(input_cfg)],
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    )
    return json.loads(proc.stdout)


def test_v133_version_and_cli_no_cn_direct_flag() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (1, 3, 3)
    parser = cli.build_parser()
    ns_default = parser.parse_args(["clash-harden"])
    assert ns_default.no_cn_direct is False
    ns_disabled = parser.parse_args(["clash-harden", "--no-cn-direct"])
    assert ns_disabled.no_cn_direct is True


def test_v133_auto_injects_all_three_cn_rules_when_both_geo_dbs_exist(tmp_path: Path) -> None:
    cdir = _setup_clash_verge_fixture(
        tmp_path,
        geo_files={"geosite.dat": b"mock-geosite-v1", "geoip.dat": b"mock-geoip-v1"},
    )
    bak = tmp_path / "backups"

    res = clash_patcher.hot_harden_clash_verge(
        clash_dir=cdir,
        backup_root=bak,
        residential_group="Residential-Exit",
        upstream_group="Upstream-Relay",
        apply=True,
        hot_reload=False,
    )
    assert res["auto_cn_direct"] is True
    assert res["auto_cn_direct_rules"] == [
        "GEOSITE,cn,DIRECT",
        "DOMAIN-SUFFIX,cn,DIRECT",
        "GEOIP,CN,DIRECT",
    ]
    assert res["discovered"]["geo_databases"]["has_geosite"] is True
    assert res["discovered"]["geo_databases"]["has_geoip"] is True

    rt = yaml.safe_load((cdir / "clash-verge.yaml").read_text(encoding="utf-8"))
    rules = rt["rules"]

    # Startup partial config.yaml must NOT be polluted with rules:
    startup = yaml.safe_load((cdir / "config.yaml").read_text(encoding="utf-8"))
    assert "rules" not in startup

    # Verify strict security ordering in hardened runtime YAML
    idx_claude = rules.index("DOMAIN-SUFFIX,claude.ai,Residential-Exit")
    idx_quic = rules.index("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT")
    idx_lan = rules.index("GEOIP,LAN,DIRECT")
    idx_geosite = rules.index("GEOSITE,cn,DIRECT")
    idx_dom_cn = rules.index("DOMAIN-SUFFIX,cn,DIRECT")
    idx_geoip = rules.index("GEOIP,CN,DIRECT")
    idx_match = rules.index("MATCH,Residential-Exit")

    assert idx_claude < idx_quic < idx_lan < idx_geosite < idx_dom_cn < idx_geoip < idx_match

    # Overseas DNS stays 100% encrypted proxy DoH while DIRECT domestic rules use blackout-proof encrypted direct-nameserver
    assert rt["dns"]["direct-nameserver"] == ["https://223.5.5.5/dns-query", "https://doh.pub/dns-query"]
    assert rt["dns"]["direct-nameserver-follow-policy"] is False
    assert rt["dns"]["respect-rules"] is False
    assert rt["dns"]["ipv6"] is False

    # Verify identical rule ordering inside patched JS override script via Node VM
    js_path = cdir / "profiles" / "override.js"
    js_input = {
        "proxies": [{"name": "Relay-1", "type": "ss", "server": "198.51.100.10", "port": 443}],
        "proxy-groups": [
            {"name": "Upstream-Relay", "type": "select", "proxies": ["Relay-1"]},
            {"name": "Residential-Exit", "type": "select", "proxies": ["Relay-1"]},
        ],
        "rules": [
            "PROCESS-NAME,GameViewerServer.exe,DIRECT",
            "GEOIP,LAN,DIRECT",
            "MATCH,Residential-Exit",
        ],
    }
    js_out = _eval_js_main(js_path, js_input)
    jrules = js_out["rules"]
    assert jrules.index("DOMAIN-SUFFIX,claude.ai,Residential-Exit") < jrules.index("GEOSITE,cn,DIRECT")
    assert jrules.index("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT") < jrules.index("GEOSITE,cn,DIRECT")
    assert jrules.index("GEOSITE,cn,DIRECT") < jrules.index("DOMAIN-SUFFIX,cn,DIRECT") < jrules.index("GEOIP,CN,DIRECT")
    assert jrules.index("GEOIP,CN,DIRECT") < jrules.index("MATCH,Residential-Exit")

    # Idempotency: 2nd run of hot_harden_clash_verge + 2nd JS invocation produces ZERO duplicates
    clash_patcher.hot_harden_clash_verge(
        clash_dir=cdir,
        backup_root=bak,
        residential_group="Residential-Exit",
        upstream_group="Upstream-Relay",
        apply=True,
        hot_reload=False,
    )
    rt2 = yaml.safe_load((cdir / "clash-verge.yaml").read_text(encoding="utf-8"))
    assert rt2["rules"].count("GEOSITE,cn,DIRECT") == 1
    assert rt2["rules"].count("DOMAIN-SUFFIX,cn,DIRECT") == 1
    assert rt2["rules"].count("GEOIP,CN,DIRECT") == 1

    js_out2 = _eval_js_main(js_path, js_out)
    assert js_out2["rules"].count("GEOSITE,cn,DIRECT") == 1
    assert js_out2["rules"].count("DOMAIN-SUFFIX,cn,DIRECT") == 1
    assert js_out2["rules"].count("GEOIP,CN,DIRECT") == 1


def test_v133_partial_and_missing_geo_db_combinations(tmp_path: Path) -> None:
    # Case A: Only Country.mmdb present -> injects DOMAIN-SUFFIX,cn + GEOIP,CN (NO GEOSITE,cn!)
    cdir_geoip = _setup_clash_verge_fixture(
        tmp_path / "only_mmdb",
        geo_files={"Country.mmdb": b"mock-mmdb"},
    )
    res_a = clash_patcher.hot_harden_clash_verge(
        clash_dir=cdir_geoip,
        backup_root=tmp_path / "bak_a",
        apply=True,
        hot_reload=False,
    )
    assert res_a["auto_cn_direct_rules"] == ["DOMAIN-SUFFIX,cn,DIRECT", "GEOIP,CN,DIRECT"]
    rt_a = yaml.safe_load((cdir_geoip / "clash-verge.yaml").read_text(encoding="utf-8"))
    assert "GEOSITE,cn,DIRECT" not in rt_a["rules"]
    assert "DOMAIN-SUFFIX,cn,DIRECT" in rt_a["rules"]
    assert "GEOIP,CN,DIRECT" in rt_a["rules"]

    # Case B: Only geosite.dat present -> injects GEOSITE,cn + DOMAIN-SUFFIX,cn (NO GEOIP,CN!)
    cdir_geosite = _setup_clash_verge_fixture(
        tmp_path / "only_geosite",
        geo_files={"geosite.dat": b"mock-geosite"},
    )
    res_b = clash_patcher.hot_harden_clash_verge(
        clash_dir=cdir_geosite,
        backup_root=tmp_path / "bak_b",
        apply=True,
        hot_reload=False,
    )
    assert res_b["auto_cn_direct_rules"] == ["GEOSITE,cn,DIRECT", "DOMAIN-SUFFIX,cn,DIRECT"]
    rt_b = yaml.safe_load((cdir_geosite / "clash-verge.yaml").read_text(encoding="utf-8"))
    assert "GEOSITE,cn,DIRECT" in rt_b["rules"]
    assert "DOMAIN-SUFFIX,cn,DIRECT" in rt_b["rules"]
    assert "GEOIP,CN,DIRECT" not in rt_b["rules"]

    # Case C: Zero-byte stub geo files -> treated as missing (ZERO CN rules injected)
    cdir_empty = _setup_clash_verge_fixture(
        tmp_path / "empty_stubs",
        geo_files={"geosite.dat": b"", "geoip.dat": b""},
    )
    res_c = clash_patcher.hot_harden_clash_verge(
        clash_dir=cdir_empty,
        backup_root=tmp_path / "bak_c",
        apply=True,
        hot_reload=False,
    )
    assert res_c["auto_cn_direct_rules"] == []
    rt_c = yaml.safe_load((cdir_empty / "clash-verge.yaml").read_text(encoding="utf-8"))
    assert "GEOSITE,cn,DIRECT" not in rt_c["rules"]
    assert "DOMAIN-SUFFIX,cn,DIRECT" not in rt_c["rules"]
    assert "GEOIP,CN,DIRECT" not in rt_c["rules"]


def test_v133_preserves_existing_cn_variants_and_honors_opt_out(tmp_path: Path) -> None:
    # Case 1: Profile already has GEOIP,CN,DIRECT,no-resolve -> must NOT add duplicate GEOIP,CN,DIRECT
    cdir_var = _setup_clash_verge_fixture(
        tmp_path / "existing_variant",
        rules=[
            "GEOIP,LAN,DIRECT",
            "GEOIP,CN,DIRECT,no-resolve",
            "MATCH,Residential-Exit",
        ],
        geo_files={"geosite.dat": b"mock-geosite", "geoip.dat": b"mock-geoip"},
    )
    clash_patcher.hot_harden_clash_verge(
        clash_dir=cdir_var,
        backup_root=tmp_path / "bak_var",
        apply=True,
        hot_reload=False,
    )
    rt_var = yaml.safe_load((cdir_var / "clash-verge.yaml").read_text(encoding="utf-8"))
    geoip_cn_rules = [r for r in rt_var["rules"] if r.upper().startswith("GEOIP,CN,")]
    assert geoip_cn_rules == ["GEOIP,CN,DIRECT,no-resolve"]
    assert "GEOSITE,cn,DIRECT" in rt_var["rules"]
    assert "DOMAIN-SUFFIX,cn,DIRECT" in rt_var["rules"]

    js_out = _eval_js_main(
        cdir_var / "profiles" / "override.js",
        {
            "proxies": [{"name": "Relay-1", "type": "ss", "server": "198.51.100.10", "port": 443}],
            "proxy-groups": [{"name": "Residential-Exit", "type": "select", "proxies": ["Relay-1"]}],
            "rules": ["GEOIP,LAN,DIRECT", "GEOIP,CN,DIRECT,no-resolve", "MATCH,Residential-Exit"],
        },
    )
    assert [r for r in js_out["rules"] if r.upper().startswith("GEOIP,CN,")] == ["GEOIP,CN,DIRECT,no-resolve"]

    # Case 2: auto_cn_direct=False (--no-cn-direct) skips all CN injection even when both DBs exist
    cdir_optout = _setup_clash_verge_fixture(
        tmp_path / "opt_out",
        geo_files={"geosite.dat": b"mock-geosite", "geoip.dat": b"mock-geoip"},
    )
    res_opt = clash_patcher.hot_harden_clash_verge(
        clash_dir=cdir_optout,
        backup_root=tmp_path / "bak_opt",
        auto_cn_direct=False,
        apply=True,
        hot_reload=False,
    )
    assert res_opt["auto_cn_direct"] is False
    assert res_opt["auto_cn_direct_rules"] == []
    rt_opt = yaml.safe_load((cdir_optout / "clash-verge.yaml").read_text(encoding="utf-8"))
    assert "GEOSITE,cn,DIRECT" not in rt_opt["rules"]
    assert "DOMAIN-SUFFIX,cn,DIRECT" not in rt_opt["rules"]
    assert "GEOIP,CN,DIRECT" not in rt_opt["rules"]
