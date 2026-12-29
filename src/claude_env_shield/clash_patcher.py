"""Automatic, idempotent Clash Verge Rev active-script hardener & zero-restart hot-reloader.

Eliminates manual copy-pasting of JS override wrappers on any new computer:
  1. Reads Clash Verge Rev's `profiles.yaml` to automatically discover the active
     profile's linked JS override script (plus `config.yaml` and `clash-verge.yaml`).
  2. Idempotently injects (or updates via BEGIN/END markers) both:
       - Exact `PROCESS-PATH,<path>,DIRECT` rules for pinned App-Direct binaries
       - Fail-closed egress hardening (rewrite non-LAN DIRECT -> residential group,
         DoH over upstream relay, ipv6=false, TUN auto-route + /32 management excludes)
  3. Validates the patched JS via `node --check` (when Node.js is installed) BEFORE
     replacing live files.
  4. Backs up every modified file with SHA-256 manifest, writes atomically, and
     hot-reloads the running Mihomo core via `PUT /configs?force=true` (zero core restart!).
  5. Automatically rolls back all modified files if validation or hot-reload fails.
"""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, Iterable, List, Optional, Sequence

import yaml

from .app_direct import AppDirectPolicy, FORBIDDEN_APP_DIRECT_BINARIES, is_forbidden_app_direct_binary
from .backup import BackupTransaction, atomic_write_text, restore_from_manifest
from .clash_client import ClashClient, default_clash_verge_dir, load_yaml_file
from .guard_config import (
    HIGH_RISK_DEFAULT_PROXY_PORTS,
    QUIC_8443_REJECT_RULE,
    QUIC_REJECT_RULE,
    RESIDENTIAL_PINNED_DOMAINS,
    SENSITIVE_NON_DIRECT_DOMAINS,
    SENSITIVE_NON_DIRECT_KEYWORDS,
    TRUSTED_DOMESTIC_REMOTE_PROCESS_NAMES,
    build_pinned_domain_quic_reject_rules,
    build_stun_egress_rules,
    harden_clash_config,
    harden_clash_dns_config_yaml,
    pick_non_default_high_port,
)

MARKER_BEGIN = "// CES_CLASH_HARDEN_V1_BEGIN"
MARKER_END = "// CES_CLASH_HARDEN_V1_END"


def detect_clash_geo_databases(*search_dirs: Optional[Path]) -> Dict[str, Any]:
    """Detect whether local Mihomo/Clash geo databases exist in the config directory.

    Only non-empty files count so zero-byte failed downloads never trigger invalid GEOSITE/GEOIP rules.
    """
    seen: set[str] = set()
    dirs: List[Path] = []
    for d in search_dirs:
        if d is None:
            continue
        key = str(d)
        if key not in seen:
            seen.add(key)
            dirs.append(d)

    geosite_file: Optional[Path] = None
    geoip_file: Optional[Path] = None
    for d in dirs:
        if not d.is_dir():
            continue
        if geosite_file is None:
            for name in ("geosite.dat", "GeoSite.dat"):
                cand = d / name
                try:
                    if cand.is_file() and cand.stat().st_size > 0:
                        geosite_file = cand
                        break
                except OSError:
                    continue
        if geoip_file is None:
            for name in ("geoip.dat", "GeoIP.dat", "Country.mmdb", "geoip.metadb", "GeoIP.metadb"):
                cand = d / name
                try:
                    if cand.is_file() and cand.stat().st_size > 0:
                        geoip_file = cand
                        break
                except OSError:
                    continue

    return {
        "has_geosite": geosite_file is not None,
        "has_geoip": geoip_file is not None,
        "geosite_file": str(geosite_file) if geosite_file is not None else None,
        "geoip_file": str(geoip_file) if geoip_file is not None else None,
    }


def discover_active_clash_verge_files(clash_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Inspect any Clash/Mihomo client directory (Verge Rev, Nyanpasu, Mihomo Party, FlClash, standalone Mihomo)."""
    from .discovery import discover_proxy_installation

    cdir = clash_dir or default_clash_verge_dir()
    disc = discover_proxy_installation(clash_dir=cdir)
    profiles_yaml = cdir / "profiles.yaml"
    config_yaml = Path(disc["startup_yaml"]) if disc.get("startup_yaml") else None
    dns_config_yaml = cdir / "dns_config.yaml"
    runtime_yaml = Path(disc["runtime_yaml"]) if disc.get("runtime_yaml") else (cdir / "clash-verge.yaml")

    active_scripts: List[Path] = []
    current_uid: Optional[str] = None

    if profiles_yaml.is_file():
        pdata = load_yaml_file(profiles_yaml)
        current_uid = pdata.get("current")
        items = pdata.get("items") or []
        by_uid = {
            str(it.get("uid")): it
            for it in items
            if isinstance(it, dict) and it.get("uid")
        }

        candidate_script_uids: List[str] = []
        # 1. Global chain scripts
        for uid in pdata.get("chain") or []:
            candidate_script_uids.append(str(uid))
        # 2. Current profile's linked script & chain
        cur_item = by_uid.get(str(current_uid)) if current_uid else None
        if isinstance(cur_item, dict):
            opt = cur_item.get("option") or {}
            if opt.get("script"):
                candidate_script_uids.append(str(opt["script"]))
            for uid in opt.get("chain") or []:
                candidate_script_uids.append(str(uid))
        # 3. Fallback: if only 1 script item exists in profiles.yaml, pick it
        script_items = [
            it
            for it in items
            if isinstance(it, dict) and str(it.get("type") or "").lower() == "script"
        ]
        if not candidate_script_uids and len(script_items) == 1:
            candidate_script_uids.append(str(script_items[0].get("uid")))

        seen_paths = set()
        for suid in candidate_script_uids:
            item = by_uid.get(suid)
            if not isinstance(item, dict):
                continue
            if str(item.get("type") or "").lower() != "script":
                continue
            fname = item.get("file")
            if fname:
                spath = cdir / "profiles" / str(fname)
                if spath.is_file() and str(spath) not in seen_paths:
                    seen_paths.add(str(spath))
                    active_scripts.append(spath)

    geo_dbs = detect_clash_geo_databases(
        cdir,
        runtime_yaml.parent if runtime_yaml is not None else None,
    )

    return {
        "clash_dir": str(cdir),
        "proxy_client": disc.get("proxy_client"),
        "current_profile_uid": current_uid,
        "config_yaml": str(config_yaml) if config_yaml is not None and config_yaml.is_file() and config_yaml != runtime_yaml else None,
        "dns_config_yaml": str(dns_config_yaml) if dns_config_yaml.is_file() else None,
        "runtime_yaml": str(runtime_yaml) if runtime_yaml.is_file() else None,
        "has_profiles_yaml": profiles_yaml.is_file(),
        "active_js_scripts": [str(p) for p in active_scripts],
        "geo_databases": geo_dbs,
    }


def build_hardening_js_block(
    *,
    residential_group: str = "Residential-Exit",
    upstream_group: Optional[str] = "Upstream-Relay",
    management_ips: Iterable[str] = (),
    app_direct_paths: Sequence[str] = (),
    enable_auto_route: bool = True,
    listener_port: Optional[int] = 7898,
    mixed_port: Optional[int] = None,
    resolved_first_hop_hosts: Optional[Dict[str, Sequence[str]]] = None,
    inject_cn_geosite: bool = False,
    inject_cn_geoip: bool = False,
    preserve_custom_domestic_direct: bool = False,
) -> str:
    """Build an idempotent fail-closed JS wrapper with strict CIDR LAN check, QUIC reject,
    AI/Cloudflare/Stripe/OAuth/STUN pinning ABOVE App-Direct PROCESS-PATH rules, optional
    custom domestic DIRECT preservation (strictly blocking browsers/Claude/IDEs/sensitive domains),
    geo-verified CN website direct rules before MATCH, circular-safe DoH, strict-route & sniffer."""
    mgmt_cidrs = sorted({f"{ipaddress.IPv4Address(str(ip).strip())}/32" for ip in management_ips})
    app_rules = [
        f"PROCESS-PATH,{str(p).strip()},DIRECT"
        for p in app_direct_paths
        if str(p).strip() and not is_forbidden_app_direct_binary(str(p).strip())
    ]
    trusted_proc_names = sorted(TRUSTED_DOMESTIC_REMOTE_PROCESS_NAMES)
    forbidden_binaries = sorted(FORBIDDEN_APP_DIRECT_BINARIES)
    sensitive_domains = list(SENSITIVE_NON_DIRECT_DOMAINS)
    sensitive_keywords = list(SENSITIVE_NON_DIRECT_KEYWORDS)
    pinned_quic_rules = build_pinned_domain_quic_reject_rules()
    pinned_domain_rules = [f"DOMAIN-SUFFIX,{dom},{residential_group}" for dom in RESIDENTIAL_PINNED_DOMAINS]
    global_quic_rules = [QUIC_REJECT_RULE, QUIC_8443_REJECT_RULE]
    stun_egress_rules = build_stun_egress_rules(residential_group)
    cn_direct_rules: List[str] = []
    if inject_cn_geosite:
        cn_direct_rules.append("GEOSITE,cn,DIRECT")
    if inject_cn_geosite or inject_cn_geoip:
        cn_direct_rules.append("DOMAIN-SUFFIX,cn,DIRECT")
    if inject_cn_geoip:
        cn_direct_rules.append("GEOIP,CN,DIRECT")
    lport_js = str(int(listener_port)) if listener_port is not None else "null"
    mport_js = str(int(mixed_port)) if (mixed_port is not None and int(mixed_port) > 0) else "null"
    high_risk_ports_js = json.dumps(sorted(HIGH_RISK_DEFAULT_PROXY_PORTS))
    hosts_map: Dict[str, Any] = {}
    if resolved_first_hop_hosts:
        for dom, ips in resolved_first_hop_hosts.items():
            clean_dom = str(dom).strip().lower()
            valid = sorted({str(ip).strip() for ip in ips if str(ip).strip()})
            if clean_dom and valid:
                hosts_map[clean_dom] = valid[0] if len(valid) == 1 else valid

    return (
        f"\n{MARKER_BEGIN}\n"
        "(function() {\n"
        "  const __cesOrigMain = main;\n"
        "  function __cesIsStrictLanCidr(cidrStr) {\n"
        "    const m = /^(\\d+)\\.(\\d+)\\.(\\d+)\\.(\\d+)(?:\\/(\\d+))?$/.exec(String(cidrStr || '').trim());\n"
        "    if (!m) return false;\n"
        "    const a = Number(m[1]), b = Number(m[2]), p = m[5] !== undefined ? Number(m[5]) : 32;\n"
        "    if (p < 0 || p > 32) return false;\n"
        "    if (a === 10 || a === 127) return p >= 8;\n"
        "    if (a === 192 && b === 168) return p >= 16;\n"
        "    if (a === 169 && b === 254) return p >= 16;\n"
        "    if (a === 172 && b >= 16 && b <= 31) return p >= 12;\n"
        "    return false;\n"
        "  }\n"
        "  function __cesIsLiteralIp(val) {\n"
        "    const s = String(val || '').trim();\n"
        "    if (/^\\d+\\.\\d+\\.\\d+\\.\\d+$/.test(s)) return true;\n"
        "    return s.includes(':');\n"
        "  }\n"
        "  function __cesActionIndex(parts, up) {\n"
        "    if (parts.length < 2) return -1;\n"
        "    if (up[0] === 'MATCH') return 1;\n"
        "    if (parts.length < 3) return -1;\n"
        "    let idx = parts.length - 1;\n"
        "    while (idx > 1 && (up[idx] === 'NO-RESOLVE' || up[idx] === 'SRC')) idx -= 1;\n"
        "    return idx >= 2 ? idx : -1;\n"
        "  }\n"
        "  main = function(config, profileName) {\n"
        "    const out = __cesOrigMain(config, profileName);\n"
        f"    const RES_GROUP = {json.dumps(residential_group, ensure_ascii=False)};\n"
        f"    const UPSTREAM_GROUP = {json.dumps(upstream_group, ensure_ascii=False)};\n"
        f"    const MGMT_EXCLUDES = {json.dumps(mgmt_cidrs)};\n"
        f"    const PINNED_QUIC_REJECT = {json.dumps(pinned_quic_rules, ensure_ascii=False)};\n"
        f"    const PINNED_DOMAINS = {json.dumps(pinned_domain_rules, ensure_ascii=False)};\n"
        f"    const GLOBAL_QUIC_REJECT = {json.dumps(global_quic_rules, ensure_ascii=False)};\n"
        f"    const STUN_EGRESS_RULES = {json.dumps(stun_egress_rules, ensure_ascii=False)};\n"
        f"    const APP_DIRECT_RULES = {json.dumps(app_rules, ensure_ascii=False)};\n"
        f"    const CN_DIRECT_RULES = {json.dumps(cn_direct_rules, ensure_ascii=False)};\n"
        f"    const TRUSTED_PROC_NAMES = new Set({json.dumps(trusted_proc_names, ensure_ascii=False)});\n"
        f"    const FORBIDDEN_BINS = new Set({json.dumps(forbidden_binaries, ensure_ascii=False)});\n"
        f"    const SENSITIVE_DOMS = {json.dumps(sensitive_domains, ensure_ascii=False)};\n"
        f"    const SENSITIVE_KWS = {json.dumps(sensitive_keywords, ensure_ascii=False)};\n"
        f"    const PRESERVE_CUSTOM_DIRECT = {'true' if preserve_custom_domestic_direct else 'false'};\n"
        f"    const LISTENER_PORT = {lport_js};\n"
        f"    const MIXED_PORT_OVERRIDE = {mport_js};\n"
        f"    const HIGH_RISK_DEFAULT_PORTS = new Set({high_risk_ports_js});\n"
        f"    const FIRST_HOP_HOSTS = {json.dumps(hosts_map, ensure_ascii=False)};\n"
        "    let hasResGroup = false;\n"
        "    const cleanedGroups = [];\n"
        "    if (Array.isArray(out['proxy-groups'])) {\n"
        "      for (const g of out['proxy-groups']) {\n"
        "        if (!g || !g.name) continue;\n"
        "        if (g.name === RES_GROUP) hasResGroup = true;\n"
        "        const hasUse = Array.isArray(g.use) && g.use.length > 0;\n"
        "        if (Array.isArray(g.proxies)) {\n"
        "          const clean = g.proxies.filter((m) => !['DIRECT', 'COMPATIBLE'].includes(String(m).trim().toUpperCase()));\n"
        "          g.proxies = clean.length > 0 ? clean : (hasUse ? [] : ['REJECT']);\n"
        "        }\n"
        "        cleanedGroups.push(g);\n"
        "      }\n"
        "    }\n"
        "    let nonResDailyGroup = null;\n"
        "    for (const g of cleanedGroups) {\n"
        "      const gn = String(g.name);\n"
        "      if (gn === RES_GROUP || gn === UPSTREAM_GROUP) continue;\n"
        "      if (/(direct|reject|adblock|block)/i.test(gn)) continue;\n"
        "      if (!/(daily|proxy|default|global|auto|select)/i.test(gn)) continue;\n"
        "      const hasUse = Array.isArray(g.use) && g.use.length > 0;\n"
        "      const nonRej = (Array.isArray(g.proxies) ? g.proxies : []).map((m) => String(m).trim()).filter((m) => m.toUpperCase() !== 'REJECT');\n"
        "      if (!hasUse && nonRej.length === 0) continue;\n"
        "      if (!hasUse && nonRej.length === 1 && nonRej[0] === RES_GROUP) continue;\n"
        "      nonResDailyGroup = gn;\n"
        "      break;\n"
        "    }\n"
        "    const groupNames = new Set(cleanedGroups.map(g => g.name));\n"
        "    if (!nonResDailyGroup && UPSTREAM_GROUP && groupNames.has(UPSTREAM_GROUP) && UPSTREAM_GROUP !== RES_GROUP) {\n"
        "      nonResDailyGroup = UPSTREAM_GROUP;\n"
        "    }\n"
        "    if (MIXED_PORT_OVERRIDE !== null) {\n"
        "      out['mixed-port'] = MIXED_PORT_OVERRIDE;\n"
        "      if (HIGH_RISK_DEFAULT_PORTS.has(Number(out.port))) delete out.port;\n"
        "      if (HIGH_RISK_DEFAULT_PORTS.has(Number(out['socks-port']))) delete out['socks-port'];\n"
        "    }\n"
        "    const corePorts = new Set([out['mixed-port'], out.port, out['socks-port']].map(Number).filter((n) => Number.isFinite(n) && n > 0));\n"
        "    if (hasResGroup && LISTENER_PORT !== null) {\n"
        "      let effPort = LISTENER_PORT;\n"
        "      while (corePorts.has(effPort) && effPort < 65535) effPort += 1;\n"
        "      const curListeners = Array.isArray(out.listeners) ? [...out.listeners] : [];\n"
        "      const existingL = curListeners.find((l) => l && (l.name === 'ces-residential-mixed' || Number(l.port) === effPort));\n"
        "      if (existingL) {\n"
        "        existingL.port = effPort;\n"
        "        existingL.listen = '127.0.0.1';\n"
        "        existingL.proxy = RES_GROUP;\n"
        "        existingL.udp = true;\n"
        "      } else {\n"
        "        curListeners.push({ name: 'ces-residential-mixed', type: 'mixed', port: effPort, listen: '127.0.0.1', proxy: RES_GROUP, udp: true });\n"
        "      }\n"
        "      out.listeners = curListeners;\n"
        "    }\n"
        "    const appDirectSet = new Set(APP_DIRECT_RULES.map((r) => String(r).trim().toLowerCase()));\n"
        "    const cnRuleSets = new Set(['cn', 'cncidr', 'cn-cidr', 'china', 'china-ip', 'china-domain', 'direct', 'geolocation-cn', 'gfw-direct']);\n"
        "    function __cesIsForbiddenBin(nameOrPath) {\n"
        "      const raw = String(nameOrPath || '').trim();\n"
        "      if (!raw) return true;\n"
        "      const base = raw.replace(/\\\\/g, '/').split('/').pop().toLowerCase();\n"
        "      if (FORBIDDEN_BINS.has(base)) return true;\n"
        "      if (base.endsWith('.exe') && FORBIDDEN_BINS.has(base.slice(0, -4))) return true;\n"
        "      return false;\n"
        "    }\n"
        "    function __cesIsSensitiveDom(kind, payload) {\n"
        "      const val = String(payload || '').trim().toLowerCase().replace(/^\\.+/, '');\n"
        "      if (!val || val === '*' || val === '+' || val === 'all') return true;\n"
        "      if (kind === 'DOMAIN' || kind === 'DOMAIN-SUFFIX') {\n"
        "        for (const d of SENSITIVE_DOMS) {\n"
        "          if (val === d || val.endsWith('.' + d) || d.endsWith('.' + val)) return true;\n"
        "        }\n"
        "        return val.includes('stun');\n"
        "      }\n"
        "      if (kind === 'DOMAIN-KEYWORD') {\n"
        "        return SENSITIVE_KWS.some((kw) => val.includes(kw) || kw.includes(val));\n"
        "      }\n"
        "      if (kind === 'RULE-SET') {\n"
        "        return ['proxy', 'gfw', 'global', 'ai', 'claude', 'anthropic', 'openai', 'google', 'foreign', 'reject', 'ad'].some((b) => val.includes(b));\n"
        "      }\n"
        "      return true;\n"
        "    }\n"
        "    function __cesRewriteRules(list) {\n"
        "      return (Array.isArray(list) ? list : []).map((rule) => {\n"
        "        const parts = String(rule).split(',').map((s) => s.trim());\n"
        "        const up = parts.map((p) => p.toUpperCase());\n"
        "        const tIdx = __cesActionIndex(parts, up);\n"
        "        if (tIdx === -1 || (up[tIdx] !== 'DIRECT' && up[tIdx] !== 'COMPATIBLE')) return rule;\n"
        "        const isLan = (up[0] === 'GEOIP' && up[1] === 'LAN') ||\n"
        "          (up[0] === 'GEOSITE' && up[1] === 'PRIVATE') ||\n"
        "          (up[0] === 'IP-CIDR' && __cesIsStrictLanCidr(parts[1]));\n"
        "        const low1 = String(parts[1] || '').toLowerCase();\n"
        "        const isApprovedAppPath = up[0] === 'PROCESS-PATH' && (appDirectSet.has(parts.join(',').toLowerCase()) || (PRESERVE_CUSTOM_DIRECT && !__cesIsForbiddenBin(parts[1])));\n"
        "        const isTrustedProcName = up[0] === 'PROCESS-NAME' && ((PRESERVE_CUSTOM_DIRECT && !__cesIsForbiddenBin(parts[1])) || TRUSTED_PROC_NAMES.has(low1));\n"
        "        const isCn = (up[0] === 'GEOIP' && low1 === 'cn') ||\n"
        "          (up[0] === 'GEOSITE' && (low1 === 'cn' || low1 === 'geolocation-cn')) ||\n"
        "          (up[0] === 'DOMAIN-SUFFIX' && low1 === 'cn') ||\n"
        "          (up[0] === 'RULE-SET' && (cnRuleSets.has(low1) || low1.endsWith('-cn') || low1.startsWith('cn-'))) ||\n"
        "          (PRESERVE_CUSTOM_DIRECT && ['DOMAIN', 'DOMAIN-SUFFIX', 'DOMAIN-KEYWORD', 'RULE-SET'].includes(up[0]) && !__cesIsSensitiveDom(up[0], parts[1]));\n"
        "        if (!isLan && !isCn && !isApprovedAppPath && !isTrustedProcName) {\n"
        "          parts[tIdx] = RES_GROUP;\n"
        "        }\n"
        "        return parts.join(',');\n"
        "      });\n"
        "    }\n"
        "    const existingRules = Array.isArray(out.rules) ? out.rules : [];\n"
        "    const managedSet = new Set([...PINNED_QUIC_REJECT, ...PINNED_DOMAINS, ...GLOBAL_QUIC_REJECT, ...STUN_EGRESS_RULES, ...APP_DIRECT_RULES]);\n"
        "    const filteredExisting = existingRules.filter((r) => !managedSet.has(String(r).trim()));\n"
        "    const rewritten = __cesRewriteRules(filteredExisting);\n"
        "    const promotedProcRules = [];\n"
        "    const seenProcLow = new Set(APP_DIRECT_RULES.map((r) => String(r).trim().toLowerCase()));\n"
        "    const remainingRules = [];\n"
        "    for (const r of rewritten) {\n"
        "      const ps = String(r).split(',').map((s) => s.trim());\n"
        "      const kind0 = (ps[0] || '').toUpperCase();\n"
        "      const isDirectTail = ps.length >= 3 && ps[ps.length - 1].toUpperCase() === 'DIRECT';\n"
        "      const isPromotableProc = isDirectTail && (\n"
        "        (kind0 === 'PROCESS-PATH' && !__cesIsForbiddenBin(ps[1])) ||\n"
        "        (kind0 === 'PROCESS-NAME' && ((PRESERVE_CUSTOM_DIRECT && !__cesIsForbiddenBin(ps[1])) || TRUSTED_PROC_NAMES.has(ps[1].toLowerCase())))\n"
        "      );\n"
        "      if (isPromotableProc) {\n"
        "        const lowKey = String(r).trim().toLowerCase();\n"
        "        if (!seenProcLow.has(lowKey)) {\n"
        "          seenProcLow.add(lowKey);\n"
        "          promotedProcRules.push(r);\n"
        "        }\n"
        "      } else {\n"
        "        remainingRules.push(r);\n"
        "      }\n"
        "    }\n"
        "    if (CN_DIRECT_RULES.length > 0) {\n"
        "      const existingCnKeys = new Set();\n"
        "      for (const r of remainingRules) {\n"
        "        const ps = String(r).split(',').map((s) => s.trim());\n"
        "        if (ps.length >= 2) {\n"
        "          existingCnKeys.add(`${ps[0].toUpperCase()}|${ps[1].toLowerCase()}`);\n"
        "        }\n"
        "      }\n"
        "      const missingCn = CN_DIRECT_RULES.filter((r) => {\n"
        "        const ps = String(r).split(',').map((s) => s.trim());\n"
        "        return !existingCnKeys.has(`${ps[0].toUpperCase()}|${ps[1].toLowerCase()}`);\n"
        "      });\n"
        "      if (missingCn.length > 0) {\n"
        "        const matchIdx = remainingRules.findIndex((r) => String(r).split(',')[0].trim().toUpperCase() === 'MATCH');\n"
        "        if (matchIdx >= 0) {\n"
        "          remainingRules.splice(matchIdx, 0, ...missingCn);\n"
        "        } else {\n"
        "          remainingRules.push(...missingCn);\n"
        "        }\n"
        "      }\n"
        "    }\n"
        "    const allDirectProcRules = [...APP_DIRECT_RULES, ...promotedProcRules];\n"
        "    out.rules = allDirectProcRules.length > 0\n"
        "      ? [...PINNED_QUIC_REJECT, ...PINNED_DOMAINS, ...allDirectProcRules, ...GLOBAL_QUIC_REJECT, ...STUN_EGRESS_RULES, ...remainingRules]\n"
        "      : [...GLOBAL_QUIC_REJECT, ...STUN_EGRESS_RULES, ...PINNED_DOMAINS, ...remainingRules];\n"
        "    if (out['sub-rules'] && typeof out['sub-rules'] === 'object') {\n"
        "      for (const k of Object.keys(out['sub-rules'])) {\n"
        "        if (Array.isArray(out['sub-rules'][k])) out['sub-rules'][k] = __cesRewriteRules(out['sub-rules'][k]);\n"
        "      }\n"
        "    }\n"
        "    const dohGroup = (UPSTREAM_GROUP && (groupNames.size === 0 || groupNames.has(UPSTREAM_GROUP))) ? UPSTREAM_GROUP : ((RES_GROUP && (groupNames.size === 0 || groupNames.has(RES_GROUP))) ? RES_GROUP : null);\n"
        "    const bareDoh = ['https://1.1.1.1/dns-query', 'https://8.8.8.8/dns-query'];\n"
        "    const directCnDoh = ['https://223.5.5.5/dns-query', 'https://doh.pub/dns-query'];\n"
        "    const bootstrapDoh = ['https://223.5.5.5/dns-query', 'https://doh.pub/dns-query', 'https://1.1.1.1/dns-query', 'https://8.8.8.8/dns-query'];\n"
        "    const bootstrapIpDoh = ['https://223.5.5.5/dns-query', 'https://1.1.1.1/dns-query', 'https://8.8.8.8/dns-query'];\n"
        "    const doh = dohGroup ? bareDoh.map((u) => `${u}#${dohGroup}`) : bareDoh;\n"
        "    const hasProviders = Boolean(out['proxy-providers'] && typeof out['proxy-providers'] === 'object' && Object.keys(out['proxy-providers']).length > 0);\n"
        "    const hasDomainFirstHop = hasProviders || (Array.isArray(out.proxies) && out.proxies.some((p) => p && !p['dialer-proxy'] && p.server && !__cesIsLiteralIp(p.server)));\n"
        "    const existingHosts = (out.hosts && typeof out.hosts === 'object' && !Array.isArray(out.hosts)) ? out.hosts : {};\n"
        "    const mergedHosts = { ...existingHosts, ...FIRST_HOP_HOSTS };\n"
        "    const hasPinnedHosts = Object.keys(mergedHosts).length > 0;\n"
        "    const prevFakeFilter = Array.isArray((out.dns || {})['fake-ip-filter'])\n"
        "      ? out.dns['fake-ip-filter'].filter((x) => !['*', '+', '+.*', '+.*.*', '**', 'geosite:cn', 'stun.*'].includes(String(x).trim().toLowerCase()))\n"
        "      : undefined;\n"
        "    out.ipv6 = false;\n"
        "    if (hasPinnedHosts) { out.hosts = mergedHosts; }\n"
        "    const cleanDns = { ...(out.dns || {}) };\n"
        "    delete cleanDns['fake-ip-range6'];\n"
        "    const __cesTightenDnsListen = (raw, allowLan) => {\n"
        "      const s = String(raw || '').trim();\n"
        "      if (!s) return allowLan ? '0.0.0.0:1053' : '127.0.0.1:1053';\n"
        "      if (allowLan) return s;\n"
        "      const m = s.match(/^(?:0\\.0\\.0\\.0|\\[::\\]|::|):(\\d+)$/);\n"
        "      return m ? `127.0.0.1:${m[1]}` : s;\n"
        "    };\n"
        "    out.dns = {\n"
        "      ...cleanDns,\n"
        "      enable: true,\n"
        "      listen: __cesTightenDnsListen((out.dns || {}).listen, Boolean(out['allow-lan'])),\n"
        "      'enhanced-mode': 'fake-ip',\n"
        "      'fake-ip-range': ((out.dns || {})['fake-ip-range']) || '198.18.0.1/16',\n"
        "      'fake-ip-filter-mode': 'blacklist',\n"
        "      'use-hosts': hasPinnedHosts,\n"
        "      ...(prevFakeFilter !== undefined ? { 'fake-ip-filter': prevFakeFilter } : {}),\n"
        "      nameserver: doh,\n"
        "      'proxy-server-nameserver': (hasDomainFirstHop || PRESERVE_CUSTOM_DIRECT) ? bootstrapDoh : doh,\n"
        "      'proxy-server-nameserver-policy': {},\n"
        "      'direct-nameserver': PRESERVE_CUSTOM_DIRECT ? directCnDoh : [],\n"
        "      'direct-nameserver-follow-policy': false,\n"
        "      'respect-rules': false,\n"
        "      'nameserver-policy': {},\n"
        "      fallback: [],\n"
        "      'default-nameserver': bootstrapIpDoh,\n"
        "      ipv6: false,\n"
        "    };\n"
        "    const cleanTun = { ...(out.tun || {}) };\n"
        "    delete cleanTun['inet6-address'];\n"
        "    delete cleanTun['inet6-route-address'];\n"
        "    out.tun = {\n"
        "      ...cleanTun,\n"
        "      enable: true,\n"
        "      stack: 'mixed',\n"
        "      'strict-route': true,\n"
        "      'dns-hijack': ['any:53', 'tcp://any:53'],\n"
        f"      'auto-route': {'true' if enable_auto_route else 'false'},\n"
        "      'route-exclude-address': [...new Set([...((out.tun || {})['route-exclude-address'] || []), ...MGMT_EXCLUDES])],\n"
        "    };\n"
        "    out.sniffer = {\n"
        "      enable: true,\n"
        "      'force-dns-mapping': true,\n"
        "      'parse-pure-ip': true,\n"
        "      sniff: { HTTP: { ports: [80, '8080-8880'] }, TLS: { ports: [443, 8443] }, QUIC: { ports: [443, 8443] } },\n"
        "    };\n"
        "    return out;\n"
        "  };\n"
        "})();\n"
        f"{MARKER_END}\n"
    )


def inject_js_hardening_block(original_js: str, block: str) -> str:
    """Idempotently strip any previous CES block, ensure `main` is reassignable, and append the fresh block."""
    if MARKER_BEGIN in original_js and MARKER_END in original_js:
        before = original_js.split(MARKER_BEGIN, 1)[0].rstrip()
        after = original_js.split(MARKER_END, 1)[1].lstrip("\r\n")
        base = before + ("\n" + after if after else "")
    else:
        base = original_js.rstrip()
    # Convert `const main = ...` to `var main = ...` so wrapping never throws TypeError and remains bound to globalThis.main
    base = re.sub(r"(?m)^([ \t]*)const(\s+main\s*=)", r"\1var\2", base)
    return base + "\n" + block.lstrip("\n")


def validate_js_syntax(js_source: str) -> None:
    """Validate patched JS syntax & `typeof main === 'function'` using Node.js when available."""
    node = shutil.which("node")
    if not node:
        return
    with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False) as tf:
        tf.write(js_source)
        tmp_path = Path(tf.name)
    try:
        proc = subprocess.run([node, "--check", str(tmp_path)], capture_output=True, text=True, timeout=10)
        if proc.returncode != 0:
            raise RuntimeError(f"Patched Clash JS failed `node --check`: {proc.stderr.strip()}")
        vm_check = subprocess.run(
            [
                node,
                "-e",
                "const fs=require('fs'),vm=require('vm');"
                "const code=fs.readFileSync(process.argv[1],'utf8');"
                "const ctx={};vm.createContext(ctx);vm.runInContext(code,ctx);"
                "if(typeof ctx.main!=='function'){throw new Error('main is not a function');}",
                str(tmp_path),
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if vm_check.returncode != 0:
            raise RuntimeError(f"Patched Clash JS failed runtime `main` check: {vm_check.stderr.strip()}")
    finally:
        tmp_path.unlink(missing_ok=True)


def hot_harden_clash_verge(
    *,
    clash_dir: Optional[Path] = None,
    backup_root: Path,
    residential_group: str = "Residential-Exit",
    upstream_group: Optional[str] = "Upstream-Relay",
    management_ips: Iterable[str] = (),
    app_direct_policy_path: Optional[Path] = None,
    enable_auto_route: bool = True,
    listener_port: Optional[int] = 7898,
    mixed_port: Optional[int] = None,
    randomize_ports: bool = False,
    randomize_listener_port: bool = False,
    resolve_domain_hops: bool = False,
    hosts_from_plan: Optional[Path] = None,
    auto_cn_direct: bool = True,
    preserve_custom_domestic_direct: bool = True,
    skip_connectivity_check: bool = False,
    apply: bool = False,
    hot_reload: bool = True,
    client: Optional[ClashClient] = None,
) -> Dict[str, Any]:
    """Discover, back up, idempotently harden, validate, and hot-reload Clash Verge files.

    Dry-run unless apply=True. Never restarts the Clash core process.
    """
    discovered = discover_active_clash_verge_files(clash_dir=clash_dir)
    mgmt_list = list(management_ips)
    app_paths: List[str] = []
    if app_direct_policy_path and app_direct_policy_path.is_file():
        pol = AppDirectPolicy.load(app_direct_policy_path)
        app_paths = [b.full_path for b in pol.trusted_binaries]

    warnings: List[str] = []
    proxy_client = str(discovered.get("proxy_client") or "")
    if not discovered["active_js_scripts"]:
        if discovered.get("has_profiles_yaml"):
            warnings.append(
                "No active JS override script linked in Clash Verge profiles.yaml. "
                "Future Clash Verge profile refreshes may overwrite clash-verge.yaml unless you attach an override script "
                "(see templates/clash/clash-override.example.js)."
            )
        elif proxy_client in ("mihomo-party", "flclash", "clash-nyanpasu"):
            warnings.append(
                f"Detected client '{proxy_client}' without Clash Verge profiles.yaml JS persistence. "
                "Runtime YAML hardening is applied on disk, but GUI profile reloads may regenerate it; "
                "attach templates/clash/clash-override.example.js in your client's Override/Script UI for reload persistence."
            )

    resolved_hosts_map: Dict[str, List[str]] = {}
    if hosts_from_plan is not None:
        plan_file = hosts_from_plan / "first-hops.private.json" if hosts_from_plan.is_dir() else hosts_from_plan
        if plan_file.is_file():
            try:
                plan_rows = json.loads(plan_file.read_text(encoding="utf-8-sig"))
                if isinstance(plan_rows, list):
                    for row in plan_rows:
                        if not isinstance(row, dict):
                            continue
                        src_dom = str(row.get("source_domain") or "").strip().lower()
                        addr = str(row.get("address") or "").strip()
                        if src_dom and addr:
                            resolved_hosts_map.setdefault(src_dom, []).append(addr)
            except Exception as exc:
                warnings.append(f"Failed to load pre-resolved hosts from {plan_file.name}: {exc}")

    if discovered.get("runtime_yaml"):
        try:
            rt_preview = load_yaml_file(Path(discovered["runtime_yaml"]))
            preview_groups = [
                str(g["name"])
                for g in (rt_preview.get("proxy-groups") or [])
                if isinstance(g, dict) and g.get("name")
            ]
            if preview_groups and residential_group not in preview_groups:
                warnings.append(
                    f"Configured residential_group '{residential_group}' not found in runtime YAML proxy-groups "
                    f"({', '.join(preview_groups[:8])}). Pass --residential-group <group> to match your config."
                )
            if resolve_domain_hops and not resolved_hosts_map:
                from .guard_config import extract_first_hop_endpoints

                try:
                    hops = extract_first_hop_endpoints(
                        rt_preview,
                        resolve_domain_hops=True,
                        clash_dir=Path(discovered["runtime_yaml"]).parent,
                    )
                    for h in hops:
                        src_dom = str(h.get("source_domain") or "").strip().lower()
                        if src_dom and h.get("address"):
                            resolved_hosts_map.setdefault(src_dom, []).append(str(h["address"]))
                except Exception as exc:
                    warnings.append(
                        f"Domain first-hop resolution failed during clash-harden ({exc}). "
                        "If OS IPv4 firewall is strict, pass --hosts-from-plan <guard-plan-dir> or pin IPv4 hosts."
                    )
        except Exception:
            pass

    geo_dbs = discovered.get("geo_databases") or {}
    inject_cn_geosite = bool(auto_cn_direct and geo_dbs.get("has_geosite"))
    inject_cn_geoip = bool(auto_cn_direct and geo_dbs.get("has_geoip"))
    planned_cn_rules: List[str] = []
    if inject_cn_geosite:
        planned_cn_rules.append("GEOSITE,cn,DIRECT")
    if inject_cn_geosite or inject_cn_geoip:
        planned_cn_rules.append("DOMAIN-SUFFIX,cn,DIRECT")
    if inject_cn_geoip:
        planned_cn_rules.append("GEOIP,CN,DIRECT")

    eff_mixed_port: Optional[int] = int(mixed_port) if (mixed_port is not None and int(mixed_port) > 0) else None
    eff_listener_port: Optional[int] = int(listener_port) if listener_port is not None else None
    if randomize_ports:
        if eff_mixed_port is None:
            eff_mixed_port = pick_non_default_high_port()
        eff_listener_port = pick_non_default_high_port(exclude=[eff_mixed_port])
    elif randomize_listener_port:
        excl_ports = [eff_mixed_port] if eff_mixed_port is not None else []
        eff_listener_port = pick_non_default_high_port(exclude=excl_ports)

    summary: Dict[str, Any] = {
        "mode": "apply" if apply else "dry-run",
        "discovered": discovered,
        "residential_group": residential_group,
        "upstream_group": upstream_group,
        "listener_port": eff_listener_port,
        "mixed_port": eff_mixed_port,
        "randomized_ports": bool(randomize_ports),
        "randomized_listener_port": bool(randomize_ports or randomize_listener_port),
        "enable_auto_route": enable_auto_route,
        "auto_cn_direct": auto_cn_direct,
        "auto_cn_direct_rules": planned_cn_rules,
        "preserve_custom_domestic_direct": preserve_custom_domestic_direct,
        "management_ip_count": len(mgmt_list),
        "app_direct_binary_count": len(app_paths),
        "resolved_first_hop_domains": sorted(resolved_hosts_map.keys()),
        "warnings": warnings,
    }
    if not apply:
        return summary

    if not discovered["runtime_yaml"]:
        raise FileNotFoundError(
            f"No Clash/Mihomo runtime YAML (clash-verge.yaml / clash-config.yaml / work/config.yaml / config.yaml) found in {discovered['clash_dir']}."
        )

    tx = BackupTransaction(backup_root, label="ces-clash-harden")
    modified: List[str] = []
    pre_proxy_port: Optional[int] = None
    pre_proxy_ok = False
    prev_tun_stack: Optional[str] = None
    prev_tun_strict: Optional[bool] = None
    try:
        rt_snap = load_yaml_file(Path(discovered["runtime_yaml"]), allow_empty=True)
        rt_snap_tun = rt_snap.get("tun") or {}
        if isinstance(rt_snap_tun, dict):
            prev_tun_stack = str(rt_snap_tun.get("stack") or "").strip().lower() or None
            if "strict-route" in rt_snap_tun:
                prev_tun_strict = bool(rt_snap_tun.get("strict-route"))
    except Exception:
        pass
    if hot_reload and client is None and not skip_connectivity_check:
        try:
            rt_pre = load_yaml_file(Path(discovered["runtime_yaml"]))
            mp = rt_pre.get("mixed-port") or rt_pre.get("port")
            if isinstance(mp, int) and mp > 0:
                pre_proxy_port = mp
                from .probes import probe_http_proxy_egress

                _, pre_res = probe_http_proxy_egress(f"http://127.0.0.1:{mp}", timeout=4.0)
                pre_proxy_ok = bool(pre_res.get("ok"))
        except Exception:
            pre_proxy_ok = False

    js_block = build_hardening_js_block(
        residential_group=residential_group,
        upstream_group=upstream_group,
        management_ips=mgmt_list,
        app_direct_paths=app_paths,
        enable_auto_route=enable_auto_route,
        listener_port=eff_listener_port,
        mixed_port=eff_mixed_port,
        resolved_first_hop_hosts=resolved_hosts_map or None,
        inject_cn_geosite=inject_cn_geosite,
        inject_cn_geoip=inject_cn_geoip,
        preserve_custom_domestic_direct=preserve_custom_domestic_direct,
    )

    try:
        # 1. Patch active JS override script(s) — or auto-register a global chain script if none exists!
        if discovered["active_js_scripts"]:
            for raw_js in discovered["active_js_scripts"]:
                jp = Path(raw_js)
                patched_js = inject_js_hardening_block(jp.read_text(encoding="utf-8-sig"), js_block)
                validate_js_syntax(patched_js)
                tx.snapshot_copy(jp, scope="clash-harden", note="Pre-harden active JS script")
                atomic_write_text(jp, patched_js)
                modified.append(str(jp))
        else:
            cdir = Path(discovered["clash_dir"])
            p_yaml = cdir / "profiles.yaml"
            if p_yaml.is_file():
                pdata = load_yaml_file(p_yaml)
                prof_dir = cdir / "profiles"
                prof_dir.mkdir(parents=True, exist_ok=True)
                auto_js = prof_dir / "ces-fail-closed-guard.js"
                base_stub = "function main(config) { return config; }\n"
                patched_js = inject_js_hardening_block(base_stub, js_block)
                validate_js_syntax(patched_js)
                if auto_js.is_file():
                    tx.snapshot_copy(auto_js, scope="clash-harden", note="Pre-update auto global JS")
                atomic_write_text(auto_js, patched_js)
                modified.append(str(auto_js))

                items = list(pdata.get("items") or [])
                uid = "ces_fail_closed_guard"
                if not any(isinstance(it, dict) and it.get("uid") == uid for it in items):
                    items.append(
                        {
                            "uid": uid,
                            "type": "script",
                            "name": "CES Fail-Closed Guard",
                            "file": auto_js.name,
                        }
                    )
                    pdata["items"] = items
                chain = list(pdata.get("chain") or [])
                if uid not in chain:
                    chain.append(uid)
                    pdata["chain"] = chain
                tx.snapshot_copy(p_yaml, scope="clash-harden", note="Pre-attach global CES JS script")
                atomic_write_text(p_yaml, yaml.safe_dump(pdata, allow_unicode=True, sort_keys=False))
                modified.append(str(p_yaml))
                summary["warnings"] = [
                    "Auto-created and attached profiles/ces-fail-closed-guard.js in profiles.yaml. "
                    "Restart the Clash Verge GUI once so in-memory GUI state stays in sync with profiles.yaml."
                ]

        # 2. Harden config.yaml & clash-verge.yaml (5-layer precedence: Pinned-QUIC -> Pinned-Domains -> App-Direct -> Global-QUIC -> Rest)
        for key in ("config_yaml", "runtime_yaml"):
            raw_yp = discovered.get(key)
            if not raw_yp:
                continue
            yp = Path(raw_yp)
            cfg = load_yaml_file(yp, allow_empty=(key == "config_yaml"))
            hardened = harden_clash_config(
                cfg,
                residential_group=residential_group,
                upstream_group=upstream_group,
                management_ips=mgmt_list,
                app_direct_paths=app_paths,
                enable_auto_route=enable_auto_route,
                preserve_process_direct_rules=True,
                preserve_custom_domestic_direct=preserve_custom_domestic_direct,
                listener_port=eff_listener_port,
                mixed_port=eff_mixed_port,
                resolved_first_hop_hosts=resolved_hosts_map or None,
                inject_cn_geosite=inject_cn_geosite,
                inject_cn_geoip=inject_cn_geoip,
            )
            tx.snapshot_copy(yp, scope="clash-harden", note=f"Pre-harden {yp.name}")
            atomic_write_text(yp, yaml.safe_dump(hardened, allow_unicode=True, sort_keys=False))
            modified.append(str(yp))

        # 2b. Also harden Clash Verge Rev's standalone dns_config.yaml (if present) so ipv6: true / fake-ip-range6 never override runtime YAML
        if discovered.get("dns_config_yaml"):
            dp = Path(discovered["dns_config_yaml"])
            dcfg = load_yaml_file(dp, allow_empty=True)
            hardened_dns = harden_clash_dns_config_yaml(
                dcfg,
                preserve_domestic_direct_dns=preserve_custom_domestic_direct,
            )
            tx.snapshot_copy(dp, scope="clash-harden", note="Pre-harden dns_config.yaml")
            atomic_write_text(dp, yaml.safe_dump(hardened_dns, allow_unicode=True, sort_keys=False))
            modified.append(str(dp))

        # 3. Hot-reload Mihomo without restarting core (when a controller transport is configured & reachable)
        reloaded = False
        manual_reload_required = False
        live_ctl: Optional[ClashClient] = client
        if hot_reload:
            rt_path = Path(discovered["runtime_yaml"])
            if client is not None:
                client.reload_config(rt_path)
                reloaded = True
            else:
                try:
                    live_ctl = ClashClient.from_runtime_yaml(rt_path)
                except ValueError:
                    live_ctl = None
                if live_ctl is not None:
                    try:
                        live_ctl.reload_config(rt_path)
                        reloaded = True
                    except OSError as exc:
                        manual_reload_required = True
                        summary["warnings"].append(
                            f"Clash controller transport was unreachable ({exc}; core may be stopped). "
                            "Hardened files were saved safely on disk; start or reload your proxy client to activate them."
                        )
                else:
                    manual_reload_required = True
                    summary["warnings"].append(
                        "No external-controller / named-pipe / unix-socket is configured in runtime YAML "
                        "(common in FlClash or controller-disabled Mihomo). Hardened files were saved safely; "
                        "reload or restart your proxy client to activate them."
                    )

            if reloaded and sys.platform == "win32":
                try:
                    rt_new = load_yaml_file(rt_path, allow_empty=True)
                    new_tun = rt_new.get("tun") or {}
                    new_stack = str(new_tun.get("stack") or "").strip().lower() or None
                    new_strict = bool(new_tun.get("strict-route")) if "strict-route" in new_tun else None
                    if (prev_tun_stack and new_stack and prev_tun_stack != new_stack) or (
                        prev_tun_strict is not None and new_strict is not None and prev_tun_strict != new_strict
                    ):
                        summary["warnings"].append(
                            f"Windows TUN parameters changed during hot-reload (stack: {prev_tun_stack} -> {new_stack}, "
                            f"strict-route: {prev_tun_strict} -> {new_strict}). Toggle TUN Off -> On once in Clash Verge Rev "
                            "to cleanly rebuild Wintun and run `ipv4-guard.ps1 -Mode sync-interfaces` so Public-profile firewall "
                            "allows local TUN mixed-stack TCP (198.18.0.0/15 -> 198.18.0.1)."
                        )
                except Exception:
                    pass

        # 4. Post-reload live connectivity self-check: if proxy worked BEFORE harden and broke AFTER reload,
        #    immediately raise so the except block restores the backup and reloads the working config!
        connectivity_verified: Optional[bool] = None
        if reloaded and client is None and pre_proxy_ok and pre_proxy_port and not skip_connectivity_check:
            from .probes import probe_http_proxy_egress

            post_probe_port = eff_mixed_port if eff_mixed_port is not None else pre_proxy_port
            time.sleep(1.5)
            _, post_res = probe_http_proxy_egress(f"http://127.0.0.1:{post_probe_port}", timeout=5.0)
            connectivity_verified = bool(post_res.get("ok"))
            if not connectivity_verified:
                raise RuntimeError(
                    f"Post-harden proxy connectivity self-check failed on 127.0.0.1:{post_probe_port} "
                    "(proxy worked before clash-harden but became unreachable after hot-reload); "
                    "automatically rolled back to previous working Clash config."
                )

        summary.update(
            {
                "backup_dir": str(tx.run_dir),
                "modified_files": modified,
                "hot_reloaded": reloaded,
                "manual_reload_required": manual_reload_required,
                "connectivity_verified": connectivity_verified,
            }
        )
        return summary
    except Exception:
        # Automatic rollback on any patch/validation/hot-reload/connectivity failure
        if tx.manifest_path.is_file():
            restore_from_manifest(tx.manifest_path)
            if hot_reload and discovered.get("runtime_yaml"):
                try:
                    rollback_ctl = client or ClashClient.from_runtime_yaml(Path(discovered["runtime_yaml"]))
                    rollback_ctl.reload_config(Path(discovered["runtime_yaml"]))
                except Exception:
                    pass
        raise
