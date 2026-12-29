"""Generic, parameterized fail-closed Clash/Mihomo hardening & transaction planner.

Transforms a user's Clash configuration into a strict fail-closed egress policy:
  1. Rewrites non-LAN DIRECT rules to the configured residential proxy group.
  2. Pins DNS over HTTPS (DoH) through the upstream relay group & disables IPv6 DNS.
  3. Enables TUN auto-route with exact /32 route-exclude-address entries for remote
     management endpoints (RDP / remote desktop) so remote admins never lock themselves out.
  4. Extracts fixed IPv4 first-hop proxies to compute exact physical-NIC Block prefixes.
  5. Generates an idempotent JS override wrapper so future Clash Verge profile
     re-synthesis keeps the fail-closed policy intact.
"""

from __future__ import annotations

import copy
import ipaddress
import json
from pathlib import Path
import random
import re
import socket
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence

from .app_direct import FORBIDDEN_APP_DIRECT_BINARIES, is_forbidden_app_direct_binary
from .cidr import compute_physical_block_prefixes


LAN_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("127.0.0.0/8"),
)

DEFAULT_DOH_SERVERS = (
    "https://1.1.1.1/dns-query",
    "https://8.8.8.8/dns-query",
)

# Encrypted DoH servers used ONLY for bootstrapping proxy-server hostnames (NEVER user/Claude domains).
# Includes China-reachable AliDNS / DNSPod DoH alongside Cloudflare/Google so domain-based proxy nodes
# never hit a GFW DNS deadlock in Mainland China while user `nameserver` stays 100% overseas DoH via proxy!
DEFAULT_BOOTSTRAP_DOH_SERVERS = (
    "https://223.5.5.5/dns-query",
    "https://doh.pub/dns-query",
    "https://1.1.1.1/dns-query",
    "https://8.8.8.8/dns-query",
)
# Domestic encrypted DoH used ONLY by Mihomo `direct-nameserver` for connections that ALREADY matched a
# DIRECT rule (domestic apps & CN websites). Keeps domestic software 100% online even if the proxy fails,
# while AI & overseas traffic continues resolving exclusively via encrypted proxy `nameserver`!
DEFAULT_DIRECT_DOH_SERVERS = (
    "https://223.5.5.5/dns-query",
    "https://doh.pub/dns-query",
)
# Literal-IP encrypted DoH for Mihomo `default-nameserver` (cannot contain domain names like doh.pub)
DEFAULT_BOOTSTRAP_IP_DOH_SERVERS = (
    "https://223.5.5.5/dns-query",
    "https://1.1.1.1/dns-query",
    "https://8.8.8.8/dns-query",
)

# High-priority anti-split-brain domains pinned strictly to Residential-Exit ABOVE any App-Direct rules
RESIDENTIAL_PINNED_DOMAINS: Sequence[str] = (
    "anthropic.com",
    "claude.ai",
    "claude.com",
    "claudeusercontent.com",
    "stripe.com",
    "stripe.network",
    "link.com",
    "challenges.cloudflare.com",
    "cloudflareinsights.com",
    "accounts.google.com",
    "appleid.apple.com",
    "idmsa.apple.com",
    "gstatic.com",
    "hcaptcha.com",
    "recaptcha.net",
    "arkoselabs.com",
    "funcaptcha.com",
    "sentry.io",
    "statsigapi.net",
    "segment.io",
    "intercom.io",
    "intercomcdn.com",
    "stun.cloudflare.com",
    "stun.l.google.com",
    "stun1.l.google.com",
    "stun2.l.google.com",
    "stun3.l.google.com",
    "stun4.l.google.com",
    "ipify.org",
    "ipwho.is",
    "ipapi.co",
    "ifconfig.me",
    "icanhazip.com",
    "browserleaks.com",
)

# Global QUIC UDP/443 & UDP/8443 block rules so browsers/clients fall back cleanly to proxied TCP
QUIC_REJECT_RULE = "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT"
QUIC_8443_REJECT_RULE = "AND,((NETWORK,UDP),(DST-PORT,8443)),REJECT"

# Standard WebRTC STUN / TURN / STUNS UDP ports pinned ABOVE all website/geo DIRECT rules
STUN_UDP_PORTS: Sequence[int] = (3478, 3479, 5349, 19302, 19305)


def build_stun_egress_rules(residential_group: str) -> List[str]:
    """Dual-layer fail-closed STUN/TURN UDP guard placed strictly BELOW Layer 3 trusted
    domestic/remote PROCESS-PATH/PROCESS-NAME rules and strictly ABOVE Layer 5 website/geo
    DIRECT rules (GEOSITE,cn / DOMAIN-SUFFIX,cn / GEOIP,CN / qq.com).

    CRITICAL MIHOMO ENGINE BEHAVIOR (v1.5.0 fix):
      When a proxy node has `udp: false` (TCP-only), Mihomo does NOT drop UDP packets that
      match a rule pointing to that proxy group — it SKIPS the rule and falls through to
      rules below it (which would hit `DOMAIN-SUFFIX,qq.com,DIRECT` for `stun.qq.com:3478`!).
      Pairing each `<residential_group>` STUN rule IMMEDIATELY with a `REJECT` backstop
      guarantees:
        - `udp: true`  node -> matches `<residential_group>` and proxies clean residential UDP;
        - `udp: false` node -> skips `<residential_group>` and IMMEDIATELY hits `REJECT`
          (zero fall-through to Layer 5 domestic DIRECT rules!).
    """
    rules: List[str] = [
        f"DOMAIN-KEYWORD,stun,{residential_group}",
        "AND,((NETWORK,UDP),(DOMAIN-KEYWORD,stun)),REJECT",
        r"AND,((NETWORK,UDP),(DOMAIN-REGEX,^(stun|turn)[0-9.-]*\.)),REJECT",
    ]
    for port in STUN_UDP_PORTS:
        rules.append(f"AND,((NETWORK,UDP),(DST-PORT,{port})),{residential_group}")
        rules.append(f"AND,((NETWORK,UDP),(DST-PORT,{port})),REJECT")
    return rules


# Known trusted domestic & remote-control process basenames (Windows .exe + macOS/Linux names)
# whose existing `PROCESS-NAME,...,DIRECT` rules in user Clash subscriptions are preserved
# strictly BELOW RESIDENTIAL_PINNED_DOMAINS and ABOVE global QUIC/STUN rules
# (browsers, Claude, shells, and unknown process names are NEVER preserved here).
TRUSTED_DOMESTIC_REMOTE_PROCESS_NAMES = frozenset(
    {
        # Windows (.exe)
        "gameviewer.exe",
        "gameviewerserver.exe",
        "gameviewerservice.exe",
        "gameviewerhealth.exe",
        "uuremote.exe",
        "uuremoteservice.exe",
        "todesk.exe",
        "todesk_service.exe",
        "awesun.exe",
        "awesun_guard.exe",
        "sunloginclient.exe",
        "rustdesk.exe",
        "anydesk.exe",
        "teamviewer.exe",
        "teamviewer_service.exe",
        "parsecd.exe",
        "pservice.exe",
        "sunshine.exe",
        "weixin.exe",
        "wechat.exe",
        "wxwork.exe",
        "qq.exe",
        "tim.exe",
        "dingtalk.exe",
        "feishu.exe",
        "lark.exe",
        "wemeetapp.exe",
        "tencentmeeting.exe",
        "wps.exe",
        "wpsoffice.exe",
        "baidunetdisk.exe",
        "baidunetdiskhost.exe",
        "baidunetdiskrender.exe",
        "yundetectservice.exe",
        "adrive.exe",
        "cloudmusic.exe",
        "slack.exe",
        "discord.exe",
        "zoom.exe",
        "ms-teams.exe",
        "teams.exe",
        "telegram.exe",
        "doubao.exe",
        "xunlei.exe",
        "thunder.exe",
        "quarkclouddrive.exe",
        "alidrive.exe",
        "qqmusic.exe",
        "kugou.exe",
        "qqlive.exe",
        "bilibili.exe",
        "iqiyi.exe",
        "youku.exe",
        "wpscloudsvr.exe",
        "wpscenter.exe",
        "et.exe",
        "wpp.exe",
        "wpspdf.exe",
        "dingtalkmain.exe",
        "feishuhelper.exe",
        "todesk_desktop.exe",
        "sunloginservice.exe",
        "gameviewerupdater.exe",
        "cage.exe",
        "qemu-system-x86_64.exe",
        # macOS / Linux extensionless process names
        "gameviewer",
        "gameviewerserver",
        "uuremote",
        "todesk",
        "todesk_service",
        "sunloginclient",
        "rustdesk",
        "anydesk",
        "teamviewer",
        "parsec",
        "sunshine",
        "weixin",
        "wechat",
        "wxwork",
        "wecom",
        "qq",
        "tim",
        "dingtalk",
        "feishu",
        "lark",
        "wemeetapp",
        "tencentmeeting",
        "wpsoffice",
        "baidunetdisk",
        "adrive",
        "cloudmusic",
        "slack",
        "discord",
        "zoom",
        "zoom.us",
        "telegram",
        "doubao",
        "cage",
    }
)


# Sensitive AI, anti-fraud, OAuth, STUN, and IP-check domains/keywords that MUST NEVER
# be preserved as DIRECT even when `preserve_custom_domestic_direct=True`.
SENSITIVE_NON_DIRECT_DOMAINS: Sequence[str] = tuple(
    sorted(
        set(RESIDENTIAL_PINNED_DOMAINS)
        | {
            "cloudflare.com",
            "ipinfo.io",
            "ip.sb",
            "geojs.io",
            "amazonaws.com",
            "akamai.com",
            "openai.com",
            "chatgpt.com",
        }
    )
)

SENSITIVE_NON_DIRECT_KEYWORDS: Sequence[str] = (
    "claude",
    "anthropic",
    "stun",
    "turn",
    "stripe",
    "cloudflare",
    "hcaptcha",
    "recaptcha",
    "arkoselabs",
    "funcaptcha",
    "ipify",
    "ipwho",
    "ipapi",
    "ifconfig",
    "icanhazip",
    "browserleaks",
    "ipinfo",
    "geojs",
)


def is_sensitive_non_direct_domain_rule(rule_type: str, payload: str) -> bool:
    """Return True if a DOMAIN/RULE-SET payload overlaps Claude, anti-fraud, STUN, or IP-check targets."""
    kind = str(rule_type or "").strip().upper()
    val = str(payload or "").strip().lower().lstrip(".")
    if not val or val in ("*", "+", "all"):
        return True
    if kind in ("DOMAIN", "DOMAIN-SUFFIX"):
        for dom in SENSITIVE_NON_DIRECT_DOMAINS:
            d = dom.lower()
            if val == d or val.endswith("." + d) or d.endswith("." + val):
                return True
        if "stun" in val:
            return True
        return False
    if kind == "DOMAIN-KEYWORD":
        return any(kw in val or val in kw for kw in SENSITIVE_NON_DIRECT_KEYWORDS)
    if kind == "RULE-SET":
        bad_rs = ("proxy", "gfw", "global", "ai", "claude", "anthropic", "openai", "google", "foreign", "reject", "ad")
        if any(b in val for b in bad_rs):
            return True
        return False
    return True


def _is_preservable_custom_domain_direct_rule(parts: Sequence[str]) -> bool:
    """Return True for safe custom user website/domestic DIRECT rules (strictly below Layer 1-4)."""
    if len(parts) < 3:
        return False
    kind = parts[0].strip().upper()
    if kind not in ("DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "RULE-SET"):
        return False
    payload = parts[1].strip()
    return not is_sensitive_non_direct_domain_rule(kind, payload)


def is_trusted_domestic_remote_process_name(name: str) -> bool:
    """Return True only for known non-browser domestic/remote-control desktop process names."""
    clean = str(name or "").strip().lower()
    if not clean or is_forbidden_app_direct_binary(clean):
        return False
    return clean in TRUSTED_DOMESTIC_REMOTE_PROCESS_NAMES


def build_pinned_domain_quic_reject_rules() -> List[str]:
    """Return UDP/443 QUIC reject rules scoped to non-STUN residential-pinned domains.

    Placed at Layer 1 when verified App-Direct PROCESS-PATH rules are active so browsers/clients
    NEVER bypass QUIC rejection on Claude/Anthropic/Cloudflare/Stripe/OAuth domains while
    trusted domestic & remote-control apps can still use UDP/443 & UDP/8443 to their own relays.
    """
    return [
        f"AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,{dom})),REJECT"
        for dom in RESIDENTIAL_PINNED_DOMAINS
        if not dom.startswith("stun.")
    ]


def _is_lan_rule(parts: Sequence[str]) -> bool:
    if len(parts) < 2:
        return False
    kind = parts[0].strip().upper()
    payload = parts[1].strip().upper()
    if kind == "GEOIP" and payload == "LAN":
        return True
    if kind == "GEOSITE" and payload == "PRIVATE":
        return True
    if kind == "IP-CIDR":
        try:
            net = ipaddress.ip_network(parts[1].strip(), strict=False)
            return net.version == 4 and (
                net.is_link_local or any(net.subnet_of(lan) for lan in LAN_NETWORKS)
            )
        except ValueError:
            return False
    return False


_CN_RULESET_NAMES = frozenset(
    {"cn", "cncidr", "cn-cidr", "china", "china-ip", "china-domain", "direct", "geolocation-cn", "gfw-direct"}
)


def _is_cn_domestic_rule(parts: Sequence[str]) -> bool:
    """Detect explicit CN domestic routing rules (GEOIP/GEOSITE/DOMAIN-SUFFIX/RULE-SET)."""
    if len(parts) < 2:
        return False
    kind = parts[0].strip().upper()
    payload = parts[1].strip().lower()
    if kind == "GEOIP" and payload == "cn":
        return True
    if kind == "GEOSITE" and payload in ("cn", "geolocation-cn"):
        return True
    if kind == "DOMAIN-SUFFIX" and payload == "cn":
        return True
    if kind == "RULE-SET" and (payload in _CN_RULESET_NAMES or payload.endswith("-cn") or payload.startswith("cn-")):
        return True
    return False


def _rule_action_index(parts: Sequence[str]) -> Optional[int]:
    """Return the index of the Clash rule action/target token without touching payloads."""
    if len(parts) < 2:
        return None
    if parts[0].strip().upper() == "MATCH":
        return 1
    if len(parts) < 3:
        return None
    idx = len(parts) - 1
    while idx > 1 and parts[idx].strip().upper() in ("NO-RESOLVE", "SRC"):
        idx -= 1
    return idx if idx >= 2 else None


def _has_domain_first_hop(cfg: Dict[str, Any]) -> bool:
    """Return True if any first-hop proxy uses a domain server or if proxy-providers are present."""
    providers = cfg.get("proxy-providers")
    if isinstance(providers, dict) and len(providers) > 0:
        return True
    for proxy in cfg.get("proxies") or []:
        if not isinstance(proxy, dict) or proxy.get("dialer-proxy"):
            continue
        srv = str(proxy.get("server") or "").strip()
        if not srv:
            continue
        try:
            ipaddress.ip_address(srv)
        except ValueError:
            return True
    return False


def _safe_int_port(val: Any) -> int:
    try:
        return int(val)
    except (TypeError, ValueError):
        return -1


def _insert_missing_cn_direct_rules(
    rules: Sequence[str],
    *,
    inject_geosite: bool = False,
    inject_geoip: bool = False,
) -> List[str]:
    """Idempotently insert missing CN domestic DIRECT rules immediately before MATCH,...

    Only injects rules whose underlying geo database was confirmed present on disk:
      - GEOSITE,cn,DIRECT       (requires inject_geosite=True, i.e. geosite.dat present)
      - DOMAIN-SUFFIX,cn,DIRECT (added whenever either inject_geosite or inject_geoip is True)
      - GEOIP,CN,DIRECT         (requires inject_geoip=True, i.e. geoip.dat / Country.mmdb / geoip.metadb present)

    Never duplicates existing GEOSITE,cn / DOMAIN-SUFFIX,cn / GEOIP,CN rules (including
    variants like GEOIP,CN,DIRECT,no-resolve). Always inserts strictly before MATCH,...
    so top-pinned AI/Cloudflare/Stripe/OAuth/STUN and QUIC reject rules remain higher priority.
    """
    out = list(rules)
    if not inject_geosite and not inject_geoip:
        return out

    existing_keys = set()
    for r in out:
        parts = [p.strip() for p in str(r).split(",")]
        if len(parts) >= 2:
            existing_keys.add((parts[0].upper(), parts[1].lower()))

    to_add: List[str] = []
    if inject_geosite and ("GEOSITE", "cn") not in existing_keys:
        to_add.append("GEOSITE,cn,DIRECT")
    if (inject_geosite or inject_geoip) and ("DOMAIN-SUFFIX", "cn") not in existing_keys:
        to_add.append("DOMAIN-SUFFIX,cn,DIRECT")
    if inject_geoip and ("GEOIP", "cn") not in existing_keys:
        to_add.append("GEOIP,CN,DIRECT")

    if not to_add:
        return out

    match_idx: Optional[int] = None
    for idx, r in enumerate(out):
        head = str(r).split(",", 1)[0].strip().upper()
        if head == "MATCH":
            match_idx = idx
            break

    if match_idx is not None:
        return out[:match_idx] + to_add + out[match_idx:]
    return out + to_add


# Well-known default local proxy ports fingerprinted by client anti-fraud modules (e.g. port 7890 -> "clash", 1080/10808 -> SOCKS/sing-box)
HIGH_RISK_DEFAULT_PROXY_PORTS = frozenset({7890, 7891, 1080, 10808, 10809})
ADJACENT_DEFAULT_PROXY_PORTS = frozenset({7892, 7893, 7897, 7898, 1081, 20170, 20171, 20172, 9090, 9097})
ALL_WELL_KNOWN_PROXY_PORTS = HIGH_RISK_DEFAULT_PROXY_PORTS | ADJACENT_DEFAULT_PROXY_PORTS


def pick_non_default_high_port(
    *,
    exclude: Iterable[int] = (),
    low: int = 18000,
    high: int = 48999,
    max_attempts: int = 80,
) -> int:
    """Pick an unused non-default high TCP port on 127.0.0.1 avoiding all well-known proxy ports."""
    forbidden = set(ALL_WELL_KNOWN_PROXY_PORTS) | {int(p) for p in exclude}
    rng = random.SystemRandom()
    for _ in range(max_attempts):
        cand = rng.randint(low, high)
        if cand in forbidden:
            continue
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", cand))
                return cand
            except OSError:
                continue
    for cand in range(low, high + 1):
        if cand not in forbidden:
            return cand
    return 28523


def _tighten_dns_listen(raw_listen: Any, *, allow_lan: bool = False) -> str:
    """Bind Clash/Mihomo DNS listener to 127.0.0.1 when allow-lan is disabled (prevents LAN port 1053 exposure)."""
    s = str(raw_listen or "").strip()
    if not s:
        return "0.0.0.0:1053" if allow_lan else "127.0.0.1:1053"
    if allow_lan:
        return s
    m = re.match(r"^(?:0\.0\.0\.0|\[::\]|::|):(\d+)$", s)
    if m:
        return f"127.0.0.1:{m.group(1)}"
    return s


def harden_clash_config(
    cfg: Dict[str, Any],
    *,
    residential_group: str = "Residential-Exit",
    upstream_group: Optional[str] = "Upstream-Relay",
    management_ips: Iterable[str] = (),
    app_direct_paths: Sequence[str] = (),
    enable_auto_route: bool = True,
    preserve_process_direct_rules: bool = True,
    preserve_custom_domestic_direct: bool = False,
    doh_servers: Sequence[str] = DEFAULT_DOH_SERVERS,
    listener_port: Optional[int] = 7898,
    mixed_port: Optional[int] = None,
    resolved_first_hop_hosts: Optional[Dict[str, Sequence[str]]] = None,
    inject_cn_geosite: bool = False,
    inject_cn_geoip: bool = False,
) -> Dict[str, Any]:
    """Return a hardened copy of a Clash/Mihomo config dict (supports both chained and single-hop setups)."""
    out = copy.deepcopy(cfg)
    mgmt_list = list(management_ips)

    # 0. Scrub DIRECT/COMPATIBLE out of ALL proxy-groups FIRST, then choose a valid outbound
    #    non-residential daily group (NEVER a Default-Direct/AdBlock group turned into ['REJECT']!).
    groups = out.get("proxy-groups")
    has_res_group = False
    group_names_present: set[str] = set()
    cleaned_groups: List[Dict[str, Any]] = []
    if isinstance(groups, list):
        for g in groups:
            if not isinstance(g, dict) or not g.get("name"):
                continue
            gname = str(g.get("name"))
            group_names_present.add(gname)
            if gname == residential_group:
                has_res_group = True
            has_use = bool(g.get("use"))
            if "proxies" in g and isinstance(g.get("proxies"), list):
                filtered = [
                    m for m in g["proxies"] if str(m).strip().upper() not in ("DIRECT", "COMPATIBLE")
                ]
                if filtered:
                    g["proxies"] = filtered
                elif not has_use:
                    g["proxies"] = ["REJECT"]
                else:
                    g["proxies"] = []
            cleaned_groups.append(g)

    non_res_daily_group: Optional[str] = None
    for g in cleaned_groups:
        gname = str(g.get("name"))
        if gname in (residential_group, upstream_group):
            continue
        low = gname.lower()
        if any(bad in low for bad in ("direct", "reject", "adblock", "block")):
            continue
        if not any(tok in low for tok in ("daily", "proxy", "default", "global", "auto", "select")):
            continue
        has_use = bool(g.get("use"))
        members = [str(m).strip() for m in (g.get("proxies") or [])]
        non_reject_members = [m for m in members if m.upper() != "REJECT"]
        if not has_use and not non_reject_members:
            continue
        if not has_use and non_reject_members == [residential_group]:
            continue
        non_res_daily_group = gname
        break

    if non_res_daily_group is None and upstream_group and upstream_group in group_names_present and upstream_group != residential_group:
        non_res_daily_group = upstream_group

    if mixed_port is not None and int(mixed_port) > 0:
        out["mixed-port"] = int(mixed_port)
        for legacy_k in ("port", "socks-port"):
            if _safe_int_port(out.get(legacy_k)) in HIGH_RISK_DEFAULT_PROXY_PORTS:
                out.pop(legacy_k, None)

    occupied_core_ports = {
        _safe_int_port(out.get(k)) for k in ("mixed-port", "port", "socks-port") if _safe_int_port(out.get(k)) > 0
    }
    if has_res_group and listener_port is not None:
        eff_lport = int(listener_port)
        while eff_lport in occupied_core_ports and eff_lport < 65535:
            eff_lport += 1
        listeners = list(out.get("listeners") or []) if isinstance(out.get("listeners"), list) else []
        # Deduplicate by name ('ces-residential-mixed') OR port so re-runs with a different port never duplicate!
        existing_l = next(
            (
                l
                for l in listeners
                if isinstance(l, dict)
                and (str(l.get("name") or "") == "ces-residential-mixed" or _safe_int_port(l.get("port")) == eff_lport)
            ),
            None,
        )
        if existing_l is not None:
            existing_l["port"] = eff_lport
            existing_l["listen"] = "127.0.0.1"
            existing_l["proxy"] = residential_group
            existing_l["udp"] = True
        else:
            listeners.append(
                {
                    "name": "ces-residential-mixed",
                    "type": "mixed",
                    "port": eff_lport,
                    "listen": "127.0.0.1",
                    "proxy": residential_group,
                    "udp": True,
                }
            )
        out["listeners"] = listeners

    def _rewrite_rule_list(raw_rules: Sequence[Any]) -> List[str]:
        rewritten: List[str] = []
        for raw_rule in raw_rules:
            parts = [p.strip() for p in str(raw_rule).split(",")]
            upper_parts = [p.upper() for p in parts]
            target_idx = _rule_action_index(parts)
            if target_idx is not None and upper_parts[target_idx] in ("DIRECT", "COMPATIBLE"):
                is_local = _is_lan_rule(parts)
                is_cn_domestic = _is_cn_domestic_rule(parts) or (
                    preserve_custom_domestic_direct and _is_preservable_custom_domain_direct_rule(parts)
                )
                # Preserve pinned non-forbidden PROCESS-PATH AND domestic/remote PROCESS-NAME
                # (NEVER browsers, Claude, AI IDEs, shells, or generic runtimes!)
                is_scoped_proc = (
                    preserve_process_direct_rules
                    and len(parts) >= 3
                    and (
                        (upper_parts[0] == "PROCESS-PATH" and not is_forbidden_app_direct_binary(parts[1]))
                        or (
                            upper_parts[0] == "PROCESS-NAME"
                            and (
                                (preserve_custom_domestic_direct and not is_forbidden_app_direct_binary(parts[1]))
                                or is_trusted_domestic_remote_process_name(parts[1])
                            )
                        )
                    )
                )
                if not is_local and not is_cn_domestic and not is_scoped_proc:
                    parts[target_idx] = residential_group
            rewritten.append(",".join(parts))
        return rewritten

    # 1. Rewrite non-LAN DIRECT/COMPATIBLE rules & sub-rules, with strict layered precedence:
    #    - When verified App-Direct PROCESS-PATH rules exist:
    #        Layer 1: QUIC UDP/443 REJECT scoped to non-STUN RESIDENTIAL_PINNED_DOMAINS
    #        Layer 2: DOMAIN-SUFFIX,<dom>,<residential_group> for all RESIDENTIAL_PINNED_DOMAINS
    #        Layer 3: Verified PROCESS-PATH,<path>,DIRECT (above global QUIC reject so domestic/remote UDP/443 works!)
    #        Layer 4: Global QUIC UDP/443 & UDP/8443 REJECT (still blocks browsers/Claude/unpinned apps)
    #        Layer 5: Remaining rewritten rules & MATCH
    #    - When NO App-Direct PROCESS-PATH rules exist:
    #        [QUIC_REJECT_RULE, QUIC_8443_REJECT_RULE] + pinned domains + remaining rewritten rules.
    is_full_profile = "rules" in out or isinstance(out.get("proxies"), list) or isinstance(out.get("proxy-groups"), list)
    if is_full_profile:
        hardened_rules = _rewrite_rule_list(out.get("rules") or [])
        pinned_domain_rules = [f"DOMAIN-SUFFIX,{dom},{residential_group}" for dom in RESIDENTIAL_PINNED_DOMAINS]
        pinned_quic_rules = build_pinned_domain_quic_reject_rules()
        global_quic_rules = [QUIC_REJECT_RULE, QUIC_8443_REJECT_RULE]
        stun_egress_rules = build_stun_egress_rules(residential_group)

        explicit_app_rules: List[str] = []
        seen_app_low: set[str] = set()
        for raw_p in app_direct_paths:
            clean_p = str(raw_p).strip()
            if not clean_p or is_forbidden_app_direct_binary(clean_p):
                continue
            rule_s = f"PROCESS-PATH,{clean_p},DIRECT"
            if rule_s.lower() not in seen_app_low:
                seen_app_low.add(rule_s.lower())
                explicit_app_rules.append(rule_s)

        preserved_app_rules: List[str] = []
        remaining_rules: List[str] = []
        managed_set = (
            set(pinned_quic_rules)
            | set(pinned_domain_rules)
            | set(global_quic_rules)
            | set(stun_egress_rules)
        )
        for r in hardened_rules:
            r_clean = r.strip()
            if r_clean in managed_set:
                continue
            parts = [p.strip() for p in r_clean.split(",")]
            if (
                preserve_process_direct_rules
                and len(parts) >= 3
                and parts[-1].upper() == "DIRECT"
                and (
                    (parts[0].upper() == "PROCESS-PATH" and not is_forbidden_app_direct_binary(parts[1]))
                    or (
                        parts[0].upper() == "PROCESS-NAME"
                        and (
                            (preserve_custom_domestic_direct and not is_forbidden_app_direct_binary(parts[1]))
                            or is_trusted_domestic_remote_process_name(parts[1])
                        )
                    )
                )
            ):
                if r_clean.lower() not in seen_app_low:
                    seen_app_low.add(r_clean.lower())
                    preserved_app_rules.append(r_clean)
                continue
            remaining_rules.append(r_clean)

        remaining_rules = _insert_missing_cn_direct_rules(
            remaining_rules,
            inject_geosite=inject_cn_geosite,
            inject_geoip=inject_cn_geoip,
        )

        all_app_direct_rules = explicit_app_rules + preserved_app_rules
        if all_app_direct_rules:
            out["rules"] = (
                pinned_quic_rules
                + pinned_domain_rules
                + all_app_direct_rules
                + global_quic_rules
                + stun_egress_rules
                + remaining_rules
            )
        else:
            out["rules"] = global_quic_rules + stun_egress_rules + pinned_domain_rules + remaining_rules

    if isinstance(out.get("sub-rules"), dict):
        for sr_name, sr_rules in list(out["sub-rules"].items()):
            if isinstance(sr_rules, list):
                out["sub-rules"][sr_name] = _rewrite_rule_list(sr_rules)

    # 2. Enforce complete fail-closed DoH DNS + fake-ip + strip direct-nameserver/respect-rules/wildcard fake-ip-filter.
    #    Preserve any existing user-pinned static `hosts:` entries and merge resolved first-hop IPv4 mappings!
    existing_hosts = dict(out.get("hosts")) if isinstance(out.get("hosts"), dict) else {}
    pinned_hosts: Dict[str, Any] = dict(existing_hosts)
    if resolved_first_hop_hosts:
        for dom, ips in resolved_first_hop_hosts.items():
            clean_dom = str(dom).strip().lower()
            valid = sorted({ip for ip in ips if _is_routable_first_hop_ipv4(ip)})
            if clean_dom and valid:
                pinned_hosts[clean_dom] = valid[0] if len(valid) == 1 else valid

    has_domain_hop = _has_domain_first_hop(out)
    dns = out.setdefault("dns", {})
    if isinstance(dns, dict):
        eff_doh_group: Optional[str] = None
        if upstream_group and (not group_names_present or upstream_group in group_names_present):
            eff_doh_group = upstream_group
        elif residential_group and (not group_names_present or residential_group in group_names_present):
            eff_doh_group = residential_group
        pinned = [f"{url}#{eff_doh_group}" if eff_doh_group else url for url in doh_servers]
        dns["enable"] = True
        dns["listen"] = _tighten_dns_listen(dns.get("listen"), allow_lan=bool(out.get("allow-lan")))
        dns["enhanced-mode"] = "fake-ip"
        dns["fake-ip-range"] = dns.get("fake-ip-range") or "198.18.0.1/16"
        dns["fake-ip-filter-mode"] = "blacklist"
        dns["use-hosts"] = bool(pinned_hosts)
        if isinstance(dns.get("fake-ip-filter"), list):
            dns["fake-ip-filter"] = [
                f
                for f in dns["fake-ip-filter"]
                if str(f).strip().lower() not in ("*", "+", "+.*", "+.*.*", "**", "geosite:cn", "stun.*")
            ]
        dns["nameserver"] = pinned
        dns["proxy-server-nameserver"] = (
            list(DEFAULT_BOOTSTRAP_DOH_SERVERS)
            if (has_domain_hop or preserve_custom_domestic_direct)
            else list(pinned)
        )
        dns["proxy-server-nameserver-policy"] = {}
        # When domestic DIRECT rules are preserved, populate `direct-nameserver` with encrypted domestic DoH
        # so Mihomo resolves DIRECT-matched domestic apps/websites directly without depending on the proxy
        # node (prevents whole-machine domestic blackout when a residential exit drops, with zero overseas DNS leak).
        dns["direct-nameserver"] = list(DEFAULT_DIRECT_DOH_SERVERS) if preserve_custom_domestic_direct else []
        dns["direct-nameserver-follow-policy"] = False
        dns["respect-rules"] = False
        dns["nameserver-policy"] = {}
        dns["fallback"] = []
        dns["default-nameserver"] = list(DEFAULT_BOOTSTRAP_IP_DOH_SERVERS)
        dns["ipv6"] = False
        dns.pop("fake-ip-range6", None)
    out["ipv6"] = False
    if pinned_hosts:
        out["hosts"] = pinned_hosts

    # 3. TUN mixed stack + auto-route + strict-route + dns-hijack + exact /32 management exclusions + sniffer
    tun = out.setdefault("tun", {})
    tun["enable"] = True
    tun["stack"] = "mixed"
    tun["auto-route"] = bool(enable_auto_route)
    tun["strict-route"] = True
    tun["dns-hijack"] = ["any:53", "tcp://any:53"]
    tun.pop("inet6-address", None)
    tun.pop("inet6-route-address", None)
    exclusions = list(tun.get("route-exclude-address") or [])
    for ip_str in mgmt_list:
        addr = ipaddress.ip_address(str(ip_str).strip())
        if addr.version != 4:
            raise ValueError(f"Expected IPv4 management endpoint, got: {ip_str}")
        exclusions.append(f"{addr}/32")
    tun["route-exclude-address"] = sorted(set(exclusions))

    out["sniffer"] = {
        "enable": True,
        "force-dns-mapping": True,
        "parse-pure-ip": True,
        "sniff": {
            "HTTP": {"ports": [80, "8080-8880"]},
            "TLS": {"ports": [443, 8443]},
            "QUIC": {"ports": [443, 8443]},
        },
    }

    return out


def harden_clash_dns_config_yaml(
    cfg: Dict[str, Any],
    *,
    doh_servers: Sequence[str] = DEFAULT_DOH_SERVERS,
    preserve_domestic_direct_dns: bool = True,
) -> Dict[str, Any]:
    """Harden Clash Verge Rev's standalone `dns_config.yaml` (eliminates ipv6: true & fake-ip-range6 override drift)."""
    out = copy.deepcopy(cfg) if isinstance(cfg, dict) else {}
    out["enable"] = True
    out["listen"] = _tighten_dns_listen(out.get("listen"), allow_lan=False)
    out["enhanced-mode"] = "fake-ip"
    out["fake-ip-range"] = out.get("fake-ip-range") or "198.18.0.1/16"
    out["fake-ip-filter-mode"] = "blacklist"
    if isinstance(out.get("fake-ip-filter"), list):
        out["fake-ip-filter"] = [
            f
            for f in out["fake-ip-filter"]
            if str(f).strip().lower() not in ("*", "+", "+.*", "+.*.*", "**", "geosite:cn", "stun.*")
        ]
    out["nameserver"] = list(doh_servers)
    out["proxy-server-nameserver"] = list(DEFAULT_BOOTSTRAP_DOH_SERVERS)
    out["proxy-server-nameserver-policy"] = {}
    out["direct-nameserver"] = list(DEFAULT_DIRECT_DOH_SERVERS) if preserve_domestic_direct_dns else []
    out["direct-nameserver-follow-policy"] = False
    out["respect-rules"] = False
    out["nameserver-policy"] = {}
    out["fallback"] = []
    out["default-nameserver"] = list(DEFAULT_BOOTSTRAP_IP_DOH_SERVERS)
    out["ipv6"] = False
    out.pop("fake-ip-range6", None)
    return out


def _load_provider_proxies(cfg: Dict[str, Any], clash_dir: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Expand locally cached `proxy-providers` YAML files (honoring override.dialer-proxy & default cache paths)."""
    providers = cfg.get("proxy-providers")
    if not isinstance(providers, dict):
        return []
    import yaml

    found: List[Dict[str, Any]] = []
    for prov_name, prov in providers.items():
        if not isinstance(prov, dict):
            continue
        prov_override = prov.get("override") if isinstance(prov.get("override"), dict) else {}
        prov_dialer = prov_override.get("dialer-proxy")
        raw_p = str(prov.get("path") or "").strip()
        cand_paths: List[Path] = []
        if raw_p:
            p = Path(raw_p)
            cand_paths.append(p if p.is_absolute() or clash_dir is None else (clash_dir / raw_p))
        elif clash_dir is not None:
            # Mihomo caches remote-only providers under proxies/<name>
            cand_paths.extend(
                [
                    clash_dir / "proxies" / str(prov_name),
                    clash_dir / "proxies" / f"{prov_name}.yaml",
                    clash_dir / "providers" / f"{prov_name}.yaml",
                ]
            )
        cand = next((cp for cp in cand_paths if cp.is_file()), None)
        if cand is None:
            continue
        try:
            data = yaml.safe_load(cand.read_text(encoding="utf-8-sig"))
            if isinstance(data, dict) and isinstance(data.get("proxies"), list):
                for item in data["proxies"]:
                    if not isinstance(item, dict):
                        continue
                    copied = dict(item)
                    if prov_dialer and not copied.get("dialer-proxy"):
                        copied["dialer-proxy"] = prov_dialer
                    found.append(copied)
        except Exception:
            continue
    return found


_FAKE_IP_NET = ipaddress.IPv4Network("198.18.0.0/15")
_DISALLOWED_FIRST_HOP_NETS = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    _FAKE_IP_NET,
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
)


def _is_routable_first_hop_ipv4(raw: str) -> bool:
    """Return True for valid unicast public IPv4 (rejecting fake-ip 198.18.0.0/15, RFC1918, CGNAT, loopback, multicast)."""
    try:
        addr = ipaddress.ip_address(str(raw).strip())
    except ValueError:
        return False
    if addr.version != 4:
        return False
    return not any(addr in net for net in _DISALLOWED_FIRST_HOP_NETS)


def extract_first_hop_endpoints(
    cfg: Dict[str, Any],
    *,
    resolve_domain_hops: bool = False,
    resolver: Optional[Callable[[str], List[str]]] = None,
    clash_dir: Optional[Path] = None,
) -> List[Dict[str, Any]]:
    """Extract fixed IPv4 first-hop proxy endpoints (proxies & local proxy-providers without dialer-proxy).

    v1.0.0 guarantees:
      - Expands locally cached `proxy-providers` files when `clash_dir` is provided.
      - Rejects RFC 2544 Mihomo `198.18.0.0/15` fake-IPs & private IPs during domain resolution.
      - Emits BOTH TCP and UDP entries when `udp: true` is set on first-hop proxies (ss/trojan/vmess/vless/socks5).
    """
    proxies = list(cfg.get("proxies") or [])
    proxies.extend(_load_provider_proxies(cfg, clash_dir=clash_dir))
    hops = [p for p in proxies if isinstance(p, dict) and not p.get("dialer-proxy")]
    if not hops:
        raise ValueError("No first-hop proxies found in Clash configuration or local proxy-providers.")

    def _default_resolve(host: str) -> List[str]:
        public: List[str] = []
        try:
            infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
            ips = sorted({str(info[4][0]) for info in infos})
            # Filter out Clash fake-ip (198.18.0.0/15) & non-routable IPs!
            public = [ip for ip in ips if _is_routable_first_hop_ipv4(ip)]
        except OSError:
            public = []
        if public:
            return public
        # If OS DNS failed (gaierror) or returned fake-ip (198.18.x.x), query DoH JSON fallbacks
        # (including AliDNS as last-resort bootstrap for regions where 1.1.1.1 is blocked; ONLY for proxy server IPs!).
        import urllib.parse
        import urllib.request

        doh_endpoints = (
            f"https://1.1.1.1/dns-query?name={urllib.parse.quote(host)}&type=A",
            f"https://dns.google/resolve?name={urllib.parse.quote(host)}&type=A",
            f"https://dns.alidns.com/resolve?name={urllib.parse.quote(host)}&type=A",
        )
        for doh_url in doh_endpoints:
            try:
                req = urllib.request.Request(doh_url, headers={"Accept": "application/dns-json"})
                with urllib.request.urlopen(req, timeout=5.0) as resp:
                    payload = json.loads(resp.read(65536).decode("utf-8", errors="replace"))
                ans_ips = sorted(
                    {
                        str(ans.get("data")).strip()
                        for ans in (payload.get("Answer") or [])
                        if ans.get("type") == 1 and _is_routable_first_hop_ipv4(str(ans.get("data") or ""))
                    }
                )
                if ans_ips:
                    return ans_ips
            except Exception:
                continue
        return []

    endpoints: List[Dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()

    def _append_ep(
        pname: str,
        addr_str: str,
        port_num: int,
        ptype: str,
        udp_flag: bool,
        resolved: bool = False,
        source_domain: Optional[str] = None,
    ) -> None:
        if ptype in ("hysteria", "hysteria2", "tuic", "wireguard"):
            protos = ["UDP"]
        elif udp_flag and ptype in ("ss", "shadowsocks", "trojan", "vmess", "vless", "socks5"):
            protos = ["TCP", "UDP"]
        else:
            protos = ["TCP"]
        for proto in protos:
            key = (addr_str, port_num, proto)
            if key in seen:
                continue
            seen.add(key)
            row: Dict[str, Any] = {"name": pname, "address": addr_str, "port": port_num, "protocol": proto}
            if resolved:
                row["resolved_from_domain"] = True
                if source_domain:
                    row["source_domain"] = source_domain
            if proto == "UDP" and ptype == "socks5":
                row["socks5_udp_note"] = "SOCKS5 UDP ASSOCIATE may use ephemeral server ports; prefer chained dialer-proxy for full UDP multiplexing."
            endpoints.append(row)

    for proxy in hops:
        server = str(proxy.get("server") or "").strip()
        ptype = str(proxy.get("type") or "").lower()
        udp_flag = bool(proxy.get("udp"))
        port_num = _safe_int_port(proxy.get("port"))
        if port_num <= 0 or port_num > 65535:
            continue
        pname = str(proxy.get("name") or "first-hop")

        parsed_ip = None
        try:
            parsed_ip = ipaddress.ip_address(server)
        except ValueError:
            parsed_ip = None

        if parsed_ip is not None:
            if parsed_ip.version != 4:
                raise ValueError(
                    f"First-hop proxy '{pname}' uses an IPv6 address ({server}) and must be IPv4 for IPv4 fail-closed guard."
                )
            _append_ep(pname, str(parsed_ip), port_num, ptype, udp_flag)
            continue

        if not resolve_domain_hops:
            raise ValueError(
                f"First-hop proxy '{pname}' uses a domain name instead of a fixed IPv4. "
                "Pin a fixed IPv4 first hop or pass --resolve-domain-hops to resolve current A records."
            )
        try:
            resolved_ips = (resolver or _default_resolve)(server)
        except Exception:
            # Skip dead/info subscription nodes gracefully if other valid first-hops resolve
            continue
        valid_v4 = [ip for ip in resolved_ips if _is_routable_first_hop_ipv4(ip)]
        if not valid_v4:
            continue
        for rip in valid_v4:
            _append_ep(pname, rip, port_num, ptype, udp_flag, resolved=True, source_domain=server)
    if not endpoints:
        raise ValueError("Could not extract or resolve any valid public IPv4 first-hop proxy endpoints.")
    return endpoints


def build_js_override_wrapper(
    *,
    residential_group: str = "Residential-Exit",
    upstream_group: str = "Upstream-Relay",
    management_ips: Iterable[str] = (),
    enable_auto_route: bool = True,
    preserve_custom_domestic_direct: bool = False,
    marker: str = "// CES_FAIL_CLOSED_GUARD_V1",
) -> str:
    """Generate an idempotent fail-closed Clash Verge JS wrapper unified with clash_patcher v1.4.0."""
    from .clash_patcher import build_hardening_js_block

    block = build_hardening_js_block(
        residential_group=residential_group,
        upstream_group=upstream_group,
        management_ips=management_ips,
        enable_auto_route=enable_auto_route,
        preserve_custom_domestic_direct=preserve_custom_domestic_direct,
    )
    if marker and marker not in block:
        return f"\n{marker}\n" + block.lstrip("\n")
    return block


def build_guard_plan(
    cfg: Dict[str, Any],
    *,
    residential_group: str = "Residential-Exit",
    upstream_group: Optional[str] = "Upstream-Relay",
    management_ips: Iterable[str] = (),
    app_direct_ips: Iterable[str] = (),
    enable_auto_route: bool = True,
    resolve_domain_hops: bool = False,
    resolver: Optional[Callable[[str], List[str]]] = None,
    clash_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Compute a complete, self-contained guard plan (without touching the host)."""
    mgmt_list = list(management_ips)
    app_list = list(app_direct_ips)
    hops = extract_first_hop_endpoints(
        cfg,
        resolve_domain_hops=resolve_domain_hops,
        resolver=resolver,
        clash_dir=clash_dir,
    )
    resolved_hosts_map: Dict[str, List[str]] = {}
    for h in hops:
        src_dom = str(h.get("source_domain") or "").strip().lower()
        if src_dom and h.get("address"):
            resolved_hosts_map.setdefault(src_dom, []).append(str(h["address"]))
    hardened = harden_clash_config(
        cfg,
        residential_group=residential_group,
        upstream_group=upstream_group,
        management_ips=mgmt_list,
        enable_auto_route=enable_auto_route,
        resolved_first_hop_hosts=resolved_hosts_map or None,
    )
    block_prefixes = compute_physical_block_prefixes(
        first_hop_ips=[h["address"] for h in hops],
        management_ips=mgmt_list,
        app_direct_ips=app_list,
    )
    return {
        "first_hops": hops,
        "management_count": len(mgmt_list),
        "app_direct_count": len(app_list),
        "physical_block_prefixes": block_prefixes,
        "physical_block_prefix_count": len(block_prefixes),
        "hardened_config": hardened,
    }
