"""Cross-client proxy discovery & Clash/Mihomo topology auto-inference (`v0.9.0`).

Eliminates hardcoded Clash Verge paths, ports, and proxy-group names so any user
(Clash Verge Rev, Clash Nyanpasu, Mihomo Party, FlClash, bare Mihomo, external
HTTP/SOCKS proxy, or transparent VPN) gets accurate out-of-the-box detection.
"""

from __future__ import annotations

import os
from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Optional, Tuple


def candidate_proxy_client_dirs(
    *, home: Optional[Path] = None, platform_name: Optional[str] = None
) -> List[Tuple[str, Path, Tuple[str, ...]]]:
    """Return ordered list of (client_id, dir_path, runtime_yaml_candidates)."""
    explicit_home = home is not None
    h = home or Path.home()
    plat = platform_name or sys.platform

    if plat == "win32":
        base = (
            h / "AppData" / "Roaming"
            if explicit_home
            else Path(os.environ.get("APPDATA", str(h / "AppData" / "Roaming")))
        )
        return [
            ("clash-verge-rev", base / "io.github.clash-verge-rev.clash-verge-rev", ("clash-verge.yaml", "config.yaml")),
            ("clash-verge", base / "clash-verge", ("clash-verge.yaml", "config.yaml")),
            ("clash-nyanpasu", base / "clash-nyanpasu", ("clash-config.yaml", "clash-verge.yaml", "config.yaml")),
            ("clash-nyanpasu", base / "Clash Nyanpasu" / "config", ("clash-config.yaml", "clash-verge.yaml", "config.yaml")),
            ("mihomo-party", base / "mihomo-party", ("work/config.yaml", "config.yaml")),
            ("mihomo-party", base / "clash-party", ("work/config.yaml", "config.yaml")),
            ("flclash", base / "com.follow" / "clash", ("config.yaml",)),
            ("flclash", base / "com.follow.clash", ("config.yaml",)),
            ("mihomo", h / ".config" / "mihomo", ("config.yaml",)),
        ]
    if plat == "darwin":
        app_sup = h / "Library" / "Application Support"
        return [
            ("clash-verge-rev", app_sup / "io.github.clash-verge-rev.clash-verge-rev", ("clash-verge.yaml", "config.yaml")),
            ("clash-verge", h / ".config" / "clash-verge", ("clash-verge.yaml", "config.yaml")),
            ("clash-nyanpasu", app_sup / "clash-nyanpasu", ("clash-config.yaml", "clash-verge.yaml", "config.yaml")),
            ("clash-nyanpasu", app_sup / "Clash Nyanpasu", ("clash-config.yaml", "clash-verge.yaml", "config.yaml")),
            ("mihomo-party", app_sup / "mihomo-party", ("work/config.yaml", "config.yaml")),
            ("mihomo-party", app_sup / "clash-party", ("work/config.yaml", "config.yaml")),
            ("flclash", app_sup / "com.follow.clash", ("config.yaml",)),
            ("mihomo", h / ".config" / "mihomo", ("config.yaml",)),
            ("clash", h / ".config" / "clash", ("config.yaml",)),
        ]

    xdg = h / ".config" if explicit_home else Path(os.environ.get("XDG_CONFIG_HOME", str(h / ".config")))
    return [
        ("clash-verge-rev", xdg / "io.github.clash-verge-rev.clash-verge-rev", ("clash-verge.yaml", "config.yaml")),
        ("clash-verge", xdg / "clash-verge", ("clash-verge.yaml", "config.yaml")),
        ("clash-nyanpasu", xdg / "clash-nyanpasu", ("clash-config.yaml", "clash-verge.yaml", "config.yaml")),
        ("mihomo-party", xdg / "mihomo-party", ("work/config.yaml", "config.yaml")),
        ("mihomo-party", xdg / "clash-party", ("work/config.yaml", "config.yaml")),
        ("flclash", xdg / "com.follow.clash", ("config.yaml",)),
        ("mihomo", xdg / "mihomo", ("config.yaml",)),
        ("clash", xdg / "clash", ("config.yaml",)),
    ]


def discover_proxy_installation(
    *,
    home: Optional[Path] = None,
    platform_name: Optional[str] = None,
    clash_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Detect active Clash/Mihomo client, or fall back cleanly to external-proxy / none."""
    if clash_dir is not None:
        rt = clash_dir / "clash-verge.yaml"
        st = clash_dir / "config.yaml"
        # Prioritize work/config.yaml over top-level config.yaml so Mihomo Party's runtime YAML
        # is selected instead of its top-level app settings stub!
        for rel_cand in ("clash-verge.yaml", "clash-config.yaml", "work/config.yaml", "config.yaml"):
            p = clash_dir / rel_cand
            if p.is_file():
                rt = p
                break
        dir_low = str(clash_dir).lower()
        if (clash_dir / "work" / "config.yaml").is_file() or "mihomo-party" in dir_low or "clash-party" in dir_low:
            client_id = "mihomo-party"
            mode = "mihomo"
        elif "com.follow.clash" in dir_low or "com.follow" in dir_low or "flclash" in dir_low:
            client_id = "flclash"
            mode = "mihomo"
        elif (clash_dir / "clash-config.yaml").is_file() or "nyanpasu" in dir_low:
            client_id = "clash-nyanpasu"
            mode = "clash-verge"
        elif "clash-verge-rev" in dir_low:
            client_id = "clash-verge-rev"
            mode = "clash-verge"
        elif (clash_dir / "profiles.yaml").is_file() or rt.name in ("clash-verge.yaml", "clash-config.yaml"):
            client_id = "clash-verge"
            mode = "clash-verge"
        else:
            client_id = "mihomo"
            mode = "mihomo"
        # Mihomo Party's top-level config.yaml is GUI app settings (NOT a Mihomo startup stub)!
        startup_out = None if client_id == "mihomo-party" else (str(st) if st.is_file() and st != rt else None)
        return {
            "proxy_mode": mode if rt.is_file() else "none",
            "proxy_client": client_id if rt.is_file() else "none",
            "clash_dir": str(clash_dir),
            "runtime_yaml": str(rt) if rt.is_file() else None,
            "startup_yaml": startup_out,
            "proxy_url": None,
        }

    for client_id, cdir, yaml_names in candidate_proxy_client_dirs(home=home, platform_name=platform_name):
        if not cdir.is_dir():
            continue
        for rel_y in yaml_names:
            cand = cdir / rel_y
            if cand.is_file():
                st = cdir / "config.yaml"
                mode = "clash-verge" if client_id in ("clash-verge-rev", "clash-verge", "clash-nyanpasu") else "mihomo"
                startup_out = None if client_id == "mihomo-party" else (str(st) if st.is_file() and st != cand else None)
                return {
                    "proxy_mode": mode,
                    "proxy_client": client_id,
                    "clash_dir": str(cdir),
                    "runtime_yaml": str(cand),
                    "startup_yaml": startup_out,
                    "proxy_url": None,
                }

    # No local Clash/Mihomo config found -> check standard proxy env vars cleanly
    env_proxy = (
        os.environ.get("HTTPS_PROXY")
        or os.environ.get("https_proxy")
        or os.environ.get("HTTP_PROXY")
        or os.environ.get("http_proxy")
        or ""
    ).strip()
    if env_proxy and home is None:
        return {
            "proxy_mode": "external-proxy",
            "proxy_client": "external",
            "clash_dir": None,
            "runtime_yaml": None,
            "startup_yaml": None,
            "proxy_url": env_proxy,
        }

    return {
        "proxy_mode": "none",
        "proxy_client": "none",
        "clash_dir": None,
        "runtime_yaml": None,
        "startup_yaml": None,
        "proxy_url": None,
    }


_RESIDENTIAL_NAME_RE = re.compile(r"residential|static|isp|claude|anthropic|ai[-_\s]|dedicated", re.I)
_UPSTREAM_NAME_RE = re.compile(r"upstream|relay|transit|front|dialer|hop", re.I)


def infer_clash_topology(
    cfg: Dict[str, Any],
    *,
    platform_name: Optional[str] = None,
    client_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Auto-infer residential_group, upstream_group, listener_port/scheme, mixed_port & tun settings from Clash YAML."""
    groups = [g for g in (cfg.get("proxy-groups") or []) if isinstance(g, dict) and g.get("name")]
    group_names = [str(g["name"]) for g in groups]
    group_by_name = {str(g["name"]): g for g in groups}

    proxies = [p for p in (cfg.get("proxies") or []) if isinstance(p, dict) and p.get("name")]
    chained_proxies = [p for p in proxies if p.get("dialer-proxy")]
    chained_names = {str(p["name"]) for p in chained_proxies}

    upstream_group: Optional[str] = None
    residential_group: Optional[str] = None
    listener_port: Optional[int] = None
    listener_scheme: str = "http"

    # 1. Inspect dialer-proxy chain graph (highest-confidence topology signal!)
    #    Prefer a group dedicated to chained proxies (all members chained or name matches residential)
    #    so a broader Daily-Proxy group appearing earlier does not shadow Residential-Exit.
    for p in chained_proxies:
        dp = str(p.get("dialer-proxy") or "").strip()
        if dp in group_by_name and not upstream_group:
            upstream_group = dp
    chained_group_candidates: List[Tuple[int, str]] = []
    for g in groups:
        members = [str(m) for m in (g.get("proxies") or [])]
        if any(m in chained_names for m in members):
            gname = str(g["name"])
            all_chained = bool(members) and all(m in chained_names for m in members)
            name_hit = bool(_RESIDENTIAL_NAME_RE.search(gname))
            score = (2 if all_chained else 0) + (1 if name_hit else 0)
            chained_group_candidates.append((score, gname))
    if chained_group_candidates:
        chained_group_candidates.sort(key=lambda item: item[0], reverse=True)
        residential_group = chained_group_candidates[0][1]

    # 2. Inspect explicit dedicated listeners.
    #    If Step 1 already identified residential_group via dialer-proxy, prefer a listener bound to that exact
    #    residential_group (or explicitly named residential/ces-residential) so an unrelated Daily-Proxy listener
    #    never overwrites a high-confidence chained residential topology!
    listeners = [l for l in (cfg.get("listeners") or []) if isinstance(l, dict)]
    matched_listener = False
    for l in listeners:
        ltype = str(l.get("type") or "").lower()
        lproxy = str(l.get("proxy") or "").strip()
        lname = str(l.get("name") or "").strip()
        lport = l.get("port")
        if ltype in ("mixed", "http", "socks") and isinstance(lport, int) and lport > 0:
            scheme = "socks5" if ltype == "socks" else "http"
            if lproxy and lproxy in group_by_name:
                if residential_group is None:
                    residential_group = lproxy
                    listener_port = int(lport)
                    listener_scheme = scheme
                    matched_listener = True
                    break
                elif lproxy == residential_group or "ces-residential" in lname.lower() or _RESIDENTIAL_NAME_RE.search(lname):
                    residential_group = lproxy
                    listener_port = int(lport)
                    listener_scheme = scheme
                    matched_listener = True
                    break
            elif listener_port is None and not matched_listener:
                listener_port = int(lport)
                listener_scheme = scheme

    # 3. Inspect rules targeting claude.ai / anthropic.com
    if not residential_group:
        for raw_rule in cfg.get("rules") or []:
            parts = [s.strip() for s in str(raw_rule).split(",")]
            if len(parts) >= 3 and any(d in parts[1].lower() for d in ("claude.ai", "anthropic.com")):
                if parts[2] in group_by_name:
                    residential_group = parts[2]
                    break

    # 4. Name heuristics fallback
    if not residential_group:
        for gn in group_names:
            if _RESIDENTIAL_NAME_RE.search(gn):
                residential_group = gn
                break
    if not upstream_group:
        for gn in group_names:
            if gn != residential_group and _UPSTREAM_NAME_RE.search(gn):
                upstream_group = gn
                break
    if not residential_group and len(group_names) == 1:
        residential_group = group_names[0]

    mixed_scheme = "http"
    mixed_port = cfg.get("mixed-port") or cfg.get("port")
    if not mixed_port and cfg.get("socks-port"):
        mixed_port = cfg.get("socks-port")
        mixed_scheme = "socks5"
    mixed_port_int = int(mixed_port) if isinstance(mixed_port, int) and mixed_port > 0 else None

    plat = platform_name or sys.platform
    tun = cfg.get("tun") if isinstance(cfg.get("tun"), dict) else {}
    default_tun = "utun" if plat == "darwin" else ("FlClash" if client_id == "flclash" else "Meta")
    tun_device = str(tun.get("device") or "").strip() or default_tun
    tun_enable = bool(tun.get("enable"))
    tun_auto_route = bool(tun.get("auto-route"))

    return {
        "available_groups": group_names,
        "residential_group": residential_group,
        "upstream_group": upstream_group,
        "has_chained_proxy": len(chained_proxies) > 0,
        "listener_port": listener_port,
        "listener_scheme": listener_scheme,
        "mixed_port": mixed_port_int,
        "mixed_scheme": mixed_scheme,
        "tun_interface": tun_device,
        "tun_enable": tun_enable,
        "tun_auto_route": tun_auto_route,
    }
