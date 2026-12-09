"""Redacted local user configuration layer (`~/.ces-state/config.json`) for v1.0.0.

Allows any user worldwide to store non-sensitive runtime preferences (proxy mode,
custom Clash group names, listener port, target region/timezone, optional App-Direct
presets) so commands work with zero repeated flags and zero author-specific defaults.
NEVER stores raw public IPs, proxy credentials, subscription URLs, or API keys.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional, Sequence

from .backup import atomic_write_text

VALID_PROXY_MODES = ("auto", "clash-verge", "mihomo", "external-proxy", "vpn", "none")
VALID_FIREWALL_MODES = ("auto", "strict", "advisory", "off")


def default_user_config_path(home: Optional[Path] = None) -> Path:
    return (home or Path.home()) / ".ces-state" / "config.json"


def default_user_config() -> Dict[str, Any]:
    return {
        "schema_version": 1,
        "proxy_mode": "auto",
        "clash_dir": None,
        "runtime_yaml": None,
        "proxy_url": "auto",
        "listener_port": "auto",
        "residential_group": "auto",
        "upstream_group": "auto",
        "tun_interface": "auto",
        "expected_lang": "auto",
        "expected_tz": "auto",
        "firewall_mode": "auto",
        "app_direct_presets": [],
        "app_direct_extra_exes": [],
    }


def _normalize_string_list(val: Any) -> List[str]:
    """Normalize a list or comma-separated string into a deduplicated list of trimmed tokens."""
    raw_items: List[str] = []
    if isinstance(val, str):
        raw_items = [tok.strip() for tok in val.split(",") if tok.strip()]
    elif isinstance(val, (list, tuple)):
        for item in val:
            for tok in str(item or "").split(","):
                s = tok.strip()
                if s:
                    raw_items.append(s)
    out: List[str] = []
    seen: set[str] = set()
    for item in raw_items:
        low = item.lower()
        if low not in seen:
            seen.add(low)
            out.append(item)
    return out


def _restrict_posix_permissions(path: Path, mode: int) -> None:
    if os.name != "nt":
        try:
            os.chmod(path, mode)
        except OSError:
            pass


def load_user_config(
    *, home: Optional[Path] = None, config_path: Optional[Path] = None
) -> Dict[str, Any]:
    """Load ~/.ces-state/config.json merged over clean global defaults."""
    base = default_user_config()
    path = config_path or default_user_config_path(home)
    if path.is_file():
        try:
            raw = json.loads(path.read_text(encoding="utf-8-sig"))
            if isinstance(raw, dict):
                for k in base:
                    if k in raw:
                        base[k] = raw[k]
        except Exception:
            pass

    # Allow clean environment variable overrides (CES_*) without editing files
    env_map = {
        "CES_PROXY_MODE": "proxy_mode",
        "CES_CLASH_DIR": "clash_dir",
        "CES_PROXY_URL": "proxy_url",
        "CES_RESIDENTIAL_GROUP": "residential_group",
        "CES_UPSTREAM_GROUP": "upstream_group",
        "CES_TUN_INTERFACE": "tun_interface",
        "CES_EXPECTED_LANG": "expected_lang",
        "CES_EXPECTED_TZ": "expected_tz",
        "CES_FIREWALL_MODE": "firewall_mode",
    }
    for env_k, cfg_k in env_map.items():
        val = os.environ.get(env_k)
        if val is not None and val.strip():
            base[cfg_k] = val.strip()

    if base.get("proxy_mode") not in VALID_PROXY_MODES:
        base["proxy_mode"] = "auto"
    if base.get("firewall_mode") not in VALID_FIREWALL_MODES:
        base["firewall_mode"] = "auto"
    env_presets = os.environ.get("CES_APP_DIRECT_PRESETS")
    if env_presets is not None and env_presets.strip():
        base["app_direct_presets"] = _normalize_string_list(env_presets)
    else:
        base["app_direct_presets"] = _normalize_string_list(base.get("app_direct_presets"))
    base["app_direct_extra_exes"] = _normalize_string_list(base.get("app_direct_extra_exes"))
    return base


def save_user_config(
    data: Dict[str, Any],
    *,
    home: Optional[Path] = None,
    config_path: Optional[Path] = None,
) -> Path:
    """Persist redacted non-secret preferences into ~/.ces-state/config.json (0600 on POSIX)."""
    merged = default_user_config()
    for k in merged:
        if k in data:
            merged[k] = data[k]
    merged["schema_version"] = 1
    path = config_path or default_user_config_path(home)
    path.parent.mkdir(parents=True, exist_ok=True)
    _restrict_posix_permissions(path.parent, 0o700)
    atomic_write_text(path, json.dumps(merged, ensure_ascii=False, indent=2) + "\n")
    _restrict_posix_permissions(path, 0o600)
    return path


def resolve_runtime_context(
    *,
    cli_proxy_mode: Optional[str] = None,
    cli_clash_dir: Optional[str] = None,
    cli_proxy_url: Optional[str] = None,
    cli_listener_port: Optional[int] = None,
    cli_residential_group: Optional[str] = None,
    cli_upstream_group: Optional[str] = None,
    cli_expected_lang: Optional[str] = None,
    cli_expected_tz: Optional[str] = None,
    cli_firewall_mode: Optional[str] = None,
    cli_app_direct_presets: Optional[Sequence[str]] = None,
    cli_app_direct_extra_exes: Optional[Sequence[str]] = None,
    ignore_saved_config: bool = False,
    home: Optional[Path] = None,
    platform_name: Optional[str] = None,
) -> Dict[str, Any]:
    """Resolve effective runtime parameters: CLI > env (CES_*) > config.json > auto-discovery > safe defaults.

    Pass `ignore_saved_config=True` during `ces init` so re-running init always performs fresh
    live discovery instead of letting stale saved defaults shadow newly installed proxy clients,
    while preserving explicit user App-Direct presets/exes unless overridden via CLI.
    """
    from .discovery import discover_proxy_installation, infer_clash_topology

    saved_cfg = load_user_config(home=home)
    cfg = default_user_config() if ignore_saved_config else dict(saved_cfg)
    if ignore_saved_config:
        # Preserve explicitly configured domestic/App-Direct preferences across fresh `ces init`
        cfg["app_direct_presets"] = list(saved_cfg.get("app_direct_presets") or [])
        cfg["app_direct_extra_exes"] = list(saved_cfg.get("app_direct_extra_exes") or [])
        # Still honor explicit CES_* env overrides during fresh init
        for env_k, cfg_k in (
            ("CES_PROXY_MODE", "proxy_mode"),
            ("CES_CLASH_DIR", "clash_dir"),
            ("CES_PROXY_URL", "proxy_url"),
            ("CES_RESIDENTIAL_GROUP", "residential_group"),
            ("CES_UPSTREAM_GROUP", "upstream_group"),
            ("CES_TUN_INTERFACE", "tun_interface"),
            ("CES_EXPECTED_LANG", "expected_lang"),
            ("CES_EXPECTED_TZ", "expected_tz"),
            ("CES_FIREWALL_MODE", "firewall_mode"),
        ):
            val = os.environ.get(env_k)
            if val is not None and val.strip():
                cfg[cfg_k] = val.strip()
        env_presets = os.environ.get("CES_APP_DIRECT_PRESETS")
        if env_presets is not None and env_presets.strip():
            cfg["app_direct_presets"] = _normalize_string_list(env_presets)

    override_dir = Path(cli_clash_dir) if cli_clash_dir else (Path(cfg["clash_dir"]) if cfg.get("clash_dir") else None)
    disc = discover_proxy_installation(home=home, platform_name=platform_name, clash_dir=override_dir)

    eff_mode = cli_proxy_mode or cfg.get("proxy_mode") or "auto"
    if eff_mode == "auto":
        eff_mode = disc["proxy_mode"]

    topo: Dict[str, Any] = {}
    if disc.get("runtime_yaml") and Path(disc["runtime_yaml"]).is_file():
        try:
            from .clash_client import load_yaml_file

            topo = infer_clash_topology(
                load_yaml_file(Path(disc["runtime_yaml"])),
                platform_name=platform_name,
                client_id=disc.get("proxy_client"),
            )
        except Exception:
            topo = {}

    def _pick(cli_v: Any, cfg_v: Any, auto_v: Any, fallback: Any) -> Any:
        if cli_v is not None and str(cli_v).strip() not in ("", "auto"):
            return cli_v
        if cfg_v is not None and str(cfg_v).strip() not in ("", "auto"):
            return cfg_v
        if auto_v is not None and str(auto_v).strip() != "":
            return auto_v
        return fallback

    res_group = _pick(cli_residential_group, cfg.get("residential_group"), topo.get("residential_group"), "Residential-Exit")
    up_group = _pick(cli_upstream_group, cfg.get("upstream_group"), topo.get("upstream_group"), None)
    lport_raw = _pick(cli_listener_port, cfg.get("listener_port"), topo.get("listener_port"), None)
    listener_port = int(lport_raw) if lport_raw is not None and str(lport_raw).isdigit() else None

    auto_proxy = disc.get("proxy_url")
    if not auto_proxy and listener_port is not None:
        lscheme = topo.get("listener_scheme") or "http"
        auto_proxy = f"{lscheme}://127.0.0.1:{listener_port}"
    elif not auto_proxy and topo.get("mixed_port"):
        mscheme = topo.get("mixed_scheme") or "http"
        auto_proxy = f"{mscheme}://127.0.0.1:{topo['mixed_port']}"

    # Never invent a dead http://127.0.0.1:7898 when proxy_mode is "none" or "vpn"!
    if eff_mode == "vpn":
        default_proxy: Optional[str] = "direct"
    elif eff_mode == "none":
        default_proxy = ""
    else:
        default_proxy = "http://127.0.0.1:7898"
    proxy_url = _pick(cli_proxy_url, cfg.get("proxy_url"), auto_proxy, default_proxy)

    default_tun = "utun" if (platform_name or sys.platform) == "darwin" else "Meta"
    tun_if = _pick(None, cfg.get("tun_interface"), topo.get("tun_interface"), default_tun)
    expected_lang = _pick(cli_expected_lang, cfg.get("expected_lang"), None, "")
    expected_tz = _pick(cli_expected_tz, cfg.get("expected_tz"), None, "")

    fw_mode = cli_firewall_mode or cfg.get("firewall_mode") or "auto"
    if fw_mode == "auto":
        fw_mode = "strict" if eff_mode in ("clash-verge", "mihomo") else "advisory"

    eff_app_presets = (
        _normalize_string_list(cli_app_direct_presets)
        if cli_app_direct_presets is not None
        else _normalize_string_list(cfg.get("app_direct_presets"))
    )
    eff_app_extras = (
        _normalize_string_list(cli_app_direct_extra_exes)
        if cli_app_direct_extra_exes is not None
        else _normalize_string_list(cfg.get("app_direct_extra_exes"))
    )

    return {
        "proxy_mode": eff_mode,
        "proxy_client": disc.get("proxy_client"),
        "clash_dir": disc.get("clash_dir"),
        "runtime_yaml": disc.get("runtime_yaml"),
        "startup_yaml": disc.get("startup_yaml"),
        "proxy_url": proxy_url,
        "listener_port": listener_port,
        "residential_group": res_group,
        "upstream_group": up_group,
        "tun_interface": tun_if,
        "tun_enable": bool(topo.get("tun_enable")),
        "tun_auto_route": bool(topo.get("tun_auto_route")),
        "expected_lang": expected_lang,
        "expected_tz": expected_tz,
        "firewall_mode": fw_mode,
        "app_direct_presets": eff_app_presets,
        "app_direct_extra_exes": eff_app_extras,
        "discovered_groups": topo.get("available_groups") or [],
        "topology": topo,
    }


def build_savable_init_config(
    ctx: Dict[str, Any],
    *,
    cli_proxy_mode: Optional[str] = None,
    cli_clash_dir: Optional[str] = None,
    cli_proxy_url: Optional[str] = None,
    cli_residential_group: Optional[str] = None,
    cli_upstream_group: Optional[str] = None,
    cli_expected_lang: Optional[str] = None,
    cli_expected_tz: Optional[str] = None,
    cli_firewall_mode: Optional[str] = None,
    cli_app_direct_presets: Optional[Sequence[str]] = None,
    cli_app_direct_extra_exes: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Build config.json payload from `ces init --save` WITHOUT freezing unresolved fallbacks over 'auto'."""
    has_clash = bool(ctx.get("runtime_yaml"))
    has_dedicated_listener = ctx.get("listener_port") is not None

    saved_mode = cli_proxy_mode if cli_proxy_mode else (ctx["proxy_mode"] if has_clash else "auto")
    saved_proxy_url = (
        cli_proxy_url
        if cli_proxy_url
        else (
            ctx["proxy_url"]
            if (has_dedicated_listener or saved_mode in ("vpn", "external-proxy") or ctx.get("proxy_mode") == "external-proxy")
            else "auto"
        )
    )
    saved_res_group = (
        cli_residential_group
        if cli_residential_group
        else (ctx["residential_group"] if ctx["residential_group"] in (ctx.get("discovered_groups") or []) else "auto")
    )
    saved_up_group = (
        cli_upstream_group
        if cli_upstream_group is not None
        else (ctx["upstream_group"] if ctx.get("upstream_group") else "auto")
    )
    saved_fw_mode = cli_firewall_mode if cli_firewall_mode else "auto"
    saved_presets = (
        _normalize_string_list(cli_app_direct_presets)
        if cli_app_direct_presets is not None
        else _normalize_string_list(ctx.get("app_direct_presets"))
    )
    saved_extras = (
        _normalize_string_list(cli_app_direct_extra_exes)
        if cli_app_direct_extra_exes is not None
        else _normalize_string_list(ctx.get("app_direct_extra_exes"))
    )

    return {
        "proxy_mode": saved_mode,
        "clash_dir": cli_clash_dir or (ctx["clash_dir"] if has_clash else None),
        "runtime_yaml": ctx["runtime_yaml"] if has_clash else None,
        "proxy_url": saved_proxy_url,
        "listener_port": ctx["listener_port"] if has_dedicated_listener else "auto",
        "residential_group": saved_res_group,
        "upstream_group": saved_up_group,
        "tun_interface": ctx["tun_interface"] if has_clash else "auto",
        "expected_lang": cli_expected_lang or ctx["expected_lang"] or "auto",
        "expected_tz": cli_expected_tz or ctx["expected_tz"] or "auto",
        "firewall_mode": saved_fw_mode,
        "app_direct_presets": saved_presets,
        "app_direct_extra_exes": saved_extras,
    }
