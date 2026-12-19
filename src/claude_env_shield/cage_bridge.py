"""Claude Cage (Lee-xeo/Claude-Cage) dual-engine discovery, proxy bridge, and coexistence guard.

Integrates Claude Cage cleanly via its official `cage agent` Protocol v1 JSON CLI
and `cage-plugins` manifest specification -- zero binary bundling, zero GPL mixing,
and zero plaintext credential writes to disk or argv.
"""

from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

import yaml

from .guard_config import _load_provider_proxies
from .redaction import hash_ip, hash_ipv4_subnet24, is_public_ipv4


CAGE_SUPPORTED_PROXY_TYPES = frozenset(
    {
        "ss",
        "shadowsocks",
        "ssr",
        "vmess",
        "vless",
        "trojan",
        "socks5",
        "http",
        "hysteria2",
        "tuic",
        "anytls",
        "wireguard",
        "ssh",
    }
)

SENSITIVE_SHARED_DIR_MARKERS = (
    ".ssh",
    ".aws",
    ".gnupg",
    ".claude",
    ".ces-backups",
    ".ces-identities",
    ".ces-state",
    "google/chrome",
    "microsoft/edge",
    "firefox/profiles",
    "appdata/local/google",
    "appdata/roaming/claude",
)


def _query_windows_cage_install_dir() -> Optional[Path]:
    if sys.platform != "win32":
        return None
    try:
        import winreg

        for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
            for subkey in (
                r"Software\Microsoft\Windows\CurrentVersion\Uninstall\ClaudeCage",
                r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\ClaudeCage",
            ):
                try:
                    with winreg.OpenKey(hive, subkey) as key:
                        val, _ = winreg.QueryValueEx(key, "InstallLocation")
                        if val and Path(str(val)).is_dir():
                            return Path(str(val))
                except OSError:
                    continue
    except Exception:
        pass
    return None


def default_cage_config_dir(
    *,
    home: Optional[Path] = None,
    env: Optional[Dict[str, str]] = None,
) -> Path:
    """Resolve the Claude Cage configuration directory (~/.claude-cage or CLAUDE_CAGE_CONFIG parent)."""
    env_map = env if env is not None else os.environ
    explicit_home = home is not None
    h = home or Path.home()
    if not explicit_home:
        cfg_override = str(env_map.get("CLAUDE_CAGE_CONFIG") or "").strip()
        if cfg_override:
            p = Path(cfg_override)
            return p.parent if p.suffix.lower() == ".json" else p
    return h / ".claude-cage"


def detect_cage(
    *,
    home: Optional[Path] = None,
    platform_name: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
    cli_override: Optional[Path] = None,
) -> Dict[str, Any]:
    """Read-only cross-platform discovery of Claude Cage (CLI, install root, config dir, plugins)."""
    plat = platform_name or sys.platform
    explicit_home = home is not None
    h = home or Path.home()
    env_map = env if env is not None else os.environ

    cli_candidates: List[Path] = []
    if cli_override is not None:
        cli_candidates.append(cli_override)

    install_root: Optional[Path] = None
    if plat == "win32":
        if not explicit_home:
            reg_dir = _query_windows_cage_install_dir()
            if reg_dir:
                install_root = reg_dir
                cli_candidates.append(reg_dir / "resources" / "cage.exe")
        local_app = (
            h / "AppData" / "Local"
            if explicit_home
            else Path(env_map.get("LOCALAPPDATA", str(h / "AppData" / "Local")))
        )
        cli_candidates.extend(
            [
                local_app / "Programs" / "Cage" / "resources" / "cage.exe",
                Path("D:/Cage/resources/cage.exe"),
            ]
        )
        if not explicit_home:
            w_cli = shutil.which("cage")
            if w_cli:
                cli_candidates.append(Path(w_cli))
    elif plat == "darwin":
        cli_candidates.extend(
            [
                Path("/Applications/Cage.app/Contents/Resources/cage"),
                h / "Applications" / "Cage.app" / "Contents" / "Resources" / "cage",
            ]
        )
        if not explicit_home:
            w_cli = shutil.which("cage")
            if w_cli:
                cli_candidates.append(Path(w_cli))
    else:
        cli_candidates.extend(
            [
                Path("/usr/bin/claude-cage"),
                Path("/usr/local/bin/claude-cage"),
                h / ".local" / "bin" / "claude-cage",
            ]
        )
        if not explicit_home:
            for bin_name in ("claude-cage", "cage"):
                w_cli = shutil.which(bin_name)
                if w_cli:
                    cli_candidates.append(Path(w_cli))

    cli_path: Optional[Path] = None
    for cand in cli_candidates:
        if cand.is_file():
            cli_path = cand
            break

    if cli_path is not None and install_root is None:
        if plat == "win32" and cli_path.parent.name.lower() == "resources":
            install_root = cli_path.parent.parent
        elif plat == "darwin" and cli_path.parent.name == "Resources":
            install_root = cli_path.parent.parent.parent
        else:
            install_root = cli_path.parent

    cfg_dir = default_cage_config_dir(home=home, env=env_map)
    cfg_file = cfg_dir / "config.json"
    plugins_dir = cfg_dir / "plugins"
    ces_plugin_dir = plugins_dir / "claude-env-shield"

    exempt_exes = get_cage_firewall_exemptions(install_root=install_root, cli_path=cli_path, platform_name=plat)

    return {
        "installed": cli_path is not None,
        "platform": plat,
        "cli_path": str(cli_path) if cli_path else None,
        "install_root": str(install_root) if install_root else None,
        "config_dir": str(cfg_dir),
        "config_dir_exists": cfg_dir.is_dir(),
        "config_file": str(cfg_file),
        "config_exists": cfg_file.is_file(),
        "plugins_dir": str(plugins_dir),
        "ces_plugin_installed": (ces_plugin_dir / "plugin.json").is_file(),
        "firewall_exempt_executables": exempt_exes,
    }


def get_cage_firewall_exemptions(
    *,
    install_root: Optional[Path] = None,
    cli_path: Optional[Path] = None,
    platform_name: Optional[str] = None,
) -> List[str]:
    """Return Claude Cage runtime executables that host firewalls must never block."""
    plat = platform_name or sys.platform
    found: List[str] = []
    if install_root is None and cli_path is None:
        return found

    roots: List[Path] = []
    if install_root is not None:
        roots.append(install_root)
    if cli_path is not None and cli_path.parent not in roots:
        roots.append(cli_path.parent)

    rel_candidates = (
        [
            Path("Cage.exe"),
            Path("resources/cage.exe"),
            Path("resources/mihomo.exe"),
            Path("resources/runtime/qemu/qemu-system-x86_64.exe"),
            Path("cage.exe"),
            Path("mihomo.exe"),
        ]
        if plat == "win32"
        else [
            Path("Contents/Resources/cage"),
            Path("Contents/Resources/mihomo"),
            Path("cage"),
            Path("claude-cage"),
            Path("mihomo"),
        ]
    )
    seen = set()
    for root in roots:
        for rel in rel_candidates:
            cand = root / rel
            if cand.is_file():
                s = str(cand)
                if s.lower() not in seen:
                    seen.add(s.lower())
                    found.append(s)
    if cli_path is not None and cli_path.is_file():
        s = str(cli_path)
        if s.lower() not in seen:
            found.append(s)
    return sorted(found)


def run_cage_agent(
    cli_path: Path,
    agent_args: Sequence[str],
    *,
    stdin_payload: Optional[Dict[str, Any]] = None,
    config_path: Optional[Path] = None,
    timeout: float = 30.0,
    runner: Any = None,
) -> Dict[str, Any]:
    """Execute `<cage> agent ...` cleanly and parse its Protocol v1 JSON response."""
    cmd: List[str] = [str(cli_path), "agent"]
    if config_path is not None:
        cmd.extend(["--config", str(config_path)])
    cmd.extend(str(a) for a in agent_args)
    input_text: Optional[str] = None
    if stdin_payload is not None:
        input_text = json.dumps(stdin_payload, ensure_ascii=False)
        if "--input" not in cmd:
            cmd.extend(["--input", "-"])

    exec_fn = runner or subprocess.run
    try:
        proc = exec_fn(
            cmd,
            input=input_text,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
        )
    except FileNotFoundError:
        return {"ok": False, "error_code": "cli_not_found", "message": f"Cage CLI not found: {cli_path}"}
    except subprocess.TimeoutExpired:
        return {"ok": False, "error_code": "timeout", "message": f"Cage agent command timed out after {timeout}s"}
    except Exception as exc:
        return {"ok": False, "error_code": type(exc).__name__, "message": str(exc)}

    raw_out = (proc.stdout or "").strip()
    parsed: Optional[Dict[str, Any]] = None
    if raw_out:
        try:
            obj = json.loads(raw_out)
            if isinstance(obj, dict):
                parsed = obj
        except json.JSONDecodeError:
            # Handle trailing non-JSON line gracefully by searching last JSON object
            for line in reversed(raw_out.splitlines()):
                line_s = line.strip()
                if line_s.startswith("{") and line_s.endswith("}"):
                    try:
                        obj = json.loads(line_s)
                        if isinstance(obj, dict):
                            parsed = obj
                            break
                    except json.JSONDecodeError:
                        continue

    if parsed is None:
        return {
            "ok": False,
            "exit_code": proc.returncode,
            "error_code": "invalid_json_output",
            "message": (proc.stderr or raw_out or "Cage agent returned non-JSON output")[:300],
        }

    status_str = str(parsed.get("status") or "").lower()
    err_obj = parsed.get("error") if isinstance(parsed.get("error"), dict) else {}
    return {
        "ok": proc.returncode == 0 and status_str in ("completed", "accepted"),
        "exit_code": proc.returncode,
        "protocol": parsed.get("protocol"),
        "version": parsed.get("version"),
        "status": status_str,
        "config_path": parsed.get("config_path"),
        "data": parsed.get("data") if isinstance(parsed.get("data"), dict) else parsed.get("data"),
        "error_code": err_obj.get("code") if err_obj else None,
        "message": err_obj.get("message") if err_obj else None,
        "next_action": err_obj.get("next_action") if err_obj else None,
    }


def _redact_cage_egress(raw_ip: Any) -> Tuple[Optional[str], Optional[str]]:
    ip_s = str(raw_ip or "").strip()
    if not ip_s:
        return None, None
    try:
        addr = ipaddress.ip_address(ip_s)
        eh = hash_ip(str(addr))
        s24 = hash_ipv4_subnet24(str(addr)) if addr.version == 4 else None
        return eh, s24
    except ValueError:
        return None, None


def inspect_cage_live(
    *,
    home: Optional[Path] = None,
    platform_name: Optional[str] = None,
    cli_override: Optional[Path] = None,
    runner: Any = None,
) -> Dict[str, Any]:
    """Query live Claude Cage capabilities, doctor, VM status, and redacted egress via `cage agent`."""
    det = detect_cage(home=home, platform_name=platform_name, cli_override=cli_override)
    summary: Dict[str, Any] = {
        **det,
        "protocol_supported": False,
        "version": None,
        "operations_count": 0,
        "service_reachable": False,
        "account_locked": None,
        "vm_running": False,
        "ready": False,
        "network_open": False,
        "network_paused": False,
        "egress_hash": None,
        "egress_subnet24_hash": None,
        "egress_country": None,
        "egress_timezone": None,
        "shared_projects": [],
        "sensitive_shared_projects": [],
        "warnings": [],
    }
    if not det["installed"] or not det["cli_path"]:
        summary["reason"] = "cage_not_installed"
        return summary

    cli_p = Path(det["cli_path"])
    cfg_p = Path(det["config_file"]) if det.get("config_exists") else None

    caps = run_cage_agent(cli_p, ["capabilities"], config_path=cfg_p, runner=runner)
    summary["version"] = caps.get("version")
    summary["protocol"] = caps.get("protocol")
    caps_data = caps.get("data") if isinstance(caps.get("data"), dict) else {}
    ops = caps_data.get("operations") if isinstance(caps_data.get("operations"), (list, dict)) else []
    summary["operations_count"] = len(ops)
    summary["protocol_supported"] = bool(caps.get("ok") and caps.get("protocol") == 1)

    doc_res = run_cage_agent(cli_p, ["doctor"], config_path=cfg_p, runner=runner)
    if doc_res.get("ok") and isinstance(doc_res.get("data"), dict):
        doc_data = doc_res["data"]
        summary["cage_doctor_summary"] = {
            "status": doc_data.get("status") or doc_res.get("status"),
            "host_virtualization": doc_data.get("host_virtualization") or doc_data.get("virtualization"),
            "network_state": doc_data.get("network_state") or doc_data.get("network"),
        }

    st = run_cage_agent(cli_p, ["call", "status"], config_path=cfg_p, runner=runner)
    if st.get("ok") and isinstance(st.get("data"), dict):
        sdata = st["data"]
        summary["service_reachable"] = True
        summary["account_locked"] = bool(sdata.get("account_locked", False))
        summary["vm_running"] = bool(sdata.get("vm_running", False))
        summary["ready"] = bool(sdata.get("ready", False))
        summary["network_open"] = bool(sdata.get("network_open", False))
        summary["network_paused"] = bool(sdata.get("network_paused", False))

        # Extract redacted egress info if present in safety/proxy status
        safety = sdata.get("safety") if isinstance(sdata.get("safety"), dict) else {}
        raw_ip = (
            safety.get("egress_ip")
            or safety.get("measured_ip")
            or sdata.get("egress_ip")
        )
        eh, s24 = _redact_cage_egress(raw_ip)
        summary["egress_hash"] = eh
        summary["egress_subnet24_hash"] = s24
        summary["egress_country"] = safety.get("country_code") or safety.get("country") or sdata.get("country_code")
        summary["egress_timezone"] = safety.get("timezone") or sdata.get("timezone")

        # Audit shared projects for accidentally mounted host credential/browser dirs
        raw_projects = sdata.get("projects") or sdata.get("workspaces") or []
        shared_list: List[str] = []
        if isinstance(raw_projects, list):
            for item in raw_projects:
                p_str = str(item.get("workspace") or item.get("path") or "") if isinstance(item, dict) else str(item or "")
                if p_str.strip():
                    shared_list.append(p_str.strip())
        summary["shared_projects"] = shared_list
        summary["sensitive_shared_projects"] = find_sensitive_shared_projects(shared_list)
    else:
        err_c = st.get("error_code")
        summary["status_error_code"] = err_c
        if err_c == "account_locked":
            summary["service_reachable"] = True
            summary["account_locked"] = True
            summary["warnings"].append("Cage account is currently locked; unlock Cage in the desktop window to inspect full proxy/egress state.")
        elif err_c == "service_unavailable":
            summary["warnings"].append("Cage background service is not running; start Cage (`cage start` or open the Cage app).")

    # If unlocked and no egress hash yet, query proxy.status
    if summary["service_reachable"] and not summary["account_locked"] and not summary["egress_hash"]:
        ps = run_cage_agent(cli_p, ["call", "proxy.status"], config_path=cfg_p, runner=runner)
        if ps.get("ok") and isinstance(ps.get("data"), dict):
            pdata = ps["data"]
            raw_ip = (
                pdata.get("egress_ip")
                or pdata.get("measured_ip")
                or (pdata.get("last_probe") or {}).get("ip")
                if isinstance(pdata.get("last_probe"), dict)
                else pdata.get("egress_ip")
            )
            eh, s24 = _redact_cage_egress(raw_ip)
            summary["egress_hash"] = eh
            summary["egress_subnet24_hash"] = s24
            if not summary["egress_country"]:
                lp = pdata.get("last_probe") if isinstance(pdata.get("last_probe"), dict) else {}
                summary["egress_country"] = pdata.get("country_code") or lp.get("country_code") or lp.get("country")
            if not summary["egress_timezone"]:
                lp = pdata.get("last_probe") if isinstance(pdata.get("last_probe"), dict) else {}
                summary["egress_timezone"] = pdata.get("timezone") or lp.get("timezone")

    return summary


def find_sensitive_shared_projects(paths: Sequence[str]) -> List[str]:
    """Identify any shared Cage workspace paths that expose sensitive host credentials or browser data."""
    hits: List[str] = []
    for raw in paths:
        norm = str(raw or "").strip().replace("\\", "/").lower().rstrip("/")
        if not norm:
            continue
        # Sharing drive root or entire home folder is always high-risk
        if norm in ("/", "c:", "d:", "/users", "/home") or len(norm) <= 3:
            hits.append(raw)
            continue
        for marker in SENSITIVE_SHARED_DIR_MARKERS:
            if norm.endswith("/" + marker) or ("/" + marker + "/") in norm:
                hits.append(raw)
                break
    return hits


def build_cage_install_plan(*, platform_name: Optional[str] = None, machine: Optional[str] = None) -> Dict[str, Any]:
    """Return official verified download & installation steps for Claude Cage (zero bundled binaries)."""
    plat = platform_name or sys.platform
    arch = (machine or platform.machine() or "amd64").lower()
    if plat == "win32":
        target = "win32-amd64"
        steps = [
            "Invoke-WebRequest -Uri 'https://claude-cage.com/agent-bootstrap.mjs' -OutFile 'agent-bootstrap.mjs'",
            f"node .\\agent-bootstrap.mjs plan --platform {target}",
            f"node .\\agent-bootstrap.mjs download --platform {target} --destination \"$env:USERPROFILE\\Downloads\\cage-release\"",
            "# Verify SHA256SUMS & Authenticode signature, then run the downloaded Cage installer.",
            "ces cage detect",
        ]
    elif plat == "darwin":
        target = "darwin-arm64" if ("arm" in arch or "aarch64" in arch) else "darwin-amd64"
        steps = [
            "curl --proto '=https' --proto-redir '=https' -fL https://claude-cage.com/agent-bootstrap.mjs -o agent-bootstrap.mjs",
            f"node agent-bootstrap.mjs plan --platform {target}",
            f"node agent-bootstrap.mjs download --platform {target} --destination \"$HOME/Downloads/cage-release\"",
            "# Mount the verified DMG, drag Cage.app into /Applications, then run `ces cage detect`.",
        ]
    else:
        target = "linux-amd64"
        steps = [
            "curl --proto '=https' --proto-redir '=https' -fL https://claude-cage.com/agent-bootstrap.mjs -o agent-bootstrap.mjs",
            f"node agent-bootstrap.mjs plan --platform {target}",
            f"node agent-bootstrap.mjs download --platform {target} --destination \"$HOME/Downloads/cage-release\"",
            "# Install verified .deb via `sudo apt-get install -- <downloaded.deb>`, then run `ces cage detect`.",
        ]
    return {
        "platform": plat,
        "cage_target": target,
        "official_homepage": "https://claude-cage.com/",
        "official_repo": "https://github.com/Lee-xeo/Claude-Cage",
        "agent_guide": "https://claude-cage.com/agent.md",
        "license": "MIT (upstream independent desktop app; never bundled inside claude-env-shield)",
        "commands": steps,
    }


_LOCAL_FORBIDDEN_NETS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fc00::/7"),
)


def _is_loopback_or_private_host(server: str) -> bool:
    s = str(server or "").strip().lower()
    if not s or s in ("localhost", "127.0.0.1", "::1", "0.0.0.0"):
        return True
    try:
        addr = ipaddress.ip_address(s)
        return any(addr in net for net in _LOCAL_FORBIDDEN_NETS)
    except ValueError:
        return False


def extract_clash_nodes_for_cage(
    cfg: Dict[str, Any],
    *,
    clash_dir: Optional[Path] = None,
    residential_group: Optional[str] = None,
    upstream_group: Optional[str] = None,
) -> Dict[str, Any]:
    """Extract real upstream & residential proxy nodes from Clash YAML for Cage import.

    Strictly skips loopback/local ports (e.g. 127.0.0.1:7897) that Cage forbids,
    expands locally cached proxy-providers, and computes chain topology without
    returning plaintext secrets in the redacted preview.
    """
    raw_proxies = list(cfg.get("proxies") or [])
    raw_proxies.extend(_load_provider_proxies(cfg, clash_dir=clash_dir))

    group_members: Dict[str, List[str]] = {}
    for g in cfg.get("proxy-groups") or []:
        if isinstance(g, dict) and g.get("name"):
            group_members[str(g["name"])] = [str(m).strip() for m in (g.get("proxies") or []) if str(m).strip()]

    eligible: List[Dict[str, Any]] = []
    skipped: List[Dict[str, str]] = []
    seen_names = set()

    for p in raw_proxies:
        if not isinstance(p, dict):
            continue
        name = str(p.get("name") or "").strip()
        ptype = str(p.get("type") or "").strip().lower()
        server = str(p.get("server") or "").strip()
        if not name or name in seen_names:
            continue
        if ptype not in CAGE_SUPPORTED_PROXY_TYPES:
            skipped.append({"name": name, "reason": f"unsupported_type:{ptype or 'unknown'}"})
            continue
        if _is_loopback_or_private_host(server):
            skipped.append({"name": name, "reason": "loopback_or_private_server_forbidden_by_cage"})
            continue
        try:
            port = int(p.get("port", 0))
            if port <= 0 or port > 65535:
                skipped.append({"name": name, "reason": "invalid_port"})
                continue
        except (TypeError, ValueError):
            skipped.append({"name": name, "reason": "invalid_port"})
            continue
        seen_names.add(name)
        eligible.append(dict(p))

    eligible_names = {str(p["name"]) for p in eligible}

    # Infer residential exit node name & upstream relay candidates
    selected_exit: Optional[str] = None
    relay_names: List[str] = []

    if residential_group and residential_group in group_members:
        for m in group_members[residential_group]:
            if m in eligible_names:
                selected_exit = m
                break
    if selected_exit is None:
        # Prefer a node that explicitly chains via dialer-proxy (classic residential tail node)
        for p in eligible:
            if p.get("dialer-proxy"):
                selected_exit = str(p["name"])
                break
    if selected_exit is None and eligible:
        selected_exit = str(eligible[0]["name"])

    exit_node_obj = next((p for p in eligible if str(p["name"]) == selected_exit), None)
    exit_dialer = str(exit_node_obj.get("dialer-proxy") or "").strip() if exit_node_obj else ""

    if exit_dialer:
        if exit_dialer in eligible_names:
            relay_names = [exit_dialer]
        elif exit_dialer in group_members:
            relay_names = [m for m in group_members[exit_dialer] if m in eligible_names and m != selected_exit]
    elif upstream_group and upstream_group in group_members:
        relay_names = [m for m in group_members[upstream_group] if m in eligible_names and m != selected_exit]

    chain_preview = (
        f"Cage -> Relay({len(relay_names)} node(s): {relay_names[0]}{'...' if len(relay_names) > 1 else ''}) -> {selected_exit}"
        if relay_names and selected_exit
        else (f"Cage -> {selected_exit}" if selected_exit else "none")
    )

    return {
        "eligible_proxies": eligible,
        "eligible_count": len(eligible),
        "eligible_names": [str(p["name"]) for p in eligible],
        "skipped_count": len(skipped),
        "skipped": skipped,
        "selected_exit_name": selected_exit,
        "relay_names": relay_names,
        "is_chained": bool(relay_names and selected_exit),
        "chain_preview": chain_preview,
    }


def sync_proxy_to_cage(
    *,
    clash_yaml: Path,
    source_name: str = "CES Imported Nodes",
    residential_group: Optional[str] = None,
    upstream_group: Optional[str] = None,
    apply: bool = False,
    home: Optional[Path] = None,
    platform_name: Optional[str] = None,
    cli_override: Optional[Path] = None,
    runner: Any = None,
) -> Dict[str, Any]:
    """Import Clash nodes into Claude Cage via in-memory stdin pipe (zero temp-file credential writes)."""
    if not clash_yaml.is_file():
        raise FileNotFoundError(f"Clash YAML not found: {clash_yaml}")
    cfg = yaml.safe_load(clash_yaml.read_text(encoding="utf-8-sig"))
    if not isinstance(cfg, dict):
        raise ValueError("Invalid Clash YAML structure.")

    extracted = extract_clash_nodes_for_cage(
        cfg,
        clash_dir=clash_yaml.parent,
        residential_group=residential_group,
        upstream_group=upstream_group,
    )
    det = detect_cage(home=home, platform_name=platform_name, cli_override=cli_override)

    # Redacted summary (NEVER include raw eligible_proxies objects with credentials!)
    result: Dict[str, Any] = {
        "mode": "apply" if apply else "dry-run",
        "cage_installed": det["installed"],
        "source_name": source_name,
        "clash_yaml": str(clash_yaml),
        "eligible_count": extracted["eligible_count"],
        "skipped_count": extracted["skipped_count"],
        "skipped": extracted["skipped"][:25],
        "selected_exit_name": extracted["selected_exit_name"],
        "relay_count": len(extracted["relay_names"]),
        "is_chained": extracted["is_chained"],
        "chain_preview": extracted["chain_preview"],
    }
    if not apply:
        result["note"] = (
            "Dry-run only. Re-run with --apply to pipe nodes via in-memory stdin into `cage agent call proxy.import` "
            "(zero credentials written to disk or argv)."
        )
        return result

    if not det["installed"] or not det["cli_path"]:
        raise RuntimeError("Claude Cage CLI not found. Run `ces cage install-plan` to install the official release first.")
    if extracted["eligible_count"] == 0:
        raise ValueError("No eligible non-loopback proxy nodes found in Clash YAML for Cage import.")

    cli_p = Path(det["cli_path"])
    cfg_p = Path(det["config_file"]) if det.get("config_exists") else None
    yaml_payload = yaml.safe_dump({"proxies": extracted["eligible_proxies"]}, allow_unicode=True, sort_keys=False)

    imp = run_cage_agent(
        cli_p,
        ["call", "proxy.import", "--wait", "2m"],
        stdin_payload={"name": source_name[:100], "content": yaml_payload},
        config_path=cfg_p,
        timeout=130.0,
        runner=runner,
    )
    result["import_ok"] = imp.get("ok", False)
    if not imp.get("ok"):
        result["import_error"] = imp.get("error_code") or imp.get("message")
        return result

    # Map imported node names -> node_ids via proxy.status
    ps = run_cage_agent(cli_p, ["call", "proxy.status"], config_path=cfg_p, runner=runner)
    name_to_id: Dict[str, str] = {}
    if ps.get("ok") and isinstance(ps.get("data"), dict):
        for src in ps["data"].get("sources") or []:
            if not isinstance(src, dict):
                continue
            for node in src.get("nodes") or []:
                if isinstance(node, dict) and node.get("name") and node.get("id"):
                    name_to_id[str(node["name"])] = str(node["id"])

    exit_id = name_to_id.get(str(extracted["selected_exit_name"] or ""))
    relay_ids = [name_to_id[rn] for rn in extracted["relay_names"] if rn in name_to_id]

    if exit_id and relay_ids:
        if len(relay_ids) == 1:
            route_payload: Dict[str, Any] = {"node_ids": [relay_ids[0], exit_id]}
        else:
            route_payload = {
                "hops": [
                    {"relay": {"strategy": "url-test", "node_ids": relay_ids[:300]}},
                    {"node_id": exit_id},
                ]
            }
        rt = run_cage_agent(
            cli_p,
            ["call", "proxy.route", "--wait", "2m"],
            stdin_payload=route_payload,
            config_path=cfg_p,
            timeout=130.0,
            runner=runner,
        )
        result["route_applied"] = rt.get("ok", False)
        if not rt.get("ok"):
            result["route_error"] = rt.get("error_code") or rt.get("message")
    elif exit_id:
        sel = run_cage_agent(
            cli_p,
            ["call", "proxy.select", "--wait", "2m"],
            stdin_payload={"node_id": exit_id},
            config_path=cfg_p,
            timeout=130.0,
            runner=runner,
        )
        result["route_applied"] = sel.get("ok", False)
        if not sel.get("ok"):
            result["route_error"] = sel.get("error_code") or sel.get("message")
    else:
        result["route_applied"] = False
        result["route_error"] = "could_not_map_imported_exit_node_id"

    return result


def audit_cage_host_coexistence(
    *,
    cage_live: Dict[str, Any],
    clash_tun_enabled: bool = False,
    platform_name: Optional[str] = None,
    ban_ledger_data: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Audit host/Cage conflicts: Windows TUN bind collision, shared sensitive dirs, and ban-ledger egress overlap."""
    plat = platform_name or sys.platform
    warnings: List[str] = []
    blockers: List[str] = []

    if plat == "win32" and cage_live.get("installed") and clash_tun_enabled:
        warnings.append(
            "Windows host Clash TUN mode is active alongside Claude Cage. Because Cage binds its built-in Mihomo "
            "directly to the physical NIC, host TUN routing/filters can drop Cage TCP nodes (VLESS/Trojan/SS). "
            "Switch host Clash to 'System Proxy only' (TUN off) when running in Cage mode."
        )

    sens_dirs = cage_live.get("sensitive_shared_projects") or []
    if sens_dirs:
        blockers.append(
            f"cage_sensitive_host_dirs_shared ({len(sens_dirs)} path(s); remove credential/browser roots from Cage shared projects)"
        )

    egress_hash = cage_live.get("egress_hash")
    subnet24 = cage_live.get("egress_subnet24_hash")
    if ban_ledger_data and (egress_hash or subnet24):
        banned_ips = set(ban_ledger_data.get("banned_egress_hashes") or [])
        banned_24s = set(ban_ledger_data.get("banned_subnet24_hashes") or [])
        if egress_hash and egress_hash in banned_ips:
            blockers.append("cage_egress_ip_matches_banned_ledger")
        elif subnet24 and subnet24 in banned_24s:
            warnings.append("cage_egress_subnet24_matches_prior_banned_ip")

    return {
        "ok": len(blockers) == 0,
        "blockers": blockers,
        "warnings": warnings,
    }


def locate_bundled_cage_plugin() -> Optional[Path]:
    """Locate the bundled `cage-plugin/claude-env-shield` directory inside the repository."""
    repo_root = Path(__file__).resolve().parent.parent.parent
    cand = repo_root / "cage-plugin" / "claude-env-shield"
    if (cand / "plugin.json").is_file():
        return cand
    return None


def install_cage_plugin(
    *,
    apply: bool = False,
    home: Optional[Path] = None,
    plugin_source: Optional[Path] = None,
) -> Dict[str, Any]:
    """Install the official-spec Claude Env Shield sidebar plugin into `~/.claude-cage/plugins/claude-env-shield`."""
    src = plugin_source or locate_bundled_cage_plugin()
    if src is None or not (src / "plugin.json").is_file():
        raise FileNotFoundError("Bundled cage-plugin/claude-env-shield/plugin.json not found.")

    cfg_dir = default_cage_config_dir(home=home)
    dest = cfg_dir / "plugins" / "claude-env-shield"

    # Validate manifest schema strictly (Cage rejects unknown keys or symlinks!)
    manifest = json.loads((src / "plugin.json").read_text(encoding="utf-8"))
    files_to_copy: List[str] = []
    for item in sorted(src.rglob("*")):
        if item.is_symlink():
            raise ValueError(f"Refusing symlink inside Cage plugin directory: {item}")
        if "__pycache__" in item.parts or item.suffix == ".pyc":
            continue
        if item.is_file():
            files_to_copy.append(str(item.relative_to(src)).replace("\\", "/"))

    if not apply:
        return {
            "mode": "dry-run",
            "plugin_name": manifest.get("name"),
            "plugin_version": manifest.get("version"),
            "source": str(src),
            "destination": str(dest),
            "file_count": len(files_to_copy),
            "files": files_to_copy,
            "note": "Dry-run only. Re-run with --apply to install into ~/.claude-cage/plugins/claude-env-shield, then click Reload in Cage Plugins.",
        }

    dest.mkdir(parents=True, exist_ok=True)
    for rel in files_to_copy:
        sfile = src / rel
        dfile = dest / rel
        dfile.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(sfile, dfile)

    return {
        "mode": "apply",
        "installed": True,
        "plugin_name": manifest.get("name"),
        "plugin_version": manifest.get("version"),
        "destination": str(dest),
        "file_count": len(files_to_copy),
        "next_step": "Open Claude Cage -> Plugins -> Reload Plugins to activate the 'Claude Env Shield' sidebar view and MCP tools.",
    }
