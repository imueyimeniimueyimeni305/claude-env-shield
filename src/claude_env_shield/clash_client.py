"""Read-only & controlled Clash / Mihomo API client (Windows Named Pipe + HTTP).

Never logs or returns the controller bearer secret.
"""

from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple
import urllib.parse

import yaml


class _PipeWrapper:
    """Adapt an opened Windows named pipe file object for http.client.HTTPResponse."""

    def __init__(self, file_obj: Any) -> None:
        self._file = file_obj

    def makefile(self, *args: Any, **kwargs: Any) -> Any:
        return self._file


def default_clash_verge_dir(home: Optional[Path] = None, platform_name: Optional[str] = None) -> Path:
    """Return the active Clash/Mihomo configuration directory (honoring CES_CLASH_DIR & multi-client discovery)."""
    env_dir = (os.environ.get("CES_CLASH_DIR") or "").strip()
    if env_dir and home is None:
        return Path(env_dir)

    from .discovery import candidate_proxy_client_dirs

    cands = candidate_proxy_client_dirs(home=home, platform_name=platform_name)
    for _, cdir, yaml_names in cands:
        if cdir.is_dir() and any((cdir / y).is_file() for y in yaml_names):
            return cdir
    return cands[0][1]


def load_yaml_file(path: Path, *, allow_empty: bool = False) -> Dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8-sig"))
    if data is None and allow_empty:
        return {}
    if not isinstance(data, dict):
        raise ValueError(f"Expected YAML mapping in {path.name}")
    return data


def discover_live_windows_mihomo_pipes() -> List[str]:
    """Enumerate active local Windows Named Pipes belonging to Clash Verge / Mihomo controllers.

    Prioritizes Clash Verge Rev Service Mode (`verge-mihomo-production-*`) over stale sidecar
    pipes so `live_core` inspection and hot-reload succeed even when `clash-verge.yaml` retains
    an older `sidecar-release-*` pipe path.
    """
    if sys.platform != "win32":
        return []
    try:
        names = os.listdir(r"\\.\pipe")
    except OSError:
        return []
    matches: List[str] = []
    for name in names:
        low = name.lower()
        if not any(tok in low for tok in ("verge-mihomo", "mihomo", "clash-verge", "clash_verge")):
            continue
        if any(skip in low for skip in ("log", "ipc", "event", "mutex")):
            continue
        matches.append(r"\\.\pipe\\" + name)

    def _priority(pipe_str: str) -> tuple[int, str]:
        low = pipe_str.lower()
        if "verge-mihomo-production" in low:
            return (0, low)
        if "verge-mihomo" in low and "sidecar" not in low:
            return (1, low)
        if "verge-mihomo" in low:
            return (2, low)
        if "mihomo" in low:
            return (3, low)
        return (4, low)

    return sorted(set(matches), key=_priority)


def discover_live_unix_mihomo_sockets(extra_dirs: Sequence[Path] = ()) -> List[str]:
    """Enumerate active local Unix domain sockets belonging to Clash Verge / Mihomo controllers.

    macOS / Linux counterpart to `discover_live_windows_mihomo_pipes()`: prevents false
    `live_core_unreachable` (-12) when `clash-verge.yaml` retains a stale socket path while
    Clash Verge Rev / Mihomo Service Mode is listening on a live socket under `/tmp/verge`,
    `/tmp`, `/var/tmp`, `$TMPDIR`, or the client config directory.
    """
    if sys.platform == "win32":
        return []
    scan_dirs: List[Path] = [
        Path("/tmp/verge"),
        Path("/tmp"),
        Path("/var/tmp/verge"),
        Path("/var/tmp"),
        Path("/run"),
    ]
    tmp_env = (os.environ.get("TMPDIR") or "").strip()
    if tmp_env:
        scan_dirs.append(Path(tmp_env))
        scan_dirs.append(Path(tmp_env) / "verge")
    for d in extra_dirs:
        if d is not None:
            scan_dirs.append(Path(d))

    seen_dirs: set[str] = set()
    matches: List[str] = []
    for d in scan_dirs:
        dkey = str(d)
        if dkey in seen_dirs:
            continue
        seen_dirs.add(dkey)
        try:
            if not d.is_dir():
                continue
            entries = list(d.iterdir())
        except OSError:
            continue
        for entry in entries:
            low = entry.name.lower()
            if not any(tok in low for tok in ("verge-mihomo", "mihomo", "clash-verge", "clash_verge", "clash-meta", "flclash", "clash")):
                continue
            if any(skip in low for skip in ("log", "event", "mutex", "lock")):
                continue
            try:
                st = entry.stat()
                if stat.S_ISSOCK(st.st_mode):
                    matches.append(str(entry))
            except OSError:
                continue

    def _priority(sock_str: str) -> tuple[int, str]:
        low = Path(sock_str).name.lower()
        if "verge-mihomo-production" in low:
            return (0, sock_str)
        if "verge-mihomo" in low and "sidecar" not in low:
            return (1, sock_str)
        if "verge-mihomo" in low:
            return (2, sock_str)
        if "mihomo" in low:
            return (3, sock_str)
        if "clash-verge" in low or "clash_verge" in low:
            return (4, sock_str)
        return (5, sock_str)

    return sorted(set(matches), key=_priority)


def _evaluate_windows_tun_live_health(live_data: Dict[str, Any]) -> Dict[str, Any]:
    """Evaluate live Windows Find-NetRoute / Get-NetNeighbor TUN routing health.

    Catches the subtle Windows failure mode where `route print -4` still shows a TUN
    route, yet Wintun's gateway (`198.18.0.2`) went `Unreachable` (NUD) or `Meta 0.0.0.0/0`
    degraded to `Probe`/`Dead` (often triggered when Windows Public firewall drops Mihomo
    `stack: mixed` local TUN TCP with WFP Event ID 5157), causing Fake-IP `198.18.0.161`
    to fail over to the physical NIC.
    """
    tun_alias = str(live_data.get("tun_alias") or "").strip()
    tun_idx = live_data.get("tun_ifindex")
    fake_alias = str(live_data.get("fake_ip_probe_iface") or "").strip()
    fake_idx = live_data.get("fake_ip_probe_ifindex")
    fake_nh = str(live_data.get("fake_ip_probe_nexthop") or "").strip()
    fake_state = str(live_data.get("fake_ip_probe_state") or "").strip()
    def_alias = str(live_data.get("default_probe_iface") or "").strip()
    def_state = str(live_data.get("default_probe_state") or "").strip()
    tun_def_state = str(live_data.get("tun_default_route_state") or "").strip()
    nb_state = str(live_data.get("tun_neighbor_state") or "").strip()

    def _looks_like_tun(alias: str, idx: Any, nexthop: str) -> bool:
        if tun_idx is not None and idx is not None and int(idx) == int(tun_idx):
            return True
        if tun_alias and alias and alias.lower() == tun_alias.lower():
            return True
        low = alias.lower()
        if any(low.startswith(pref) for pref in ("meta", "mihomo", "flclash", "clash")):
            return True
        if nexthop.startswith("198.18.") or nexthop.startswith("198.19."):
            return True
        return False

    fake_routed_to_tun: Optional[bool] = None
    if fake_alias or fake_idx is not None or fake_nh:
        fake_routed_to_tun = _looks_like_tun(fake_alias, fake_idx, fake_nh)

    degraded_reasons: List[str] = []
    if fake_routed_to_tun is False:
        degraded_reasons.append(f"fake_ip_routed_to_non_tun:{fake_alias or 'unknown'}")
    if nb_state.lower() == "unreachable":
        degraded_reasons.append("tun_gateway_neighbor_unreachable")
    if tun_def_state.lower() in ("dead", "probe"):
        degraded_reasons.append(f"tun_default_route_{tun_def_state.lower()}")
    if fake_state.lower() in ("dead", "probe") and fake_routed_to_tun is True:
        degraded_reasons.append(f"fake_ip_route_{fake_state.lower()}")

    return {
        "live_checked": True,
        "tun_alias": tun_alias or None,
        "fake_ip_probe_iface": fake_alias or None,
        "fake_ip_routed_to_tun": fake_routed_to_tun,
        "default_probe_iface": def_alias or None,
        "default_probe_state": def_state or None,
        "tun_default_route_state": tun_def_state or None,
        "tun_neighbor_state": nb_state or None,
        "tun_route_degraded": len(degraded_reasons) > 0,
        "tun_degraded_reasons": degraded_reasons,
    }


def _inspect_windows_live_tun_health() -> Optional[Dict[str, Any]]:
    """Query live Windows Find-NetRoute, Get-NetRoute State, and Get-NetNeighbor on Wintun."""
    if sys.platform != "win32":
        return None
    ps_script = (
        "$OutputEncoding = [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false); "
        "$tun = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(Meta|Mihomo|FlClash|Clash)' } | Select-Object -First 1; "
        "if (-not $tun) { "
        "  $r15 = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '198.18.0.0/15' -ErrorAction SilentlyContinue | Select-Object -First 1; "
        "  if ($r15) { $tun = Get-NetAdapter -InterfaceIndex $r15.InterfaceIndex -ErrorAction SilentlyContinue | Select-Object -First 1 } "
        "}; "
        "$tunIdx = if ($tun) { [int]$tun.ifIndex } else { $null }; "
        "$tunAlias = if ($tun) { [string]$tun.Name } else { '' }; "
        "$frFake = Find-NetRoute -RemoteIPAddress '198.18.0.161' -ErrorAction SilentlyContinue | Where-Object { $_.PSObject.Properties['DestinationPrefix'] } | Select-Object -First 1; "
        "$frDef = Find-NetRoute -RemoteIPAddress '1.1.1.1' -ErrorAction SilentlyContinue | Where-Object { $_.PSObject.Properties['DestinationPrefix'] } | Select-Object -First 1; "
        "$nb = Get-NetNeighbor -AddressFamily IPv4 -IPAddress '198.18.0.2' -ErrorAction SilentlyContinue | Select-Object -First 1; "
        "$tunDef = if ($tunIdx -ne $null) { Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -InterfaceIndex $tunIdx -ErrorAction SilentlyContinue | Select-Object -First 1 } else { $null }; "
        "if (-not $tunDef -and $frDef -and $tunIdx -ne $null -and [int]$frDef.InterfaceIndex -eq $tunIdx) { $tunDef = $frDef }; "
        "$out = [ordered]@{ "
        "  tun_alias = $tunAlias; "
        "  tun_ifindex = $tunIdx; "
        "  fake_ip_probe_iface = if ($frFake) { [string]$frFake.InterfaceAlias } else { '' }; "
        "  fake_ip_probe_ifindex = if ($frFake) { [int]$frFake.InterfaceIndex } else { $null }; "
        "  fake_ip_probe_nexthop = if ($frFake) { [string]$frFake.NextHop } else { '' }; "
        "  fake_ip_probe_state = if ($frFake) { [string]$frFake.State } else { '' }; "
        "  default_probe_iface = if ($frDef) { [string]$frDef.InterfaceAlias } else { '' }; "
        "  default_probe_state = if ($frDef) { [string]$frDef.State } else { '' }; "
        "  tun_default_route_state = if ($tunDef) { [string]$tunDef.State } else { '' }; "
        "  tun_neighbor_state = if ($nb) { [string]$nb.State } else { '' } "
        "}; "
        "$out | ConvertTo-Json -Compress"
    )
    try:
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=6,
        )
        raw = (proc.stdout or "").strip()
        if proc.returncode == 0 and raw.startswith("{"):
            return _evaluate_windows_tun_live_health(json.loads(raw))
    except Exception:
        return None
    return None


def inspect_os_tun_route(platform_name: Optional[str] = None) -> Dict[str, Any]:
    """Read-only, zero-privilege inspection of the live OS kernel routing table for Clash TUN.

    Catches the classic macOS/Windows failure mode where `clash-verge.yaml` says `tun.enable: true`
    on disk while the OS kernel has NO active Clash TUN route (only HTTP System Proxy is working).
    """
    plat = platform_name or sys.platform
    if plat == "darwin":
        try:
            proc = subprocess.run(
                ["netstat", "-rn", "-f", "inet"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if proc.returncode != 0:
                return {"checked": False, "platform": plat, "reason": "netstat_failed"}
            fake_ip_if: Optional[str] = None
            split_if: Optional[str] = None
            for raw_ln in proc.stdout.splitlines():
                cols = raw_ln.split()
                if len(cols) < 2:
                    continue
                dest = cols[0]
                utun_hit = next((c for c in cols[1:] if re.fullmatch(r"utun\d+", c)), None)
                if not utun_hit:
                    continue
                if dest.startswith("198.18"):
                    fake_ip_if = utun_hit
                elif dest in ("0/1", "128.0/1", "default"):
                    split_if = split_if or utun_hit
            tun_if = fake_ip_if or split_if
            return {
                "checked": True,
                "platform": plat,
                "kernel_tun_route_active": bool(tun_if),
                "tun_interface": tun_if,
                "fake_ip_route_active": bool(fake_ip_if),
                "default_split_route_active": bool(split_if),
            }
        except Exception as exc:
            return {"checked": False, "platform": plat, "reason": type(exc).__name__}

    if plat.startswith("linux"):
        try:
            p1 = subprocess.run(
                ["ip", "-4", "route", "show", "198.18.0.0/15"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            p2 = subprocess.run(
                ["ip", "-4", "route", "show", "0.0.0.0/1"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if p1.returncode != 0 and p2.returncode != 0:
                return {"checked": False, "platform": plat, "reason": "ip_route_failed"}

            def _extract_dev(out: str) -> Optional[str]:
                for ln in out.splitlines():
                    toks = ln.split()
                    if "dev" in toks:
                        i = toks.index("dev")
                        if i + 1 < len(toks):
                            return toks[i + 1]
                return None

            fake_dev = _extract_dev(p1.stdout)
            split_dev = _extract_dev(p2.stdout)
            tun_dev = fake_dev or (
                split_dev
                if split_dev and re.match(r"^(Meta|Mihomo|FlClash|clash\d*|utun\d*|tun\d*)$", split_dev, re.I)
                else None
            )
            return {
                "checked": True,
                "platform": plat,
                "kernel_tun_route_active": bool(tun_dev),
                "tun_interface": tun_dev,
                "fake_ip_route_active": bool(fake_dev),
                "default_split_route_active": bool(split_dev),
            }
        except Exception as exc:
            return {"checked": False, "platform": plat, "reason": type(exc).__name__}

    if plat == "win32":
        try:
            proc = subprocess.run(
                ["route", "print", "-4"],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=5,
            )
            if proc.returncode != 0:
                return {"checked": False, "platform": plat, "reason": "route_print_failed"}
            has_fake_ip = False
            has_split_or_default_tun = False
            for ln in proc.stdout.splitlines():
                toks = ln.split()
                if len(toks) < 4:
                    continue
                dest, mask, gw, iface = toks[0], toks[1], toks[2], toks[3]
                if dest == "198.18.0.0" and mask in ("255.254.0.0", "255.255.0.0"):
                    has_fake_ip = True
                if (
                    (dest == "0.0.0.0" and mask in ("0.0.0.0", "128.0.0.0", "192.0.0.0", "224.0.0.0", "240.0.0.0"))
                    or (dest in ("128.0.0.0", "192.0.0.0") and mask in ("128.0.0.0", "192.0.0.0"))
                ) and (
                    iface.startswith("198.18.")
                    or iface.startswith("198.19.")
                    or gw.startswith("198.18.")
                    or gw.startswith("198.19.")
                ):
                    has_split_or_default_tun = True
                elif (
                    (gw.startswith("198.18.") or gw.startswith("198.19."))
                    and dest not in ("224.0.0.0", "255.255.255.255")
                ):
                    has_split_or_default_tun = True
            res: Dict[str, Any] = {
                "checked": True,
                "platform": plat,
                "kernel_tun_route_active": bool(has_fake_ip or has_split_or_default_tun),
                "fake_ip_route_active": has_fake_ip,
                "default_split_route_active": has_split_or_default_tun,
            }
            if sys.platform == "win32" and res["kernel_tun_route_active"]:
                live_win = _inspect_windows_live_tun_health()
                if isinstance(live_win, dict):
                    res.update(live_win)
            return res
        except Exception as exc:
            return {"checked": False, "platform": plat, "reason": type(exc).__name__}

    return {"checked": False, "platform": plat, "reason": "unsupported_platform"}


def _normalize_unix_socket_path(raw: Optional[str]) -> str:
    s = str(raw or "").strip()
    if s.lower().startswith("unix://"):
        s = s[7:]
    if s.startswith("~"):
        s = os.path.expanduser(s)
    return s


class ClashClient:
    """Minimal Mihomo / Clash controller client supporting Windows Named Pipe, Unix Domain Socket, and localhost HTTP."""

    def __init__(
        self,
        *,
        pipe_path: Optional[str] = None,
        unix_socket: Optional[str] = None,
        http_controller: Optional[str] = None,
        secret: str = "",
        timeout: float = 10.0,
        extra_socket_dirs: Sequence[Path] = (),
    ) -> None:
        self.pipe_path = (pipe_path or "").strip()
        self.unix_socket = _normalize_unix_socket_path(unix_socket)
        self.http_controller = (http_controller or "").strip()
        self._secret = str(secret or "")
        self.timeout = timeout
        self._extra_socket_dirs: Tuple[Path, ...] = tuple(Path(d) for d in extra_socket_dirs if d is not None)

    @classmethod
    def from_runtime_yaml(cls, runtime_yaml: Path) -> "ClashClient":
        cfg = load_yaml_file(runtime_yaml)
        pipe = str(cfg.get("external-controller-pipe") or "").strip()
        unix_sock = _normalize_unix_socket_path(cfg.get("external-controller-unix"))
        ctrl = str(cfg.get("external-controller") or "").strip()
        secret = str(cfg.get("secret") or "").strip()

        # Also inspect sibling config.yaml (Clash Verge Rev often stores external-controller / secret there
        # even when a user's JS override script rebuilds clash-verge.yaml without copying controller fields!)
        sibling_cfg_path = runtime_yaml.parent / "config.yaml"
        if sibling_cfg_path != runtime_yaml and sibling_cfg_path.is_file():
            try:
                scfg = load_yaml_file(sibling_cfg_path, allow_empty=True)
                if not pipe:
                    pipe = str(scfg.get("external-controller-pipe") or "").strip()
                if not unix_sock:
                    unix_sock = _normalize_unix_socket_path(scfg.get("external-controller-unix"))
                if not ctrl:
                    ctrl = str(scfg.get("external-controller") or "").strip()
                if not secret:
                    secret = str(scfg.get("secret") or "").strip()
            except Exception:
                pass

        # On macOS / Linux, if YAML lacks both unix_socket & HTTP controller, try live socket discovery
        if sys.platform != "win32" and not unix_sock and not ctrl:
            live_socks = discover_live_unix_mihomo_sockets(extra_dirs=[runtime_yaml.parent])
            if live_socks:
                unix_sock = live_socks[0]

        if not pipe and not unix_sock and not ctrl:
            raise ValueError(
                "Neither external-controller-pipe, external-controller-unix, nor external-controller is set in runtime config."
            )
        return cls(
            pipe_path=pipe,
            unix_socket=unix_sock,
            http_controller=ctrl,
            secret=secret,
            extra_socket_dirs=(runtime_yaml.parent,),
        )

    def request(
        self,
        method: str,
        path: str,
        payload: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        if self.pipe_path and sys.platform == "win32":
            try:
                return self._request_pipe(method, path, payload)
            except OSError:
                # Fallback-discover live Clash Verge Rev Service Mode pipe when YAML retains stale sidecar pipe.
                # Only retry other pipes on transport-level OSError: if a live pipe connects and returns an HTTP
                # 4xx/5xx RuntimeError (e.g. HTTP 400 SAFE_PATHS), keep self.pipe_path pinned to that live pipe
                # and propagate RuntimeError immediately so reload_config() can retry inline `{"payload": ...}`!
                orig_pipe = self.pipe_path
                for cand_pipe in discover_live_windows_mihomo_pipes():
                    if cand_pipe.lower() == orig_pipe.lower():
                        continue
                    try:
                        self.pipe_path = cand_pipe
                        return self._request_pipe(method, path, payload)
                    except OSError:
                        continue
                self.pipe_path = orig_pipe
                if not self.http_controller:
                    raise
        if self.unix_socket and sys.platform != "win32" and hasattr(socket, "AF_UNIX"):
            try:
                return self._request_unix(method, path, payload)
            except OSError:
                # Fallback-discover live macOS/Linux Clash Verge Rev / Mihomo Unix sockets when YAML retains stale path.
                # Propagate HTTP RuntimeErrors from a live socket so reload_config() can fall back to `{"payload": ...}`.
                orig_sock = self.unix_socket
                for cand_sock in discover_live_unix_mihomo_sockets(extra_dirs=self._extra_socket_dirs):
                    if cand_sock == orig_sock:
                        continue
                    try:
                        self.unix_socket = cand_sock
                        return self._request_unix(method, path, payload)
                    except OSError:
                        continue
                self.unix_socket = orig_sock
                if not self.http_controller:
                    raise
        if self.http_controller:
            return self._request_http(method, path, payload)
        raise RuntimeError("No usable Clash controller transport available on this platform.")

    @staticmethod
    def _format_http_error(status: int, raw: bytes, context: str) -> str:
        detail = ""
        if raw:
            txt = raw.decode("utf-8", errors="replace").strip()
            try:
                parsed = json.loads(txt)
                if isinstance(parsed, dict) and parsed.get("message"):
                    txt = str(parsed["message"])
            except Exception:
                pass
            # Mask IPv4 addresses before surfacing controller error text
            txt = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "[REDACTED_IP]", txt)
            txt = " ".join(txt.split())[:240]
            if txt:
                detail = f": {txt}"
        return f"{context} returned HTTP {status}{detail}"

    def _request_unix(
        self, method: str, path: str, payload: Optional[Dict[str, Any]]
    ) -> Dict[str, Any]:
        body = b"" if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = [
            f"{method} {path} HTTP/1.1",
            "Host: localhost",
            "Connection: close",
            "Content-Type: application/json",
            f"Content-Length: {len(body)}",
        ]
        if self._secret:
            headers.append(f"Authorization: Bearer {self._secret}")
        raw_req = ("\r\n".join(headers) + "\r\n\r\n").encode("utf-8") + body
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self.unix_socket)
            sock.sendall(raw_req)
            resp = http.client.HTTPResponse(sock)
            resp.begin()
            code = resp.status
            body_bytes = resp.read()
        finally:
            sock.close()
        if code >= 400:
            raise RuntimeError(self._format_http_error(code, body_bytes, f"Clash Unix socket controller ({method} {path})"))
        if not body_bytes.strip():
            return {}
        return json.loads(body_bytes.decode("utf-8", errors="replace"))

    def _request_pipe(
        self, method: str, path: str, payload: Optional[Dict[str, Any]]
    ) -> Dict[str, Any]:
        if not self.pipe_path.startswith("\\\\.\\pipe\\"):
            raise ValueError("Refusing non-local named pipe controller path.")
        body = b"" if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = [
            f"{method} {path} HTTP/1.1",
            "Host: localhost",
            "Connection: close",
            "Content-Type: application/json",
            f"Content-Length: {len(body)}",
        ]
        if self._secret:
            headers.append(f"Authorization: Bearer {self._secret}")
        raw_req = ("\r\n".join(headers) + "\r\n\r\n").encode("utf-8") + body
        with open(self.pipe_path, "r+b", buffering=0) as fh:
            view = memoryview(raw_req)
            while view:
                written = fh.write(view)
                if not written:
                    raise RuntimeError("Named pipe controller write failed.")
                view = view[written:]
            resp = http.client.HTTPResponse(_PipeWrapper(fh))
            resp.begin()
            raw = resp.read()
            if not (200 <= resp.status < 300):
                raise RuntimeError(self._format_http_error(resp.status, raw, "Controller"))
        return json.loads(raw) if raw else {}

    def _request_http(
        self, method: str, path: str, payload: Optional[Dict[str, Any]]
    ) -> Dict[str, Any]:
        endpoint = self.http_controller
        if "://" not in endpoint:
            endpoint = "http://" + endpoint
        parsed = urllib.parse.urlparse(endpoint)
        host = parsed.hostname or "127.0.0.1"
        if host in ("0.0.0.0", "::", "*"):
            host = "127.0.0.1"
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError("Refusing non-loopback external-controller host for safety.")
        port = parsed.port or 9090
        body = None if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self._secret:
            headers["Authorization"] = f"Bearer {self._secret}"
        conn = http.client.HTTPConnection(host, port, timeout=self.timeout)
        try:
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            if not (200 <= resp.status < 300):
                raise RuntimeError(self._format_http_error(resp.status, raw, "Controller"))
            return json.loads(raw) if raw else {}
        finally:
            conn.close()

    def get_configs(self) -> Dict[str, Any]:
        return self.request("GET", "/configs")

    def get_proxies(self) -> Dict[str, Any]:
        return self.request("GET", "/proxies")

    def get_connections(self) -> Dict[str, Any]:
        return self.request("GET", "/connections")

    def reload_config(self, config_path: Path) -> Dict[str, Any]:
        """Hot-reload Mihomo via PUT /configs?force=true.

        Tries `{"path": ...}` first; if Mihomo rejects the path (e.g. HTTP 400 under
        Windows Service Mode path/permission constraints), automatically falls back to
        sending the YAML text inline via `{"payload": ...}`.
        """
        try:
            return self.request("PUT", "/configs?force=true", {"path": str(config_path)})
        except RuntimeError as first_exc:
            if "HTTP 4" not in str(first_exc) or not config_path.is_file():
                raise
            raw_yaml = config_path.read_text(encoding="utf-8-sig")
            return self.request("PUT", "/configs?force=true", {"payload": raw_yaml})

    def read_log_burst(
        self,
        *,
        level: str = "warning",
        duration_seconds: float = 1.5,
        max_events: int = 64,
    ) -> List[Dict[str, Any]]:
        """Capture a short bounded burst of live Mihomo `/logs?level=...` NDJSON events.

        Supports loopback HTTP (bounded socket timeout) and Windows Named Pipe (bounded
        background reader thread). Never blocks indefinitely or exposes controller secrets.
        """
        path = f"/logs?level={urllib.parse.quote(level)}"
        events: List[Dict[str, Any]] = []
        deadline = time.monotonic() + max(0.1, duration_seconds)

        if self.http_controller:
            endpoint = self.http_controller
            if "://" not in endpoint:
                endpoint = "http://" + endpoint
            parsed = urllib.parse.urlparse(endpoint)
            host = parsed.hostname or "127.0.0.1"
            if host in ("0.0.0.0", "::", "*"):
                host = "127.0.0.1"
            if host not in ("127.0.0.1", "localhost", "::1"):
                raise ValueError("Refusing non-loopback external-controller host for safety.")
            port = parsed.port or 9090
            headers = {"Accept": "application/json"}
            if self._secret:
                headers["Authorization"] = f"Bearer {self._secret}"
            conn = http.client.HTTPConnection(host, port, timeout=max(0.2, duration_seconds))
            try:
                conn.request("GET", path, headers=headers)
                resp = conn.getresponse()
                if not (200 <= resp.status < 300):
                    return []
                while len(events) < max_events and time.monotonic() < deadline:
                    remaining = max(0.05, deadline - time.monotonic())
                    if resp.fp and getattr(resp.fp, "raw", None) and getattr(resp.fp.raw, "_sock", None):
                        resp.fp.raw._sock.settimeout(remaining)
                    try:
                        # Use HTTPResponse.readline() so chunked transfer-encoding (used by live Mihomo /logs) is decoded cleanly
                        raw_line = resp.readline(32768)
                    except (socket.timeout, TimeoutError, OSError):
                        break
                    if not raw_line:
                        break
                    line = raw_line.decode("utf-8", errors="ignore").strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                        if isinstance(obj, dict):
                            events.append(obj)
                    except json.JSONDecodeError:
                        continue
            except Exception:
                pass
            finally:
                try:
                    conn.close()
                except Exception:
                    pass
            return events

        if self.pipe_path and sys.platform == "win32":
            if not self.pipe_path.startswith("\\\\.\\pipe\\"):
                raise ValueError("Refusing non-local named pipe controller path.")
            hdrs = [
                f"GET {path} HTTP/1.1",
                "Host: localhost",
                "Connection: close",
            ]
            if self._secret:
                hdrs.append(f"Authorization: Bearer {self._secret}")
            raw_req = ("\r\n".join(hdrs) + "\r\n\r\n").encode("utf-8")
            handle_box: List[Any] = []

            def _reader() -> None:
                try:
                    fh = open(self.pipe_path, "r+b", buffering=0)
                    handle_box.append(fh)
                    fh.write(raw_req)
                    resp = http.client.HTTPResponse(_PipeWrapper(fh))
                    resp.begin()
                    if not (200 <= resp.status < 300):
                        return
                    buf = b""
                    while len(events) < max_events and time.monotonic() < deadline:
                        chunk = resp.read1(4096) if hasattr(resp, "read1") else resp.read(1024)
                        if not chunk:
                            break
                        buf += chunk
                        while b"\n" in buf:
                            line_b, buf = buf.split(b"\n", 1)
                            line_s = line_b.decode("utf-8", errors="ignore").strip()
                            if not line_s:
                                continue
                            try:
                                obj = json.loads(line_s)
                                if isinstance(obj, dict):
                                    events.append(obj)
                            except json.JSONDecodeError:
                                continue
                except Exception:
                    pass

            t = threading.Thread(target=_reader, daemon=True)
            t.start()
            t.join(timeout=max(0.2, duration_seconds))
            for fh in handle_box:
                try:
                    fh.close()
                except Exception:
                    pass
            return events

        if self.unix_socket and sys.platform != "win32" and hasattr(socket, "AF_UNIX"):
            hdrs = [
                f"GET {path} HTTP/1.1",
                "Host: localhost",
                "Connection: close",
            ]
            if self._secret:
                hdrs.append(f"Authorization: Bearer {self._secret}")
            raw_req = ("\r\n".join(hdrs) + "\r\n\r\n").encode("utf-8")
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(max(0.2, duration_seconds))
            try:
                sock.connect(self.unix_socket)
                sock.sendall(raw_req)
                resp = http.client.HTTPResponse(sock)
                resp.begin()
                if not (200 <= resp.status < 300):
                    return []
                while len(events) < max_events and time.monotonic() < deadline:
                    sock.settimeout(max(0.05, deadline - time.monotonic()))
                    try:
                        raw_line = resp.readline(32768)
                    except (socket.timeout, TimeoutError, OSError):
                        break
                    if not raw_line:
                        break
                    line_s = raw_line.decode("utf-8", errors="ignore").strip()
                    if not line_s:
                        continue
                    try:
                        obj = json.loads(line_s)
                        if isinstance(obj, dict):
                            events.append(obj)
                    except json.JSONDecodeError:
                        continue
            except Exception:
                pass
            finally:
                try:
                    sock.close()
                except Exception:
                    pass
            return events

        return []


def inspect_clash_runtime_state(
    *,
    runtime_yaml: Path,
    startup_yaml: Optional[Path] = None,
    residential_group: str = "Residential-Exit",
    expected_listener_port: Optional[int] = 7898,
    check_kernel_tun: bool = False,
    platform_name: Optional[str] = None,
) -> Dict[str, Any]:
    """Compare startup YAML, synthesized runtime YAML, and live Mihomo controller state.

    Helps catch the common drift where users edit a template/override file while
    the running kernel still holds older TUN or proxy-group settings.
    """
    result: Dict[str, Any] = {
        "runtime_yaml_exists": runtime_yaml.is_file(),
        "startup_yaml_exists": bool(startup_yaml and startup_yaml.is_file()),
        "drift_findings": [],
    }
    if not runtime_yaml.is_file():
        result["drift_findings"].append("runtime_yaml_missing")
        return result

    rt_cfg = load_yaml_file(runtime_yaml)
    rt_tun = rt_cfg.get("tun") or {}
    rt_dns = rt_cfg.get("dns") or {}
    rt_sniffer = rt_cfg.get("sniffer") or {}
    rt_rules = [str(r).strip().upper() for r in (rt_cfg.get("rules") or [])]
    dns_nameservers = [str(x).strip() for x in (rt_dns.get("nameserver") or []) if str(x).strip()]
    dns_policy = rt_dns.get("nameserver-policy") or {}
    has_unpinned_dns = bool(dns_nameservers) and any(
        not (ns.startswith("https://") or ns.startswith("tls://")) or "#" not in ns
        for ns in dns_nameservers
    )
    has_quic_reject = any(
        ("UDP" in r and "443" in r and "REJECT" in r)
        or bool(re.match(r"^NETWORK\s*,\s*UDP\s*,\s*REJECT(?:-DROP)?\b", r))
        for r in rt_rules
    )

    # Check if any proxy referenced by residential_group explicitly disables UDP (`udp: false`),
    # in which case Mihomo skips UDP rules targeting that group and falls through to Layer 5 DIRECT!
    proxies_by_name: Dict[str, Dict[str, Any]] = {
        str(p.get("name")): p
        for p in (rt_cfg.get("proxies") or [])
        if isinstance(p, dict) and p.get("name")
    }
    groups_by_name: Dict[str, Dict[str, Any]] = {
        str(g.get("name")): g
        for g in (rt_cfg.get("proxy-groups") or [])
        if isinstance(g, dict) and g.get("name")
    }
    res_udp_disabled = False
    visited_g: set[str] = set()
    queue_g: List[str] = [residential_group] if residential_group in groups_by_name else []
    while queue_g:
        gname = queue_g.pop(0)
        if gname in visited_g:
            continue
        visited_g.add(gname)
        gobj = groups_by_name.get(gname) or {}
        for mem in gobj.get("proxies") or []:
            mname = str(mem)
            if mname in groups_by_name and mname not in visited_g:
                queue_g.append(mname)
            elif mname in proxies_by_name:
                pobj = proxies_by_name[mname]
                if pobj.get("udp") is False:
                    res_udp_disabled = True
                dp = str(pobj.get("dialer-proxy") or "").strip()
                if dp in groups_by_name and dp not in visited_g:
                    queue_g.append(dp)
                elif dp in proxies_by_name and proxies_by_name[dp].get("udp") is False:
                    res_udp_disabled = True

    # Audit STUN UDP anti-leak precedence vs broad website/geo DIRECT rules
    # (prevents domestic STUN servers like stun.qq.com:3478 / stun.miwifi.com:3478 from hitting DIRECT!)
    cn_rs_names = {"CN", "CNCIDR", "CN-CIDR", "CHINA", "CHINA-IP", "CHINA-DOMAIN", "DIRECT", "GEOLOCATION-CN", "GFW-DIRECT"}
    broad_direct_indices: List[int] = []
    first_global_stun_guard_idx: Optional[int] = None
    first_any_stun_idx: Optional[int] = None
    first_stun_reject_backstop_idx: Optional[int] = None
    for idx, r in enumerate(rt_rules):
        parts = [p.strip() for p in r.split(",")]
        if len(parts) < 2:
            continue
        kind = parts[0]
        payload = parts[1]
        # Determine action (skip trailing NO-RESOLVE / SRC)
        act_idx = len(parts) - 1
        while act_idx > 1 and parts[act_idx] in ("NO-RESOLVE", "SRC"):
            act_idx -= 1
        action = parts[act_idx] if act_idx >= 1 else ""

        is_broad_direct = action in ("DIRECT", "COMPATIBLE") and (
            (kind == "GEOIP" and payload == "CN")
            or (kind == "GEOSITE" and payload in ("CN", "GEOLOCATION-CN"))
            or (kind == "DOMAIN-SUFFIX" and payload in ("CN", "QQ.COM", "MIWIFI.COM", "MI.COM"))
            or (kind == "RULE-SET" and (payload in cn_rs_names or payload.endswith("-CN") or payload.startswith("CN-")))
        )
        if is_broad_direct:
            broad_direct_indices.append(idx)

        is_reject = action in ("REJECT", "REJECT-DROP")
        is_non_direct = action not in ("", "DIRECT", "COMPATIBLE")
        is_global_stun_guard = is_non_direct and (
            (kind == "DOMAIN-KEYWORD" and payload == "STUN")
            or ("UDP" in r and "3478" in r)
            or (kind == "DST-PORT" and payload == "3478")
            or (kind == "NETWORK" and payload == "UDP" and is_reject)
            or ("UDP" in r and "STUN" in r and is_reject)
        )
        is_stun_reject_backstop = is_reject and (
            (kind == "NETWORK" and payload == "UDP")
            or ("UDP" in r and "3478" in r)
            or (kind == "DST-PORT" and payload == "3478")
            or (kind == "DOMAIN-KEYWORD" and payload == "STUN")
            or ("UDP" in r and "STUN" in r)
        )
        is_any_stun = is_global_stun_guard or (is_non_direct and "STUN." in r)
        if is_global_stun_guard and first_global_stun_guard_idx is None:
            first_global_stun_guard_idx = idx
        if is_stun_reject_backstop and first_stun_reject_backstop_idx is None:
            first_stun_reject_backstop_idx = idx
        if is_any_stun and first_any_stun_idx is None:
            first_any_stun_idx = idx

    first_broad_direct_idx = broad_direct_indices[0] if broad_direct_indices else None
    stun_guard_cutoff = first_global_stun_guard_idx if first_global_stun_guard_idx is not None else first_any_stun_idx
    direct_before_stun = (
        sum(1 for i in broad_direct_indices if i < stun_guard_cutoff)
        if stun_guard_cutoff is not None
        else len(broad_direct_indices)
    )
    listener_ports: List[int] = []
    for item in rt_cfg.get("listeners") or []:
        if isinstance(item, dict) and "port" in item:
            try:
                listener_ports.append(int(item["port"]))
            except (TypeError, ValueError):
                continue
    configured_ports: List[int] = []
    for pk in ("mixed-port", "port", "socks-port", "redir-port", "tproxy-port"):
        val = rt_cfg.get(pk)
        try:
            ival = int(val)
            if ival > 0 and ival not in configured_ports:
                configured_ports.append(ival)
        except (TypeError, ValueError):
            pass
    for lp in listener_ports:
        if lp > 0 and lp not in configured_ports:
            configured_ports.append(lp)
    high_risk_ports = sorted(p for p in configured_ports if p in (7890, 7891, 1080, 10808, 10809))
    adjacent_default_ports = sorted(p for p in configured_ports if p in (7892, 7893, 7897, 7898, 1081, 20170, 20171, 20172, 9090, 9097))
    raw_dns_listen = str(rt_dns.get("listen") or "").strip()
    dns_listen_wildcard = bool(re.match(r"^(?:0\.0\.0\.0|\[::\]|::|):(\d+)$", raw_dns_listen))
    result["runtime_file"] = {
        "allow_lan": bool(rt_cfg.get("allow-lan", False)),
        "tun_enable": bool(rt_tun.get("enable")),
        "tun_auto_route": bool(rt_tun.get("auto-route")),
        "tun_stack": str(rt_tun.get("stack") or "").strip().lower() or None,
        "dns_enable": bool(rt_dns.get("enable", False)),
        "dns_listen": raw_dns_listen or None,
        "dns_listen_wildcard": dns_listen_wildcard,
        "dns_ipv6": bool(rt_dns.get("ipv6", False)),
        "dns_nameserver_count": len(dns_nameservers),
        "dns_has_unpinned_or_plaintext": has_unpinned_dns,
        "dns_has_nameserver_policy": bool(dns_policy),
        "sniffer_enable": bool(rt_sniffer.get("enable", False)),
        "has_quic_udp443_reject": has_quic_reject,
        "has_global_stun_guard": first_global_stun_guard_idx is not None,
        "has_stun_reject_backstop": first_stun_reject_backstop_idx is not None,
        "residential_has_udp_disabled": res_udp_disabled,
        "direct_rules_before_stun_guard": direct_before_stun,
        "listeners_ports": listener_ports,
        "configured_proxy_ports": sorted(configured_ports),
        "high_risk_default_ports": high_risk_ports,
        "adjacent_default_ports": adjacent_default_ports,
    }
    if not rt_dns and result["runtime_file"]["tun_enable"]:
        result["drift_findings"].append("dns_section_missing_leak_risk")
    if rt_dns and rt_dns.get("enable") is False:
        result["drift_findings"].append("dns_disabled_leak_risk")
    if rt_dns and rt_dns.get("enable") is True and not dns_nameservers:
        result["drift_findings"].append("dns_nameserver_empty")
    if result["runtime_file"]["dns_ipv6"]:
        result["drift_findings"].append("dns_ipv6_enabled_leak_risk")
    if has_unpinned_dns:
        result["drift_findings"].append("dns_plaintext_or_unpinned_nameserver")
    if bool(dns_policy):
        result["drift_findings"].append("dns_nameserver_policy_split_risk")
    if rt_rules and not has_quic_reject:
        result["drift_findings"].append("quic_udp443_reject_missing")
    if first_broad_direct_idx is not None:
        if first_global_stun_guard_idx is not None and first_broad_direct_idx < first_global_stun_guard_idx:
            result["drift_findings"].append("stun_preceded_by_direct_rules")
        elif first_global_stun_guard_idx is None:
            if first_any_stun_idx is not None and first_broad_direct_idx < first_any_stun_idx:
                result["drift_findings"].append("stun_preceded_by_direct_rules")
            else:
                result["drift_findings"].append("stun_udp_guard_missing_with_direct_rules")
        elif res_udp_disabled and (
            first_stun_reject_backstop_idx is None or first_stun_reject_backstop_idx > first_broad_direct_idx
        ):
            result["drift_findings"].append("stun_udp_fallthrough_leak_risk")
    if not result["runtime_file"]["tun_enable"]:
        result["drift_findings"].append("runtime_tun_disabled")
    elif not result["runtime_file"]["tun_auto_route"]:
        result["drift_findings"].append("runtime_tun_auto_route_disabled")

    # Verify live OS kernel TUN routing table (catches macOS/Win "YAML says tun.enable=true but TUN route is dead!")
    if check_kernel_tun and result["runtime_file"]["tun_enable"]:
        ktun = inspect_os_tun_route(platform_name=platform_name)
        result["kernel_tun"] = ktun
        if ktun.get("checked") and not ktun.get("kernel_tun_route_active"):
            result["drift_findings"].append("kernel_tun_route_inactive")
        elif ktun.get("checked") and ktun.get("tun_route_degraded"):
            result["drift_findings"].append("kernel_tun_route_degraded_or_drifted")

    if startup_yaml and startup_yaml.is_file():
        st_cfg = load_yaml_file(startup_yaml)
        st_tun = st_cfg.get("tun") or {}
        result["startup_file"] = {
            "tun_enable": bool(st_tun.get("enable")),
            "tun_auto_route": bool(st_tun.get("auto-route")),
        }
        if bool(st_tun.get("auto-route")) != bool(rt_tun.get("auto-route")):
            result["drift_findings"].append("startup_vs_runtime_auto_route_mismatch")

    if expected_listener_port is not None:
        listeners = [item for item in (rt_cfg.get("listeners") or []) if isinstance(item, dict)]
        matched_listener = None
        for item in listeners:
            try:
                if int(item.get("port", -1)) == expected_listener_port:
                    matched_listener = item
                    break
            except (TypeError, ValueError):
                continue
        mixed_p = rt_cfg.get("mixed-port") or rt_cfg.get("port")
        if matched_listener is None and (not isinstance(mixed_p, int) or mixed_p != expected_listener_port):
            result["drift_findings"].append(f"listener_port_{expected_listener_port}_missing")
        elif matched_listener is not None:
            lproxy = str(matched_listener.get("proxy") or "").strip()
            if lproxy and lproxy != residential_group:
                result["drift_findings"].append(
                    f"listener_port_{expected_listener_port}_wrong_proxy_target"
                )

    # Query live Mihomo controller (read-only)
    sibling_ctl_cfg = False
    sib_p = runtime_yaml.parent / "config.yaml"
    if sib_p != runtime_yaml and sib_p.is_file():
        try:
            sib_d = load_yaml_file(sib_p, allow_empty=True)
            sibling_ctl_cfg = bool(
                sib_d.get("external-controller")
                or sib_d.get("external-controller-pipe")
                or sib_d.get("external-controller-unix")
            )
        except Exception:
            pass
    has_controller_cfg = bool(
        rt_cfg.get("external-controller")
        or rt_cfg.get("external-controller-pipe")
        or rt_cfg.get("external-controller-unix")
        or sibling_ctl_cfg
    )
    try:
        client = ClashClient.from_runtime_yaml(runtime_yaml)
        live_cfg = client.get_configs()
        live_tun = live_cfg.get("tun") or {}
        proxies_resp = client.get_proxies().get("proxies") or {}
        group_info = proxies_resp.get(residential_group)
        members = list(group_info.get("all") or []) if isinstance(group_info, dict) else []
        residential_no_direct = bool(members) and all(
            str(m).strip().upper() not in ("DIRECT", "COMPATIBLE") for m in members
        )
        live_mode = str(live_cfg.get("mode") or "").lower()
        result["live_core"] = {
            "reachable": True,
            "tun_enable": bool(live_tun.get("enable")),
            "tun_auto_route": bool(live_tun.get("auto-route")),
            "mode": live_cfg.get("mode"),
            "residential_group_found": isinstance(group_info, dict),
            "residential_member_count": len(members),
            "residential_no_direct": residential_no_direct,
        }
        if not live_tun.get("enable"):
            result["drift_findings"].append("live_tun_disabled")
        if live_mode and live_mode != "rule":
            result["drift_findings"].append("live_mode_not_rule")
        if bool(live_tun.get("auto-route")) != bool(rt_tun.get("auto-route")):
            result["drift_findings"].append("live_vs_runtime_auto_route_mismatch")
        if not isinstance(group_info, dict):
            result["drift_findings"].append("residential_group_missing")
        elif not residential_no_direct:
            result["drift_findings"].append("residential_group_allows_direct_fallback")
    except Exception as exc:
        result["live_core"] = {
            "reachable": False,
            "error_type": type(exc).__name__,
            **({"socket_requires_root": True} if isinstance(exc, PermissionError) else {}),
        }
        if has_controller_cfg:
            result["drift_findings"].append("live_core_unreachable")

    return result
