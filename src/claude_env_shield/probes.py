"""Read-only, privacy-safe network, SOCKS5, STUN/WebRTC UDP, DNS leak, QUIC, ASN/geo & fail-closed probes (v1.0.0).

Design principles:
  1. Never modifies routes, firewall rules, or proxy configs.
  2. Never emits raw public IP addresses in reports — only SHA-256 egress hashes
     and boolean equality checks (matches_proxy_egress).
  3. Never claims a socket timeout proves a firewall drop (firewall_drop_proven
     stays False unless corroborated by OS/WFP Event 5157 or packet capture).
  4. Zero external dependencies: supports HTTP/HTTPS proxies, native RFC 1928 SOCKS5/SOCKS5h
     proxies, and transparent VPN ("direct") egress.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import email.utils
import errno
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import struct
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple
import urllib.error
import urllib.parse
import urllib.request

from . import __version__
from .redaction import hash_ip, hash_ipv4_subnet24, is_public_ipv4


STUN_MAGIC_COOKIE = 0x2112A442
STUN_BINDING_REQUEST = 0x0001
STUN_BINDING_RESPONSE = 0x0101
STUN_ATTR_MAPPED_ADDRESS = 0x0001
STUN_ATTR_XOR_MAPPED_ADDRESS = 0x0020

DEFAULT_STUN_SERVERS: Sequence[Tuple[str, int]] = (
    ("stun.cloudflare.com", 3478),
    ("stun.l.google.com", 19302),
    ("stun.qq.com", 3478),
    ("stun.miwifi.com", 3478),
)

_DOMESTIC_STUN_CANARY_HOSTS = frozenset({"stun.qq.com", "stun.miwifi.com"})

_DATACENTER_ORG_RE = re.compile(
    r"(?i)\b(amazon|aws|google cloud|gcp|microsoft|azure|digitalocean|linode|akamai|"
    r"vultr|hetzner|ovh|choopa|oracle|alibaba|aliyun|tencent|cloudflare|datacamp|m247|leaseweb|"
    r"contabo|dmit|racknerd|colocrossing|it7|bandwagon|scaleway|zenlayer|gcore|g-core|"
    r"kamatera|upcloud|ionos|aruba|buyvm|frantech|hostinger|hostwinds|quadranet|psychz|"
    r"sharktech|multacom|cera|cogent|hurricane electric|packethub|cdn77|fastly|"
    r"mullvad|nordvpn|surfshark|proton|expressvpn|cyberghost|pia|private internet access|"
    r"server|hosting|datacenter|data center|colocation|vps|cloud|vpn)\b"
)


def classify_asn_org(org: str, *, isp: str = "", hosting_flag: Optional[bool] = None, proxy_flag: Optional[bool] = None) -> str:
    """Classify ASN org/ISP/provider flags as datacenter_suspected vs isp_or_residential."""
    if hosting_flag is True or proxy_flag is True:
        return "datacenter_suspected"
    combined = " ".join(part.strip() for part in (org or "", isp or "") if part and part.strip())
    if not combined:
        return "unknown"
    if _DATACENTER_ORG_RE.search(combined):
        return "datacenter_suspected"
    return "isp_or_residential"


def classify_socket_error(exc: BaseException) -> Dict[str, Any]:
    """Normalize socket/URL errors without ever stringifying embedded IPs."""
    if isinstance(exc, urllib.error.HTTPError):
        return {
            "status": "http_error",
            "error_type": type(exc).__name__,
            "http_status": exc.code,
            "firewall_drop_proven": False,
        }
    if isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, BaseException):
        nested = classify_socket_error(exc.reason)
        nested["wrapper_error_type"] = type(exc).__name__
        return nested

    code = getattr(exc, "winerror", None) or getattr(exc, "errno", None)
    if isinstance(exc, (socket.timeout, TimeoutError)) or code in (errno.ETIMEDOUT, 10060):
        status = "timeout"
    elif code in (errno.EACCES, errno.EPERM, 10013):
        status = "blocked"
    elif code in (errno.ENETUNREACH, errno.EHOSTUNREACH, 10051, 10065):
        status = "unreachable"
    elif code in (errno.ECONNREFUSED, 10061):
        status = "refused"
    elif code in (errno.ECONNRESET, errno.ECONNABORTED, 10053, 10054):
        status = "connection_reset"
    elif isinstance(exc, socket.gaierror):
        status = "resolution_failed"
    else:
        status = "error"

    result: Dict[str, Any] = {
        "status": status,
        "error_type": type(exc).__name__,
        "firewall_drop_proven": False,
    }
    if isinstance(code, int):
        result["error_code"] = code
    if status == "blocked":
        result["os_denied_socket_operation"] = True
    return result


def build_stun_binding_request(tx_id: Optional[bytes] = None) -> Tuple[bytes, bytes]:
    """Build a minimal RFC 5389 STUN Binding Request packet."""
    tid = os.urandom(12) if tx_id is None else tx_id
    if len(tid) != 12:
        raise ValueError("STUN transaction ID must be exactly 12 bytes.")
    packet = struct.pack("!HHI12s", STUN_BINDING_REQUEST, 0, STUN_MAGIC_COOKIE, tid)
    return tid, packet


def parse_stun_binding_response(data: bytes, expected_tx_id: bytes) -> Optional[str]:
    """Decode the mapped IPv4 address from an RFC 5389 STUN Binding Response."""
    if len(data) < 20:
        return None
    msg_type, msg_len, cookie, tx_id = struct.unpack("!HHI12s", data[:20])
    if msg_type != STUN_BINDING_RESPONSE or cookie != STUN_MAGIC_COOKIE or tx_id != expected_tx_id:
        return None

    offset = 20
    limit = min(len(data), 20 + msg_len)
    mapped_fallback: Optional[str] = None
    while offset + 4 <= limit:
        attr_type, attr_len = struct.unpack("!HH", data[offset : offset + 4])
        offset += 4
        if offset + attr_len > limit:
            break
        attr_val = data[offset : offset + attr_len]
        if attr_type == STUN_ATTR_XOR_MAPPED_ADDRESS and attr_len >= 8:
            family = attr_val[1]
            if family == 0x01:
                xor_ip = struct.unpack("!I", attr_val[4:8])[0] ^ STUN_MAGIC_COOKIE
                return str(ipaddress.IPv4Address(xor_ip))
        elif attr_type == STUN_ATTR_MAPPED_ADDRESS and attr_len >= 8:
            family = attr_val[1]
            if family == 0x01:
                raw_ip = struct.unpack("!I", attr_val[4:8])[0]
                mapped_fallback = str(ipaddress.IPv4Address(raw_ip))
        offset += (attr_len + 3) & ~3
    return mapped_fallback


def _build_proxy_opener(proxy_url: Optional[str]) -> urllib.request.OpenerDirector:
    """Build URL opener using explicit HTTP proxy_url, or direct system route when proxy_url is None/'direct'."""
    cleaned = (proxy_url or "").strip()
    if not cleaned or cleaned.lower() == "direct":
        return urllib.request.build_opener(urllib.request.ProxyHandler({}))
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": cleaned, "https": cleaned})
    )


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    """Read exactly n bytes from a TCP socket, handling fragmented reads cleanly."""
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError(f"Unexpected EOF on SOCKS5 socket (needed {n} bytes, got {len(buf)})")
        buf.extend(chunk)
    return bytes(buf)


def _socks5_connect(proxy_url: str, target_host: str, target_port: int, timeout: float) -> socket.socket:
    """Zero-dependency RFC 1928 SOCKS5/SOCKS5h TCP tunnel handshake (supports optional username/password)."""
    parsed = urllib.parse.urlparse(proxy_url)
    p_host = parsed.hostname or "127.0.0.1"
    p_port = parsed.port or 1080
    sock = socket.create_connection((p_host, p_port), timeout=timeout)
    sock.settimeout(timeout)
    try:
        user = urllib.parse.unquote(parsed.username) if parsed.username else None
        pwd = urllib.parse.unquote(parsed.password) if parsed.password else None
        methods = b"\x00\x02" if (user is not None and pwd is not None) else b"\x00"
        sock.sendall(b"\x05" + bytes([len(methods)]) + methods)
        greeting = _recv_exact(sock, 2)
        if greeting[0] != 0x05:
            raise OSError("Invalid SOCKS5 server greeting")
        if greeting[1] == 0x02:
            if user is None or pwd is None:
                raise OSError("SOCKS5 proxy requires authentication")
            ub, pb = user.encode("utf-8"), pwd.encode("utf-8")
            sock.sendall(b"\x01" + bytes([len(ub)]) + ub + bytes([len(pb)]) + pb)
            auth_resp = _recv_exact(sock, 2)
            if auth_resp[1] != 0x00:
                raise OSError("SOCKS5 authentication failed")
        elif greeting[1] != 0x00:
            raise OSError("SOCKS5 no acceptable auth method")

        hb = target_host.encode("idna")
        req = b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack("!H", target_port)
        sock.sendall(req)
        hdr = _recv_exact(sock, 4)
        if hdr[1] != 0x00:
            raise OSError(f"SOCKS5 connect failed (rep={hdr[1]})")
        atyp = hdr[3]
        if atyp == 0x01:
            _recv_exact(sock, 6)
        elif atyp == 0x03:
            dlen = _recv_exact(sock, 1)[0]
            _recv_exact(sock, dlen + 2)
        elif atyp == 0x04:
            _recv_exact(sock, 18)
        return sock
    except Exception:
        sock.close()
        raise


def _http_request_via_proxy(
    proxy_url: Optional[str],
    target_url: str,
    *,
    method: str = "GET",
    timeout: float = 8.0,
    max_bytes: int = 131072,
) -> Tuple[int, Dict[str, str], str]:
    """Perform an HTTP/HTTPS request through HTTP proxy, SOCKS5/SOCKS5h proxy, or direct route."""
    cleaned = (proxy_url or "").strip()
    ua = f"claude-env-shield/{__version__}"
    if cleaned.lower().startswith(("socks5://", "socks5h://")):
        current_url = target_url
        cur_method = method
        status = 0
        hdrs: Dict[str, str] = {}
        body = ""
        for _ in range(6):
            parsed = urllib.parse.urlparse(current_url)
            scheme = parsed.scheme.lower()
            host = parsed.hostname or ""
            port = parsed.port or (443 if scheme == "https" else 80)
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            raw_sock = _socks5_connect(cleaned, host, port, timeout)
            conn: Optional[http.client.HTTPConnection] = None
            try:
                if scheme == "https":
                    ctx = ssl.create_default_context()
                    tls_sock = ctx.wrap_socket(raw_sock, server_hostname=host)
                    conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
                    conn.sock = tls_sock
                else:
                    conn = http.client.HTTPConnection(host, port, timeout=timeout)
                    conn.sock = raw_sock
                conn.request(cur_method, path, headers={"User-Agent": ua, "Host": host, "Connection": "close"})
                resp = conn.getresponse()
                hdrs = {k.lower(): v for k, v in resp.getheaders()}
                body = resp.read(max_bytes).decode("utf-8", errors="replace") if cur_method != "HEAD" else ""
                status = int(resp.status)
            finally:
                if conn is not None:
                    conn.close()
                else:
                    raw_sock.close()
            if status in (301, 302, 303, 307, 308) and hdrs.get("location"):
                current_url = urllib.parse.urljoin(current_url, hdrs["location"])
                if status == 303 and cur_method not in ("GET", "HEAD"):
                    cur_method = "GET"
                continue
            hdrs["x-ces-final-url"] = current_url
            return status, hdrs, body
        hdrs["x-ces-final-url"] = current_url
        return status, hdrs, body

    opener = _build_proxy_opener(cleaned)
    req = urllib.request.Request(target_url, method=method, headers={"User-Agent": ua})
    try:
        with opener.open(req, timeout=timeout) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            hdrs["x-ces-final-url"] = str(resp.geturl() or target_url)
            body = resp.read(max_bytes).decode("utf-8", errors="replace") if method != "HEAD" else ""
            return int(resp.status), hdrs, body
    except urllib.error.HTTPError as exc:
        hdrs = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        hdrs["x-ces-final-url"] = str(exc.geturl() or target_url)
        err_body = ""
        if method != "HEAD":
            try:
                err_body = exc.read(max_bytes).decode("utf-8", errors="replace")
            except Exception:
                err_body = ""
        return int(exc.code), hdrs, err_body


def probe_http_proxy_egress(
    proxy_url: Optional[str],
    *,
    url: str = "https://api.ipify.org?format=json",
    fallback_urls: Sequence[str] = ("https://ifconfig.me/ip", "https://ipv4.icanhazip.com/"),
    timeout: float = 8.0,
) -> Tuple[Optional[str], Dict[str, Any]]:
    """Query HTTP egress IPv4 via explicit HTTP/SOCKS5 proxy or direct route (zero raw IP output)."""
    candidates = [url, *fallback_urls]
    last_exc: Optional[Exception] = None
    for idx, target in enumerate(candidates):
        try:
            status, _, body = _http_request_via_proxy(proxy_url, target, timeout=timeout, max_bytes=65536)
            if not (200 <= status < 300):
                raise urllib.error.HTTPError(target, status, f"HTTP {status}", {}, None)
            body = body.strip()
            if body.startswith("{"):
                payload = json.loads(body)
                raw_ip = str(payload.get("ip") or "").strip()
            else:
                raw_ip = body.splitlines()[0].strip() if body else ""
            if not is_public_ipv4(raw_ip):
                raise ValueError("UnexpectedNonPublicIPv4")
            return raw_ip, {
                "ok": True,
                "status": "response_received",
                "provider_index": idx,
                "egress_hash": hash_ip(raw_ip),
                "egress_subnet24_hash": hash_ipv4_subnet24(raw_ip),
            }
        except Exception as exc:
            last_exc = exc
            continue
    info = classify_socket_error(last_exc or RuntimeError("HTTPProxyProbeFailed"))
    info["ok"] = False
    return None, info


def probe_egress_metadata(
    proxy_url: Optional[str],
    *,
    url: str = "https://ipwho.is/",
    fallback_url: str = "https://ipapi.co/json/",
    timeout: float = 8.0,
) -> Dict[str, Any]:
    """Fetch redacted country/timezone/ASN metadata via proxy with automatic provider fallback (zero raw IP)."""
    last_err: Optional[Exception] = None

    # Primary: ipwho.is
    try:
        status, _, body = _http_request_via_proxy(proxy_url, url, timeout=timeout)
        if 200 <= status < 300:
            payload = json.loads(body)
            if payload.get("success") is not False:
                raw_ip = str(payload.get("ip") or "").strip()
                conn = payload.get("connection") or {}
                tz = payload.get("timezone") or {}
                org = str(conn.get("org") or "")
                isp = str(conn.get("isp") or "")
                return {
                    "ok": True,
                    "provider": "ipwho.is",
                    "egress_hash": hash_ip(raw_ip) if is_public_ipv4(raw_ip) else None,
                    "egress_subnet24_hash": hash_ipv4_subnet24(raw_ip) if is_public_ipv4(raw_ip) else None,
                    "country_code": payload.get("country_code"),
                    "region": payload.get("region"),
                    "iana_timezone": tz.get("id"),
                    "asn": conn.get("asn"),
                    "asn_org": org or isp,
                    "network_type": classify_asn_org(org, isp=isp),
                }
    except Exception as exc:
        last_err = exc

    # Fallback: ipapi.co
    if fallback_url:
        try:
            status2, _, body2 = _http_request_via_proxy(proxy_url, fallback_url, timeout=timeout)
            if 200 <= status2 < 300:
                p2 = json.loads(body2)
                if not p2.get("error"):
                    raw_ip = str(p2.get("ip") or "").strip()
                    org = str(p2.get("org") or "")
                    return {
                        "ok": True,
                        "provider": "ipapi.co",
                        "egress_hash": hash_ip(raw_ip) if is_public_ipv4(raw_ip) else None,
                        "egress_subnet24_hash": hash_ipv4_subnet24(raw_ip) if is_public_ipv4(raw_ip) else None,
                        "country_code": p2.get("country_code"),
                        "region": p2.get("region"),
                        "iana_timezone": p2.get("timezone"),
                        "asn": p2.get("asn"),
                        "asn_org": org,
                        "network_type": classify_asn_org(org),
                    }
        except Exception as exc2:
            last_err = exc2

    # Fallback 2: ipinfo.io
    try:
        status3, _, body3 = _http_request_via_proxy(proxy_url, "https://ipinfo.io/json", timeout=timeout)
        if 200 <= status3 < 300:
            p3 = json.loads(body3)
            if p3.get("country") or p3.get("timezone"):
                raw_ip = str(p3.get("ip") or "").strip()
                org = str(p3.get("org") or "")
                return {
                    "ok": True,
                    "provider": "ipinfo.io",
                    "egress_hash": hash_ip(raw_ip) if is_public_ipv4(raw_ip) else None,
                    "egress_subnet24_hash": hash_ipv4_subnet24(raw_ip) if is_public_ipv4(raw_ip) else None,
                    "country_code": p3.get("country"),
                    "region": p3.get("region"),
                    "iana_timezone": p3.get("timezone"),
                    "asn": org.split()[0] if org.startswith("AS") else None,
                    "asn_org": org,
                    "network_type": classify_asn_org(org),
                }
    except Exception as exc3:
        last_err = exc3

    if last_err is not None:
        info = classify_socket_error(last_err)
        info["ok"] = False
        return info
    return {"ok": False, "status": "lookup_unsuccessful"}


_ANTHROPIC_HARD_BLOCK_MARKERS = (
    "error code: 1020",
    "error 1020",
    "you have been blocked",
    "access denied",
    "not available in your country",
    "not available in your region",
    "region is not supported",
    "app unavailable",
)


def probe_anthropic_endpoints(
    proxy_url: Optional[str],
    *,
    timeout: float = 8.0,
) -> Dict[str, Any]:
    """Check HTTPS reachability & hard block vs headless Cloudflare JS challenge on api.anthropic.com & claude.ai.

    v1.2.1 Route-D semantics (single bounded 8 KB GET per endpoint, zero cookies/auth, never retries challenges):
      - `api.anthropic.com`: API endpoint (serves CLI/SDK/Python traffic without browser JS challenge);
        HTTP 403 or 451 is ALWAYS a hard IP/region block (`blocked=True`).
      - `claude.ai`: Cloudflare-fronted Web UI; Python OpenSSL TLS routinely triggers `HTTP 403` +
        `cf-mitigated: challenge` even on spotless residential IPs. Distinguish that expected
        `headless_challenge=True` (`blocked=False`) from real hard denials (`451`, `/unavailable` redirect,
        `1020`/`you have been blocked`/`access denied` body, or non-challenge `403`).
    """
    targets = {
        "api_anthropic": "https://api.anthropic.com/",
        "claude_web": "https://claude.ai/",
    }
    results: Dict[str, Any] = {}
    for key, url in targets.items():
        try:
            status, hdrs, body = _http_request_via_proxy(
                proxy_url, url, method="GET", timeout=timeout, max_bytes=8192
            )
            cf_mitigated = str(hdrs.get("cf-mitigated") or "").lower()
            final_url = str(hdrs.get("x-ces-final-url") or hdrs.get("location") or url).lower()
            body_low = (body or "").lower()
            geo_redirect_blocked = "/unavailable" in final_url or "/unsupported" in final_url
            body_hard_blocked = any(marker in body_low for marker in _ANTHROPIC_HARD_BLOCK_MARKERS)

            is_cf_managed_challenge = (
                key == "claude_web"
                and status == 403
                and "challenge" in cf_mitigated
                and not geo_redirect_blocked
                and not body_hard_blocked
            )
            is_hard_block = (
                status == 451
                or geo_redirect_blocked
                or body_hard_blocked
                or (key == "api_anthropic" and status == 403)
                or (key == "claude_web" and status == 403 and not is_cf_managed_challenge)
            )
            results[key] = {
                "url": url,
                "reachable": True,
                "http_status": status,
                "blocked": is_hard_block,
                "headless_challenge": is_cf_managed_challenge,
                "cf_mitigated": cf_mitigated or None,
                "note": (
                    "hard_blocked_or_region_restricted"
                    if is_hard_block
                    else (
                        "cloudflare_managed_challenge_expected_for_python_probe"
                        if is_cf_managed_challenge
                        else "edge_responded"
                    )
                ),
            }
        except Exception as exc:
            info = classify_socket_error(exc)
            info["url"] = url
            info["reachable"] = False
            info["blocked"] = False
            info["headless_challenge"] = False
            results[key] = info
    return results


def probe_stun_udp(
    host: str,
    port: int,
    *,
    expected_proxy_ip: Optional[str] = None,
    timeout: float = 3.5,
    retries: int = 1,
) -> Dict[str, Any]:
    """Perform a native UDP STUN Binding probe (with 1 transient-loss retry) to verify WebRTC UDP egress."""
    last_exc: Optional[Exception] = None
    for _ in range(max(1, retries + 1)):
        tx_id, packet = build_stun_binding_request()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            sock.sendto(packet, (host, port))
            resp, _ = sock.recvfrom(2048)
            mapped = parse_stun_binding_response(resp, tx_id)
            if not mapped or not is_public_ipv4(mapped):
                return {"ok": False, "server": f"{host}:{port}", "status": "invalid_stun_response"}
            result: Dict[str, Any] = {
                "ok": True,
                "server": f"{host}:{port}",
                "status": "mapped_address_received",
                "egress_hash": hash_ip(mapped),
            }
            if expected_proxy_ip is not None:
                result["matches_proxy_egress"] = mapped == expected_proxy_ip
            return result
        except Exception as exc:
            last_exc = exc
            if not isinstance(exc, (socket.timeout, TimeoutError)):
                break
        finally:
            sock.close()

    info = classify_socket_error(last_exc or RuntimeError("STUNProbeFailed"))
    info["ok"] = False
    info["server"] = f"{host}:{port}"
    return info


def probe_direct_ipv6_egress(
    *,
    host: str = "2606:4700:4700::1111",
    port: int = 443,
    timeout: float = 3.0,
) -> Dict[str, Any]:
    """Attempt a direct public IPv6 TCP connect (should FAIL under fail-closed IPv6 guard)."""
    sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port, 0, 0))
        return {
            "direct_ipv6_reached": True,
            "status": "connected_direct_leak_risk",
        }
    except Exception as exc:
        info = classify_socket_error(exc)
        info["direct_ipv6_reached"] = False
        return info
    finally:
        sock.close()


def _parse_dns_a_records(packet: bytes) -> List[str]:
    """Extract IPv4 A record answer addresses from a raw DNS UDP response packet."""
    if len(packet) < 12:
        return []
    qdcount, ancount = struct.unpack("!HH", packet[4:8])
    offset = 12

    def _skip_name(buf: bytes, pos: int) -> int:
        jumps = 0
        while pos < len(buf) and jumps < 64:
            length = buf[pos]
            if length == 0:
                return pos + 1
            if (length & 0xC0) == 0xC0:
                return pos + 2
            pos += 1 + length
            jumps += 1
        return len(buf)

    for _ in range(qdcount):
        offset = _skip_name(packet, offset) + 4
        if offset > len(packet):
            return []

    ips: List[str] = []
    for _ in range(ancount):
        if offset >= len(packet):
            break
        offset = _skip_name(packet, offset)
        if offset + 10 > len(packet):
            break
        rtype, rclass, _ttl, rdlen = struct.unpack("!HHIH", packet[offset : offset + 10])
        offset += 10
        if offset + rdlen > len(packet):
            break
        if rtype == 1 and rclass == 1 and rdlen == 4:
            ips.append(str(ipaddress.IPv4Address(packet[offset : offset + 4])))
        offset += rdlen
    return ips


def probe_dns_leak(
    *, timeout: float = 2.5, proxy_mode: str = "clash", skip_clash: bool = False
) -> Dict[str, Any]:
    """Check whether OS DNS resolves via Clash fake-ip (198.18.0.0/15) and whether raw UDP/53 leaks.

    v1.2.0 fixes:
      - Parses actual DNS A-record answers from 1.1.1.1:53 so `hijacked_by_tun` is ONLY claimed
        when the returned answer IP itself is in 198.18.0.0/15 (eliminates cached-fake-ip false greens!).
      - Verifies an uncached random host so stale OS DNS cache for `claude.ai` cannot hide real DNS leaks.
      - Avoids false-positive Clash-fake-ip deadlocks for `vpn`, `external-proxy`, `none`, or `skip_clash=True`.
    """
    fake_ip_net = ipaddress.IPv4Network("198.18.0.0/15")
    fake_ip_active = False
    os_dns_resolved_real_ip = False
    try:
        infos = socket.getaddrinfo("claude.ai", 443, socket.AF_INET, socket.SOCK_STREAM)
        resolved = [str(i[4][0]) for i in infos if str(i[4][0]).count(".") == 3]
        fake_ip_active = any(ipaddress.IPv4Address(ip) in fake_ip_net for ip in resolved)
        os_dns_resolved_real_ip = bool(resolved) and not fake_ip_active
    except Exception:
        pass

    norm_mode = (proxy_mode or "clash").strip().lower()
    if skip_clash or norm_mode in ("vpn", "external-proxy", "none"):
        reason = "skipped_clash_fakeip_check_skip_clash" if skip_clash else f"skipped_clash_fakeip_check_in_{norm_mode}_mode"
        return {
            "clash_fake_ip_detected": fake_ip_active,
            "os_dns_resolved_real_ip": os_dns_resolved_real_ip,
            "udp53_responded": False,
            "direct_udp53_reached": False,
            "status": reason,
        }

    # Verify with an uncached random host so stale OS DNS cache for claude.ai cannot fake Clash TUN fake-ip!
    if fake_ip_active:
        try:
            nonce_host = f"ces-{os.urandom(4).hex()}.example.com"
            r_infos = socket.getaddrinfo(nonce_host, 443, socket.AF_INET, socket.SOCK_STREAM)
            r_ips = [str(i[4][0]) for i in r_infos if str(i[4][0]).count(".") == 3]
            if r_ips and not any(ipaddress.IPv4Address(ip) in fake_ip_net for ip in r_ips):
                fake_ip_active = False
                os_dns_resolved_real_ip = True
        except Exception:
            pass

    # Send a minimal DNS A query to 1.1.1.1:53 and inspect the returned A-record IP(s)!
    udp53_responded = False
    udp53_returned_fake_ip = False
    udp53_status = "not_tested"
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        dns_q = bytes([
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x07, 0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 0x03, 0x63, 0x6F, 0x6D,
            0x00, 0x00, 0x01, 0x00, 0x01,
        ])
        sock.sendto(dns_q, ("1.1.1.1", 53))
        resp, _ = sock.recvfrom(512)
        if resp and len(resp) >= 12:
            udp53_responded = True
            answers = _parse_dns_a_records(resp)
            udp53_returned_fake_ip = bool(answers) and all(
                ipaddress.IPv4Address(ip) in fake_ip_net for ip in answers
            )
            udp53_status = "hijacked_by_tun" if udp53_returned_fake_ip else "direct_udp53_responded"
    except Exception as exc:
        udp53_status = classify_socket_error(exc).get("status", "blocked_or_timeout")
    finally:
        sock.close()

    return {
        "clash_fake_ip_detected": fake_ip_active,
        "os_dns_resolved_real_ip": os_dns_resolved_real_ip,
        "udp53_responded": udp53_responded,
        "udp53_returned_fake_ip": udp53_returned_fake_ip,
        "direct_udp53_reached": bool(udp53_responded and not udp53_returned_fake_ip),
        "status": udp53_status,
    }


def probe_quic_udp443(*, host: str = "1.1.1.1", port: int = 443, timeout: float = 2.0) -> Dict[str, Any]:
    """Send a minimal QUIC v1 Initial-like UDP/443 datagram (should fail/timeout when UDP/443 REJECT is active)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        # Minimal 1200-byte QUIC version-negotiation trigger packet (unsupported version 0x0a0a0a0a)
        pkt = bytes([0xC0, 0x0A, 0x0A, 0x0A, 0x0A, 0x08]) + os.urandom(8) + bytes([0x08]) + os.urandom(8)
        pkt = pkt.ljust(1200, b"\x00")
        sock.sendto(pkt, (host, port))
        resp, _ = sock.recvfrom(2048)
        if resp:
            return {"quic_udp443_reached": True, "status": "quic_response_received"}
    except Exception as exc:
        info = classify_socket_error(exc)
        info["quic_udp443_reached"] = False
        return info
    finally:
        sock.close()
    return {"quic_udp443_reached": False, "status": "no_response"}


def probe_direct_ipv4_bypass(
    expected_proxy_ip: Optional[str],
    *,
    timeout: float = 4.0,
) -> Dict[str, Any]:
    """Verify whether non-proxied direct IPv4 HTTP egress succeeds outside proxy (including when proxy is down)."""
    raw_direct, info = probe_http_proxy_egress("direct", timeout=timeout)
    if not raw_direct:
        return {
            "direct_ipv4_reached": False,
            "direct_ipv4_bypass_detected": False,
            "status": info.get("status", "blocked_or_failed"),
        }
    matches = bool(expected_proxy_ip and raw_direct == expected_proxy_ip)
    bypass = not matches  # If expected_proxy_ip is None (proxy down!) and direct succeeded, that IS a fail-open bypass!
    return {
        "direct_ipv4_reached": True,
        "matches_proxy_egress": matches,
        "direct_ipv4_bypass_detected": bypass,
        "egress_hash": hash_ip(raw_direct),
        "status": (
            "routed_via_tun_same_egress"
            if matches
            else ("direct_fail_open_while_proxy_down" if not expected_proxy_ip else "different_direct_ip_leak")
        ),
    }


DEFAULT_CLOCK_HTTPS_URLS: Sequence[str] = (
    "https://www.cloudflare.com",
    "https://api.anthropic.com",
)
DEFAULT_CLOCK_DIRECT_HTTP_URLS: Sequence[str] = (
    "http://www.cloudflare.com",
    "http://www.baidu.com",
)


def probe_clock_skew(
    proxy_url: Optional[str] = "direct",
    *,
    urls: Optional[Sequence[str]] = None,
    direct_fallback_urls: Sequence[str] = DEFAULT_CLOCK_DIRECT_HTTP_URLS,
    timeout: float = 4.0,
) -> Dict[str, Any]:
    """Measure local UTC system clock skew via HTTP/HTTPS Date headers (zero UDP/123 NTP required).

    Works cleanly over TCP-only proxies or when NTP UDP/123 is blocked. Automatically falls back
    to plain HTTP direct HEAD requests if the configured proxy itself fails (e.g. when VLESS/Reality
    rejects connections because the local clock drifted by minutes or hours).
    """
    target_urls = list(urls) if urls is not None else list(DEFAULT_CLOCK_HTTPS_URLS)
    samples: List[Tuple[float, float, str]] = []  # (skew_s, server_utc_ts, host)
    fallback_used = False

    def _collect(p_url: Optional[str], cand_urls: Sequence[str]) -> None:
        for u in cand_urls:
            try:
                t0 = time.time()
                status, hdrs, _ = _http_request_via_proxy(p_url, u, method="HEAD", timeout=timeout, max_bytes=1024)
                t1 = time.time()
                if status <= 0:
                    continue
                date_hdr = hdrs.get("date")
                if not date_hdr:
                    continue
                dt = email.utils.parsedate_to_datetime(date_hdr)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                else:
                    dt = dt.astimezone(timezone.utc)
                if not (2024 <= dt.year <= 2040):
                    continue
                server_ts = dt.timestamp()
                local_mid = (t0 + t1) / 2.0
                skew = local_mid - server_ts
                host = (urllib.parse.urlparse(u).hostname or u).lower()
                samples.append((skew, server_ts, host))
            except Exception:
                continue

    _collect(proxy_url, target_urls)
    if not samples and proxy_url and str(proxy_url).strip().lower() != "direct":
        fallback_used = True
        _collect("direct", direct_fallback_urls)
    elif not samples and (not proxy_url or str(proxy_url).strip().lower() == "direct"):
        fallback_used = True
        _collect("direct", direct_fallback_urls)

    if not samples:
        return {
            "ok": False,
            "samples_collected": 0,
            "sources": [],
            "skew_seconds": None,
            "abs_skew_seconds": None,
            "server_utc_iso": None,
            "consensus_spread_seconds": None,
            "fallback_direct_http": fallback_used,
            "status": "unavailable",
        }

    skews = sorted(s[0] for s in samples)
    mid_idx = len(skews) // 2
    med_skew = round(skews[mid_idx], 2)
    abs_skew = round(abs(med_skew), 2)
    spread = round(skews[-1] - skews[0], 2) if len(skews) >= 2 else 0.0
    now_corrected = datetime.fromtimestamp(time.time() - med_skew, tz=timezone.utc)
    if abs_skew > 5.0:
        status_str = "severe"
    elif abs_skew > 2.0:
        status_str = "warn"
    else:
        status_str = "ok"
    return {
        "ok": True,
        "samples_collected": len(samples),
        "sources": [s[2] for s in samples],
        "skew_seconds": med_skew,
        "abs_skew_seconds": abs_skew,
        "server_utc_iso": now_corrected.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "consensus_spread_seconds": spread,
        "fallback_direct_http": fallback_used,
        "status": status_str,
    }


def probe_ip_reputation_signals(
    proxy_url: Optional[str],
    *,
    url: str = "https://api.ipapi.is/",
    timeout: float = 5.0,
) -> Dict[str, Any]:
    """Check exit IP for shared-pool abuse & proxy/abuser flags via api.ipapi.is (zero raw IP output).

    Detects two critical dirty-residential signals missed by basic ASN lookups:
      1. HTTP 429 on first request -> daily free quota already burned by other users sharing the same exit IP.
      2. Explicit is_abuser / is_proxy / is_vpn / is_tor flags from ipapi.is intelligence feeds.
    """
    try:
        status, _, body = _http_request_via_proxy(proxy_url, url, timeout=timeout, max_bytes=65536)
        if status == 429:
            return {
                "checked": True,
                "ok": False,
                "http_status": 429,
                "shared_pool_quota_exhausted": True,
                "flagged_risky": False,
                "status": "shared_pool_rate_limited_429",
            }
        if not (200 <= status < 300):
            return {
                "checked": False,
                "ok": False,
                "http_status": status,
                "shared_pool_quota_exhausted": False,
                "flagged_risky": False,
                "status": f"http_{status}",
            }
        data = json.loads(body)
        if not isinstance(data, dict):
            return {"checked": False, "ok": False, "status": "invalid_json"}
        is_abuser = bool(data.get("is_abuser"))
        is_proxy = bool(data.get("is_proxy"))
        is_vpn = bool(data.get("is_vpn"))
        is_tor = bool(data.get("is_tor"))
        is_datacenter = bool(data.get("is_datacenter"))
        is_bogon = bool(data.get("is_bogon"))
        comp = data.get("company") if isinstance(data.get("company"), dict) else {}
        asn = data.get("asn") if isinstance(data.get("asn"), dict) else {}
        flagged_risky = bool(is_abuser or is_proxy or is_vpn or is_tor)
        return {
            "checked": True,
            "ok": True,
            "http_status": status,
            "shared_pool_quota_exhausted": False,
            "is_abuser": is_abuser,
            "is_proxy": is_proxy,
            "is_vpn": is_vpn,
            "is_tor": is_tor,
            "is_datacenter": is_datacenter,
            "is_bogon": is_bogon,
            "company_type": str(comp.get("type") or "").strip().lower() or None,
            "asn_type": str(asn.get("type") or "").strip().lower() or None,
            "abuser_score": str(comp.get("abuser_score") or asn.get("abuser_score") or "").strip() or None,
            "flagged_risky": flagged_risky,
            "status": "flagged_risky" if flagged_risky else "clean",
        }
    except Exception as exc:
        return {
            "checked": False,
            "ok": False,
            "shared_pool_quota_exhausted": False,
            "flagged_risky": False,
            "error_type": type(exc).__name__,
            "status": "unavailable",
        }


def run_network_probes(
    *,
    proxy_url: str = "http://127.0.0.1:7898",
    proxy_mode: str = "clash",
    skip_clash: bool = False,
    stun_servers: Sequence[Tuple[str, int]] = DEFAULT_STUN_SERVERS,
    check_direct_ipv6: bool = True,
    include_metadata: bool = True,
    include_anthropic: bool = True,
    check_dns_and_quic: bool = True,
    check_direct_ipv4: bool = False,
    check_clock_skew: bool = True,
    include_ip_reputation: bool = True,
) -> Dict[str, Any]:
    """Run privacy-safe HTTP/SOCKS5 proxy, STUN UDP, DNS leak, QUIC, ASN/geo, Anthropic & IPv6 probes."""
    raw_proxy_ip, http_res = probe_http_proxy_egress(proxy_url)
    stun_list = list(stun_servers)
    if len(stun_list) > 1:
        def _probe_one(item: Tuple[str, int]) -> Dict[str, Any]:
            h, p = item
            r = probe_stun_udp(h, p, expected_proxy_ip=raw_proxy_ip, timeout=2.5, retries=0)
            if h.lower() in _DOMESTIC_STUN_CANARY_HOSTS:
                r["canary"] = "domestic_direct_leak_check"
            return r

        with ThreadPoolExecutor(max_workers=min(6, len(stun_list))) as pool:
            stun_results: List[Dict[str, Any]] = list(pool.map(_probe_one, stun_list))
    else:
        stun_results = []
        for host, port in stun_list:
            r = probe_stun_udp(host, port, expected_proxy_ip=raw_proxy_ip)
            if host.lower() in _DOMESTIC_STUN_CANARY_HOSTS:
                r["canary"] = "domestic_direct_leak_check"
            stun_results.append(r)
    responding = [r for r in stun_results if r.get("ok")]
    any_stun_mismatch = any(r.get("matches_proxy_egress") is False for r in responding)
    all_stun_match = bool(responding) and not any_stun_mismatch and all(
        r.get("matches_proxy_egress") is True for r in responding
    )
    out: Dict[str, Any] = {
        "proxy_url": proxy_url,
        "proxy_mode": proxy_mode,
        "http_proxy_probe": http_res,
        "stun_udp_probes": stun_results,
        "webrtc_udp_matches_proxy": all_stun_match,
        "webrtc_udp_ip_mismatch_leak": any_stun_mismatch,
        "webrtc_stun_any_responded": bool(responding),
    }
    if include_metadata:
        out["egress_metadata"] = probe_egress_metadata(proxy_url)
    if include_ip_reputation and raw_proxy_ip:
        out["ip_reputation"] = probe_ip_reputation_signals(proxy_url)
    if check_clock_skew:
        out["clock_skew"] = probe_clock_skew(proxy_url)
    if include_anthropic:
        out["anthropic_endpoints"] = probe_anthropic_endpoints(proxy_url)
    if check_direct_ipv6:
        out["direct_ipv6_probe"] = probe_direct_ipv6_egress()
    if check_dns_and_quic:
        norm_mode = (proxy_mode or "clash").strip().lower()
        out["dns_leak_probe"] = probe_dns_leak(proxy_mode=norm_mode, skip_clash=skip_clash)
        if skip_clash or norm_mode in ("vpn", "external-proxy", "none"):
            q_status = "skipped_clash_quic_check_skip_clash" if skip_clash else f"skipped_clash_quic_check_in_{norm_mode}_mode"
            out["quic_udp443_probe"] = {
                "quic_udp443_reached": False,
                "status": q_status,
            }
        else:
            out["quic_udp443_probe"] = probe_quic_udp443()
    if check_direct_ipv4 and proxy_url and proxy_url.lower() != "direct":
        out["direct_ipv4_probe"] = probe_direct_ipv4_bypass(raw_proxy_ip)
    return out
