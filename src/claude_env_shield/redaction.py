"""Privacy-first redaction and address hashing utilities.

Public audit/probe reports MUST NEVER contain raw public IPs, emails, bearer
tokens, proxy URLs with credentials, or local usernames.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from typing import Any

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_RE = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_BEARER_RE = re.compile(r"(?i)\b(bearer|token|secret|password|apikey|api_key)\s*[:=]\s*[^\s,;\"']+")
_BEARER_SPACE_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}")
_ANTHROPIC_KEY_RE = re.compile(r"\bsk-ant-[A-Za-z0-9_-]{8,}\b")
_PROXY_CREDS_RE = re.compile(r"(?i)\b((?:https?|socks5h?)://)([^:@/\s]+):([^@/\s]+)@")
_WIN_USER_RE = re.compile(r"(?i)([A-Z]:\\Users\\)([^\\/\s\"']+)")
_UNIX_USER_RE = re.compile(r"([/\\](?:Users|home)[/\\])([^/\\\s\"']+)")


def hash_ip(address: str) -> str:
    """Return a stable SHA-256 digest of a normalized IP address."""
    normalized = str(ipaddress.ip_address(address.strip()))
    return hashlib.sha256(normalized.encode("ascii")).hexdigest()


def hash_ipv4_subnet24(address: str) -> str | None:
    """Return a redacted SHA-256 digest of the /24 IPv4 prefix (detects adjacent-IP reuse without storing raw IPs)."""
    try:
        ip = ipaddress.ip_address(address.strip())
    except ValueError:
        return None
    if ip.version != 4:
        return None
    net = ipaddress.IPv4Network(f"{ip}/24", strict=False)
    return hashlib.sha256(f"v4_24:{net}".encode("ascii")).hexdigest()


def is_public_ipv4(value: str) -> bool:
    """Return True only for global routable IPv4 addresses (rejects RFC1918, fake-IP, etc.)."""
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    if ip.version != 4 or not ip.is_global:
        return False
    # Explicitly exclude RFC 2544 benchmark range (198.18.0.0/15), commonly used
    # by Mihomo/Clash fake-ip mode.
    if ip in ipaddress.ip_network("198.18.0.0/15"):
        return False
    return True


def redact_text(text: str, *, redact_usernames: bool = True) -> str:
    """Scrub public IPv4s, emails, secrets, proxy credentials, and optionally home usernames."""
    if not text:
        return text

    def _replace_ipv4(match: re.Match[str]) -> str:
        raw = match.group(0)
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            return raw
        if ip.is_loopback or ip.is_private or ip.is_unspecified:
            return raw
        return f"[REDACTED_IP:{hash_ip(raw)[:8]}]"

    def _replace_ipv6(match: re.Match[str]) -> str:
        raw = match.group(0)
        if "::" not in raw and raw.count(":") < 3:
            return raw
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            return raw
        if ip.version != 6 or ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_unspecified:
            return raw
        return f"[REDACTED_IP6:{hash_ip(raw)[:8]}]"

    out = _PROXY_CREDS_RE.sub(r"\1[REDACTED_USER]:[REDACTED_PASS]@", text)
    out = _ANTHROPIC_KEY_RE.sub("[REDACTED_ANTHROPIC_KEY]", out)
    out = _BEARER_SPACE_RE.sub("Bearer [REDACTED_SECRET]", out)
    out = _BEARER_RE.sub(r"\1=[REDACTED_SECRET]", out)
    out = _EMAIL_RE.sub("[REDACTED_EMAIL]", out)
    out = _IPV4_RE.sub(_replace_ipv4, out)
    out = _IPV6_RE.sub(_replace_ipv6, out)
    if redact_usernames:
        out = _WIN_USER_RE.sub(r"\1<USER>", out)
        out = _UNIX_USER_RE.sub(r"\1<USER>", out)
    return out


def redact_structure(value: Any, *, redact_usernames: bool = True) -> Any:
    """Recursively redact strings in nested JSON-compatible structures (including dict keys)."""
    if isinstance(value, str):
        return redact_text(value, redact_usernames=redact_usernames)
    if isinstance(value, list):
        return [redact_structure(v, redact_usernames=redact_usernames) for v in value]
    if isinstance(value, tuple):
        return [redact_structure(v, redact_usernames=redact_usernames) for v in value]
    if isinstance(value, dict):
        return {
            redact_text(str(k), redact_usernames=redact_usernames): redact_structure(v, redact_usernames=redact_usernames)
            for k, v in value.items()
        }
    return value
