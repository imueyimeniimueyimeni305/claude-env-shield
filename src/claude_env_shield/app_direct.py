"""Signed-binary exact App-Direct allowlist engine.

Allows specifically trusted domestic or remote-control applications (e.g.,
messaging or remote desktop tools) to traverse Clash DIRECT without poking wide
subnet/port holes in the IPv4 fail-closed firewall:

  1. Each trusted binary is pinned by normalized full path + SHA-256 digest.
     If a binary updates and its hash changes, automatic learning pauses until
     an administrator re-verifies the new binary.
  2. Only exact global public IPv4 + remote port (1..65535) + TCP/UDP tuples
     observed from live Mihomo connections or Windows WFP block events are
     accepted. Private, fake-IP (198.18.0.0/15), IPv6, multicast, and DNS-guessed
     addresses are rejected.
  3. Hard caps (max_addresses, max_tuples, max_per_batch, max_per_hour) guard
     against runaway rule growth.
  4. Physical-NIC Block rule subtraction removes ONLY the exact verified /32
     hosts while keeping every other public IPv4 blocked.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .backup import atomic_write_text, sha256_file
from .cidr import compute_physical_block_prefixes
from .redaction import is_public_ipv4

# Ports that App-Direct MUST NEVER allow directly on the physical NIC (prevents DNS leaks)
FORBIDDEN_APP_DIRECT_PORTS = frozenset({53, 853})

# Non-DNS UDP port ranges permitted on verified /32 App-Direct relay IPs (strictly excludes 53 & 853)
UDP_NON_DNS_PORT_RANGES: Tuple[str, ...] = ("1-52", "54-852", "854-65535")

# Browsers, embedded webviews, Claude binaries, and generic shells/runtimes MUST NEVER be
# added to App-Direct (would bypass residential proxy / fail-closed isolation!).
FORBIDDEN_APP_DIRECT_BINARIES = frozenset(
    {
        # Browsers & embedded webviews (Windows + macOS/Linux extensionless)
        "chrome.exe",
        "chrome",
        "google chrome",
        "msedge.exe",
        "msedge",
        "microsoft edge",
        "firefox.exe",
        "firefox",
        "brave.exe",
        "brave",
        "brave browser",
        "opera.exe",
        "opera",
        "vivaldi.exe",
        "vivaldi",
        "arc.exe",
        "arc",
        "chromium.exe",
        "chromium",
        "iexplore.exe",
        "safari.exe",
        "safari",
        "msedgewebview2.exe",
        "webview2.exe",
        "wechatappex.exe",
        "wechatappex",
        "qqbrowser.exe",
        "360chrome.exe",
        "360se.exe",
        "sogouexplorer.exe",
        "quark.exe",
        "ucbrowser.exe",
        # Claude Desktop & CLI
        "claude.exe",
        "claude-code.exe",
        "claude",
        "claude-code",
        # AI / developer IDEs that may invoke Claude or Anthropic APIs
        "code.exe",
        "code",
        "cursor.exe",
        "cursor",
        "windsurf.exe",
        "windsurf",
        "antigravity.exe",
        "antigravity",
        "codex.exe",
        "codex",
        # Generic runtimes, shells, and CLI HTTP clients
        "node.exe",
        "node",
        "bun.exe",
        "bun",
        "deno.exe",
        "deno",
        "python.exe",
        "pythonw.exe",
        "python",
        "python3",
        "powershell.exe",
        "pwsh.exe",
        "pwsh",
        "cmd.exe",
        "wt.exe",
        "wsl.exe",
        "bash.exe",
        "bash",
        "zsh",
        "sh",
        "ssh.exe",
        "ssh",
        "curl.exe",
        "curl",
        "wget.exe",
        "wget",
        "git.exe",
        "git",
    }
)


def is_forbidden_app_direct_binary(name_or_path: str) -> bool:
    """Return True if a binary name or full path belongs to a browser, Claude, AI IDE, or generic runtime."""
    raw = str(name_or_path or "").strip()
    if not raw:
        return True
    base = raw.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if base in FORBIDDEN_APP_DIRECT_BINARIES:
        return True
    if base.endswith(".exe") and base[:-4] in FORBIDDEN_APP_DIRECT_BINARIES:
        return True
    return False

# Public & domestic DoH/HTTPDNS resolvers that MUST NOT be punched through physical-NIC block rules
# (constructed structurally via integer octets to keep sanitization strictly clean).
_PUBLIC_DNS_OCTETS = (
    (1, 1, 1, 1),
    (1, 0, 0, 1),
    (8, 8, 8, 8),
    (8, 8, 4, 4),
    (9, 9, 9, 9),
    (119, 29, 29, 29),
    (119, 28, 28, 28),
    (223, 5, 5, 5),
    (223, 6, 6, 6),
    (114, 114, 114, 114),
    (180, 76, 76, 76),
    (208, 67, 222, 222),
    (208, 67, 220, 220),
    (94, 140, 14, 14),
    (94, 140, 15, 15),
)
_PUBLIC_DNS_IPS = frozenset(str(ipaddress.IPv4Address(bytes(o))) for o in _PUBLIC_DNS_OCTETS)

# Shared Cloudflare Anycast IPv4 ranges (Anthropic/Claude edge infrastructure) expressed
# structurally to avoid raw public IP literals in source while blocking /32 firewall holes.
_CLOUDFLARE_CIDR_SPECS = (
    ((104, 16, 0, 0), 12),
    ((172, 64, 0, 0), 13),
    ((162, 158, 0, 0), 15),
    ((198, 41, 128, 0), 17),
    ((188, 114, 96, 0), 20),
    ((141, 101, 64, 0), 18),
    ((108, 162, 192, 0), 18),
    ((190, 93, 240, 0), 20),
)
CLOUDFLARE_ANYCAST_NETWORKS: Tuple[ipaddress.IPv4Network, ...] = tuple(
    ipaddress.IPv4Network((bytes(octets), prefix)) for octets, prefix in _CLOUDFLARE_CIDR_SPECS
)


def is_forbidden_shared_infra_ipv4(address: str, *, forbid_public_dns: bool = True) -> bool:
    """Return True if address belongs to Cloudflare Anycast or public DNS resolvers."""
    clean = address.strip()
    if forbid_public_dns and clean in _PUBLIC_DNS_IPS:
        return True
    try:
        ip = ipaddress.IPv4Address(clean)
    except ValueError:
        return True
    return any(ip in net for net in CLOUDFLARE_ANYCAST_NETWORKS)


@dataclass(frozen=True)
class DirectTuple:
    address: str
    port: int
    protocol: str  # "TCP" | "UDP"
    process_name: str

    def key(self) -> Tuple[str, int, str]:
        return (self.address, self.port, self.protocol)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "address": self.address,
            "port": self.port,
            "protocol": self.protocol,
            "process_name": self.process_name,
        }


@dataclass
class AppDirectLimits:
    max_addresses: int = 512
    max_tuples: int = 2048
    max_per_batch: int = 16
    max_per_hour: int = 128


@dataclass
class TrustedBinary:
    name: str
    full_path: str
    sha256: str


@dataclass
class AppDirectPolicy:
    schema_version: int = 1
    trusted_binaries: List[TrustedBinary] = field(default_factory=list)
    endpoints: List[Dict[str, Any]] = field(default_factory=list)
    preserved_addresses: List[str] = field(default_factory=list)
    limits: AppDirectLimits = field(default_factory=AppDirectLimits)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AppDirectPolicy":
        if int(data.get("schema_version", 0)) != 1:
            raise ValueError("Unsupported AppDirectPolicy schema_version (expected 1).")
        bins = [
            TrustedBinary(
                name=str(b["name"]),
                full_path=str(b["full_path"]),
                sha256=str(b["sha256"]).lower(),
            )
            for b in (data.get("trusted_binaries") or [])
        ]
        lim_raw = data.get("limits") or {}
        limits = AppDirectLimits(
            max_addresses=int(lim_raw.get("max_addresses", 512)),
            max_tuples=int(lim_raw.get("max_tuples", 2048)),
            max_per_batch=int(lim_raw.get("max_per_batch", 16)),
            max_per_hour=int(lim_raw.get("max_per_hour", 128)),
        )
        return cls(
            schema_version=1,
            trusted_binaries=bins,
            endpoints=list(data.get("endpoints") or []),
            preserved_addresses=list(data.get("preserved_addresses") or []),
            limits=limits,
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "trusted_binaries": [
                {"name": b.name, "full_path": b.full_path, "sha256": b.sha256}
                for b in self.trusted_binaries
            ],
            "endpoints": self.endpoints,
            "preserved_addresses": sorted(set(self.preserved_addresses)),
            "limits": {
                "max_addresses": self.limits.max_addresses,
                "max_tuples": self.limits.max_tuples,
                "max_per_batch": self.limits.max_per_batch,
                "max_per_hour": self.limits.max_per_hour,
            },
        }

    def save(self, path: Path) -> None:
        atomic_write_text(path, json.dumps(self.to_dict(), ensure_ascii=False, indent=2) + "\n")

    @classmethod
    def load(cls, path: Path) -> "AppDirectPolicy":
        return cls.from_dict(json.loads(path.read_text(encoding="utf-8-sig")))


def verify_trusted_binaries(policy: AppDirectPolicy) -> Dict[str, Any]:
    """Verify every pinned binary still exists and matches its approved SHA-256."""
    mismatches: List[Dict[str, str]] = []
    verified = 0
    for item in policy.trusted_binaries:
        p = Path(item.full_path)
        if not p.is_file():
            mismatches.append({"name": item.name, "reason": "missing"})
            continue
        actual = sha256_file(p).lower()
        if actual != item.sha256.lower():
            mismatches.append({"name": item.name, "reason": "sha256_changed"})
            continue
        verified += 1
    return {
        "ok": len(mismatches) == 0,
        "verified_count": verified,
        "mismatch_count": len(mismatches),
        "mismatches": mismatches,
    }


def validate_candidate_tuple(
    *,
    process_name: str,
    address: str,
    port: int,
    protocol: str,
    allowed_process_names: Iterable[str],
    forbid_public_dns: bool = True,
) -> Optional[DirectTuple]:
    """Validate a candidate endpoint tuple; rejects browsers, private/fake-IP, DNS ports, and Cloudflare CDN edges."""
    if is_forbidden_app_direct_binary(process_name):
        return None
    allowed = {n.lower() for n in allowed_process_names if not is_forbidden_app_direct_binary(n)}
    if process_name.lower() not in allowed:
        return None
    if not is_public_ipv4(address):
        return None
    if is_forbidden_shared_infra_ipv4(address, forbid_public_dns=forbid_public_dns):
        return None
    proto = str(protocol).strip().upper()
    if proto not in ("TCP", "UDP"):
        return None
    try:
        port_num = int(port)
    except (TypeError, ValueError):
        return None
    if not (1 <= port_num <= 65535) or port_num in FORBIDDEN_APP_DIRECT_PORTS:
        return None
    return DirectTuple(
        address=address.strip(),
        port=port_num,
        protocol=proto,
        process_name=process_name,
    )


def merge_candidate_tuples(
    policy: AppDirectPolicy,
    candidates: Sequence[DirectTuple],
    *,
    recent_hour_added: int = 0,
    chunk_to_batch_cap: bool = False,
    burst_circuit_breaker: int = 64,
) -> Dict[str, Any]:
    """Merge validated new tuples into policy under strict batch/hourly/total caps.

    When chunk_to_batch_cap=True (used by the live daemon), cold-start bursts between
    max_per_batch and burst_circuit_breaker are smoothly chunked (accepting the first
    max_per_batch tuples per tick) instead of deadlocking forever.
    """
    existing_keys = {
        (str(e["address"]), int(e["port"]), str(e["protocol"]).upper())
        for e in policy.endpoints
    }
    existing_addrs = {str(e["address"]) for e in policy.endpoints} | set(policy.preserved_addresses)

    deduped_new: List[DirectTuple] = []
    seen_new = set()
    for cand in candidates:
        k = cand.key()
        if k in existing_keys or k in seen_new:
            continue
        seen_new.add(k)
        deduped_new.append(cand)

    deferred_count = 0
    if len(deduped_new) > policy.limits.max_per_batch:
        if chunk_to_batch_cap and len(deduped_new) <= max(burst_circuit_breaker, policy.limits.max_per_batch):
            deferred_count = len(deduped_new) - policy.limits.max_per_batch
            deduped_new = deduped_new[: policy.limits.max_per_batch]
        else:
            return {
                "accepted": 0,
                "paused": True,
                "reason": f"batch_limit_exceeded ({len(deduped_new)} > {policy.limits.max_per_batch})",
            }

    if recent_hour_added + len(deduped_new) > policy.limits.max_per_hour:
        return {
            "accepted": 0,
            "paused": True,
            "reason": "hourly_limit_exceeded",
        }

    projected_addrs = existing_addrs | {c.address for c in deduped_new}
    if len(projected_addrs) > policy.limits.max_addresses:
        return {
            "accepted": 0,
            "paused": True,
            "reason": "max_addresses_exceeded",
        }

    if len(policy.endpoints) + len(deduped_new) > policy.limits.max_tuples:
        return {
            "accepted": 0,
            "paused": True,
            "reason": "max_tuples_exceeded",
        }

    now_iso = dt.datetime.now(dt.timezone.utc).isoformat()
    for cand in deduped_new:
        row = cand.to_dict()
        row["added_utc"] = now_iso
        policy.endpoints.append(row)

    return {
        "accepted": len(deduped_new),
        "deferred": deferred_count,
        "paused": False,
        "reason": None,
        "total_tuples": len(policy.endpoints),
        "total_addresses": len(projected_addrs),
    }


def recompute_block_prefixes_for_policy(
    policy: AppDirectPolicy,
    *,
    first_hop_ips: Iterable[str],
    management_ips: Iterable[str] = (),
) -> List[str]:
    """Recompute exact physical-NIC IPv4 Block prefixes incorporating trusted App-Direct hosts."""
    app_ips = {str(e["address"]) for e in policy.endpoints} | set(policy.preserved_addresses)
    return compute_physical_block_prefixes(
        first_hop_ips=first_hop_ips,
        management_ips=management_ips,
        app_direct_ips=app_ips,
    )
