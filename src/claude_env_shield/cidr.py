"""Exact IPv4 CIDR arithmetic for fail-closed physical-interface blocking.

Windows Firewall evaluates explicit Block rules BEFORE Allow rules. Rather than
leaving broad outbound Allow rules intact or poking wide CIDR holes, we compute
the exact complement of:
    0.0.0.0/0
      - reserved/RFC1918/loopback/link-local/multicast ranges
      - exact /32 proxy first-hop IPv4 endpoints
      - exact /32 remote-management IPv4 endpoints (optional)
      - exact /32 verified signed-app DIRECT IPv4 endpoints (optional)
and collapse the remaining prefixes into a minimal explicit physical-NIC Block
list.
"""

from __future__ import annotations

import ipaddress
from typing import Iterable, List, Sequence

RESERVED_IPV4_EXCLUSIONS: Sequence[str] = (
    "0.0.0.0/8",
    "10.0.0.0/8",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
)

# Public IPv6 global unicast + well-known & local-use NAT64 prefixes
PUBLIC_IPV6_BLOCK_PREFIXES: Sequence[str] = (
    "2000::/3",
    "64:ff9b::/96",
    "64:ff9b:1::/48",
)


def parse_ipv4_networks(values: Iterable[str]) -> List[ipaddress.IPv4Network]:
    """Parse CIDR strings, single IPv4s, or Windows 'start-end' ranges into collapsed networks."""
    nets: List[ipaddress.IPv4Network] = []
    for raw in values:
        item = str(raw).strip()
        if not item:
            continue
        if "-" in item:
            first, last = item.split("-", 1)
            nets.extend(
                ipaddress.summarize_address_range(
                    ipaddress.IPv4Address(first.strip()),
                    ipaddress.IPv4Address(last.strip()),
                )
            )
        else:
            net = ipaddress.ip_network(item, strict=False)
            if net.version != 4:
                raise ValueError(f"Expected IPv4 network, got: {item}")
            nets.append(net)
    return list(ipaddress.collapse_addresses(nets))


def subtract_ipv4_networks(
    base: Iterable[ipaddress.IPv4Network],
    cuts: Iterable[ipaddress.IPv4Network],
) -> List[ipaddress.IPv4Network]:
    """Subtract cut networks from base networks and return collapsed IPv4 networks."""
    current = list(ipaddress.collapse_addresses(list(base)))
    sorted_cuts = sorted(
        ipaddress.collapse_addresses(list(cuts)),
        key=lambda n: n.prefixlen,
    )
    for cut in sorted_cuts:
        updated: List[ipaddress.IPv4Network] = []
        for net in current:
            if net.subnet_of(cut):
                continue
            if cut.subnet_of(net):
                updated.extend(net.address_exclude(cut))
            else:
                updated.append(net)
        current = updated
    return list(ipaddress.collapse_addresses(current))


def compute_physical_block_prefixes(
    *,
    first_hop_ips: Iterable[str],
    management_ips: Iterable[str] = (),
    app_direct_ips: Iterable[str] = (),
    extra_exclusions: Iterable[str] = (),
) -> List[str]:
    """Compute minimal public IPv4 block prefixes for the physical interface."""
    cuts: List[str] = list(RESERVED_IPV4_EXCLUSIONS)
    for group in (first_hop_ips, management_ips, app_direct_ips):
        for raw_ip in group:
            addr = ipaddress.ip_address(str(raw_ip).strip())
            if addr.version != 4:
                raise ValueError(f"Only IPv4 addresses are allowed in IPv4 guard exclusions: {raw_ip}")
            cuts.append(f"{addr}/32")
    for raw_cidr in extra_exclusions:
        net = ipaddress.ip_network(str(raw_cidr).strip(), strict=False)
        if net.version != 4:
            raise ValueError(f"Expected IPv4 CIDR in extra_exclusions: {raw_cidr}")
        cuts.append(str(net))

    base = [ipaddress.IPv4Network("0.0.0.0/0")]
    remaining = subtract_ipv4_networks(base, parse_ipv4_networks(cuts))
    return [str(n) for n in remaining]
