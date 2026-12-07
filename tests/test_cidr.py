import ipaddress
import pytest

from claude_env_shield.cidr import (
    compute_physical_block_prefixes,
    parse_ipv4_networks,
    subtract_ipv4_networks,
)


def test_compute_physical_block_excludes_exact_hops_and_rfc1918():
    first_hop = "203.0.113.10"
    mgmt = "198.51.100.5"
    app_direct = "192.0.2.42"
    prefixes = compute_physical_block_prefixes(
        first_hop_ips=[first_hop],
        management_ips=[mgmt],
        app_direct_ips=[app_direct],
    )
    nets = [ipaddress.IPv4Network(p) for p in prefixes]

    # Excluded addresses must NOT be inside any blocked prefix
    for allowed in (first_hop, mgmt, app_direct, "127.0.0.1", "10.0.0.1", "192.168.1.1", "172.16.5.5"):
        ip = ipaddress.IPv4Address(allowed)
        assert not any(ip in n for n in nets), f"{allowed} should be excluded"

    # Arbitrary neighboring public IPv4s MUST be inside the blocked set
    for blocked in ("203.0.113.11", "198.51.100.6", "192.0.2.43", "1.1.1.1", "8.8.8.8"):
        ip = ipaddress.IPv4Address(blocked)
        assert any(ip in n for n in nets), f"{blocked} should be blocked"


def test_parse_windows_range_and_subtract():
    nets = parse_ipv4_networks(["203.0.113.0-203.0.113.3"])
    assert nets == [ipaddress.IPv4Network("203.0.113.0/30")]
    rem = subtract_ipv4_networks(nets, parse_ipv4_networks(["203.0.113.1/32"]))
    assert ipaddress.IPv4Address("203.0.113.1") not in [ip for n in rem for ip in n]
    assert ipaddress.IPv4Address("203.0.113.2") in [ip for n in rem for ip in n]


def test_rejects_ipv6_in_ipv4_guard():
    with pytest.raises(ValueError):
        compute_physical_block_prefixes(first_hop_ips=["2001:db8::1"])
