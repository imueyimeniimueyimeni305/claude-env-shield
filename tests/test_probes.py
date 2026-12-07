import errno
import ipaddress
import socket
import struct

from claude_env_shield.probes import (
    STUN_ATTR_MAPPED_ADDRESS,
    STUN_ATTR_XOR_MAPPED_ADDRESS,
    STUN_BINDING_RESPONSE,
    STUN_MAGIC_COOKIE,
    build_stun_binding_request,
    classify_socket_error,
    parse_stun_binding_response,
)


def test_stun_request_and_xor_mapped_response_roundtrip():
    tx_id, req = build_stun_binding_request()
    assert len(tx_id) == 12
    assert len(req) == 20

    # Construct valid RFC 5389 XOR-MAPPED-ADDRESS response for 1.1.1.1:54321
    ip_int = int(ipaddress.IPv4Address("1.1.1.1")) ^ STUN_MAGIC_COOKIE
    port_xor = 54321 ^ (STUN_MAGIC_COOKIE >> 16)
    attr = struct.pack("!HHBBHI", STUN_ATTR_XOR_MAPPED_ADDRESS, 8, 0, 0x01, port_xor, ip_int)
    resp = struct.pack("!HHI12s", STUN_BINDING_RESPONSE, len(attr), STUN_MAGIC_COOKIE, tx_id) + attr

    assert parse_stun_binding_response(resp, tx_id) == "1.1.1.1"
    assert parse_stun_binding_response(resp, b"\x00" * 12) is None


def test_stun_mapped_address_fallback():
    tx_id = b"123456789012"
    ip_int = int(ipaddress.IPv4Address("8.8.8.8"))
    attr = struct.pack("!HHBBHI", STUN_ATTR_MAPPED_ADDRESS, 8, 0, 0x01, 40000, ip_int)
    resp = struct.pack("!HHI12s", STUN_BINDING_RESPONSE, len(attr), STUN_MAGIC_COOKIE, tx_id) + attr
    assert parse_stun_binding_response(resp, tx_id) == "8.8.8.8"


def test_classify_socket_error_is_honest_about_firewall_proof():
    timeout_res = classify_socket_error(socket.timeout("timed out"))
    assert timeout_res["status"] == "timeout"
    assert timeout_res["firewall_drop_proven"] is False

    denied = OSError(errno.EACCES, "Permission denied")
    denied_res = classify_socket_error(denied)
    assert denied_res["status"] == "blocked"
    assert denied_res["os_denied_socket_operation"] is True
    assert denied_res["firewall_drop_proven"] is False
