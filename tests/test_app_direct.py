import ipaddress
from pathlib import Path

from claude_env_shield.app_direct import (
    AppDirectLimits,
    AppDirectPolicy,
    TrustedBinary,
    merge_candidate_tuples,
    recompute_block_prefixes_for_policy,
    validate_candidate_tuple,
    verify_trusted_binaries,
)
from claude_env_shield.backup import sha256_file


def test_verify_trusted_binaries_detects_tampering(tmp_path: Path):
    exe = tmp_path / "TrustedApp.exe"
    exe.write_bytes(b"v1-binary-bytes")
    policy = AppDirectPolicy(
        trusted_binaries=[
            TrustedBinary(name="TrustedApp.exe", full_path=str(exe), sha256=sha256_file(exe))
        ]
    )
    ok = verify_trusted_binaries(policy)
    assert ok["ok"] is True
    assert ok["verified_count"] == 1

    # Simulate app upgrade changing binary hash -> must flag mismatch
    exe.write_bytes(b"v2-upgraded-binary")
    changed = verify_trusted_binaries(policy)
    assert changed["ok"] is False
    assert changed["mismatches"][0]["reason"] == "sha256_changed"


def _pub_ip(last: int) -> str:
    return str(ipaddress.IPv4Address((93 << 24) | (184 << 16) | (216 << 8) | last))


def test_validate_candidate_tuple_filters_fake_ip_and_untrusted():
    allowed = ["TrustedApp.exe"]
    ip1 = _pub_ip(10)
    assert (
        validate_candidate_tuple(
            process_name="TrustedApp.exe",
            address=ip1,
            port=443,
            protocol="tcp",
            allowed_process_names=allowed,
        )
        is not None
    )
    # Reject Mihomo fake-IP
    assert (
        validate_candidate_tuple(
            process_name="TrustedApp.exe",
            address="198.18.0.10",
            port=443,
            protocol="TCP",
            allowed_process_names=allowed,
        )
        is None
    )
    # Reject untrusted binary
    assert (
        validate_candidate_tuple(
            process_name="OtherApp.exe",
            address=ip1,
            port=443,
            protocol="TCP",
            allowed_process_names=allowed,
        )
        is None
    )
    # Reject out-of-range port
    assert (
        validate_candidate_tuple(
            process_name="TrustedApp.exe",
            address=ip1,
            port=0,
            protocol="TCP",
            allowed_process_names=allowed,
        )
        is None
    )


def test_merge_enforces_batch_cap_and_recomputes_blocks():
    policy = AppDirectPolicy(limits=AppDirectLimits(max_per_batch=2, max_tuples=10, max_addresses=10))
    ip1, ip2, ip3 = _pub_ip(11), _pub_ip(12), _pub_ip(13)
    c1 = validate_candidate_tuple(process_name="App.exe", address=ip1, port=443, protocol="TCP", allowed_process_names=["App.exe"])
    c2 = validate_candidate_tuple(process_name="App.exe", address=ip2, port=443, protocol="UDP", allowed_process_names=["App.exe"])
    c3 = validate_candidate_tuple(process_name="App.exe", address=ip3, port=443, protocol="TCP", allowed_process_names=["App.exe"])
    assert c1 and c2 and c3

    # 3 > max_per_batch(2) -> pauses safely
    paused = merge_candidate_tuples(policy, [c1, c2, c3])
    assert paused["paused"] is True
    assert paused["accepted"] == 0

    # 2 <= max_per_batch(2) -> accepted
    accepted = merge_candidate_tuples(policy, [c1, c2])
    assert accepted["paused"] is False
    assert accepted["accepted"] == 2

    prefixes = recompute_block_prefixes_for_policy(policy, first_hop_ips=["203.0.113.10"])
    assert f"{ip1}/32" not in prefixes
    assert f"{ip2}/32" not in prefixes
