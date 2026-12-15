"""v1.3.4 regression tests: unified Core-Direct + desktop fail-closed guard on macOS & Linux.

Covers:
  1. Version bump to 1.3.4.
  2. macOS `scripts/macos/pf-guard.sh`:
     - LF-only bytes on disk (zero CR) and valid bash syntax (when bash is present).
     - Default unified Core-Direct (`ALLOW_CORE_DIRECT=1`) with auto proxy core UID detection
       and hard refusal if proxy core UID matches the desktop login user UID.
     - Valid Darwin PF rule ordering:
         TUN `pass out quick on ${TUN_IF}`
         < public IPv6 block
         < physical-NIC RFC1918 DNS (53/853) block
         < split TCP (`flags any`) & UDP (no `flags any`!) `user ${CORE_PF_USER}` IPv4 allow
         < `block out log quick inet all`
         < `block out log quick inet6 all`
     - `chmod 644 "${PERSIST_CONF}"` in `commit` so rootless `ces doctor` can always detect
       committed LaunchDaemon persistence.
     - Backwards-compatible `--strict-first-hop-only` flag and Bash 3.2 safe array expansions.
  3. Linux `scripts/linux/nft-guard.sh`:
     - LF-only bytes on disk (zero CR) and valid bash syntax (when bash is present).
     - Default unified Core-Direct (`ALLOW_CORE_DIRECT=1`) with `--core-uid` / `--routing-mark`
       and desktop UID safety refusal.
     - Strict `nftables` ordering:
         `oifname "${TUN_IF}" meta nfproto ipv4 accept`
         < public IPv6 drop
         < physical-NIC RFC1918 DNS 53/853 drop
         < `meta skuid ${RESOLVED_CORE_UID} meta nfproto ipv4 meta l4proto { tcp, udp } accept`
         < `counter drop`
     - Safe empty-array expansions under `set -u` (`${FIRST_HOPS[@]+"${FIRST_HOPS[@]}"}`).
  4. Rootless macOS `ces doctor` scores 100/100 (Grade A) once `pf-guard.sh commit` is active,
     and Unix fix hints point directly to zero-arg `apply` / `commit`.
"""

from __future__ import annotations

from pathlib import Path
import shutil
import subprocess

import pytest

from claude_env_shield import __version__, env_check, privacy

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_v134_version_and_macos_pf_core_direct_invariants() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (1, 3, 4)

    pf_path = REPO_ROOT / "scripts" / "macos" / "pf-guard.sh"
    pf_bytes = pf_path.read_bytes()
    assert b"\r" not in pf_bytes
    pf = pf_bytes.decode("utf-8")

    # Unified Core-Direct default + strict opt-in + desktop UID isolation check
    assert "ALLOW_CORE_DIRECT=1" in pf
    assert "--strict-first-hop-only)" in pf
    assert "--core-uid)" in pf
    assert "detect_proxy_core_uid()" in pf
    assert "detect_desktop_uid()" in pf
    assert "allowing that UID would let browsers/Claude bypass TUN" in pf

    # Darwin PF strict syntax: TCP uses `flags any`, UDP MUST NOT use `flags any`
    tcp_core_rule = 'echo "pass out quick inet proto tcp from any to any user ${CORE_PF_USER} flags any keep state"'
    udp_core_rule = 'echo "pass out quick inet proto udp from any to any user ${CORE_PF_USER} keep state"'
    assert tcp_core_rule in pf
    assert udp_core_rule in pf
    assert "proto { tcp, udp } from any to any user" not in pf

    # Strict rule precedence: TUN < IPv6 block < LAN DNS 53/853 block < core-user IPv4 < final drop
    idx_tun = pf.index('echo "pass out quick on ${TUN_IF} inet all keep state"')
    idx_v6 = pf.index('echo "block out quick inet6 from any to { 2000::/3')
    idx_dns = pf.index('echo "block out quick inet proto { tcp, udp } from any to { 10.0.0.0/8')
    idx_core_tcp = pf.index(tcp_core_rule)
    idx_core_udp = pf.index(udp_core_rule)
    idx_drop_v4 = pf.index('echo "block out log quick inet all"')
    idx_drop_v6 = pf.index('echo "block out log quick inet6 all"')
    assert idx_tun < idx_v6 < idx_dns < idx_core_tcp < idx_core_udp < idx_drop_v4 < idx_drop_v6

    # Non-root doctor visibility on commit + Bash 3.2 safe array expansions
    assert 'chmod 644 "${PERSIST_CONF}"' in pf
    assert '${MGMT_IPS[@]+"${MGMT_IPS[@]}"}' in pf
    assert '${FIRST_HOPS[@]+"${FIRST_HOPS[@]}"}' in pf


def test_v134_linux_nft_core_direct_invariants_and_bash_syntax() -> None:
    nft_path = REPO_ROOT / "scripts" / "linux" / "nft-guard.sh"
    nft_bytes = nft_path.read_bytes()
    assert b"\r" not in nft_bytes
    nft = nft_bytes.decode("utf-8")

    # Unified Core-Direct default + fwmark + desktop UID isolation + safe empty arrays
    assert "ALLOW_CORE_DIRECT=1" in nft
    assert "--strict-first-hop-only)" in nft
    assert "--core-uid)" in nft
    assert "--routing-mark)" in nft
    assert "detect_proxy_core_uid()" in nft
    assert "detect_desktop_uid()" in nft
    assert "allowing that UID would let browsers/Claude bypass TUN" in nft
    assert '${MGMT_IPS[@]+"${MGMT_IPS[@]}"}' in nft
    assert '${FIRST_HOPS[@]+"${FIRST_HOPS[@]}"}' in nft

    # Strict nftables rule ordering: TUN < IPv6 drop < LAN DNS drop < skuid/fwmark IPv4 < counter drop
    idx_tun = nft.index('oifname \\"${TUN_IF}\\" meta nfproto ipv4 accept')
    idx_v6 = nft.index("ip6 daddr { 2000::/3")
    idx_dns = nft.index("ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } meta l4proto { tcp, udp } th dport { 53, 853 } counter drop")
    idx_mark = nft.index("meta mark ${ROUTING_MARK} meta nfproto ipv4 meta l4proto { tcp, udp } accept")
    idx_skuid = nft.index("meta skuid ${RESOLVED_CORE_UID} meta nfproto ipv4 meta l4proto { tcp, udp } accept")
    idx_drop = nft.index('echo "    counter drop"')
    assert idx_tun < idx_v6 < idx_dns < idx_mark < idx_skuid < idx_drop

    # Validate shell syntax with `bash -n` via stdin (works cleanly on POSIX and Windows Git Bash; skips WSL stubs)
    bash_candidates = [
        Path(r"C:\Program Files\Git\bin\bash.exe"),
        Path(r"C:\Program Files\Git\usr\bin\bash.exe"),
    ]
    bash_bin = next((str(p) for p in bash_candidates if p.is_file()), None)
    if not bash_bin:
        found = shutil.which("bash")
        if found and "system32" not in found.lower() and "windowsapps" not in found.lower():
            bash_bin = found
    if bash_bin:
        for script_p in (REPO_ROOT / "scripts" / "macos" / "pf-guard.sh", nft_path):
            proc = subprocess.run(
                [bash_bin, "-n"],
                input=script_p.read_bytes(),
                capture_output=True,
                timeout=10,
            )
            assert proc.returncode == 0, f"bash -n failed for {script_p}: {proc.stderr.decode('utf-8', 'replace')}"


def test_v134_macos_doctor_scores_100_with_committed_pf_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "mac_home"
    home.mkdir()
    privacy.apply_privacy_flags(home=home)

    monkeypatch.setattr(
        env_check,
        "inspect_unix_firewall_guard",
        lambda platform_name=None: {
            "available": True,
            "platform": "darwin",
            "pf_enabled": True,
            "ces_anchor_active": True,
            "requires_root": True,
            "kernel_verified": False,
            "detected_via": "committed_launchdaemon",
        },
    )
    monkeypatch.setattr(
        env_check,
        "inspect_os_locale_and_timezone",
        lambda *a, **kw: {
            "platform": "darwin",
            "macos_timezone": "America/Los_Angeles",
            "unix_iana_timezone": "America/Los_Angeles",
        },
    )
    monkeypatch.setattr(env_check, "inspect_browsers", lambda *a, **kw: {"chrome": {"profiles": []}, "firefox": {"profiles": []}})
    monkeypatch.setattr(env_check, "inspect_os_location_services", lambda *a, **kw: {"available": True, "location_enabled": False})
    monkeypatch.setattr(env_check, "audit_privacy_flags", lambda *a, **kw: privacy.audit_privacy_flags(home=home))
    monkeypatch.setattr(env_check, "audit_environment", lambda *a, **kw: type("A", (), {"findings": []})())

    report = env_check.run_doctor(
        expected_tz_substring="America/Los_Angeles",
        skip_clash=True,
        skip_firewall=False,
        home=None,
        platform_name="darwin",
    )
    assert report["health"]["score"] == 100
    assert report["health"]["grade"] == "A"
    assert report["findings"] == []

    # When uncommitted / inactive, fix hint should suggest zero-arg `pf-guard.sh apply`
    monkeypatch.setattr(
        env_check,
        "inspect_unix_firewall_guard",
        lambda platform_name=None: {
            "available": False,
            "platform": "darwin",
            "pf_enabled": False,
            "ces_anchor_active": False,
            "requires_root": True,
            "kernel_verified": False,
        },
    )
    report_off = env_check.run_doctor(
        expected_tz_substring="America/Los_Angeles",
        skip_clash=True,
        skip_firewall=False,
        home=None,
        platform_name="darwin",
    )
    assert report_off["health"]["score"] == 85
    ded = report_off["health"]["deductions"][0]
    assert ded["code"] == "firewall_unix_unverified_or_not_installed"
    assert "scripts/macos/pf-guard.sh apply" in ded["fix_hint"]
    assert "--first-hop" not in ded["fix_hint"]
