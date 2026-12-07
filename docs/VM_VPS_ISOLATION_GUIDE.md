# VM, WSL & Dedicated VPS Isolation Guide

When host-level cleanup and browser profile isolation are not sufficient (for example, when separating completely independent client environments or avoiding any shared hardware/OS telemetry), isolate workloads at the VM or VPS layer.

## Option 1: Dedicated Local VM (VMware / Hyper-V / VirtualBox)

1. **Disable Direct Host Bridging**:
   - Do **not** attach the guest VM to a physical-NIC bridged adapter if your host enforces a Windows IPv4 kill-switch — bridged guests bypass host Windows Firewall rules completely!
   - When using `scripts/windows/ipv4-guard.ps1`, pass `-LockdownHyperV -DisableVMwareBridge` to seal WSL/Hyper-V and bridged bypass paths.
2. **Route Guest Traffic Through Host Loopback or Dedicated Guest Proxy**:
   - Run an isolated Clash/Mihomo instance inside the guest VM with its own fail-closed firewall (`scripts/linux/nft-guard.sh` inside Linux guests or `ipv4-guard.ps1` inside Windows guests).
3. **Align Guest OS Metadata**:
   - Set guest timezone to match your exit IP (`ces align --from-proxy --apply` or `timedatectl set-timezone <TARGET_IANA_TIMEZONE>`), matching display locale (e.g., `en-US`, `en-GB`, `ja-JP`), and a fresh machine-id (`/etc/machine-id` on Linux).

## Option 2: Dedicated Remote VPS + Chained Residential Exit

```text
Local IDE / SSH -> Upstream Relay (Fixed IPv4) -> Static Residential SOCKS5 Exit (TCP + UDP) -> Target
```

1. **Lock Down the Residential SOCKS5 Server (e.g., Dante)**:
   - Require strong per-user authentication.
   - Restrict inbound SOCKS5 access via `/32` firewall rules to ONLY your upstream relay egress IP(s) — never expose an open SOCKS5 proxy to `0.0.0.0/0`.
   - Enable UDP association (`udp.connect` / `udpreply`) so WebRTC STUN UDP and QUIC/DNS probes work cleanly end-to-end.
2. **Verify End-to-End from an Isolated Test Harness**:
   - Verify both **TCP** and **UDP** traversal on every relay node before switching production traffic.
   - Confirm that the residential group contains **zero `DIRECT` fallback** and that `ces probe` reports `webrtc_udp_matches_proxy: true` and `direct_ipv6_probe.direct_ipv6_reached: false`.
