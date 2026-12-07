# Threat Model & Honest Boundaries

`claude-env-shield` is engineered for **local privacy hygiene** and **deterministic fail-closed network egress**. Being crystal clear about what it mitigates — and what it cannot solve — prevents false confidence.

## Threats Mitigated

| Threat | How `claude-env-shield` Mitigates It |
|---|---|
| **Residual local device/account identifiers after `logout`** | Field-level scrubbing of `~/.claude.json` (`userID`, `machineID`, `anonymousId`, `oauthAccount`), `.credentials.json`, `ant-did`, `statsig`, and `telemetry`. |
| **Accidental cross-account session `--resume`** | Quarantines old `~/.claude/projects/*.jsonl` & `history.jsonl` (which embed old `accountUuid` / `organizationUuid`) into a timestamped backup folder. |
| **WebRTC / STUN UDP leaking real IP while HTTP uses proxy** | Detects `tun.auto-route=false` drift, flags Firefox `proxy_only=true` suppression, and verifies native STUN UDP egress hash matches HTTP proxy egress hash. |
| **Direct IPv4 fallback when residential exit dies or Clash crashes** | Windows Firewall Default Outbound Block + explicit physical-NIC CIDR-complement Block + pinned `HTTPS_PROXY=http://127.0.0.1:7898` + residential group with zero `DIRECT` fallback. |
| **Direct public IPv6 leak bypassing IPv4-only proxy setups** | Independent persistent block on `2000::/3` and NAT64 prefixes (`64:ff9b::/96`, `64:ff9b:1::/48`) + optional Teredo disable + Clash `dns.ipv6: false`. |
| **Boot-time race window before Clash starts** | Firewall rules live in Windows `PersistentStore`, active before user login and before Clash starts; TUN rule checks handle pre-boot GUID/NetLuid representation. |
| **Proxy log leakage into agent context** | `proxy-logs` scope recycles Clash/Mihomo log files containing historical local/direct IP records. |
| **VM / WSL host-firewall bypass** | Optional Hyper-V/WSL `DefaultOutboundAction Block` (`AllowHostPolicyMerge False`) and VMware bridge adapter disablement. |
| **Remote admin self-lockout during deployment** | Pre-apply inventory captures active RDP/remote-control endpoints, writes `/32` physical routes + narrow rules, and arms an independent rollback watchdog until manual `commit`. |

## Out-of-Scope / What This Toolkit CANNOT Guarantee

1. **Server-Side Account Eligibility & Compliance**: Network routing, timezone alignment, and local cleanup do **not** replace platform requirements regarding physical residency, supported regions, or Terms of Service compliance.
2. **Billing, Payment Card, Phone, and KYC Signals**: Payment card BIN/issuer country, billing address, reused payment instruments, phone verification, or identity/KYC reviews are evaluated server-side and are completely outside local host hygiene.
3. **Upstream / Residential IP Reputation**: If an exit IP is already flagged as datacenter, abused, or shared across risky accounts, fail-closed routing only ensures traffic stays on that IP — it cannot clean a tainted IP.
4. **Cloud Account Language Settings**: Logged-in web apps (e.g., Outlook, Microsoft Account, Google Account) render according to each account's **cloud profile language**, independent of browser `Accept-Language`.
5. **Existing Proxied TCP Sessions During Node Failure**: During a remote residential node outage, already-established proxied sockets may stall or return buffered packets without representing a new direct leak; distinguish existing sockets from newly initiated physical-NIC packets when interpreting fault tests.
6. **Kernel/Hardware-Level Spoofing**: This toolkit intentionally avoids fragile kernel drivers, unsigned memory hooks, or invasive registry tampering. If hardware-level isolation is required, use a dedicated VM or separate machine.
