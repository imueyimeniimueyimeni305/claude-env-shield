# Architecture Deep Dive

`claude-env-shield` is designed around four independent, composable defense layers. Each layer can be audited, applied, verified, and rolled back on its own.

## 1. Local Hygiene & Cleanup Engine (`cleanup.py`, `backup.py`)

### Why Decoupled Scopes?
A common failure mode of ad-hoc cleanup scripts is deleting an entire `~/.claude` folder, wiping user skills, hooks, commands, and MCP server configs while still missing `~/.claude.json` or proxy logs.

`claude-env-shield` separates cleanup into six orthogonal scopes:

1. **`identity`**: Performs JSON field-level scrubbing on `~/.claude.json` (`userID`, `machineID`, `anonymousId`, `oauthAccount`, `cachedStatsigGates`, etc.) while keeping harmless preferences; recycles `.credentials.json`, `ant-did`, `ant-device-registry.json`; quarantines Desktop app data.
2. **`telemetry`**: Recycles `~/.claude/telemetry`, `~/.claude/statsig`, `~/.claude/debug`.
3. **`sessions`**: Quarantines `~/.claude/projects` and `history.jsonl` so an operator cannot accidentally `--resume` an old JSONL transcript containing a prior `accountUuid`/`organizationUuid`.
4. **`third-party`**: Audits (read-only `manual-review`) third-party switchers (`CC-Switch`) and overriding env vars (`ANTHROPIC_BASE_URL`, `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, `CLAUDE_CONFIG_DIR`).
5. **`proxy-logs`**: Recycles `.log`/`.txt` files inside Clash Verge / Mihomo log folders so historical local ISP/direct IP traces cannot enter an AI coding agent's troubleshooting context.
6. **`browser`**: Audits Chrome `Preferences` (`accept_languages`, `selected_languages`) and Firefox `user.js`/`prefs.js` (`media.peerconnection.ice.proxy_only=true`).

### Hard Safety Invariants
- `audit` is 100% read-only; `clean` is dry-run unless `--apply` is explicitly supplied.
- Refuses to mutate if active `claude` / `Claude` processes are detected.
- Every mutation writes a SHA-256 `manifest.json` inside a timestamped backup folder and uses the OS Recycle Bin / quarantine instead of permanent delete. `ces restore --manifest <path>` reverses the transaction cleanly.

---

## 2. Fail-Closed Egress Guard (`cidr.py`, `guard_config.py`, `scripts/windows/`)

### Why Default-Outbound-Block + Exact CIDR Complement?
On Windows Firewall:
- Explicit **Allow** rules override the profile's Default Outbound Block. (A stock Windows install often has 100–250 enabled outbound Allow rules!)
- Explicit **Block** rules override **Allow** rules.

Therefore, a reliable fail-closed kill-switch requires **both**:
1. Setting Domain/Private/Public profiles to `DefaultOutboundAction Block` AND disabling pre-existing broad outbound Allow rules (processed in CIM-safe batches of 12, backed up in `outbound-allow.clixml` for clean restoration).
2. Creating an explicit **physical-NIC Block rule** covering the exact CIDR complement:
   $$\text{Blocked} = \text{0.0.0.0/0} \setminus (\text{RFC1918/Reserved} \cup \text{FirstHops}_{/32} \cup \text{Management}_{/32} \cup \text{AppDirect}_{/32})$$
   Collapsed via `ipaddress.collapse_addresses` into a compact prefix list.
3. Allowing outbound traffic ONLY on:
   - Loopback (`127.0.0.0/8`)
   - The TUN interface (`Meta`, matched resiliently across reboots via saved `InterfaceGuid` and `NetLuid`)
   - Exact `(proxy_core_exe, first_hop_ipv4, port, TCP/UDP)` on the physical NIC
   - Optional exact `(mgmt_exe, mgmt_ipv4, port, TCP)` on the physical NIC + `/32` `route-exclude-address` in Clash TUN
   - DHCP (`svchost.exe` `Dhcp` UDP 68 -> 67)
4. Blocking public IPv6 (`2000::/3`, `64:ff9b::/96`, `64:ff9b:1::/48`) independently so rollback of IPv4 guard never silently re-opens IPv6 leaks.
5. Optionally locking down Hyper-V / WSL (`DefaultOutboundAction Block`, `AllowHostPolicyMerge False`) and disabling VMware physical NIC bridging so guest VMs cannot silently bypass host firewall rules.

### Deployment Watchdog vs Runtime Fail-Closed
```mermaid
stateDiagram-v2
    [*] --> Inventory: Save .wfw, CLIXML, TUN GUID/NetLuid
    Inventory --> WatchdogArmed: Start independent watchdog
    WatchdogArmed --> Applied: Apply rules + DefaultOutbound=Block + WFP 5157
    Applied --> RolledBack: Timeout / error / rollback.flag
    Applied --> Committed: Independent verify passes -> commit.flag
    Committed --> RuntimeFailClosed: Watchdog exits permanently
    RuntimeFailClosed --> RuntimeFailClosed: Proxy crashes -> Traffic stays BLOCKED
```

---

## 3. Signed-Binary App-Direct Engine (`app_direct.py`)

When an operator needs selected local or remote-control applications to stay `DIRECT`, widening the firewall to whole subnets or `Any` ports destroys the kill-switch.

Instead, `app_direct.py` enforces:
- **Binary Pinning**: Each trusted executable is pinned by normalized full path and SHA-256 digest. If the app auto-updates, verification flags `sha256_changed` and pauses automatic learning until an administrator re-approves the new binary.
- **Exact Tuple Validation**: Only verified global IPv4 addresses (explicitly rejecting RFC1918, loopback, multicast, IPv6, and Mihomo `198.18.0.0/15` fake-IPs), ports `1..65535`, and `TCP`/`UDP` are accepted.
- **Rate & Cardinality Caps**: `max_addresses=512`, `max_tuples=2048`, `max_per_batch=16`, `max_per_hour=128`.

---

## 4. Three-Way Clash Drift & Privacy-Safe Probes (`clash_client.py`, `env_check.py`, `probes.py`)

1. **Three-Way Drift Detection**: Auto-discovers your installed Clash/Mihomo client and compares startup `config.yaml`, synthesized runtime YAML, and the **live Mihomo kernel** (via Windows Named Pipe `\\.\pipe\...`, Unix Domain Socket, or localhost HTTP controller) to expose silent drift such as `tun.auto-route: true -> false`, missing loopback listener, or a residential group accidentally allowing `DIRECT`. Supports both single-hop residential exits and chained `dialer-proxy` relays.
2. **Pure-Python RFC 5389 STUN vs HTTP Proxy Hash Comparison**: Confirms WebRTC UDP traffic traverses the exact same residential exit as HTTP traffic while keeping raw public IPs out of reports (`egress_hash` + `matches_proxy_egress`).
3. **Epistemic Discipline**: A socket timeout sets `firewall_drop_proven: false`. True proof requires Windows Security Log WFP Event ID `5157` or physical-interface packet capture.
