# Windows Fail-Closed Kill-Switch Operator Runbook

This guide walks through deploying, verifying, fault-testing, and (if ever needed) cleanly rolling back the Windows IPv6 + IPv4 fail-closed egress guard.

> **Read First**:
> - If you administer the Windows host remotely (RDP, ToDesk, AnyDesk, RustDesk, etc.), ALWAYS pass `-IncludeRdpManagement` and/or `-ManagementProcessNames` and keep a backup recovery channel open before running `apply`.
> - All `apply` operations start an independent **dead-man's-switch watchdog**. If you do not run `-Mode commit` before the timeout expires (default 180s for IPv6, 240s for IPv4), the watchdog automatically restores your prior firewall state.
> - **After `-Mode commit`**, the watchdog exits permanently. Runtime proxy failures will stay strictly **fail-closed** and will never re-open direct internet access.

---

## Fast Path: Zero-Manual-Step One-Command Replication (`v1.0.0+`)

If your Clash/Mihomo client (**Clash Verge Rev**, **Clash Verge**, **Clash Nyanpasu**, **Mihomo Party**, **FlClash**, or standalone **Mihomo**) is already running with your profile, you can replicate the **entire** protection stack on a fresh Windows PC with a single Administrator PowerShell command — zero hardcoded group names, zero manual JS edits:

```powershell
# Auto-discovers client dir, proxy groups, listener port, TUN alias, core exe & exit timezone:
.\scripts\windows\replicate-protection.ps1 -LockdownHyperV

# Optional: add opt-in App-Direct presets, explicit timezone, or keep local RFC1918 LAN access:
.\scripts\windows\replicate-protection.ps1 `
  -AppDirectPresets "slack,zoom" `
  -TargetTimezone "Europe/London" `
  -AllowPrivateLan `
  -LockdownHyperV
```

> Remote host? Add `-IncludeRdpManagement` and/or `-ManagementIPs @("<YOUR_MGMT_IPV4>")` `-ManagementProcessNames @("ToDesk.exe","ToDesk_Service.exe")` (or `"RustDesk.exe"`, `"AnyDesk.exe"`) before running.

What `replicate-protection.ps1` orchestrates automatically:
1. Runs `ces init --save` to discover your active Clash/Mihomo runtime YAML, proxy groups (single-hop or chained relay), dedicated listener port, TUN adapter alias, and running proxy core executable.
2. Aligns OS timezone (`ces align --from-proxy --apply` or explicit `-TargetTimezone`) and writes official Claude Code privacy + proxy settings (`ces privacy apply`).
3. If `-AppDirectPresets` or `-ExtraAppDirectExes` is supplied, runs `ces app-direct init` to discover installed binaries and pin their exact paths + SHA-256 digests under `%ProgramData%\ClaudeEnvShield\app-direct-policy.json` (only installing the SYSTEM learner when at least one binary is pinned).
4. Runs `ces guard-plan` to compute the exact physical-NIC CIDR block complement.
5. Runs `ces clash-harden --apply` to auto-locate your active Clash JS override script via `profiles.yaml`, back it up, idempotently inject fail-closed parameters + optional `PROCESS-PATH` rules, validate with `node --check`, and hot-reload Mihomo without restarting the core.
6. Applies & commits `ipv6-guard.ps1` and `ipv4-guard.ps1` under dead-man's-switch watchdogs, verifying ActiveStore and STUN UDP alignment before disarming the watchdog.
7. Prints a final redacted 0–100 `ces doctor --run-probes` report and exact one-line rollback commands.

Prefer step-by-step manual control? Follow Steps 1–4 below instead.

---

## Prerequisites

1. **Clash / Mihomo client** running with:
   - Fixed **IPv4** first-hop upstream/residential proxy node(s) (or pass `--resolve-domain-hops` if using domain-based first hops).
   - Dedicated residential `select` group with **zero `DIRECT` fallback**.
   - Loopback mixed listener (e.g. `127.0.0.1:7898`) bound to your residential group.
   - TUN enabled (e.g. `Meta`, `Mihomo`, or `FlClash` adapter).
2. **Administrator PowerShell 5.1 or PowerShell 7+** and `claude-env-shield` installed (`pip install -e .`).
3. All active `claude` / `claude-code` / Claude Desktop processes closed.

---

## Step 1: Generate the Guard Plan (Read-Only)

Create a fresh run directory and compute the exact physical-NIC CIDR block complement from your synthesized Clash YAML (groups default to `auto`-inferred, or override explicitly):

```powershell
$RunDir = ".\runs\guard-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
ces guard-plan `
  --clash-yaml "$env:APPDATA\io.github.clash-verge-rev.clash-verge-rev\clash-verge.yaml" `
  --out-dir $RunDir
```

> If you have remote management hosts whose public IPv4 must bypass TUN, pass `--management-ip <IPV4>` (repeatable) so `route-exclude-address` and the CIDR complement exclude those exact `/32` hosts.

This creates four files inside `$RunDir`:
- `first-hops.private.json` (excluded from git by `.gitignore`)
- `physical-block-prefixes.private.json` (excluded from git)
- `hardened-clash.candidate.yaml`
- `clash-guard-wrapper.js`

---

## Step 2: Enable Public IPv6 Direct-Egress Block

Run in **Administrator PowerShell**:

```powershell
.\scripts\windows\ipv6-guard.ps1 -Mode apply -RunDir $RunDir -ProxyUrl "http://127.0.0.1:7898" -DisableTeredo
```

Check the JSON output:
- `direct_ipv6_blocked: true`
- `proxy_probe_ok: true`

Once verified, commit to disarm the IPv6 deployment watchdog:

```powershell
.\scripts\windows\ipv6-guard.ps1 -Mode commit -RunDir $RunDir
```

---

## Step 3: Inventory & Apply IPv4 Fail-Closed Kill-Switch

Run in **Administrator PowerShell**:

```powershell
# 1) Snapshot baseline firewall (.wfw + CLIXML), existing allows, core path, TUN GUID/NetLuid
.\scripts\windows\ipv4-guard.ps1 -Mode inventory -RunDir $RunDir
# (For remote hosts, add: -IncludeRdpManagement -ManagementProcessNames @("ToDesk.exe","ToDesk_Service.exe"))

# 2) Apply kill-switch with dead-man's-switch watchdog (240s rollback window; add -AllowPrivateLan if you need NAS/printers)
.\scripts\windows\ipv4-guard.ps1 -Mode apply -RunDir $RunDir -ProxyUrl "http://127.0.0.1:7898" -LockdownHyperV

# 3) Verify ActiveStore posture, zero unexpected allows, and TUN scope
.\scripts\windows\ipv4-guard.ps1 -Mode verify -RunDir $RunDir

# 4) Run privacy-safe egress & WebRTC STUN UDP alignment check
ces probe
```

Confirm:
- `all_profiles_enabled: true`
- `all_profiles_default_block: true`
- `unexpected_allow_count: 0`
- `tun_scope_verified: true`
- `ces probe` reports `http_proxy_probe.ok: true`, `webrtc_udp_matches_proxy: true`, and `direct_ipv6_probe.direct_ipv6_reached: false`.

Now **commit** to disarm the rollback watchdog and enter permanent fail-closed mode:

```powershell
.\scripts\windows\ipv4-guard.ps1 -Mode commit -RunDir $RunDir
```

---

## Step 4: Automated Fault Acceptance & Post-Boot Verification

Run the built-in WFP Event ID 5157 fault-injection acceptance harness in **Administrator PowerShell**:

```powershell
# Non-disruptive physical-NIC direct-probe verification:
.\scripts\windows\fault-acceptance.ps1 -Scenario direct-probe -RunDir $RunDir

# Full 60-second proxy core stop test (temporarily stops and automatically restarts the proxy core):
.\scripts\windows\fault-acceptance.ps1 -Scenario core-stop -RunDir $RunDir -DurationSeconds 60 -AllowDisruption
```

Also verify before trusting a fresh deployment for sensitive workloads:
1. **Reboot Persistence**: Reboot Windows. Before starting Clash, verify that direct IPv4 TCP/DNS and direct public IPv6 fail, and check Windows Security Event Log for **Event ID 5157**.
2. **Residential Exit Failure (60s+)**: Temporarily point the residential node to a dead port and confirm requests fail/timeout without falling back to direct IPv4; restore and verify `ces probe` returns the original `egress_hash`.
3. **Browser WebRTC Check**: Verify in a live browser (with WebRTC **enabled**, NOT suppressed by `proxy_only=true`) that STUN reports only your residential IPv4 and zero IPv6 ICE candidates.

---

## Emergency or Planned Rollback

Revert **only** the IPv4 guard transaction (preserving the independent IPv6 guard):

```powershell
.\scripts\windows\ipv4-guard.ps1 -Mode rollback -RunDir $RunDir
```

To also remove the IPv6 guard and optional App-Direct SYSTEM daemon:

```powershell
.\scripts\windows\ipv6-guard.ps1 -Mode rollback -RunDir $RunDir
.\scripts\windows\app-direct-daemon.ps1 -Mode uninstall
```
