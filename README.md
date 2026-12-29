# claude-env-shield

[English](README.md) | [简体中文](README.zh-CN.md)

**All-in-one cross-platform local environment hygiene, multi-slot identity switching, isolated native browser launcher, auto-discovered fail-closed OS firewall kill-switch (Windows / macOS / Linux), privacy-safe WebRTC/IPv6/ASN verification, and zero-dependency local Web Dashboard for Claude & Claude Code.**

---

## Choose Your Mode

`claude-env-shield` (`ces`) works globally for **every** Claude & Claude Code user — whether you use direct internet, a commercial VPN, a standalone proxy, or Clash/Mihomo:

- **Path A — Universal Local Hygiene & Account Isolation (Zero Proxy / Zero Firewall Required)**
  Works out of the box on Windows, macOS, and Linux with no Clash client: `ces audit`, `ces clean`, `ces uninstall`, `ces reset-wizard`, `ces preflight --skip-clash --skip-firewall`, `ces identity`, `ces browser launch`, `ces sessions`, `ces privacy`, and `ces ui`.
- **Path B — Full-Stack Fail-Closed Egress Guard (Clash / Mihomo + OS Kill-Switch)**
  Run `ces init --save` once to auto-discover your installed client (**Clash Verge Rev**, **Clash Verge**, **Clash Nyanpasu**, **Mihomo Party**, **FlClash**, or standalone **Mihomo**), your custom proxy-group names (single-hop or chained relay), dedicated listener/mixed port, and TUN interface — with **zero** hardcoded group names or regional assumptions.
- **Path C — Claude Cage (CC Cage) VM Dual-Engine Isolation (`v1.4.0`, Zero Host Interference)**
  For virtualization-capable machines, keep your host OS 100% untouched (local language, local timezone, all domestic apps direct) while running Claude inside [Lee-xeo/Claude-Cage](https://github.com/Lee-xeo/Claude-Cage)'s Debian 13 VM. Use `ces cage detect`, `ces cage sync-proxy --apply` (bridges non-loopback Clash relay + residential chains via memory stdin), `ces cage install-plugin --apply` (official sidebar plugin), `ces doctor --mode cage`, `ces preflight --mode cage`, and `ces reset-wizard --mode cage --apply` for cross-boundary host cleanup + ban-ledger protection.

---

## Capability Matrix (`v1.5.3`)

| Pillar | Capabilities Included in `v1.5.3` | Commands / Scripts |
|---|---|---|
| **1. Auto-Discovery & Global Config** | Automatically detects installed Clash/Mihomo clients (Clash Verge Rev, Mihomo Party / Clash Party `work/config.yaml`, FlClash `com.follow\clash`, Nyanpasu, standalone Mihomo; HTTP, live Windows Named Pipe fallback, **live macOS/Linux Unix Domain Socket auto-discovery + sibling `config.yaml` controller fallback**), infers custom residential & upstream groups (**single-hop** or **chained**), preserves user `hosts:` and supports `--hosts-from-plan`, auto-bumps colliding listener ports, supports `external-proxy` / `vpn` / `none` modes without `preflight` deadlocks, and aligns timezones across 80+ global regions | `ces init --save`, `ces config show`, `ces align --from-proxy --apply` |
| **2. Fail-Closed Post-Ban Reset, Ban Ledger & Strict Pre-Flight Gate** | Records SHA-256 digests of banned exit IPs (`/32` + `/24` warning), browser/identity slots, and banned email hashes (for global + local `git config user.email` collision detection) in `~/.ces-state/ban-ledger.json` (`0600`); **`ces reset-wizard --apply`** fails closed if banned IP cannot be probed, isolates per-DB SQLite errors, handles live Clash log locks, cleans macOS Safari `Cookies.binarycookies` + `History.db` + sandbox storage, Firefox `places.sqlite` Gecko triggers + `logins.json`, Chromium `History`/`downloads`/`Login Data`/`Preferences`/`WebStorage` buckets, Windows WSL (preserving protected `skills/`/`hooks/`), `HKCU\Environment` `CLAUDE_CONFIG_DIR`, `.mcp.json` nested tokens & `~/.mcp-auth`; **`ces preflight`** strictly blocks stopped/unverified WSL2, polluted `ces-slot:*` profiles, unpurged `~/.ces-backups`, true OS-vs-exit TZ drift (ignoring `TZ` env), and any unreachable/403/451 Anthropic endpoint; **`ces backups purge --apply --shred`** zero-overwrites & deletes read-only and Windows `>260`-char `MAX_PATH` (`\\?\`) Electron/Chromium backups safely | `ces reset-wizard --banned-slot <old> --purge-all-claude-dir --apply`, `ces backups purge --apply --shred`, `ces preflight --target-slot <new> --bind-slot` |
| **3. Forensic Deep Uninstall & Browser SQLite Scrub** | Multi-channel CLI/Desktop removal (native, npm, bun, winget, MSIX Appx `Claude_*`, brew `claude`/`claude-code`, plus leftover empty global `node_modules/@anthropic-ai` across Homebrew/nvm/fnm/bun/npm); `CLAUDE_CONFIG_DIR`-aware full purge; IDE extensions + `globalStorage` + surgical `state.vscdb` SQLite secret scrub; Chromium 115+ `WebStorage` buckets, HSTS/Local Storage/Service Worker (`--purge-deep-browser-caches`), **`History:visited_links` cascade-safe SHA-256 + `PRAGMA integrity_check` verification**, Firefox `moz_origins`/`moz_icons`, **all Chromium/Firefox variants + embedded Electron webviews (`Codex`, `ChatGPT`, `Cursor`, `Windsurf`, `Antigravity` + `Partitions/*`, surgical Claude-only scrub)**; all-browser + system-wide `NativeMessagingHosts`; **OS Trash backup residue audit**, read-only `~/Downloads` installer reminder, Safari TCC transparency, and expanded Win32/macOS Keychain/Linux `secret-tool` purge | `ces uninstall --apply`, `ces browser clean-cookies --include-antifraud-domains --apply`, `ces browser delete-slot <slot> --apply` |
| **4. Backup-First Cleanup, Location Guard & Claude Directory Isolation** | Read-only audit by default; refuses to run while Claude is active; field-level `~/.claude.json` scrubbing (`userID`, `machineID`, `anonymousId`, `oauthAccount`); **OS physical Location Services check & 1-click disable** (Windows Registry + `lfsvc`, macOS `locationd`, Linux `geoclue`) + **browser Geolocation block-all** (`geolocation=2` auto-enforced on isolated slots); **Claude Code `permissions.deny` directory isolation** blocking Claude from reading domestic messaging/cloud-drive data, browser profiles, `.ssh`/`.aws`, and `.ces-backups`; **SHA-256 backup + OS Trash/Recycle Bin only** + 1-click restore | `ces audit`, `ces clean --apply`, `ces restore`, `ces privacy audit`, `ces privacy apply`, `ces privacy isolate-dirs --apply`, `ces privacy disable-location --apply` |
| **5. Multi-Slot Identity, Isolated Chrome/Edge/Firefox & Sessions** | Archive & switch named local Claude identity slots cleanly; launch **native signed Chrome, Edge, or Firefox (`--browser firefox` — clean Gecko/SpiderMonkey/NSS engine when Chromium hits Sift/hCaptcha stateless fingerprint caching!)** with isolated profile dirs, auto-resolved proxy, geolocation block & DoH/QUIC disable; backup & clean **only** `claude.ai`/`anthropic.com` browser storage; per-project session disk explorer & selective pruner | `ces identity save/list/switch/delete`, `ces browser launch --slot slot-a`, `ces browser launch --slot slot-ff --browser firefox`, `ces browser clean-sites --apply`, `ces sessions list` |
| **6. Health Score (0–100), Port Hygiene, Anti-Injection, Clock Sync & IP Reputation** | Deterministic **0–100 Health Score (A–F)**; **well-known default proxy port fingerprint audit (`7890`/`7891`/`1080`/`10808`/`10809` -> `-8`, zero-risk move to `18000–48999` via `--randomize-ports`)**; **unsigned client-injection / spoofing mod detector (`NODE_OPTIONS --require`/`LD_PRELOAD`/`DYLD_INSERT_LIBRARIES`/`LiteLoaderCC` -> `-10` & preflight blocker)**; **third-party `ANTHROPIC_BASE_URL` relay telemetry-leak guard (`-10` & preflight blocker if `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` is missing)**; **zero-NTP HTTP/HTTPS UTC clock-skew probe (`>5s` blocks preflight & deducts `-15`) + one-click `ces align --sync-clock --apply` + Windows boot/logon HTTP clock calibration**; **exit IP shared-pool & abuser probe via `api.ipapi.is`**; 4-way Clash drift audit (**dual-layer `udp:false` STUN fall-through audit, `NETWORK,UDP,REJECT` recognition, live Windows `Find-NetRoute` + `Get-NetNeighbor` TUN health**); **per-executable + semantic custom physical-NIC IPv4 firewall coverage audit** + **SYSTEM Scheduled Task 3-level ACL LPE audit**; ALL-browser English alignment; **401/403/429/529** root-cause triage | `ces clash-harden --randomize-ports --apply`, `ces align --sync-clock --apply`, `ces doctor --target-slot slot-a --run-probes`, `ces browser align-lang --lang en-US --apply`, `ces probe`, `ces triage --code 403 --run-probes` |
| **7. Zero-Manual-Step Clash Hot-Hardening (Blackout-Proof Direct DNS, Payload Reload & High Ports)** | Auto-discovers active Clash JS override & YAML, enforces `tun.stack: mixed` & `dns.listen: 127.0.0.1:1053` (when `allow-lan: false`), **`v1.5.3` preserves live Named Pipe / Unix Socket HTTP 4xx errors during transport fallback so inline `{"payload": ...}` hot-reload triggers automatically on Windows Service Mode (alongside encrypted `direct-nameserver` blackout-proof domestic DNS)**, supports **`--randomize-listener-port`** (randomize only dedicated listener while keeping existing `mixed-port` uninterrupted) and **`--randomize-ports`** (randomize both to `18000–48999` and auto-sync `~/.claude/settings.json` + `~/.ces-state/config.json`), case-deduplicates preserved domestic `PROCESS-NAME` rules, pins Layer 4 dual-layer `<residential_group>` + immediate `REJECT` STUN/TURN backstop, and auto-rolls back on failed self-check | `ces clash-harden --apply`, `ces clash-harden --randomize-listener-port --apply`, `ces clash-harden --randomize-ports --apply`, `ces app-direct audit`, `scripts/windows/replicate-protection.ps1` |
| **8. Unified Kill-Switch, Offline HTML Manual & CC Cage Dual-Engine (`v1.4.3`)** | One unified standard across **Windows / macOS / Linux** (Windows stages SYSTEM tasks into 3-level SID-locked `%ProgramData%\ClaudeEnvShield\scripts\` eliminating LPE, deploys scoped local-only `CES-Allow-Mihomo-TUN-Mixed-Inbound` with `Public`-profile & broad-inbound auditing, waits up to 60s for late-starting TUN on cold reboot (`-WaitForTunSeconds 60`) and post-verifies `198.18.0.0/15` via `Find-NetRoute` without silent NUD false-greens, binds `dns.listen` to `127.0.0.1:1053` when `allow-lan` is false, auto-covers `claude.exe` / `T3 Code` / `Codex` / browsers, preserves custom `NO_PROXY` entries, and auto-exempts Claude Cage binaries; macOS `pf-guard.sh` & Linux `nft-guard.sh` run instant post-apply self-tests with `< 6s` auto-rollback); **standalone zero-dependency redacted Offline Interactive HTML User Manual (`ces manual --open`)**; **CC Cage dual-engine bridge + official sidebar plugin** | `ces manual --open`, `ces cage detect`, `ces cage sync-proxy --apply`, `ces cage install-plugin --apply`, `ces doctor --mode cage`, `ces ui --open` |

---

## Architecture Overview

```mermaid
flowchart LR
    subgraph Device["Local Host (Windows / macOS / Linux)"]
        CC["Claude Code CLI\n(Optional Pinned Loopback Proxy)"]
        BR["Isolated Native Browser\n(ces browser launch)"]
        APP["Opt-In Local App\n(Pinned Path + SHA-256)"]
        CLASH["Clash / Mihomo Core\n(Auto-Discovered TUN + Loopback Port)"]
        FW["OS Firewall Kill-Switch\nWin Firewall / macOS pf / Linux nft\nDefault Outbound: BLOCK | Public IPv6: BLOCK"]
    end

    UP["First-Hop Relay or Direct Exit\n(Exact /32 First-Hop Allow)"]
    RES["Static Residential Exit\n(Single-Hop or Chained dialer-proxy,\nZero DIRECT Fallback)"]
    TGT["Target Services\n(HTTP + WebRTC STUN UDP)"]
    DIR["Opt-In App-Direct\n(Exact /32 + Port + Proto)"]

    CC -->|"Loopback Listener"| CLASH
    BR -->|"TUN (TCP + UDP)"| CLASH
    APP -->|"Optional PROCESS-PATH"| CLASH
    CLASH -->|"Pinned First Hop Only"| FW
    FW -->|"Allowed /32 First Hop"| UP
    UP -->|"Tunnel"| RES
    RES --> TGT
    FW -.->|"Optional Exact /32 Allow"| DIR
    FW -- "All Other Direct IPv4 / Public IPv6" --> DROP["DROPPED (WFP 5157 / pf / nft)"]
```

---

## Quick Start

### 1. Install (Python 3.9+)

```bash
git clone https://github.com/imueyimeniimueyimeni305/claude-env-shield.git
cd claude-env-shield

# On macOS Homebrew / Debian / Ubuntu (PEP 668), create a virtualenv first:
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

### 2. Auto-Discover Your Environment & Audit (100% Read-Only)

```bash
# Auto-detect local Clash/Mihomo client, custom proxy groups, port & TUN (or external-proxy / vpn / none)
ces init --save

# Inspect resolved config (zero secrets, saved in ~/.ces-state/config.json)
ces config show

# Full local residue audit (Native Messaging Hosts, OS Credentials, CC-Switch, proxy logs)
ces audit --scopes all

# 0-100 health score + live redacted probes (automatically compares OS timezone to your exit IP!)
ces doctor --run-probes
# Not using Clash or an OS firewall? Run hygiene-only mode:
ces doctor --skip-clash --skip-firewall

# Launch the zero-dependency local Web Dashboard on 127.0.0.1:8765
ces ui --open

# Generate a standalone offline interactive HTML handbook tailored to this machine (0 raw IPs)
ces manual --run-probes --open

# Optional Path C (CC Cage VM Dual-Engine): detect Cage, sync Clash proxy chain via stdin, install sidebar plugin
ces cage detect
ces cage sync-proxy --apply
ces cage install-plugin --apply
ces doctor --mode cage
```

### 3. Forensic Uninstall, Post-Ban Reset, Privacy Opt-Out & Sessions

```bash
# Forensic uninstall preview (dry-run — discovers CLI, Desktop/Cowork caches, IDE state.vscdb,
# .claude.json.backup*, workspace tokens, NativeMessagingHosts, WSL, and browser SQLite cookies)
ces uninstall --scan-workspace /path/to/projects

# Execute full uninstall + cache/account purge (keeps skills/hooks/mcp by default; add
# --purge-all-claude-dir for bare-metal wipe, and --include-browser-cookies after closing browsers)
ces uninstall --include-browser-cookies --scan-workspace /path/to/projects --apply

# Complete numbered post-ban reset sequence (on any Windows / macOS / Linux host):
# Step 1: Close Claude, IDEs & ALL browsers, then record banned IP + full deep wipe (fail-closed if IP probe fails)
ces reset-wizard --banned-slot slot-old --purge-all-claude-dir --apply
# Step 2: Switch your proxy/VPN to a BRAND-NEW static residential ISP IP (different /24 preferred)
# Step 3: Align OS timezone to your new exit IP
#   Windows (Admin PowerShell): ces align --from-proxy --apply
#   macOS / Linux: run `ces align --from-proxy` first to print the exact `sudo systemsetup` / `sudo timedatectl` command, then run it with sudo
ces align --from-proxy --apply
# Step 4: Permanently wipe plaintext backup copies of old credentials/cookies once verified (+ empty OS Trash)
ces backups purge --apply --shred
# Step 5: Pass the hard pre-login readiness gate & bind the new slot to the new exit IP
ces preflight --target-slot slot-new --bind-slot
# (For non-Clash / VPN users: add --skip-clash --skip-firewall)
# Step 6: Launch isolated native Chrome (verifies live ban-ledger IP + auto-aligns --lang/--tz to exit country!)
ces browser launch --slot slot-new

# Daily backup-first cleanup & 1-click restore
ces clean --scopes identity,telemetry,sessions,proxy-logs --apply
ces restore --manifest ~/.ces-backups/<run-folder>/manifest.json

# Write official Claude Code telemetry opt-out flags + permissions.deny directory isolation into ~/.claude/settings.json
ces privacy apply

# Check or disable OS physical Location Services (prevents Wi-Fi BSSID coordinate leaks)
ces privacy disable-location --apply

# Scan installed domestic apps missing from App-Direct & detect conflicting accelerators/browsers
ces app-direct audit

# Inspect per-project session disk usage & selectively prune transcripts > 30 days old
ces sessions list --sort size
ces sessions prune --older-than-days 30 --apply
```

### 4. Multi-Slot Identity Switching, Isolated Browser & Error Triage

```bash
# Archive and switch local Claude identity slots
ces identity save slot-a
ces identity list
ces identity switch slot-a --apply

# Launch native Chrome with an isolated profile (auto-uses your saved proxy; pass --lang for your locale)
ces browser launch --slot slot-a --lang en-US

# Clean ONLY claude.ai / anthropic.com browser site data or SQLite cookies (leaves other sites intact)
ces browser clean-sites --apply
ces browser clean-cookies --apply

# Diagnose HTTP 401 / 403 / 429 / 529 with live environment signals
ces triage --code 403 --run-probes
```

### 5. Cross-Platform Fail-Closed Kill-Switch (Optional Path B)

- **Windows One-Command Unified Standard Setup** (Administrator PowerShell — one unified standard for local and remote PCs: sets Clash `tun.stack: mixed`, preserves `GEOIP,CN,DIRECT` so all domestic apps & child processes route DIRECT natively, disables Windows Location Services, applies Claude `permissions.deny` directory isolation, blocks public IPv6 globally, and enforces physical-NIC IPv4 `Block` rules **strictly on Claude, browsers, Node/Bun & AI IDEs** while keeping `DefaultOutboundAction = Allow` so UU Remote / ToDesk / Sunlogin / RDP P2P UDP and domestic software never break!):
  ```powershell
  # One unified command (works on both local PCs and remote PCs; auto-migrates legacy v1.2.x firewall!):
  .\scripts\windows\replicate-protection.ps1
  # Or simply right-click scripts\windows\run-admin-protection.cmd -> "Run as administrator"!
  ```
- **Windows Step-by-Step Runbook (Watchdog + WFP 5157 Fault Acceptance)**: See [docs/WINDOWS_FAIL_CLOSED_GUIDE.md](docs/WINDOWS_FAIL_CLOSED_GUIDE.md).
- **macOS (`pf` anchor kill-switch — unified Core-Direct preserves all Clash `DIRECT` domestic websites/apps while keeping browsers/Claude 100% fail-closed if TUN drops, with 10s `utunX` watcher & IPv4/IPv6 SSH safety)**:
  ```bash
  # One command (auto-detects Clash utunX & root core UID; pass --strict-first-hop-only --from-guard-plan <dir> to disable Clash DIRECT):
  sudo ./scripts/macos/pf-guard.sh apply
  # Verify both domestic DIRECT sites and `ces probe` succeed, then commit (installs reboot LaunchDaemon & disarms watchdog):
  sudo ./scripts/macos/pf-guard.sh commit
  ```
- **Linux (`nftables` kill-switch — unified Core-Direct via privileged core UID / `--routing-mark`, preserves Clash `DIRECT` & local Docker bridges with SSH safety)**:
  ```bash
  sudo ./scripts/linux/nft-guard.sh apply --management-ip <YOUR_SSH_CLIENT_IP>
  # Verify both domestic DIRECT sites and `ces probe` succeed, then commit (installs systemd unit & disarms watchdog):
  sudo ./scripts/linux/nft-guard.sh commit
  ```
- **VM / WSL / Dedicated VPS Isolation**: See [docs/VM_VPS_ISOLATION_GUIDE.md](docs/VM_VPS_ISOLATION_GUIDE.md).

---

## Documentation & Templates

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — 4-layer architecture, CIDR subtraction math & watchdog state machine
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) — Honest threat model & strict capability boundaries
- [docs/WINDOWS_FAIL_CLOSED_GUIDE.md](docs/WINDOWS_FAIL_CLOSED_GUIDE.md) — Windows Kill-Switch & fault-injection runbook
- [docs/VM_VPS_ISOLATION_GUIDE.md](docs/VM_VPS_ISOLATION_GUIDE.md) — VM, WSL & dedicated VPS isolation guide
- [skills/claude-env-shield/SKILL.md](skills/claude-env-shield/SKILL.md) — Drop-in AI Agent Skill
- [templates/clash/](templates/clash/) — Sanitized Clash base YAML & single-hop / chained residential JS override

## Online Error Lookup & Optional Hands-On Setup

This repository is **100% free and open-source under the MIT license**. If you want a quick no-login web lookup for common Claude Code / T3 Code CLI errors or prefer optional hands-on remote setup:

- **Free No-Login Error Lookup (100% local browser matching, zero log uploads)**:
  [https://store.ai.kabinfo.com/tools/error-lookup?ref=gh](https://store.ai.kabinfo.com/tools/error-lookup?ref=gh)
- **Optional DIY Markdown Handbook & 1-on-1 Managed Remote Deployment (ClaudeForge)**:
  [https://store.ai.kabinfo.com/products/claude-env-shield?ref=gh](https://store.ai.kabinfo.com/products/claude-env-shield?ref=gh)
  - Screen-visible remote setup (never asks for passwords or keys; preserves custom MCP/Skills; full original-route refund anytime before service starts).
  - GitHub community promo code **`GH15`**: CNY 15 off eligible engineering & standalone plans over CNY 100 (does not stack with DIY credit).

## Verification & Sanitization

```bash
pytest -v
python scripts/verify_clean_repo.py
node --check templates/clash/clash-override.example.js
```

## License

[MIT](LICENSE)
