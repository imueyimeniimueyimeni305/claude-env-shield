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

---

## Capability Matrix (`v1.2.3`)

| Pillar | Capabilities Included in `v1.2.3` | Commands / Scripts |
|---|---|---|
| **1. Auto-Discovery & Global Config** | Automatically detects installed Clash/Mihomo clients (Clash Verge Rev, Mihomo Party `work/config.yaml` without touching GUI `config.yaml`, FlClash `com.follow\clash`, Nyanpasu, standalone Mihomo; HTTP, Windows Named Pipe, Unix Domain Socket with chunked transfer support, `0.0.0.0` loopback), infers custom residential & upstream groups (**single-hop** or **chained**) without listener hijacking, preserves user `hosts:` and supports `--hosts-from-plan` to eliminate split-DNS drift, auto-bumps colliding listener ports, routes CN rules safely after stripping `DIRECT`, supports `external-proxy` / `vpn` / `none` modes without `preflight` deadlocks, and aligns timezones across 80+ global regions | `ces init --save`, `ces config show`, `ces align --from-proxy --apply` |
| **2. Fail-Closed Post-Ban Reset, Ban Ledger & Strict Pre-Flight Gate** | Records SHA-256 digests of banned exit IPs (`/32` + `/24` warning), browser/identity slots, and banned email hashes (for global + local `git config user.email` collision detection) in `~/.ces-state/ban-ledger.json` (`0600`); **`ces reset-wizard --apply`** fails closed if banned IP cannot be probed, isolates per-DB SQLite errors, handles live Clash log locks, cleans macOS Safari `Cookies.binarycookies` + `History.db` + sandbox storage, Firefox `places.sqlite` Gecko triggers + `logins.json`, Chromium `History`/`downloads`/`Login Data`/`Preferences`/`WebStorage` buckets, Windows WSL (preserving protected `skills/`/`hooks/`), `HKCU\Environment` `CLAUDE_CONFIG_DIR`, `.mcp.json` nested tokens & `~/.mcp-auth`; **`ces preflight`** strictly blocks stopped/unverified WSL2, polluted `ces-slot:*` profiles, unpurged `~/.ces-backups`, true OS-vs-exit TZ drift (ignoring `TZ` env), and any unreachable/403/451 Anthropic endpoint; **`ces backups purge --apply --shred`** zero-overwrites & deletes read-only backups safely | `ces reset-wizard --banned-slot <old> --purge-all-claude-dir --apply`, `ces backups purge --apply --shred`, `ces preflight --target-slot <new> --bind-slot` |
| **3. Forensic Deep Uninstall & Browser SQLite Scrub** | Multi-channel CLI/Desktop removal (native, npm, bun, winget, MSIX Appx `Claude_*`, brew `claude`/`claude-code`, WindowsApps alias); `CLAUDE_CONFIG_DIR`-aware full purge; IDE extensions + `globalStorage` + surgical `state.vscdb` SQLite secret scrub; Chromium 115+ `WebStorage` buckets, HSTS/Local Storage/Service Worker (`--purge-deep-browser-caches`), Firefox `moz_origins`/`moz_icons`, Chrome/Edge/Brave/Vivaldi/Opera/Arc/`~/.ces-browser-profiles`; native Win32 `CredEnumerateW`, macOS Keychain, Linux `secret-tool` | `ces uninstall --apply`, `ces browser clean-cookies --include-antifraud-domains --apply`, `ces browser delete-slot <slot> --apply` |
| **4. Backup-First Cleanup, Location Guard & Claude Directory Isolation** | Read-only audit by default; refuses to run while Claude is active; field-level `~/.claude.json` scrubbing (`userID`, `machineID`, `anonymousId`, `oauthAccount`); **OS physical Location Services check & 1-click disable** (Windows Registry + `lfsvc`, macOS `locationd`, Linux `geoclue`) + **browser Geolocation block-all** (`geolocation=2` auto-enforced on isolated slots); **Claude Code `permissions.deny` directory isolation** blocking Claude from reading domestic messaging/cloud-drive data, browser profiles, `.ssh`/`.aws`, and `.ces-backups`; **SHA-256 backup + OS Trash/Recycle Bin only** + 1-click restore | `ces audit`, `ces clean --apply`, `ces restore`, `ces privacy audit`, `ces privacy apply`, `ces privacy isolate-dirs --apply`, `ces privacy disable-location --apply` |
| **5. Multi-Slot Identity, Isolated Browser & Sessions** | Archive & switch named local Claude identity slots cleanly; launch **native signed Chrome/Edge** with isolated `--user-data-dir` + auto-resolved proxy (and automatic WebRTC non-proxied UDP protection when not using TUN); backup & clean **only** `claude.ai`/`anthropic.com` browser storage; per-project session disk explorer & selective pruner | `ces identity save/list/switch/delete`, `ces browser launch --slot slot-a`, `ces browser clean-sites --apply`, `ces sessions list`, `ces sessions prune --older-than-days 30 --apply` |
| **6. Health Score (0–100), Probes & Triage** | Deterministic **0–100 Health Score (A–F)**; 3-way Clash runtime drift audit (startup YAML vs synthesized YAML vs live Mihomo kernel); pure-Python RFC 5389 STUN UDP vs HTTP proxy (or transparent VPN `direct`) SHA-256 egress match; redacted ASN/geo-timezone check; semantic Anthropic endpoint reachability (distinguishes real `api.anthropic.com` 403/451, `451`/`/unavailable` geo-blocks & WAF `1020` hard denials from expected Cloudflare managed JS challenge on Python headless `claude.ai` probes); **401/403/429/529** root-cause triage | `ces doctor --run-probes`, `ces probe`, `ces triage --code 403 --run-probes` |
| **7. Zero-Manual-Step Clash Hot-Hardening & Remote-Safe App-Direct** | Auto-discovers your active Clash JS override script via `profiles.yaml`, backs it up, idempotently injects 5-layer fail-closed rules (pinned-domain QUIC reject -> `RESIDENTIAL_PINNED_DOMAINS` -> verified `PROCESS-PATH` App-Direct -> global QUIC UDP/443+8443 reject -> remaining rules) so trusted desktop/remote apps never suffer UDP/443 relay drops while browsers/Claude stay 100% locked; enforces strict browser/Claude/runtime denylist; **auto-scans installed domestic apps missing from App-Direct (`ces app-direct audit`) and warns on active TUN-conflicting game accelerators or domestic/embedded browsers**; expanded opt-in presets & group aliases (`remote-control`, `cn-common`, `china-apps`, `uuremote`, `todesk`, `sunlogin`, `wechat`, `wecom`, `qq`, `dingtalk`, `feishu`, `wemeet`, `wps`, `baidunetdisk`, `aliyundrive`, `cloudmusic`, `teamviewer`, `parsec`, `sunshine`, `slack`, `discord`, `zoom`, `teams`, `telegram`, `rustdesk`, `anydesk`); pre-seeds active TCP/UDP endpoints before firewall apply, allows non-DNS UDP ports (`1-52,54-852,854-65535`) on verified `/32` relay IPs, auto-protects active remote-control/RDP sessions, and requires interactive `COMMIT` confirmation on remote hosts | `ces app-direct audit`, `ces config set app_direct_presets <list>`, `ces clash-harden --apply`, `scripts/windows/replicate-protection.ps1` |
| **8. Cross-Platform Fail-Closed Kill-Switch & Web UI** | One-command auto-discovering Windows replication (`replicate-protection.ps1`); Windows **IPv6 + IPv4 Kill-Switch** (CIDR-complement physical-NIC Block, Default Outbound Block, TUN GUID/NetLuid reboot checks, Hyper-V/WSL lockdown, dead-man's-switch watchdog) + **WFP Event 5157 fault-injection acceptance**; **macOS `pf`** & **Linux `nftables`** kill-switches (`--from-guard-plan` + SSH lockout protection); loopback-only dark-mode Web Dashboard + AI Agent Skill | `ces guard-plan`, `scripts/windows/replicate-protection.ps1`, `scripts/macos/pf-guard.sh`, `scripts/linux/nft-guard.sh`, `ces ui --open` |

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

- **Windows One-Command Auto-Discovering Replication** (Administrator PowerShell — auto-discovers your Clash/Mihomo client, custom group names, listener port, TUN adapter, and exit IP timezone; hot-hardens your active JS script; deploys IPv6 + IPv4 kill-switches with watchdogs; prints full rollback commands):
  ```powershell
  # Zero hardcoded groups or regional presets (active remote-control apps like UU Remote/ToDesk/Sunlogin/RDP are auto-protected with an interactive COMMIT safety gate):
  .\scripts\windows\replicate-protection.ps1 -LockdownHyperV

  # Optional: persist opt-in App-Direct presets once (e.g. "cn-common", "china-apps", "slack,zoom", or custom exe names):
  ces config set app_direct_presets cn-common
  ces config set app_direct_extra_exes MyDesktopApp.exe
  .\scripts\windows\replicate-protection.ps1 -AllowPrivateLan -LockdownHyperV

  # Or pass explicitly per run:
  .\scripts\windows\replicate-protection.ps1 `
    -AppDirectPresets "cn-common" `
    -TargetTimezone "America/Los_Angeles" `
    -AllowPrivateLan `
    -LockdownHyperV
  ```
- **Windows Step-by-Step Runbook (Watchdog + WFP 5157 Fault Acceptance)**: See [docs/WINDOWS_FAIL_CLOSED_GUIDE.md](docs/WINDOWS_FAIL_CLOSED_GUIDE.md).
- **macOS (`pf` anchor kill-switch — continuous 10s `utunX` watcher across reboot/sleep & IPv4/IPv6 SSH safety)**:
  ```bash
  ces guard-plan --clash-yaml <your-runtime-yaml> --resolve-domain-hops --out-dir ./runs/plan
  sudo ./scripts/macos/pf-guard.sh apply --from-guard-plan ./runs/plan
  # Verify `ces probe` succeeds, then commit (installs reboot LaunchDaemon & disarms watchdog):
  sudo ./scripts/macos/pf-guard.sh commit
  ```
- **Linux (`nftables` kill-switch — auto-detects Clash TUN, `refresh-tun`, preserves local Docker bridges & SSH safety)**:
  ```bash
  ces guard-plan --clash-yaml <your-runtime-yaml> --resolve-domain-hops --out-dir ./runs/plan
  sudo ./scripts/linux/nft-guard.sh apply --from-guard-plan ./runs/plan --management-ip <YOUR_SSH_CLIENT_IP>
  # Verify `ces probe` succeeds, then commit (installs systemd unit & disarms watchdog):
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

## Verification & Sanitization

```bash
pytest -v
python scripts/verify_clean_repo.py
node --check templates/clash/clash-override.example.js
```

## License

[MIT](LICENSE)
