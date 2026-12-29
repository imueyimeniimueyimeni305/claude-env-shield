---
name: claude-env-shield
description: All-in-one local environment audit, auto-discovered proxy/Clash config, backup-first residue cleanup, multi-slot identity switching, isolated browser launcher, 0-100 health scoring, 401/403/429/529 triage, and cross-platform fail-closed egress guard for Claude & Claude Code.
---

# claude-env-shield Agent Skill (v1.5.3)

You are operating the `claude-env-shield` (`ces`) toolkit to help a user audit, clean, align, isolate, or harden their environment for Claude / Claude Code.

## Non-Negotiable Safety Rules

1. **Discover & Read-Only Audit First**: Start with `ces init --save` (or `ces config show`) followed by `ces audit` or `ces doctor` before proposing any modification. For non-Clash/VPN users, pass `--skip-clash --skip-firewall` rather than forcing Clash setup.
2. **Never Self-Clean from Inside Claude Code**: Never run `ces clean --apply`, `ces uninstall --apply`, `ces reset-wizard --apply`, `ces identity switch --apply`, or `ces sessions prune --apply` while `claude` / `Claude` processes are running. Instruct the user to close all Claude sessions first.
3. **Backup & Recycle Bin Only**: Never use `rm -rf` / unconditional delete on user data. Always rely on `ces` commands (which write SHA-256 manifests and move items to OS Recycle Bin / quarantine). Never touch user source code, `.git`, `~/.claude/skills`, `~/.claude/commands`, `~/.claude/hooks`, MCP configs, or SSH keys.
4. **Zero Sensitive Data Exposure**: Never copy raw public IP addresses, email addresses, passwords, OAuth tokens, Clash controller secrets, subscription URLs, or proxy credentials into chat responses, logs, docs, or commits. Use egress SHA-256 hashes (`ces probe`) instead.
5. **Explicit Authorization Before Network / Firewall / OS Changes**:
   - Modifying `tun.auto-route`, OS firewalls (`ipv6-guard.ps1`, `ipv4-guard.ps1`, `pf-guard.sh`, `nft-guard.sh`), `fault-acceptance.ps1 -Scenario core-stop`, or system timezone (`ces align --apply`) requires explaining the exact risk and getting explicit user confirmation first.
6. **Honest Boundaries**:
   - Never fake WebRTC safety with Firefox `media.peerconnection.ice.proxy_only=true`; fix TUN UDP routing (or use `--force-webrtc-proxy-policy` in `external-proxy` mode without TUN) and verify `webrtc_udp_matches_proxy: true`.
   - Never claim a timeout alone proves a firewall drop; corroborate with WFP Event ID 5157 (`fault-acceptance.ps1`).
   - Remind users that local hygiene does not replace server-side eligibility, billing/card, phone/KYC, or TOS requirements.

## Core Commands

- **Auto-Discovery & Config**: `ces init --save` | `ces config show`
- **Post-Ban Reset, Backups Purge & Hard Pre-Flight Gate**: `ces reset-wizard --banned-slot <old> --purge-all-claude-dir --purge-deep-browser-caches --apply` | `ces preflight --target-slot <new> --bind-slot` | `ces backups purge --apply` | `ces ban-record` | `ces ban-list`
- **Audit & Score**: `ces audit --scopes all` | `ces doctor --target-slot <slot> --run-probes` | `ces doctor --mode cage` | `ces doctor --skip-clash --skip-firewall` | `ces ui --open`
- **Offline Interactive HTML Manual**: `ces manual --run-probes --open` | `ces manual --portable --output <path>`
- **CC Cage Dual-Engine & Sidebar Plugin**: `ces cage detect` | `ces cage status` | `ces cage install-plan` | `ces cage sync-proxy --apply` | `ces cage install-plugin --apply` | `ces doctor --mode cage` | `ces preflight --mode cage` | `ces reset-wizard --mode cage --apply`
- **Safe Plan-A Locale, Clock & Browser Alignment**: `ces align --from-proxy --apply` | `ces align --sync-clock --apply` | `ces align --locale en-US --apply` | `ces browser align-lang --lang en-US --apply`
- **Forensic Uninstall & SQLite Scrub**: `ces uninstall --scan-workspace <dir>` | `ces uninstall --include-browser-cookies --purge-all-claude-dir --purge-os-credentials --include-proxy-logs --apply` | `ces browser audit-cookies` | `ces browser clean-cookies --apply`
- **Cleanup & Privacy**: `ces clean --scopes identity,telemetry,sessions,proxy-logs --apply` | `ces restore --manifest <path>` | `ces privacy audit` | `ces privacy apply`
- **Granular Sessions**: `ces sessions list` | `ces sessions prune --older-than-days 30 --apply`
- **Identity Slots & Browser**: `ces identity save|list|switch|delete` | `ces browser launch --slot <name> [--browser chrome|edge|firefox]` | `ces browser clean-sites --apply`
- **Error Triage & CLI/OS**: `ces triage --code 401|403|429|529 --run-probes` | `ces cli-check` | `ces align --from-proxy` | `ces align --tz <IANA_TIMEZONE>`
- **Clash Hot-Harden & Opt-In App-Direct**: `ces clash-harden --apply` | `ces clash-harden --randomize-listener-port --apply` | `ces clash-harden --randomize-ports --apply` | `ces app-direct init --presets <opt-in-presets> --policy <path>` | `ces app-direct learn --policy <path> --runtime-yaml <yaml> --first-hop <ip> --core-exe <exe> --apply-firewall --daemon` | `scripts/windows/replicate-protection.ps1`
- **Fail-Closed Guard**: `ces guard-plan --clash-yaml <yaml> --out-dir <dir>` | `scripts/windows/ipv6-guard.ps1` | `scripts/windows/ipv4-guard.ps1` | `scripts/windows/fault-acceptance.ps1` | `scripts/windows/app-direct-daemon.ps1` | `scripts/macos/pf-guard.sh` | `scripts/linux/nft-guard.sh`
