# Contributing to `claude-env-shield`

Contributions that improve cross-platform cleanup accuracy, Windows/macOS/Linux firewall hardening, leak diagnostics, or test coverage are welcome!

## Hard Requirements for Every Pull Request

1. **Zero Personal Data**: Never include real IPs (use RFC 5737 `192.0.2.0/24`, `198.51.100.0/24`, or `203.0.113.0/24` in docs/tests), real emails, tokens, usernames, or private proxy endpoints.
2. **All Checks Must Pass**:
   ```bash
   pytest -v
   python scripts/verify_clean_repo.py
   node --check templates/clash/clash-override.example.js
   ```
3. **Preserve Safety Boundaries**:
   - Keep `audit` strictly read-only.
   - Never hard-delete user data; always back up and use quarantine / Recycle Bin.
   - Never claim a network timeout proves a firewall drop without OS/WFP corroboration.
   - Keep Windows PowerShell scripts compatible with Windows PowerShell 5.1 (`#Requires -Version 5.1`).
