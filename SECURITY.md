# Security & Privacy Policy

## Core Privacy Commitments

1. **Zero Secret / PII Emission**: Public CLI output and diagnostic JSON reports must never include raw public IP addresses, email addresses, OAuth tokens, Clash controller secrets, subscription URLs, or proxy credentials. Egress equality is verified via SHA-256 hashes.
2. **Backup-First, No Hard Deletes**: Cleanup routines never run unconditional deletes on user directories. Every modified or removed artifact is first snapshotted with a SHA-256 digest and moved to a timestamped quarantine folder or the OS Recycle Bin / Trash.
3. **Fail-Closed Network Changes**: Windows Firewall scripts use a deployment-only rollback watchdog to prevent remote lockouts, and remain strictly fail-closed after explicit commit.

## Reporting a Vulnerability

If you discover a security bug (for example: an IPv4/IPv6 bypass edge case, a path-traversal risk in cleanup/restore, or accidental credential exposure in logs), please open a private security advisory on GitHub or contact the repository maintainers directly before public disclosure.

Never include real IP addresses, tokens, subscription links, or personal emails in public issues or pull requests. Run `python scripts/verify_clean_repo.py` before pushing any contribution.
