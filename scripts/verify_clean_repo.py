"""Pre-publish repository sanitization, de-localization & leak scanner (v0.9.0).

Verifies that NO:
  1. Real public IPv4 addresses (outside RFC 5737 TEST-NET / public DNS / RFC 2544 fake-IP),
  2. Personal email addresses (outside example.com/org/net),
  3. Live API/PAT/cloud secret tokens or embedded proxy URL credentials,
  4. Hardcoded personal Windows or Unix user home paths or author-specific workspace drives,
  5. Hardcoded `C:\\ProgramData\\` or `C:\\Program Files\\Clash Verge` literals in runtime/docs,
  6. Author-specific private Clash groups/emojis, domains, or niche third-party tool codenames,
  7. Unexpected CJK characters in English-only files or inside CLI group arguments
exist anywhere in the tracked repository.
"""

from __future__ import annotations

import ipaddress
from pathlib import Path
import re
import sys
from typing import List, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent

ALLOWED_PUBLIC_IPV4S = frozenset({"1.1.1.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "223.5.5.5", "119.29.29.29"})
ALLOWED_DOC_NETWORKS = (
    ipaddress.IPv4Network("100.64.0.0/10"),    # RFC 6598 Shared CGNAT address space
    ipaddress.IPv4Network("192.0.2.0/24"),     # RFC 5737 TEST-NET-1
    ipaddress.IPv4Network("198.51.100.0/24"),  # RFC 5737 TEST-NET-2
    ipaddress.IPv4Network("203.0.113.0/24"),   # RFC 5737 TEST-NET-3
    ipaddress.IPv4Network("198.18.0.0/15"),    # RFC 2544 / Mihomo fake-ip range
)

SKIP_DIRS = frozenset({".git", "__pycache__", ".pytest_cache", "dist", "build", "runs", ".ces-backups"})
TEXT_SUFFIXES = frozenset(
    {".py", ".ps1", ".sh", ".js", ".yaml", ".yml", ".json", ".md", ".txt", ".toml", ".env", ".example", ""}
)

IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
ALLOWED_EMAIL_DOMAINS = frozenset({"example.com", "example.org", "example.net"})
SECRET_TOKEN_RE = re.compile(
    r"\b(?:"
    r"sk-ant-[A-Za-z0-9_-]{16,}"
    r"|sk-proj-[A-Za-z0-9_-]{16,}"
    r"|ghp_[A-Za-z0-9]{20,}"
    r"|gho_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|AIza[0-9A-Za-z_-]{20,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|xox[baprs]-[A-Za-z0-9-]{12,}"
    r")\b"
)
PROXY_URL_CREDS_RE = re.compile(
    r"(?i)\b(?:https?|socks5h?)://(?!YOUR_|user:|username:|<|test:)[^\s:/@\"'`]+:[^\s/@\"'`]+@"
)
PERSONAL_WIN_PATH_RE = re.compile(r"(?i)C:\\Users\\(?!<USER>|username|user|YourUser|test)[A-Za-z0-9._-]+\\")
PERSONAL_UNIX_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_])/(?:Users|home)/(?!<USER>|user|username|youruser|ubuntu|runner|app|test|sandbox|alice|bob)[A-Za-z0-9._-]+/"
)

# Author-specific / localized leakage patterns (never belong in the public open-source repo)
AUTHOR_LOCALIZED_RE = re.compile(
    r"(?i)(?:"
    r"\U0001f3e0|\u2708\ufe0f?"
    r"|\u9759\u6001\u4f4f\u5b85IP|\u524d\u7f6e\u4e2d\u8f6c"
    r"|net\.coffee"
    r"|\bnpc\.exe\b"
    r"|\bCCBaga\b|\bccsc\b|\bCC-Cleaner\b|\bClaude-Guardian\b"
    r"|D:\\\\?projects\b"
    r")"
)
HARDCODED_WIN_SYSTEM_PATHS_RE = re.compile(
    r"(?i)(?:C:\\\\?ProgramData\\\\?ClaudeEnvShield|C:\\\\?Program Files\\\\?Clash Verge)"
)
CJK_CHAR_RE = re.compile(r"[\u4e00-\u9fff]")
CLI_GROUP_FLAG_NON_ASCII_RE = re.compile(
    r"(?:--?(?:residential-group|upstream-group|ResidentialGroup|UpstreamGroup))\s+[\"'][^\"']*[\u4e00-\u9fff\U0001f300-\U0001faff\u2600-\u27bf][^\"']*[\"']"
)

# Files explicitly permitted to contain CJK prose or multilingual OS command parsing regexes
CJK_ALLOWED_REL_PATHS = frozenset({
    "README.zh-CN.md",
    "src/claude_env_shield/privacy.py",
    "src/claude_env_shield/manual_gen.py",
    "cage-plugin/claude-env-shield/i18n.json",
})


def _is_allowed_ipv4(raw: str) -> bool:
    try:
        ip = ipaddress.IPv4Address(raw)
    except ValueError:
        return True  # Not a valid IPv4 (e.g. version string like 0.1.0.0 or out-of-range)
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        return True
    if raw in ("255.255.255.255", "128.0.0.0"):
        return True
    if raw in ALLOWED_PUBLIC_IPV4S:
        return True
    return any(ip in net for net in ALLOWED_DOC_NETWORKS)


def scan_repository(root: Path = REPO_ROOT) -> List[Tuple[str, int, str]]:
    findings: List[Tuple[str, int, str]] = []
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS or part.endswith(".egg-info") for part in path.parts):
            continue
        if not path.is_file():
            continue
        if path.suffix.lower() not in TEXT_SUFFIXES and not path.name.endswith(".example"):
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue

        rel = str(path.relative_to(root)).replace("\\", "/")
        is_self = rel == "scripts/verify_clean_repo.py"
        is_test = rel.startswith("tests/")
        check_hardcoded_sys_paths = not is_self and not is_test
        check_cjk = (not is_self) and (not is_test) and (rel not in CJK_ALLOWED_REL_PATHS)

        for lineno, line in enumerate(text.splitlines(), start=1):
            for match in IPV4_RE.finditer(line):
                ip_str = match.group(0)
                if not _is_allowed_ipv4(ip_str):
                    findings.append((rel, lineno, f"Disallowed public IPv4 literal: {ip_str}"))
            for match in EMAIL_RE.finditer(line):
                email = match.group(0)
                domain = email.rsplit("@", 1)[-1].lower()
                if domain not in ALLOWED_EMAIL_DOMAINS:
                    findings.append((rel, lineno, f"Non-example email address found: {email}"))
            if SECRET_TOKEN_RE.search(line):
                findings.append((rel, lineno, "Potential live API/PAT/cloud secret token pattern matched"))
            if not is_self and not is_test and PROXY_URL_CREDS_RE.search(line):
                findings.append((rel, lineno, "Embedded credentials inside proxy URL detected"))
            if PERSONAL_WIN_PATH_RE.search(line):
                findings.append((rel, lineno, "Hardcoded Windows personal user path detected"))
            if not is_self and PERSONAL_UNIX_PATH_RE.search(line):
                findings.append((rel, lineno, "Hardcoded Unix personal home path detected"))
            if not is_self and AUTHOR_LOCALIZED_RE.search(line):
                findings.append((rel, lineno, "Author-specific/localized residue detected (private group, domain, drive, or niche tool name)"))
            if check_hardcoded_sys_paths and HARDCODED_WIN_SYSTEM_PATHS_RE.search(line):
                findings.append((rel, lineno, "Hardcoded Windows system install/data path detected (use $env:ProgramData / dynamic discovery)"))
            if check_cjk:
                cleaned_line = line.replace("[简体中文](README.zh-CN.md)", "")
                if CJK_CHAR_RE.search(cleaned_line):
                    findings.append((rel, lineno, "Unexpected CJK characters in non-zh-CN source/doc file"))
            if not is_self and CLI_GROUP_FLAG_NON_ASCII_RE.search(line):
                findings.append((rel, lineno, "Localized/Emoji Clash proxy-group literal found inside CLI command flag"))
    return findings


def main() -> int:
    issues = scan_repository(REPO_ROOT)
    if issues:
        print("SANITIZATION CHECK FAILED:")
        for rel, lineno, msg in issues:
            print(f"  {rel}:{lineno}: {msg}")
        return 1
    print(
        "Repository sanitization & generalization check PASSED "
        "(zero leaked IPs, emails, secrets, personal paths, or author-specific localization)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
