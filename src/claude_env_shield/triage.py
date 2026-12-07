"""Automatic error triage for common Claude / Claude Code HTTP errors (401/403/429/529).

Combines live local audit, privacy checks, and optional network probe signals
to rank likely root causes and concrete OS-appropriate remediation steps.
"""

from __future__ import annotations

from pathlib import Path
import sys
from typing import Any, Dict, List, Optional

from .cleanup import audit_environment
from .probes import run_network_probes


def triage_error(
    status_code: int,
    *,
    proxy_url: str = "http://127.0.0.1:7898",
    run_probes: bool = False,
    home: Optional[Path] = None,
    audit_report: Optional[Dict[str, Any]] = None,
    probe_report: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Produce ranked root-cause hypotheses and exact remediation steps for HTTP 401/403/429/529."""
    if status_code not in (401, 403, 429, 529):
        raise ValueError("Supported triage codes are: 401, 403, 429, 529.")

    aud = audit_report if audit_report is not None else audit_environment(
        scopes=["identity", "third-party", "browser"], home=home, check_processes=False
    ).to_dict()
    probes = probe_report if probe_report is not None else (
        run_network_probes(proxy_url=proxy_url) if run_probes else None
    )

    findings = aud.get("findings") or []
    has_env_override = any(f.get("kind") == "env-var" for f in findings)
    has_cc_switch = any(f.get("scope") == "third-party" and f.get("kind") == "dir" for f in findings)
    has_identity_residue = any(f.get("scope") == "identity" for f in findings)

    hypotheses: List[Dict[str, Any]] = []

    if status_code == 401:
        if has_env_override or has_cc_switch:
            hypotheses.append(
                {
                    "priority": "high",
                    "cause": "Stale ANTHROPIC_API_KEY / ANTHROPIC_BASE_URL or CC-Switch relay override hijacking OAuth.",
                    "action": "Inspect `ces audit --scopes third-party` and unset stale env overrides before retrying.",
                }
            )
        hypotheses.append(
            {
                "priority": "high" if has_identity_residue else "medium",
                "cause": "Expired or corrupted OAuth token in ~/.claude/.credentials.json or ~/.claude.json.",
                "action": "Stop Claude Code, run `ces clean --scopes identity --apply` (backup-first), then re-authenticate.",
            }
        )

    elif status_code == 403:
        if probes:
            meta = probes.get("egress_metadata") or {}
            if meta.get("network_type") == "datacenter_suspected":
                hypotheses.append(
                    {
                        "priority": "high",
                        "cause": f"Egress IP ASN ({meta.get('asn_org')}) looks like a datacenter/cloud range.",
                        "action": "Switch to a static residential ISP exit and confirm via `ces probe`.",
                    }
                )
            if probes.get("direct_ipv6_probe", {}).get("direct_ipv6_reached"):
                v6_action = (
                    "Apply `scripts/windows/ipv6-guard.ps1 -Mode apply -RunDir .\\runs\\guard-01` and verify zero public IPv6 leaks."
                    if sys.platform == "win32"
                    else (
                        "Apply `sudo bash scripts/macos/pf-guard.sh apply --first-hop <IPv4:PORT/tcp>` and verify zero public IPv6 leaks."
                        if sys.platform == "darwin"
                        else "Apply `sudo bash scripts/linux/nft-guard.sh apply --first-hop <IPv4:PORT/tcp>` and verify zero public IPv6 leaks."
                    )
                )
                hypotheses.append(
                    {
                        "priority": "high",
                        "cause": "Direct public IPv6 egress is unblocked and may leak a non-supported region.",
                        "action": v6_action,
                    }
                )
            if not probes.get("webrtc_udp_matches_proxy"):
                hypotheses.append(
                    {
                        "priority": "medium",
                        "cause": "STUN UDP egress does not match HTTP proxy exit (split-route / region mismatch).",
                        "action": "Check `ces doctor --run-probes` and align TUN auto-route.",
                    }
                )
        hypotheses.append(
            {
                "priority": "high",
                "cause": "Unsupported egress region, Cloudflare WAF block on shared IP, or account-level restriction.",
                "action": "Verify exit country & static residential routing; do NOT hammer retries before confirming network posture.",
            }
        )
        if has_env_override:
            hypotheses.append(
                {
                    "priority": "medium",
                    "cause": "Active ANTHROPIC_BASE_URL / relay override returning upstream 403.",
                    "action": "Verify `ces cli-check` and confirm whether requests go to official API or a relay.",
                }
            )

    elif status_code == 429:
        hypotheses.append(
            {
                "priority": "high",
                "cause": "Plan usage/session window rate limit or per-minute token burst limit reached.",
                "action": "Wait for the rate-limit window to reset; avoid rapid parallel subagent/tool retries.",
            }
        )
        hypotheses.append(
            {
                "priority": "medium",
                "cause": "Shared proxy IP hitting edge-level rate limiting from other users on the same IP.",
                "action": "Use a dedicated static exit rather than a shared airport/public node.",
            }
        )

    elif status_code == 529:
        hypotheses.append(
            {
                "priority": "high",
                "cause": "Anthropic upstream API capacity overload (server-side transient event, NOT a local ban).",
                "action": "Do NOT wipe your local environment or switch IPs/accounts! Wait 2-10 minutes and retry calmly.",
            }
        )

    return {
        "status_code": status_code,
        "local_signals": {
            "has_env_override": has_env_override,
            "has_cc_switch": has_cc_switch,
            "has_identity_residue": has_identity_residue,
            "probes_included": probes is not None,
        },
        "hypotheses": hypotheses,
    }
