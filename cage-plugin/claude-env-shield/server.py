#!/usr/bin/env python3
"""Zero-dependency stdio MCP server for the Claude Env Shield host plugin.

Implements JSON-RPC 2.0 over stdin/stdout (newline-delimited and Content-Length framed)
and exposes redacted diagnostics, ban-ledger status, residual audit, and offline HTML
manual export using only Python stdlib + installed `claude_env_shield`.
"""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
from typing import Any, Dict, List, Optional


SERVER_INFO = {
    "name": "claude-env-shield-mcp",
    "version": "1.4.2",
}

PROTOCOL_VERSION = "2024-11-05"

TOOLS: List[Dict[str, Any]] = [
    {
        "name": "env_shield_health",
        "description": "Run a read-only local environment hygiene check and return the redacted 0-100 health score.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "run_probes": {
                    "type": "boolean",
                    "description": "Set true to include live proxy, STUN, DNS, and IPv6 probes.",
                    "default": False,
                }
            },
            "additionalProperties": False,
        },
        "_meta": {"ui": {"visibility": ["app"]}},
    },
    {
        "name": "env_shield_ban_ledger",
        "description": "Read the redacted local ban-ledger summary (hashed IP/subnet counts and bound slots).",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "_meta": {"ui": {"visibility": ["app"]}},
    },
    {
        "name": "env_shield_host_audit",
        "description": "Run a read-only audit of residual local client configuration, caches, and logs.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "_meta": {"ui": {"visibility": ["app"]}},
    },
    {
        "name": "env_shield_export_manual",
        "description": "Generate a standalone redacted offline HTML environment handbook tailored to this computer.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "lang": {
                    "type": "string",
                    "enum": ["zh", "en"],
                    "default": "zh",
                },
                "portable": {
                    "type": "boolean",
                    "default": False,
                },
            },
            "additionalProperties": False,
        },
        "_meta": {"ui": {"visibility": ["app"]}},
    },
]


def _run_ces_json(args: List[str], timeout: float = 45.0) -> Dict[str, Any]:
    """Invoke `claude_env_shield` via in-process import when available, falling back to `ces` CLI."""
    try:
        import claude_env_shield  # noqa: F401
        cmd = [sys.executable, "-m", "claude_env_shield", *args]
    except ImportError:
        cmd = ["ces", *args]
    proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout)
    out = (proc.stdout or "").strip()
    if out:
        try:
            parsed = json.loads(out)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass
    return {
        "ok": proc.returncode == 0,
        "exit_code": proc.returncode,
        "error": (proc.stderr or out or "Command produced no JSON output")[:400],
    }


def _handle_tool_call(name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
    if name == "env_shield_health":
        cmd = ["doctor", "--skip-firewall"]
        if bool(arguments.get("run_probes")):
            cmd.append("--run-probes")
        data = _run_ces_json(cmd)
        health = data.get("health") or {}
        summary = {
            "score": health.get("score"),
            "grade": health.get("grade"),
            "deduction_count": health.get("deduction_count", 0),
            "deductions": health.get("deductions", []),
            "overall_ok": data.get("overall_ok", False),
            "notes": data.get("notes", []),
        }
        return {"content": [{"type": "text", "text": json.dumps(summary, ensure_ascii=False, indent=2)}], "structuredContent": summary}

    if name == "env_shield_ban_ledger":
        data = _run_ces_json(["ban-list"])
        summary = {
            "banned_ip_count": len(data.get("banned_egress_hashes") or []),
            "banned_subnet24_count": len(data.get("banned_subnet24_hashes") or []),
            "banned_slot_count": len(data.get("banned_browser_slots") or []),
            "active_slot_bindings": len(data.get("active_slot_bindings") or {}),
            "event_count": len(data.get("events") or []),
        }
        return {"content": [{"type": "text", "text": json.dumps(summary, ensure_ascii=False, indent=2)}], "structuredContent": summary}

    if name == "env_shield_host_audit":
        data = _run_ces_json(["audit", "--scopes", "all"])
        findings = data.get("findings") or []
        summary = {
            "finding_count": data.get("finding_count", len(findings)),
            "actionable_count": sum(1 for f in findings if isinstance(f, dict) and f.get("action") != "manual-review"),
            "findings": [
                {
                    "scope": f.get("scope"),
                    "action": f.get("action"),
                    "reason": f.get("reason"),
                }
                for f in findings[:20]
                if isinstance(f, dict)
            ],
        }
        return {"content": [{"type": "text", "text": json.dumps(summary, ensure_ascii=False, indent=2)}], "structuredContent": summary}

    if name == "env_shield_export_manual":
        lang = str(arguments.get("lang") or "zh")
        out_path = Path.home() / ".ces-state" / "claude-env-shield-manual.html"
        cmd = ["manual", "--output", str(out_path), "--lang", lang]
        if bool(arguments.get("portable")):
            cmd.append("--portable")
        data = _run_ces_json(cmd)
        return {"content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False, indent=2)}], "structuredContent": data}

    return {
        "isError": True,
        "content": [{"type": "text", "text": f"Unknown tool: {name}"}],
    }


def _send_message(msg: Dict[str, Any], *, framed: bool) -> None:
    raw = json.dumps(msg, ensure_ascii=False).encode("utf-8")
    if framed:
        header = f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii")
        sys.stdout.buffer.write(header + raw)
    else:
        sys.stdout.buffer.write(raw + b"\n")
    sys.stdout.buffer.flush()


def _read_message() -> Optional[tuple[Dict[str, Any], bool]]:
    buf = sys.stdin.buffer
    while True:
        first = buf.readline()
        if not first:
            return None
        stripped = first.strip()
        if not stripped:
            continue
        if stripped.lower().startswith(b"content-length:"):
            length = int(stripped.split(b":", 1)[1].strip())
            while True:
                hdr = buf.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = buf.read(length)
            return json.loads(body.decode("utf-8")), True
        return json.loads(stripped.decode("utf-8")), False


def main() -> int:
    while True:
        item = _read_message()
        if item is None:
            break
        req, framed = item
        req_id = req.get("id")
        method = str(req.get("method") or "")
        params = req.get("params") if isinstance(req.get("params"), dict) else {}

        if method == "notifications/initialized" or req_id is None:
            continue

        try:
            if method == "initialize":
                result: Dict[str, Any] = {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": SERVER_INFO,
                }
            elif method == "tools/list":
                result = {"tools": TOOLS}
            elif method == "tools/call":
                result = _handle_tool_call(
                    str(params.get("name") or ""),
                    params.get("arguments") if isinstance(params.get("arguments"), dict) else {},
                )
            elif method == "ping":
                result = {}
            else:
                _send_message(
                    {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}},
                    framed=framed,
                )
                continue
            _send_message({"jsonrpc": "2.0", "id": req_id, "result": result}, framed=framed)
        except Exception as exc:
            _send_message(
                {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32005, "message": str(exc)[:300]}},
                framed=framed,
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
