"""Zero-dependency local-only Web Dashboard for claude-env-shield (`ces ui`).

Binds STRICTLY to 127.0.0.1 and serves read-only redacted diagnostics, health
scores, session disk usage, identity slots, privacy-safe probes, and 401/403/429/529
triage guidance. Destructive mutations are intentionally NOT executed from HTTP;
the UI shows exact CLI commands for explicit terminal confirmation.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from typing import Any, Dict, Optional
import urllib.parse
import webbrowser

from . import __version__
from .cleanup import audit_environment
from .env_check import run_doctor
from .identity import list_identity_slots
from .probes import run_network_probes
from .redaction import redact_structure
from .sessions import list_sessions
from .triage import triage_error
from .uninstaller import audit_uninstall


DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>claude-env-shield — Local Dashboard</title>
<style>
  :root { --bg:#0d1117; --card:#161b22; --border:#30363d; --text:#e6edf3; --muted:#8b949e; --accent:#58a6ff; --ok:#3fb950; --warn:#d29922; --bad:#f85149; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); }
  header { display:flex; align-items:center; justify-content:space-between; padding:16px 24px; border-bottom:1px solid var(--border); background:var(--card); }
  header h1 { margin:0; font-size:18px; letter-spacing:0.3px; }
  header span { color:var(--muted); font-size:13px; }
  main { max-width:1180px; margin:20px auto; padding:0 18px 40px; display:grid; grid-template-columns:repeat(auto-fit,minmax(340px,1fr)); gap:16px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:16px; }
  .card.wide { grid-column:1 / -1; }
  h2 { margin:0 0 12px; font-size:15px; display:flex; justify-content:space-between; align-items:center; }
  .score-box { display:flex; align-items:center; gap:20px; }
  .score-ring { width:84px; height:84px; border-radius:50%; display:flex; flex-direction:column; align-items:center; justify-content:center; font-weight:700; font-size:24px; border:5px solid var(--accent); }
  .score-ring.ok { border-color:var(--ok); color:var(--ok); }
  .score-ring.warn { border-color:var(--warn); color:var(--warn); }
  .score-ring.bad { border-color:var(--bad); color:var(--bad); }
  .pill { display:inline-block; padding:2px 8px; border-radius:999px; font-size:12px; border:1px solid var(--border); color:var(--muted); }
  .pill.ok { color:var(--ok); border-color:var(--ok); }
  .pill.bad { color:var(--bad); border-color:var(--bad); }
  button { background:#21262d; color:var(--text); border:1px solid var(--border); border-radius:6px; padding:6px 12px; cursor:pointer; font-size:13px; }
  button:hover { border-color:var(--accent); }
  select { background:#21262d; color:var(--text); border:1px solid var(--border); border-radius:6px; padding:5px 8px; font-size:13px; }
  pre { background:#0b0f14; border:1px solid var(--border); border-radius:6px; padding:10px; overflow:auto; font-size:12px; max-height:280px; margin:8px 0 0; }
  ul { padding-left:18px; margin:6px 0; font-size:13px; line-height:1.5; }
  code { background:#21262d; padding:1px 5px; border-radius:4px; font-size:12px; }
  .muted { color:var(--muted); font-size:12px; }
</style>
</head>
<body>
<header>
  <div>
    <h1>claude-env-shield <span id="ver"></span></h1>
    <span>Local Read-Only Diagnostics &amp; Privacy-Safe Hygiene Console (127.0.0.1)</span>
  </div>
  <div>
    <button onclick="loadAll()">Refresh All</button>
    <button onclick="runProbes()">Run Live Network Probes</button>
    <button onclick="downloadManual()">Export Offline Manual (HTML)</button>
  </div>
</header>
<main>
  <section class="card wide">
    <h2>Environment Health Score <span id="scoreModeBadge" class="pill">Offline local score (run probes for full score)</span></h2>
    <div class="score-box">
      <div id="scoreRing" class="score-ring">--</div>
      <div id="scoreDetails" style="flex:1">Loading doctor report...</div>
    </div>
  </section>

  <section class="card">
    <h2>Local Residue Audit <span id="auditBadge" class="pill">...</span></h2>
    <div id="auditBox" class="muted">Loading...</div>
  </section>

  <section class="card">
    <h2>Session Disk Usage (~/.claude/projects) <span id="sessBadge" class="pill">...</span></h2>
    <div id="sessBox" class="muted">Loading...</div>
  </section>

  <section class="card">
    <h2>Saved Identity Slots <span id="slotBadge" class="pill">...</span></h2>
    <div id="slotBox" class="muted">Loading...</div>
  </section>

  <section class="card">
    <h2>Forensic Uninstall &amp; Cache Radar <span id="uninstBadge" class="pill">...</span></h2>
    <div id="uninstBox" class="muted">Loading...</div>
  </section>

  <section class="card">
    <h2>Error Triage (401 / 403 / 429 / 529)
      <span>
        <select id="triageCode">
          <option value="401">401 Unauthorized</option>
          <option value="403" selected>403 Forbidden</option>
          <option value="429">429 Rate Limit</option>
          <option value="529">529 Overloaded</option>
        </select>
        <button onclick="runTriage()">Diagnose</button>
      </span>
    </h2>
    <div id="triageBox" class="muted">Choose a status code and click Diagnose.</div>
  </section>

  <section class="card wide">
    <h2>Privacy-Safe Network &amp; WebRTC STUN Probe Output <span id="probeBadge" class="pill">Idle</span></h2>
    <pre id="probePre">Click "Run Live Network Probes" to verify HTTP proxy hash, STUN UDP alignment, ASN type, and direct IPv6 block.</pre>
  </section>
</main>
<script>
async function getJSON(url) {
  const r = await fetch(url);
  if (!r.ok) throw new Error('HTTP ' + r.status);
  return await r.json();
}
function esc(s){ return String(s||'').replace(/[&<>]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;'}[c])); }
function renderDoctor(d) {
  document.getElementById('ver').textContent = 'v' + (d.version || '');
  const h = d.health || {score:0, grade:'?', deductions:[]};
  const ring = document.getElementById('scoreRing');
  ring.textContent = h.score + ' / ' + h.grade;
  ring.className = 'score-ring ' + (h.score >= 85 ? 'ok' : h.score >= 65 ? 'warn' : 'bad');
  const mb = document.getElementById('scoreModeBadge');
  if (mb) {
    if (d.probes_included) {
      mb.textContent = 'Live network-probed score (zero raw IPs exposed)';
      mb.className = 'pill ' + (h.score >= 85 ? 'ok' : 'bad');
    } else {
      mb.textContent = 'Offline local score only — click "Run Live Network Probes" for full score';
      mb.className = 'pill';
    }
  }
  if (!h.deductions || !h.deductions.length) {
    document.getElementById('scoreDetails').innerHTML = d.probes_included
      ? '<div class="pill ok">All local &amp; live network checks passed (100 / A)</div>'
      : '<div class="pill ok">Local checks aligned (run live network probes to verify TUN/WebRTC/DNS/IPv6)</div>';
  } else {
    document.getElementById('scoreDetails').innerHTML = '<ul>' + h.deductions.map(x =>
      `<li><strong>-${x.points}</strong> [${esc(x.code)}] ${esc(x.summary)}<br/><span class="muted">Fix: <code>${esc(x.fix_hint)}</code></span></li>`
    ).join('') + '</ul>';
  }
}
async function loadDoctor(withProbes = false) {
  try {
    const d = await getJSON('/api/doctor' + (withProbes ? '?probes=1' : ''));
    renderDoctor(d);
    return d;
  } catch (e) {
    document.getElementById('scoreDetails').innerHTML = '<div class="pill bad">Error: ' + esc(e.message) + '</div>';
    return null;
  }
}
async function loadAudit() {
  try {
    const a = await getJSON('/api/audit');
    const b = document.getElementById('auditBadge');
    b.textContent = a.finding_count + ' finding(s)';
    b.className = 'pill ' + (a.finding_count ? 'bad' : 'ok');
    document.getElementById('auditBox').innerHTML = a.findings.length
      ? '<ul>' + a.findings.slice(0, 12).map(f => `<li><code>[${esc(f.scope)}]</code> ${esc(f.action)} — ${esc(f.reason)}</li>`).join('') + '</ul>' +
        '<div class="muted">Run <code>ces clean --scopes identity,telemetry,sessions --apply</code> in terminal after closing Claude.</div>'
      : '<div class="pill ok">Clean — no local residue detected.</div>';
  } catch (e) {
    document.getElementById('auditBox').innerHTML = '<div class="pill bad">Error: ' + esc(e.message) + '</div>';
  }
}
async function loadSessions() {
  try {
    const s = await getJSON('/api/sessions');
    document.getElementById('sessBadge').textContent = s.total_size_mb + ' MB';
    document.getElementById('sessBox').innerHTML = s.projects.length
      ? '<ul>' + s.projects.slice(0, 8).map(p => `<li><strong>${esc(p.project)}</strong>: ${p.session_files} file(s), ${p.size_mb} MB (UUID markers: ${p.files_with_account_uuid})</li>`).join('') + '</ul>' +
        '<div class="muted">Prune selectively: <code>ces sessions prune --older-than-days 30 --apply</code></div>'
      : '<div class="muted">No ~/.claude/projects transcripts found.</div>';
  } catch (e) {
    document.getElementById('sessBox').innerHTML = '<div class="pill bad">Error: ' + esc(e.message) + '</div>';
  }
}
async function loadSlots() {
  try {
    const sl = await getJSON('/api/identities');
    document.getElementById('slotBadge').textContent = sl.slot_count + ' slot(s)';
    document.getElementById('slotBox').innerHTML = sl.slots.length
      ? '<ul>' + sl.slots.map(x => `<li><strong>${esc(x.slot)}</strong> ${x.is_active ? '<span class="pill ok">ACTIVE</span>' : ''} <span class="muted">fp:${esc(x.identity_fingerprint||'-')}</span></li>`).join('') + '</ul>'
      : '<div class="muted">No slots saved yet. Save current state with <code>ces identity save slot-a</code>.</div>';
  } catch (e) {
    document.getElementById('slotBox').innerHTML = '<div class="pill bad">Error: ' + esc(e.message) + '</div>';
  }
}
async function runProbes() {
  const b = document.getElementById('probeBadge');
  b.textContent = 'Running...';
  b.className = 'pill';
  try {
    const doc = await loadDoctor(true);
    const res = (doc && doc.network_probes) ? doc.network_probes : await getJSON('/api/probe');
    if (res.webrtc_udp_ip_mismatch_leak || (res.direct_ipv4_probe && res.direct_ipv4_probe.direct_ipv4_bypass_detected)) {
      b.textContent = 'LEAK DETECTED';
      b.className = 'pill bad';
    } else if (res.webrtc_udp_matches_proxy) {
      b.textContent = 'WebRTC Aligned';
      b.className = 'pill ok';
    } else {
      b.textContent = 'STUN Timed Out (TCP-only / Check FW)';
      b.className = 'pill';
    }
    document.getElementById('probePre').textContent = JSON.stringify(res, null, 2);
  } catch (e) {
    b.textContent = 'Probe Failed';
    b.className = 'pill bad';
    document.getElementById('probePre').textContent = 'Probe request failed: ' + e.message;
  }
}
async function runTriage() {
  try {
    const code = document.getElementById('triageCode').value;
    const res = await getJSON('/api/triage?code=' + encodeURIComponent(code));
    document.getElementById('triageBox').innerHTML = '<ul>' + res.hypotheses.map(h =>
      `<li><code>[${esc(h.priority)}]</code> ${esc(h.cause)}<br/><span class="muted">${esc(h.action)}</span></li>`
    ).join('') + '</ul>';
  } catch (e) {
    document.getElementById('triageBox').innerHTML = '<div class="pill bad">Error: ' + esc(e.message) + '</div>';
  }
}
async function loadUninstallRadar() {
  try {
    const u = await getJSON('/api/uninstall-audit');
    document.getElementById('uninstBadge').textContent = u.estimated_reclaimable_mb + ' MB';
    const rows = [
      `CLI binaries: ${u.cli_binaries.length} | CLI caches: ${u.cli_caches.length}`,
      `Desktop / Cowork VM caches: ${u.desktop_and_vm_caches.length}`,
      `.claude.json backups: ${u.claude_json_backups.length} | State/cache dirs: ${u.claude_cache_and_state_dirs.length}`,
      `IDE extensions (VS Code/Cursor/Windsurf): ${u.ide_extensions.length}`,
      `Browser SQLite Claude rows (cookies/history): ${u.browser_sqlite_traces.total_rows}`,
      `Native Messaging Hosts: ${u.native_messaging_hosts.length} | WSL: skipped in passive UI (run ces uninstall)`
    ];
    document.getElementById('uninstBox').innerHTML = '<ul>' + rows.map(r => `<li>${esc(r)}</li>`).join('') + '</ul>' +
      '<div class="muted">Post-ban reset: <code>ces reset-wizard --apply</code></div>';
  } catch (e) {
    document.getElementById('uninstBox').innerHTML = '<div class="pill bad">Error: ' + esc(e.message) + '</div>';
  }
}
async function downloadManual() {
  window.location.href = '/api/manual?lang=zh';
}
async function loadAll() {
  await Promise.allSettled([loadDoctor(), loadAudit(), loadSessions(), loadSlots(), loadUninstallRadar()]);
}
loadAll();
</script>
</body>
</html>
"""


def build_dashboard_handler(
    *, proxy_url: str = "http://127.0.0.1:7898", home: Optional[Path] = None
) -> type[BaseHTTPRequestHandler]:
    """Build a read-only local HTTP request handler bound to the provided proxy_url."""

    class DashboardHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return  # Keep terminal clean and avoid logging URLs

        def _send_json(self, payload: Dict[str, Any], status: int = 200) -> None:
            body = json.dumps(redact_structure(payload), ensure_ascii=False, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _is_loopback_host(self) -> bool:
            raw_host = (self.headers.get("Host") or "").strip().lower()
            if not raw_host:
                return True
            if raw_host.startswith("["):
                host_only = raw_host.split("]", 1)[0] + "]"
            else:
                host_only = raw_host.split(":", 1)[0]
            return host_only in ("127.0.0.1", "localhost", "[::1]")

        def do_GET(self) -> None:  # noqa: N802
            if not self._is_loopback_host():
                self._send_json({"error": "forbidden_host_header"}, status=403)
                return
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path in ("/", "/index.html"):
                raw = DASHBOARD_HTML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            if parsed.path == "/api/manual":
                from .manual_gen import generate_manual_html

                qs = urllib.parse.parse_qs(parsed.query)
                lang = (qs.get("lang") or ["zh"])[0].strip().lower()
                if lang not in ("zh", "en"):
                    lang = "zh"
                portable = (qs.get("portable") or ["0"])[0].strip().lower() in ("1", "true", "yes")
                html_doc = generate_manual_html(lang=lang, home=home, portable=portable).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="Claude-Env-Shield-Manual.html"')
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(html_doc)))
                self.end_headers()
                self.wfile.write(html_doc)
                return
            if parsed.path == "/api/cage":
                from .cage_bridge import detect_cage

                self._send_json(detect_cage(home=home))
                return
            if parsed.path == "/api/config":
                from .user_config import resolve_runtime_context

                self._send_json(resolve_runtime_context(cli_proxy_url=proxy_url if proxy_url != "auto" else None, home=home))
                return
            if parsed.path == "/api/doctor":
                from .user_config import resolve_runtime_context

                qs = urllib.parse.parse_qs(parsed.query)
                want_probes = (qs.get("probes") or ["0"])[0].strip().lower() in ("1", "true", "yes")
                ctx = resolve_runtime_context(
                    cli_proxy_url=proxy_url if proxy_url not in (None, "", "auto") else None,
                    home=home,
                )
                rep = run_doctor(
                    expected_lang=ctx["expected_lang"],
                    expected_tz_substring=ctx["expected_tz"],
                    clash_dir=Path(ctx["clash_dir"]) if ctx.get("clash_dir") else None,
                    residential_group=ctx["residential_group"],
                    expected_listener_port=ctx["listener_port"],
                    proxy_url=ctx["proxy_url"] or "auto",
                    proxy_mode=ctx["proxy_mode"],
                    skip_firewall=ctx["firewall_mode"] in ("off", "advisory"),
                    run_probes=want_probes,
                    home=home,
                )
                rep["version"] = __version__
                rep["probes_included"] = want_probes
                self._send_json(rep)
                return
            if parsed.path == "/api/ban-ledger":
                from .ban_ledger import load_ban_ledger

                self._send_json(load_ban_ledger(home=home))
                return
            if parsed.path == "/api/audit":
                self._send_json(audit_environment(home=home).to_dict())
                return
            if parsed.path == "/api/sessions":
                self._send_json(list_sessions(home=home))
                return
            if parsed.path == "/api/identities":
                self._send_json(list_identity_slots(home=home))
                return
            if parsed.path == "/api/uninstall-audit":
                self._send_json(
                    audit_uninstall(
                        home=home,
                        include_browser_cookies=True,
                        check_processes=home is None,
                        check_package_managers=False,
                        check_wsl=False,
                    )
                )
                return
            if parsed.path == "/api/probe":
                from .user_config import resolve_runtime_context

                ctx = resolve_runtime_context(
                    cli_proxy_url=proxy_url if proxy_url not in (None, "", "auto") else None,
                    home=home,
                )
                self._send_json(
                    run_network_probes(
                        proxy_url=ctx["proxy_url"] or "direct",
                        proxy_mode=ctx["proxy_mode"],
                        check_direct_ipv4=ctx["proxy_mode"] in ("clash-verge", "mihomo"),
                    )
                )
                return
            if parsed.path == "/api/triage":
                from .user_config import resolve_runtime_context

                qs = urllib.parse.parse_qs(parsed.query)
                try:
                    code = int((qs.get("code") or ["403"])[0])
                except ValueError:
                    self._send_json({"error": "invalid_code"}, status=400)
                    return
                if code not in (401, 403, 429, 529):
                    self._send_json({"error": "invalid_code"}, status=400)
                    return
                ctx = resolve_runtime_context(
                    cli_proxy_url=proxy_url if proxy_url not in (None, "", "auto") else None,
                    home=home,
                )
                self._send_json(
                    triage_error(code, proxy_url=ctx["proxy_url"] or "direct", run_probes=False, home=home)
                )
                return
            self._send_json({"error": "not_found"}, status=404)

    return DashboardHandler


def start_dashboard_server(
    *,
    port: int = 8765,
    proxy_url: str = "http://127.0.0.1:7898",
    open_browser: bool = False,
    home: Optional[Path] = None,
) -> ThreadingHTTPServer:
    """Create a loopback-only (127.0.0.1) ThreadingHTTPServer for the local dashboard."""
    handler_cls = build_dashboard_handler(proxy_url=proxy_url, home=home)
    server = ThreadingHTTPServer(("127.0.0.1", port), handler_cls)
    actual_port = server.server_address[1]
    url = f"http://127.0.0.1:{actual_port}/"
    if open_browser:
        webbrowser.open(url)
    return server
