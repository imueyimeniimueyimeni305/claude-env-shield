const pending = new Map();
let nextId = 1;

function rpc(method, params) {
  return new Promise((resolve, reject) => {
    const id = nextId++;
    pending.set(id, { resolve, reject });
    window.parent.postMessage({ jsonrpc: "2.0", id, method, params }, "*");
  });
}

function applyTheme(theme) {
  const tokens = (theme && theme.tokens) || {};
  const map = {
    paper: "--bg",
    chrome: "--panel",
    ink: "--text",
    strong: "--strong",
    muted: "--muted",
    line: "--line",
    accent: "--accent",
    button: "--btn",
    "button-ink": "--btn-ink",
    success: "--ok",
    danger: "--bad",
  };
  for (const [k, cssVar] of Object.entries(map)) {
    if (tokens[k]) {
      document.documentElement.style.setProperty(cssVar, tokens[k]);
    }
  }
}

window.addEventListener("message", (event) => {
  const msg = event.data;
  if (event.source !== window.parent || !msg || msg.jsonrpc !== "2.0") return;
  if (msg.method === "ui/themeChanged") {
    applyTheme(msg.params);
    return;
  }
  const waiter = pending.get(msg.id);
  if (!waiter) return;
  pending.delete(msg.id);
  if (msg.error) waiter.reject(new Error(msg.error.message || "RPC failed"));
  else waiter.resolve(msg.result);
});

function esc(val) {
  return String(val ?? "").replace(/[&<>"]/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[ch]));
}

function parseToolJson(res) {
  if (res && res.structuredContent && typeof res.structuredContent === "object") {
    return res.structuredContent;
  }
  const txt = (res && Array.isArray(res.content) && res.content[0] && res.content[0].text) || "{}";
  try {
    return JSON.parse(txt);
  } catch {
    return { raw: txt };
  }
}

async function loadHealth(runProbes = false) {
  const badge = document.getElementById("scoreBadge");
  const ring = document.getElementById("scoreRing");
  const body = document.getElementById("scoreBody");
  badge.textContent = runProbes ? "Probing..." : "Checking...";
  try {
    const res = await rpc("tools/call", { name: "env_shield_health", arguments: { run_probes: runProbes } });
    const d = parseToolJson(res);
    const score = typeof d.score === "number" ? d.score : 0;
    const grade = d.grade || "?";
    ring.textContent = `${score}/${grade}`;
    ring.className = "ring " + (score >= 85 ? "ok" : "bad");
    badge.textContent = runProbes ? "Live Probed" : "Local Check";
    badge.className = "pill " + (score >= 85 ? "ok" : "bad");
    if (!d.deductions || d.deductions.length === 0) {
      body.innerHTML = '<span class="pill ok">No deductions detected</span>';
    } else {
      body.innerHTML = "<ul>" + d.deductions.map((x) =>
        `<li><strong>-${esc(x.points)}</strong> [${esc(x.code)}] ${esc(x.summary)}</li>`
      ).join("") + "</ul>";
    }
  } catch (err) {
    badge.textContent = "Error";
    badge.className = "pill bad";
    body.textContent = err.message;
  }
}

async function loadLedger() {
  const badge = document.getElementById("ledgerBadge");
  const body = document.getElementById("ledgerBody");
  try {
    const res = await rpc("tools/call", { name: "env_shield_ban_ledger", arguments: {} });
    const d = parseToolJson(res);
    badge.textContent = `${d.banned_ip_count || 0} IP(s)`;
    badge.className = "pill";
    body.innerHTML =
      `<ul>` +
      `<li>Banned /32 IP hashes: <strong>${esc(d.banned_ip_count || 0)}</strong></li>` +
      `<li>Banned /24 subnet hashes: <strong>${esc(d.banned_subnet24_count || 0)}</strong></li>` +
      `<li>Banned slots: <strong>${esc(d.banned_slot_count || 0)}</strong> | Active bindings: <strong>${esc(d.active_slot_bindings || 0)}</strong></li>` +
      `</ul>`;
  } catch (err) {
    badge.textContent = "Error";
    badge.className = "pill bad";
    body.textContent = err.message;
  }
}

async function loadAudit() {
  const badge = document.getElementById("auditBadge");
  const body = document.getElementById("auditBody");
  try {
    const res = await rpc("tools/call", { name: "env_shield_host_audit", arguments: {} });
    const d = parseToolJson(res);
    const n = d.actionable_count || 0;
    badge.textContent = n === 0 ? "Clean" : `${n} item(s)`;
    badge.className = "pill " + (n === 0 ? "ok" : "bad");
    if (!d.findings || d.findings.length === 0) {
      body.innerHTML = '<span class="pill ok">Zero residual host traces</span>';
    } else {
      body.innerHTML = "<ul>" + d.findings.slice(0, 8).map((f) =>
        `<li><code>[${esc(f.scope)}]</code> ${esc(f.action)} - ${esc(f.reason)}</li>`
      ).join("") + "</ul>";
    }
  } catch (err) {
    badge.textContent = "Error";
    badge.className = "pill bad";
    body.textContent = err.message;
  }
}

function renderCommands() {
  const cmds = [
    "ces doctor --mode cage",
    "ces preflight --mode cage",
    "ces audit --scopes all",
    "ces reset-wizard --mode cage --apply",
    "ces manual --open",
  ];
  const el = document.getElementById("cmdList");
  el.innerHTML = "";
  for (const c of cmds) {
    const row = document.createElement("div");
    row.className = "cmd-item";
    const code = document.createElement("code");
    code.textContent = c;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.textContent = "Copy";
    btn.addEventListener("click", async () => {
      try {
        await rpc("ui/copy", { text: c });
        await rpc("ui/notify", { message: `Copied: ${c}`, tone: "info" });
      } catch (err) {
        await rpc("ui/notify", { message: err.message, tone: "error" });
      }
    });
    row.appendChild(code);
    row.appendChild(btn);
    el.appendChild(row);
  }
}

document.getElementById("btnRefresh").addEventListener("click", async () => {
  await Promise.allSettled([loadHealth(false), loadLedger(), loadAudit()]);
});

document.getElementById("btnProbes").addEventListener("click", async () => {
  await loadHealth(true);
});

document.getElementById("btnManual").addEventListener("click", async () => {
  try {
    const res = await rpc("tools/call", { name: "env_shield_export_manual", arguments: { lang: "zh" } });
    const d = parseToolJson(res);
    const outPath = d.output_path || "manual exported";
    await rpc("ui/notify", { message: `Offline manual saved: ${outPath}`, tone: "info" });
  } catch (err) {
    await rpc("ui/notify", { message: err.message, tone: "error" });
  }
});

const init = await rpc("ui/initialize", { protocolVersion: 1 });
if (init && init.theme) applyTheme(init.theme);
renderCommands();
await Promise.allSettled([loadHealth(false), loadLedger(), loadAudit()]);
