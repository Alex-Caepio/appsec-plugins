//! Antigravity MCP App UI resource (`ui://appsec-cockpit/cockpit.html`) and strict CSP metadata.

use crate::engine::VERSION;
use serde_json::{Value, json};
use std::{env, fs, path::Path};

pub const UI_RESOURCE_URI: &str = "ui://appsec-cockpit/cockpit.html";
pub const UI_MIME_TYPE: &str = "text/html;profile=mcp-app";
const MAX_APP_HTML_BYTES: u64 = 9 * 1024 * 1024;

pub fn ui_resource_meta() -> Value {
    json!({
        "ui": {
            "prefersBorder": false,
            "csp": {
                "connectDomains": [],
                "resourceDomains": [],
                "frameDomains": [],
                "baseUriDomains": []
            }
        }
    })
}

pub fn resources_list() -> Vec<Value> {
    vec![json!({
        "uri": UI_RESOURCE_URI,
        "name": "AppSec Cockpit",
        "description": "Interactive AppSec Cockpit dashboard for findings, OWASP ASVS crosswalk, sandboxed remediation diffs, DSSE attestations, and portfolio posture.",
        "mimeType": UI_MIME_TYPE,
        "_meta": ui_resource_meta()
    })]
}

pub fn read_resource(uri: &str) -> Result<Value, String> {
    if uri != UI_RESOURCE_URI {
        return Err(format!("Unknown MCP resource URI `{uri}`."));
    }
    let html = load_html_body();
    Ok(json!({
        "contents": [{
            "uri": UI_RESOURCE_URI,
            "mimeType": UI_MIME_TYPE,
            "text": html,
            "_meta": ui_resource_meta()
        }]
    }))
}

fn load_html_body() -> String {
    if let Ok(override_path) = env::var("APPSEC_COCKPIT_APP_HTML") {
        let p = Path::new(override_path.trim());
        if !override_path.trim().is_empty()
            && let Ok(meta) = fs::symlink_metadata(p)
            && meta.is_file()
            && !meta.file_type().is_symlink()
            && meta.len() > 0
            && meta.len() <= MAX_APP_HTML_BYTES
            && let Ok(raw) = fs::read_to_string(p)
        {
            return raw;
        }
    }
    COCKPIT_APP_HTML.replace("__APPSEC_VERSION__", VERSION)
}

pub const COCKPIT_APP_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>AppSec Cockpit</title>
<style>
  :root {
    --bg-primary: var(--color-background-primary, #ffffff);
    --bg-secondary: var(--color-background-secondary, #f4f6f8);
    --bg-tertiary: var(--color-background-tertiary, #eaeef2);
    --bg-danger: var(--color-background-danger, #fdecea);
    --bg-warning: var(--color-background-warning, #fff6e5);
    --bg-success: var(--color-background-success, #eaf7ee);
    --bg-info: var(--color-background-info, #e8f3ff);
    --fg-primary: var(--color-text-primary, #1f2328);
    --fg-secondary: var(--color-text-secondary, #59636e);
    --fg-danger: var(--color-text-danger, #b42318);
    --fg-warning: var(--color-text-warning, #9a6700);
    --fg-success: var(--color-text-success, #1a7f37);
    --fg-info: var(--color-text-info, #0969da);
    --bd-primary: var(--color-border-primary, #d0d7de);
    --bd-secondary: var(--color-border-secondary, #e5e9ef);
    --font: var(--font-sans, system-ui, -apple-system, Segoe UI, Roboto, sans-serif);
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }
  [data-theme="dark"] {
    --bg-primary: var(--color-background-primary, #0d1117);
    --bg-secondary: var(--color-background-secondary, #161b22);
    --bg-tertiary: var(--color-background-tertiary, #21262d);
    --bg-danger: var(--color-background-danger, #3b181a);
    --bg-warning: var(--color-background-warning, #33270d);
    --bg-success: var(--color-background-success, #122d1b);
    --bg-info: var(--color-background-info, #13253a);
    --fg-primary: var(--color-text-primary, #e6edf3);
    --fg-secondary: var(--color-text-secondary, #8b949e);
    --fg-danger: var(--color-text-danger, #ff7b72);
    --fg-warning: var(--color-text-warning, #e3b341);
    --fg-success: var(--color-text-success, #3fb950);
    --fg-info: var(--color-text-info, #58a6ff);
    --bd-primary: var(--color-border-primary, #30363d);
    --bd-secondary: var(--color-border-secondary, #21262d);
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 12px;
    background: var(--bg-primary);
    color: var(--fg-primary);
    font-family: var(--font);
    font-size: 13px;
    line-height: 1.45;
  }
  .header {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 8px;
    padding-bottom: 10px;
    border-bottom: 1px solid var(--bd-primary);
    margin-bottom: 10px;
  }
  .brand { display: flex; align-items: center; gap: 8px; font-weight: 600; font-size: 14px; }
  .pill {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 600;
    background: var(--bg-tertiary);
    color: var(--fg-secondary);
    border: 1px solid var(--bd-primary);
  }
  .pill.danger { background: var(--bg-danger); color: var(--fg-danger); }
  .pill.warning { background: var(--bg-warning); color: var(--fg-warning); }
  .pill.success { background: var(--bg-success); color: var(--fg-success); }
  .pill.info { background: var(--bg-info); color: var(--fg-info); }
  .tabs { display: flex; flex-wrap: wrap; gap: 4px; margin-bottom: 10px; }
  .tab {
    background: var(--bg-secondary);
    color: var(--fg-secondary);
    border: 1px solid var(--bd-primary);
    border-radius: 6px;
    padding: 5px 10px;
    font-size: 12px;
    cursor: pointer;
  }
  .tab.active {
    background: var(--bg-info);
    color: var(--fg-info);
    border-color: var(--fg-info);
    font-weight: 600;
  }
  .toolbar {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin-bottom: 10px;
    align-items: center;
  }
  input, select, button {
    font-family: var(--font);
    font-size: 12px;
    padding: 5px 8px;
    border-radius: 6px;
    border: 1px solid var(--bd-primary);
    background: var(--bg-secondary);
    color: var(--fg-primary);
  }
  button { cursor: pointer; }
  button:hover { background: var(--bg-tertiary); }
  button.primary { background: var(--bg-info); color: var(--fg-info); border-color: var(--fg-info); font-weight: 600; }
  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(120px, 1fr));
    gap: 8px;
    margin-bottom: 12px;
  }
  .card {
    background: var(--bg-secondary);
    border: 1px solid var(--bd-primary);
    border-radius: 8px;
    padding: 10px;
  }
  .card-label { font-size: 11px; color: var(--fg-secondary); }
  .card-val { font-size: 18px; font-weight: 700; margin-top: 2px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td {
    text-align: left;
    padding: 6px 8px;
    border-bottom: 1px solid var(--bd-secondary);
    vertical-align: top;
  }
  th { color: var(--fg-secondary); font-weight: 600; background: var(--bg-secondary); }
  .mono { font-family: var(--mono); font-size: 11px; word-break: break-word; }
  pre.diff {
    margin: 0;
    padding: 10px;
    background: var(--bg-secondary);
    border: 1px solid var(--bd-primary);
    border-radius: 6px;
    overflow-x: auto;
    font-family: var(--mono);
    font-size: 11px;
    line-height: 1.4;
  }
  .diff-add { color: var(--fg-success); }
  .diff-del { color: var(--fg-danger); }
  .diff-hunk { color: var(--fg-info); }
  .muted { color: var(--fg-secondary); }
  .hidden { display: none; }
  .banner {
    padding: 8px 10px;
    border-radius: 6px;
    margin-bottom: 10px;
    border: 1px solid var(--bd-primary);
    background: var(--bg-secondary);
  }
  .banner.danger { background: var(--bg-danger); color: var(--fg-danger); }
</style>
</head>
<body>
  <div class="header">
    <div class="brand">
      <span>AppSec Cockpit</span>
      <span class="pill info">v__APPSEC_VERSION__</span>
      <span id="status-pill" class="pill">Ready</span>
    </div>
    <div id="meta-line" class="mono muted"></div>
  </div>

  <div id="banner" class="banner hidden"></div>

  <div id="controls" class="toolbar hidden">
    <input id="project-input" type="text" placeholder="/path/to/target-repo" style="min-width: 220px; flex: 1;" />
    <button class="primary" data-tool="appsec_scan">Scan</button>
    <button data-tool="appsec_gate">Gate</button>
    <button data-tool="appsec_crosswalk">ASVS 5.0</button>
    <button data-tool="appsec_portfolio">Portfolio</button>
    <button data-tool="appsec_status">Status</button>
  </div>

  <div class="tabs" id="tabs">
    <button class="tab active" data-tab="overview">Overview</button>
    <button class="tab" data-tab="findings">Findings</button>
    <button class="tab" data-tab="crosswalk">ASVS &amp; Crosswalk</button>
    <button class="tab" data-tab="remediation">Remediation &amp; DSSE</button>
    <button class="tab" data-tab="portfolio">Portfolio</button>
  </div>

  <section id="tab-overview"></section>
  <section id="tab-findings" class="hidden"></section>
  <section id="tab-crosswalk" class="hidden"></section>
  <section id="tab-remediation" class="hidden"></section>
  <section id="tab-portfolio" class="hidden"></section>

<script>
(function() {
  "use strict";
  const state = {
    nextId: 1,
    pending: new Map(),
    hostCapabilities: {},
    hostContext: {},
    activeTab: "overview",
    toolName: null,
    toolInput: {},
    payload: null,
    projectPath: ""
  };

  function esc(val) {
    return String(val == null ? "" : val)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function applyHostContext(ctx) {
    if (!ctx || typeof ctx !== "object") return;
    state.hostContext = ctx;
    if (ctx.theme === "dark" || ctx.theme === "light") {
      document.documentElement.setAttribute("data-theme", ctx.theme);
    }
    const vars = ctx.styles && ctx.styles.variables;
    if (vars && typeof vars === "object") {
      for (const [k, v] of Object.entries(vars)) {
        if (typeof k === "string" && k.startsWith("--") && typeof v === "string") {
          document.documentElement.style.setProperty(k, v);
        }
      }
    }
  }

  function postRpc(msg) {
    window.parent.postMessage(msg, "*");
  }

  function sendRequest(method, params) {
    const id = state.nextId++;
    return new Promise((resolve, reject) => {
      state.pending.set(id, { resolve, reject });
      postRpc({ jsonrpc: "2.0", id, method, params: params || {} });
    });
  }

  function notifySize() {
    const h = Math.min(800, Math.max(150, Math.ceil(document.documentElement.scrollHeight)));
    postRpc({ jsonrpc: "2.0", method: "ui/notifications/size-changed", params: { height: h } });
  }

  function setStatus(text, cls) {
    const el = document.getElementById("status-pill");
    el.textContent = text;
    el.className = "pill" + (cls ? " " + cls : "");
  }

  function showBanner(text, isDanger) {
    const el = document.getElementById("banner");
    if (!text) {
      el.className = "banner hidden";
      el.textContent = "";
      return;
    }
    el.className = "banner" + (isDanger ? " danger" : "");
    el.textContent = text;
  }

  function selectTab(name) {
    state.activeTab = name;
    for (const btn of document.querySelectorAll(".tab")) {
      btn.classList.toggle("active", btn.dataset.tab === name);
    }
    for (const sec of document.querySelectorAll("section[id^='tab-']")) {
      sec.classList.toggle("hidden", sec.id !== "tab-" + name);
    }
    notifySize();
  }

  function parsePayload(result) {
    if (!result) return null;
    if (result.structuredContent && typeof result.structuredContent === "object") {
      return result.structuredContent;
    }
    if (Array.isArray(result.content)) {
      for (const item of result.content) {
        if (item && item.type === "text" && typeof item.text === "string") {
          try { return JSON.parse(item.text); } catch (_) {}
        }
      }
    }
    return null;
  }

  function sevClass(sev) {
    const s = String(sev || "").toLowerCase();
    if (s === "critical" || s === "high") return "danger";
    if (s === "medium") return "warning";
    if (s === "low" || s === "info") return "info";
    return "";
  }

  function renderOverview(data) {
    const el = document.getElementById("tab-overview");
    if (!data) {
      el.innerHTML = "<div class='card muted'>Waiting for AppSec tool data. Enter a repository path above or run an <code>appsec_*</code> tool in chat.</div>";
      return;
    }
    const findings = Array.isArray(data.findings) ? data.findings : [];
    const counts = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const f of findings) {
      const s = String((f && f.severity) || "").toLowerCase();
      if (s in counts) counts[s]++;
    }
    const total = data.findings_count != null ? data.findings_count : findings.length;
    const gateBlocked = data.blocked === true || data.exit_code === 2;
    const gatePassed = data.gate_passed === true;
    const secrets = (data.secret_audit && Array.isArray(data.secret_audit.receipts)) ? data.secret_audit.receipts.length : 0;

    el.innerHTML =
      "<div class='grid'>" +
        "<div class='card'><div class='card-label'>Findings</div><div class='card-val'>" + esc(total) + "</div></div>" +
        "<div class='card'><div class='card-label'>Critical / High</div><div class='card-val' style='color:var(--fg-danger)'>" + esc(counts.critical + counts.high) + "</div></div>" +
        "<div class='card'><div class='card-label'>Medium / Low</div><div class='card-val'>" + esc(counts.medium + counts.low) + "</div></div>" +
        "<div class='card'><div class='card-label'>Secret Receipts</div><div class='card-val'>" + esc(secrets) + "</div></div>" +
        "<div class='card'><div class='card-label'>Gate Status</div><div class='card-val'>" +
          (gateBlocked ? "<span class='pill danger'>BLOCKED</span>" : gatePassed ? "<span class='pill success'>PASSED</span>" : "<span class='pill'>N/A</span>") +
        "</div></div>" +
      "</div>" +
      "<div class='card'>" +
        "<div><strong>External State:</strong> <span class='mono'>" + esc(data.state_dir || "-") + "</span></div>" +
        (data.project ? "<div><strong>Project:</strong> <span class='mono'>" + esc(data.project) + "</span></div>" : "") +
        (data.cockpit && data.cockpit.url ? "<div><strong>Cockpit URL:</strong> <span class='mono'>" + esc(data.cockpit.url) + "</span></div>" : "") +
      "</div>";
  }

  function renderFindings(data) {
    const el = document.getElementById("tab-findings");
    const findings = data && Array.isArray(data.findings) ? data.findings : [];
    const receipts = (data && data.secret_audit && Array.isArray(data.secret_audit.receipts)) ? data.secret_audit.receipts : [];
    if (!findings.length && !receipts.length) {
      el.innerHTML = "<div class='card muted'>No findings or secret receipts in current payload.</div>";
      return;
    }
    const rows = findings.slice(0, 200).map((f) => {
      const sev = f.severity || "info";
      const file = f.file || f.path || "";
      const line = f.line || f.start_line || "";
      const loc = file ? (line ? file + ":" + line : file) : "-";
      const tags = [f.cwe, f.asvs, f.owasp].filter(Boolean).join(" · ");
      const openBtn = file ? "<button class='open-file-btn' data-file='" + esc(file) + "'>Open</button>" : "";
      const askBtn = (state.hostCapabilities.message && f.id) ? " <button class='rem-btn' data-id='" + esc(f.id) + "'>Remediate</button>" : "";
      return "<tr>" +
        "<td><span class='pill " + sevClass(sev) + "'>" + esc(sev) + "</span></td>" +
        "<td class='mono'>" + esc(f.rule_id || f.id || "-") + "</td>" +
        "<td class='mono'>" + esc(loc) + "</td>" +
        "<td>" + esc(f.message || f.title || "") + (tags ? "<div class='muted mono'>" + esc(tags) + "</div>" : "") + "</td>" +
        "<td>" + openBtn + askBtn + "</td>" +
      "</tr>";
    }).join("");

    const secRows = receipts.slice(0, 100).map((r) =>
      "<tr><td class='mono'>" + esc((r.path || "") + (r.line ? ":" + r.line : "")) + "</td>" +
      "<td class='mono'>" + esc(r.key_name || r.secret_label || "-") + "</td>" +
      "<td class='mono'>" + esc(r.sha256_prefix_8 || "-") + "</td>" +
      "<td>" + esc(r.git_tracked ? "git-tracked" : "untracked") + "</td></tr>"
    ).join("");

    el.innerHTML =
      (findings.length ? "<table><thead><tr><th>Sev</th><th>Rule</th><th>Location</th><th>Detail</th><th>Actions</th></tr></thead><tbody>" + rows + "</tbody></table>" : "") +
      (receipts.length ? "<h4 style='margin:12px 0 6px'>Redacted Secret Receipts</h4><table><thead><tr><th>Location</th><th>Key</th><th>SHA-256 Prefix</th><th>Git</th></tr></thead><tbody>" + secRows + "</tbody></table>" : "");

    for (const btn of el.querySelectorAll(".open-file-btn")) {
      btn.addEventListener("click", async () => {
        const rel = btn.getAttribute("data-file") || "";
        const base = state.projectPath || (data && data.project) || "";
        const full = rel.startsWith("/") ? rel : (base ? base.replace(/\/+$/, "") + "/" + rel : rel);
        if (!full.startsWith("/")) return;
        try {
          await sendRequest("com.google.antigravity/toggle-aux-pane", { tabType: "fileView", uri: "file://" + full });
        } catch (_) {}
      });
    }
    for (const btn of el.querySelectorAll(".rem-btn")) {
      btn.addEventListener("click", async () => {
        const fid = btn.getAttribute("data-id");
        if (!fid) return;
        try {
          await sendRequest("ui/message", {
            role: "user",
            content: [{ type: "text", text: "Run appsec_remediate on finding " + fid + " with verify=true and dsse=true." }]
          });
        } catch (_) {}
      });
    }
  }

  function renderCrosswalk(data) {
    const el = document.getElementById("tab-crosswalk");
    if (!data) {
      el.innerHTML = "<div class='card muted'>No ASVS / compliance crosswalk data loaded yet.</div>";
      return;
    }
    const frameworks = data.frameworks || data.crosswalk || data.controls || data.summary;
    if (data.markdown) {
      el.innerHTML = "<pre class='diff'>" + esc(data.markdown) + "</pre>";
      return;
    }
    if (!frameworks) {
      el.innerHTML = "<div class='card muted'>Run <code>appsec_crosswalk</code> to inspect OWASP ASVS, NIST SSDF, PCI-DSS v4, SOC2, and ISO 27001 mappings.</div>";
      return;
    }
    el.innerHTML = "<pre class='diff'>" + esc(JSON.stringify(frameworks, null, 2)) + "</pre>";
  }

  function renderRemediation(data) {
    const el = document.getElementById("tab-remediation");
    if (!data) {
      el.innerHTML = "<div class='card muted'>No remediation diff or DSSE attestation loaded yet.</div>";
      return;
    }
    const diff = data.diff || data.patch || (data.result && (data.result.diff || data.result.patch));
    const dsse = data.dsse || data.attestation || (data.result && (data.result.dsse || data.result.attestation));
    if (!diff && !dsse) {
      el.innerHTML = "<div class='card muted'>Run <code>appsec_remediate</code> to view branchless fix diffs and DSSE closure attestations.</div>";
      return;
    }
    let html = "";
    if (data.sandbox_dir_outside_project != null) {
      html += "<div class='banner'>Sandbox outside project: <strong>" + esc(data.sandbox_dir_outside_project) +
        "</strong> · Target repo modified: <strong>" + esc(data.target_repo_modified) + "</strong></div>";
    }
    if (typeof diff === "string") {
      const colored = diff.split("\n").map((line) => {
        if (line.startsWith("+") && !line.startsWith("+++")) return "<span class='diff-add'>" + esc(line) + "</span>";
        if (line.startsWith("-") && !line.startsWith("---")) return "<span class='diff-del'>" + esc(line) + "</span>";
        if (line.startsWith("@@")) return "<span class='diff-hunk'>" + esc(line) + "</span>";
        return esc(line);
      }).join("\n");
      html += "<pre class='diff'>" + colored + "</pre>";
    }
    if (dsse) {
      html += "<h4 style='margin:10px 0 6px'>DSSE / in-toto Attestation</h4><pre class='diff'>" + esc(JSON.stringify(dsse, null, 2)) + "</pre>";
    }
    el.innerHTML = html;
  }

  function renderPortfolio(data) {
    const el = document.getElementById("tab-portfolio");
    const projects = data && Array.isArray(data.projects) ? data.projects : null;
    if (!projects) {
      el.innerHTML = "<div class='card muted'>Run <code>appsec_portfolio</code> to aggregate multi-repo posture and SBOM/CVE exposure.</div>";
      return;
    }
    if (!projects.length) {
      el.innerHTML = "<div class='card muted'>Portfolio ready (0 projects scanned yet). Enter a repository path above and run Scan or Portfolio.</div>";
      return;
    }
    const rows = projects.map((p) =>
      "<tr><td class='mono'>" + esc(p.project || p.name || "-") + "</td>" +
      "<td>" + esc(p.open_findings != null ? p.open_findings : p.findings_count != null ? p.findings_count : "-") + "</td>" +
      "<td>" + esc(p.risk_score != null ? p.risk_score : "-") + "</td>" +
      "<td>" + esc(p.asvs_readiness != null ? p.asvs_readiness : "-") + "</td></tr>"
    ).join("");
    el.innerHTML = "<table><thead><tr><th>Project</th><th>Open</th><th>Risk</th><th>ASVS Readiness</th></tr></thead><tbody>" + rows + "</tbody></table>";
  }

  function renderAll() {
    renderOverview(state.payload);
    renderFindings(state.payload);
    renderCrosswalk(state.payload);
    renderRemediation(state.payload);
    renderPortfolio(state.payload);
    notifySize();
  }

  window.addEventListener("message", (ev) => {
    const msg = ev.data;
    if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0") return;

    if (msg.id !== undefined && !msg.method) {
      const pending = state.pending.get(msg.id);
      if (pending) {
        state.pending.delete(msg.id);
        if (msg.error) pending.reject(msg.error);
        else pending.resolve(msg.result);
      }
      return;
    }

    if (msg.id !== undefined && msg.method === "ping") {
      postRpc({ jsonrpc: "2.0", id: msg.id, result: {} });
      return;
    }

    if (msg.method === "ui/notifications/host-context-changed") {
      applyHostContext(msg.params);
    } else if (msg.method === "ui/notifications/tool-input") {
      const args = (msg.params && msg.params.arguments) || {};
      state.toolInput = args;
      if (args.project) {
        state.projectPath = args.project;
        document.getElementById("project-input").value = args.project;
      }
      setStatus("Running...", "info");
      showBanner("", false);
    } else if (msg.method === "ui/notifications/tool-cancelled") {
      setStatus("Cancelled", "warning");
    } else if (msg.method === "ui/notifications/tool-result") {
      const res = msg.params || {};
      const parsed = parsePayload(res);
      state.payload = parsed;
      if (parsed && parsed.project && typeof parsed.project === "string") {
        state.projectPath = parsed.project;
        document.getElementById("project-input").value = parsed.project;
      }
      if (res.isError) {
        setStatus("Error", "danger");
        const errText = (res.content && res.content[0] && res.content[0].text) || "Tool call returned an error.";
        showBanner(errText, true);
      } else if (parsed && (parsed.blocked === true || parsed.exit_code === 2)) {
        setStatus("Blocked (exit 2)", "danger");
        showBanner("", false);
      } else {
        setStatus("Updated", "success");
        showBanner("", false);
      }
      if (parsed && (parsed.diff || parsed.patch || parsed.dsse)) {
        selectTab("remediation");
      } else if (parsed && (parsed.crosswalk || parsed.frameworks || parsed.markdown)) {
        selectTab("crosswalk");
      } else if (parsed && Array.isArray(parsed.projects)) {
        selectTab("portfolio");
      } else if (parsed && Array.isArray(parsed.findings)) {
        selectTab("findings");
      }
      renderAll();
    }
  });

  for (const btn of document.querySelectorAll(".tab")) {
    btn.addEventListener("click", () => selectTab(btn.dataset.tab));
  }

  for (const btn of document.querySelectorAll("#controls button[data-tool]")) {
    btn.addEventListener("click", async () => {
      const tool = btn.getAttribute("data-tool");
      const proj = document.getElementById("project-input").value.trim();
      const args = {};
      if (tool === "appsec_portfolio") {
        if (proj) args.projects = [proj];
      } else if (tool === "appsec_status") {
        if (proj) args.project = proj;
      } else {
        if (!proj) {
          showBanner("Enter a target project directory path first.", true);
          return;
        }
        args.project = proj;
      }
      setStatus("Running " + tool + "...", "info");
      showBanner("", false);
      try {
        const res = await sendRequest("tools/call", { name: tool, arguments: args });
        const parsed = parsePayload(res);
        state.payload = parsed;
        if (res && res.isError) {
          setStatus("Error", "danger");
          const errText = (res.content && res.content[0] && res.content[0].text) || "Tool call failed.";
          showBanner(errText, true);
        } else {
          setStatus("Updated", "success");
        }
        renderAll();
      } catch (err) {
        setStatus("Error", "danger");
        showBanner((err && err.message) || "Failed invoking tool.", true);
      }
    });
  }

  if (typeof ResizeObserver !== "undefined") {
    new ResizeObserver(() => notifySize()).observe(document.body);
  }

  sendRequest("ui/initialize", {
    appInfo: { name: "appsec-cockpit", version: "__APPSEC_VERSION__" },
    appCapabilities: {},
    protocolVersion: "2026-01-26"
  }).then((res) => {
    if (res && res.hostCapabilities) state.hostCapabilities = res.hostCapabilities;
    if (res && res.hostContext) applyHostContext(res.hostContext);
    if (state.hostCapabilities && state.hostCapabilities.serverTools) {
      document.getElementById("controls").classList.remove("hidden");
    }
    postRpc({ jsonrpc: "2.0", method: "ui/notifications/initialized", params: {} });
    renderAll();
  }).catch(() => {
    renderAll();
  });
})();
</script>
</body>
</html>
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_app_resource_metadata_and_csp_are_valid() {
        let list = resources_list();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0]["uri"], UI_RESOURCE_URI);
        assert_eq!(list[0]["mimeType"], UI_MIME_TYPE);

        let res = read_resource(UI_RESOURCE_URI).unwrap();
        let item = &res["contents"][0];
        assert_eq!(item["mimeType"], UI_MIME_TYPE);
        let html = item["text"].as_str().unwrap();
        assert!(html.contains("ui/initialize"));
        assert!(html.contains("ui/notifications/tool-result"));
        assert!(html.contains("com.google.antigravity/toggle-aux-pane"));
        assert!(!html.contains("http://"));
        assert!(!html.contains("https://"));
        assert!(read_resource("ui://missing").is_err());
    }
}
