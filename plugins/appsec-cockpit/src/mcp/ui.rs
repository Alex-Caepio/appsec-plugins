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

pub const COCKPIT_APP_HTML: &str = r##"<!DOCTYPE html>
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
    --bg-disabled: var(--color-background-disabled, #eceff3);
    --bg-danger: var(--color-background-danger, #fdecea);
    --bg-warning: var(--color-background-warning, #fff6e5);
    --bg-success: var(--color-background-success, #eaf7ee);
    --bg-info: var(--color-background-info, #e8f3ff);
    --fg-primary: var(--color-text-primary, #1f2328);
    --fg-secondary: var(--color-text-secondary, #59636e);
    --fg-disabled: var(--color-text-disabled, #8c959f);
    --fg-danger: var(--color-text-danger, #b42318);
    --fg-warning: var(--color-text-warning, #9a6700);
    --fg-success: var(--color-text-success, #1a7f37);
    --fg-info: var(--color-text-info, #0969da);
    --bd-primary: var(--color-border-primary, #d0d7de);
    --bd-secondary: var(--color-border-secondary, #e5e9ef);
    --ring-primary: var(--color-ring-primary, #0969da);
    --font: var(--font-sans, system-ui, -apple-system, Segoe UI, Roboto, sans-serif);
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }
  [data-theme="dark"] {
    --bg-primary: var(--color-background-primary, #0d1117);
    --bg-secondary: var(--color-background-secondary, #161b22);
    --bg-tertiary: var(--color-background-tertiary, #21262d);
    --bg-disabled: var(--color-background-disabled, #1c2128);
    --bg-danger: var(--color-background-danger, #3b181a);
    --bg-warning: var(--color-background-warning, #33270d);
    --bg-success: var(--color-background-success, #122d1b);
    --bg-info: var(--color-background-info, #13253a);
    --fg-primary: var(--color-text-primary, #e6edf3);
    --fg-secondary: var(--color-text-secondary, #8b949e);
    --fg-disabled: var(--color-text-disabled, #6e7681);
    --fg-danger: var(--color-text-danger, #ff7b72);
    --fg-warning: var(--color-text-warning, #e3b341);
    --fg-success: var(--color-text-success, #3fb950);
    --fg-info: var(--color-text-info, #58a6ff);
    --bd-primary: var(--color-border-primary, #30363d);
    --bd-secondary: var(--color-border-secondary, #21262d);
    --ring-primary: var(--color-ring-primary, #58a6ff);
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
  .sr-only {
    position: absolute;
    width: 1px;
    height: 1px;
    padding: 0;
    margin: -1px;
    overflow: hidden;
    clip: rect(0, 0, 0, 0);
    white-space: nowrap;
    border: 0;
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
  button:hover:not(:disabled) { background: var(--bg-tertiary); }
  button:disabled {
    background: var(--bg-disabled);
    color: var(--fg-disabled);
    cursor: not-allowed;
    opacity: 0.7;
  }
  button.primary { background: var(--bg-info); color: var(--fg-info); border-color: var(--fg-info); font-weight: 600; }
  button.link-btn {
    background: transparent;
    border: none;
    padding: 0;
    color: var(--fg-info);
    text-decoration: underline;
    font-family: var(--mono);
    font-size: 11px;
  }
  input:focus-visible, select:focus-visible, button:focus-visible, summary:focus-visible {
    outline: 2px solid var(--ring-primary);
    outline-offset: 2px;
  }
  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
    gap: 8px;
    margin-bottom: 12px;
  }
  .card {
    background: var(--bg-secondary);
    border: 1px solid var(--bd-primary);
    border-radius: 8px;
    padding: 10px;
    margin-bottom: 8px;
  }
  .card-label { font-size: 11px; color: var(--fg-secondary); }
  .card-val { font-size: 18px; font-weight: 700; margin-top: 2px; }
  .progress-track {
    width: 100%;
    height: 6px;
    border-radius: 999px;
    background: var(--bg-tertiary);
    overflow: hidden;
    margin: 6px 0;
  }
  .progress-fill { height: 100%; background: var(--fg-info); }
  .progress-fill.good { background: var(--fg-success); }
  .progress-fill.warn { background: var(--fg-warning); }
  .progress-fill.bad { background: var(--fg-danger); }
  .badge-row { display: flex; flex-wrap: wrap; gap: 4px; margin-top: 4px; }
  .actions-row { display: flex; flex-wrap: wrap; gap: 4px; }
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
  .diff-line { display: block; white-space: pre; }
  .diff-ln { display: inline-block; width: 34px; color: var(--fg-secondary); user-select: none; }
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
  .banner.warning { background: var(--bg-warning); color: var(--fg-warning); }
  .pager {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 8px;
    margin-top: 8px;
    flex-wrap: wrap;
  }
</style>
</head>
<body>
<main id="app">
  <div class="header">
    <div class="brand">
      <span>AppSec Cockpit</span>
      <span class="pill info">v__APPSEC_VERSION__</span>
      <span id="status-pill" class="pill" role="status" aria-live="polite">Ready</span>
    </div>
    <div id="meta-line" class="mono muted"></div>
  </div>

  <div id="banner" class="banner hidden" role="alert" aria-live="assertive"></div>

  <div id="controls" class="toolbar hidden">
    <label for="project-input" class="sr-only">Target repository directory path</label>
    <input id="project-input" type="text" placeholder="/path/to/target-repo" style="min-width: 220px; flex: 1;" />
    <button class="primary" data-tool="appsec_scan">Scan</button>
    <button data-tool="appsec_gate">Gate</button>
    <button data-tool="appsec_crosswalk" data-asvs="asvs_v5">ASVS 5.0</button>
    <button data-tool="appsec_portfolio">Portfolio</button>
    <button data-tool="appsec_status">Status</button>
  </div>

  <div class="tabs" id="tabs" role="tablist" aria-label="AppSec Cockpit Views">
    <button id="tab-btn-overview" class="tab active" role="tab" aria-selected="true" aria-controls="tab-overview" tabindex="0" data-tab="overview">Overview</button>
    <button id="tab-btn-findings" class="tab" role="tab" aria-selected="false" aria-controls="tab-findings" tabindex="-1" data-tab="findings">Findings</button>
    <button id="tab-btn-crosswalk" class="tab" role="tab" aria-selected="false" aria-controls="tab-crosswalk" tabindex="-1" data-tab="crosswalk">ASVS &amp; Crosswalk</button>
    <button id="tab-btn-remediation" class="tab" role="tab" aria-selected="false" aria-controls="tab-remediation" tabindex="-1" data-tab="remediation">Remediation &amp; DSSE</button>
    <button id="tab-btn-portfolio" class="tab" role="tab" aria-selected="false" aria-controls="tab-portfolio" tabindex="-1" data-tab="portfolio">Portfolio</button>
  </div>

  <section id="tab-overview" role="tabpanel" aria-labelledby="tab-btn-overview"></section>
  <section id="tab-findings" class="hidden" role="tabpanel" aria-labelledby="tab-btn-findings"></section>
  <section id="tab-crosswalk" class="hidden" role="tabpanel" aria-labelledby="tab-btn-crosswalk"></section>
  <section id="tab-remediation" class="hidden" role="tabpanel" aria-labelledby="tab-btn-remediation"></section>
  <section id="tab-portfolio" class="hidden" role="tabpanel" aria-labelledby="tab-btn-portfolio"></section>
</main>

<script>
(function() {
  "use strict";
  const REQUEST_TIMEOUT_MS = 90000;
  const TAB_ORDER = ["overview", "findings", "crosswalk", "remediation", "portfolio"];

  const state = {
    nextId: 1,
    pending: new Map(),
    inFlightCount: 0,
    hostCapabilities: {},
    hostContext: {},
    activeTab: "overview",
    toolName: null,
    toolInput: {},
    payload: null,
    tabData: {
      status: null,
      scan: null,
      crosswalk: null,
      remediation: null,
      portfolio: null
    },
    findingsView: {
      search: "",
      severity: "all",
      offset: 0,
      limit: 50,
      pageResult: null
    },
    crosswalkFilter: {
      framework: "all",
      status: "all"
    },
    portfolioFilter: {
      search: "",
      sort: "risk_desc",
      cve: ""
    },
    projectPath: "",
    stateDir: "",
    lastHeight: 0
  };

  function esc(val) {
    return String(val == null ? "" : val)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatTagVal(val) {
    if (val == null) return [];
    if (Array.isArray(val)) {
      const out = [];
      for (const item of val) {
        for (const s of formatTagVal(item)) out.push(s);
      }
      return out;
    }
    if (typeof val === "object") {
      const label = val.id || val.code || val.control || val.name || val.title;
      return label ? [String(label)] : [];
    }
    const text = String(val).trim();
    return text ? [text] : [];
  }

  function collectFindingTags(f) {
    const raw = []
      .concat(formatTagVal(f.cwe))
      .concat(formatTagVal(f.asvs))
      .concat(formatTagVal(f.wstg))
      .concat(formatTagVal(f.owasp))
      .concat(formatTagVal(f.tags));
    return Array.from(new Set(raw)).slice(0, 8);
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
        if (typeof k === "string" && /^--[a-zA-Z0-9_-]+$/.test(k) && typeof v === "string") {
          document.documentElement.style.setProperty(k, v);
        }
      }
    }
  }

  function postRpc(msg) {
    window.parent.postMessage(msg, "*");
  }

  function setBusy(delta) {
    state.inFlightCount = Math.max(0, state.inFlightCount + delta);
    const busy = state.inFlightCount > 0;
    for (const btn of document.querySelectorAll("#controls button[data-tool], button.busy-lock")) {
      btn.disabled = busy;
    }
  }

  function sendRequest(method, params) {
    const id = state.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (state.pending.has(id)) {
          state.pending.delete(id);
          reject(new Error("Request timed out (" + method + ")."));
        }
      }, REQUEST_TIMEOUT_MS);
      state.pending.set(id, { resolve, reject, timer });
      postRpc({ jsonrpc: "2.0", id, method, params: params || {} });
    });
  }

  async function callServerTool(name, args) {
    setBusy(1);
    try {
      return await sendRequest("tools/call", { name, arguments: args || {} });
    } finally {
      setBusy(-1);
    }
  }

  function notifySize() {
    if (state.hostContext && state.hostContext.displayMode && state.hostContext.displayMode !== "inline") {
      return;
    }
    const appEl = document.getElementById("app");
    const rawH = appEl ? appEl.getBoundingClientRect().height + 24 : document.body.scrollHeight;
    const maxH = (state.hostContext && state.hostContext.containerDimensions && Number(state.hostContext.containerDimensions.maxHeight)) || 800;
    const cappedMax = Math.min(800, Math.max(200, maxH));
    const h = Math.min(cappedMax, Math.max(150, Math.ceil(rawH)));
    if (Math.abs(h - state.lastHeight) >= 2) {
      state.lastHeight = h;
      postRpc({ jsonrpc: "2.0", method: "ui/notifications/size-changed", params: { height: h } });
    }
  }

  function setStatus(text, cls) {
    const el = document.getElementById("status-pill");
    el.textContent = text;
    el.className = "pill" + (cls ? " " + cls : "");
  }

  function showBanner(text, level) {
    const el = document.getElementById("banner");
    if (!text) {
      el.className = "banner hidden";
      el.textContent = "";
      return;
    }
    const kind = level === true ? "danger" : (typeof level === "string" ? level : "");
    el.className = "banner" + (kind ? " " + kind : "");
    el.textContent = text;
  }

  function selectTab(name) {
    if (!TAB_ORDER.includes(name)) return;
    state.activeTab = name;
    for (const btn of document.querySelectorAll(".tab")) {
      const active = btn.dataset.tab === name;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
      btn.setAttribute("tabindex", active ? "0" : "-1");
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

  function sevRank(sev) {
    const s = String(sev || "").toLowerCase();
    if (s === "critical") return 5;
    if (s === "high") return 4;
    if (s === "medium") return 3;
    if (s === "low") return 2;
    if (s === "info") return 1;
    return 0;
  }

  function sevClass(sev) {
    const s = String(sev || "").toLowerCase();
    if (s === "critical" || s === "high") return "danger";
    if (s === "medium") return "warning";
    if (s === "low" || s === "info") return "info";
    return "";
  }

  function normalizeSegments(rawPath) {
    const slashNorm = String(rawPath || "").replace(/\\/g, "/");
    const winDrive = /^[a-zA-Z]:/.test(slashNorm) ? slashNorm.slice(0, 2) : "";
    const isAbs = slashNorm.startsWith("/") || Boolean(winDrive);
    const rest = winDrive ? slashNorm.slice(2) : slashNorm;
    const parts = rest.split("/");
    const stack = [];
    for (const part of parts) {
      if (!part || part === ".") continue;
      if (part === "..") {
        if (stack.length === 0) return null;
        stack.pop();
      } else {
        stack.push(part);
      }
    }
    return { isAbs, winDrive, stack };
  }

  function buildSafeFileUri(relOrAbs, baseDir) {
    const raw = String(relOrAbs || "").trim();
    if (!raw || /[\0\r\n]/.test(raw)) return null;
    const parsed = normalizeSegments(raw);
    if (!parsed) return null;

    let finalParts = null;
    let winDrive = parsed.winDrive;
    if (parsed.isAbs) {
      if (baseDir) {
        const baseParsed = normalizeSegments(baseDir);
        if (baseParsed && baseParsed.isAbs && baseParsed.winDrive.toLowerCase() === winDrive.toLowerCase()) {
          const matchesBase = baseParsed.stack.every((seg, i) => parsed.stack[i] === seg);
          if (!matchesBase) return null;
        }
      }
      finalParts = parsed.stack;
    } else {
      if (!baseDir) return null;
      const baseParsed = normalizeSegments(baseDir);
      if (!baseParsed || !baseParsed.isAbs) return null;
      winDrive = baseParsed.winDrive;
      finalParts = baseParsed.stack.concat(parsed.stack);
    }
    const encoded = finalParts.map((seg) => encodeURIComponent(seg)).join("/");
    if (winDrive) {
      return "file:///" + winDrive + "/" + encoded;
    }
    return "file:///" + encoded;
  }

  function isHttpUrl(url) {
    return /^https?:\/\/\S+$/i.test(String(url || "").trim());
  }

  function updateMetaLine() {
    const meta = document.getElementById("meta-line");
    const bits = [];
    if (state.projectPath) bits.push(state.projectPath);
    if (state.stateDir) bits.push("state:" + state.stateDir);
    meta.textContent = bits.join(" · ");
  }

  function unwrapRemediation(data) {
    if (!data || typeof data !== "object") return null;
    if (data.result && typeof data.result === "object" && (data.result.diff || data.result.patch || data.result.dsse || data.result.attestation)) {
      return { outer: data, inner: data.result };
    }
    return { outer: data, inner: data };
  }

  function applyToolResult(res, explicitToolName) {
    const parsed = parsePayload(res);
    state.payload = parsed;
    if (explicitToolName) state.toolName = explicitToolName;

    if (parsed && typeof parsed === "object") {
      if (typeof parsed.project === "string" && parsed.project) {
        state.projectPath = parsed.project;
        document.getElementById("project-input").value = parsed.project;
      }
      if (typeof parsed.state_dir === "string" && parsed.state_dir) {
        state.stateDir = parsed.state_dir;
      }
      updateMetaLine();
    }

    if (res && res.isError) {
      setStatus("Error", "danger");
      const errText = (res.content && res.content[0] && res.content[0].text) || "Tool call returned an error.";
      showBanner(errText, "danger");
      renderAll();
      return;
    }

    if (parsed && (parsed.blocked === true || parsed.exit_code === 2)) {
      setStatus("Blocked (exit 2)", "danger");
      showBanner("", false);
    } else {
      setStatus("Updated", "success");
      showBanner("", false);
    }

    if (parsed && typeof parsed === "object") {
      const remUnwrapped = unwrapRemediation(parsed);
      const isRem = explicitToolName === "appsec_remediate" ||
        (remUnwrapped && (remUnwrapped.inner.diff || remUnwrapped.inner.patch || remUnwrapped.inner.dsse || remUnwrapped.inner.attestation));
      const isCrosswalk = explicitToolName === "appsec_crosswalk" ||
        Boolean(parsed.crosswalk || parsed.frameworks || parsed.controls || parsed.markdown);
      const isPortfolio = explicitToolName === "appsec_portfolio" ||
        Array.isArray(parsed.projects) || parsed.needs_project_selection === true;
      const isStatus = explicitToolName === "appsec_status" ||
        (parsed.cockpit != null && !Array.isArray(parsed.findings));

      if (isRem) {
        state.tabData.remediation = parsed;
        selectTab("remediation");
      } else if (isCrosswalk) {
        state.tabData.crosswalk = parsed;
        selectTab("crosswalk");
      } else if (isPortfolio) {
        state.tabData.portfolio = parsed;
        selectTab("portfolio");
      } else if (isStatus) {
        state.tabData.status = parsed;
        if (parsed.portfolio && Array.isArray(parsed.portfolio.projects) && !state.tabData.portfolio) {
          state.tabData.portfolio = parsed.portfolio;
        }
        selectTab("overview");
      } else if (Array.isArray(parsed.findings) || parsed.summary_only === true || (parsed.secret_audit && Array.isArray(parsed.secret_audit.receipts))) {
        state.tabData.scan = parsed;
        state.findingsView.offset = 0;
        state.findingsView.pageResult = null;
        selectTab("findings");
      }
    }

    renderAll();
  }

  function renderOverview() {
    const el = document.getElementById("tab-overview");
    const scan = state.tabData.scan;
    const status = state.tabData.status;
    const data = scan || status || state.payload;
    if (!data) {
      el.innerHTML = "<div class='card muted'>Waiting for AppSec tool data. Enter a repository path above or run an <code>appsec_*</code> tool in chat.</div>";
      return;
    }

    const findings = scan && Array.isArray(scan.findings) ? scan.findings : (Array.isArray(data.findings) ? data.findings : []);
    const counts = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const f of findings) {
      const s = String((f && f.severity) || "").toLowerCase();
      if (s in counts) counts[s]++;
    }
    const sourceScan = scan || data;
    const total = sourceScan.total_findings != null ? sourceScan.total_findings : (sourceScan.findings_count != null ? sourceScan.findings_count : findings.length);
    const gateBlocked = sourceScan.blocked === true || sourceScan.exit_code === 2;
    const gatePassed = sourceScan.gate_passed === true;
    const secrets = (sourceScan.secret_audit && (sourceScan.secret_audit.receipts_count != null ? sourceScan.secret_audit.receipts_count : (Array.isArray(sourceScan.secret_audit.receipts) ? sourceScan.secret_audit.receipts.length : 0))) || 0;

    const cockpitUrl = (status && status.cockpit && status.cockpit.url) || (data.cockpit && data.cockpit.url) || "";
    const cockpitHtml = cockpitUrl
      ? (state.hostCapabilities.openLinks && isHttpUrl(cockpitUrl)
          ? "<button type='button' class='link-btn open-url-btn' data-url='" + esc(cockpitUrl) + "'>" + esc(cockpitUrl) + "</button>"
          : "<span class='mono'>" + esc(cockpitUrl) + "</span>")
      : "";

    const engineInfo = (status && status.infra_engine && status.infra_engine.path)
      ? status.infra_engine.path + " (" + (status.infra_engine.source || "") + ")"
      : (status && status.engine_ready === false ? "not provisioned locally" : "");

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
        "<div><strong>External State:</strong> <span class='mono'>" + esc(state.stateDir || data.state_dir || "-") + "</span></div>" +
        (state.projectPath || data.project ? "<div><strong>Project:</strong> <span class='mono'>" + esc(state.projectPath || data.project) + "</span></div>" : "") +
        (engineInfo ? "<div><strong>Engine:</strong> <span class='mono'>" + esc(engineInfo) + "</span></div>" : "") +
        (cockpitHtml ? "<div><strong>Cockpit URL:</strong> " + cockpitHtml + "</div>" : "") +
      "</div>";

    for (const btn of el.querySelectorAll(".open-url-btn")) {
      btn.addEventListener("click", async () => {
        const url = btn.getAttribute("data-url") || "";
        if (!isHttpUrl(url)) return;
        try {
          await sendRequest("ui/open-link", { url });
        } catch (err) {
          showBanner((err && err.message) || "Failed opening external URL.", "warning");
        }
      });
    }
  }

  async function fetchFindingsPage(newOffset) {
    const fv = state.findingsView;
    fv.offset = Math.max(0, newOffset);
    if (!state.hostCapabilities.serverTools) {
      renderFindings();
      return;
    }
    const args = {
      kind: "findings",
      offset: fv.offset,
      limit: fv.limit,
      severity: fv.severity
    };
    if (fv.search.trim()) args.search = fv.search.trim();
    if (state.stateDir) args.state_dir = state.stateDir;
    else if (state.projectPath) args.project = state.projectPath;
    setStatus("Loading page...", "info");
    try {
      const res = await callServerTool("appsec_ui_findings_page", args);
      const parsed = parsePayload(res);
      if (res && res.isError) {
        setStatus("Error", "danger");
        const errText = (res.content && res.content[0] && res.content[0].text) || "Failed loading findings page.";
        showBanner(errText, "danger");
      } else {
        if (parsed && parsed.cached) {
          fv.pageResult = parsed;
        }
        setStatus("Updated", "success");
      }
    } catch (err) {
      setStatus("Error", "danger");
      showBanner((err && err.message) || "Failed loading findings page.", "danger");
    }
    renderFindings();
    notifySize();
  }

  function renderFindings() {
    const el = document.getElementById("tab-findings");
    const data = state.tabData.scan;
    const receipts = (data && data.secret_audit && Array.isArray(data.secret_audit.receipts)) ? data.secret_audit.receipts : [];
    const rawFindings = data && Array.isArray(data.findings) ? data.findings : [];

    if (!data && !state.findingsView.pageResult) {
      el.innerHTML = "<div class='card muted'>No scan or gate findings loaded yet. Run <code>appsec_scan</code> or <code>appsec_gate</code>.</div>";
      return;
    }

    const fv = state.findingsView;
    let items = [];
    let totalCount = 0;
    let filteredCount = 0;
    let startIdx = 0;
    let hasMore = false;

    if (fv.pageResult && fv.pageResult.cached) {
      items = Array.isArray(fv.pageResult.items) ? fv.pageResult.items : [];
      totalCount = fv.pageResult.total || items.length;
      filteredCount = fv.pageResult.filtered_total != null ? fv.pageResult.filtered_total : items.length;
      startIdx = fv.pageResult.offset || 0;
      hasMore = Boolean(fv.pageResult.has_more);
    } else {
      const needle = fv.search.trim().toLowerCase();
      const minR = fv.severity === "all" ? 0 : sevRank(fv.severity);
      const filtered = rawFindings.filter((f) => {
        if (!f || typeof f !== "object") return false;
        if (minR > 0 && sevRank(f.severity) < minR) return false;
        if (!needle) return true;
        const hay = [f.id, f.rule_id, f.file, f.path, f.message, f.title, collectFindingTags(f).join(" ")].join(" ").toLowerCase();
        return hay.includes(needle);
      });
      totalCount = (data && (data.total_findings != null ? data.total_findings : data.findings_count)) || rawFindings.length;
      filteredCount = filtered.length;
      startIdx = Math.min(fv.offset, filteredCount);
      const endIdx = Math.min(startIdx + fv.limit, filteredCount);
      items = filtered.slice(startIdx, endIdx);
      hasMore = endIdx < filteredCount || Boolean(data && data.truncated);
    }

    const serverTruncBanner = (data && (data.truncated || data.summary_only) && !fv.pageResult)
      ? "<div class='banner warning'>Payload returned " + esc(rawFindings.length) + " of " + esc(totalCount) + " findings (size/limit cap). " +
        (state.hostCapabilities.serverTools ? "Use Search/Filter or Next to query the cached dataset." : "Pass higher limit or filter via tool arguments.") + "</div>"
      : "";

    const filterBar =
      "<div class='toolbar'>" +
        "<label for='findings-search' class='sr-only'>Filter findings</label>" +
        "<input id='findings-search' type='text' value='" + esc(fv.search) + "' placeholder='Search rule, file, CWE, ASVS...' style='min-width:180px;flex:1;' />" +
        "<label for='findings-sev' class='sr-only'>Minimum severity</label>" +
        "<select id='findings-sev'>" +
          "<option value='all'" + (fv.severity === "all" ? " selected" : "") + ">All Severities</option>" +
          "<option value='critical'" + (fv.severity === "critical" ? " selected" : "") + ">Critical</option>" +
          "<option value='high'" + (fv.severity === "high" ? " selected" : "") + ">High+</option>" +
          "<option value='medium'" + (fv.severity === "medium" ? " selected" : "") + ">Medium+</option>" +
          "<option value='low'" + (fv.severity === "low" ? " selected" : "") + ">Low+</option>" +
        "</select>" +
        "<button id='findings-apply-btn' class='busy-lock'>Filter</button>" +
      "</div>";

    const rows = items.map((f) => {
      const sev = f.severity || "info";
      const file = f.file || f.path || "";
      const line = f.line || f.start_line || "";
      const loc = file ? (line ? file + ":" + line : file) : "-";
      const tags = collectFindingTags(f);
      const riskBits = [];
      if (f.risk_score != null) riskBits.push("Risk " + f.risk_score);
      if (f.epss != null) riskBits.push("EPSS " + f.epss);
      if (f.kev === true) riskBits.push("KEV");
      if (f.sla || f.sla_days != null) riskBits.push("SLA " + (f.sla || (f.sla_days + "d")));
      const openBtn = file ? "<button class='open-file-btn' data-file='" + esc(file) + "'>Open</button>" : "";
      const canRem = f.id && (state.hostCapabilities.serverTools || state.hostCapabilities.message);
      const remBtn = canRem ? "<button class='rem-btn busy-lock' data-id='" + esc(f.id) + "'>Remediate</button>" : "";
      const ctxBtn = (f.id && state.hostCapabilities.updateModelContext) ? "<button class='ctx-btn' data-id='" + esc(f.id) + "' data-rule='" + esc(f.rule_id || "") + "' data-loc='" + esc(loc) + "'>Attach</button>" : "";

      return "<tr>" +
        "<td><span class='pill " + sevClass(sev) + "'>" + esc(sev) + "</span></td>" +
        "<td class='mono'>" + esc(f.rule_id || f.id || "-") + "</td>" +
        "<td class='mono'>" + esc(loc) + "</td>" +
        "<td>" + esc(f.message || f.title || "") +
          (tags.length || riskBits.length ? "<div class='badge-row'>" +
            riskBits.map((b) => "<span class='pill warning'>" + esc(b) + "</span>").join("") +
            tags.map((t) => "<span class='pill'>" + esc(t) + "</span>").join("") +
          "</div>" : "") +
        "</td>" +
        "<td><div class='actions-row'>" + openBtn + remBtn + ctxBtn + "</div></td>" +
      "</tr>";
    }).join("");

    const shownEnd = startIdx + items.length;
    const pagerHtml =
      "<div class='pager'>" +
        "<span class='muted'>Showing " + (items.length ? (startIdx + 1) : 0) + "–" + shownEnd + " of " + filteredCount + " matching (" + totalCount + " total)</span>" +
        "<div class='actions-row'>" +
          "<button id='findings-prev-btn' class='busy-lock'" + (startIdx <= 0 ? " disabled" : "") + ">Prev</button>" +
          "<button id='findings-next-btn' class='busy-lock'" + (!hasMore ? " disabled" : "") + ">Next</button>" +
        "</div>" +
      "</div>";

    const secRows = receipts.slice(0, 100).map((r) =>
      "<tr><td class='mono'>" + esc((r.path || "") + (r.line ? ":" + r.line : "")) + "</td>" +
      "<td class='mono'>" + esc(r.key_name || r.secret_label || "-") + "</td>" +
      "<td class='mono'>" + esc(r.sha256_prefix_8 || "-") + "</td>" +
      "<td>" + esc(r.git_tracked ? "git-tracked" : "untracked") + "</td></tr>"
    ).join("");
    const secTrunc = receipts.length > 100 ? "<div class='muted'>Showing first 100 of " + receipts.length + " secret receipts.</div>" : "";

    el.innerHTML =
      serverTruncBanner +
      filterBar +
      (items.length
        ? "<table aria-label='Security Findings'><thead><tr><th scope='col'>Sev</th><th scope='col'>Rule</th><th scope='col'>Location</th><th scope='col'>Detail</th><th scope='col'>Actions</th></tr></thead><tbody>" + rows + "</tbody></table>" + pagerHtml
        : "<div class='card muted'>No findings match the current filter.</div>") +
      (receipts.length
        ? "<h4 style='margin:12px 0 6px'>Redacted Secret Receipts</h4><table aria-label='Redacted Secret Receipts'><thead><tr><th scope='col'>Location</th><th scope='col'>Key</th><th scope='col'>SHA-256 Prefix</th><th scope='col'>Git</th></tr></thead><tbody>" + secRows + "</tbody></table>" + secTrunc
        : "");

    const applyFilter = () => {
      fv.search = document.getElementById("findings-search").value;
      fv.severity = document.getElementById("findings-sev").value;
      if (state.hostCapabilities.serverTools && (data && (data.truncated || data.ui_page_available || fv.pageResult))) {
        fetchFindingsPage(0);
      } else {
        fv.offset = 0;
        renderFindings();
        notifySize();
      }
    };
    const applyBtn = document.getElementById("findings-apply-btn");
    if (applyBtn) applyBtn.addEventListener("click", applyFilter);
    const searchEl = document.getElementById("findings-search");
    if (searchEl) {
      searchEl.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter") applyFilter();
      });
    }
    const prevBtn = document.getElementById("findings-prev-btn");
    if (prevBtn) {
      prevBtn.addEventListener("click", () => {
        const nextOff = Math.max(0, startIdx - fv.limit);
        if (fv.pageResult && state.hostCapabilities.serverTools) fetchFindingsPage(nextOff);
        else { fv.offset = nextOff; renderFindings(); notifySize(); }
      });
    }
    const nextBtn = document.getElementById("findings-next-btn");
    if (nextBtn) {
      nextBtn.addEventListener("click", () => {
        const nextOff = startIdx + fv.limit;
        if (state.hostCapabilities.serverTools && (fv.pageResult || (data && (data.truncated || data.ui_page_available)))) {
          fetchFindingsPage(nextOff);
        } else {
          fv.offset = nextOff;
          renderFindings();
          notifySize();
        }
      });
    }

    for (const btn of el.querySelectorAll(".open-file-btn")) {
      btn.addEventListener("click", async () => {
        const rel = btn.getAttribute("data-file") || "";
        const base = state.projectPath || (data && data.project) || "";
        const uri = buildSafeFileUri(rel, base);
        if (!uri) {
          showBanner("Cannot open file: missing project root or unsafe relative path.", "warning");
          return;
        }
        try {
          const resp = await sendRequest("com.google.antigravity/toggle-aux-pane", { tabType: "fileView", uri });
          if (resp && resp.isError) {
            showBanner("Side pane file view is unavailable on this view or URI could not be opened.", "warning");
          }
        } catch (err) {
          showBanner((err && err.message) || "Failed opening file in side pane.", "warning");
        }
      });
    }

    for (const btn of el.querySelectorAll(".rem-btn")) {
      btn.addEventListener("click", async () => {
        const fid = btn.getAttribute("data-id");
        if (!fid) return;
        const proj = state.projectPath || (data && data.project) || "";
        if (state.hostCapabilities.serverTools && proj) {
          setStatus("Remediating...", "info");
          showBanner("", false);
          try {
            const res = await callServerTool("appsec_remediate", {
              project: proj,
              finding_id: fid,
              verify: true,
              dsse: true
            });
            applyToolResult(res, "appsec_remediate");
          } catch (err) {
            setStatus("Error", "danger");
            showBanner((err && err.message) || "Remediation failed.", "danger");
          }
        } else if (state.hostCapabilities.message) {
          try {
            await sendRequest("ui/message", {
              role: "user",
              content: [{ type: "text", text: "Run appsec_remediate on finding " + fid + " with verify=true and dsse=true." }]
            });
          } catch (err) {
            showBanner((err && err.message) || "Failed sending remediation request.", "danger");
          }
        }
      });
    }

    for (const btn of el.querySelectorAll(".ctx-btn")) {
      btn.addEventListener("click", async () => {
        const fid = btn.getAttribute("data-id") || "";
        const rule = btn.getAttribute("data-rule") || "";
        const loc = btn.getAttribute("data-loc") || "";
        try {
          await sendRequest("ui/update-model-context", {
            content: [{ type: "text", text: "Selected AppSec finding " + fid + " (" + rule + " at " + loc + ")" }]
          });
          setStatus("Context attached", "info");
        } catch (err) {
          showBanner((err && err.message) || "Failed attaching model context.", "warning");
        }
      });
    }
  }

  function renderCrosswalk() {
    const el = document.getElementById("tab-crosswalk");
    const data = state.tabData.crosswalk;
    if (!data) {
      el.innerHTML = "<div class='card muted'>No ASVS / compliance crosswalk data loaded yet. Run <code>appsec_crosswalk</code>.</div>";
      return;
    }
    if (data.markdown) {
      el.innerHTML = "<pre class='diff'>" + esc(data.markdown) + "</pre>";
      return;
    }

    const versionBar = state.hostCapabilities.serverTools && state.projectPath
      ? "<div class='toolbar'>" +
          "<button class='cw-ver-btn busy-lock' data-asvs='asvs_v4'>Load ASVS 4.0</button>" +
          "<button class='cw-ver-btn primary busy-lock' data-asvs='asvs_v5'>Load ASVS 5.0</button>" +
        "</div>"
      : "";

    const fwRaw = data.frameworks || data.summary || data.crosswalk;
    let fwCards = "";
    if (fwRaw && typeof fwRaw === "object" && !Array.isArray(fwRaw)) {
      const entries = Object.entries(fwRaw);
      if (entries.length) {
        fwCards = "<div class='grid'>" + entries.map(([name, info]) => {
          if (info && typeof info === "object") {
            const pct = info.readiness_pct != null ? Number(info.readiness_pct) : (info.pct != null ? Number(info.pct) : null);
            const sat = info.satisfied != null ? info.satisfied : "-";
            const part = info.partial != null ? info.partial : "-";
            const gap = info.gap != null ? info.gap : "-";
            const barCls = pct == null ? "" : (pct >= 80 ? "good" : pct >= 40 ? "warn" : "bad");
            return "<div class='card'><div class='card-label'>" + esc(name) + "</div>" +
              "<div class='card-val'>" + esc(pct != null ? pct.toFixed(1) + "%" : (info.total != null ? info.total : "-")) + "</div>" +
              (pct != null ? "<div class='progress-track'><div class='progress-fill " + barCls + "' style='width:" + Math.max(0, Math.min(100, pct)) + "%'></div></div>" : "") +
              "<div class='muted mono'>" + esc(sat) + " sat · " + esc(part) + " part · " + esc(gap) + " gap</div></div>";
          }
          return "<div class='card'><div class='card-label'>" + esc(name) + "</div><div class='card-val'>" + esc(info) + "</div></div>";
        }).join("") + "</div>";
      }
    }

    const controls = Array.isArray(data.controls) ? data.controls : (Array.isArray(data.crosswalk) ? data.crosswalk : null);
    let tableHtml = "";
    if (controls && controls.length) {
      const cf = state.crosswalkFilter;
      const fwOptions = Array.from(new Set(controls.map((c) => c.framework).filter(Boolean)));
      const filterPills =
        "<div class='toolbar'>" +
          "<button class='cw-st-btn" + (cf.status === "all" ? " primary" : "") + "' data-st='all'>All</button>" +
          "<button class='cw-st-btn" + (cf.status === "gap" ? " primary" : "") + "' data-st='gap'>Gap</button>" +
          "<button class='cw-st-btn" + (cf.status === "partial" ? " primary" : "") + "' data-st='partial'>Partial</button>" +
          "<button class='cw-st-btn" + (cf.status === "satisfied" ? " primary" : "") + "' data-st='satisfied'>Satisfied</button>" +
          (fwOptions.length ? "<select id='cw-fw-select' aria-label='Filter framework'><option value='all'>All Frameworks</option>" +
            fwOptions.map((f) => "<option value='" + esc(f) + "'" + (cf.framework === f ? " selected" : "") + ">" + esc(f) + "</option>").join("") +
          "</select>" : "") +
        "</div>";

      const filtered = controls.filter((c) => {
        if (cf.status !== "all" && String(c.status || "").toLowerCase() !== cf.status) return false;
        if (cf.framework !== "all" && String(c.framework || "") !== cf.framework) return false;
        return true;
      });
      const rows = filtered.slice(0, 200).map((c) => {
        const st = String(c.status || "-");
        const stCls = st.toLowerCase() === "satisfied" ? "success" : (st.toLowerCase() === "partial" ? "warning" : (st.toLowerCase() === "gap" ? "danger" : ""));
        const ev = []
          .concat(formatTagVal(c.asvs))
          .concat(formatTagVal(c.cwe))
          .concat(formatTagVal(c.evidence));
        return "<tr>" +
          "<td class='mono'>" + esc((c.framework || "") + (c.control_id || c.id ? " " + (c.control_id || c.id) : "")) + "</td>" +
          "<td>" + esc(c.requirement || c.title || c.description || "-") + "</td>" +
          "<td><span class='pill " + stCls + "'>" + esc(st) + "</span></td>" +
          "<td class='mono'>" + esc(ev.join(" · ") || "-") + "</td>" +
        "</tr>";
      }).join("");
      tableHtml = filterPills + (filtered.length
        ? "<table aria-label='Compliance Crosswalk Controls'><thead><tr><th scope='col'>Control</th><th scope='col'>Requirement</th><th scope='col'>Status</th><th scope='col'>ASVS / Evidence</th></tr></thead><tbody>" + rows + "</tbody></table>"
        : "<div class='card muted'>No controls match the selected filter.</div>");
    } else if (!fwCards) {
      tableHtml = "<div class='card muted'>Run <code>appsec_crosswalk</code> to inspect OWASP ASVS, NIST SSDF, PCI-DSS v4, SOC2, and ISO 27001 mappings.</div>";
    }

    el.innerHTML = versionBar + fwCards + tableHtml;

    for (const btn of el.querySelectorAll(".cw-ver-btn")) {
      btn.addEventListener("click", async () => {
        const ver = btn.getAttribute("data-asvs");
        if (!ver || !state.projectPath) return;
        setStatus("Loading " + ver + "...", "info");
        try {
          const res = await callServerTool("appsec_crosswalk", { project: state.projectPath, asvs_version: ver });
          applyToolResult(res, "appsec_crosswalk");
        } catch (err) {
          setStatus("Error", "danger");
          showBanner((err && err.message) || "Failed loading crosswalk.", "danger");
        }
      });
    }
    for (const btn of el.querySelectorAll(".cw-st-btn")) {
      btn.addEventListener("click", () => {
        state.crosswalkFilter.status = btn.getAttribute("data-st") || "all";
        renderCrosswalk();
        notifySize();
      });
    }
    const fwSel = document.getElementById("cw-fw-select");
    if (fwSel) {
      fwSel.addEventListener("change", () => {
        state.crosswalkFilter.framework = fwSel.value;
        renderCrosswalk();
        notifySize();
      });
    }
  }

  function renderRemediation() {
    const el = document.getElementById("tab-remediation");
    const raw = state.tabData.remediation;
    if (!raw) {
      el.innerHTML = "<div class='card muted'>No remediation diff or DSSE attestation loaded yet.</div>";
      return;
    }
    const { outer, inner } = unwrapRemediation(raw);
    const diff = inner.diff || inner.patch;
    const dsse = inner.dsse || inner.attestation;
    if (!diff && !dsse) {
      el.innerHTML = "<div class='card muted'>Run <code>appsec_remediate</code> to view branchless fix diffs and DSSE closure attestations.</div>";
      return;
    }

    const outside = inner.sandbox_dir_outside_project != null ? inner.sandbox_dir_outside_project : outer.sandbox_dir_outside_project;
    const untouched = inner.target_repo_modified != null ? inner.target_repo_modified : outer.target_repo_modified;
    const verified = inner.verified != null ? inner.verified : (outer.ok === true && outer.exit_code === 0);

    let html = "<div class='badge-row' style='margin-bottom:8px;'>" +
      "<span class='pill " + (verified ? "success" : "danger") + "'>" + (verified ? "verified" : "verification_pending_or_failed") + "</span>" +
      (outside != null ? "<span class='pill info'>Sandbox outside project: " + esc(outside) + "</span>" : "") +
      (untouched === false ? "<span class='pill success'>Target files untouched</span>" : "") +
      (outer.out ? "<span class='pill'>Saved: " + esc(outer.out) + "</span>" : "") +
    "</div>";

    if (typeof diff === "string") {
      html += "<div class='toolbar'><button id='copy-diff-btn'>Copy Diff</button></div>";
      const colored = diff.split("\n").map((line, idx) => {
        let cls = "";
        if (line.startsWith("+") && !line.startsWith("+++")) cls = " diff-add";
        else if (line.startsWith("-") && !line.startsWith("---")) cls = " diff-del";
        else if (line.startsWith("@@")) cls = " diff-hunk";
        return "<span class='diff-line" + cls + "'><span class='diff-ln'>" + (idx + 1) + "</span>" + esc(line) + "</span>";
      }).join("");
      html += "<pre class='diff'>" + colored + "</pre>";
    }

    if (dsse && typeof dsse === "object") {
      const sigCount = Array.isArray(dsse.signatures) ? dsse.signatures.length : (dsse.signature ? 1 : 0);
      const pType = dsse.payloadType || dsse.predicateType || "-";
      html += "<div class='card' style='margin-top:10px;'>" +
        "<div><strong>DSSE / in-toto Attestation</strong></div>" +
        "<div class='mono muted'>payloadType: " + esc(pType) + " · signatures: " + esc(sigCount) + "</div>" +
        "<details style='margin-top:6px;'><summary>Inspect raw DSSE envelope</summary>" +
          "<pre class='diff' style='margin-top:6px;'>" + esc(JSON.stringify(dsse, null, 2)) + "</pre>" +
        "</details>" +
      "</div>";
    }

    el.innerHTML = html;
    const copyBtn = document.getElementById("copy-diff-btn");
    if (copyBtn && typeof diff === "string") {
      copyBtn.addEventListener("click", async () => {
        try {
          if (navigator.clipboard && navigator.clipboard.writeText) {
            await navigator.clipboard.writeText(diff);
            setStatus("Diff copied", "success");
          } else {
            showBanner("Clipboard API unavailable inside sandboxed frame.", "warning");
          }
        } catch (_) {
          showBanner("Clipboard copy blocked by host permissions.", "warning");
        }
      });
    }
  }

  function renderPortfolio() {
    const el = document.getElementById("tab-portfolio");
    const data = state.tabData.portfolio;
    if (!data) {
      el.innerHTML = "<div class='card muted'>Run <code>appsec_portfolio</code> to aggregate multi-repo posture and SBOM/CVE exposure.</div>";
      return;
    }

    const pf = state.portfolioFilter;
    const controlsHtml =
      "<div class='toolbar'>" +
        "<label for='port-search' class='sr-only'>Search portfolio</label>" +
        "<input id='port-search' type='text' value='" + esc(pf.search) + "' placeholder='Filter projects...' style='min-width:150px;flex:1;' />" +
        "<label for='port-cve' class='sr-only'>Filter CVE</label>" +
        "<input id='port-cve' type='text' value='" + esc(pf.cve) + "' placeholder='CVE-2024-...' style='width:120px;' />" +
        "<label for='port-sort' class='sr-only'>Sort portfolio</label>" +
        "<select id='port-sort'>" +
          "<option value='risk_desc'" + (pf.sort === "risk_desc" ? " selected" : "") + ">Risk ↓</option>" +
          "<option value='open_desc'" + (pf.sort === "open_desc" ? " selected" : "") + ">Open ↓</option>" +
          "<option value='asvs_asc'" + (pf.sort === "asvs_asc" ? " selected" : "") + ">ASVS ↑</option>" +
          "<option value='name_asc'" + (pf.sort === "name_asc" ? " selected" : "") + ">Name ↑</option>" +
        "</select>" +
        "<button id='port-apply-btn' class='busy-lock'>Apply</button>" +
      "</div>";

    const projects = Array.isArray(data.projects) ? data.projects : [];
    if (data.needs_project_selection && !projects.length) {
      const msg = data.engine_ready === false
        ? "Select or enter a target repository path above (infra-engine will be provisioned on first scan)."
        : "Enter a target repository path above and click Scan or Portfolio to initialize posture tracking.";
      el.innerHTML = controlsHtml + "<div class='card muted'>" + esc(msg) + "</div>";
      wirePortfolioEvents(el);
      return;
    }

    if (!projects.length) {
      el.innerHTML = controlsHtml + "<div class='card muted'>Portfolio ready (0 projects scanned yet). Enter a repository path above and run Scan or Portfolio.</div>";
      wirePortfolioEvents(el);
      return;
    }

    const needle = pf.search.trim().toLowerCase();
    const filtered = projects.filter((p) => !needle || JSON.stringify(p).toLowerCase().includes(needle));
    const rows = filtered.map((p) => {
      const projPath = p.project || p.name || "-";
      const scanBtn = (state.hostCapabilities.serverTools && p.project)
        ? "<button class='port-scan-btn busy-lock' data-proj='" + esc(p.project) + "'>Scan</button>"
        : "";
      return "<tr><td class='mono'>" + esc(projPath) + "</td>" +
        "<td>" + esc(p.open_findings != null ? p.open_findings : (p.findings_count != null ? p.findings_count : "-")) + "</td>" +
        "<td>" + esc(p.risk_score != null ? p.risk_score : "-") + "</td>" +
        "<td>" + esc(p.asvs_readiness != null ? p.asvs_readiness : "-") + "</td>" +
        "<td>" + esc(p.gate_status || p.gate || "-") + "</td>" +
        "<td>" + scanBtn + "</td></tr>";
    }).join("");

    el.innerHTML = controlsHtml +
      "<table aria-label='Portfolio Repositories'><thead><tr><th scope='col'>Project</th><th scope='col'>Open</th><th scope='col'>Risk</th><th scope='col'>ASVS</th><th scope='col'>Gate</th><th scope='col'>Actions</th></tr></thead><tbody>" + rows + "</tbody></table>";
    wirePortfolioEvents(el);
  }

  function wirePortfolioEvents(el) {
    const applyBtn = document.getElementById("port-apply-btn");
    if (applyBtn) {
      applyBtn.addEventListener("click", async () => {
        state.portfolioFilter.search = document.getElementById("port-search").value;
        state.portfolioFilter.cve = document.getElementById("port-cve").value;
        state.portfolioFilter.sort = document.getElementById("port-sort").value;
        if (state.hostCapabilities.serverTools && state.projectPath) {
          const args = { projects: [state.projectPath], sort: state.portfolioFilter.sort };
          if (state.portfolioFilter.search.trim()) args.search = state.portfolioFilter.search.trim();
          if (state.portfolioFilter.cve.trim()) args.cve = state.portfolioFilter.cve.trim();
          setStatus("Updating portfolio...", "info");
          try {
            const res = await callServerTool("appsec_portfolio", args);
            applyToolResult(res, "appsec_portfolio");
            return;
          } catch (err) {
            setStatus("Error", "danger");
            showBanner((err && err.message) || "Portfolio query failed.", "danger");
          }
        }
        renderPortfolio();
        notifySize();
      });
    }
    for (const btn of el.querySelectorAll(".port-scan-btn")) {
      btn.addEventListener("click", async () => {
        const proj = btn.getAttribute("data-proj");
        if (!proj) return;
        document.getElementById("project-input").value = proj;
        state.projectPath = proj;
        setStatus("Scanning...", "info");
        try {
          const res = await callServerTool("appsec_scan", { project: proj });
          applyToolResult(res, "appsec_scan");
        } catch (err) {
          setStatus("Error", "danger");
          showBanner((err && err.message) || "Scan failed.", "danger");
        }
      });
    }
  }

  function renderAll() {
    renderOverview();
    renderFindings();
    renderCrosswalk();
    renderRemediation();
    renderPortfolio();
    notifySize();
  }

  window.addEventListener("message", (ev) => {
    if (ev.source !== window.parent) return;
    const msg = ev.data;
    if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0") return;

    if (msg.id !== undefined && !msg.method) {
      const pending = state.pending.get(msg.id);
      if (pending) {
        clearTimeout(pending.timer);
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
    } else if (msg.method === "ui/notifications/tool-input" || msg.method === "ui/notifications/tool-input-partial") {
      const args = (msg.params && msg.params.arguments) || {};
      state.toolInput = args;
      if (args.project && typeof args.project === "string") {
        state.projectPath = args.project;
        document.getElementById("project-input").value = args.project;
        updateMetaLine();
      }
      setStatus(msg.method.endsWith("partial") ? "Preparing..." : "Running...", "info");
      showBanner("", false);
    } else if (msg.method === "ui/notifications/tool-cancelled") {
      const reason = msg.params && msg.params.reason ? ": " + msg.params.reason : "";
      setStatus("Cancelled", "warning");
      if (reason) showBanner("Tool cancelled" + reason, "warning");
    } else if (msg.method === "ui/notifications/tool-result") {
      applyToolResult(msg.params || {}, state.toolName);
    }
  });

  const tabBtns = Array.from(document.querySelectorAll(".tab"));
  for (let i = 0; i < tabBtns.length; i++) {
    const btn = tabBtns[i];
    btn.addEventListener("click", () => selectTab(btn.dataset.tab));
    btn.addEventListener("keydown", (ev) => {
      let nextIdx = -1;
      if (ev.key === "ArrowRight") nextIdx = (i + 1) % tabBtns.length;
      else if (ev.key === "ArrowLeft") nextIdx = (i - 1 + tabBtns.length) % tabBtns.length;
      else if (ev.key === "Home") nextIdx = 0;
      else if (ev.key === "End") nextIdx = tabBtns.length - 1;
      if (nextIdx >= 0) {
        ev.preventDefault();
        selectTab(tabBtns[nextIdx].dataset.tab);
        tabBtns[nextIdx].focus();
      }
    });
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
          showBanner("Enter a target project directory path first.", "danger");
          return;
        }
        args.project = proj;
      }
      const asvsVer = btn.getAttribute("data-asvs");
      if (asvsVer) args.asvs_version = asvsVer;

      setStatus("Running " + tool + "...", "info");
      showBanner("", false);
      try {
        const res = await callServerTool(tool, args);
        applyToolResult(res, tool);
      } catch (err) {
        setStatus("Error", "danger");
        showBanner((err && err.message) || "Failed invoking tool.", "danger");
      }
    });
  }

  if (typeof ResizeObserver !== "undefined") {
    const appNode = document.getElementById("app") || document.body;
    new ResizeObserver(() => notifySize()).observe(appNode);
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
  }).catch((err) => {
    setStatus("Init Failed", "warning");
    showBanner((err && err.message) || "Host UI handshake failed; interactive actions disabled.", "warning");
    renderAll();
  });
})();
</script>
</body>
</html>
"##;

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
        assert!(html.contains("ev.source !== window.parent"));
        assert!(html.contains("asvs_v5"));
        assert!(html.contains("appsec_ui_findings_page"));
        assert!(!html.contains("http://"));
        assert!(!html.contains("https://"));
        assert!(read_resource("ui://missing").is_err());
    }
}
