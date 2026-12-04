#!/usr/bin/env python3
"""Zero-Node headless Chromium unit & integration test runner for AppSec Cockpit JS.

Loads `plugins/appsec-cockpit/src/mcp/cockpit/styles.css` and ALL frontend JS
modules (`js/core/*.js`, `js/diff.js`, `js/tabs/*.js`, `js/init.js` in the exact
`build.rs` `JS_MODULES` order) inside an ephemeral HTML harness with Wave 7 stub
DOM nodes (parity-checked against `shell.html`), checks assembled HTML
CSP/wrapping/script-tag invariants plus live assembled boot in headless
Chromium (`--headless=new --dump-dom`), and executes unit + integration suites.

Skips cleanly with exit code 0 when no Chromium/Chrome binary is installed
unless `--require-browser` is passed (used in CI on `ubuntu-latest`).
"""

from __future__ import annotations

import argparse
from html.parser import HTMLParser
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

BROWSER_CANDIDATES = (
    "chromium",
    "chromium-browser",
    "google-chrome",
    "google-chrome-stable",
    "msedge",
)

BROWSER_ABS_FALLBACKS = (
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
)

# Must match `JS_MODULES` in `plugins/appsec-cockpit/build.rs`.
JS_MODULES = (
    "js/core/state.js",
    "js/core/dom_utils.js",
    "js/core/host_rpc.js",
    "js/core/data_sync.js",
    "js/core/palette.js",
    "js/diff.js",
    "js/tabs/overview.js",
    "js/tabs/findings.js",
    "js/tabs/crosswalk.js",
    "js/tabs/remediation.js",
    "js/tabs/audits.js",
    "js/tabs/portfolio.js",
    "js/init.js",
)

HARNESS_STUB_DOM = """
<main id="app">
  <div class="header">
    <div class="brand">
      <span>AppSec Cockpit</span>
      <span id="status-pill" class="pill" role="status" aria-live="polite">Ready</span>
    </div>
    <div class="header-meta">
      <span id="pinned-ctx-slot" class="hidden"></span>
      <span id="ai-threads-slot" class="hidden"></span>
      <div id="meta-line" class="header-meta"></div>
      <div class="header-kbd-actions">
        <button type="button" id="cmd-palette-btn" class="kbd-trigger">Commands</button>
        <button type="button" id="fullscreen-btn" class="kbd-trigger" aria-pressed="false">Fullscreen</button>
        <button type="button" id="shortcuts-btn" class="kbd-trigger">?</button>
      </div>
    </div>
  </div>
  <div id="loading-shell" class="loading-shell">
    <div id="loading-bar" class="loading-bar hidden" aria-hidden="true"><div class="loading-bar-fill"></div></div>
    <div id="loading-progress-note" class="loading-progress-note hidden" aria-live="polite"></div>
    <button type="button" id="loading-cancel-btn" class="compact danger hidden" title="Cancel running operation">Cancel</button>
  </div>
  <div id="banner" class="banner hidden" role="alert" aria-live="assertive"></div>
  <div id="controls" class="toolbar hidden">
    <input id="project-input" type="text" />
    <button type="button" class="cta busy-lock" data-tool="appsec_scan">Scan</button>
    <details id="more-tools-menu" class="menu-dropdown">
      <summary class="menu-trigger" aria-haspopup="menu" aria-expanded="false">Tools</summary>
      <div class="menu-popover" role="menu">
        <button type="button" role="menuitem" id="tool-ensure-engine-btn" class="busy-lock" data-tool="appsec_ensure_engine">Ensure Engine</button>
        <button type="button" role="menuitem" id="tool-diff-scan-btn" class="busy-lock">Diff Scan…</button>
        <button type="button" role="menuitem" id="tool-export-report-btn">Export Report…</button>
      </div>
    </details>
  </div>
  <div id="diff-scan-bar" class="card hidden">
    <input id="diff-base-input" type="text" list="git-ref-list" />
    <input id="diff-target-input" type="text" />
    <input id="diff-baseline-input" type="text" list="baseline-path-list" />
    <input id="diff-vex-input" type="text" list="vex-path-list" />
    <input id="diff-new-only" type="checkbox" checked />
    <input id="diff-ignore-vex" type="checkbox" />
    <button type="button" id="diff-scan-run-btn" class="busy-lock">Run Diff Scan</button>
    <button type="button" id="diff-scan-close-btn">Cancel</button>
  </div>
  <div id="sarif-export-bar" class="banner info hidden"></div>
  <div id="report-export-bar" class="banner info hidden"></div>
  <div id="tabs" class="tabs" role="tablist">
    <button id="tab-btn-overview" class="tab active" role="tab" aria-selected="true" aria-controls="tab-overview" tabindex="0" data-tab="overview">Overview</button>
    <button id="tab-btn-findings" class="tab" role="tab" aria-selected="false" aria-controls="tab-findings" tabindex="-1" data-tab="findings">Findings <span id="tab-count-findings" class="tab-count hidden"></span></button>
    <button id="tab-btn-crosswalk" class="tab" role="tab" aria-selected="false" aria-controls="tab-crosswalk" tabindex="-1" data-tab="crosswalk">ASVS &amp; Crosswalk <span id="tab-count-crosswalk" class="tab-count hidden"></span></button>
    <button id="tab-btn-remediation" class="tab" role="tab" aria-selected="false" aria-controls="tab-remediation" tabindex="-1" data-tab="remediation">Remediation &amp; DSSE <span id="tab-count-remediation" class="tab-count hidden"></span></button>
    <button id="tab-btn-audits" class="tab" role="tab" aria-selected="false" aria-controls="tab-audits" tabindex="-1" data-tab="audits">Audits &amp; Verify <span id="tab-count-audits" class="tab-count hidden"></span></button>
    <button id="tab-btn-portfolio" class="tab" role="tab" aria-selected="false" aria-controls="tab-portfolio" tabindex="-1" data-tab="portfolio">Portfolio <span id="tab-count-portfolio" class="tab-count hidden"></span></button>
  </div>
  <section id="tab-overview" role="tabpanel" aria-labelledby="tab-btn-overview"></section>
  <section id="tab-findings" class="hidden" role="tabpanel" aria-labelledby="tab-btn-findings"></section>
  <section id="tab-crosswalk" class="hidden" role="tabpanel" aria-labelledby="tab-btn-crosswalk"></section>
  <section id="tab-remediation" class="hidden" role="tabpanel" aria-labelledby="tab-btn-remediation"></section>
  <section id="tab-audits" class="hidden" role="tabpanel" aria-labelledby="tab-btn-audits"></section>
  <section id="tab-portfolio" class="hidden" role="tabpanel" aria-labelledby="tab-btn-portfolio"></section>
  <div id="sr-announcer" class="sr-only" role="status" aria-live="polite" aria-atomic="true"></div>
  <datalist id="baseline-path-list"></datalist>
  <datalist id="vex-path-list"></datalist>
  <datalist id="git-ref-list"></datalist>
</main>
<div id="ui-toast" class="ui-toast hidden" role="status" aria-live="polite"></div>
<div id="cmd-palette-backdrop" class="modal-backdrop hidden" role="presentation">
  <div id="cmd-palette" class="modal-dialog cmd-palette" role="dialog" aria-modal="true" aria-labelledby="cmd-palette-title">
    <div class="modal-header">
      <span id="cmd-palette-title">Command Palette</span>
      <button type="button" id="cmd-palette-close-btn" aria-label="Close command palette">×</button>
    </div>
    <input id="cmd-palette-input" type="text" autocomplete="off" />
    <div id="cmd-palette-list" class="cmd-palette-list" role="listbox"></div>
  </div>
</div>
<div id="shortcuts-backdrop" class="modal-backdrop hidden" role="presentation">
  <div id="shortcuts-dialog" class="modal-dialog shortcuts-dialog" role="dialog" aria-modal="true" aria-labelledby="shortcuts-dialog-title">
    <div class="modal-header">
      <span id="shortcuts-dialog-title">Keyboard Shortcuts</span>
      <button type="button" id="shortcuts-close-btn" aria-label="Close keyboard shortcuts">×</button>
    </div>
    <div id="shortcuts-body" class="shortcuts-body" tabindex="0"></div>
  </div>
</div>
<div id="copy-fallback-backdrop" class="modal-backdrop hidden" role="presentation">
  <div id="copy-fallback-dialog" class="modal-dialog copy-fallback-dialog" role="dialog" aria-modal="true" aria-labelledby="copy-fallback-title">
    <div class="modal-header">
      <span id="copy-fallback-title">Copy Text</span>
      <button type="button" id="copy-fallback-close-btn" aria-label="Close copy dialog">×</button>
    </div>
    <textarea id="copy-fallback-text" class="copy-fallback-text" readonly></textarea>
    <button type="button" id="copy-fallback-select-btn">Select All</button>
  </div>
</div>
<pre id="js-test-results"></pre>
""".strip()

JS_TEST_SUITE = r"""
  const results = { ok: false, passed: 0, failed: 0, cases: [], errors: [] };
  const recordPass = (name) => {
    results.passed += 1;
    results.cases.push({ name, ok: true });
  };
  const recordFail = (name, err) => {
    results.failed += 1;
    const msg = err && err.message ? err.message : String(err);
    results.cases.push({ name, ok: false, error: msg });
    results.errors.push(name + ": " + msg);
  };
  const test = async (name, fn) => {
    try {
      await fn();
      recordPass(name);
    } catch (err) {
      recordFail(name, err);
    }
  };
  const assertEq = (actual, expected, label) => {
    const a = JSON.stringify(actual);
    const e = JSON.stringify(expected);
    if (a !== e) {
      throw new Error((label ? label + ": " : "") + "expected " + e + ", got " + a);
    }
  };
  const assertTrue = (cond, label) => {
    if (!cond) {
      throw new Error(label || "assertion failed");
    }
  };
  const flushMicrotasks = async () => {
    for (let i = 0; i < 6; i++) await Promise.resolve();
  };

  (async function runAllSuites() {
  try {

  const resetHarnessState = () => {
    window.__rpcResponder = null;
    closeCommandPalette(false);
    closeShortcutsDialog(false);
    closeCopyFallbackModal(false);
    closeOpenMenus(null);
    if (state.pending instanceof Map) {
      for (const p of state.pending.values()) {
        if (p && p.timer) clearTimeout(p.timer);
      }
      state.pending.clear();
    }
    state.inFlightCount = 0;
    state._hostToolRunning = false;
    state._hostToolRequestId = null;
    if (state._activeToolRuns instanceof Set) state._activeToolRuns.clear();
    refreshToolRunningState();
    state.projectPath = "";
    state.stateDir = "";
    state.toolName = null;
    state.toolInput = {};
    state.hostInputsByTool = {};
    state.lastHostToolInput = null;
    state.payload = null;
    state.contextEpoch = (state.contextEpoch || 0) + 1;
    state.hostCapabilities = { serverTools: true, message: true, updateModelContext: true };
    state.hostContext = {};
    state.auxPaneSupported = true;
    state.isFullscreen = false;
    state.displayMode = "inline";
    if (document.documentElement) {
      document.documentElement.removeAttribute("data-inline");
      document.documentElement.removeAttribute("data-display-mode");
      if (document.documentElement.style) {
        document.documentElement.style.removeProperty("--drawer-w");
      }
    }
    syncInlineDisplayMode();
    state._uiStateToolSupported = true;
    state._uiHistoryToolSupported = true;
    state._pageSupportsSort = true;
    state._uiInitialized = false;
    state._gatePolicyUserModified = false;
    state._hydratedGatePolicyRef = null;
    state.gatePolicy = createDefaultGatePolicy();
    state.uiPrefs = { drawerWidth: 400 };
    state.savedPresets = DEFAULT_SAVED_PRESETS.map(clonePreset);
    state.historySnapshots = [];
    state.historyArtifacts = { baselines: [], vex_docs: [], git_refs: [], artifacts: [] };
    populateHistoryDatalists();
    state.staleTabs = {};
    state.pinnedContext = [];
    state.lastAiConversationId = "";
    state.activeAiConversationId = "";
    state.aiConversations = [];
    if (typeof updatePinnedCtxSlot === "function") updatePinnedCtxSlot();
    if (typeof updateAiThreadsSlot === "function") updateAiThreadsSlot();
    state.portfolioProjects = [];
    state.portfolioTargets = [];
    state.lastSarifExport = null;
    state.lastSarifTruncated = false;
    state._lastJsonCrosswalk = null;
    state.remediationByFindingId = {};
    state.crosswalkVersions = {};
    state._lruOrders = { rem: [], cw: [] };
    if (typeof invalidateDiffCache === "function") invalidateDiffCache();
    state.tabData = {
      status: null,
      scan: null,
      gate: null,
      crosswalk: null,
      remediation: null,
      domainAudit: null,
      redteam: null,
      verifyFix: null,
      portfolio: null,
      threatIntel: null,
      ciInit: null,
      threatModel: null,
      ensureEngine: null
    };
    state.tabTimestamps = {
      status: 0, scan: 0, gate: 0, crosswalk: 0, remediation: 0,
      domainAudit: 0, redteam: 0, verifyFix: 0, portfolio: 0, threatIntel: 0, ciInit: 0, threatModel: 0
    };
    state.findingsView = {
      kind: "findings",
      search: "",
      severity: "all",
      triage: "all",
      triageFlags: { kev: false, sla_breached: false, regressed: false, vex: "all" },
      activePresetId: "",
      offset: 0,
      limit: 50,
      pageResult: null,
      selectedId: null,
      _inspectedRecord: null,
      _tagsExpandedFor: "",
      _userPickedKind: false,
      _vexDraft: {
        open: false,
        scope: "drawer",
        format: "openvex",
        justification: "vulnerable_code_not_in_execute_path",
        items: []
      },
      sort: { key: "", dir: "desc" },
      secSort: { key: "", dir: "desc" },
      checkedIds: new Set(),
      checkedRecords: new Map(),
      checkedSecretIds: new Set(),
      checkedSecretRecords: new Map()
    };
    state.crosswalkFilter = {
      search: "",
      framework: "all",
      status: "all",
      limit: 100,
      showAll: false,
      viewMode: "table",
      expanded: new Set(),
      sort: { key: "", dir: "asc" },
      showDelta: true,
      deltaOnly: false,
      pageOffset: 0,
      pageResult: null
    };
    state.remediationView = {
      wrapLines: true,
      diffMode: "unified",
      activeKey: "",
      showFull: false,
      showFullKey: "",
      verifyMode: "work",
      verifyTargetArg: "",
      _dsseCheck: null
    };
    state.auditFilter = {
      search: "",
      domain: "all",
      status: "all",
      showAll: false,
      expanded: new Set(),
      probeOpen: false,
      vfFormOpen: false,
      daSort: { key: "", dir: "desc" },
      rtSort: { key: "", dir: "desc" }
    };
    state.portfolioFilter = createDefaultPortfolioFilter();
    const projInp = document.getElementById("project-input");
    if (projInp) projInp.value = "";
    for (const sec of document.querySelectorAll("section[id^='tab-']")) {
      sec.innerHTML = "";
    }
    selectTab("overview", { skipRender: true });
    updateTabCounts();
    applyBusyState(true);
    window.__resetPostedRpc();
  };

  // --- Existing 8 core/diff suites ---

  await test("gateDecisionClass maps blocked, conditional, passed, and unknown decisions", () => {
    assertEq(gateDecisionClass("blocked"), "danger", "blocked");
    assertEq(gateDecisionClass("FAIL"), "danger", "FAIL");
    assertEq(gateDecisionClass(" rejected "), "danger", "rejected");
    assertEq(gateDecisionClass("denied"), "danger", "denied");
    assertEq(gateDecisionClass("approved_with_conditions"), "warning", "approved_with_conditions");
    assertEq(gateDecisionClass("warn"), "warning", "warn");
    assertEq(gateDecisionClass("passed"), "success", "passed");
    assertEq(gateDecisionClass(" OK "), "success", "OK");
    assertEq(gateDecisionClass(""), "neutral", "empty");
    assertEq(gateDecisionClass(null), "neutral", "null");
    assertEq(gateDecisionClass("pending_review"), "neutral", "unknown");
  });

  await test("redteamVerdictClass maps defended/blocked vs vulnerable/exploited verdicts", () => {
    assertEq(redteamVerdictClass("blocked"), "success", "blocked defense");
    assertEq(redteamVerdictClass("defended"), "success", "defended");
    assertEq(redteamVerdictClass("passed"), "success", "passed");
    assertEq(redteamVerdictClass("vulnerable"), "danger", "vulnerable");
    assertEq(redteamVerdictClass("BYPASSED"), "danger", "BYPASSED");
    assertEq(redteamVerdictClass("exploited"), "danger", "exploited");
    assertEq(redteamVerdictClass("partial"), "warning", "partial");
    assertEq(redteamVerdictClass("low"), "info", "low");
    assertEq(redteamVerdictClass(""), "neutral", "empty");
    assertEq(redteamVerdictClass(undefined), "neutral", "undefined");
  });

  await test("formatPolicyValue handles primitives, arrays, summaries, rules, and policy objects", () => {
    assertEq(formatPolicyValue(null), "", "null");
    assertEq(formatPolicyValue("  high  "), "high", "trimmed string");
    assertEq(formatPolicyValue(0.75), "0.75", "number");
    assertEq(formatPolicyValue(true), "true", "boolean");
    assertEq(formatPolicyValue(["GPL-3.0", "AGPL-3.0"]), "GPL-3.0, AGPL-3.0", "array");
    assertEq(formatPolicyValue({ summary: "Fail on KEV" }), "Fail on KEV", "summary field");
    assertEq(
      formatPolicyValue({ rules: ["fail_on: high", "fail_on_kev"] }),
      "fail_on: high \u00b7 fail_on_kev",
      "rules array"
    );
    const objStr = formatPolicyValue({
      fail_on: "critical",
      fail_on_kev: true,
      fail_on_sla_breach: false,
      deny_license: ["MIT", "GPL-3.0"],
      omitted: ""
    });
    assertTrue(objStr.includes("fail_on: critical"), "obj fail_on");
    assertTrue(objStr.includes("fail_on_kev"), "obj fail_on_kev");
    assertTrue(objStr.includes("fail_on_sla_breach=false"), "obj sla false");
    assertTrue(objStr.includes("deny_license: MIT, GPL-3.0"), "obj deny_license");
    assertTrue(!objStr.includes("omitted"), "empty value skipped");
  });

  await test("formatInlineMd formats inline code and bold spans without unescaping HTML", () => {
    assertEq(formatInlineMd(null), "", "null");
    assertEq(
      formatInlineMd("Run `appsec_scan` with **asvs_v5**"),
      "Run <code>appsec_scan</code> with <strong>asvs_v5</strong>",
      "code and bold"
    );
    assertEq(
      formatInlineMd("`**literal**` and **bold**"),
      "<code>**literal**</code> and <strong>bold</strong>",
      "bold ignored inside code"
    );
    assertEq(
      formatInlineMd(esc("`<script>`")),
      "<code>&lt;script&gt;</code>",
      "escaped HTML preserved inside code"
    );
  });

  await test("buildSafeFileUri resolves safe paths and rejects traversal and cross-root escapes", () => {
    assertEq(
      buildSafeFileUri("src/main.rs", "/workspace/app"),
      "file:///workspace/app/src/main.rs",
      "relative unix"
    );
    assertEq(
      buildSafeFileUri("/workspace/app/src/my file.py", "/workspace/app"),
      "file:///workspace/app/src/my%20file.py",
      "abs inside base encoded"
    );
    assertEq(buildSafeFileUri("../.env", "/workspace/app"), null, "parent traversal");
    assertEq(buildSafeFileUri("src/../../etc/passwd", "/workspace/app"), null, "nested traversal");
    assertEq(buildSafeFileUri("%2e%2e/secret.key", "/workspace/app"), null, "encoded traversal");
    assertEq(buildSafeFileUri("/etc/passwd", "/workspace/app"), null, "outside base");
    assertEq(
      buildSafeFileUri("/workspace/app-other/a.rs", "/workspace/app"),
      null,
      "prefix collision outside base"
    );
    assertEq(buildSafeFileUri("src/a.rs", ""), null, "empty base");
    assertEq(buildSafeFileUri("src/a.rs", "relative/base"), null, "relative base");
    assertEq(buildSafeFileUri("src/a\n.rs", "/workspace/app"), null, "embedded newline rejected");
    assertEq(buildSafeFileUri("src/a\0.rs", "/workspace/app"), null, "NUL byte rejected");
    assertEq(
      buildSafeFileUri("src\\lib.rs", "C:\\Projects\\Repo"),
      "file:///C:/Projects/Repo/src/lib.rs",
      "windows drive inside base"
    );
    assertEq(
      buildSafeFileUri("D:\\Other\\lib.rs", "C:\\Projects\\Repo"),
      null,
      "windows cross-drive rejected"
    );
  });

  await test("normalizeSarifToScan normalizes SARIF 2.1.0 runs, properties, and fallback levels", () => {
    const sarif = {
      version: "2.1.0",
      runs: [
        {
          results: [
            {
              ruleId: "sqli.taint",
              level: "error",
              message: { text: "Unsanitized SQL query" },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: "src/db.php" },
                    region: { startLine: 42 }
                  }
                }
              ],
              properties: {
                severity: "critical",
                finding_id: "F-42",
                cwe: "CWE-89",
                kev: true,
                epss_score: 0.88,
                sca_package: "pkg:composer/demo@1.0"
              },
              partialFingerprints: {
                findingDigest: "dig-42",
                canonicalKey: "ck-42"
              }
            },
            {
              ruleId: "weak.hash",
              level: "warning",
              message: { text: "MD5 digest" },
              locations: [
                { physicalLocation: { artifactLocation: { uri: "src/hash.py" } } }
              ]
            },
            {
              ruleId: "info.note",
              level: "note",
              message: { text: "Informational" },
              locations: []
            }
          ]
        }
      ]
    };
    const norm = normalizeSarifToScan(sarif);
    assertEq(norm.ok, true, "ok");
    assertEq(norm.sarif, true, "sarif flag");
    assertEq(norm.findings_count, 3, "findings_count");
    assertEq(norm.findings.length, 3, "findings length");

    const f0 = norm.findings[0];
    assertEq(f0.id, "F-42", "f0.id");
    assertEq(f0.rule_id, "sqli.taint", "f0.rule_id");
    assertEq(f0.severity, "critical", "f0.severity");
    assertEq(f0.file, "src/db.php", "f0.file");
    assertEq(f0.line, 42, "f0.line");
    assertEq(f0.message, "Unsanitized SQL query", "f0.message");
    assertEq(f0.cwe, "CWE-89", "f0.cwe");
    assertEq(f0.kev, true, "f0.kev");
    assertEq(f0.epss_score, 0.88, "f0.epss_score");
    assertEq(f0.sca_package, "pkg:composer/demo@1.0", "f0.sca_package");
    assertEq(f0.digest, "dig-42", "f0.digest");
    assertEq(f0.canonical_key, "ck-42", "f0.canonical_key");

    const f1 = norm.findings[1];
    assertEq(f1.id, "weak.hash", "f1.id fallback");
    assertEq(f1.severity, "medium", "f1 warning->medium");
    assertEq(f1.file, "src/hash.py", "f1.file");
    assertTrue(f1.line === undefined, "f1.line undefined");

    assertEq(norm.findings[2].severity, "low", "note->low");
    assertEq(norm.findings[2].file, "", "missing location->empty file");

    const emptyNorm = normalizeSarifToScan({});
    assertEq(emptyNorm.findings_count, 0, "empty sarif count");
    assertEq(emptyNorm.findings.length, 0, "empty sarif array");
  });

  await test("parseUnifiedDiffGroups parses CRLF multi-file, deleted, renamed, and fallback diffs", () => {
    const multiDiff = [
      "diff --git a/src/auth.rs b/src/auth.rs",
      "index 1111111..2222222 100644",
      "--- a/src/auth.rs",
      "+++ b/src/auth.rs",
      "@@ -10,3 +10,3 @@ fn verify()",
      " let ok = true;",
      "-let role = unsafe_role();",
      "+let role = checked_role();",
      "diff --git a/old.txt b/old.txt",
      "deleted file mode 100644",
      "--- a/old.txt",
      "+++ /dev/null",
      "@@ -1,1 +0,0 @@",
      "-obsolete",
      "diff --git a/legacy.txt b/modern.txt",
      "similarity index 100%",
      "rename from legacy.txt",
      "rename to modern.txt"
    ].join("\r\n") + "\r\n";

    const groups = parseUnifiedDiffGroups(multiDiff, "unused.txt");
    assertEq(groups.length, 3, "group count");
    assertEq(groups[0].path, "src/auth.rs", "g0.path");
    assertEq(groups[0].adds, 1, "g0.adds");
    assertEq(groups[0].dels, 1, "g0.dels");
    assertEq(groups[0].entries.length, 4, "g0.entries");
    assertEq(groups[0].entries[0].kind, "hunk", "g0 hunk");
    assertEq(groups[0].entries[1].kind, "ctx", "g0 ctx");
    assertEq(groups[0].entries[1].oldLn, "10", "g0 ctx oldLn");
    assertEq(groups[0].entries[2].kind, "del", "g0 del");
    assertEq(groups[0].entries[2].oldLn, "11", "g0 del oldLn");
    assertEq(groups[0].entries[3].kind, "add", "g0 add");
    assertEq(groups[0].entries[3].newLn, "11", "g0 add newLn");

    assertEq(groups[1].path, "old.txt (deleted)", "deleted file label");
    assertEq(groups[1].dels, 1, "g1.dels");
    assertEq(groups[1].adds, 0, "g1.adds");

    assertEq(groups[2].path, "modern.txt", "renamed path");
    assertEq(groups[2].oldPath, "legacy.txt", "renamed oldPath");

    const bare = parseUnifiedDiffGroups("@@ -1,1 +1,1 @@\n-old\n+new\n", "app/handler.go");
    assertEq(bare.length, 1, "bare group count");
    assertEq(bare[0].path, "app/handler.go", "fallback path used");
    assertEq(bare[0].adds, 1, "bare adds");
    assertEq(bare[0].dels, 1, "bare dels");
  });

  await test("formatIntraLinePair highlights changed tokens safely and skips unrelated or equal lines", () => {
    const pair = formatIntraLinePair(
      "-const q = db.query(userInput);",
      "+const q = db.query(sanitize(userInput));"
    );
    assertTrue(pair.delHtml.startsWith("-"), "del sign");
    assertTrue(pair.addHtml.startsWith("+"), "add sign");
    assertTrue(
      pair.addHtml.includes("<mark class='diff-tok-add'>") && pair.addHtml.includes("sanitize"),
      "added token marked"
    );
    assertTrue(!pair.addHtml.includes("<mark class='diff-tok-add'>db"), "unchanged token not marked");

    const xssPair = formatIntraLinePair(
      "-render(rawHtml, '<img src=x>');",
      "+render(safeHtml, '<script>');"
    );
    assertTrue(!xssPair.delHtml.includes("<img"), "raw <img> escaped");
    assertTrue(!xssPair.addHtml.includes("<script"), "raw <script> escaped");
    assertTrue(xssPair.delHtml.includes("&lt;") && xssPair.delHtml.includes("img"), "escaped img present");
    assertTrue(xssPair.addHtml.includes("&lt;") && xssPair.addHtml.includes("script"), "escaped script present");
    assertTrue(
      xssPair.delHtml.includes("<mark class='diff-tok-del'>rawHtml</mark>"),
      "del token marked"
    );
    assertTrue(
      xssPair.addHtml.includes("<mark class='diff-tok-add'>safeHtml</mark>"),
      "add token marked"
    );

    const unrelated = formatIntraLinePair(
      "-completelyDifferentFunctionAlpha();",
      "+totallyUnrelatedMethodBeta();"
    );
    assertTrue(!unrelated.delHtml.includes("<mark"), "unrelated del unmarked");
    assertTrue(!unrelated.addHtml.includes("<mark"), "unrelated add unmarked");

    const identical = formatIntraLinePair("-sameLine();", "+sameLine();");
    assertTrue(!identical.delHtml.includes("<mark"), "identical del unmarked");
    assertTrue(!identical.addHtml.includes("<mark"), "identical add unmarked");
  });

  // --- Wave 6 Findings & VEX suites ---

  await test("buildVexDraftJson handles raw paths, cves[0], and CycloneDX components[] deduplication", () => {
    resetHarnessState();
    state.projectPath = "/workspace/payments-api";

    const rawPathFinding = { id: "F-1", rule_id: "sqli.php", file: "src/db.php" };
    const cveArrFinding = { id: "F-2", rule_id: "sca.lodash", cves: ["CVE-2024-9999"], sca_package: "pkg:npm/lodash@4.17.20" };
    const dupPkgFinding = { id: "F-3", rule_id: "sca.lodash.2", cves: [{ id: "CVE-2024-8888" }], sca_package: "pkg:npm/lodash@4.17.20" };

    const openvex = JSON.parse(buildVexDraftJson([rawPathFinding, cveArrFinding], "openvex", "vulnerable_code_not_in_execute_path"));
    assertTrue(openvex["@context"].endsWith("openvex.dev/ns/v0.2.0"), "OpenVEX context");
    assertEq(openvex.statements.length, 2, "OpenVEX statement count");
    assertEq(openvex.statements[0].vulnerability.name, "sqli.php", "fallback rule_id name");
    assertEq(openvex.statements[0].products[0]["@id"], "src/db.php", "raw file product ref");
    assertEq(openvex.statements[1].vulnerability.name, "CVE-2024-9999", "cves[0] resolved");
    assertEq(openvex.statements[1].products[0]["@id"], "pkg:npm/lodash@4.17.20", "sca_package product ref");

    const cdx = JSON.parse(buildVexDraftJson([rawPathFinding, cveArrFinding, dupPkgFinding], "cdx", "inline_mitigations_already_exist"));
    assertEq(cdx.bomFormat, "CycloneDX", "cdx bomFormat");
    assertEq(cdx.specVersion, "1.5", "cdx specVersion");
    assertEq(cdx.components.length, 2, "deduped cdx components[]");
    assertEq(cdx.components[0].type, "file", "raw path component type");
    assertEq(cdx.components[0]["bom-ref"], "src/db.php", "raw path bom-ref");
    assertEq(cdx.components[1].type, "library", "sca component type");
    assertEq(cdx.components[1].purl, "pkg:npm/lodash@4.17.20", "sca purl");
    assertEq(cdx.vulnerabilities.length, 3, "cdx vulnerabilities count");
    assertEq(cdx.vulnerabilities[2].id, "CVE-2024-8888", "cves[0].id object resolved");
    assertEq(cdx.vulnerabilities[0].analysis.justification, "protected_by_mitigating_control", "cdx justification mapped");
  });

  await test("findingHasVexState detects nested vex.state/vex.status, properties, and token status variants", () => {
    assertTrue(findingHasVexState({ vex: { state: "not_affected" } }), "nested vex.state");
    assertTrue(findingHasVexState({ vex: { status: "under_investigation" } }), "nested vex.status");
    assertTrue(findingHasVexState({ vex: "affected" }), "string vex");
    assertTrue(findingHasVexState({ properties: { vex: { state: "false_positive" } } }), "properties.vex.state");
    assertTrue(findingHasVexState({ properties: { vex_state: "resolved_with_pedigree" } }), "properties.vex_state");
    assertTrue(findingHasVexState({ status: "not-affected" }), "hyphenated status token");
    assertTrue(findingHasVexState({ status: "vex suppressed" }), "spaced vex token");
    assertTrue(!findingHasVexState({ vex_state: "none", status: "open" }), "none + open is false");
    assertTrue(!findingHasVexState({ vex: { state: "null" }, status: "open" }), "null string is false");
    assertTrue(!findingHasVexState({ vex_state: "unset" }), "unset is false");
    assertEq(getFindingVexState({ vex: { state: "not_affected" } }), "not_affected", "getFindingVexState nested");
  });

  await test("Findings tab supports Secret Receipts auto-switch, drawer inspection, batch state, and badge counts", () => {
    resetHarnessState();
    state.projectPath = "/workspace/sec-repo";
    state.tabData.scan = {
      project: "/workspace/sec-repo",
      findings_count: 0,
      total_findings: 0,
      findings: [],
      secret_audit: {
        receipts_count: 2,
        receipts: [
          { id: "sr-1", path: ".env", line: 4, key_name: "STRIPE_SECRET_KEY", sha256_prefix_8: "deadbeef", git_tracked: true },
          { id: "sr-2", path: "config/dev.yml", line: 9, secret_label: "JWT_HMAC", sha256_prefix_8: "cafebabe", git_tracked: false }
        ]
      }
    };
    selectTab("findings", { skipRender: true });
    updateTabCounts();
    assertEq(document.getElementById("tab-count-findings").textContent, "2 sec", "tab badge shows secret receipt count");

    renderFindings();
    assertEq(state.findingsView.kind, "secret_receipts", "auto-switched to secret_receipts");
    const rows = document.querySelectorAll("#tab-findings tbody tr[data-fid]");
    assertEq(rows.length, 2, "two secret receipt rows rendered");

    const sid0 = rows[0].getAttribute("data-fid");
    state.findingsView.selectedId = sid0;
    renderFindings();
    const drawer = document.querySelector("#tab-findings aside.detail-drawer");
    assertTrue(Boolean(drawer), "Secret receipt detail drawer rendered");
    assertTrue(drawer.textContent.includes("STRIPE_SECRET_KEY") && drawer.textContent.includes("deadbeef"), "drawer shows key and sha prefix");

    const cb0 = document.querySelector("#tab-findings input.fv-sec-row-check");
    assertTrue(Boolean(cb0), "secret receipt row checkbox rendered");
    cb0.checked = true;
    cb0.dispatchEvent(new Event("change", { bubbles: true }));
    assertEq(state.findingsView.checkedSecretIds.size, 1, "checkedSecretIds updated");
    const batchBar = document.getElementById("findings-batch-bar");
    assertTrue(!batchBar.classList.contains("hidden") && batchBar.textContent.includes("1 receipt(s) selected"), "secret batch bar active");
    assertTrue(Boolean(document.getElementById("fv-sec-batch-copy-btn")), "secret batch copy button present");
  });

  await test("Findings preserves server filtered_total when has_more is true and resets fv.kind on presets", () => {
    resetHarnessState();
    state.projectPath = "/workspace/paged-repo";
    selectTab("findings", { skipRender: true });
    state.tabData.scan = {
      project: "/workspace/paged-repo",
      total_findings: 120,
      findings_count: 120,
      truncated: true,
      ui_page_available: true,
      findings: []
    };
    state.findingsView.triageFlags.kev = true;
    state.findingsView.pageResult = {
      cached: true,
      kind: "findings",
      offset: 0,
      limit: 2,
      total: 120,
      filtered_total: 42,
      has_more: true,
      items: [
        { id: "F-1", rule_id: "r1", severity: "critical", kev: true, file: "a.py" },
        { id: "F-2", rule_id: "r2", severity: "high", kev: false, file: "b.py" }
      ]
    };
    renderFindings();
    const pagerText = document.querySelector("#tab-findings .pager").textContent;
    assertTrue(pagerText.includes("of 42 matching (120 total)"), "filtered_total preserved with has_more:true, got: " + pagerText);

    state.findingsView.pageResult.has_more = false;
    renderFindings();
    const pagerDoneText = document.querySelector("#tab-findings .pager").textContent;
    assertTrue(pagerDoneText.includes("of 1 matching (120 total)"), "client post-filter tightens total when has_more:false, got: " + pagerDoneText);

    state.findingsView.kind = "secret_receipts";
    applySavedPreset("builtin:release-blockers");
    assertEq(state.findingsView.kind, "findings", "applySavedPreset resets fv.kind to findings");
    assertEq(state.findingsView.severity, "high", "preset severity applied");
    assertEq(state.findingsView.triageFlags.vex, "exclude_vex", "preset VEX filter applied");

    state.findingsView.kind = "secret_receipts";
    renderFindings();
    const presetItem = collectCommandPaletteItems("Authz/Taint").find((it) => it.category === "Preset");
    assertTrue(Boolean(presetItem), "Authz/Taint preset command present");
    presetItem.run();
    assertEq(state.findingsView.kind, "findings", "Command Palette preset resets fv.kind to findings");
    assertEq(state.findingsView.search, "auth", "Command Palette preset sets search");
  });

  await test("Findings keyboard shortcuts (j/k, x, Enter->drawer focus, Esc->restore) and resource_link/copy-fallback work", () => {
    resetHarnessState();
    state.projectPath = "/workspace/kbd-app";
    state.tabData.scan = {
      project: "/workspace/kbd-app",
      findings_count: 2,
      findings: [
        { id: "K-1", rule_id: "sqli.1", severity: "critical", file: "src/a.rs", line: 10 },
        { id: "K-2", rule_id: "xss.2", severity: "high", file: "src/b.rs", line: 20 }
      ]
    };
    selectTab("findings", { skipRender: true });
    renderFindings();

    const rows = Array.from(document.querySelectorAll("#findings-results tbody tr[data-fid]"));
    assertEq(rows.length, 2, "two finding rows rendered");
    rows[0].focus();
    document.dispatchEvent(new KeyboardEvent("keydown", { key: "j", bubbles: true }));
    assertEq(document.activeElement && document.activeElement.getAttribute("data-fid"), "K-2", "j advances to row K-2");
    document.dispatchEvent(new KeyboardEvent("keydown", { key: "k", bubbles: true }));
    assertEq(document.activeElement && document.activeElement.getAttribute("data-fid"), "K-1", "k moves back to row K-1");
    document.dispatchEvent(new KeyboardEvent("keydown", { key: "x", bubbles: true }));
    assertTrue(state.findingsView.checkedIds.has("K-1"), "x toggles row selection for K-1");

    document.activeElement.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
    const closeBtn = document.querySelector("#tab-findings aside.detail-drawer #detail-close-btn");
    assertTrue(Boolean(closeBtn), "Enter opens detail drawer");
    assertEq(document.activeElement, closeBtn, "Enter moves focus into drawer #detail-close-btn");

    document.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
    assertEq(state.findingsView.selectedId, null, "Esc closes finding drawer");
    assertEq(document.activeElement && document.activeElement.getAttribute("data-fid"), "K-1", "Esc restores focus to tr[data-fid]");

    window.__resetPostedRpc();
    state.pinnedContext = [{
      key: "finding:K-1",
      kind: "finding",
      label: "sqli.1",
      text: "Fix K-1",
      uri: buildSafeFileUri("src/a.rs", "/workspace/kbd-app"),
      resourceName: "a.rs"
    }];
    syncPinnedModelContext();
    const ctxMsg = window.__postedRpc.find((m) => m && m.method === "ui/update-model-context");
    assertTrue(Boolean(ctxMsg), "ui/update-model-context sent");
    assertTrue(
      ctxMsg.params.content.some((c) => c.type === "resource_link" && c.uri === "file:///workspace/kbd-app/src/a.rs"),
      "ui/update-model-context emits resource_link"
    );

    const trig = document.getElementById("fullscreen-btn");
    trig.focus();
    assertTrue(showCopyFallbackModal("Copy Diff", "patch-line-1\npatch-line-2", trig), "showCopyFallbackModal opens");
    assertTrue(!document.getElementById("copy-fallback-backdrop").classList.contains("hidden"), "copy modal visible");
    assertEq(document.getElementById("copy-fallback-text").value, "patch-line-1\npatch-line-2", "copy modal text populated");
    closeCopyFallbackModal(true);
    assertTrue(document.getElementById("copy-fallback-backdrop").classList.contains("hidden"), "copy modal closed");
    assertEq(document.activeElement && document.activeElement.id, "fullscreen-btn", "copy modal restores focus");

    callServerTool("appsec_ui_findings_page", { project: "/workspace/kbd-app" }, { silent: true });
    assertEq(state.inFlightCount, 0, "silent callServerTool does not increment inFlightCount or lock busy controls");
    const scanBtn = document.querySelector("#controls button[data-tool='appsec_scan']");
    assertTrue(Boolean(scanBtn && !scanBtn.disabled), "silent callServerTool keeps .busy-lock controls enabled");
  });

  // --- Wave 6 Core / Focus / URI / Protocol suites ---

  await test("restoreFocusAndScroll respects fm.tag and data-focus-key, and modal focus preserves origin across modal switch", () => {
    resetHarnessState();
    selectTab("findings", { skipRender: true });
    const container = document.getElementById("tab-findings");
    const renderStub = () => {
      container.innerHTML =
        "<div class='table-wrap'><table><tbody>" +
          "<tr data-fid='F-9' tabindex='0'>" +
            "<td><input type='checkbox' class='fv-row-check' data-fid='F-9' /></td>" +
            "<td><button type='button' data-focus-key='drawer-copy-id'>Copy ID</button></td>" +
          "</tr>" +
        "</tbody></table></div>";
    };
    renderStub();

    const chk = container.querySelector("input.fv-row-check");
    chk.focus();
    const snapChk = captureFocusAndScroll(container);
    assertEq(snapChk.focusMeta, { by: "fid", val: "F-9", tag: "INPUT" }, "captured input tag");
    renderStub();
    restoreFocusAndScroll(container, snapChk);
    assertEq(document.activeElement.tagName, "INPUT", "restored focus to INPUT, not TR");
    assertEq(document.activeElement.getAttribute("data-fid"), "F-9", "restored focus to F-9 checkbox");

    const fBtn = container.querySelector("button[data-focus-key='drawer-copy-id']");
    fBtn.focus();
    const snapKey = captureFocusAndScroll(container);
    assertEq(snapKey.focusMeta, { by: "fkey", val: "drawer-copy-id", tag: "BUTTON" }, "captured fkey");
    renderStub();
    restoreFocusAndScroll(container, snapKey);
    assertEq(document.activeElement.getAttribute("data-focus-key"), "drawer-copy-id", "restored focus by data-focus-key");

    const scTrigger = document.getElementById("shortcuts-btn");
    scTrigger.focus();
    openShortcutsDialog(scTrigger);
    assertTrue(!document.getElementById("shortcuts-backdrop").classList.contains("hidden"), "shortcuts open");
    openCommandPalette(document.getElementById("shortcuts-close-btn"));
    assertTrue(document.getElementById("shortcuts-backdrop").classList.contains("hidden"), "shortcuts closed on switch");
    assertTrue(!document.getElementById("cmd-palette-backdrop").classList.contains("hidden"), "palette opened");
    closeCommandPalette(true);
    assertEq(document.activeElement && document.activeElement.id, "shortcuts-btn", "original trigger restored after modal switch");
  });

  await test("normalizeSegments and buildSafeFileUri handle Windows UNC, verbatim paths, and file://server URIs", () => {
    const uncSeg = normalizeSegments("\\\\server\\share\\dir\\file.rs");
    assertEq(uncSeg.uncRoot, "//server/share", "UNC root");
    assertEq(uncSeg.stack, ["dir", "file.rs"], "UNC stack");

    const verbSeg = normalizeSegments("\\\\?\\C:\\Projects\\App\\main.rs");
    assertEq(verbSeg.winDrive, "C:", "verbatim drive");
    assertEq(verbSeg.stack, ["Projects", "App", "main.rs"], "verbatim stack");

    const verbUncSeg = normalizeSegments("\\\\?\\UNC\\filesrv\\repo\\src\\a.ts");
    assertEq(verbUncSeg.uncRoot, "//filesrv/repo", "verbatim UNC root");
    assertEq(verbUncSeg.stack, ["src", "a.ts"], "verbatim UNC stack");

    const fileSrvSeg = normalizeSegments("file://server/share/src/a.rs");
    assertEq(fileSrvSeg.uncRoot, "//server/share", "file://server UNC root");
    assertEq(fileSrvSeg.stack, ["src", "a.rs"], "file://server stack");

    assertEq(
      buildSafeFileUri("src/app.rs", "\\\\server\\share\\repo"),
      "file://server/share/repo/src/app.rs",
      "relative inside UNC base"
    );
    assertEq(
      buildSafeFileUri("file://server/share/repo/src/app.rs", "\\\\server\\share\\repo"),
      "file://server/share/repo/src/app.rs",
      "file://server URI inside UNC base"
    );
    assertEq(
      buildSafeFileUri("file://server/other/a.rs", "\\\\server\\share\\repo"),
      null,
      "cross-share UNC rejected"
    );
    assertEq(
      buildSafeFileUri("\\\\?\\C:\\Projects\\Repo\\src\\a.rs", "C:\\Projects\\Repo"),
      "file:///C:/Projects/Repo/src/a.rs",
      "verbatim drive inside Windows base"
    );
    assertEq(
      buildSafeFileUri("file://C:/Projects/Repo/src/a.rs", "C:\\Projects\\Repo"),
      "file:///C:/Projects/Repo/src/a.rs",
      "file://C:/ URI inside Windows base"
    );
    assertEq(
      buildSafeFileUri("..\\secret.txt", "\\\\server\\share\\repo"),
      null,
      "UNC traversal rejected"
    );
  });

  await test("isHttpUrl restricts external links to loopback hosts without credentials", () => {
    assertTrue(isHttpUrl("http://127.0.0.1:18766/"), "127.0.0.1 allowed");
    assertTrue(isHttpUrl("http://localhost:8080/cockpit"), "localhost allowed");
    assertTrue(isHttpUrl("http://[::1]:18766/"), "::1 allowed");
    assertTrue(isHttpUrl("https://localhost:8443/"), "https localhost allowed");
    assertTrue(!isHttpUrl("https://example.com/"), "remote https rejected");
    assertTrue(!isHttpUrl("http://169.254.169.254/latest"), "link-local metadata IP rejected");
    assertTrue(!isHttpUrl("http://user:pass@127.0.0.1:18766/"), "userinfo rejected");
    assertTrue(!isHttpUrl("javascript:alert(1)"), "javascript URI rejected");
  });

  await test("syncProjectContext clears portfolio stateDir on empty-to-project transition and resets stale state", () => {
    resetHarnessState();
    state.projectPath = "";
    state.stateDir = "/tmp/portfolio-shared-state";
    state.findingsView._vexDraft.open = true;
    state.pinnedContext = [{ key: "finding:F-1", kind: "finding", label: "F-1", text: "txt" }];
    state.staleTabs = { overview: "remediation", scan: "remediation" };

    syncProjectContext("/workspace/repo-a", "");
    assertEq(state.projectPath, "/workspace/repo-a", "projectPath updated");
    assertEq(state.stateDir, "", "portfolio stateDir cleared on '' -> project");
    assertEq(state.findingsView._vexDraft.open, false, "VEX draft closed");
    assertEq(state.pinnedContext.length, 0, "pinnedContext cleared");
    assertEq(Object.keys(state.staleTabs).length, 0, "staleTabs cleared");

    syncProjectContext("/workspace/repo-b", "/tmp/repo-b-state");
    assertEq(state.projectPath, "/workspace/repo-b", "second project updated");
    assertEq(state.stateDir, "/tmp/repo-b-state", "explicit repo stateDir preserved");
  });

  await test("SARIF truncation detection, markMutationStale, progress note, and fullscreen toggle work cleanly", () => {
    resetHarnessState();
    state.projectPath = "/workspace/sarif-app";

    applyToolResult({
      structuredContent: {
        version: "2.1.0",
        sarif_results_truncated: true,
        runs: [{ results: [{ ruleId: "r1", level: "error", message: { text: "sqli" }, locations: [] }] }]
      }
    }, "appsec_scan");
    assertEq(state.lastSarifTruncated, true, "structuredContent sarif_results_truncated detected");
    assertEq(state.tabData.scan.truncated, true, "normalized scan marks truncated");

    applyToolResult({
      structuredContent: {
        version: "2.1.0",
        runs: [{ results: [{ ruleId: "r2", level: "warning", message: { text: "xss" }, locations: [] }] }]
      },
      content: [{ type: "text", text: "Summary: sarif_results_truncated=true" }]
    }, "appsec_scan");
    assertEq(state.lastSarifTruncated, true, "summary_note sarif_results_truncated=true detected");

    markMutationStale(["overview", "findings", "crosswalk"], "verify_fix");
    assertEq(state.staleTabs.overview, "verify_fix", "overview marked stale");
    assertEq(state.staleTabs.findings, "verify_fix", "findings marked stale");
    assertEq(state.staleTabs.crosswalk, "verify_fix", "crosswalk marked stale");
    clearStaleTargets(["overview"]);
    assertTrue(!state.staleTabs.overview && state.staleTabs.findings === "verify_fix", "clearStaleTargets is targeted");

    window.dispatchEvent(new MessageEvent("message", {
      data: { jsonrpc: "2.0", method: "notifications/progress", params: { message: "Scanning AST", progress: 2, total: 5 } },
      source: window
    }));
    const progEl = document.getElementById("loading-progress-note");
    assertTrue(!progEl.classList.contains("hidden") && progEl.textContent.includes("Scanning AST") && progEl.textContent.includes("40%"), "progress note updated");
    window.dispatchEvent(new MessageEvent("message", {
      data: { jsonrpc: "2.0", method: "notifications/progress", params: null },
      source: window
    }));
    assertTrue(progEl.classList.contains("hidden"), "progress note hidden on clear");

    window.__resetPostedRpc();
    document.getElementById("fullscreen-btn").click();
    assertTrue(document.body.classList.contains("display-fullscreen"), "fullscreen class toggled on");
    assertEq(document.getElementById("fullscreen-btn").getAttribute("aria-pressed"), "true", "aria-pressed true");
    const fsMsg = window.__postedRpc.find((m) => m && m.method === "ui/request-display-mode");
    assertTrue(Boolean(fsMsg && fsMsg.params && fsMsg.params.mode === "fullscreen"), "ui/request-display-mode fullscreen sent");
  });

  // --- Wave 6 Command Palette & Diff/Remediation suites ---

  await test("Command Palette searches full finding catalog before slicing, filters by capabilities, and preserves portfolio targets", () => {
    resetHarnessState();
    const many = [];
    for (let i = 0; i < 299; i++) {
      many.push({ id: "F-" + i, rule_id: "bulk.high." + i, severity: "high", file: "src/m" + i + ".rs" });
    }
    many.push({ id: "F-300", rule_id: "needle.unique.rule.300", severity: "low", file: "src/tail.rs" });
    state.tabData.scan = { project: "/workspace/single-repo", findings_count: 300, findings: many };

    const tailHits = collectCommandPaletteItems("needle.unique.rule.300");
    assertTrue(tailHits.some((it) => it.category === "Finding" && it.label.includes("needle.unique.rule.300")), "tail finding beyond index 250 found");

    state.hostCapabilities = { serverTools: false, message: false };
    const noToolItems = collectCommandPaletteItems("");
    assertTrue(!noToolItems.some((it) => it.category === "Tool"), "Tool items hidden without serverTools/message");
    assertTrue(noToolItems.some((it) => it.label === "Toggle Fullscreen"), "View items remain available");

    state.hostCapabilities = { serverTools: true, message: true };
    state.projectPath = "/workspace/single-repo";
    state.portfolioTargets = ["/workspace/repo-1", "/workspace/repo-2"];
    state.stateDir = "/tmp/port-state";
    window.__resetPostedRpc();
    const portCmd = collectCommandPaletteItems("Portfolio").find((it) => it.category === "Tool" && it.label === "Portfolio");
    assertTrue(Boolean(portCmd), "Portfolio tool command present");
    portCmd.run();
    const callMsg = window.__postedRpc.find((m) => m && m.method === "tools/call" && m.params && m.params.name === "appsec_portfolio");
    assertTrue(Boolean(callMsg), "appsec_portfolio tools/call emitted");
    assertEq(callMsg.params.arguments.projects, ["/workspace/repo-1", "/workspace/repo-2"], "multi-repo portfolio targets preserved");
  });

  await test("diff.js wraps long paths with formatWithWbr, Remediation maps DSSE badges, and .diff-wrap toggles in-place", () => {
    resetHarnessState();
    const wbr = formatWithWbr("app/Controllers/PaymentAndInvoiceReconciliationController.php<tag>");
    assertTrue(wbr.includes("/<wbr>") && wbr.includes(".<wbr>"), "formatWithWbr inserts <wbr> at / and .");
    assertTrue(!wbr.includes("<tag>") && wbr.includes("&lt;tag&gt;"), "formatWithWbr escapes HTML");

    const diffStr = [
      "--- a/app/Controllers/PaymentAndInvoiceReconciliationController.php",
      "+++ b/app/Controllers/PaymentAndInvoiceReconciliationController.php",
      "@@ -1,1 +1,1 @@",
      "-const raw = input;",
      "+const safe = sanitize(input);"
    ].join("\n") + "\n";
    const diffHtml = renderUnifiedDiff(diffStr, "");
    assertTrue(diffHtml.includes("Controllers/<wbr>PaymentAndInvoiceReconciliationController.<wbr>php"), "diff header uses formatWithWbr");

    assertEq(resolveDsseBadge({ verification: "failed" }).cls, "danger", "failed string -> danger");
    assertEq(resolveDsseBadge({ verification: false }).cls, "danger", "false boolean -> danger");
    assertEq(resolveDsseBadge({ verification: { ok: false, status: "tampered" } }).cls, "danger", "object failed -> danger");
    assertEq(resolveDsseBadge({ signatures: [{ sig: "abc" }] }).cls, "warning", "missing verification -> warning");
    assertEq(resolveDsseBadge({ signatures: [{ sig: "abc" }] }).label, "Unverified", "missing verification label");
    assertEq(resolveDsseBadge({ verification: "verified" }).cls, "success", "verified -> success");

    selectTab("remediation", { skipRender: true });
    state.tabData.remediation = {
      finding_id: "F-1",
      target_file: "app/Controllers/PaymentAndInvoiceReconciliationController.php",
      sandbox_verified: true,
      patch_diff: diffStr,
      closure_attestation: {
        verification: "failed",
        payloadType: "application/vnd.in-toto+json",
        signatures: [{ keyid: "k1", sig: "sig" }]
      }
    };
    renderRemediation();
    const remEl = document.getElementById("tab-remediation");
    assertTrue(Boolean(remEl.querySelector(".pill.danger")), "failed DSSE renders .pill.danger in DOM");

    const preBefore = remEl.querySelector("pre.diff");
    assertTrue(Boolean(preBefore && preBefore.classList.contains("diff-wrap")), "diff starts with .diff-wrap");
    document.getElementById("toggle-diff-wrap-btn").click();
    const preAfter = remEl.querySelector("pre.diff");
    assertTrue(preAfter === preBefore, ".diff-wrap toggle mutates DOM node in-place without re-render");
    assertTrue(!preAfter.classList.contains("diff-wrap"), ".diff-wrap removed on toggle off");
    assertEq(document.getElementById("toggle-diff-wrap-btn").getAttribute("aria-pressed"), "false", "wrap button aria-pressed false");
    document.getElementById("toggle-diff-wrap-btn").click();
    assertTrue(preAfter.classList.contains("diff-wrap"), ".diff-wrap restored on toggle on");
  });

  // --- Wave 6 Overview, Crosswalk, Audits, Portfolio suites ---

  await test("Overview never renders 'All gate policies satisfied.' when release gate is blocked", () => {
    resetHarnessState();
    state.projectPath = "/workspace/gate-repo";
    state.tabData.scan = { project: "/workspace/gate-repo", findings_count: 0, total_findings: 0, findings: [] };
    state.tabData.gate = { project: "/workspace/gate-repo", blocked: true, exit_code: 2, decision: "blocked", violations: [] };
    selectTab("overview", { skipRender: true });
    renderOverview();
    const ovText = document.getElementById("tab-overview").textContent;
    assertTrue(ovText.includes("RELEASE GATE: BLOCKED"), "shows blocked header");
    assertTrue(!ovText.includes("All gate policies satisfied."), "never shows 'All gate policies satisfied.' when blocked");

    const directPanel = buildGateBlockersPanel(state.tabData.gate, [], 0, { known: true }, { hasTools: true, projDisplay: "/workspace/gate-repo" });
    assertTrue(!directPanel.includes("All gate policies satisfied.") && directPanel.includes("BLOCKED"), "buildGateBlockersPanel suppresses satisfied copy when blocked");
  });

  await test("Crosswalk renders per-control v4/v5 delta chips, jumpToCrosswalk filters controls, and md mode preserves badge", () => {
    resetHarnessState();
    state.projectPath = "/workspace/cw-repo";
    const v4Data = {
      project: "/workspace/cw-repo",
      standard_version: "asvs_v4",
      summary: { readiness_pct: 50, satisfied: 1, partial: 0, gap: 1 },
      controls: [
        { control_id: "V2.1.1", framework: "asvs", requirement: "Password length", status: "satisfied" },
        { control_id: "V3.2.1", framework: "asvs", requirement: "Session entropy", status: "gap" }
      ]
    };
    const v5Data = {
      project: "/workspace/cw-repo",
      standard_version: "asvs_v5",
      summary: { readiness_pct: 50, satisfied: 1, partial: 0, gap: 1 },
      controls: [
        { control_id: "V2.1.1", framework: "asvs", requirement: "Password length", status: "gap", cwe_ids: ["CWE-521"] },
        { control_id: "V3.2.1", framework: "asvs", requirement: "Session entropy", status: "satisfied" }
      ]
    };
    putCrosswalkVersion("/workspace/cw-repo", "asvs_v4", v4Data);
    putCrosswalkVersion("/workspace/cw-repo", "asvs_v5", v5Data);
    state.tabData.crosswalk = v5Data;
    selectTab("crosswalk", { skipRender: true });
    renderCrosswalk();

    const cwEl = document.getElementById("tab-crosswalk");
    assertTrue(Boolean(document.getElementById("cw-compare-ver-btn")), "compare button remains visible");
    const chips = Array.from(cwEl.querySelectorAll(".cw-delta-chip")).map((n) => n.textContent);
    assertTrue(chips.includes("New gap in v5") && chips.includes("Improved in v5"), "per-control delta chips rendered: " + JSON.stringify(chips));
    const tds = Array.from(cwEl.querySelectorAll("table.crosswalk-table tbody td"));
    assertTrue(tds.length > 0 && tds.every((td) => td.hasAttribute("data-label")), "all crosswalk cells carry data-label");

    jumpToCrosswalk("CWE-521");
    assertEq(state.activeTab, "crosswalk", "jumpToCrosswalk activates crosswalk tab");
    assertEq(state.crosswalkFilter.search, "CWE-521", "jumpToCrosswalk sets search");
    assertEq(cwEl.querySelectorAll("table.crosswalk-table tbody tr").length, 1, "jumpToCrosswalk filters matching control");

    state._lastJsonCrosswalk = v5Data;
    state.tabData.crosswalk = { project: "/workspace/cw-repo", markdown: "# Crosswalk\n\n- Gap V2.1.1", standard_version: "asvs_v5" };
    renderCrosswalk();
    updateTabCounts();
    const cwBadge = document.getElementById("tab-count-crosswalk");
    assertTrue(!cwBadge.classList.contains("hidden") && cwBadge.textContent === "50%", "md mode preserves #tab-count-crosswalk badge");
    assertEq(collectExecutiveReportData().cwControlsCount, 2, "md mode preserves executive report crosswalk controls");
  });

  await test("Audits renders always-visible Fix Closure form and maintains 'info' parity across SVG and filters", () => {
    resetHarnessState();
    state.projectPath = "/workspace/audit-repo";
    state.tabData.verifyFix = null;
    state.tabData.domainAudit = {
      checks: [
        { id: "DA-1", status: "pass", domain: "ai_mcp", title: "Allowlisted servers" },
        { id: "DA-2", status: "info", domain: "iac_cicd", title: "Informational notice" },
        { id: "DA-3", status: "fail", domain: "ai_mcp", title: "Missing auth" }
      ]
    };
    state.tabData.redteam = {
      probes: [
        { id: "RT-1", verdict: "blocked", family: "path" },
        { id: "RT-2", verdict: "info", family: "recon" }
      ]
    };
    selectTab("audits", { skipRender: true });
    renderAudits();

    assertTrue(Boolean(document.getElementById("au-vf-form-card")), "Fix Closure form rendered even when verifyFix is null");
    assertTrue(Boolean(document.getElementById("au-vf-rule-inp") && document.getElementById("au-vf-file-inp") && document.getElementById("au-vf-target-mode")), "Fix Closure form inputs present");
    const infoOpt = document.querySelector("#au-status-sel option[value='info']");
    assertTrue(Boolean(infoOpt), "#au-status-sel exposes 'info' option");
    const infoLegend = document.querySelector("#au-summary a.au-status-filter[data-au-status='info']");
    assertTrue(Boolean(infoLegend && infoLegend.textContent.includes("2")), "SVG breakdown legend includes 2 info items");

    state.auditFilter.status = "info";
    renderAuditResults();
    const auResultsText = document.getElementById("au-results").textContent;
    assertTrue(auResultsText.includes("DA-2") && auResultsText.includes("RT-2"), "info filter shows DA-2 and RT-2");
    assertTrue(!auResultsText.includes("DA-1") && !auResultsText.includes("DA-3") && !auResultsText.includes("RT-1"), "info filter excludes non-info rows");
  });

  await test("Portfolio dense scatter collapses overlapping dots into cluster badge + singletons and supports pf.denyLicense and total_projects", () => {
    resetHarnessState();
    const denseProjects = [];
    for (let i = 0; i < 8; i++) {
      denseProjects.push({
        name: "svc-cluster-" + i,
        path: "/workspace/svc-cluster-" + i,
        open_findings: 5 + i,
        risk_score: 88 + (i % 4),
        risk_level: "high",
        asvs_readiness_pct: 12 + (i * 0.4),
        gate_decision: "blocked",
        licenses: ["MIT"]
      });
    }
    denseProjects.push({
      name: "billing-core",
      path: "/workspace/billing-core",
      open_findings: 2,
      risk_score: 14,
      risk_level: "low",
      asvs_readiness_pct: 86,
      gate_decision: "passed",
      licenses: ["GPL-3.0"]
    });
    denseProjects.push({
      name: "checkout-edge",
      path: "/workspace/checkout-edge",
      open_findings: 1,
      risk_score: 10,
      risk_level: "low",
      asvs_readiness_pct: 92,
      gate_decision: "passed",
      licenses: ["Apache-2.0"]
    });

    const scatterHtml = renderPortfolioScatterSvg(denseProjects);
    const scratch = document.createElement("div");
    scratch.innerHTML = scatterHtml;
    const dotGroups = Array.from(scratch.querySelectorAll("g.port-scatter-dot"));
    const clusterDots = Array.from(scratch.querySelectorAll("g.port-scatter-dot.cluster-badge-dot"));
    const singletonDots = dotGroups.filter((g) => !g.classList.contains("cluster-badge-dot"));
    assertEq(clusterDots.length, 1, "8 overlapping dots grouped into 1 .cluster-badge-dot");
    assertEq(singletonDots.length, 2, "2 non-overlapping singleton dots rendered");
    assertEq(dotGroups.length, 3, "1 cluster + 2 singletons rendered");
    for (const g of dotGroups) {
      const txt = g.querySelector("text");
      assertTrue(Boolean(txt && txt.textContent.trim().length > 0), "dot has non-empty label text");
    }
    assertEq(clusterDots[0].querySelector(".cluster-badge-label").textContent.trim(), "8", "cluster dot shows count 8");
    const legendNames = Array.from(scratch.querySelectorAll(".cluster-legend .port-scatter-legend-pill, .port-scatter-legend-pill")).map((n) => n.textContent);
    const svgTexts = dotGroups.map((g) => g.querySelector("text").textContent.trim());
    const clusterTip = clusterDots[0].getAttribute("data-tip") || "";
    assertTrue(clusterTip.includes("8 repos"), "cluster dot tip summarizes 8 repos");
    for (const p of denseProjects) {
      const shortPrefix = p.name.slice(0, 12);
      const visibleInSvg = svgTexts.some((t) => t.includes(shortPrefix));
      const visibleInLegend = legendNames.some((t) => t.includes(p.name));
      assertTrue(visibleInSvg || visibleInLegend, "label preserved for clustered repo " + p.name);
    }

    assertTrue(boxesOverlap({ x1: 0, y1: 0, x2: 10, y2: 10 }, { x1: 5, y1: 5, x2: 15, y2: 15 }), "boxesOverlap detects intersection");
    assertTrue(!boxesOverlap({ x1: 0, y1: 0, x2: 10, y2: 10 }, { x1: 10, y1: 0, x2: 20, y2: 10 }), "boxesOverlap treats touching edge as non-overlapping");

    state.tabData.portfolio = {
      total_projects: 42,
      truncated: true,
      projects: denseProjects
    };
    state.portfolioFilter.denyLicense = "GPL-3.0";
    selectTab("portfolio", { skipRender: true });
    renderPortfolio();
    updateTabCounts();

    assertEq(document.getElementById("tab-count-portfolio").textContent, "42", "portfolio tab count uses total_projects");
    const summaryText = document.getElementById("port-summary").textContent;
    assertTrue(summaryText.includes("42") && summaryText.includes("10 loaded"), "Repositories KPI shows total_projects and loaded count");
    const portRows = document.querySelectorAll("#tab-portfolio table.portfolio-table tbody tr");
    assertEq(portRows.length, 1, "pf.denyLicense filters to GPL-3.0 repo");
    assertTrue(portRows[0].textContent.includes("billing-core"), "filtered row is billing-core");

    state.tabData.portfolio = { projects: [] };
    renderPortfolio();
    assertTrue(document.getElementById("port-toolbar").classList.contains("hidden"), "empty portfolio hides toolbar");
    assertTrue(Boolean(document.getElementById("port-cold-run-btn")), "empty portfolio shows Run Portfolio CTA");
  });

  // --- Wave 7 Overview, Core, Modals, Findings, Remediation, Crosswalk, Audits, Portfolio suites ---

  await test("Overview preserves scan.counts after appsec_gate, matches fail_on exact rules, and hydrates gate.policy", () => {
    resetHarnessState();
    applyToolResult({
      structuredContent: {
        project: "/workspace/ov-w7",
        findings_count: 142,
        total_findings: 142,
        truncated: true,
        counts: { critical: 14, high: 38, medium: 56, low: 24, info: 10 },
        findings: [{ id: "OV-1", rule_id: "sqli.1", severity: "critical", file: "src/a.py" }]
      }
    }, "appsec_scan");

    applyToolResult({
      structuredContent: {
        project: "/workspace/ov-w7",
        blocked: true,
        exit_code: 2,
        decision: "blocked",
        counts: { kev_open_count: 3, sla_breached_count: 4, epss_breaches: 2 },
        policy: {
          fail_on: "critical",
          fail_on_kev: false,
          fail_on_sla_breach: true,
          fail_on_epss: 0.7,
          max_open: 25,
          deny_license: ["GPL-3.0"]
        },
        violations: [
          { rule: "fail_on", count: 14, threshold: "critical" },
          { rule: "fail_on_kev", count: 3 },
          { rule: "fail_on_sla_breach", count: 4 },
          { rule: "fail_on_epss", count: 2 }
        ]
      }
    }, "appsec_gate");

    assertEq(state.tabData.scan.counts.critical, 14, "scan.counts.critical preserved");
    assertEq(state.tabData.scan.gate_counts.kev_open_count, 3, "gate_counts stored separately");
    assertEq(state.gatePolicy.fail_on, "critical", "gatePolicy.fail_on hydrated");
    assertEq(state.gatePolicy.fail_on_kev, false, "gatePolicy.fail_on_kev hydrated");
    assertEq(state.gatePolicy.max_open, "25", "gatePolicy.max_open hydrated");
    assertEq(state.gatePolicy.deny_license, "GPL-3.0", "gatePolicy.deny_license hydrated");

    selectTab("overview", { skipRender: true });
    renderOverview();
    const ovEl = document.getElementById("tab-overview");
    const ovText = ovEl.textContent;
    assertTrue(ovText.includes("Crit 14") && ovText.includes("High 38"), "Crit/High KPI keeps scan counts");
    assertTrue(ovText.includes("Med 56") && ovText.includes("Low 24") && ovText.includes("Info 10"), "Med/Low/Info KPI keeps scan counts");
    assertTrue(!ovEl.querySelector(".policy-diff-tag"), "no spurious Policy Diff after gate.policy hydration");

    const ruleRows = Array.from(ovEl.querySelectorAll(".policy-rule-row"));
    const failOnRow = ruleRows.find((r) => {
      const nameEl = r.querySelector(".policy-rule-name");
      return nameEl && nameEl.textContent.trim() === "fail_on";
    });
    assertTrue(Boolean(failOnRow), "fail_on policy row rendered");
    const metaTxt = failOnRow.querySelector(".policy-rule-meta").textContent;
    assertTrue(metaTxt.includes("obs 14") && !metaTxt.includes("obs 14, 3"), "fail_on exact match does not capture kev/sla/epss: " + metaTxt);
  });

  await test("Overview runSyncThreatIntel({ project }), appsec_ensure_engine ready||engine_ready, .trend-sparkline, and appsec_threat_model", async () => {
    resetHarnessState();
    state.projectPath = "/workspace/ti-repo";
    window.__rpcResponder = (msg) => {
      if (msg.method === "tools/call") {
        return { result: { structuredContent: { ok: true, project: msg.params.arguments.project, kev_count: 11, epss_count: 22 } } };
      }
      return { result: {} };
    };
    window.__resetPostedRpc();
    await runSyncThreatIntel({ preset: "canonical" }, "/workspace/ti-str");
    await triggerOverviewThreatIntelSync("/workspace/ti-obj");
    const tiCalls = window.__postedRpc.filter((m) => m.method === "tools/call" && m.params.name === "appsec_sync_threat_intel");
    assertEq(tiCalls.length, 2, "two sync_threat_intel calls emitted");
    assertEq(tiCalls[0].params.arguments.project, "/workspace/ti-str", "string opts normalized to { project }");
    assertEq(tiCalls[1].params.arguments.project, "/workspace/ti-obj", "triggerOverviewThreatIntelSync passes { project }");

    applyToolResult({ structuredContent: { ok: true, ready: true, engine_path: "/usr/local/bin/infra-engine" } }, "appsec_ensure_engine");
    assertEq(state.tabData.status.engine_ready, true, "ready maps to engine_ready");
    assertEq(state.tabData.status.infra_engine.path, "/usr/local/bin/infra-engine", "engine_path preserved");

    applyToolResult({ structuredContent: { ok: true, engine_ready: false, path: "/opt/infra-engine" } }, "appsec_ensure_engine");
    assertEq(state.tabData.status.engine_ready, false, "engine_ready=false reflected");
    assertEq(state.tabData.status.infra_engine.path, "/opt/infra-engine", "path preserved");

    state.historySnapshots = [
      { captured_at: "2026-12-01T00:00:00Z", posture_score: 76, open_findings: 22, critical_open: 4, asvs_readiness_pct: 52 },
      { captured_at: "2026-12-03T00:00:00Z", posture_score: 41, open_findings: 10, critical_open: 1, asvs_readiness_pct: 80 }
    ];
    applyToolResult({
      structuredContent: {
        ok: true,
        project: "/workspace/ti-obj",
        attack_surface_summary: { entrypoints: 18, unguarded_routes: 3 },
        stride_counts: { Spoofing: 2, Tampering: 1 },
        top_threats: [{ title: "Missing auth on /admin", stride: "Spoofing", severity: "high", cwe: "CWE-306", file: "src/admin.rs" }]
      }
    }, "appsec_threat_model");

    selectTab("overview", { skipRender: true });
    renderOverview();
    assertTrue(Boolean(document.querySelector("#tab-overview svg.trend-sparkline")), "trend sparkline rendered for >=2 snapshots");
    const tmCard = document.getElementById("ov-threat-model-card");
    assertTrue(Boolean(tmCard), "threat model card rendered");
    assertTrue(Boolean(document.getElementById("ov-run-threat-model-btn")), "threat model refresh button rendered");
    assertTrue(tmCard.textContent.includes("Spoofing") && tmCard.textContent.includes("Missing auth on /admin"), "STRIDE counts and threat row rendered");
  });

  await test("Core buildCiInitArgsFromState omits state_dir and displayMode respects availableDisplayModes, pip, and fullscreen data-inline", async () => {
    resetHarnessState();
    state.projectPath = "/workspace/ci-repo";
    state.stateDir = "/tmp/ext-state-dir";
    const ciArgs = buildCiInitArgsFromState("github", "high");
    assertTrue(!Object.prototype.hasOwnProperty.call(ciArgs, "state_dir"), "ci_init omits forbidden state_dir");
    assertEq(ciArgs.project, "/workspace/ci-repo", "ci_init keeps project");

    applyHostContext({
      availableDisplayModes: ["inline"],
      containerDimensions: { maxHeight: 600 },
      displayMode: "inline"
    });
    const fsBtn = document.getElementById("fullscreen-btn");
    assertTrue(fsBtn.disabled, "fullscreen button disabled when availableDisplayModes is ['inline']");
    assertEq(document.documentElement.getAttribute("data-inline"), "true", "data-inline set for inline maxHeight<=800");
    const stayedMode = await toggleDisplayMode("fullscreen");
    assertEq(stayedMode, "inline", "unavailable fullscreen mode refused cleanly");
    assertEq(state.isFullscreen, false, "isFullscreen stays false");

    applyHostContext({ availableDisplayModes: ["inline", "fullscreen", "pip"], containerDimensions: { maxHeight: 600 } });
    assertTrue(!fsBtn.disabled, "fullscreen button enabled when fullscreen available");
    window.__rpcResponder = () => ({ result: { mode: "inline" } });
    const refusedMode = await toggleDisplayMode("fullscreen");
    assertEq(refusedMode, "inline", "host refusal reconciles displayMode back to inline");
    assertEq(state.isFullscreen, false, "isFullscreen reverted on host inline reply");
    assertEq(fsBtn.getAttribute("aria-pressed"), "false", "aria-pressed reverted to false");

    window.__rpcResponder = () => ({ result: { mode: "fullscreen" } });
    const acceptedMode = await toggleDisplayMode("fullscreen");
    assertEq(acceptedMode, "fullscreen", "fullscreen accepted");
    assertEq(state.isFullscreen, true, "isFullscreen true");
    assertEq(document.documentElement.getAttribute("data-inline"), null, "data-inline cleared in fullscreen even when maxHeight<=800");

    window.dispatchEvent(new MessageEvent("message", {
      data: { jsonrpc: "2.0", method: "ui/notifications/host-context-changed", params: { displayMode: "pip" } },
      source: window
    }));
    assertEq(state.displayMode, "pip", "pip mode applied");
    assertEq(state.isFullscreen, false, "pip clears isFullscreen");
  });

  await test("Copy fallback modal Tab/Shift+Tab/Escape trap restores focus from closed details menu trigger", () => {
    resetHarnessState();
    const ov = document.getElementById("tab-overview");
    ov.innerHTML =
      "<details id='test-dd' class='menu-dropdown' open>" +
        "<summary id='test-dd-sum'>Actions</summary>" +
        "<div class='menu-popover' role='menu'>" +
          "<button type='button' id='test-dd-copy-btn' role='menuitem'>Copy</button>" +
        "</div>" +
      "</details>";

    const sumEl = document.getElementById("test-dd-sum");
    const copyBtn = document.getElementById("test-dd-copy-btn");
    copyBtn.focus();
    assertTrue(showCopyFallbackModal("Copy Snippet", "secret-safe-line", copyBtn), "copy modal opens from menu item");
    assertTrue(!document.getElementById("test-dd").open, "details menu closed when modal opened");
    assertEq(document.activeElement && document.activeElement.id, "copy-fallback-text", "textarea focused on open");

    const selBtn = document.getElementById("copy-fallback-select-btn");
    const closeBtn = document.getElementById("copy-fallback-close-btn");
    selBtn.focus();
    const tabFwd = new KeyboardEvent("keydown", { key: "Tab", bubbles: true, cancelable: true });
    document.dispatchEvent(tabFwd);
    assertTrue(tabFwd.defaultPrevented, "forward Tab trapped inside copy modal");
    assertEq(document.activeElement, closeBtn, "forward Tab wraps from last to first focusable");

    const tabBack = new KeyboardEvent("keydown", { key: "Tab", shiftKey: true, bubbles: true, cancelable: true });
    document.dispatchEvent(tabBack);
    assertTrue(tabBack.defaultPrevented, "Shift+Tab trapped inside copy modal");
    assertEq(document.activeElement, selBtn, "Shift+Tab wraps from first to last focusable");

    const escEv = new KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true });
    document.dispatchEvent(escEv);
    assertTrue(document.getElementById("copy-fallback-backdrop").classList.contains("hidden"), "Escape closes copy modal");
    assertEq(document.activeElement, sumEl, "focus restores to menu summary rather than body when item lived inside closed details");
  });

  await test("Command Palette Verify Fix focuses #au-vf-rule-inp and #loading-cancel-btn emits notifications/cancelled", async () => {
    resetHarnessState();
    state.projectPath = "/workspace/vf-cmd";
    const vfCmd = collectCommandPaletteItems("Verify Fix").find((it) => it.category === "Tool" && it.label === "Verify Fix");
    assertTrue(Boolean(vfCmd), "Verify Fix palette command available");
    vfCmd.run();
    assertEq(state.activeTab, "audits", "Verify Fix switches to audits tab");
    assertEq(state.auditFilter.vfFormOpen, true, "Verify Fix opens form");
    assertEq(document.activeElement && document.activeElement.id, "au-vf-rule-inp", "Verify Fix focuses #au-vf-rule-inp");

    window.__resetPostedRpc();
    window.__rpcResponder = () => null;
    const cancelBtn = document.getElementById("loading-cancel-btn");
    const loadingBar = document.getElementById("loading-bar");
    const inflight = callServerTool("appsec_scan", { project: "/workspace/vf-cmd" });
    assertTrue(!loadingBar.classList.contains("hidden"), "loading bar visible during cancellable tool call");
    assertTrue(!cancelBtn.classList.contains("hidden"), "cancel button visible during cancellable tool call");

    const callReq = window.__postedRpc.find((m) => m.method === "tools/call");
    assertTrue(Boolean(callReq), "tools/call posted");
    cancelBtn.click();

    const cancelMsg = window.__postedRpc.find((m) => m.method === "notifications/cancelled");
    assertTrue(Boolean(cancelMsg), "notifications/cancelled emitted on click");
    assertEq(cancelMsg.params.requestId, callReq.id, "notifications/cancelled references active requestId");
    let caughtCancel = false;
    try {
      await inflight;
    } catch (err) {
      caughtCancel = Boolean(err && err.isCancelled);
    }
    assertTrue(caughtCancel, "pending callServerTool rejected with isCancelled=true");
    assertTrue(cancelBtn.classList.contains("hidden") && loadingBar.classList.contains("hidden"), "loading indicators hidden after cancel");
  });

  await test("appsec_ui_state_get/set persistence and appsec_ui_history <datalist> population work cleanly", async () => {
    resetHarnessState();
    state.projectPath = "/workspace/state-repo";
    state.stateDir = "/tmp/state-repo-dir";
    const setPayloads = [];
    window.__rpcResponder = (msg) => {
      if (msg.method !== "tools/call") return { result: {} };
      const t = msg.params.name;
      if (t === "appsec_ui_state_get") {
        return {
          result: {
            structuredContent: {
              ok: true,
              exists: true,
              savedPresets: [{ id: "custom:1", name: "KEV High", builtin: false, severity: "high", triageFlags: { kev: true } }],
              gatePolicy: { fail_on: "critical", fail_on_kev: true, max_open: 5 },
              uiPrefs: { drawerWidth: 520, diffMode: "split", wrapLines: false }
            }
          }
        };
      }
      if (t === "appsec_ui_state_set") {
        setPayloads.push(msg.params.arguments);
        return { result: { structuredContent: { ok: true, saved: true } } };
      }
      if (t === "appsec_ui_history") {
        return {
          result: {
            structuredContent: {
              ok: true,
              baselines: ["/tmp/state-repo-dir/artifacts/baseline.sarif"],
              vex_docs: ["/tmp/state-repo-dir/artifacts/triage.openvex.json"],
              git_refs: ["main", "HEAD~1"],
              snapshots: [
                { captured_at: "2026-12-01T00:00:00Z", posture_score: 60, open_findings: 12 },
                { captured_at: "2026-12-03T00:00:00Z", posture_score: 30, open_findings: 5 }
              ]
            }
          }
        };
      }
      return { result: {} };
    };

    await loadUiPrefs();
    assertTrue(state.savedPresets.some((p) => p.id === "custom:1"), "custom preset restored from appsec_ui_state_get");
    assertEq(state.gatePolicy.fail_on, "critical", "gatePolicy restored");
    assertEq(state.uiPrefs.drawerWidth, 520, "drawerWidth restored");
    assertEq(document.documentElement.style.getPropertyValue("--drawer-w"), "520px", "--drawer-w CSS variable updated");
    assertEq(state.remediationView.diffMode, "split", "diffMode restored");
    assertEq(state.remediationView.wrapLines, false, "wrapLines restored");

    const saved = await saveUiPrefsNow();
    assertTrue(saved && setPayloads.length === 1, "appsec_ui_state_set called");
    assertEq(setPayloads[0].uiPrefs.drawerWidth, 520, "saved uiPrefs.drawerWidth");

    await refreshHistoryDatalists();
    assertEq(document.querySelectorAll("#baseline-path-list option").length, 1, "baseline datalist populated");
    assertEq(document.querySelector("#baseline-path-list option").getAttribute("value"), "/tmp/state-repo-dir/artifacts/baseline.sarif", "baseline path option");
    assertEq(document.querySelectorAll("#vex-path-list option").length, 1, "vex datalist populated");
    assertEq(document.querySelectorAll("#git-ref-list option").length, 2, "git-ref datalist populated");
    assertEq(state.historySnapshots.length, 2, "historySnapshots populated");
  });

  await test("Secret Receipts x shortcut, project-switch clearing, startIdx+idx identity, and #fv-mobile-select-all sync", async () => {
    resetHarnessState();
    window.__rpcResponder = () => ({ result: {} });
    state.projectPath = "/workspace/sec-w7";
    const receipts = [];
    for (let i = 0; i < 55; i++) {
      receipts.push({ path: ".env." + i, line: i + 1, key_name: "API_SECRET_" + i, sha256_prefix_8: "hash" + i, git_tracked: i % 2 === 0 });
    }
    state.tabData.scan = {
      project: "/workspace/sec-w7",
      findings_count: 1,
      total_findings: 1,
      findings: [{ id: "F-1", rule_id: "xss", severity: "medium", file: "src/app.js" }],
      secret_audit: { receipts_count: 55, receipts }
    };
    state.findingsView.kind = "secret_receipts";
    state.findingsView._userPickedKind = true;
    state.findingsView.secSort = { key: "key", dir: "asc" };
    state.findingsView.offset = 50;
    state.findingsView.limit = 50;
    selectTab("findings", { skipRender: true });
    renderFindings();

    const rows = Array.from(document.querySelectorAll("#findings-results tbody tr[data-fid]"));
    assertEq(rows.length, 5, "page 2 shows 5 secret receipts");
    const expectedSid50 = secretReceiptStableId(receipts[50], 50);
    assertTrue(rows.some((r) => r.getAttribute("data-fid") === expectedSid50), "row uses startIdx+idx stable id (" + expectedSid50 + ")");

    rows[0].focus();
    const xSid = rows[0].getAttribute("data-fid");
    document.dispatchEvent(new KeyboardEvent("keydown", { key: "x", bubbles: true }));
    assertTrue(state.findingsView.checkedSecretIds.has(xSid), "x shortcut toggles Secret Receipt selection");

    const mobAll = document.getElementById("fv-mobile-select-all");
    const deskAll = document.getElementById("fv-select-all");
    assertTrue(Boolean(mobAll && deskAll), "both select-all checkboxes rendered for secret_receipts");
    mobAll.checked = true;
    mobAll.dispatchEvent(new Event("change", { bubbles: true }));
    assertEq(state.findingsView.checkedSecretIds.size, 5, "#fv-mobile-select-all checks all visible secret receipts");
    assertTrue(deskAll.checked, "#fv-select-all synced with #fv-mobile-select-all");

    state.findingsView.selectedId = expectedSid50;
    renderFindings();
    window.__resetPostedRpc();
    await toggleSecretReceiptPin(receipts[50], document.getElementById("findings-results"), 50, expectedSid50);
    assertTrue(isPinnedKey("secret:" + expectedSid50), "toggleSecretReceiptPin uses explicit startIdx+idx sid");

    syncProjectContext("/workspace/next-repo", "");
    assertEq(state.findingsView.checkedSecretIds.size, 0, "project switch clears checkedSecretIds");
    assertEq(state.findingsView.checkedSecretRecords.size, 0, "project switch clears checkedSecretRecords");
    assertEq(state.findingsView.secSort.key, "", "project switch resets secSort");
    assertEq(state.findingsView._userPickedKind, false, "project switch resets _userPickedKind");

    state.tabData.scan = {
      project: "/workspace/next-repo",
      findings_count: 2,
      findings: [
        { id: "N-1", rule_id: "r1", severity: "high", file: "a.py" },
        { id: "N-2", rule_id: "r2", severity: "low", file: "b.py" }
      ]
    };
    renderFindings();
    const fMobAll = document.getElementById("fv-mobile-select-all");
    fMobAll.checked = true;
    fMobAll.dispatchEvent(new Event("change", { bubbles: true }));
    assertEq(state.findingsView.checkedIds.size, 2, "#fv-mobile-select-all syncs findings checkedIds");
    assertTrue(document.getElementById("fv-select-all").checked, "#fv-select-all synced in findings mode");
  });

  await test("Findings stepFindingDrawer (n/p), .drawer-resizer, and .vex-impact-preview", () => {
    resetHarnessState();
    state.projectPath = "/workspace/step-repo";
    state.gatePolicy = { fail_on: "high", fail_on_kev: false, fail_on_sla_breach: false };
    state.tabData.scan = {
      project: "/workspace/step-repo",
      findings_count: 3,
      findings: [
        { id: "S-1", rule_id: "sqli.1", severity: "critical", file: "src/a.rs", line: 10 },
        { id: "S-2", rule_id: "auth.2", severity: "high", file: "src/b.rs", line: 20 },
        { id: "S-3", rule_id: "info.3", severity: "medium", file: "src/c.rs", line: 30 }
      ]
    };
    state.findingsView.selectedId = "S-1";
    selectTab("findings", { skipRender: true });
    renderFindings();

    assertEq(document.getElementById("fv-drawer-pos").textContent, "1/3", "drawer position starts at 1/3");
    assertTrue(document.getElementById("fv-drawer-prev-btn").disabled, "Prev disabled on first item");
    assertTrue(!document.getElementById("fv-drawer-next-btn").disabled, "Next enabled on first item");

    document.dispatchEvent(new KeyboardEvent("keydown", { key: "n", bubbles: true }));
    assertEq(state.findingsView.selectedId, "S-2", "n steps drawer to S-2");
    assertEq(document.getElementById("fv-drawer-pos").textContent, "2/3", "drawer position updated to 2/3");

    document.dispatchEvent(new KeyboardEvent("keydown", { key: "p", bubbles: true }));
    assertEq(state.findingsView.selectedId, "S-1", "p steps drawer back to S-1");
    assertEq(document.getElementById("fv-drawer-pos").textContent, "1/3", "drawer position restored to 1/3");

    const resizer = document.querySelector("#findings-results .drawer-resizer");
    assertTrue(Boolean(resizer), ".drawer-resizer rendered");
    resizer.focus();
    resizer.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowLeft", bubbles: true, cancelable: true }));
    assertEq(state.uiPrefs.drawerWidth, 424, "ArrowLeft widens drawer by 24px");
    assertEq(document.documentElement.style.getPropertyValue("--drawer-w"), "424px", "--drawer-w CSS var updated");

    const vexBtn = document.querySelector("#findings-results .fv-vex-draft-btn");
    assertTrue(Boolean(vexBtn), "Draft OpenVEX button rendered");
    vexBtn.click();
    const preview = document.querySelector("#findings-results .vex-impact-preview");
    assertTrue(Boolean(preview), ".vex-impact-preview rendered");
    assertTrue(preview.textContent.includes("2") && preview.textContent.includes("1"), "VEX impact simulates 2 -> 1 blockers: " + preview.textContent);
  });

  await test("Remediation DSSE Unattested card, failed DSSE auto-inspect, .rem-mini-nav, .diff-split-panes, and LCS cache hit", () => {
    resetHarnessState();
    const diffSample = [
      "--- a/src/auth.rs",
      "+++ b/src/auth.rs",
      "@@ -1,2 +1,2 @@",
      "-const token = raw_user_input;",
      "+const token = verify_signed_token(raw_user_input);"
    ].join("\n") + "\n";

    selectTab("remediation", { skipRender: true });
    state.tabData.remediation = {
      finding_id: "R-1",
      target_file: "src/auth.rs",
      sandbox_verified: true,
      patch_diff: diffSample,
      regression_checks: [{ name: "auth_unit", passed: true }]
    };
    renderRemediation();
    const dsseCard = document.getElementById("rem-dsse-card");
    assertTrue(Boolean(dsseCard), "#rem-dsse-card rendered even without dsse");
    assertTrue(dsseCard.textContent.includes("Unattested") && dsseCard.textContent.includes("No DSSE / in-toto closure attestation attached yet."), "explicit Unattested DSSE card rendered");
    assertTrue(document.querySelectorAll(".rem-mini-nav .rem-mini-nav-btn").length >= 3, ".rem-mini-nav jump pills rendered");

    state.remediationView._dsseCheck = null;
    state.tabData.remediation = {
      finding_id: "R-2",
      target_file: "src/auth.rs",
      sandbox_verified: true,
      patch_diff: diffSample,
      closure_attestation: {
        verification: "failed",
        payloadType: "application/vnd.in-toto+json",
        signatures: [{ keyid: "k1", sig: "sig" }]
      }
    };
    renderRemediation();
    const checkBanner = document.getElementById("rem-dsse-check-result");
    assertTrue(Boolean(checkBanner && !checkBanner.classList.contains("hidden") && checkBanner.classList.contains("danger")), "failed DSSE auto-inspects into visible alert banner");

    const origInnerW = window.innerWidth;
    const split1 = renderUnifiedDiff(diffSample, "src/auth.rs", { viewMode: "split", wrapLines: false });
    const split2 = renderUnifiedDiff(diffSample, "src/auth.rs", { viewMode: "split", wrapLines: false });
    assertEq(split1, split2, "diff render cache hit produces identical HTML");
    if ((origInnerW || 1200) >= 960) {
      const tmp = document.createElement("div");
      tmp.innerHTML = split1;
      assertTrue(Boolean(tmp.querySelector(".diff-split-grid.diff-split-panes")), ".diff-split-panes rendered for split unwrap");
      assertTrue(Boolean(tmp.querySelector(".diff-split-pane-old") && tmp.querySelector(".diff-split-pane-new")), "both old and new split panes rendered");
    }
  });

  await test("Crosswalk 600-control in-place toggleRow (DOM-preserving) and normalizeSchemaCrosswalkFramework", () => {
    resetHarnessState();
    assertEq(normalizeSchemaCrosswalkFramework("asvs"), "", "asvs omitted from schema enum");
    assertEq(normalizeSchemaCrosswalkFramework("all"), "", "all omitted");
    assertEq(normalizeSchemaCrosswalkFramework("pci_dss"), "pci_dss_v4", "pci_dss aliased");
    assertEq(normalizeSchemaCrosswalkFramework("iso27001"), "iso_27001", "iso27001 aliased");
    assertEq(normalizeSchemaCrosswalkFramework("nist_ssdf"), "nist_ssdf", "nist_ssdf preserved");

    const controls = [];
    for (let i = 0; i < 600; i++) {
      controls.push({
        control_id: "V" + (1 + (i % 17)) + ".1." + i,
        framework: i % 2 === 0 ? "nist_ssdf" : "soc2",
        requirement: "Verify control #" + i,
        description: "Detailed requirement note for control #" + i,
        status: i % 3 === 0 ? "gap" : "satisfied",
        cwe_ids: ["CWE-89", "CWE-79", "CWE-22", "CWE-352"],
        linked_finding_ids: ["F-" + i]
      });
    }
    state.projectPath = "/workspace/cw-perf";
    state.tabData.crosswalk = {
      project: "/workspace/cw-perf",
      standard_version: "asvs_v5",
      summary: { readiness_pct: 66.7, satisfied: 400, partial: 0, gap: 200 },
      controls
    };
    state.crosswalkFilter.showAll = true;
    selectTab("crosswalk", { skipRender: true });
    renderCrosswalk();

    const tbodyBefore = document.querySelector("#cw-results tbody");
    const rowsBefore = Array.from(document.querySelectorAll("#cw-results tbody tr.cw-ctrl-row"));
    assertEq(rowsBefore.length, 600, "all 600 crosswalk rows rendered");
    const row250 = rowsBefore[250];
    const t0 = performance.now();
    row250.click();
    const dt = performance.now() - t0;
    assertTrue(dt < 250, "in-place toggleRow across 600 controls completes without full rebuild (measured " + dt.toFixed(2) + "ms)");

    const tbodyAfter = document.querySelector("#cw-results tbody");
    const rowsAfter = document.querySelectorAll("#cw-results tbody tr.cw-ctrl-row");
    assertEq(rowsAfter.length, 600, "row count preserved");
    assertTrue(tbodyAfter === tbodyBefore, "table tbody DOM node preserved in-place");
    assertTrue(rowsBefore.every((r, idx) => rowsAfter[idx] === r), "all 600 row DOM nodes preserved in-place");
    assertEq(row250.getAttribute("aria-expanded"), "true", "row aria-expanded toggled to true");
    assertTrue(!row250.querySelector(".cw-expand-slot").classList.contains("hidden"), ".cw-expand-slot revealed in-place");
  });

  await test("Audits loadAuditKindPage (domain_audit/redteam), static target_servers, closed verify_fix Gate links, and markdown_report toggle", async () => {
    resetHarnessState();
    state.projectPath = "/workspace/au-w7";
    state.tabData.domainAudit = {
      project: "/workspace/au-w7",
      findings: [{ id: "DA-1", status: "fail", domain: "ai_mcp", title: "Unsafe MCP tool" }],
      total_findings: 2,
      truncated: true,
      ui_page_available: true,
      markdown_report: "# Domain Audit Report\n\n- Unsafe MCP tool",
      summary: { ai_mcp_configs: 1, iac_cicd_files: 2 }
    };
    state.tabData.redteam = {
      project: "/workspace/au-w7",
      probes: [{ id: "RT-1", verdict: "blocked", target_name: "srv-alpha" }],
      total_probes: 2,
      truncated: true,
      ui_page_available: true,
      servers: [{ name: "srv-alpha", transport: "stdio" }]
    };
    state.tabData.verifyFix = {
      project: "/workspace/au-w7",
      closed: true,
      verified_fixed: true,
      rule_id: "CWE-89",
      file: "src/db.rs",
      finding_id: "F-9"
    };

    selectTab("audits", { skipRender: true });
    renderAudits();
    updateTabCounts();
    assertEq(document.getElementById("tab-count-audits").textContent, "5", "tab count sums verifyFix(1) + total_findings(2) + total_probes(2)");

    const rerunBtn = document.getElementById("au-vf-rerun-gate-btn");
    const gateJump = document.querySelector("#au-results .au-gate-jump");
    assertTrue(Boolean(rerunBtn && !rerunBtn.disabled), "#au-vf-rerun-gate-btn active when closed === true");
    assertTrue(Boolean(gateJump), ".au-gate-jump present when closed === true");

    document.getElementById("au-da-md-toggle-btn").click();
    assertTrue(Boolean(document.getElementById("au-da-md-viewer")) && document.getElementById("au-da-md-viewer").textContent.includes("Domain Audit Report"), "markdown_report viewer toggles on");
    document.getElementById("au-da-md-toggle-btn").click();
    assertTrue(!document.getElementById("au-da-md-viewer"), "markdown_report viewer toggles back to table");

    window.__rpcResponder = (msg) => {
      if (msg.method === "tools/call" && msg.params.name === "appsec_ui_findings_page") {
        const k = msg.params.arguments.kind;
        if (k === "domain_audit") {
          return { result: { structuredContent: { cached: true, kind: "domain_audit", total: 2, has_more: false, items: [{ id: "DA-2", status: "pass", domain: "iac_cicd", title: "CI pinned" }] } } };
        }
        if (k === "redteam") {
          return { result: { structuredContent: { cached: true, kind: "redteam", total: 2, has_more: false, items: [{ id: "RT-2", verdict: "vulnerable", target_name: "srv-alpha" }] } } };
        }
      }
      return { result: {} };
    };

    await loadAuditKindPage("domain_audit");
    await loadAuditKindPage("redteam");
    assertEq(state.tabData.domainAudit.findings.length, 2, "domain_audit paged item merged");
    assertEq(state.tabData.domainAudit.truncated, false, "domain_audit truncated cleared when has_more=false");
    assertEq(state.tabData.redteam.probes.length, 2, "redteam paged item merged");
    assertEq(state.tabData.redteam.truncated, false, "redteam truncated cleared when has_more=false");

    window.__resetPostedRpc();
    document.getElementById("au-probe-toggle-btn").click();
    assertTrue(Boolean(document.getElementById("au-probe-panel")), "#au-probe-panel opened");
    document.getElementById("au-probe-static-btn").click();
    await flushMicrotasks();
    const rtCall = window.__postedRpc.find((m) => m.method === "tools/call" && m.params.name === "appsec_redteam");
    assertTrue(Boolean(rtCall), "static redteam call emitted");
    assertEq(rtCall.params.arguments.probe_live, false, "static run keeps probe_live=false");
    assertEq(rtCall.params.arguments.target_servers, ["srv-alpha"], "static run passes selected target_servers");
  });

  await test("Portfolio (100%, 0) corner cluster (1 cluster node for 25 repos), toServerPortfolioSort, and #port-sbom-panel", () => {
    resetHarnessState();
    assertEq(toServerPortfolioSort("risk_asc"), "risk_desc", "risk_asc mapped to schema enum");
    assertEq(toServerPortfolioSort("open_asc"), "open_desc", "open_asc mapped to schema enum");
    assertEq(toServerPortfolioSort("asvs_desc"), "asvs_asc", "asvs_desc mapped to schema enum");
    assertEq(toServerPortfolioSort("name_desc"), "name_asc", "name_desc mapped to schema enum");
    assertEq(toServerPortfolioSort("gate_desc"), "risk_desc", "gate_desc mapped to risk_desc");

    const clean25 = [];
    for (let i = 0; i < 25; i++) {
      clean25.push({
        name: "clean-svc-" + String(i + 1).padStart(2, "0"),
        path: "/workspace/clean-svc-" + (i + 1),
        open_findings: 0,
        risk_score: 0,
        risk_level: "low",
        asvs_readiness_pct: 100,
        gate_decision: "passed"
      });
    }
    const cornerHtml = renderPortfolioScatterSvg(clean25);
    const scratch = document.createElement("div");
    scratch.innerHTML = cornerHtml;
    const allDots = scratch.querySelectorAll("g.port-scatter-dot");
    const clDots = scratch.querySelectorAll("g.port-scatter-dot.cluster-badge-dot");
    assertEq(allDots.length, 1, "25 repos at (100%, 0) collapse into 1 dot group");
    assertEq(clDots.length, 1, "single corner node is .cluster-badge-dot");
    assertEq(clDots[0].querySelector(".cluster-badge-label").textContent.trim(), "25", "cluster badge shows 25");
    const pills = scratch.querySelectorAll(".cluster-legend .port-scatter-legend-pill");
    assertEq(pills.length, 25, "cluster legend lists all 25 repos");
    assertTrue(pills[0].textContent.trim().startsWith("1.") && pills[24].textContent.trim().startsWith("25."), "cluster pills numbered sequentially 1..25");
    for (const txtEl of clDots[0].querySelectorAll("text")) {
      const tx = Number(txtEl.getAttribute("x"));
      assertTrue(Number.isFinite(tx) && tx >= 292, "cluster label stays inside right quadrant (x=" + tx + ")");
    }

    state.tabData.portfolio = {
      projects: [
        { name: "api-gw", path: "/workspace/api-gw", risk_score: 70, asvs_readiness_pct: 60, gate_decision: "blocked", licenses: ["GPL-3.0"], cves: ["CVE-2024-1111"] },
        { name: "web-ui", path: "/workspace/web-ui", risk_score: 12, asvs_readiness_pct: 95, gate_decision: "passed", licenses: ["MIT"] }
      ],
      denied_license_components: [
        { name: "readline-ext", version: "1.2.0", ecosystem: "npm", purl: "pkg:npm/readline-ext@1.2.0", license: "GPL-3.0", project_name: "api-gw" }
      ],
      cross_repo_sbom_matches: [
        { package: "openssl", versions: ["3.0.1"], ecosystem: "deb", cves: ["CVE-2024-1111"], project_names: ["api-gw"] }
      ]
    };
    selectTab("portfolio", { skipRender: true });
    renderPortfolio();

    const sbomPanel = document.getElementById("port-sbom-panel");
    assertTrue(Boolean(sbomPanel), "#port-sbom-panel rendered");
    assertTrue(sbomPanel.textContent.includes("readline-ext") && sbomPanel.textContent.includes("GPL-3.0") && sbomPanel.textContent.includes("openssl"), "SBOM panel renders denied license and cross-repo SBOM rows");

    const sbomSearch = document.getElementById("port-sbom-search");
    sbomSearch.value = "openssl";
    sbomSearch.dispatchEvent(new Event("input", { bubbles: true }));
    sbomSearch.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
    assertTrue(!sbomPanel.textContent.includes("readline-ext") && sbomPanel.textContent.includes("openssl"), "#port-sbom-search filters SBOM panel rows");

    const sbomSearchReset = document.getElementById("port-sbom-search");
    sbomSearchReset.value = "";
    sbomSearchReset.dispatchEvent(new Event("input", { bubbles: true }));
    sbomSearchReset.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
    const licBtn = sbomPanel.querySelector(".port-sbom-lic-btn");
    assertTrue(Boolean(licBtn), ".port-sbom-lic-btn rendered");
    licBtn.click();
    assertEq(state.portfolioFilter.denyLicense, "GPL-3.0", "clicking denied license pill sets pf.denyLicense");
  });

  await test("Header #pinned-ctx-slot/#ai-threads-slot popovers, domain_audit findings+summary parity, and warnings surfacing work cleanly", () => {
    resetHarnessState();
    state.projectPath = "/workspace/hdr-w7";
    state.pinnedContext = [
      { key: "finding:H-1", kind: "finding", label: "sqli.1", text: "Fix H-1" },
      { key: "cw:V2.1", kind: "crosswalk", label: "V2.1", text: "Fix V2.1" }
    ];
    updatePinnedCtxSlot();
    const pinnedSlot = document.getElementById("pinned-ctx-slot");
    assertTrue(!pinnedSlot.classList.contains("hidden") && pinnedSlot.textContent.includes("Pinned (2)"), "#pinned-ctx-slot shows Pinned (2)");
    assertTrue(Boolean(document.getElementById("pinned-ctx-menu")), "#pinned-ctx-menu interactive popover rendered");

    state.aiConversations = [
      { id: "conv-1", label: "Triage Thread", messageCount: 2 },
      { id: "conv-2", label: "Fix Verify", messageCount: 1 }
    ];
    state.activeAiConversationId = "conv-1";
    updateAiThreadsSlot();
    const threadsSlot = document.getElementById("ai-threads-slot");
    assertTrue(!threadsSlot.classList.contains("hidden") && Boolean(document.getElementById("ai-threads-menu")), "#ai-threads-slot and #ai-threads-menu rendered");

    applyToolResult({
      structuredContent: {
        project: "/workspace/hdr-w7",
        findings_count: 2,
        findings: [
          { id: "DA-F1", rule_id: "mcp.wild", status: "fail", domain: "ai_mcp", title: "Wildcard tool" }
        ],
        summary: { ai_mcp_configs: 2, iac_cicd_files: 3, skipped_or_unreadable: 1 },
        warnings: ["Partial sandbox note"]
      }
    });
    assertTrue(Boolean(state.tabData.domainAudit), "domain_audit auto-detected from findings + summary.ai_mcp_configs");
    assertEq(state.tabData.domainAudit.summary.iac_cicd_files, 3, "domain_audit summary preserved");
    assertTrue(document.getElementById("banner").textContent.includes("Partial sandbox note"), "engine warnings surfaced in banner");
  });

  } catch (fatalErr) {
    recordFail("Test runner fatal", fatalErr);
  } finally {
    results.ok = results.failed === 0 && results.passed > 0;
    document.getElementById("js-test-results").textContent = JSON.stringify(results);
  }
  })();
"""


class ResultsExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self._in_results = False
        self.chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "pre" and dict(attrs).get("id") == "js-test-results":
            self._in_results = True

    def handle_endtag(self, tag: str) -> None:
        if tag == "pre" and self._in_results:
            self._in_results = False

    def handle_data(self, data: str) -> None:
        if self._in_results:
            self.chunks.append(data)


def find_browser() -> str | None:
    for env_key in ("APPSEC_CHROMIUM_BIN", "CHROMIUM_BIN", "CHROME_BIN"):
        override = os.environ.get(env_key, "").strip()
        if override:
            found = shutil.which(override) or (override if os.access(override, os.X_OK) else None)
            if found:
                return found

    for name in BROWSER_CANDIDATES:
        found = shutil.which(name)
        if found:
            return found

    for path in BROWSER_ABS_FALLBACKS:
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return None


def load_cockpit_assets(cockpit_dir: pathlib.Path) -> tuple[str, str, list[tuple[str, str]]]:
    build_rs = cockpit_dir.parent.parent.parent / "build.rs"
    if build_rs.is_file():
        rs_text = build_rs.read_text(encoding="utf-8")
        m = re.search(r"const\s+JS_MODULES:\s*&\[&str\]\s*=\s*&\[(.*?)\];", rs_text, re.DOTALL)
        if not m:
            raise AssertionError("Unable to parse JS_MODULES from build.rs")
        rs_modules = tuple(
            p.removeprefix("src/mcp/cockpit/")
            for p in re.findall(r'"([^"]+)"', m.group(1))
        )
        if rs_modules != JS_MODULES:
            raise AssertionError(
                f"cockpit_js_tests.py JS_MODULES {JS_MODULES} != build.rs {rs_modules}"
            )

    shell_src = (cockpit_dir / "shell.html").read_text(encoding="utf-8")
    if "__APPSEC_VERSION__" not in shell_src:
        raise AssertionError("shell.html missing __APPSEC_VERSION__ placeholder")
    if "/* __COCKPIT_CSS__ */" not in shell_src or "/* __COCKPIT_JS__ */" not in shell_src:
        raise AssertionError("shell.html missing CSS/JS template markers")

    shell_ids = set(re.findall(r"""id=["']([^"']+)["']""", shell_src))
    stub_ids = set(re.findall(r"""id=["']([^"']+)["']""", HARNESS_STUB_DOM))
    missing_ids = sorted(shell_ids - stub_ids)
    if missing_ids:
        raise AssertionError(
            f"HARNESS_STUB_DOM missing shell.html IDs: {missing_ids}"
        )

    css_src = (cockpit_dir / "styles.css").read_text(encoding="utf-8")
    if "</style>" in css_src.lower() or "</script" in css_src.lower():
        raise AssertionError("styles.css must not contain `</style>` or `</script`")

    modules: list[tuple[str, str]] = []
    for rel in JS_MODULES:
        src = (cockpit_dir / rel).read_text(encoding="utf-8")
        if re.search(r"</script[\s>]", src, re.IGNORECASE) or src.lower().rstrip().endswith("</script"):
            raise AssertionError(f"{rel} must not contain `</script`")
        modules.append((rel, src))

    assembled = (
        shell_src
        .replace("/* __COCKPIT_CSS__ */", css_src)
        .replace("/* __COCKPIT_JS__ */", "\n\n".join(src for _, src in modules))
        .replace("__APPSEC_VERSION__", "test")
    )
    assembled_lc = assembled.lower()
    for forbidden in ("http://", "https://", "word-break: break-word", "word-break: break-all", "__appsec_version__"):
        if forbidden in assembled_lc:
            raise AssertionError(f"Assembled cockpit HTML contains forbidden token `{forbidden}`")
    if len(re.findall(r"<script\b", assembled_lc)) != 1 or len(re.findall(r"</script\s*>", assembled_lc)) != 1:
        raise AssertionError("Assembled cockpit HTML must contain exactly one <script>...</script> block")

    return shell_src, css_src, modules


def build_harness_html(css_src: str, js_modules: list[tuple[str, str]]) -> str:
    joined_js = "\n\n".join(f"// === {rel} ===\n{src}" for rel, src in js_modules)
    return (
        "<!DOCTYPE html>\n"
        "<html lang=\"en\">\n"
        "<head><meta charset=\"utf-8\" /><title>AppSec Cockpit JS Unit Tests</title>\n"
        f"<style>\n{css_src}\n</style>\n"
        "</head>\n"
        "<body>\n"
        f"{HARNESS_STUB_DOM}\n"
        "<script>\n"
        "window.__cockpitJsFatal = null;\n"
        "window.__postedRpc = [];\n"
        "window.__rpcResponder = null;\n"
        "window.__resetPostedRpc = function() { window.__postedRpc.length = 0; };\n"
        "(function() {\n"
        "  var origPost = window.postMessage.bind(window);\n"
        "  window.postMessage = function(msg, targetOrigin, transfer) {\n"
        "    if (msg && typeof msg === 'object' && msg.jsonrpc === '2.0') {\n"
        "      window.__postedRpc.push(msg);\n"
        "      if (typeof window.__rpcResponder === 'function' && msg.id !== undefined && msg.method) {\n"
        "        try {\n"
        "          var reply = window.__rpcResponder(msg);\n"
        "          if (reply && typeof reply === 'object') {\n"
        "            var payload = Object.assign({ jsonrpc: '2.0', id: msg.id }, reply);\n"
        "            queueMicrotask(function() {\n"
        "              window.dispatchEvent(new MessageEvent('message', { data: payload, source: window }));\n"
        "            });\n"
        "          }\n"
        "        } catch (err) {\n"
        "          var errPayload = { jsonrpc: '2.0', id: msg.id, error: { code: -32000, message: String(err && err.message ? err.message : err) } };\n"
        "          queueMicrotask(function() {\n"
        "            window.dispatchEvent(new MessageEvent('message', { data: errPayload, source: window }));\n"
        "          });\n"
        "        }\n"
        "      }\n"
        "    }\n"
        "    return origPost(msg, targetOrigin || '*', transfer);\n"
        "  };\n"
        "})();\n"
        "window.addEventListener('error', function(ev) {\n"
        "  window.__cockpitJsFatal = (ev && ev.message) || 'Unknown script error';\n"
        "  var out = document.getElementById('js-test-results');\n"
        "  if (out && !out.textContent) {\n"
        "    out.textContent = JSON.stringify({ ok: false, passed: 0, failed: 1, cases: [], errors: [window.__cockpitJsFatal] });\n"
        "  }\n"
        "});\n"
        "</script>\n"
        "<script>\n"
        "(function() {\n"
        "  \"use strict\";\n"
        f"{joined_js}\n\n"
        f"{JS_TEST_SUITE}\n"
        "})();\n"
        "</script>\n"
        "</body>\n"
        "</html>\n"
    )


def run_chromium_harness(browser: str, html_doc: str) -> dict:
    with tempfile.TemporaryDirectory(prefix="cockpit-js-test-") as tmpdir:
        tmp_path = pathlib.Path(tmpdir)
        html_path = tmp_path / "harness.html"
        profile_dir = tmp_path / "chrome-profile"
        profile_dir.mkdir(parents=True, exist_ok=True)
        html_path.write_text(html_doc, encoding="utf-8")

        base_flags = [
            "--disable-gpu",
            "--no-sandbox",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-extensions",
            f"--user-data-dir={profile_dir}",
            "--virtual-time-budget=250",
            "--dump-dom",
            html_path.as_uri(),
        ]
        proc = subprocess.run(
            [browser, "--headless=new", *base_flags],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0 and "js-test-results" not in proc.stdout:
            proc = subprocess.run(
                [browser, "--headless", *base_flags],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        if proc.returncode != 0:
            raise RuntimeError(
                f"{browser} exited with {proc.returncode}: {proc.stderr.strip() or proc.stdout.strip()}"
            )

        parser = ResultsExtractor()
        parser.feed(proc.stdout)
        raw_json = "".join(parser.chunks).strip()
        if not raw_json:
            raise RuntimeError(
                f"Headless browser did not populate #js-test-results. stderr={proc.stderr.strip()}"
            )
        return json.loads(raw_json)


def run_assembled_shell_smoke(browser: str, shell_src: str, css_src: str, js_modules: list[tuple[str, str]]) -> None:
    joined_js = "\n\n".join(src for _, src in js_modules)
    probe = (
        "<script>\n"
        "window.__shellFatal = null;\n"
        "window.addEventListener('error', function(e) { window.__shellFatal = (e && e.message) || 'err'; });\n"
        "</script>\n"
        "</head>"
    )
    assert "</head>" in shell_src and "</body>" in shell_src
    smoke_template = (
        shell_src
        .replace("</head>", probe, 1)
        .replace(
            "</body>",
            "<pre id=\"shell-smoke\"></pre>\n"
            "<script>document.getElementById('shell-smoke').textContent = JSON.stringify({fatal: window.__shellFatal, tabs: document.querySelectorAll('#tabs .tab').length, lists: document.querySelectorAll('datalist').length});</script>\n"
            "</body>",
            1,
        )
    )
    smoke_doc = (
        smoke_template
        .replace("/* __COCKPIT_CSS__ */", css_src)
        .replace("/* __COCKPIT_JS__ */", joined_js)
        .replace("__APPSEC_VERSION__", "0.1.1-test")
    )
    with tempfile.TemporaryDirectory(prefix="cockpit-shell-smoke-") as tmpdir:
        tmp_path = pathlib.Path(tmpdir)
        html_path = tmp_path / "shell-smoke.html"
        profile_dir = tmp_path / "chrome-profile"
        profile_dir.mkdir(parents=True, exist_ok=True)
        html_path.write_text(smoke_doc, encoding="utf-8")
        base_flags = [
            "--disable-gpu",
            "--no-sandbox",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-extensions",
            f"--user-data-dir={profile_dir}",
            "--virtual-time-budget=250",
            "--dump-dom",
            html_path.as_uri(),
        ]
        proc = subprocess.run(
            [browser, "--headless=new", *base_flags],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0 and "shell-smoke" not in proc.stdout:
            proc = subprocess.run(
                [browser, "--headless", *base_flags],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        if proc.returncode != 0:
            raise RuntimeError(f"shell.html smoke exited {proc.returncode}: {proc.stderr.strip()}")
        m = re.search(r'<pre id="shell-smoke">(.*?)</pre>', proc.stdout, re.DOTALL)
        if not m:
            raise AssertionError("Assembled shell.html smoke did not render #shell-smoke")
        info = json.loads(m.group(1))
        if info.get("fatal") is not None or info.get("tabs") != 6 or info.get("lists") != 3:
            raise AssertionError(f"Assembled shell.html boot smoke failed: {info}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run zero-Node JS unit & integration tests for all AppSec Cockpit JS modules via headless Chromium."
    )
    parser.add_argument(
        "--require-browser",
        action="store_true",
        help="Fail instead of skipping if Chromium/Chrome is unavailable.",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Print each individual JS test case result.",
    )
    args = parser.parse_args(argv)

    browser = find_browser()
    if not browser:
        msg = "Headless Chromium/Chrome not found"
        if args.require_browser:
            print(f"[ERROR] {msg} (--require-browser is set).", file=sys.stderr)
            return 1
        print(f"[SKIP] {msg}; skipping AppSec Cockpit JS unit tests.")
        return 0

    plugin_root = pathlib.Path(__file__).resolve().parent.parent
    cockpit_dir = plugin_root / "src" / "mcp" / "cockpit"
    shell_src, css_src, js_modules = load_cockpit_assets(cockpit_dir)

    run_assembled_shell_smoke(browser, shell_src, css_src, js_modules)

    html_doc = build_harness_html(css_src, js_modules)
    report = run_chromium_harness(browser, html_doc)

    if args.verbose or not report.get("ok"):
        for case in report.get("cases", []):
            status = "PASS" if case.get("ok") else "FAIL"
            detail = f" - {case['error']}" if case.get("error") else ""
            print(f"[{status}] {case.get('name')}{detail}")

    if not report.get("ok") or report.get("failed", 1) != 0:
        for err in report.get("errors", []):
            print(f"ERROR: {err}", file=sys.stderr)
        print(
            f"cockpit_js_tests: FAILED ({report.get('passed', 0)} passed, {report.get('failed', 0)} failed)",
            file=sys.stderr,
        )
        return 1

    print(
        f"cockpit_js_tests: OK ({report['passed']} suites passed across {len(js_modules)} modules via {os.path.basename(browser)})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
