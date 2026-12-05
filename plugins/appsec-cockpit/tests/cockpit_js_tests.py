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

def extract_shell_body_markup(shell_src: str) -> str:
    body_m = re.search(
        r"<body>\s*(.*?)\s*<script>",
        shell_src,
        re.DOTALL | re.IGNORECASE,
    )
    if not body_m:
        raise AssertionError("Unable to extract <body>...<script> markup from shell.html")
    body_markup = body_m.group(1).replace("__APPSEC_VERSION__", "test").strip()
    return f"{body_markup}\n<pre id=\"js-test-results\"></pre>"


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
    state.hostOrigin = "";
    if (state.appliedHostVars instanceof Set) state.appliedHostVars.clear();
    if (state._cancelledHostReqIds instanceof Set) state._cancelledHostReqIds.clear();
    if (state._hostToolRuns instanceof Map) state._hostToolRuns.clear();
    state.laneSeq = createSafeMap();
    state.hostInputsByTool = createSafeMap();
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
    state._gatePolicyLoadedFromPrefs = false;
    state._hydratedGatePolicyRef = null;
    state.gatePolicy = createDefaultGatePolicy();
    state.threatIntelUi = createDefaultThreatIntelUi();
    state.ovCiOpen = false;
    state.ovCiPlatform = "github";
    state.ovCiFailOn = "high";
    state.reportBarOpen = false;
    state.uiPrefs = { drawerWidth: 400 };
    state.savedPresets = DEFAULT_SAVED_PRESETS.map(clonePreset);
    state.historySnapshots = [];
    state.historyArtifacts = { baselines: [], vex_docs: [], git_refs: [], artifacts: [] };
    populateHistoryDatalists();
    state.staleTabs = createSafeMap();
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
    if (typeof renderSarifExportBar === "function") renderSarifExportBar();
    if (typeof renderReportExportBar === "function") renderReportExportBar();
    state._lastJsonCrosswalk = null;
    state.remediationByFindingId = createSafeMap();
    state.crosswalkVersions = createSafeMap();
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

    const progEl = document.getElementById("loading-progress-note");
    window.dispatchEvent(new MessageEvent("message", {
      data: { jsonrpc: "2.0", method: "notifications/progress", params: { message: "Idle spoof", progress: 1, total: 2, progressToken: "tok-idle" } },
      source: window
    }));
    assertTrue(progEl.classList.contains("hidden") && progEl.textContent === "", "idle notifications/progress ignored");

    beginHostToolRun({ requestId: "req-prog", toolName: "appsec_scan", progressToken: "tok-active" });
    window.dispatchEvent(new MessageEvent("message", {
      data: { jsonrpc: "2.0", method: "notifications/progress", params: { message: "Wrong token", progress: 1, total: 2, progressToken: "tok-other" } },
      source: window
    }));
    assertTrue(progEl.classList.contains("hidden") && progEl.textContent === "", "mismatched progressToken ignored");

    window.dispatchEvent(new MessageEvent("message", {
      data: { jsonrpc: "2.0", method: "notifications/progress", params: { message: "Scanning AST", progress: 2, total: 5, progressToken: "tok-active" } },
      source: window
    }));
    assertTrue(!progEl.classList.contains("hidden") && progEl.textContent.includes("Scanning AST") && progEl.textContent.includes("40%"), "progress note updated for matching active token");
    window.dispatchEvent(new MessageEvent("message", {
      data: { jsonrpc: "2.0", method: "notifications/progress", params: null },
      source: window
    }));
    assertTrue(progEl.classList.contains("hidden"), "progress note hidden on clear");
    endHostToolRun({ requestId: "req-prog" });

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

    const tableBefore = document.querySelector("#cw-results table.crosswalk-table");
    const tbodyBefore = document.querySelector("#cw-results tbody");
    const rowsBefore = Array.from(document.querySelectorAll("#cw-results tbody tr.cw-ctrl-row"));
    assertEq(rowsBefore.length, 600, "all 600 crosswalk rows rendered");
    const row250 = rowsBefore[250];
    row250.click();

    const tableAfter = document.querySelector("#cw-results table.crosswalk-table");
    const tbodyAfter = document.querySelector("#cw-results tbody");
    const rowsAfter = document.querySelectorAll("#cw-results tbody tr.cw-ctrl-row");
    assertEq(rowsAfter.length, 600, "row count preserved");
    assertTrue(tableAfter === tableBefore && tbodyAfter === tbodyBefore, "table and tbody DOM nodes preserved in-place");
    assertTrue(rowsBefore.every((r, idx) => rowsAfter[idx] === r), "all 600 row DOM nodes preserved in-place");
    assertEq(row250.getAttribute("aria-expanded"), "true", "row aria-expanded toggled to true");
    assertTrue(!row250.querySelector(".cw-expand-slot").classList.contains("hidden"), ".cw-expand-slot revealed in-place");

    row250.click();
    assertEq(row250.getAttribute("aria-expanded"), "false", "row aria-expanded toggled back to false");
    assertTrue(row250.querySelector(".cw-expand-slot").classList.contains("hidden"), ".cw-expand-slot collapsed in-place");
    assertTrue(rowsBefore.every((r, idx) => document.querySelectorAll("#cw-results tbody tr.cw-ctrl-row")[idx] === r), "all 600 row DOM nodes preserved on collapse");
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

  await test("#controls exposes all 9 shell.html data-tool buttons and toggles busy-lock state", () => {
    resetHarnessState();
    const btns = Array.from(document.querySelectorAll("#controls button[data-tool]"));
    const tools = btns.map((b) => b.getAttribute("data-tool"));
    assertEq(
      tools,
      [
        "appsec_scan",
        "appsec_gate",
        "appsec_domain_audit",
        "appsec_redteam",
        "appsec_crosswalk",
        "appsec_portfolio",
        "appsec_status",
        "appsec_ensure_engine",
        "appsec_sarif"
      ],
      "#controls exposes all 9 data-tool buttons from shell.html"
    );
    assertTrue(Boolean(document.getElementById("tool-diff-scan-btn") && document.getElementById("tool-export-report-btn")), "#controls exposes Diff Scan and Export Report buttons");
    assertTrue(btns.every((b) => b.classList.contains("busy-lock")), "all #controls tool buttons carry .busy-lock");
    setBusy(1);
    assertTrue(btns.every((b) => b.disabled), "setBusy(1) disables all #controls tool buttons");
    setBusy(-1);
    assertTrue(btns.every((b) => !b.disabled), "setBusy(-1) re-enables all #controls tool buttons");
  });

  await test("DOM XSS payloads are escaped across all modules, executive HTML report, and markdown tables", () => {
    resetHarnessState();
    window.__xssTriggered = false;
    const xssImg = "<img src=x onerror=\"window.__xssTriggered=true\">";
    const xssSvg = "<svg class=\"xss-injected\" onload=\"window.__xssTriggered=true\"><text data-tip=\"t\">tip</text></svg>";
    const xssCloseTa = "</textarea><scr" + "ipt>window.__xssTriggered=true</scr" + "ipt>";
    const xssAttrBreak = "' onmouseover=\"window.__xssTriggered=true\" data-x='";
    const xssJsUri = "javascript:window.__xssTriggered=true";
    const xssDataUri = "data:text/html,<scr" + "ipt>window.__xssTriggered=true</scr" + "ipt>";

    const assertNoUnsafeDom = (container, label) => {
      assertTrue(window.__xssTriggered === false, label + ": no XSS execution");
      const bad = container.querySelectorAll("img, script, iframe, object, embed, svg.xss-injected, [onerror], [onload], [onmouseover], [onfocus], a[href^='javascript:'], a[href^='data:']");
      assertEq(bad.length, 0, label + ": no injected unsafe elements, event attrs, or javascript:/data: links");
    };

    // 1. findings.js: findings table, detail drawer, and tampered pagerHtml counters
    state.projectPath = "/workspace/xss-repo-" + xssAttrBreak;
    state.stateDir = "/tmp/state-" + xssAttrBreak;
    state.tabData.scan = {
      project: state.projectPath,
      total_findings: xssImg,
      findings_count: 1,
      truncated: true,
      ui_page_available: true,
      findings: []
    };
    state.findingsView.pageResult = {
      cached: true,
      kind: "findings",
      offset: 0,
      limit: 50,
      total: xssImg,
      filtered_total: xssSvg,
      has_more: false,
      items: [
        {
          id: "XSS-1",
          rule_id: "xss." + xssImg + xssAttrBreak,
          severity: "high",
          title: "Title " + xssSvg,
          message: "Msg " + xssCloseTa,
          claim: "Claim " + xssImg,
          file: xssJsUri + "/src/" + xssImg + ".js",
          line: 12,
          source_tool: "tool" + xssSvg,
          status: "open" + xssImg,
          evidence: "Ev " + xssDataUri,
          remediation_draft: "Rem " + xssImg,
          tags: ["CWE-79-" + xssSvg],
          vex: { state: "under_investigation-" + xssImg }
        }
      ]
    };
    state.findingsView.selectedId = "XSS-1";
    state.findingsView.search = xssImg;
    state.findingsView._vexDraft = {
      open: true,
      scope: "drawer",
      format: "openvex",
      justification: "vulnerable_code_not_in_execute_path",
      items: []
    };
    selectTab("findings", { skipRender: true });
    renderFindings();

    const findEl = document.getElementById("tab-findings");
    assertNoUnsafeDom(findEl, "findings table + drawer + pagerHtml");
    const pagerTxt = findEl.querySelector(".pager").textContent;
    assertTrue(pagerTxt.includes("onerror") && pagerTxt.includes("onload"), "pagerHtml renders tampered counters as escaped text");
    assertTrue(findEl.querySelector("aside.detail-drawer").textContent.includes("Claim <img"), "finding drawer escapes claim HTML");

    // 1b. findings.js secret_receipts table + drawer
    state.findingsView.kind = "secret_receipts";
    state.findingsView.pageResult = null;
    state.findingsView.selectedId = null;
    state.tabData.scan = {
      project: state.projectPath,
      findings_count: 0,
      total_findings: 0,
      findings: [],
      secret_audit: {
        receipts_count: 1,
        receipts: [
          {
            id: "SR-XSS",
            path: ".env." + xssImg,
            line: 7,
            key_name: "KEY_" + xssSvg + xssAttrBreak,
            detector: "det_" + xssImg,
            sha256_prefix_8: "abc" + xssCloseTa,
            redacted_match: "match_" + xssSvg,
            title: "Secret " + xssImg,
            git_tracked: true
          }
        ]
      }
    };
    renderFindings();
    const secRow = findEl.querySelector("tbody tr[data-fid]");
    state.findingsView.selectedId = secRow.getAttribute("data-fid");
    renderFindings();
    assertNoUnsafeDom(findEl, "secret_receipts table + drawer");
    assertTrue(findEl.querySelector("aside.detail-drawer").textContent.includes("KEY_<svg"), "secret drawer escapes key_name");

    // 2. audits.js: verifyFix, domainAudit (table + expanded + markdown_report), redteam (table + expanded + probe panel)
    state.tabData.verifyFix = {
      project: state.projectPath,
      closed: false,
      rule_id: "rule_" + xssImg,
      file: "src/" + xssSvg + ".rs",
      finding_id: "VF-" + xssImg,
      verdict: "open-" + xssSvg,
      target: "pr:" + xssAttrBreak,
      message: "Verify msg " + xssCloseTa,
      checks: [{ kind: "taint-" + xssImg, target: "t-" + xssSvg, reason: "Reason " + xssImg, passed: false }]
    };
    state.tabData.domainAudit = {
      project: state.projectPath,
      mode: "all-" + xssImg,
      markdown_report: "# Heading " + xssImg + "\n\n| Col " + xssAttrBreak + " | Link |\n|---|---|\n| " + xssSvg + " | [bad](" + xssJsUri + ") [bad2](" + xssDataUri + ") |\n\n- Bullet " + xssSvg,
      summary: { ai_mcp_configs: ["mcp-" + xssImg + ".json"], iac_cicd_files: ["ci-" + xssSvg + ".yml"] },
      checks: [
        {
          id: "DA-XSS",
          rule_id: "da." + xssImg,
          domain: "ai_mcp-" + xssSvg,
          status: "fail",
          title: "DA Title " + xssSvg,
          file: "cfg/" + xssImg,
          evidence: "DA Ev " + xssCloseTa,
          remediation_draft: "DA Rem " + xssImg,
          cwe: "CWE-" + xssSvg
        }
      ]
    };
    state.tabData.redteam = {
      project: state.projectPath,
      sandbox_mode: "static-" + xssImg,
      sandbox_note: "Note " + xssSvg,
      servers: [{ name: "srv-" + xssImg, transport: "stdio-" + xssSvg }],
      probes: [
        {
          probe_id: "RT-" + xssImg,
          verdict: "vulnerable-" + xssSvg,
          target_name: "srv-" + xssImg,
          family: "fam-" + xssSvg,
          detail: "RT Detail " + xssImg,
          redacted_payload: "Payload " + xssCloseTa,
          redacted_response: "Resp " + xssSvg
        }
      ]
    };
    state.auditFilter.expanded = new Set(["da:0", "rt:0"]);
    state.auditFilter.probeOpen = true;
    selectTab("audits", { skipRender: true });
    renderAudits();
    const auEl = document.getElementById("tab-audits");
    assertNoUnsafeDom(auEl, "audits table + expanded + probe panel");
    const daMdBtn = document.getElementById("au-da-md-toggle-btn");
    if (daMdBtn) daMdBtn.click();
    assertNoUnsafeDom(auEl, "audits markdown_report viewer + markdown table");

    // 3. remediation.js & diff.js: diff (unified + split headers), regression checks, DSSE + inspect banner
    const xssDiff = "--- a/src/" + xssImg + xssAttrBreak + ".ts\n+++ b/src/" + xssSvg + ".ts\n@@ -1,1 +1,1 @@\n-" + xssImg + "\n+" + xssSvg + "\n";
    state.tabData.remediation = {
      finding_id: "REM-" + xssImg,
      target_file: "src/" + xssSvg + ".ts",
      patch_id: "P-" + xssImg,
      rule_id: "R-" + xssSvg,
      status: "ok-" + xssImg,
      sandbox_verified: true,
      out: "/tmp/" + xssImg + ".json",
      patch_diff: xssDiff,
      regression_checks: [{ name: "chk-" + xssImg, kind: "unit-" + xssSvg, detail: "det-" + xssCloseTa, passed: true }],
      verification_plan: ["Step " + xssImg, { step: "ObjStep " + xssSvg }],
      rationale: "Why " + xssImg,
      rollback_hint: "Undo " + xssSvg,
      closure_attestation: {
        verification: "failed-" + xssImg,
        payloadType: "type-" + xssSvg,
        signatures: [{ keyid: "key-" + xssImg, sig: "sig" }]
      }
    };
    selectTab("remediation", { skipRender: true });
    renderRemediation();
    const remEl = document.getElementById("tab-remediation");
    assertNoUnsafeDom(remEl, "remediation tab + diff + DSSE");
    const verDsseBtn = document.getElementById("rem-verify-dsse-btn");
    if (verDsseBtn) verDsseBtn.click();
    assertNoUnsafeDom(remEl, "remediation DSSE check banner");
    const diffSplitContainer = document.createElement("div");
    diffSplitContainer.innerHTML = renderUnifiedDiff(xssDiff, "src/" + xssAttrBreak + ".ts", { viewMode: "split", wrapLines: false });
    assertNoUnsafeDom(diffSplitContainer, "diff.js split headers");

    // 4. overview.js: status/gate/scan/threatModel/ciInit/historySnapshots
    state.tabData.status = {
      ok: true,
      engine_ready: true,
      infra_engine: { path: "/bin/engine-" + xssAttrBreak + xssImg, source: "env:" + xssSvg }
    };
    state.tabData.gate = {
      gate_passed: false,
      blocked: true,
      exit_code: 2,
      decision: "blocked-" + xssImg,
      violations: [{ id: "V-1", rule_id: "r." + xssAttrBreak, file: xssJsUri, message: "Gate " + xssSvg, severity: "critical" }]
    };
    state.tabData.threatModel = {
      ok: true,
      attack_surface_summary: { entrypoints: 2, routes: 2, unguarded_routes: 1 },
      stride_counts: { Tampering: 1 },
      top_threats: [{ title: "Threat " + xssAttrBreak + xssSvg, stride: "Tampering", severity: "high", cwe: ["CWE-89-" + xssImg], file: "src/" + xssAttrBreak }],
      threat_model_files: [{ path: ".appsec/tm-" + xssImg + ".json", format: "json" }]
    };
    state.tabData.ciInit = { ok: true, template: "name: Gate " + xssImg + "\n# " + xssCloseTa };
    state.ovCiOpen = true;
    state.historySnapshots = [
      { timestamp: "2026-01-01T00:00:00Z", total_findings: 5, critical: 1, high: 2 },
      { timestamp: "2026-01-02T00:00:00Z", total_findings: 3, critical: 0, high: 1 }
    ];
    selectTab("overview", { skipRender: true });
    renderOverview();
    assertNoUnsafeDom(document.getElementById("tab-overview"), "overview.js full render");

    // 5. crosswalk.js: controls, delta banner, expanded row
    state.tabData.crosswalk = {
      standard: "asvs_v5-" + xssAttrBreak,
      summary: { total_controls: 1, satisfied: 0, partial: 0, gap: 1, readiness_pct: 0 },
      delta: { new_gaps: ["GAP-" + xssImg], removed: ["REM-" + xssSvg] },
      controls: [
        {
          control_id: "V5.1-" + xssAttrBreak,
          framework: "asvs_v5",
          framework_title: "ASVS " + xssImg,
          status: "gap",
          status_reason: "Reason " + xssSvg,
          requirement: "Req " + xssCloseTa,
          open_finding_ids: ["F-" + xssImg],
          asvs_v5_ids: ["ASVS5-" + xssAttrBreak],
          cwe_ids: ["CWE-" + xssSvg]
        }
      ]
    };
    state.crosswalkFilter.expanded = new Set(["asvs_v5::V5.1-" + xssAttrBreak]);
    selectTab("crosswalk", { skipRender: true });
    renderCrosswalk();
    assertNoUnsafeDom(document.getElementById("tab-crosswalk"), "crosswalk.js table + delta + expanded");

    // 6. portfolio.js: projects, denied_license_components, SBOM matches, scatter/sparkline SVG
    state.tabData.portfolio = {
      projects_total: 2,
      projects: [
        { project_id: "p1-" + xssAttrBreak, name: "Repo " + xssImg, path: "/repos/" + xssSvg, open_findings: 4, critical: 2, asvs_readiness_pct: 40, risk_score: 80, top_rule: "r." + xssAttrBreak, denied_license_components: [{ name: "pkg-" + xssImg, license: "GPL-" + xssSvg }] },
        { project_id: "p2", name: "Repo2 " + xssSvg, path: "/repos/two", open_findings: 1, critical: 0, asvs_readiness_pct: 90, risk_score: 10 }
      ],
      cross_repo_sbom_matches: [{ package: "lib-" + xssImg, ecosystem: "npm-" + xssAttrBreak, cves: ["CVE-" + xssSvg], licenses: ["AGPL-" + xssImg], project_names: ["Repo " + xssSvg] }]
    };
    selectTab("portfolio", { skipRender: true });
    renderPortfolio();
    assertNoUnsafeDom(document.getElementById("tab-portfolio"), "portfolio.js table + scatter + sbom");

    // 7. core/palette.js, core/host_rpc.js, core/data_sync.js (SARIF/Report bars + buildExecutiveReport HTML), dom_utils.js markdown table
    state.savedPresets.push({ id: "custom:xss", name: "Preset " + xssImg + xssAttrBreak, severity: "all", triage: "all", search: "" });
    openCommandPalette();
    assertNoUnsafeDom(document.getElementById("cmd-palette"), "palette.js list");
    closeCommandPalette(false);

    state.pinnedContext = [{ key: "pin:" + xssAttrBreak, kind: "finding-" + xssImg, label: "Pin " + xssSvg, resourceName: "file-" + xssAttrBreak, text: xssCloseTa }];
    state.aiConversations = [{ id: "conv-" + xssAttrBreak, label: "Thread " + xssImg, startedAt: Date.now() }];
    updateMetaLine();
    assertNoUnsafeDom(document.getElementById("pinned-ctx-slot"), "host_rpc.js updatePinnedCtxSlot");
    assertNoUnsafeDom(document.getElementById("ai-threads-slot"), "host_rpc.js updateAiThreadsSlot");
    assertNoUnsafeDom(document.getElementById("meta-line"), "host_rpc.js updateMetaLine");

    state.lastSarifExport = { version: "2.1.0", runs: [{ results: [{ ruleId: "r." + xssImg, message: { text: xssSvg } }] }] };
    renderSarifExportBar();
    assertNoUnsafeDom(document.getElementById("sarif-export-bar"), "data_sync.js renderSarifExportBar");
    state.reportBarOpen = true;
    renderReportExportBar();
    assertNoUnsafeDom(document.getElementById("report-export-bar"), "data_sync.js renderReportExportBar");

    state.tabData.scan.truncated = true;
    const execHtml = buildExecutiveReport("html");
    const parsedDoc = new DOMParser().parseFromString(execHtml, "text/html");
    assertNoUnsafeDom(parsedDoc.body, "data_sync.js buildExecutiveReport(html)");

    const execMd = buildExecutiveReport("md");
    assertTrue(execMd.includes("## Executive Summary & Release Gate") && execMd.includes("Truncated Source Data"), "buildExecutiveReport(md) renders summary and truncation warning");

    const mdTableBox = document.createElement("div");
    mdTableBox.innerHTML = renderSafeMarkdown(
      "| Header " + xssAttrBreak + " | Target " + xssImg + " |\n|---|---|\n| " + xssSvg + " | " + xssDataUri + " |\n\n[link](" + xssJsUri + ")"
    );
    assertNoUnsafeDom(mdTableBox, "dom_utils.js renderSafeMarkdown table rawHeaders data-label + URI links");
  });

  // --- Wave 2 UI Core/Shell & Tab Regression Suites ---

  await test("Wave 2 core: diff.js ---/+++ inside hunks, dom_utils.js tabindex=-1 focus trap, palette.js Verify Fix & secret_receipts exclusion", async () => {
    resetHarnessState();
    const diffWithInlineDashes = [
      "diff --git a/src/a.txt b/src/a.txt",
      "--- a/src/a.txt",
      "+++ b/src/a.txt",
      "@@ -1,3 +1,3 @@",
      " keep",
      "--- old marker inside hunk",
      "+++ new marker inside hunk",
      " after",
      "diff --git a/src/empty-old.txt b/src/empty-new.txt",
      "rename from src/empty-old.txt",
      "rename to src/empty-new.txt"
    ].join("\n");
    const groups = parseUnifiedDiffGroups(diffWithInlineDashes, "fallback.txt");
    assertEq(groups.length, 2, "---/+++ inside hunk must NOT split file group; empty rename group preserved");
    assertEq(groups[0].path, "src/a.txt", "first group keeps original path");
    assertEq(groups[0].dels, 1, "inline --- counted as del");
    assertEq(groups[0].adds, 1, "inline +++ counted as add");
    assertEq(groups[1].path, "src/empty-new.txt", "second rename-only group kept visible");

    // getFocusableElements skips tabindex="-1", [aria-hidden="true"], and [inert].
    const trapHost = document.createElement("div");
    trapHost.innerHTML =
      "<button id='f-ok' type='button'>OK</button>" +
      "<button id='f-neg' type='button' tabindex='-1'>Neg</button>" +
      "<div aria-hidden='true'><button id='f-hidden' type='button'>Hidden</button></div>" +
      "<div inert><button id='f-inert' type='button'>Inert</button></div>";
    document.body.appendChild(trapHost);
    const focusables = getFocusableElements(trapHost).map((el) => el.id);
    assertEq(focusables, ["f-ok"], "getFocusableElements excludes tabindex=-1, aria-hidden, and inert");
    document.body.removeChild(trapHost);

    // Palette excludes secret_receipts, runs Verify Fix with findFindingRecordById, and restores focus.
    state.projectPath = "/workspace/pal-repo";
    state.tabData.scan = {
      project: "/workspace/pal-repo",
      findings: [{ id: "PAL-1", rule_id: "r.pal", file: "src/pal.rs", severity: "high" }],
      secret_audit: { receipts_count: 1, receipts: [{ id: "SEC-ONLY", path: ".env", key_name: "K" }] }
    };
    state.findingsView.pageResult = { cached: true, kind: "secret_receipts", items: [{ id: "SEC-PAGE", path: ".env", key_name: "K2" }] };
    const palFindings = getCachedPaletteFindings();
    assertEq(palFindings.length, 1, "getCachedPaletteFindings excludes secret_receipts pageResult");

    const triggerBtn = document.getElementById("cmd-palette-btn");
    triggerBtn.focus();
    openCommandPalette(triggerBtn);
    closeCommandPalette(true);
    assertEq(document.activeElement && document.activeElement.id, "cmd-palette-btn", "closeCommandPalette restores focus");

    state.findingsView.selectedId = "PAL-1";
    const rpcCalls = [];
    window.__rpcResponder = (msg) => {
      if (msg.method === "tools/call") rpcCalls.push(msg.params);
      return { result: { structuredContent: { ok: true, closed: true } } };
    };
    openCommandPalette(triggerBtn);
    const items = collectCommandPaletteItems("Verify Fix");
    const vfIdx = items.findIndex((it) => it.label === "Verify Fix");
    assertTrue(vfIdx >= 0, "Verify Fix palette action present");
    const paletteList = document.getElementById("cmd-palette-list");
    const palOpt = Array.from(paletteList.querySelectorAll("[role='option']")).find((el) => el.textContent.includes("Verify Fix"));
    assertTrue(Boolean(palOpt), "Verify Fix option rendered in palette list");
    palOpt.click();
    await flushMicrotasks();
    const vfCall = rpcCalls.find((c) => c.name === "appsec_verify_fix");
    assertTrue(Boolean(vfCall), "Palette Verify Fix triggered appsec_verify_fix");
    assertEq(vfCall.arguments.finding_id, "PAL-1", "Verify Fix passed selected finding_id");
    assertEq(vfCall.arguments.rule_id, "r.pal", "Verify Fix resolved rule_id via findFindingRecordById");
    assertEq(vfCall.arguments.file, "src/pal.rs", "Verify Fix resolved file via findFindingRecordById");
  });

  await test("Wave 2 core: putCrosswalkVersion __proto__ guard, appsec_portfolio syncProjectContext isolation, and host_rpc helpers", async () => {
    resetHarnessState();
    // 1. putCrosswalkVersion rejects __proto__/constructor/prototype keys.
    putCrosswalkVersion("__proto__", "asvs_v5", { polluted: true });
    putCrosswalkVersion("proj-1", "__proto__", { polluted: true });
    putCrosswalkVersion("proj-1", "constructor", { polluted: true });
    putCrosswalkVersion("proj-1", "prototype", { polluted: true });
    assertEq(({}).polluted, undefined, "Object.prototype not polluted by putCrosswalkVersion");
    putCrosswalkVersion("proj-1", "asvs_v5", { ok: true });
    assertEq(state.crosswalkVersions["proj-1"].asvs_v5.ok, true, "safe crosswalk key stored on null-prototype map");

    // 2. appsec_portfolio does not overwrite active projectPath/stateDir/portfolioFilter, and ""->resolved stateDir preserves scan & gatePolicy.
    state.projectPath = "/workspace/main-repo";
    state.stateDir = "";
    state.gatePolicy = { fail_on: "critical", fail_on_kev: false, fail_on_sla_breach: true, fail_on_epss: "0.9", deny_license: "GPL-3.0", max_open: "2", baseline: "", new_only: false, base: "", target: "", vex: "", ignore_vex_not_affected: false };
    state._gatePolicyUserModified = true;
    state.tabData.scan = { project: "/workspace/main-repo", findings_count: 1, findings: [{ id: "KEEP-1", rule_id: "r", severity: "high" }] };
    applyToolResult(
      { structuredContent: { ok: true, project: "/workspace/other-portfolio-repo", state_dir: "/tmp/port-state", projects_total: 1, projects: [{ name: "other" }] } },
      { toolName: "appsec_portfolio" }
    );
    assertEq(state.projectPath, "/workspace/main-repo", "appsec_portfolio did not hijack state.projectPath");
    assertEq(state.stateDir, "", "appsec_portfolio did not hijack state.stateDir");
    assertEq(state.tabData.scan.findings[0].id, "KEEP-1", "appsec_portfolio preserved active scan");

    syncProjectContext("/workspace/main-repo", "/tmp/resolved-state");
    assertEq(state.stateDir, "/tmp/resolved-state", "same-project stateDir discovered");
    assertEq(state.tabData.scan.findings[0].id, "KEEP-1", "same-project stateDir discovery preserved scan");
    assertEq(state.gatePolicy.fail_on, "critical", "same-project stateDir discovery preserved gatePolicy");

    // 3. hostOrigin pinning in unit harness via MessageEvent origin check.
    window.__postedOrigins = [];
    const initPromise = sendRequest("ui/initialize", { protocolVersion: "2026-01-26" }, { timeoutMs: 2000 });
    const initReq = window.__postedRpc[window.__postedRpc.length - 1];
    window.dispatchEvent(new MessageEvent("message", {
      data: { jsonrpc: "2.0", id: initReq.id, result: { hostCapabilities: { serverTools: true, message: true } } },
      origin: "https://trusted.example",
      source: window
    }));
    await initPromise;
    assertEq(state.hostOrigin, "https://trusted.example", "state.hostOrigin pinned from ui/initialize response");

    const beforeSpoof = window.__postedRpc.length;
    window.dispatchEvent(new MessageEvent("message", {
      data: { jsonrpc: "2.0", id: "spoof-ping", method: "ping" },
      origin: "https://evil.example",
      source: window
    }));
    assertEq(window.__postedRpc.length, beforeSpoof, "spoofed origin rejected after hostOrigin pinned");

    window.dispatchEvent(new MessageEvent("message", {
      data: { jsonrpc: "2.0", id: "valid-ping", method: "ping" },
      origin: "https://trusted.example",
      source: window
    }));
    assertEq(window.__postedRpc[window.__postedRpc.length - 1].id, "valid-ping", "matching hostOrigin ping answered");
    assertEq(window.__postedOrigins[window.__postedOrigins.length - 1], "https://trusted.example", "postRpc targets pinned hostOrigin");
    state.hostOrigin = "";

    // 4. openFileInAuxPane (-32601 fallback), sendAiMessage, and sendRequest synchronous throw cleanup.
    window.__rpcResponder = (msg) => {
      if (msg.method === "com.google.antigravity/toggle-aux-pane") {
        return { error: { code: -32601, message: "Method not found" } };
      }
      if (msg.method === "ui/message") {
        return { result: { _meta: { "com.google.antigravity/message": { conversationId: "conv-new-1" } } } };
      }
      return { result: {} };
    };
    await openFileInAuxPane("src/app.rs", { baseDir: "/workspace/main-repo" });
    assertEq(state.auxPaneSupported, false, "openFileInAuxPane disables auxPaneSupported on -32601");
    assertTrue(!document.getElementById("copy-fallback-backdrop").classList.contains("hidden"), "copy fallback modal opened on -32601");
    closeCopyFallbackModal(false);

    await sendAiMessage("Fix this issue", { newThread: true, label: "Fix Thread" });
    assertEq(state.activeAiConversationId, "conv-new-1", "sendAiMessage updated activeAiConversationId");
    assertTrue(document.getElementById("ai-threads-slot").textContent.includes("AI Threads (1)"), "sendAiMessage rendered #ai-threads-slot");

    const origPostMsg = window.postMessage;
    window.postMessage = () => { throw new Error("boom sync postMessage"); };
    const pendingBefore = state.pending.size;
    let threw = false;
    try {
      await sendRequest("tools/call", { name: "appsec_status" }, { cancellable: true });
    } catch (e) {
      threw = String(e.message).includes("boom sync postMessage");
    } finally {
      window.postMessage = origPostMsg;
    }
    assertTrue(threw, "sendRequest propagates synchronous postRpc error");
    assertEq(state.pending.size, pendingBefore, "sendRequest cleans up state.pending on synchronous throw");
    assertTrue(document.getElementById("loading-bar").classList.contains("hidden"), "sendRequest resets loading indicator on synchronous throw");

    // 5. sendRequest timeout emits notifications/cancelled and cleans up pending map.
    window.__rpcResponder = null;
    window.__resetPostedRpc();
    let timedOutErr = "";
    try {
      await sendRequest("tools/call", { name: "appsec_status" }, { cancellable: true, timeoutMs: 20 });
    } catch (e) {
      timedOutErr = String(e && e.message);
    }
    assertTrue(timedOutErr.includes("Request timed out"), "sendRequest rejects on timeout");
    assertEq(state.pending.size, 0, "sendRequest deletes pending entry on timeout");
    assertTrue(window.__postedRpc.some((m) => m.method === "notifications/cancelled"), "sendRequest emits notifications/cancelled on timeout");
  });

  await test("Wave 2 tabs: overview, findings, remediation, crosswalk, portfolio, and audits regression contracts", async () => {
    resetHarnessState();
    const calls = [];
    window.__rpcResponder = (msg) => {
      if (msg.method === "tools/call") calls.push(msg.params);
      if (msg.method === "ui/open-link") calls.push({ _method: "ui/open-link", params: msg.params });
      return { result: { structuredContent: { ok: true, items: [], total: 0, cached: true } } };
    };

    // 1. overview.js: preserve user-edited gatePolicy/threatIntelUi/ovCiOpen across syncOverviewProjectFromInput, refresh: true on #ov-run-threat-model-btn, array t.cwe, and ui/open-link.
    state.projectPath = "/workspace/ov-a";
    state.gatePolicy.fail_on = "critical";
    state._gatePolicyUserModified = true;
    state.threatIntelUi.preset = "custom";
    state.ovCiOpen = true;
    state.ovCiPlatform = "gitlab";
    state.tabData.threatModel = {
      ok: true,
      top_threats: [{ title: "Multi CWE Threat", severity: "high", cwe: ["CWE-89", "CWE-79"] }]
    };
    state.tabData.status = { ok: true, engine_ready: true };
    selectTab("overview", { skipRender: true });
    renderOverview();
    assertTrue(document.getElementById("ov-threat-model-card").textContent.includes("CWE-89, CWE-79"), "overview.js formatTagVal renders array t.cwe cleanly");

    // Test #ov-run-threat-model-btn refresh: true.
    document.getElementById("ov-run-threat-model-btn").click();
    await flushMicrotasks();
    const tmCall = calls.find((c) => c.name === "appsec_threat_model");
    assertTrue(Boolean(tmCall && tmCall.arguments.refresh === true), "#ov-run-threat-model-btn passes refresh: true");

    // Test user-edited gatePolicy/threatIntelUi/ovCiPlatform preservation across project-input change via #ov-gp-run-btn, #ov-ti-run-btn, #ov-ci-gen-btn.
    state.gatePolicy.fail_on = "critical";
    state._gatePolicyUserModified = true;
    renderOverview();
    document.getElementById("project-input").value = "/workspace/ov-b";
    document.getElementById("ov-gp-run-btn").click();
    await flushMicrotasks();
    assertEq(state.projectPath, "/workspace/ov-b", "syncOverviewProjectFromInput switched to ov-b");
    assertEq(state.gatePolicy.fail_on, "critical", "overview #ov-gp-run-btn preserves user gatePolicy across project switch");

    state.threatIntelUi.preset = "offline";
    state.ovCiOpen = true;
    state.ovCiPlatform = "gitlab";
    renderOverview();
    document.getElementById("project-input").value = "/workspace/ov-c";
    document.getElementById("ov-ti-run-btn").click();
    await flushMicrotasks();
    assertEq(state.threatIntelUi.preset, "offline", "overview #ov-ti-run-btn preserves threatIntelUi across project switch");
    assertEq(state.gatePolicy.fail_on, "critical", "overview #ov-ti-run-btn preserves user gatePolicy across project switch");

    state.ovCiOpen = true;
    state.ovCiPlatform = "gitlab";
    state.ovCiFailOn = "critical";
    renderOverview();
    document.getElementById("project-input").value = "/workspace/ov-d";
    document.getElementById("ov-ci-gen-btn").click();
    await flushMicrotasks();
    assertEq(state.ovCiOpen, true, "overview #ov-ci-gen-btn preserves ovCiOpen across project switch");
    assertEq(state.ovCiPlatform, "gitlab", "overview #ov-ci-gen-btn preserves ovCiPlatform across project switch");

    // Test ui/open-link delegation on .open-url-btn (loopback allowed, remote refused).
    const ovContainer = document.getElementById("tab-overview");
    const urlHolder = document.createElement("div");
    urlHolder.innerHTML =
      "<button type='button' id='test-loopback-url' class='open-url-btn' data-url='http://127.0.0.1:8080/docs'>Docs</button>" +
      "<button type='button' id='test-remote-url' class='open-url-btn' data-url='https://evil.example/docs'>Evil</button>";
    ovContainer.appendChild(urlHolder);
    calls.length = 0;
    document.getElementById("test-remote-url").click();
    document.getElementById("test-loopback-url").click();
    await flushMicrotasks();
    const openLinkCalls = calls.filter((c) => c._method === "ui/open-link");
    assertEq(openLinkCalls.length, 1, "ui/open-link sent only for loopback URL");
    assertEq(openLinkCalls[0].params.url, "http://127.0.0.1:8080/docs", "ui/open-link URL matches loopback button");

    // 2. findings.js: scoped #fv-vex-box-drawer vs #fv-vex-box-batch, WeakMap rows across re-sort, Next offset by returned.
    state.projectPath = "/workspace/find-w2";
    state.tabData.scan = {
      project: "/workspace/find-w2",
      findings_count: 100,
      total_findings: 100,
      truncated: true,
      ui_page_available: true,
      findings: []
    };
    state.findingsView.pageResult = {
      cached: true,
      kind: "findings",
      offset: 0,
      limit: 50,
      returned: 20,
      total: 100,
      filtered_total: 100,
      has_more: true,
      items: [
        { id: "F-1", rule_id: "r.alpha", severity: "low", file: "a.rs", title: "A" },
        { id: "F-2", rule_id: "r.beta", severity: "critical", file: "b.rs", title: "B" }
      ]
    };
    state.findingsView.selectedId = "F-1";
    state.findingsView._vexDraft = { open: true, scope: "drawer", format: "openvex", justification: "vulnerable_code_not_in_execute_path", items: [] };
    selectTab("findings", { skipRender: true });
    renderFindings();
    assertTrue(Boolean(document.getElementById("fv-vex-box-drawer")), "drawer VEX box uses scoped ID #fv-vex-box-drawer");
    assertTrue(!document.getElementById("fv-vex-box-batch"), "batch VEX box not rendered in drawer scope");
    assertTrue(Boolean(document.getElementById("fv-vex-just-sel-drawer")), "drawer justification select uses scoped ID");

    // Switching to batch VEX draft renders #fv-vex-box-batch / #fv-vex-just-sel-batch and hides #fv-vex-box-drawer.
    const rowCheck = document.querySelector("#tab-findings tbody .fv-row-check");
    rowCheck.checked = true;
    rowCheck.dispatchEvent(new Event("change", { bubbles: true }));
    document.getElementById("fv-batch-vex-btn").click();
    assertTrue(Boolean(document.getElementById("fv-vex-box-batch")), "batch VEX box uses scoped ID #fv-vex-box-batch");
    assertTrue(Boolean(document.getElementById("fv-vex-just-sel-batch")), "batch justification select uses scoped ID");
    assertTrue(!document.getElementById("fv-vex-box-drawer"), "drawer VEX box removed when scope switches to batch");

    // WeakMap row key assigns stable `__obj_` key for metadata-less findings and preserves tr.selected-row across local re-sort.
    const anonObj = { severity: "low" };
    const wmKeyA = findingRowKey(anonObj, 0);
    const wmKeyB = findingRowKey(anonObj, 9);
    assertTrue(wmKeyA.startsWith("__obj_") && wmKeyA === wmKeyB, "findingRowKey assigns stable WeakMap __obj_ key independent of row index");

    state.tabData.scan = {
      project: "/workspace/find-w2",
      findings_count: 2,
      total_findings: 2,
      findings: [
        { id: "F-1", rule_id: "r.alpha", severity: "low", file: "a.rs", title: "A" },
        { id: "F-2", rule_id: "r.beta", severity: "critical", file: "b.rs", title: "B" }
      ]
    };
    state.findingsView.pageResult = null;
    state.findingsView.selectedId = "F-1";
    state.findingsView.sort = { key: "severity", dir: "desc" };
    renderFindings();
    const selRow = document.querySelector("#tab-findings tbody tr.selected-row");
    assertTrue(Boolean(selRow && selRow.textContent.includes("r.alpha")), "tr.selected-row preserves selected finding F-1 after local re-sort");

    // Restore server-backed pageResult and verify Next offset advances by returned (20), not limit (50).
    state.tabData.scan = {
      project: "/workspace/find-w2",
      findings_count: 100,
      total_findings: 100,
      truncated: true,
      ui_page_available: true,
      findings: []
    };
    state.findingsView.pageResult = {
      cached: true,
      kind: "findings",
      offset: 0,
      limit: 50,
      returned: 20,
      total: 100,
      filtered_total: 100,
      has_more: true,
      items: [
        { id: "F-1", rule_id: "r.alpha", severity: "low", file: "a.rs", title: "A" },
        { id: "F-2", rule_id: "r.beta", severity: "critical", file: "b.rs", title: "B" }
      ]
    };
    renderFindings();
    calls.length = 0;
    document.getElementById("findings-next-btn").click();
    await flushMicrotasks();
    const nextPageCall = calls.find((c) => c.name === "appsec_ui_findings_page");
    assertTrue(Boolean(nextPageCall), "Next button triggers appsec_ui_findings_page");
    assertEq(nextPageCall.arguments.offset, 20, "findings Next advances offset by returned (20), not limit (50)");

    // 3. remediation.js: structural DSSE validation + fail-closed Sandbox Verified + null regression_checks.
    const badDsse = resolveDsseBadge({ verification: "verified", signatures: [], payloadType: "", payload: "not-b64" }, { finding_id: "R1" }, { strictStructure: true });
    assertEq(badDsse.isVerified, false, "resolveDsseBadge rejects unsigned/incomplete DSSE even if verification=verified");
    assertEq(badDsse.isFailed, true, "resolveDsseBadge marks malformed DSSE as failed");

    state.tabData.remediation = {
      finding_id: "R-FAIL",
      target_file: "src/x.rs",
      sandbox_verified: false,
      status: "ok",
      regression_checks: [null, { name: "unit", passed: true }]
    };
    selectTab("remediation", { skipRender: true });
    renderRemediation();
    assertTrue(!document.getElementById("tab-remediation").textContent.includes("Sandbox Verified"), "sandbox_verified: false fails closed despite status=ok");

    // 4. crosswalk.js: Next offset by returned & count-less summary.
    state.tabData.crosswalk = {
      standard: "asvs_v5",
      summary: { readiness_pct: 50 },
      controls: []
    };
    state.crosswalkFilter.pageResult = {
      cached: true,
      kind: "crosswalk",
      offset: 0,
      limit: 100,
      returned: 25,
      total: 80,
      filtered_total: 80,
      has_more: true,
      items: [{ control_id: "V1.1", framework: "asvs_v5", status: "satisfied", requirement: "Req 1" }]
    };
    selectTab("crosswalk", { skipRender: true });
    renderCrosswalk();
    calls.length = 0;
    const cwNext = document.getElementById("cw-page-next-btn");
    assertTrue(Boolean(cwNext), "#cw-page-next-btn rendered");
    cwNext.click();
    await flushMicrotasks();
    const cwPageCall = calls.find((c) => c.name === "appsec_ui_findings_page");
    assertTrue(Boolean(cwPageCall), "crosswalk Next triggers appsec_ui_findings_page");
    assertEq(cwPageCall.arguments.offset, 25, "crosswalk Next advances offset by returned (25), not limit (100)");

    // 5. portfolio.js: _serverFiltered stays false on error, loadMorePortfolioProjects forwards sort/sort_dir.
    state.tabData.portfolio = {
      projects_total: 2,
      projects: [{ project_id: "p1", name: "Repo1", path: "/repos/1", open_findings: 2, risk_score: 50 }],
      truncated: true
    };
    state.portfolioFilter.search = "abc";
    state.portfolioFilter.sort = "risk_desc";
    window.__rpcResponder = () => ({ result: { isError: true, content: [{ type: "text", text: "boom" }] } });
    selectTab("portfolio", { skipRender: true });
    await runPortfolioQuery(false, false);
    assertTrue(!state.tabData.portfolio._serverFiltered, "runPortfolioQuery does not mark _serverFiltered on error");

    calls.length = 0;
    window.__rpcResponder = (msg) => {
      if (msg.method === "tools/call") calls.push(msg.params);
      return { result: { structuredContent: { cached: true, kind: "portfolio", items: [], total: 2, has_more: false } } };
    };
    await loadMorePortfolioProjects();
    const portMoreCall = calls.find((c) => c.name === "appsec_ui_findings_page" && c.arguments.kind === "portfolio");
    assertTrue(Boolean(portMoreCall), "loadMorePortfolioProjects invokes appsec_ui_findings_page");
    assertEq(portMoreCall.arguments.sort, "risk", "loadMorePortfolioProjects forwards sort");
    assertEq(portMoreCall.arguments.sort_dir, "desc", "loadMorePortfolioProjects forwards sort_dir");

    // 6. audits.js: resolveVerifyFixClosure explicit false overrides exit_code===0, triggerVerifyFixFormRun sends project.
    assertEq(resolveVerifyFixClosure({ exit_code: 0, verified: false }).closed, false, "exit_code===0 does not override explicit verified: false");
    assertEq(resolveVerifyFixClosure({ exit_code: 0, closed: false }).closed, false, "exit_code===0 does not override explicit closed: false");
    assertEq(resolveVerifyFixClosure({ exit_code: 0, verified_fixed: false }).closed, false, "exit_code===0 does not override explicit verified_fixed: false");
    assertEq(resolveVerifyFixClosure({ exit_code: 0 }).closed, true, "exit_code===0 closes only when no explicit false flag");

    calls.length = 0;
    document.getElementById("project-input").value = "/workspace/au-proj";
    state.projectPath = "/workspace/au-proj";
    state.auditFilter.vfFormOpen = true;
    selectTab("audits", { skipRender: true });
    renderAudits();
    document.getElementById("au-vf-rule-inp").value = "r.sqli";
    document.getElementById("au-vf-file-inp").value = "src/app.py";
    await triggerVerifyFixFormRun(state.auditFilter);
    const auVfCall = calls.find((c) => c.name === "appsec_verify_fix");
    assertTrue(Boolean(auVfCall), "triggerVerifyFixFormRun called appsec_verify_fix");
    assertEq(auVfCall.arguments.project, "/workspace/au-proj", "triggerVerifyFixFormRun includes project parameter");
  });

  await test("data_sync.js: appsec_verify_fix immediate toast honors explicit false, reintroduced, ok=false, and open status over exit_code===0", () => {
    resetHarnessState();
    const toastEl = document.getElementById("ui-toast");
    const runVerifyToast = (payload, toolName) => {
      applyToolResult({ structuredContent: payload }, toolName);
      return {
        text: toastEl.textContent,
        cls: toastEl.className,
        isSuccess: toastEl.classList.contains("success"),
        isWarning: toastEl.classList.contains("warning")
      };
    };

    const base = { project: "/workspace/vf-toast", rule_id: "r.sqli", file: "src/app.py", exit_code: 0 };
    for (const [label, extra] of [
      ["verified_fixed=false", { verified_fixed: false }],
      ["closed_structurally=false", { closed_structurally: false }],
      ["verified=false", { verified: false }],
      ["closed=false", { closed: false }],
      ["mixed verified_fixed=true closed=false", { verified_fixed: true, closed: false }],
      ["reintroduced=true", { reintroduced: true }],
      ["reintroduced=true with verified_fixed=true", { verified_fixed: true, reintroduced: true }],
      ["ok=false", { ok: false }],
      ["ok=false with verified_fixed=true", { verified_fixed: true, ok: false }]
    ]) {
      const res = runVerifyToast(Object.assign({}, base, extra), "appsec_verify_fix");
      assertTrue(
        res.text !== "Fix verified closed" && !res.text.toLowerCase().includes("verified closed"),
        label + " must not emit 'Fix verified closed' toast (got: " + res.text + ")"
      );
      assertTrue(res.isWarning && !res.isSuccess, label + " emits warning toast");
    }

    const reintroRes = runVerifyToast(Object.assign({}, base, { reintroduced: true }), "appsec_verify_fix");
    assertTrue(reintroRes.text.toLowerCase().includes("reintroduced"), "reintroduced=true toast mentions reintroduced");

    for (const st of ["open", "still_open", "unfixed", "failed", "reintroduced", "not_fixed", "reopened", "partial", "blocked", "error"]) {
      const res = runVerifyToast(Object.assign({}, base, { closure_status: st }), "appsec_verify_fix");
      assertTrue(
        res.text !== "Fix verified closed" && !res.text.toLowerCase().includes("verified closed"),
        "open status '" + st + "' with exit_code===0 must not emit 'Fix verified closed' (got: " + res.text + ")"
      );
      assertTrue(res.isWarning && !res.isSuccess, "open status '" + st + "' emits warning toast");
    }

    const untaggedRes = runVerifyToast(Object.assign({}, base, { verified_fixed: false }));
    assertTrue(untaggedRes.text !== "Fix verified closed" && untaggedRes.isWarning, "untagged verify_fix verified_fixed=false emits warning toast");

    const exit2Res = runVerifyToast({ project: "/workspace/vf-toast", rule_id: "r.sqli", file: "src/app.py", exit_code: 2, ok: false, verified_fixed: false }, "appsec_verify_fix");
    assertEq(exit2Res.text, "Fix still open (exit 2)", "exit_code=2 preserves 'Fix still open (exit 2)' toast");
    assertTrue(exit2Res.isWarning, "exit_code=2 emits warning toast");

    const closedFlagRes = runVerifyToast(Object.assign({}, base, { verified_fixed: true }), "appsec_verify_fix");
    assertEq(closedFlagRes.text, "Fix verified closed", "verified_fixed=true emits 'Fix verified closed'");
    assertTrue(closedFlagRes.isSuccess, "verified_fixed=true emits success toast");

    const closedExit0Res = runVerifyToast(Object.assign({}, base), "appsec_verify_fix");
    assertEq(closedExit0Res.text, "Fix verified closed", "uncontradicted exit_code===0 emits 'Fix verified closed'");
    assertTrue(closedExit0Res.isSuccess, "uncontradicted exit_code===0 emits success toast");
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
    def __init__(self, target_id: str = "js-test-results") -> None:
        super().__init__()
        self._target_id = target_id
        self._in_results = False
        self.chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "pre" and dict(attrs).get("id") == self._target_id:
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

    if "http-equiv=\"Content-Security-Policy\"" not in shell_src:
        raise AssertionError("shell.html missing Content-Security-Policy meta tag")

    shell_body = extract_shell_body_markup(shell_src)
    shell_ids = set(re.findall(r"""id=["']([^"']+)["']""", shell_src))
    body_ids = set(re.findall(r"""id=["']([^"']+)["']""", shell_body))
    missing_ids = sorted(shell_ids - body_ids)
    if missing_ids:
        raise AssertionError(
            f"Extracted shell.html body markup missing IDs: {missing_ids}"
        )

    shell_tools = set(re.findall(r"""data-tool=["']([^"']+)["']""", shell_src))
    body_tools = set(re.findall(r"""data-tool=["']([^"']+)["']""", shell_body))
    missing_tools = sorted(shell_tools - body_tools)
    if missing_tools:
        raise AssertionError(
            f"Extracted shell.html body markup missing data-tool buttons: {missing_tools}"
        )

    shell_tabs = set(re.findall(r"""data-tab=["']([^"']+)["']""", shell_src))
    body_tabs = set(re.findall(r"""data-tab=["']([^"']+)["']""", shell_body))
    missing_tabs = sorted(shell_tabs - body_tabs)
    if missing_tabs:
        raise AssertionError(
            f"Extracted shell.html body markup missing data-tab buttons: {missing_tabs}"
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


def build_harness_html(shell_src: str, css_src: str, js_modules: list[tuple[str, str]]) -> str:
    shell_body = extract_shell_body_markup(shell_src)
    joined_js = "\n\n".join(f"// === {rel} ===\n{src}" for rel, src in js_modules)
    return (
        "<!DOCTYPE html>\n"
        "<html lang=\"en\">\n"
        "<head><meta charset=\"utf-8\" /><title>AppSec Cockpit JS Unit Tests</title>\n"
        f"<style>\n{css_src}\n</style>\n"
        "</head>\n"
        "<body>\n"
        f"{shell_body}\n"
        "<script>\n"
        "window.__cockpitJsFatal = null;\n"
        "window.__postedRpc = [];\n"
        "window.__postedOrigins = [];\n"
        "window.__rpcResponder = null;\n"
        "window.__resetPostedRpc = function() { window.__postedRpc.length = 0; window.__postedOrigins.length = 0; };\n"
        "(function() {\n"
        "  var origPost = window.postMessage.bind(window);\n"
        "  window.postMessage = function(msg, targetOrigin, transfer) {\n"
        "    if (msg && typeof msg === 'object' && msg.jsonrpc === '2.0') {\n"
        "      window.__postedRpc.push(msg);\n"
        "      window.__postedOrigins.push(targetOrigin || '*');\n"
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
            "--virtual-time-budget=2500",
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


def run_assembled_iframe_host_harness(
    browser: str,
    shell_src: str,
    css_src: str,
    js_modules: list[tuple[str, str]],
) -> dict:
    """Mount the unmodified assembled cockpit inside an `<iframe srcdoc>` host harness.

    Exercises real cross-frame `window.parent.postMessage`, rogue `MessageEvent` source
    rejection (`ev.source !== window.parent`), `ui/initialize` handshake, and full
    `ui/notifications/tool-input*` / `notifications/progress` / `tool-cancelled` /
    `tool-result` / `ping` / `#controls` RPC flows.
    """
    joined_js = "\n\n".join(src for _, src in js_modules)
    assembled_cockpit = (
        shell_src
        .replace("/* __COCKPIT_CSS__ */", css_src)
        .replace("/* __COCKPIT_JS__ */", joined_js)
        .replace("__APPSEC_VERSION__", "0.1.1-test")
    )
    cockpit_json = json.dumps(assembled_cockpit).replace("</", "<\\/")
    rogue_srcdoc = (
        "<!DOCTYPE html><html><body><script>"
        "window.addEventListener('message', function(ev) {"
        "  var target = window.parent.document.getElementById('cockpit-frame');"
        "  if (target && target.contentWindow) {"
        "    target.contentWindow.postMessage(ev.data, '*');"
        "  }"
        "});"
        "</script></body></html>"
    )
    rogue_json = json.dumps(rogue_srcdoc).replace("</", "<\\/")

    host_html = (
        "<!DOCTYPE html>\n"
        "<html lang=\"en\">\n"
        "<head><meta charset=\"utf-8\" /><title>AppSec Cockpit Host Iframe Harness</title></head>\n"
        "<body>\n"
        "<iframe id=\"cockpit-frame\" style=\"width:1200px;height:800px;\"></iframe>\n"
        "<iframe id=\"rogue-frame\"></iframe>\n"
        "<pre id=\"iframe-host-results\"></pre>\n"
        "<script>\n"
        "(function() {\n"
        "  const results = { ok: false, passed: 0, failed: 0, cases: [], errors: [] };\n"
        "  const outEl = document.getElementById('iframe-host-results');\n"
        "  const recordPass = (name) => { results.passed += 1; results.cases.push({ name, ok: true }); };\n"
        "  const recordFail = (name, err) => {\n"
        "    const msg = err && err.message ? err.message : String(err);\n"
        "    results.failed += 1;\n"
        "    results.cases.push({ name, ok: false, error: msg });\n"
        "    results.errors.push(name + ': ' + msg);\n"
        "  };\n"
        "  const assertTrue = (cond, label) => { if (!cond) throw new Error(label || 'assertion failed'); };\n"
        "  const assertEq = (a, b, label) => {\n"
        "    if (JSON.stringify(a) !== JSON.stringify(b)) {\n"
        "      throw new Error((label ? label + ': ' : '') + 'expected ' + JSON.stringify(b) + ', got ' + JSON.stringify(a));\n"
        "    }\n"
        "  };\n"
        "  const waitFor = (pred, label, tries) => new Promise((resolve, reject) => {\n"
        "    let left = tries || 40;\n"
        "    const tick = () => {\n"
        "      try {\n"
        "        const val = pred();\n"
        "        if (val) return resolve(val);\n"
        "      } catch (e) { return reject(e); }\n"
        "      if (--left <= 0) return reject(new Error('timeout waiting for ' + label));\n"
        "      setTimeout(tick, 10);\n"
        "    };\n"
        "    tick();\n"
        "  });\n"
        "  const cockpit = document.getElementById('cockpit-frame');\n"
        "  const rogue = document.getElementById('rogue-frame');\n"
        "  const hostMessages = [];\n"
        "  const otherMessages = [];\n"
        "  const autoRespondMethods = new Set(['tools/call']);\n"
        "  let cockpitLoaded = false;\n"
        "  let rogueLoaded = false;\n"
        "  cockpit.addEventListener('load', () => { cockpitLoaded = true; });\n"
        "  rogue.addEventListener('load', () => { rogueLoaded = true; });\n"
        "  window.addEventListener('message', (ev) => {\n"
        "    if (ev.source === cockpit.contentWindow) {\n"
        "      hostMessages.push(ev.data);\n"
        "      const m = ev.data;\n"
        "      if (m && m.jsonrpc === '2.0' && m.id !== undefined && m.method === 'ui/initialize') {\n"
        "        cockpit.contentWindow.postMessage({\n"
        "          jsonrpc: '2.0',\n"
        "          id: m.id,\n"
        "          result: {\n"
        "            hostCapabilities: { serverTools: true, message: true, updateModelContext: true },\n"
        "            hostContext: { theme: 'dark', displayMode: 'inline', availableDisplayModes: ['inline', 'fullscreen'] }\n"
        "          }\n"
        "        }, '*');\n"
        "      } else if (m && m.jsonrpc === '2.0' && m.id !== undefined && autoRespondMethods.has(m.method)) {\n"
        "        const tname = m.params && m.params.name;\n"
        "        let sc = { ok: true };\n"
        "        if (tname === 'appsec_ui_state_get') sc = { ok: true, exists: false };\n"
        "        else if (tname === 'appsec_ui_history') sc = { ok: true, baselines: [], vex_docs: [], git_refs: [], snapshots: [] };\n"
        "        cockpit.contentWindow.postMessage({ jsonrpc: '2.0', id: m.id, result: { structuredContent: sc } }, '*');\n"
        "      }\n"
        "    } else {\n"
        "      otherMessages.push(ev.data);\n"
        "    }\n"
        "  });\n"
        f"  cockpit.srcdoc = {cockpit_json};\n"
        f"  rogue.srcdoc = {rogue_json};\n"
        "  (async function runIframeSuites() {\n"
        "    try {\n"
        "      const runCase = async (name, fn) => {\n"
        "        try { await fn(); recordPass(name); } catch (e) { recordFail(name, e); }\n"
        "      };\n"
        "      await waitFor(() => cockpitLoaded && rogueLoaded && cockpit.contentDocument && cockpit.contentDocument.getElementById('tabs'), 'iframe load');\n"
        "      const cDoc = cockpit.contentDocument;\n"
        "      const cWin = cockpit.contentWindow;\n"
        "      await runCase('iframe: assembled cockpit boots inside <iframe srcdoc> with real frame boundary', async () => {\n"
        "        assertTrue(cWin !== cWin.parent && cWin.parent === window, 'cross-frame window.parent boundary established');\n"
        "        assertEq(cDoc.querySelectorAll('#tabs .tab').length, 6, '6 tabs mounted');\n"
        "        assertEq(cDoc.querySelectorAll('datalist').length, 3, '3 datalists mounted');\n"
        "        assertEq(cDoc.querySelectorAll('#controls button[data-tool]').length, 9, 'all 9 data-tool buttons present in #controls');\n"
        "      });\n"
        "      await runCase('iframe: real ui/initialize -> ui/notifications/initialized & hostContext sync', async () => {\n"
        "        const initReq = await waitFor(() => hostMessages.find((m) => m && m.method === 'ui/initialize'), 'ui/initialize');\n"
        "        assertEq(initReq.params.appInfo.name, 'appsec-cockpit', 'appInfo.name');\n"
        "        assertEq(initReq.params.protocolVersion, '2026-01-26', 'protocolVersion');\n"
        "        await waitFor(() => hostMessages.find((m) => m && m.method === 'ui/notifications/initialized'), 'ui/notifications/initialized');\n"
        "        assertEq(cDoc.documentElement.getAttribute('data-theme'), 'dark', 'hostContext theme applied');\n"
        "        assertTrue(!cDoc.getElementById('controls').classList.contains('hidden'), '#controls revealed after serverTools capability');\n"
        "      });\n"
        "      await runCase('iframe: rejects rogue MessageEvent sources (ev.source !== window.parent)', async () => {\n"
        "        const countBefore = hostMessages.length;\n"
        "        rogue.contentWindow.postMessage({ jsonrpc: '2.0', id: 'rogue-ping-1', method: 'ping' }, '*');\n"
        "        rogue.contentWindow.postMessage({ jsonrpc: '2.0', method: 'ui/notifications/host-context-changed', params: { theme: 'light', displayMode: 'fullscreen' } }, '*');\n"
        "        rogue.contentWindow.postMessage({ jsonrpc: '2.0', method: 'notifications/progress', params: { message: 'ROGUE_PROG', progress: 50, total: 100 } }, '*');\n"
        "        rogue.contentWindow.postMessage({\n"
        "          jsonrpc: '2.0',\n"
        "          method: 'ui/notifications/tool-result',\n"
        "          params: {\n"
        "            toolName: 'appsec_scan',\n"
        "            structuredContent: { project: '/rogue/repo', findings_count: 1, findings: [{ id: 'ROGUE-1', rule_id: 'rogue.rule', severity: 'critical', file: 'evil.js' }] }\n"
        "          }\n"
        "        }, '*');\n"
        "        await new Promise((r) => setTimeout(r, 40));\n"
        "        const roguePingReply = hostMessages.slice(countBefore).find((m) => m && m.id === 'rogue-ping-1');\n"
        "        assertTrue(!roguePingReply, 'rogue ping from non-parent frame must be ignored');\n"
        "        assertEq(cDoc.documentElement.getAttribute('data-theme'), 'dark', 'rogue host-context-changed rejected');\n"
        "        assertTrue(cDoc.getElementById('loading-progress-note').classList.contains('hidden'), 'rogue progress ignored');\n"
        "        assertTrue(cDoc.getElementById('tab-count-findings').classList.contains('hidden'), 'rogue tool-result did not populate findings');\n"
        "        assertTrue(!cDoc.body.textContent.includes('ROGUE_PROG') && !cDoc.body.textContent.includes('rogue.rule'), 'no rogue payload rendered');\n"
        "      });\n"
        "      await runCase('iframe: real parent ping and tool-input-partial -> tool-input -> progress -> tool-cancelled flow', async () => {\n"
        "        cWin.postMessage({ jsonrpc: '2.0', id: 'host-ping-1', method: 'ping' }, '*');\n"
        "        const pingReply = await waitFor(() => hostMessages.find((m) => m && m.id === 'host-ping-1'), 'host ping reply');\n"
        "        assertEq(pingReply.result, {}, 'parent ping answered');\n"
        "        cWin.postMessage({\n"
        "          jsonrpc: '2.0',\n"
        "          method: 'ui/notifications/tool-input-partial',\n"
        "          params: { requestId: 'hr-1', toolName: 'appsec_scan', arguments: { project: '/workspace/partial-stream' } }\n"
        "        }, '*');\n"
        "        await waitFor(() => cDoc.getElementById('status-pill').textContent === 'Preparing...', 'Preparing status');\n"
        "        assertTrue(!cDoc.getElementById('loading-bar').classList.contains('hidden'), 'loading bar visible on tool-input-partial');\n"
        "        cWin.postMessage({\n"
        "          jsonrpc: '2.0',\n"
        "          method: 'ui/notifications/tool-input',\n"
        "          params: { requestId: 'hr-1', toolName: 'appsec_scan', _meta: { progressToken: 'pt-host-1' }, arguments: { project: '/workspace/iframe-repo' } }\n"
        "        }, '*');\n"
        "        await waitFor(() => cDoc.getElementById('status-pill').textContent === 'Running...', 'Running status');\n"
        "        cWin.postMessage({\n"
        "          jsonrpc: '2.0',\n"
        "          method: 'notifications/progress',\n"
        "          params: { progressToken: 'pt-wrong', message: 'WRONG_TOK', progress: 1, total: 4 }\n"
        "        }, '*');\n"
        "        await new Promise((r) => setTimeout(r, 20));\n"
        "        assertTrue(cDoc.getElementById('loading-progress-note').classList.contains('hidden'), 'mismatched host progressToken ignored');\n"
        "        cWin.postMessage({\n"
        "          jsonrpc: '2.0',\n"
        "          method: 'notifications/progress',\n"
        "          params: { progressToken: 'pt-host-1', message: 'Analyzing AST', progress: 3, total: 4 }\n"
        "        }, '*');\n"
        "        const progNote = cDoc.getElementById('loading-progress-note');\n"
        "        await waitFor(() => !progNote.classList.contains('hidden') && progNote.textContent.includes('75%'), 'matching progress note');\n"
        "        assertTrue(progNote.textContent.includes('Analyzing AST'), 'progress message rendered');\n"
        "        cWin.postMessage({\n"
        "          jsonrpc: '2.0',\n"
        "          method: 'ui/notifications/tool-cancelled',\n"
        "          params: { requestId: 'hr-1', toolName: 'appsec_scan', reason: 'Host cancelled scan' }\n"
        "        }, '*');\n"
        "        await waitFor(() => cDoc.getElementById('status-pill').textContent === 'Cancelled', 'Cancelled status');\n"
        "        assertTrue(cDoc.getElementById('loading-bar').classList.contains('hidden'), 'loading bar hidden after tool-cancelled');\n"
        "        assertTrue(progNote.classList.contains('hidden'), 'progress note hidden after tool-cancelled');\n"
        "        assertTrue(cDoc.getElementById('banner').textContent.includes('Host cancelled scan'), 'cancel reason shown in banner');\n"
        "      });\n"
        "      await runCase('iframe: real tool-input -> tool-result renders findings & #controls emits cross-frame tools/call', async () => {\n"
        "        cWin.postMessage({\n"
        "          jsonrpc: '2.0',\n"
        "          method: 'ui/notifications/tool-input',\n"
        "          params: { requestId: 'hr-2', toolName: 'appsec_scan', arguments: { project: '/workspace/iframe-repo' } }\n"
        "        }, '*');\n"
        "        cWin.postMessage({\n"
        "          jsonrpc: '2.0',\n"
        "          method: 'ui/notifications/tool-result',\n"
        "          params: {\n"
        "            requestId: 'hr-2',\n"
        "            toolName: 'appsec_scan',\n"
        "            structuredContent: {\n"
        "              project: '/workspace/iframe-repo',\n"
        "              findings_count: 1,\n"
        "              total_findings: 1,\n"
        "              findings: [{ id: 'IFR-1', rule_id: 'iframe.sqli', severity: 'critical', file: 'src/app.py', message: 'Real cross-frame finding' }]\n"
        "            }\n"
        "          }\n"
        "        }, '*');\n"
        "        await waitFor(() => cDoc.getElementById('tab-count-findings').textContent === '1', 'findings badge updated to 1');\n"
        "        cDoc.getElementById('tab-btn-findings').click();\n"
        "        await waitFor(() => cDoc.getElementById('tab-findings').textContent.includes('iframe.sqli'), 'findings rendered from host tool-result');\n"
        "        assertTrue(cDoc.getElementById('tab-findings').textContent.includes('Real cross-frame finding'), 'finding message rendered');\n"
        "        const beforeTools = hostMessages.length;\n"
        "        cDoc.querySelector(\"#controls button[data-tool='appsec_gate']\").click();\n"
        "        const gateCall = await waitFor(() => hostMessages.slice(beforeTools).find((m) => m && m.method === 'tools/call' && m.params && m.params.name === 'appsec_gate'), 'appsec_gate tools/call');\n"
        "        assertEq(gateCall.params.arguments.project, '/workspace/iframe-repo', '#controls button sent project over window.parent.postMessage');\n"
        "      });\n"
        "      await runCase('iframe: rejects malformed parent JSON-RPC frames and invalid tool-result payloads cleanly', async () => {\n"
        "        const beforeCount = hostMessages.length;\n"
        "        cWin.postMessage(null, '*');\n"
        "        cWin.postMessage('not-an-object', '*');\n"
        "        cWin.postMessage(42, '*');\n"
        "        cWin.postMessage({ jsonrpc: '1.0', id: 'bad-ver-ping', method: 'ping' }, '*');\n"
        "        cWin.postMessage({ jsonrpc: '2.0', id: 'unknown-resp-99', result: { ok: true } }, '*');\n"
        "        cWin.postMessage({ jsonrpc: '2.0', id: 'unknown-err-99', error: { code: -32000, message: 'err' } }, '*');\n"
        "        cWin.postMessage({ jsonrpc: '2.0', method: 'ping' }, '*');\n"
        "        cWin.postMessage({ jsonrpc: '2.0', method: 'ui/notifications/host-context-changed', params: 'bad-params' }, '*');\n"
        "        cWin.postMessage({ jsonrpc: '2.0', method: 'ui/notifications/tool-result', params: { toolName: 'appsec_scan', isError: true, content: [{ type: 'text', text: '{invalid-json' }] } }, '*');\n"
        "        await new Promise((r) => setTimeout(r, 30));\n"
        "        const unexpected = hostMessages.slice(beforeCount).filter((m) => m && m.id === 'bad-ver-ping');\n"
        "        assertEq(unexpected.length, 0, 'wrong jsonrpc version ping ignored');\n"
        "        cWin.postMessage({ jsonrpc: '2.0', id: 'post-malformed-ping', method: 'ping' }, '*');\n"
        "        const alive = await waitFor(() => hostMessages.find((m) => m && m.id === 'post-malformed-ping'), 'cockpit responsive after malformed frames');\n"
        "        assertEq(alive.result, {}, 'ping succeeds after malformed frames');\n"
        "      });\n"
        "      await runCase('iframe: sanitizes CSS variable injection in host-context-changed', async () => {\n"
        "        cWin.postMessage({\n"
        "          jsonrpc: '2.0',\n"
        "          method: 'ui/notifications/host-context-changed',\n"
        "          params: {\n"
        "            styles: {\n"
        "              variables: {\n"
        "                '--bg-canvas': 'url(https://evil.example/bg.png)',\n"
        "                '--fg-primary': 'image-set(url(x) 1x)',\n"
        "                '--accent': 'red; background: url(x)',\n"
        "                '--bad-brace': 'red } body { display: none',\n"
        "                '--safe-host-var': '#123456'\n"
        "              }\n"
        "            }\n"
        "          }\n"
        "        }, '*');\n"
        "        await waitFor(() => cDoc.documentElement.style.getPropertyValue('--safe-host-var') === '#123456', 'safe host CSS var applied');\n"
        "        assertEq(cDoc.documentElement.style.getPropertyValue('--bg-canvas'), '', 'url() CSS var rejected');\n"
        "        assertEq(cDoc.documentElement.style.getPropertyValue('--fg-primary'), '', 'image-set() CSS var rejected');\n"
        "        assertEq(cDoc.documentElement.style.getPropertyValue('--accent'), '', 'semicolon CSS var rejected');\n"
        "        assertEq(cDoc.documentElement.style.getPropertyValue('--bad-brace'), '', 'brace CSS var rejected');\n"
        "      });\n"
        "      await runCase('iframe: discards stale contextEpoch responses across rapid project switch', async () => {\n"
        "        let releaseEpochA = null;\n"
        "        const origHandler = autoRespondMethods.has('tools/call');\n"
        "        autoRespondMethods.delete('tools/call');\n"
        "        const deferredCalls = [];\n"
        "        const onMsg = (ev) => {\n"
        "          const m = ev.data;\n"
        "          if (ev.source === cockpit.contentWindow && m && m.method === 'tools/call') {\n"
        "            deferredCalls.push(m);\n"
        "          }\n"
        "        };\n"
        "        window.addEventListener('message', onMsg);\n"
        "        cWin.postMessage({ jsonrpc: '2.0', method: 'ui/notifications/tool-input', params: { requestId: 'ep-a', toolName: 'appsec_scan', arguments: { project: '/workspace/epoch-a' } } }, '*');\n"
        "        await waitFor(() => cDoc.getElementById('project-input').value === '/workspace/epoch-a', 'project switched to epoch-a');\n"
        "        cDoc.querySelector(\"#controls button[data-tool='appsec_scan']\").click();\n"
        "        const reqA = await waitFor(() => deferredCalls.find((m) => m.params && m.params.arguments && m.params.arguments.project === '/workspace/epoch-a'), 'epoch-a tools/call emitted');\n"
        "        cWin.postMessage({ jsonrpc: '2.0', method: 'ui/notifications/tool-input', params: { requestId: 'ep-b', toolName: 'appsec_scan', arguments: { project: '/workspace/epoch-b' } } }, '*');\n"
        "        cWin.postMessage({ jsonrpc: '2.0', method: 'ui/notifications/tool-result', params: { requestId: 'ep-b', toolName: 'appsec_scan', structuredContent: { project: '/workspace/epoch-b', findings_count: 1, total_findings: 1, findings: [{ id: 'EP-B-1', rule_id: 'epoch.b.rule', severity: 'low', file: 'b.py' }] } } }, '*');\n"
        "        await waitFor(() => cDoc.getElementById('tab-findings').textContent.includes('epoch.b.rule'), 'epoch-b finding rendered');\n"
        "        cWin.postMessage({ jsonrpc: '2.0', id: reqA.id, result: { structuredContent: { project: '/workspace/epoch-a', findings_count: 1, total_findings: 1, findings: [{ id: 'EP-A-1', rule_id: 'stale.epoch.a', severity: 'critical', file: 'a.py' }] } } }, '*');\n"
        "        await new Promise((r) => setTimeout(r, 40));\n"
        "        assertTrue(cDoc.getElementById('tab-findings').textContent.includes('epoch.b.rule'), 'epoch-b finding preserved');\n"
        "        assertTrue(!cDoc.getElementById('tab-findings').textContent.includes('stale.epoch.a'), 'stale epoch-a response discarded');\n"
        "        window.removeEventListener('message', onMsg);\n"
        "        if (origHandler) autoRespondMethods.add('tools/call');\n"
        "      });\n"
        "    } catch (fatalErr) {\n"
        "      recordFail('Iframe host harness fatal', fatalErr);\n"
        "    } finally {\n"
        "      results.ok = results.failed === 0 && results.passed > 0;\n"
        "      outEl.textContent = JSON.stringify(results);\n"
        "    }\n"
        "  })();\n"
        "})();\n"
        "</script>\n"
        "</body>\n"
        "</html>\n"
    )

    with tempfile.TemporaryDirectory(prefix="cockpit-iframe-host-") as tmpdir:
        tmp_path = pathlib.Path(tmpdir)
        html_path = tmp_path / "host-harness.html"
        profile_dir = tmp_path / "chrome-profile"
        profile_dir.mkdir(parents=True, exist_ok=True)
        html_path.write_text(host_html, encoding="utf-8")
        base_flags = [
            "--disable-gpu",
            "--no-sandbox",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-extensions",
            f"--user-data-dir={profile_dir}",
            "--virtual-time-budget=5000",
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
        if proc.returncode != 0 and "iframe-host-results" not in proc.stdout:
            proc = subprocess.run(
                [browser, "--headless", *base_flags],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        if proc.returncode != 0:
            raise RuntimeError(
                f"Iframe host harness exited {proc.returncode}: {proc.stderr.strip() or proc.stdout.strip()}"
            )
        parser = ResultsExtractor("iframe-host-results")
        parser.feed(proc.stdout)
        raw_json = "".join(parser.chunks).strip()
        if not raw_json:
            raise RuntimeError(
                f"Iframe host harness did not populate #iframe-host-results. stderr={proc.stderr.strip()}"
            )
        return json.loads(raw_json)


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

    iframe_report = run_assembled_iframe_host_harness(browser, shell_src, css_src, js_modules)

    html_doc = build_harness_html(shell_src, css_src, js_modules)
    unit_report = run_chromium_harness(browser, html_doc)

    all_cases = list(iframe_report.get("cases", [])) + list(unit_report.get("cases", []))
    all_errors = list(iframe_report.get("errors", [])) + list(unit_report.get("errors", []))
    total_passed = int(iframe_report.get("passed", 0)) + int(unit_report.get("passed", 0))
    total_failed = int(iframe_report.get("failed", 0)) + int(unit_report.get("failed", 0))
    ok = bool(iframe_report.get("ok")) and bool(unit_report.get("ok")) and total_failed == 0

    if args.verbose or not ok:
        for case in all_cases:
            status = "PASS" if case.get("ok") else "FAIL"
            detail = f" - {case['error']}" if case.get("error") else ""
            print(f"[{status}] {case.get('name')}{detail}")

    if not ok:
        for err in all_errors:
            print(f"ERROR: {err}", file=sys.stderr)
        print(
            f"cockpit_js_tests: FAILED ({total_passed} passed, {total_failed} failed)",
            file=sys.stderr,
        )
        return 1

    print(
        f"cockpit_js_tests: OK ({total_passed} suites passed across {len(js_modules)} modules + iframe host harness via {os.path.basename(browser)})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
