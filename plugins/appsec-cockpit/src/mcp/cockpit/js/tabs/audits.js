  let auDaPageSeq = 0;
  let auRtPageSeq = 0;
  let auDaRunSeq = 0;
  let auRtRunSeq = 0;
  let auVfRunSeq = 0;
  const auCollator = (typeof Intl !== "undefined" && typeof Intl.Collator === "function")
    ? new Intl.Collator(undefined, { numeric: true, sensitivity: "base" })
    : null;

  function auCmpText(a, b) {
    if (typeof compareText === "function") return compareText(a, b);
    const sa = String(a == null ? "" : a);
    const sb = String(b == null ? "" : b);
    return auCollator ? auCollator.compare(sa, sb) : sa.localeCompare(sb);
  }

  function auNumOrNull(val) {
    if (val === null || val === undefined || typeof val === "boolean") return null;
    if (typeof val === "string" && val.trim() === "") return null;
    const n = Number(val);
    return Number.isFinite(n) ? n : null;
  }

  function safeAuditItems(obj, key) {
    return extractAuditArray(obj, key).filter((it) => it && typeof it === "object");
  }

  function classifyAuditStatus(stStr) {
    const s = String(stStr || "").trim().toLowerCase();
    if (["pass", "passed", "blocked", "closed", "closed_structurally", "fixed", "ok", "verified", "verified_fixed", "defended", "mitigated", "satisfied", "approved"].includes(s)) return "pass";
    if (["warn", "warning", "medium", "partial", "approved_with_conditions", "conditional"].includes(s)) return "warn";
    if (["fail", "failed", "vulnerable", "critical", "high", "error", "open", "reintroduced", "reopened", "bypassed", "exploited", "gap"].includes(s)) return "fail";
    return "info";
  }

  function auditStatusPillClass(rawCls, stCls) {
    if (rawCls && rawCls !== "neutral") return rawCls;
    if (stCls === "pass") return "success";
    if (stCls === "warn") return "warning";
    if (stCls === "fail") return "danger";
    return "info";
  }

  function auStatusRank(cls) {
    if (cls === "fail") return 0;
    if (cls === "warn") return 1;
    if (cls === "info") return 2;
    return 3;
  }

  function resolveDomainAuditDomain(c) {
    if (!c || typeof c !== "object") return "";
    if (c.domain || c.category) return c.domain || c.category;
    if (c.source_tool === "ai-mcp-audit" || c.llm_top10) return "ai_mcp";
    if (c.source_tool === "iac-cicd-audit") return "iac_cicd";
    return c.source_tool || "";
  }

  function resolveDomainAuditStatus(c) {
    if (!c || typeof c !== "object") return "info";
    const rawSt = c.status != null ? String(c.status).trim() : "";
    const rawLow = rawSt.toLowerCase();
    if (rawSt && rawLow !== "open") return rawSt;
    if (c.severity) return c.severity;
    if (rawSt) return rawSt;
    return c.passed === true ? "pass" : (c.passed === false ? "fail" : "info");
  }

  function resolveRedteamStatus(p) {
    if (!p || typeof p !== "object") return "info";
    return p.verdict || p.status || (p.passed === true ? "pass" : (p.passed === false ? "vulnerable" : (p.vulnerable === true ? "vulnerable" : (p.blocked === true ? "blocked" : (p.severity || "info")))));
  }

  function resolveDaTotalCount(da, daItems) {
    if (!da || typeof da !== "object") return 0;
    const cands = [
      da.total_checks,
      da.total_findings,
      da.findings_count,
      da.total_results,
      da.total,
      da.summary && da.summary.total
    ];
    for (const v of cands) {
      const n = auNumOrNull(v);
      if (n !== null) return n;
    }
    return Array.isArray(daItems) ? daItems.length : 0;
  }

  function resolveRtTotalCount(rt, rtItems) {
    if (!rt || typeof rt !== "object") return 0;
    const cands = [
      rt.total_probes,
      rt.summary && rt.summary.total_probes,
      rt.total_results,
      rt.total_findings,
      rt.total
    ];
    for (const v of cands) {
      const n = auNumOrNull(v);
      if (n !== null) return n;
    }
    return Array.isArray(rtItems) ? rtItems.length : 0;
  }

  function resolveVerifyFixClosure(vf) {
    if (!vf || typeof vf !== "object") {
      return { closed: false, verdictClosed: false, verdict: "open" };
    }
    const flags = [vf.verified_fixed, vf.closed_structurally, vf.verified, vf.closed];
    const hasExplicitFalse = flags.some((v) => v === false);
    const hasExplicitTrue = flags.some((v) => v === true);
    const hasExplicitFlag = flags.some((v) => typeof v === "boolean");
    const closed = hasExplicitFalse
      ? false
      : (hasExplicitFlag ? hasExplicitTrue : vf.exit_code === 0);
    const rawVerdict = vf.closure_status || vf.verdict || vf.status || "";
    const rawLow = String(rawVerdict).trim().toLowerCase();
    const explicitOpenStatus = ["open", "fail", "failed", "vulnerable", "reintroduced", "reopened", "partial", "blocked", "error"].includes(rawLow);
    const verdictClosed = Boolean(closed && !vf.reintroduced && !explicitOpenStatus && vf.ok !== false);
    const verdict = rawVerdict || (vf.reintroduced ? "reintroduced" : (closed ? "closed" : "open"));
    return { closed, verdictClosed, verdict };
  }

  function ensureAuditPanelState(af) {
    const curProj = state.projectPath || "";
    if (!af._panelBusy || typeof af._panelBusy !== "object" || (af._panelProj || "") !== curProj) {
      af._panelBusy = { da: false, rt: false, vf: false };
      af._panelError = { da: "", rt: "", vf: "" };
      af._panelProj = curProj;
    }
    if (!af._panelError || typeof af._panelError !== "object") {
      af._panelError = { da: "", rt: "", vf: "" };
    }
    return { busy: af._panelBusy, error: af._panelError };
  }

  function syncVerifyFixState(af, vf) {
    const nextRef = vf && typeof vf === "object" ? vf : null;
    if (af._lastVfRef !== undefined && af._lastVfRef !== nextRef) {
      af.reverifyTarget = "";
    }
    af._lastVfRef = nextRef;
  }

  function extractAuditErrorText(res, fallbackMsg) {
    if (!res) return fallbackMsg;
    if (typeof res === "string" && res.trim()) return res.trim();
    const textPart = res.content && res.content[0] && res.content[0].text ? String(res.content[0].text).trim() : "";
    if (textPart) return textPart;
    const sc = res.structuredContent;
    if (sc && typeof sc === "object") {
      if (sc.error) return String(sc.error);
      if (sc.message) return String(sc.message);
    }
    if (res.error) return String(res.error);
    return fallbackMsg;
  }

  function validateRedteamTokens(tokens, fieldLabel, opts) {
    const disallowWildcard = Boolean(opts && opts.disallowWildcard);
    const cleaned = [];
    for (const raw of (tokens || [])) {
      const s = String(raw || "").trim();
      if (!s) continue;
      if (/[\x00-\x1f\x7f]/.test(s)) {
        showBanner("Invalid " + fieldLabel + " entry: control characters are not allowed.", "warning");
        return null;
      }
      if (s.startsWith("-")) {
        showBanner("Invalid " + fieldLabel + " entry '" + s + "': entries must not start with '-'.", "warning");
        return null;
      }
      if (s.includes(",")) {
        showBanner("Invalid " + fieldLabel + " entry '" + s + "': entries must not contain ','.", "warning");
        return null;
      }
      if (disallowWildcard && s.includes("*")) {
        showBanner("Invalid " + fieldLabel + " entry '" + s + "': wildcards ('*') are not allowed in stdio_allowlist.", "warning");
        return null;
      }
      cleaned.push(s);
    }
    return cleaned;
  }

  function isAuditToolRunning(toolName, af, panelKey) {
    const panels = ensureAuditPanelState(af);
    if (panels.busy[panelKey]) return true;
    return Boolean(state.isToolRunning && state.toolName === toolName);
  }

  function clearAuditExpandedPrefix(af, prefix) {
    if (!(af.expanded instanceof Set)) {
      af.expanded = new Set();
      return;
    }
    if (!prefix) {
      af.expanded.clear();
      return;
    }
    for (const k of Array.from(af.expanded)) {
      if (String(k).startsWith(prefix)) af.expanded.delete(k);
    }
  }

  function ensureVfDraft(af) {
    if (!af.vfDraft || typeof af.vfDraft !== "object") {
      af.vfDraft = { rule_id: "", file: "", finding_id: "", targetMode: "work", targetRef: "", timeout: "" };
    }
    return af.vfDraft;
  }

  function resolveActiveAuditsProject() {
    const inp = document.getElementById("project-input");
    const inpVal = inp ? inp.value.trim() : "";
    return inpVal || state.projectPath || "";
  }

  function auditItemMatchesSearch(item, extraFields, needle) {
    if (!needle) return true;
    if (ensureSearchHaystack(item).includes(needle)) return true;
    for (const val of extraFields) {
      if (val != null && String(val).toLowerCase().includes(needle)) return true;
    }
    return false;
  }

  function renderAuditsBreakdownSvg(passCount, warnCount, failCount, infoCount, activeStatus) {
    const infoN = Number(infoCount || 0);
    const sum = passCount + warnCount + failCount + infoN;
    if (sum <= 0) return "";
    const parts = [
      { key: "fail", label: "Fail / Vuln", val: failCount, color: "var(--fg-danger)", dotCls: "sev-dot-fail" },
      { key: "warn", label: "Warn", val: warnCount, color: "var(--fg-warning)", dotCls: "sev-dot-warn" },
      { key: "pass", label: "Pass / Blocked", val: passCount, color: "var(--fg-success)", dotCls: "sev-dot-pass" },
      { key: "info", label: "Info", val: infoN, color: "var(--fg-info)", dotCls: "sev-dot-info" }
    ];
    const W = 600;
    const H = 14;
    let x = 0;
    const rects = [];
    for (const p of parts) {
      if (p.val <= 0) continue;
      const w = Math.max(4, (p.val / sum) * W);
      const drawW = Math.min(w, W - x);
      if (drawW <= 0) break;
      const dimmedCls = activeStatus && activeStatus !== "all" && activeStatus !== p.key ? " dimmed" : "";
      rects.push("<rect class='au-svg-seg" + dimmedCls + "' data-au-status='" + p.key + "' x='" + x.toFixed(1) + "' y='0' width='" + drawW.toFixed(1) + "' height='" + H + "' fill='" + p.color + "'><title>" + esc(p.label + ": " + p.val + " (click to filter)") + "</title></rect>");
      x += drawW;
    }
    const legend = parts.map((p) => {
      const isAct = activeStatus === p.key;
      return "<a href='#au-results' class='legend-link au-status-filter" + (isAct ? " active" : "") + "' data-au-status='" + p.key + "' aria-pressed='" + (isAct ? "true" : "false") + "'>" +
        "<span class='sev-dot " + p.dotCls + "'></span>" +
        "<span>" + esc(p.label) + "</span> <strong class='tabular'>" + esc(p.val) + "</strong></a>";
    }).join("");
    return "<div class='card p-10'>" +
      "<div class='card-title mb-6'><span>Audit Status Breakdown</span><span class='muted mono text-xs'>" + esc(sum) + " classified</span></div>" +
      "<svg class='au-bar-track' viewBox='0 0 " + W + " " + H + "' width='100%' height='" + H + "' preserveAspectRatio='none' role='img' aria-label='Audit status breakdown bar'>" + rects.join("") + "</svg>" +
      "<div class='sev-legend'>" + legend +
        (activeStatus && activeStatus !== "all" ? "<a href='#au-results' class='clear-link ml-auto au-clear-filter-btn'>Clear filter</a>" : "") +
      "</div>" +
    "</div>";
  }

  function renderVerifyFixFormHtml(af, isInlineSub) {
    const canTools = Boolean(state.hostCapabilities && state.hostCapabilities.serverTools);
    const d = ensureVfDraft(af);
    const panels = ensureAuditPanelState(af);
    const vfBusy = isAuditToolRunning("appsec_verify_fix", af, "vf");
    const scanFindings = (state.tabData.scan && Array.isArray(state.tabData.scan.findings)) ? state.tabData.scan.findings.slice(0, 40) : [];
    const pickOptItems = scanFindings.map((f, idx) => {
      if (!f || typeof f !== "object") return "";
      const rid = f.rule_id || f.id || f.digest || "-";
      const fpath = f.file || f.path || "";
      return "<option value='" + idx + "'>" + esc(rid + (fpath ? " \u2014 " + basenamePath(fpath) : "")) + "</option>";
    }).filter(Boolean).join("");
    const pickOpts = pickOptItems
      ? "<option value=''>Pre-fill from scan finding (optional)...</option>" + pickOptItems
      : "";
    const showRef = d.targetMode === "pr" || d.targetMode === "commit";
    const refPlaceholder = d.targetMode === "pr" ? "PR number (e.g. 42)" : "Git commit SHA";
    const wrapperCls = isInlineSub ? "card card-inset mt-10 p-10" : "card";
    const statusBadge = vfBusy
      ? "<span class='pill info'>Verifying...</span>"
      : "<span class='pill neutral'>Ready</span>";
    const headerHtml = isInlineSub
      ? "<div class='actions-row mb-6'><span class='fw-600 text-sm'>Verify Specific Rule / File / Target</span>" + (vfBusy ? "<span class='pill info'>Verifying...</span>" : "") + "</div>"
      : "<div class='card-title mb-4'>" +
          "<div class='actions-row'><strong>Fix Closure Verification</strong>" + statusBadge + "</div>" +
          "<span class='muted text-xs'>Structural closure &amp; regression check</span>" +
        "</div>";
    const errBanner = (!isInlineSub && panels.error.vf)
      ? "<div class='banner danger mb-8'>" + esc(panels.error.vf) + "</div>"
      : "";

    return "<div class='" + wrapperCls + "' id='au-vf-form-card'>" +
      headerHtml +
      errBanner +
      "<div class='muted text-xs mb-8'>Verify closure against working tree (<code>work</code>), pull request (<code>pr:N</code>), or commit (<code>commit:&lt;sha&gt;</code>).</div>" +
      (pickOpts
        ? "<div class='mb-8'>" + selectWrapHtml("au-vf-pick-finding", "class='toolbar-select-compact' aria-label='Pre-fill from scan finding'", pickOpts) + "</div>"
        : "") +
      "<div class='actions-row mb-6'>" +
        "<label for='au-vf-rule-inp' class='sr-only'>Rule ID or CWE</label>" +
        "<input id='au-vf-rule-inp' type='text' class='toolbar-input-grow' placeholder='rule_id or CWE (e.g. CWE-89)' value='" + esc(d.rule_id || "") + "' />" +
        "<label for='au-vf-file-inp' class='sr-only'>Repository-relative file path</label>" +
        "<input id='au-vf-file-inp' type='text' class='toolbar-input-grow' placeholder='file path (e.g. src/app.ts)' value='" + esc(d.file || "") + "' />" +
      "</div>" +
      "<div class='actions-row'>" +
        "<label for='au-vf-target-mode' class='sr-only'>Verification target</label>" +
        selectWrapHtml("au-vf-target-mode", "class='toolbar-select-compact' aria-label='Verification target'",
          "<option value='work'" + (d.targetMode === "work" ? " selected" : "") + ">Target: work</option>" +
          "<option value='pr'" + (d.targetMode === "pr" ? " selected" : "") + ">Target: pr:N</option>" +
          "<option value='commit'" + (d.targetMode === "commit" ? " selected" : "") + ">Target: commit:&lt;sha&gt;</option>"
        ) +
        "<label for='au-vf-target-ref' class='sr-only'>Target PR or commit SHA</label>" +
        "<input id='au-vf-target-ref' type='text' class='toolbar-input-grow" + (showRef ? "" : " hidden") + "' placeholder='" + esc(refPlaceholder) + "' value='" + esc(d.targetRef || "") + "' />" +
        "<label for='au-vf-timeout-inp' class='sr-only'>Timeout in seconds</label>" +
        "<input id='au-vf-timeout-inp' type='number' min='1' max='600' class='toolbar-select-compact' placeholder='Timeout (s)' value='" + esc(d.timeout || "") + "' title='Optional timeout in seconds (1-600)' />" +
        (canTools
          ? "<button type='button' id='au-vf-submit-btn' class='compact primary busy-lock'>Verify Fix</button>"
          : "<span class='muted text-xs'>Connect MCP server tools to run verification.</span>") +
      "</div>" +
    "</div>";
  }

  function renderDomainAuditRunnerControls(af, isEmptyCard) {
    const canTools = Boolean(state.hostCapabilities && state.hostCapabilities.serverTools);
    if (!canTools) return "";
    const curMode = af.daMode || "all";
    return "<div class='actions-row" + (isEmptyCard ? " mt-6" : "") + "'>" +
      "<label for='au-da-mode-sel' class='sr-only'>Domain audit mode</label>" +
      selectWrapHtml("au-da-mode-sel", "class='busy-lock toolbar-select-compact' aria-label='Domain audit mode'",
        "<option value='all'" + (curMode === "all" ? " selected" : "") + ">Mode: all</option>" +
        "<option value='ai_mcp'" + (curMode === "ai_mcp" ? " selected" : "") + ">Mode: ai_mcp</option>" +
        "<option value='iac_cicd'" + (curMode === "iac_cicd" ? " selected" : "") + ">Mode: iac_cicd</option>"
      ) +
      "<button type='button' id='au-run-da-btn' class='compact" + (isEmptyCard ? " primary" : "") + " busy-lock'>Run Domain Audit</button>" +
    "</div>";
  }

  function renderRedteamRunnerControls(af, isEmptyCard) {
    const canTools = Boolean(state.hostCapabilities && state.hostCapabilities.serverTools);
    if (!canTools) return "";
    const famVal = af.rtFamilies != null ? af.rtFamilies : "";
    const targetSrvVal = af.rtTargetServers != null ? af.rtTargetServers : "";
    const tVal = af.rtTimeout != null && String(af.rtTimeout).trim() !== "" ? af.rtTimeout : "10";
    const rt = state.tabData.redteam;
    const hasServerList = Boolean(rt && Array.isArray(rt.servers) && rt.servers.length);
    return "<div class='actions-row" + (isEmptyCard ? " mt-6" : "") + "'>" +
      "<label for='au-rt-families-inp' class='sr-only'>Red-team probe families</label>" +
      "<input id='au-rt-families-inp' type='text' class='toolbar-input-grow' placeholder='families (comma-sep, optional)' value='" + esc(famVal) + "' />" +
      "<label for='au-rt-targets-inp' class='sr-only'>Target MCP servers</label>" +
      "<input id='au-rt-targets-inp' type='text' class='toolbar-input-grow'" + (hasServerList ? " list='au-rt-servers-list'" : "") + " placeholder='target servers (comma-sep, optional)' value='" + esc(targetSrvVal) + "' />" +
      "<label for='au-rt-timeout-inp' class='sr-only'>Red-team timeout in seconds</label>" +
      "<input id='au-rt-timeout-inp' type='number' min='1' max='30' class='toolbar-select-compact' placeholder='10s' value='" + esc(tVal) + "' title='Sandbox timeout (1-30s)' />" +
      "<button type='button' id='au-run-rt-btn' class='compact" + (isEmptyCard ? " primary" : "") + " busy-lock'>Run Red-Team</button>" +
    "</div>";
  }

  function wireAuditsSummaryDelegation(summaryEl) {
    if (!summaryEl || summaryEl.dataset.wired === "true") return;
    summaryEl.dataset.wired = "true";
    const af = state.auditFilter;

    summaryEl.addEventListener("change", (ev) => {
      const target = ev.target;
      if (!target) return;
      if (target.id === "au-da-mode-sel") af.daMode = target.value;
    });

    summaryEl.addEventListener("input", (ev) => {
      const target = ev.target;
      if (!target) return;
      if (target.id === "au-rt-families-inp") af.rtFamilies = target.value;
      else if (target.id === "au-rt-targets-inp") af.rtTargetServers = target.value;
      else if (target.id === "au-rt-timeout-inp") af.rtTimeout = target.value;
    });

    summaryEl.addEventListener("click", (ev) => {
      const target = ev.target;
      if (!target || !target.closest) return;

      const filterBtn = target.closest(".au-status-filter, .au-svg-seg");
      if (filterBtn) {
        if (filterBtn.tagName === "A") ev.preventDefault();
        const next = filterBtn.getAttribute("data-au-status") || "all";
        af.status = (af.status === next) ? "all" : next;
        af.showAll = false;
        renderAudits();
        applyBusyState(true);
        requestNotifySize();
        return;
      }

      const clrBtn = target.closest(".au-clear-filter-btn");
      if (clrBtn) {
        if (clrBtn.tagName === "A") ev.preventDefault();
        af.status = "all";
        af.domain = "all";
        af.search = "";
        af.showAll = false;
        renderAudits();
        applyBusyState(true);
        requestNotifySize();
        return;
      }

      if (target.closest("#au-run-da-btn")) {
        triggerDomainAuditRun(af);
        return;
      }
      if (target.closest("#au-run-rt-btn")) {
        triggerRedteamRun(af, { _source: "rt" });
      }
    });
  }

  async function triggerDomainAuditRun(af) {
    const proj = resolveActiveAuditsProject();
    if (!proj) {
      showBanner("Enter a target project directory path first.", "warning");
      const projInp = document.getElementById("project-input");
      if (projInp && typeof projInp.focus === "function") projInp.focus();
      return null;
    }
    const modeSel = document.getElementById("au-da-mode-sel");
    const mode = (modeSel && modeSel.value) || af.daMode || "all";
    af.daMode = mode;
    if (proj !== (state.projectPath || "") && typeof syncProjectContext === "function") {
      syncProjectContext(proj, state.stateDir || "");
    }
    const panels = ensureAuditPanelState(af);
    const runSeq = ++auDaRunSeq;
    const reqEpoch = state.contextEpoch;
    panels.busy.da = true;
    panels.error.da = "";
    const res = await runProjectTool("appsec_domain_audit", proj, state.stateDir, { mode });
    if (runSeq !== auDaRunSeq || reqEpoch !== state.contextEpoch || (proj || "") !== (state.projectPath || "")) {
      return null;
    }
    panels.busy.da = false;
    if (res && !res.isError) {
      af.daShowMd = false;
      af.daShowAll = false;
      clearAuditExpandedPrefix(af, "da:");
      panels.error.da = "";
      if (state.activeTab === "audits") {
        renderAudits();
        requestNotifySize();
      }
    } else {
      panels.error.da = extractAuditErrorText(res, "Domain audit failed or was cancelled.");
      if (state.activeTab === "audits") {
        renderAudits();
        requestNotifySize();
      }
    }
    return res;
  }

  async function triggerRedteamRun(af, extraOpts) {
    const proj = resolveActiveAuditsProject();
    if (!proj) {
      showBanner("Enter a target project directory path first.", "warning");
      const projInp = document.getElementById("project-input");
      if (projInp && typeof projInp.focus === "function") projInp.focus();
      return null;
    }
    const o = extraOpts ? Object.assign({}, extraOpts) : {};
    const source = o._source === "probe" ? "probe" : "rt";
    delete o._source;

    const famEl = source === "probe"
      ? (document.getElementById("au-probe-families-inp") || document.getElementById("au-rt-families-inp"))
      : document.getElementById("au-rt-families-inp");
    const targetsEl = source === "probe" ? null : document.getElementById("au-rt-targets-inp");
    const tEl = source === "probe"
      ? (document.getElementById("au-probe-timeout-inp") || document.getElementById("au-rt-timeout-inp"))
      : document.getElementById("au-rt-timeout-inp");

    const rawFam = famEl ? famEl.value : (source === "probe" ? (af.probeFamilies != null ? af.probeFamilies : (af.rtFamilies || "")) : (af.rtFamilies || ""));
    const rawTargets = targetsEl ? targetsEl.value : (af.rtTargetServers || "");
    const fallbackT = source === "probe" && af.probeTimeout != null ? af.probeTimeout : (af.rtTimeout || "10");
    const rawT = tEl ? tEl.value : fallbackT;
    if (source === "probe") {
      af.probeFamilies = rawFam;
      af.probeTimeout = rawT;
    } else {
      af.rtFamilies = rawFam;
      af.rtTargetServers = rawTargets;
      af.rtTimeout = rawT;
    }

    const families = validateRedteamTokens(String(rawFam || "").split(","), "families", { disallowWildcard: false });
    if (families === null) return null;
    const targetServers = validateRedteamTokens(
      (Array.isArray(o.target_servers) && o.target_servers.length) ? o.target_servers : String(rawTargets || "").split(","),
      "target_servers",
      { disallowWildcard: false }
    );
    if (targetServers === null) return null;

    const args = Object.assign({ probe_live: false }, o);
    if (args.probe_live === true) {
      const allowlist = validateRedteamTokens(args.stdio_allowlist, "stdio_allowlist", { disallowWildcard: true });
      if (allowlist === null || !allowlist.length) {
        if (allowlist !== null) showBanner("Select at least one valid stdio MCP server for live probing.", "warning");
        return null;
      }
      args.stdio_allowlist = allowlist;
    } else {
      delete args.stdio_allowlist;
    }

    const parsedT = Number(rawT);
    args.timeout = Number.isFinite(parsedT) && parsedT >= 1 ? Math.min(30, Math.round(parsedT)) : 10;
    if (families.length) args.families = families;
    if (targetServers.length) args.target_servers = targetServers;

    if (proj !== (state.projectPath || "") && typeof syncProjectContext === "function") {
      syncProjectContext(proj, state.stateDir || "");
    }
    const panels = ensureAuditPanelState(af);
    const runSeq = ++auRtRunSeq;
    const reqEpoch = state.contextEpoch;
    panels.busy.rt = true;
    panels.error.rt = "";
    const res = await runProjectTool("appsec_redteam", proj, state.stateDir, args);
    if (runSeq !== auRtRunSeq || reqEpoch !== state.contextEpoch || (proj || "") !== (state.projectPath || "")) {
      return null;
    }
    panels.busy.rt = false;
    if (res && !res.isError) {
      af.rtShowAll = false;
      clearAuditExpandedPrefix(af, "rt:");
      if (source === "probe") {
        af.probeOpen = false;
        if (!args.probe_live && targetServers.length) {
          af.rtTargetServers = targetServers.join(", ");
        }
      }
      panels.error.rt = "";
      if (state.activeTab === "audits") {
        renderAudits();
        requestNotifySize();
      }
    } else {
      panels.error.rt = extractAuditErrorText(res, "Red-team execution failed or was cancelled.");
      if (state.activeTab === "audits") {
        renderAudits();
        requestNotifySize();
      }
    }
    return res;
  }

  async function loadAuditKindPage(kind, opts) {
    const isDa = kind === "domain_audit";
    const data = isDa ? state.tabData.domainAudit : state.tabData.redteam;
    if (!data || !state.hostCapabilities || !state.hostCapabilities.serverTools) return null;
    const existing = safeAuditItems(data, isDa ? "checks" : "probes");
    const o = opts || {};
    const toolIn = (state.hostInputsByTool && (isDa ? state.hostInputsByTool.appsec_domain_audit : state.hostInputsByTool.appsec_redteam)) || null;
    const hasMinSevFilter = Boolean(
      data.filtered_checks != null ||
      data.filtered_findings != null ||
      data.filtered_results != null ||
      data.filtered_probes != null ||
      (data.min_severity && String(data.min_severity).trim()) ||
      (toolIn && toolIn.min_severity && String(toolIn.min_severity).trim())
    );
    const rePageFromZero = Boolean(hasMinSevFilter && !data._rePagedUnfiltered && o.offset == null);
    const initOffset = auNumOrNull(data.offset != null ? data.offset : (toolIn && toolIn.offset));
    const defaultOffset = rePageFromZero
      ? 0
      : (data._nextPageOffset != null
          ? Math.max(0, Number(data._nextPageOffset))
          : (initOffset !== null && initOffset > 0 ? (initOffset + existing.length) : existing.length));
    const offset = o.offset != null ? Math.max(0, Number(o.offset)) : defaultOffset;
    const limit = o.limit != null ? Math.max(1, Math.min(200, Number(o.limit))) : 50;
    const args = {
      kind,
      offset,
      limit
    };
    const sd = state.stateDir || data.state_dir || "";
    const proj = state.projectPath || data.project || "";
    if (sd) args.state_dir = sd;
    else if (proj) args.project = proj;

    const reqSeq = isDa ? ++auDaPageSeq : ++auRtPageSeq;
    const targetProj = state.projectPath || "";
    const reqEpoch = state.contextEpoch;
    const useHelper = typeof pageFindingsKind === "function";
    if (!useHelper) {
      setStatus("Loading " + (isDa ? "domain audit" : "red-team") + " page...", "info");
      setToolRunning(true);
    }
    try {
      const rawRes = useHelper
        ? await pageFindingsKind(kind, args)
        : await callServerTool("appsec_ui_findings_page", args);
      const curSeq = isDa ? auDaPageSeq : auRtPageSeq;
      if (reqSeq !== curSeq || reqEpoch !== state.contextEpoch || (targetProj || "") !== (state.projectPath || "")) {
        if (!useHelper && state.inFlightCount === 0) setToolRunning(false);
        return null;
      }
      if (!useHelper) setToolRunning(false);
      const parsed = (rawRes && (rawRes.structuredContent || Array.isArray(rawRes.content)))
        ? parsePayload(rawRes)
        : rawRes;
      if (!useHelper && rawRes && rawRes.isError) {
        setStatus("Error", "danger");
        showBanner((rawRes.content && rawRes.content[0] && rawRes.content[0].text) || "Failed loading audit page.", "danger");
        ensureAuditPanelState(state.auditFilter).error[isDa ? "da" : "rt"] = extractAuditErrorText(rawRes, "Failed loading audit page.");
      } else if (parsed && parsed.cached && Array.isArray(parsed.items)) {
        const cleanItems = parsed.items.filter((it) => it && typeof it === "object");
        indexSearchHaystacks(cleanItems);
        const arrKey = isDa
          ? (Array.isArray(data.checks) ? "checks" : (Array.isArray(data.findings) ? "findings" : (Array.isArray(data.results) ? "results" : "checks")))
          : (Array.isArray(data.probes) ? "probes" : (Array.isArray(data.results) ? "results" : (Array.isArray(data.findings) ? "findings" : "probes")));
        const targetArr = rePageFromZero ? [] : (Array.isArray(data[arrKey]) ? data[arrKey].filter((it) => it && typeof it === "object") : []);
        let added = 0;
        const itemKey = (it) => {
          if (!it || typeof it !== "object") return "";
          if (it.id) return "id:" + it.id;
          if (it.finding_id) return "fid:" + it.finding_id;
          if (it.probe_id) return "pid:" + it.probe_id + "@" + (it.target_name || it.server || it.target || "");
          if (it.rule_id) return "rule:" + it.rule_id + "@" + (it.file || it.path || "") + ":" + (it.line != null ? it.line : (it.start_line != null ? it.start_line : ""));
          const fb = [
            it.check || it.name || it.probe || "",
            it.title || it.message || it.claim || it.detail || it.finding || "",
            it.domain || it.category || it.family || "",
            it.target_name || it.server || it.target || "",
            it.file || it.path || it.location || "",
            it.line != null ? it.line : (it.start_line != null ? it.start_line : "")
          ].join("|");
          return fb !== "|||||" ? ("fb:" + fb) : "";
        };
        if (offset === 0 && targetArr.length === 0) {
          const seenInit = new Set();
          const dedupedInit = [];
          for (const it of cleanItems) {
            const k = itemKey(it);
            if (k && seenInit.has(k)) continue;
            if (k) seenInit.add(k);
            dedupedInit.push(it);
          }
          data[arrKey] = dedupedInit;
          added = dedupedInit.length;
        } else {
          const seenKeys = new Set(targetArr.map(itemKey).filter(Boolean));
          for (const it of cleanItems) {
            const k = itemKey(it);
            if (k && seenKeys.has(k)) continue;
            if (k) seenKeys.add(k);
            targetArr.push(it);
            added++;
          }
          data[arrKey] = targetArr;
        }
        if (rePageFromZero) {
          data._rePagedUnfiltered = true;
          delete data.filtered_checks;
          delete data.filtered_findings;
          delete data.filtered_results;
          delete data.filtered_probes;
          delete data.min_severity;
        }
        const resolvedOffset = parsed.offset != null && Number.isFinite(Number(parsed.offset))
          ? Math.max(0, Number(parsed.offset))
          : offset;
        const returnedCount = parsed.returned != null && Number.isFinite(Number(parsed.returned))
          ? Math.max(0, Number(parsed.returned))
          : parsed.items.length;
        data._nextPageOffset = resolvedOffset + returnedCount;
        state.auditFilter[isDa ? "daPageOffset" : "rtPageOffset"] = data._nextPageOffset;
        state.auditFilter[isDa ? "daPageResult" : "rtPageResult"] = parsed;

        const exhausted = !parsed.has_more || parsed.items.length === 0;
        if (exhausted) {
          data.truncated = false;
          data.dropped_items = 0;
          data.ui_page_available = false;
          const exactTotal = (initOffset !== null && initOffset > 0 && !rePageFromZero && parsed.total != null && Number.isFinite(Number(parsed.total)))
            ? Number(parsed.total)
            : data[arrKey].length;
          if (isDa) {
            data.total_checks = exactTotal;
            if (data.total_findings != null) data.total_findings = exactTotal;
            if (data.findings_count != null) data.findings_count = exactTotal;
          } else {
            data.total_probes = exactTotal;
            if (data.probes_count != null) data.probes_count = exactTotal;
          }
        } else {
          data.truncated = true;
          if (parsed.total != null) {
            if (isDa) {
              if (data.total_checks == null && data.total_findings == null) data.total_checks = parsed.total;
            } else if (data.total_probes == null) {
              data.total_probes = parsed.total;
            }
          }
          if (added === 0 && offset > 0) {
            showToast("Page overlapped existing items; advancing cursor to offset " + data._nextPageOffset + ".", "info", 3000);
          }
        }
        if (isDa && data[arrKey].length > 150) state.auditFilter.daShowAll = true;
        if (!isDa && data[arrKey].length > 150) state.auditFilter.rtShowAll = true;
        if (!useHelper) restorePostureStatus();
      } else if (parsed) {
        data._pageCacheMiss = true;
        if (!useHelper) restorePostureStatus();
      }
    } catch (err) {
      const curSeq = isDa ? auDaPageSeq : auRtPageSeq;
      if (reqSeq !== curSeq || reqEpoch !== state.contextEpoch || (targetProj || "") !== (state.projectPath || "")) {
        if (!useHelper && state.inFlightCount === 0) setToolRunning(false);
        return null;
      }
      if (!useHelper) {
        setToolRunning(false);
        setStatus("Error", "danger");
        showBanner((err && err.message) || "Failed loading audit page.", "danger");
      }
      ensureAuditPanelState(state.auditFilter).error[isDa ? "da" : "rt"] = (err && err.message) || "Failed loading audit page.";
      return null;
    }
    if (typeof updateTabCounts === "function") updateTabCounts();
    if (state.activeTab === "audits") {
      renderAudits();
      applyBusyState(true);
      requestNotifySize();
    } else {
      markTabDirty("audits");
    }
    return true;
  }

  async function triggerVerifyFixFormRun(af) {
    const proj = resolveActiveAuditsProject();
    if (!proj) {
      showBanner("Enter a target project directory path first.", "warning");
      const projInp = document.getElementById("project-input");
      if (projInp && typeof projInp.focus === "function") projInp.focus();
      return null;
    }
    const d = ensureVfDraft(af);
    const ruleEl = document.getElementById("au-vf-rule-inp");
    const fileEl = document.getElementById("au-vf-file-inp");
    const modeEl = document.getElementById("au-vf-target-mode");
    const refEl = document.getElementById("au-vf-target-ref");
    const tEl = document.getElementById("au-vf-timeout-inp");
    if (ruleEl) d.rule_id = ruleEl.value.trim();
    if (fileEl) d.file = fileEl.value.trim();
    if (modeEl) d.targetMode = modeEl.value;
    if (refEl) d.targetRef = refEl.value.trim();
    if (tEl) d.timeout = tEl.value.trim();

    if (!d.finding_id && !(d.rule_id && d.file)) {
      showBanner("Provide both rule_id and file (or select a scan finding) to verify fix closure.", "warning");
      if (ruleEl && !d.rule_id) ruleEl.focus();
      else if (fileEl && !d.file) fileEl.focus();
      return null;
    }

    let targetStr = "work";
    const extraArgs = { project: proj };
    if (state.stateDir) extraArgs.state_dir = state.stateDir;
    if (d.targetMode === "pr") {
      const prNum = String(d.targetRef || "").replace(/^pr:/i, "").trim();
      if (!/^\d+$/.test(prNum)) {
        showBanner("Enter a numeric PR number (e.g. 42) to verify against pr:N.", "warning");
        if (refEl) refEl.focus();
        return null;
      }
      targetStr = "pr:" + prNum;
    } else if (d.targetMode === "commit") {
      const sha = String(d.targetRef || "").replace(/^commit:/i, "").trim();
      if (!sha || sha.startsWith("-") || /\s/.test(sha)) {
        showBanner("Enter a valid commit SHA (not starting with '-') to verify against commit:<sha>.", "warning");
        if (refEl) refEl.focus();
        return null;
      }
      targetStr = "commit:" + sha;
      extraArgs.commit = sha;
    }
    extraArgs.target = targetStr;
    if (d.rule_id && d.file) {
      extraArgs.rule_id = d.rule_id;
      extraArgs.file = d.file;
    }
    if (d.finding_id) extraArgs.finding_id = d.finding_id;
    const tNum = Number(d.timeout);
    if (d.timeout && Number.isFinite(tNum) && tNum >= 1) {
      extraArgs.timeout = Math.min(600, Math.round(tNum));
    }

    if (state.projectPath && proj !== state.projectPath && typeof syncProjectContext === "function") {
      syncProjectContext(proj, state.stateDir || "");
    }
    const panels = ensureAuditPanelState(af);
    const runSeq = ++auVfRunSeq;
    const reqEpoch = state.contextEpoch;
    const expectedProj = state.projectPath || proj;
    panels.busy.vf = true;
    panels.error.vf = "";
    const res = await verifyFixInWorkspace(extraArgs);
    if (runSeq !== auVfRunSeq || reqEpoch !== state.contextEpoch || (state.projectPath || proj) !== expectedProj) {
      return null;
    }
    panels.busy.vf = false;
    if (res && !res.isError) {
      af.vfFormOpen = false;
      af.reverifyTarget = "";
      clearAuditExpandedPrefix(af, "");
      panels.error.vf = "";
      if (state.activeTab === "audits") {
        renderAudits();
        requestNotifySize();
      }
    } else {
      panels.error.vf = extractAuditErrorText(res, "Fix verification failed or was cancelled.");
      if (state.activeTab === "audits") {
        renderAudits();
        requestNotifySize();
      }
    }
    return res;
  }

  function wireAuditsResultsDelegation(resultsEl) {
    if (!resultsEl || resultsEl.dataset.wired === "true") return;
    resultsEl.dataset.wired = "true";
    const af = state.auditFilter;

    const toggleDaRow = (rowEl, key) => {
      if (!rowEl || !key) return;
      if (!(af.expanded instanceof Set)) af.expanded = new Set();
      const willOpen = !af.expanded.has(key);
      if (willOpen) af.expanded.add(key);
      else af.expanded.delete(key);

      rowEl.setAttribute("aria-expanded", willOpen ? "true" : "false");
      rowEl.classList.toggle("selected-row", willOpen);
      const detailBox = rowEl.querySelector(".au-da-detail");
      if (detailBox) detailBox.classList.toggle("hidden", !willOpen);
      const caretEl = rowEl.querySelector(".row-caret");
      if (caretEl) caretEl.textContent = willOpen ? "\u25be" : "\u25b8";
      const menuBtn = rowEl.querySelector(".au-da-toggle-btn");
      if (menuBtn) menuBtn.textContent = willOpen ? "Hide Details" : "Inspect Details";
      requestNotifySize();
    };

    const toggleRtRow = (rowEl, key) => {
      if (!rowEl) return;
      const det = rowEl.querySelector("details.rt-payload-details");
      if (det) {
        det.open = !det.open;
        if (key) {
          if (det.open) af.expanded.add(key);
          else af.expanded.delete(key);
        }
        rowEl.setAttribute("aria-expanded", det.open ? "true" : "false");
        rowEl.classList.toggle("selected-row", det.open);
        const menuBtn = rowEl.querySelector(".au-rt-toggle-btn");
        if (menuBtn) menuBtn.textContent = det.open ? "Hide Payload" : "Toggle Payload";
        requestNotifySize();
      }
    };

    resultsEl.addEventListener("toggle", (ev) => {
      const det = ev.target;
      if (!(det instanceof HTMLDetailsElement) || !det.classList.contains("rt-payload-details")) return;
      const rowEl = det.closest("tr.rt-probe-row");
      if (!rowEl) return;
      const key = rowEl.getAttribute("data-au-key");
      if (key) {
        if (det.open) af.expanded.add(key);
        else af.expanded.delete(key);
      }
      rowEl.setAttribute("aria-expanded", det.open ? "true" : "false");
      rowEl.classList.toggle("selected-row", det.open);
      const menuBtn = rowEl.querySelector(".au-rt-toggle-btn");
      if (menuBtn) menuBtn.textContent = det.open ? "Hide Payload" : "Toggle Payload";
      requestNotifySize();
    }, true);

    resultsEl.addEventListener("input", (ev) => {
      const t = ev.target;
      if (!t) return;
      const d = ensureVfDraft(af);
      if (t.id === "au-vf-rule-inp") { d.rule_id = t.value; d.finding_id = ""; }
      else if (t.id === "au-vf-file-inp") { d.file = t.value; d.finding_id = ""; }
      else if (t.id === "au-vf-target-ref") d.targetRef = t.value;
      else if (t.id === "au-vf-timeout-inp") d.timeout = t.value;
      else if (t.id === "au-rt-families-inp") af.rtFamilies = t.value;
      else if (t.id === "au-probe-families-inp") af.probeFamilies = t.value;
      else if (t.id === "au-rt-targets-inp") af.rtTargetServers = t.value;
      else if (t.id === "au-rt-timeout-inp") af.rtTimeout = t.value;
      else if (t.id === "au-probe-timeout-inp") af.probeTimeout = t.value;
    });

    resultsEl.addEventListener("change", (ev) => {
      const t = ev.target;
      if (!t) return;
      const d = ensureVfDraft(af);
      if (t.id === "au-da-mode-sel") {
        af.daMode = t.value;
        return;
      }
      if (t.id === "au-vf-target-mode") {
        d.targetMode = t.value;
        const refInp = document.getElementById("au-vf-target-ref");
        if (refInp) {
          const showRef = d.targetMode === "pr" || d.targetMode === "commit";
          refInp.classList.toggle("hidden", !showRef);
          refInp.placeholder = d.targetMode === "pr" ? "PR number (e.g. 42)" : "Git commit SHA";
        }
        requestNotifySize();
        return;
      }
      if (t.id === "au-vf-reverify-target") {
        af.reverifyTarget = t.value;
        return;
      }
      if (t.id === "au-vf-pick-finding") {
        const rawIdx = String(t.value || "").trim();
        if (rawIdx === "") return;
        const idx = Number(rawIdx);
        const scanFindings = (state.tabData.scan && Array.isArray(state.tabData.scan.findings)) ? state.tabData.scan.findings : [];
        const picked = Number.isInteger(idx) && idx >= 0 && scanFindings[idx] && typeof scanFindings[idx] === "object"
          ? scanFindings[idx]
          : null;
        if (picked) {
          d.rule_id = picked.rule_id || "";
          d.file = picked.file || picked.path || "";
          d.finding_id = picked.id || picked.digest || picked.canonical_key || "";
          af.reverifyTarget = "";
          renderAuditResults();
          applyBusyState(true);
          requestNotifySize();
        }
      }
    });

    resultsEl.addEventListener("click", async (ev) => {
      const target = ev.target;
      if (!target || !target.closest) return;
      const da = state.tabData.domainAudit;
      const rt = state.tabData.redteam;
      const vf = state.tabData.verifyFix;

      const sortBtn = target.closest("th [data-sort-key], th [data-sort], .th-sort-btn");
      if (sortBtn) {
        const tbl = sortBtn.closest("table[data-sort-group]");
        const group = tbl ? tbl.getAttribute("data-sort-group") : "";
        const nextKey = sortBtn.getAttribute("data-sort-key") || sortBtn.getAttribute("data-sort") || "";
        if (nextKey && (group === "da" || group === "rt")) {
          const prop = group === "da" ? "daSort" : "rtSort";
          if (!af[prop] || typeof af[prop] !== "object") af[prop] = { key: "", dir: "asc" };
          af[prop] = toggleSortState(af[prop], nextKey, "asc");
          renderAuditResults();
          applyBusyState(true);
          requestNotifySize();
        }
        return;
      }

      if (target.closest("#au-vf-submit-btn")) {
        triggerVerifyFixFormRun(af);
        return;
      }

      if (target.closest("#au-vf-another-btn")) {
        af.vfFormOpen = !af.vfFormOpen;
        renderAuditResults();
        applyBusyState(true);
        requestNotifySize();
        return;
      }

      if (target.closest(".au-vf-rerun-gate-btn, #au-vf-rerun-gate-btn")) {
        closeOpenMenus(null);
        const proj = resolveActiveAuditsProject();
        if (!proj) {
          showBanner("Enter a target project directory path first.", "warning");
          return;
        }
        const gpArgs = typeof buildGatePolicyArgsFromState === "function" ? buildGatePolicyArgsFromState() : {};
        runProjectTool("appsec_gate", proj, state.stateDir, gpArgs);
        return;
      }

      if (target.closest("#au-run-da-btn")) {
        triggerDomainAuditRun(af);
        return;
      }

      if (target.closest("#au-da-md-toggle-btn")) {
        af.daShowMd = !af.daShowMd;
        renderAuditResults();
        applyBusyState(true);
        requestNotifySize();
        return;
      }

      const daMdCopyBtn = target.closest("#au-da-md-copy-btn");
      if (daMdCopyBtn && da && typeof da.markdown_report === "string") {
        await copyTextWithFallback(da.markdown_report, "Domain Audit Markdown", daMdCopyBtn);
        return;
      }

      if (target.closest("#au-da-load-more-btn, .au-da-load-more-btn")) {
        loadAuditKindPage("domain_audit");
        return;
      }

      if (target.closest("#au-rt-load-more-btn, .au-rt-load-more-btn")) {
        loadAuditKindPage("redteam");
        return;
      }

      if (target.closest("#au-run-rt-btn")) {
        triggerRedteamRun(af, { _source: "rt" });
        return;
      }

      if (target.closest("#au-rt-config-btn")) {
        af.rtConfigOpen = !af.rtConfigOpen;
        renderAuditResults();
        applyBusyState(true);
        requestNotifySize();
        return;
      }

      if ((target.closest("#au-reverify-btn") || target.closest("#au-vf-refresh-link")) && vf) {
        syncVerifyFixState(af, vf);
        const proj = resolveActiveAuditsProject() || vf.project || "";
        if (!proj) {
          showBanner("Enter a target project directory path first.", "warning");
          return;
        }
        const revSel = document.getElementById("au-vf-reverify-target");
        const nextTarget = (revSel && revSel.value) || af.reverifyTarget || vf.target || "work";
        if (state.projectPath && proj !== state.projectPath && typeof syncProjectContext === "function") {
          syncProjectContext(proj, state.stateDir || vf.state_dir || "");
        }
        const panels = ensureAuditPanelState(af);
        const runSeq = ++auVfRunSeq;
        const reqEpoch = state.contextEpoch;
        const expectedProj = state.projectPath || proj;
        panels.busy.vf = true;
        panels.error.vf = "";
        const res = await verifyFixInWorkspace({
          project: proj,
          state_dir: state.stateDir || vf.state_dir || "",
          finding_id: vf.finding_id || "",
          rule_id: vf.rule_id || "",
          file: vf.file || "",
          target: nextTarget
        });
        if (runSeq !== auVfRunSeq || reqEpoch !== state.contextEpoch || (state.projectPath || proj) !== expectedProj) {
          return;
        }
        panels.busy.vf = false;
        if (res && !res.isError) {
          panels.error.vf = "";
        } else {
          panels.error.vf = extractAuditErrorText(res, "Fix re-verification failed or was cancelled.");
        }
        if (state.activeTab === "audits") {
          renderAudits();
          requestNotifySize();
        }
        return;
      }

      if (target.closest("#au-vf-pin-btn") && vf) {
        closeOpenMenus(null);
        const { verdict } = resolveVerifyFixClosure(vf);
        const vfPinKey = "vf:" + (vf.finding_id || vf.rule_id || vf.file || "closure");
        togglePinContext({
          key: vfPinKey,
          kind: "verify_fix",
          label: "Verify " + (vf.rule_id || shortId(vf.finding_id) || verdict),
          text: buildAuditAiPrompt("explain", "fix closure verification", vf.rule_id || shortId(vf.finding_id) || "closure", verdict, vf.file || "", vf.message || vf.summary || "", vf.finding_id ? "finding_id: " + vf.finding_id : "")
        });
        return;
      }

      const vfAiBtn = target.closest("#au-vf-ai-btn, #au-vf-ai-explain-btn");
      if (vfAiBtn && vf) {
        closeOpenMenus(null);
        const mode = vfAiBtn.id === "au-vf-ai-explain-btn" ? "explain" : "fix";
        const { verdict } = resolveVerifyFixClosure(vf);
        sendAiMessage(buildAuditAiPrompt(mode, "fix closure verification", vf.rule_id || shortId(vf.finding_id) || "closure", verdict, vf.file || "", vf.message || vf.summary || "", vf.finding_id ? "finding_id: " + vf.finding_id : ""));
        return;
      }

      const fJump = target.closest(".au-fid-jump");
      if (fJump) {
        ev.stopPropagation();
        closeOpenMenus(null);
        const fid = fJump.getAttribute("data-fid");
        const fb = fJump.getAttribute("data-fallback") || "";
        if (fid) jumpToFinding(fid, fb);
        return;
      }

      const remJump = target.closest(".au-rem-jump");
      if (remJump) {
        ev.stopPropagation();
        closeOpenMenus(null);
        const fid = remJump.getAttribute("data-fid") || "";
        const fb = remJump.getAttribute("data-fallback") || "";
        if (fid && state.remediationByFindingId && state.remediationByFindingId[fid]) {
          state.tabData.remediation = state.remediationByFindingId[fid];
          state.remediationView.activeKey = fid;
          selectTab("remediation");
          if (typeof renderAll === "function") renderAll();
          return;
        }
        if (fid && typeof remediateFinding === "function") {
          remediateFinding(fid, state.tabData.scan);
          return;
        }
        if (fid || fb) jumpToFinding(fid || null, fb);
        return;
      }

      const gateJump = target.closest(".au-gate-jump");
      if (gateJump) {
        ev.stopPropagation();
        closeOpenMenus(null);
        selectTab("overview");
        if (typeof renderAll === "function") renderAll();
        const gateEl = document.querySelector("#ov-gate-policy-menu > summary, #tab-overview .danger-border, #tab-overview .card");
        if (gateEl && typeof gateEl.scrollIntoView === "function") {
          gateEl.scrollIntoView({ block: "nearest" });
        }
        if (gateEl && typeof gateEl.focus === "function") {
          try { gateEl.focus({ preventScroll: true }); } catch (_) {}
        }
        return;
      }

      const tJump = target.closest(".au-tag-jump");
      if (tJump) {
        ev.stopPropagation();
        closeOpenMenus(null);
        const tag = tJump.getAttribute("data-tag");
        if (tag) jumpToFinding("", tag);
        return;
      }

      const fBtn = target.closest(".open-file-btn");
      if (fBtn) {
        ev.stopPropagation();
        closeOpenMenus(null);
        const file = fBtn.getAttribute("data-file");
        if (file) openFileInAuxPane(file, da || vf || rt, fBtn);
        return;
      }

      const daToggleBtn = target.closest(".au-da-toggle-btn");
      if (daToggleBtn) {
        ev.stopPropagation();
        closeOpenMenus(null);
        const key = daToggleBtn.getAttribute("data-au-key");
        const row = key ? resultsEl.querySelector("tr.au-da-row[data-au-key='" + cssEsc(key) + "']") : null;
        if (row) toggleDaRow(row, key);
        return;
      }

      const daPinBtn = target.closest(".au-da-pin-btn");
      if (daPinBtn) {
        ev.stopPropagation();
        closeOpenMenus(null);
        const daItems = safeAuditItems(state.tabData.domainAudit, "checks");
        const item = daItems[Number(daPinBtn.getAttribute("data-idx"))];
        if (!item) return;
        const name = item.rule_id || item.check || item.name || item.id || "-";
        const st = resolveDomainAuditStatus(item);
        const lineNum = item.line != null ? item.line : item.start_line;
        const loc = item.file ? (lineNum != null ? item.file + ":" + lineNum : item.file) : (item.location || "");
        const detail = item.title || item.message || item.claim || item.detail || item.summary || "";
        const pinKey = "da:" + (item.id || item.rule_id || name) + "@" + loc;
        togglePinContext({
          key: pinKey,
          kind: "domain_audit",
          label: shortId(name),
          text: buildAuditAiPrompt("explain", "domain audit check", name, st, loc, detail, item.remediation_draft || item.evidence || "")
        });
        return;
      }

      const daAiBtn = target.closest(".au-da-ai-btn");
      if (daAiBtn) {
        ev.stopPropagation();
        closeOpenMenus(null);
        const daItems = safeAuditItems(state.tabData.domainAudit, "checks");
        const item = daItems[Number(daAiBtn.getAttribute("data-idx"))];
        if (!item) return;
        const mode = daAiBtn.getAttribute("data-mode") || "explain";
        const name = item.rule_id || item.check || item.name || item.id || "-";
        const st = resolveDomainAuditStatus(item);
        const lineNum = item.line != null ? item.line : item.start_line;
        const loc = item.file ? (lineNum != null ? item.file + ":" + lineNum : item.file) : (item.location || "");
        const detail = item.title || item.message || item.claim || item.detail || item.summary || "";
        sendAiMessage(buildAuditAiPrompt(mode, "domain audit check", name, st, loc, detail, item.remediation_draft || item.evidence || ""));
        return;
      }

      const rtToggleBtn = target.closest(".au-rt-toggle-btn");
      if (rtToggleBtn) {
        ev.stopPropagation();
        closeOpenMenus(null);
        const key = rtToggleBtn.getAttribute("data-au-key");
        const row = key ? resultsEl.querySelector("tr.rt-probe-row[data-au-key='" + cssEsc(key) + "']") : null;
        if (row) toggleRtRow(row, key);
        return;
      }

      const rtPinBtn = target.closest(".au-rt-pin-btn");
      if (rtPinBtn) {
        ev.stopPropagation();
        closeOpenMenus(null);
        const rtItems = safeAuditItems(state.tabData.redteam, "probes");
        const p = rtItems[Number(rtPinBtn.getAttribute("data-idx"))];
        if (!p) return;
        const st = resolveRedteamStatus(p);
        const probeId = p.probe_id || p.id || p.probe || p.name || "-";
        const targetName = p.target_name || p.server || p.target || p.family || "-";
        const detail = p.detail || p.message || p.finding || "";
        const pinKey = "rt:" + probeId + "@" + targetName;
        togglePinContext({
          key: pinKey,
          kind: "redteam_probe",
          label: probeId,
          text: buildAuditAiPrompt("explain", "MCP red-team probe", probeId, st, targetName, detail, [p.redacted_payload, p.redacted_response].filter(Boolean).join(" | "))
        });
        return;
      }

      const rtAiBtn = target.closest(".au-rt-ai-btn");
      if (rtAiBtn) {
        ev.stopPropagation();
        closeOpenMenus(null);
        const rtItems = safeAuditItems(state.tabData.redteam, "probes");
        const p = rtItems[Number(rtAiBtn.getAttribute("data-idx"))];
        if (!p) return;
        const mode = rtAiBtn.getAttribute("data-mode") || "explain";
        const st = resolveRedteamStatus(p);
        const probeId = p.probe_id || p.id || p.probe || p.name || "-";
        const targetName = p.target_name || p.server || p.target || p.family || "-";
        const detail = p.detail || p.message || p.finding || "";
        sendAiMessage(buildAuditAiPrompt(mode, "MCP red-team probe", probeId, st, targetName, detail, [p.redacted_payload, p.redacted_response].filter(Boolean).join(" | ")));
        return;
      }

      if (target.closest("#au-probe-toggle-btn")) {
        af.probeOpen = !af.probeOpen;
        renderAuditResults();
        applyBusyState(true);
        requestNotifySize();
        return;
      }

      if (target.closest("#au-probe-cancel-btn")) {
        af.probeOpen = false;
        renderAuditResults();
        applyBusyState(true);
        requestNotifySize();
        return;
      }

      if (target.closest("#au-probe-run-btn")) {
        const checkedBoxes = Array.from(resultsEl.querySelectorAll(".au-probe-srv-chk:checked"));
        const rawNames = checkedBoxes.map((inp) => inp.value).filter(Boolean);
        if (!rawNames.length) {
          showBanner("Select at least one MCP server for live sandbox probing.", "warning");
          return;
        }
        const selectedServers = validateRedteamTokens(rawNames, "target_servers", { disallowWildcard: true });
        if (!selectedServers || !selectedServers.length) return;
        const stdioServers = checkedBoxes
          .filter((inp) => {
            const tr = String(inp.getAttribute("data-transport") || "").trim().toLowerCase();
            return !tr || tr === "stdio";
          })
          .map((inp) => String(inp.value || "").trim())
          .filter(Boolean);
        if (!stdioServers.length) {
          showBanner("Live stdio probing requires at least one stdio MCP server (selected servers use non-stdio transports).", "warning");
          return;
        }
        triggerRedteamRun(af, {
          _source: "probe",
          probe_live: true,
          target_servers: selectedServers,
          stdio_allowlist: stdioServers
        });
        return;
      }

      if (target.closest("#au-probe-static-btn")) {
        const rawNames = Array.from(resultsEl.querySelectorAll(".au-probe-srv-chk:checked")).map((inp) => inp.value).filter(Boolean);
        if (!rawNames.length) {
          showBanner("Select at least one MCP server for targeted static audit.", "warning");
          return;
        }
        const selectedServers = validateRedteamTokens(rawNames, "target_servers", { disallowWildcard: false });
        if (!selectedServers || !selectedServers.length) return;
        triggerRedteamRun(af, {
          _source: "probe",
          probe_live: false,
          target_servers: selectedServers
        });
        return;
      }

      const showAllBtn = target.closest(".au-show-all");
      if (showAllBtn) {
        const grp = showAllBtn.getAttribute("data-group") || "";
        if (grp === "da") af.daShowAll = true;
        else if (grp === "rt") af.rtShowAll = true;
        else af.showAll = true;
        renderAuditResults();
        applyBusyState(true);
        requestNotifySize();
        return;
      }

      const daRow = target.closest("tr.au-da-row");
      if (daRow && resultsEl.contains(daRow) && !shouldIgnoreRowClick(ev)) {
        toggleDaRow(daRow, daRow.getAttribute("data-au-key"));
        return;
      }

      const rtRow = target.closest("tr.rt-probe-row");
      if (rtRow && resultsEl.contains(rtRow) && !shouldIgnoreRowClick(ev)) {
        toggleRtRow(rtRow, rtRow.getAttribute("data-au-key"));
      }
    });

    resultsEl.addEventListener("keydown", (ev) => {
      const row = ev.target;
      if (!row || !row.classList) return;
      if (ev.key !== "Enter" && ev.key !== " ") return;
      if (row.classList.contains("au-da-row")) {
        ev.preventDefault();
        toggleDaRow(row, row.getAttribute("data-au-key"));
      } else if (row.classList.contains("rt-probe-row") && row.querySelector("details.rt-payload-details")) {
        ev.preventDefault();
        toggleRtRow(row, row.getAttribute("data-au-key"));
      }
    });
  }

  function renderAudits() {
    const el = document.getElementById("tab-audits");
    if (!el) return;
    const da = state.tabData.domainAudit;
    const rt = state.tabData.redteam;
    const vf = state.tabData.verifyFix;
    const af = state.auditFilter;
    syncVerifyFixState(af, vf);
    const panels = ensureAuditPanelState(af);
    const hasAnyPanelError = Boolean(panels.error.da || panels.error.rt || panels.error.vf);

    if (!da && !rt && !vf && !hasAnyPanelError && (state.isToolRunning || panels.busy.da || panels.busy.rt || panels.busy.vf)) {
      el.innerHTML = "<div class='grid'>" + [1, 2, 3, 4].map(() => "<div class='card'><div class='skeleton-row sk-w-60 mb-8'></div><div class='skeleton-row sk-w-40 sk-h-20'></div></div>").join("") + "</div>" + renderSkeletonCard(5);
      return;
    }

    const snap = captureFocusAndScroll(el);
    if (!(af.expanded instanceof Set)) af.expanded = new Set();

    const daItems = safeAuditItems(da, "checks");
    const rtItems = safeAuditItems(rt, "probes");

    let passCount = 0;
    let warnCount = 0;
    let failCount = 0;
    let infoCount = 0;
    for (const c of daItems) {
      const cls = classifyAuditStatus(resolveDomainAuditStatus(c));
      if (cls === "pass") passCount++;
      else if (cls === "warn") warnCount++;
      else if (cls === "fail") failCount++;
      else infoCount++;
    }
    for (const p of rtItems) {
      const cls = classifyAuditStatus(resolveRedteamStatus(p));
      if (cls === "pass") passCount++;
      else if (cls === "warn") warnCount++;
      else if (cls === "fail") failCount++;
      else infoCount++;
    }

    const daTotalCount = da ? resolveDaTotalCount(da, daItems) : 0;
    const rtTotalCount = rt ? resolveRtTotalCount(rt, rtItems) : 0;
    const totalAuditItems = daTotalCount + rtTotalCount + (vf ? 1 : 0);
    const totalSubParts = [];
    if (da) {
      totalSubParts.push((daTotalCount > daItems.length ? (daItems.length + "/" + daTotalCount) : daTotalCount) + " checks");
    }
    if (rt) {
      totalSubParts.push((rtTotalCount > rtItems.length ? (rtItems.length + "/" + rtTotalCount) : rtTotalCount) + " probes");
    }
    if (vf) totalSubParts.push("1 closure");
    if (infoCount > 0) totalSubParts.push(infoCount + " info");

    const daDomainSet = new Set(daItems.map((c) => resolveDomainAuditDomain(c)).filter(Boolean));
    const rtDomainSet = new Set(rtItems.map((p) => p.domain || p.family || p.category).filter(Boolean));
    const allDomains = Array.from(new Set([...daDomainSet, ...rtDomainSet]));
    if (af.domain !== "all" && !allDomains.includes(af.domain)) af.domain = "all";

    if (!el.querySelector("#au-results")) {
      el.innerHTML =
        "<div id='au-summary'></div>" +
        "<div id='au-vf-section'></div>" +
        "<div id='au-toolbar' class='toolbar hidden'>" +
          "<label for='au-search' class='sr-only'>Search audits and probes</label>" +
          "<input id='au-search' type='search' class='toolbar-input-grow' placeholder='Search checks, probes, files, servers... (/)' aria-label='Search audits and probes' />" +
          "<label for='au-status-sel' class='sr-only'>Filter audit status</label>" +
          selectWrapHtml("au-status-sel", "class='toolbar-select-compact' aria-label='Filter audit status'",
            [["all", "All Statuses"], ["fail", "Fail / Vuln"], ["warn", "Warn"], ["pass", "Pass / Blocked"], ["info", "Info"]].map(([val, lbl]) =>
              "<option value='" + val + "'>" + lbl + "</option>"
            ).join("")
          ) +
          "<label for='au-domain-sel' class='sr-only'>Filter audit domain or probe family</label>" +
          selectWrapHtml("au-domain-sel", "class='toolbar-select-compact' aria-label='Filter audit domain or probe family'", "<option value='all'>All Domains &amp; Families</option>") +
          "<a href='#' id='au-clear-link' class='clear-link hidden'>Clear</a>" +
        "</div>" +
        "<div id='au-results'></div>";

      const searchEl = document.getElementById("au-search");
      const resetAuCaps = () => { af.showAll = false; af.daShowAll = false; af.rtShowAll = false; };
      const debouncedAuSearch = debounce(() => {
        resetAuCaps();
        renderAuditResults();
        applyBusyState(true);
        requestNotifySize();
      }, 180);

      if (searchEl) {
        searchEl.addEventListener("input", () => {
          af.search = searchEl.value;
          debouncedAuSearch();
        });
        searchEl.addEventListener("keydown", (ev) => {
          if (ev.key === "Enter") {
            debouncedAuSearch.cancel();
            af.search = searchEl.value;
            resetAuCaps();
            renderAuditResults();
            applyBusyState(true);
            requestNotifySize();
          }
        });
      }
      const statusSel = document.getElementById("au-status-sel");
      if (statusSel) {
        statusSel.addEventListener("change", () => {
          debouncedAuSearch.cancel();
          af.status = statusSel.value;
          resetAuCaps();
          renderAudits();
          applyBusyState(true);
          requestNotifySize();
        });
      }
      const domSel = document.getElementById("au-domain-sel");
      if (domSel) {
        domSel.addEventListener("change", () => {
          debouncedAuSearch.cancel();
          af.domain = domSel.value;
          resetAuCaps();
          renderAudits();
          applyBusyState(true);
          requestNotifySize();
        });
      }
      const clrBtn = document.getElementById("au-clear-link");
      if (clrBtn) {
        clrBtn.addEventListener("click", (ev) => {
          ev.preventDefault();
          debouncedAuSearch.cancel();
          af.status = "all";
          af.domain = "all";
          af.search = "";
          resetAuCaps();
          renderAudits();
          applyBusyState(true);
          requestNotifySize();
        });
      }

      wireAuditsSummaryDelegation(document.getElementById("au-summary"));
      wireAuditsResultsDelegation(document.getElementById("au-vf-section"));
      wireAuditsResultsDelegation(document.getElementById("au-results"));
    }

    const summaryEl = document.getElementById("au-summary");
    if (summaryEl) {
      if (!da && !rt && !vf) {
        const canTools = Boolean(state.hostCapabilities && state.hostCapabilities.serverTools);
        const daBusy = isAuditToolRunning("appsec_domain_audit", af, "da");
        const rtBusy = isAuditToolRunning("appsec_redteam", af, "rt");
        summaryEl.innerHTML = "<div class='card'>" +
          "<div class='card-title'><span>Audits, Red-Team &amp; Verification</span></div>" +
          "<div class='muted mb-8'>Run AI/MCP &amp; IaC/CI-CD domain audits, execute MCP adversarial red-team probes, or verify fix closure below.</div>" +
          (canTools
            ? "<div class='grid'>" +
                "<div class='card card-inset p-10'>" +
                  "<div class='actions-row mb-4'><span class='fw-600 text-sm'>AI/MCP &amp; IaC Domain Audit</span>" + (daBusy ? "<span class='pill info'>Running...</span>" : "") + "</div>" +
                  (panels.error.da ? "<div class='banner danger mb-6'>" + esc(panels.error.da) + "</div>" : "") +
                  renderDomainAuditRunnerControls(af, true) +
                "</div>" +
                "<div class='card card-inset p-10'>" +
                  "<div class='actions-row mb-4'><span class='fw-600 text-sm'>MCP Adversarial Red-Team</span>" + (rtBusy ? "<span class='pill info'>Running...</span>" : "") + "</div>" +
                  (panels.error.rt ? "<div class='banner danger mb-6'>" + esc(panels.error.rt) + "</div>" : "") +
                  renderRedteamRunnerControls(af, true) +
                "</div>" +
              "</div>"
            : ((panels.error.da ? "<div class='banner danger mb-6'>" + esc(panels.error.da) + "</div>" : "") +
               (panels.error.rt ? "<div class='banner danger mb-6'>" + esc(panels.error.rt) + "</div>" : "") +
               "<div class='muted text-xs'>Connect MCP server tools to run audits and red-team probes from this panel.</div>")) +
        "</div>";
      } else {
        const kpiHtml = "<div class='grid'>" +
          "<div class='card'><div class='card-label'>Pass / Blocked</div><div class='card-val text-success'>" + esc(passCount) + "</div></div>" +
          "<div class='card'><div class='card-label'>Warnings</div><div class='card-val text-warning'>" + esc(warnCount) + "</div></div>" +
          "<div class='card'><div class='card-label'>Fail / Vulnerable</div><div class='card-val text-danger'>" + esc(failCount) + "</div></div>" +
          "<div class='card'><div class='card-label'>Audit Items</div><div class='card-val'>" + esc(totalAuditItems) + "</div>" +
            (totalSubParts.length ? "<div class='card-sub'>" + esc(totalSubParts.join(" \u00b7 ")) + "</div>" : "") +
          "</div>" +
        "</div>";
        summaryEl.innerHTML = kpiHtml + renderAuditsBreakdownSvg(passCount, warnCount, failCount, infoCount, af.status);
      }
    }

    const toolbarEl = document.getElementById("au-toolbar");
    if (toolbarEl) {
      const showFilters = daItems.length > 0 || rtItems.length > 0;
      toolbarEl.classList.toggle("hidden", !showFilters);
      const searchEl = document.getElementById("au-search");
      if (searchEl && document.activeElement !== searchEl && searchEl.value !== (af.search || "")) {
        searchEl.value = af.search || "";
      }
      const statusSel = document.getElementById("au-status-sel");
      if (statusSel && statusSel.value !== af.status) statusSel.value = af.status;
      const domSel = document.getElementById("au-domain-sel");
      if (domSel) {
        const domWrap = domSel.closest(".select-wrap") || domSel;
        domWrap.classList.toggle("hidden", allDomains.length === 0);
        domSel.innerHTML = "<option value='all'>All Domains &amp; Families</option>" +
          allDomains.map((d) => {
            const lbl = (rtDomainSet.has(d) && !daDomainSet.has(d)) ? (d + " (Family)") : d;
            return "<option value='" + esc(d) + "'" + (af.domain === d ? " selected" : "") + ">" + esc(lbl) + "</option>";
          }).join("");
        domSel.value = af.domain;
      }
    }

    renderAuditResults();
    restoreFocusAndScroll(el, snap);
  }

  function renderDaFileListPillGroup(label, files) {
    if (!Array.isArray(files) || !files.length) return "";
    const inlineFiles = files.slice(0, 4);
    const chips = inlineFiles.map((fp) =>
      "<button type='button' class='pill neutral cursor-pointer open-file-btn' data-file='" + esc(fp) + "' title='Open " + esc(fp) + "'>" + esc(basenamePath(fp) || fp) + "</button>"
    ).join("");
    const more = files.length > 4
      ? "<span class='muted mono text-xs'>+" + (files.length - 4) + " more</span>"
      : "";
    return "<div class='actions-row'>" +
      "<span class='muted text-xs fw-600'>" + esc(label) + " (" + esc(files.length) + "):</span>" +
      chips + more +
    "</div>";
  }

  function renderDaSummaryMetaHtml(da) {
    const s = da && da.summary && typeof da.summary === "object" ? da.summary : null;
    if (!s) return "";
    const aiFiles = Array.isArray(s.ai_mcp_configs) ? s.ai_mcp_configs : [];
    const iacFiles = Array.isArray(s.iac_cicd_files) ? s.iac_cicd_files : [];
    const skipped = auNumOrNull(s.skipped_or_unreadable);
    if (!aiFiles.length && !iacFiles.length && skipped === null) return "";
    return "<div class='card card-inset p-8 mb-8 au-da-summary-strip'>" +
      "<div class='actions-row justify-between'>" +
        "<div class='actions-row gap-8'>" +
          renderDaFileListPillGroup("AI/MCP Configs", aiFiles) +
          renderDaFileListPillGroup("IaC/CI-CD Files", iacFiles) +
        "</div>" +
        (skipped !== null
          ? "<span class='pill " + (skipped > 0 ? "warning" : "neutral") + " tabular'>" + esc(skipped) + " skipped/unreadable</span>"
          : "") +
      "</div>" +
    "</div>";
  }

  function renderAuditResults() {
    const el = document.getElementById("tab-audits");
    const resultsEl = document.getElementById("au-results");
    if (!el || !resultsEl) return;
    const snap = captureFocusAndScroll(resultsEl);

    const da = state.tabData.domainAudit;
    const rt = state.tabData.redteam;
    const vf = state.tabData.verifyFix;
    const af = state.auditFilter;
    syncVerifyFixState(af, vf);
    const panels = ensureAuditPanelState(af);
    const daBusy = isAuditToolRunning("appsec_domain_audit", af, "da");
    const rtBusy = isAuditToolRunning("appsec_redteam", af, "rt");
    const vfBusy = isAuditToolRunning("appsec_verify_fix", af, "vf");
    if (!(af.expanded instanceof Set)) af.expanded = new Set();

    const clrBtn = document.getElementById("au-clear-link");
    const hasFilter = af.status !== "all" || af.domain !== "all" || Boolean(af.search && af.search.trim());
    if (clrBtn) clrBtn.classList.toggle("hidden", !hasFilter);

    const canMsg = Boolean(state.hostCapabilities && state.hostCapabilities.message);
    const canPin = Boolean(state.hostCapabilities && state.hostCapabilities.updateModelContext);
    const hasTools = Boolean(state.hostCapabilities && state.hostCapabilities.serverTools);
    const hasProjTools = Boolean(hasTools && state.projectPath);
    const q = String(af.search || "").trim().toLowerCase();

    const matchesStatusFilter = (stStr) => {
      if (af.status === "all") return true;
      return classifyAuditStatus(stStr) === af.status;
    };

    const daItems = safeAuditItems(da, "checks");
    const rtItems = safeAuditItems(rt, "probes");

    const daIndexMap = new Map();
    daItems.forEach((c, idx) => daIndexMap.set(c, idx));
    const rtIndexMap = new Map();
    rtItems.forEach((p, idx) => rtIndexMap.set(p, idx));

    const vfSectionEl = document.getElementById("au-vf-section");
    let vfHtml = "";
    let html = "";

    if (vf) {
      const { verdictClosed, verdict } = resolveVerifyFixClosure(vf);
      const showExtraReintroPill = Boolean(vf.reintroduced && String(verdict).toLowerCase() !== "reintroduced");
      const vfChecks = (Array.isArray(vf.checks) ? vf.checks : []).filter((vc) => vc && typeof vc === "object");
      const vfCanReverify = Boolean(hasProjTools && (vf.finding_id || (vf.rule_id && vf.file)));
      const vfPinKey = "vf:" + (vf.finding_id || vf.rule_id || vf.file || "closure");
      const vfErrMsg = panels.error.vf || (vf.ok === false ? (vf.error || vf.raw_output || "") : "");
      const vfTs = state.tabTimestamps && state.tabTimestamps.verifyFix;
      const vfFreshness = vfTs
        ? "<span class='freshness-meta muted mono'>Updated <span data-ts='" + esc(vfTs) + "'>" + esc(formatAge(vfTs)) + "</span>" +
            (vfCanReverify ? " \u00b7 <button type='button' id='au-vf-refresh-link' class='link-btn busy-lock'>\u21bb Refresh</button>" : "") +
          "</span>"
        : (vfCanReverify ? "<button type='button' id='au-vf-refresh-link' class='link-btn busy-lock'>\u21bb Refresh</button>" : "");
      const vfMenuItems = [
        vf.file ? "<button type='button' role='menuitem' class='open-file-btn' data-file='" + esc(vf.file) + "'>" + (state.auxPaneSupported !== false ? "Open File" : "Copy Path") + "</button>" : "",
        vf.finding_id ? "<button type='button' role='menuitem' class='au-fid-jump' data-fid='" + esc(vf.finding_id) + "' data-fallback='" + esc(vf.rule_id || vf.file || "") + "'>Inspect Finding</button>" : "",
        (vf.finding_id && !verdictClosed) ? "<button type='button' role='menuitem' class='au-rem-jump' data-fid='" + esc(vf.finding_id) + "' data-fallback='" + esc(vf.rule_id || vf.file || "") + "'>Remediate</button>" : "",
        hasProjTools ? "<button type='button' role='menuitem' class='au-vf-rerun-gate-btn busy-lock'>Re-run Gate</button>" : "",
        "<button type='button' role='menuitem' class='au-gate-jump'>Gate Policy \u2192</button>",
        canPin ? "<button type='button' role='menuitem' id='au-vf-pin-btn'>" + (isPinnedKey(vfPinKey) ? "Unpin Context" : "Pin to Context") + "</button>" : "",
        canMsg ? "<button type='button' role='menuitem' id='au-vf-ai-explain-btn'>Ask AI to Explain</button>" : "",
        (canMsg && !verdictClosed) ? "<button type='button' role='menuitem' id='au-vf-ai-btn'>Ask AI to Fix</button>" : ""
      ].filter(Boolean).join("");
      const vfMenuHtml = vfMenuItems
        ? "<details id='au-vf-menu' class='menu-dropdown'>" +
            "<summary class='menu-trigger-ghost' aria-haspopup='menu' aria-expanded='false' aria-label='Fix verification actions'>\u22ef</summary>" +
            "<div class='menu-popover' role='menu'>" + vfMenuItems + "</div>" +
          "</details>"
        : "";

      const curRevTarget = af.reverifyTarget || vf.target || "work";
      const revTargetControl = vfCanReverify
        ? selectWrapHtml("au-vf-reverify-target", "class='busy-lock toolbar-select-compact' aria-label='Re-verify target'",
            "<option value='work'" + (curRevTarget === "work" ? " selected" : "") + ">work</option>" +
            (vf.target && vf.target !== "work" ? "<option value='" + esc(vf.target) + "'" + (curRevTarget === vf.target ? " selected" : "") + ">" + esc(vf.target) + "</option>" : "")
          )
        : "";

      vfHtml = "<div class='card'>" +
        "<div class='card-title'>" +
          "<div class='actions-row'><strong>Fix Closure Verification</strong><span class='pill " + sevClass(verdictClosed ? "closed" : "fail") + "'>" + esc(verdict) + "</span>" +
            (vf.closed_structurally ? "<span class='pill success'>Structurally Closed</span>" : "") +
            (showExtraReintroPill ? "<span class='pill danger'>Reintroduced</span>" : "") +
            (vfBusy ? "<span class='pill info'>Verifying...</span>" : "") +
            (vf.target ? "<span class='mono muted text-xs'>target: " + esc(vf.target) + "</span>" : "") +
          "</div>" +
          "<div class='actions-row'>" +
            vfFreshness +
            revTargetControl +
            (vfCanReverify ? "<button type='button' id='au-reverify-btn' class='compact primary busy-lock'>Re-verify</button>" : "") +
            (hasProjTools ? "<button type='button' id='au-vf-rerun-gate-btn' class='au-vf-rerun-gate-btn compact busy-lock'>Re-run Gate</button>" : "") +
            (hasTools ? "<button type='button' id='au-vf-another-btn' class='compact' aria-expanded='" + (af.vfFormOpen ? "true" : "false") + "'>" + (af.vfFormOpen ? "Hide Form" : "Verify Another") + "</button>" : "") +
            vfMenuHtml +
          "</div>" +
        "</div>" +
        (vfErrMsg ? "<div class='banner danger mb-8'>" + esc(vfErrMsg) + "</div>" : "") +
        "<div class='actions-row mono text-sm gap-8'>" +
          "<span class='au-vf-meta-item'><span class='muted'>rule_id:</span> " + formatWithWbr(vf.rule_id || "-") + "</span>" +
          "<span class='au-vf-meta-item'><span class='muted'>file:</span> " + (vf.file
            ? "<button type='button' class='link-btn open-file-btn' data-file='" + esc(vf.file) + "' title='" + esc(state.auxPaneSupported !== false ? "Open file in side pane" : "Copy file path") + "'>" + formatWithWbr(vf.file) + "</button>"
            : "-") + "</span>" +
          (vf.finding_id
            ? "<span class='au-vf-meta-item'><span class='muted'>finding:</span> <button type='button' class='link-btn au-fid-jump' data-fid='" + esc(vf.finding_id) + "' data-fallback='" + esc(vf.rule_id || vf.file || "") + "' title='Inspect finding " + esc(vf.finding_id) + "'>" + esc(shortId(vf.finding_id)) + "</button></span>"
            : (vf.rule_id ? "<span class='au-vf-meta-item'><button type='button' class='link-btn au-tag-jump' data-tag='" + esc(vf.rule_id) + "'>Find in Findings</button></span>" : "")) +
          "<span class='au-vf-meta-item'><button type='button' class='link-btn au-gate-jump'>Gate Policy \u2192</button></span>" +
        "</div>" +
        (vf.message || vf.summary ? "<div class='muted mt-4'>" + esc(vf.message || vf.summary) + "</div>" : "") +
        (vfChecks.length ? "<div class='table-wrap mt-8'><table><thead><tr><th scope='col'>Check</th><th scope='col'>Status</th><th scope='col'>Taint / Sinks</th><th scope='col'>Reason</th></tr></thead><tbody>" +
          vfChecks.map((vc) => {
            const ok = (vc.passed === true || vc.closed_structurally === true) && vc.passed !== false && vc.closed_structurally !== false;
            return "<tr><td class='mono' data-label='Check'>" + esc((vc.kind || "check") + (vc.target ? " (" + vc.target + ")" : "")) + "</td>" +
              "<td data-label='Status'><span class='pill " + (ok ? "success" : "danger") + "'>" + (ok ? "passed" : "open") + "</span></td>" +
              "<td class='mono' data-label='Taint / Sinks'>" + esc((vc.open_taint_paths != null ? vc.open_taint_paths + " taint" : "-") + (vc.open_sinks != null ? " \u00b7 " + vc.open_sinks + " sinks" : "")) + "</td>" +
              "<td data-label='Reason'>" + esc(vc.reason || "-") + "</td></tr>";
          }).join("") + "</tbody></table></div>" : "") +
        (af.vfFormOpen ? renderVerifyFixFormHtml(af, true) : "") +
      "</div>";
    } else {
      vfHtml = renderVerifyFixFormHtml(af, false);
    }

    if (vfSectionEl) {
      const vfSnap = captureFocusAndScroll(vfSectionEl);
      vfSectionEl.innerHTML = vfHtml;
      restoreFocusAndScroll(vfSectionEl, vfSnap);
    } else if (vfHtml) {
      html += vfHtml;
    }

    if (da) {
      const filteredDa = daItems.filter((c) => {
        const st = resolveDomainAuditStatus(c);
        const dom = resolveDomainAuditDomain(c);
        if (!matchesStatusFilter(st)) return false;
        if (af.domain !== "all" && dom !== af.domain) return false;
        if (q) {
          const evExtra = c.evidence != null ? (typeof c.evidence === "string" ? c.evidence : JSON.stringify(c.evidence)) : "";
          if (!auditItemMatchesSearch(c, [c.check, c.description, c.location, c.standard, c.source_tool, c.remediation_draft, evExtra], q)) return false;
        }
        return true;
      });
      const sortedDa = sortItemsWithComparator(filteredDa, af.daSort, {
        check: (a, b) => auCmpText(a.rule_id || a.check || a.name || a.id || "", b.rule_id || b.check || b.name || b.id || ""),
        status: (a, b) => auStatusRank(classifyAuditStatus(resolveDomainAuditStatus(a))) - auStatusRank(classifyAuditStatus(resolveDomainAuditStatus(b))),
        domain: (a, b) => auCmpText(resolveDomainAuditDomain(a), resolveDomainAuditDomain(b)),
        detail: (a, b) => auCmpText(a.title || a.message || a.claim || a.detail || "", b.title || b.message || b.claim || b.detail || "")
      });
      const daCap = (af.daShowAll || af.showAll) ? sortedDa.length : 150;
      const rows = sortedDa.slice(0, daCap).map((c) => {
        const origIdx = daIndexMap.get(c);
        const rowKey = "da:" + origIdx;
        const isExpanded = af.expanded.has(rowKey);
        const st = resolveDomainAuditStatus(c);
        const stCls = classifyAuditStatus(st);
        const dom = resolveDomainAuditDomain(c);
        const name = c.rule_id || c.check || c.name || c.id || "-";
        const detail = c.title || c.message || c.claim || c.detail || c.summary || c.file || "-";
        const lineNum = c.line != null ? c.line : c.start_line;
        const loc = c.file ? (lineNum != null ? c.file + ":" + lineNum : c.file) : (c.location || "");
        const pinKey = "da:" + (c.id || c.rule_id || name) + "@" + loc;
        const caret = isExpanded ? "\u25be" : "\u25b8";
        const linkedFid = c.finding_id || c.linked_finding_id || (c.id && c.rule_id ? c.id : "");
        const searchFallback = c.rule_id || c.cwe || c.file || name;

        const evText = c.evidence != null ? (typeof c.evidence === "string" ? c.evidence : JSON.stringify(c.evidence)) : "";
        const extraDesc = c.description && c.description !== detail ? c.description : (c.claim && c.claim !== detail ? c.claim : "");
        const daTags = [c.owasp, c.llm_top10 && c.llm_top10 !== c.owasp ? c.llm_top10 : "", c.cwe, c.standard, c.rule_id && c.rule_id !== name ? c.rule_id : ""].filter(Boolean);
        const hasCrossLinks = Boolean(linkedFid || searchFallback || stCls === "fail" || stCls === "warn");
        const hasDetails = Boolean(extraDesc || evText || c.remediation_draft || daTags.length || hasCrossLinks);

        const crossLinkHtml = hasCrossLinks
          ? "<div class='actions-row mt-4'>" +
              (linkedFid
                ? "<button type='button' class='compact au-fid-jump' data-fid='" + esc(linkedFid) + "' data-fallback='" + esc(searchFallback) + "'>Inspect Finding</button>" +
                  "<button type='button' class='compact au-rem-jump' data-fid='" + esc(linkedFid) + "' data-fallback='" + esc(searchFallback) + "'>Remediate</button>"
                : (searchFallback ? "<button type='button' class='compact au-tag-jump' data-tag='" + esc(searchFallback) + "'>Find in Findings</button>" : "")) +
              ((stCls === "fail" || stCls === "warn")
                ? "<button type='button' class='compact au-gate-jump'>Gate Policy \u2192</button>"
                : "") +
            "</div>"
          : "";

        const detailContent = hasDetails
          ? (extraDesc ? "<div class='mb-4'>" + esc(extraDesc) + "</div>" : "") +
            (evText ? "<div class='muted mb-4'><strong>Evidence:</strong> " + esc(evText) + "</div>" : "") +
            (c.remediation_draft ? "<div class='muted mb-4'><strong>Remediation:</strong> " + esc(c.remediation_draft) + "</div>" : "") +
            (daTags.length ? "<div class='badge-row mb-4'>" + daTags.map((t) => "<button type='button' class='pill neutral cursor-pointer au-tag-jump' data-tag='" + esc(t) + "'>" + esc(t) + "</button>").join("") + "</div>" : "") +
            crossLinkHtml
          : "<div class='muted'>No additional check details provided.</div>";

        const expandedHtml = "<div class='detail-subbox au-da-detail" + (isExpanded ? "" : " hidden") + "'>" + detailContent + "</div>";

        const menuItems = [
          "<button type='button' role='menuitem' class='au-da-toggle-btn' data-au-key='" + esc(rowKey) + "'>" + (isExpanded ? "Hide Details" : "Inspect Details") + "</button>",
          c.file ? "<button type='button' role='menuitem' class='open-file-btn' data-file='" + esc(c.file) + "'>" + (state.auxPaneSupported !== false ? "Open File" : "Copy Path") + "</button>" : "",
          linkedFid ? "<button type='button' role='menuitem' class='au-fid-jump' data-fid='" + esc(linkedFid) + "' data-fallback='" + esc(searchFallback) + "'>Inspect Finding</button>" : "",
          linkedFid ? "<button type='button' role='menuitem' class='au-rem-jump' data-fid='" + esc(linkedFid) + "' data-fallback='" + esc(searchFallback) + "'>Remediate</button>" : "",
          (!linkedFid && searchFallback) ? "<button type='button' role='menuitem' class='au-tag-jump' data-tag='" + esc(searchFallback) + "'>Find in Findings</button>" : "",
          (stCls === "fail" || stCls === "warn") ? "<button type='button' role='menuitem' class='au-gate-jump'>Gate Policy \u2192</button>" : "",
          canPin ? "<button type='button' role='menuitem' class='au-da-pin-btn' data-idx='" + origIdx + "'>" + (isPinnedKey(pinKey) ? "Unpin Context" : "Pin") + "</button>" : "",
          canMsg ? "<button type='button' role='menuitem' class='au-da-ai-btn' data-idx='" + origIdx + "' data-mode='explain'>Ask AI to Explain</button>" : "",
          canMsg ? "<button type='button' role='menuitem' class='au-da-ai-btn' data-idx='" + origIdx + "' data-mode='fix'>Ask AI to Fix</button>" : ""
        ].filter(Boolean).join("");
        const rowMenuHtml =
          "<details class='row-menu menu-dropdown'>" +
            "<summary class='menu-trigger-ghost' aria-haspopup='menu' aria-expanded='false' aria-label='" + esc("Actions for " + name) + "'>\u22ef</summary>" +
            "<div class='menu-popover' role='menu'>" + menuItems + "</div>" +
          "</details>";

        return "<tr class='clickable-row has-row-menu au-da-row" + (isExpanded ? " selected-row" : "") + "' tabindex='0' aria-expanded='" + (isExpanded ? "true" : "false") + "' data-au-key='" + esc(rowKey) + "'>" +
          "<td class='mono fw-600' data-label='Check'><span class='row-caret' aria-hidden='true'>" + caret + "</span>" + formatWithWbr(shortId(name)) + "</td>" +
          "<td data-label='Status'><span class='pill " + auditStatusPillClass(sevClass(st), stCls) + "'>" + esc(st) + "</span></td>" +
          "<td class='mono' data-label='Domain'>" + esc(dom || "-") + "</td>" +
          "<td data-label='Detail'><span class='fw-500'>" + esc(detail) + "</span>" + (loc && loc !== detail ? "<div class='mono muted text-xs mt-2'>" + formatWithWbr(loc) + "</div>" : "") + expandedHtml + "</td>" +
          "<td class='row-menu-cell'>" + rowMenuHtml + "</td>" +
        "</tr>";
      }).join("");
      const daTotal = resolveDaTotalCount(da, daItems);
      const daTruncated = Boolean(da.truncated || da.dropped_items || daTotal > daItems.length);
      const daCanPage = Boolean(hasTools && !da._pageCacheMiss && (da.ui_page_available === true || (daTruncated && da.ui_page_available !== false)));
      const daPageLabel = daItems.length === 0 ? "Page Cached" : "Load more";
      const daErrMsg = panels.error.da || (da.ok === false ? (da.error || da.raw_output || "") : "");
      const daTruncBanner = (daTruncated || daCanPage)
        ? "<div class='banner warning banner-row mb-8'><span>Domain audit payload truncated by size budget (" + esc(daItems.length) + " of " + esc(daTotal) + " items shown). Use Mode (<code>ai_mcp</code> or <code>iac_cicd</code>) to narrow scope.</span>" +
            (daCanPage ? "<button type='button' id='au-da-load-more-btn' class='compact primary busy-lock au-da-load-more-btn'>" + esc(daPageLabel) + "</button>" : "") +
          "</div>"
        : "";
      const hasDaMd = typeof da.markdown_report === "string" && da.markdown_report.trim().length > 0;
      const daShowMd = Boolean(hasDaMd && af.daShowMd);
      const truncNote = (sortedDa.length > daCap || daCanPage)
        ? "<div class='pager'><span class='muted'>Showing " + Math.min(daCap, sortedDa.length) + " of " + sortedDa.length + (daTotal > daItems.length ? (" loaded (" + daTotal + " total)") : "") + " items.</span>" +
            "<div class='actions-row'>" +
              (sortedDa.length > daCap ? "<button type='button' class='compact au-show-all' data-group='da'>Show all</button>" : "") +
              (daCanPage ? "<button type='button' class='compact primary busy-lock au-da-load-more-btn'>" + esc(daPageLabel) + "</button>" : "") +
            "</div>" +
          "</div>"
        : "";
      const daHeadHtml = "<thead><tr>" +
        renderSortTh("Check", "check", af.daSort) +
        renderSortTh("Status", "status", af.daSort) +
        renderSortTh("Domain", "domain", af.daSort) +
        renderSortTh("Detail", "detail", af.daSort) +
        "<th scope='col' class='row-menu-cell' aria-label='Actions'></th>" +
      "</tr></thead>";
      const daBodyHtml = daShowMd
        ? "<div id='au-da-md-viewer' class='mt-6'>" +
            "<div class='actions-row mb-6'><button type='button' id='au-da-md-copy-btn' class='compact'>Copy Markdown</button></div>" +
            renderSafeMarkdown(da.markdown_report) +
          "</div>"
        : (sortedDa.length
            ? "<div class='table-wrap'><table data-sort-group='da' aria-label='Domain Audit Checks'>" + daHeadHtml + "<tbody>" + rows + "</tbody></table></div>" + truncNote
            : "<div class='muted'>" + (hasFilter ? "No domain audit items match the filter." : "No domain audit checks reported.") + "</div>");
      html += "<div class='card'>" +
        "<div class='card-title'>" +
          "<div class='actions-row'><strong>Domain Audit</strong>" +
            (da.mode ? "<span class='pill neutral'>" + esc(da.mode) + "</span>" : "") +
            (daBusy ? "<span class='pill info'>Running...</span>" : "") +
            (da.scanned_files != null ? "<span class='muted mono text-xs'>" + esc(da.scanned_files) + " files</span>" : "") +
            (daTotal > 0 ? "<span class='muted mono text-xs'>" + esc(daTotal) + " item(s)</span>" : "") +
          "</div>" +
          "<div class='actions-row'>" +
            renderFreshnessHtml("domainAudit", "appsec_domain_audit") +
            (hasDaMd ? "<button type='button' id='au-da-md-toggle-btn' class='compact' aria-pressed='" + (daShowMd ? "true" : "false") + "'>" + (daShowMd ? "Table View" : "Markdown Report") + "</button>" : "") +
            renderDomainAuditRunnerControls(af, false) +
          "</div>" +
        "</div>" +
        (daErrMsg ? "<div class='banner danger mb-8'>" + esc(daErrMsg) + "</div>" : "") +
        renderDaSummaryMetaHtml(da) +
        daTruncBanner +
        daBodyHtml +
      "</div>";
    } else if (rt || vf) {
      html += "<div class='card'>" +
        "<div class='card-title'><div class='actions-row'><strong>Domain Audit</strong>" + (daBusy ? "<span class='pill info'>Running...</span>" : "") + "</div>" + renderDomainAuditRunnerControls(af, true) + "</div>" +
        (panels.error.da ? "<div class='banner danger mb-6'>" + esc(panels.error.da) + "</div>" : "") +
        (daBusy
          ? renderSkeletonCard(3)
          : "<div class='muted text-xs'>Run AI/MCP or IaC/CI-CD configuration checks on this repository.</div>") +
      "</div>";
    }

    if (rt) {
      const filteredRt = rtItems.filter((p) => {
        const st = resolveRedteamStatus(p);
        if (!matchesStatusFilter(st)) return false;
        if (af.domain !== "all") {
          const pDom = p.domain || "";
          const pFam = p.family || "";
          const pCat = p.category || "";
          const matchesDom = pDom === af.domain || pFam === af.domain || pCat === af.domain || (af.domain === "ai_mcp" && !pDom && !pCat);
          if (!matchesDom) return false;
        }
        if (q) {
          if (!auditItemMatchesSearch(p, [p.finding, p.redacted_payload, p.redacted_response], q)) return false;
        }
        return true;
      });
      const sortedRt = sortItemsWithComparator(filteredRt, af.rtSort, {
        probe: (a, b) => auCmpText(a.probe_id || a.id || a.probe || a.name || "", b.probe_id || b.id || b.probe || b.name || ""),
        verdict: (a, b) => auStatusRank(classifyAuditStatus(resolveRedteamStatus(a))) - auStatusRank(classifyAuditStatus(resolveRedteamStatus(b))),
        target: (a, b) => auCmpText(a.target_name || a.server || a.target || a.family || "", b.target_name || b.server || b.target || b.family || ""),
        detail: (a, b) => auCmpText(a.detail || a.message || a.finding || "", b.detail || b.message || b.finding || "")
      });
      const rtCap = (af.rtShowAll || af.showAll) ? sortedRt.length : 150;
      const rows = sortedRt.slice(0, rtCap).map((p) => {
        const origIdx = rtIndexMap.get(p);
        const rowKey = "rt:" + origIdx;
        const st = resolveRedteamStatus(p);
        const stCls = classifyAuditStatus(st);
        const probeId = p.probe_id || p.id || p.probe || p.name || "-";
        const target = p.target_name || p.server || p.target || p.family || "-";
        const detail = p.detail || p.message || p.finding || "-";
        const pinKey = "rt:" + probeId + "@" + target;
        const isExpanded = af.expanded.has(rowKey);
        const hasExtra = Boolean(p.redacted_payload || p.redacted_response);
        const linkedFid = p.finding_id || p.linked_finding_id || "";
        const searchFallback = p.rule_id || p.family || probeId;
        const extra = hasExtra
          ? "<details class='rt-payload-details mt-4'" + (isExpanded ? " open" : "") + "><summary class='muted text-xs cursor-pointer'>Payload / Response</summary>" +
              "<pre class='diff plain-pre mt-4'>" + esc([p.redacted_payload, p.redacted_response].filter(Boolean).join("\n---\n")) + "</pre></details>"
          : "";
        const menuItems = [
          hasExtra ? "<button type='button' role='menuitem' class='au-rt-toggle-btn' data-au-key='" + esc(rowKey) + "'>" + (isExpanded ? "Hide Payload" : "Toggle Payload") + "</button>" : "",
          p.file ? "<button type='button' role='menuitem' class='open-file-btn' data-file='" + esc(p.file) + "'>" + (state.auxPaneSupported !== false ? "Open File" : "Copy Path") + "</button>" : "",
          linkedFid ? "<button type='button' role='menuitem' class='au-fid-jump' data-fid='" + esc(linkedFid) + "' data-fallback='" + esc(searchFallback) + "'>Inspect Finding</button>" : "",
          linkedFid ? "<button type='button' role='menuitem' class='au-rem-jump' data-fid='" + esc(linkedFid) + "' data-fallback='" + esc(searchFallback) + "'>Remediate</button>" : "",
          (!linkedFid && searchFallback && searchFallback !== "-") ? "<button type='button' role='menuitem' class='au-tag-jump' data-tag='" + esc(searchFallback) + "'>Find in Findings</button>" : "",
          (stCls === "fail" || stCls === "warn") ? "<button type='button' role='menuitem' class='au-gate-jump'>Gate Policy \u2192</button>" : "",
          canPin ? "<button type='button' role='menuitem' class='au-rt-pin-btn' data-idx='" + origIdx + "'>" + (isPinnedKey(pinKey) ? "Unpin Context" : "Pin") + "</button>" : "",
          canMsg ? "<button type='button' role='menuitem' class='au-rt-ai-btn' data-idx='" + origIdx + "' data-mode='explain'>Ask AI to Explain</button>" : "",
          canMsg ? "<button type='button' role='menuitem' class='au-rt-ai-btn' data-idx='" + origIdx + "' data-mode='fix'>Ask AI to Fix</button>" : ""
        ].filter(Boolean).join("");
        const rowMenuHtml = menuItems
          ? "<details class='row-menu menu-dropdown'>" +
              "<summary class='menu-trigger-ghost' aria-haspopup='menu' aria-expanded='false' aria-label='" + esc("Actions for " + probeId) + "'>\u22ef</summary>" +
              "<div class='menu-popover' role='menu'>" + menuItems + "</div>" +
            "</details>"
          : "";
        return "<tr class='" + (hasExtra ? "clickable-row " : "") + "has-row-menu rt-probe-row" + (isExpanded ? " selected-row" : "") + "'" + (hasExtra ? " tabindex='0' aria-expanded='" + (isExpanded ? "true" : "false") + "'" : "") + " data-au-key='" + esc(rowKey) + "'>" +
          "<td class='mono' data-label='Probe'>" + esc(probeId) + "</td>" +
          "<td data-label='Verdict'><span class='pill " + auditStatusPillClass(redteamVerdictClass(st), stCls) + "'>" + esc(st) + "</span></td>" +
          "<td class='mono' data-label='Target'>" + esc(target) + (p.family && target !== p.family ? "<div class='muted text-xs'>" + esc(p.family) + "</div>" : "") + "</td>" +
          "<td data-label='Detail'><span>" + esc(detail) + "</span>" + extra + "</td>" +
          "<td class='row-menu-cell'>" + rowMenuHtml + "</td>" +
        "</tr>";
      }).join("");

      const rtServersRaw = Array.isArray(rt.servers) ? rt.servers : [];
      const rtServers = [];
      const seenServers = new Set();
      for (const s of rtServersRaw) {
        const sName = typeof s === "string" ? s.trim() : String((s && (s.name || s.server || s.id || s.target_name)) || "").trim();
        if (!sName || seenServers.has(sName)) continue;
        seenServers.add(sName);
        const sTransportRaw = s && typeof s === "object" && s.transport ? String(s.transport).trim() : "";
        const sTransport = sTransportRaw ? " (" + sTransportRaw + ")" : "";
        rtServers.push({ name: sName, transport: sTransportRaw, label: sName + sTransport });
      }
      const rtServerDatalistHtml = rtServers.length
        ? "<datalist id='au-rt-servers-list'>" + rtServers.map((s) => "<option value='" + esc(s.name) + "'></option>").join("") + "</datalist>"
        : "";
      const probeFamVal = af.probeFamilies != null ? af.probeFamilies : (af.rtFamilies != null ? af.rtFamilies : "");
      const probeTVal = (af.probeTimeout != null && String(af.probeTimeout).trim() !== "")
        ? af.probeTimeout
        : (af.rtTimeout != null && String(af.rtTimeout).trim() !== "" ? af.rtTimeout : "10");
      const canProbeLive = Boolean(rtServers.length > 0 && hasProjTools);
      const probePanelHtml = (canProbeLive && af.probeOpen)
        ? "<div id='au-probe-panel' class='card card-inset mb-10 p-10'>" +
            "<div class='fw-600 text-sm mb-4'>Select MCP server(s) for targeted static audit or live stdio sandbox probing</div>" +
            "<div class='muted text-xs mb-8'>Passes selected <code>target_servers</code> (and <code>probe_live: true</code> with <code>stdio_allowlist</code> for live probing), optional <code>families</code>, and <code>timeout</code> (1\u201330s).</div>" +
            "<div class='actions-row mb-8'>" +
              rtServers.map((srv) =>
                "<label class='inline-check mono text-xs'><input type='checkbox' class='au-probe-srv-chk' value='" + esc(srv.name) + "' data-transport='" + esc(srv.transport || "") + "' checked /> <span>" + esc(srv.label) + "</span></label>"
              ).join("") +
            "</div>" +
            "<div class='actions-row mb-8'>" +
              "<label for='au-probe-families-inp' class='sr-only'>Probe families</label>" +
              "<input id='au-probe-families-inp' type='text' class='toolbar-input-grow' placeholder='families (comma-sep, optional)' value='" + esc(probeFamVal) + "' />" +
              "<label for='au-probe-timeout-inp' class='sr-only'>Sandbox timeout (s)</label>" +
              "<input id='au-probe-timeout-inp' type='number' min='1' max='30' class='toolbar-select-compact' value='" + esc(probeTVal) + "' title='Timeout in seconds (1-30)' />" +
            "</div>" +
            "<div class='actions-row'>" +
              "<button type='button' id='au-probe-run-btn' class='compact primary busy-lock'>Run Live Sandbox Probe</button>" +
              "<button type='button' id='au-probe-static-btn' class='compact busy-lock'>Run Static Audit (Selected)</button>" +
              "<button type='button' id='au-probe-cancel-btn' class='compact'>Cancel</button>" +
            "</div>" +
          "</div>"
        : "";

      const rtConfigPanelHtml = (hasTools && af.rtConfigOpen)
        ? "<div id='au-rt-config-panel' class='card card-inset mb-10 p-10'>" +
            "<div class='fw-600 text-sm mb-4'>Configure MCP Adversarial Red-Team Run</div>" +
            renderRedteamRunnerControls(af, false) +
          "</div>"
        : "";

      const rtTotal = resolveRtTotalCount(rt, rtItems);
      const rtTruncated = Boolean(rt.truncated || rt.dropped_items || rtTotal > rtItems.length);
      const rtCanPage = Boolean(hasTools && !rt._pageCacheMiss && (rt.ui_page_available === true || (rtTruncated && rt.ui_page_available !== false)));
      const rtPageLabel = rtItems.length === 0 ? "Page Cached" : "Load more";
      const rtErrMsg = panels.error.rt || (rt.ok === false ? (rt.error || rt.raw_output || "") : "");
      const rtTruncBanner = (rtTruncated || rtCanPage)
        ? "<div class='banner warning banner-row mb-8'><span>Red-team probes truncated by size budget (" + esc(rtItems.length) + " of " + esc(rtTotal) + " probes shown). Filter <code>families</code> or <code>target_servers</code> to narrow scope.</span>" +
            (rtCanPage ? "<button type='button' id='au-rt-load-more-btn' class='compact primary busy-lock au-rt-load-more-btn'>" + esc(rtPageLabel) + "</button>" : "") +
          "</div>"
        : "";

      const isLive = rt.sandbox_executed === true || rt.probe_live === true;
      const truncNote = (sortedRt.length > rtCap || rtCanPage)
        ? "<div class='pager'><span class='muted'>Showing " + Math.min(rtCap, sortedRt.length) + " of " + sortedRt.length + (rtTotal > rtItems.length ? (" loaded (" + rtTotal + " total)") : "") + " probes.</span>" +
            "<div class='actions-row'>" +
              (sortedRt.length > rtCap ? "<button type='button' class='compact au-show-all' data-group='rt'>Show all</button>" : "") +
              (rtCanPage ? "<button type='button' class='compact primary busy-lock au-rt-load-more-btn'>" + esc(rtPageLabel) + "</button>" : "") +
            "</div>" +
          "</div>"
        : "";
      const rtHeadHtml = "<thead><tr>" +
        renderSortTh("Probe", "probe", af.rtSort) +
        renderSortTh("Verdict", "verdict", af.rtSort) +
        renderSortTh("Target", "target", af.rtSort) +
        renderSortTh("Detail", "detail", af.rtSort) +
        "<th scope='col' class='row-menu-cell' aria-label='Actions'></th>" +
      "</tr></thead>";
      html += "<div class='card'>" +
        "<div class='card-title'>" +
          "<div class='actions-row'><strong>MCP Adversarial Red-Team</strong>" +
            (isLive ? "<span class='pill warning'>live-sandbox</span>" : "<span class='pill info'>" + esc(rt.sandbox_mode || "static") + "</span>") +
            (rtBusy ? "<span class='pill info'>Running...</span>" : "") +
            (rtServers.length ? "<span class='muted mono text-xs'>" + esc(rtServers.length) + " server(s)</span>" : "") +
          "</div>" +
          "<div class='actions-row'>" +
            renderFreshnessHtml("redteam", "appsec_redteam") +
            (hasTools ? "<button type='button' id='au-rt-config-btn' class='compact' aria-expanded='" + (af.rtConfigOpen ? "true" : "false") + "'>Configure &amp; Run</button>" : "") +
            (canProbeLive ? "<button type='button' id='au-probe-toggle-btn' class='compact' aria-expanded='" + (af.probeOpen ? "true" : "false") + "'>Target / Probe Servers</button>" : "") +
          "</div>" +
        "</div>" +
        (rtErrMsg ? "<div class='banner danger mb-8'>" + esc(rtErrMsg) + "</div>" : "") +
        rtServerDatalistHtml +
        rtTruncBanner +
        rtConfigPanelHtml +
        probePanelHtml +
        (rt.sandbox_note ? "<div class='muted mb-6 text-xs'>" + esc(rt.sandbox_note) + "</div>" : "") +
        (sortedRt.length
          ? "<div class='table-wrap'><table data-sort-group='rt' aria-label='Red-Team Probes'>" + rtHeadHtml + "<tbody>" + rows + "</tbody></table></div>" + truncNote
          : "<div class='muted'>" + (hasFilter ? "No red-team probes match the filter." : "No red-team probes reported.") + "</div>") +
      "</div>";
    } else if (da || vf) {
      html += "<div class='card'>" +
        "<div class='card-title'><div class='actions-row'><strong>MCP Adversarial Red-Team</strong>" + (rtBusy ? "<span class='pill info'>Running...</span>" : "") + "</div>" + renderRedteamRunnerControls(af, true) + "</div>" +
        (panels.error.rt ? "<div class='banner danger mb-6'>" + esc(panels.error.rt) + "</div>" : "") +
        (rtBusy
          ? renderSkeletonCard(3)
          : "<div class='muted text-xs'>Run sandboxed adversarial probes against discovered MCP servers.</div>") +
      "</div>";
    }

    resultsEl.innerHTML = html;
    restoreFocusAndScroll(resultsEl, snap);
    applyBusyState(true);
  }
