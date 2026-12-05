  function numOrNull(val) {
    if (typeof val !== "number" && typeof val !== "string") return null;
    if (typeof val === "string" && val.trim() === "") return null;
    const n = Number(val);
    return Number.isFinite(n) ? n : null;
  }

  function normalizeGatePolicyObject(raw) {
    const def = typeof createDefaultGatePolicy === "function" ? createDefaultGatePolicy() : {};
    const gp = Object.assign({
      fail_on: "high",
      fail_on_kev: true,
      fail_on_epss: "",
      fail_on_sla_breach: true,
      deny_license: "",
      max_open: "",
      baseline: "",
      new_only: false,
      base: "",
      target: "",
      vex: "",
      ignore_vex_not_affected: false
    }, def);
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return gp;
    if ("fail_on" in raw) {
      const fo = raw.fail_on != null ? String(raw.fail_on).trim().toLowerCase() : "";
      gp.fail_on = ["", "critical", "high", "medium", "low"].includes(fo) ? fo : (gp.fail_on || "high");
    }
    if (raw.fail_on_kev != null) gp.fail_on_kev = Boolean(raw.fail_on_kev);
    if (raw.fail_on_sla_breach != null) gp.fail_on_sla_breach = Boolean(raw.fail_on_sla_breach);
    if (raw.fail_on_epss != null && raw.fail_on_epss !== "") gp.fail_on_epss = String(raw.fail_on_epss);
    if (Array.isArray(raw.deny_license)) {
      gp.deny_license = raw.deny_license.map((s) => String(s).trim()).filter(Boolean).join(", ");
    } else if (typeof raw.deny_license === "string" && raw.deny_license.trim()) {
      gp.deny_license = raw.deny_license.trim();
    }
    if (raw.max_open != null && raw.max_open !== "") gp.max_open = String(raw.max_open);
    if (raw.baseline != null) gp.baseline = String(raw.baseline).trim();
    if (raw.new_only != null) gp.new_only = Boolean(raw.new_only);
    if (raw.base != null) gp.base = String(raw.base).trim();
    if (raw.target != null) gp.target = String(raw.target).trim();
    if (raw.vex != null) gp.vex = String(raw.vex).trim();
    if (raw.ignore_vex_not_affected != null) gp.ignore_vex_not_affected = Boolean(raw.ignore_vex_not_affected);
    return gp;
  }

  function isGatePolicyAtDefault(gp) {
    const def = normalizeGatePolicyObject(null);
    const cur = normalizeGatePolicyObject(gp);
    return Object.keys(def).every((k) => cur[k] === def[k]);
  }

  function ensureOverviewGatePolicyHydrated(gateObj) {
    const policy = gateObj && gateObj.policy;
    if (!policy || typeof policy !== "object" || Array.isArray(policy)) return;
    if (state._hydratedGatePolicyRef === policy || state._gatePolicyUserModified) return;
    if (!isGatePolicyAtDefault(getGatePolicyState())) return;
    const hydrated = typeof hydrateGatePolicyFromPolicy === "function" && hydrateGatePolicyFromPolicy(policy);
    if (!hydrated) {
      state.gatePolicy = normalizeGatePolicyObject(policy);
      state._hydratedGatePolicyRef = policy;
    }
  }

  function getGatePolicyState() {
    if (!state.gatePolicy) {
      state.gatePolicy = normalizeGatePolicyObject(null);
    }
    const gp = state.gatePolicy;
    if (gp.base === undefined) gp.base = "";
    if (gp.target === undefined) gp.target = "";
    if (gp.vex === undefined) gp.vex = "";
    if (gp.ignore_vex_not_affected === undefined) gp.ignore_vex_not_affected = false;
    return gp;
  }

  function resetGatePolicyState() {
    state.gatePolicy = normalizeGatePolicyObject(null);
    state._gatePolicyUserModified = true;
    return state.gatePolicy;
  }

  function validateGatePolicyState(gp) {
    const policy = gp || getGatePolicyState();
    const epssRaw = policy.fail_on_epss != null ? String(policy.fail_on_epss).trim() : "";
    if (epssRaw !== "") {
      const epssNum = Number(epssRaw);
      if (!Number.isFinite(epssNum) || epssNum < 0 || epssNum > 1) {
        return { ok: false, fieldId: "ov-gp-epss", message: "EPSS threshold must be a number between 0.0 and 1.0." };
      }
    }
    const maxRaw = policy.max_open != null ? String(policy.max_open).trim() : "";
    if (maxRaw !== "") {
      const maxNum = Number(maxRaw);
      if (!/^\d+$/.test(maxRaw) || !Number.isInteger(maxNum) || maxNum < 0) {
        return { ok: false, fieldId: "ov-gp-max-open", message: "Max open findings must be a non-negative integer." };
      }
    }
    const baseRef = policy.base != null ? String(policy.base).trim() : "";
    if (baseRef.startsWith("-")) {
      return { ok: false, fieldId: "ov-gp-base", message: "Base git ref must not start with '-'." };
    }
    const targetRef = policy.target != null ? String(policy.target).trim() : "";
    if (targetRef.startsWith("-")) {
      return { ok: false, fieldId: "ov-gp-target", message: "Target git ref must not start with '-'." };
    }
    return { ok: true, fieldId: "", message: "" };
  }

  function buildGatePolicyArgsFromState() {
    const gp = getGatePolicyState();
    const args = {};
    if (gp.fail_on) args.fail_on = gp.fail_on;
    args.fail_on_kev = Boolean(gp.fail_on_kev);
    args.fail_on_sla_breach = Boolean(gp.fail_on_sla_breach);
    const epssRaw = gp.fail_on_epss != null ? String(gp.fail_on_epss).trim() : "";
    if (epssRaw !== "") {
      const epssNum = Number(epssRaw);
      if (Number.isFinite(epssNum) && epssNum >= 0 && epssNum <= 1) {
        args.fail_on_epss = epssNum;
      }
    }
    if (gp.deny_license && String(gp.deny_license).trim()) {
      const list = String(gp.deny_license).split(",").map((s) => s.trim()).filter(Boolean);
      if (list.length) args.deny_license = list;
    }
    const maxRaw = gp.max_open != null ? String(gp.max_open).trim() : "";
    if (maxRaw !== "" && /^\d+$/.test(maxRaw)) {
      const maxNum = Number(maxRaw);
      if (Number.isInteger(maxNum) && maxNum >= 0) args.max_open = maxNum;
    }
    if (gp.baseline && String(gp.baseline).trim()) {
      args.baseline = String(gp.baseline).trim();
    }
    if (gp.new_only) args.new_only = true;
    if (gp.base && String(gp.base).trim()) {
      args.base = String(gp.base).trim();
    }
    if (gp.target && String(gp.target).trim()) {
      args.target = String(gp.target).trim();
    }
    if (gp.vex && String(gp.vex).trim()) {
      args.vex = String(gp.vex).trim();
    }
    if (gp.ignore_vex_not_affected) args.ignore_vex_not_affected = true;
    return args;
  }

  function getThreatIntelState() {
    if (!state.threatIntelUi) {
      state.threatIntelUi = typeof createDefaultThreatIntelUi === "function"
        ? createDefaultThreatIntelUi()
        : { preset: "canonical", feeds: "", bundle: "", dry_run: false };
    }
    return state.threatIntelUi;
  }

  function getOverviewProjectPath() {
    const projInp = document.getElementById("project-input");
    const typed = projInp ? projInp.value.trim() : "";
    return typed || state.projectPath || (state.tabData.status && state.tabData.status.project) || "";
  }

  function syncOverviewProjectFromInput() {
    const projInp = document.getElementById("project-input");
    const typed = projInp ? projInp.value.trim() : "";
    if (typed && typed !== state.projectPath && typeof syncProjectContext === "function") {
      syncProjectContext(typed, "");
    }
    return getOverviewProjectPath();
  }

  function resolveOverviewGateObj(gate, sourceScan) {
    if (gate) return gate;
    if (sourceScan && (sourceScan.gate_passed != null || sourceScan.blocked != null || sourceScan.decision != null || Array.isArray(sourceScan.violations))) {
      return sourceScan;
    }
    return (sourceScan && sourceScan.gate_summary) || (state.tabData.scan && state.tabData.scan.gate_summary) || null;
  }

  function clearOverviewStaleOnSuccess(toolName) {
    if (!state.staleTabs || typeof state.staleTabs !== "object") return false;
    let changed = false;
    const clearKey = (k) => {
      if (state.staleTabs[k]) {
        state.staleTabs[k] = false;
        changed = true;
      }
    };
    if (toolName === "appsec_scan" || toolName === "appsec_gate" || toolName === "appsec_status" || toolName === "appsec_ensure_engine" || toolName === "appsec_sync_threat_intel") {
      clearKey("overview");
    }
    if (toolName === "appsec_gate") clearKey("gate");
    if (toolName === "appsec_scan") {
      clearKey("scan");
      clearKey("findings");
    }
    return changed;
  }

  async function invokeOverviewTool(toolName, args, statusLabel) {
    if (typeof invokeServerToolAndRender !== "function") {
      showBanner("Host MCP tool execution unavailable in this view.", "warning");
      return null;
    }
    const reqSeq = (state._ovToolSeq = (state._ovToolSeq || 0) + 1);
    const res = await invokeServerToolAndRender(toolName, args, statusLabel);
    if (reqSeq !== state._ovToolSeq) return res;
    if (res && !res.isError) {
      const clearedStale = clearOverviewStaleOnSuccess(toolName);
      let updatedEngine = false;
      if (toolName === "appsec_ensure_engine" && typeof parsePayload === "function") {
        const parsed = parsePayload(res);
        if (parsed && typeof parsed === "object") {
          state.tabData.ensureEngine = parsed;
          if (!state.tabData.status || typeof state.tabData.status !== "object") {
            state.tabData.status = { ok: parsed.ok !== false };
            updatedEngine = true;
          }
          const engReady = parsed.engine_ready != null ? parsed.engine_ready : parsed.ready;
          if (engReady != null && state.tabData.status.engine_ready !== Boolean(engReady)) {
            state.tabData.status.engine_ready = Boolean(engReady);
            updatedEngine = true;
          }
          const engPath = parsed.engine_path || parsed.path;
          if (engPath && !(state.tabData.status.infra_engine && state.tabData.status.infra_engine.path === engPath)) {
            state.tabData.status.infra_engine = {
              path: engPath,
              source: parsed.source || "managed"
            };
            updatedEngine = true;
          }
          if (state.tabData.status.engine_error) {
            state.tabData.status.engine_error = null;
            updatedEngine = true;
          }
        }
      }
      if ((clearedStale || updatedEngine) && state.activeTab === "overview") {
        renderOverview();
        applyBusyState(state.inFlightCount > 0);
        requestNotifySize();
      }
    }
    return res;
  }

  async function triggerOverviewThreatIntelSync(proj) {
    const tiState = getThreatIntelState();
    return runSyncThreatIntel(tiState, { project: proj, state_dir: state.stateDir });
  }

  function renderSeveritySvgBar(counts, total) {
    const safeCount = (k) => {
      const n = numOrNull(counts && counts[k]);
      return n !== null && n >= 0 ? n : 0;
    };
    const parts = [
      { key: "critical", label: "Critical", val: safeCount("critical"), color: "var(--sev-critical)", dotCls: "sev-dot-crit" },
      { key: "high", label: "High", val: safeCount("high"), color: "var(--sev-high)", dotCls: "sev-dot-high" },
      { key: "medium", label: "Medium", val: safeCount("medium"), color: "var(--sev-medium)", dotCls: "sev-dot-med" },
      { key: "low", label: "Low", val: safeCount("low"), color: "var(--sev-low)", dotCls: "sev-dot-low" },
      { key: "info", label: "Info", val: safeCount("info"), color: "var(--sev-info)", dotCls: "sev-dot-info" }
    ];
    const sum = parts.reduce((acc, p) => acc + p.val, 0);
    if (!counts || !counts.known || !Number.isFinite(sum) || sum <= 0) return "";

    const W = 600;
    const H = 14;
    let x = 0;
    const rects = [];
    for (const p of parts) {
      if (p.val <= 0) continue;
      const w = Math.max(4, (p.val / sum) * W);
      const drawW = Math.min(w, W - x);
      if (!Number.isFinite(drawW) || drawW <= 0) break;
      rects.push("<rect x='" + x.toFixed(1) + "' y='0' width='" + drawW.toFixed(1) + "' height='" + H + "' fill='" + p.color + "'><title>" + esc(p.label + ": " + p.val) + "</title></rect>");
      x += drawW;
    }

    const legend = parts.filter((p) => p.val > 0 || p.key === "critical" || p.key === "high").map((p) =>
      "<a href='#tab-findings' class='legend-link ov-sev-jump' data-sev='" + esc(p.key) + "'>" +
        "<span class='sev-dot " + p.dotCls + "'></span>" +
        "<span>" + esc(p.label) + "</span>" +
        "<strong class='tabular'>" + esc(p.val) + "</strong>" +
      "</a>"
    ).join("");

    const totalNum = numOrNull(total);
    return "<div class='card'>" +
      "<div class='card-title'><span>Severity Distribution</span><span class='muted mono'>" + esc(totalNum !== null ? totalNum : sum) + " findings</span></div>" +
      "<svg class='sev-bar-svg' viewBox='0 0 " + W + " " + H + "' width='100%' height='14' preserveAspectRatio='none' role='img' aria-label='Severity distribution chart'>" +
        rects.join("") +
      "</svg>" +
      "<div class='sev-legend'>" + legend + "</div>" +
    "</div>";
  }

  function isGateBlockedObj(gateObj) {
    if (!gateObj || typeof gateObj !== "object") return false;
    if (gateObj.blocked === true || gateObj.exit_code === 2) return true;
    return gateDecisionClass(gateObj.decision) === "danger";
  }

  function computeGatePolicyDiffs(evalPolicy, gp) {
    const empty = { byRule: {}, list: [] };
    if (!evalPolicy || typeof evalPolicy !== "object" || Array.isArray(evalPolicy.rules) || !gp) {
      return empty;
    }
    const byRule = {};
    const list = [];
    const addDiff = (rule, diffLabel, pendingThreshold) => {
      const item = { rule, diffLabel, pendingThreshold };
      byRule[rule] = item;
      list.push(item);
    };

    const evalFail = evalPolicy.fail_on != null ? String(evalPolicy.fail_on).trim().toLowerCase() : "";
    const editFail = gp.fail_on != null ? String(gp.fail_on).trim().toLowerCase() : "";
    if (editFail !== evalFail) {
      addDiff("fail_on", "\u2192 " + (editFail || "default"), editFail ? (">= " + editFail) : "default");
    }

    if (evalPolicy.fail_on_kev != null && Boolean(gp.fail_on_kev) !== Boolean(evalPolicy.fail_on_kev)) {
      addDiff("fail_on_kev", "\u2192 " + (gp.fail_on_kev ? "on" : "off"), gp.fail_on_kev ? "0 KEV allowed" : "disabled");
    }

    if (evalPolicy.fail_on_sla_breach != null && Boolean(gp.fail_on_sla_breach) !== Boolean(evalPolicy.fail_on_sla_breach)) {
      addDiff("fail_on_sla_breach", "\u2192 " + (gp.fail_on_sla_breach ? "on" : "off"), gp.fail_on_sla_breach ? "0 breaches allowed" : "disabled");
    }

    const evalEpss = numOrNull(evalPolicy.fail_on_epss);
    const editEpssStr = gp.fail_on_epss != null ? String(gp.fail_on_epss).trim() : "";
    const editEpss = numOrNull(editEpssStr);
    if ((editEpssStr === "" || editEpss !== null) && evalEpss !== editEpss) {
      addDiff("fail_on_epss", "\u2192 " + (editEpss !== null ? editEpss : "off"), editEpss !== null ? ("EPSS >= " + editEpss) : "disabled");
    }

    const normLic = (v) => Array.isArray(v)
      ? v.map((s) => String(s).trim()).filter(Boolean)
      : (typeof v === "string" ? v.split(",").map((s) => s.trim()).filter(Boolean) : []);
    const evalLic = normLic(evalPolicy.deny_license);
    const editLic = normLic(gp.deny_license);
    if (evalLic.join(",") !== editLic.join(",")) {
      addDiff("deny_license", "\u2192 " + (editLic.length ? editLic.join(", ") : "none"), editLic.length ? editLic.join(", ") : "none");
    }

    const evalMax = numOrNull(evalPolicy.max_open);
    const editMaxStr = gp.max_open != null ? String(gp.max_open).trim() : "";
    const editMax = /^\d+$/.test(editMaxStr) ? numOrNull(editMaxStr) : null;
    if ((editMaxStr === "" || editMax !== null) && evalMax !== editMax) {
      addDiff("max_open", "\u2192 " + (editMax !== null ? ("<= " + editMax) : "unlimited"), editMax !== null ? ("<= " + editMax) : "unlimited");
    }

    const evalBasePath = evalPolicy.baseline ? String(evalPolicy.baseline).trim() : "";
    const editBasePath = gp.baseline ? String(gp.baseline).trim() : "";
    const evalNewOnly = evalPolicy.new_only === true;
    const editNewOnly = gp.new_only === true;
    const evalBaseActive = Boolean(evalNewOnly || evalBasePath);
    const editBaseActive = Boolean(editNewOnly || editBasePath);
    const baseDisplayPath = (editBasePath && evalBasePath && editBasePath !== evalBasePath && basenamePath(editBasePath) === basenamePath(evalBasePath))
      ? editBasePath
      : basenamePath(editBasePath);
    const editBaseDesc = [editNewOnly ? "new_only" : "", baseDisplayPath].filter(Boolean).join(" \u00b7 ");
    if (evalBaseActive !== editBaseActive || evalNewOnly !== editNewOnly || evalBasePath !== editBasePath) {
      addDiff("baseline_diff", "\u2192 " + (editBaseActive ? (editBaseDesc || "active") : "off"), editBaseDesc || "off");
    }

    const evalGitBase = evalPolicy.base ? String(evalPolicy.base).trim() : "";
    const evalGitTarget = evalPolicy.target ? String(evalPolicy.target).trim() : "";
    const editGitBase = gp.base ? String(gp.base).trim() : "";
    const editGitTarget = gp.target ? String(gp.target).trim() : "";
    const evalGitDesc = [evalGitBase, evalGitTarget ? ("\u2192 " + evalGitTarget) : ""].filter(Boolean).join(" ");
    const editGitDesc = [editGitBase, editGitTarget ? ("\u2192 " + editGitTarget) : ""].filter(Boolean).join(" ");
    if (evalGitBase !== editGitBase || evalGitTarget !== editGitTarget) {
      addDiff("diff_gate", "\u2192 " + (editGitDesc || "off"), editGitDesc || "off");
    }

    const evalVexPath = evalPolicy.vex ? String(evalPolicy.vex).trim() : "";
    const editVexPath = gp.vex ? String(gp.vex).trim() : "";
    const evalIgnoreVex = evalPolicy.ignore_vex_not_affected === true;
    const editIgnoreVex = gp.ignore_vex_not_affected === true;
    const evalVexActive = Boolean(evalIgnoreVex || evalVexPath);
    const editVexActive = Boolean(editIgnoreVex || editVexPath);
    const vexDisplayPath = (editVexPath && evalVexPath && editVexPath !== evalVexPath && basenamePath(editVexPath) === basenamePath(evalVexPath))
      ? editVexPath
      : basenamePath(editVexPath);
    const editVexDesc = [vexDisplayPath, editIgnoreVex ? "ignore_not_affected" : ""].filter(Boolean).join(" \u00b7 ");
    if (evalVexActive !== editVexActive || evalIgnoreVex !== editIgnoreVex || evalVexPath !== editVexPath) {
      addDiff("vex_policy", "\u2192 " + (editVexActive ? (editVexDesc || "active") : "off"), editVexDesc || "off");
    }

    return { byRule, list };
  }

  function renderPolicyDiffBadgeHtml(gateObj) {
    const diffs = computeGatePolicyDiffs(gateObj && gateObj.policy, getGatePolicyState());
    if (!diffs.list.length) return "";
    const tip = "Edited Gate Policy differs from last evaluated policy: " + diffs.list.map((d) => d.rule + " " + d.diffLabel).join(", ");
    return "<span class='policy-diff-tag' title='" + esc(tip) + "'>Policy Diff (" + diffs.list.length + ")</span>";
  }

  function buildPolicyVerdictMatrixHtml(gateObj, findings, totalFindings, sevCounts) {
    if (!gateObj || typeof gateObj !== "object") return "";
    const policy = gateObj.policy;
    const rawViolations = Array.isArray(gateObj.violations) ? gateObj.violations : [];
    const hasPolicyObj = Boolean(policy && typeof policy === "object");
    if (!hasPolicyObj && !rawViolations.length) return "";

    const normViolations = rawViolations.map((v) => {
      if (typeof v === "string") {
        return { rule: v, threshold: "-", observed: "violated", message: v, isRuleLevel: false, matched: false };
      }
      if (!v || typeof v !== "object") return null;
      const isFindingScoped = Boolean(
        v.finding_id || v.id || v.file || v.path ||
        Array.isArray(v.blockers) ||
        v.rule === "signoff_blockers" ||
        (v.rule_id && !v.rule)
      );
      const ruleName = String(v.rule || v.policy || v.rule_id || v.kind || "policy_rule");
      const obs = v.count != null
        ? String(v.count)
        : (v.observed != null ? String(v.observed) : "violated");
      const thr = v.threshold != null ? String(v.threshold) : (v.limit != null ? String(v.limit) : "-");
      const msg = String(v.message || v.reason || v.title || "");
      return { rule: ruleName, threshold: thr, observed: obs, message: msg, isRuleLevel: !isFindingScoped, matched: false };
    }).filter(Boolean);

    const GENERIC_VIOLATION_RULES = new Set(["", "policy_rule", "policy", "gate", "violation", "rule"]);
    const normRuleId = (s) => String(s || "").trim().toLowerCase().replace(/[\s-]+/g, "_");
    const hasBoundaryToken = (text, token) => {
      if (!text || !token) return false;
      const escTok = String(token).toLowerCase().replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      return new RegExp("(?:^|[^a-z0-9_-])" + escTok + "(?=$|[^a-z0-9_-])", "i").test(text);
    };
    const findMatchingViolations = (exactAliases, msgTokens) => {
      const exactSet = new Set((exactAliases || []).map(normRuleId).filter(Boolean));
      const tokens = Array.isArray(msgTokens) ? msgTokens : [];
      const hits = [];
      for (const nv of normViolations) {
        if (!nv.isRuleLevel) continue;
        const rNorm = normRuleId(nv.rule);
        const exactMatch = exactSet.has(rNorm);
        const genericFallback = !exactMatch && GENERIC_VIOLATION_RULES.has(rNorm) && tokens.some((tok) => hasBoundaryToken(nv.message, tok));
        if (exactMatch || genericFallback) {
          nv.matched = true;
          hits.push(nv);
        }
      }
      return hits;
    };

    const countsObj = gateObj.counts && typeof gateObj.counts === "object" ? gateObj.counts : {};
    const signoffObj = gateObj.signoff && typeof gateObj.signoff === "object" ? gateObj.signoff : {};
    const epssSummary = signoffObj.epss_summary && typeof signoffObj.epss_summary === "object" ? signoffObj.epss_summary : {};
    const fList = Array.isArray(findings) ? findings : [];
    const diffs = computeGatePolicyDiffs(policy, getGatePolicyState());
    const rows = [];
    const seenRules = new Set();

    const addMatrixRow = (ruleLabel, thresholdText, observedText, passed) => {
      seenRules.add(ruleLabel);
      const d = diffs.byRule[ruleLabel];
      rows.push({
        rule: ruleLabel,
        threshold: thresholdText,
        observed: observedText,
        passed: passed === null ? null : Boolean(passed),
        diffLabel: d ? d.diffLabel : ""
      });
    };

    if (hasPolicyObj && Array.isArray(policy.rules)) {
      for (const pr of policy.rules) {
        if (!pr || typeof pr !== "object") continue;
        const rName = String(pr.rule || pr.name || pr.id || "rule");
        const hits = findMatchingViolations([rName], [rName]);
        const passed = pr.passed != null ? Boolean(pr.passed) : (pr.violated != null ? !pr.violated : hits.length === 0);
        addMatrixRow(
          rName,
          pr.threshold != null ? String(pr.threshold) : "-",
          pr.observed != null ? String(pr.observed) : (hits[0] ? hits[0].observed : (passed ? "0" : "violated")),
          passed
        );
      }
    } else if (hasPolicyObj) {
      if (policy.fail_on != null && policy.fail_on !== "") {
        const thrSev = String(policy.fail_on).toLowerCase();
        const hits = findMatchingViolations(
          ["fail_on", "fail_on_severity", "severity", "severity_threshold", "min_severity"],
          ["fail_on", "fail-on", "severity_threshold", "min_severity"]
        );
        let obsCount = null;
        const bySev = (sevCounts && sevCounts.known)
          ? sevCounts
          : (signoffObj.open_findings_by_severity && typeof signoffObj.open_findings_by_severity === "object"
              ? signoffObj.open_findings_by_severity
              : null);
        if (bySev) {
          const minR = sevRank(thrSev);
          obsCount = (minR <= 5 ? Number(bySev.critical || 0) : 0) +
            (minR <= 4 ? Number(bySev.high || 0) : 0) +
            (minR <= 3 ? Number(bySev.medium || 0) : 0) +
            (minR <= 2 ? Number(bySev.low || 0) : 0);
        }
        const obsStr = hits.length ? hits.map((h) => h.observed).join(", ") : (obsCount != null ? String(obsCount) : "-");
        addMatrixRow("fail_on", ">= " + thrSev, obsStr, hits.length === 0 && (obsCount == null || obsCount === 0 || !isGateBlockedObj(gateObj)));
      }
      if (policy.fail_on_kev != null) {
        const enabled = Boolean(policy.fail_on_kev);
        const hits = findMatchingViolations(["fail_on_kev", "kev", "kev_open", "kev_open_count"], ["fail_on_kev", "kev"]);
        const kevObs = countsObj.kev_open_count != null ? countsObj.kev_open_count
          : (countsObj.kev_open != null ? countsObj.kev_open
          : (countsObj.kev != null ? countsObj.kev
          : (signoffObj.kev_open_count != null ? signoffObj.kev_open_count
          : (signoffObj.open_kev_count != null ? signoffObj.open_kev_count
          : (fList.length ? fList.filter((f) => f && f.kev === true).length : null)))));
        const kevPassed = !enabled || (hits.length === 0 && (kevObs == null || Number(kevObs) === 0));
        addMatrixRow("fail_on_kev", enabled ? "0 KEV allowed" : "disabled", hits.length ? hits[0].observed : (kevObs != null ? String(kevObs) : "-"), kevPassed);
      }
      if (policy.fail_on_epss != null && policy.fail_on_epss !== "") {
        const thr = Number(policy.fail_on_epss);
        const hits = findMatchingViolations(["fail_on_epss", "epss", "epss_threshold", "epss_breaches"], ["fail_on_epss", "epss"]);
        const epssObs = countsObj.epss_breaches != null ? countsObj.epss_breaches
          : (epssSummary.high_epss_count != null ? epssSummary.high_epss_count
          : (fList.length && Number.isFinite(thr)
              ? fList.filter((f) => f && (f.epss_score != null || f.epss != null) && Number(f.epss_score != null ? f.epss_score : f.epss) >= thr).length
              : null));
        const epssPassed = hits.length === 0 && (epssObs == null || Number(epssObs) === 0);
        addMatrixRow("fail_on_epss", "EPSS >= " + policy.fail_on_epss, hits.length ? hits[0].observed : (epssObs != null ? String(epssObs) : "-"), epssPassed);
      }
      if (policy.fail_on_sla_breach != null) {
        const enabled = Boolean(policy.fail_on_sla_breach);
        const hits = findMatchingViolations(["fail_on_sla_breach", "sla_breach", "sla_breached", "sla"], ["fail_on_sla_breach", "sla_breach", "sla"]);
        const slaObs = countsObj.sla_breached_count != null ? countsObj.sla_breached_count
          : (countsObj.sla_breached != null ? countsObj.sla_breached
          : (signoffObj.sla_breached_count != null ? signoffObj.sla_breached_count
          : (fList.length ? fList.filter((f) => f && f.sla_breached === true).length : null)));
        const slaPassed = !enabled || (hits.length === 0 && (slaObs == null || Number(slaObs) === 0));
        addMatrixRow("fail_on_sla_breach", enabled ? "0 breaches allowed" : "disabled", hits.length ? hits[0].observed : (slaObs != null ? String(slaObs) : "-"), slaPassed);
      }
      const denyLicList = Array.isArray(policy.deny_license)
        ? policy.deny_license.map((s) => String(s).trim()).filter(Boolean)
        : (typeof policy.deny_license === "string" && policy.deny_license.trim()
            ? policy.deny_license.split(",").map((s) => s.trim()).filter(Boolean)
            : []);
      if (denyLicList.length) {
        const hits = findMatchingViolations(["deny_license", "denied_license", "denied_licenses", "license"], ["deny_license", "denied_license", "license"]);
        const licObs = countsObj.denied_license_components != null ? countsObj.denied_license_components
          : (countsObj.denied_licenses != null ? countsObj.denied_licenses : null);
        const licPassed = hits.length === 0 && (licObs == null || Number(licObs) === 0);
        addMatrixRow("deny_license", denyLicList.join(", "), hits.length ? hits[0].observed : (licObs != null ? String(licObs) : "0"), licPassed);
      }
      if (policy.max_open != null && policy.max_open !== "") {
        const maxNum = Number(policy.max_open);
        const hits = findMatchingViolations(["max_open", "max_open_findings"], ["max_open", "max-open"]);
        const obsOpen = countsObj.open_findings != null ? countsObj.open_findings
          : (countsObj.open != null ? countsObj.open : totalFindings);
        addMatrixRow("max_open", "<= " + policy.max_open, hits.length ? hits[0].observed : (obsOpen != null ? String(obsOpen) : "-"), hits.length === 0 && (obsOpen == null || !Number.isFinite(maxNum) || Number(obsOpen) <= maxNum));
      }
      const hasActiveBaseline = policy.new_only === true || Boolean(policy.baseline && String(policy.baseline).trim());
      if (hasActiveBaseline) {
        const hits = findMatchingViolations(["baseline_diff", "baseline", "new_only", "reintroduced", "regressed_retained"], ["baseline", "new_only", "reintroduced"]);
        const modeDesc = [policy.new_only === true ? "new_only" : "", policy.baseline ? basenamePath(policy.baseline) : ""].filter(Boolean).join(" \u00b7 ") || "active";
        const baseObs = hits.length
          ? hits[0].observed
          : (countsObj.regressed_retained_count != null ? (countsObj.regressed_retained_count + " regr") : "evaluated");
        addMatrixRow("baseline_diff", modeDesc, baseObs, hits.length === 0);
      }
      if (policy.base || policy.target) {
        const hits = findMatchingViolations(["diff_gate", "diff", "git_diff"], ["diff_gate", "git_diff"]);
        const diffDesc = [policy.base || "base", policy.target ? ("\u2192 " + policy.target) : "\u2192 work"].join(" ");
        addMatrixRow("diff_gate", diffDesc, hits.length ? hits[0].observed : "evaluated", hits.length === 0);
      }
      if (policy.vex || policy.ignore_vex_not_affected === true) {
        const hits = findMatchingViolations(["vex_policy", "vex", "ignore_vex_not_affected"], ["vex", "ignore_vex_not_affected"]);
        const vexDesc = [policy.vex ? basenamePath(policy.vex) : "", policy.ignore_vex_not_affected === true ? "ignore not_affected" : ""].filter(Boolean).join(" \u00b7 ") || "vex";
        addMatrixRow("vex_policy", vexDesc, hits.length ? hits[0].observed : "applied", hits.length === 0);
      }
    }

    for (const nv of normViolations) {
      if (nv.matched || !nv.isRuleLevel) continue;
      addMatrixRow(nv.rule, nv.threshold, nv.observed, false);
    }

    for (const d of diffs.list) {
      if (!seenRules.has(d.rule)) {
        addMatrixRow(d.rule, d.pendingThreshold, "pending", null);
      }
    }

    if (!rows.length) return "";

    return "<div class='policy-rule-grid' role='list' aria-label='Gate Policy Rule Verdicts'>" +
      rows.map((r) => {
        const stateCls = r.passed === null
          ? "modified"
          : ((r.passed ? "passed" : "violated") + (r.diffLabel ? " modified" : ""));
        const badgeHtml = r.passed === null
          ? "<span class='policy-diff-tag'>pending</span>"
          : "<span class='pill " + (r.passed ? "success" : "danger") + "'>" + (r.passed ? "PASS" : "FAIL") + "</span>";
        return "<div class='policy-rule-row " + stateCls + "' role='listitem'>" +
          "<div class='min-w-0'>" +
            "<div class='policy-rule-name'>" + esc(r.rule) + "</div>" +
            "<div class='policy-rule-meta'>" + esc(r.threshold) + " \u00b7 obs " + esc(r.observed) + "</div>" +
          "</div>" +
          "<div class='actions-row'>" +
            (r.diffLabel && r.passed !== null ? "<span class='policy-diff-tag'>" + esc(r.diffLabel) + "</span>" : "") +
            badgeHtml +
          "</div>" +
        "</div>";
      }).join("") +
    "</div>";
  }

  function renderGatePolicyPopoverHtml(hasTools, projDisplay) {
    if (!hasTools || !projDisplay) return "";
    const gp = getGatePolicyState();
    const valRes = validateGatePolicyState(gp);
    const failOnOpts = ["", "critical", "high", "medium", "low"].map((v) =>
      "<option value='" + esc(v) + "'" + (gp.fail_on === v ? " selected" : "") + ">" + esc(v ? v.toUpperCase() : "Engine default") + "</option>"
    ).join("");
    return "<details id='ov-gate-policy-menu' class='menu-dropdown'>" +
      "<summary class='menu-trigger' aria-haspopup='dialog' aria-expanded='false'>Gate Policy \u25be</summary>" +
      "<div class='menu-popover policy-popover' role='dialog' aria-label='AppSec Gate Policy Builder'>" +
        "<div class='popover-header'>" +
          "<span>Gate Policy</span>" +
          "<button type='button' class='popover-close-btn' aria-label='Close Gate Policy'>&times;</button>" +
        "</div>" +
        "<div class='policy-form-grid'>" +
          "<div><label for='ov-gp-fail-on' class='popover-field-label'>Fail on severity</label>" +
            selectWrapHtml("ov-gp-fail-on", "aria-label='Fail on severity'", failOnOpts) + "</div>" +
          "<div><label for='ov-gp-max-open' class='popover-field-label'>Max open</label>" +
            "<input id='ov-gp-max-open' type='number' min='0' step='1' placeholder='Unlimited' value='" + esc(gp.max_open) + "' /></div>" +
          "<div><label for='ov-gp-epss' class='popover-field-label'>EPSS threshold</label>" +
            "<input id='ov-gp-epss' type='number' min='0' max='1' step='0.05' placeholder='0.0 - 1.0' value='" + esc(gp.fail_on_epss) + "' /></div>" +
          "<div><label for='ov-gp-license' class='popover-field-label'>Deny licenses</label>" +
            "<input id='ov-gp-license' type='text' placeholder='GPL-3.0, AGPL-3.0' value='" + esc(gp.deny_license) + "' /></div>" +
          "<div class='policy-form-wide'><label for='ov-gp-baseline' class='popover-field-label'>Baseline SARIF/JSON</label>" +
            "<input id='ov-gp-baseline' type='text' list='baseline-path-list' placeholder='/path/to/baseline.sarif' value='" + esc(gp.baseline) + "' /></div>" +
          "<div><label for='ov-gp-base' class='popover-field-label'>Diff base ref (optional)</label>" +
            "<input id='ov-gp-base' type='text' list='git-ref-list' placeholder='HEAD~1, main' value='" + esc(gp.base || "") + "' /></div>" +
          "<div><label for='ov-gp-target' class='popover-field-label'>Diff target ref (optional)</label>" +
            "<input id='ov-gp-target' type='text' list='git-ref-list' placeholder='HEAD (workspace)' value='" + esc(gp.target || "") + "' /></div>" +
          "<div class='policy-form-wide'><label for='ov-gp-vex' class='popover-field-label'>VEX doc path (optional)</label>" +
            "<input id='ov-gp-vex' type='text' list='vex-path-list' placeholder='/path/to/triage.openvex.json' value='" + esc(gp.vex || "") + "' /></div>" +
          "<div class='policy-form-checks flex-row flex-wrap gap-8'>" +
            "<label class='inline-check'><input id='ov-gp-kev' type='checkbox'" + (gp.fail_on_kev ? " checked" : "") + " /> <span>Fail on KEV</span></label>" +
            "<label class='inline-check'><input id='ov-gp-sla' type='checkbox'" + (gp.fail_on_sla_breach ? " checked" : "") + " /> <span>Fail on SLA breach</span></label>" +
            "<label class='inline-check'><input id='ov-gp-new-only' type='checkbox'" + (gp.new_only ? " checked" : "") + " /> <span>New / regressed only</span></label>" +
            "<label class='inline-check'><input id='ov-gp-ignore-vex' type='checkbox'" + (gp.ignore_vex_not_affected ? " checked" : "") + " /> <span>Ignore VEX not_affected</span></label>" +
          "</div>" +
          "<div id='ov-gp-error' class='policy-form-wide text-xs text-danger" + (valRes.ok ? " hidden" : "") + "' role='alert'>" + esc(valRes.message) + "</div>" +
          "<div class='policy-form-actions actions-row justify-end'>" +
            "<button type='button' id='ov-gp-reset-btn'>Reset</button>" +
            "<button type='button' id='ov-gp-run-btn' class='primary busy-lock'>Run Gate</button>" +
          "</div>" +
        "</div>" +
      "</div>" +
    "</details>";
  }

  function buildGateBlockersPanel(gateObj, findings, totalFindings, sevCounts, opts) {
    const o = opts || {};
    const hasTools = Boolean(o.hasTools);
    const projDisplay = o.projDisplay || "";
    const hasPolicyTools = Boolean(hasTools && projDisplay);

    if (!gateObj && (!Array.isArray(findings) || !findings.length) && !hasPolicyTools) return "";

    if (state._ovBlockersProj !== projDisplay) {
      state._ovBlockersProj = projDisplay;
      state.ovShowAllBlockers = false;
    }

    const gateBlocked = isGateBlockedObj(gateObj);
    const gatePassed = isGatePassed(gateObj);

    const unpacked = typeof unpackGateViolations === "function"
      ? unpackGateViolations(gateObj, findings)
      : { items: [], seenIds: new Set() };
    const blockers = unpacked.items.slice();
    const seenIds = unpacked.seenIds || new Set();

    if (gateBlocked && Array.isArray(findings)) {
      for (const f of findings) {
        if (!f || typeof f !== "object") continue;
        const r = sevRank(f.severity);
        if (r >= 4 || f.kev === true || f.sla_breached === true) {
          const fid = f.id ? String(f.id) : "";
          const sid = typeof findingStableId === "function" ? findingStableId(f) : fid;
          if ((fid && seenIds.has(fid)) || (sid && seenIds.has(sid))) continue;
          if (fid) seenIds.add(fid);
          if (sid) seenIds.add(sid);
          const loc = (f.file || f.path || "") + (f.line || f.start_line ? ":" + (f.line || f.start_line) : "");
          blockers.push({
            sev: f.severity || "high",
            msg: f.title || f.message || f.claim || f.rule_id || "Blocking finding",
            id: fid,
            rule: f.rule_id || "",
            loc
          });
        }
      }
    }

    state._latestGateBlockers = blockers;

    if (!gateBlocked && !gatePassed && !gateObj && blockers.length === 0 && !hasPolicyTools) return "";

    const decisionCls = gateObj
      ? (gateBlocked ? "danger" : (gatePassed ? "success" : gateDecisionClass(gateObj.decision)))
      : "neutral";
    const borderCls = decisionCls === "danger"
      ? "danger-border"
      : (decisionCls === "success" ? "success-border" : (decisionCls === "warning" ? "warning-border" : ""));
    const verdictLabel = gateBlocked
      ? "RELEASE GATE: BLOCKED"
      : (gatePassed
          ? "RELEASE GATE: PASSED"
          : (gateObj && gateObj.decision
              ? ("RELEASE GATE: " + String(gateObj.decision).replace(/_/g, " ").toUpperCase())
              : (gateObj ? "GATE NOTICE" : "RELEASE GATE: NOT RUN")));
    const verdictPill = "<span class='pill " + decisionCls + "'>" + esc(verdictLabel) + "</span>";
    const policyDiffBadge = renderPolicyDiffBadgeHtml(gateObj);

    const canPin = Boolean(state.hostCapabilities && state.hostCapabilities.updateModelContext);
    const canMsg = Boolean(state.hostCapabilities && state.hostCapabilities.message);

    const defaultCap = 4;
    const showAll = Boolean(state.ovShowAllBlockers);
    const visibleBlockers = showAll ? blockers : blockers.slice(0, defaultCap);

    const rowsHtml = visibleBlockers.map((b, idx) => {
      const sid = shortId(b.id);
      const meta = [b.rule, b.loc, sid ? "id:" + sid : ""].filter(Boolean).join(" \u00b7 ");
      const fidAttr = b.id ? " data-fid='" + esc(b.id) + "'" : "";
      const ruleAttr = b.rule ? " data-rule='" + esc(b.rule) + "'" : "";
      const locAttr = b.loc ? " data-loc='" + esc(b.loc) + "'" : "";
      const msgAttr = b.msg ? " data-msg='" + esc(b.msg) + "'" : "";
      const focusKey = "ov-blocker-" + (b.id || idx);
      const label = b.id ? ("Inspect blocker " + (b.rule || b.msg)) : ("Open findings for " + b.msg);
      return "<div class='blocker-row ov-blocker-row' role='button' tabindex='0' data-focus-key='" + esc(focusKey) + "' aria-label='" + esc(label) + "'" + fidAttr + ruleAttr + locAttr + msgAttr + ">" +
        "<div class='blocker-main'>" +
          "<span class='pill " + sevClass(b.sev) + "'>" + esc(b.sev) + "</span>" +
          "<div class='blocker-text'>" +
            "<div class='blocker-title'>" + esc(b.msg) + "</div>" +
            (meta ? "<div class='mono muted'>" + esc(meta) + "</div>" : "") +
          "</div>" +
        "</div>" +
        "<span class='row-chevron' aria-hidden='true'>\u203a</span>" +
      "</div>";
    }).join("");

    const toggleBlockersHtml = blockers.length > defaultCap
      ? "<div class='mt-6'>" +
          "<button type='button' id='ov-toggle-blockers-btn' class='clear-link'>" +
            (showAll ? "Show top " + defaultCap : ("Show all (" + blockers.length + ")")) +
          "</button>" +
        "</div>"
      : "";

    const topN = Math.min(blockers.length, 8);
    const topPinned = isPinnedKey("gate:top-blockers");
    const blockerMenuItems = [
      (blockers.length && canMsg)
        ? "<button type='button' role='menuitem' id='ov-bg-fix-blockers-btn'>Fix Top Blockers in Background</button>"
        : "",
      (blockers.length && canPin)
        ? "<button type='button' role='menuitem' id='ov-pin-top-blockers-btn'>" + (topPinned ? ("Unpin Top Blockers (" + topN + ")") : ("Pin Top Blockers (" + topN + ")")) + "</button>"
        : ""
    ].filter(Boolean).join("");
    const actionsMenuHtml = blockerMenuItems
      ? "<details id='ov-blockers-actions-menu' class='menu-dropdown'>" +
          "<summary class='menu-trigger' aria-haspopup='menu' aria-expanded='false'>Actions \u25be</summary>" +
          "<div class='menu-popover' role='menu'>" + blockerMenuItems + "</div>" +
        "</details>"
      : "";

    const policyMenuHtml = renderGatePolicyPopoverHtml(hasTools, projDisplay);
    const quickRunGateBtn = (!gateObj && hasPolicyTools)
      ? "<button type='button' id='ov-quick-gate-btn' class='primary busy-lock'>Run Gate</button>"
      : "";

    const matrixHtml = buildPolicyVerdictMatrixHtml(gateObj, findings, totalFindings, sevCounts);
    const matrixSlotHtml = "<div id='ov-policy-matrix-slot'>" + matrixHtml + "</div>";
    const isGateStale = Boolean(state.staleTabs && (state.staleTabs.overview || state.staleTabs.gate));
    const staleGatePillHtml = isGateStale
      ? "<span class='pill warning stale-pill' title='Workspace changed after remediation or fix verification; re-run Gate to refresh verdict'>Stale</span>"
      : "";
    let noRowsHtml = "";
    if (!rowsHtml) {
      if (gateBlocked) {
        const blockReason = (gateObj && (gateObj.reason || gateObj.message || gateObj.summary_note))
          ? (" " + String(gateObj.reason || gateObj.message || gateObj.summary_note))
          : "";
        const violHint = (gateObj && (gateObj.violations_count > 0 || gateObj.dropped_items))
          ? " Itemized violations were omitted or truncated in this payload."
          : " No itemized violations were returned by the gate payload; check Gate Policy thresholds or run a full scan.";
        noRowsHtml = "<div class='banner danger mb-0 mt-4'>Release gate is <strong>BLOCKED</strong> (exit " +
          esc(gateObj && gateObj.exit_code != null ? gateObj.exit_code : 2) + ")." +
          esc(blockReason + violHint) + "</div>";
      } else if (!matrixHtml) {
        noRowsHtml = gatePassed
          ? "<div class='muted'>All gate policies satisfied.</div>"
          : "<div class='muted'>Gate evaluation completed (" + esc((gateObj && gateObj.decision) || "notice") + "); no blocking violations reported.</div>";
      }
    }
    const bodyHtml = !gateObj && !blockers.length
      ? "<div class='muted text-sm'>Configure gate thresholds under <strong>Gate Policy</strong> and run <code>appsec_gate</code> to evaluate release posture.</div>"
      : (matrixSlotHtml + (rowsHtml ? "<div class='blocker-list'>" + rowsHtml + "</div>" + toggleBlockersHtml : noRowsHtml));

    return "<div class='card " + borderCls + "'>" +
      "<div class='card-title'>" +
        "<div class='actions-row'>" +
          verdictPill +
          staleGatePillHtml +
          "<span id='ov-gate-diff-slot'>" + policyDiffBadge + "</span>" +
        "</div>" +
        "<div class='actions-row'>" +
          (blockers.length ? "<span class='muted mono'>" + blockers.length + " blocker(s)</span>" : "") +
          policyMenuHtml +
          quickRunGateBtn +
          actionsMenuHtml +
        "</div>" +
      "</div>" +
      bodyHtml +
    "</div>";
  }

  function renderAttackSurfaceCard(surface, opts) {
    if (!surface || typeof surface !== "object") return "";
    const o = opts || {};
    const entrypoints = numOrNull(surface.entrypoints);
    const routes = numOrNull(surface.routes);
    const unguarded = numOrNull(surface.unguarded_routes);
    const reached = numOrNull(surface.reached_unguarded);
    const missingAuthz = numOrNull(surface.missing_authz_paths);
    const taint = numOrNull(surface.taint_paths);
    const reachCve = numOrNull(surface.reachable_cves);
    const vulnPkg = numOrNull(surface.vulnerable_packages);
    const guards = numOrNull(surface.guards);
    const sanitizers = numOrNull(surface.sanitizers);

    const anyVal = [entrypoints, routes, unguarded, reached, missingAuthz, taint, reachCve, vulnPkg, guards, sanitizers].some((v) => v != null);
    if (!anyVal) return "";

    const hasFunnel = routes != null || entrypoints != null || unguarded != null || reached != null;
    const baseTotal = Math.max(1, routes || entrypoints || 0, unguarded || 0, reached || 0);
    const funnelStages = [
      { label: routes != null ? "Routes" : "Entrypoints", val: routes != null ? routes : (entrypoints || 0), cls: "info" },
      { label: "Unguarded", val: unguarded || 0, cls: "warn" },
      { label: "Reached", val: reached || 0, cls: "bad" }
    ];
    const funnelHtml = hasFunnel
      ? "<div class='att-funnel-list' role='group' aria-label='Exposure funnel from routes to reached unguarded endpoints'>" +
          funnelStages.map((st, idx) => {
            const safeVal = Number.isFinite(st.val) && st.val >= 0 ? st.val : 0;
            const pct = baseTotal > 0 ? Math.max(0, Math.min(100, (safeVal / baseTotal) * 100)) : 0;
            const barW = safeVal > 0 ? Math.max(3, pct) : 0;
            const pctStr = baseTotal > 0 && safeVal > 0 && idx > 0 ? " (" + Math.round(pct) + "%)" : "";
            return "<div class='att-funnel-row'>" +
              "<span class='att-funnel-label'>" + esc(st.label) + "</span>" +
              "<svg class='att-funnel-track' viewBox='0 0 100 16' preserveAspectRatio='none' role='img' aria-label='" + esc(st.label + ": " + safeVal + pctStr) + "'>" +
                (barW > 0 ? "<rect class='att-funnel-fill " + st.cls + "' x='0' y='0' width='" + barW.toFixed(1) + "' height='16' rx='2'><title>" + esc(st.label + ": " + safeVal + pctStr) + "</title></rect>" : "") +
              "</svg>" +
              "<span class='att-funnel-val'>" + esc(safeVal) + esc(pctStr) + "</span>" +
            "</div>";
          }).join("") +
        "</div>"
      : "";

    const guardSub = (guards != null || sanitizers != null) ? ("Guards/Sanitizers: " + (guards != null ? guards : 0) + " / " + (sanitizers != null ? sanitizers : 0)) : "";
    const taintSub = taint != null ? ("Taint paths: " + taint) : "";
    const card1Sub = [taintSub, guardSub].filter(Boolean).join(" \u00b7 ");
    const card1Val = (entrypoints != null && routes != null) ? (entrypoints + " / " + routes) : (routes != null ? routes : (entrypoints != null ? entrypoints : (taint != null ? taint : "\u2014")));
    const card1Lbl = (entrypoints != null && routes != null) ? "Entrypoints / Routes" : (routes != null ? "Routes" : (entrypoints != null ? "Entrypoints" : "Taint Paths"));

    const authzClickable = missingAuthz != null && missingAuthz > 0;
    const cveClickable = reachCve != null && reachCve > 0;

    const kpiStackHtml = "<div class='att-kpi-stack'>" +
      "<div class='card card-nested'>" +
        "<div class='card-label'>" + esc(card1Lbl) + "</div>" +
        "<div class='card-val val-sm'>" + esc(card1Val) + "</div>" +
        (card1Sub ? "<div class='card-sub'>" + esc(card1Sub) + "</div>" : "") +
      "</div>" +
      "<div class='card card-nested" + (authzClickable ? " clickable-card ov-surface-jump" : "") + "'" +
        (authzClickable ? " role='button' tabindex='0' data-search='auth' aria-label='Filter findings for missing authz'" : "") + ">" +
        "<div class='card-label'>Missing Authz</div>" +
        "<div class='card-val val-sm" + (authzClickable ? " text-warning" : "") + "'>" + esc(missingAuthz != null ? missingAuthz : "\u2014") + "</div>" +
        (authzClickable ? "<div class='card-sub'>Click to inspect authz</div>" : "") +
      "</div>" +
      "<div class='card card-nested" + (cveClickable ? " clickable-card ov-surface-jump" : "") + "'" +
        (cveClickable ? " role='button' tabindex='0' data-search='CVE' aria-label='Filter findings for reachable CVEs'" : "") + ">" +
        "<div class='card-label'>Reachable CVEs</div>" +
        "<div class='card-val val-sm" + (cveClickable ? " text-danger" : "") + "'>" + esc(reachCve != null ? reachCve : "\u2014") + "</div>" +
        (vulnPkg != null ? "<div class='card-sub'>Vuln Packages: " + esc(vulnPkg) + (cveClickable ? " \u00b7 Inspect" : "") + "</div>" : (cveClickable ? "<div class='card-sub'>Click to inspect CVEs</div>" : "")) +
      "</div>" +
    "</div>";

    const tmTriggerHtml = (!o.hasThreatModel)
      ? ((o.hasTools && o.projDisplay
          ? "<button type='button' id='ov-run-threat-model-btn' class='compact busy-lock'>Threat Model</button>"
          : "") +
        (o.canMsg
          ? "<button type='button' id='ov-ai-threat-model-btn' class='compact'>Ask AI: STRIDE</button>"
          : ""))
      : "";

    return "<div class='card'>" +
      "<div class='card-title'>" +
        "<span>Attack Surface Summary</span>" +
        "<div class='actions-row'>" +
          "<span class='muted mono'>code-graph &amp; taint</span>" +
          tmTriggerHtml +
        "</div>" +
      "</div>" +
      (hasFunnel ? "<div class='att-surface-split'>" + funnelHtml + kpiStackHtml + "</div>" : kpiStackHtml) +
    "</div>";
  }

  function orderSnapshotsChronologically(rawSnaps) {
    if (!Array.isArray(rawSnaps) || !rawSnaps.length) return [];
    const validSnaps = rawSnaps.filter((s) => s && typeof s === "object" && !Array.isArray(s));
    if (!validSnaps.length) return [];
    const parseTs = (s) => {
      if (!s || typeof s !== "object") return NaN;
      const v = s.captured_at || s.timestamp || s.created_at || s.date || "";
      if (typeof v === "number" && Number.isFinite(v)) return v;
      if (typeof v === "string" && v.trim()) {
        const ms = Date.parse(v.trim());
        if (Number.isFinite(ms)) return ms;
      }
      return NaN;
    };
    const firstTs = parseTs(validSnaps[0]);
    const lastTs = parseTs(validSnaps[validSnaps.length - 1]);
    if (Number.isFinite(firstTs) && Number.isFinite(lastTs)) {
      if (firstTs > lastTs) return validSnaps.slice().reverse();
      return validSnaps.slice();
    }
    return validSnaps.slice().reverse();
  }

  function renderPostureTrendSparklineCard() {
    const rawSnaps = Array.isArray(state.historySnapshots) ? state.historySnapshots : [];
    const ordered = orderSnapshotsChronologically(rawSnaps)
      .filter((s) => s && typeof s === "object" && !Array.isArray(s))
      .slice(-20);
    if (ordered.length < 2) return "";

    const pickMetric = () => {
      const specs = [
        { key: "risk_score", label: "Risk Score", lowerBetter: true, suffix: "", pick: (s) => s && (s.risk_score != null ? s.risk_score : s.risk) },
        { key: "open_findings", label: "Open Findings", lowerBetter: true, suffix: "", pick: (s) => s && (s.open_findings != null ? s.open_findings : (s.findings_count != null ? s.findings_count : s.total_findings)) },
        { key: "posture_score", label: "Posture Score", lowerBetter: false, suffix: "", pick: (s) => s && s.posture_score },
        { key: "asvs_pct", label: "ASVS Readiness", lowerBetter: false, suffix: "%", pick: (s) => s && (s.asvs_readiness_pct != null ? s.asvs_readiness_pct : s.asvs_pct) }
      ];
      for (const spec of specs) {
        const vals = ordered.map((s) => (s && typeof s === "object") ? numOrNull(spec.pick(s)) : null);
        if (vals.filter((v) => v !== null).length >= 2) {
          return { spec, vals };
        }
      }
      return null;
    };

    const chosen = pickMetric();
    if (!chosen) return "";
    const pts = [];
    for (let i = 0; i < ordered.length; i++) {
      if (chosen.vals[i] === null) continue;
      const s = ordered[i];
      const lbl = String(s.captured_at || s.timestamp || s.created_at || ("Run " + (i + 1)));
      pts.push({ val: chosen.vals[i], label: lbl, snap: s });
    }
    if (pts.length < 2) return "";

    const valsOnly = pts.map((p) => p.val);
    const minV = Math.min(...valsOnly);
    const maxV = Math.max(...valsOnly);
    const span = maxV - minV;
    const W = 260;
    const H = 44;
    const padX = 6;
    const padY = 6;
    const innerW = W - padX * 2;
    const innerH = H - padY * 2;

    const coords = pts.map((p, idx) => {
      const x = pts.length > 1 ? padX + (idx / (pts.length - 1)) * innerW : W / 2;
      const normY = span > 0 ? (p.val - minV) / span : 0.5;
      const y = padY + (1 - normY) * innerH;
      return { x, y, val: p.val, label: p.label };
    });

    const linePoints = coords.map((c) => c.x.toFixed(1) + "," + c.y.toFixed(1)).join(" ");
    const areaPoints = [coords[0].x.toFixed(1) + "," + (H - padY).toFixed(1)]
      .concat(coords.map((c) => c.x.toFixed(1) + "," + c.y.toFixed(1)))
      .concat([coords[coords.length - 1].x.toFixed(1) + "," + (H - padY).toFixed(1)])
      .join(" ");

    const firstVal = pts[0].val;
    const latestVal = pts[pts.length - 1].val;
    const delta = Math.round((latestVal - firstVal) * 10) / 10;
    const deltaStr = (delta > 0 ? "+" : "") + delta + chosen.spec.suffix;
    const improved = chosen.spec.lowerBetter ? delta < 0 : delta > 0;
    const regressed = chosen.spec.lowerBetter ? delta > 0 : delta < 0;
    const deltaCls = delta === 0 ? "neutral" : (improved ? "success" : (regressed ? "danger" : "neutral"));

    const latestSnap = pts[pts.length - 1].snap || {};
    const openVal = numOrNull(latestSnap.open_findings != null ? latestSnap.open_findings : latestSnap.findings_count);
    const critVal = numOrNull(latestSnap.critical_open != null ? latestSnap.critical_open : latestSnap.critical);
    const asvsVal = numOrNull(latestSnap.asvs_readiness_pct != null ? latestSnap.asvs_readiness_pct : latestSnap.asvs_pct);

    const svgHtml = "<svg class='trend-sparkline' viewBox='0 0 " + W + " " + H + "' width='260' height='44' role='img' aria-label='" + esc(chosen.spec.label + " trend across " + pts.length + " snapshots: " + firstVal + " to " + latestVal) + "'>" +
      "<polygon class='trend-sparkline-area' points='" + areaPoints + "'></polygon>" +
      "<polyline class='trend-sparkline-line' points='" + linePoints + "'></polyline>" +
      coords.map((c) =>
        "<circle class='trend-sparkline-dot' cx='" + c.x.toFixed(1) + "' cy='" + c.y.toFixed(1) + "' r='2.5'>" +
          "<title>" + esc(c.label + ": " + c.val + chosen.spec.suffix) + "</title>" +
        "</circle>"
      ).join("") +
    "</svg>";

    const chips = [
      "<span class='kv-chip'><span class='kv-chip-label'>Latest</span><span class='kv-chip-val'>" + esc(latestVal + chosen.spec.suffix) + "</span></span>",
      "<span class='kv-chip'><span class='kv-chip-label'>Range</span><span class='kv-chip-val'>" + esc(minV + "\u2013" + maxV + chosen.spec.suffix) + "</span></span>",
      (openVal !== null && chosen.spec.key !== "open_findings") ? "<span class='kv-chip'><span class='kv-chip-label'>Open</span><span class='kv-chip-val'>" + esc(openVal) + "</span></span>" : "",
      (critVal !== null) ? "<span class='kv-chip'><span class='kv-chip-label'>Crit</span><span class='kv-chip-val" + (critVal > 0 ? " text-danger" : "") + "'>" + esc(critVal) + "</span></span>" : "",
      (asvsVal !== null && chosen.spec.key !== "asvs_pct") ? "<span class='kv-chip'><span class='kv-chip-label'>ASVS</span><span class='kv-chip-val'>" + esc(Math.round(asvsVal) + "%") + "</span></span>" : ""
    ].filter(Boolean).join("");

    return "<div class='card' id='ov-trend-card'>" +
      "<div class='card-title'>" +
        "<div class='actions-row'><span>Posture &amp; Risk Trend</span><span class='pill neutral tabular'>" + esc(pts.length + " runs") + "</span></div>" +
        "<div class='actions-row'><span class='muted text-xs'>" + esc(chosen.spec.label) + "</span><span class='pill " + deltaCls + " tabular'>" + esc(deltaStr) + "</span></div>" +
      "</div>" +
      "<div class='trend-sparkline-wrap'>" +
        svgHtml +
        "<div class='kv-inline mt-0 mb-0'>" + chips + "</div>" +
      "</div>" +
    "</div>";
  }

  function renderThreatModelCard(threatModel, surface, opts) {
    const o = opts || {};
    const tm = (threatModel && typeof threatModel === "object") ? threatModel : null;
    const surf = (surface && typeof surface === "object") ? surface : null;
    const hasRichSurface = Boolean(surf && (
      surf.stride_counts || surf.stride || surf.threats || surf.top_threats ||
      surf.abuse_cases || surf.crown_jewels || surf.trust_boundaries
    ));
    if (!tm && !hasRichSurface) return "";

    const rawThreats = []
      .concat(tm && Array.isArray(tm.top_threats) ? tm.top_threats : [])
      .concat(tm && Array.isArray(tm.threats) ? tm.threats : [])
      .concat(tm && Array.isArray(tm.abuse_cases) ? tm.abuse_cases : [])
      .concat(surf && Array.isArray(surf.top_threats) ? surf.top_threats : [])
      .concat(surf && Array.isArray(surf.threats) ? surf.threats : [])
      .concat(surf && Array.isArray(surf.abuse_cases) ? surf.abuse_cases : []);

    const collectDiagramThreats = (diagrams) => {
      if (!Array.isArray(diagrams)) return;
      for (const diag of diagrams) {
        if (!diag || !Array.isArray(diag.cells)) continue;
        for (const cell of diag.cells) {
          const ct = cell && cell.data && Array.isArray(cell.data.threats) ? cell.data.threats : [];
          for (const t of ct) {
            if (t && typeof t === "object") rawThreats.push(t);
          }
        }
      }
    };
    if (tm) {
      if (tm.detail && Array.isArray(tm.detail.diagrams)) collectDiagramThreats(tm.detail.diagrams);
      if (Array.isArray(tm.diagrams)) collectDiagramThreats(tm.diagrams);
      if (Array.isArray(tm.threat_models)) {
        for (const entry of tm.threat_models) {
          if (!entry || typeof entry !== "object") continue;
          const mdl = entry.model && typeof entry.model === "object" ? entry.model : entry;
          if (mdl.detail && Array.isArray(mdl.detail.diagrams)) collectDiagramThreats(mdl.detail.diagrams);
          if (Array.isArray(mdl.diagrams)) collectDiagramThreats(mdl.diagrams);
        }
      }
    }

    const strideLabels = [
      ["spoofing", "Spoofing"],
      ["tampering", "Tampering"],
      ["repudiation", "Repudiation"],
      ["information_disclosure", "Info Disclosure"],
      ["denial_of_service", "DoS"],
      ["elevation_of_privilege", "Elevation"]
    ];
    const normStrideKey = (raw) => {
      const k = String(raw || "").trim().toLowerCase().replace(/[\s-]+/g, "_");
      if (!k) return "";
      if (k.startsWith("spoof")) return "spoofing";
      if (k.startsWith("tamper")) return "tampering";
      if (k.startsWith("repud")) return "repudiation";
      if (k.includes("info") || k.includes("disclosure")) return "information_disclosure";
      if (k === "dos" || k.includes("denial")) return "denial_of_service";
      if (k.includes("elevat") || k.includes("privilege") || k === "eop") return "elevation_of_privilege";
      return "";
    };

    const strideCounts = {};
    const rawStrideObj = (tm && (tm.stride_counts || tm.stride)) || (surf && (surf.stride_counts || surf.stride)) || null;
    if (rawStrideObj && typeof rawStrideObj === "object") {
      for (const [k, v] of Object.entries(rawStrideObj)) {
        const nk = normStrideKey(k);
        const nv = numOrNull(v);
        if (nk && nv !== null) strideCounts[nk] = (strideCounts[nk] || 0) + nv;
      }
    }
    if (!Object.keys(strideCounts).length && rawThreats.length) {
      for (const t of rawThreats) {
        if (!t || typeof t !== "object") continue;
        const nk = normStrideKey(t.stride || t.stride_category || t.category || t.type);
        if (nk) strideCounts[nk] = (strideCounts[nk] || 0) + 1;
      }
    }

    const strideChipsHtml = strideLabels
      .filter(([k]) => strideCounts[k] != null)
      .map(([k, lbl]) =>
        "<span class='kv-chip'><span class='kv-chip-label'>" + esc(lbl) + "</span>" +
          "<span class='kv-chip-val" + (Number(strideCounts[k]) > 0 ? " text-warning" : "") + "'>" + esc(strideCounts[k]) + "</span></span>"
      ).join("");

    const crownJewels = (tm && Array.isArray(tm.crown_jewels) ? tm.crown_jewels : null) || (surf && Array.isArray(surf.crown_jewels) ? surf.crown_jewels : []);
    const boundaries = (tm && (Array.isArray(tm.trust_boundaries) ? tm.trust_boundaries : (Array.isArray(tm.boundaries) ? tm.boundaries : null))) ||
      (surf && (Array.isArray(surf.trust_boundaries) ? surf.trust_boundaries : (Array.isArray(surf.boundaries) ? surf.boundaries : []))) || [];
    const tmFiles = (tm && (Array.isArray(tm.threat_model_files) ? tm.threat_model_files : (Array.isArray(tm.threat_models) ? tm.threat_models : []))) || [];
    const daSurf = tm && tm.domain_audit_surfaces && typeof tm.domain_audit_surfaces === "object" ? tm.domain_audit_surfaces : null;

    const resolveSurfaceDisplayCount = (v) => {
      if (Array.isArray(v)) return v.length > 0 ? v.length : null;
      if (v != null && String(v).trim() !== "" && Number.isFinite(Number(v))) return Number(v);
      return null;
    };
    const aiMcpCount = daSurf ? resolveSurfaceDisplayCount(daSurf.ai_mcp_configs) : null;
    const iacCount = daSurf ? resolveSurfaceDisplayCount(daSurf.iac_cicd_files) : null;

    const metaChips = [
      rawThreats.length ? "<span class='kv-chip'><span class='kv-chip-label'>Threats</span><span class='kv-chip-val'>" + esc(rawThreats.length) + "</span></span>" : "",
      boundaries.length ? "<span class='kv-chip'><span class='kv-chip-label'>Boundaries</span><span class='kv-chip-val'>" + esc(boundaries.length) + "</span></span>" : "",
      crownJewels.length ? "<span class='kv-chip'><span class='kv-chip-label'>Crown Jewels</span><span class='kv-chip-val'>" + esc(crownJewels.length) + "</span></span>" : "",
      tmFiles.length ? "<span class='kv-chip'><span class='kv-chip-label'>Artifacts</span><span class='kv-chip-val'>" + esc(tmFiles.length) + "</span></span>" : "",
      aiMcpCount != null ? "<span class='kv-chip'><span class='kv-chip-label'>AI/MCP</span><span class='kv-chip-val'>" + esc(aiMcpCount) + "</span></span>" : "",
      iacCount != null ? "<span class='kv-chip'><span class='kv-chip-label'>IaC/CI</span><span class='kv-chip-val'>" + esc(iacCount) + "</span></span>" : ""
    ].filter(Boolean).join("");

    const threatRowsHtml = rawThreats.length
      ? "<div class='blocker-list mt-6'>" + rawThreats.slice(0, 4).map((t) => {
          const sev = String((t && t.severity) || "medium").toLowerCase();
          const title = (t && (t.title || t.name || t.summary || t.abuse_case || t.description)) || "Threat scenario";
          const strideTag = (t && (t.stride || t.stride_category || t.category || t.type)) || "";
          const cweList = (t && t.cwe != null)
            ? (typeof formatTagVal === "function" ? formatTagVal(t.cwe) : [String(t.cwe).trim()].filter(Boolean))
            : [];
          const cweTag = cweList.join(", ");
          const loc = (t && (t.location || t.file || t.path || t.entrypoint)) || "";
          const sub = [strideTag, cweTag, loc].filter(Boolean).join(" \u00b7 ");
          const q = (cweList[0] || "") || loc || title;
          return "<div class='blocker-row ov-surface-jump' role='button' tabindex='0' data-search='" + esc(q) + "' aria-label='" + esc("Inspect findings for " + title) + "'>" +
            "<div class='blocker-main'>" +
              "<span class='pill " + sevClass(sev) + "'>" + esc(sev) + "</span>" +
              "<div class='blocker-text'>" +
                "<div class='blocker-title'>" + esc(title) + "</div>" +
                (sub ? "<div class='mono muted'>" + esc(sub) + "</div>" : "") +
              "</div>" +
            "</div>" +
            "<span class='row-chevron' aria-hidden='true'>\u203a</span>" +
          "</div>";
        }).join("") + "</div>"
      : "";

    const actionsHtml =
      ((o.hasTools && o.projDisplay)
        ? "<button type='button' id='ov-run-threat-model-btn' data-refresh='1' class='compact busy-lock'>Refresh Threat Model</button>"
        : "") +
      (o.canMsg
        ? "<button type='button' id='ov-ai-threat-model-btn' class='compact'>Ask AI: STRIDE</button>"
        : "");

    return "<div class='card' id='ov-threat-model-card'>" +
      "<div class='card-title'>" +
        "<div class='actions-row'><span>Threat Model &amp; STRIDE</span>" +
          (rawThreats.length ? "<span class='pill info tabular'>" + esc(rawThreats.length + " threats") + "</span>" : "") +
        "</div>" +
        (actionsHtml ? "<div class='actions-row'>" + actionsHtml + "</div>" : "") +
      "</div>" +
      (metaChips ? "<div class='kv-inline'>" + metaChips + "</div>" : "") +
      (strideChipsHtml ? "<div class='kv-inline'>" + strideChipsHtml + "</div>" : "") +
      threatRowsHtml +
    "</div>";
  }

  function diffFieldCount(val) {
    if (Array.isArray(val)) return val.length;
    if (typeof val === "number" && Number.isFinite(val)) return val;
    return null;
  }

  function renderSecurityDiffCard(diff, baseline, sourceScan) {
    const d = (diff && typeof diff === "object") ? diff : null;
    const baseObj = (baseline && typeof baseline === "object")
      ? baseline
      : (d && d.baseline && typeof d.baseline === "object" ? d.baseline : null);
    if (!d && !baseObj) return "";

    const newVal = d ? numOrNull(d.new_count != null ? d.new_count : d.added) : null;
    const fixedVal = d ? numOrNull(d.fixed_count != null ? d.fixed_count : d.resolved) : null;
    const unchangedVal = d ? numOrNull(d.unchanged_count != null ? d.unchanged_count : d.unchanged) : null;
    const reintroVal = d ? numOrNull(d.reintroduced_count != null ? d.reintroduced_count : d.reintroduced) : null;
    const hasMockDelta = newVal != null || fixedVal != null || unchangedVal != null;

    const diffState = d && typeof d.state === "string" ? d.state.trim() : "";
    const realMetrics = d ? [
      { key: "added_unguarded", label: "Added Unguarded", val: diffFieldCount(d.added_unguarded), raw: d.added_unguarded },
      { key: "added_unguarded_routes", label: "Unguarded Routes", val: diffFieldCount(d.added_unguarded_routes), raw: d.added_unguarded_routes },
      { key: "downgraded_route_guards", label: "Downgraded Guards", val: diffFieldCount(d.downgraded_route_guards), raw: d.downgraded_route_guards },
      { key: "removed_guards", label: "Removed Guards", val: diffFieldCount(d.removed_guards), raw: d.removed_guards },
      { key: "weakened_guards", label: "Weakened Guards", val: diffFieldCount(d.weakened_guards), raw: d.weakened_guards },
      { key: "added_sinks", label: "Added Sinks", val: diffFieldCount(d.added_sinks), raw: d.added_sinks },
      { key: "added_bypasses", label: "Added Bypasses", val: diffFieldCount(d.added_bypasses), raw: d.added_bypasses }
    ] : [];
    const hasRealSecDiff = Boolean(d && (diffState || realMetrics.some((m) => m.val != null)));

    const entriesCount = baseObj ? numOrNull(baseObj.entries_count) : null;
    const matchedCount = baseObj ? numOrNull(baseObj.matched_count) : null;
    const regressedCount = baseObj ? numOrNull(baseObj.regressed_retained_count) : null;
    const hasBaseline = Boolean(baseObj && (entriesCount != null || matchedCount != null || regressedCount != null));

    const baseRef = (d && d.base) || (sourceScan && sourceScan.base) || "";
    const targetRef = (d && d.target) || (sourceScan && sourceScan.target) || "";
    if (!hasMockDelta && !hasRealSecDiff && !hasBaseline && !baseRef && !targetRef) return "";

    let mockHtml = "";
    let headerPillHtml = "";
    if (hasMockDelta) {
      const newNum = Math.max(0, newVal != null ? newVal : 0);
      const fixedNum = Math.max(0, fixedVal != null ? fixedVal : 0);
      const reintroNum = Math.max(0, reintroVal != null ? reintroVal : 0);
      const unchNum = Math.max(0, unchangedVal != null ? unchangedVal : 0);
      const net = newNum + reintroNum - fixedNum;
      const netCls = net > 0 ? "danger" : (net < 0 ? "success" : "neutral");
      const netText = net > 0 ? ("Net +" + net) : (net < 0 ? ("Net " + net) : "Net 0");
      headerPillHtml = "<span class='pill " + netCls + " tabular'>" + esc(netText) + "</span>";

      const parts = [
        { label: "New", val: newNum, color: "var(--fg-danger)" },
        { label: "Reintroduced", val: reintroNum, color: "var(--fg-warning)" },
        { label: "Fixed", val: fixedNum, color: "var(--fg-success)" },
        { label: "Unchanged", val: unchNum, color: "var(--fg-tertiary)" }
      ];
      const sum = parts.reduce((acc, p) => acc + p.val, 0);
      let x = 0;
      const W = 600;
      const barSvg = Number.isFinite(sum) && sum > 0
        ? "<svg class='sev-bar-svg mb-8' viewBox='0 0 " + W + " 12' width='100%' height='12' preserveAspectRatio='none' role='img' aria-label='Security diff delta bar'>" +
            parts.map((p) => {
              if (p.val <= 0) return "";
              const w = Math.max(4, (p.val / sum) * W);
              const drawW = Math.min(w, W - x);
              if (!Number.isFinite(drawW) || drawW <= 0) return "";
              const rect = "<rect x='" + x.toFixed(1) + "' y='0' width='" + drawW.toFixed(1) + "' height='12' fill='" + p.color + "'" + (p.label === "Unchanged" ? " fill-opacity='0.4'" : "") + "><title>" + esc(p.label + ": " + p.val) + "</title></rect>";
              x += drawW;
              return rect;
            }).join("") +
          "</svg>"
        : "";

      const newRegressedTotal = newNum + reintroNum;
      const newClickable = newRegressedTotal > 0;
      mockHtml = barSvg +
        "<div class='grid-3'>" +
          "<div class='card card-nested" + (newClickable ? " clickable-card ov-diff-jump" : "") + "'" +
            (newClickable ? " role='button' tabindex='0' aria-label='Filter findings to new or regressed'" : "") + ">" +
            "<div class='card-label'>New / Regressed</div>" +
            "<div class='card-val val-sm" + (newClickable ? " text-danger" : "") + "'>" + esc(newVal != null ? newRegressedTotal : "\u2014") + "</div>" +
            (reintroNum > 0 ? "<div class='card-sub'>" + esc(reintroNum) + " reintroduced</div>" : (newClickable ? "<div class='card-sub'>Click to filter</div>" : "")) +
          "</div>" +
          "<div class='card card-nested'>" +
            "<div class='card-label'>Fixed / Resolved</div>" +
            "<div class='card-val val-sm text-success'>" + esc(fixedVal != null ? fixedNum : "\u2014") + "</div>" +
          "</div>" +
          "<div class='card card-nested'>" +
            "<div class='card-label'>Unchanged</div>" +
            "<div class='card-val val-sm'>" + esc(unchangedVal != null ? unchNum : "\u2014") + "</div>" +
          "</div>" +
        "</div>";
    }

    let realDiffHtml = "";
    if (hasRealSecDiff) {
      const totalRegressions = realMetrics.reduce((acc, m) => acc + Number(m.val || 0), 0);
      if (diffState) {
        headerPillHtml += "<span class='pill " + (totalRegressions > 0 ? "warning" : "info") + "'>" + esc(diffState) + "</span>";
      }
      if (!hasMockDelta) {
        headerPillHtml += "<span class='pill " + (totalRegressions > 0 ? "danger" : "success") + " tabular'>" +
          (totalRegressions > 0 ? ("+" + totalRegressions + " delta") : "0 regressions") + "</span>";
      }
      const chips = realMetrics.filter((m) => m.val != null).map((m) =>
        "<span class='kv-chip'><span class='kv-chip-label'>" + esc(m.label) + "</span>" +
          "<span class='kv-chip-val" + (m.val > 0 ? " text-danger" : "") + "'>" + esc(m.val) + "</span></span>"
      ).join("");

      const highlights = [];
      for (const m of realMetrics) {
        if (!Array.isArray(m.raw) || !m.raw.length) continue;
        for (const entry of m.raw.slice(0, 2)) {
          if (highlights.length >= 4) break;
          if (typeof entry === "string") {
            highlights.push({ kind: m.label, title: entry, meta: "", search: entry });
          } else if (entry && typeof entry === "object") {
            const p = entry.path || entry.file || entry.route || entry.endpoint || entry.name || "";
            const sinkInfo = Array.isArray(entry.sinks)
              ? entry.sinks.map((s) => [s && s.kind, s && s.cwe].filter(Boolean).join(" ")).filter(Boolean).join(", ")
              : "";
            const sub = [sinkInfo, entry.change_tag || entry.detail || entry.reason || ""].filter(Boolean).join(" \u00b7 ");
            highlights.push({
              kind: m.label,
              title: p || sub || m.label,
              meta: p ? sub : "",
              search: p || sinkInfo || ""
            });
          }
        }
      }
      const highlightsHtml = highlights.length
        ? "<div class='blocker-list mt-6'>" + highlights.map((h) =>
            "<div class='blocker-row ov-surface-jump' role='button' tabindex='0' data-search='" + esc(h.search) + "' aria-label='" + esc("Inspect " + h.kind + " " + h.title) + "'>" +
              "<div class='blocker-main'>" +
                "<span class='pill danger'>" + esc(h.kind) + "</span>" +
                "<div class='blocker-text'>" +
                  "<div class='blocker-title mono'>" + esc(h.title) + "</div>" +
                  (h.meta ? "<div class='muted text-xs'>" + esc(h.meta) + "</div>" : "") +
                "</div>" +
              "</div>" +
              "<span class='row-chevron' aria-hidden='true'>\u203a</span>" +
            "</div>"
          ).join("") + "</div>"
        : "";
      realDiffHtml = (chips ? "<div class='kv-inline'>" + chips + "</div>" : "") + highlightsHtml;
    }

    let baselineHtml = "";
    if (hasBaseline) {
      const regClickable = regressedCount != null && regressedCount > 0;
      baselineHtml = "<div class='kv-inline mt-6'>" +
        (baseObj.source ? "<span class='pill neutral'>" + esc("baseline: " + baseObj.source) + "</span>" : "") +
        (entriesCount != null ? "<span class='kv-chip'><span class='kv-chip-label'>Baseline Entries</span><span class='kv-chip-val'>" + esc(entriesCount) + "</span></span>" : "") +
        (matchedCount != null ? "<span class='kv-chip'><span class='kv-chip-label'>Matched</span><span class='kv-chip-val'>" + esc(matchedCount) + "</span></span>" : "") +
        (regressedCount != null
          ? (regClickable
              ? "<button type='button' class='kv-chip cursor-pointer ov-diff-jump'><span class='kv-chip-label'>Regressed Retained</span><span class='kv-chip-val text-danger'>" + esc(regressedCount) + "</span></button>"
              : "<span class='kv-chip'><span class='kv-chip-label'>Regressed Retained</span><span class='kv-chip-val'>" + esc(regressedCount) + "</span></span>")
          : "") +
      "</div>";
    }

    const refLabel = (baseRef || targetRef)
      ? ((baseRef || "base") + " \u2192 " + (targetRef || "workspace"))
      : (baseObj && baseObj.source ? ("source: " + baseObj.source) : "");

    return "<div class='card'>" +
      "<div class='card-title'>" +
        "<div class='actions-row'><span>Security Diff</span>" + headerPillHtml + "</div>" +
        (refLabel ? "<span class='mono muted'>" + esc(refLabel) + "</span>" : "") +
      "</div>" +
      mockHtml +
      realDiffHtml +
      baselineHtml +
    "</div>";
  }

  function formatThreatIntelSummary(ti) {
    if (!ti || typeof ti !== "object") return "Not synced this session";
    const bits = [];
    if (ti.preset) bits.push(String(ti.preset));
    if (ti.dry_run) bits.push("dry-run");
    const kevVal = ti.total_kev != null ? ti.total_kev : ti.kev_count;
    const epssVal = ti.total_epss != null ? ti.total_epss : ti.epss_count;
    const osvVal = ti.total_osv != null ? ti.total_osv : ti.osv_count;
    if (kevVal != null) bits.push("KEV: " + kevVal);
    if (epssVal != null) bits.push("EPSS: " + epssVal);
    if (osvVal != null) bits.push("OSV: " + osvVal);
    if (ti.stale === true) bits.push("stale");
    if (ti.feeds && typeof ti.feeds === "object" && !Array.isArray(ti.feeds)) {
      const feedKeys = Object.entries(ti.feeds).map(([k, v]) => {
        if (v && typeof v === "object" && v.status) return k + ":" + v.status;
        return k;
      });
      if (feedKeys.length) bits.push(feedKeys.join(", "));
    } else if (!bits.length && Array.isArray(ti.feeds) && ti.feeds.length) {
      bits.push(ti.feeds.join(", "));
    }
    if (!bits.length && Array.isArray(ti.canonical_feeds) && ti.canonical_feeds.length) {
      const names = ti.canonical_feeds.map((c) => typeof c === "string" ? c : (c && (c.feed || c.name))).filter(Boolean);
      if (names.length) bits.push(names.join(", "));
    }
    if (!bits.length && ti.status) bits.push(String(ti.status));
    if (!bits.length) bits.push(ti.ok === false ? "Sync failed" : "Synced");
    const age = state.tabTimestamps && state.tabTimestamps.threatIntel ? formatAge(state.tabTimestamps.threatIntel) : "";
    if (age) bits.push(age);
    return bits.join(" \u00b7 ");
  }

  function renderCiPreviewPanelHtml(hasTools, canMsg) {
    const ci = state.tabData.ciInit;
    if (ci && state._lastAutoOpenedCi !== ci) {
      state._lastAutoOpenedCi = ci;
      state.ovCiOpen = true;
    }
    const isOpen = Boolean(state.ovCiOpen);
    if (!isOpen) return "";

    const projKey = getOverviewProjectPath();
    if (state._ovCiProj !== projKey) {
      state._ovCiProj = projKey;
      state.ovCiFailOn = "";
      state.ovCiEpss = null;
      state.ovCiMaxOpen = null;
      state.ovCiDenyLicense = null;
      state.ovCiKev = null;
      state.ovCiSla = null;
    }
    const platform = state.ovCiPlatform || (ci && ci.platform) || "github";
    const gp = getGatePolicyState();
    const ciFailOn = state.ovCiFailOn || (ci && ci.policy && ci.policy.fail_on) || gp.fail_on || "high";
    const ciEpssVal = state.ovCiEpss != null ? state.ovCiEpss : (gp.fail_on_epss != null ? gp.fail_on_epss : "");
    const ciMaxOpenVal = state.ovCiMaxOpen != null ? state.ovCiMaxOpen : (gp.max_open != null ? gp.max_open : "");
    const ciLicVal = state.ovCiDenyLicense != null ? state.ovCiDenyLicense : (gp.deny_license || "");
    const ciKev = state.ovCiKev != null ? Boolean(state.ovCiKev) : Boolean(gp.fail_on_kev);
    const ciSla = state.ovCiSla != null ? Boolean(state.ovCiSla) : Boolean(gp.fail_on_sla_breach);

    const failOnOpts = ["critical", "high", "medium", "low"].map((v) =>
      "<option value='" + v + "'" + (ciFailOn === v ? " selected" : "") + ">" + v + "</option>"
    ).join("");

    const platSel = selectWrapHtml("ov-ci-platform", "class='toolbar-select-compact' aria-label='CI platform'",
      "<option value='github'" + (platform === "github" ? " selected" : "") + ">GitHub Actions</option>" +
      "<option value='gitlab'" + (platform === "gitlab" ? " selected" : "") + ">GitLab CI</option>"
    );

    const ciPolicyControlsHtml = hasTools
      ? "<div class='flex-row flex-wrap items-center gap-6 mt-6'>" +
          "<label class='text-xs muted fw-600' for='ov-ci-epss'>EPSS &ge;</label>" +
          "<input id='ov-ci-epss' type='number' min='0' max='1' step='0.05' class='toolbar-input-compact' placeholder='0.0 - 1.0' value='" + esc(ciEpssVal) + "' />" +
          "<label class='text-xs muted fw-600' for='ov-ci-max-open'>Max open</label>" +
          "<input id='ov-ci-max-open' type='number' min='0' step='1' class='toolbar-input-compact' placeholder='Unlimited' value='" + esc(ciMaxOpenVal) + "' />" +
          "<label class='text-xs muted fw-600' for='ov-ci-license'>Deny license</label>" +
          "<input id='ov-ci-license' type='text' class='toolbar-input-grow' placeholder='GPL-3.0, AGPL-3.0' value='" + esc(ciLicVal) + "' />" +
          "<label class='inline-check'><input id='ov-ci-kev' type='checkbox'" + (ciKev ? " checked" : "") + " /> <span>KEV</span></label>" +
          "<label class='inline-check'><input id='ov-ci-sla' type='checkbox'" + (ciSla ? " checked" : "") + " /> <span>SLA</span></label>" +
        "</div>"
      : "";

    const template = ci && typeof ci.template === "string" ? ci.template : "";
    const previewHtml = template
      ? "<div class='flex-row flex-wrap items-center justify-between gap-6 mt-6'>" +
          "<div class='actions-row'>" +
            "<span class='pill info'>" + esc(ci.platform || platform) + "</span>" +
            (ci.source ? "<span class='pill neutral'>" + esc(ci.source) + "</span>" : "") +
            (ci.policy ? "<span class='muted mono'>" + esc(formatPolicyValue(ci.policy)) + "</span>" : "") +
          "</div>" +
          "<div class='actions-row'>" +
            "<button type='button' id='ov-ci-copy-btn'>Copy YAML</button>" +
            (canMsg ? "<button type='button' id='ov-ci-ai-btn'>Ask AI to Install in Main Session</button>" : "") +
          "</div>" +
        "</div>" +
        "<pre class='ci-preview-pre'>" + esc(template) + "</pre>"
      : "<div class='muted text-xs mt-6'>Click <strong>Generate YAML</strong> to preview a fail-closed CI Gate workflow (<code>dry_run: true</code>, never writes inside target repo).</div>";

    return "<div class='card card-nested mt-8'>" +
      "<div class='card-title'>" +
        "<span>CI Security Gate YAML</span>" +
        "<div class='actions-row'>" +
          platSel +
          selectWrapHtml("ov-ci-fail-on", "class='toolbar-select-compact' aria-label='CI fail on severity'", failOnOpts) +
          (hasTools ? "<button type='button' id='ov-ci-gen-btn' class='primary busy-lock'>Generate YAML</button>" : "") +
          "<button type='button' id='ov-ci-close-btn'>Close</button>" +
        "</div>" +
      "</div>" +
      ciPolicyControlsHtml +
      previewHtml +
    "</div>";
  }

  function renderEnvironmentCard(data, status, sourceScan, hasScan) {
    const hasTools = Boolean(state.hostCapabilities && state.hostCapabilities.serverTools);
    const canMsg = Boolean(state.hostCapabilities && state.hostCapabilities.message);
    const projDisplay = getOverviewProjectPath() || data.project || "";
    const stateDisplay = state.stateDir || data.state_dir || "";

    const ovFreshKey = state.tabData.gate ? "gate" : (hasScan ? "scan" : "status");
    const ovFreshTool = state.tabData.gate ? "appsec_gate" : (hasScan ? "appsec_scan" : "appsec_status");
    const freshHtml = renderFreshnessHtml(ovFreshKey, ovFreshTool);
    const isOvStale = Boolean(state.staleTabs && state.staleTabs.overview);
    const staleEnvPill = isOvStale
      ? "<span class='pill warning stale-pill' title='Workspace changed after remediation or fix verification; refresh Scan/Gate'>Stale</span>"
      : "";

    const engineMissing = Boolean(status && status.engine_ready === false);
    const engineInfo = (status && status.infra_engine && status.infra_engine.path)
      ? status.infra_engine.path + (status.infra_engine.source ? " (" + status.infra_engine.source + ")" : "")
      : (engineMissing ? "not provisioned locally" : "");
    const engineErr = status && status.engine_error ? String(status.engine_error) : "";
    const needEnsureEngine = Boolean(hasTools && (engineMissing || engineErr || isOvStale || !status || !(status.infra_engine && status.infra_engine.path)));

    const ti = state.tabData.threatIntel || (status && status.threat_intel) || (sourceScan && sourceScan.threat_intel) || null;
    const tiSummary = formatThreatIntelSummary(ti);
    const tiState = getThreatIntelState();

    const presetOpts = "<option value='canonical'" + (tiState.preset === "canonical" ? " selected" : "") + ">Canonical (KEV, EPSS, OSV)</option>" +
      "<option value='offline'" + (tiState.preset === "offline" ? " selected" : "") + ">Offline Bundle</option>";

    const syncTiMenuHtml = hasTools
      ? "<details id='ov-sync-ti-menu' class='menu-dropdown'>" +
          "<summary class='menu-trigger' aria-haspopup='dialog' aria-expanded='false'>Sync Threat Intel \u25be</summary>" +
          "<div class='menu-popover filter-popover' role='dialog' aria-label='Sync Threat Intel'>" +
            "<div class='popover-header'>" +
              "<span>Sync Threat Intel</span>" +
              "<button type='button' class='popover-close-btn' aria-label='Close Sync Threat Intel'>&times;</button>" +
            "</div>" +
            "<label for='ov-ti-preset' class='popover-field-label'>Preset</label>" +
            selectWrapHtml("ov-ti-preset", "aria-label='Threat intel preset'", presetOpts) +
            "<label for='ov-ti-feeds' class='popover-field-label'>Feeds (optional)</label>" +
            "<input id='ov-ti-feeds' type='text' placeholder='cisa_kev, first_epss, osv_dev' value='" + esc(tiState.feeds || "") + "' />" +
            "<label for='ov-ti-bundle' class='popover-field-label'>Offline Bundle Path (optional)</label>" +
            "<input id='ov-ti-bundle' type='text' placeholder='/path/to/threat-intel-bundle.json' value='" + esc(tiState.bundle) + "' />" +
            "<label class='inline-check mt-4'><input id='ov-ti-dry-run' type='checkbox'" + (tiState.dry_run ? " checked" : "") + " /> <span>Dry run (preview only)</span></label>" +
            "<div class='actions-row justify-end mt-6'>" +
              "<button type='button' id='ov-ti-run-btn' class='primary busy-lock'>Sync Now</button>" +
            "</div>" +
          "</div>" +
        "</details>"
      : "";

    const ensureEngineBtn = needEnsureEngine
      ? "<button type='button' id='ov-env-ensure-engine-btn' class='" + (engineMissing ? "primary " : "") + "busy-lock'>" + (engineMissing ? "Provision Engine" : "Ensure Engine") + "</button>"
      : "";

    const ciToggleBtn = (hasTools || state.tabData.ciInit)
      ? "<button type='button' id='ov-ci-toggle-btn'>" + (state.ovCiOpen ? "Hide CI Gate YAML" : "CI Gate YAML\u2026") + "</button>"
      : "";

    const envActionsHtml = (ensureEngineBtn || syncTiMenuHtml || ciToggleBtn)
      ? "<div class='env-actions'>" + ensureEngineBtn + syncTiMenuHtml + ciToggleBtn + "</div>"
      : "";

    return "<div class='card'>" +
      "<div class='card-title'><span>Workspace &amp; Engine Environment</span>" +
        "<div class='actions-row'>" +
          staleEnvPill +
          freshHtml +
          (sourceScan && sourceScan.standard_version ? "<span class='pill info'>" + esc(sourceScan.standard_version) + "</span>" : "") +
        "</div>" +
      "</div>" +
      "<div class='kv-grid'>" +
        (projDisplay
          ? "<div class='kv-key'>Project</div><div class='kv-val mono'>" + esc(projDisplay) +
              " <button type='button' class='link-btn ov-copy-val-btn' data-copy-val='" + esc(projDisplay) + "' data-copy-label='Project path'>Copy</button></div>"
          : "") +
        "<div class='kv-key'>External State</div><div class='kv-val mono'>" + esc(stateDisplay || "-") +
          (stateDisplay ? " <button type='button' class='link-btn ov-copy-val-btn' data-copy-val='" + esc(stateDisplay) + "' data-copy-label='External state path'>Copy</button>" : "") +
        "</div>" +
        (engineInfo ? "<div class='kv-key'>Engine</div><div class='kv-val mono'>" + esc(engineInfo) + (engineErr ? " <span class='text-danger'>(" + esc(engineErr) + ")</span>" : "") + "</div>" : "") +
        "<div class='kv-key'>Threat Intel</div><div class='kv-val mono'>" + esc(tiSummary) + "</div>" +
        (sourceScan && sourceScan.dependencies_count != null ? "<div class='kv-key'>SBOM Deps</div><div class='kv-val mono'>" + esc(sourceScan.dependencies_count) + "</div>" : "") +
      "</div>" +
      envActionsHtml +
      renderCiPreviewPanelHtml(hasTools, canMsg) +
    "</div>";
  }

  function renderOnboardingCardHtml(hasTools, status, hasScan, gateObj, ti) {
    const engineMissing = Boolean(status && status.engine_ready === false);
    const step1Done = Boolean(ti && !engineMissing);
    const step2Done = Boolean(hasScan);
    const step3Done = Boolean(gateObj);
    const step1Cls = step1Done ? "done" : "active";
    const step2Cls = step2Done ? "done" : (step1Done ? "active" : "");
    const step3Cls = step3Done ? "done" : (step2Done ? "active" : "");

    return "<div class='onboarding-card'>" +
      "<div class='card-title'>" +
        "<span>Workspace Onboarding Checklist</span>" +
        "<span class='muted text-xs'>" + (hasTools ? "Follow these 3 steps to initialize AppSec posture" : "Run appsec_sync_threat_intel, appsec_scan (asvs_v5), and appsec_gate in chat") + "</span>" +
      "</div>" +
      "<div class='onboarding-steps'>" +
        "<div class='onboarding-step " + step1Cls + "'>" +
          "<span class='onboarding-step-num'>" + (step1Done ? "\u2713" : "1") + "</span>" +
          "<div class='onboarding-step-body'>" +
            "<div class='fw-600 text-sm'>Engine &amp; Threat Intel</div>" +
            "<div class='muted text-xs'>" + (engineMissing ? "Provision verified infra-engine binary." : (ti ? esc(formatThreatIntelSummary(ti)) : "Sync CISA KEV, FIRST EPSS & OSV feeds.")) + "</div>" +
            (hasTools
              ? ("<div>" + (engineMissing
                  ? "<button type='button' id='ov-onb-ensure-engine-btn' class='primary busy-lock'>Verify Engine</button>"
                  : "<button type='button' id='ov-onb-sync-ti-btn' class='busy-lock'>" + (ti ? "Re-sync Threat Intel" : "Sync Threat Intel") + "</button>") + "</div>")
              : "") +
          "</div>" +
        "</div>" +
        "<div class='onboarding-step " + step2Cls + "'>" +
          "<span class='onboarding-step-num'>" + (step2Done ? "\u2713" : "2") + "</span>" +
          "<div class='onboarding-step-body'>" +
            "<div class='fw-600 text-sm'>ASVS v5 Scan</div>" +
            "<div class='muted text-xs'>Run deterministic code-graph, taint, secret &amp; SBOM scan.</div>" +
            (hasTools ? "<div><button type='button' class='cta busy-lock ov-run-asvs5-scan'>Run ASVS v5 Scan</button></div>" : "") +
          "</div>" +
        "</div>" +
        "<div class='onboarding-step " + step3Cls + "'>" +
          "<span class='onboarding-step-num'>" + (step3Done ? "\u2713" : "3") + "</span>" +
          "<div class='onboarding-step-body'>" +
            "<div class='fw-600 text-sm'>Gate Policy</div>" +
            "<div class='muted text-xs'>Evaluate release thresholds (severity, KEV, EPSS, SLA).</div>" +
            (hasTools ? "<div><button type='button' id='ov-onb-gate-btn' class='primary busy-lock'>Run Release Gate</button></div>" : "") +
          "</div>" +
        "</div>" +
      "</div>" +
    "</div>";
  }

  function renderOverview() {
    const el = document.getElementById("tab-overview");
    if (!el) return;
    const snap = captureFocusAndScroll(el);
    const scan = state.tabData.scan;
    const gate = state.tabData.gate;
    const status = state.tabData.status;
    const tm = state.tabData.threatModel;
    const data = scan || gate || status || tm || state.payload;

    const trendHtml = renderPostureTrendSparklineCard();

    if (!data) {
      if (state.isToolRunning) {
        el.innerHTML = "<div class='grid-5'>" + [1, 2, 3, 4, 5].map(() => "<div class='card'><div class='skeleton-row sk-w-60'></div><div class='skeleton-row sk-w-40 sk-h-20'></div></div>").join("") + "</div>" + renderSkeletonCard(4);
        return;
      }
      const hasTools = Boolean(state.hostCapabilities && state.hostCapabilities.serverTools);
      const tiEmpty = state.tabData.threatIntel || null;
      const onboardingHtml = renderOnboardingCardHtml(hasTools, null, false, null, tiEmpty);
      const hint = hasTools
        ? "Select or enter a target repository path above and run <strong>ASVS v5 Scan</strong>, or invoke an <code>appsec_*</code> tool in chat."
        : "Waiting for AppSec tool data. Run <code>appsec_scan</code>, <code>appsec_gate</code>, or <code>appsec_status</code> in chat.";
      el.innerHTML = onboardingHtml + trendHtml + "<div class='card'><div class='muted'>" + hint + "</div></div>";
      wireOverviewEvents(el);
      return;
    }

    const sourceScan = scan || gate || null;
    const statusPortfolioSummary = status && status.portfolio && (
      status.portfolio.summary ||
      (Array.isArray(status.portfolio.projects) && status.portfolio.projects[0]) ||
      (status.portfolio.open_findings_unique != null ? status.portfolio : null)
    );

    const isMalformedPayloadObj = (obj) => {
      if (!obj || typeof obj !== "object") return false;
      const hasStructuredScan = Array.isArray(obj.findings) ||
        Boolean(obj.counts && typeof obj.counts === "object" && Object.keys(obj.counts).length) ||
        Boolean(obj.severity_counts && typeof obj.severity_counts === "object" && Object.keys(obj.severity_counts).length) ||
        numOrNull(obj.total_findings) !== null ||
        numOrNull(obj.findings_count) !== null;
      const isLegitBlockedGate = Boolean(
        obj.blocked === true ||
        obj.gate_passed === false ||
        obj.decision ||
        (Array.isArray(obj.violations) && obj.violations.length)
      );
      if (obj.raw_output != null && !hasStructuredScan) return true;
      if (obj.ok === false && !isLegitBlockedGate && (!hasStructuredScan || obj.error != null)) return true;
      return false;
    };

    const malformedPayload = isMalformedPayloadObj(sourceScan)
      ? sourceScan
      : (!sourceScan && isMalformedPayloadObj(data) ? data : null);
    const hasValidScan = Boolean(sourceScan && !isMalformedPayloadObj(sourceScan));

    const findings = hasValidScan && Array.isArray(sourceScan.findings) ? sourceScan.findings : [];
    const sevCounts = hasValidScan ? deriveSeverityCounts(sourceScan, findings) : { known: false, critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    const hasScan = hasValidScan;

    const total = hasScan
      ? (numOrNull(sourceScan.total_findings) ?? numOrNull(sourceScan.findings_count) ?? (Array.isArray(sourceScan.findings) ? findings.length : null))
      : (statusPortfolioSummary ? (numOrNull(statusPortfolioSummary.open_findings_unique) ?? numOrNull(statusPortfolioSummary.open_findings)) : null);

    let critHighVal = null;
    if (sevCounts.known) {
      const ch = (numOrNull(sevCounts.critical) ?? 0) + (numOrNull(sevCounts.high) ?? 0);
      critHighVal = ch;
    } else if (!hasScan && !malformedPayload && statusPortfolioSummary && (statusPortfolioSummary.critical_open != null || statusPortfolioSummary.critical_open_unique != null)) {
      const cVal = numOrNull(statusPortfolioSummary.critical_open_unique) ?? numOrNull(statusPortfolioSummary.critical_open);
      const hVal = numOrNull(statusPortfolioSummary.high_open_unique) ?? numOrNull(statusPortfolioSummary.high_open);
      if (cVal !== null || hVal !== null) critHighVal = (cVal ?? 0) + (hVal ?? 0);
    }

    let medLowVal = null;
    if (sevCounts.known) {
      medLowVal = (numOrNull(sevCounts.medium) ?? 0) + (numOrNull(sevCounts.low) ?? 0) + (numOrNull(sevCounts.info) ?? 0);
    } else if (!hasScan && !malformedPayload && statusPortfolioSummary && statusPortfolioSummary.medium_open != null) {
      const mVal = numOrNull(statusPortfolioSummary.medium_open);
      const lVal = numOrNull(statusPortfolioSummary.low_open);
      if (mVal !== null || lVal !== null) medLowVal = (mVal ?? 0) + (lVal ?? 0);
    }

    const secAudit = hasScan && sourceScan.secret_audit && typeof sourceScan.secret_audit === "object" ? sourceScan.secret_audit : null;
    const secAuditCount = secAudit
      ? (numOrNull(secAudit.receipts_count) ?? (Array.isArray(secAudit.receipts) ? secAudit.receipts.length : null))
      : null;
    const topReceiptsCount = hasScan ? numOrNull(sourceScan.receipts_count) : null;
    const secrets = hasScan ? (secAuditCount ?? topReceiptsCount ?? 0) : null;

    const gateObj = resolveOverviewGateObj(gate, hasScan ? sourceScan : null);
    ensureOverviewGatePolicyHydrated(gateObj);
    const gateBlocked = isGateBlockedObj(gateObj);
    const gatePassed = isGatePassed(gateObj);
    let gateDecisionText = "<span class='pill neutral'>NOT RUN</span>";
    if (gateObj && !isMalformedPayloadObj(gateObj)) {
      const decCls = gateBlocked ? "danger" : (gatePassed ? "success" : gateDecisionClass(gateObj.decision));
      const decLbl = gateBlocked
        ? "BLOCKED"
        : (gatePassed
            ? "PASSED"
            : (gateObj.decision ? String(gateObj.decision).replace(/_/g, " ").toUpperCase() : "NOTICE"));
      gateDecisionText = "<span class='pill " + decCls + "'>" + esc(decLbl) + "</span>";
    } else if (malformedPayload) {
      gateDecisionText = "<span class='pill danger'>ERROR</span>";
    } else if (statusPortfolioSummary && statusPortfolioSummary.gate_decision) {
      const pDec = String(statusPortfolioSummary.gate_decision);
      gateDecisionText = "<span class='pill " + gateDecisionClass(pDec) + "'>" + esc(pDec.replace(/_/g, " ").toUpperCase()) + "</span>";
    }

    const partialBadge = (hasScan && (sourceScan.truncated || sourceScan.summary_only))
      ? " <span class='pill warning'>Partial (" + esc(findings.length) + " shown)</span>"
      : "";

    const hasTools = Boolean(state.hostCapabilities && state.hostCapabilities.serverTools);
    const canMsg = Boolean(state.hostCapabilities && state.hostCapabilities.message);
    const tiForOnboarding = state.tabData.threatIntel || (status && status.threat_intel) || (sourceScan && sourceScan.threat_intel) || null;
    const unscannedBanner = (!hasScan && !malformedPayload)
      ? renderOnboardingCardHtml(hasTools, status, false, gateObj, tiForOnboarding)
      : "";

    let payloadErrHtml = "";
    if (malformedPayload) {
      const errDetail = String(
        malformedPayload.error ||
        malformedPayload.message ||
        (malformedPayload.raw_output != null ? malformedPayload.raw_output : "Tool returned an error or unparsed output without structured scan counts.")
      ).trim();
      const snippet = errDetail.length > 500 ? (errDetail.slice(0, 500) + "\u2026") : errDetail;
      payloadErrHtml = "<div class='card danger-border' id='ov-payload-error-card'>" +
        "<div class='card-title'>" +
          "<span>Scan / Gate Payload Error</span>" +
          "<span class='pill danger'>" + esc(malformedPayload.raw_output != null ? "Malformed output" : "Failed") + "</span>" +
        "</div>" +
        "<div class='banner danger mb-0'>" + esc(snippet || "Execution failed without structured findings.") + "</div>" +
      "</div>";
    }

    const secCardAttrs = secrets > 0
      ? " role='button' tabindex='0' aria-label='Inspect " + esc(secrets) + " secret receipts'"
      : "";

    const kpiHtml =
      "<div class='grid-5'>" +
        "<div class='card'><div class='card-label'>Total Findings" + partialBadge + "</div><div class='card-val'>" + (total != null ? esc(total) : "\u2014") + "</div>" +
          (!hasScan && !malformedPayload && statusPortfolioSummary ? "<div class='card-sub'>Portfolio cache</div>" : "") +
        "</div>" +
        "<div class='card'><div class='card-label'>Critical / High</div><div class='card-val" + (critHighVal > 0 ? " text-danger" : "") + "'>" + (critHighVal != null ? esc(critHighVal) : "\u2014") + "</div>" +
          (sevCounts.known ? "<div class='card-sub tabular'>Crit " + esc(numOrNull(sevCounts.critical) ?? 0) + " \u00b7 High " + esc(numOrNull(sevCounts.high) ?? 0) + "</div>" : "") +
        "</div>" +
        "<div class='card'><div class='card-label'>Medium / Low / Info</div><div class='card-val'>" + (medLowVal != null ? esc(medLowVal) : "\u2014") + "</div>" +
          (sevCounts.known ? "<div class='card-sub tabular'>Med " + esc(numOrNull(sevCounts.medium) ?? 0) + " \u00b7 Low " + esc(numOrNull(sevCounts.low) ?? 0) + (numOrNull(sevCounts.info) ? " \u00b7 Info " + esc(numOrNull(sevCounts.info)) : "") + "</div>" : "") +
        "</div>" +
        "<div class='card" + (secrets > 0 ? " clickable-card ov-open-secrets" : "") + "'" + secCardAttrs + "><div class='card-label'>Secret Receipts</div><div class='card-val" + (secrets > 0 ? " text-warning" : "") + "'>" + (secrets != null ? esc(secrets) : "\u2014") + "</div>" +
          (secrets > 0 ? "<div class='card-sub'>Click to inspect receipts</div>" : "") +
        "</div>" +
        "<div class='card'><div class='card-label'>Gate Status</div><div class='card-val val-xs'>" + gateDecisionText + "</div></div>" +
      "</div>";

    const projDisplay = getOverviewProjectPath() || data.project || "";
    const sevChartHtml = hasScan ? renderSeveritySvgBar(sevCounts, total) : "";
    const blockersHtml = !malformedPayload ? buildGateBlockersPanel(gateObj, findings, total, sevCounts, { hasTools, projDisplay }) : "";
    const surfaceObj = (hasScan && sourceScan.attack_surface_summary) || (tm && tm.attack_surface_summary) || null;
    const threatModelHtml = renderThreatModelCard(tm, surfaceObj, { hasTools, canMsg, projDisplay });
    const surfaceHtml = surfaceObj ? renderAttackSurfaceCard(surfaceObj, { hasTools, canMsg, projDisplay, hasThreatModel: Boolean(threatModelHtml) }) : "";
    const diffHtml = (hasScan && (sourceScan.security_diff || sourceScan.baseline))
      ? renderSecurityDiffCard(sourceScan.security_diff, sourceScan.baseline, sourceScan)
      : "";
    const envHtml = renderEnvironmentCard(data, status, hasScan ? sourceScan : null, hasScan);

    el.innerHTML = payloadErrHtml + unscannedBanner + kpiHtml + trendHtml + sevChartHtml + blockersHtml + surfaceHtml + threatModelHtml + diffHtml + envHtml;
    wireOverviewEvents(el);
    restoreFocusAndScroll(el, snap);
  }

  function wireOverviewEvents(el) {
    if (!el || el.dataset.ovDelegated === "1") return;
    el.dataset.ovDelegated = "1";

    const updateGatePolicyInlinePreview = () => {
      const gp = getGatePolicyState();
      const valRes = validateGatePolicyState(gp);
      const errEl = document.getElementById("ov-gp-error");
      if (errEl) {
        errEl.textContent = valRes.ok ? "" : valRes.message;
        errEl.classList.toggle("hidden", valRes.ok);
      }
      const gate = state.tabData.gate;
      const scan = state.tabData.scan;
      const sourceScan = scan || gate || null;
      const gateObj = resolveOverviewGateObj(gate, sourceScan);
      if (!gateObj) return;
      const diffSlot = document.getElementById("ov-gate-diff-slot");
      if (diffSlot) {
        diffSlot.innerHTML = renderPolicyDiffBadgeHtml(gateObj);
      }
      const matrixSlot = document.getElementById("ov-policy-matrix-slot");
      if (matrixSlot) {
        const findings = sourceScan && Array.isArray(sourceScan.findings) ? sourceScan.findings : [];
        const sevCounts = deriveSeverityCounts(sourceScan, findings);
        const total = sourceScan
          ? (sourceScan.total_findings != null ? sourceScan.total_findings : (sourceScan.findings_count != null ? sourceScan.findings_count : findings.length))
          : null;
        matrixSlot.innerHTML = buildPolicyVerdictMatrixHtml(gateObj, findings, total, sevCounts);
      }
    };

    const debouncedGateMatrixUpdate = typeof debounce === "function"
      ? debounce(() => { updateGatePolicyInlinePreview(); }, 120)
      : Object.assign(() => { updateGatePolicyInlinePreview(); }, { cancel: () => {} });

    const syncGatePolicyValuesOnly = (markModified) => {
      const gp = getGatePolicyState();
      const failSel = document.getElementById("ov-gp-fail-on");
      const maxInp = document.getElementById("ov-gp-max-open");
      const epssInp = document.getElementById("ov-gp-epss");
      const licInp = document.getElementById("ov-gp-license");
      const baseInp = document.getElementById("ov-gp-baseline");
      const gitBaseInp = document.getElementById("ov-gp-base");
      const gitTargetInp = document.getElementById("ov-gp-target");
      const vexInp = document.getElementById("ov-gp-vex");
      const kevChk = document.getElementById("ov-gp-kev");
      const slaChk = document.getElementById("ov-gp-sla");
      const newChk = document.getElementById("ov-gp-new-only");
      const ignoreVexChk = document.getElementById("ov-gp-ignore-vex");
      let fieldChanged = false;
      const setStrField = (elNode, key) => {
        if (!elNode) return;
        const nv = elNode.value;
        if (String(gp[key] == null ? "" : gp[key]) !== String(nv == null ? "" : nv)) {
          gp[key] = nv;
          fieldChanged = true;
        }
      };
      const setBoolField = (elNode, key) => {
        if (!elNode) return;
        const nb = Boolean(elNode.checked);
        if (Boolean(gp[key]) !== nb) {
          gp[key] = nb;
          fieldChanged = true;
        }
      };
      setStrField(failSel, "fail_on");
      setStrField(maxInp, "max_open");
      setStrField(epssInp, "fail_on_epss");
      setStrField(licInp, "deny_license");
      setStrField(baseInp, "baseline");
      setStrField(gitBaseInp, "base");
      setStrField(gitTargetInp, "target");
      setStrField(vexInp, "vex");
      setBoolField(kevChk, "fail_on_kev");
      setBoolField(slaChk, "fail_on_sla_breach");
      setBoolField(newChk, "new_only");
      setBoolField(ignoreVexChk, "ignore_vex_not_affected");
      if (markModified && fieldChanged) {
        state._gatePolicyUserModified = true;
        if (typeof markPrefDirty === "function") markPrefDirty("gatePolicy");
      }
      const valRes = validateGatePolicyState(gp);
      const errEl = document.getElementById("ov-gp-error");
      if (errEl) {
        errEl.textContent = valRes.ok ? "" : valRes.message;
        errEl.classList.toggle("hidden", valRes.ok);
      }
    };

    const syncGatePolicyFromInputs = (markModified) => {
      debouncedGateMatrixUpdate.cancel();
      syncGatePolicyValuesOnly(markModified);
      updateGatePolicyInlinePreview();
    };

    const syncGateInputsFromState = () => {
      debouncedGateMatrixUpdate.cancel();
      const gp = getGatePolicyState();
      const setVal = (id, val) => {
        const node = document.getElementById(id);
        if (node) node.value = val;
      };
      const setChk = (id, val) => {
        const node = document.getElementById(id);
        if (node) node.checked = Boolean(val);
      };
      setVal("ov-gp-fail-on", gp.fail_on || "");
      setVal("ov-gp-max-open", gp.max_open || "");
      setVal("ov-gp-epss", gp.fail_on_epss || "");
      setVal("ov-gp-license", gp.deny_license || "");
      setVal("ov-gp-baseline", gp.baseline || "");
      setVal("ov-gp-base", gp.base || "");
      setVal("ov-gp-target", gp.target || "");
      setVal("ov-gp-vex", gp.vex || "");
      setChk("ov-gp-kev", gp.fail_on_kev);
      setChk("ov-gp-sla", gp.fail_on_sla_breach);
      setChk("ov-gp-new-only", gp.new_only);
      setChk("ov-gp-ignore-vex", gp.ignore_vex_not_affected);
      updateGatePolicyInlinePreview();
    };

    const syncCiInputsToState = (t) => {
      if (t.id === "ov-ci-platform") state.ovCiPlatform = t.value || "github";
      else if (t.id === "ov-ci-fail-on") state.ovCiFailOn = t.value || "high";
      else if (t.id === "ov-ci-epss") state.ovCiEpss = t.value;
      else if (t.id === "ov-ci-max-open") state.ovCiMaxOpen = t.value;
      else if (t.id === "ov-ci-license") state.ovCiDenyLicense = t.value;
      else if (t.id === "ov-ci-kev") state.ovCiKev = t.checked;
      else if (t.id === "ov-ci-sla") state.ovCiSla = t.checked;
    };

    const syncTiFromInputs = () => {
      const tiState = getThreatIntelState();
      const presetSel = document.getElementById("ov-ti-preset");
      const feedsInp = document.getElementById("ov-ti-feeds");
      const bundleInp = document.getElementById("ov-ti-bundle");
      const dryChk = document.getElementById("ov-ti-dry-run");
      if (presetSel) tiState.preset = presetSel.value || "canonical";
      if (feedsInp) tiState.feeds = feedsInp.value;
      if (bundleInp) tiState.bundle = bundleInp.value;
      if (dryChk) tiState.dry_run = dryChk.checked;
    };

    el.addEventListener("input", (ev) => {
      const t = ev.target;
      if (!t || !t.id) return;
      if (t.id.startsWith("ov-gp-")) {
        syncGatePolicyValuesOnly(true);
        debouncedGateMatrixUpdate();
      } else if (t.id.startsWith("ov-ti-")) syncTiFromInputs();
      else if (t.id.startsWith("ov-ci-")) syncCiInputsToState(t);
    });

    el.addEventListener("change", (ev) => {
      const t = ev.target;
      if (!t || !t.id) return;
      if (t.id.startsWith("ov-gp-")) {
        syncGatePolicyFromInputs(true);
        if (typeof saveUiPrefs === "function") saveUiPrefs({ fields: ["gatePolicy"] });
      } else if (t.id.startsWith("ov-ti-")) syncTiFromInputs();
      else if (t.id.startsWith("ov-ci-")) syncCiInputsToState(t);
    });

    const activateCardOrRow = async (ev) => {
      const urlBtn = ev.target.closest(".open-url-btn");
      if (urlBtn) {
        ev.preventDefault();
        const url = urlBtn.getAttribute("data-url") || "";
        if (!isHttpUrl(url)) return;
        try {
          await sendRequest("ui/open-link", { url });
        } catch (err) {
          showBanner((err && err.message) || "Failed opening external URL.", "warning");
        }
        return;
      }

      const scanBtn = ev.target.closest(".ov-run-scan, .ov-run-asvs5-scan");
      if (scanBtn) {
        const proj = syncOverviewProjectFromInput();
        if (!proj) {
          showBanner("Enter a target project directory path first.", "warning");
          const inp = document.getElementById("project-input");
          if (inp && typeof inp.focus === "function") inp.focus();
          return;
        }
        const extra = scanBtn.classList.contains("ov-run-asvs5-scan") ? { standard: "asvs_v5" } : undefined;
        runProjectTool("appsec_scan", proj, state.stateDir, extra);
        return;
      }

      const ensureEngBtn = ev.target.closest("#ov-onb-ensure-engine-btn, #ov-env-ensure-engine-btn");
      if (ensureEngBtn) {
        await invokeOverviewTool("appsec_ensure_engine", { check_only: false }, "Provisioning infra-engine...");
        return;
      }

      const onbSyncTiBtn = ev.target.closest("#ov-onb-sync-ti-btn");
      if (onbSyncTiBtn) {
        const proj = syncOverviewProjectFromInput();
        await triggerOverviewThreatIntelSync(proj);
        return;
      }

      const copyValBtn = ev.target.closest(".ov-copy-val-btn");
      if (copyValBtn) {
        const val = copyValBtn.getAttribute("data-copy-val") || "";
        const lbl = copyValBtn.getAttribute("data-copy-label") || "Value";
        if (val) copyTextWithFallback(val, lbl, copyValBtn);
        return;
      }

      const toggleBlockersBtn = ev.target.closest("#ov-toggle-blockers-btn");
      if (toggleBlockersBtn) {
        state.ovShowAllBlockers = !state.ovShowAllBlockers;
        renderOverview();
        applyBusyState(state.inFlightCount > 0);
        requestNotifySize();
        return;
      }

      const sevLink = ev.target.closest(".ov-sev-jump");
      if (sevLink) {
        ev.preventDefault();
        const sev = sevLink.getAttribute("data-sev") || "all";
        jumpToFinding(null, "", { severity: sev });
        return;
      }

      const secCard = ev.target.closest(".ov-open-secrets");
      if (secCard) {
        const scan = state.tabData.scan;
        const hasLoadedReceipts = Boolean(scan && scan.secret_audit && Array.isArray(scan.secret_audit.receipts) && scan.secret_audit.receipts.length > 0 && !scan.truncated && !scan.ui_page_available);
        state.findingsView.kind = "secret_receipts";
        state.findingsView.offset = 0;
        state.findingsView.pageResult = null;
        selectTab("findings");
        if (state.hostCapabilities.serverTools && state.projectPath && !hasLoadedReceipts) {
          fetchFindingsPage(0);
        } else {
          renderFindings();
          applyBusyState(state.inFlightCount > 0);
          requestNotifySize();
        }
        return;
      }

      const surfCard = ev.target.closest(".ov-surface-jump");
      if (surfCard) {
        const q = surfCard.getAttribute("data-search") || "";
        jumpToFinding(null, q);
        return;
      }

      const diffCard = ev.target.closest(".ov-diff-jump");
      if (diffCard) {
        jumpToFinding(null, "", { triage: "regressed", regressed: true });
        return;
      }

      const bgBtn = ev.target.closest("#ov-bg-fix-blockers-btn");
      if (bgBtn) {
        const list = state._latestGateBlockers || [];
        if (!list.length) return;
        const prompt = buildBatchAiPrompt(list, "Fix the top release gate blockers below with minimal, safe changes:");
        sendAiMessage(prompt, { newThread: true });
        return;
      }

      const pinTopBtn = ev.target.closest("#ov-pin-top-blockers-btn");
      if (pinTopBtn) {
        const list = (state._latestGateBlockers || []).slice(0, 8);
        if (!list.length) return;
        const text = buildBatchAiPrompt(list, "Pinned top release gate blockers:");
        togglePinContext({
          key: "gate:top-blockers",
          kind: "blockers",
          label: "Top " + list.length + " Blockers",
          text
        });
        return;
      }

      const runTmBtn = ev.target.closest("#ov-run-threat-model-btn");
      if (runTmBtn) {
        const wantsRefresh = runTmBtn.getAttribute("data-refresh") === "1" ||
          Boolean(state.tabData.threatModel) ||
          Boolean(state.staleTabs && state.staleTabs.overview);
        const proj = syncOverviewProjectFromInput();
        if (!proj) {
          showBanner("Enter a target project directory path first.", "warning");
          return;
        }
        const args = { project: proj };
        if (wantsRefresh) args.refresh = true;
        if (state.stateDir) args.state_dir = state.stateDir;
        await invokeOverviewTool("appsec_threat_model", args, wantsRefresh ? "Refreshing Threat Model..." : "Building Threat Model...");
        return;
      }

      const aiTmBtn = ev.target.closest("#ov-ai-threat-model-btn");
      if (aiTmBtn) {
        const proj = getOverviewProjectPath();
        const prompt = [
          "Use the `threat-model` skill (read-only) to build/update the STRIDE threat model and Threat Dragon trust boundary summary:",
          proj ? "- Project: " + proj : "",
          state.stateDir ? "- State Dir: " + state.stateDir : ""
        ].filter(Boolean).join("\n");
        sendAiMessage(prompt, { newThread: true });
        return;
      }

      const gpResetBtn = ev.target.closest("#ov-gp-reset-btn");
      if (gpResetBtn) {
        resetGatePolicyState();
        syncGateInputsFromState();
        if (typeof saveUiPrefs === "function") saveUiPrefs({ fields: ["gatePolicy"] });
        showBanner("", false);
        requestNotifySize();
        return;
      }

      const gpRunBtn = ev.target.closest("#ov-gp-run-btn, #ov-quick-gate-btn, #ov-onb-gate-btn");
      if (gpRunBtn) {
        syncGatePolicyFromInputs(false);
        const savedPolicy = Object.assign({}, getGatePolicyState());
        const hadUserMod = Boolean(state._gatePolicyUserModified);
        const isExplicitPolicyRun = gpRunBtn.id === "ov-gp-run-btn";
        const policyEdited = hadUserMod || !isGatePolicyAtDefault(savedPolicy);
        const valRes = validateGatePolicyState(savedPolicy);
        if (!valRes.ok) {
          showBanner(valRes.message, "warning");
          const menuEl = document.getElementById("ov-gate-policy-menu");
          if (menuEl && !menuEl.open) menuEl.open = true;
          if (valRes.fieldId) {
            const badInp = document.getElementById(valRes.fieldId);
            if (badInp && typeof badInp.focus === "function") badInp.focus();
          }
          return;
        }
        closeOpenMenus(null);
        const proj = syncOverviewProjectFromInput();
        if (policyEdited || isExplicitPolicyRun) {
          state.gatePolicy = savedPolicy;
          if (policyEdited) {
            state._gatePolicyUserModified = true;
            if (typeof markPrefDirty === "function") markPrefDirty("gatePolicy");
          }
        }
        if (!proj) {
          showBanner("Enter a target project directory path first.", "warning");
          const inp = document.getElementById("project-input");
          if (inp && typeof inp.focus === "function") inp.focus();
          return;
        }
        if (state._gatePolicyUserModified && typeof saveUiPrefs === "function") {
          saveUiPrefs({ fields: ["gatePolicy"] });
        }
        const args = Object.assign({ project: proj }, buildGatePolicyArgsFromState());
        if (state.stateDir) args.state_dir = state.stateDir;
        await invokeOverviewTool("appsec_gate", args, "Running Gate...");
        return;
      }

      const tiRunBtn = ev.target.closest("#ov-ti-run-btn");
      if (tiRunBtn) {
        syncTiFromInputs();
        const savedTi = Object.assign({}, getThreatIntelState());
        const savedPolicy = state._gatePolicyUserModified ? Object.assign({}, getGatePolicyState()) : null;
        closeOpenMenus(null);
        const proj = syncOverviewProjectFromInput();
        state.threatIntelUi = savedTi;
        if (savedPolicy) {
          state.gatePolicy = savedPolicy;
          state._gatePolicyUserModified = true;
          if (typeof markPrefDirty === "function") markPrefDirty("gatePolicy");
        }
        await triggerOverviewThreatIntelSync(proj);
        return;
      }

      const ciToggleBtn = ev.target.closest("#ov-ci-toggle-btn");
      if (ciToggleBtn) {
        state.ovCiOpen = !state.ovCiOpen;
        renderOverview();
        applyBusyState(state.inFlightCount > 0);
        requestNotifySize();
        return;
      }

      const ciCloseBtn = ev.target.closest("#ov-ci-close-btn");
      if (ciCloseBtn) {
        state.ovCiOpen = false;
        renderOverview();
        applyBusyState(state.inFlightCount > 0);
        requestNotifySize();
        return;
      }

      const ciGenBtn = ev.target.closest("#ov-ci-gen-btn");
      if (ciGenBtn) {
        const platSel = document.getElementById("ov-ci-platform");
        const failSel = document.getElementById("ov-ci-fail-on");
        const epssInp = document.getElementById("ov-ci-epss");
        const maxInp = document.getElementById("ov-ci-max-open");
        const licInp = document.getElementById("ov-ci-license");
        const kevChk = document.getElementById("ov-ci-kev");
        const slaChk = document.getElementById("ov-ci-sla");
        const gp = getGatePolicyState();
        const platform = (platSel && platSel.value) || state.ovCiPlatform || "github";
        const ciFailOn = (failSel && failSel.value) || state.ovCiFailOn || gp.fail_on || "high";
        const epssRaw = epssInp ? epssInp.value.trim() : (gp.fail_on_epss != null ? String(gp.fail_on_epss).trim() : "");
        const maxRaw = maxInp ? maxInp.value.trim() : (gp.max_open != null ? String(gp.max_open).trim() : "");
        const licRaw = licInp ? licInp.value : (gp.deny_license || "");
        const kevOn = kevChk ? kevChk.checked : Boolean(gp.fail_on_kev);
        const slaOn = slaChk ? slaChk.checked : Boolean(gp.fail_on_sla_breach);

        if (epssRaw !== "") {
          const epssNum = Number(epssRaw);
          if (!Number.isFinite(epssNum) || epssNum < 0 || epssNum > 1) {
            showBanner("CI EPSS threshold must be a number between 0.0 and 1.0.", "warning");
            if (epssInp && typeof epssInp.focus === "function") epssInp.focus();
            return;
          }
        }
        if (maxRaw !== "") {
          const maxNum = Number(maxRaw);
          if (!/^\d+$/.test(maxRaw) || !Number.isInteger(maxNum) || maxNum < 0) {
            showBanner("CI Max open findings must be a non-negative integer.", "warning");
            if (maxInp && typeof maxInp.focus === "function") maxInp.focus();
            return;
          }
        }

        const savedPolicy = state._gatePolicyUserModified ? Object.assign({}, getGatePolicyState()) : null;
        const proj = syncOverviewProjectFromInput();
        state.ovCiPlatform = platform;
        state.ovCiFailOn = ciFailOn;
        state.ovCiEpss = epssRaw;
        state.ovCiMaxOpen = maxRaw;
        state.ovCiDenyLicense = licRaw;
        state.ovCiKev = kevOn;
        state.ovCiSla = slaOn;
        state.ovCiOpen = true;
        state._ovCiProj = proj || getOverviewProjectPath();
        if (savedPolicy) {
          state.gatePolicy = savedPolicy;
          state._gatePolicyUserModified = true;
          if (typeof markPrefDirty === "function") markPrefDirty("gatePolicy");
        }

        const args = Object.assign({}, buildCiInitArgsFromState(platform, ciFailOn), {
          fail_on_kev: kevOn,
          fail_on_sla_breach: slaOn
        });
        if (epssRaw !== "") args.fail_on_epss = Number(epssRaw);
        else delete args.fail_on_epss;
        if (maxRaw !== "") args.max_open = Number(maxRaw);
        else delete args.max_open;
        const licList = String(licRaw || "").split(",").map((s) => s.trim()).filter(Boolean);
        if (licList.length) args.deny_license = licList;
        else delete args.deny_license;
        if (proj) args.project = proj;
        else delete args.project;
        delete args.state_dir;
        await invokeOverviewTool("appsec_ci_init", args, "Generating CI YAML...");
        return;
      }

      const ciCopyBtn = ev.target.closest("#ov-ci-copy-btn");
      if (ciCopyBtn) {
        const tpl = state.tabData.ciInit && state.tabData.ciInit.template;
        if (tpl) copyTextWithFallback(tpl, "CI Gate YAML", ciCopyBtn);
        return;
      }

      const ciAiBtn = ev.target.closest("#ov-ci-ai-btn");
      if (ciAiBtn) {
        const ci = state.tabData.ciInit;
        if (!ci || !ci.template) return;
        const plat = ci.platform || state.ovCiPlatform || "github";
        const dest = plat === "gitlab" ? ".gitlab-ci.yml" : ".github/workflows/appsec-gate.yml";
        const proj = getOverviewProjectPath();
        const prompt = [
          "Install this AppSec CI security gate workflow from the main coding session (explicit developer-approved handoff):",
          "- Platform: " + plat,
          "- Target file: " + dest + " (if it already exists, merge the appsec-gate job cleanly instead of overwriting existing CI configuration)",
          proj ? "- Project: " + proj : "",
          "\n```yaml\n" + ci.template + "\n```"
        ].filter(Boolean).join("\n");
        sendAiMessage(prompt);
        return;
      }

      const row = ev.target.closest(".ov-blocker-row");
      if (row && !shouldIgnoreRowClick(ev)) {
        const fid = row.getAttribute("data-fid") || "";
        const rule = row.getAttribute("data-rule") || "";
        const loc = row.getAttribute("data-loc") || "";
        const msg = row.getAttribute("data-msg") || "";
        if (!fid && !loc && /secret.*receipt/i.test(msg)) {
          state.findingsView.kind = "secret_receipts";
          state.findingsView.offset = 0;
          state.findingsView.pageResult = null;
          selectTab("findings");
          if (state.hostCapabilities.serverTools && state.projectPath) {
            fetchFindingsPage(0);
          } else {
            renderFindings();
            applyBusyState(state.inFlightCount > 0);
            requestNotifySize();
          }
          return;
        }
        jumpToFinding(fid || null, rule || loc || msg);
      }
    };

    el.addEventListener("click", activateCardOrRow);
    el.addEventListener("keydown", (ev) => {
      if (ev.key !== "Enter" && ev.key !== " ") return;
      const target = ev.target && ev.target.closest ? ev.target.closest(".ov-blocker-row, .ov-open-secrets, .ov-surface-jump, .ov-diff-jump") : null;
      if (!target || ev.target !== target) return;
      ev.preventDefault();
      activateCardOrRow(ev);
    });
  }
