  function formatSlaPill(f) {
    if (f.sla_breached === true) return { text: "SLA breached", cls: "danger" };
    if (f.sla_warning === true) return { text: f.sla_remaining_days != null ? ("SLA " + f.sla_remaining_days + "d left") : "SLA warning", cls: "warning" };
    if (f.sla_age_days != null && f.sla_target_days != null) return { text: "SLA " + f.sla_age_days + "d/" + f.sla_target_days + "d", cls: "neutral" };
    if (f.sla_remaining_days != null) return { text: "SLA " + f.sla_remaining_days + "d left", cls: "neutral" };
    if (f.sla || f.sla_days != null) return { text: "SLA " + (f.sla || (f.sla_days + "d")), cls: "warning" };
    return null;
  }

  function secretReceiptStableId(r, fallbackIdx) {
    if (!r || typeof r !== "object") return "";
    if (r.id) return "sec:" + String(r.id);
    if (r.receipt_id) return "sec:" + String(r.receipt_id);
    const parts = [
      r.path || r.file || "",
      r.line != null ? r.line : (r.start_line != null ? r.start_line : ""),
      r.key_name || r.secret_label || r.rule_id || "",
      r.sha256_prefix_8 || r.sha256_prefix || ""
    ].filter((v) => v != null && String(v) !== "");
    if (parts.length) return "sec:" + parts.join(":");
    return fallbackIdx != null ? ("sec:__row_" + fallbackIdx) : "";
  }

  function findSecretReceiptEntryById(sid) {
    if (!sid) return null;
    const fv = state.findingsView;
    const lastItems = Array.isArray(fv._lastItems) ? fv._lastItems : [];
    const lastStart = fv._lastStartIdx || 0;
    for (let i = 0; i < lastItems.length; i++) {
      const r = lastItems[i];
      if (r && secretReceiptStableId(r, lastStart + i) === sid) {
        return { record: r, index: lastStart + i, sid };
      }
    }
    const pageOff = (fv.pageResult && fv.pageResult.kind === "secret_receipts") ? (fv.pageResult.offset || 0) : 0;
    const pageReceipts = (fv.pageResult && fv.pageResult.kind === "secret_receipts" && Array.isArray(fv.pageResult.items)) ? fv.pageResult.items : [];
    for (let i = 0; i < pageReceipts.length; i++) {
      const r = pageReceipts[i];
      if (r && secretReceiptStableId(r, pageOff + i) === sid) {
        return { record: r, index: pageOff + i, sid };
      }
    }
    const data = state.tabData.scan;
    const rawReceipts = (data && data.secret_audit && Array.isArray(data.secret_audit.receipts)) ? data.secret_audit.receipts : [];
    for (let i = 0; i < rawReceipts.length; i++) {
      const r = rawReceipts[i];
      if (r && secretReceiptStableId(r, i) === sid) {
        return { record: r, index: i, sid };
      }
    }
    const recMap = fv.checkedSecretRecords instanceof Map ? fv.checkedSecretRecords : null;
    const mapped = recMap ? recMap.get(sid) : null;
    if (mapped) {
      const m = String(sid).match(/^sec:__row_(\d+)$/);
      return { record: mapped, index: m ? Number(m[1]) : null, sid };
    }
    return null;
  }

  function findSecretReceiptById(sid) {
    const entry = findSecretReceiptEntryById(sid);
    return entry ? entry.record : null;
  }

  const anonFindingKeys = typeof WeakMap === "function" ? new WeakMap() : null;
  let anonFindingSeq = 0;

  function findingRowKey(f, fallbackIdx) {
    if (!f || typeof f !== "object") return fallbackIdx != null ? ("__row_" + fallbackIdx) : "";
    const sid = findingStableId(f);
    if (sid) return sid;
    if (anonFindingKeys) {
      let k = anonFindingKeys.get(f);
      if (!k) {
        k = "__obj_" + (++anonFindingSeq);
        anonFindingKeys.set(f, k);
      }
      return k;
    }
    return fallbackIdx != null ? ("__row_" + fallbackIdx) : "";
  }

  function clearIndexRowSelections(isSecMode) {
    const fv = state.findingsView;
    if (!fv) return;
    if (isSecMode) {
      if (fv.checkedSecretIds instanceof Set) {
        for (const sid of Array.from(fv.checkedSecretIds)) {
          if (/^sec:__row_\d+$/.test(String(sid))) {
            fv.checkedSecretIds.delete(sid);
            if (fv.checkedSecretRecords instanceof Map) fv.checkedSecretRecords.delete(sid);
          }
        }
      }
      if (/^sec:__row_\d+$/.test(String(fv.selectedId || ""))) {
        fv.selectedId = null;
      }
    } else {
      if (fv.checkedIds instanceof Set) {
        for (const id of Array.from(fv.checkedIds)) {
          if (/^__row_\d+$/.test(String(id))) {
            fv.checkedIds.delete(id);
            if (fv.checkedRecords instanceof Map) fv.checkedRecords.delete(id);
          }
        }
      }
      if (/^__row_\d+$/.test(String(fv.selectedId || ""))) {
        fv.selectedId = null;
        fv._inspectedRecord = null;
      }
    }
  }

  function resolveFindingByAnyId(fid) {
    if (!fid) return null;
    const direct = findFindingRecordById(fid);
    if (direct) return direct;
    const fv = state.findingsView;
    const items = Array.isArray(fv._lastItems) ? fv._lastItems : [];
    const startIdx = fv._lastStartIdx || 0;
    const byVisible = items.find((it, idx) =>
      it && (findingRowKey(it, startIdx + idx) === fid || ("__row_" + (startIdx + idx)) === fid)
    );
    if (byVisible) return byVisible;
    const recMap = fv.checkedRecords instanceof Map ? fv.checkedRecords : null;
    if (recMap && recMap.has(fid)) return recMap.get(fid);
    const insp = fv._inspectedRecord;
    if (insp && (fid === fv.selectedId || findingRowKey(insp) === fid)) return insp;
    return null;
  }

  function isCrosswalkJumpTag(tag) {
    const t = String(tag || "").trim();
    return /^CWE-\d+$/i.test(t) || /^(?:ASVS(?:4|5)?-)?V\d+(?:\.\d+)*$/i.test(t);
  }

  function normalizeCrosswalkTagQuery(tag) {
    return String(tag || "").trim().replace(/^ASVS(?:4|5)?-/i, "");
  }

  function jumpToCrosswalkTag(tag) {
    const q = normalizeCrosswalkTagQuery(tag);
    if (!q) return;
    const cf = state.crosswalkFilter;
    cf.search = q;
    cf.framework = "all";
    cf.status = "all";
    cf.viewMode = "table";
    cf.showAll = false;
    cf.deltaOnly = false;
    cf.pageOffset = 0;
    cf.pageResult = null;
    cf.pageCacheMiss = false;
    const cwData = state.tabData.crosswalk;
    const proj = state.projectPath || (state.tabData.scan && state.tabData.scan.project) || "";
    if ((!cwData || cwData.markdown) && state.hostCapabilities && state.hostCapabilities.serverTools && proj) {
      selectTab("crosswalk");
      runProjectTool("appsec_crosswalk", proj, state.stateDir, { asvs_version: "asvs_v5" });
      return;
    }
    selectTab("crosswalk", { skipRender: true });
    if (typeof renderCrosswalk === "function") renderCrosswalk();
    else markTabDirty("crosswalk");
    applyBusyState(state.inFlightCount > 0);
    requestNotifySize();
    const isCwTrunc = Boolean(
      cwData &&
      typeof isCrosswalkDataTruncated === "function" &&
      typeof getCrosswalkControls === "function" &&
      isCrosswalkDataTruncated(cwData, getCrosswalkControls(cwData))
    );
    if (isCwTrunc && state.hostCapabilities && state.hostCapabilities.serverTools && typeof fetchCrosswalkPage === "function") {
      fetchCrosswalkPage(0);
    }
  }

  function ensureFindingsSortState(isSecretMode) {
    const fv = state.findingsView;
    if (isSecretMode) {
      if (!fv.secSort || typeof fv.secSort !== "object") fv.secSort = { key: "", dir: "desc" };
      return fv.secSort;
    }
    if (!fv.sort || typeof fv.sort !== "object") fv.sort = { key: "", dir: "desc" };
    return fv.sort;
  }

  function cmpFindingStrings(a, b) {
    if (typeof compareText === "function") return compareText(a, b);
    const sa = String(a == null ? "" : a);
    const sb = String(b == null ? "" : b);
    return sa === sb ? 0 : (sa < sb ? -1 : 1);
  }

  const FINDING_SORT_COMPARATORS = {
    severity: (a, b) => {
      const rd = sevRank(a && a.severity) - sevRank(b && b.severity);
      if (rd !== 0) return rd;
      return Number((a && a.risk_score) || 0) - Number((b && b.risk_score) || 0);
    },
    rule: (a, b) => cmpFindingStrings((a && (a.rule_id || a.id)) || "", (b && (b.rule_id || b.id)) || ""),
    file: (a, b) => {
      const fa = (a && (a.file || a.path)) || "";
      const fb = (b && (b.file || b.path)) || "";
      const cmp = cmpFindingStrings(fa, fb);
      if (cmp !== 0) return cmp;
      return Number((a && (a.line || a.start_line)) || 0) - Number((b && (b.line || b.start_line)) || 0);
    },
    risk: (a, b) => {
      const scoreOf = (f) => {
        if (!f || typeof f !== "object") return -1;
        if (f.risk_score != null && Number.isFinite(Number(f.risk_score))) return Number(f.risk_score);
        const epss = f.epss_score != null ? Number(f.epss_score) : (f.epss != null ? Number(f.epss) : 0);
        const slaBoost = f.sla_breached === true ? 40 : (f.sla_warning === true ? 20 : 0);
        const kevBoost = f.kev === true ? 30 : 0;
        return slaBoost + kevBoost + (Number.isFinite(epss) ? epss * 20 : 0) + sevRank(f.severity) * 4;
      };
      const diff = scoreOf(a) - scoreOf(b);
      if (diff !== 0) return diff;
      const ea = Number((a && (a.epss_score != null ? a.epss_score : a.epss)) || 0);
      const eb = Number((b && (b.epss_score != null ? b.epss_score : b.epss)) || 0);
      if (ea !== eb) return ea - eb;
      return Number(Boolean(a && a.sla_breached)) - Number(Boolean(b && b.sla_breached));
    }
  };

  const SECRET_SORT_COMPARATORS = {
    location: (a, b) => {
      const fa = (a && (a.path || a.file)) || "";
      const fb = (b && (b.path || b.file)) || "";
      const cmp = cmpFindingStrings(fa, fb);
      if (cmp !== 0) return cmp;
      return Number((a && (a.line || a.start_line)) || 0) - Number((b && (b.line || b.start_line)) || 0);
    },
    key: (a, b) => cmpFindingStrings((a && (a.key_name || a.secret_label || a.rule_id)) || "", (b && (b.key_name || b.secret_label || b.rule_id)) || ""),
    git: (a, b) => Number(Boolean(a && a.git_tracked)) - Number(Boolean(b && b.git_tracked))
  };

  function formatFindingLocHtml(file, line, endLine) {
    if (!file) return "-";
    const linePart = line ? "<span class='nowrap'>:" + esc(line) + esc(endLine || "") + "</span>" : "";
    return formatWithWbr(file) + linePart;
  }

  function getVexDraftState() {
    const fv = state.findingsView;
    if (!fv._vexDraft || typeof fv._vexDraft !== "object") {
      fv._vexDraft = {
        open: false,
        scope: "drawer",
        format: "openvex",
        justification: "vulnerable_code_not_in_execute_path",
        items: []
      };
    }
    return fv._vexDraft;
  }

  function mapVexJustificationForCdx(just) {
    const m = {
      component_not_present: "code_not_present",
      vulnerable_code_not_present: "code_not_present",
      vulnerable_code_not_in_execute_path: "code_not_reachable",
      vulnerable_code_cannot_be_controlled_by_adversary: "requires_environment",
      inline_mitigations_already_exist: "protected_by_mitigating_control"
    };
    return m[just] || "code_not_reachable";
  }

  function generateVexSerialUuid() {
    if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
      return "urn:uuid:" + crypto.randomUUID();
    }
    const hex = "0123456789abcdef";
    const chars = [];
    for (let i = 0; i < 36; i++) {
      if (i === 8 || i === 13 || i === 18 || i === 23) chars[i] = "-";
      else if (i === 14) chars[i] = "4";
      else {
        const r = Math.floor(Math.random() * 16);
        chars[i] = hex[i === 19 ? ((r & 0x3) | 0x8) : r];
      }
    }
    return "urn:uuid:" + chars.join("");
  }

  function resolveVexFindingId(f) {
    if (!f || typeof f !== "object") return "FINDING-ID";
    const firstCve = Array.isArray(f.cves) && f.cves.length
      ? (typeof f.cves[0] === "string" ? f.cves[0] : (f.cves[0] && (f.cves[0].id || f.cves[0].cve)))
      : "";
    return String(
      f.cve ||
      firstCve ||
      (f.properties && f.properties.cve) ||
      f.rule_id ||
      findingStableId(f) ||
      "FINDING-ID"
    );
  }

  function resolveVexProductRef(f, projSlug) {
    if (!f || typeof f !== "object") return "pkg:generic/" + projSlug;
    if (f.sca_package) return String(f.sca_package);
    const fileRef = f.file || f.path || "";
    if (fileRef) return String(fileRef);
    return "pkg:generic/" + projSlug;
  }

  function buildVexDraftJson(items, format, justification) {
    const list = Array.isArray(items) ? items.filter(Boolean) : [];
    const projSlug = (basenamePath(state.projectPath) || "project").replace(/[^a-zA-Z0-9._-]+/g, "-");
    const today = new Date().toISOString().slice(0, 10);
    const just = justification || "vulnerable_code_not_in_execute_path";

    if (format === "cdx") {
      const componentsMap = new Map();
      const vulnerabilities = list.map((f) => {
        const vid = resolveVexFindingId(f);
        const pkgRef = resolveVexProductRef(f, projSlug);
        if (!componentsMap.has(pkgRef)) {
          const fileRef = f.file || f.path || "";
          const comp = {
            type: f.sca_package ? "library" : (fileRef ? "file" : "application"),
            "bom-ref": pkgRef,
            name: f.sca_package ? String(f.sca_package) : (fileRef ? String(fileRef) : projSlug)
          };
          if (f.sca_package && String(f.sca_package).startsWith("pkg:")) {
            comp.purl = String(f.sca_package);
          }
          componentsMap.set(pkgRef, comp);
        }
        return {
          id: vid,
          analysis: {
            state: "not_affected",
            justification: mapVexJustificationForCdx(just),
            detail: "Draft VEX statement for " + (f.rule_id || shortId(f.id) || "finding") + " — verify reachability/mitigation before reviewer sign-off."
          },
          affects: [{ ref: pkgRef }]
        };
      });
      return JSON.stringify({
        bomFormat: "CycloneDX",
        specVersion: "1.5",
        serialNumber: generateVexSerialUuid(),
        version: 1,
        components: Array.from(componentsMap.values()),
        vulnerabilities
      }, null, 2);
    }

    return JSON.stringify({
      "@context": "https" + "://openvex.dev/ns/v0.2.0",
      "@id": "urn:appsec-cockpit:vex:" + projSlug + "-" + today,
      author: "appsec-triage-draft-requires-human-signoff",
      timestamp: new Date().toISOString(),
      version: 1,
      statements: list.map((f) => {
        const vid = resolveVexFindingId(f);
        const prodId = resolveVexProductRef(f, projSlug);
        return {
          vulnerability: { name: vid },
          products: [{ "@id": prodId }],
          status: "not_affected",
          justification: just,
          impact_statement: "Draft triage for " + (f.rule_id || shortId(f.id) || "finding") + " (" + (f.file || f.path || "-") + "): verify zero reachable exploit paths or existing guard before human sign-off."
        };
      })
    }, null, 2);
  }

  function buildVexFourEyesPrompt(items, format, justification, jsonText) {
    const list = Array.isArray(items) ? items.filter(Boolean) : [];
    const fmtLabel = format === "cdx" ? "CycloneDX 1.5 VEX" : "OpenVEX v0.2.0";
    const lines = [
      "Perform a read-only four-eyes VEX / baseline triage review for the finding(s) below (do NOT auto-approve suppressions, accepted_risk, or VEX waivers without explicit human security-reviewer sign-off):",
      state.projectPath ? "- Project: " + state.projectPath : "",
      state.stateDir ? "- State Dir: " + state.stateDir : "",
      "- Draft Format: " + fmtLabel,
      "- Proposed Justification: " + justification,
      ""
    ];
    list.slice(0, 20).forEach((f, idx) => {
      const loc = (f.file || f.path || "") + (f.line || f.start_line ? ":" + (f.line || f.start_line) : "");
      lines.push((idx + 1) + ". [" + (f.severity || "info") + "] " + (f.rule_id || shortId(f.id) || "finding") + (loc ? " @ " + loc : "") + (f.id ? " (id: " + f.id + ")" : ""));
    });
    if (list.length > 20) {
      lines.push("... plus " + (list.length - 20) + " additional selected finding(s).");
    }
    const rawBody = String(jsonText || "").slice(0, 4000);
    let maxTicks = 2;
    const tickRuns = rawBody.match(/`+/g);
    if (tickRuns) {
      for (const run of tickRuns) {
        if (run.length > maxTicks) maxTicks = run.length;
      }
    }
    const fence = "`".repeat(maxTicks + 1);
    lines.push(
      "",
      "Tasks:",
      "1. Verify reachability, call sites, or inline mitigations in the source files (or confirm whether a clean baseline snapshot is more appropriate than VEX for non-CVE SAST/IaC items).",
      "2. If justified, draft the artifact under `<state_dir>/artifacts/triage." + (format === "cdx" ? "cdx-vex.json" : "openvex.json") + "` (or `<state_dir>/artifacts/triage-decisions.md`).",
      "3. Summarize exact file:line evidence and wait for explicit human reviewer approval before passing `vex` + `ignore_vex_not_affected: true` to `appsec_gate`.",
      "",
      "Draft JSON:",
      fence + "json",
      rawBody,
      fence
    );
    return lines.filter((l) => l !== "").join("\n");
  }

  function computeVexImpactPreview(draftItems) {
    const list = Array.isArray(draftItems) ? draftItems.filter(Boolean) : [];
    const scan = state.tabData.scan;
    const fv = state.findingsView;
    const rawFindings = scan && Array.isArray(scan.findings) ? scan.findings : [];
    const pageItems = (fv.pageResult && fv.pageResult.kind !== "secret_receipts" && Array.isArray(fv.pageResult.items))
      ? fv.pageResult.items
      : [];

    const gp = state.gatePolicy || (state.tabData.gate && state.tabData.gate.policy) || {};
    const failOnStr = String(gp.fail_on != null ? gp.fail_on : "high").trim().toLowerCase();
    const failOnRank = failOnStr ? sevRank(failOnStr) : 4;
    const failOnKev = gp.fail_on_kev !== false;
    const failOnSla = gp.fail_on_sla_breach !== false;
    const epssRaw = gp.fail_on_epss != null ? String(gp.fail_on_epss).trim() : "";
    const epssThr = (epssRaw !== "" && Number.isFinite(Number(epssRaw))) ? Number(epssRaw) : null;

    const isPolicyBlocker = (f) => {
      if (!f || typeof f !== "object") return false;
      if (failOnRank > 0 && sevRank(f.severity) >= failOnRank) return true;
      if (failOnKev && f.kev === true) return true;
      if (failOnSla && f.sla_breached === true) return true;
      if (epssThr != null) {
        const epssVal = f.epss_score != null ? Number(f.epss_score) : (f.epss != null ? Number(f.epss) : NaN);
        if (Number.isFinite(epssVal) && epssVal >= epssThr) return true;
      }
      return false;
    };

    const isNotAffected = (f) => {
      const st = String(typeof getFindingVexState === "function" ? getFindingVexState(f) : "").trim().toLowerCase().replace(/[-\s]+/g, "_");
      return st === "not_affected" || st === "vex_not_affected" || st === "false_positive" || st === "resolved_with_pedigree";
    };

    const universe = new Map();
    let anonIdx = 0;
    const addRec = (f) => {
      if (!f || typeof f !== "object") return;
      const key = findingStableId(f) || ("__anon_" + (anonIdx++));
      if (!universe.has(key)) universe.set(key, f);
    };
    for (const f of rawFindings) addRec(f);
    for (const f of pageItems) addRec(f);
    for (const f of list) addRec(f);

    let beforeCount = 0;
    for (const f of universe.values()) {
      if (isPolicyBlocker(f) && !isNotAffected(f)) beforeCount++;
    }

    const seenDraft = new Set();
    let waivedCount = 0;
    for (const f of list) {
      const key = findingStableId(f);
      if (key && seenDraft.has(key)) continue;
      if (key) seenDraft.add(key);
      if (isPolicyBlocker(f) && !isNotAffected(f)) waivedCount++;
    }

    const afterCount = Math.max(0, beforeCount - waivedCount);
    const ignoreVexOn = Boolean(gp.ignore_vex_not_affected);
    const isPartial = Boolean(scan && (scan.truncated || scan.summary_only));
    return {
      before: beforeCount,
      after: afterCount,
      delta: beforeCount - afterCount,
      ignoreVexOn,
      isPartial
    };
  }

  function renderVexDraftBoxHtml(items, scopeOverride) {
    const vd = getVexDraftState();
    const list = Array.isArray(items) && items.length ? items : vd.items;
    if (!vd.open || !list.length) return "";
    const boxScope = scopeOverride === "batch" ? "batch" : (scopeOverride === "drawer" ? "drawer" : (vd.scope === "batch" ? "batch" : "drawer"));
    const boxId = "fv-vex-box-" + boxScope;
    const justSelId = "fv-vex-just-sel-" + boxScope;
    const jsonStr = buildVexDraftJson(list, vd.format, vd.justification);
    const impact = computeVexImpactPreview(list);
    const impactCls = impact.delta > 0 ? (impact.after === 0 ? " success" : "") : " warning";
    const impactNotes = [
      impact.delta > 0 ? ("-" + impact.delta + " blocker" + (impact.delta === 1 ? "" : "s")) : "no blocker change",
      !impact.ignoreVexOn ? "requires ignore_vex_not_affected" : "",
      impact.isPartial ? "loaded slice" : ""
    ].filter(Boolean).join(" \u00b7 ");
    const hasMsg = Boolean(state.hostCapabilities && state.hostCapabilities.message);
    const justOpts = [
      ["vulnerable_code_not_in_execute_path", "Not in execute path"],
      ["component_not_present", "Component not present"],
      ["vulnerable_code_not_present", "Vulnerable code not present"],
      ["vulnerable_code_cannot_be_controlled_by_adversary", "Not adversary-controlled"],
      ["inline_mitigations_already_exist", "Inline mitigations exist"]
    ];
    return "<div class='vex-box' id='" + esc(boxId) + "' data-vex-scope='" + esc(boxScope) + "'>" +
      "<div class='flex-row flex-wrap items-center justify-between gap-6 mb-4'>" +
        "<strong class='text-sm'>OpenVEX / Baseline Triage Draft (" + esc(list.length) + ")</strong>" +
        "<div class='actions-row'>" +
          "<div class='seg-group'>" +
            "<button type='button' class='chip-btn compact fv-vex-fmt-btn" + (vd.format === "openvex" ? " active" : "") + "' data-fmt='openvex' data-vex-scope='" + esc(boxScope) + "' data-focus-key='" + esc(boxScope + "-vex-fmt-openvex") + "'>OpenVEX</button>" +
            "<button type='button' class='chip-btn compact fv-vex-fmt-btn" + (vd.format === "cdx" ? " active" : "") + "' data-fmt='cdx' data-vex-scope='" + esc(boxScope) + "' data-focus-key='" + esc(boxScope + "-vex-fmt-cdx") + "'>CycloneDX</button>" +
          "</div>" +
          "<button type='button' class='compact fv-vex-close-btn' data-vex-scope='" + esc(boxScope) + "' data-focus-key='" + esc(boxScope + "-vex-close") + "' aria-label='Close VEX draft'>Close</button>" +
        "</div>" +
      "</div>" +
      "<div class='flex-row flex-wrap items-center gap-6 mb-6'>" +
        "<label for='" + esc(justSelId) + "' class='text-xs muted fw-600'>Justification:</label>" +
        selectWrapHtml(justSelId, "class='toolbar-select-compact fv-vex-just-sel' data-vex-scope='" + esc(boxScope) + "' aria-label='VEX justification'",
          justOpts.map(([val, lbl]) => "<option value='" + esc(val) + "'" + (vd.justification === val ? " selected" : "") + ">" + esc(lbl) + "</option>").join("")
        ) +
      "</div>" +
      "<div class='text-xs muted mb-4'>Four-eyes governance: verify reachability/mitigations and obtain human reviewer sign-off before enabling <code>ignore_vex_not_affected</code>.</div>" +
      "<div class='vex-impact-preview" + impactCls + "' role='status' aria-live='polite'>" +
        "<span>If marked <code>not_affected</code>, open blockers change <strong class='tabular'>" + esc(impact.before) + " &rarr; " + esc(impact.after) + "</strong></span>" +
        "<span class='mono text-xs'>" + esc(impactNotes) + "</span>" +
      "</div>" +
      "<pre class='vex-box-pre'>" + esc(jsonStr) + "</pre>" +
      "<div class='actions-row mt-6'>" +
        "<button type='button' class='compact primary fv-vex-copy-btn' data-vex-scope='" + esc(boxScope) + "' data-focus-key='" + esc(boxScope + "-vex-copy") + "'>Copy VEX JSON</button>" +
        (hasMsg ? "<button type='button' class='compact fv-vex-ai-btn' data-vex-scope='" + esc(boxScope) + "' data-focus-key='" + esc(boxScope + "-vex-ai") + "'>Request Four-Eyes AI Review</button>" : "") +
      "</div>" +
    "</div>";
  }

  function buildSecretReceiptAiPrompt(items) {
    const list = Array.isArray(items) ? items.filter(Boolean) : [];
    const lines = [
      "Remediate the redacted secret receipt(s) below safely (rotate/revoke exposed credentials, remove from tracked source, move secrets to env/vault injection, and verify closure with appsec_scan):",
      state.projectPath ? "- Project: " + state.projectPath : "",
      state.stateDir ? "- State Dir: " + state.stateDir : "",
      ""
    ];
    list.slice(0, 20).forEach((r, idx) => {
      const file = r.path || r.file || "-";
      const line = r.line || r.start_line || "";
      const loc = line ? (file + ":" + line) : file;
      const key = r.key_name || r.secret_label || r.rule_id || "secret";
      const sha = r.sha256_prefix_8 || r.sha256_prefix || "-";
      lines.push((idx + 1) + ". " + key + " @ " + loc + " (sha256:" + sha + ", " + (r.git_tracked ? "git-tracked \u2014 rotate & purge git history" : "untracked") + ")");
    });
    if (list.length > 20) {
      lines.push("... plus " + (list.length - 20) + " additional secret receipt(s).");
    }
    return lines.filter((l) => l !== "").join("\n");
  }

  function buildCompanionSkillPrompt(skillName, f) {
    const file = f.file || f.path || "";
    const line = f.line || f.start_line || "";
    const loc = file ? (line ? file + ":" + line : file) : "-";
    const tags = collectFindingTags(f);
    const skillGuidance = {
      "variant-rule-author": "Use the `variant-rule-author` skill to design a custom Semgrep/AST variant rule and positive/negative test fixtures in `<state_dir>/artifacts/` (read-only on target) for variants of this issue:",
      "authz-idor-matrix": "Use the `authz-idor-matrix` skill to audit route/GraphQL/gRPC authorization, IDOR/BOLA, and tenant isolation around this finding (strictly read-only):",
      "taint-sink-audit": "Use the `taint-sink-audit` skill to trace the full polyglot source-to-sink dataflow, guards, and sanitizers for this finding (strictly read-only):"
    };
    return [
      skillGuidance[skillName] || ("Use the `" + skillName + "` skill to investigate this finding (read-only):"),
      "- Finding ID: " + (f.id || findingStableId(f) || "-"),
      "- Rule ID: " + (f.rule_id || "-"),
      "- Severity: " + (f.severity || "-"),
      "- Location: " + loc,
      tags.length ? "- Standards/CWE/ASVS: " + tags.join(", ") : "",
      f.title || f.message ? "- Detail: " + (f.title || f.message) : "",
      state.projectPath ? "- Project: " + state.projectPath : "",
      state.stateDir ? "- State Dir: " + state.stateDir : ""
    ].filter(Boolean).join("\n");
  }

  function getDrawerItemFid(item, absIdx, isSec) {
    if (!item || typeof item !== "object") return "";
    if (isSec) return secretReceiptStableId(item, absIdx);
    return findingRowKey(item, absIdx);
  }

  function getDrawerNavState(explicitSid, explicitSec) {
    const fv = state.findingsView;
    const isSec = explicitSec != null ? Boolean(explicitSec) : (fv.kind === "secret_receipts");
    const targetSid = explicitSid !== undefined ? explicitSid : fv.selectedId;
    const items = Array.isArray(fv._lastItems) ? fv._lastItems : [];
    const startIdx = fv._lastStartIdx || 0;
    let curIdx = -1;
    if (targetSid && items.length) {
      curIdx = items.findIndex((it, idx) => {
        if (!it) return false;
        const rowFid = getDrawerItemFid(it, startIdx + idx, isSec);
        return rowFid === targetSid || (!isSec && it.id && it.id === targetSid);
      });
    }
    return { items, startIdx, isSec, curIdx };
  }

  function renderDrawerHeaderHtml(pillHtml, titleHtml, navState) {
    const ns = navState || getDrawerNavState();
    const total = ns.items ? ns.items.length : 0;
    const curIdx = ns.curIdx;
    const prevDisabled = curIdx === 0;
    const nextDisabled = curIdx >= 0 && curIdx >= total - 1;
    const navHtml = total > 0
      ? (curIdx >= 0 ? "<span id='fv-drawer-pos' class='mono muted text-xs tabular'>" + (curIdx + 1) + "/" + total + "</span>" : "") +
        "<button type='button' id='fv-drawer-prev-btn' class='compact fv-drawer-step-btn' data-dir='-1' data-focus-key='drawer-prev' title='Previous item (p)' aria-label='Previous finding (p)'" + (prevDisabled ? " disabled" : "") + ">&lsaquo; Prev</button>" +
        "<button type='button' id='fv-drawer-next-btn' class='compact fv-drawer-step-btn' data-dir='1' data-focus-key='drawer-next' title='Next item (n)' aria-label='Next finding (n)'" + (nextDisabled ? " disabled" : "") + ">Next &rsaquo;</button>"
      : "";
    return "<div class='drawer-header'>" +
      "<div class='actions-row min-w-0'>" + pillHtml + titleHtml + "</div>" +
      "<div class='actions-row'>" +
        navHtml +
        "<button type='button' id='detail-close-btn' class='compact' data-focus-key='detail-close'>Close</button>" +
      "</div>" +
    "</div>";
  }

  function renderDrawerResizerHtml() {
    const w = (state.uiPrefs && Number.isFinite(Number(state.uiPrefs.drawerWidth))) ? Number(state.uiPrefs.drawerWidth) : 400;
    return "<div class='drawer-resizer' role='separator' aria-orientation='vertical' aria-label='Resize detail drawer' aria-valuemin='340' aria-valuemax='640' aria-valuenow='" + esc(w) + "' tabindex='0'></div>";
  }

  function renderResolvedDrawer(missingId) {
    if (!missingId) return "";
    return "<aside class='detail-drawer' aria-label='Finding Details' data-drawer-fid='" + esc(missingId) + "' data-drawer-kind='resolved'>" +
      renderDrawerHeaderHtml("<span class='pill success'>Resolved</span>", "<span class='mono'>" + esc(shortId(missingId)) + "</span>", { items: [], curIdx: -1 }) +
      "<div class='drawer-body'>" +
        "<div class='fw-600 mb-4'>Resolved in latest scan</div>" +
        "<div class='muted'>Finding <span class='mono'>" + esc(missingId) + "</span> was not reported in the latest scan results.</div>" +
      "</div>" +
    "</aside>";
  }

  function renderSecretReceiptDetailDrawer(r, data, fallbackIdx, explicitSid) {
    if (!r) return "";
    const fileRel = r.path || r.file || "";
    const line = r.line || r.start_line || "";
    const endLine = r.end_line && r.end_line !== line ? "-" + r.end_line : "";
    const locPlain = fileRel ? (line ? fileRel + ":" + line + endLine : fileRel) : "-";
    const locHtml = formatFindingLocHtml(fileRel, line, endLine);
    const ruleOrKey = r.key_name || r.secret_label || r.rule_id || r.rule || "Secret Receipt";
    const sha = r.sha256_prefix_8 || r.sha256_prefix || r.fingerprint || "-";
    const redactedMatch = r.redacted_match || r.redacted || r.match || r.snippet || r.preview || r.evidence || "";
    const hasMsg = Boolean(state.hostCapabilities && state.hostCapabilities.message);
    const hasCtx = Boolean(state.hostCapabilities && state.hostCapabilities.updateModelContext);
    const sid = explicitSid || secretReceiptStableId(r, fallbackIdx);
    const pinKey = sid ? ("secret:" + sid) : "";
    const pinned = isPinnedKey(pinKey);
    const openFileLabel = state.auxPaneSupported !== false ? "Open File" : "Copy Path";
    const navState = getDrawerNavState(sid || state.findingsView.selectedId, true);

    const menuItems = [
      fileRel ? "<button type='button' role='menuitem' class='open-file-btn' data-file='" + esc(fileRel) + "' data-focus-key='drawer-open-file'>" + esc(openFileLabel) + "</button>" : "",
      locPlain !== "-" ? "<button type='button' role='menuitem' class='fv-copy-loc-btn' data-copy-val='" + esc(locPlain) + "' data-focus-key='drawer-copy-loc-menu'>Copy Location</button>" : "",
      hasCtx ? "<button type='button' role='menuitem' class='fv-sec-pin-btn' data-id='" + esc(sid) + "' data-focus-key='drawer-sec-pin'>" + (pinned ? "Pinned \u2713" : "Pin to Context") + "</button>" : ""
    ].filter(Boolean).join("");

    const actionsMenuHtml = menuItems
      ? "<details class='menu-dropdown ml-auto' id='fv-drawer-actions-menu'>" +
          "<summary class='menu-trigger' data-focus-key='drawer-actions-summary' aria-haspopup='menu' aria-expanded='false'>Actions \u25be</summary>" +
          "<div class='menu-popover' role='menu'>" + menuItems + "</div>" +
        "</details>"
      : "";

    const primaryActionHtml = hasMsg
      ? "<button type='button' class='cta fv-sec-ai-btn' data-id='" + esc(sid) + "' data-focus-key='drawer-sec-ai'>Ask AI to Remediate Secret</button>"
      : "";
    const openOrCopyBtn = fileRel
      ? "<button type='button' class='open-file-btn' data-file='" + esc(fileRel) + "' data-focus-key='drawer-open-file-primary'>" + esc(openFileLabel) + "</button>"
      : "";
    const copyLocAction = locPlain !== "-"
      ? "<button type='button' class='fv-copy-loc-btn' data-copy-val='" + esc(locPlain) + "' data-focus-key='drawer-copy-loc-action'>Copy Location</button>"
      : "";

    return "<aside class='detail-drawer' aria-label='Secret Receipt Details' data-drawer-fid='" + esc(sid) + "' data-drawer-kind='secret_receipts'>" +
      renderDrawerHeaderHtml(
        "<span class='pill " + (r.git_tracked ? "danger" : "warning") + "'>Secret Receipt</span>",
        "<span class='mono fw-600 min-w-0'>" + formatWithWbr(ruleOrKey) + "</span>",
        navState
      ) +
      "<div class='drawer-body'>" +
        "<div class='fw-600 mb-4'>" + esc(r.title || r.message || ("Redacted secret match (" + ruleOrKey + ")")) + "</div>" +
        "<div class='kv-grid'>" +
          "<div class='kv-key'>Rule / Key</div><div class='kv-val mono'>" + esc(ruleOrKey) + (r.detector || r.source_tool ? " <span class='muted'>\u00b7 " + esc(r.detector || r.source_tool) + "</span>" : "") + "</div>" +
          "<div class='kv-key'>Location</div><div class='kv-val mono'>" + locHtml +
            (locPlain !== "-" ? " <button type='button' class='compact fv-copy-loc-btn' data-copy-val='" + esc(locPlain) + "' data-focus-key='drawer-copy-loc'>Copy</button>" : "") +
          "</div>" +
          "<div class='kv-key'>SHA-256 Prefix</div><div class='kv-val mono'>" + esc(sha) +
            (sha !== "-" ? " <button type='button' class='compact fv-copy-id-btn' data-copy-val='" + esc(sha) + "' data-copy-label='SHA-256 Prefix' data-focus-key='drawer-copy-id'>Copy</button>" : "") +
          "</div>" +
          "<div class='kv-key'>Git Tracking</div><div class='kv-val'><span class='pill " + (r.git_tracked ? "danger" : "neutral") + "'>" + (r.git_tracked ? "git-tracked (rotate & purge)" : "untracked") + "</span></div>" +
          (r.entropy != null ? "<div class='kv-key'>Entropy</div><div class='kv-val mono'>" + esc(r.entropy) + "</div>" : "") +
        "</div>" +
        "<div class='card card-inset mt-8 mb-0'>" +
          "<div class='card-label'>Redacted Match</div>" +
          "<div class='mono mt-4'>" + esc(redactedMatch ? (typeof redactedMatch === "string" ? redactedMatch : JSON.stringify(redactedMatch)) : ("Secret material redacted in UI/SARIF; SHA-256 prefix: " + sha)) + "</div>" +
        "</div>" +
      "</div>" +
      "<div class='drawer-actions-sticky'>" + primaryActionHtml + openOrCopyBtn + copyLocAction + actionsMenuHtml + "</div>" +
    "</aside>";
  }

  function renderFindingDetailDrawerBodyHtml(f, explicitFid) {
    if (!f) return "";
    const fv = state.findingsView;
    const stableId = findingStableId(f);
    const bodyFid = explicitFid || f.id || stableId || findingRowKey(f);
    const file = f.file || f.path || "";
    const line = f.line || f.start_line || "";
    const endLine = f.end_line && f.end_line !== line ? "-" + f.end_line : "";
    const locPlain = file ? (line ? file + ":" + line + endLine : file) : "";
    const locHtml = formatFindingLocHtml(file, line, endLine);
    const allTags = collectFindingTags(f);
    const epss = f.epss_score != null ? f.epss_score : f.epss;
    const sla = formatSlaPill(f);
    const vexLabel = typeof getFindingVexState === "function" ? getFindingVexState(f) : "";
    const tagsExpanded = Boolean(fv._tagsExpandedFor && fv._tagsExpandedFor === bodyFid);
    const shownTags = tagsExpanded ? allTags : allTags.slice(0, 4);
    const extraTagCount = tagsExpanded ? 0 : Math.max(0, allTags.length - shownTags.length);

    const inlineChips = [];
    if (f.risk_score != null) {
      inlineChips.push("<span class='kv-chip'><span class='kv-chip-label'>Risk</span><span class='kv-chip-val'>" + esc(f.risk_score) + "</span></span>");
    }
    if (f.cvss != null) {
      inlineChips.push("<span class='kv-chip'><span class='kv-chip-label'>CVSS</span><span class='kv-chip-val'>" + esc(f.cvss) + "</span></span>");
    }
    if (epss != null) {
      inlineChips.push("<span class='kv-chip'><span class='kv-chip-label'>EPSS</span><span class='kv-chip-val'>" + esc(epss) + "</span></span>");
    }
    if (f.confidence != null) {
      inlineChips.push("<span class='kv-chip'><span class='kv-chip-label'>Conf</span><span class='kv-chip-val'>" + esc(f.confidence) + "</span></span>");
    }
    if (f.kev === true) {
      inlineChips.push("<span class='pill danger'>KEV</span>");
    }
    if (vexLabel) {
      inlineChips.push("<span class='pill info'>VEX: " + esc(vexLabel) + "</span>");
    }

    const vd = getVexDraftState();
    const drawerVexHtml = (vd.open && vd.scope === "drawer") ? renderVexDraftBoxHtml([f], "drawer") : "";
    const fullIdVal = f.id || stableId || "";
    const sid = shortId(fullIdVal);
    const statusText = f.status
      ? esc(f.status) + (isReintroducedFinding(f) && !/reintroduced|regressed/i.test(String(f.status)) ? " (regressed)" : "")
      : "";
    const inlineMetaParts = [
      f.source_tool ? "<span class='mono'>" + esc(f.source_tool) + "</span>" : "",
      statusText ? "<span>" + statusText + "</span>" : "",
      sid ? "<span class='mono' title='" + esc(fullIdVal) + "'>" + esc(sid) + "</span>" : "",
      fullIdVal ? "<button type='button' class='compact fv-copy-id-btn' data-copy-val='" + esc(fullIdVal) + "' data-copy-label='Finding ID' data-focus-key='drawer-copy-id'>Copy ID</button>" : ""
    ].filter(Boolean);

    const crosswalkTags = [];
    const seenCwTags = new Set();
    for (const t of shownTags) {
      if (isCrosswalkJumpTag(t)) {
        const q = normalizeCrosswalkTagQuery(t);
        const kl = q.toLowerCase();
        if (q && !seenCwTags.has(kl)) {
          seenCwTags.add(kl);
          crosswalkTags.push(q);
        }
      }
    }

    return "<div class='fw-600 mb-4'>" + esc(f.title || f.message || "-") + "</div>" +
      (f.claim && f.claim !== f.title ? "<div class='muted mb-6'>" + esc(f.claim) + "</div>" : "") +
      (f.message && f.title && f.message !== f.title ? "<div class='mb-6'>" + esc(f.message) + "</div>" : "") +
      (inlineChips.length ? "<div class='kv-inline'>" + inlineChips.join("") + "</div>" : "") +
      "<div class='kv-grid'>" +
        (inlineMetaParts.length ? "<div class='kv-key'>Metadata</div><div class='kv-val'>" + inlineMetaParts.join(" <span class='muted'>\u00b7</span> ") + "</div>" : "") +
        "<div class='kv-key'>Location</div><div class='kv-val mono'>" + locHtml +
          (locPlain ? " <button type='button' class='compact fv-copy-loc-btn' data-copy-val='" + esc(locPlain) + "' data-focus-key='drawer-copy-loc'>Copy Path</button>" : "") +
        "</div>" +
        (sla ? "<div class='kv-key'>SLA</div><div class='kv-val'><span class='pill " + sla.cls + "'>" + esc(sla.text) + "</span>" + (f.sla_due_at ? " <span class='mono muted'>due " + esc(f.sla_due_at) + "</span>" : "") + "</div>" : "") +
      "</div>" +
      (f.evidence ? "<div class='card card-inset mt-8 mb-0'><div class='card-label'>Evidence</div><div class='mono mt-4'>" + esc(typeof f.evidence === "string" ? f.evidence : JSON.stringify(f.evidence)) + "</div></div>" : "") +
      (f.remediation_draft ? "<div class='card card-inset mt-6 mb-0'><div class='card-label'>Remediation Guidance</div><div class='mt-4'>" + esc(f.remediation_draft) + "</div></div>" : "") +
      (allTags.length ? "<div class='mt-8'><div class='card-label'>Compliance &amp; Standards</div><div class='badge-row'>" +
        shownTags.map((t, tIdx) => "<button type='button' class='pill neutral cursor-pointer fv-tag-jump' data-tag='" + esc(t) + "' data-focus-key='drawer-tag-" + tIdx + "' title='Filter findings by " + esc(t) + "'>" + esc(t) + "</button>").join("") +
        (extraTagCount > 0 ? "<button type='button' class='pill neutral cursor-pointer fv-tags-toggle-btn' data-id='" + esc(bodyFid) + "' data-focus-key='drawer-tags-toggle' title='Show all compliance tags'>+" + esc(extraTagCount) + "</button>" : "") +
        (tagsExpanded && allTags.length > 4 ? "<button type='button' class='pill neutral cursor-pointer fv-tags-toggle-btn' data-id='" + esc(bodyFid) + "' data-focus-key='drawer-tags-toggle'>Show less</button>" : "") +
        crosswalkTags.map((cq, cIdx) => "<button type='button' class='pill info cursor-pointer fv-crosswalk-jump' data-tag='" + esc(cq) + "' data-focus-key='drawer-cw-" + cIdx + "' title='Jump to ASVS & Crosswalk filtered by " + esc(cq) + "'>" + esc(cq) + " Crosswalk \u2192</button>").join("") +
      "</div></div>" : "") +
      drawerVexHtml;
  }

  function renderFindingDetailDrawer(f, data, explicitFid) {
    if (!f) return "";
    const stableId = findingStableId(f);
    const drawerFid = explicitFid || state.findingsView.selectedId || f.id || stableId || findingRowKey(f);
    const actionFid = f.id || stableId || drawerFid;
    const file = f.file || f.path || "";
    const line = f.line || f.start_line || "";
    const endLine = f.end_line && f.end_line !== line ? "-" + f.end_line : "";
    const locPlain = file ? (line ? file + ":" + line + endLine : file) : "-";
    const hasTools = Boolean(state.hostCapabilities.serverTools && (state.projectPath || (data && data.project)));
    const hasMsg = Boolean(state.hostCapabilities.message);
    const hasCtx = Boolean(state.hostCapabilities.updateModelContext);
    const canRem = Boolean(f.id && (hasTools || hasMsg));
    const remLabel = hasTools ? "Remediate" : "Ask AI to Remediate";
    const hasCachedRem = Boolean(f.id && state.remediationByFindingId && state.remediationByFindingId[f.id]);
    const canVerify = Boolean(hasTools && (f.id || (f.rule_id && file)));
    const pinKey = f.id ? ("finding:" + f.id) : "";
    const pinned = isPinnedKey(pinKey);
    const navState = getDrawerNavState(drawerFid, false);

    const primaryActionHtml = hasCachedRem
      ? "<button type='button' class='primary fv-view-rem-btn' data-id='" + esc(f.id) + "' data-focus-key='drawer-view-rem'>View Diff \u2192</button>"
      : (canRem ? "<button type='button' class='cta rem-btn busy-lock' data-id='" + esc(f.id) + "' data-focus-key='drawer-rem'>" + esc(remLabel) + "</button>" : "");
    const verifyActionHtml = canVerify
      ? "<button type='button' class='fv-verify-btn busy-lock' data-id='" + esc(f.id || "") + "' data-rule='" + esc(f.rule_id || "") + "' data-file='" + esc(file) + "' data-focus-key='drawer-verify'>Verify Fix</button>"
      : "";

    const menuItems = [
      file ? "<button type='button' role='menuitem' class='open-file-btn' data-file='" + esc(file) + "' data-focus-key='drawer-open-file'>" + (state.auxPaneSupported !== false ? "Open File" : "Copy Path") + "</button>" : "",
      hasMsg ? "<button type='button' role='menuitem' class='fv-ai-explain-btn' data-id='" + esc(actionFid) + "' data-focus-key='drawer-ai-explain'>Ask AI to Explain</button>" : "",
      hasMsg ? "<button type='button' role='menuitem' class='fv-ai-fix-btn' data-id='" + esc(actionFid) + "' data-focus-key='drawer-ai-fix'>Ask AI to Fix</button>" : "",
      (f.id && hasCtx)
        ? "<button type='button' role='menuitem' class='ctx-btn' data-id='" + esc(f.id) + "' data-rule='" + esc(f.rule_id || "") + "' data-loc='" + esc(locPlain) + "' data-focus-key='drawer-ctx'>" + (pinned ? "Pinned \u2713" : "Pin to Context") + "</button>"
        : "",
      "<button type='button' role='menuitem' class='fv-vex-draft-btn' data-id='" + esc(actionFid) + "' data-focus-key='drawer-vex-draft'>Draft OpenVEX / Baseline Triage</button>",
      hasMsg ? "<button type='button' role='menuitem' class='fv-skill-btn' data-skill='variant-rule-author' data-id='" + esc(actionFid) + "' data-focus-key='drawer-skill-variant'>Skill: Variant Rule</button>" : "",
      hasMsg ? "<button type='button' role='menuitem' class='fv-skill-btn' data-skill='authz-idor-matrix' data-id='" + esc(actionFid) + "' data-focus-key='drawer-skill-authz'>Skill: Authz Matrix</button>" : "",
      hasMsg ? "<button type='button' role='menuitem' class='fv-skill-btn' data-skill='taint-sink-audit' data-id='" + esc(actionFid) + "' data-focus-key='drawer-skill-taint'>Skill: Taint Audit</button>" : ""
    ].filter(Boolean).join("");

    const actionsMenuHtml = menuItems
      ? "<details class='menu-dropdown ml-auto' id='fv-drawer-actions-menu'>" +
          "<summary class='menu-trigger' data-focus-key='drawer-actions-summary' aria-haspopup='menu' aria-expanded='false'>Actions \u25be</summary>" +
          "<div class='menu-popover' role='menu'>" + menuItems + "</div>" +
        "</details>"
      : "";

    return "<aside class='detail-drawer' aria-label='Finding Details' data-drawer-fid='" + esc(drawerFid) + "' data-drawer-kind='findings'>" +
      renderDrawerHeaderHtml(
        "<span class='pill " + sevClass(f.severity) + "'>" + esc(f.severity || "info") + "</span>",
        "<span class='mono fw-600 min-w-0'>" + formatWithWbr(f.rule_id || shortId(f.id) || "Finding") + "</span>",
        navState
      ) +
      "<div class='drawer-body'>" + renderFindingDetailDrawerBodyHtml(f, actionFid) + "</div>" +
      ((primaryActionHtml || verifyActionHtml || actionsMenuHtml)
        ? "<div class='drawer-actions-sticky'>" + primaryActionHtml + verifyActionHtml + actionsMenuHtml + "</div>"
        : "") +
    "</aside>";
  }

  function applyFindingsFilter() {
    const fv = state.findingsView;
    const data = state.tabData.scan;
    const isSecMode = fv.kind === "secret_receipts";
    clearIndexRowSelections(isSecMode);
    syncFindingsToolbarControls();

    const receipts = (data && data.secret_audit && Array.isArray(data.secret_audit.receipts)) ? data.secret_audit.receipts : [];
    const receiptsCount = (data && data.secret_audit && data.secret_audit.receipts_count != null)
      ? Number(data.secret_audit.receipts_count)
      : (data && data.receipts_count != null ? Number(data.receipts_count) : receipts.length);
    if (state.hostCapabilities.serverTools && (fv.pageResult || (data && (data.truncated || data.ui_page_available || data.summary_only || (isSecMode && receipts.length < receiptsCount))))) {
      fetchFindingsPage(0);
    } else {
      fv.offset = 0;
      renderFindings();
      applyBusyState(true);
      requestNotifySize();
    }
  }

  function renderFindingsActiveFiltersBar() {
    const bar = document.getElementById("findings-active-filters");
    if (!bar) return;
    const fv = state.findingsView;
    const activeKind = fv.kind === "secret_receipts" ? "secret_receipts" : "findings";
    const summary = getFindingsFilterSummary(fv);
    const chips = [];

    if (activeKind === "secret_receipts") {
      if (summary.hasSearch) {
        chips.push("<button type='button' class='active-filter-chip fv-clear-chip-btn busy-lock' data-clear='search' aria-label='Clear search filter'>Search: " + esc(fv.search.trim()) + " \u00d7</button>");
      }
    } else {
      if (summary.effSeverity !== "all") {
        const sevLbl = summary.isCritExact
          ? "Critical"
          : (fv.triage === "crit_high" ? "Critical+High" : (summary.effSeverity === "high" ? "High+" : (summary.effSeverity === "medium" ? "Medium+" : (summary.effSeverity === "low" ? "Low+" : summary.effSeverity))));
        chips.push("<button type='button' class='active-filter-chip fv-clear-chip-btn busy-lock' data-clear='severity' aria-label='" + esc("Remove severity filter " + sevLbl) + "'>Severity: " + esc(sevLbl) + " \u00d7</button>");
      }
      if (summary.kev) {
        chips.push("<button type='button' class='active-filter-chip fv-clear-chip-btn busy-lock' data-clear='kev' aria-label='Remove KEV filter'>KEV \u00d7</button>");
      }
      if (summary.sla_breached) {
        chips.push("<button type='button' class='active-filter-chip fv-clear-chip-btn busy-lock' data-clear='sla_breached' aria-label='Remove SLA Breached filter'>SLA Breached \u00d7</button>");
      }
      if (summary.regressed) {
        chips.push("<button type='button' class='active-filter-chip fv-clear-chip-btn busy-lock' data-clear='regressed' aria-label='Remove Regressed filter'>Regressed \u00d7</button>");
      }
      if (summary.vex !== "all") {
        const vexLbl = summary.vex === "vex_only" ? "VEX Present" : (summary.vex === "exclude_vex" ? "Unwaived Only" : summary.vex);
        chips.push("<button type='button' class='active-filter-chip fv-clear-chip-btn busy-lock' data-clear='vex' aria-label='" + esc("Remove VEX filter " + vexLbl) + "'>VEX: " + esc(vexLbl) + " \u00d7</button>");
      }
      if (summary.hasSearch) {
        chips.push("<button type='button' class='active-filter-chip fv-clear-chip-btn busy-lock' data-clear='search' aria-label='Clear search filter'>Search: " + esc(fv.search.trim()) + " \u00d7</button>");
      }
    }

    bar.classList.toggle("hidden", chips.length === 0);
    bar.innerHTML = chips.length
      ? chips.join("") + "<button type='button' id='findings-clear-link' class='clear-link busy-lock'>Clear all</button>"
      : "";
  }

  function syncFindingsToolbarControls() {
    const fv = state.findingsView;
    const activeKind = fv.kind === "secret_receipts" ? "secret_receipts" : "findings";
    const isSecretMode = activeKind === "secret_receipts";
    const summary = getFindingsFilterSummary(fv);

    const filtersMenu = document.getElementById("findings-filters-menu");
    if (filtersMenu) {
      filtersMenu.classList.toggle("hidden", isSecretMode);
      if (isSecretMode && filtersMenu.open) filtersMenu.open = false;
      const syncFlagBtn = (flagName, on) => {
        const b = filtersMenu.querySelector(".fv-triage-flag-btn[data-flag='" + flagName + "']");
        if (b) {
          b.classList.toggle("active", on);
          b.setAttribute("aria-pressed", on ? "true" : "false");
        }
      };
      syncFlagBtn("kev", summary.kev);
      syncFlagBtn("sla_breached", summary.sla_breached);
      syncFlagBtn("regressed", summary.regressed);
    }

    const filterBadge = document.getElementById("findings-filter-badge");
    if (filterBadge) {
      filterBadge.classList.toggle("hidden", summary.activeCount === 0);
      filterBadge.textContent = summary.activeCount > 0 ? String(summary.activeCount) : "";
    }

    const sevEl = document.getElementById("findings-sev");
    if (sevEl && sevEl.value !== summary.effSeverity) sevEl.value = summary.effSeverity;
    const vexEl = document.getElementById("findings-vex");
    if (vexEl && vexEl.value !== summary.vex) vexEl.value = summary.vex;
    const searchEl = document.getElementById("findings-search");
    if (searchEl && document.activeElement !== searchEl && searchEl.value !== fv.search) {
      searchEl.value = fv.search;
    }

    renderFindingsPresetsMenu();
    renderFindingsActiveFiltersBar();
  }

  function syncFindingsClearLink() {
    renderFindingsActiveFiltersBar();
  }

  function collectCheckedFindings() {
    const fv = state.findingsView;
    const ids = Array.from(fv.checkedIds || []);
    const startIdx = fv._lastStartIdx || 0;
    const visibleMap = new Map((fv._lastItems || []).map((it, idx) => [findingRowKey(it, startIdx + idx), it]));
    const recMap = fv.checkedRecords instanceof Map ? fv.checkedRecords : null;
    return ids.map((id) => {
      if (recMap && recMap.has(id)) return recMap.get(id);
      return visibleMap.get(id) || resolveFindingByAnyId(id);
    }).filter(Boolean);
  }

  function collectCheckedSecretEntries() {
    const fv = state.findingsView;
    const ids = Array.from(fv.checkedSecretIds || []);
    const startIdx = fv._lastStartIdx || 0;
    const visibleMap = new Map((fv._lastItems || []).map((it, idx) => [secretReceiptStableId(it, startIdx + idx), { record: it, index: startIdx + idx }]));
    const recMap = fv.checkedSecretRecords instanceof Map ? fv.checkedSecretRecords : null;
    return ids.map((sid) => {
      const mapped = recMap ? recMap.get(sid) : null;
      if (mapped && /^sec:__row_\d+$/.test(String(sid))) {
        const m = String(sid).match(/^sec:__row_(\d+)$/);
        return { record: mapped, sid, index: m ? Number(m[1]) : null };
      }
      const vis = visibleMap.get(sid);
      if (vis && vis.record) return { record: vis.record, sid, index: vis.index };
      if (mapped) {
        const m = String(sid).match(/^sec:__row_(\d+)$/);
        return { record: mapped, sid, index: m ? Number(m[1]) : null };
      }
      return findSecretReceiptEntryById(sid);
    }).filter((entry) => Boolean(entry && entry.record));
  }

  function collectCheckedSecretReceipts() {
    return collectCheckedSecretEntries().map((entry) => entry.record);
  }

  function syncFindingsBatchBar() {
    const bar = document.getElementById("findings-batch-bar");
    const vexPanel = document.getElementById("findings-batch-vex-panel");
    if (!bar) return;
    const fv = state.findingsView;
    const canPin = Boolean(state.hostCapabilities && state.hostCapabilities.updateModelContext);
    const canMsg = Boolean(state.hostCapabilities && state.hostCapabilities.message);

    if (fv.kind === "secret_receipts") {
      if (vexPanel) {
        vexPanel.classList.add("hidden");
        vexPanel.innerHTML = "";
      }
      const secCnt = fv.checkedSecretIds ? fv.checkedSecretIds.size : 0;
      if (secCnt === 0) {
        bar.classList.add("hidden");
        bar.innerHTML = "";
        return;
      }
      bar.classList.remove("hidden");
      bar.innerHTML =
        "<span class='mono fw-600' role='status' aria-live='polite'>" + esc(secCnt) + " receipt(s) selected</span>" +
        "<button type='button' id='fv-sec-batch-copy-btn' class='compact'>Copy Locations</button>" +
        (canPin ? "<button type='button' id='fv-sec-batch-pin-btn' class='compact'>Pin Selected</button>" : "") +
        (canMsg ? "<button type='button' id='fv-sec-batch-ai-btn' class='compact primary'>Ask AI to Remediate Secrets</button>" : "") +
        "<button type='button' id='fv-sec-batch-clear-btn' class='compact'>Clear Selection</button>";
      return;
    }

    const cnt = fv.checkedIds ? fv.checkedIds.size : 0;
    if (cnt === 0) {
      bar.classList.add("hidden");
      bar.innerHTML = "";
      if (vexPanel) {
        vexPanel.classList.add("hidden");
        vexPanel.innerHTML = "";
      }
      return;
    }
    bar.classList.remove("hidden");
    bar.innerHTML =
      "<span class='mono fw-600' role='status' aria-live='polite'>" + esc(cnt) + " selected</span>" +
      (canPin ? "<button type='button' id='fv-batch-pin-btn' class='compact'>Pin Selected</button>" : "") +
      (canMsg ? "<button type='button' id='fv-batch-ai-btn' class='compact primary'>Ask AI to Fix Selected</button>" : "") +
      "<button type='button' id='fv-batch-vex-btn' class='compact'>Draft OpenVEX / Baseline Triage</button>" +
      "<button type='button' id='fv-batch-clear-btn' class='compact'>Clear Selection</button>";

    if (vexPanel) {
      const vd = getVexDraftState();
      if (vd.open && vd.scope === "batch") {
        const checkedList = collectCheckedFindings();
        vd.items = checkedList;
        vexPanel.classList.toggle("hidden", checkedList.length === 0);
        vexPanel.innerHTML = checkedList.length ? renderVexDraftBoxHtml(checkedList, "batch") : "";
      } else {
        vexPanel.classList.add("hidden");
        vexPanel.innerHTML = "";
      }
    }
  }

  function clearActivePresetMarker() {
    state.findingsView.activePresetId = "";
    if (state.triagePresets) {
      state.triagePresets.activeId = "";
      state.triagePresets.activePreset = null;
    }
  }

  function renderFindingsPresetsMenu() {
    const presetsMenu = document.getElementById("findings-presets-menu");
    const bodyEl = document.getElementById("findings-presets-popover-body");
    const badgeEl = document.getElementById("findings-preset-badge");
    const fv = state.findingsView;
    const activeKind = fv.kind === "secret_receipts" ? "secret_receipts" : "findings";
    const isSecretMode = activeKind === "secret_receipts";
    if (presetsMenu) {
      presetsMenu.classList.toggle("hidden", isSecretMode);
      if (isSecretMode && presetsMenu.open) presetsMenu.open = false;
    }
    if (!bodyEl || isSecretMode) return;

    const presets = getSavedPresets();
    const hasActive = Boolean(fv.activePresetId && presets.some((p) => p.id === fv.activePresetId));
    if (badgeEl) {
      badgeEl.classList.toggle("hidden", !hasActive);
      badgeEl.textContent = hasActive ? "1" : "";
    }

    const saveFormOpen = Boolean(fv._presetFormOpen);
    const listHtml = "<div class='preset-popover-list'>" + presets.map((p) => {
      const isAct = fv.activePresetId === p.id;
      return "<div class='preset-popover-item'>" +
        "<button type='button' class='chip-btn fv-preset-btn busy-lock" + (isAct ? " active" : "") + "' data-preset-id='" + esc(p.id) + "' aria-pressed='" + (isAct ? "true" : "false") + "'>" + esc(p.name) + "</button>" +
        (!p.builtin ? "<button type='button' class='clear-link fv-preset-del-btn' data-preset-id='" + esc(p.id) + "' title='Delete saved preset' aria-label='" + esc("Delete preset " + p.name) + "'>\u00d7</button>" : "") +
      "</div>";
    }).join("") + "</div>";

    const saveControls = saveFormOpen
      ? "<div id='fv-save-preset-form' class='mt-6'>" +
          "<label for='fv-preset-name-input' class='popover-field-label'>Preset name</label>" +
          "<input id='fv-preset-name-input' type='text' placeholder='Preset name...' />" +
          "<div class='actions-row justify-end mt-6'>" +
            "<button type='button' id='fv-preset-save-cancel' class='compact'>Cancel</button>" +
            "<button type='button' id='fv-preset-save-confirm' class='compact primary'>Save</button>" +
          "</div>" +
        "</div>"
      : "<div class='actions-row mt-6'>" +
          "<button type='button' id='fv-save-preset-btn' class='compact'>+ Save Current</button>" +
        "</div>";

    bodyEl.innerHTML = listHtml + saveControls;
    if (presetsMenu && presetsMenu.open) positionMenuPopover(presetsMenu);
  }

  function resetFindingsFilters() {
    const fv = state.findingsView;
    if (typeof fv._cancelSearchDebounce === "function") fv._cancelSearchDebounce();
    clearFindingsTriageFilters();
    const searchEl = document.getElementById("findings-search");
    const sevEl = document.getElementById("findings-sev");
    const vexEl = document.getElementById("findings-vex");
    if (searchEl) searchEl.value = "";
    if (sevEl) sevEl.value = "all";
    if (vexEl) vexEl.value = "all";
    applyFindingsFilter();
  }

  function wireFindingsToolbar() {
    const fv = state.findingsView;
    const toolbarEl = document.getElementById("findings-toolbar");
    if (!toolbarEl || toolbarEl.dataset.wired === "true") return;
    toolbarEl.dataset.wired = "true";

    const searchEl = document.getElementById("findings-search");
    const sevEl = document.getElementById("findings-sev");
    const vexEl = document.getElementById("findings-vex");

    const debouncedSearchApply = debounce(() => {
      applyFindingsFilter();
    }, 180);
    fv._cancelSearchDebounce = debouncedSearchApply.cancel;

    if (searchEl) {
      searchEl.addEventListener("input", () => {
        fv.search = searchEl.value;
        clearActivePresetMarker();
        const badgeEl = document.getElementById("findings-preset-badge");
        if (badgeEl) badgeEl.classList.add("hidden");
        for (const b of document.querySelectorAll("#findings-presets-popover-body .fv-preset-btn.active")) {
          b.classList.remove("active");
          b.setAttribute("aria-pressed", "false");
        }
        renderFindingsActiveFiltersBar();
        debouncedSearchApply();
      });
      searchEl.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter") {
          debouncedSearchApply.cancel();
          fv.search = searchEl.value;
          clearActivePresetMarker();
          applyFindingsFilter();
        }
      });
    }

    if (sevEl) {
      sevEl.addEventListener("change", () => {
        debouncedSearchApply.cancel();
        fv.severity = sevEl.value || "all";
        if (fv.triage === "crit_high" && fv.severity !== "high") fv.triage = "all";
        clearActivePresetMarker();
        applyFindingsFilter();
      });
    }

    if (vexEl) {
      vexEl.addEventListener("change", () => {
        debouncedSearchApply.cancel();
        if (!fv.triageFlags) fv.triageFlags = { kev: false, sla_breached: false, regressed: false, vex: "all" };
        fv.triageFlags.vex = vexEl.value || "all";
        clearActivePresetMarker();
        applyFindingsFilter();
      });
    }

    toolbarEl.addEventListener("click", (ev) => {
      const target = ev.target;
      if (!target || !target.closest) return;

      const kindBtn = target.closest(".fv-kind-btn");
      if (kindBtn) {
        const k = kindBtn.getAttribute("data-kind") || "findings";
        fv._userPickedKind = true;
        if (fv.kind === k) return;
        debouncedSearchApply.cancel();
        fv.kind = k;
        fv.selectedId = null;
        fv.offset = 0;
        fv.pageResult = null;
        const curData = state.tabData.scan;
        const inlineSecLen = (curData && curData.secret_audit && Array.isArray(curData.secret_audit.receipts)) ? curData.secret_audit.receipts.length : 0;
        const secCount = (curData && curData.secret_audit && curData.secret_audit.receipts_count != null)
          ? Number(curData.secret_audit.receipts_count)
          : (curData && curData.receipts_count != null ? Number(curData.receipts_count) : inlineSecLen);
        if (state.hostCapabilities.serverTools && curData && (curData.truncated || curData.ui_page_available || (k === "secret_receipts" && inlineSecLen < secCount))) {
          fetchFindingsPage(0);
        } else {
          renderFindings();
          applyBusyState(true);
          requestNotifySize();
        }
        return;
      }

      const clearChip = target.closest(".fv-clear-chip-btn");
      if (clearChip) {
        ev.stopPropagation();
        debouncedSearchApply.cancel();
        const which = clearChip.getAttribute("data-clear");
        if (!fv.triageFlags) fv.triageFlags = { kev: false, sla_breached: false, regressed: false, vex: "all" };
        if (which === "severity") {
          fv.severity = "all";
          if (fv.triage === "crit_high") fv.triage = "all";
          if (sevEl) sevEl.value = "all";
        } else if (which === "kev") {
          fv.triageFlags.kev = false;
          if (fv.triage === "kev") fv.triage = "all";
        } else if (which === "sla_breached") {
          fv.triageFlags.sla_breached = false;
          if (fv.triage === "sla_breached") fv.triage = "all";
        } else if (which === "regressed") {
          fv.triageFlags.regressed = false;
          if (fv.triage === "regressed") fv.triage = "all";
        } else if (which === "vex") {
          fv.triageFlags.vex = "all";
          if (vexEl) vexEl.value = "all";
        } else if (which === "search") {
          fv.search = "";
          if (searchEl) searchEl.value = "";
        }
        clearActivePresetMarker();
        fv.offset = 0;
        applyFindingsFilter();
        return;
      }

      if (target.closest("#findings-clear-link")) {
        ev.preventDefault();
        ev.stopPropagation();
        debouncedSearchApply.cancel();
        clearFindingsTriageFilters();
        if (searchEl) searchEl.value = "";
        if (sevEl) sevEl.value = "all";
        if (vexEl) vexEl.value = "all";
        applyFindingsFilter();
        return;
      }

      const resetBtn = target.closest(".fv-triage-reset-btn");
      if (resetBtn) {
        resetFindingsFilters();
        return;
      }

      const flagBtn = target.closest(".fv-triage-flag-btn");
      if (flagBtn) {
        debouncedSearchApply.cancel();
        const flag = flagBtn.getAttribute("data-flag");
        if (!fv.triageFlags) fv.triageFlags = { kev: false, sla_breached: false, regressed: false, vex: "all" };
        if (flag === "kev" || flag === "sla_breached" || flag === "regressed") {
          const wasOn = Boolean(fv.triageFlags[flag] || fv.triage === flag);
          fv.triageFlags[flag] = !wasOn;
          if (fv.triage === flag) fv.triage = "all";
        }
        clearActivePresetMarker();
        fv.offset = 0;
        applyFindingsFilter();
        return;
      }

      const presetBtn = target.closest(".fv-preset-btn");
      if (presetBtn) {
        debouncedSearchApply.cancel();
        const pid = presetBtn.getAttribute("data-preset-id") || "";
        if (fv.activePresetId === pid) {
          clearFindingsTriageFilters();
        } else {
          fv.kind = "findings";
          fv.selectedId = null;
          fv.pageResult = null;
          fv._userPickedKind = true;
          applySavedPreset(pid);
        }
        const pm = presetBtn.closest("details.menu-dropdown");
        if (pm) pm.open = false;
        if (searchEl) searchEl.value = fv.search || "";
        if (sevEl) sevEl.value = fv.severity || "all";
        if (vexEl) vexEl.value = (fv.triageFlags && fv.triageFlags.vex) || "all";
        applyFindingsFilter();
        return;
      }

      const delPresetBtn = target.closest(".fv-preset-del-btn");
      if (delPresetBtn) {
        ev.stopPropagation();
        const pid = delPresetBtn.getAttribute("data-preset-id") || "";
        if (deleteSavedPreset(pid)) {
          showToast("Deleted saved preset", "info");
          renderFindings();
          applyBusyState(true);
          const saveBtn = document.getElementById("fv-save-preset-btn");
          if (saveBtn) saveBtn.focus();
          requestNotifySize();
        }
        return;
      }

      if (target.closest("#fv-save-preset-btn")) {
        ev.stopPropagation();
        fv._presetFormOpen = true;
        renderFindingsPresetsMenu();
        applyBusyState(true);
        const nameInp = document.getElementById("fv-preset-name-input");
        if (nameInp) nameInp.focus();
        requestNotifySize();
        return;
      }

      if (target.closest("#fv-preset-save-cancel")) {
        ev.stopPropagation();
        fv._presetFormOpen = false;
        renderFindingsPresetsMenu();
        applyBusyState(true);
        const saveBtn = document.getElementById("fv-save-preset-btn");
        if (saveBtn) saveBtn.focus();
        requestNotifySize();
        return;
      }

      if (target.closest("#fv-preset-save-confirm")) {
        ev.stopPropagation();
        const nameInp = document.getElementById("fv-preset-name-input");
        const nameVal = nameInp ? nameInp.value.trim() : "";
        if (!nameVal) {
          showToast("Enter a preset name first", "warning");
          if (nameInp) nameInp.focus();
          return;
        }
        const saved = saveCurrentTriagePreset(nameVal, true);
        fv._presetFormOpen = false;
        if (saved) showToast("Saved preset: " + saved.name, "success");
        renderFindingsPresetsMenu();
        renderFindingsActiveFiltersBar();
        applyBusyState(true);
        const saveBtn = document.getElementById("fv-save-preset-btn");
        if (saveBtn) saveBtn.focus();
        requestNotifySize();
        return;
      }

      if (target.closest("#fv-batch-pin-btn")) {
        const list = collectCheckedFindings();
        (async () => {
          for (const f of list) {
            const fid = findingStableId(f) || f.rule_id || "";
            const key = "finding:" + fid;
            if (!isPinnedKey(key)) {
              state.pinnedContext.push({
                key,
                kind: "finding",
                label: f.rule_id || shortId(fid) || "Finding",
                text: buildFindingAiPrompt("explain", f)
              });
            }
          }
          await syncPinnedModelContext();
          showToast("Pinned " + list.length + " finding(s)", "success");
          renderFindings();
          applyBusyState(true);
        })();
        return;
      }

      if (target.closest("#fv-batch-ai-btn")) {
        const list = collectCheckedFindings();
        if (!list.length) return;
        const prompt = buildBatchAiPrompt(list, "Fix the selected AppSec findings below with minimal, safe changes:");
        sendAiMessage(prompt, { newThread: true });
        return;
      }

      if (target.closest("#fv-batch-vex-btn")) {
        const list = collectCheckedFindings();
        if (!list.length) return;
        const vd = getVexDraftState();
        vd.open = !(vd.open && vd.scope === "batch");
        vd.scope = "batch";
        vd.items = list;
        syncFindingsBatchBar();
        const resultsEl = document.getElementById("findings-results");
        if (resultsEl && fv.selectedId && fv.kind !== "secret_receipts") {
          const curF = resolveFindingByAnyId(fv.selectedId);
          if (curF) refreshDrawerInPlace(resultsEl, curF, false, undefined, fv.selectedId);
        }
        applyBusyState(true);
        requestNotifySize();
        return;
      }

      if (target.closest("#fv-sec-batch-copy-btn")) {
        const list = collectCheckedSecretReceipts();
        if (!list.length) return;
        const text = list.map((r) => {
          const p = r.path || r.file || "-";
          const l = r.line || r.start_line || "";
          const k = r.key_name || r.secret_label || r.rule_id || "";
          return (l ? p + ":" + l : p) + (k ? " (" + k + ")" : "");
        }).join("\n");
        copyTextWithFallback(text, "Secret Receipt Locations", target.closest("#fv-sec-batch-copy-btn"));
        return;
      }

      if (target.closest("#fv-sec-batch-pin-btn")) {
        const entries = collectCheckedSecretEntries();
        (async () => {
          for (const entry of entries) {
            const r = entry.record;
            const sid = entry.sid || secretReceiptStableId(r, entry.index);
            const key = sid ? ("secret:" + sid) : "";
            if (!key) continue;
            if (!isPinnedKey(key)) {
              state.pinnedContext.push({
                key,
                kind: "secret_receipt",
                label: r.key_name || r.secret_label || basenamePath(r.path || r.file || "Secret"),
                text: buildSecretReceiptAiPrompt([r])
              });
            }
          }
          await syncPinnedModelContext();
          showToast("Pinned " + entries.length + " secret receipt(s)", "success");
          renderFindings();
          applyBusyState(true);
        })();
        return;
      }

      if (target.closest("#fv-sec-batch-ai-btn")) {
        const list = collectCheckedSecretReceipts();
        if (!list.length) return;
        sendAiMessage(buildSecretReceiptAiPrompt(list), { newThread: true });
        return;
      }

      if (target.closest("#fv-sec-batch-clear-btn")) {
        if (fv.checkedSecretIds) fv.checkedSecretIds.clear();
        if (fv.checkedSecretRecords instanceof Map) fv.checkedSecretRecords.clear();
        for (const cb of document.querySelectorAll("#findings-results input.fv-sec-row-check, #findings-results input.fv-select-all-cb")) {
          cb.checked = false;
          cb.indeterminate = false;
        }
        syncFindingsBatchBar();
        applyBusyState(true);
        requestNotifySize();
        return;
      }

      if (target.closest("#fv-batch-clear-btn")) {
        fv.checkedIds.clear();
        if (fv.checkedRecords instanceof Map) fv.checkedRecords.clear();
        const vd = getVexDraftState();
        if (vd.scope === "batch") vd.open = false;
        for (const cb of document.querySelectorAll("#findings-results input.fv-row-check, #findings-results input.fv-select-all-cb")) {
          cb.checked = false;
          cb.indeterminate = false;
        }
        syncFindingsBatchBar();
        applyBusyState(true);
        requestNotifySize();
      }
    });

    toolbarEl.addEventListener("keydown", (ev) => {
      if (ev.target && ev.target.id === "fv-preset-name-input" && ev.key === "Enter") {
        ev.preventDefault();
        const confirmBtn = document.getElementById("fv-preset-save-confirm");
        if (confirmBtn) confirmBtn.click();
      } else if (ev.target && ev.target.id === "fv-preset-name-input" && ev.key === "Escape") {
        ev.preventDefault();
        ev.stopPropagation();
        fv._presetFormOpen = false;
        renderFindingsPresetsMenu();
        applyBusyState(true);
        const saveBtn = document.getElementById("fv-save-preset-btn");
        if (saveBtn) saveBtn.focus();
        requestNotifySize();
      }
    });
  }

  function focusFindingsTargetSafely(target) {
    if (!target || typeof target.focus !== "function") return;
    target.focus({ preventScroll: true });
  }

  function syncDrawerNavHeaderInPlace(drawerEl, fid, isSec) {
    if (!drawerEl) return;
    const ns = getDrawerNavState(fid, isSec);
    const total = ns.items ? ns.items.length : 0;
    const posEl = drawerEl.querySelector("#fv-drawer-pos");
    const prevBtn = drawerEl.querySelector("#fv-drawer-prev-btn");
    const nextBtn = drawerEl.querySelector("#fv-drawer-next-btn");
    if (posEl) {
      if (ns.curIdx >= 0 && total > 0) {
        posEl.textContent = (ns.curIdx + 1) + "/" + total;
        posEl.classList.remove("hidden");
      } else {
        posEl.textContent = "";
        posEl.classList.add("hidden");
      }
    }
    if (prevBtn) prevBtn.disabled = ns.curIdx === 0;
    if (nextBtn) nextBtn.disabled = ns.curIdx >= 0 && ns.curIdx >= total - 1;
  }

  function ensureLayoutResizerBeforeDrawer(layout) {
    if (!layout) return;
    const drawer = layout.querySelector(":scope > aside.detail-drawer") || layout.querySelector("aside.detail-drawer");
    if (!drawer) {
      const staleResizer = layout.querySelector(":scope > .drawer-resizer") || layout.querySelector(".drawer-resizer");
      if (staleResizer) staleResizer.remove();
      return;
    }
    const existingResizer = layout.querySelector(":scope > .drawer-resizer");
    if (!existingResizer) {
      drawer.insertAdjacentHTML("beforebegin", renderDrawerResizerHtml());
    }
  }

  function updateLayoutRowSelection(layout, selectedId, isSec, scrollSelected) {
    if (!layout) return;
    for (const r of layout.querySelectorAll("tbody tr[data-fid]")) {
      const rfid = r.getAttribute("data-fid");
      const isSel = Boolean(selectedId && rfid === selectedId);
      r.classList.toggle("selected-row", isSel);
      r.setAttribute("aria-selected", isSel ? "true" : "false");
      const menuBtn = r.querySelector(".row-detail-btn");
      if (menuBtn) menuBtn.textContent = isSel ? "Hide Details" : (isSec ? "Inspect Receipt" : "Inspect Details");
      if (isSel && scrollSelected && typeof r.scrollIntoView === "function") {
        r.scrollIntoView({ block: "nearest" });
      }
    }
  }

  function mountDetailDrawerInLayout(layout, drawerHtml, selectedId, isSec, focusTargetSelector, scrollSelectedRow) {
    if (!layout) return;
    const existingResizer = layout.querySelector(".drawer-resizer");
    if (existingResizer) existingResizer.remove();
    const existingDrawer = layout.querySelector("aside.detail-drawer");
    if (existingDrawer) existingDrawer.remove();
    updateLayoutRowSelection(layout, selectedId, isSec, scrollSelectedRow);
    if (drawerHtml) {
      layout.classList.add("has-detail");
      layout.insertAdjacentHTML("beforeend", renderDrawerResizerHtml() + drawerHtml);
      applyBusyState(true);
      requestNotifySize();
      scrollDetailDrawerIntoViewIfNarrow();
      if (focusTargetSelector) {
        const focusEl = layout.querySelector(focusTargetSelector);
        if (focusEl && !focusEl.disabled) {
          focusFindingsTargetSafely(focusEl);
        } else {
          const fallbackEl = layout.querySelector("aside.detail-drawer #detail-close-btn") ||
            layout.querySelector("aside.detail-drawer .drawer-header button") ||
            layout.querySelector("aside.detail-drawer button");
          focusFindingsTargetSafely(fallbackEl);
        }
      }
    } else {
      layout.classList.remove("has-detail");
      requestNotifySize();
    }
  }

  function closeFindingDrawerInPlace(returnFocusFid) {
    const fv = state.findingsView;
    const isSecMode = fv.kind === "secret_receipts" || String(returnFocusFid || fv.selectedId || "").startsWith("sec:");
    const resultsEl = document.getElementById("findings-results");
    fv.selectedId = null;
    fv._inspectedRecord = null;
    fv._focusDrawerPending = false;
    const vd = getVexDraftState();
    if (vd.scope === "drawer") vd.open = false;
    if (!resultsEl) return;
    const escId = returnFocusFid ? (typeof cssEsc === "function" ? cssEsc(returnFocusFid) : String(returnFocusFid)) : "";
    const layout = resultsEl.querySelector(".findings-layout");
    if (layout) {
      mountDetailDrawerInLayout(layout, "", null, isSecMode, null, false);
      if (escId) {
        const rowEl = layout.querySelector("tbody tr[data-fid='" + escId + "']");
        focusFindingsTargetSafely(rowEl);
      }
      return;
    }
    renderFindings();
    if (escId) {
      const rowEl = resultsEl.querySelector("tbody tr[data-fid='" + escId + "']");
      focusFindingsTargetSafely(rowEl);
    }
    applyBusyState(true);
    requestNotifySize();
  }

  function toggleFindingSelection(resultsEl, fid, opts) {
    const fv = state.findingsView;
    const data = state.tabData.scan;
    const nextId = fv.selectedId === fid ? null : fid;
    const focusDrawer = Boolean(opts && opts.focusDrawer && nextId);
    const activeKind = fv.kind === "secret_receipts" ? "secret_receipts" : "findings";
    const isSec = activeKind === "secret_receipts" || String(nextId || fid || "").startsWith("sec:");
    const layout = resultsEl.querySelector(".findings-layout");
    const vd = getVexDraftState();
    if (vd.scope === "drawer") vd.open = false;

    if (layout) {
      fv.selectedId = nextId;
      const items = fv._lastItems || [];
      const startIdx = fv._lastStartIdx || 0;
      let drawerHtml = "";
      if (nextId) {
        if (isSec) {
          const secEntry = findSecretReceiptEntryById(nextId);
          drawerHtml = secEntry ? renderSecretReceiptDetailDrawer(secEntry.record, data, secEntry.index, secEntry.sid) : "";
        } else {
          const rawFindings = data && Array.isArray(data.findings) ? data.findings : [];
          const selFinding =
            items.find((item, idx) => item && (item.id === nextId || findingRowKey(item, startIdx + idx) === nextId || ("__row_" + (startIdx + idx)) === nextId)) ||
            rawFindings.find((item) => item && (item.id === nextId || findingRowKey(item) === nextId)) ||
            (fv.checkedRecords instanceof Map ? fv.checkedRecords.get(nextId) : null) ||
            ((fv._inspectedRecord && (fv._inspectedRecord.id === nextId || findingRowKey(fv._inspectedRecord) === nextId)) ? fv._inspectedRecord : null);
          fv._inspectedRecord = selFinding || null;
          drawerHtml = selFinding
            ? renderFindingDetailDrawer(selFinding, data, nextId)
            : (data && !data.truncated && !data.summary_only ? renderResolvedDrawer(nextId) : "");
        }
      } else {
        fv._inspectedRecord = null;
      }
      const focusSel = focusDrawer
        ? "aside.detail-drawer #detail-close-btn"
        : "";
      mountDetailDrawerInLayout(layout, drawerHtml, nextId, isSec, focusSel, false);
      return;
    }
    fv.selectedId = nextId;
    fv._focusDrawerPending = focusDrawer;
    renderFindings();
    applyBusyState(true);
    requestNotifySize();
    if (fv.selectedId) scrollDetailDrawerIntoViewIfNarrow();
  }

  function stepFindingDrawer(dir) {
    if (state.activeTab !== "findings") return false;
    const resultsEl = document.getElementById("findings-results");
    if (!resultsEl) return false;
    const fv = state.findingsView;
    const data = state.tabData.scan;
    const step = Number(dir) < 0 ? -1 : 1;
    const nav = getDrawerNavState();
    const items = nav.items || [];
    if (!items.length) return false;
    const nextIdx = nav.curIdx >= 0
      ? (nav.curIdx + step)
      : (step > 0 ? 0 : items.length - 1);
    if (nextIdx < 0 || nextIdx >= items.length) {
      if (typeof announceSr === "function") {
        announceSr(step < 0 ? "Already at first item on page" : "Already at last item on page");
      }
      return false;
    }
    const targetItem = items[nextIdx];
    const absIdx = (nav.startIdx || 0) + nextIdx;
    const nextFid = getDrawerItemFid(targetItem, absIdx, nav.isSec);
    if (!nextFid) return false;

    const vd = getVexDraftState();
    if (vd.scope === "drawer") vd.open = false;
    fv.selectedId = nextFid;
    fv._inspectedRecord = nav.isSec ? null : targetItem;

    const activeInStepBtn = document.activeElement && resultsEl.contains(document.activeElement)
      ? document.activeElement.closest(".fv-drawer-step-btn")
      : null;
    const preserveStepSel = activeInStepBtn
      ? (step < 0 ? "aside.detail-drawer #fv-drawer-prev-btn" : "aside.detail-drawer #fv-drawer-next-btn")
      : "";

    const drawerHtml = nav.isSec
      ? renderSecretReceiptDetailDrawer(targetItem, data, absIdx, nextFid)
      : renderFindingDetailDrawer(targetItem, data, nextFid);
    const layout = resultsEl.querySelector(".findings-layout");
    if (layout) {
      mountDetailDrawerInLayout(layout, drawerHtml, nextFid, nav.isSec, preserveStepSel, true);
    } else {
      fv._focusDrawerPending = Boolean(preserveStepSel);
      renderFindings();
      applyBusyState(true);
      requestNotifySize();
    }
    if (typeof announceSr === "function") {
      const title = nav.isSec
        ? (targetItem.key_name || targetItem.secret_label || basenamePath(targetItem.path || targetItem.file || "Secret"))
        : (targetItem.rule_id || targetItem.title || shortId(targetItem.id) || "Finding");
      announceSr("Inspecting " + (nextIdx + 1) + " of " + items.length + ": " + title);
    }
    return true;
  }

  function refreshDrawerInPlace(resultsEl, f, scrollToVex, explicitIdx, explicitSid) {
    const layout = resultsEl && resultsEl.querySelector(".findings-layout");
    if (!layout || !f) return;
    const existing = layout.querySelector("aside.detail-drawer");
    if (!existing) return;
    ensureLayoutResizerBeforeDrawer(layout);
    const fv = state.findingsView;
    const isSec = fv.kind === "secret_receipts" || String(fv.selectedId || "").startsWith("sec:");
    const drawerSnap = captureFocusAndScroll(existing);
    if (isSec) {
      const entry = explicitSid
        ? { record: f, index: explicitIdx, sid: explicitSid }
        : findSecretReceiptEntryById(fv.selectedId || secretReceiptStableId(f, explicitIdx));
      const useIdx = explicitIdx != null ? explicitIdx : (entry ? entry.index : undefined);
      const useSid = explicitSid || (entry ? entry.sid : "");
      const freshHtml = renderSecretReceiptDetailDrawer(f, state.tabData.scan, useIdx, useSid);
      const tmp = document.createElement("template");
      tmp.innerHTML = freshHtml;
      const freshDrawer = tmp.content && tmp.content.firstElementChild;
      const prevBody = existing.querySelector(".drawer-body");
      const prevTop = prevBody ? prevBody.scrollTop : 0;
      if (freshDrawer && prevBody) {
        const curHdr = existing.querySelector(".drawer-header");
        const newHdr = freshDrawer.querySelector(".drawer-header");
        const newBody = freshDrawer.querySelector(".drawer-body");
        const curActs = existing.querySelector(".drawer-actions-sticky");
        const newActs = freshDrawer.querySelector(".drawer-actions-sticky");
        if (curHdr && newHdr) curHdr.innerHTML = newHdr.innerHTML;
        if (newBody) prevBody.innerHTML = newBody.innerHTML;
        if (curActs && newActs) curActs.innerHTML = newActs.innerHTML;
        if (prevTop) prevBody.scrollTop = prevTop;
        restoreFocusAndScroll(existing, drawerSnap);
      } else {
        existing.outerHTML = freshHtml;
        const nextDrawer = layout.querySelector("aside.detail-drawer");
        if (nextDrawer) {
          const nb = nextDrawer.querySelector(".drawer-body");
          if (nb && prevTop) nb.scrollTop = prevTop;
          restoreFocusAndScroll(nextDrawer, drawerSnap);
        }
      }
      applyBusyState(true);
      requestNotifySize();
      return;
    }
    const useFid = explicitSid || fv.selectedId || findingRowKey(f, explicitIdx);
    const freshHtml = renderFindingDetailDrawer(f, state.tabData.scan, useFid);
    const tmp = document.createElement("template");
    tmp.innerHTML = freshHtml;
    const freshDrawer = tmp.content && tmp.content.firstElementChild;
    const prevBody = existing.querySelector(".drawer-body");
    const prevTop = prevBody ? prevBody.scrollTop : 0;
    if (freshDrawer && prevBody) {
      const curHdr = existing.querySelector(".drawer-header");
      const newHdr = freshDrawer.querySelector(".drawer-header");
      const newBody = freshDrawer.querySelector(".drawer-body");
      const curActs = existing.querySelector(".drawer-actions-sticky");
      const newActs = freshDrawer.querySelector(".drawer-actions-sticky");
      if (curHdr && newHdr) curHdr.innerHTML = newHdr.innerHTML;
      if (newBody) prevBody.innerHTML = newBody.innerHTML;
      if (curActs && newActs) {
        curActs.innerHTML = newActs.innerHTML;
      } else if (!curActs && newActs) {
        existing.appendChild(newActs);
      } else if (curActs && !newActs) {
        curActs.remove();
      }
      if (scrollToVex) {
        const vexBox = prevBody.querySelector("#fv-vex-box-drawer, .vex-box");
        if (vexBox && typeof vexBox.scrollIntoView === "function") {
          vexBox.scrollIntoView({ block: "nearest" });
        }
        const firstVexCtrl = prevBody.querySelector("#fv-vex-box-drawer .fv-vex-fmt-btn, .vex-box .fv-vex-fmt-btn, .vex-box select, .vex-box button");
        focusFindingsTargetSafely(firstVexCtrl);
      } else {
        if (prevTop) prevBody.scrollTop = prevTop;
        restoreFocusAndScroll(existing, drawerSnap);
      }
    } else {
      existing.outerHTML = freshHtml;
      const nextDrawer = layout.querySelector("aside.detail-drawer");
      if (nextDrawer) {
        const nb = nextDrawer.querySelector(".drawer-body");
        if (nb && prevTop) nb.scrollTop = prevTop;
        restoreFocusAndScroll(nextDrawer, drawerSnap);
      }
    }
    applyBusyState(true);
    requestNotifySize();
  }

  function runFindingsEmptyTool(toolName) {
    const inp = document.getElementById("project-input");
    const typed = inp ? inp.value.trim() : "";
    const proj = typed || state.projectPath || (state.tabData.scan && state.tabData.scan.project) || "";
    if (state.hostCapabilities && state.hostCapabilities.serverTools) {
      if (!proj) {
        showBanner("Enter a target project directory path first.", "warning");
        focusFindingsTargetSafely(inp);
        return;
      }
      runProjectTool(toolName, proj, state.stateDir, {});
      return;
    }
    if (state.hostCapabilities && state.hostCapabilities.message) {
      const label = toolName === "appsec_gate" ? "policy gate evaluation" : "AppSec security scan";
      sendAiMessage("Run an " + label + " (" + toolName + ") on " + (proj || "the current workspace") + " and inspect the results.", { newThread: true });
    }
  }

  async function toggleSecretReceiptPin(r, resultsEl, explicitIdx, explicitSid) {
    if (!r) return;
    const fv = state.findingsView;
    const entry = explicitSid
      ? { record: r, index: explicitIdx, sid: explicitSid }
      : findSecretReceiptEntryById(fv.selectedId || secretReceiptStableId(r, explicitIdx));
    const sid = explicitSid || (entry && entry.sid) || secretReceiptStableId(r, explicitIdx);
    const useIdx = explicitIdx != null ? explicitIdx : (entry ? entry.index : undefined);
    const key = sid ? ("secret:" + sid) : "";
    if (!key) return;
    if (isPinnedKey(key)) {
      state.pinnedContext = (state.pinnedContext || []).filter((it) => it && it.key !== key);
      await syncPinnedModelContext();
      showToast("Unpinned secret receipt from context", "info");
    } else {
      state.pinnedContext.push({
        key,
        kind: "secret_receipt",
        label: r.key_name || r.secret_label || basenamePath(r.path || r.file || "Secret"),
        text: buildSecretReceiptAiPrompt([r])
      });
      await syncPinnedModelContext();
      showToast("Pinned secret receipt to context", "success");
    }
    refreshDrawerInPlace(resultsEl, r, false, useIdx, sid);
  }

  function wireFindingsTabDelegation(el) {
    if (!el || el.dataset.fvTabWired === "1") return;
    el.dataset.fvTabWired = "1";
    el.addEventListener("click", (ev) => {
      const target = ev.target;
      if (!target || !target.closest) return;
      if (target.closest("#fv-empty-run-scan-btn")) {
        runFindingsEmptyTool("appsec_scan");
        return;
      }
      if (target.closest("#fv-empty-run-gate-btn")) {
        runFindingsEmptyTool("appsec_gate");
        return;
      }
      if (target.closest("#fv-empty-overview-btn")) {
        selectTab("overview");
        return;
      }
      if (target.closest("#fv-empty-open-secrets-btn") || target.closest("#fv-empty-back-findings-btn")) {
        const toSec = Boolean(target.closest("#fv-empty-open-secrets-btn"));
        const fv = state.findingsView;
        fv.kind = toSec ? "secret_receipts" : "findings";
        fv._userPickedKind = true;
        fv.selectedId = null;
        fv.pageResult = null;
        fv.offset = 0;
        const curData = state.tabData.scan;
        const inlineSecLen = (curData && curData.secret_audit && Array.isArray(curData.secret_audit.receipts)) ? curData.secret_audit.receipts.length : 0;
        const secCount = (curData && curData.secret_audit && curData.secret_audit.receipts_count != null)
          ? Number(curData.secret_audit.receipts_count)
          : (curData && curData.receipts_count != null ? Number(curData.receipts_count) : inlineSecLen);
        if (state.hostCapabilities.serverTools && curData && (curData.truncated || curData.ui_page_available || (toSec && inlineSecLen < secCount))) {
          fetchFindingsPage(0);
        } else {
          renderFindings();
          applyBusyState(true);
          requestNotifySize();
        }
      }
    });
  }

  function wireFindingsResultDelegation(resultsEl) {
    if (!resultsEl || resultsEl.dataset.wired === "true") return;
    resultsEl.dataset.wired = "true";
    const fv = state.findingsView;

    const getVexTargetItems = (scopeHint) => {
      const vd = getVexDraftState();
      const scope = scopeHint || vd.scope;
      if (scope === "batch") return collectCheckedFindings();
      if (fv.selectedId) {
        const found = resolveFindingByAnyId(fv.selectedId);
        if (found) return [found];
      }
      return vd.items || [];
    };

    const refreshActiveVexHost = (scopeHint) => {
      const vd = getVexDraftState();
      const scope = scopeHint || vd.scope;
      if (scope === "batch") {
        syncFindingsBatchBar();
        applyBusyState(true);
        requestNotifySize();
        return;
      }
      const f = fv.selectedId ? resolveFindingByAnyId(fv.selectedId) : (vd.items && vd.items[0]);
      if (f) refreshDrawerInPlace(resultsEl, f, false, undefined, fv.selectedId);
    };

    const handleResultsOrBatchClick = (ev) => {
      const target = ev.target;
      if (!target || !target.closest) return;
      const data = state.tabData.scan;

      if (target.closest("#findings-prev-btn")) {
        const usePage = fv.pageResult && fv.pageResult.cached;
        const curOff = usePage ? (fv.pageResult.offset || 0) : fv.offset;
        const curLim = (usePage && Number(fv.pageResult.limit) > 0) ? Number(fv.pageResult.limit) : Math.max(1, Number(fv.limit || 50));
        const nextOff = Math.max(0, curOff - curLim);
        if (fv.pageResult && state.hostCapabilities.serverTools) fetchFindingsPage(nextOff);
        else { fv.offset = nextOff; renderFindings(); applyBusyState(true); requestNotifySize(); }
        return;
      }

      if (target.closest("#findings-next-btn")) {
        const isSecMode = fv.kind === "secret_receipts";
        const pageKind = isSecMode ? "secret_receipts" : "findings";
        const usePage = fv.pageResult && fv.pageResult.cached && (fv.pageResult.kind || "findings") === pageKind;
        const curOff = usePage ? (fv.pageResult.offset || 0) : fv.offset;
        const rawItemsLen = usePage && Array.isArray(fv.pageResult.items)
          ? fv.pageResult.items.length
          : (Array.isArray(fv._lastItems) ? fv._lastItems.length : 0);
        const retVal = usePage && fv.pageResult.returned != null ? Number(fv.pageResult.returned) : NaN;
        const receipts = (data && data.secret_audit && Array.isArray(data.secret_audit.receipts)) ? data.secret_audit.receipts : [];
        const receiptsCount = (data && data.secret_audit && data.secret_audit.receipts_count != null)
          ? Number(data.secret_audit.receipts_count)
          : (data && data.receipts_count != null ? Number(data.receipts_count) : receipts.length);
        const hasServerBacking = Boolean(
          state.hostCapabilities.serverTools &&
          (fv.pageResult || (data && (data.truncated || data.ui_page_available || (isSecMode && receipts.length < receiptsCount))))
        );
        let step;
        if (usePage) {
          step = Number.isFinite(retVal) && retVal > 0
            ? retVal
            : (rawItemsLen > 0 ? rawItemsLen : Math.max(1, Number(fv.limit || 50)));
        } else if (hasServerBacking) {
          step = rawItemsLen;
        } else {
          step = Math.max(1, Number(fv.limit || 50));
        }
        const nextOff = curOff + step;
        if (hasServerBacking) {
          fetchFindingsPage(nextOff);
        } else {
          fv.offset = nextOff;
          renderFindings();
          applyBusyState(true);
          requestNotifySize();
        }
        return;
      }

      if (target.closest("#detail-close-btn")) {
        closeFindingDrawerInPlace(fv.selectedId);
        return;
      }

      const stepBtn = target.closest(".fv-drawer-step-btn");
      if (stepBtn) {
        const dir = Number(stepBtn.getAttribute("data-dir") || 1);
        stepFindingDrawer(dir);
        return;
      }

      const sortBtn = target.closest(".th-sort-btn");
      if (sortBtn) {
        const sortKey = sortBtn.getAttribute("data-sort-key") || "";
        if (!sortKey) return;
        const isSecMode = fv.kind === "secret_receipts";
        const defaultDir = (sortKey === "severity" || sortKey === "risk" || sortKey === "git") ? "desc" : "asc";
        const sortObj = ensureFindingsSortState(isSecMode);
        toggleSortState(sortObj, sortKey, defaultDir);
        clearIndexRowSelections(isSecMode);
        fv._pendingSortFocusKey = sortKey;
        const data = state.tabData.scan;
        const pageKind = isSecMode ? "secret_receipts" : "findings";
        const usePageResult = fv.pageResult && fv.pageResult.cached && (fv.pageResult.kind || "findings") === pageKind;
        const rawReceipts = (data && data.secret_audit && Array.isArray(data.secret_audit.receipts)) ? data.secret_audit.receipts : [];
        const rawReceiptsTotal = (data && data.secret_audit && data.secret_audit.receipts_count != null)
          ? Number(data.secret_audit.receipts_count)
          : (data && data.receipts_count != null ? Number(data.receipts_count) : rawReceipts.length);
        const needsServerSort = usePageResult
          ? Boolean(fv.pageResult.has_more || (fv.pageResult.offset || 0) > 0)
          : Boolean(data && (isSecMode ? (data.summary_only || data.ui_page_available || rawReceipts.length < rawReceiptsTotal) : (data.truncated || data.ui_page_available || data.summary_only)));
        if (needsServerSort && state.hostCapabilities && state.hostCapabilities.serverTools && state._pageSupportsSort !== false) {
          fetchFindingsPage(0);
          return;
        }
        fv.offset = 0;
        renderFindings();
        applyBusyState(true);
        requestNotifySize();
        return;
      }

      if (target.closest(".fv-triage-reset-btn")) {
        resetFindingsFilters();
        return;
      }

      const copyBtn = target.closest(".fv-copy-id-btn, .fv-copy-loc-btn");
      if (copyBtn) {
        const val = copyBtn.getAttribute("data-copy-val") || "";
        const lbl = copyBtn.getAttribute("data-copy-label") || (copyBtn.classList.contains("fv-copy-loc-btn") ? "Location" : "Value");
        closeOpenMenus(null);
        if (val) copyTextWithFallback(val, lbl, copyBtn);
        return;
      }

      const cwJumpBtn = target.closest(".fv-crosswalk-jump");
      if (cwJumpBtn) {
        const tag = cwJumpBtn.getAttribute("data-tag") || "";
        if (tag) jumpToCrosswalkTag(tag);
        return;
      }

      const secAiBtn = target.closest(".fv-sec-ai-btn");
      if (secAiBtn) {
        const sid = secAiBtn.getAttribute("data-id") || fv.selectedId || "";
        const rec = findSecretReceiptById(sid);
        closeOpenMenus(null);
        if (rec) sendAiMessage(buildSecretReceiptAiPrompt([rec]));
        return;
      }

      const secPinBtn = target.closest(".fv-sec-pin-btn");
      if (secPinBtn) {
        const sid = secPinBtn.getAttribute("data-id") || fv.selectedId || "";
        const secEntry = findSecretReceiptEntryById(sid);
        closeOpenMenus(null);
        if (secEntry && secEntry.record) toggleSecretReceiptPin(secEntry.record, resultsEl, secEntry.index, secEntry.sid);
        return;
      }

      const tagsBtn = target.closest(".fv-tags-toggle-btn");
      if (tagsBtn) {
        const fid = tagsBtn.getAttribute("data-id") || tagsBtn.getAttribute("data-fid") || fv.selectedId || "";
        fv._tagsExpandedFor = fv._tagsExpandedFor === fid ? "" : fid;
        const f = resolveFindingByAnyId(fid) || (fv.selectedId ? resolveFindingByAnyId(fv.selectedId) : null);
        if (f) refreshDrawerInPlace(resultsEl, f, false, undefined, fv.selectedId || fid);
        return;
      }

      const tagJump = target.closest(".fv-tag-jump");
      if (tagJump) {
        const tag = tagJump.getAttribute("data-tag") || "";
        if (!tag) return;
        fv.search = tag;
        fv.offset = 0;
        clearActivePresetMarker();
        const searchEl = document.getElementById("findings-search");
        if (searchEl) searchEl.value = tag;
        syncFindingsClearLink();
        applyFindingsFilter();
        return;
      }

      const vexDraftBtn = target.closest(".fv-vex-draft-btn");
      if (vexDraftBtn) {
        closeOpenMenus(null);
        const fid = vexDraftBtn.getAttribute("data-id") || fv.selectedId || "";
        const f = resolveFindingByAnyId(fid);
        if (!f) return;
        const vd = getVexDraftState();
        vd.open = true;
        vd.scope = "drawer";
        vd.items = [f];
        syncFindingsBatchBar();
        refreshDrawerInPlace(resultsEl, f, true, undefined, fv.selectedId || fid);
        return;
      }

      const vexFmtBtn = target.closest(".fv-vex-fmt-btn");
      if (vexFmtBtn) {
        const fmt = vexFmtBtn.getAttribute("data-fmt") || "openvex";
        const box = vexFmtBtn.closest(".vex-box");
        const scopeHint = vexFmtBtn.getAttribute("data-vex-scope") || (box && box.getAttribute("data-vex-scope")) || "";
        const vd = getVexDraftState();
        if (scopeHint) vd.scope = scopeHint;
        vd.format = fmt;
        refreshActiveVexHost(scopeHint);
        return;
      }

      const vexCloseBtn = target.closest(".fv-vex-close-btn");
      if (vexCloseBtn) {
        const box = vexCloseBtn.closest(".vex-box");
        const scopeHint = vexCloseBtn.getAttribute("data-vex-scope") || (box && box.getAttribute("data-vex-scope")) || "";
        getVexDraftState().open = false;
        refreshActiveVexHost(scopeHint);
        return;
      }

      const vexCopyBtn = target.closest(".fv-vex-copy-btn");
      if (vexCopyBtn) {
        const box = vexCopyBtn.closest(".vex-box");
        const scopeHint = vexCopyBtn.getAttribute("data-vex-scope") || (box && box.getAttribute("data-vex-scope")) || "";
        const vd = getVexDraftState();
        const items = getVexTargetItems(scopeHint);
        const jsonStr = buildVexDraftJson(items, vd.format, vd.justification);
        copyTextWithFallback(jsonStr, vd.format === "cdx" ? "CycloneDX VEX JSON" : "OpenVEX JSON", vexCopyBtn);
        return;
      }

      const vexAiBtn = target.closest(".fv-vex-ai-btn");
      if (vexAiBtn) {
        const box = vexAiBtn.closest(".vex-box");
        const scopeHint = vexAiBtn.getAttribute("data-vex-scope") || (box && box.getAttribute("data-vex-scope")) || "";
        const vd = getVexDraftState();
        const items = getVexTargetItems(scopeHint);
        const jsonStr = buildVexDraftJson(items, vd.format, vd.justification);
        sendAiMessage(buildVexFourEyesPrompt(items, vd.format, vd.justification, jsonStr));
        return;
      }

      const skillBtn = target.closest(".fv-skill-btn");
      if (skillBtn) {
        closeOpenMenus(null);
        const fid = skillBtn.getAttribute("data-id") || fv.selectedId || "";
        const skillName = skillBtn.getAttribute("data-skill") || "";
        const f = resolveFindingByAnyId(fid) || (fv.selectedId ? resolveFindingByAnyId(fv.selectedId) : null);
        if (f && skillName) sendAiMessage(buildCompanionSkillPrompt(skillName, f));
        return;
      }

      const detailBtn = target.closest(".row-detail-btn");
      if (detailBtn) {
        const fid = detailBtn.getAttribute("data-fid") || null;
        closeOpenMenus(null);
        if (fid) toggleFindingSelection(resultsEl, fid, { focusDrawer: true });
        return;
      }

      const openFileBtn = target.closest(".open-file-btn");
      if (openFileBtn) {
        const rel = openFileBtn.getAttribute("data-file") || "";
        closeOpenMenus(null);
        openFileInAuxPane(rel, data, openFileBtn);
        return;
      }

      const remBtn = target.closest(".rem-btn");
      if (remBtn) {
        const fid = remBtn.getAttribute("data-id");
        closeOpenMenus(null);
        remediateFinding(fid, data);
        return;
      }

      const viewRemBtn = target.closest(".fv-view-rem-btn");
      if (viewRemBtn) {
        const fid = viewRemBtn.getAttribute("data-id") || "";
        const cached = fid && state.remediationByFindingId ? state.remediationByFindingId[fid] : null;
        if (cached) {
          state.tabData.remediation = cached;
          state.remediationView.activeKey = fid;
          selectTab("remediation");
          renderRemediation();
          applyBusyState(true);
          requestNotifySize();
        }
        return;
      }

      const verifyBtn = target.closest(".fv-verify-btn");
      if (verifyBtn) {
        closeOpenMenus(null);
        verifyFixInWorkspace({
          findingId: verifyBtn.getAttribute("data-id") || "",
          ruleId: verifyBtn.getAttribute("data-rule") || "",
          file: verifyBtn.getAttribute("data-file") || "",
          target: "work"
        });
        return;
      }

      const aiBtn = target.closest(".fv-ai-explain-btn, .fv-ai-fix-btn");
      if (aiBtn) {
        const fid = aiBtn.getAttribute("data-id") || fv.selectedId || "";
        closeOpenMenus(null);
        const f = resolveFindingByAnyId(fid);
        if (!f) return;
        const mode = aiBtn.classList.contains("fv-ai-explain-btn") ? "explain" : "fix";
        sendAiMessage(buildFindingAiPrompt(mode, f));
        return;
      }

      const ctxBtn = target.closest(".ctx-btn");
      if (ctxBtn) {
        const fid = ctxBtn.getAttribute("data-id") || "";
        const rule = ctxBtn.getAttribute("data-rule") || "";
        const loc = ctxBtn.getAttribute("data-loc") || "";
        closeOpenMenus(null);
        attachFindingContext(fid, rule, loc, resolveFindingByAnyId(fid));
        return;
      }

      const row = target.closest("tr.clickable-row");
      if (row && resultsEl.contains(row) && !shouldIgnoreRowClick(ev)) {
        const fid = row.getAttribute("data-fid");
        if (fid) {
          toggleFindingSelection(resultsEl, fid);
          return;
        }
        const fileRel = row.getAttribute("data-file");
        if (fileRel) {
          openFileInAuxPane(fileRel, data);
        }
      }
    };

    resultsEl.addEventListener("click", handleResultsOrBatchClick);

    const toolbarEl = document.getElementById("findings-toolbar");
    if (toolbarEl && toolbarEl.dataset.vexDelegated !== "true") {
      toolbarEl.dataset.vexDelegated = "true";
      toolbarEl.addEventListener("click", (ev) => {
        if (ev.target && ev.target.closest && ev.target.closest("#findings-batch-vex-panel")) {
          handleResultsOrBatchClick(ev);
        }
      });
      toolbarEl.addEventListener("change", (ev) => {
        const sel = ev.target && ev.target.closest && ev.target.closest("#findings-batch-vex-panel .fv-vex-just-sel, #findings-batch-vex-panel #fv-vex-just-sel-batch");
        if (sel) {
          const vd = getVexDraftState();
          vd.scope = "batch";
          vd.justification = sel.value;
          refreshActiveVexHost("batch");
        }
      });
    }

    resultsEl.addEventListener("change", (ev) => {
      const target = ev.target;
      if (!target) return;
      const items = fv._lastItems || [];
      const startIdx = fv._lastStartIdx || 0;
      const data = state.tabData.scan;

      if (target.id === "findings-page-size") {
        const nextLimit = Math.max(25, Math.min(200, Number(target.value || 50)));
        fv.limit = nextLimit;
        fv.offset = 0;
        const isSecMode = fv.kind === "secret_receipts";
        const receipts = (data && data.secret_audit && Array.isArray(data.secret_audit.receipts)) ? data.secret_audit.receipts : [];
        const receiptsCount = (data && data.secret_audit && data.secret_audit.receipts_count != null)
          ? Number(data.secret_audit.receipts_count)
          : (data && data.receipts_count != null ? Number(data.receipts_count) : receipts.length);
        if (state.hostCapabilities.serverTools && (fv.pageResult || (data && (data.truncated || data.ui_page_available || (isSecMode && receipts.length < receiptsCount))))) {
          fetchFindingsPage(0, nextLimit);
        } else {
          renderFindings();
          applyBusyState(true);
          requestNotifySize();
        }
        return;
      }

      if (target.id === "fv-select-all" || target.id === "fv-mobile-select-all" || (target.classList && target.classList.contains("fv-select-all-cb"))) {
        const checked = Boolean(target.checked);
        const isSecMode = fv.kind === "secret_receipts";
        if (isSecMode) {
          if (!(fv.checkedSecretIds instanceof Set)) fv.checkedSecretIds = new Set();
          if (!(fv.checkedSecretRecords instanceof Map)) fv.checkedSecretRecords = new Map();
          const secMap = new Map(items.map((it, idx) => [secretReceiptStableId(it, startIdx + idx), it]));
          for (const cb of resultsEl.querySelectorAll("input.fv-sec-row-check")) {
            cb.checked = checked;
            const sid = cb.getAttribute("data-fid");
            if (sid) {
              if (checked) {
                fv.checkedSecretIds.add(sid);
                const rec = secMap.get(sid) || findSecretReceiptById(sid);
                if (rec) fv.checkedSecretRecords.set(sid, rec);
              } else {
                fv.checkedSecretIds.delete(sid);
                fv.checkedSecretRecords.delete(sid);
              }
            }
          }
        } else {
          if (!(fv.checkedRecords instanceof Map)) fv.checkedRecords = new Map();
          const findMap = new Map(items.map((it, idx) => [findingRowKey(it, startIdx + idx), it]));
          for (const cb of resultsEl.querySelectorAll("input.fv-row-check:not(.fv-sec-row-check)")) {
            cb.checked = checked;
            const id = cb.getAttribute("data-fid");
            if (id) {
              if (checked) {
                fv.checkedIds.add(id);
                const rec = findMap.get(id);
                if (rec) fv.checkedRecords.set(id, rec);
              } else {
                fv.checkedIds.delete(id);
                fv.checkedRecords.delete(id);
              }
            }
          }
        }
        syncFindingsSelectAllCheckboxes(resultsEl, isSecMode);
        syncFindingsBatchBar();
        requestNotifySize();
        return;
      }

      if (target.classList && target.classList.contains("fv-sec-row-check")) {
        if (!(fv.checkedSecretIds instanceof Set)) fv.checkedSecretIds = new Set();
        if (!(fv.checkedSecretRecords instanceof Map)) fv.checkedSecretRecords = new Map();
        const sid = target.getAttribute("data-fid");
        if (sid) {
          if (target.checked) {
            fv.checkedSecretIds.add(sid);
            const rec = items.find((it, idx) => secretReceiptStableId(it, startIdx + idx) === sid) || findSecretReceiptById(sid);
            if (rec) fv.checkedSecretRecords.set(sid, rec);
          } else {
            fv.checkedSecretIds.delete(sid);
            fv.checkedSecretRecords.delete(sid);
          }
        }
        syncFindingsSelectAllCheckboxes(resultsEl, true);
        syncFindingsBatchBar();
        requestNotifySize();
        return;
      }

      if (target.classList && target.classList.contains("fv-row-check")) {
        if (!(fv.checkedRecords instanceof Map)) fv.checkedRecords = new Map();
        const id = target.getAttribute("data-fid");
        if (id) {
          if (target.checked) {
            fv.checkedIds.add(id);
            const rec = items.find((it, idx) => findingRowKey(it, startIdx + idx) === id);
            if (rec) fv.checkedRecords.set(id, rec);
          } else {
            fv.checkedIds.delete(id);
            fv.checkedRecords.delete(id);
          }
        }
        syncFindingsSelectAllCheckboxes(resultsEl, false);
        syncFindingsBatchBar();
        requestNotifySize();
        return;
      }

      if (target.id === "fv-vex-just-sel-drawer" || (target.classList && target.classList.contains("fv-vex-just-sel"))) {
        const box = target.closest ? target.closest(".vex-box") : null;
        const scopeHint = target.getAttribute("data-vex-scope") || (box && box.getAttribute("data-vex-scope")) || "drawer";
        const vd = getVexDraftState();
        vd.scope = scopeHint;
        vd.justification = target.value;
        refreshActiveVexHost(scopeHint);
      }
    });

    resultsEl.addEventListener("pointerdown", (ev) => {
      const resizer = ev.target && ev.target.closest ? ev.target.closest(".drawer-resizer") : null;
      if (!resizer || (ev.button != null && ev.button !== 0)) return;
      ev.preventDefault();
      const layout = resultsEl.querySelector(".findings-layout");
      const drawerEl = layout ? layout.querySelector("aside.detail-drawer") : null;
      const startX = Number(ev.clientX || 0);
      const curW = (state.uiPrefs && Number.isFinite(Number(state.uiPrefs.drawerWidth)))
        ? Number(state.uiPrefs.drawerWidth)
        : (drawerEl && typeof drawerEl.getBoundingClientRect === "function" ? drawerEl.getBoundingClientRect().width : 400);
      const startW = Math.max(340, Math.min(640, Math.round(curW || 400)));
      resizer.classList.add("dragging");

      const applyWidth = (w) => {
        const clamped = Math.max(340, Math.min(640, Math.round(w)));
        if (typeof applyDrawerWidthPref === "function") applyDrawerWidthPref(clamped);
        resizer.setAttribute("aria-valuenow", String(clamped));
      };
      const onMove = (moveEv) => {
        const dx = Number(moveEv.clientX || 0) - startX;
        applyWidth(startW - dx);
      };
      const onEnd = () => {
        window.removeEventListener("pointermove", onMove);
        window.removeEventListener("pointerup", onEnd);
        window.removeEventListener("pointercancel", onEnd);
        resizer.classList.remove("dragging");
        if (typeof saveUiPrefs === "function") saveUiPrefs();
        requestNotifySize();
      };
      window.addEventListener("pointermove", onMove);
      window.addEventListener("pointerup", onEnd);
      window.addEventListener("pointercancel", onEnd);
    });

    resultsEl.addEventListener("keydown", (ev) => {
      const resizer = ev.target && ev.target.closest ? ev.target.closest(".drawer-resizer") : null;
      if (resizer) {
        const curW = (state.uiPrefs && Number.isFinite(Number(state.uiPrefs.drawerWidth))) ? Number(state.uiPrefs.drawerWidth) : 400;
        let nextW = null;
        if (ev.key === "ArrowLeft") nextW = curW + 24;
        else if (ev.key === "ArrowRight") nextW = curW - 24;
        else if (ev.key === "Home") nextW = 340;
        else if (ev.key === "End") nextW = 640;
        else if (ev.key === "0") nextW = 400;
        if (nextW != null) {
          ev.preventDefault();
          const clamped = Math.max(340, Math.min(640, Math.round(nextW)));
          if (typeof applyDrawerWidthPref === "function") applyDrawerWidthPref(clamped);
          resizer.setAttribute("aria-valuenow", String(clamped));
          if (typeof saveUiPrefs === "function") saveUiPrefs();
          requestNotifySize();
        }
        return;
      }
      const row = ev.target;
      if (!row || !row.classList || !row.classList.contains("clickable-row")) return;
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        const fid = row.getAttribute("data-fid");
        if (fid) {
          toggleFindingSelection(resultsEl, fid, { focusDrawer: true });
          return;
        }
        const fileRel = row.getAttribute("data-file");
        if (fileRel) openFileInAuxPane(fileRel, state.tabData.scan);
      }
    });
  }

  function syncFindingsSelectAllCheckboxes(resultsEl, isSecMode) {
    if (!resultsEl) return;
    const rowSel = isSecMode ? "input.fv-sec-row-check" : "input.fv-row-check:not(.fv-sec-row-check)";
    const rows = Array.from(resultsEl.querySelectorAll(rowSel));
    const total = rows.length;
    let checkedCount = 0;
    for (const cb of rows) {
      if (cb.checked) checkedCount++;
    }
    const allChk = total > 0 && checkedCount === total;
    const someChk = checkedCount > 0 && checkedCount < total;
    for (const cb of resultsEl.querySelectorAll("#fv-select-all, #fv-mobile-select-all, input.fv-select-all-cb")) {
      cb.checked = allChk;
      cb.indeterminate = someChk;
    }
  }

  function renderFindingsLayoutPreservingDrawer(resultsEl, tableHtml, detailHtml, selectedRecord, isSecMode, selectedFid, selectedIdx) {
    if (!resultsEl) return;
    const layout = resultsEl.querySelector(".findings-layout");
    const tablePane = layout ? layout.querySelector(":scope > .fv-table-pane") : null;
    const existingDrawer = layout ? layout.querySelector(":scope > aside.detail-drawer") : null;
    const targetFid = selectedFid || "";
    const targetKind = isSecMode ? "secret_receipts" : (selectedRecord ? "findings" : "resolved");
    const sameDrawerOpen = Boolean(
      detailHtml &&
      layout &&
      tablePane &&
      existingDrawer &&
      targetFid &&
      existingDrawer.getAttribute("data-drawer-fid") === targetFid &&
      existingDrawer.getAttribute("data-drawer-kind") === targetKind
    );

    if (sameDrawerOpen) {
      const existingBody = existingDrawer.querySelector(".drawer-body");
      const prevBodyScroll = existingBody ? existingBody.scrollTop : 0;
      tablePane.innerHTML = tableHtml;
      layout.classList.add("has-detail");
      ensureLayoutResizerBeforeDrawer(layout);
      if (selectedRecord) {
        refreshDrawerInPlace(resultsEl, selectedRecord, false, selectedIdx, targetFid);
      } else {
        syncDrawerNavHeaderInPlace(existingDrawer, targetFid, isSecMode);
      }
      const nextBody = existingDrawer.querySelector(".drawer-body");
      if (nextBody && prevBodyScroll) nextBody.scrollTop = prevBodyScroll;
      syncFindingsSelectAllCheckboxes(resultsEl, isSecMode);
      return;
    }

    resultsEl.innerHTML =
      "<div class='findings-layout" + (detailHtml ? " has-detail" : "") + "'>" +
        "<div class='fv-table-pane min-w-0'>" + tableHtml + "</div>" +
        (detailHtml ? (renderDrawerResizerHtml() + detailHtml) : "") +
      "</div>";
    syncFindingsSelectAllCheckboxes(resultsEl, isSecMode);
  }

  function finalizeFindingsResultsRender(resultsEl, snap, restoreSortKey) {
    const fv = state.findingsView;
    if (snap && snap.focusMeta && snap.focusMeta.by === "fkey") {
      const escVal = typeof cssEsc === "function" ? cssEsc(snap.focusMeta.val) : String(snap.focusMeta.val);
      const match = resultsEl.querySelector("[data-focus-key='" + escVal + "']");
      const closedDet = match && match.closest ? match.closest("details:not([open])") : null;
      if (closedDet) {
        snap = Object.assign({}, snap, { focusMeta: { by: "fkey", val: "drawer-actions-summary" } });
      }
    }
    if (fv._focusDrawerPending && fv.selectedId) {
      fv._focusDrawerPending = false;
      restoreFocusAndScroll(resultsEl, Object.assign({}, snap || {}, { focusMeta: null }));
      const closeBtn = resultsEl.querySelector("aside.detail-drawer #detail-close-btn") ||
        resultsEl.querySelector("aside.detail-drawer .drawer-header button") ||
        resultsEl.querySelector("aside.detail-drawer button");
      focusFindingsTargetSafely(closeBtn);
    } else {
      restoreFocusAndScroll(resultsEl, snap);
      if (restoreSortKey && (!snap || !snap.focusMeta)) {
        const escSort = typeof cssEsc === "function" ? cssEsc(restoreSortKey) : String(restoreSortKey);
        focusFindingsTargetSafely(resultsEl.querySelector(".th-sort-btn[data-sort-key='" + escSort + "']"));
      }
    }
    applyBusyState(true);
  }

  function renderFindings() {
    const el = document.getElementById("tab-findings");
    if (!el) return;
    wireFindingsTabDelegation(el);
    const data = state.tabData.scan;
    const secAudit = data && data.secret_audit && typeof data.secret_audit === "object" ? data.secret_audit : null;
    const receipts = (secAudit && Array.isArray(secAudit.receipts)) ? secAudit.receipts.filter((r) => r && typeof r === "object") : [];
    const receiptsCount = (secAudit && secAudit.receipts_count != null)
      ? Number(secAudit.receipts_count)
      : (data && data.receipts_count != null ? Number(data.receipts_count) : receipts.length);
    const rawFindings = data && Array.isArray(data.findings) ? data.findings.filter((f) => f && typeof f === "object") : [];

    if (!data && !state.findingsView.pageResult) {
      if (state.isToolRunning) {
        el.innerHTML = renderSkeletonCard(6);
        return;
      }
      const canScanOrGate = Boolean((state.hostCapabilities && state.hostCapabilities.serverTools) || (state.hostCapabilities && state.hostCapabilities.message));
      el.innerHTML = "<div class='card'>" +
        "<div class='fw-600 mb-4'>No scan, SARIF, or gate findings loaded yet</div>" +
        "<div class='muted text-sm'>Run a security scan or policy gate evaluation to triage findings, EPSS/KEV signals, and redacted secret receipts.</div>" +
        "<div class='actions-row mt-8'>" +
          (canScanOrGate ? "<button type='button' id='fv-empty-run-scan-btn' class='cta busy-lock'>Run Scan</button>" : "") +
          (canScanOrGate ? "<button type='button' id='fv-empty-run-gate-btn' class='busy-lock'>Run Gate</button>" : "") +
          "<button type='button' id='fv-empty-overview-btn'>Go to Overview</button>" +
        "</div>" +
      "</div>";
      applyBusyState(state.inFlightCount > 0);
      return;
    }

    const hasStructuredScan = Boolean(
      data && typeof data === "object" && (
        Array.isArray(data.findings) ||
        Boolean(data.counts && typeof data.counts === "object" && Object.keys(data.counts).length) ||
        Boolean(data.severity_counts && typeof data.severity_counts === "object" && Object.keys(data.severity_counts).length) ||
        data.total_findings != null ||
        data.findings_count != null
      )
    );
    const isLegitBlockedGate = Boolean(
      data && typeof data === "object" && (
        data.blocked === true ||
        data.gate_passed === false ||
        data.decision ||
        (Array.isArray(data.violations) && data.violations.length)
      )
    );
    const isMalformedScan = Boolean(
      data && typeof data === "object" && !state.findingsView.pageResult && (
        (data.raw_output != null && !hasStructuredScan) ||
        (data.ok === false && !isLegitBlockedGate && (!hasStructuredScan || data.error != null))
      )
    );
    if (isMalformedScan) {
      const canScanOrGate = Boolean((state.hostCapabilities && state.hostCapabilities.serverTools) || (state.hostCapabilities && state.hostCapabilities.message));
      const errDetail = String(
        data.error ||
        data.message ||
        (data.raw_output != null ? data.raw_output : "Tool returned an error or unparsed output without structured findings.")
      ).trim();
      const snippet = errDetail.length > 500 ? (errDetail.slice(0, 500) + "\u2026") : errDetail;
      el.innerHTML = "<div class='card danger-border' id='fv-payload-error-card'>" +
        "<div class='card-title'><span>Scan / Gate Payload Error</span><span class='pill danger'>" + esc(data.raw_output != null ? "Malformed output" : "Failed") + "</span></div>" +
        "<div class='banner danger mb-4'>" + esc(snippet || "Execution failed without structured findings.") + "</div>" +
        "<div class='actions-row mt-8'>" +
          (canScanOrGate ? "<button type='button' id='fv-empty-run-scan-btn' class='cta busy-lock'>Re-run Scan</button>" : "") +
          (canScanOrGate ? "<button type='button' id='fv-empty-run-gate-btn' class='busy-lock'>Run Gate</button>" : "") +
          "<button type='button' id='fv-empty-overview-btn'>Go to Overview</button>" +
        "</div>" +
      "</div>";
      applyBusyState(state.inFlightCount > 0);
      return;
    }

    const fv = state.findingsView;
    if (!(fv.checkedIds instanceof Set)) fv.checkedIds = new Set();
    if (!(fv.checkedRecords instanceof Map)) fv.checkedRecords = new Map();
    if (!(fv.checkedSecretIds instanceof Set)) fv.checkedSecretIds = new Set();
    if (!(fv.checkedSecretRecords instanceof Map)) fv.checkedSecretRecords = new Map();
    if (!fv.triageFlags || typeof fv.triageFlags !== "object") {
      fv.triageFlags = { kev: false, sla_breached: false, regressed: false, vex: "all" };
    }
    const fTotal = (data && (data.total_findings != null ? data.total_findings : data.findings_count)) ?? rawFindings.length;
    if (!fv._userPickedKind && fv.kind === "findings" && fTotal === 0 && rawFindings.length === 0 && receiptsCount > 0 && !fv.pageResult && (!(data && data.summary_only) || receipts.length > 0)) {
      fv.kind = "secret_receipts";
    }

    const activeKind = fv.kind === "secret_receipts" ? "secret_receipts" : "findings";
    const hasGitTracked = receipts.some((r) => r && r.git_tracked);

    if (!el.querySelector("#findings-toolbar")) {
      el.innerHTML =
        "<div id='findings-trunc-banner'></div>" +
        "<div id='findings-toolbar'>" +
          "<div class='toolbar'>" +
            "<div id='findings-kind-bar' class='seg-group hidden'>" +
              "<button type='button' class='chip-btn fv-kind-btn' data-kind='findings'></button>" +
              "<button type='button' class='chip-btn fv-kind-btn' data-kind='secret_receipts'></button>" +
            "</div>" +
            "<label for='findings-search' class='sr-only'>Filter findings</label>" +
            "<input id='findings-search' type='text' class='toolbar-input-grow' placeholder='Search rule, file, CWE, ASVS...' />" +
            "<details id='findings-filters-menu' class='menu-dropdown'>" +
              "<summary class='menu-trigger' aria-haspopup='dialog' aria-expanded='false'>Filters <span id='findings-filter-badge' class='tab-count hidden'></span> \u25be</summary>" +
              "<div class='menu-popover filter-popover' role='dialog' aria-label='Findings Filters'>" +
                "<div class='popover-header'>" +
                  "<span>Filters</span>" +
                  "<button type='button' class='popover-close-btn' aria-label='Close filters'>\u00d7</button>" +
                "</div>" +
                "<label for='findings-sev' class='popover-field-label'>Severity</label>" +
                selectWrapHtml("findings-sev", "class='busy-lock' aria-label='Minimum severity'",
                  "<option value='all'>All Severities</option>" +
                  "<option value='critical'>Critical</option>" +
                  "<option value='high'>High+</option>" +
                  "<option value='medium'>Medium+</option>" +
                  "<option value='low'>Low+</option>"
                ) +
                "<label for='findings-vex' class='popover-field-label'>VEX Status</label>" +
                selectWrapHtml("findings-vex", "class='busy-lock' aria-label='VEX status filter'",
                  "<option value='all'>VEX: All</option>" +
                  "<option value='vex_only'>VEX Present</option>" +
                  "<option value='exclude_vex'>Unwaived Only</option>"
                ) +
                "<div class='popover-field-label'>Triage Flags</div>" +
                "<div class='seg-group'>" +
                  "<button type='button' class='chip-btn fv-triage-flag-btn busy-lock' data-flag='kev' aria-pressed='false'>KEV</button>" +
                  "<button type='button' class='chip-btn fv-triage-flag-btn busy-lock' data-flag='sla_breached' aria-pressed='false'>SLA Breached</button>" +
                  "<button type='button' class='chip-btn fv-triage-flag-btn busy-lock' data-flag='regressed' aria-pressed='false'>Regressed</button>" +
                "</div>" +
                "<div class='actions-row justify-end mt-4'>" +
                  "<button type='button' class='compact fv-triage-reset-btn busy-lock'>Reset Filters</button>" +
                "</div>" +
              "</div>" +
            "</details>" +
            "<details id='findings-presets-menu' class='menu-dropdown'>" +
              "<summary class='menu-trigger' aria-haspopup='dialog' aria-expanded='false'>Presets <span id='findings-preset-badge' class='tab-count hidden'>1</span> \u25be</summary>" +
              "<div class='menu-popover filter-popover' role='dialog' aria-label='Triage Presets'>" +
                "<div class='popover-header'>" +
                  "<span>Triage Presets</span>" +
                  "<button type='button' class='popover-close-btn' aria-label='Close presets'>\u00d7</button>" +
                "</div>" +
                "<div id='findings-presets-popover-body'></div>" +
              "</div>" +
            "</details>" +
            "<span id='findings-freshness'></span>" +
          "</div>" +
          "<div id='findings-active-filters' class='active-filters-bar hidden'></div>" +
          "<div id='findings-batch-bar' class='chip-bar hidden'></div>" +
          "<div id='findings-batch-vex-panel' class='mb-8 hidden'></div>" +
        "</div>" +
        "<div id='findings-results'></div>";
      wireFindingsToolbar();
      wireFindingsResultDelegation(document.getElementById("findings-results"));
    }

    const kindBar = document.getElementById("findings-kind-bar");
    if (kindBar) {
      const showSwitch = receiptsCount > 0 || activeKind === "secret_receipts";
      kindBar.classList.toggle("hidden", !showSwitch);
      const findBtn = kindBar.querySelector(".fv-kind-btn[data-kind='findings']");
      const secBtn = kindBar.querySelector(".fv-kind-btn[data-kind='secret_receipts']");
      if (findBtn) {
        findBtn.textContent = "Findings (" + fTotal + ")";
        findBtn.classList.toggle("active", activeKind === "findings");
      }
      if (secBtn) {
        secBtn.textContent = "Secret Receipts (" + receiptsCount + ")" + (hasGitTracked ? " \u26a0" : "");
        secBtn.classList.toggle("active", activeKind === "secret_receipts");
      }
    }

    const freshEl = document.getElementById("findings-freshness");
    if (freshEl) {
      const isFindingsStale = Boolean(state.staleTabs && (state.staleTabs.findings || state.staleTabs.scan));
      freshEl.innerHTML = renderFreshnessHtml("scan", "appsec_scan") +
        (isFindingsStale ? " <span class='stale-pill' title='Workspace changed since the last scan; re-run Scan to refresh'>Stale \u00b7 re-run scan</span>" : "");
    }

    const searchEl = document.getElementById("findings-search");
    if (searchEl) {
      searchEl.placeholder = activeKind === "secret_receipts"
        ? "Search receipt path or key name..."
        : "Search rule, file, CWE, ASVS... (/)";
    }

    syncFindingsToolbarControls();

    const isSecMode = activeKind === "secret_receipts";
    const activeSortObj = ensureFindingsSortState(isSecMode);
    const usePageResult = fv.pageResult && fv.pageResult.cached && (fv.pageResult.kind || "findings") === activeKind;
    const canServerPage = Boolean(state.hostCapabilities && state.hostCapabilities.serverTools);
    let items = [];
    let totalCount = 0;
    let filteredCount = 0;
    let startIdx = 0;
    let hasMore = false;
    const pageLimit = Math.max(1, Math.min(200, Number(fv.limit || 50)));

    if (usePageResult) {
      const pageItems = Array.isArray(fv.pageResult.items)
        ? fv.pageResult.items.filter((it) => it && typeof it === "object")
        : [];
      const filteredPageItems = activeKind === "findings"
        ? pageItems.filter((f) => findingMatchesTriageFilters(f, fv))
        : pageItems;
      const serverSortMeta = (fv.pageResult.filters && typeof fv.pageResult.filters === "object")
        ? fv.pageResult.filters
        : fv.pageResult;
      const serverSortKey = serverSortMeta.sort || fv.pageResult.sort || "";
      const serverSortDir = serverSortMeta.sort_dir || fv.pageResult.sort_dir || "";
      const serverAlreadySorted = Boolean(
        activeSortObj.key &&
        serverSortKey === activeSortObj.key &&
        (!serverSortDir || serverSortDir === (activeSortObj.dir || "")) &&
        fv.pageResult.sorted !== false
      );
      items = (activeSortObj.key && !serverAlreadySorted)
        ? sortItemsWithComparator(filteredPageItems, activeSortObj, isSecMode ? SECRET_SORT_COMPARATORS : FINDING_SORT_COMPARATORS)
        : filteredPageItems;
      totalCount = fv.pageResult.total != null ? fv.pageResult.total : pageItems.length;
      startIdx = fv.pageResult.offset || 0;
      hasMore = Boolean(fv.pageResult.has_more);
      const serverFilteredTotal = fv.pageResult.filtered_total != null ? fv.pageResult.filtered_total : pageItems.length;
      filteredCount = (hasMore || startIdx > 0 || filteredPageItems.length === pageItems.length)
        ? serverFilteredTotal
        : filteredPageItems.length;
    } else if (isSecMode) {
      const needle = fv.search.trim().toLowerCase();
      const filtered = receipts.filter((r) => {
        if (!r || typeof r !== "object") return false;
        if (!needle) return true;
        return ensureSearchHaystack(r).includes(needle);
      });
      const ordered = activeSortObj.key
        ? sortItemsWithComparator(filtered, activeSortObj, SECRET_SORT_COMPARATORS)
        : filtered;
      totalCount = receiptsCount;
      filteredCount = ordered.length;
      const maxStart = filteredCount > 0 ? Math.floor((filteredCount - 1) / pageLimit) * pageLimit : 0;
      startIdx = Math.min(fv.offset, maxStart);
      const endIdx = Math.min(startIdx + pageLimit, filteredCount);
      items = ordered.slice(startIdx, endIdx);
      hasMore = endIdx < filteredCount || Boolean(canServerPage && data && (data.truncated || data.ui_page_available || receipts.length < totalCount));
    } else {
      const needle = fv.search.trim().toLowerCase();
      const minR = (fv.severity === "all" && fv.triage === "crit_high") ? 4 : (fv.severity === "all" ? 0 : sevRank(fv.severity));
      const filtered = rawFindings.filter((f) => {
        if (!f || typeof f !== "object") return false;
        if (minR > 0 && sevRank(f.severity) < minR) return false;
        if (!findingMatchesTriageFilters(f, fv)) return false;
        if (!needle) return true;
        return ensureSearchHaystack(f).includes(needle);
      });
      const ordered = activeSortObj.key
        ? sortItemsWithComparator(filtered, activeSortObj, FINDING_SORT_COMPARATORS)
        : filtered;
      totalCount = fTotal;
      filteredCount = ordered.length;
      const maxStart = filteredCount > 0 ? Math.floor((filteredCount - 1) / pageLimit) * pageLimit : 0;
      startIdx = Math.min(fv.offset, maxStart);
      const endIdx = Math.min(startIdx + pageLimit, filteredCount);
      items = ordered.slice(startIdx, endIdx);
      hasMore = endIdx < filteredCount || Boolean(canServerPage && data && (data.truncated || data.ui_page_available));
    }

    fv._lastItems = items;
    fv._lastStartIdx = startIdx;

    const truncBannerEl = document.getElementById("findings-trunc-banner");
    if (truncBannerEl) {
      const kindWord = isSecMode ? "secret receipts" : "findings";
      const loadedLen = isSecMode ? receipts.length : rawFindings.length;
      const shouldShowTrunc = isSecMode
        ? Boolean(data && !usePageResult && (data.summary_only || receipts.length < totalCount))
        : Boolean(data && !usePageResult && (data.truncated || data.summary_only));
      truncBannerEl.innerHTML = shouldShowTrunc
        ? "<div class='banner warning'>Payload returned " + esc(loadedLen) + " of " + esc(totalCount) + " " + kindWord + " (size/limit cap). " +
          (state.hostCapabilities.serverTools ? "Use Search, Filters, or Next to query the cached dataset." : "Pass higher limit or filter via tool arguments.") + "</div>"
        : "";
    }

    const shownEnd = startIdx + items.length;
    const showPagerBtns = !(startIdx === 0 && !hasMore);
    const pageSizeVal = [25, 50, 100, 200].includes(pageLimit) ? pageLimit : 50;
    const pageSizeHtml =
      "<label for='findings-page-size' class='sr-only'>Results per page</label>" +
      selectWrapHtml("findings-page-size", "class='busy-lock' aria-label='Results per page'",
        [25, 50, 100, 200].map((sz) => "<option value='" + sz + "'" + (pageSizeVal === sz ? " selected" : "") + ">" + sz + " / page</option>").join("")
      );
    const pagerHtml =
      "<div class='pager'>" +
        "<span class='muted'>Showing " + esc(items.length ? (startIdx + 1) : 0) + "\u2013" + esc(shownEnd) + " of " + esc(filteredCount) + " matching (" + esc(totalCount) + " total)</span>" +
        "<div class='actions-row'>" +
          pageSizeHtml +
          (showPagerBtns
            ? "<button type='button' id='findings-prev-btn' class='busy-lock'" + (startIdx <= 0 ? " disabled" : "") + ">Prev</button>" +
              "<button type='button' id='findings-next-btn' class='busy-lock'" + (!hasMore ? " disabled" : "") + ">Next</button>"
            : "") +
        "</div>" +
      "</div>";

    const resultsEl = document.getElementById("findings-results");
    if (!resultsEl) return;
    const snap = captureFocusAndScroll(resultsEl);
    const activeSortBtn = document.activeElement && resultsEl.contains(document.activeElement)
      ? document.activeElement.closest(".th-sort-btn[data-sort-key]")
      : null;
    const restoreSortKey = fv._pendingSortFocusKey || (activeSortBtn ? activeSortBtn.getAttribute("data-sort-key") : "");
    fv._pendingSortFocusKey = "";

    const hasMsg = Boolean(state.hostCapabilities.message);
    const hasCtx = Boolean(state.hostCapabilities.updateModelContext);
    const canActionScan = Boolean((state.hostCapabilities && state.hostCapabilities.serverTools) || hasMsg);

    if (isSecMode) {
      syncFindingsBatchBar();
      const secRows = items.map((r, idx) => {
        if (!r || typeof r !== "object") return "";
        const sid = secretReceiptStableId(r, startIdx + idx);
        const fileRel = r.path || r.file || "";
        const line = r.line || r.start_line || "";
        const locPlain = fileRel ? (line ? fileRel + ":" + line : fileRel) : "";
        const locHtml = formatWithWbr(fileRel || "-") + (line ? "<span class='nowrap'>:" + esc(line) + "</span>" : "");
        const gitPill = r.git_tracked
          ? "<span class='pill danger'>git-tracked</span>"
          : "<span class='pill neutral'>untracked</span>";
        const isSelected = Boolean(fv.selectedId && fv.selectedId === sid);
        const isChecked = Boolean(sid && fv.checkedSecretIds.has(sid));
        if (isChecked && sid && !fv.checkedSecretRecords.has(sid)) fv.checkedSecretRecords.set(sid, r);
        const pinKey = sid ? ("secret:" + sid) : "";
        const fileActionBtn = state.auxPaneSupported !== false ? "Open File" : "Copy Path";
        const secMenuItems = [
          "<button type='button' role='menuitem' class='row-detail-btn' data-fid='" + esc(sid) + "'>" + (isSelected ? "Hide Details" : "Inspect Receipt") + "</button>",
          fileRel ? "<button type='button' role='menuitem' class='open-file-btn' data-file='" + esc(fileRel) + "'>" + esc(fileActionBtn) + "</button>" : "",
          locPlain ? "<button type='button' role='menuitem' class='fv-copy-loc-btn' data-copy-val='" + esc(locPlain) + "'>Copy Location</button>" : "",
          hasMsg ? "<button type='button' role='menuitem' class='fv-sec-ai-btn' data-id='" + esc(sid) + "'>Ask AI to Remediate Secret</button>" : "",
          hasCtx ? "<button type='button' role='menuitem' class='fv-sec-pin-btn' data-id='" + esc(sid) + "'>" + (isPinnedKey(pinKey) ? "Pinned \u2713" : "Pin to Context") + "</button>" : ""
        ].filter(Boolean).join("");
        const menuHtml = secMenuItems
          ? "<details class='row-menu menu-dropdown'>" +
              "<summary class='menu-trigger-ghost' aria-haspopup='menu' aria-expanded='false' aria-label='" + esc("Actions for receipt " + (r.key_name || fileRel || sid)) + "'>\u22ef</summary>" +
              "<div class='menu-popover' role='menu'>" + secMenuItems + "</div>" +
            "</details>"
          : "";
        return "<tr class='clickable-row has-row-menu" + (isSelected ? " selected-row" : "") + "' tabindex='0' aria-selected='" + (isSelected ? "true" : "false") + "' data-fid='" + esc(sid) + "'" + (fileRel ? " data-file='" + esc(fileRel) + "'" : "") + ">" +
          "<td class='col-sel'><input type='checkbox' class='row-check fv-row-check fv-sec-row-check' data-fid='" + esc(sid) + "' aria-label='" + esc("Select secret receipt " + (r.key_name || fileRel || sid)) + "'" + (isChecked ? " checked" : "") + " /></td>" +
          "<td class='mono loc-cell' data-label='Location'>" + locHtml + "</td>" +
          "<td class='mono' data-label='Key'>" + esc(r.key_name || r.secret_label || "-") + "</td>" +
          "<td class='mono' data-label='SHA-256'>" + esc(r.sha256_prefix_8 || "-") + "</td>" +
          "<td data-label='Git'>" + gitPill + "</td>" +
          "<td class='row-menu-cell'>" + menuHtml + "</td>" +
        "</tr>";
      }).join("");

      const allSecChecked = items.length > 0 && items.every((r, idx) => fv.checkedSecretIds.has(secretReceiptStableId(r, startIdx + idx)));
      const secMobileSelectAll = items.length
        ? "<label class='mobile-only-select-all text-sm muted'><input type='checkbox' id='fv-mobile-select-all' class='fv-select-all-cb' aria-label='Select all visible secret receipts'" + (allSecChecked ? " checked" : "") + " /><span>Select all visible</span></label>"
        : "";
      const secEmptyHtml = fv.search.trim()
        ? "<div class='card'><div class='fw-600 mb-4'>No secret receipts match the current filter</div>" +
          "<div class='muted text-sm'>Clear your search query or switch back to security findings.</div>" +
          "<div class='actions-row mt-8'>" +
            "<button type='button' class='primary fv-triage-reset-btn busy-lock'>Reset Filters</button>" +
            "<button type='button' id='fv-empty-back-findings-btn'>Back to Findings</button>" +
          "</div></div>"
        : "<div class='card'><div class='fw-600 mb-4'>No redacted secret receipts detected</div>" +
          "<div class='muted text-sm'>Switch back to security findings or re-run a scan to refresh secret audit receipts.</div>" +
          "<div class='actions-row mt-8'>" +
            "<button type='button' id='fv-empty-back-findings-btn' class='primary'>Back to Findings</button>" +
            (canActionScan ? "<button type='button' id='fv-empty-run-scan-btn' class='busy-lock'>Re-run Scan</button>" : "") +
          "</div></div>";
      const secTableHtml = items.length
        ? secMobileSelectAll +
          "<div class='table-wrap'><table aria-label='Redacted Secret Receipts'><thead><tr>" +
            "<th scope='col' class='col-sel'><input type='checkbox' id='fv-select-all' class='row-check fv-select-all-cb' aria-label='Select all visible secret receipts'" + (allSecChecked ? " checked" : "") + " /></th>" +
            renderSortTh("Location", "location", activeSortObj, "") +
            renderSortTh("Key / Label", "key", activeSortObj, "") +
            "<th scope='col'>SHA-256 Prefix</th>" +
            renderSortTh("Git", "git", activeSortObj, "") +
            "<th scope='col' class='row-menu-cell' aria-label='Actions'></th>" +
          "</tr></thead><tbody>" + secRows + "</tbody></table></div>" + pagerHtml
        : secEmptyHtml;
      const selectedSecEntry = fv.selectedId ? findSecretReceiptEntryById(fv.selectedId) : null;
      const selectedSecret = selectedSecEntry ? selectedSecEntry.record : null;
      const selectedSecIdx = selectedSecEntry ? selectedSecEntry.index : undefined;
      const selectedSecSid = selectedSecEntry ? selectedSecEntry.sid : (fv.selectedId || "");
      const secDetailHtml = selectedSecret ? renderSecretReceiptDetailDrawer(selectedSecret, data, selectedSecIdx, selectedSecSid) : "";
      renderFindingsLayoutPreservingDrawer(resultsEl, secTableHtml, secDetailHtml, selectedSecret, true, selectedSecSid, selectedSecIdx);
      finalizeFindingsResultsRender(resultsEl, snap, restoreSortKey);
      return;
    }

    let selectedFinding = null;
    let selectedFid = "";
    if (fv.selectedId) {
      for (let i = 0; i < items.length; i++) {
        const item = items[i];
        if (!item) continue;
        const rowFid = findingRowKey(item, startIdx + i);
        if (item.id === fv.selectedId || rowFid === fv.selectedId || ("__row_" + (startIdx + i)) === fv.selectedId) {
          selectedFinding = item;
          selectedFid = rowFid;
          break;
        }
      }
      if (!selectedFinding) {
        selectedFinding =
          rawFindings.find((item) => item && (item.id === fv.selectedId || findingRowKey(item) === fv.selectedId)) ||
          (fv.checkedRecords instanceof Map ? fv.checkedRecords.get(fv.selectedId) : null) ||
          ((fv._inspectedRecord && (fv._inspectedRecord.id === fv.selectedId || findingRowKey(fv._inspectedRecord) === fv.selectedId)) ? fv._inspectedRecord : null) ||
          resolveFindingByAnyId(fv.selectedId);
        if (selectedFinding) selectedFid = findingRowKey(selectedFinding) || fv.selectedId;
      }
    }

    const vd = getVexDraftState();
    if (vd.open && vd.scope === "drawer" && !selectedFinding) {
      vd.open = false;
    }

    const hasTools = Boolean(state.hostCapabilities.serverTools && (state.projectPath || (data && data.project)));

    const rows = items.map((f, idx) => {
      if (!f || typeof f !== "object") return "";
      const sev = f.severity || "info";
      const file = f.file || f.path || "";
      const line = f.line || f.start_line || "";
      const endLine = f.end_line && f.end_line !== line ? "-" + f.end_line : "";
      const locPlain = file ? (line ? file + ":" + line + endLine : file) : "-";
      const locHtml = formatFindingLocHtml(file, line, "");
      const allTags = collectFindingTags(f);
      const sla = formatSlaPill(f);
      const epss = f.epss_score != null ? f.epss_score : f.epss;
      const vexLabel = typeof getFindingVexState === "function" ? getFindingVexState(f) : "";
      const rowSelId = findingRowKey(f, startIdx + idx);
      const isSelected = Boolean(fv.selectedId && (f.id === fv.selectedId || rowSelId === fv.selectedId));
      const isChecked = fv.checkedIds.has(rowSelId);
      if (isChecked && !fv.checkedRecords.has(rowSelId)) fv.checkedRecords.set(rowSelId, f);

      const primaryBadges = [];
      if (f.kev === true) primaryBadges.push("<span class='pill danger'>KEV</span>");
      if (sla && (sla.cls === "danger" || sla.cls === "warning")) primaryBadges.push("<span class='pill " + sla.cls + "'>" + esc(sla.text) + "</span>");
      if (vexLabel) primaryBadges.push("<span class='pill info'>VEX: " + esc(vexLabel) + "</span>");
      if (f.risk_score != null) primaryBadges.push("<span class='pill " + (Number(f.risk_score) >= 75 ? "warning" : "neutral") + "'>Risk " + esc(f.risk_score) + "</span>");
      if (epss != null && primaryBadges.length < 4) primaryBadges.push("<span class='pill neutral'>EPSS " + esc(epss) + "</span>");

      const inlineMax = 4;
      const shownPrimary = primaryBadges.slice(0, inlineMax);
      const tagSlots = Math.max(0, inlineMax - shownPrimary.length);
      const shownTags = allTags.slice(0, tagSlots);
      const extraCount = (primaryBadges.length - shownPrimary.length) + (allTags.length - shownTags.length);

      const tagsHtml = shownTags.map((t) => "<span class='pill neutral'>" + esc(t) + "</span>").join("") +
        (extraCount > 0 ? "<span class='muted mono text-xs'>+" + extraCount + "</span>" : "");

      const canRem = f.id && (hasTools || hasMsg);
      const canVerify = hasTools && (f.id || (f.rule_id && file));
      const pinKey = f.id ? ("finding:" + f.id) : "";
      const menuItems = [
        "<button type='button' role='menuitem' class='row-detail-btn' data-fid='" + esc(rowSelId) + "'>" + (isSelected ? "Hide Details" : "Inspect Details") + "</button>",
        file ? "<button type='button' role='menuitem' class='open-file-btn' data-file='" + esc(file) + "'>" + (state.auxPaneSupported !== false ? "Open File" : "Copy Path") + "</button>" : "",
        canRem ? "<button type='button' role='menuitem' class='rem-btn busy-lock' data-id='" + esc(f.id) + "'>" + (hasTools ? "Remediate" : "Ask AI to Remediate") + "</button>" : "",
        canVerify ? "<button type='button' role='menuitem' class='fv-verify-btn busy-lock' data-id='" + esc(f.id || "") + "' data-rule='" + esc(f.rule_id || "") + "' data-file='" + esc(file) + "'>Verify Fix</button>" : "",
        hasMsg ? "<button type='button' role='menuitem' class='fv-ai-explain-btn' data-id='" + esc(f.id || rowSelId) + "'>Ask AI to Explain</button>" : "",
        hasMsg ? "<button type='button' role='menuitem' class='fv-ai-fix-btn' data-id='" + esc(f.id || rowSelId) + "'>Ask AI to Fix</button>" : "",
        (f.id && hasCtx)
          ? "<button type='button' role='menuitem' class='ctx-btn' data-id='" + esc(f.id) + "' data-rule='" + esc(f.rule_id || "") + "' data-loc='" + esc(locPlain) + "'>" + (isPinnedKey(pinKey) ? "Pinned \u2713" : "Attach to Context") + "</button>"
          : ""
      ].filter(Boolean).join("");
      const actionLabel = "Actions for " + (f.rule_id || shortId(f.id) || "finding");
      const rowMenuHtml =
        "<details class='row-menu menu-dropdown'>" +
          "<summary class='menu-trigger-ghost' aria-haspopup='menu' aria-expanded='false' aria-label='" + esc(actionLabel) + "'>\u22ef</summary>" +
          "<div class='menu-popover' role='menu'>" + menuItems + "</div>" +
        "</details>";

      const headline = f.title || f.message || f.claim || "-";
      const subClaim = (f.title && f.claim && f.claim !== f.title) ? "<div class='muted text-xs mt-2'>" + esc(f.claim) + "</div>" : "";
      const sid = shortId(f.id);
      const ruleSub = [f.source_tool, sid && sid !== f.rule_id ? sid : ""].filter(Boolean).join(" \u00b7 ");

      return "<tr class='clickable-row has-row-menu" + (isSelected ? " selected-row" : "") + "' tabindex='0' aria-selected='" + (isSelected ? "true" : "false") + "' data-fid='" + esc(rowSelId) + "'>" +
        "<td class='col-sel'><input type='checkbox' class='row-check fv-row-check' data-fid='" + esc(rowSelId) + "' aria-label='" + esc("Select " + (f.rule_id || sid || "finding")) + "'" + (isChecked ? " checked" : "") + " /></td>" +
        "<td class='col-sev'><span class='pill " + sevClass(sev) + "'>" + esc(sev) + "</span></td>" +
        "<td class='mono col-rule' data-label='Rule' title='" + esc(f.id || "") + "'>" + formatWithWbr(f.rule_id || sid || "-") +
          (ruleSub ? "<div class='muted text-xs mt-2'>" + esc(ruleSub) + "</div>" : "") +
        "</td>" +
        "<td class='mono loc-cell col-loc' data-label='Location'>" + locHtml + "</td>" +
        "<td class='col-detail'><div class='fw-600'>" + esc(headline) + "</div>" + subClaim +
          (file ? "<div class='loc-subline'>" + locHtml + "</div>" : "") +
          (shownPrimary.length || tagsHtml ? "<div class='badge-row'>" + shownPrimary.join("") + tagsHtml + "</div>" : "") +
        "</td>" +
        "<td class='row-menu-cell'>" + rowMenuHtml + "</td>" +
      "</tr>";
    }).join("");

    const allVisibleChecked = items.length > 0 && items.every((f, idx) => fv.checkedIds.has(findingRowKey(f, startIdx + idx)));
    const findMobileSelectAll = items.length
      ? "<label class='mobile-only-select-all text-sm muted'><input type='checkbox' id='fv-mobile-select-all' class='fv-select-all-cb' aria-label='Select all visible findings'" + (allVisibleChecked ? " checked" : "") + " /><span>Select all visible</span></label>"
      : "";
    const filterSummary = getFindingsFilterSummary(fv);
    const findEmptyHtml = filterSummary.hasAny
      ? "<div class='card'><div class='fw-600 mb-4'>No findings match the active filters</div>" +
        "<div class='muted text-sm'>Clear or adjust search, severity, VEX, or triage filters to inspect findings.</div>" +
        "<div class='actions-row mt-8'>" +
          "<button type='button' class='primary fv-triage-reset-btn busy-lock'>Reset Filters</button>" +
          (receiptsCount > 0 ? "<button type='button' id='fv-empty-open-secrets-btn'>Inspect Secret Receipts (" + esc(receiptsCount) + ")</button>" : "") +
        "</div></div>"
      : "<div class='card'><div class='fw-600 mb-4'>No security findings in the current scan</div>" +
        "<div class='muted text-sm'>" + (receiptsCount > 0
          ? (esc(receiptsCount) + " redacted secret receipt(s) are available for review.")
          : "Run policy gate evaluation or re-run a repository scan to verify posture.") + "</div>" +
        "<div class='actions-row mt-8'>" +
          (receiptsCount > 0 ? "<button type='button' id='fv-empty-open-secrets-btn' class='primary'>Inspect Secret Receipts (" + esc(receiptsCount) + ")</button>" : "") +
          (canActionScan ? "<button type='button' id='fv-empty-run-gate-btn' class='busy-lock'>Run Gate</button>" : "") +
          (canActionScan ? "<button type='button' id='fv-empty-run-scan-btn' class='busy-lock'>Re-run Scan</button>" : "") +
        "</div></div>";
    const tableHtml = items.length
      ? findMobileSelectAll +
        "<div class='table-wrap'><table class='findings-table has-loc-subline' aria-label='Security Findings'><thead><tr>" +
          "<th scope='col' class='col-sel'><input type='checkbox' id='fv-select-all' class='row-check fv-select-all-cb' aria-label='Select all visible findings'" + (allVisibleChecked ? " checked" : "") + " /></th>" +
          renderSortTh("Sev", "severity", activeSortObj, "col-sev") +
          renderSortTh("Rule", "rule", activeSortObj, "col-rule") +
          renderSortTh("File", "file", activeSortObj, "col-loc") +
          renderSortTh("Risk / EPSS / SLA", "risk", activeSortObj, "col-detail") +
          "<th scope='col' class='row-menu-cell' aria-label='Actions'></th>" +
        "</tr></thead><tbody>" + rows + "</tbody></table></div>" + pagerHtml
      : findEmptyHtml;

    let detailHtml = renderFindingDetailDrawer(selectedFinding, data, selectedFid);
    if (!detailHtml && fv.selectedId && data && !data.truncated && !data.summary_only) {
      detailHtml = renderResolvedDrawer(fv.selectedId);
    }

    renderFindingsLayoutPreservingDrawer(resultsEl, tableHtml, detailHtml, selectedFinding, false, selectedFid || (fv.selectedId || ""), undefined);

    syncFindingsBatchBar();
    finalizeFindingsResultsRender(resultsEl, snap, restoreSortKey);
  }
