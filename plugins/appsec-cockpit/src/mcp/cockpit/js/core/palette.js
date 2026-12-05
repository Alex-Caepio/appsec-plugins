  function fuzzyMatchScore(query, text) {
    const q = String(query || "").trim().toLowerCase();
    const t = String(text || "").toLowerCase();
    if (!q) return 1;
    if (!t) return 0;
    if (t.startsWith(q)) return 1000 + Math.max(0, 200 - t.length);
    const subIdx = t.indexOf(q);
    if (subIdx >= 0) {
      const atBoundary = subIdx === 0 || /[^a-z0-9]/.test(t[subIdx - 1]);
      return (atBoundary ? 820 : 620) + Math.max(0, 180 - subIdx);
    }
    const qCompact = q.replace(/\s+/g, "");
    if (!qCompact) return 1;
    let qi = 0;
    let consecutive = 0;
    let score = 260;
    let lastHit = -1;
    for (let ti = 0; ti < t.length && qi < qCompact.length; ti++) {
      if (t[ti] === qCompact[qi]) {
        if (lastHit === ti - 1) {
          consecutive++;
          score += 18 + consecutive * 4;
        } else {
          consecutive = 0;
          if (lastHit >= 0) score -= Math.min(20, (ti - lastHit - 1) * 2);
        }
        if (ti === 0 || /[^a-z0-9]/.test(t[ti - 1])) score += 22;
        lastHit = ti;
        qi++;
      }
    }
    if (qi < qCompact.length) return 0;
    return Math.max(1, score);
  }

  function resolveActiveProjectInput() {
    const projInp = document.getElementById("project-input");
    const typed = projInp ? projInp.value.trim() : "";
    return typed || state.projectPath || "";
  }

  function openDiffScanBarFromTrigger() {
    const bar = document.getElementById("diff-scan-bar");
    if (!bar) return;
    bar.classList.remove("hidden");
    const baseInp = document.getElementById("diff-base-input") || document.getElementById("diff-baseline-input");
    if (baseInp && typeof baseInp.focus === "function") baseInp.focus();
    requestNotifySize();
  }

  let _paletteFindingCache = {
    scanRef: null,
    pageRef: null,
    items: []
  };

  function getCachedPaletteFindings() {
    const scanRef = state.tabData.scan || null;
    const pageRef = state.findingsView.pageResult || null;
    if (_paletteFindingCache.scanRef === scanRef && _paletteFindingCache.pageRef === pageRef) {
      return _paletteFindingCache.items;
    }
    const findingMap = new Map();
    const collectFrom = (arr) => {
      if (!Array.isArray(arr)) return;
      for (const f of arr) {
        if (!f || typeof f !== "object") continue;
        const fid = findingStableId(f);
        if (!fid || findingMap.has(fid)) continue;
        findingMap.set(fid, f);
      }
    };
    collectFrom(scanRef && scanRef.findings);
    if (pageRef && pageRef.kind !== "secret_receipts") collectFrom(pageRef.items);

    const uniqueFindings = Array.from(findingMap.entries());
    uniqueFindings.sort((a, b) => {
      const fa = a[1];
      const fb = b[1];
      const rankDiff = sevRank(fb.severity) - sevRank(fa.severity);
      if (rankDiff !== 0) return rankDiff;
      return (fb.kev === true ? 1 : 0) - (fa.kev === true ? 1 : 0);
    });

    const items = uniqueFindings.map(([fid, f]) => {
      const file = f.file || f.path || "";
      const line = f.line || f.start_line || "";
      const loc = file ? (line ? file + ":" + line : file) : "";
      const sevTag = f.severity ? String(f.severity).toUpperCase() : "INFO";
      const ruleOrId = f.rule_id || shortId(fid) || "Finding";
      const titleText = f.title || f.message || f.claim || "";
      const cveText = [f.cve || "", ...(Array.isArray(f.cves) ? f.cves : [])].filter(Boolean).join(" ");
      return {
        category: "Finding",
        label: ruleOrId + " [" + sevTag + "]",
        subtitle: [loc, titleText].filter(Boolean).join(" \u2014 "),
        keywords: [fid, ruleOrId, sevTag, loc, titleText, cveText, collectFindingTags(f).join(" ")].filter(Boolean).join(" "),
        run: () => jumpToFinding(fid, f.rule_id || file || titleText)
      };
    });

    _paletteFindingCache = { scanRef, pageRef, items };
    return items;
  }

  function collectCommandPaletteItems(query) {
    const q = String(query || "").trim();
    const canServerTools = Boolean(state.hostCapabilities && state.hostCapabilities.serverTools);
    const canMsg = Boolean(state.hostCapabilities && state.hostCapabilities.message);
    const runWithProject = (toolName, label, extraArgs) => {
      const proj = resolveActiveProjectInput();
      if (!proj) {
        showBanner("Enter a target project directory path first (" + label + ").", "warning");
        const projInp = document.getElementById("project-input");
        if (projInp && !projInp.closest(".hidden") && typeof projInp.focus === "function") projInp.focus();
        return;
      }
      runProjectTool(toolName, proj, state.stateDir, extraArgs || {});
    };

    const baseItems = [
      { category: "Tab", label: "Overview", subtitle: "Posture KPIs, Release Gate, Attack Surface & Environment", keywords: "tab overview posture gate kpi", run: () => { selectTab("overview"); const b = document.getElementById("tab-btn-overview"); if (b) b.focus(); } },
      { category: "Tab", label: "Findings", subtitle: "Findings table, secret receipts, filters & detail drawer", keywords: "tab findings vulnerabilities secrets cve drawer", run: () => { selectTab("findings"); const b = document.getElementById("tab-btn-findings"); if (b) b.focus(); } },
      {
        category: "View",
        label: "Secret Receipts",
        subtitle: "Switch Findings view to redacted secret audit receipts",
        keywords: "view secret receipts audit secrets keys",
        run: () => {
          state.findingsView.kind = "secret_receipts";
          state.findingsView._userPickedKind = true;
          state.findingsView.offset = 0;
          state.findingsView.pageResult = null;
          selectTab("findings");
          const scan = state.tabData.scan;
          if (canServerTools && state.projectPath && (!scan || scan.truncated || scan.ui_page_available)) {
            fetchFindingsPage(0);
          } else {
            if (typeof renderFindings === "function") renderFindings();
            applyBusyState(state.inFlightCount > 0);
            requestNotifySize();
          }
        }
      },
      { category: "Tab", label: "ASVS & Crosswalk", subtitle: "OWASP ASVS 4.0/5.0, NIST SSDF, PCI-DSS, SOC2, ISO 27001", keywords: "tab crosswalk asvs compliance frameworks", run: () => { selectTab("crosswalk"); const b = document.getElementById("tab-btn-crosswalk"); if (b) b.focus(); } },
      { category: "Tab", label: "Remediation & DSSE", subtitle: "Unified/split diffs, regression checks & signed attestations", keywords: "tab remediation diff patch dsse", run: () => { selectTab("remediation"); const b = document.getElementById("tab-btn-remediation"); if (b) b.focus(); } },
      { category: "Tab", label: "Audits & Verify", subtitle: "Fix closure verification, domain audit & MCP red-team", keywords: "tab audits domain redteam verify fix", run: () => { selectTab("audits"); const b = document.getElementById("tab-btn-audits"); if (b) b.focus(); } },
      { category: "Tab", label: "Portfolio", subtitle: "Multi-repository risk quadrant & compliance rollup", keywords: "tab portfolio repos rollup scatter", run: () => { selectTab("portfolio"); const b = document.getElementById("tab-btn-portfolio"); if (b) b.focus(); } }
    ];

    if (canServerTools) {
      baseItems.push(
        { category: "Tool", requiresIdle: true, label: "Scan", subtitle: "Run appsec_scan on target repository", keywords: "tool scan sast sbom secret code graph", run: () => runWithProject("appsec_scan", "Scan") },
        { category: "Tool", requiresIdle: true, label: "Diff Scan", subtitle: "Configure base ref, baseline SARIF/JSON, or VEX differential scan", keywords: "tool diff scan baseline vex new_only git", run: () => openDiffScanBarFromTrigger() },
        {
          category: "Tool",
          requiresIdle: true,
          label: "Gate",
          subtitle: "Run appsec_gate policy evaluation",
          keywords: "tool gate release policy kev epss sla",
          run: () => {
            const gpArgs = typeof buildGatePolicyArgsFromState === "function" ? buildGatePolicyArgsFromState() : {};
            runWithProject("appsec_gate", "Gate", gpArgs);
          }
        },
        { category: "Tool", requiresIdle: true, label: "Domain Audit", subtitle: "Run appsec_domain_audit (AI/MCP & IaC/CI-CD)", keywords: "tool domain audit ai mcp iac cicd", run: () => runWithProject("appsec_domain_audit", "Domain Audit") },
        { category: "Tool", requiresIdle: true, label: "Red-Team", subtitle: "Run appsec_redteam adversarial MCP probes", keywords: "tool redteam red-team adversarial mcp probes", run: () => runWithProject("appsec_redteam", "Red-Team") },
        { category: "Tool", requiresIdle: true, label: "ASVS 5.0", subtitle: "Run appsec_crosswalk with OWASP ASVS 5.0", keywords: "tool asvs 5.0 asvs5 crosswalk compliance", run: () => runWithProject("appsec_crosswalk", "ASVS 5.0", { asvs_version: "asvs_v5" }) },
        {
          category: "Tool",
          requiresIdle: true,
          label: "Verify Fix",
          subtitle: "Run appsec_verify_fix on selected finding or workspace",
          keywords: "tool verify fix closure regression",
          run: () => {
            const remWrap = unwrapRemediation((state.remediationView.activeKey && state.remediationByFindingId[state.remediationView.activeKey]) || state.tabData.remediation);
            const remInner = remWrap ? remWrap.inner : {};
            const selId = state.findingsView.selectedId || remInner.finding_id || "";
            const useRem = !selId || selId === remInner.finding_id;
            const selRec = !useRem && typeof findFindingRecordById === "function" ? findFindingRecordById(selId) : null;
            const ruleId = useRem ? (remInner.rule_id || "") : (selRec ? (selRec.rule_id || selRec.ruleId || "") : "");
            const file = useRem ? (remInner.target_file || "") : (selRec ? (selRec.file || selRec.path || "") : "");
            if (selId || (ruleId && file)) {
              verifyFixInWorkspace({ findingId: selId, ruleId, file, target: "work" });
            } else {
              state.auditFilter.vfFormOpen = true;
              selectTab("audits", { skipRender: true });
              if (typeof renderAudits === "function") renderAudits();
              else markTabDirty("audits");
              applyBusyState(state.inFlightCount > 0);
              requestNotifySize();
              const ruleInp = document.getElementById("au-vf-rule-inp") || document.getElementById("au-vf-file-inp");
              if (ruleInp && typeof ruleInp.focus === "function") {
                try { ruleInp.focus({ preventScroll: true }); } catch (_) { ruleInp.focus(); }
              }
              showToast("Select a finding or enter rule/file in Audits to verify closure", "info");
            }
          }
        },
        {
          category: "Tool",
          requiresIdle: true,
          label: "Sync Threat Intel",
          subtitle: "Sync CISA KEV, FIRST EPSS & OSV feeds",
          keywords: "tool sync threat intel kev epss osv feeds",
          run: () => runSyncThreatIntel(state.threatIntelUi)
        },
        {
          category: "Tool",
          requiresIdle: true,
          label: "CI Gate YAML",
          subtitle: "Open & preview GitHub Actions / GitLab CI Gate YAML",
          keywords: "tool ci gate yaml github gitlab workflow epss license max_open",
          run: () => {
            state.ovCiOpen = true;
            selectTab("overview");
            if (state.activeTab === "overview" && typeof renderOverview === "function") {
              renderOverview();
              applyBusyState(state.inFlightCount > 0);
            }
            invokeServerToolAndRender("appsec_ci_init", buildCiInitArgsFromState(), "Generating CI YAML...", { lane: "ciInit" });
          }
        },
        {
          category: "Tool",
          requiresIdle: true,
          label: "Portfolio",
          subtitle: "Run appsec_portfolio multi-repo rollup",
          keywords: "tool portfolio multi-repo rollup sbom",
          run: () => {
            const proj = resolveActiveProjectInput();
            const resolved = typeof resolvePortfolioTargets === "function" ? resolvePortfolioTargets() : [];
            const knownMulti = state.portfolioTargets.length > 1
              ? state.portfolioTargets
              : (state.portfolioProjects.length > 1 ? state.portfolioProjects : []);
            const targets = knownMulti.length > 1
              ? knownMulti
              : (resolved.length > 1 ? resolved : (proj ? [proj] : resolved));
            const args = {};
            if (targets.length) args.projects = targets;
            if (state.stateDir) args.state_dir = state.stateDir;
            invokeServerToolAndRender("appsec_portfolio", args, "Running appsec_portfolio...", { lane: "portfolio" });
          }
        },
        { category: "Tool", requiresIdle: true, label: "Export SARIF", subtitle: "Run appsec_sarif to export redacted SARIF 2.1.0", keywords: "tool sarif export", run: () => runWithProject("appsec_sarif", "Export SARIF") },
        {
          category: "Tool",
          requiresIdle: true,
          label: "Ensure Engine",
          subtitle: "Verify or provision SHA-256 verified infra-engine binary",
          keywords: "tool ensure engine provision binary",
          run: () => invokeServerToolAndRender("appsec_ensure_engine", { check_only: false }, "Provisioning infra-engine...", { lane: "ensureEngine" })
        },
        {
          category: "Tool",
          requiresIdle: true,
          label: "Status",
          subtitle: "Run appsec_status environment check",
          keywords: "tool status engine cockpit",
          run: () => {
            const proj = resolveActiveProjectInput();
            const args = {};
            if (proj) args.project = proj;
            if (state.stateDir) args.state_dir = state.stateDir;
            invokeServerToolAndRender("appsec_status", args, "Checking Status...", { lane: "status" });
          }
        }
      );
    }

    if (canServerTools || canMsg) {
      baseItems.push({
        category: "Tool",
        requiresIdle: true,
        label: "Remediate Selected",
        subtitle: "Generate branchless sandbox remediation diff for selected finding",
        keywords: "tool remediate selected finding patch diff fix",
        run: () => {
          const checkedFirst = state.findingsView.checkedIds && state.findingsView.checkedIds.size
            ? Array.from(state.findingsView.checkedIds)[0]
            : "";
          const targetFid = state.findingsView.selectedId || checkedFirst;
          if (!targetFid) {
            selectTab("findings");
            showToast("Select or check a finding first to remediate", "warning");
            return;
          }
          remediateFinding(targetFid, state.tabData.scan);
        }
      });
    }

    baseItems.push(
      { category: "Action", label: "Export Report", subtitle: "Open Executive Security Report bar (Markdown / HTML)", keywords: "action export executive report markdown html", run: () => openExecutiveReportBar(true) },
      {
        category: "Action",
        label: "Clear Filters",
        subtitle: "Reset search & filters on the current view",
        keywords: "action clear reset filters search",
        run: () => {
          if (state.activeTab === "crosswalk") {
            state.crosswalkFilter.search = "";
            state.crosswalkFilter.status = "all";
            state.crosswalkFilter.framework = "all";
            state.crosswalkFilter.pageOffset = 0;
            state.crosswalkFilter.pageResult = null;
            state.crosswalkFilter.deltaOnly = false;
            state.crosswalkFilter.pageCacheMiss = false;
            if (typeof renderAll === "function") renderAll();
          } else if (state.activeTab === "audits") {
            state.auditFilter.search = "";
            state.auditFilter.domain = "all";
            state.auditFilter.status = "all";
            if (typeof renderAll === "function") renderAll();
          } else if (state.activeTab === "portfolio") {
            state.portfolioFilter = createDefaultPortfolioFilter();
            if (typeof renderAll === "function") renderAll();
          } else {
            clearFindingsTriageFilters();
            state.findingsView.pageResult = null;
            if (typeof applyFindingsFilter === "function") applyFindingsFilter();
            else if (typeof renderAll === "function") renderAll();
          }
          showToast("Filters cleared", "info");
        }
      },
      {
        category: "View",
        label: "Toggle Diff Split/Unified",
        subtitle: "Toggle unified vs split layout in Remediation Diff",
        keywords: "view toggle diff split unified layout",
        run: () => {
          state.remediationView.diffMode = state.remediationView.diffMode === "split" ? "unified" : "split";
          if (state._uiInitialized && typeof saveUiPrefs === "function") saveUiPrefs({ fields: ["diffMode"] });
          if (state.activeTab !== "remediation") selectTab("remediation", { skipRender: true });
          if (typeof renderAll === "function") renderAll();
          showToast("Diff layout: " + state.remediationView.diffMode, "info");
        }
      },
      {
        category: "View",
        label: "Toggle Diff Line Wrap",
        subtitle: "Toggle long line wrapping in Remediation Diff",
        keywords: "view toggle diff line wrap",
        run: () => {
          state.remediationView.wrapLines = state.remediationView.wrapLines === false;
          if (state._uiInitialized && typeof saveUiPrefs === "function") saveUiPrefs({ fields: ["wrapLines"] });
          const wasDirty = Boolean(state.dirtyTabs && state.dirtyTabs.has("remediation"));
          if (state.activeTab !== "remediation") selectTab("remediation", { skipRender: true });
          const remEl = document.getElementById("tab-remediation");
          const splitGrid = remEl ? remEl.querySelector(".diff-split-grid") : null;
          const diffNodes = remEl ? remEl.querySelectorAll("pre.diff:not(.plain-pre)") : [];
          if (wasDirty || splitGrid || !diffNodes.length) {
            if (typeof renderAll === "function") renderAll();
            else if (typeof renderRemediation === "function") {
              renderRemediation();
              applyBusyState(state.inFlightCount > 0);
              requestNotifySize();
            }
          } else {
            for (const n of diffNodes) n.classList.toggle("diff-wrap", state.remediationView.wrapLines);
            const wrapBtn = document.getElementById("toggle-diff-wrap-btn");
            if (wrapBtn) {
              wrapBtn.setAttribute("aria-pressed", state.remediationView.wrapLines ? "true" : "false");
              wrapBtn.textContent = state.remediationView.wrapLines ? "Wrap: On" : "Wrap: Off";
            }
            requestNotifySize();
          }
          showToast("Diff wrap: " + (state.remediationView.wrapLines ? "On" : "Off"), "info");
        }
      },
      {
        category: "View",
        label: "Toggle Fullscreen",
        subtitle: "Expand or restore cockpit viewport width (f)",
        keywords: "view toggle fullscreen expand inline f",
        run: () => { toggleDisplayMode(); }
      }
    );

    if (state.tabData.portfolio && Array.isArray(state.tabData.portfolio.projects)) {
      for (const p of state.tabData.portfolio.projects.slice(0, 30)) {
        if (!p || typeof p !== "object") continue;
        const pPath = p.path || p.project || "";
        if (!pPath) continue;
        const pName = p.name || basenamePath(pPath) || pPath;
        const pSd = p.state_dir || "";
        baseItems.push({
          category: "Repo",
          label: "Switch to " + pName,
          subtitle: pPath,
          keywords: "repo portfolio project switch " + pName + " " + pPath,
          run: () => {
            if (typeof loadProjectInOverview === "function") {
              loadProjectInOverview(pPath, pSd);
            } else {
              syncProjectContext(pPath, pSd);
              selectTab("overview");
              if (typeof renderAll === "function") renderAll();
            }
          }
        });
      }
    }

    for (const preset of getSavedPresets()) {
      const descBits = [
        preset.severity && preset.severity !== "all" ? ("sev:" + preset.severity) : "",
        preset.triage && preset.triage !== "all" ? preset.triage : "",
        preset.triageFlags && preset.triageFlags.vex && preset.triageFlags.vex !== "all" ? preset.triageFlags.vex : "",
        preset.search ? ('"' + preset.search + '"') : ""
      ].filter(Boolean);
      baseItems.push({
        category: "Preset",
        label: preset.name,
        subtitle: descBits.length ? descBits.join(" \u00b7 ") : "Saved triage preset",
        keywords: "preset filter triage " + preset.name + " " + descBits.join(" "),
        run: () => {
          state.findingsView.kind = "findings";
          applySavedPreset(preset.id);
          state.findingsView.pageResult = null;
          selectTab("findings", { skipRender: true });
          if (typeof applyFindingsFilter === "function") applyFindingsFilter();
          else if (typeof renderAll === "function") renderAll();
        }
      });
    }

    baseItems.push({
      category: "Help",
      label: "Keyboard Shortcuts",
      subtitle: "Show keyboard cheatsheet (?)",
      keywords: "help shortcuts cheatsheet keys ?",
      run: () => openShortcutsDialog()
    });

    const findingItems = getCachedPaletteFindings();

    if (!q) {
      return baseItems.concat(findingItems.slice(0, 8));
    }

    const scored = [];
    baseItems.forEach((item, idx) => {
      const sLabel = fuzzyMatchScore(q, item.label);
      const sKeys = fuzzyMatchScore(q, item.keywords || "");
      const sSub = fuzzyMatchScore(q, item.subtitle || "");
      const sCat = fuzzyMatchScore(q, item.category || "");
      const best = Math.max(sLabel, Math.round(sKeys * 0.9), Math.round(sSub * 0.8), Math.round(sCat * 0.7));
      if (best > 0) scored.push({ item, score: best, idx });
    });

    const baseOffset = baseItems.length;
    for (let fi = 0; fi < findingItems.length; fi++) {
      const item = findingItems[fi];
      const sLabel = fuzzyMatchScore(q, item.label);
      const sKeys = fuzzyMatchScore(q, item.keywords || "");
      const sSub = fuzzyMatchScore(q, item.subtitle || "");
      const sCat = fuzzyMatchScore(q, item.category || "");
      const best = Math.max(sLabel, Math.round(sKeys * 0.9), Math.round(sSub * 0.8), Math.round(sCat * 0.7));
      if (best > 0) scored.push({ item, score: best, idx: baseOffset + fi });
    }

    scored.sort((a, b) => (b.score - a.score) || (a.idx - b.idx));
    return scored.slice(0, 40).map((x) => x.item);
  }

  function syncCommandPaletteSelectionDom(scrollActive) {
    const listEl = document.getElementById("cmd-palette-list");
    const inp = document.getElementById("cmd-palette-input");
    const cp = state.commandPalette;
    const items = cp && Array.isArray(cp.items) ? cp.items : [];
    if (!listEl || !items.length) {
      if (inp) inp.removeAttribute("aria-activedescendant");
      return;
    }
    if (cp.activeIdx < 0 || cp.activeIdx >= items.length) cp.activeIdx = 0;
    const opts = listEl.querySelectorAll(".cmd-palette-item");
    if (opts.length !== items.length) {
      renderCommandPaletteList(scrollActive);
      return;
    }
    let activeOpt = null;
    for (let i = 0; i < opts.length; i++) {
      const opt = opts[i];
      const isAct = i === cp.activeIdx;
      opt.classList.toggle("active", isAct);
      opt.setAttribute("aria-selected", isAct ? "true" : "false");
      opt.setAttribute("tabindex", "-1");
      if (isAct) activeOpt = opt;
    }
    if (inp) {
      if (activeOpt && activeOpt.id) inp.setAttribute("aria-activedescendant", activeOpt.id);
      else inp.removeAttribute("aria-activedescendant");
    }
    if (scrollActive && activeOpt && typeof activeOpt.scrollIntoView === "function") {
      activeOpt.scrollIntoView({ block: "nearest" });
    }
  }

  function renderCommandPaletteList(scrollActive) {
    const listEl = document.getElementById("cmd-palette-list");
    const inp = document.getElementById("cmd-palette-input");
    if (!listEl) return;
    const cp = state.commandPalette;
    const items = collectCommandPaletteItems(cp.query);
    cp.items = items;
    if (!items.length) {
      cp.activeIdx = -1;
      if (inp) inp.removeAttribute("aria-activedescendant");
      listEl.innerHTML = "<div class='cmd-palette-empty'>No matching tabs, tools, presets, or findings.</div>";
      return;
    }
    if (cp.activeIdx < 0 || cp.activeIdx >= items.length) cp.activeIdx = 0;
    const busyNow = state.inFlightCount > 0;
    listEl.innerHTML = items.map((item, idx) => {
      const isAct = idx === cp.activeIdx;
      const isBusyDis = Boolean(item.requiresIdle && busyNow);
      const optId = "cmd-palette-opt-" + idx;
      return "<button type='button' id='" + optId + "' class='cmd-palette-item" + (isAct ? " active" : "") + "' role='option' tabindex='-1' aria-selected='" + (isAct ? "true" : "false") + "'" + (isBusyDis ? " disabled aria-disabled='true'" : "") + " data-cmd-idx='" + idx + "'>" +
        "<div class='min-w-0'>" +
          "<div class='fw-600'>" + esc(item.label) + "</div>" +
          (item.subtitle ? "<div class='text-xs muted'>" + esc(item.subtitle) + (isBusyDis ? " (busy)" : "") + "</div>" : "") +
        "</div>" +
        "<span class='cmd-palette-item-meta'>" + esc(item.category) + "</span>" +
      "</button>";
    }).join("");
    syncCommandPaletteSelectionDom(scrollActive);
  }

  const scheduleCommandPaletteRender = debounce(() => {
    if (state.commandPalette && state.commandPalette.open) {
      renderCommandPaletteList(false);
    }
  }, 80);

  function openCommandPalette(triggerEl) {
    const backdrop = document.getElementById("cmd-palette-backdrop");
    if (!backdrop) return;
    const retEl = preserveModalReturnFocus(triggerEl);
    closeOpenMenus(null);
    if (state.shortcutsOpen) closeShortcutsDialog(false);
    if (state.copyFallbackOpen) closeCopyFallbackModal(false);
    state._modalReturnFocus = retEl;
    state.commandPalette.open = true;
    state.commandPalette.query = "";
    state.commandPalette.activeIdx = 0;
    backdrop.classList.remove("hidden");
    const inp = document.getElementById("cmd-palette-input");
    if (inp) {
      inp.value = "";
      inp.setAttribute("aria-expanded", "true");
    }
    renderCommandPaletteList(false);
    if (inp && typeof inp.focus === "function") {
      try { inp.focus({ preventScroll: true }); } catch (_) { inp.focus(); }
    } else {
      focusFirstDialogElement(document.getElementById("cmd-palette"));
    }
  }

  function closeCommandPalette(restoreFocus) {
    const backdrop = document.getElementById("cmd-palette-backdrop");
    const inp = document.getElementById("cmd-palette-input");
    if (scheduleCommandPaletteRender && typeof scheduleCommandPaletteRender.cancel === "function") {
      scheduleCommandPaletteRender.cancel();
    }
    state.commandPalette.open = false;
    if (inp) {
      inp.setAttribute("aria-expanded", "false");
      inp.removeAttribute("aria-activedescendant");
    }
    if (backdrop) backdrop.classList.add("hidden");
    const ret = state._modalReturnFocus;
    state._modalReturnFocus = null;
    if (restoreFocus !== false) restoreModalFocus(ret);
  }

  function executeCommandPaletteItem(idx) {
    const items = state.commandPalette && state.commandPalette.items;
    if (!Array.isArray(items) || idx < 0 || idx >= items.length) return;
    const chosen = items[idx];
    if (chosen && chosen.requiresIdle && state.inFlightCount > 0) {
      showToast("Wait for active request to finish", "info");
      return;
    }
    const savedReturnFocus = state._modalReturnFocus;
    closeCommandPalette(false);
    if (chosen && typeof chosen.run === "function") {
      state._pendingChainReturnFocus = savedReturnFocus;
      try {
        chosen.run();
      } finally {
        state._pendingChainReturnFocus = null;
      }
      if (!getActiveOpenDialog() && (!document.activeElement || document.activeElement === document.body || !isElementVisibleForFocus(document.activeElement))) {
        restoreModalFocus(savedReturnFocus);
      }
    } else {
      restoreModalFocus(savedReturnFocus);
    }
  }

  function openShortcutsDialog(triggerEl) {
    const backdrop = document.getElementById("shortcuts-backdrop");
    if (!backdrop) return;
    const retEl = preserveModalReturnFocus(triggerEl);
    closeOpenMenus(null);
    if (state.commandPalette && state.commandPalette.open) closeCommandPalette(false);
    if (state.copyFallbackOpen) closeCopyFallbackModal(false);
    state._modalReturnFocus = retEl;
    state.shortcutsOpen = true;
    backdrop.classList.remove("hidden");
    const scBody = document.getElementById("shortcuts-body");
    if (scBody && scBody.getAttribute("tabindex") == null) scBody.setAttribute("tabindex", "0");
    const dialog = document.getElementById("shortcuts-dialog") || backdrop.querySelector("[role='dialog']");
    focusFirstDialogElement(dialog);
  }

  function closeShortcutsDialog(restoreFocus) {
    const backdrop = document.getElementById("shortcuts-backdrop");
    state.shortcutsOpen = false;
    if (backdrop) backdrop.classList.add("hidden");
    const ret = state._modalReturnFocus;
    state._modalReturnFocus = null;
    if (restoreFocus !== false) restoreModalFocus(ret);
  }
