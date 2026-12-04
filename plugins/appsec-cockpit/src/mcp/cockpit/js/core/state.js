  const REQUEST_TIMEOUT_MS = 330000;
  const TOOL_RUNNING_WATCHDOG_MS = 340000;
  const LRU_MAX_ENTRIES = 12;
  const TAB_ORDER = ["overview", "findings", "crosswalk", "remediation", "audits", "portfolio"];

  const DEFAULT_SAVED_PRESETS = [
    {
      id: "builtin:release-blockers",
      name: "Release Blockers",
      builtin: true,
      projectScoped: false,
      severity: "high",
      triage: "crit_high",
      triageFlags: { kev: false, sla_breached: false, regressed: false, vex: "exclude_vex" },
      search: ""
    },
    {
      id: "builtin:authz-taint",
      name: "Authz/Taint",
      builtin: true,
      projectScoped: false,
      severity: "all",
      triage: "all",
      triageFlags: { kev: false, sla_breached: false, regressed: false, vex: "all" },
      search: "auth"
    },
    {
      id: "builtin:supply-chain-cves",
      name: "Supply Chain CVEs",
      builtin: true,
      projectScoped: false,
      severity: "all",
      triage: "all",
      triageFlags: { kev: false, sla_breached: false, regressed: false, vex: "all" },
      search: "CVE"
    }
  ];

  function clonePreset(p) {
    return Object.assign({}, p, {
      triageFlags: Object.assign({ kev: false, sla_breached: false, regressed: false, vex: "all" }, (p && p.triageFlags) || {})
    });
  }

  function createDefaultGatePolicy() {
    return {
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
    };
  }

  function createDefaultThreatIntelUi() {
    return {
      preset: "canonical",
      feeds: "",
      bundle: "",
      dry_run: false
    };
  }

  function createDefaultPortfolioFilter() {
    return {
      search: "",
      sort: "risk_desc",
      cve: "",
      pkg: "",
      denyLicense: "",
      hideChart: false
    };
  }

  const state = {
    nextId: 1,
    pending: new Map(),
    inFlightCount: 0,
    isToolRunning: false,
    _hostToolRunning: false,
    _hostToolRequestId: null,
    _activeToolRuns: new Set(),
    _toolRunSeq: 0,
    toolRunningTimer: null,
    lastBusyState: null,
    dirtyTabs: new Set(TAB_ORDER),
    findingsPageSeq: 0,
    rpcSeq: 0,
    laneSeq: {},
    contextEpoch: 0,
    _hydrateSeq: 0,
    _prefsSeq: 0,
    _historySeq: 0,
    _uiStateToolSupported: true,
    _uiHistoryToolSupported: true,
    _pageSupportsSort: true,
    _uiInitialized: false,
    _gatePolicyUserModified: false,
    _hydratedGatePolicyRef: null,
    staleTabs: {},
    appliedHostVars: new Set(),
    hostCapabilities: {},
    hostContext: {},
    activeTab: "overview",
    toolName: null,
    toolInput: {},
    hostInputsByTool: {},
    lastHostToolInput: null,
    lastCrosswalkInput: {},
    payload: null,
    tabData: {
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
    },
    tabTimestamps: {
      status: 0,
      scan: 0,
      gate: 0,
      crosswalk: 0,
      remediation: 0,
      domainAudit: 0,
      redteam: 0,
      verifyFix: 0,
      portfolio: 0,
      threatIntel: 0,
      ciInit: 0,
      threatModel: 0
    },
    remediationByFindingId: {},
    crosswalkVersions: {},
    _lruOrders: { rem: [], cw: [] },
    _lastJsonCrosswalk: null,
    _latestGateBlockers: [],
    lastSarifExport: null,
    lastSarifTruncated: false,
    reportBarOpen: false,
    pinnedContext: [],
    lastAiConversationId: "",
    activeAiConversationId: "",
    aiConversations: [],
    auxPaneSupported: true,
    hydratingProject: "",
    displayMode: "inline",
    isFullscreen: false,
    historySnapshots: [],
    historyArtifacts: {
      baselines: [],
      vex_docs: [],
      git_refs: []
    },
    uiPrefs: {
      drawerWidth: 400
    },
    findingsView: {
      kind: "findings",
      search: "",
      severity: "all",
      triage: "all",
      triageFlags: {
        kev: false,
        sla_breached: false,
        regressed: false,
        vex: "all"
      },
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
    },
    savedPresets: DEFAULT_SAVED_PRESETS.map(clonePreset),
    triagePresets: {
      activeId: "",
      activePreset: null
    },
    crosswalkFilter: {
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
    },
    remediationView: {
      wrapLines: true,
      diffMode: "unified",
      activeKey: "",
      showFull: false,
      showFullKey: "",
      verifyMode: "work",
      verifyTargetArg: ""
    },
    auditFilter: {
      search: "",
      domain: "all",
      status: "all",
      showAll: false,
      expanded: new Set(),
      probeOpen: false,
      vfFormOpen: false,
      daSort: { key: "", dir: "desc" },
      rtSort: { key: "", dir: "desc" }
    },
    portfolioFilter: createDefaultPortfolioFilter(),
    gatePolicy: createDefaultGatePolicy(),
    ovCiOpen: false,
    ovCiPlatform: "github",
    threatIntelUi: createDefaultThreatIntelUi(),
    commandPalette: {
      open: false,
      query: "",
      activeIdx: 0,
      items: []
    },
    shortcutsOpen: false,
    copyFallbackOpen: false,
    _modalReturnFocus: null,
    portfolioProjects: [],
    portfolioTargets: [],
    projectPath: "",
    stateDir: "",
    lastHeight: 0
  };

  function markTabDirty(name) {
    if (!state.dirtyTabs) state.dirtyTabs = new Set();
    if (TAB_ORDER.includes(name)) state.dirtyTabs.add(name);
  }

  function markAllTabsDirty() {
    if (!state.dirtyTabs) state.dirtyTabs = new Set();
    for (const t of TAB_ORDER) state.dirtyTabs.add(t);
  }

  function renderTabByName(name) {
    if (state.dirtyTabs) state.dirtyTabs.delete(name);
    if (name === "overview" && typeof renderOverview === "function") renderOverview();
    else if (name === "findings" && typeof renderFindings === "function") renderFindings();
    else if (name === "crosswalk" && typeof renderCrosswalk === "function") renderCrosswalk();
    else if (name === "remediation" && typeof renderRemediation === "function") renderRemediation();
    else if (name === "audits" && typeof renderAudits === "function") renderAudits();
    else if (name === "portfolio" && typeof renderPortfolio === "function") renderPortfolio();
  }

  function selectTab(name, opts) {
    if (!TAB_ORDER.includes(name)) return;
    if (typeof closeOpenMenus === "function") closeOpenMenus(null);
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
    if (!(opts && opts.skipRender) && state.dirtyTabs && state.dirtyTabs.has(name)) {
      renderTabByName(name);
      if (typeof applyBusyState === "function") applyBusyState(state.inFlightCount > 0);
    }
    if (typeof requestNotifySize === "function") requestNotifySize();
  }

  function applyDrawerWidthPref(rawWidth) {
    const num = Number(rawWidth);
    if (!Number.isFinite(num)) return;
    const clamped = Math.max(340, Math.min(640, Math.round(num)));
    if (!state.uiPrefs || typeof state.uiPrefs !== "object") state.uiPrefs = {};
    state.uiPrefs.drawerWidth = clamped;
    if (document.documentElement && document.documentElement.style) {
      document.documentElement.style.setProperty("--drawer-w", clamped + "px");
    }
  }

  function applyUiPrefsPayload(payload) {
    if (!payload || typeof payload !== "object") return false;
    const src = (payload.state && typeof payload.state === "object")
      ? payload.state
      : ((payload.prefs && typeof payload.prefs === "object") ? payload.prefs : payload);
    let changed = false;

    const loadedPresets = Array.isArray(src.savedPresets) ? src.savedPresets : (Array.isArray(src.saved_presets) ? src.saved_presets : null);
    if (loadedPresets) {
      const custom = loadedPresets
        .filter((p) => p && typeof p === "object" && !p.builtin && p.id && p.name)
        .slice(0, LRU_MAX_ENTRIES)
        .map(clonePreset);
      state.savedPresets = DEFAULT_SAVED_PRESETS.map(clonePreset).concat(custom);
      changed = true;
    }

    const gp = (src.gatePolicy && typeof src.gatePolicy === "object")
      ? src.gatePolicy
      : ((src.gate_policy && typeof src.gate_policy === "object") ? src.gate_policy : null);
    if (gp && !state.tabData.gate) {
      const next = createDefaultGatePolicy();
      if (typeof gp.fail_on === "string" && gp.fail_on.trim()) next.fail_on = gp.fail_on.trim();
      if (typeof gp.fail_on_kev === "boolean") next.fail_on_kev = gp.fail_on_kev;
      if (gp.fail_on_epss != null) next.fail_on_epss = String(gp.fail_on_epss).trim();
      if (typeof gp.fail_on_sla_breach === "boolean") next.fail_on_sla_breach = gp.fail_on_sla_breach;
      if (gp.deny_license != null) {
        next.deny_license = Array.isArray(gp.deny_license) ? gp.deny_license.join(", ") : String(gp.deny_license);
      }
      if (gp.max_open != null) next.max_open = String(gp.max_open).trim();
      if (typeof gp.baseline === "string") next.baseline = gp.baseline;
      if (typeof gp.new_only === "boolean") next.new_only = gp.new_only;
      if (typeof gp.base === "string") next.base = gp.base;
      if (typeof gp.target === "string") next.target = gp.target;
      if (typeof gp.vex === "string") next.vex = gp.vex;
      if (typeof gp.ignore_vex_not_affected === "boolean") next.ignore_vex_not_affected = gp.ignore_vex_not_affected;
      state.gatePolicy = next;
      state._gatePolicyUserModified = false;
      changed = true;
    }

    const prefs = (src.uiPrefs && typeof src.uiPrefs === "object")
      ? src.uiPrefs
      : ((src.ui_prefs && typeof src.ui_prefs === "object") ? src.ui_prefs : null);
    if (prefs) {
      if (prefs.drawerWidth != null) {
        applyDrawerWidthPref(prefs.drawerWidth);
        changed = true;
      }
      if (prefs.diffMode === "split" || prefs.diffMode === "unified") {
        state.remediationView.diffMode = prefs.diffMode;
        changed = true;
      }
      if (typeof prefs.wrapLines === "boolean") {
        state.remediationView.wrapLines = prefs.wrapLines;
        changed = true;
      }
    }
    return changed;
  }

  function isUnknownToolResponse(res, err) {
    const txt = err && err.message
      ? String(err.message)
      : ((res && Array.isArray(res.content) && res.content[0] && res.content[0].text) ? String(res.content[0].text) : "");
    return (err && err.code === -32601) || /unknown tool|method not found|not found/i.test(txt);
  }

  async function loadUiPrefs(opts) {
    if (!state._uiStateToolSupported || !state.hostCapabilities || !state.hostCapabilities.serverTools) return null;
    if (typeof callServerTool !== "function" || typeof parsePayload !== "function") return null;
    const o = opts || {};
    const proj = o.project || state.projectPath || "";
    const sd = o.state_dir || state.stateDir || "";
    if (!proj && !sd) return null;
    const seq = ++state._prefsSeq;
    const epoch = state.contextEpoch || 0;
    const args = {};
    if (proj) args.project = proj;
    if (sd) args.state_dir = sd;
    try {
      const res = await callServerTool("appsec_ui_state_get", args, { silent: true });
      if (seq !== state._prefsSeq || epoch !== (state.contextEpoch || 0)) return null;
      if (res && res.isError) {
        if (isUnknownToolResponse(res, null)) state._uiStateToolSupported = false;
        return null;
      }
      const parsed = parsePayload(res);
      if (parsed && applyUiPrefsPayload(parsed)) {
        markTabDirty("overview");
        markTabDirty("findings");
        if (state.activeTab === "overview" || state.activeTab === "findings") {
          renderTabByName(state.activeTab);
          if (typeof applyBusyState === "function") applyBusyState(state.inFlightCount > 0);
        }
      }
      return parsed;
    } catch (err) {
      if (isUnknownToolResponse(null, err)) state._uiStateToolSupported = false;
      return null;
    }
  }

  let saveUiPrefsTimer = null;

  async function saveUiPrefsNow(opts) {
    if (!state._uiStateToolSupported || !state.hostCapabilities || !state.hostCapabilities.serverTools) return false;
    if (typeof callServerTool !== "function") return false;
    const o = opts || {};
    const proj = o.project || state.projectPath || "";
    const sd = o.state_dir || state.stateDir || "";
    if (!proj && !sd) return false;
    const customPresets = Array.isArray(state.savedPresets)
      ? state.savedPresets.filter((p) => p && !p.builtin).slice(0, LRU_MAX_ENTRIES)
      : [];
    const args = {
      savedPresets: customPresets,
      gatePolicy: state.gatePolicy || createDefaultGatePolicy(),
      uiPrefs: {
        drawerWidth: (state.uiPrefs && state.uiPrefs.drawerWidth) || 400,
        diffMode: (state.remediationView && state.remediationView.diffMode) || "unified",
        wrapLines: state.remediationView ? state.remediationView.wrapLines !== false : true
      }
    };
    if (proj) args.project = proj;
    if (sd) args.state_dir = sd;
    try {
      const res = await callServerTool("appsec_ui_state_set", args, { silent: true });
      if (res && res.isError) {
        if (isUnknownToolResponse(res, null)) state._uiStateToolSupported = false;
        return false;
      }
      return true;
    } catch (err) {
      if (isUnknownToolResponse(null, err)) state._uiStateToolSupported = false;
      return false;
    }
  }

  function saveUiPrefs(opts) {
    if (!state._uiStateToolSupported || !state.hostCapabilities || !state.hostCapabilities.serverTools) return;
    if (opts && opts.immediate) {
      if (saveUiPrefsTimer) {
        clearTimeout(saveUiPrefsTimer);
        saveUiPrefsTimer = null;
      }
      saveUiPrefsNow(opts);
      return;
    }
    if (saveUiPrefsTimer) clearTimeout(saveUiPrefsTimer);
    saveUiPrefsTimer = setTimeout(() => {
      saveUiPrefsTimer = null;
      saveUiPrefsNow(opts);
    }, 250);
  }

  function populateHistoryDatalists() {
    const arts = state.historyArtifacts || {};
    const fillList = (id, values) => {
      const dl = document.getElementById(id);
      if (!dl) return;
      const arr = Array.isArray(values) ? values : [];
      const seen = new Set();
      const opts = [];
      for (const raw of arr) {
        const val = typeof raw === "string"
          ? raw.trim()
          : (raw && typeof raw === "object" ? String(raw.path || raw.ref || raw.name || raw.value || "").trim() : "");
        if (!val || seen.has(val)) continue;
        seen.add(val);
        const label = (raw && typeof raw === "object" && raw.label) ? String(raw.label).trim() : "";
        opts.push("<option value='" + (typeof esc === "function" ? esc(val) : val.replace(/'/g, "&#39;")) + "'" +
          (label ? " label='" + (typeof esc === "function" ? esc(label) : label.replace(/'/g, "&#39;")) + "'" : "") + "></option>");
      }
      dl.innerHTML = opts.join("");
    };
    fillList("baseline-path-list", arts.baselines || arts.sarif_paths || arts.baseline_paths);
    fillList("vex-path-list", arts.vex_docs || arts.vex_paths);
    fillList("git-ref-list", arts.git_refs || arts.refs);
  }

  async function refreshHistoryDatalists(opts) {
    if (!state._uiHistoryToolSupported || !state.hostCapabilities || !state.hostCapabilities.serverTools) {
      populateHistoryDatalists();
      return null;
    }
    if (typeof callServerTool !== "function" || typeof parsePayload !== "function") return null;
    const o = opts || {};
    const proj = o.project || state.projectPath || "";
    const sd = o.state_dir || state.stateDir || "";
    if (!proj && !sd) {
      populateHistoryDatalists();
      return null;
    }
    const seq = ++state._historySeq;
    const epoch = state.contextEpoch || 0;
    const args = {};
    if (proj) args.project = proj;
    if (sd) args.state_dir = sd;
    try {
      const res = await callServerTool("appsec_ui_history", args, { silent: true });
      if (seq !== state._historySeq || epoch !== (state.contextEpoch || 0)) return null;
      if (res && res.isError) {
        if (isUnknownToolResponse(res, null)) state._uiHistoryToolSupported = false;
        return null;
      }
      const parsed = parsePayload(res);
      if (!parsed || typeof parsed !== "object") return null;
      const snaps = Array.isArray(parsed.snapshots)
        ? parsed.snapshots
        : (Array.isArray(parsed.posture_snapshots) ? parsed.posture_snapshots : []);
      state.historySnapshots = snaps;
      state.historyArtifacts = {
        baselines: Array.isArray(parsed.baselines) ? parsed.baselines : (Array.isArray(parsed.baseline_paths) ? parsed.baseline_paths : []),
        vex_docs: Array.isArray(parsed.vex_docs) ? parsed.vex_docs : (Array.isArray(parsed.vex_paths) ? parsed.vex_paths : []),
        git_refs: Array.isArray(parsed.git_refs) ? parsed.git_refs : (Array.isArray(parsed.refs) ? parsed.refs : []),
        artifacts: Array.isArray(parsed.artifacts) ? parsed.artifacts : []
      };
      populateHistoryDatalists();
      if (snaps.length >= 2) {
        markTabDirty("overview");
        markTabDirty("portfolio");
        if (state.activeTab === "overview" || state.activeTab === "portfolio") {
          renderTabByName(state.activeTab);
          if (typeof applyBusyState === "function") applyBusyState(state.inFlightCount > 0);
        }
      }
      return parsed;
    } catch (err) {
      if (isUnknownToolResponse(null, err)) state._uiHistoryToolSupported = false;
      return null;
    }
  }
