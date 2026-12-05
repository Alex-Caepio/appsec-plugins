  let cwReqSeq = 0;
  let cwPageSeq = 0;
  const CW_SCHEMA_FRAMEWORKS = new Set(["nist_ssdf", "pci_dss_v4", "soc2", "iso_27001"]);
  const CW_SCHEMA_STATUSES = new Set([
    "all", "satisfied", "partial", "gap", "not_tested",
    "fail", "warn", "pass", "info", "vulnerable", "blocked"
  ]);
  const cwCollatorNum = (typeof Intl !== "undefined" && typeof Intl.Collator === "function")
    ? new Intl.Collator(undefined, { numeric: true, sensitivity: "base" })
    : null;
  const cwControlsCache = new WeakMap();
  const cwExtraHayCache = typeof WeakMap === "function" ? new WeakMap() : null;
  let cwDeltaCache = { v4: null, v5: null, fp4: "", fp5: "", result: null };
  let cwRenderedRowMeta = new Map();

  function cwNumOrNull(val) {
    if (typeof val !== "number" && typeof val !== "string") return null;
    if (typeof val === "string" && val.trim() === "") return null;
    const n = Number(val);
    return Number.isFinite(n) ? n : null;
  }

  function cwCmpText(a, b) {
    if (typeof compareText === "function") return compareText(a, b);
    const sa = String(a == null ? "" : a);
    const sb = String(b == null ? "" : b);
    return cwCollatorNum ? cwCollatorNum.compare(sa, sb) : sa.localeCompare(sb);
  }

  function normalizeSchemaCrosswalkFramework(fw) {
    const raw = String(fw == null ? "" : fw).trim().toLowerCase();
    if (!raw || raw === "all") return "";
    if (CW_SCHEMA_FRAMEWORKS.has(raw)) return raw;
    if (raw === "pci_dss" || raw === "pci-dss" || raw === "pci-dss-v4") return "pci_dss_v4";
    if (raw === "iso27001" || raw === "iso-27001") return "iso_27001";
    if (raw === "nist-ssdf") return "nist_ssdf";
    return "";
  }

  function setCwControlMeta(c, fwKey, fwTitle) {
    const kVal = c.framework || fwKey;
    const tVal = c.framework_title || fwTitle;
    if (!Object.isFrozen(c)) {
      try {
        if (c._fwKey !== kVal) {
          Object.defineProperty(c, "_fwKey", { value: kVal, writable: true, enumerable: false, configurable: true });
        }
        if (c._fwTitle !== tVal) {
          Object.defineProperty(c, "_fwTitle", { value: tVal, writable: true, enumerable: false, configurable: true });
        }
        return c;
      } catch (_) {}
    }
    const clone = Object.assign({}, c, { _fwKey: kVal, _fwTitle: tVal });
    if (typeof c._hay === "string") {
      try {
        Object.defineProperty(clone, "_hay", { value: c._hay, writable: true, enumerable: false, configurable: true });
      } catch (_) {
        clone._hay = c._hay;
      }
    }
    return clone;
  }

  function getCrosswalkControls(data) {
    if (!data || typeof data !== "object") return [];
    if (Array.isArray(data.frameworks)) {
      let fwSig = String(data.frameworks.length);
      for (const fw of data.frameworks) {
        fwSig += ":" + (fw && Array.isArray(fw.controls) ? fw.controls.length : 0);
      }
      const cached = cwControlsCache.get(data);
      if (cached && cached.sig === fwSig) return cached.items;
      const merged = [];
      for (const fw of data.frameworks) {
        if (!fw || typeof fw !== "object" || !Array.isArray(fw.controls)) continue;
        const fwKey = fw.framework || fw.id || fw.title || fw.name || "";
        const fwTitle = fw.title || fw.framework_title || fw.framework || fw.name || fwKey;
        for (const c of fw.controls) {
          if (!c || typeof c !== "object") continue;
          merged.push(setCwControlMeta(c, fwKey, fwTitle));
        }
      }
      if (merged.length) {
        cwControlsCache.set(data, { sig: fwSig, items: merged });
        return merged;
      }
    }
    if (Array.isArray(data.controls)) return data.controls;
    if (Array.isArray(data.crosswalk)) return data.crosswalk;
    return [];
  }

  function stripAsvsCodePrefix(val) {
    return String(val == null ? "" : val).replace(/^ASVS(?:5|4)?-/i, "");
  }

  function normCrosswalkStatus(status) {
    return String(status || "").trim().toLowerCase().replace(/\s+/g, "_");
  }

  function canonicalCrosswalkStatus(status) {
    const s = normCrosswalkStatus(status);
    if (s === "satisfied" || s === "pass" || s === "passed") return "satisfied";
    if (s === "partial" || s === "warn" || s === "warning") return "partial";
    if (s === "gap" || s === "fail" || s === "failed" || s === "vulnerable" || s === "blocked") return "gap";
    if (s === "not_tested" || s === "untested") return "not_tested";
    return s;
  }

  function cwStatusRank(status) {
    const s = canonicalCrosswalkStatus(status);
    if (s === "gap") return 0;
    if (s === "partial") return 1;
    if (s === "not_tested") return 2;
    if (s === "satisfied") return 3;
    return 2;
  }

  function cwControlCompositeKey(c) {
    if (!c || typeof c !== "object") return "";
    return String(c._fwKey || c.framework || "") + "::" + String(c.control_id || c.id || "");
  }

  function cwVersionFingerprint(d) {
    if (!d || typeof d !== "object") return "";
    const ctrls = getCrosswalkControls(d);
    const s = d.summary && typeof d.summary === "object" ? d.summary : null;
    const first = ctrls[0];
    const last = ctrls.length ? ctrls[ctrls.length - 1] : null;
    return [
      d.project || "",
      d.standard_version || d.asvs_version || d.standard || "",
      ctrls.length,
      s ? (s.readiness_pct + ":" + s.satisfied + ":" + s.partial + ":" + s.gap + ":" + s.not_tested) : "",
      first ? (cwControlCompositeKey(first) + "=" + first.status) : "",
      last ? (cwControlCompositeKey(last) + "=" + last.status) : ""
    ].join("|");
  }

  function buildCrosswalkDeltaLookup(v4Data, v5Data) {
    if (!v4Data || !v5Data) {
      return {
        deltaByKey: new Map(),
        deltaByCtrlId: new Map(),
        ambigCtrlIds: new Set(),
        improved: 0,
        regressed: 0,
        newGaps: 0,
        downgraded: 0,
        unchanged: 0,
        added: 0,
        removed: 0,
        totalChanged: 0
      };
    }
    const fp4 = cwVersionFingerprint(v4Data);
    const fp5 = cwVersionFingerprint(v5Data);
    if (cwDeltaCache.result && cwDeltaCache.v4 === v4Data && cwDeltaCache.v5 === v5Data && cwDeltaCache.fp4 === fp4 && cwDeltaCache.fp5 === fp5) {
      return cwDeltaCache.result;
    }
    const deltaByKey = new Map();
    const deltaByCtrlId = new Map();
    const ambigCtrlIds = new Set();
    let improved = 0;
    let regressed = 0;
    let newGaps = 0;
    let downgraded = 0;
    let unchanged = 0;
    let added = 0;
    let removed = 0;
    const c4 = getCrosswalkControls(v4Data);
    const c5 = getCrosswalkControls(v5Data);
    const map4 = new Map();
    const map5 = new Map();
    for (const c of c4) {
      const k = cwControlCompositeKey(c);
      if (k) map4.set(k, { raw: normCrosswalkStatus(c.status), canon: canonicalCrosswalkStatus(c.status) });
    }
    for (const c of c5) {
      const k = cwControlCompositeKey(c);
      if (k) map5.set(k, { raw: normCrosswalkStatus(c.status), canon: canonicalCrosswalkStatus(c.status) });
    }
    const rank = (canon) => canon === "satisfied" ? 3 : (canon === "partial" ? 2 : (canon === "not_tested" ? 1 : (canon === "gap" ? 0 : 1)));
    const fmt = (s) => (s || "-").replace(/_/g, " ");
    const recordEntry = (key, info) => {
      deltaByKey.set(key, info);
      const sep = key.indexOf("::");
      const cid = sep >= 0 ? key.slice(sep + 2) : key;
      if (!cid) return;
      if (deltaByCtrlId.has(cid)) {
        ambigCtrlIds.add(cid);
      } else {
        deltaByCtrlId.set(cid, info);
      }
    };
    const allKeys = new Set([...map4.keys(), ...map5.keys()]);
    for (const k of allKeys) {
      const has4 = map4.has(k);
      const has5 = map5.has(k);
      const e4 = map4.get(k);
      const e5 = map5.get(k);
      const s4 = e4 ? e4.raw : "";
      const s5 = e5 ? e5.raw : "";
      const c4st = e4 ? e4.canon : "";
      const c5st = e5 ? e5.canon : "";
      if (has4 && has5) {
        if (s4 === s5) {
          unchanged++;
          continue;
        }
        const r4 = rank(c4st);
        const r5 = rank(c5st);
        if (c5st === "gap" && c4st !== "gap") {
          regressed++;
          newGaps++;
          recordEntry(k, {
            kind: "regressed",
            cls: "danger",
            label: "New gap in v5",
            detail: "ASVS v4: " + fmt(s4) + " \u2192 v5: " + fmt(s5)
          });
        } else if (r5 > r4) {
          improved++;
          recordEntry(k, {
            kind: "improved",
            cls: "success",
            label: "Improved in v5",
            detail: "ASVS v4: " + fmt(s4) + " \u2192 v5: " + fmt(s5)
          });
        } else {
          if (r5 < r4) {
            regressed++;
            downgraded++;
          }
          recordEntry(k, {
            kind: r5 < r4 ? "regressed" : "changed",
            cls: r5 < r4 ? "warning" : "info",
            label: "Status changed: " + fmt(s4) + " \u2192 " + fmt(s5),
            detail: "ASVS v4: " + fmt(s4) + " \u2192 v5: " + fmt(s5)
          });
        }
      } else if (has5) {
        added++;
        if (c5st === "gap") newGaps++;
        recordEntry(k, {
          kind: c5st === "gap" ? "regressed" : "added",
          cls: c5st === "gap" ? "danger" : "info",
          label: c5st === "gap" ? "New gap in v5" : "New in v5",
          detail: "Added in ASVS v5 (" + fmt(s5) + ")"
        });
      } else if (has4) {
        removed++;
        recordEntry(k, {
          kind: "removed",
          cls: "neutral",
          label: "Status changed: v4 only (" + fmt(s4) + ")",
          detail: "Present in ASVS v4 (" + fmt(s4) + "), omitted in v5"
        });
      }
    }
    const out = {
      deltaByKey,
      deltaByCtrlId,
      ambigCtrlIds,
      improved,
      regressed,
      newGaps,
      downgraded,
      unchanged,
      added,
      removed,
      totalChanged: deltaByKey.size
    };
    cwDeltaCache = { v4: v4Data, v5: v5Data, fp4, fp5, result: out };
    return out;
  }

  function lookupControlDelta(deltaInfo, c) {
    if (!deltaInfo || !c) return null;
    const k = cwControlCompositeKey(c);
    if (k && deltaInfo.deltaByKey.has(k)) return deltaInfo.deltaByKey.get(k);
    const cid = String(c.control_id || c.id || "");
    if (cid && !deltaInfo.ambigCtrlIds.has(cid) && deltaInfo.deltaByCtrlId.has(cid)) {
      return deltaInfo.deltaByCtrlId.get(cid);
    }
    return null;
  }

  function renderReadinessGaugeSvg(pct) {
    const clamped = Number.isFinite(pct) ? Math.max(0, Math.min(100, pct)) : 0;
    const r = 44;
    const cx = 60;
    const cy = 60;
    const circ = 2 * Math.PI * r;
    const dashOffset = circ * (1 - clamped / 100);
    const strokeCol = clamped >= 80 ? "var(--fg-success)" : (clamped >= 40 ? "var(--fg-warning)" : "var(--fg-danger)");
    return "<div class='gauge-wrap'>" +
      "<svg viewBox='0 0 120 120' width='84' height='84' role='img' aria-label='Overall readiness " + esc(clamped.toFixed(1)) + "%'>" +
        "<circle cx='" + cx + "' cy='" + cy + "' r='" + r + "' fill='none' stroke='var(--bg-tertiary)' stroke-width='9'></circle>" +
        "<circle cx='" + cx + "' cy='" + cy + "' r='" + r + "' fill='none' stroke='" + strokeCol + "' stroke-width='9' stroke-linecap='round' " +
          "stroke-dasharray='" + circ.toFixed(2) + "' stroke-dashoffset='" + dashOffset.toFixed(2) + "' transform='rotate(-90 " + cx + " " + cy + ")'></circle>" +
        "<text x='60' y='56' text-anchor='middle' dominant-baseline='middle' fill='var(--fg-primary)' font-size='20' font-weight='700'>" + esc(clamped.toFixed(0)) + "%</text>" +
        "<text x='60' y='77' text-anchor='middle' fill='var(--fg-secondary)' font-size='11.5' font-weight='600'>READINESS</text>" +
      "</svg>" +
    "</div>";
  }

  function buildCrosswalkGapsMarkdown(data, controls) {
    const activeVer = normalizeAsvsVersion((data && (data.standard_version || data.asvs_version || data.standard)) || "") || "asvs_v4";
    const gaps = controls.filter((c) => {
      const st = canonicalCrosswalkStatus(c.status);
      return st === "gap" || st === "partial";
    });
    const lines = [
      "# AppSec Compliance Crosswalk (" + (activeVer === "asvs_v5" ? "ASVS 5.0" : "ASVS 4.0") + ")",
      state.projectPath ? "Project: `" + state.projectPath + "`" : "",
      "Gaps & Partial Controls: " + gaps.length + " / " + controls.length,
      ""
    ];
    for (const c of gaps) {
      const fw = c._fwTitle || c.framework_title || c.framework || "-";
      const cid = c.control_id || c.id || "-";
      const v4 = formatTagVal(c.asvs_v4_ids).map(stripAsvsCodePrefix);
      const v5 = formatTagVal(c.asvs_v5_ids).map(stripAsvsCodePrefix);
      const cwe = formatTagVal(c.cwe_ids).concat(formatTagVal(c.cwe));
      const openIds = formatTagVal(c.open_finding_ids);
      lines.push("- **[" + String(c.status || "-").toUpperCase() + "] `" + cid + "` (" + fw + ")**: " + (c.requirement || c.title || "-"));
      if (c.status_reason) lines.push("  - Reason: " + c.status_reason);
      if (v4.length) lines.push("  - ASVS v4: " + v4.join(", "));
      if (v5.length) lines.push("  - ASVS v5: " + v5.join(", "));
      if (cwe.length) lines.push("  - CWE: " + cwe.join(", "));
      if (openIds.length) lines.push("  - Open Findings: " + openIds.join(", "));
    }
    return lines.filter((l) => l !== "").join("\n");
  }

  function computeCrosswalkReadinessPct(cwData) {
    if (!cwData || typeof cwData !== "object") return null;
    const sumPct = cwData.summary ? cwNumOrNull(cwData.summary.readiness_pct) : null;
    if (sumPct !== null) return sumPct;
    const fwSrc = cwData.frameworks || (cwData.crosswalk && !Array.isArray(cwData.crosswalk) ? cwData.crosswalk : null);
    if (fwSrc && typeof fwSrc === "object") {
      const vals = Array.isArray(fwSrc) ? fwSrc : Object.values(fwSrc);
      let wSum = 0;
      let wTot = 0;
      let uSum = 0;
      let uCnt = 0;
      for (const info of vals) {
        if (!info || typeof info !== "object") continue;
        const r = cwNumOrNull(info.readiness_pct != null ? info.readiness_pct : info.pct);
        if (r === null) continue;
        const wt = cwNumOrNull(info.total_controls != null ? info.total_controls : info.total) ??
          ((cwNumOrNull(info.satisfied) || 0) + (cwNumOrNull(info.partial) || 0) + (cwNumOrNull(info.gap) || 0) + (cwNumOrNull(info.not_tested) || 0));
        uSum += r;
        uCnt++;
        if (wt > 0) {
          wSum += r * wt;
          wTot += wt;
        }
      }
      if (wTot > 0) return wSum / wTot;
      if (uCnt > 0) return uSum / uCnt;
    }
    const ctrls = getCrosswalkControls(cwData);
    if (!ctrls.length) return null;
    let score = 0;
    for (const c of ctrls) {
      const s = canonicalCrosswalkStatus(c.status);
      if (s === "satisfied") score += 1;
      else if (s === "partial") score += 0.5;
    }
    return (score / ctrls.length) * 100;
  }

  function renderAsvsVersionDeltaHtml(v4Data, v5Data, deltaInfoOverride) {
    if (!v4Data || !v5Data) return "";
    const p4 = computeCrosswalkReadinessPct(v4Data);
    const p5 = computeCrosswalkReadinessPct(v5Data);
    const deltaInfo = deltaInfoOverride || buildCrosswalkDeltaLookup(v4Data, v5Data);
    const cf = state.crosswalkFilter;
    const delta = (p4 != null && p5 != null) ? (p5 - p4) : null;
    const deltaText = delta != null ? ((delta >= 0 ? "+" : "") + delta.toFixed(1) + "%") : "";
    const deltaCls = delta == null ? "neutral" : (delta > 0 ? "success" : (delta < 0 ? "danger" : "neutral"));
    const isPartialDelta = Boolean(
      isCrosswalkDataTruncated(v4Data, getCrosswalkControls(v4Data)) ||
      isCrosswalkDataTruncated(v5Data, getCrosswalkControls(v5Data))
    );
    const newGapCount = deltaInfo.newGaps != null ? deltaInfo.newGaps : deltaInfo.regressed;
    const downgradedCount = deltaInfo.downgraded || 0;
    return "<div class='card mb-10 p-10'>" +
      "<div class='card-title mb-4'>" +
        "<div class='actions-row'><span>ASVS v4 vs v5 Delta</span>" +
          (deltaText ? "<span class='pill " + deltaCls + " tabular'>" + esc(deltaText) + "</span>" : "") +
          (isPartialDelta ? "<span class='pill warning'>Partial slice</span>" : "") +
        "</div>" +
        "<div class='actions-row'>" +
          (deltaInfo.totalChanged > 0
            ? "<button type='button' id='cw-delta-only-btn' class='compact' aria-pressed='" + (cf.deltaOnly ? "true" : "false") + "'>" +
                (cf.deltaOnly ? "Showing Changed (" + deltaInfo.totalChanged + ")" : "Changed Only (" + deltaInfo.totalChanged + ")") +
              "</button>"
            : "") +
          "<span class='mono muted tabular'>" +
            (p4 != null ? "v4: " + p4.toFixed(1) + "%" : "v4 loaded") + " \u2192 " + (p5 != null ? "v5: " + p5.toFixed(1) + "%" : "v5 loaded") +
          "</span>" +
        "</div>" +
      "</div>" +
      "<div class='badge-row mt-0'>" +
        "<span class='pill success tabular'>" + esc(deltaInfo.improved) + " improved in v5</span>" +
        "<span class='pill danger tabular'>" + esc(newGapCount) + " new gaps in v5</span>" +
        (downgradedCount > 0 ? "<span class='pill warning tabular'>" + esc(downgradedCount) + " downgraded</span>" : "") +
        "<span class='pill neutral tabular'>" + esc(deltaInfo.unchanged) + " unchanged</span>" +
        (deltaInfo.added > 0 ? "<span class='pill info tabular'>" + esc(deltaInfo.added) + " new in v5</span>" : "") +
        (deltaInfo.removed > 0 ? "<span class='pill neutral tabular'>" + esc(deltaInfo.removed) + " removed from v4</span>" : "") +
      "</div>" +
    "</div>";
  }

  function syncCrosswalkClearLink() {
    const clearEl = document.getElementById("cw-clear-link");
    if (!clearEl) return;
    const cf = state.crosswalkFilter;
    const isFiltered = Boolean(cf.search.trim() || cf.status !== "all" || cf.framework !== "all" || cf.deltaOnly);
    clearEl.classList.toggle("hidden", !isFiltered);
  }

  function getActiveCrosswalkVersion(data) {
    return normalizeAsvsVersion(
      (data && (data.standard_version || data.asvs_version || data.standard)) ||
      (state.toolInput && (state.toolInput.standard || state.toolInput.asvs_version))
    ) || "asvs_v4";
  }

  function hydrateCrosswalkMdMetadata(data, cachedVers) {
    if (!data || typeof data !== "object" || !data.markdown) return null;
    const vers = cachedVers || {};
    const activeAsvs = getActiveCrosswalkVersion(data);
    const candidate = [state._lastJsonCrosswalk, vers[activeAsvs], vers.asvs_v5, vers.asvs_v4]
      .find((v) => v && typeof v === "object" && !v.markdown);
    if (!candidate) return null;
    state._lastJsonCrosswalk = candidate;
    for (const k of ["summary", "frameworks", "controls", "standard_version", "asvs_version", "standard", "total_controls"]) {
      if (data[k] == null && candidate[k] != null) {
        data[k] = candidate[k];
      }
    }
    return candidate;
  }

  function deriveCrosswalkDeclaredTotal(data, totCtrls) {
    if (!data || typeof data !== "object") return 0;
    const passedTot = cwNumOrNull(totCtrls);
    if (passedTot !== null && passedTot > 0) return passedTot;
    const dataTot = cwNumOrNull(data.total_controls);
    if (dataTot !== null && dataTot > 0) return dataTot;
    if (data.summary && typeof data.summary === "object" && !Array.isArray(data.summary)) {
      const sumTot = cwNumOrNull(data.summary.total_controls);
      if (sumTot !== null && sumTot > 0) return sumTot;
      const sSum = (cwNumOrNull(data.summary.satisfied) || 0) + (cwNumOrNull(data.summary.partial) || 0) +
        (cwNumOrNull(data.summary.gap) || 0) + (cwNumOrNull(data.summary.not_tested) || 0);
      if (sSum > 0) return sSum;
    }
    const fwSrc = data.frameworks || (data.summary && typeof data.summary === "object" ? data.summary : null) ||
      (data.crosswalk && !Array.isArray(data.crosswalk) ? data.crosswalk : null);
    if (fwSrc && typeof fwSrc === "object") {
      const vals = Array.isArray(fwSrc) ? fwSrc : Object.values(fwSrc);
      let sum = 0;
      for (const info of vals) {
        if (!info || typeof info !== "object") continue;
        const n = cwNumOrNull(info.total_controls != null ? info.total_controls : info.total);
        if (n !== null && n > 0) sum += n;
        else sum += (cwNumOrNull(info.satisfied) || 0) + (cwNumOrNull(info.partial) || 0) + (cwNumOrNull(info.gap) || 0) + (cwNumOrNull(info.not_tested) || 0);
      }
      if (sum > 0) return sum;
    }
    return 0;
  }

  function isCrosswalkDataTruncated(data, controls, totCtrls) {
    if (!data || typeof data !== "object") return false;
    const ctrls = Array.isArray(controls) ? controls : [];
    const declared = deriveCrosswalkDeclaredTotal(data, totCtrls);
    return Boolean(
      data.truncated ||
      data.summary_only ||
      (declared > ctrls.length && (ctrls.length > 0 || declared > 0)) ||
      (data.returned_controls != null && declared > Number(data.returned_controls))
    );
  }

  async function fetchCrosswalkPage(newOffset, limitOverride) {
    const cf = state.crosswalkFilter;
    const data = state.tabData.crosswalk;
    cf.pageOffset = Math.max(0, Number(newOffset || 0));
    if (limitOverride != null) {
      cf.pageLimit = Math.max(1, Math.min(200, Number(limitOverride) || 100));
    }
    if (!state.hostCapabilities || !state.hostCapabilities.serverTools) return null;
    const activeAsvs = getActiveCrosswalkVersion(data);
    const schemaFw = normalizeSchemaCrosswalkFramework(cf.framework);
    const rawSt = String(cf.status || "").trim().toLowerCase();
    const args = {
      kind: "crosswalk",
      offset: cf.pageOffset,
      limit: Math.max(1, Math.min(200, Number(cf.pageLimit || cf.limit || 100))),
      asvs_version: activeAsvs,
      standard: activeAsvs
    };
    if (schemaFw) args.framework = schemaFw;
    cf._pageOmittedFramework = Boolean(cf.framework && cf.framework !== "all" && !schemaFw);
    if (rawSt && rawSt !== "all" && CW_SCHEMA_STATUSES.has(rawSt)) args.status = rawSt;
    if (cf.search && cf.search.trim()) args.search = cf.search.trim();
    const sd = state.stateDir || (data && data.state_dir) || "";
    const proj = state.projectPath || (data && data.project) || "";
    if (sd) args.state_dir = sd;
    else if (proj) args.project = proj;

    const reqSeq = ++cwPageSeq;
    const reqEpoch = state.contextEpoch || 0;
    const targetProj = state.projectPath || "";
    const useHelper = typeof pageFindingsKind === "function";
    if (!useHelper) {
      setStatus("Loading crosswalk page...", "info");
      setToolRunning(true);
    }
    let shouldRender = false;
    try {
      const rawRes = useHelper
        ? await pageFindingsKind("crosswalk", args)
        : await callServerTool("appsec_ui_findings_page", args);
      if (reqSeq !== cwPageSeq || reqEpoch !== (state.contextEpoch || 0) || (state.projectPath || "") !== targetProj) {
        if (!useHelper && state.inFlightCount === 0) setToolRunning(false);
        return null;
      }
      if (!useHelper) setToolRunning(false);
      if (!rawRes) {
        return null;
      }
      const parsed = (rawRes.structuredContent || Array.isArray(rawRes.content))
        ? parsePayload(rawRes)
        : rawRes;
      if (rawRes.isError) {
        if (!useHelper) {
          setStatus("Error", "danger");
          showBanner((rawRes.content && rawRes.content[0] && rawRes.content[0].text) || "Failed loading crosswalk page.", "danger");
        }
        return null;
      }
      if (parsed && parsed.cached) {
        const items = Array.isArray(parsed.items) ? parsed.items.filter((it) => it && typeof it === "object") : [];
        parsed.items = items;
        indexSearchHaystacks(items);
        cf.pageResult = parsed;
        cf.pageCacheMiss = false;
        if (!useHelper) restorePostureStatus();
        shouldRender = true;
      } else if (parsed) {
        cf.pageCacheMiss = true;
        if (!useHelper) restorePostureStatus();
        shouldRender = true;
      }
    } catch (err) {
      if (reqSeq !== cwPageSeq || reqEpoch !== (state.contextEpoch || 0)) return null;
      if (!useHelper) {
        setToolRunning(false);
        setStatus("Error", "danger");
        showBanner((err && err.message) || "Failed loading crosswalk page.", "danger");
      }
      return null;
    }
    if (!shouldRender) return null;
    if (state.activeTab === "crosswalk") {
      renderCrosswalk();
      applyBusyState(true);
      requestNotifySize();
    } else {
      markTabDirty("crosswalk");
    }
    return cf.pageResult;
  }

  async function loadCrosswalkAsvsVersion(ver) {
    const data = state.tabData.crosswalk;
    const proj = resolveActiveCrosswalkProject() || (data && data.project) || "";
    if (!ver || !proj) return;
    const cf = state.crosswalkFilter;
    const reqSeq = ++cwReqSeq;
    const reqEpoch = state.contextEpoch || 0;
    const targetProj = state.projectPath || "";
    setStatus("Loading " + ver + "...", "info");
    setToolRunning(true);
    try {
      const cwArgs = { project: proj, asvs_version: ver };
      const sd = state.stateDir || (data && data.state_dir) || "";
      if (sd) cwArgs.state_dir = sd;
      const res = await callServerTool("appsec_crosswalk", cwArgs);
      if (reqSeq !== cwReqSeq || reqEpoch !== (state.contextEpoch || 0) || (state.projectPath || "") !== targetProj) {
        if (state.inFlightCount === 0) setToolRunning(false);
        return;
      }
      if (!(res && res.isError)) {
        cf.pageResult = null;
        cf.pageOffset = 0;
        cf.pageCacheMiss = false;
        cf._pageOmittedFramework = false;
      }
      state.toolInput = cwArgs;
      applyToolResult(res, "appsec_crosswalk");
    } catch (err) {
      if (reqSeq !== cwReqSeq || reqEpoch !== (state.contextEpoch || 0)) return;
      setToolRunning(false);
      setStatus("Error", "danger");
      showBanner((err && err.message) || "Failed loading crosswalk.", "danger");
      if (typeof renderAll === "function") renderAll();
      else {
        renderCrosswalk();
        applyBusyState(true);
        requestNotifySize();
      }
    }
  }

  async function openCrosswalkMarkdownReport() {
    const cf = state.crosswalkFilter;
    const data = state.tabData.crosswalk;
    if (!data) return;
    const activeAsvs = getActiveCrosswalkVersion(data);
    const proj = resolveActiveCrosswalkProject() || data.project || "";
    if (state.hostCapabilities.serverTools && proj) {
      if (!data.markdown) state._lastJsonCrosswalk = data;
      const reqSeq = ++cwReqSeq;
      const reqEpoch = state.contextEpoch || 0;
      const targetProj = state.projectPath || "";
      setStatus("Loading Markdown...", "info");
      setToolRunning(true);
      try {
        const args = { project: proj, asvs_version: activeAsvs, format: "md" };
        const sd = state.stateDir || data.state_dir || "";
        if (sd) args.state_dir = sd;
        const res = await callServerTool("appsec_crosswalk", args);
        if (reqSeq !== cwReqSeq || reqEpoch !== (state.contextEpoch || 0) || (state.projectPath || "") !== targetProj) {
          if (state.inFlightCount === 0) setToolRunning(false);
          return;
        }
        state.toolInput = args;
        applyToolResult(res, "appsec_crosswalk");
      } catch (err) {
        if (reqSeq !== cwReqSeq || reqEpoch !== (state.contextEpoch || 0)) return;
        setToolRunning(false);
        restorePostureStatus();
        showBanner((err && err.message) || "Failed loading Markdown report.", "warning");
        if (typeof renderAll === "function") renderAll();
        else {
          renderCrosswalk();
          applyBusyState(true);
          requestNotifySize();
        }
      }
      return;
    }
    cf.viewMode = "md";
    renderCrosswalk();
    applyBusyState(true);
    requestNotifySize();
  }

  function resolveActiveCrosswalkProject() {
    if (state.projectPath) return state.projectPath;
    const inp = document.getElementById("project-input");
    return inp ? inp.value.trim() : "";
  }

  async function jumpToCrosswalk(tag, opts) {
    const cf = state.crosswalkFilter;
    const tagStr = String(tag || "").trim();
    const jumpEpoch = state.contextEpoch || 0;
    const jumpProj = resolveActiveCrosswalkProject() || "";
    const curCw = state.tabData.crosswalk;
    const targetVer = (opts && opts.asvsVersion) ||
      (/^ASVS4-/i.test(tagStr) ? "asvs_v4" : "") ||
      (curCw ? getActiveCrosswalkVersion(curCw) : "") ||
      normalizeAsvsVersion(state.toolInput && (state.toolInput.asvs_version || state.toolInput.standard)) ||
      "asvs_v5";

    const applyJumpFilter = () => {
      cf.search = tagStr;
      cf.framework = "all";
      cf.status = "all";
      cf.viewMode = "table";
      cf.showAll = false;
      cf.deltaOnly = false;
      cf.pageOffset = 0;
      cf.pageResult = null;
      cf.pageCacheMiss = false;
      cf._pageOmittedFramework = false;
    };
    applyJumpFilter();

    if (curCw && curCw.markdown) {
      const pk = state.projectPath || curCw.project || "_default";
      const cachedVers = (state.crosswalkVersions && state.crosswalkVersions[pk]) || {};
      const lastJson = state._lastJsonCrosswalk && !state._lastJsonCrosswalk.markdown ? state._lastJsonCrosswalk : null;
      const fallbackJson = (lastJson && getActiveCrosswalkVersion(lastJson) === targetVer ? lastJson : null) ||
        cachedVers[targetVer] || lastJson || cachedVers.asvs_v5 || cachedVers.asvs_v4 || null;
      if (fallbackJson && !fallbackJson.markdown) {
        state.tabData.crosswalk = fallbackJson;
      } else if (state.hostCapabilities && state.hostCapabilities.serverTools && jumpProj) {
        const res = await runProjectTool("appsec_crosswalk", jumpProj, state.stateDir || curCw.state_dir || "", { asvs_version: targetVer });
        if (jumpEpoch !== (state.contextEpoch || 0) || (resolveActiveCrosswalkProject() || "") !== jumpProj) return;
        if (res && res.isError) return;
        applyJumpFilter();
      } else {
        delete curCw.markdown;
      }
    } else if (!curCw && state.hostCapabilities && state.hostCapabilities.serverTools) {
      if (jumpProj) {
        const res = await runProjectTool("appsec_crosswalk", jumpProj, state.stateDir, { asvs_version: targetVer });
        if (jumpEpoch !== (state.contextEpoch || 0) || (resolveActiveCrosswalkProject() || "") !== jumpProj) return;
        if (res && res.isError) return;
        applyJumpFilter();
      }
    }

    selectTab("crosswalk", { skipRender: true });
    renderCrosswalk();
    applyBusyState(true);
    requestNotifySize();
    const cwData = state.tabData.crosswalk;
    if (cwData && isCrosswalkDataTruncated(cwData, getCrosswalkControls(cwData)) && state.hostCapabilities && state.hostCapabilities.serverTools) {
      await fetchCrosswalkPage(0);
      if (jumpEpoch !== (state.contextEpoch || 0) || (resolveActiveCrosswalkProject() || "") !== jumpProj) return;
    }
  }

  function flattenCwSearchVal(val, out) {
    if (val == null) return;
    if (Array.isArray(val)) {
      for (const it of val) flattenCwSearchVal(it, out);
    } else if (typeof val === "object") {
      for (const sub of Object.values(val)) flattenCwSearchVal(sub, out);
    } else {
      const s = String(val).trim();
      if (s) out.push(s);
    }
  }

  function getCrosswalkControlSearchText(c) {
    if (!c || typeof c !== "object") return "";
    const base = ensureSearchHaystack(c);
    let extra = cwExtraHayCache ? cwExtraHayCache.get(c) : null;
    if (extra == null) {
      const parts = [];
      for (const k of ["description", "linked_asvs_ids", "top10_2021", "api_top10_2023", "closed_finding_ids", "linked_finding_ids", "finding_ids", "evidence"]) {
        if (c[k] != null) flattenCwSearchVal(c[k], parts);
      }
      extra = parts.join(" ").toLowerCase();
      if (cwExtraHayCache) cwExtraHayCache.set(c, extra);
    }
    return extra ? (base + " " + extra) : base;
  }

  function matchesCrosswalkSearch(c, needle) {
    if (!needle) return true;
    const hay = getCrosswalkControlSearchText(c);
    if (hay.includes(needle)) return true;
    const stripped = needle.replace(/^(?:asvs[-_ ]?v?[45]?[-:_ ]?v?(?=\d)|v(?=\d))/i, "").trim();
    if (stripped && stripped !== needle && hay.includes(stripped)) return true;
    return false;
  }

  function wireCrosswalkTabDelegation(tabEl) {
    if (!tabEl || tabEl.dataset.cwColdWired === "true") return;
    tabEl.dataset.cwColdWired = "true";
    tabEl.addEventListener("click", async (ev) => {
      const target = ev.target;
      if (!target || !target.closest) return;

      const runBtn = target.closest("#cw-cold-run-btn");
      if (runBtn) {
        const proj = resolveActiveCrosswalkProject();
        if (!proj) {
          showBanner("Enter a target project directory path first.", "warning");
          const projInp = document.getElementById("project-input");
          if (projInp && typeof projInp.focus === "function") projInp.focus();
          return;
        }
        const cf = state.crosswalkFilter;
        cf.pageResult = null;
        cf.pageOffset = 0;
        cf.pageCacheMiss = false;
        cf._pageOmittedFramework = false;
        const verSel = document.getElementById("cw-cold-ver-sel");
        const ver = (verSel && verSel.value) || "asvs_v5";
        await runProjectTool("appsec_crosswalk", proj, state.stateDir, { asvs_version: ver });
        return;
      }

      const scanBtn = target.closest("#cw-cold-scan-btn");
      if (scanBtn) {
        const proj = resolveActiveCrosswalkProject();
        if (!proj) {
          showBanner("Enter a target project directory path first.", "warning");
          const projInp = document.getElementById("project-input");
          if (projInp && typeof projInp.focus === "function") projInp.focus();
          return;
        }
        await runProjectTool("appsec_scan", proj, state.stateDir);
      }
    });
  }

  function renderCrosswalkColdStartHtml(title, detailText) {
    const canTools = Boolean(state.hostCapabilities && state.hostCapabilities.serverTools);
    const actionRow = canTools
      ? "<div class='actions-row mt-8'>" +
          selectWrapHtml("cw-cold-ver-sel", "class='busy-lock toolbar-select-compact' aria-label='ASVS version'",
            "<option value='asvs_v5' selected>ASVS 5.0</option>" +
            "<option value='asvs_v4'>ASVS 4.0</option>"
          ) +
          "<button type='button' id='cw-cold-run-btn' class='cta busy-lock'>Run ASVS Crosswalk</button>" +
          "<button type='button' id='cw-cold-scan-btn' class='busy-lock'>Run Scan</button>" +
        "</div>"
      : "<div class='muted text-xs mt-6'>Trigger a compliance crosswalk or security scan from your MCP host to populate controls.</div>";
    return "<div class='card'>" +
      "<div class='card-title'><span>" + esc(title) + "</span></div>" +
      "<div class='muted'>" + esc(detailText) + "</div>" +
      actionRow +
    "</div>";
  }

  function wireCrosswalkToolbar() {
    const cf = state.crosswalkFilter;
    const toolbarEl = document.getElementById("cw-toolbar");
    if (!toolbarEl || toolbarEl.dataset.wired === "true") return;
    toolbarEl.dataset.wired = "true";

    const searchEl = document.getElementById("cw-search");
    const statusSel = document.getElementById("cw-status-select");
    const fwSel = document.getElementById("cw-fw-select");
    const clearEl = document.getElementById("cw-clear-link");

    const applyFilterChange = (fullRender) => {
      const data = state.tabData.crosswalk;
      const controls = getCrosswalkControls(data);
      const isTruncated = isCrosswalkDataTruncated(data, controls);
      if (isTruncated && !cf.pageCacheMiss && !cf.deltaOnly && state.hostCapabilities && state.hostCapabilities.serverTools) {
        fetchCrosswalkPage(0);
        return;
      }
      cf.pageOffset = 0;
      if (fullRender) renderCrosswalk();
      else renderCrosswalkResults();
      applyBusyState(true);
      requestNotifySize();
    };

    const debouncedCwSearch = debounce(() => {
      applyFilterChange(false);
    }, 180);

    if (searchEl) {
      searchEl.addEventListener("input", () => {
        cf.search = searchEl.value;
        syncCrosswalkClearLink();
        debouncedCwSearch();
      });
      searchEl.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter") {
          debouncedCwSearch.cancel();
          cf.search = searchEl.value;
          syncCrosswalkClearLink();
          applyFilterChange(false);
        }
      });
    }

    if (statusSel) {
      statusSel.addEventListener("change", () => {
        debouncedCwSearch.cancel();
        cf.status = statusSel.value;
        syncCrosswalkClearLink();
        applyFilterChange(false);
      });
    }

    if (fwSel) {
      fwSel.addEventListener("change", () => {
        debouncedCwSearch.cancel();
        cf.framework = fwSel.value;
        syncCrosswalkClearLink();
        applyFilterChange(true);
      });
    }

    if (clearEl) {
      clearEl.addEventListener("click", (ev) => {
        ev.preventDefault();
        debouncedCwSearch.cancel();
        cf.search = "";
        cf.status = "all";
        cf.framework = "all";
        cf.deltaOnly = false;
        cf.pageOffset = 0;
        if (searchEl) searchEl.value = "";
        if (statusSel) statusSel.value = "all";
        if (fwSel) fwSel.value = "all";
        syncCrosswalkClearLink();
        applyFilterChange(true);
      });
    }
  }

  function wireCrosswalkHeroDelegation(heroEl, truncEl, deltaEl) {
    const cf = state.crosswalkFilter;
    if (truncEl && truncEl.dataset.wired !== "true") {
      truncEl.dataset.wired = "true";
      truncEl.addEventListener("click", async (ev) => {
        const pageLoadBtn = ev.target && ev.target.closest ? ev.target.closest("#cw-page-load-btn") : null;
        if (pageLoadBtn) {
          await fetchCrosswalkPage(0);
          return;
        }
        const refBtn = ev.target && ev.target.closest ? ev.target.closest("#cw-refetch-full-btn") : null;
        if (!refBtn) return;
        const data = state.tabData.crosswalk;
        const activeAsvs = getActiveCrosswalkVersion(data);
        const fw = normalizeSchemaCrosswalkFramework(refBtn.getAttribute("data-fw")) || "all";
        cf.pageResult = null;
        cf.pageOffset = 0;
        cf.pageCacheMiss = false;
        cf._pageOmittedFramework = false;
        await runProjectTool("appsec_crosswalk", state.projectPath, (data && data.state_dir) || "", { asvs_version: activeAsvs, framework: fw, limit: 500 });
      });
    }

    if (deltaEl && deltaEl.dataset.wired !== "true") {
      deltaEl.dataset.wired = "true";
      deltaEl.addEventListener("click", (ev) => {
        const dOnlyBtn = ev.target && ev.target.closest ? ev.target.closest("#cw-delta-only-btn") : null;
        if (!dOnlyBtn) return;
        cf.deltaOnly = !cf.deltaOnly;
        syncCrosswalkClearLink();
        renderCrosswalk();
        applyBusyState(true);
        requestNotifySize();
      });
    }

    if (!heroEl || heroEl.dataset.wired === "true") return;
    heroEl.dataset.wired = "true";

    heroEl.addEventListener("change", (ev) => {
      const verSel = ev.target && ev.target.closest ? ev.target.closest("#cw-ver-select") : null;
      if (verSel) loadCrosswalkAsvsVersion(verSel.value);
    });

    heroEl.addEventListener("click", async (ev) => {
      const target = ev.target;
      if (!target || !target.closest) return;

      const cmpBtn = target.closest("#cw-compare-ver-btn");
      if (cmpBtn) {
        const data = state.tabData.crosswalk;
        const pk = state.projectPath || (data && data.project) || "_default";
        if (state.staleTabs && state.staleTabs.crosswalk && state.crosswalkVersions && state.crosswalkVersions[pk]) {
          delete state.crosswalkVersions[pk];
          cwDeltaCache = { v4: null, v5: null, fp4: "", fp5: "", result: null };
        }
        const cachedVers = (state.crosswalkVersions && state.crosswalkVersions[pk]) || {};
        if (cachedVers.asvs_v4 && cachedVers.asvs_v5) {
          cf.showDelta = cf.showDelta === false;
          if (!cf.showDelta) cf.deltaOnly = false;
          renderCrosswalk();
          applyBusyState(true);
          requestNotifySize();
        } else {
          cf.showDelta = true;
          loadCrosswalkAsvsVersion(cmpBtn.getAttribute("data-target-ver") || (getActiveCrosswalkVersion(data) === "asvs_v5" ? "asvs_v4" : "asvs_v5"));
        }
        return;
      }

      const copyGapsBtn = target.closest("#cw-copy-gaps-btn");
      if (copyGapsBtn) {
        closeOpenMenus(null);
        const data = state.tabData.crosswalk;
        if (!data) return;
        const md = buildCrosswalkGapsMarkdown(data, getCrosswalkControls(data));
        await copyTextWithFallback(md, "Crosswalk gaps (Markdown)", copyGapsBtn);
        return;
      }

      if (target.closest("#cw-view-md-btn")) {
        closeOpenMenus(null);
        await openCrosswalkMarkdownReport();
        return;
      }

      if (target.closest("#cw-export-exec-btn")) {
        closeOpenMenus(null);
        if (typeof openExecutiveReportBar === "function") {
          openExecutiveReportBar(true);
        }
        return;
      }

      const card = target.closest(".cw-fw-card");
      if (card) {
        const fwKey = card.getAttribute("data-fw") || "all";
        cf.framework = cf.framework === fwKey ? "all" : fwKey;
        cf.pageOffset = 0;
        const data = state.tabData.crosswalk;
        const controls = getCrosswalkControls(data);
        if (isCrosswalkDataTruncated(data, controls) && !cf.pageCacheMiss && !cf.deltaOnly && state.hostCapabilities && state.hostCapabilities.serverTools) {
          await fetchCrosswalkPage(0);
          return;
        }
        renderCrosswalk();
        applyBusyState(true);
        requestNotifySize();
      }
    });

    heroEl.addEventListener("keydown", async (ev) => {
      const card = ev.target;
      if (!card || !card.classList || !card.classList.contains("cw-fw-card")) return;
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        const fwKey = card.getAttribute("data-fw") || "all";
        cf.framework = cf.framework === fwKey ? "all" : fwKey;
        cf.pageOffset = 0;
        const data = state.tabData.crosswalk;
        const controls = getCrosswalkControls(data);
        if (isCrosswalkDataTruncated(data, controls) && !cf.pageCacheMiss && !cf.deltaOnly && state.hostCapabilities && state.hostCapabilities.serverTools) {
          await fetchCrosswalkPage(0);
          return;
        }
        renderCrosswalk();
        applyBusyState(true);
        requestNotifySize();
      }
    });
  }

  function renderCwEvidenceTag(it, fidFallback) {
    if (it.kind === "fid") {
      return "<button type='button' class='pill " + it.cls + " cursor-pointer cw-fid-jump' data-fid='" + esc(it.id) + "' data-fallback='" + esc(fidFallback) + "' title='Inspect finding " + esc(it.id) + "'>" + esc(it.label) + "</button>";
    }
    if (it.kind === "tag") {
      return "<button type='button' class='pill " + it.cls + " cursor-pointer cw-tag-jump' data-tag='" + esc(it.query) + "' title='Filter findings by " + esc(it.query) + "'>" + esc(it.label) + "</button>";
    }
    return "<span class='pill " + it.cls + "'>" + esc(it.label) + "</span>";
  }

  function buildCwExpandSubboxHtml(meta) {
    if (!meta) return "";
    const parts = [];
    if (meta.descHidden && meta.descText) {
      parts.push("<div class='muted text-xs mb-4'>" + esc(meta.descText) + "</div>");
    }
    if (meta.ctrlDelta && meta.ctrlDelta.detail) {
      parts.push("<div class='muted text-xs mb-4'>" + esc(meta.ctrlDelta.detail) + "</div>");
    }
    if (meta.canPin || meta.canMsg) {
      parts.push(
        "<div class='actions-row'>" +
          (meta.canPin ? "<button type='button' class='compact cw-pin-btn' data-cw-idx='" + meta.idx + "' data-cw-key='" + esc(meta.rowKey) + "' data-pin-key='" + esc(meta.pinKey) + "'>" + (isPinnedKey(meta.pinKey) ? "Pinned \u2713" : "Pin Gap") + "</button>" : "") +
          (meta.canMsg ? "<button type='button' class='compact cw-ai-fix-btn' data-cw-idx='" + meta.idx + "' data-cw-key='" + esc(meta.rowKey) + "'>Ask AI to Fix</button>" : "") +
        "</div>"
      );
    }
    return parts.join("");
  }

  function wireCrosswalkResultsDelegation(resultsEl) {
    if (!resultsEl || resultsEl.dataset.wired === "true") return;
    resultsEl.dataset.wired = "true";
    const cf = state.crosswalkFilter;

    const toggleRow = (rowEl, key) => {
      if (!rowEl || !key) return;
      if (!(cf.expanded instanceof Set)) cf.expanded = new Set();
      const willOpen = !cf.expanded.has(key);
      if (willOpen) cf.expanded.add(key);
      else cf.expanded.delete(key);

      rowEl.setAttribute("aria-expanded", willOpen ? "true" : "false");
      rowEl.classList.toggle("selected-row", willOpen);
      const caretEl = rowEl.querySelector(".row-caret");
      if (caretEl) caretEl.textContent = willOpen ? "\u25be" : "\u25b8";

      const meta = cwRenderedRowMeta.get(key);
      if (willOpen && rowEl.dataset.cwHydrated !== "1" && meta) {
        const expSlot = rowEl.querySelector(".cw-expand-slot");
        if (expSlot) expSlot.innerHTML = buildCwExpandSubboxHtml(meta);
        const evMore = rowEl.querySelector(".cw-ev-more");
        if (evMore && meta.extraEv.length) {
          evMore.innerHTML = meta.extraEv.map((it) => renderCwEvidenceTag(it, meta.fidFallback)).join("");
        }
        const fullIdsEl = rowEl.querySelector(".cw-full-ids");
        if (fullIdsEl && meta.fidItems.length) {
          fullIdsEl.innerHTML = "<span class='mono muted text-xs'>Findings:</span>" +
            meta.fidItems.map((fi) => "<button type='button' class='link-btn cw-fid-jump' data-fid='" + esc(fi.id) + "' data-fallback='" + esc(meta.fidFallback) + "'>" + formatWithWbr(fi.id) + "</button>").join("");
        }
        rowEl.dataset.cwHydrated = "1";
      }

      const expSlot = rowEl.querySelector(".cw-expand-slot");
      if (expSlot) expSlot.classList.toggle("hidden", !willOpen);
      const evMore = rowEl.querySelector(".cw-ev-more");
      if (evMore) evMore.classList.toggle("hidden", !willOpen);
      const evRest = rowEl.querySelector(".cw-ev-rest");
      if (evRest) evRest.classList.toggle("hidden", willOpen);
      const fullIdsEl = rowEl.querySelector(".cw-full-ids");
      if (fullIdsEl) fullIdsEl.classList.toggle("hidden", !willOpen);
      requestNotifySize();
    };

    resultsEl.addEventListener("change", (ev) => {
      const sizeSel = ev.target && ev.target.closest ? ev.target.closest("#cw-page-size-sel") : null;
      if (sizeSel) {
        const nextLim = Math.max(1, Math.min(200, Number(sizeSel.value) || 100));
        fetchCrosswalkPage(0, nextLim);
      }
    });

    resultsEl.addEventListener("click", (ev) => {
      const target = ev.target;
      if (!target || !target.closest) return;
      const data = state.tabData.crosswalk;
      const usePageResult = Boolean(cf.pageResult && cf.pageResult.cached && !cf.deltaOnly && Array.isArray(cf.pageResult.items));
      const controls = usePageResult ? cf.pageResult.items : getCrosswalkControls(data);

      const sortBtn = target.closest("th [data-sort-key], th [data-sort], .th-sort-btn");
      if (sortBtn) {
        const nextKey = sortBtn.getAttribute("data-sort-key") || sortBtn.getAttribute("data-sort") || "";
        if (nextKey) {
          if (!cf.sort || typeof cf.sort !== "object") cf.sort = { key: "", dir: "asc" };
          cf.sort = typeof toggleSortState === "function"
            ? toggleSortState(cf.sort, nextKey, "asc")
            : (cf.sort.key === nextKey ? { key: nextKey, dir: cf.sort.dir === "asc" ? "desc" : "asc" } : { key: nextKey, dir: "asc" });
          renderCrosswalkResults();
          applyBusyState(true);
          requestNotifySize();
        }
        return;
      }

      const fidBtn = target.closest(".cw-fid-jump");
      if (fidBtn) {
        ev.stopPropagation();
        const fid = fidBtn.getAttribute("data-fid") || "";
        const fb = fidBtn.getAttribute("data-fallback") || "";
        if (fid) jumpToFinding(fid, fb);
        return;
      }

      const tagBtn = target.closest(".cw-tag-jump");
      if (tagBtn) {
        ev.stopPropagation();
        const tag = tagBtn.getAttribute("data-tag") || "";
        if (tag) jumpToFinding(null, tag);
        return;
      }

      const pinBtn = target.closest(".cw-pin-btn");
      if (pinBtn) {
        ev.stopPropagation();
        const rowKey = pinBtn.getAttribute("data-cw-key") || "";
        const idx = Number(pinBtn.getAttribute("data-cw-idx"));
        const pinKey = pinBtn.getAttribute("data-pin-key") || "";
        const meta = rowKey ? cwRenderedRowMeta.get(rowKey) : null;
        const c = (meta && meta.c) || controls[idx];
        if (!c || !pinKey) return;
        togglePinContext({
          key: pinKey,
          kind: "crosswalk",
          label: (c.control_id || c.id || "Control"),
          text: buildCrosswalkAiPrompt(c)
        });
        pinBtn.textContent = isPinnedKey(pinKey) ? "Pinned \u2713" : "Pin Gap";
        return;
      }

      const aiBtn = target.closest(".cw-ai-fix-btn");
      if (aiBtn) {
        ev.stopPropagation();
        const rowKey = aiBtn.getAttribute("data-cw-key") || "";
        const idx = Number(aiBtn.getAttribute("data-cw-idx"));
        const meta = rowKey ? cwRenderedRowMeta.get(rowKey) : null;
        const c = (meta && meta.c) || controls[idx];
        if (c) sendAiMessage(buildCrosswalkAiPrompt(c));
        return;
      }

      if (target.closest("#cw-page-prev-btn")) {
        const curOff = Number((cf.pageResult && cf.pageResult.offset) || 0);
        const curLim = Number(cf.pageLimit || cf.limit || 100);
        fetchCrosswalkPage(Math.max(0, curOff - curLim));
        return;
      }

      if (target.closest("#cw-page-next-btn")) {
        const pr = cf.pageResult || {};
        const curOff = Number(pr.offset || 0);
        const retNum = cwNumOrNull(pr.returned);
        const itemsLen = Array.isArray(pr.items) ? pr.items.length : 0;
        const step = (retNum !== null && retNum > 0)
          ? retNum
          : (itemsLen > 0 ? itemsLen : Number(pr.limit || cf.pageLimit || cf.limit || 100));
        fetchCrosswalkPage(curOff + step);
        return;
      }

      if (target.closest("#cw-show-all-btn")) {
        cf.showAll = true;
        renderCrosswalkResults();
        applyBusyState(true);
        requestNotifySize();
        return;
      }

      const row = target.closest("tr.cw-ctrl-row");
      if (row && resultsEl.contains(row) && !shouldIgnoreRowClick(ev)) {
        toggleRow(row, row.getAttribute("data-cw-key"));
      }
    });

    resultsEl.addEventListener("keydown", (ev) => {
      const row = ev.target;
      if (!row || !row.classList || !row.classList.contains("cw-ctrl-row")) return;
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        toggleRow(row, row.getAttribute("data-cw-key"));
      }
    });
  }

  function renderCrosswalkResults(deltaContext) {
    const resultsEl = document.getElementById("cw-results");
    const data = state.tabData.crosswalk;
    if (!resultsEl || !data) return;

    const cf = state.crosswalkFilter;
    const pk = state.projectPath || data.project || "_default";
    const cachedVers = (state.crosswalkVersions && state.crosswalkVersions[pk]) || {};
    const hasBothVers = Boolean(cachedVers.asvs_v4 && cachedVers.asvs_v5);
    const showDelta = hasBothVers && cf.showDelta !== false;
    const deltaInfo = deltaContext || (showDelta ? buildCrosswalkDeltaLookup(cachedVers.asvs_v4, cachedVers.asvs_v5) : null);

    const activeAsvs = getActiveCrosswalkVersion(data);
    const pageMatchesActive = Boolean(
      cf.pageResult &&
      cf.pageResult.cached &&
      (!cf.pageResult.standard_version || normalizeAsvsVersion(cf.pageResult.standard_version) === activeAsvs)
    );
    const usePageResult = Boolean(pageMatchesActive && !cf.deltaOnly && Array.isArray(cf.pageResult.items));
    const rawControls = usePageResult ? cf.pageResult.items : getCrosswalkControls(data);
    const controls = Array.isArray(rawControls) ? rawControls.filter((c) => c && typeof c === "object") : [];

    if (!controls.length && !usePageResult) {
      const hasFwCards = Boolean(document.querySelector("#cw-hero .cw-fw-card"));
      if (hasFwCards && isCrosswalkDataTruncated(data, controls) && state.hostCapabilities && state.hostCapabilities.serverTools && !cf.pageCacheMiss) {
        resultsEl.innerHTML = "<div class='card muted'>Summary loaded. Click <strong>Page Cached Controls</strong> or <strong>Reload Full (500)</strong> above to inspect control rows.</div>";
        return;
      }
      resultsEl.innerHTML = hasFwCards
        ? "<div class='card muted'>No controls returned in this summary payload.</div>"
        : renderCrosswalkColdStartHtml(
            "OWASP ASVS & Compliance Crosswalk",
            "Inspect OWASP ASVS 4.0/5.0, NIST SSDF, PCI-DSS v4, SOC2, and ISO 27001 control mappings."
          );
      return;
    }

    const snap = captureFocusAndScroll(resultsEl);
    const needle = cf.search.trim().toLowerCase();
    const filterByFwClient = !usePageResult || Boolean(cf._pageOmittedFramework);
    const filtered = usePageResult && !filterByFwClient
      ? controls.slice()
      : controls.filter((c) => {
          const stNorm = normCrosswalkStatus(c.status);
          const stCanon = canonicalCrosswalkStatus(c.status);
          if (!usePageResult && cf.status !== "all" && stNorm !== cf.status && stCanon !== cf.status) return false;
          const cFwKey = c._fwKey || c.framework || "";
          const cFwTitle = c._fwTitle || c.framework_title || "";
          if (filterByFwClient && cf.framework !== "all" && cFwKey !== cf.framework && cFwTitle !== cf.framework) return false;
          if (!usePageResult && cf.deltaOnly && deltaInfo && !lookupControlDelta(deltaInfo, c)) return false;
          if (!usePageResult && needle && !matchesCrosswalkSearch(c, needle)) return false;
          return true;
        });

    const cwComparators = {
      control: (a, b) => cwCmpText(a.control_id || a.id || "", b.control_id || b.id || ""),
      requirement: (a, b) => cwCmpText(a.requirement || a.title || "", b.requirement || b.title || ""),
      status: (a, b) => cwStatusRank(a.status) - cwStatusRank(b.status)
    };
    const sorted = sortItemsWithComparator(filtered, cf.sort, cwComparators);

    const cap = usePageResult ? sorted.length : (cf.showAll ? sorted.length : (cf.limit || 100));
    const visible = sorted.slice(0, cap);
    const ctrlIndexMap = new Map(controls.map((item, idx) => [item, idx]));
    const canPin = Boolean(state.hostCapabilities && state.hostCapabilities.updateModelContext);
    const canMsg = Boolean(state.hostCapabilities && state.hostCapabilities.message);
    const nextRowMeta = new Map();

    const rows = visible.map((c) => {
      const stRaw = String(c.status || "-");
      const stCanon = canonicalCrosswalkStatus(stRaw);
      const stCls = stCanon === "satisfied" ? "success" : (stCanon === "partial" ? "warning" : (stCanon === "gap" ? "danger" : "neutral"));
      const fwLabel = c._fwTitle || c.framework_title || c.framework || "";
      const ctrlId = c.control_id || c.id || "-";
      const origIdx = ctrlIndexMap.get(c);
      const rowKey = (c._fwKey || c.framework || "") + "::" + ctrlId + "::" + origIdx;
      const isExpanded = cf.expanded instanceof Set && cf.expanded.has(rowKey);

      const v4Tags = formatTagVal(c.asvs_v4_ids);
      const v5Tags = formatTagVal(c.asvs_v5_ids);
      const linkedAsvs = formatTagVal(c.linked_asvs_ids).concat(formatTagVal(c.asvs));
      const cweTags = formatTagVal(c.cwe_ids).concat(formatTagVal(c.cwe));
      const owaspTags = formatTagVal(c.top10_2021).concat(formatTagVal(c.api_top10_2023)).concat(formatTagVal(c.llm_top10));

      const tagItems = [];
      const seenTagKey = new Set();
      const pushTagItem = (label, query, cls) => {
        const qKey = String(query || "").trim().toLowerCase();
        if (!qKey || seenTagKey.has(qKey)) return;
        seenTagKey.add(qKey);
        tagItems.push({ kind: "tag", label, query, cls: cls || "neutral" });
      };
      for (const t of v5Tags) pushTagItem("ASVS v5: " + stripAsvsCodePrefix(t), t, "info");
      for (const t of v4Tags) pushTagItem("ASVS v4: " + stripAsvsCodePrefix(t), t, "neutral");
      for (const t of linkedAsvs) pushTagItem(stripAsvsCodePrefix(t), t, "neutral");
      for (const t of cweTags) pushTagItem(t, t, "neutral");
      for (const t of owaspTags) pushTagItem(t, t, "neutral");

      const fidFallback = cweTags[0] || v5Tags[0] || v4Tags[0] || linkedAsvs[0] || ctrlId || "";
      const openIdsRaw = formatTagVal(c.open_finding_ids);
      const closedIdsRaw = formatTagVal(c.closed_finding_ids);
      const linkedIdsRaw = formatTagVal(c.linked_finding_ids || c.finding_ids);
      const fidItems = [];
      for (const id of openIdsRaw) fidItems.push({ kind: "fid", id, label: "Open: " + shortId(id), cls: "danger" });
      for (const id of closedIdsRaw) fidItems.push({ kind: "fid", id, label: "Closed: " + shortId(id), cls: "success" });
      if (!openIdsRaw.length && !closedIdsRaw.length) {
        for (const id of linkedIdsRaw) fidItems.push({ kind: "fid", id, label: "Finding: " + shortId(id), cls: "neutral" });
      }

      const legacyEv = formatTagVal(c.evidence).map((e) => ({ kind: "ev", label: e, cls: "neutral" }));
      const allEv = fidItems.concat(tagItems).concat(legacyEv);
      const baseEv = allEv.slice(0, 3);
      const extraEv = allEv.slice(3);
      const restCount = extraEv.length;

      const ctrlDelta = showDelta ? lookupControlDelta(deltaInfo, c) : null;
      const pinKey = "cw:" + rowKey;
      const descText = c.description && c.description !== c.title && c.description !== c.requirement ? c.description : "";
      const descHidden = Boolean(descText && !c.title);
      const hasExpandBox = Boolean(descHidden || (ctrlDelta && ctrlDelta.detail) || canPin || canMsg);
      const meta = {
        c,
        idx: origIdx,
        rowKey,
        pinKey,
        ctrlDelta,
        fidItems,
        extraEv,
        fidFallback,
        descText,
        descHidden,
        canPin,
        canMsg
      };
      nextRowMeta.set(rowKey, meta);

      const baseEvHtml = baseEv.map((it) => renderCwEvidenceTag(it, fidFallback)).join("");
      const extraEvHtml = extraEv.length
        ? "<span class='actions-row cw-ev-more" + (isExpanded ? "" : " hidden") + "'>" +
            (isExpanded ? extraEv.map((it) => renderCwEvidenceTag(it, fidFallback)).join("") : "") +
          "</span>" +
          "<span class='muted mono text-xs cw-ev-rest" + (isExpanded ? " hidden" : "") + "'>+" + restCount + "</span>"
        : "";
      const fullIdsHtml = fidItems.length
        ? "<div class='actions-row mt-6 cw-full-ids" + (isExpanded ? "" : " hidden") + "'>" +
            (isExpanded
              ? "<span class='mono muted text-xs'>Findings:</span>" +
                fidItems.map((fi) => "<button type='button' class='link-btn cw-fid-jump' data-fid='" + esc(fi.id) + "' data-fallback='" + esc(fidFallback) + "'>" + formatWithWbr(fi.id) + "</button>").join("")
              : "") +
          "</div>"
        : "";

      const deltaBadgeHtml = ctrlDelta
        ? "<div class='badge-row mt-4'><span class='cw-delta-chip " + ctrlDelta.cls + "' title='" + esc(ctrlDelta.detail) + "'>" + esc(ctrlDelta.label) + "</span></div>"
        : "";

      const expandSlotHtml = hasExpandBox
        ? "<div class='detail-subbox cw-expand-slot" + (isExpanded ? "" : " hidden") + "'>" +
            (isExpanded ? buildCwExpandSubboxHtml(meta) : "") +
          "</div>"
        : "";

      const caret = isExpanded ? "\u25be" : "\u25b8";

      return "<tr class='clickable-row cw-ctrl-row" + (isExpanded ? " selected-row" : "") + "' tabindex='0' aria-expanded='" + (isExpanded ? "true" : "false") + "'" + (isExpanded ? " data-cw-hydrated='1'" : "") + " data-cw-key='" + esc(rowKey) + "'>" +
        "<td data-label='Control'><div class='mono fw-600'><span class='row-caret' aria-hidden='true'>" + caret + "</span>" + esc(ctrlId) + "</div>" +
          (fwLabel ? "<div class='muted text-xs'>" + esc(fwLabel) + (c.family ? " \u00b7 " + esc(c.family) : "") + "</div>" : "") +
        "</td>" +
        "<td data-label='Requirement'><div class='fw-500'>" + esc(c.requirement || c.title || "-") + "</div>" +
          (descText && c.title ? "<div class='muted text-xs mt-2'>" + esc(descText) + "</div>" : "") +
          (c.status_reason ? "<div class='muted text-xs mt-2'>" + esc(c.status_reason) + "</div>" : "") +
          deltaBadgeHtml +
          expandSlotHtml +
        "</td>" +
        "<td data-label='Status'><span class='pill nowrap " + stCls + "'>" + esc(stRaw.replace(/_/g, " ")) + "</span></td>" +
        "<td data-label='Evidence'>" +
          ((baseEvHtml || extraEvHtml) ? "<div class='badge-row mt-0'>" + baseEvHtml + extraEvHtml + "</div>" : "<span class='muted'>-</span>") +
          fullIdsHtml +
        "</td>" +
      "</tr>";
    }).join("");
    cwRenderedRowMeta = nextRowMeta;

    let overflowPager = "";
    if (usePageResult) {
      const pr = cf.pageResult;
      const startOff = Number(pr.offset || 0);
      const endOff = startOff + visible.length;
      const fTot = Number(pr.filtered_total != null ? pr.filtered_total : visible.length);
      const totAll = Number(pr.total != null ? pr.total : fTot);
      const curLim = Number(cf.pageLimit || pr.limit || 100);
      const sizeOpts = [25, 50, 100, 200].map((n) => "<option value='" + n + "'" + (curLim === n ? " selected" : "") + ">" + n + "/page</option>").join("");
      overflowPager = "<div class='pager'>" +
        "<span class='muted'>Showing " + (visible.length ? (startOff + 1) : 0) + "\u2013" + endOff + " of " + fTot + " matching (" + totAll + " total cached).</span>" +
        "<div class='actions-row'>" +
          selectWrapHtml("cw-page-size-sel", "class='busy-lock toolbar-select-compact' aria-label='Controls per page'", sizeOpts) +
          "<button type='button' id='cw-page-prev-btn' class='compact busy-lock'" + (startOff <= 0 ? " disabled" : "") + ">Prev</button>" +
          "<button type='button' id='cw-page-next-btn' class='compact busy-lock'" + (!pr.has_more ? " disabled" : "") + ">Next</button>" +
        "</div>" +
      "</div>";
    } else if (sorted.length > visible.length) {
      overflowPager = "<div class='pager'><span class='muted'>Showing " + visible.length + " of " + sorted.length + " matching controls.</span>" +
        "<button type='button' id='cw-show-all-btn'>Show all (" + sorted.length + ")</button></div>";
    } else if (sorted.length) {
      overflowPager = "<div class='pager'><span class='muted'>Showing " + sorted.length + " matching control(s).</span></div>";
    }

    const headHtml = "<thead><tr>" +
      renderSortTh("Control", "control", cf.sort, "cw-col-ctrl") +
      renderSortTh("Requirement", "requirement", cf.sort, "cw-col-req") +
      renderSortTh("Status", "status", cf.sort, "cw-col-st") +
      "<th scope='col' class='cw-col-ev'>ASVS &amp; Evidence</th>" +
    "</tr></thead>";

    const emptyMsgHtml = (usePageResult && cf._pageOmittedFramework && (cf.pageResult.has_more || Number(cf.pageResult.offset || 0) > 0))
      ? "<div class='card muted'>No controls on this server page match framework <strong>" + esc(cf.framework) + "</strong>. Use Prev/Next below to scan remaining cached pages.</div>" + overflowPager
      : "<div class='card muted'>No controls match the selected filter.</div>" +
        (usePageResult && (cf.pageResult.has_more || Number(cf.pageResult.offset || 0) > 0) ? overflowPager : "");

    resultsEl.innerHTML = sorted.length
      ? "<div class='table-wrap'><table class='crosswalk-table' aria-label='Compliance Crosswalk Controls'>" + headHtml + "<tbody>" + rows + "</tbody></table></div>" + overflowPager
      : emptyMsgHtml;

    restoreFocusAndScroll(resultsEl, snap);
    applyBusyState(true);
  }

  async function exitCrosswalkMarkdownView() {
    const cf = state.crosswalkFilter;
    const data = state.tabData.crosswalk;
    cf.viewMode = "table";
    if (data && data.markdown) {
      const pk = state.projectPath || data.project || "_default";
      const cachedVers = (state.crosswalkVersions && state.crosswalkVersions[pk]) || {};
      const activeAsvs = getActiveCrosswalkVersion(data);
      const lastJson = state._lastJsonCrosswalk && !state._lastJsonCrosswalk.markdown ? state._lastJsonCrosswalk : null;
      const fallbackJson = (lastJson && getActiveCrosswalkVersion(lastJson) === activeAsvs ? lastJson : null) ||
        cachedVers[activeAsvs] || lastJson || cachedVers.asvs_v5 || cachedVers.asvs_v4 || null;
      if (fallbackJson && !fallbackJson.markdown) {
        state.tabData.crosswalk = fallbackJson;
      } else if (state.hostCapabilities && state.hostCapabilities.serverTools && state.projectPath) {
        cf.pageResult = null;
        cf.pageOffset = 0;
        cf.pageCacheMiss = false;
        await runProjectTool("appsec_crosswalk", state.projectPath, data.state_dir || "", { asvs_version: activeAsvs || "asvs_v5" });
        return;
      } else {
        delete data.markdown;
      }
    }
    if (typeof updateTabCounts === "function") updateTabCounts();
    renderCrosswalk();
    applyBusyState(true);
    requestNotifySize();
  }

  function renderCrosswalk() {
    const el = document.getElementById("tab-crosswalk");
    if (!el) return;
    wireCrosswalkTabDelegation(el);
    const data = state.tabData.crosswalk;
    if (!data) {
      if (state.isToolRunning) {
        el.innerHTML = renderSkeletonCard(5);
        return;
      }
      el.innerHTML = renderCrosswalkColdStartHtml(
        "No ASVS / Compliance Crosswalk Loaded",
        "Run an ASVS compliance crosswalk or repository scan to map findings to OWASP ASVS 4.0/5.0, NIST SSDF, PCI-DSS v4, SOC2, and ISO 27001."
      );
      return;
    }

    const cf = state.crosswalkFilter;
    const pk = state.projectPath || data.project || "_default";
    const latestMutTs = Math.max(
      (state.tabTimestamps && state.tabTimestamps.scan) || 0,
      (state.tabTimestamps && state.tabTimestamps.verifyFix) || 0,
      (state.tabTimestamps && state.tabTimestamps.remediation) || 0
    );
    const cachedVers = (state.crosswalkVersions && state.crosswalkVersions[pk]) || {};
    if (latestMutTs > 0 && state.crosswalkVersions && state.crosswalkVersions[pk]) {
      for (const vk of Object.keys(cachedVers)) {
        const cv = cachedVers[vk];
        if (cv && cv !== data && cv._cwScanTs != null && cv._cwScanTs < latestMutTs) {
          delete cachedVers[vk];
        }
      }
    }
    if (!data.markdown) {
      state._lastJsonCrosswalk = data;
      try {
        Object.defineProperty(data, "_cwScanTs", { value: Math.max(latestMutTs, Date.now()), writable: true, enumerable: false, configurable: true });
      } catch (_) {}
    }

    if (data.markdown || cf.viewMode === "md") {
      hydrateCrosswalkMdMetadata(data, cachedVers);
      if (typeof updateTabCounts === "function") updateTabCounts();
      const mdContent = data.markdown || buildCrosswalkGapsMarkdown(data, getCrosswalkControls(data));
      el.innerHTML =
        "<div class='toolbar'>" +
          "<button type='button' id='cw-back-table-btn' class='compact busy-lock'>\u2190 Back to Table</button>" +
          "<button type='button' id='cw-copy-md-btn' class='compact'>Copy Markdown</button>" +
          renderFreshnessHtml("crosswalk", "appsec_crosswalk") +
        "</div>" +
        renderSafeMarkdown(mdContent);
      const backBtn = document.getElementById("cw-back-table-btn");
      if (backBtn) {
        backBtn.addEventListener("click", () => {
          exitCrosswalkMarkdownView();
        });
      }
      const copyMdBtn = document.getElementById("cw-copy-md-btn");
      if (copyMdBtn) {
        copyMdBtn.addEventListener("click", async () => {
          await copyTextWithFallback(mdContent, "Markdown report", copyMdBtn);
        });
      }
      applyBusyState(true);
      return;
    }

    if (!el.querySelector("#cw-toolbar")) {
      el.innerHTML =
        "<div id='cw-trunc-banner'></div>" +
        "<div id='cw-hero'></div>" +
        "<div id='cw-delta'></div>" +
        "<div id='cw-toolbar' class='toolbar hidden'>" +
          "<label for='cw-search' class='sr-only'>Search compliance controls</label>" +
          "<input id='cw-search' type='text' class='toolbar-input-grow' placeholder='Search control ID, requirement, ASVS, CWE... (/)' />" +
          "<label for='cw-status-select' class='sr-only'>Filter control status</label>" +
          selectWrapHtml("cw-status-select", "class='toolbar-select-compact' aria-label='Filter control status'",
            "<option value='all'>All Statuses</option>" +
            "<option value='gap'>Gap</option>" +
            "<option value='partial'>Partial</option>" +
            "<option value='satisfied'>Satisfied</option>" +
            "<option value='not_tested'>Not Tested</option>"
          ) +
          "<label for='cw-fw-select' class='sr-only'>Filter framework</label>" +
          selectWrapHtml("cw-fw-select", "class='toolbar-select-compact' aria-label='Filter framework'", "<option value='all'>All Frameworks</option>") +
          "<a href='#' id='cw-clear-link' class='clear-link hidden'>Clear</a>" +
        "</div>" +
        "<div id='cw-results'></div>";
      wireCrosswalkToolbar();
      wireCrosswalkHeroDelegation(
        document.getElementById("cw-hero"),
        document.getElementById("cw-trunc-banner"),
        document.getElementById("cw-delta")
      );
      wireCrosswalkResultsDelegation(document.getElementById("cw-results"));
    }

    const activeAsvs = getActiveCrosswalkVersion(data);
    const otherAsvs = activeAsvs === "asvs_v5" ? "asvs_v4" : "asvs_v5";
    const cwProj = resolveActiveCrosswalkProject() || data.project || "";
    const hasBothVers = Boolean(cachedVers.asvs_v4 && cachedVers.asvs_v5);
    const showDelta = hasBothVers && cf.showDelta !== false;
    const canCompare = Boolean(hasBothVers || (state.hostCapabilities && state.hostCapabilities.serverTools && cwProj));
    const compareBtnHtml = canCompare
      ? (hasBothVers
          ? "<button type='button' id='cw-compare-ver-btn' aria-pressed='" + (showDelta ? "true" : "false") + "'>" + (showDelta ? "Hide v4/v5 Delta" : "Compare v4 vs v5") + "</button>"
          : "<button type='button' id='cw-compare-ver-btn' class='busy-lock' data-target-ver='" + esc(otherAsvs) + "' aria-pressed='false'>Compare v4 vs v5</button>")
      : "";

    const exportMenuHtml =
      "<details id='cw-export-menu' class='menu-dropdown'>" +
        "<summary class='menu-trigger' aria-haspopup='menu' aria-expanded='false'>Export \u25be</summary>" +
        "<div class='menu-popover' role='menu'>" +
          "<button type='button' role='menuitem' id='cw-copy-gaps-btn'>Copy Gaps (MD)</button>" +
          "<button type='button' role='menuitem' id='cw-view-md-btn' class='busy-lock'>View Markdown Report</button>" +
          "<button type='button' role='menuitem' id='cw-export-exec-btn'>Export Executive Report</button>" +
        "</div>" +
      "</details>";

    const cwStalePill = (state.staleTabs && state.staleTabs.crosswalk)
      ? "<span class='stale-pill' title='Workspace changed after fix/remediation; refresh crosswalk'>Stale</span>"
      : "";
    const versionControl = state.hostCapabilities.serverTools && cwProj
      ? "<div class='actions-row'>" +
          cwStalePill +
          renderFreshnessHtml("crosswalk", "appsec_crosswalk", " data-refresh-asvs='" + esc(activeAsvs) + "'") +
          "<label for='cw-ver-select' class='sr-only'>ASVS version</label>" +
          selectWrapHtml("cw-ver-select", "class='busy-lock toolbar-select-compact' aria-label='ASVS version'",
            "<option value='asvs_v4'" + (activeAsvs === "asvs_v4" ? " selected" : "") + ">ASVS 4.0</option>" +
            "<option value='asvs_v5'" + (activeAsvs === "asvs_v5" ? " selected" : "") + ">ASVS 5.0</option>"
          ) +
          compareBtnHtml +
          exportMenuHtml +
        "</div>"
      : "<div class='actions-row'>" +
          cwStalePill +
          renderFreshnessHtml("crosswalk", "appsec_crosswalk") +
          "<span class='pill info'>" + esc(activeAsvs === "asvs_v5" ? "ASVS 5.0" : "ASVS 4.0") + "</span>" +
          compareBtnHtml +
          exportMenuHtml +
        "</div>";

    const sumObj = (data.summary && typeof data.summary === "object" && !Array.isArray(data.summary)) ? data.summary : null;
    const isSummaryMetricsObj = Boolean(sumObj && (
      sumObj.total_controls != null ||
      sumObj.readiness_pct != null ||
      sumObj.satisfied != null ||
      sumObj.partial != null ||
      sumObj.gap != null ||
      sumObj.not_tested != null
    ));
    const rawSummaryObj = isSummaryMetricsObj ? sumObj : null;
    const fwRaw = data.frameworks ||
      (!isSummaryMetricsObj && sumObj ? sumObj : null) ||
      (data.crosswalk && !Array.isArray(data.crosswalk) ? data.crosswalk : null);

    const fwEntries = Array.isArray(fwRaw)
      ? fwRaw.map((info, idx) => {
          const title = (info && typeof info === "object" && (info.title || info.framework || info.name || info.standard)) || ("Framework " + (idx + 1));
          const key = (info && typeof info === "object" && (info.framework || info.id || info.title || info.name)) || title;
          return [title, info, key];
        })
      : (fwRaw && typeof fwRaw === "object" ? Object.entries(fwRaw).map(([k, info]) => [
          (info && typeof info === "object" && (info.title || info.framework)) || k,
          info,
          k
        ]) : []);

    let overallPct = rawSummaryObj ? cwNumOrNull(rawSummaryObj.readiness_pct) : null;
    const hasSummaryCounts = Boolean(rawSummaryObj && (
      cwNumOrNull(rawSummaryObj.satisfied) !== null ||
      cwNumOrNull(rawSummaryObj.partial) !== null ||
      cwNumOrNull(rawSummaryObj.gap) !== null ||
      cwNumOrNull(rawSummaryObj.not_tested) !== null
    ));
    let totSat = rawSummaryObj ? (cwNumOrNull(rawSummaryObj.satisfied) || 0) : 0;
    let totPart = rawSummaryObj ? (cwNumOrNull(rawSummaryObj.partial) || 0) : 0;
    let totGap = rawSummaryObj ? (cwNumOrNull(rawSummaryObj.gap) || 0) : 0;
    let totNt = rawSummaryObj ? (cwNumOrNull(rawSummaryObj.not_tested) || 0) : 0;
    let totCtrls = (rawSummaryObj && cwNumOrNull(rawSummaryObj.total_controls) !== null)
      ? cwNumOrNull(rawSummaryObj.total_controls)
      : (hasSummaryCounts ? (totSat + totPart + totGap + totNt) : null);

    if ((!hasSummaryCounts || overallPct === null) && fwEntries.length) {
      let wSum = 0;
      let wTotal = 0;
      let pctSum = 0;
      let pctCount = 0;
      for (const [, info] of fwEntries) {
        if (!info || typeof info !== "object") continue;
        const fwSat = cwNumOrNull(info.satisfied) || 0;
        const fwPart = cwNumOrNull(info.partial) || 0;
        const fwGap = cwNumOrNull(info.gap) || 0;
        const fwNt = cwNumOrNull(info.not_tested) || 0;
        const fwTot = cwNumOrNull(info.total_controls != null ? info.total_controls : info.total) ?? (fwSat + fwPart + fwGap + fwNt);
        if (!hasSummaryCounts) {
          totSat += fwSat;
          totPart += fwPart;
          totGap += fwGap;
          totNt += fwNt;
          if (fwTot > 0) totCtrls = (totCtrls || 0) + fwTot;
        }
        const r = cwNumOrNull(info.readiness_pct != null ? info.readiness_pct : info.pct);
        if (r !== null) {
          pctSum += r;
          pctCount++;
          if (fwTot > 0) {
            wSum += r * fwTot;
            wTotal += fwTot;
          }
        }
      }
      if (overallPct === null) {
        if (wTotal > 0) overallPct = wSum / wTotal;
        else if (pctCount > 0) overallPct = pctSum / pctCount;
      }
    }

    const controls = getCrosswalkControls(data);
    const isTruncated = isCrosswalkDataTruncated(data, controls, totCtrls);
    const isReadinessPartial = Boolean(isTruncated && !(rawSummaryObj && cwNumOrNull(rawSummaryObj.readiness_pct) !== null) && !fwEntries.length);
    const truncEl = document.getElementById("cw-trunc-banner");
    if (truncEl) {
      if (isTruncated) {
        const refetchFw = normalizeSchemaCrosswalkFramework(cf.framework) || "all";
        const declaredTot = data.total_controls != null ? data.total_controls : (totCtrls || "?");
        const usingPaged = Boolean(cf.pageResult && cf.pageResult.cached && !cf.deltaOnly);
        truncEl.innerHTML = "<div class='banner warning banner-row'>" +
          "<span>" + (usingPaged
            ? "Initial crosswalk payload truncated (" + esc(controls.length) + " of " + esc(declaredTot) + " controls); viewing server-paged cache."
            : "Crosswalk payload truncated (" + esc(controls.length) + " of " + esc(declaredTot) + " controls shown).") + "</span>" +
          (state.hostCapabilities.serverTools && (cwProj || state.stateDir)
            ? "<div class='actions-row'>" +
                (!usingPaged && !cf.pageCacheMiss ? "<button type='button' id='cw-page-load-btn' class='compact primary busy-lock'>Page Cached Controls</button>" : "") +
                (cwProj ? "<button type='button' id='cw-refetch-full-btn' class='compact busy-lock' data-fw='" + esc(refetchFw) + "'>Reload " + (refetchFw === "all" ? "Full (500)" : refetchFw) + "</button>" : "") +
              "</div>"
            : "") +
        "</div>";
      } else {
        truncEl.innerHTML = "";
      }
    }

    const heroHtml = (overallPct != null || fwEntries.length)
      ? "<div class='hero-panel'>" +
          (overallPct != null ? renderReadinessGaugeSvg(overallPct) : "") +
          "<div class='hero-copy-col'>" +
            "<div class='card-title mb-4'>" +
              "<span>Compliance Crosswalk Readiness" + (isReadinessPartial ? " <span class='pill warning'>Loaded slice</span>" : "") + "</span>" +
              versionControl +
            "</div>" +
            "<div class='badge-row'>" +
              "<span class='pill success'>" + esc(totSat) + " satisfied</span>" +
              "<span class='pill warning'>" + esc(totPart) + " partial</span>" +
              "<span class='pill danger'>" + esc(totGap) + " gap</span>" +
              (totNt > 0 ? "<span class='pill neutral'>" + esc(totNt) + " not tested</span>" : "") +
              ((totCtrls || 0) > 0 ? "<span class='muted mono ml-4'>" + esc(totCtrls) + " total controls</span>" : "") +
            "</div>" +
          "</div>" +
        "</div>"
      : "<div class='toolbar'>" + versionControl + "</div>";

    let fwCards = "";
    if (fwEntries.length) {
      const gridCls = fwEntries.length === 3 ? "grid-3" : "grid-4";
      fwCards = "<div class='" + gridCls + " mb-12'>" + fwEntries.map(([title, info, fwKey]) => {
        if (info && typeof info === "object") {
          const rawVal = info.readiness_pct != null ? info.readiness_pct : info.pct;
          const rawNum = rawVal != null && String(rawVal).trim() !== "" ? Number(rawVal) : NaN;
          const pct = Number.isFinite(rawNum) ? rawNum : null;
          const sat = info.satisfied != null ? info.satisfied : "-";
          const part = info.partial != null ? info.partial : "-";
          const gap = info.gap != null ? info.gap : "-";
          const ntNum = info.not_tested != null ? Number(info.not_tested) : 0;
          const isSel = cf.framework === fwKey || cf.framework === title;
          const valText = pct != null ? pct.toFixed(1) + "%" : (info.total_controls != null ? info.total_controls : (info.total != null ? info.total : "-"));
          return "<div class='card fw-card cw-fw-card clickable-card" + (isSel ? " selected-card" : "") + "' role='button' tabindex='0' aria-pressed='" + (isSel ? "true" : "false") + "' data-fw='" + esc(fwKey) + "'>" +
            "<div class='fw-card-head'>" +
              "<span class='fw-card-title'>" + esc(title) + (info.version ? " <span class='muted mono text-xs'>" + esc(info.version) + "</span>" : "") + "</span>" +
              "<span class='pill " + (pct == null ? "neutral" : (pct >= 80 ? "success" : pct >= 40 ? "warning" : "danger")) + " tabular'>" + esc(valText) + "</span>" +
            "</div>" +
            renderStackedProgressTrack(info.satisfied, info.partial, info.gap, info.not_tested, pct) +
            "<div class='muted mono tabular'>" + esc(sat) + " sat \u00b7 " + esc(part) + " part \u00b7 " + esc(gap) + " gap" + (ntNum > 0 ? " \u00b7 " + esc(ntNum) + " n/t" : "") + "</div>" +
          "</div>";
        }
        return "<div class='card'><div class='card-label'>" + esc(title) + "</div><div class='card-val'>" + esc(info) + "</div></div>";
      }).join("") + "</div>";
    }

    const heroEl = document.getElementById("cw-hero");
    if (heroEl) {
      heroEl.innerHTML = heroHtml + fwCards;
    }

    const deltaInfo = showDelta ? buildCrosswalkDeltaLookup(cachedVers.asvs_v4, cachedVers.asvs_v5) : null;
    const deltaEl = document.getElementById("cw-delta");
    if (deltaEl) {
      deltaEl.innerHTML = showDelta
        ? renderAsvsVersionDeltaHtml(cachedVers.asvs_v4, cachedVers.asvs_v5, deltaInfo)
        : "";
    }

    const toolbarEl = document.getElementById("cw-toolbar");
    if (toolbarEl) {
      const hasAnyControls = controls.length > 0 || Boolean(cf.pageResult && cf.pageResult.cached && Array.isArray(cf.pageResult.items) && cf.pageResult.items.length);
      toolbarEl.classList.toggle("hidden", !hasAnyControls && !isTruncated);
      const fwMap = new Map();
      for (const [title, , fwKey] of fwEntries) {
        if (fwKey && !fwMap.has(fwKey)) fwMap.set(fwKey, title || fwKey);
      }
      for (const c of controls) {
        const key = c._fwKey || c.framework || "";
        const label = c._fwTitle || c.framework_title || c.framework || key;
        if (key && !fwMap.has(key)) fwMap.set(key, label);
      }
      const fwSel = document.getElementById("cw-fw-select");
      if (fwSel) {
        const fwWrap = fwSel.closest(".select-wrap") || fwSel;
        fwWrap.classList.toggle("hidden", fwMap.size === 0);
        if (cf.framework !== "all" && !fwMap.has(cf.framework) && !isTruncated && !(cf.pageResult && cf.pageResult.cached)) {
          cf.framework = "all";
        }
        fwSel.innerHTML = "<option value='all'>All Frameworks</option>" +
          Array.from(fwMap.entries()).map(([k, lbl]) => "<option value='" + esc(k) + "'" + (cf.framework === k ? " selected" : "") + ">" + esc(lbl) + "</option>").join("");
        const fwSelEsc = typeof cssEsc === "function" ? cssEsc(cf.framework) : CSS.escape(cf.framework);
        if (cf.framework !== "all" && !fwSel.querySelector("option[value='" + fwSelEsc + "']")) {
          fwSel.innerHTML += "<option value='" + esc(cf.framework) + "' selected>" + esc(cf.framework) + "</option>";
        }
        fwSel.value = cf.framework;
      }
      const statusSel = document.getElementById("cw-status-select");
      if (statusSel && statusSel.value !== cf.status) statusSel.value = cf.status;
      const searchEl = document.getElementById("cw-search");
      if (searchEl && document.activeElement !== searchEl && searchEl.value !== cf.search) {
        searchEl.value = cf.search;
      }
      syncCrosswalkClearLink();
    }

    renderCrosswalkResults(deltaInfo);
  }
