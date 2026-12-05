  let toastTimer = null;
  let srClearTimer = null;
  let srSeq = 0;

  const TEXT_COLLATOR = (typeof Intl !== "undefined" && typeof Intl.Collator === "function")
    ? new Intl.Collator(undefined, { numeric: true, sensitivity: "base" })
    : null;

  function compareText(a, b) {
    const sa = String(a == null ? "" : a);
    const sb = String(b == null ? "" : b);
    if (sa === sb) return 0;
    return TEXT_COLLATOR ? TEXT_COLLATOR.compare(sa, sb) : (sa < sb ? -1 : 1);
  }

  function esc(val) {
    return String(val == null ? "" : val)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function cssEsc(val) {
    const s = String(val == null ? "" : val);
    return (typeof CSS !== "undefined" && typeof CSS.escape === "function")
      ? CSS.escape(s)
      : s.replace(/[\0\r\n\f]/g, (ch) => "\\" + ch.charCodeAt(0).toString(16) + " ").replace(/['"\\]/g, "\\$&");
  }

  function basenamePath(p) {
    const s = String(p || "").replace(/[\\/]+$/, "");
    if (!s) return "";
    const idx = Math.max(s.lastIndexOf("/"), s.lastIndexOf("\\"));
    return idx >= 0 ? s.slice(idx + 1) : s;
  }

  function shortId(id) {
    const s = String(id || "").trim();
    if (!s) return "";
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s) || /^[0-9a-f]{20,}$/i.test(s)) {
      return s.slice(0, 8);
    }
    return s;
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
      .concat(formatTagVal(f.owasp))
      .concat(formatTagVal(f.owasp_api))
      .concat(formatTagVal(f.llm_top10))
      .concat(formatTagVal(f.asvs))
      .concat(formatTagVal(f.asvs_controls))
      .concat(formatTagVal(f.asvs_v5_controls))
      .concat(formatTagVal(f.wstg))
      .concat(formatTagVal(f.wstg_ids))
      .concat(formatTagVal(f.tags));
    return Array.from(new Set(raw));
  }

  function getFindingVexState(f) {
    if (!f || typeof f !== "object") return "";
    const vexObj = f.vex && typeof f.vex === "object" ? f.vex : null;
    const propsVexObj = f.properties && f.properties.vex && typeof f.properties.vex === "object" ? f.properties.vex : null;
    const explicit = String(
      f.vex_state ||
      (vexObj ? (vexObj.state || vexObj.status || "") : (typeof f.vex === "string" ? f.vex : "")) ||
      (f.properties && f.properties.vex_state) ||
      (propsVexObj ? (propsVexObj.state || propsVexObj.status || "") : "") ||
      ""
    ).trim();
    if (explicit && !["none", "null", "unset"].includes(explicit.toLowerCase())) {
      return explicit;
    }
    const rawStatus = String(f.status || "").trim();
    const st = rawStatus.toLowerCase().replace(/[-\s]+/g, "_");
    if ([
      "not_affected", "vex_not_affected", "under_investigation", "in_triage",
      "false_positive", "affected", "exploitable", "resolved_with_pedigree", "vex_suppressed"
    ].includes(st) || st.startsWith("vex_") || st.startsWith("vex:")) {
      return rawStatus;
    }
    return "";
  }

  function findingHasVexState(f) {
    return Boolean(getFindingVexState(f));
  }

  function announceSr(text) {
    const sr = document.getElementById("sr-announcer");
    if (!sr) return;
    const seq = ++srSeq;
    const msg = String(text || "").trim();
    if (srClearTimer) {
      clearTimeout(srClearTimer);
      srClearTimer = null;
    }
    if (!msg) {
      sr.textContent = "";
      return;
    }
    sr.textContent = "";
    const commit = () => {
      if (seq === srSeq && sr.isConnected) sr.textContent = msg;
    };
    if (typeof requestAnimationFrame === "function") requestAnimationFrame(commit);
    else setTimeout(commit, 16);
    srClearTimer = setTimeout(() => {
      srClearTimer = null;
      if (seq === srSeq && sr.isConnected && sr.textContent === msg) sr.textContent = "";
    }, 4000);
  }

  function showToast(text, kind, durationMs) {
    const el = document.getElementById("ui-toast");
    if (!el) return;
    if (toastTimer) {
      clearTimeout(toastTimer);
      toastTimer = null;
    }
    if (!text) {
      el.className = "ui-toast hidden";
      el.textContent = "";
      return;
    }
    const cls = kind ? " " + kind : "";
    el.className = "ui-toast" + cls;
    el.textContent = text;
    announceSr(text);
    toastTimer = setTimeout(() => {
      toastTimer = null;
      el.className = "ui-toast hidden";
      el.textContent = "";
    }, durationMs || 2500);
  }

  function setStatus(text, cls) {
    const el = document.getElementById("status-pill");
    if (!el) return;
    el.textContent = text;
    el.className = "pill" + (cls ? " " + cls : "");
  }

  function showBanner(text, level) {
    const el = document.getElementById("banner");
    if (!el) return;
    if (!text) {
      el.className = "banner hidden";
      el.textContent = "";
      return;
    }
    const kind = level === true ? "danger" : (typeof level === "string" ? level : "");
    el.className = "banner" + (kind ? " " + kind : "");
    el.textContent = text;
    announceSr(text);
  }

  async function copyTextToClipboard(text) {
    const str = String(text == null ? "" : text);
    if (!str) return false;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(str);
        return true;
      }
    } catch (_) {}
    const prevActive = document.activeElement;
    let ta = null;
    try {
      ta = document.createElement("textarea");
      ta.value = str;
      ta.setAttribute("readonly", "");
      ta.className = "sr-only";
      document.body.appendChild(ta);
      try { ta.focus({ preventScroll: true }); } catch (_) { ta.focus(); }
      ta.select();
      const ok = document.execCommand && document.execCommand("copy");
      return Boolean(ok);
    } catch (_) {
      return false;
    } finally {
      if (ta && ta.parentNode) ta.parentNode.removeChild(ta);
      if (prevActive && prevActive.isConnected && typeof prevActive.focus === "function") {
        try { prevActive.focus({ preventScroll: true }); } catch (_) { prevActive.focus(); }
      }
    }
  }

  function flashButtonFeedback(btn, tempText, durationMs) {
    if (!btn) return;
    if (!btn.dataset.origLabel) btn.dataset.origLabel = btn.textContent;
    const orig = btn.dataset.origLabel;
    btn.textContent = tempText || "Copied \u2713";
    if (btn._flashTimer) clearTimeout(btn._flashTimer);
    btn._flashTimer = setTimeout(() => {
      btn._flashTimer = null;
      if (btn.isConnected) btn.textContent = orig;
    }, durationMs || 1800);
  }

  function isElementVisibleForFocus(el) {
    if (!el || !el.isConnected || el.disabled) return false;
    if (el.closest && el.closest(".hidden, [hidden], [aria-hidden='true'], [inert]")) return false;
    if (el === document.body || el === document.documentElement) return false;
    const det = el.closest ? el.closest("details:not([open])") : null;
    if (det) {
      const sum = det.querySelector(":scope > summary");
      if (el !== sum) return false;
    }
    if (typeof window.getComputedStyle === "function") {
      const st = window.getComputedStyle(el);
      if (st.display === "none" || st.visibility === "hidden") return false;
    }
    return true;
  }

  function captureModalReturnFocus(triggerEl) {
    const raw = triggerEl || document.activeElement;
    if (!raw) return null;
    const menu = raw.closest ? raw.closest("details.menu-dropdown") : null;
    if (menu) {
      const sum = menu.querySelector(":scope > summary");
      if (sum && raw !== sum) return sum;
      return sum || raw;
    }
    return raw;
  }

  function preserveModalReturnFocus(triggerEl) {
    if (isElementVisibleForFocus(state._pendingChainReturnFocus)) {
      return state._pendingChainReturnFocus;
    }
    const anyOpen = Boolean(
      (state.commandPalette && state.commandPalette.open) ||
      state.shortcutsOpen ||
      state.copyFallbackOpen
    );
    if (anyOpen && isElementVisibleForFocus(state._modalReturnFocus)) {
      return state._modalReturnFocus;
    }
    const cand = captureModalReturnFocus(triggerEl);
    if (cand && cand.closest && cand.closest("#cmd-palette-backdrop, #shortcuts-backdrop, #copy-fallback-backdrop")) {
      return isElementVisibleForFocus(state._modalReturnFocus) ? state._modalReturnFocus : null;
    }
    return isElementVisibleForFocus(cand) ? cand : null;
  }

  function restoreModalFocus(ret) {
    if (ret && isElementVisibleForFocus(ret) && typeof ret.focus === "function") {
      try { ret.focus({ preventScroll: true }); } catch (_) { ret.focus(); }
      return;
    }
    const fallback = document.querySelector(".tab.active") || document.getElementById("cmd-palette-btn") || document.getElementById("app");
    if (fallback && isElementVisibleForFocus(fallback) && typeof fallback.focus === "function") {
      try { fallback.focus({ preventScroll: true }); } catch (_) { fallback.focus(); }
    }
  }

  function showCopyFallbackModal(title, text, triggerEl) {
    const backdrop = document.getElementById("copy-fallback-backdrop");
    const titleEl = document.getElementById("copy-fallback-title");
    const ta = document.getElementById("copy-fallback-text");
    if (!backdrop || !ta) {
      showToast("Clipboard copy blocked for " + (title || "text"), "warning");
      return false;
    }
    const retEl = preserveModalReturnFocus(triggerEl);
    closeOpenMenus(null);
    if (state.commandPalette && state.commandPalette.open && typeof closeCommandPalette === "function") closeCommandPalette(false);
    if (state.shortcutsOpen && typeof closeShortcutsDialog === "function") closeShortcutsDialog(false);
    state._modalReturnFocus = retEl;
    state.copyFallbackOpen = true;
    if (titleEl) titleEl.textContent = title || "Copy Text";
    ta.value = String(text == null ? "" : text);
    backdrop.classList.remove("hidden");
    try { ta.focus({ preventScroll: true }); } catch (_) { ta.focus(); }
    if (typeof ta.select === "function") ta.select();
    return true;
  }

  function closeCopyFallbackModal(restoreFocus) {
    const backdrop = document.getElementById("copy-fallback-backdrop");
    state.copyFallbackOpen = false;
    if (backdrop) backdrop.classList.add("hidden");
    const ret = state._modalReturnFocus;
    state._modalReturnFocus = null;
    if (restoreFocus !== false) restoreModalFocus(ret);
  }

  async function copyTextWithFallback(text, label, btnEl) {
    const str = String(text == null ? "" : text);
    const trig = (btnEl && btnEl.isConnected) ? btnEl : document.activeElement;
    const ok = await copyTextToClipboard(str);
    const name = label ? String(label) : "Text";
    if (ok) {
      if (btnEl) flashButtonFeedback(btnEl, "Copied \u2713");
      showToast(name + " copied to clipboard", "success");
    } else {
      showCopyFallbackModal("Copy " + name, str, trig);
      showToast("Clipboard blocked by host; opened selectable copy modal for " + name, "warning");
    }
    return ok;
  }

  function selectWrapHtml(id, attrs, optionsHtml) {
    return "<span class='select-wrap'><select id='" + esc(id) + "' " + (attrs || "") + ">" + optionsHtml + "</select><span class='select-caret' aria-hidden='true'>\u25be</span></span>";
  }

  function formatAge(ts) {
    if (!ts || !Number.isFinite(Number(ts))) return "";
    const sec = Math.max(0, Math.floor((Date.now() - Number(ts)) / 1000));
    if (sec < 60) return "just now";
    if (sec < 3600) return Math.floor(sec / 60) + "m ago";
    if (sec < 86400) return Math.floor(sec / 3600) + "h ago";
    return Math.floor(sec / 86400) + "d ago";
  }

  function parseCachedAtMs(val, fallbackMs) {
    if (typeof val === "number" && Number.isFinite(val) && val > 0) return val;
    if (typeof val === "string" && val.trim()) {
      const parsed = Date.parse(val);
      if (Number.isFinite(parsed) && parsed > 0) return parsed;
    }
    return fallbackMs !== undefined ? fallbackMs : Date.now();
  }

  function renderFreshnessHtml(tsKey, toolName, extraAttrs) {
    const ts = state.tabTimestamps && state.tabTimestamps[tsKey];
    if (!ts) return "";
    const canRefresh = Boolean(state.hostCapabilities && state.hostCapabilities.serverTools && (state.projectPath || toolName === "appsec_portfolio" || toolName === "appsec_status"));
    return "<span class='freshness-meta muted mono'>Updated <span data-ts='" + esc(ts) + "'>" + esc(formatAge(ts)) + "</span>" +
      (canRefresh && toolName
        ? " \u00b7 <button type='button' class='link-btn refresh-tab-btn busy-lock' data-refresh-tool='" + esc(toolName) + "'" + (extraAttrs || "") + ">\u21bb Refresh</button>"
        : "") +
      "</span>";
  }

  function renderSkeletonCard(rows) {
    const n = rows || 4;
    const lines = [];
    for (let i = 0; i < n; i++) {
      const wCls = i === 0 ? "sk-w-55" : (i % 2 === 0 ? "sk-w-92" : "sk-w-78");
      lines.push("<div class='skeleton-row mb-8 " + wCls + "'></div>");
    }
    return "<div class='card' aria-busy='true' aria-label='Loading data'>" + lines.join("") + "</div>";
  }

  function debounce(fn, ms) {
    const delay = ms == null ? 180 : Number(ms);
    let timer = null;
    let lastCtx = null;
    let lastArgs = null;
    const debounced = function() {
      lastCtx = this;
      lastArgs = arguments;
      if (timer) clearTimeout(timer);
      timer = setTimeout(() => {
        const ctx = lastCtx;
        const args = lastArgs;
        timer = null;
        lastCtx = null;
        lastArgs = null;
        fn.apply(ctx, args);
      }, delay);
    };
    debounced.cancel = function() {
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      lastCtx = null;
      lastArgs = null;
    };
    debounced.flush = function() {
      if (timer) {
        clearTimeout(timer);
        timer = null;
        const ctx = lastCtx;
        const args = arguments.length ? arguments : (lastArgs || []);
        lastCtx = null;
        lastArgs = null;
        fn.apply(ctx, args);
      }
    };
    return debounced;
  }

  function formatWithWbr(str, regex) {
    const raw = String(str == null ? "" : str);
    if (!raw) return "";
    let rx = regex instanceof RegExp ? regex : /[/.]/g;
    const flags = rx.flags.includes("g") ? rx.flags : (rx.flags + "g");
    rx = new RegExp(rx.source, flags);
    let out = "";
    let lastIdx = 0;
    let m;
    while ((m = rx.exec(raw)) !== null) {
      if (m[0].length === 0) {
        rx.lastIndex += 1;
        continue;
      }
      out += esc(raw.slice(lastIdx, m.index)) + esc(m[0]) + "<wbr>";
      lastIdx = m.index + m[0].length;
    }
    out += esc(raw.slice(lastIdx));
    return out;
  }

  function buildSafeMarkdownFence(content, lang) {
    const body = String(content == null ? "" : content);
    const matches = body.match(/`{3,}/g);
    let maxLen = 2;
    if (matches) {
      for (const m of matches) {
        if (m.length > maxLen) maxLen = m.length;
      }
    }
    const fence = "`".repeat(maxLen + 1);
    const info = lang ? String(lang).trim() : "";
    return fence + info + "\n" + body + (body.endsWith("\n") ? "" : "\n") + fence;
  }

  function ensureSearchHaystack(item, extraParts) {
    if (!item || typeof item !== "object") return "";
    if (typeof item._hay === "string" && !extraParts) return item._hay;
    const parts = [];
    const pushVal = (v) => {
      if (v == null) return;
      if (Array.isArray(v)) {
        for (const x of v) pushVal(x);
      } else if (typeof v === "object") {
        for (const sub of Object.values(v)) {
          if (typeof sub === "string" || typeof sub === "number") parts.push(String(sub));
        }
      } else {
        parts.push(String(v));
      }
    };
    const keys = [
      "id", "finding_id", "rule_id", "rule", "source_tool", "file", "path",
      "title", "message", "claim", "detail", "summary", "reason", "status_reason",
      "severity", "status", "verdict", "vex_state", "domain", "category",
      "control_id", "requirement", "framework", "framework_title", "_fwKey", "_fwTitle",
      "key_name", "secret_label", "sha256_prefix_8",
      "probe_id", "probe", "name", "target_name", "server", "target", "family",
      "project", "sca_package", "license", "cve", "cves", "packages", "licenses"
    ];
    for (const k of keys) {
      if (item[k] != null) pushVal(item[k]);
    }
    const tagKeys = [
      "cwe", "owasp", "owasp_api", "llm_top10", "asvs", "asvs_controls",
      "asvs_v5_controls", "wstg", "wstg_ids", "tags", "cwe_ids",
      "asvs_v4_ids", "asvs_v5_ids", "open_finding_ids"
    ];
    for (const tk of tagKeys) {
      if (item[tk] != null) {
        const formatted = formatTagVal(item[tk]);
        if (formatted.length) parts.push(formatted.join(" "));
      }
    }
    if (item.vex && typeof item.vex === "object") {
      pushVal(item.vex.state || item.vex.status);
      pushVal(item.vex.justification);
    }
    if (item.properties && typeof item.properties === "object") {
      pushVal(item.properties.vex_state);
      pushVal(item.properties.cve);
      pushVal(item.properties.cves);
    }
    if (Array.isArray(extraParts)) {
      for (const ep of extraParts) pushVal(ep);
    } else if (extraParts) {
      pushVal(extraParts);
    }
    const hay = parts.join(" ").toLowerCase();
    if (!extraParts) {
      try {
        Object.defineProperty(item, "_hay", { value: hay, writable: true, enumerable: false, configurable: true });
      } catch (_) {
        item._hay = hay;
      }
    }
    return hay;
  }

  function indexSearchHaystacks(list) {
    if (!Array.isArray(list)) return;
    for (const item of list) {
      if (item && typeof item === "object") ensureSearchHaystack(item);
    }
  }

  function captureFocusAndScroll(container) {
    if (!container) return null;
    const wrap = container.querySelector(".table-wrap");
    const drawer = (container.matches && container.matches(".detail-drawer"))
      ? container
      : container.querySelector(".detail-drawer");
    const drawerBody = (drawer && drawer.querySelector(".drawer-body")) ||
      ((container.matches && container.matches(".drawer-body")) ? container : container.querySelector(".drawer-body"));
    const active = document.activeElement;
    let focusMeta = null;
    if (active && container.contains(active)) {
      if (active.id) focusMeta = { by: "id", val: active.id };
      else if (active.getAttribute("data-focus-key")) focusMeta = { by: "fkey", val: active.getAttribute("data-focus-key"), tag: active.tagName };
      else if (active.getAttribute("data-fid")) focusMeta = { by: "fid", val: active.getAttribute("data-fid"), tag: active.tagName };
      else if (active.getAttribute("data-cw-key")) focusMeta = { by: "cw", val: active.getAttribute("data-cw-key"), tag: active.tagName };
      else if (active.getAttribute("data-au-key")) focusMeta = { by: "au", val: active.getAttribute("data-au-key"), tag: active.tagName };
      else if (active.getAttribute("data-proj")) focusMeta = { by: "proj", val: active.getAttribute("data-proj"), tag: active.tagName };
      else if (active.getAttribute("data-sort-key")) {
        const tbl = active.closest ? active.closest("table[data-sort-group]") : null;
        focusMeta = {
          by: "sort",
          val: active.getAttribute("data-sort-key"),
          scope: active.getAttribute("data-au-sort") || (tbl ? (tbl.getAttribute("data-sort-group") || "") : ""),
          tag: active.tagName
        };
      }
    }
    return {
      scrollY: window.scrollY || 0,
      wrapTop: wrap ? wrap.scrollTop : 0,
      drawerTop: drawer ? drawer.scrollTop : 0,
      drawerBodyTop: drawerBody ? drawerBody.scrollTop : 0,
      focusMeta
    };
  }

  function resolveFocusableTarget(el) {
    if (!el || !el.isConnected || el.disabled) return null;
    if (el.closest && el.closest(".hidden, [hidden]")) return null;
    const det = el.closest ? el.closest("details") : null;
    if (det && !det.open) {
      const sum = det.querySelector(":scope > summary");
      return (sum && !sum.closest(".hidden")) ? sum : null;
    }
    return el;
  }

  function restoreFocusAndScroll(container, snap) {
    if (!container || !snap) return;
    const wrap = container.querySelector(".table-wrap");
    const drawer = (container.matches && container.matches(".detail-drawer"))
      ? container
      : container.querySelector(".detail-drawer");
    const drawerBody = (drawer && drawer.querySelector(".drawer-body")) ||
      ((container.matches && container.matches(".drawer-body")) ? container : container.querySelector(".drawer-body"));
    if (wrap && snap.wrapTop) wrap.scrollTop = snap.wrapTop;
    if (drawer && snap.drawerTop) drawer.scrollTop = snap.drawerTop;
    if (drawerBody && snap.drawerBodyTop) drawerBody.scrollTop = snap.drawerBodyTop;
    if (snap.focusMeta) {
      let target = null;
      const fm = snap.focusMeta;
      const ev = cssEsc(fm.val);
      const tagLow = fm.tag ? String(fm.tag).toLowerCase() : "";
      if (fm.by === "id") {
        target = document.getElementById(fm.val);
      } else if (fm.by === "fkey") {
        target = container.querySelector("[data-focus-key='" + ev + "']");
      } else if (fm.by === "fid") {
        if (tagLow && tagLow !== "tr") {
          target = container.querySelector(tagLow + "[data-fid='" + ev + "']");
        }
        if (!target) {
          target = container.querySelector("tr[data-fid='" + ev + "']") || container.querySelector("[data-fid='" + ev + "']");
        }
      } else if (fm.by === "cw") {
        if (tagLow && tagLow !== "tr") target = container.querySelector(tagLow + "[data-cw-key='" + ev + "']");
        if (!target) target = container.querySelector("tr[data-cw-key='" + ev + "']") || container.querySelector("[data-cw-key='" + ev + "']");
      } else if (fm.by === "au") {
        if (tagLow && tagLow !== "tr") target = container.querySelector(tagLow + "[data-au-key='" + ev + "']");
        if (!target) target = container.querySelector("tr[data-au-key='" + ev + "']") || container.querySelector("[data-au-key='" + ev + "']");
      } else if (fm.by === "proj") {
        if (tagLow && tagLow !== "tr") target = container.querySelector(tagLow + "[data-proj='" + ev + "']");
        if (!target) target = container.querySelector("tr[data-proj='" + ev + "']") || container.querySelector("[data-proj='" + ev + "']");
      } else if (fm.by === "sort") {
        const prefix = fm.scope ? ("table[data-sort-group='" + cssEsc(fm.scope) + "'] ") : "";
        target = container.querySelector(prefix + "button.th-sort-btn[data-sort-key='" + ev + "']") ||
          container.querySelector(prefix + "[data-sort-key='" + ev + "']") ||
          container.querySelector("button.th-sort-btn[data-sort-key='" + ev + "']") ||
          container.querySelector("[data-sort-key='" + ev + "']");
      }
      const focusable = resolveFocusableTarget(target);
      if (focusable && typeof focusable.focus === "function") {
        try { focusable.focus({ preventScroll: true }); } catch (_) { focusable.focus(); }
      }
    }
    if (typeof window.scrollTo === "function" && snap.scrollY) {
      window.scrollTo(window.scrollX || 0, snap.scrollY);
    }
  }

  function toggleSortState(sortObj, key, defaultDir) {
    if (!sortObj || !key) return sortObj;
    const curKey = sortObj.key || sortObj.field || "";
    if (curKey === key) {
      sortObj.dir = sortObj.dir === "asc" ? "desc" : "asc";
    } else {
      sortObj.key = key;
      sortObj.dir = defaultDir === "asc" ? "asc" : "desc";
    }
    return sortObj;
  }

  function sortItemsWithComparator(items, sortObj, comparators) {
    if (!Array.isArray(items)) return [];
    const key = sortObj && (sortObj.key || sortObj.field);
    const cmp = key && comparators && typeof comparators[key] === "function" ? comparators[key] : null;
    if (!cmp) return items.slice();
    const mult = sortObj.dir === "desc" ? -1 : 1;
    return items
      .map((item, idx) => ({ item, idx }))
      .sort((a, b) => {
        const res = cmp(a.item, b.item);
        if (Number.isFinite(res) && res !== 0) return res * mult;
        return a.idx - b.idx;
      })
      .map((entry) => entry.item);
  }

  function renderSortTh(label, key, sortObj, cls, ariaLabel) {
    const curKey = (sortObj && (sortObj.key || sortObj.field)) || "";
    const isActive = Boolean(key && curKey === key);
    const dir = isActive && sortObj.dir === "desc" ? "desc" : (isActive ? "asc" : "");
    const ariaSort = isActive ? (dir === "desc" ? "descending" : "ascending") : "none";
    const ind = isActive ? (dir === "desc" ? "\u25be" : "\u25b4") : "\u21c5";
    const clsAttr = cls ? " class='" + esc(cls) + "'" : "";
    const btnAria = ariaLabel
      ? (isActive && !/ascending|descending/i.test(ariaLabel) ? (ariaLabel + " (" + ariaSort + ")") : ariaLabel)
      : ("Sort by " + label + (isActive ? " (" + ariaSort + ")" : ""));
    return "<th scope='col'" + clsAttr + " aria-sort='" + ariaSort + "'>" +
      "<button type='button' class='th-sort-btn" + (isActive ? " active" : "") + "' data-sort-key='" + esc(key) + "' aria-label='" + esc(btnAria) + "'>" +
        "<span>" + esc(label) + "</span>" +
        "<span class='sort-ind' aria-hidden='true'>" + ind + "</span>" +
      "</button>" +
    "</th>";
  }

  function extractAuditArray(obj, key) {
    if (!obj || typeof obj !== "object") return [];
    if (Array.isArray(key)) {
      for (const k of key) {
        if (Array.isArray(obj[k])) return obj[k];
      }
      return [];
    }
    if (key && Array.isArray(obj[key])) return obj[key];
    const order = (key === "probes" || key === "redteam")
      ? ["probes", "results", "findings", "checks"]
      : (key === "checks" || key === "domainAudit")
        ? ["checks", "findings", "results", "probes"]
        : ["checks", "probes", "results", "findings", "items"];
    for (const k of order) {
      if (Array.isArray(obj[k])) return obj[k];
    }
    return [];
  }

  function closeOpenMenus(exceptEl) {
    for (const d of document.querySelectorAll("details.menu-dropdown[open]")) {
      if (d !== exceptEl) d.open = false;
    }
  }

  function positionMenuPopover(detailsEl, closeIfOffscreen) {
    if (!detailsEl || !detailsEl.open) return;
    const summary = detailsEl.querySelector(":scope > summary");
    const popover = detailsEl.querySelector(":scope > .menu-popover");
    if (!summary || !popover) return;
    const useFixed = Boolean(
      detailsEl.matches("#cw-export-menu, #ov-blockers-actions-menu, #rem-actions-menu, #au-vf-menu, #findings-filters-menu, #findings-presets-menu, #port-filters-menu, #more-tools-menu, #ov-gate-policy-menu, #ov-sync-ti-menu, #pinned-ctx-menu, #ai-threads-menu") ||
      detailsEl.closest(".table-wrap, .diff-card, .detail-drawer, .drawer-actions-sticky, .actions-row, .toolbar, .hero-actions, .header-meta") ||
      detailsEl.querySelector(":scope > .filter-popover, :scope > .policy-popover")
    );
    if (!useFixed) return;

    const trigRect = summary.getBoundingClientRect();
    const vw = window.innerWidth || document.documentElement.clientWidth || 800;
    const vh = window.innerHeight || document.documentElement.clientHeight || 600;
    if (closeIfOffscreen && (trigRect.bottom < 0 || trigRect.top > vh || trigRect.right < 0 || trigRect.left > vw)) {
      detailsEl.open = false;
      return;
    }

    const gap = 4;
    const margin = 8;
    const maxW = Math.max(120, vw - margin * 2);
    const maxH = Math.max(120, vh - margin * 2);

    popover.style.position = "fixed";
    popover.style.top = "0px";
    popover.style.left = "0px";
    popover.style.right = "auto";
    popover.style.bottom = "auto";
    popover.style.maxWidth = "";
    popover.style.maxHeight = "";
    popover.style.minWidth = "";
    popover.style.overflowY = "";
    popover.style.visibility = "hidden";

    let popRect = popover.getBoundingClientRect();
    if (popRect.width > maxW) {
      popover.style.minWidth = "0px";
      popover.style.maxWidth = maxW + "px";
      popRect = popover.getBoundingClientRect();
    }
    if (popRect.height > maxH) {
      popover.style.maxHeight = maxH + "px";
      popover.style.overflowY = "auto";
      popRect = popover.getBoundingClientRect();
    }
    const popW = Math.min(popRect.width, maxW);
    const popH = Math.min(popRect.height, maxH);

    let top = trigRect.bottom + gap;
    if (top + popH > vh - margin && trigRect.top - gap - popH >= margin) {
      top = trigRect.top - gap - popH;
    } else if (top + popH > vh - margin) {
      top = Math.max(margin, vh - margin - popH);
    }

    let left = trigRect.right - popW;
    if (left < margin) {
      left = trigRect.left;
    }
    if (left + popW > vw - margin) {
      left = vw - margin - popW;
    }
    left = Math.max(margin, left);

    popover.style.top = Math.round(top) + "px";
    popover.style.left = Math.round(left) + "px";
    popover.style.visibility = "";
  }

  function clearPopoverPosition(detailsEl) {
    const pop = detailsEl ? detailsEl.querySelector(":scope > .menu-popover") : null;
    if (!pop) return;
    pop.style.position = "";
    pop.style.top = "";
    pop.style.left = "";
    pop.style.right = "";
    pop.style.bottom = "";
    pop.style.minWidth = "";
    pop.style.maxWidth = "";
    pop.style.maxHeight = "";
    pop.style.overflowY = "";
    pop.style.visibility = "";
  }

  function getFocusableElements(root) {
    if (!root || !root.querySelectorAll) return [];
    const sel = "a[href], button:not(:disabled), input:not(:disabled):not([type='hidden']), select:not(:disabled), textarea:not(:disabled), summary, [tabindex]:not([tabindex='-1'])";
    return Array.from(root.querySelectorAll(sel)).filter((el) => {
      if (el.disabled || el.getAttribute("aria-hidden") === "true") return false;
      if (el.tabIndex < 0 || String(el.getAttribute("tabindex") || "").trim() === "-1") return false;
      if (el.closest(".hidden, [hidden], [aria-hidden='true'], [inert]")) return false;
      const det = el.closest("details:not([open])");
      if (det && el !== det.querySelector(":scope > summary")) return false;
      if (typeof window.getComputedStyle === "function") {
        const st = window.getComputedStyle(el);
        if (st.display === "none" || st.visibility === "hidden") return false;
      }
      return true;
    });
  }

  function focusFirstDialogElement(dialogEl) {
    if (!dialogEl) return false;
    const focusables = getFocusableElements(dialogEl);
    const preferred = dialogEl.querySelector("[autofocus]:not(:disabled)");
    const target = (preferred && focusables.includes(preferred)) ? preferred : focusables[0];
    if (target && typeof target.focus === "function") {
      try { target.focus({ preventScroll: true }); } catch (_) { target.focus(); }
      return true;
    }
    if (dialogEl.getAttribute("tabindex") == null) dialogEl.setAttribute("tabindex", "-1");
    if (typeof dialogEl.focus === "function") {
      try { dialogEl.focus({ preventScroll: true }); } catch (_) { dialogEl.focus(); }
    }
    return false;
  }

  function getActiveOpenDialog() {
    const cmdBackdrop = document.getElementById("cmd-palette-backdrop");
    if (cmdBackdrop && !cmdBackdrop.classList.contains("hidden")) {
      return cmdBackdrop.querySelector("[role='dialog']") || document.getElementById("cmd-palette");
    }
    const scBackdrop = document.getElementById("shortcuts-backdrop");
    if (scBackdrop && !scBackdrop.classList.contains("hidden")) {
      return scBackdrop.querySelector("[role='dialog']") || document.getElementById("shortcuts-dialog");
    }
    const cfBackdrop = document.getElementById("copy-fallback-backdrop");
    if (cfBackdrop && !cfBackdrop.classList.contains("hidden")) {
      return cfBackdrop.querySelector("[role='dialog']") || document.getElementById("copy-fallback-dialog");
    }
    return document.querySelector("details.menu-dropdown[open] > .menu-popover[role='dialog']") || null;
  }

  function closeMenuAndReturnFocus(detailsEl) {
    if (!detailsEl) return;
    const sum = detailsEl.querySelector(":scope > summary");
    detailsEl.open = false;
    if (sum && typeof sum.focus === "function") {
      try { sum.focus({ preventScroll: true }); } catch (_) { sum.focus(); }
    }
  }

  function shouldIgnoreRowClick(ev) {
    if (ev.target && ev.target.closest("a, button, summary, details, input, select, .row-menu, .menu-popover")) {
      return true;
    }
    const sel = window.getSelection ? window.getSelection() : null;
    return Boolean(sel && sel.toString());
  }

  function stripFileUriPrefix(raw) {
    const s = String(raw || "");
    if (!/^file:\/\//i.test(s)) return { str: s, fromFileUri: false };
    let rest = s.slice(7);
    if (/^localhost\//i.test(rest)) {
      rest = rest.slice(9);
    }
    if (/^\/[a-zA-Z]:[\\/]/.test(rest)) {
      rest = rest.slice(1);
    } else if (/^[a-zA-Z]:[\\/]/.test(rest)) {
      // file://C:/... already begins with drive letter
    } else if (rest.startsWith("/")) {
      // file:///path/... already starts with /
    } else {
      rest = "//" + rest;
    }
    return { str: rest, fromFileUri: true };
  }

  function normalizeSegments(rawPath) {
    const rawStr = String(rawPath || "");
    if (/[\0\r\n]/.test(rawStr)) return null;
    const stripped = stripFileUriPrefix(rawStr);
    const fromFileUri = stripped.fromFileUri;
    let slashNorm = stripped.str.replace(/\\/g, "/");
    if (/^\/\/\?\/UNC\//i.test(slashNorm)) {
      slashNorm = "//" + slashNorm.slice(8);
    } else if (/^\/\/\?\/([a-zA-Z]:(?:\/.*|$))/.test(slashNorm)) {
      slashNorm = slashNorm.slice(4);
    } else if (slashNorm.startsWith("//?/")) {
      slashNorm = "/" + slashNorm.slice(4);
    }

    let uncRoot = "";
    let winDrive = "";
    let isAbs = false;
    let rest = slashNorm;

    if (slashNorm.startsWith("//") && !slashNorm.startsWith("///")) {
      const uncBody = slashNorm.slice(2);
      const uncParts = uncBody.split("/");
      let srv = uncParts[0] || "";
      let shr = uncParts[1] || "";
      if (fromFileUri) {
        try {
          srv = decodeURIComponent(srv);
          shr = decodeURIComponent(shr);
        } catch (_) {
          return null;
        }
      }
      if (!srv || !shr || /[\\/\0]/.test(srv) || /[\\/\0]/.test(shr) || srv === "." || srv === ".." || shr === "." || shr === "..") return null;
      uncRoot = "//" + srv + "/" + shr;
      isAbs = true;
      rest = uncParts.slice(2).join("/");
    } else if (/^[a-zA-Z]:\//.test(slashNorm)) {
      winDrive = slashNorm.slice(0, 2).toUpperCase();
      isAbs = true;
      rest = slashNorm.slice(2);
    } else if (/^[a-zA-Z]:[^/]/.test(slashNorm)) {
      return null;
    } else if (slashNorm.startsWith("/")) {
      isAbs = true;
      rest = slashNorm;
    }

    const parts = rest.split("/");
    const stack = [];
    for (let part of parts) {
      if (fromFileUri && part) {
        try {
          part = decodeURIComponent(part);
        } catch (_) {
          return null;
        }
        if (/[\\/\0]/.test(part)) return null;
      }
      if (!part || part === ".") continue;
      if (part === "..") {
        if (stack.length === 0) return null;
        stack.pop();
      } else {
        stack.push(part);
      }
    }
    return { isAbs, winDrive, uncRoot, stack };
  }

  function buildSafeFileUri(relOrAbs, baseDir) {
    const raw = String(relOrAbs || "").trim();
    const baseRaw = String(baseDir || "").trim();
    if (!raw || !baseRaw || /[\0\r\n]/.test(raw) || /[\0\r\n]/.test(baseRaw)) return null;
    if (/(^|[\\/])\.\.([\\/]|$)/.test(raw) || /%2e/i.test(raw) || /%2f/i.test(raw) || /%5c/i.test(raw) || /%00/i.test(raw)) return null;

    const baseParsed = normalizeSegments(baseRaw);
    if (!baseParsed || !baseParsed.isAbs) return null;

    const parsed = normalizeSegments(raw);
    if (!parsed) return null;

    let finalParts = null;
    let winDrive = baseParsed.winDrive;
    let uncRoot = baseParsed.uncRoot || "";
    if (parsed.isAbs) {
      if (baseParsed.winDrive.toLowerCase() !== parsed.winDrive.toLowerCase()) return null;
      if ((baseParsed.uncRoot || "").toLowerCase() !== (parsed.uncRoot || "").toLowerCase()) return null;
      const ci = Boolean(baseParsed.winDrive || baseParsed.uncRoot);
      const matchesBase = parsed.stack.length >= baseParsed.stack.length && baseParsed.stack.every((seg, i) => {
        const cand = parsed.stack[i] || "";
        return ci ? cand.toLowerCase() === seg.toLowerCase() : cand === seg;
      });
      if (!matchesBase) return null;
      winDrive = parsed.winDrive || baseParsed.winDrive;
      uncRoot = parsed.uncRoot || baseParsed.uncRoot || "";
      finalParts = parsed.stack;
    } else {
      finalParts = baseParsed.stack.concat(parsed.stack);
    }
    const encoded = finalParts.map((seg) => encodeURIComponent(seg)).join("/");
    if (uncRoot) {
      const uncSegs = uncRoot.slice(2).split("/");
      const uncBase = "file://" + encodeURIComponent(uncSegs[0]) + "/" + encodeURIComponent(uncSegs[1]);
      return encoded ? (uncBase + "/" + encoded) : uncBase;
    }
    if (winDrive) {
      return "file:///" + winDrive + "/" + encoded;
    }
    return "file:///" + encoded;
  }

  function isHttpUrl(url) {
    const raw = String(url || "").trim();
    if (!/^https?:\/\/\S+$/i.test(raw)) return false;
    try {
      const u = new URL(raw);
      if (u.protocol !== "http:" && u.protocol !== "https:") return false;
      if (u.username || u.password) return false;
      const host = String(u.hostname || "").toLowerCase();
      return host === "127.0.0.1" || host === "localhost" || host === "::1" || host === "[::1]";
    } catch (_) {
      return false;
    }
  }

  function downloadTextBlob(filename, mimeType, text, label) {
    try {
      const blob = new Blob([text], { type: mimeType || "text/plain" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      showToast("Downloaded " + label, "success");
      return true;
    } catch (_) {
      showCopyFallbackModal("Save / Copy " + (label || filename), text);
      showToast("Download blocked by sandbox; opened copy dialog for " + (label || filename), "warning");
      return false;
    }
  }

  function formatInlineMd(escapedText) {
    return String(escapedText == null ? "" : escapedText)
      .split(/(`[^`]+`)/g)
      .map((part, idx) => {
        if (idx % 2 === 1 && part.startsWith("`") && part.endsWith("`")) {
          return "<code>" + part.slice(1, -1) + "</code>";
        }
        return part.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
      })
      .join("");
  }

  function renderSafeMarkdown(md) {
    const lines = String(md || "").replace(/\r\n/g, "\n").split("\n");
    const out = [];
    let i = 0;
    while (i < lines.length) {
      const line = lines[i];
      const trimmed = line.trim();
      if (!trimmed) { i++; continue; }

      if (trimmed.startsWith("|") && i + 1 < lines.length && /^\s*\|?[\s:-]+\|/.test(lines[i + 1])) {
        const splitRawCells = (r) => r.trim().replace(/^\|/, "").replace(/\|$/, "").split("|").map((c) => c.trim());
        const rawHeaders = splitRawCells(line);
        const headers = rawHeaders.map((c) => formatInlineMd(esc(c)));
        i += 2;
        const rows = [];
        while (i < lines.length && lines[i].trim().startsWith("|")) {
          rows.push(splitRawCells(lines[i]).map((c) => formatInlineMd(esc(c))));
          i++;
        }
        out.push("<div class='table-wrap my-8'><table><thead><tr>" +
          headers.map((h) => "<th scope='col'>" + h + "</th>").join("") +
          "</tr></thead><tbody>" +
          rows.map((r) => "<tr>" + r.map((c, colIdx) => {
            const lbl = rawHeaders[colIdx] || ("Col " + (colIdx + 1));
            return "<td data-label='" + esc(lbl) + "'>" + c + "</td>";
          }).join("") + "</tr>").join("") +
          "</tbody></table></div>");
        continue;
      }

      const hMatch = trimmed.match(/^(#{1,3})\s+(.+)$/);
      if (hMatch) {
        const tag = "h" + hMatch[1].length;
        out.push("<" + tag + ">" + formatInlineMd(esc(hMatch[2])) + "</" + tag + ">");
        i++;
        continue;
      }

      if (/^[-*]\s+/.test(trimmed)) {
        const items = [];
        while (i < lines.length && /^[-*]\s+/.test(lines[i].trim())) {
          items.push("<li>" + formatInlineMd(esc(lines[i].trim().replace(/^[-*]\s+/, ""))) + "</li>");
          i++;
        }
        out.push("<ul>" + items.join("") + "</ul>");
        continue;
      }

      out.push("<p>" + formatInlineMd(esc(trimmed)) + "</p>");
      i++;
    }
    return "<div class='md-body'>" + out.join("") + "</div>" +
      "<details class='mt-8'><summary class='muted cursor-pointer'>Raw Markdown source</summary>" +
      "<pre class='diff plain-pre mt-6'>" + esc(md) + "</pre></details>";
  }

  function renderProgressBarSvg(pctValue, label, clsOverride) {
    if (pctValue == null || !Number.isFinite(Number(pctValue))) return "";
    const pct = Math.max(0, Math.min(100, Number(pctValue)));
    const W = 200;
    const H = 7;
    const barCls = clsOverride || (pct >= 80 ? "good" : (pct >= 40 ? "warn" : "bad"));
    const drawW = pct === 0 ? 4 : Math.max(2, (pct / 100) * W);
    const fillCls = pct === 0 ? "progress-fill zero-sliver" : ("progress-fill " + barCls);
    const aria = label || (pct.toFixed(0) + "%");
    return "<svg class='progress-track' viewBox='0 0 " + W + " " + H + "' width='100%' height='" + H + "' preserveAspectRatio='none' role='img' aria-label='" + esc(aria) + "'>" +
      "<rect class='" + esc(fillCls) + "' x='0' y='0' width='" + drawW.toFixed(2) + "' height='" + H + "'></rect>" +
    "</svg>";
  }

  function renderStackedProgressTrack(sat, part, gap, nt, pctFallback) {
    const s = Number(sat || 0);
    const p = Number(part || 0);
    const g = Number(gap || 0);
    const n = Number(nt || 0);
    const tot = s + p + g + n;
    const W = 200;
    const H = 7;
    if (tot > 0 && (sat != null || part != null || gap != null)) {
      const segs = [
        { val: s, cls: "good", lbl: "Satisfied" },
        { val: p, cls: "warn", lbl: "Partial" },
        { val: g, cls: "bad", lbl: "Gap" },
        { val: n, cls: "nt", lbl: "Not tested" }
      ];
      let x = 0;
      const rects = [];
      for (const seg of segs) {
        if (seg.val <= 0) continue;
        const w = Math.min((seg.val / tot) * W, W - x);
        if (w <= 0) break;
        rects.push("<rect class='progress-seg " + seg.cls + "' x='" + x.toFixed(2) + "' y='0' width='" + w.toFixed(2) + "' height='" + H + "'><title>" + esc(seg.lbl + ": " + seg.val) + "</title></rect>");
        x += w;
      }
      return "<svg class='progress-track' viewBox='0 0 " + W + " " + H + "' width='100%' height='" + H + "' preserveAspectRatio='none' role='img' aria-label='Progress distribution'>" + rects.join("") + "</svg>";
    }
    if (pctFallback == null) return "";
    return renderProgressBarSvg(pctFallback, Number(pctFallback).toFixed(0) + "% readiness");
  }
