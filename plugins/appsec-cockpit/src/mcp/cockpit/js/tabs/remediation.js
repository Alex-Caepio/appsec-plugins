  function renderVerificationPlanHtml(plan) {
    if (Array.isArray(plan)) {
      const items = plan.map((step) => {
        if (step == null) return "";
        if (typeof step === "string") return step.trim();
        if (typeof step === "object") {
          return String(step.step || step.description || step.title || step.command || step.detail || step.name || "").trim() || JSON.stringify(step);
        }
        return String(step).trim();
      }).filter(Boolean);
      if (!items.length) return "";
      return "<ul class='mt-4 mb-0'>" + items.map((s) => "<li>" + esc(s) + "</li>").join("") + "</ul>";
    }
    const text = plan != null ? String(plan).trim() : "";
    return text ? "<div class='mt-4'>" + esc(text) + "</div>" : "";
  }

  function resolveDsseClaimBadge(dsse, inner) {
    const rawVer = dsse && (dsse.verification !== undefined
      ? dsse.verification
      : (dsse.verified !== undefined ? dsse.verified : (inner && inner.dsse_verification)));
    if (rawVer === null || rawVer === undefined || rawVer === "") {
      return { cls: "warning", label: "Unverified", isFailed: false, isVerified: false };
    }
    if (typeof rawVer === "boolean") {
      return rawVer
        ? { cls: "success", label: "Verified", isFailed: false, isVerified: true }
        : { cls: "danger", label: "Verification Failed", isFailed: true, isVerified: false };
    }
    if (typeof rawVer === "object") {
      const bad = rawVer.verified === false || rawVer.ok === false || rawVer.valid === false ||
        /^(fail|failed|invalid|error|rejected|untrusted|tampered)$/i.test(String(rawVer.status || "").trim());
      if (bad) {
        return { cls: "danger", label: String(rawVer.status || "failed"), isFailed: true, isVerified: false };
      }
      const ok = rawVer.verified === true || rawVer.ok === true || rawVer.valid === true ||
        /^(verified|valid|pass|passed|ok)$/i.test(String(rawVer.status || "").trim());
      if (ok) {
        return { cls: "success", label: String(rawVer.status || "verified"), isFailed: false, isVerified: true };
      }
      return { cls: "warning", label: String(rawVer.status || "Unverified"), isFailed: false, isVerified: false };
    }
    const s = String(rawVer).trim();
    const sl = s.toLowerCase();
    if (sl === "true" || sl === "verified" || sl === "valid" || sl === "pass" || sl === "passed" || sl === "ok") {
      return { cls: "success", label: s, isFailed: false, isVerified: true };
    }
    if (sl === "false" || sl === "failed" || sl === "fail" || sl === "invalid" || sl === "error" || sl === "rejected" || sl === "untrusted" || sl === "tampered") {
      return { cls: "danger", label: s, isFailed: true, isVerified: false };
    }
    return { cls: "warning", label: s || "Unverified", isFailed: false, isVerified: false };
  }

  function decodeDssePayloadJson(payloadB64) {
    if (typeof payloadB64 !== "string" || !payloadB64.trim()) return { ok: false, error: "Missing base64 payload." };
    try {
      let norm = payloadB64.trim().replace(/-/g, "+").replace(/_/g, "/");
      while (norm.length % 4 !== 0) norm += "=";
      const bin = atob(norm);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      const text = typeof TextDecoder !== "undefined" ? new TextDecoder("utf-8", { fatal: false }).decode(bytes) : bin;
      const parsed = JSON.parse(text);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return { ok: false, error: "DSSE payload must decode to a JSON object." };
      }
      return { ok: true, parsed };
    } catch (err) {
      return { ok: false, error: (err && err.message) || "Failed decoding base64 DSSE payload." };
    }
  }

  function inspectDsseEnvelope(dsse, inner) {
    if (!dsse || typeof dsse !== "object") {
      return { cls: "danger", summary: "No DSSE envelope present.", detailLines: [] };
    }
    const badge = resolveDsseClaimBadge(dsse, inner);
    const sigs = Array.isArray(dsse.signatures) ? dsse.signatures : (dsse.signature ? [dsse.signature] : []);
    const validSigs = sigs.filter((s) => s && typeof s === "object" && typeof s.sig === "string" && s.sig.trim().length > 0);
    const pType = dsse.payloadType || dsse.predicateType || "";
    const decoded = typeof dsse.payload === "string" ? decodeDssePayloadJson(dsse.payload) : null;
    const detailLines = [];
    const mismatches = [];
    if (pType) detailLines.push("payloadType: " + pType);
    detailLines.push("signatures: " + validSigs.length + "/" + sigs.length + " populated");
    if (decoded && decoded.ok && decoded.parsed && typeof decoded.parsed === "object" && !Array.isArray(decoded.parsed)) {
      const stmt = decoded.parsed;
      if (stmt.predicateType) detailLines.push("predicateType: " + stmt.predicateType);
      if (Array.isArray(stmt.subject) && stmt.subject.length) {
        const subNames = stmt.subject.map((sub) => sub && (sub.name || sub.uri)).filter(Boolean).slice(0, 3);
        if (subNames.length) detailLines.push("subject: " + subNames.join(", "));
      }
      const pred = stmt.predicate && typeof stmt.predicate === "object" && !Array.isArray(stmt.predicate) ? stmt.predicate : null;
      if (pred && (pred.patch_id != null || pred.finding_id != null || pred.sandbox_verified != null)) {
        const bits = [];
        if (pred.finding_id != null) bits.push("finding=" + pred.finding_id);
        if (pred.patch_id != null) bits.push("patch=" + pred.patch_id);
        if (pred.sandbox_verified != null) bits.push("sandbox_verified=" + pred.sandbox_verified);
        if (bits.length) detailLines.push("predicate: " + bits.join(" \u00b7 "));
      }
      if (pred) {
        const innerFindingId = inner && inner.finding_id != null ? String(inner.finding_id).trim() : "";
        const innerPatchId = inner && (inner.patch_id != null ? inner.patch_id : (inner.patch && inner.patch.patch_id));
        const innerPatchStr = innerPatchId != null ? String(innerPatchId).trim() : "";
        if (pred.finding_id != null && innerFindingId && String(pred.finding_id).trim() !== innerFindingId) {
          mismatches.push("finding_id mismatch (" + pred.finding_id + " != " + innerFindingId + ")");
        }
        if (pred.patch_id != null && innerPatchStr && String(pred.patch_id).trim() !== innerPatchStr) {
          mismatches.push("patch_id mismatch (" + pred.patch_id + " != " + innerPatchStr + ")");
        }
        if (pred.sandbox_verified === false || String(pred.sandbox_verified).toLowerCase() === "false") {
          mismatches.push("predicate sandbox_verified=false");
        } else if (pred.sandbox_verified === true && inner && inner.sandbox_verified === false) {
          mismatches.push("inner sandbox_verified=false disagrees with predicate");
        }
      }
    } else if (decoded && !decoded.ok) {
      detailLines.push("payload error: " + decoded.error);
    } else if (!decoded) {
      detailLines.push("payload error: missing or non-string payload");
    }
    if (mismatches.length) {
      detailLines.push("mismatch: " + mismatches.join("; "));
    }

    if (badge.isFailed) {
      return { cls: "danger", summary: "DSSE verification failed (" + badge.label + ").", detailLines };
    }
    if (!validSigs.length || !pType || !decoded || !decoded.ok) {
      const reason = !validSigs.length
        ? "missing signatures"
        : (!pType ? "missing payloadType" : (!decoded ? "missing payload" : (decoded.error || "invalid payload")));
      return {
        cls: "danger",
        summary: "DSSE envelope structure incomplete or unsigned (" + reason + ").",
        detailLines
      };
    }
    if (mismatches.length) {
      return {
        cls: "danger",
        summary: "DSSE attestation mismatch (" + mismatches.join("; ") + ").",
        detailLines
      };
    }
    if (badge.isVerified) {
      return { cls: "success", summary: "DSSE envelope verified (" + validSigs.length + " signature" + (validSigs.length === 1 ? "" : "s") + ").", detailLines };
    }
    return {
      cls: "warning",
      summary: "Envelope structure & base64 payload valid; signature trust unverified by server payload.",
      detailLines
    };
  }

  function resolveDsseBadge(dsse, inner, opts) {
    const claim = resolveDsseClaimBadge(dsse, inner);
    if (!dsse || typeof dsse !== "object" || claim.isFailed || !claim.isVerified) {
      return claim;
    }
    const hasEnvelopeFields = Boolean(
      "signatures" in dsse ||
      "signature" in dsse ||
      "payload" in dsse ||
      "payloadType" in dsse ||
      "predicateType" in dsse
    );
    if ((opts && opts.strictStructure) || hasEnvelopeFields) {
      const check = inspectDsseEnvelope(dsse, inner);
      if (check.cls === "danger") {
        return { cls: "danger", label: "Verification Failed", isFailed: true, isVerified: false };
      }
    }
    return claim;
  }

  function triggerSafeDownload(filename, mimeType, text, label, triggerEl) {
    if (typeof downloadTextBlob === "function") {
      const ok = downloadTextBlob(filename, mimeType, text, label);
      if (!ok) {
        const bd = document.getElementById("copy-fallback-backdrop");
        const modalHidden = !bd || bd.classList.contains("hidden");
        if (modalHidden && typeof showCopyFallbackModal === "function") {
          showCopyFallbackModal(label, text, triggerEl);
        }
      }
      return;
    }
    if (typeof showCopyFallbackModal === "function") {
      showCopyFallbackModal(label, text, triggerEl);
    } else if (typeof copyTextWithFallback === "function") {
      copyTextWithFallback(text, label, triggerEl);
    }
  }

  function getActiveRemediationContext() {
    const rv = state.remediationView || {};
    const raw = (rv.activeKey && state.remediationByFindingId && state.remediationByFindingId[rv.activeKey]) || state.tabData.remediation;
    if (!raw) return null;
    const unwrapped = unwrapRemediation(raw);
    if (!unwrapped) return null;
    const { outer, inner } = unwrapped;
    const diff = inner.patch_diff || inner.diff || (typeof inner.patch === "string" ? inner.patch : (inner.patch && typeof inner.patch === "object" ? inner.patch.patch_diff : null));
    const dsse = (typeof inner.closure_attestation === "object" && inner.closure_attestation) ||
      (typeof inner.envelope === "object" && inner.envelope) ||
      (typeof inner.dsse === "object" && inner.dsse) ||
      (typeof inner.attestation === "object" && inner.attestation) || null;
    const targetFile = inner.target_file || (inner.patch && inner.patch.target_file) || "";
    const patchId = inner.patch_id || (inner.patch && inner.patch.patch_id) || "";
    const findingId = inner.finding_id || outer.finding_id || "";
    const linkedFinding = findingId ? findFindingRecordById(findingId) : null;
    const ruleId = inner.rule_id || outer.rule_id || (linkedFinding && linkedFinding.rule_id) || "";
    const activeRemKey = rv.activeKey || findingId || patchId || "latest";
    const pinKey = "rem:" + (findingId || patchId || targetFile || "latest");
    return { raw, outer, inner, diff, dsse, targetFile, patchId, findingId, ruleId, activeRemKey, pinKey };
  }

  function renderActiveDiffHtml(ctx) {
    if (!ctx || typeof ctx.diff !== "string") return "";
    const rv = state.remediationView || {};
    const showFullDiff = rv.showFullKey === ctx.activeRemKey && Boolean(rv.showFull);
    return renderUnifiedDiff(ctx.diff, ctx.targetFile, {
      wrapLines: rv.wrapLines !== false,
      viewMode: rv.diffMode || "unified",
      showFull: showFullDiff
    });
  }

  function renderDiffSlotInPlace(el, ctx) {
    const slot = el && el.querySelector("#rem-diff-slot");
    if (!slot || !ctx || typeof ctx.diff !== "string") return false;
    const snap = captureFocusAndScroll(slot);
    slot.innerHTML = renderActiveDiffHtml(ctx);
    restoreFocusAndScroll(slot, snap);
    applyBusyState(state.inFlightCount > 0);
    requestNotifySize();
    return true;
  }

  function ensureRemediationResizeListener() {
    if (window._remResizeWired) return;
    window._remResizeWired = true;
    let lastWide = (window.innerWidth || 1200) >= 960;
    window.addEventListener("resize", () => {
      const nowWide = (window.innerWidth || 1200) >= 960;
      if (nowWide === lastWide) return;
      lastWide = nowWide;
      if (state.activeTab === "remediation" && state.remediationView && state.remediationView.diffMode === "split") {
        const el = document.getElementById("tab-remediation");
        const ctx = getActiveRemediationContext();
        if (el && ctx && typeof ctx.diff === "string" && renderDiffSlotInPlace(el, ctx)) return;
        renderRemediation();
        applyBusyState(state.inFlightCount > 0);
        requestNotifySize();
      }
    });
  }

  function wireRemediationDelegation(el) {
    if (!el || el.dataset.remDelegated === "1") return;
    el.dataset.remDelegated = "1";

    el.addEventListener("input", (ev) => {
      const t = ev.target;
      if (t && t.id === "rem-verify-target-arg") {
        state.remediationView.verifyTargetArg = t.value;
      }
    });

    el.addEventListener("change", (ev) => {
      const t = ev.target;
      if (!t) return;
      if (t.id === "rem-history-sel") {
        state.remediationView.activeKey = t.value;
        state.remediationView.showFull = false;
        state.remediationView.showFullKey = t.value;
        state.remediationView._dsseCheck = null;
        state.tabData.remediation = state.remediationByFindingId[t.value] || state.tabData.remediation;
        renderRemediation();
        applyBusyState(state.inFlightCount > 0);
        requestNotifySize();
        return;
      }
      if (t.id === "rem-verify-target-sel") {
        state.remediationView.verifyMode = t.value || "work";
        const argInp = document.getElementById("rem-verify-target-arg");
        if (argInp) {
          const needArg = state.remediationView.verifyMode !== "work";
          argInp.classList.toggle("hidden", !needArg);
          argInp.placeholder = state.remediationView.verifyMode === "pr" ? "PR # (e.g. 42)" : "Commit SHA";
          argInp.setAttribute("aria-label", state.remediationView.verifyMode === "pr" ? "Pull Request number" : "Commit SHA");
          if (needArg && typeof argInp.focus === "function") argInp.focus();
        }
        requestNotifySize();
        return;
      }
      if (t.id === "rem-verify-target-arg") {
        state.remediationView.verifyTargetArg = t.value;
      }
    });

    el.addEventListener("click", (ev) => {
      const target = ev.target;
      if (!target || !target.closest) return;

      if (target.closest("#rem-empty-findings-btn")) {
        selectTab("findings");
        return;
      }

      if (target.closest("#rem-empty-scan-btn")) {
        const projInp = document.getElementById("project-input");
        const typed = projInp ? projInp.value.trim() : "";
        const proj = typed || state.projectPath || "";
        if (!proj) {
          showBanner("Enter a target project directory path first.", "warning");
          if (projInp && typeof projInp.focus === "function") projInp.focus();
          return;
        }
        runProjectTool("appsec_scan", proj, state.stateDir);
        return;
      }

      const ctx = getActiveRemediationContext();
      if (!ctx) return;

      const backBtn = target.closest("#rem-back-finding-btn");
      if (backBtn) {
        const fid = backBtn.getAttribute("data-fid") || ctx.findingId || "";
        if (fid) jumpToFinding(fid);
        return;
      }

      const fBtn = target.closest(".open-file-btn");
      if (fBtn) {
        const rel = fBtn.getAttribute("data-file") || "";
        closeOpenMenus(null);
        openFileInAuxPane(rel, ctx.outer, fBtn);
        return;
      }

      const verifyBtn = target.closest("#rem-verify-fix-btn");
      if (verifyBtn) {
        const modeSel = document.getElementById("rem-verify-target-sel");
        const argInp = document.getElementById("rem-verify-target-arg");
        const mode = (modeSel && modeSel.value) || state.remediationView.verifyMode || "work";
        const argRaw = argInp ? argInp.value.trim() : String(state.remediationView.verifyTargetArg || "").trim();
        let resolvedTarget = "work";
        if (mode === "pr") {
          const numStr = argRaw.replace(/^pr:/i, "").trim();
          if (!/^\d+$/.test(numStr)) {
            showBanner("Enter a numeric PR number (e.g. 42) to verify against pr:N.", "warning");
            if (argInp && typeof argInp.focus === "function") argInp.focus();
            return;
          }
          resolvedTarget = "pr:" + numStr;
        } else if (mode === "commit") {
          const shaStr = argRaw.replace(/^commit:/i, "").trim();
          if (!shaStr || shaStr.startsWith("-")) {
            showBanner("Enter a valid commit SHA (not starting with '-') to verify against commit:<sha>.", "warning");
            if (argInp && typeof argInp.focus === "function") argInp.focus();
            return;
          }
          resolvedTarget = "commit:" + shaStr;
        }
        verifyFixInWorkspace({
          findingId: ctx.findingId,
          ruleId: ctx.ruleId,
          file: ctx.targetFile,
          target: resolvedTarget
        });
        return;
      }

      if (target.closest("#rem-ai-apply-btn")) {
        closeOpenMenus(null);
        sendAiMessage(buildRemediationAiPrompt(ctx.inner, ctx.diff, ctx.findingId, ctx.targetFile));
        return;
      }

      const pinBtn = target.closest("#rem-pin-btn");
      if (pinBtn) {
        const menuEl = document.getElementById("rem-actions-menu");
        if (menuEl) {
          menuEl.open = false;
          const sum = menuEl.querySelector(":scope > summary");
          if (sum && typeof sum.focus === "function") {
            try { sum.focus({ preventScroll: true }); } catch (_) { sum.focus(); }
          }
        }
        togglePinContext({
          key: ctx.pinKey,
          kind: "remediation",
          label: (ctx.targetFile ? basenamePath(ctx.targetFile) : shortId(ctx.findingId)) || "Diff",
          text: buildRemediationAiPrompt(ctx.inner, ctx.diff, ctx.findingId, ctx.targetFile)
        });
        return;
      }

      const jumpBtn = target.closest(".rem-mini-nav-btn");
      if (jumpBtn) {
        const jumpId = jumpBtn.getAttribute("data-rem-jump") || "";
        const targetNode = jumpId ? document.getElementById(jumpId) : null;
        if (targetNode && typeof targetNode.scrollIntoView === "function") {
          const reduced = typeof window !== "undefined" && window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
          targetNode.scrollIntoView({ behavior: reduced ? "auto" : "smooth", block: "start" });
        }
        return;
      }

      if (target.closest("#diff-mode-unified-btn")) {
        state.remediationView.diffMode = "unified";
        if (state._uiInitialized && typeof saveUiPrefs === "function") saveUiPrefs({ fields: ["diffMode"] });
        if (!renderDiffSlotInPlace(el, ctx)) {
          renderRemediation();
          applyBusyState(state.inFlightCount > 0);
          requestNotifySize();
        }
        return;
      }

      if (target.closest("#diff-mode-split-btn")) {
        state.remediationView.diffMode = "split";
        if (state._uiInitialized && typeof saveUiPrefs === "function") saveUiPrefs({ fields: ["diffMode"] });
        if (!renderDiffSlotInPlace(el, ctx)) {
          renderRemediation();
          applyBusyState(state.inFlightCount > 0);
          requestNotifySize();
        }
        return;
      }

      const wrapBtn = target.closest("#toggle-diff-wrap-btn");
      if (wrapBtn) {
        const nextWrap = state.remediationView.wrapLines === false;
        state.remediationView.wrapLines = nextWrap;
        if (state._uiInitialized && typeof saveUiPrefs === "function") saveUiPrefs({ fields: ["wrapLines"] });
        const viewportWide = typeof window === "undefined" || (window.innerWidth || 1200) >= 960;
        const effectiveSplit = (state.remediationView.diffMode || "unified") === "split" && viewportWide;
        if (effectiveSplit && typeof ctx.diff === "string") {
          if (!renderDiffSlotInPlace(el, ctx)) {
            renderRemediation();
            applyBusyState(state.inFlightCount > 0);
            requestNotifySize();
          }
          return;
        }
        for (const node of el.querySelectorAll("pre.diff:not(.plain-pre), .diff-split-grid")) {
          node.classList.toggle("diff-wrap", nextWrap);
        }
        wrapBtn.textContent = nextWrap ? "Wrap: On" : "Wrap: Off";
        wrapBtn.setAttribute("aria-pressed", nextWrap ? "true" : "false");
        requestNotifySize();
        return;
      }

      if (target.closest("#diff-show-full-btn")) {
        const currentlyFull = state.remediationView.showFullKey === ctx.activeRemKey && Boolean(state.remediationView.showFull);
        state.remediationView.showFullKey = ctx.activeRemKey;
        state.remediationView.showFull = !currentlyFull;
        if (!renderDiffSlotInPlace(el, ctx)) {
          renderRemediation();
          applyBusyState(state.inFlightCount > 0);
          requestNotifySize();
        }
        return;
      }

      const copyDiffBtn = target.closest("#copy-diff-btn");
      if (copyDiffBtn && typeof ctx.diff === "string") {
        copyTextWithFallback(ctx.diff, "Diff", copyDiffBtn);
        return;
      }

      const dlDiffBtn = target.closest("#rem-dl-diff-btn");
      if (dlDiffBtn && typeof ctx.diff === "string") {
        const rawBase = ctx.targetFile ? basenamePath(ctx.targetFile) : (shortId(ctx.findingId) || "patch");
        const safeBase = String(rawBase).replace(/[^a-zA-Z0-9._-]+/g, "-").replace(/^[.-]+|[.-]+$/g, "") || "patch";
        const fname = safeBase + ".diff";
        triggerSafeDownload(fname, "text/x-diff", ctx.diff, "Patch Diff (.diff)", dlDiffBtn);
        return;
      }

      const verifyDsseBtn = target.closest("#rem-verify-dsse-btn");
      if (verifyDsseBtn && ctx.dsse) {
        const checkRes = inspectDsseEnvelope(ctx.dsse, ctx.inner);
        state.remediationView._dsseCheck = { key: ctx.activeRemKey, dsseRef: ctx.dsse, res: checkRes };
        const box = document.getElementById("rem-dsse-check-result");
        if (box) {
          box.className = "banner " + checkRes.cls + " mt-6 mb-0";
          if (checkRes.cls === "danger") box.setAttribute("role", "alert");
          else box.removeAttribute("role");
          box.innerHTML = "<strong>" + esc(checkRes.summary) + "</strong>" +
            (checkRes.detailLines.length ? "<div class='mono text-xs mt-2'>" + esc(checkRes.detailLines.join(" | ")) + "</div>" : "");
        }
        showToast(checkRes.summary, checkRes.cls === "danger" ? "danger" : (checkRes.cls === "success" ? "success" : "warning"));
        requestNotifySize();
        return;
      }

      const copyDsseBtn = target.closest("#rem-copy-dsse-btn");
      if (copyDsseBtn && ctx.dsse) {
        copyTextWithFallback(JSON.stringify(ctx.dsse, null, 2), "DSSE Attestation JSON", copyDsseBtn);
        return;
      }

      const dlDsseBtn = target.closest("#rem-dl-dsse-btn");
      if (dlDsseBtn && ctx.dsse) {
        const rawBase = String(ctx.patchId || shortId(ctx.findingId) || "closure-attestation").trim();
        const safeBase = rawBase.replace(/[^a-zA-Z0-9._-]+/g, "-").replace(/^[.-]+|[.-]+$/g, "") || "closure-attestation";
        const fname = safeBase + ".dsse.json";
        triggerSafeDownload(fname, "application/json", JSON.stringify(ctx.dsse, null, 2), "DSSE Attestation (.json)", dlDsseBtn);
        return;
      }

      const askAttestBtn = target.closest("#rem-ask-attest-btn");
      if (askAttestBtn && ctx.findingId) {
        sendAiMessage("Re-run remediation for finding " + ctx.findingId + " with DSSE / in-toto closure attestation signing enabled.");
        return;
      }

      const reattestBtn = target.closest("#rem-reattest-btn");
      if (reattestBtn && ctx.findingId) {
        state.remediationView._dsseCheck = null;
        remediateFinding(ctx.findingId, state.tabData.scan);
      }
    });
  }

  function renderRemediation() {
    ensureRemediationResizeListener();
    const el = document.getElementById("tab-remediation");
    if (!el) return;
    wireRemediationDelegation(el);
    const snap = captureFocusAndScroll(el);

    const hasToolsAny = Boolean(state.hostCapabilities && state.hostCapabilities.serverTools);
    const remKeys = Object.keys(state.remediationByFindingId || {});
    const ctx = getActiveRemediationContext();

    if (!ctx) {
      if (state.isToolRunning) {
        el.innerHTML = renderSkeletonCard(6);
        return;
      }
      el.innerHTML = "<div class='card'>" +
        "<div class='fw-600 mb-4'>No remediation diff or DSSE attestation loaded yet</div>" +
        "<div class='muted text-sm'>Select a finding and choose <strong>Remediate</strong> to generate a branchless fix diff and signed DSSE closure attestation.</div>" +
        "<div class='actions-row mt-8'>" +
          "<button type='button' id='rem-empty-findings-btn' class='primary'>Go to Findings</button>" +
          (hasToolsAny ? "<button type='button' id='rem-empty-scan-btn' class='cta busy-lock'>Run Scan</button>" : "") +
        "</div>" +
      "</div>";
      restoreFocusAndScroll(el, snap);
      applyBusyState(state.inFlightCount > 0);
      return;
    }

    const { outer, inner, diff, dsse, targetFile, patchId, findingId, ruleId, activeRemKey, pinKey } = ctx;
    const regChecks = Array.isArray(inner.regression_checks)
      ? inner.regression_checks.filter((rc) => rc && typeof rc === "object")
      : [];
    const errText = String(
      outer.error ||
      inner.error ||
      outer.message ||
      inner.message ||
      (outer.raw_output != null ? outer.raw_output : "")
    ).trim();
    const hasFailureOrDetail = Boolean(
      errText ||
      inner.status ||
      outer.ok === false ||
      (outer.exit_code != null && outer.exit_code !== 0) ||
      inner.rationale ||
      inner.verification_plan ||
      inner.rollback_hint ||
      regChecks.length > 0
    );

    if (!diff && !dsse && !hasFailureOrDetail) {
      el.innerHTML = "<div class='card'>" +
        "<div class='fw-600 mb-4'>No diff or DSSE attestation in current remediation payload</div>" +
        "<div class='muted text-sm'>Return to Findings to pick an issue or run a fresh repository scan.</div>" +
        "<div class='actions-row mt-8'>" +
          "<button type='button' id='rem-empty-findings-btn' class='primary'>Go to Findings</button>" +
          (hasToolsAny ? "<button type='button' id='rem-empty-scan-btn' class='cta busy-lock'>Run Scan</button>" : "") +
        "</div>" +
      "</div>";
      restoreFocusAndScroll(el, snap);
      applyBusyState(state.inFlightCount > 0);
      return;
    }

    const outside = inner.sandbox_dir_outside_project != null ? inner.sandbox_dir_outside_project : outer.sandbox_dir_outside_project;
    const untouched = inner.target_repo_modified != null ? inner.target_repo_modified : outer.target_repo_modified;
    const statusStr = typeof inner.status === "string" ? inner.status.trim() : "";
    const statusOk = !statusStr || /^(verified|passed|ok|success)$/i.test(statusStr);
    const verified = inner.sandbox_verified === true || inner.verified === true ||
      (inner.sandbox_verified == null && inner.verified == null && outer.ok === true && outer.exit_code === 0 && statusOk);

    const confRaw = inner.confidence;
    const confPct = confRaw != null && Number.isFinite(Number(confRaw))
      ? Math.max(0, Math.min(100, Number(confRaw) <= 1 ? Math.round(Number(confRaw) * 100) : Math.round(Number(confRaw))))
      : null;
    const confCls = confPct == null ? "" : (confPct >= 80 ? "good" : (confPct >= 50 ? "warn" : "bad"));

    const metaBits = [
      patchId ? "Patch: " + patchId : "",
      findingId ? "Finding: " + shortId(findingId) : "",
      inner.base_file_sha256 ? "Base SHA: " + String(inner.base_file_sha256).slice(0, 12) : "",
      outer.out ? "Saved: " + outer.out : ""
    ].filter(Boolean);

    const historySelHtml = remKeys.length > 1
      ? selectWrapHtml("rem-history-sel", "aria-label='Switch cached remediation'",
          remKeys.map((k) => {
            const entry = state.remediationByFindingId[k];
            const unwrapped = unwrapRemediation(entry);
            const tf = (unwrapped && unwrapped.inner.target_file) || "";
            const lbl = shortId(k) + (tf ? " (" + basenamePath(tf) + ")" : "");
            return "<option value='" + esc(k) + "'" + (k === activeRemKey ? " selected" : "") + ">" + esc(lbl) + "</option>";
          }).join("")
        )
      : "";

    const hasTools = Boolean(state.hostCapabilities && state.hostCapabilities.serverTools && (state.projectPath || outer.project));
    const hasMsg = Boolean(state.hostCapabilities && state.hostCapabilities.message);
    const hasCtx = Boolean(state.hostCapabilities && state.hostCapabilities.updateModelContext);
    const canVerify = Boolean(hasTools && (findingId || (ruleId && targetFile)));
    const pinned = isPinnedKey(pinKey);
    const openFileLabel = state.auxPaneSupported !== false ? "Open File" : "Copy Path";

    const menuItems = [
      hasMsg ? "<button type='button' role='menuitem' id='rem-ai-apply-btn' data-focus-key='rem-ai-apply'>Ask AI to Apply &amp; Verify</button>" : "",
      targetFile ? "<button type='button' role='menuitem' class='open-file-btn' data-file='" + esc(targetFile) + "' data-focus-key='rem-open-file'>" + esc(openFileLabel) + "</button>" : "",
      hasCtx ? "<button type='button' role='menuitem' id='rem-pin-btn'>" + (pinned ? "Pinned \u2713" : "Pin Diff") + "</button>" : ""
    ].filter(Boolean).join("");

    const actionsMenuHtml = menuItems
      ? "<details id='rem-actions-menu' class='menu-dropdown'>" +
          "<summary class='menu-trigger' data-focus-key='rem-actions-summary' aria-haspopup='menu' aria-expanded='false'>Actions \u25be</summary>" +
          "<div class='menu-popover' role='menu'>" + menuItems + "</div>" +
        "</details>"
      : "";

    const verifyMode = state.remediationView.verifyMode || "work";
    const verifyArg = state.remediationView.verifyTargetArg || "";
    const verifyControlsHtml = canVerify
      ? "<div class='actions-row'>" +
          selectWrapHtml("rem-verify-target-sel", "class='toolbar-select-compact busy-lock' aria-label='Verify target mode'",
            "<option value='work'" + (verifyMode === "work" ? " selected" : "") + ">Target: work</option>" +
            "<option value='pr'" + (verifyMode === "pr" ? " selected" : "") + ">Target: pr:N</option>" +
            "<option value='commit'" + (verifyMode === "commit" ? " selected" : "") + ">Target: commit</option>"
          ) +
          "<input id='rem-verify-target-arg' type='text' class='toolbar-input-compact" + (verifyMode === "work" ? " hidden" : "") + "'" +
            " placeholder='" + (verifyMode === "pr" ? "PR # (e.g. 42)" : "Commit SHA") + "'" +
            " aria-label='" + (verifyMode === "pr" ? "Pull Request number" : "Commit SHA") + "'" +
            " value='" + esc(verifyArg) + "' />" +
          "<button type='button' id='rem-verify-fix-btn' class='primary busy-lock' data-focus-key='rem-verify-fix'>Verify Fix</button>" +
        "</div>"
      : "";

    const staleRemPill = (state.staleTabs && state.staleTabs.remediation)
      ? "<span class='pill warning stale-pill'>Stale</span>"
      : "";

    const regPassedCount = regChecks.filter((rc) => rc.passed === true).length;
    const regFailedCount = regChecks.length - regPassedCount;

    const dsseBadge = (dsse && typeof dsse === "object")
      ? resolveDsseBadge(dsse, inner, { strictStructure: true })
      : { cls: "warning", label: "Unattested", isFailed: false, isVerified: false };
    const dsseStatusWord = (dsse && typeof dsse === "object")
      ? (dsseBadge.isVerified ? "verified" : (dsseBadge.isFailed ? "failed" : dsseBadge.label))
      : "unattested";

    const remNavItems = [
      typeof diff === "string"
        ? "<button type='button' class='rem-mini-nav-btn' data-rem-jump='rem-diff-section' data-focus-key='rem-nav-diff'>Diff" +
            (targetFile ? " <span class='muted mono'>\u00b7 " + esc(basenamePath(targetFile)) + "</span>" : "") +
          "</button>"
        : "",
      regChecks.length
        ? "<button type='button' class='rem-mini-nav-btn' data-rem-jump='rem-checks-card' data-focus-key='rem-nav-checks'>Checks <span class='pill " + (regFailedCount === 0 ? "success" : "danger") + " tabular'>" + regPassedCount + "/" + regChecks.length + "</span></button>"
        : "",
      "<button type='button' class='rem-mini-nav-btn' data-rem-jump='rem-dsse-card' data-focus-key='rem-nav-dsse'>DSSE <span class='pill " + dsseBadge.cls + "'>" + esc(dsseStatusWord) + "</span></button>"
    ].filter(Boolean).join("");

    let html = "<div class='card rem-header-card'>" +
      "<div class='actions-row justify-between'>" +
        "<div class='actions-row'>" +
          "<span class='pill " + (verified ? "success" : "danger") + "'>" + (verified ? "Sandbox Verified" : "Verification Failed") + "</span>" +
          (outside === true ? "<span class='pill info'>Isolated Sandbox</span>" : "") +
          (untouched === false ? "<span class='pill success'>Repo Untouched</span>" : (untouched === true ? "<span class='pill warning'>Repo Modified</span>" : "")) +
          staleRemPill +
        "</div>" +
        "<div class='actions-row'>" +
          renderFreshnessHtml("remediation", findingId && hasTools ? "appsec_remediate" : "", findingId ? " data-refresh-fid='" + esc(findingId) + "'" : "") +
          historySelHtml +
          (inner.status ? "<span class='mono muted'>" + esc(inner.status) + "</span>" : "") +
        "</div>" +
      "</div>" +
      (metaBits.length ? "<div class='mono muted mt-6'>" + esc(metaBits.join(" \u00b7 ")) + "</div>" : "") +
      (confPct != null
        ? "<div class='conf-meter'>" +
            "<span class='card-label'>Confidence</span>" +
            renderProgressBarSvg(confPct, "Remediation confidence " + confPct + "%", confCls) +
            "<span class='mono tabular fw-600'>" + confPct + "%</span>" +
          "</div>"
        : "") +
      "<div class='actions-row mt-8'>" +
        (findingId ? "<button type='button' id='rem-back-finding-btn' data-fid='" + esc(findingId) + "' data-focus-key='rem-back'>\u2190 Back</button>" : "") +
        verifyControlsHtml +
        (typeof diff === "string" ? "<button type='button' id='rem-dl-diff-btn' data-focus-key='rem-dl-diff'>Download .diff</button>" : "") +
        actionsMenuHtml +
      "</div>" +
    "</div>" +
    (remNavItems ? "<nav class='rem-mini-nav' aria-label='Remediation sections'>" + remNavItems + "</nav>" : "");

    if (errText || outer.ok === false || (outer.exit_code != null && outer.exit_code !== 0)) {
      const errSnippet = errText.length > 500 ? (errText.slice(0, 500) + "\u2026") : errText;
      const statusMsg = errSnippet || (statusStr ? ("Remediation status: " + statusStr) : "Remediation did not verify cleanly.");
      html += "<div class='card danger-border' id='rem-error-card'>" +
        "<div class='card-title'><span>Remediation Status / Error</span>" +
          (outer.exit_code != null ? "<span class='pill danger'>exit " + esc(outer.exit_code) + "</span>" : "<span class='pill danger'>Failed</span>") +
        "</div>" +
        "<div class='banner danger mb-0'>" + esc(statusMsg) + "</div>" +
      "</div>";
    }

    if (typeof diff === "string") {
      const isDiffTruncated = Boolean(outer.truncated || inner.truncated || outer.payload_trimmed || inner.payload_trimmed);
      html += "<div id='rem-diff-section'>" +
        (isDiffTruncated
          ? "<div class='banner warning mb-6' id='rem-diff-trunc-banner'><strong>Truncated Patch Diff:</strong> Diff payload was truncated by the MCP budget; verify the full patch artifact on disk before applying.</div>"
          : "") +
        "<div id='rem-diff-slot'>" +
          renderActiveDiffHtml({ activeRemKey, diff, targetFile }) +
        "</div>" +
      "</div>";
    }

    if (regChecks.length) {
      html += "<div id='rem-checks-card' class='card'>" +
        "<div class='card-title'><span>Regression Checks</span>" +
          "<span class='pill " + (regFailedCount === 0 ? "success" : "danger") + " tabular'>" + regPassedCount + "/" + regChecks.length + " passed</span>" +
        "</div>" +
        renderStackedProgressTrack(regPassedCount, 0, regFailedCount, 0, (regPassedCount / regChecks.length) * 100) +
        "<div class='blocker-list mt-6'>" + regChecks.map((rc) => {
          const ok = rc.passed === true;
          return "<div class='blocker-row'>" +
            "<div class='blocker-main'>" +
              "<span class='pill " + (ok ? "success" : "danger") + "'>" + (ok ? "PASS" : "FAIL") + "</span>" +
              "<div class='blocker-text'>" +
                "<div class='blocker-title'>" + esc(rc.name || rc.kind || "check") + (rc.kind && rc.name ? " <span class='muted mono'>(" + esc(rc.kind) + ")</span>" : "") + "</div>" +
                (rc.detail ? "<div class='muted text-xs'>" + esc(rc.detail) + "</div>" : "") +
              "</div>" +
            "</div>" +
          "</div>";
        }).join("") + "</div></div>";
    }

    const verPlanHtml = renderVerificationPlanHtml(inner.verification_plan);
    if (inner.rationale || verPlanHtml || inner.rollback_hint) {
      html += "<div class='grid-3'>" +
        (inner.rationale ? "<div class='card'><div class='card-label'>Rationale</div><div class='mt-4'>" + esc(inner.rationale) + "</div></div>" : "") +
        (verPlanHtml ? "<div class='card'><div class='card-label'>Verification Plan</div>" + verPlanHtml + "</div>" : "") +
        (inner.rollback_hint ? "<div class='card'><div class='card-label'>Rollback Hint</div><div class='mt-4'>" + esc(inner.rollback_hint) + "</div></div>" : "") +
      "</div>";
    }

    if (dsse && typeof dsse === "object") {
      const sigs = Array.isArray(dsse.signatures) ? dsse.signatures : (dsse.signature ? [dsse.signature] : []);
      const keyIds = sigs.map((s) => s && s.keyid).filter(Boolean).join(", ");
      const pType = dsse.payloadType || dsse.predicateType || "-";
      const savedCheckObj = state.remediationView._dsseCheck;
      let savedCheck = (savedCheckObj && savedCheckObj.key === activeRemKey && savedCheckObj.dsseRef === dsse)
        ? savedCheckObj.res
        : null;
      if (!savedCheck && dsseBadge.isFailed) {
        savedCheck = inspectDsseEnvelope(dsse, inner);
        state.remediationView._dsseCheck = { key: activeRemKey, dsseRef: dsse, res: savedCheck };
      }
      const checkBoxHtml = savedCheck
        ? "<div id='rem-dsse-check-result' class='banner " + esc(savedCheck.cls) + " mt-6 mb-0'" + (savedCheck.cls === "danger" ? " role='alert'" : "") + "><strong>" + esc(savedCheck.summary) + "</strong>" +
            (savedCheck.detailLines.length ? "<div class='mono text-xs mt-2'>" + esc(savedCheck.detailLines.join(" | ")) + "</div>" : "") +
          "</div>"
        : "<div id='rem-dsse-check-result' class='hidden'></div>";

      html += "<div id='rem-dsse-card' class='card'>" +
        "<div class='card-title'>" +
          "<div class='actions-row'>" +
            "<span>DSSE / in-toto Closure Attestation</span>" +
            "<span class='pill " + dsseBadge.cls + "'>" + esc(dsseBadge.label) + "</span>" +
          "</div>" +
          "<div class='actions-row'>" +
            "<button type='button' id='rem-verify-dsse-btn' class='compact' data-focus-key='rem-verify-dsse'>Verify DSSE</button>" +
            (hasTools && findingId && !dsseBadge.isVerified ? "<button type='button' id='rem-reattest-btn' class='compact busy-lock' data-focus-key='rem-reattest'>Re-attest</button>" : "") +
            "<button type='button' id='rem-copy-dsse-btn' class='compact' data-focus-key='rem-copy-dsse'>Copy DSSE</button>" +
            "<button type='button' id='rem-dl-dsse-btn' class='compact' data-focus-key='rem-dl-dsse'>Download DSSE (.json)</button>" +
          "</div>" +
        "</div>" +
        "<div class='kv-grid'>" +
          "<div class='kv-key'>Payload Type</div><div class='kv-val mono'>" + esc(pType) + "</div>" +
          "<div class='kv-key'>Signatures</div><div class='kv-val mono'>" + esc(sigs.length) + (keyIds ? " (" + esc(keyIds) + ")" : "") + "</div>" +
        "</div>" +
        checkBoxHtml +
        "<details class='mt-6'><summary class='muted cursor-pointer'>Inspect raw DSSE envelope</summary>" +
          "<pre class='diff plain-pre mt-6'>" + esc(JSON.stringify(dsse, null, 2)) + "</pre>" +
        "</details>" +
      "</div>";
    } else {
      html += "<div id='rem-dsse-card' class='card'>" +
        "<div class='card-title'>" +
          "<div class='actions-row'>" +
            "<span>DSSE / in-toto Closure Attestation</span>" +
            "<span class='pill warning'>Unattested</span>" +
          "</div>" +
          "<div class='actions-row'>" +
            (hasTools && findingId ? "<button type='button' id='rem-reattest-btn' class='compact primary busy-lock' data-focus-key='rem-reattest'>Re-attest</button>" : "") +
            (hasMsg && findingId ? "<button type='button' id='rem-ask-attest-btn' class='compact' data-focus-key='rem-ask-attest'>Ask AI to Re-attest</button>" : "") +
          "</div>" +
        "</div>" +
        "<div class='banner warning mt-6 mb-0'><strong>No DSSE / in-toto closure attestation attached yet.</strong>" +
          "<div class='text-xs mt-2'>" + esc(hasTools && findingId
            ? "Click Re-attest to re-run remediation with closure signing enabled."
            : "Run appsec_remediate in an attested signing environment to attach a verifiable DSSE closure envelope.") + "</div>" +
        "</div>" +
      "</div>";
    }

    el.innerHTML = html;

    if (snap && snap.focusMeta) {
      let matchedNode = null;
      const fm = snap.focusMeta;
      if (fm.by === "id") matchedNode = document.getElementById(fm.val);
      else if (fm.by === "fkey") matchedNode = el.querySelector("[data-focus-key='" + cssEsc(fm.val) + "']");
      const closedDetails = matchedNode && matchedNode.closest ? matchedNode.closest("details:not([open])") : null;
      if (closedDetails) {
        const sum = closedDetails.querySelector(":scope > summary");
        const sumKey = sum && sum.getAttribute("data-focus-key");
        snap.focusMeta = sumKey
          ? { by: "fkey", val: sumKey }
          : (sum && sum.id ? { by: "id", val: sum.id } : null);
      }
    }

    restoreFocusAndScroll(el, snap);
    applyBusyState(state.inFlightCount > 0);
  }
