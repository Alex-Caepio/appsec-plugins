  function renderAll(opts) {
    const o = opts || {};
    if (Array.isArray(o.tabs)) {
      for (const t of o.tabs) markTabDirty(t);
    } else {
      markAllTabsDirty();
    }
    updateTabCounts();
    updateMetaLine();
    if (o.forceAll) {
      for (const name of TAB_ORDER) renderTabByName(name);
    } else {
      renderTabByName(state.activeTab);
    }
    applyBusyState(state.inFlightCount > 0);
    requestNotifySize();
  }

  function init() {
    window.addEventListener("message", (ev) => {
      if (ev.source !== window.parent) return;
      if (window.parent === window && !Array.isArray(window.__postedRpc)) return;
      const evOrigin = typeof ev.origin === "string" ? ev.origin : "";
      if (state.hostOrigin && evOrigin !== state.hostOrigin) return;
      const msg = ev.data;
      if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0") return;

      if (msg.id !== undefined && !msg.method) {
        const pending = state.pending.get(msg.id);
        if (pending) {
          clearTimeout(pending.timer);
          state.pending.delete(msg.id);
          syncLoadingIndicator();
          if (pending.method === "ui/initialize" && !msg.error && !state.hostOrigin && evOrigin && evOrigin !== "null") {
            state.hostOrigin = evOrigin;
          }
          if (msg.error) pending.reject(msg.error);
          else pending.resolve(msg.result);
        }
        return;
      }

      if (msg.id !== undefined && msg.method === "ping") {
        postRpc({ jsonrpc: "2.0", id: msg.id, result: {} });
        return;
      }

      if (msg.method === "ui/notifications/host-context-changed") {
        applyHostContext(msg.params);
      } else if (msg.method === "notifications/progress" || msg.method === "ui/notifications/progress") {
        updateLoadingProgressNote(msg.params);
      } else if (msg.method === "ui/notifications/tool-input" || msg.method === "ui/notifications/tool-input-partial") {
        const p = msg.params || {};
        const isPartial = msg.method.endsWith("partial");
        const tname = canonicalToolName(p.toolName || p.name || (p.tool && p.tool.name));
        const args = (p.arguments && typeof p.arguments === "object" && !Array.isArray(p.arguments)) ? safeCopyProps({}, p.arguments) : {};
        const wasRunning = state.isToolRunning;
        if (!isPartial && tname !== "appsec_portfolio") {
          syncProjectContext(
            typeof args.project === "string" ? args.project : "",
            typeof args.state_dir === "string" ? args.state_dir : ""
          );
        }
        state.toolName = tname || null;
        state.toolInput = args;
        if (tname && !isUnsafeKey(tname) && state.hostInputsByTool) state.hostInputsByTool[tname] = args;
        state.lastHostToolInput = { toolName: tname || "", toolInput: args };
        const hostReqId = p.requestId != null ? p.requestId : null;
        const hostProgTok = (p._meta && p._meta.progressToken != null) ? p._meta.progressToken : (p.progressToken != null ? p.progressToken : null);
        setToolRunning(true, { requestId: hostReqId, toolName: tname || "", toolInput: args, isPartial, progressToken: hostProgTok });
        setStatus(isPartial ? "Preparing..." : "Running...", "info");
        showBanner("", false);
        if (!wasRunning) renderAll();
      } else if (msg.method === "ui/notifications/tool-cancelled") {
        const p = msg.params || {};
        const cancelReqId = p.requestId != null ? p.requestId : null;
        const cancelName = canonicalToolName(p.toolName || p.name || (p._meta && p._meta.toolName) || (p.tool && p.tool.name));
        if (cancelReqId != null) recordCancelledHostRequestId(cancelReqId);
        if (cancelName && !isUnsafeKey(cancelName) && state.hostInputsByTool && Object.prototype.hasOwnProperty.call(state.hostInputsByTool, cancelName)) {
          delete state.hostInputsByTool[cancelName];
        }
        if (state.lastHostToolInput && (!cancelName || state.lastHostToolInput.toolName === cancelName)) {
          state.lastHostToolInput = null;
        }
        setToolRunning(false, { requestId: cancelReqId, toolName: cancelName || "" });
        if (!state.isToolRunning) {
          state.toolName = null;
          updateLoadingProgressNote(null);
          setStatus("Cancelled", "warning");
        }
        const reason = p && p.reason ? ": " + p.reason : "";
        if (reason) showBanner("Tool cancelled" + reason, "warning");
        renderAll();
      } else if (msg.method === "ui/notifications/tool-result") {
        const p = msg.params || {};
        const hostReqId = p.requestId != null ? p.requestId : null;
        const explicitName = canonicalToolName(p.toolName || p.name || (p._meta && p._meta.toolName));
        let matchedHostRun = null;
        if (hostReqId != null && state._hostToolRuns instanceof Map) {
          matchedHostRun = state._hostToolRuns.get("id:" + String(hostReqId)) || null;
        } else if (explicitName && state._hostToolRuns instanceof Map) {
          for (const hr of state._hostToolRuns.values()) {
            if (hr && hr.requestId == null && hr.toolName === explicitName) {
              matchedHostRun = hr;
              break;
            }
          }
        }
        const tname = explicitName ||
          (matchedHostRun && matchedHostRun.toolName) ||
          (state.lastHostToolInput && state.lastHostToolInput.toolName) ||
          "";
        const matchedInput = (matchedHostRun && matchedHostRun.toolInput) ||
          (tname && !isUnsafeKey(tname) && state.hostInputsByTool && Object.prototype.hasOwnProperty.call(state.hostInputsByTool, tname) ? state.hostInputsByTool[tname] : null) ||
          (p._meta && p._meta.arguments && typeof p._meta.arguments === "object" ? safeCopyProps({}, p._meta.arguments) : null) ||
          (state.lastHostToolInput && (!tname || state.lastHostToolInput.toolName === tname) ? state.lastHostToolInput.toolInput : null) ||
          (state.lastHostToolInput && state.lastHostToolInput.toolName === tname ? state.toolInput : null);
        if (tname && !isUnsafeKey(tname) && state.hostInputsByTool && Object.prototype.hasOwnProperty.call(state.hostInputsByTool, tname)) {
          delete state.hostInputsByTool[tname];
        }
        if (state.lastHostToolInput && (!tname || state.lastHostToolInput.toolName === tname)) {
          state.lastHostToolInput = null;
        }
        setToolRunning(false, { key: matchedHostRun ? matchedHostRun.key : undefined, requestId: hostReqId, toolName: tname || "" });
        if (!state.isToolRunning) {
          state.toolName = null;
          updateLoadingProgressNote(null);
        }
        applyToolResult(p, { toolName: tname, toolInput: matchedInput, hostRunFinished: true, hostRunRequestId: hostReqId });
      }
    });

    const tabBtns = Array.from(document.querySelectorAll(".tab"));
    for (let i = 0; i < tabBtns.length; i++) {
      const btn = tabBtns[i];
      btn.addEventListener("click", () => selectTab(btn.dataset.tab));
      btn.addEventListener("keydown", (ev) => {
        const visibleTabs = tabBtns.filter((t) => !t.hidden && !t.classList.contains("hidden") && !t.closest(".hidden"));
        const curIdx = visibleTabs.indexOf(btn);
        if (curIdx < 0 || !visibleTabs.length) return;
        let nextIdx = -1;
        if (ev.key === "ArrowRight") nextIdx = (curIdx + 1) % visibleTabs.length;
        else if (ev.key === "ArrowLeft") nextIdx = (curIdx - 1 + visibleTabs.length) % visibleTabs.length;
        else if (ev.key === "Home") nextIdx = 0;
        else if (ev.key === "End") nextIdx = visibleTabs.length - 1;
        if (nextIdx >= 0) {
          ev.preventDefault();
          selectTab(visibleTabs[nextIdx].dataset.tab);
          try { visibleTabs[nextIdx].focus({ preventScroll: true }); } catch (_) { visibleTabs[nextIdx].focus(); }
        }
      });
    }

    document.addEventListener("toggle", (ev) => {
      const details = ev.target;
      if (!(details instanceof HTMLDetailsElement) || !details.classList.contains("menu-dropdown")) return;
      const sum = details.querySelector(":scope > summary");
      if (details.open) {
        closeOpenMenus(details);
        if (sum) sum.setAttribute("aria-expanded", "true");
        positionMenuPopover(details);
        const dialog = details.querySelector(":scope > .menu-popover[role='dialog']");
        if (dialog) focusFirstDialogElement(dialog);
      } else {
        if (sum) sum.setAttribute("aria-expanded", "false");
        clearPopoverPosition(details);
      }
    }, true);

    const cancelBtn = document.getElementById("loading-cancel-btn");
    if (cancelBtn) {
      cancelBtn.addEventListener("click", (ev) => {
        ev.preventDefault();
        cancelActiveToolRun("Cancelled by user");
      });
    }

    document.addEventListener("click", (ev) => {
      const target = ev.target;
      if (!target || !target.closest) return;

      const fsBtn = target.closest("#fullscreen-btn");
      if (fsBtn) {
        ev.preventDefault();
        toggleDisplayMode();
        return;
      }

      const cmdBtn = target.closest("#cmd-palette-btn");
      if (cmdBtn) {
        ev.preventDefault();
        openCommandPalette(cmdBtn);
        return;
      }
      const scBtn = target.closest("#shortcuts-btn");
      if (scBtn) {
        ev.preventDefault();
        if (state.shortcutsOpen) closeShortcutsDialog(true);
        else openShortcutsDialog(scBtn);
        return;
      }

      const copyBackdrop = document.getElementById("copy-fallback-backdrop");
      if (copyBackdrop && !copyBackdrop.classList.contains("hidden")) {
        if (target.closest("#copy-fallback-close-btn") || target === copyBackdrop) {
          ev.preventDefault();
          closeCopyFallbackModal(true);
          return;
        }
        if (target.closest("#copy-fallback-select-btn")) {
          ev.preventDefault();
          const ta = document.getElementById("copy-fallback-text");
          if (ta) {
            try { ta.focus({ preventScroll: true }); } catch (_) { ta.focus(); }
            if (typeof ta.select === "function") ta.select();
            copyTextToClipboard(ta.value || "").then((ok) => {
              if (ok) showToast("Copied to clipboard", "success");
            });
          }
          return;
        }
      }

      const cmdBackdrop = document.getElementById("cmd-palette-backdrop");
      if (cmdBackdrop && !cmdBackdrop.classList.contains("hidden")) {
        if (target.closest("#cmd-palette-close-btn") || target === cmdBackdrop) {
          ev.preventDefault();
          closeCommandPalette(true);
          return;
        }
        const cmdItem = target.closest(".cmd-palette-item");
        if (cmdItem && cmdBackdrop.contains(cmdItem)) {
          ev.preventDefault();
          const idx = Number(cmdItem.getAttribute("data-cmd-idx"));
          if (Number.isFinite(idx)) executeCommandPaletteItem(idx);
          return;
        }
      }

      const scBackdrop = document.getElementById("shortcuts-backdrop");
      if (scBackdrop && !scBackdrop.classList.contains("hidden")) {
        if (target.closest("#shortcuts-close-btn") || target === scBackdrop) {
          ev.preventDefault();
          closeShortcutsDialog(true);
          return;
        }
      }

      const popCloseBtn = target.closest(".popover-close-btn");
      if (popCloseBtn) {
        const parentDetails = popCloseBtn.closest("details.menu-dropdown");
        if (parentDetails) {
          ev.preventDefault();
          closeMenuAndReturnFocus(parentDetails);
          return;
        }
      }

      const clickedMenuItem = target.closest(".menu-popover [role='menuitem']");
      if (clickedMenuItem) {
        const parentDetails = clickedMenuItem.closest("details.menu-dropdown");
        if (parentDetails && parentDetails.open) parentDetails.open = false;
      }
      for (const d of document.querySelectorAll("details.menu-dropdown[open]")) {
        if (!d.contains(target)) d.open = false;
      }
    });

    const cmdPaletteInput = document.getElementById("cmd-palette-input");
    if (cmdPaletteInput) {
      cmdPaletteInput.addEventListener("input", () => {
        state.commandPalette.query = cmdPaletteInput.value;
        state.commandPalette.activeIdx = 0;
        if (typeof scheduleCommandPaletteRender === "function") {
          scheduleCommandPaletteRender();
        } else {
          renderCommandPaletteList(false);
        }
      });
    }

    document.addEventListener("keydown", (ev) => {
      const isTextEntry = (t) => {
        if (!t) return false;
        if (t.isContentEditable) return true;
        if (t.tagName === "TEXTAREA" || t.tagName === "SELECT") return true;
        if (t.tagName === "INPUT") {
          const inpType = String(t.type || "text").toLowerCase();
          return inpType !== "checkbox" && inpType !== "radio" && inpType !== "button" && inpType !== "submit" && inpType !== "reset";
        }
        return false;
      };
      const keyLower = String(ev.key || "").toLowerCase();

      if ((ev.ctrlKey || ev.metaKey) && !ev.altKey && keyLower === "k") {
        ev.preventDefault();
        if (state.commandPalette && state.commandPalette.open) {
          closeCommandPalette(true);
        } else {
          openCommandPalette(document.activeElement);
        }
        return;
      }

      if (ev.key === "Tab") {
        const activeDialog = getActiveOpenDialog();
        if (activeDialog) {
          const focusables = getFocusableElements(activeDialog);
          if (!focusables.length) {
            ev.preventDefault();
            return;
          }
          const first = focusables[0];
          const last = focusables[focusables.length - 1];
          const active = document.activeElement;
          if (!activeDialog.contains(active)) {
            ev.preventDefault();
            (ev.shiftKey ? last : first).focus();
            return;
          }
          if (ev.shiftKey && (active === first || focusables.indexOf(active) <= 0)) {
            ev.preventDefault();
            last.focus();
            return;
          }
          if (!ev.shiftKey && (active === last || focusables.indexOf(active) === focusables.length - 1)) {
            ev.preventDefault();
            first.focus();
            return;
          }
          return;
        }
        const activeEl = document.activeElement;
        const openDetails = activeEl && activeEl.closest ? activeEl.closest("details.menu-dropdown[open]") : null;
        if (openDetails) {
          const menu = openDetails.querySelector(":scope > .menu-popover[role='menu']");
          if (menu) {
            const sum = openDetails.querySelector(":scope > summary");
            if (menu.contains(activeEl) && sum && typeof sum.focus === "function") {
              sum.focus();
            }
            openDetails.open = false;
            if (sum) sum.setAttribute("aria-expanded", "false");
          }
        }
        return;
      }

      if (ev.key === "Escape") {
        if (state.commandPalette && state.commandPalette.open) {
          ev.preventDefault();
          closeCommandPalette(true);
          return;
        }
        if (state.copyFallbackOpen) {
          ev.preventDefault();
          closeCopyFallbackModal(true);
          return;
        }
        if (state.shortcutsOpen) {
          ev.preventDefault();
          closeShortcutsDialog(true);
          return;
        }
        const openMenus = Array.from(document.querySelectorAll("details.menu-dropdown[open]"));
        if (openMenus.length) {
          ev.preventDefault();
          for (const d of openMenus) {
            const hadFocus = d.contains(document.activeElement);
            const isDialog = Boolean(d.querySelector(":scope > .menu-popover[role='dialog']"));
            d.open = false;
            if (hadFocus || isDialog) {
              const sum = d.querySelector(":scope > summary");
              if (sum && typeof sum.focus === "function") {
                try { sum.focus({ preventScroll: true }); } catch (_) { sum.focus(); }
              }
            }
          }
          return;
        }
        const activeEl = document.activeElement;
        if (activeEl && activeEl.matches && activeEl.matches("#findings-search, #cw-search, #au-search, #port-search, input[type='search']") && activeEl.value) {
          ev.preventDefault();
          activeEl.value = "";
          activeEl.dispatchEvent(new Event("input", { bubbles: true }));
          return;
        }
        if (state.activeTab === "findings" && state.findingsView.selectedId) {
          ev.preventDefault();
          if (typeof closeFindingDrawerInPlace === "function") closeFindingDrawerInPlace(state.findingsView.selectedId);
          return;
        }
        if (state.activeTab === "crosswalk" && (state.crosswalkFilter.viewMode === "md" || (state.tabData.crosswalk && state.tabData.crosswalk.markdown))) {
          ev.preventDefault();
          if (typeof exitCrosswalkMarkdownView === "function") {
            exitCrosswalkMarkdownView();
          } else {
            state.crosswalkFilter.viewMode = "table";
            if (typeof renderCrosswalk === "function") renderCrosswalk();
            applyBusyState(state.inFlightCount > 0);
            notifySize();
          }
          return;
        }
        if (state.reportBarOpen) {
          ev.preventDefault();
          openExecutiveReportBar(false);
          return;
        }
        const sarifBar = document.getElementById("sarif-export-bar");
        if (sarifBar && !sarifBar.classList.contains("hidden")) {
          ev.preventDefault();
          const hadFocus = sarifBar.contains(document.activeElement);
          state.lastSarifExport = null;
          state.lastSarifTruncated = false;
          if (typeof renderSarifExportBar === "function") renderSarifExportBar();
          if (hadFocus) {
            const fallback = document.getElementById("tab-btn-" + state.activeTab) || document.getElementById("project-input");
            if (fallback && typeof fallback.focus === "function") fallback.focus();
          }
          requestNotifySize();
          return;
        }
        const diffBar = document.getElementById("diff-scan-bar");
        if (diffBar && !diffBar.classList.contains("hidden")) {
          ev.preventDefault();
          const hadFocus = diffBar.contains(document.activeElement);
          diffBar.classList.add("hidden");
          if (hadFocus) {
            const trig = document.querySelector("#more-tools-menu > summary");
            if (trig && typeof trig.focus === "function") trig.focus();
          }
          requestNotifySize();
          return;
        }
        return;
      }

      if (state.commandPalette && state.commandPalette.open) {
        if (ev.key === "ArrowDown" || ev.key === "ArrowUp" || ev.key === "Home" || ev.key === "End" || ev.key === "Enter") {
          if (typeof scheduleCommandPaletteRender === "function" && typeof scheduleCommandPaletteRender.flush === "function") {
            scheduleCommandPaletteRender.flush();
          }
        }
        const items = state.commandPalette.items || [];
        if (ev.key === "ArrowDown" || ev.key === "ArrowUp" || ev.key === "Home" || ev.key === "End") {
          ev.preventDefault();
          if (!items.length) return;
          let nextIdx = state.commandPalette.activeIdx || 0;
          if (ev.key === "ArrowDown") nextIdx = (nextIdx + 1) % items.length;
          else if (ev.key === "ArrowUp") nextIdx = (nextIdx - 1 + items.length) % items.length;
          else if (ev.key === "Home") nextIdx = 0;
          else if (ev.key === "End") nextIdx = items.length - 1;
          state.commandPalette.activeIdx = nextIdx;
          if (typeof syncCommandPaletteSelectionDom === "function") {
            syncCommandPaletteSelectionDom(true);
          } else {
            renderCommandPaletteList(true);
          }
          const inp = document.getElementById("cmd-palette-input");
          if (inp && document.activeElement !== inp && typeof inp.focus === "function") {
            try { inp.focus({ preventScroll: true }); } catch (_) { inp.focus(); }
          }
          return;
        }
        if (ev.key === "Enter") {
          const active = document.activeElement;
          if (active && active.id === "cmd-palette-close-btn") return;
          ev.preventDefault();
          if (active && active.classList && active.classList.contains("cmd-palette-item")) {
            const idx = Number(active.getAttribute("data-cmd-idx"));
            if (Number.isFinite(idx)) {
              executeCommandPaletteItem(idx);
              return;
            }
          }
          executeCommandPaletteItem(state.commandPalette.activeIdx);
          return;
        }
        return;
      }

      if (state.copyFallbackOpen) {
        return;
      }

      if (state.shortcutsOpen) {
        if ((ev.key === "?" || (ev.shiftKey && ev.key === "/")) && !ev.ctrlKey && !ev.metaKey && !ev.altKey && !isTextEntry(ev.target)) {
          ev.preventDefault();
          closeShortcutsDialog(true);
        }
        return;
      }

      if ((ev.key === "?" || (ev.shiftKey && ev.key === "/")) && !ev.ctrlKey && !ev.metaKey && !ev.altKey && !isTextEntry(ev.target) && !document.querySelector("details.menu-dropdown[open]")) {
        ev.preventDefault();
        openShortcutsDialog(document.activeElement);
        return;
      }

      if (ev.key === "/" && !ev.ctrlKey && !ev.metaKey && !ev.altKey && !isTextEntry(ev.target) && !document.querySelector("details.menu-dropdown[open]")) {
        const searchIdMap = {
          findings: "findings-search",
          crosswalk: "cw-search",
          audits: "au-search",
          portfolio: "port-search"
        };
        const prefId = searchIdMap[state.activeTab];
        let targetInp = prefId ? document.getElementById(prefId) : null;
        if (!targetInp || targetInp.closest(".hidden")) {
          const projInp = document.getElementById("project-input");
          targetInp = (projInp && !projInp.closest(".hidden")) ? projInp : null;
        }
        if (targetInp && typeof targetInp.focus === "function") {
          ev.preventDefault();
          targetInp.focus();
          if (typeof targetInp.select === "function") targetInp.select();
        }
        return;
      }

      if ((keyLower === "n" || keyLower === "p") && !ev.ctrlKey && !ev.metaKey && !ev.altKey && !ev.shiftKey && !isTextEntry(ev.target) && !document.querySelector("details.menu-dropdown[open]")) {
        if (state.activeTab === "findings" && state.findingsView.selectedId && document.querySelector("#tab-findings aside.detail-drawer")) {
          if (typeof stepFindingDrawer === "function") {
            ev.preventDefault();
            stepFindingDrawer(keyLower === "n" ? 1 : -1);
            return;
          }
        }
      }

      if ((ev.key === "j" || ev.key === "k") && !ev.ctrlKey && !ev.metaKey && !ev.altKey && !ev.shiftKey && !isTextEntry(ev.target) && !document.querySelector("details.menu-dropdown[open]")) {
        let rows = [];
        if (state.activeTab === "overview") {
          rows = Array.from(document.querySelectorAll("#tab-overview .ov-blocker-row"));
        } else if (state.activeTab === "findings") {
          rows = state.findingsView.kind === "secret_receipts"
            ? Array.from(document.querySelectorAll("#findings-results tbody tr.clickable-row"))
            : Array.from(document.querySelectorAll("#findings-results tbody tr[data-fid]"));
        } else if (state.activeTab === "crosswalk") {
          rows = Array.from(document.querySelectorAll("#cw-results tbody tr.cw-ctrl-row"));
        } else if (state.activeTab === "audits") {
          rows = Array.from(document.querySelectorAll("#au-results tbody tr.au-da-row, #au-results tbody tr.rt-probe-row[tabindex='0']"));
        } else if (state.activeTab === "portfolio") {
          rows = Array.from(document.querySelectorAll("#port-results tbody tr.port-project-row"));
        }
        if (!rows.length) return;
        ev.preventDefault();
        const activeEl = document.activeElement;
        const activeRow = rows.find((r) => r === activeEl || (activeEl && r.contains && r.contains(activeEl))) || null;
        let curIdx = activeRow ? rows.indexOf(activeRow) : -1;
        if (curIdx < 0 && state.activeTab === "findings" && state.findingsView.selectedId) {
          curIdx = rows.findIndex((r) => r.getAttribute("data-fid") === state.findingsView.selectedId);
        }
        const nextIdx = ev.key === "j"
          ? (curIdx < 0 ? 0 : Math.min(rows.length - 1, curIdx + 1))
          : (curIdx < 0 ? rows.length - 1 : Math.max(0, curIdx - 1));
        const nextRow = rows[nextIdx];
        if (nextRow) {
          if (nextRow.tagName === "TR" && !nextRow.hasAttribute("tabindex")) {
            nextRow.setAttribute("tabindex", "-1");
          }
          if (typeof nextRow.focus === "function") {
            try { nextRow.focus({ preventScroll: true }); } catch (_) { nextRow.focus(); }
          }
          if (typeof nextRow.scrollIntoView === "function") nextRow.scrollIntoView({ block: "nearest" });
        }
        return;
      }

      if (ev.key === "x" && !ev.ctrlKey && !ev.metaKey && !ev.altKey && !ev.shiftKey && !isTextEntry(ev.target) && !document.querySelector("details.menu-dropdown[open]")) {
        if (state.activeTab === "findings") {
          const isSec = state.findingsView.kind === "secret_receipts";
          const activeRow = document.activeElement && document.activeElement.closest ? document.activeElement.closest("#findings-results tbody tr[data-fid]") : null;
          let targetRow = activeRow;
          if (!targetRow && state.findingsView.selectedId) {
            for (const r of document.querySelectorAll("#findings-results tbody tr[data-fid]")) {
              if (r.getAttribute("data-fid") === state.findingsView.selectedId) {
                targetRow = r;
                break;
              }
            }
          }
          const cb = targetRow ? targetRow.querySelector(isSec ? "input.fv-sec-row-check" : "input.fv-row-check") : null;
          if (cb && !cb.disabled) {
            ev.preventDefault();
            cb.checked = !cb.checked;
            cb.dispatchEvent(new Event("change", { bubbles: true }));
          }
          return;
        }
      }

      if (ev.key === "f" && !ev.ctrlKey && !ev.metaKey && !ev.altKey && !ev.shiftKey && !isTextEntry(ev.target) && !document.querySelector("details.menu-dropdown[open]")) {
        ev.preventDefault();
        toggleDisplayMode();
        return;
      }

      if (ev.key === "ArrowDown" || ev.key === "ArrowUp" || ev.key === "Home" || ev.key === "End") {
        const active = document.activeElement;
        const details = active && active.closest ? active.closest("details.menu-dropdown[open]") : null;
        if (!details) return;
        const menu = details.querySelector(":scope > .menu-popover[role='menu']");
        if (!menu) return;
        const items = Array.from(menu.querySelectorAll("[role='menuitem']:not(:disabled), button:not(:disabled)"));
        if (!items.length) return;
        if (active.matches("summary")) {
          if (ev.key === "ArrowDown" || ev.key === "Home") {
            ev.preventDefault();
            items[0].focus();
            return;
          }
          if (ev.key === "ArrowUp" || ev.key === "End") {
            ev.preventDefault();
            items[items.length - 1].focus();
            return;
          }
        }
        const idx = items.indexOf(active);
        if (idx >= 0) {
          ev.preventDefault();
          let nextIdx = idx;
          if (ev.key === "ArrowDown") nextIdx = (idx + 1) % items.length;
          else if (ev.key === "ArrowUp") nextIdx = (idx - 1 + items.length) % items.length;
          else if (ev.key === "Home") nextIdx = 0;
          else if (ev.key === "End") nextIdx = items.length - 1;
          items[nextIdx].focus();
        }
      }
    });

    let menuPosRafId = 0;
    const flushRepositionOpenMenus = () => {
      menuPosRafId = 0;
      for (const d of document.querySelectorAll("details.menu-dropdown[open]")) {
        positionMenuPopover(d, true);
      }
    };
    const repositionOpenMenus = () => {
      if (!document.querySelector("details.menu-dropdown[open]")) return;
      if (typeof requestAnimationFrame === "function") {
        if (menuPosRafId) return;
        menuPosRafId = requestAnimationFrame(flushRepositionOpenMenus);
      } else {
        flushRepositionOpenMenus();
      }
    };
    document.addEventListener("scroll", repositionOpenMenus, { passive: true, capture: true });
    window.addEventListener("resize", repositionOpenMenus);

    const exportReportBtn = document.getElementById("tool-export-report-btn");
    if (exportReportBtn) {
      exportReportBtn.addEventListener("click", () => {
        closeOpenMenus(null);
        openExecutiveReportBar(true);
      });
    }

    const diffToolBtn = document.getElementById("tool-diff-scan-btn");
    const diffScanBar = document.getElementById("diff-scan-bar");
    const diffBaseInp = document.getElementById("diff-base-input");
    const diffTargetInp = document.getElementById("diff-target-input");
    const diffBaselineInp = document.getElementById("diff-baseline-input");
    const diffVexInp = document.getElementById("diff-vex-input");
    const diffNewOnlyChk = document.getElementById("diff-new-only");
    const diffIgnoreVexChk = document.getElementById("diff-ignore-vex");
    const diffRunBtn = document.getElementById("diff-scan-run-btn");
    const diffCloseBtn = document.getElementById("diff-scan-close-btn");

    if (diffToolBtn && diffScanBar) {
      diffToolBtn.addEventListener("click", () => {
        closeOpenMenus(null);
        const willOpen = diffScanBar.classList.contains("hidden");
        diffScanBar.classList.toggle("hidden", !willOpen);
        if (willOpen) {
          if (typeof populateHistoryDatalists === "function") populateHistoryDatalists();
          if (diffBaseInp) diffBaseInp.focus();
        }
        requestNotifySize();
      });
    }
    if (diffCloseBtn && diffScanBar) {
      diffCloseBtn.addEventListener("click", () => {
        diffScanBar.classList.add("hidden");
        const trig = document.querySelector("#more-tools-menu > summary");
        if (trig && typeof trig.focus === "function") trig.focus();
        requestNotifySize();
      });
    }
    const triggerDiffScan = async () => {
      if (state.inFlightCount > 0 || (diffRunBtn && diffRunBtn.disabled) || !state.hostCapabilities || !state.hostCapabilities.serverTools) {
        return;
      }
      const projInp = document.getElementById("project-input");
      const proj = projInp ? projInp.value.trim() : "";
      if (!proj) {
        showBanner("Enter a target project directory path first.", "danger");
        return;
      }
      const baseRef = diffBaseInp ? diffBaseInp.value.trim() : "";
      const targetRef = diffTargetInp ? diffTargetInp.value.trim() : "";
      const baselinePath = diffBaselineInp ? diffBaselineInp.value.trim() : "";
      const vexPath = diffVexInp ? diffVexInp.value.trim() : "";
      const ignoreVex = Boolean(diffIgnoreVexChk && diffIgnoreVexChk.checked);
      if (!baseRef && !baselinePath && !vexPath && !ignoreVex) {
        showBanner("Enter a base git ref (e.g. HEAD~1), baseline SARIF/JSON path, or VEX document path.", "warning");
        if (diffBaseInp) diffBaseInp.focus();
        else if (diffBaselineInp) diffBaselineInp.focus();
        return;
      }
      if (proj !== state.projectPath) syncProjectContext(proj, "");
      const extraArgs = {};
      if (baseRef) extraArgs.base = baseRef;
      if (targetRef) extraArgs.target = targetRef;
      if (baselinePath) extraArgs.baseline = baselinePath;
      if ((baseRef || baselinePath) && diffNewOnlyChk) {
        extraArgs.new_only = Boolean(diffNewOnlyChk.checked);
      }
      if (vexPath) extraArgs.vex = vexPath;
      if (ignoreVex) extraArgs.ignore_vex_not_affected = true;
      if (diffScanBar) diffScanBar.classList.add("hidden");
      try {
        await runProjectTool("appsec_scan", proj, state.stateDir, extraArgs);
      } catch (err) {
        showBanner("Diff scan failed: " + ((err && err.message) || String(err)), "danger");
      }
    };
    if (diffRunBtn) diffRunBtn.addEventListener("click", triggerDiffScan);
    for (const dInp of [diffBaseInp, diffTargetInp, diffBaselineInp, diffVexInp]) {
      if (dInp) {
        dInp.addEventListener("keydown", (ev) => {
          if (ev.key === "Enter") {
            ev.preventDefault();
            triggerDiffScan();
          }
        });
      }
    }

    document.addEventListener("click", async (ev) => {
      const refBtn = ev.target && ev.target.closest ? ev.target.closest("button.refresh-tab-btn") : null;
      if (!refBtn || refBtn.disabled) return;
      if (!state.hostCapabilities || !state.hostCapabilities.serverTools) return;
      const tool = refBtn.getAttribute("data-refresh-tool");
      if (!tool) return;
      try {
        if (tool === "appsec_ensure_engine") {
          await invokeServerToolAndRender(tool, { check_only: false }, "Provisioning engine...", {
            lane: inferToolLane(tool),
            initiatedTab: state.activeTab
          });
          return;
        }
        const projInp = document.getElementById("project-input");
        const proj = state.projectPath || (projInp ? projInp.value.trim() : "");
        const asvsVer = refBtn.getAttribute("data-refresh-asvs");
        const remFid = refBtn.getAttribute("data-refresh-fid");

        if (tool === "appsec_remediate" && remFid && proj) {
          await remediateFinding(remFid, state.tabData.scan);
          return;
        }
        if (tool === "appsec_portfolio" || tool === "appsec_status") {
          const args = {};
          if (tool === "appsec_portfolio") {
            const resolved = typeof resolvePortfolioTargets === "function" ? resolvePortfolioTargets() : [];
            const knownMulti = (state.portfolioTargets && state.portfolioTargets.length > 1)
              ? state.portfolioTargets
              : ((state.portfolioProjects && state.portfolioProjects.length > 1) ? state.portfolioProjects : []);
            const targets = resolved.length > 1 ? resolved : (knownMulti.length > 1 ? knownMulti : (proj ? [proj] : resolved));
            if (targets.length) args.projects = targets;
          } else if (proj) {
            args.project = proj;
          }
          if (state.stateDir) args.state_dir = state.stateDir;
          await invokeServerToolAndRender(tool, args, "Refreshing...", {
            lane: inferToolLane(tool),
            initiatedTab: state.activeTab
          });
          return;
        }
        if (!proj) {
          showBanner("Enter a target project directory path first.", "danger");
          return;
        }
        const extraArgs = {};
        if (tool === "appsec_crosswalk" && asvsVer) extraArgs.asvs_version = asvsVer;
        await runProjectTool(tool, proj, state.stateDir, extraArgs);
      } catch (err) {
        showBanner("Refresh failed: " + ((err && err.message) || String(err)), "danger");
      }
    });

    for (const btn of document.querySelectorAll("#controls button[data-tool]")) {
      btn.addEventListener("click", async () => {
        closeOpenMenus(null);
        if (btn.disabled || state.inFlightCount > 0 || !state.hostCapabilities || !state.hostCapabilities.serverTools) return;
        const tool = btn.getAttribute("data-tool");
        if (!tool) return;
        try {
          if (tool === "appsec_ensure_engine") {
            await invokeServerToolAndRender(tool, { check_only: false }, "Provisioning engine...", {
              lane: inferToolLane(tool),
              initiatedTab: state.activeTab
            });
            return;
          }
          const projInp = document.getElementById("project-input");
          const proj = projInp ? projInp.value.trim() : "";
          if (proj && proj !== state.projectPath) {
            syncProjectContext(proj, "");
          } else if (!proj && state.projectPath) {
            state.stateDir = "";
          }
          const args = {};
          if (tool === "appsec_portfolio") {
            const resolved = typeof resolvePortfolioTargets === "function" ? resolvePortfolioTargets() : [];
            const knownMulti = (state.portfolioTargets && state.portfolioTargets.length > 1)
              ? state.portfolioTargets
              : ((state.portfolioProjects && state.portfolioProjects.length > 1) ? state.portfolioProjects : []);
            const targets = resolved.length > 1 ? resolved : (knownMulti.length > 1 ? knownMulti : (proj ? [proj] : resolved));
            if (targets.length) args.projects = targets;
          } else if (tool === "appsec_status") {
            if (proj) args.project = proj;
          } else {
            if (!proj) {
              showBanner("Enter a target project directory path first.", "danger");
              return;
            }
            args.project = proj;
          }
          if (state.stateDir && (proj || !state.projectPath)) args.state_dir = state.stateDir;
          const asvsVer = btn.getAttribute("data-asvs");
          if (asvsVer) args.asvs_version = asvsVer;

          await invokeServerToolAndRender(tool, args, "Running " + tool + "...", {
            lane: inferToolLane(tool),
            initiatedTab: state.activeTab
          });
        } catch (err) {
          showBanner("Tool run failed: " + ((err && err.message) || String(err)), "danger");
        }
      });
    }

    function refreshAgeLabels() {
      for (const span of document.querySelectorAll("[data-ts]")) {
        const age = formatAge(span.getAttribute("data-ts"));
        if (age && span.textContent !== age) span.textContent = age;
      }
    }

    let freshnessTimer = null;
    function startFreshnessTimer() {
      if (freshnessTimer || document.hidden) return;
      freshnessTimer = setInterval(() => {
        if (!document.hidden) refreshAgeLabels();
      }, 30000);
    }
    function stopFreshnessTimer() {
      if (freshnessTimer) {
        clearInterval(freshnessTimer);
        freshnessTimer = null;
      }
    }
    document.addEventListener("visibilitychange", () => {
      if (document.hidden) {
        stopFreshnessTimer();
      } else {
        refreshAgeLabels();
        startFreshnessTimer();
      }
    });
    window.addEventListener("pagehide", stopFreshnessTimer);
    startFreshnessTimer();

    if (typeof ResizeObserver !== "undefined") {
      const appNode = document.getElementById("app") || document.body;
      new ResizeObserver(() => requestNotifySize()).observe(appNode);
    }

    const shortcutsBody = document.getElementById("shortcuts-body");
    if (shortcutsBody && !shortcutsBody.hasAttribute("tabindex")) {
      shortcutsBody.setAttribute("tabindex", "0");
    }
    syncInlineDisplayMode();
    syncFullscreenUi();

    sendRequest("ui/initialize", {
      appInfo: { name: "appsec-cockpit", version: "__APPSEC_VERSION__" },
      appCapabilities: {},
      protocolVersion: "2026-01-26"
    }, { timeoutMs: 15000 }).then((res) => {
      state._uiInitialized = true;
      if (res && res.hostCapabilities) state.hostCapabilities = res.hostCapabilities;
      if (res && res.hostContext) applyHostContext(res.hostContext);
      syncInlineDisplayMode();
      syncFullscreenUi();
      if (state.hostCapabilities && state.hostCapabilities.serverTools) {
        const controls = document.getElementById("controls");
        if (controls) controls.classList.remove("hidden");
        if (typeof loadUiPrefs === "function") loadUiPrefs({ allowActiveRoot: true });
        if (typeof refreshHistoryDatalists === "function") refreshHistoryDatalists({ allowActiveRoot: true });
      }
      postRpc({ jsonrpc: "2.0", method: "ui/notifications/initialized", params: {} });
      renderAll();
    }).catch((err) => {
      syncInlineDisplayMode();
      syncFullscreenUi();
      const hasData = Object.keys(state.tabData || {}).some((k) => Boolean(state.tabData[k]));
      if (!hasData && !state.isToolRunning && state.inFlightCount === 0) {
        setStatus("Init Failed", "warning");
        showBanner((err && err.message) || "Host UI handshake failed; interactive actions disabled.", "warning");
      }
      renderAll();
    });
  }

  init();
