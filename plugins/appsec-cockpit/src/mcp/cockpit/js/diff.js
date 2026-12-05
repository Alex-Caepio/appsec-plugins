  const DIFF_INITIAL_LINE_CAP = 500;
  const DIFF_PARSE_CACHE_MAX = 16;
  const DIFF_PAIR_CACHE_MAX = 512;
  const DIFF_HTML_CACHE_MAX = 16;
  const _diffParseCache = new Map();
  const _diffPairCache = new Map();
  const _diffHtmlCache = new Map();

  function _cachePut(map, key, val, maxEntries) {
    if (map.has(key)) map.delete(key);
    map.set(key, val);
    while (map.size > maxEntries) {
      const oldest = map.keys().next().value;
      if (oldest === undefined) break;
      map.delete(oldest);
    }
  }

  function invalidateDiffCache() {
    _diffParseCache.clear();
    _diffPairCache.clear();
    _diffHtmlCache.clear();
  }

  function formatIntraLinePair(delLine, addLine) {
    const pairKey = String(delLine || "") + "\u0000" + String(addLine || "");
    if (_diffPairCache.has(pairKey)) {
      const hit = _diffPairCache.get(pairKey);
      _diffPairCache.delete(pairKey);
      _diffPairCache.set(pairKey, hit);
      return hit;
    }

    const delSign = delLine.slice(0, 1);
    const addSign = addLine.slice(0, 1);
    const a = delLine.slice(1);
    const b = addLine.slice(1);
    if (!a || !b || a === b || a.length > 4000 || b.length > 4000) {
      const out = { delHtml: esc(delLine), addHtml: esc(addLine) };
      _cachePut(_diffPairCache, pairKey, out, DIFF_PAIR_CACHE_MAX);
      return out;
    }

    const toksA = a.match(/[A-Za-z0-9_]+|\s+|[^\sA-Za-z0-9_]/gu) || [];
    const toksB = b.match(/[A-Za-z0-9_]+|\s+|[^\sA-Za-z0-9_]/gu) || [];
    if (toksA.length <= 160 && toksB.length <= 160 && toksA.length && toksB.length) {
      const m = toksA.length;
      const n = toksB.length;
      const dp = Array.from({ length: m + 1 }, () => new Uint16Array(n + 1));
      for (let i = m - 1; i >= 0; i--) {
        const ta = toksA[i];
        const row = dp[i];
        const nextRow = dp[i + 1];
        for (let j = n - 1; j >= 0; j--) {
          if (ta === toksB[j]) row[j] = nextRow[j + 1] + 1;
          else row[j] = nextRow[j] >= row[j + 1] ? nextRow[j] : row[j + 1];
        }
      }

      const eqA = new Uint8Array(m);
      const eqB = new Uint8Array(n);
      let i = 0;
      let j = 0;
      let sharedNonWsChars = 0;
      let sharedWords = 0;
      while (i < m && j < n) {
        if (toksA[i] === toksB[j]) {
          eqA[i] = 1;
          eqB[j] = 1;
          if (/\S/.test(toksA[i])) {
            sharedNonWsChars += Array.from(toksA[i]).length;
            if (/^[A-Za-z0-9_]+$/.test(toksA[i])) sharedWords++;
          }
          i++;
          j++;
        } else if (dp[i + 1][j] >= dp[i][j + 1]) {
          i++;
        } else {
          j++;
        }
      }

      const nonWsA = Array.from(a.replace(/\s+/g, "")).length;
      const nonWsB = Array.from(b.replace(/\s+/g, "")).length;
      const maxNonWs = Math.max(1, nonWsA, nonWsB);
      if (sharedWords >= 2 || (sharedNonWsChars >= 3 && (sharedNonWsChars / maxNonWs) >= 0.25)) {
        const renderTokens = (toks, eq, sign, markCls) => {
          let out = esc(sign);
          let buf = "";
          let bufEq = null;
          const flush = () => {
            if (!buf) return;
            if (bufEq || !/\S/.test(buf)) out += esc(buf);
            else out += "<mark class='" + markCls + "'>" + esc(buf) + "</mark>";
            buf = "";
          };
          for (let k = 0; k < toks.length; k++) {
            const isEq = eq[k] === 1;
            if (bufEq !== null && bufEq !== isEq) flush();
            bufEq = isEq;
            buf += toks[k];
          }
          flush();
          return out;
        };
        const out = {
          delHtml: renderTokens(toksA, eqA, delSign, "diff-tok-del"),
          addHtml: renderTokens(toksB, eqB, addSign, "diff-tok-add")
        };
        _cachePut(_diffPairCache, pairKey, out, DIFF_PAIR_CACHE_MAX);
        return out;
      }
      const out = { delHtml: esc(delLine), addHtml: esc(addLine) };
      _cachePut(_diffPairCache, pairKey, out, DIFF_PAIR_CACHE_MAX);
      return out;
    }

    const charsA = Array.from(a);
    const charsB = Array.from(b);
    const minLen = Math.min(charsA.length, charsB.length);
    const isWordChar = (ch) => Boolean(ch && /[a-zA-Z0-9_]/.test(ch));

    let p = 0;
    while (p < minLen && charsA[p] === charsB[p]) p++;
    while (p > 0 && isWordChar(charsA[p - 1]) && isWordChar(charsA[p]) && isWordChar(charsB[p])) p--;

    let s = 0;
    while (s < (minLen - p) && charsA[charsA.length - 1 - s] === charsB[charsB.length - 1 - s]) s++;
    while (s > 0 && isWordChar(charsA[charsA.length - s]) && isWordChar(charsA[charsA.length - 1 - s]) && isWordChar(charsB[charsB.length - 1 - s])) s--;

    const delMid = charsA.slice(p, charsA.length - s).join("");
    const addMid = charsB.slice(p, charsB.length - s).join("");
    const commonRatio = (p + s) / Math.max(1, charsA.length, charsB.length);
    if (commonRatio < 0.2 && Math.max(charsA.length, charsB.length) > 16) {
      const out = { delHtml: esc(delLine), addHtml: esc(addLine) };
      _cachePut(_diffPairCache, pairKey, out, DIFF_PAIR_CACHE_MAX);
      return out;
    }
    const delHtml = esc(delSign + charsA.slice(0, p).join("")) +
      (delMid ? "<mark class='diff-tok-del'>" + esc(delMid) + "</mark>" : "") +
      esc(charsA.slice(charsA.length - s).join(""));
    const addHtml = esc(addSign + charsB.slice(0, p).join("")) +
      (addMid ? "<mark class='diff-tok-add'>" + esc(addMid) + "</mark>" : "") +
      esc(charsB.slice(charsB.length - s).join(""));
    const out = { delHtml, addHtml };
    _cachePut(_diffPairCache, pairKey, out, DIFF_PAIR_CACHE_MAX);
    return out;
  }

  function cleanDiffHeaderPath(rawPath, prefixLetter) {
    let p = String(rawPath || "").replace(/\t.*$/, "").trim();
    if (!p || p === "/dev/null") return p;
    if (p.startsWith("\"") && p.endsWith("\"") && p.length > 2) {
      p = p.slice(1, -1);
    }
    if (prefixLetter && p.startsWith(prefixLetter + "/")) {
      p = p.slice(2);
    } else if (!prefixLetter) {
      p = p.replace(/^[ab]\//, "");
    }
    return p;
  }

  function parseDiffGitFallbackPath(line) {
    const rest = line.slice("diff --git ".length).trim();
    if (!rest) return "";
    const parts = [];
    let i = 0;
    while (i < rest.length && parts.length < 2) {
      while (i < rest.length && /\s/.test(rest[i])) i++;
      if (i >= rest.length) break;
      if (rest[i] === "\"") {
        i++;
        let tok = "";
        while (i < rest.length && rest[i] !== "\"") {
          if (rest[i] === "\\" && i + 1 < rest.length) i++;
          tok += rest[i++];
        }
        if (i < rest.length && rest[i] === "\"") i++;
        parts.push(tok);
      } else {
        const start = i;
        while (i < rest.length && !/\s/.test(rest[i])) i++;
        parts.push(rest.slice(start, i));
      }
    }
    const stripSide = (tok, side) => (tok && tok.startsWith(side + "/")) ? tok.slice(2) : "";
    return stripSide(parts[1], "b") || stripSide(parts[0], "a") || "";
  }

  function parseUnifiedDiffGroups(diffText, targetFileFallback) {
    const rawStr = String(diffText || "");
    const fbKey = String(targetFileFallback || "");
    const cacheKey = rawStr + "\u0000" + fbKey;
    if (_diffParseCache.has(cacheKey)) {
      const hit = _diffParseCache.get(cacheKey);
      _diffParseCache.delete(cacheKey);
      _diffParseCache.set(cacheKey, hit);
      return hit;
    }

    const normalized = rawStr.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
    const rawLines = normalized.split("\n");
    if (rawLines.length > 1 && rawLines[rawLines.length - 1] === "") {
      rawLines.pop();
    }

    const createGroup = (fallback) => ({
      path: "",
      oldPath: "",
      newPath: "",
      fallbackPath: fallback || "",
      adds: 0,
      dels: 0,
      entries: []
    });

    const groups = [];
    let cur = createGroup(fbKey);
    let oldLn = 0;
    let newLn = 0;
    let oldRem = 0;
    let newRem = 0;
    let inHunk = false;
    let seenFileHeader = false;

    const finalizeGroupPath = (g) => {
      if (g.newPath && g.newPath !== "/dev/null") {
        g.path = g.newPath;
      } else if (g.oldPath && g.oldPath !== "/dev/null") {
        g.path = g.newPath === "/dev/null" ? (g.oldPath + " (deleted)") : g.oldPath;
      } else {
        g.path = g.fallbackPath || "Unified Patch Diff";
      }
    };

    const flushCurrent = () => {
      if (cur.entries.length || cur.oldPath || cur.newPath || cur.fallbackPath) {
        finalizeGroupPath(cur);
        groups.push(cur);
      }
      cur = createGroup("");
      oldLn = 0;
      newLn = 0;
      oldRem = 0;
      newRem = 0;
      inHunk = false;
      seenFileHeader = false;
    };

    for (const line of rawLines) {
      if (line.startsWith("diff --git ")) {
        if (cur.entries.length || cur.oldPath || cur.newPath || seenFileHeader) {
          flushCurrent();
        }
        const gp = parseDiffGitFallbackPath(line);
        if (gp) cur.fallbackPath = gp;
        inHunk = false;
        seenFileHeader = true;
        continue;
      }

      const atHunkBoundary = !inHunk || (oldRem <= 0 && newRem <= 0);
      if (line.startsWith("--- ") && atHunkBoundary) {
        if (cur.entries.length || cur.newPath) {
          flushCurrent();
        }
        cur.oldPath = cleanDiffHeaderPath(line.slice(4), "a");
        inHunk = false;
        oldRem = 0;
        newRem = 0;
        seenFileHeader = true;
        continue;
      }

      if (line.startsWith("+++ ") && atHunkBoundary) {
        cur.newPath = cleanDiffHeaderPath(line.slice(4), "b");
        inHunk = false;
        oldRem = 0;
        newRem = 0;
        seenFileHeader = true;
        continue;
      }

      if (!inHunk && line.startsWith("rename from ")) {
        cur.oldPath = line.slice(12).trim();
        seenFileHeader = true;
        continue;
      }

      if (!inHunk && line.startsWith("rename to ")) {
        cur.newPath = line.slice(10).trim();
        seenFileHeader = true;
        continue;
      }

      if (!inHunk && /^(?:index [0-9a-f.,]+\.\.[0-9a-f]+|new file mode |deleted file mode |old mode |new mode |similarity index |dissimilarity index |copy from |copy to )/i.test(line)) {
        seenFileHeader = true;
        continue;
      }

      if (!inHunk && line.startsWith("Binary files ")) {
        seenFileHeader = true;
        cur.entries.push({ kind: "meta", oldLn: "", newLn: "", raw: line });
        continue;
      }

      if (line.startsWith("@@")) {
        const m = line.match(/^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@/);
        if (m) {
          oldLn = parseInt(m[1], 10);
          oldRem = m[2] !== undefined ? parseInt(m[2], 10) : 1;
          newLn = parseInt(m[3], 10);
          newRem = m[4] !== undefined ? parseInt(m[4], 10) : 1;
        }
        inHunk = true;
        cur.entries.push({ kind: "hunk", oldLn: "\u2026", newLn: "\u2026", raw: line });
        continue;
      }

      if (line.startsWith("\\")) {
        cur.entries.push({ kind: "meta", oldLn: "", newLn: "", raw: line });
        continue;
      }

      if (!inHunk) {
        // Ignore git format-patch headers, diffstats, and trailing --- separators outside hunks;
        // still allow bare hunkless +/- snippet lines when no file header preceded them.
        if (seenFileHeader || line === "---" || line === "+++" || (!line.startsWith("+") && !line.startsWith("-"))) {
          continue;
        }
      }

      if (line.startsWith("+")) {
        cur.adds++;
        if (inHunk && newRem > 0) newRem--;
        cur.entries.push({
          kind: "add",
          oldLn: "",
          newLn: newLn > 0 ? String(newLn++) : "+",
          raw: line
        });
        continue;
      }

      if (line.startsWith("-")) {
        cur.dels++;
        if (inHunk && oldRem > 0) oldRem--;
        cur.entries.push({
          kind: "del",
          oldLn: oldLn > 0 ? String(oldLn++) : "-",
          newLn: "",
          raw: line
        });
        continue;
      }

      if (inHunk) {
        if (oldRem > 0) oldRem--;
        if (newRem > 0) newRem--;
      }
      cur.entries.push({
        kind: "ctx",
        oldLn: oldLn > 0 ? String(oldLn++) : "",
        newLn: newLn > 0 ? String(newLn++) : "",
        raw: line
      });
    }

    if (cur.entries.length || cur.oldPath || cur.newPath || (seenFileHeader && cur.fallbackPath) || !groups.length) {
      if (!cur.fallbackPath && !groups.length && fbKey) {
        cur.fallbackPath = fbKey;
      }
      finalizeGroupPath(cur);
      groups.push(cur);
    }

    _cachePut(_diffParseCache, cacheKey, groups, DIFF_PARSE_CACHE_MAX);
    return groups;
  }

  function renderDiffGroupEntries(entries, splitMode, wrapLines) {
    const useSplitPanes = Boolean(splitMode) && wrapLines === false;
    const out = [];
    const leftPaneOut = [];
    const rightPaneOut = [];
    let i = 0;

    while (i < entries.length) {
      if (entries[i].kind === "del") {
        let dEnd = i;
        while (dEnd < entries.length && entries[dEnd].kind === "del") dEnd++;
        let aEnd = dEnd;
        while (aEnd < entries.length && entries[aEnd].kind === "add") aEnd++;

        const dCount = dEnd - i;
        const aCount = aEnd - dEnd;
        const pairCount = (aCount > 0 && dCount > 0) ? Math.min(dCount, aCount, 64) : 0;
        const delHtmls = [];
        const addHtmls = [];
        for (let k = 0; k < dCount; k++) {
          if (k < pairCount) {
            const pair = formatIntraLinePair(entries[i + k].raw, entries[dEnd + k].raw);
            delHtmls.push(pair.delHtml);
            addHtmls.push(pair.addHtml);
          } else {
            delHtmls.push(esc(entries[i + k].raw));
          }
        }
        for (let k = pairCount; k < aCount; k++) {
          addHtmls.push(esc(entries[dEnd + k].raw));
        }

        if (useSplitPanes) {
          const rows = Math.max(dCount, aCount);
          for (let k = 0; k < rows; k++) {
            const hasLeft = k < dCount;
            const hasRight = k < aCount;
            leftPaneOut.push(hasLeft
              ? "<div class='diff-split-line diff-del'><span class='diff-ln-old'>" + esc(entries[i + k].oldLn) + "</span><span class='diff-code'>" + delHtmls[k] + "</span></div>"
              : "<div class='diff-split-line diff-split-empty'><span class='diff-ln-old'></span><span class='diff-code'></span></div>");
            rightPaneOut.push(hasRight
              ? "<div class='diff-split-line diff-add'><span class='diff-ln-new'>" + esc(entries[dEnd + k].newLn) + "</span><span class='diff-code'>" + addHtmls[k] + "</span></div>"
              : "<div class='diff-split-line diff-split-empty'><span class='diff-ln-new'></span><span class='diff-code'></span></div>");
          }
        } else if (splitMode) {
          const rows = Math.max(dCount, aCount);
          for (let k = 0; k < rows; k++) {
            const hasLeft = k < dCount;
            const hasRight = k < aCount;
            const leftCell = hasLeft
              ? "<div class='diff-split-cell diff-del'><span class='diff-ln-old'>" + esc(entries[i + k].oldLn) + "</span><span class='diff-code'>" + delHtmls[k] + "</span></div>"
              : "<div class='diff-split-cell diff-split-empty'><span class='diff-ln-old'></span><span class='diff-code'></span></div>";
            const rightCell = hasRight
              ? "<div class='diff-split-cell diff-add'><span class='diff-ln-new'>" + esc(entries[dEnd + k].newLn) + "</span><span class='diff-code'>" + addHtmls[k] + "</span></div>"
              : "<div class='diff-split-cell diff-split-empty'><span class='diff-ln-new'></span><span class='diff-code'></span></div>";
            out.push("<div class='diff-split-row'>" + leftCell + rightCell + "</div>");
          }
        } else {
          for (let k = 0; k < dCount; k++) {
            out.push("<span class='diff-line diff-del'><span class='diff-ln-old'>" + esc(entries[i + k].oldLn) + "</span><span class='diff-ln-new'></span><span class='diff-code'>" + delHtmls[k] + "</span></span>");
          }
          for (let k = 0; k < aCount; k++) {
            out.push("<span class='diff-line diff-add'><span class='diff-ln-old'></span><span class='diff-ln-new'>" + esc(entries[dEnd + k].newLn) + "</span><span class='diff-code'>" + addHtmls[k] + "</span></span>");
          }
        }
        i = aEnd;
        continue;
      }

      const ent = entries[i];
      if (useSplitPanes) {
        if (ent.kind === "hunk") {
          leftPaneOut.push("<div class='diff-split-hunk'><span class='diff-ln-old'>" + esc(ent.oldLn) + "</span><span class='diff-code'>" + esc(ent.raw) + "</span></div>");
          rightPaneOut.push("<div class='diff-split-hunk diff-split-hunk-spacer'><span class='diff-ln-new'></span><span class='diff-code'></span></div>");
        } else if (ent.kind === "add") {
          leftPaneOut.push("<div class='diff-split-line diff-split-empty'><span class='diff-ln-old'></span><span class='diff-code'></span></div>");
          rightPaneOut.push("<div class='diff-split-line diff-add'><span class='diff-ln-new'>" + esc(ent.newLn) + "</span><span class='diff-code'>" + esc(ent.raw) + "</span></div>");
        } else if (ent.kind === "meta") {
          leftPaneOut.push("<div class='diff-split-hunk diff-meta'><span class='diff-ln-old'></span><span class='diff-code'>" + esc(ent.raw) + "</span></div>");
          rightPaneOut.push("<div class='diff-split-hunk diff-meta diff-split-hunk-spacer'><span class='diff-ln-new'></span><span class='diff-code'></span></div>");
        } else {
          const codeHtml = esc(ent.raw);
          leftPaneOut.push("<div class='diff-split-line'><span class='diff-ln-old'>" + esc(ent.oldLn) + "</span><span class='diff-code'>" + codeHtml + "</span></div>");
          rightPaneOut.push("<div class='diff-split-line'><span class='diff-ln-new'>" + esc(ent.newLn) + "</span><span class='diff-code'>" + codeHtml + "</span></div>");
        }
      } else if (splitMode) {
        if (ent.kind === "hunk") {
          out.push("<div class='diff-split-hunk'><span class='diff-ln-old'>" + esc(ent.oldLn) + "</span><span class='diff-code'>" + esc(ent.raw) + "</span></div>");
        } else if (ent.kind === "add") {
          out.push("<div class='diff-split-row'>" +
            "<div class='diff-split-cell diff-split-empty'><span class='diff-ln-old'></span><span class='diff-code'></span></div>" +
            "<div class='diff-split-cell diff-add'><span class='diff-ln-new'>" + esc(ent.newLn) + "</span><span class='diff-code'>" + esc(ent.raw) + "</span></div>" +
          "</div>");
        } else if (ent.kind === "meta") {
          out.push("<div class='diff-split-hunk diff-meta'><span class='diff-ln-old'></span><span class='diff-code'>" + esc(ent.raw) + "</span></div>");
        } else {
          const codeHtml = esc(ent.raw);
          out.push("<div class='diff-split-row'>" +
            "<div class='diff-split-cell'><span class='diff-ln-old'>" + esc(ent.oldLn) + "</span><span class='diff-code'>" + codeHtml + "</span></div>" +
            "<div class='diff-split-cell'><span class='diff-ln-new'>" + esc(ent.newLn) + "</span><span class='diff-code'>" + codeHtml + "</span></div>" +
          "</div>");
        }
      } else {
        if (ent.kind === "hunk") {
          out.push("<span class='diff-line diff-hunk'><span class='diff-ln-old'>" + esc(ent.oldLn) + "</span><span class='diff-ln-new'>" + esc(ent.newLn) + "</span><span class='diff-code'>" + esc(ent.raw) + "</span></span>");
        } else if (ent.kind === "add") {
          out.push("<span class='diff-line diff-add'><span class='diff-ln-old'></span><span class='diff-ln-new'>" + esc(ent.newLn) + "</span><span class='diff-code'>" + esc(ent.raw) + "</span></span>");
        } else if (ent.kind === "meta") {
          out.push("<span class='diff-line diff-meta'><span class='diff-ln-old'></span><span class='diff-ln-new'></span><span class='diff-code'>" + esc(ent.raw) + "</span></span>");
        } else {
          out.push("<span class='diff-line'><span class='diff-ln-old'>" + esc(ent.oldLn) + "</span><span class='diff-ln-new'>" + esc(ent.newLn) + "</span><span class='diff-code'>" + esc(ent.raw) + "</span></span>");
        }
      }
      i++;
    }

    if (useSplitPanes) {
      return "<div class='diff-split-pane diff-split-pane-old' aria-label='Original code'>" + leftPaneOut.join("") + "</div>" +
        "<div class='diff-split-pane diff-split-pane-new' aria-label='Patched code'>" + rightPaneOut.join("") + "</div>";
    }
    return out.join("");
  }

  function renderUnifiedDiff(diffText, targetFileFallback, optionsOrWrap) {
    const opts = typeof optionsOrWrap === "object" && optionsOrWrap !== null
      ? optionsOrWrap
      : { wrapLines: Boolean(optionsOrWrap) };
    const wrapLines = opts.wrapLines !== false;
    const requestedViewMode = opts.viewMode === "split" ? "split" : "unified";
    const viewportWide = typeof window === "undefined" || (window.innerWidth || 1200) >= 960;
    const effectiveSplit = requestedViewMode === "split" && viewportWide;
    const showFull = Boolean(opts.showFull);
    const maxLines = Number.isFinite(Number(opts.maxLines)) && Number(opts.maxLines) > 0
      ? Number(opts.maxLines)
      : DIFF_INITIAL_LINE_CAP;

    const rawStr = String(diffText || "");
    const fbStr = String(targetFileFallback || "");
    const htmlKey = rawStr + "\u0000" + fbStr + "\u0000" + requestedViewMode + (effectiveSplit ? "S" : "U") + (wrapLines ? "W" : "N") + (showFull ? "F" : String(maxLines));
    if (_diffHtmlCache.has(htmlKey)) {
      const hit = _diffHtmlCache.get(htmlKey);
      _diffHtmlCache.delete(htmlKey);
      _diffHtmlCache.set(htmlKey, hit);
      return hit;
    }

    const groups = parseUnifiedDiffGroups(rawStr, fbStr);
    const totalAdds = groups.reduce((acc, g) => acc + g.adds, 0);
    const totalDels = groups.reduce((acc, g) => acc + g.dels, 0);
    const totalLines = groups.reduce((acc, g) => acc + g.entries.length, 0);

    let remaining = showFull ? Infinity : maxLines;
    let shownLines = 0;
    const visibleGroups = [];
    for (const g of groups) {
      if (remaining <= 0) break;
      if (!g.entries.length) {
        visibleGroups.push({ group: g, entries: [] });
        continue;
      }
      const take = Math.min(g.entries.length, remaining);
      visibleGroups.push({ group: g, entries: g.entries.slice(0, take) });
      shownLines += take;
      remaining -= take;
    }

    const totalDelta = totalAdds + totalDels;
    const addW = totalDelta > 0 ? ((totalAdds / totalDelta) * 64).toFixed(1) : "32";
    const delW = totalDelta > 0 ? ((totalDels / totalDelta) * 64).toFixed(1) : "32";
    const ratioBar = totalDelta > 0
      ? "<svg class='diff-ratio-bar' viewBox='0 0 64 6' width='64' height='6' preserveAspectRatio='none' role='img' aria-label='" + esc("+" + totalAdds + " / -" + totalDels) + "'>" +
          "<title>" + esc("+" + totalAdds + " / -" + totalDels) + "</title>" +
          (totalAdds > 0 ? "<rect class='diff-ratio-add' x='0' y='0' width='" + addW + "' height='6'></rect>" : "") +
          (totalDels > 0 ? "<rect class='diff-ratio-del' x='" + (totalAdds > 0 ? addW : "0") + "' y='0' width='" + delW + "' height='6'></rect>" : "") +
        "</svg>"
      : "";

    const multiFile = groups.length > 1;
    const headerTitle = multiFile
      ? ("Patch Diff (" + groups.length + " files)")
      : ((groups[0] && groups[0].path) || fbStr || "Unified Patch Diff");

    const modeToggleHtml =
      "<div class='seg-group diff-split-only' role='group' aria-label='Diff layout mode'>" +
        "<button type='button' id='diff-mode-unified-btn' class='chip-btn" + (requestedViewMode === "unified" ? " active" : "") + "' aria-pressed='" + (requestedViewMode === "unified" ? "true" : "false") + "'>Unified</button>" +
        "<button type='button' id='diff-mode-split-btn' class='chip-btn" + (requestedViewMode === "split" ? " active" : "") + "' aria-pressed='" + (requestedViewMode === "split" ? "true" : "false") + "'>Split</button>" +
      "</div>";

    const bodyGroupsHtml = visibleGroups.map(({ group, entries }) => {
      const groupHead = multiFile
        ? "<div class='diff-file-header'>" +
            "<span class='mono'>" + (typeof formatWithWbr === "function" ? formatWithWbr(group.path) : esc(group.path)) + "</span>" +
            "<span class='actions-row'>" +
              "<span class='pill success tabular'>+" + group.adds + "</span>" +
              "<span class='pill danger tabular'>-" + group.dels + "</span>" +
            "</span>" +
          "</div>"
        : "";
      let innerBody = "<div class='diff-meta'>No changed line hunks in diff.</div>";
      if (entries.length) {
        if (effectiveSplit) {
          const splitCls = wrapLines ? "diff-split-grid diff-wrap" : "diff-split-grid diff-split-panes";
          innerBody = "<div class='" + splitCls + "'>" + renderDiffGroupEntries(entries, true, wrapLines) + "</div>";
        } else {
          innerBody = "<pre class='diff" + (wrapLines ? " diff-wrap" : "") + "'>" + renderDiffGroupEntries(entries, false, wrapLines) + "</pre>";
        }
      }
      return multiFile
        ? "<div class='diff-file-group'>" + groupHead + innerBody + "</div>"
        : innerBody;
    }).join("");

    const hiddenLines = Math.max(0, totalLines - shownLines);
    const truncBannerHtml = totalLines > maxLines
      ? "<div class='diff-trunc-banner'>" +
          "<span>" + (showFull
            ? ("Showing all " + totalLines + " diff lines.")
            : ("Showing first " + shownLines + " of " + totalLines + " diff lines.")) + "</span>" +
          "<button type='button' id='diff-show-full-btn'" + (showFull ? "" : " class='primary'") + ">" +
            (showFull ? ("Collapse to " + maxLines + " lines") : ("Show full diff (" + hiddenLines + " more lines)")) +
          "</button>" +
        "</div>"
      : "";

    const html = "<div class='diff-card'>" +
      "<div class='diff-header'>" +
        "<div class='actions-row'>" +
          "<span class='mono fw-600'>" + (typeof formatWithWbr === "function" ? formatWithWbr(headerTitle) : esc(headerTitle)) + "</span>" +
          "<span class='pill success tabular'>+" + totalAdds + "</span>" +
          "<span class='pill danger tabular'>-" + totalDels + "</span>" +
          ratioBar +
        "</div>" +
        "<div class='actions-row'>" +
          modeToggleHtml +
          "<button type='button' id='toggle-diff-wrap-btn' aria-pressed='" + (wrapLines ? "true" : "false") + "' title='Toggle line wrapping'>" + (wrapLines ? "Wrap: On" : "Wrap: Off") + "</button>" +
          "<button type='button' id='copy-diff-btn'>Copy Diff</button>" +
        "</div>" +
      "</div>" +
      "<div class='diff-body-scroll'>" + bodyGroupsHtml + "</div>" +
      truncBannerHtml +
    "</div>";

    _cachePut(_diffHtmlCache, htmlKey, html, DIFF_HTML_CACHE_MAX);
    return html;
  }
