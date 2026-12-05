  let portReqSeq = 0;
  const PORT_SERVER_SORTS = new Set(["risk_desc", "open_desc", "asvs_asc", "name_asc", "sla_desc", "kev_desc"]);
  const portCollator = (typeof Intl !== "undefined" && typeof Intl.Collator === "function")
    ? new Intl.Collator(undefined, { numeric: true, sensitivity: "base" })
    : null;
  let portScatterCache = { key: "", html: "" };

  function portNumOrNull(val) {
    if (typeof val !== "number" && typeof val !== "string") return null;
    if (typeof val === "string" && val.trim() === "") return null;
    const n = Number(val);
    return Number.isFinite(n) ? n : null;
  }

  function portCmpText(a, b) {
    if (typeof compareText === "function") return compareText(a, b);
    const sa = String(a == null ? "" : a);
    const sb = String(b == null ? "" : b);
    return portCollator ? portCollator.compare(sa, sb) : sa.localeCompare(sb);
  }

  function toServerPortfolioSort(sortKey) {
    const raw = String(sortKey || "").trim();
    if (PORT_SERVER_SORTS.has(raw)) return raw;
    if (raw === "risk_asc") return "risk_desc";
    if (raw === "open_asc") return "open_desc";
    if (raw === "asvs_desc") return "asvs_asc";
    if (raw === "name_desc") return "name_asc";
    if (raw.startsWith("sla")) return "sla_desc";
    if (raw.startsWith("kev")) return "kev_desc";
    return "risk_desc";
  }

  function getPortfolioProjectFields(p) {
    if (!p || typeof p !== "object") {
      return { path: "", name: "-", open: null, asvs: null, gate: "", sla: 0, kev: 0, risk: null, riskLevel: "" };
    }
    const path = p.path || p.project || "";
    const name = p.name || basenamePath(path) || "-";
    const open = portNumOrNull(p.open_findings_unique) ?? portNumOrNull(p.open_findings) ?? portNumOrNull(p.findings_count);
    const asvs = portNumOrNull(p.asvs_readiness_pct) ?? portNumOrNull(p.asvs_readiness) ?? portNumOrNull(p.owasp_readiness_pct);
    const gate = p.gate_decision || p.gate_status || p.gate || (p.gate_blocked === true ? "blocked" : (p.gate_blocked === false ? "passed" : ""));
    const sla = portNumOrNull(p.sla_breached_count) ?? portNumOrNull(p.sla_breaches) ?? portNumOrNull(p.sla_overdue) ?? 0;
    const kev = portNumOrNull(p.kev_open_count) ?? portNumOrNull(p.kev_count) ?? (p.kev === true ? 1 : 0);
    const risk = portNumOrNull(p.risk_score);
    const riskLevel = p.risk_level || (risk !== null ? (risk >= 75 ? "critical" : risk >= 50 ? "high" : risk >= 25 ? "medium" : "low") : "");
    return { path, name, open, asvs, gate, sla, kev, risk, riskLevel };
  }

  function gateSortRank(gateStr) {
    const cls = gateDecisionClass(gateStr);
    if (cls === "danger") return 3;
    if (cls === "warning") return 2;
    if (cls === "success") return 1;
    return 0;
  }

  function parsePortfolioSortObj(sortKey) {
    const s = String(sortKey || "risk_desc");
    const idx = s.lastIndexOf("_");
    if (idx <= 0) return { key: "", dir: "asc" };
    return { key: s.slice(0, idx), dir: s.slice(idx + 1) === "asc" ? "asc" : "desc" };
  }

  function sortPortfolioRows(rows, sortKey) {
    const num = (v) => portNumOrNull(v) ?? 0;
    const sortObj = parsePortfolioSortObj(sortKey);
    const comparators = {
      risk: (a, b) => num(getPortfolioProjectFields(a).risk) - num(getPortfolioProjectFields(b).risk),
      open: (a, b) => num(getPortfolioProjectFields(a).open) - num(getPortfolioProjectFields(b).open),
      asvs: (a, b) => num(getPortfolioProjectFields(a).asvs) - num(getPortfolioProjectFields(b).asvs),
      name: (a, b) => {
        const fa = getPortfolioProjectFields(a);
        const fb = getPortfolioProjectFields(b);
        return portCmpText(fa.name || fa.path || "", fb.name || fb.path || "");
      },
      gate: (a, b) => gateSortRank(getPortfolioProjectFields(a).gate) - gateSortRank(getPortfolioProjectFields(b).gate),
      sla: (a, b) => num(getPortfolioProjectFields(a).sla) - num(getPortfolioProjectFields(b).sla),
      kev: (a, b) => num(getPortfolioProjectFields(a).kev) - num(getPortfolioProjectFields(b).kev)
    };
    if (!comparators[sortObj.key]) {
      return sortItemsWithComparator(rows, { key: "risk", dir: "desc" }, comparators);
    }
    return sortItemsWithComparator(rows, sortObj, comparators);
  }

  function collectStrTokensFromVal(val, out) {
    if (val == null) return;
    if (Array.isArray(val)) {
      for (const item of val) collectStrTokensFromVal(item, out);
      return;
    }
    if (typeof val === "object") {
      for (const k of ["id", "cve", "cve_id", "name", "package", "purl", "component", "license", "spdx", "spdx_id", "title"]) {
        if (val[k] != null) collectStrTokensFromVal(val[k], out);
      }
      return;
    }
    const s = String(val).trim().toLowerCase();
    if (s) out.push(s);
  }

  function extractProjectCves(p) {
    const out = [];
    collectStrTokensFromVal([p.cves, p.cve, p.vulnerabilities, p.advisories, p.kev_cves], out);
    const deps = [].concat(Array.isArray(p.packages) ? p.packages : [], Array.isArray(p.dependencies) ? p.dependencies : []);
    for (const d of deps) {
      if (d && typeof d === "object") collectStrTokensFromVal([d.cve, d.cves, d.vulnerabilities], out);
    }
    if (Array.isArray(p.findings)) {
      for (const f of p.findings) {
        if (!f || typeof f !== "object") continue;
        collectStrTokensFromVal([f.cve, f.cves, f.properties && f.properties.cve, f.properties && f.properties.cves], out);
      }
    }
    return out;
  }

  function extractProjectPackages(p) {
    const out = [];
    collectStrTokensFromVal([p.packages, p.dependencies, p.sca_packages], out);
    if (p.sbom && typeof p.sbom === "object") {
      collectStrTokensFromVal([p.sbom.components, p.sbom.packages, p.sbom.dependencies], out);
    }
    if (Array.isArray(p.findings)) {
      for (const f of p.findings) {
        if (!f || typeof f !== "object") continue;
        collectStrTokensFromVal([f.sca_package, f.package, f.purl, f.component], out);
      }
    }
    return out;
  }

  function extractProjectLicenses(p) {
    const out = [];
    collectStrTokensFromVal([p.licenses, p.license, p.denied_licenses, p.spdx_licenses, p.license_violations], out);
    const deps = [].concat(
      Array.isArray(p.packages) ? p.packages : [],
      Array.isArray(p.dependencies) ? p.dependencies : [],
      (p.sbom && Array.isArray(p.sbom.components)) ? p.sbom.components : [],
      (p.sbom && Array.isArray(p.sbom.packages)) ? p.sbom.packages : []
    );
    for (const d of deps) {
      if (d && typeof d === "object") collectStrTokensFromVal([d.license, d.licenses, d.spdx, d.spdx_id], out);
    }
    if (Array.isArray(p.findings)) {
      for (const f of p.findings) {
        if (f && typeof f === "object") collectStrTokensFromVal([f.license, f.spdx], out);
      }
    }
    return out;
  }

  function isPortfolioDataTruncated(data) {
    if (!data || typeof data !== "object") return false;
    const projects = Array.isArray(data.projects) ? data.projects : [];
    const tot = data.total_projects != null
      ? Number(data.total_projects)
      : (data.projects_total != null ? Number(data.projects_total) : projects.length);
    return Boolean(
      data.truncated ||
      tot > projects.length ||
      (data.returned_projects != null && tot > Number(data.returned_projects))
    );
  }

  function renderComplianceRollupCards(rollup) {
    if (!rollup) return "";
    const entries = Array.isArray(rollup)
      ? rollup.map((item, idx) => [(item && (item.title || item.framework || item.name)) || ("Framework " + (idx + 1)), item])
      : (typeof rollup === "object" ? Object.entries(rollup) : []);
    if (!entries.length) return "";
    const gridCls = entries.length === 3 ? "grid-3" : "grid-4";
    return "<div class='card'>" +
      "<div class='card-title'><span>Cross-Repository Compliance &amp; ASVS Rollup</span></div>" +
      "<div class='" + gridCls + "'>" + entries.map(([name, info]) => {
        const obj = info && typeof info === "object" ? info : { readiness_pct: info };
        const pct = portNumOrNull(obj.readiness_pct != null ? obj.readiness_pct : obj.pct);
        const pillCls = pct == null ? "neutral" : (pct >= 80 ? "success" : (pct >= 40 ? "warning" : "danger"));
        const ntVal = portNumOrNull(obj.not_tested);
        const ntPart = (ntVal !== null && ntVal > 0) ? (" \u00b7 " + esc(ntVal) + " n/t") : "";
        return "<div class='card card-nested fw-card'>" +
          "<div class='fw-card-head'><span class='fw-card-title'>" + esc(name) + "</span>" +
            "<span class='pill " + pillCls + " tabular'>" + (pct != null ? esc(pct.toFixed(1) + "%") : "-") + "</span></div>" +
          renderStackedProgressTrack(obj.satisfied, obj.partial, obj.gap, obj.not_tested, pct) +
          (obj.satisfied != null || obj.gap != null ? "<div class='muted mono tabular'>" + esc(obj.satisfied != null ? obj.satisfied : "-") + " sat \u00b7 " + (obj.partial != null ? esc(obj.partial) + " part \u00b7 " : "") + esc(obj.gap != null ? obj.gap : "-") + " gap" + ntPart + "</div>" : "") +
        "</div>";
      }).join("") + "</div></div>";
  }

  function boxesOverlap(a, b) {
    return a.x1 < b.x2 && a.x2 > b.x1 && a.y1 < b.y2 && a.y2 > b.y1;
  }

  function renderPortfolioScatterSvg(projects) {
    if (!Array.isArray(projects) || !projects.length) return "";
    const pts = [];
    let maxRisk = 100;
    for (const p of projects) {
      if (!p || typeof p !== "object") continue;
      const f = getPortfolioProjectFields(p);
      const asvs = f.asvs !== null ? Math.max(0, Math.min(100, f.asvs)) : null;
      const risk = f.risk !== null ? Math.max(0, f.risk) : null;
      if (asvs === null || risk === null) continue;
      if (risk > maxRisk) maxRisk = risk;
      pts.push({
        name: f.name,
        proj: p.path || p.project || "",
        sd: p.state_dir || "",
        asvs,
        risk,
        gate: String(f.gate || "").toLowerCase(),
        riskLevel: f.riskLevel,
        open: f.open
      });
    }
    if (!pts.length) return "";

    pts.sort((a, b) => {
      if (b.risk !== a.risk) return b.risk - a.risk;
      if (a.asvs !== b.asvs) return a.asvs - b.asvs;
      const cmpN = portCmpText(a.name || "", b.name || "");
      if (cmpN !== 0) return cmpN;
      return portCmpText(a.proj || "", b.proj || "");
    });

    const scatterKey = pts.map((pt) =>
      [pt.name, pt.proj, pt.sd, pt.asvs.toFixed(2), pt.risk.toFixed(2), pt.gate, pt.riskLevel, pt.open == null ? "" : pt.open].join("\x01")
    ).join("\x02");
    if (portScatterCache.key === scatterKey && portScatterCache.html) {
      return portScatterCache.html;
    }

    const VB_W = 560;
    const VB_H = 196;
    const L = 44;
    const T = 18;
    const W = 496;
    const H = 148;
    const midX = L + W * 0.5;
    const midY = T + H * 0.5;
    const xMin = L + 3;
    const xMax = L + W - 3;
    const yMin = T + 3;
    const yMax = T + H - 3;
    const riskScale = maxRisk > 100 ? maxRisk : 100;

    const coords = pts.map((pt) => {
      const rawCx = L + (pt.asvs / 100) * W;
      const rawCy = T + (1 - Math.min(1, pt.risk / riskScale)) * H;
      const cx = Math.max(L + 6, Math.min(L + W - 6, rawCx));
      const cy = Math.max(T + 6, Math.min(T + H - 6, rawCy));
      const qRight = cx >= midX;
      const qBottom = cy >= midY;
      return Object.assign({}, pt, { cx, cy, qRight, qBottom });
    });

    const CLUSTER_DIST = 12;
    const nodes = [];
    for (const pt of coords) {
      let target = null;
      let bestDist = CLUSTER_DIST;
      for (const cl of nodes) {
        const dist = Math.hypot(pt.cx - cl.cx, pt.cy - cl.cy);
        if (dist < bestDist) {
          bestDist = dist;
          target = cl;
        }
      }
      if (target) {
        target.members.push(pt);
        const n = target.members.length;
        const avgX = ((target.cx * (n - 1)) + pt.cx) / n;
        const avgY = ((target.cy * (n - 1)) + pt.cy) / n;
        target.cx = Math.max(xMin + 7, Math.min(xMax - 7, avgX));
        target.cy = Math.max(yMin + 7, Math.min(yMax - 7, avgY));
        target.qRight = target.cx >= midX;
        target.qBottom = target.cy >= midY;
      } else {
        nodes.push({
          cx: pt.cx,
          cy: pt.cy,
          qRight: pt.qRight,
          qBottom: pt.qBottom,
          qXMin: xMin,
          qXMax: xMax,
          qYMin: yMin,
          qYMax: yMax,
          members: [pt]
        });
      }
    }

    nodes.sort((a, b) => {
      if (Math.abs(a.cy - b.cy) > 1.5) return a.cy - b.cy;
      if (Math.abs(a.cx - b.cx) > 1.5) return a.cx - b.cx;
      return portCmpText(a.members[0].name || "", b.members[0].name || "");
    });

    const staticReservedBoxes = [
      { x1: midX - 138, y1: midY - 20, x2: midX - 2, y2: midY - 1 },
      { x1: midX + 2, y1: midY + 1, x2: midX + 138, y2: midY + 22 }
    ];
    const dotBoxes = nodes.map((nd) => {
      const rPad = nd.members.length > 1 ? 11.5 : 8.5;
      return {
        x1: nd.cx - rPad,
        y1: nd.cy - rPad,
        x2: nd.cx + rPad,
        y2: nd.cy + rPad
      };
    });

    const tryPlaceBoxForNode = (nd, labelText, estW, placedBoxes) => {
      const boxH = 14;
      const qW = Math.max(20, nd.qXMax - nd.qXMin - 2);
      const clampedW = Math.min(estW, qW);
      const xCandidates = [];
      const pushX = (rawX1) => {
        const cx1 = Math.max(nd.qXMin, Math.min(nd.qXMax - clampedW, Math.round(rawX1)));
        if (!xCandidates.includes(cx1)) xCandidates.push(cx1);
      };

      const preferRight = nd.cx <= (nd.qXMin + nd.qXMax) * 0.5;
      const offsets = [11, 28, 52, 84, 120, 160, 204];
      if (preferRight) {
        for (const d of offsets) pushX(nd.cx + d);
        for (const d of offsets) pushX(nd.cx - d - clampedW);
      } else {
        for (const d of offsets) pushX(nd.cx - d - clampedW);
        for (const d of offsets) pushX(nd.cx + d);
      }
      pushX(nd.qXMin);
      pushX(nd.qXMax - clampedW);

      const yRows = [];
      for (let y = nd.qYMin + 1; y + boxH <= nd.qYMax; y += 15) {
        yRows.push(y);
      }
      yRows.sort((a, b) => Math.abs((a + boxH / 2) - nd.cy) - Math.abs((b + boxH / 2) - nd.cy));

      const candidates = [];
      for (const x1 of xCandidates.slice(0, 2)) {
        for (const y1 of yRows.slice(0, 4)) {
          const distScore = Math.abs((x1 + clampedW / 2) - nd.cx) + Math.abs((y1 + boxH / 2) - nd.cy) * 1.8;
          candidates.push({ x1, y1, score: distScore });
        }
      }
      for (const x1 of xCandidates) {
        for (const y1 of yRows) {
          const distScore = Math.abs((x1 + clampedW / 2) - nd.cx) + Math.abs((y1 + boxH / 2) - nd.cy) * 2.1;
          candidates.push({ x1, y1, score: distScore });
        }
      }
      candidates.sort((a, b) => a.score - b.score);

      for (const cand of candidates) {
        const box = { x1: cand.x1, y1: cand.y1, x2: cand.x1 + clampedW, y2: cand.y1 + boxH };
        if (box.x1 < nd.qXMin || box.x2 > nd.qXMax || box.y1 < nd.qYMin || box.y2 > nd.qYMax) continue;
        if (placedBoxes.some((b) => boxesOverlap(box, b))) continue;
        if (dotBoxes.some((db) => boxesOverlap(box, db))) continue;
        placedBoxes.push(box);
        const anchor = box.x2 <= nd.cx + 2 ? "end" : "start";
        const lx = anchor === "end" ? box.x2 - 2 : box.x1 + 2;
        const ly = box.y1 + 10.5;
        return { box, lx, ly, anchor, text: labelText, isBadge: false };
      }
      return null;
    };

    const placedBoxes = staticReservedBoxes.slice();
    const placements = new Array(nodes.length).fill(null);
    const nodeFallbackNums = new Array(nodes.length).fill(0);
    const legendGroups = [];
    const fallbackLegendItems = [];
    let seqLegendNum = 0;

    for (let idx = 0; idx < nodes.length; idx++) {
      const nd = nodes[idx];
      if (nd.members.length > 1) {
        const clLabel = nd.members.length + " repos";
        const estW = Math.max(46, clLabel.length * 6.5 + 10);
        const res = tryPlaceBoxForNode(nd, clLabel, estW, placedBoxes);
        if (res) {
          res.isClusterLabel = true;
          placements[idx] = res;
        }
        const clId = "cl-" + idx;
        const clNum = legendGroups.length + 1;
        nd.clusterId = clId;
        nd.clusterNum = clNum;
        const items = nd.members.map((m, mIdx) => ({
          num: mIdx + 1,
          nodeIdx: idx,
          pt: m
        }));
        legendGroups.push({
          id: clId,
          clusterNum: clNum,
          nodeIdx: idx,
          asvs: nd.members.reduce((acc, m) => acc + m.asvs, 0) / nd.members.length,
          risk: nd.members.reduce((acc, m) => acc + m.risk, 0) / nd.members.length,
          qLabel: nd.qRight ? (nd.qBottom ? "Low Risk \u00b7 High ASVS" : "High Risk \u00b7 High ASVS") : (nd.qBottom ? "Low Risk \u00b7 Low ASVS" : "High Risk \u00b7 Low ASVS"),
          items
        });
      } else {
        const pt = nd.members[0];
        const rawName = String(pt.name || "");
        const labelText = rawName.length > 15 ? (rawName.slice(0, 14) + "\u2026") : rawName;
        const estW = Math.max(28, labelText.length * 6.8 + 10);
        const res = tryPlaceBoxForNode(nd, labelText, estW, placedBoxes);
        if (res) {
          placements[idx] = res;
        } else {
          seqLegendNum += 1;
          nodeFallbackNums[idx] = seqLegendNum;
          const badgeText = String(seqLegendNum);
          const badgeW = Math.max(14, badgeText.length * 7 + 8);
          const badgeRes = tryPlaceBoxForNode(nd, badgeText, badgeW, placedBoxes);
          if (badgeRes) {
            badgeRes.isBadge = true;
            placements[idx] = badgeRes;
          }
          fallbackLegendItems.push({ num: seqLegendNum, nodeIdx: idx, pt });
        }
      }
    }

    const nodeCol = (members) => {
      let hasDanger = false;
      let hasWarn = false;
      for (const m of members) {
        if (m.gate === "blocked" || m.riskLevel === "critical" || m.riskLevel === "high") hasDanger = true;
        else if (m.riskLevel === "medium" || m.asvs < 40) hasWarn = true;
      }
      return hasDanger ? "var(--fg-danger)" : (hasWarn ? "var(--fg-warning)" : "var(--fg-success)");
    };

    const dots = nodes.map((nd, idx) => {
      const col = nodeCol(nd.members);
      const placed = placements[idx];
      let leaderHtml = "";
      if (placed) {
        const b = placed.box;
        let ty = (b.y1 + b.y2) / 2;
        let tx = (b.x1 + b.x2) / 2;
        if (b.x1 > nd.cx + 6) {
          tx = b.x1 - 2;
        } else if (b.x2 < nd.cx - 6) {
          tx = b.x2 + 2;
        } else {
          tx = Math.max(b.x1 + 4, Math.min(b.x2 - 4, nd.cx));
          ty = ty >= nd.cy ? (b.y1 - 2) : (b.y2 + 2);
        }
        const dx = tx - nd.cx;
        const dy = ty - nd.cy;
        const dist = Math.hypot(dx, dy);
        if (dist > 14) {
          const dir = dx >= 0 ? 1 : -1;
          const padStart = nd.members.length > 1 ? 10 : 7.5;
          if (Math.abs(dy) <= 4 || Math.abs(dx) <= 10) {
            const pad = Math.min(padStart, dist * 0.4);
            const sx = nd.cx + (dx / dist) * pad;
            const sy = nd.cy + (dy / dist) * pad;
            leaderHtml = "<polyline class='port-scatter-leader' fill='none' points='" +
              sx.toFixed(1) + "," + sy.toFixed(1) + " " + tx.toFixed(1) + "," + ty.toFixed(1) + "'></polyline>";
          } else {
            const sx = nd.cx + dir * padStart;
            const sy = nd.cy;
            const elbowX = Math.abs(dx) > 24 ? (tx - dir * 10) : ((sx + tx) / 2);
            leaderHtml = "<polyline class='port-scatter-leader' fill='none' points='" +
              sx.toFixed(1) + "," + sy.toFixed(1) + " " +
              elbowX.toFixed(1) + "," + sy.toFixed(1) + " " +
              elbowX.toFixed(1) + "," + ty.toFixed(1) + " " +
              tx.toFixed(1) + "," + ty.toFixed(1) + "'></polyline>";
          }
        }
      }

      if (nd.members.length > 1) {
        const sampleNames = nd.members.slice(0, 4).map((m) => m.name).join(", ") + (nd.members.length > 4 ? ", +" + (nd.members.length - 4) + " more" : "");
        const avgAsvs = nd.members.reduce((acc, m) => acc + m.asvs, 0) / nd.members.length;
        const avgRisk = nd.members.reduce((acc, m) => acc + m.risk, 0) / nd.members.length;
        const tip = nd.members.length + " repos (ASVS " + avgAsvs.toFixed(0) + "%, Risk " + avgRisk.toFixed(0) + "): " + sampleNames;
        const outLbl = placed
          ? "<text x='" + placed.lx.toFixed(1) + "' y='" + placed.ly.toFixed(1) + "' text-anchor='" + placed.anchor + "' fill='var(--fg-secondary)' font-size='10.5' font-weight='600'>" + esc(placed.text) + "</text>"
          : "";
        return "<g class='port-scatter-dot cluster-badge-dot' data-idx='" + idx + "' data-cluster-id='" + esc(nd.clusterId) + "' role='button' tabindex='0' data-tip='" + esc(tip) + "' aria-label='" + esc("Inspect cluster of " + tip) + "'>" +
          leaderHtml +
          "<circle cx='" + nd.cx.toFixed(1) + "' cy='" + nd.cy.toFixed(1) + "' r='10' fill='" + col + "'><title>" + esc(tip) + "</title></circle>" +
          "<text class='cluster-badge-label' x='" + nd.cx.toFixed(1) + "' y='" + (nd.cy + 3.5).toFixed(1) + "' text-anchor='middle'>" + esc(nd.members.length) + "</text>" +
          outLbl +
        "</g>";
      }

      const pt = nd.members[0];
      let lbl = "";
      if (placed && placed.isBadge) {
        lbl = "<text x='" + placed.lx.toFixed(1) + "' y='" + placed.ly.toFixed(1) + "' text-anchor='" + placed.anchor + "' fill='var(--fg-primary)' font-size='10' font-weight='700'>" + esc(placed.text) + "</text>";
      } else if (placed) {
        lbl = "<text x='" + placed.lx.toFixed(1) + "' y='" + placed.ly.toFixed(1) + "' text-anchor='" + placed.anchor + "' fill='var(--fg-secondary)' font-size='10.5'>" + esc(placed.text) + "</text>";
      } else {
        lbl = "<text x='" + nd.cx.toFixed(1) + "' y='" + (nd.cy + 3).toFixed(1) + "' text-anchor='middle' fill='var(--bg-primary)' font-size='8.5' font-weight='700'>" + esc(nodeFallbackNums[idx] || 1) + "</text>";
      }

      const tip = pt.name + " \u00b7 Risk " + pt.risk + " \u00b7 ASVS " + pt.asvs.toFixed(0) + "%" + (pt.open != null ? " \u00b7 " + pt.open + " open" : "");
      return "<g class='port-scatter-dot' data-idx='" + idx + "' role='button' tabindex='0' data-proj='" + esc(pt.proj) + "' data-state-dir='" + esc(pt.sd) + "' data-tip='" + esc(tip) + "' aria-label='" + esc("Inspect " + tip) + "'>" +
        leaderHtml +
        "<circle cx='" + nd.cx.toFixed(1) + "' cy='" + nd.cy.toFixed(1) + "' r='" + (!placed ? "7.5" : "6") + "' fill='" + col + "' stroke='var(--bg-primary)' stroke-width='1.5'><title>" + esc(tip) + "</title></circle>" +
        lbl +
      "</g>";
    }).join("");

    const clusterLegendHtml = legendGroups.map((cg) => {
      const pills = cg.items.map((it) =>
        "<button type='button' class='pill neutral cursor-pointer port-scatter-legend-pill' data-idx='" + it.nodeIdx + "' data-proj='" + esc(it.pt.proj) + "' data-state-dir='" + esc(it.pt.sd) + "'>" +
          "<span class='mono fw-600'>" + esc(it.num) + ".</span> " + esc(it.pt.name) +
        "</button>"
      ).join("");
      return "<div class='cluster-legend' data-cluster-id='" + esc(cg.id) + "'>" +
        "<span class='pill info fw-600 tabular'>Cluster #" + esc(cg.clusterNum || (legendGroups.indexOf(cg) + 1)) + " (" + esc(cg.items.length) + " repos)</span>" +
        "<span class='muted text-xs mono'>" + esc(cg.qLabel) + "</span>" +
        pills +
      "</div>";
    }).join("");

    const fallbackLegendHtml = fallbackLegendItems.length
      ? "<div class='scatter-legend badge-row mt-6'>" +
          fallbackLegendItems.map((it) =>
            "<button type='button' class='pill neutral cursor-pointer port-scatter-legend-pill' data-idx='" + it.nodeIdx + "' data-proj='" + esc(it.pt.proj) + "' data-state-dir='" + esc(it.pt.sd) + "'>" +
              "<span class='mono fw-600'>" + esc(it.num) + ".</span> " + esc(it.pt.name) +
            "</button>"
          ).join("") +
        "</div>"
      : "";

    const outHtml = "<div class='card'>" +
      "<div class='card-title'><span>Risk vs. ASVS Readiness Quadrant</span><span class='muted mono'>" + pts.length + " repo(s)</span></div>" +
      "<div class='scatter-wrap'>" +
        "<svg class='scatter-svg' viewBox='0 0 " + VB_W + " " + VB_H + "' role='img' aria-label='Portfolio risk vs ASVS readiness scatter plot'>" +
          "<rect x='" + L + "' y='" + T + "' width='" + (W / 2) + "' height='" + (H / 2) + "' fill='var(--bg-danger)' fill-opacity='0.45'></rect>" +
          "<rect x='" + midX + "' y='" + midY + "' width='" + (W / 2) + "' height='" + (H / 2) + "' fill='var(--bg-success)' fill-opacity='0.45'></rect>" +
          "<rect x='" + L + "' y='" + T + "' width='" + W + "' height='" + H + "' fill='none' stroke='var(--bd-primary)' stroke-width='1'></rect>" +
          "<line x1='" + midX + "' y1='" + T + "' x2='" + midX + "' y2='" + (T + H) + "' stroke='var(--bd-primary)' stroke-dasharray='4 3'></line>" +
          "<line x1='" + L + "' y1='" + midY + "' x2='" + (L + W) + "' y2='" + midY + "' stroke='var(--bd-primary)' stroke-dasharray='4 3'></line>" +
          "<text x='" + (midX - 8) + "' y='" + (midY - 6) + "' text-anchor='end' fill='var(--fg-danger)' font-size='11' font-weight='600'>High Risk \u00b7 Low ASVS</text>" +
          "<text x='" + (midX + 8) + "' y='" + (midY + 14) + "' text-anchor='start' fill='var(--fg-success)' font-size='11' font-weight='600'>Low Risk \u00b7 High ASVS</text>" +
          "<text x='" + (L - 6) + "' y='" + (T + 8) + "' text-anchor='end' fill='var(--fg-secondary)' font-size='11'>" + esc(riskScale) + "</text>" +
          "<text x='" + (L - 6) + "' y='" + (T + H) + "' text-anchor='end' fill='var(--fg-secondary)' font-size='11'>0</text>" +
          "<text x='" + L + "' y='" + (T + H + 16) + "' fill='var(--fg-secondary)' font-size='11'>0%</text>" +
          "<text x='" + midX + "' y='" + (T + H + 16) + "' text-anchor='middle' fill='var(--fg-secondary)' font-size='11'>ASVS Readiness (50%)</text>" +
          "<text x='" + (L + W) + "' y='" + (T + H + 16) + "' text-anchor='end' fill='var(--fg-secondary)' font-size='11'>100%</text>" +
          dots +
        "</svg>" +
        "<div id='port-scatter-tooltip' class='scatter-tooltip hidden' role='tooltip'></div>" +
        clusterLegendHtml +
        fallbackLegendHtml +
      "</div>" +
    "</div>";
    portScatterCache = { key: scatterKey, html: outHtml };
    return outHtml;
  }

  function getPortfolioHistorySnapshots(data) {
    const raw = (data && (data.history_snapshots || data.posture_snapshots || data.snapshots)) ||
      (Array.isArray(state.historySnapshots) ? state.historySnapshots : []);
    if (!Array.isArray(raw) || raw.length < 2) return [];
    const list = raw.filter((s) => s && typeof s === "object" && !Array.isArray(s)).slice();
    if (list.length < 2) return [];
    const getTs = (s) => {
      const rawTs = s.timestamp || s.captured_at || s.created_at || s.recorded_at || s.date || "";
      if (typeof rawTs === "number" && Number.isFinite(rawTs)) return rawTs;
      const ms = rawTs ? Date.parse(String(rawTs)) : NaN;
      return Number.isFinite(ms) ? ms : null;
    };
    const tagged = list.map((snap, idx) => ({ snap, idx, ts: getTs(snap) }));
    const hasAnyTs = tagged.some((it) => it.ts != null);
    if (hasAnyTs) {
      tagged.sort((a, b) => {
        if (a.ts != null && b.ts != null) return a.ts !== b.ts ? (a.ts - b.ts) : (a.idx - b.idx);
        if (a.ts == null && b.ts == null) return a.idx - b.idx;
        return a.ts == null ? -1 : 1;
      });
    }
    return tagged.map((it) => it.snap);
  }

  function buildSparklineSvg(values, label) {
    if (!Array.isArray(values) || values.length < 2) return "";
    const W = 260;
    const H = 44;
    const padX = 6;
    const padY = 6;
    const minV = Math.min(...values);
    const maxV = Math.max(...values);
    const span = maxV - minV || 1;
    const coords = values.map((v, i) => {
      const x = padX + (i / (values.length - 1)) * (W - padX * 2);
      const y = (H - padY) - ((v - minV) / span) * (H - padY * 2);
      return [x, y];
    });
    const polyPts = coords.map(([x, y]) => x.toFixed(1) + "," + y.toFixed(1)).join(" ");
    const areaPts = coords[0][0].toFixed(1) + "," + (H - padY).toFixed(1) + " " + polyPts + " " + coords[coords.length - 1][0].toFixed(1) + "," + (H - padY).toFixed(1);
    const last = coords[coords.length - 1];
    return "<svg class='trend-sparkline' viewBox='0 0 " + W + " " + H + "' role='img' aria-label='" + esc(label) + "'>" +
      "<polygon class='trend-sparkline-area' points='" + areaPts + "'></polygon>" +
      "<polyline class='trend-sparkline-line' points='" + polyPts + "'></polyline>" +
      "<circle class='trend-sparkline-dot' cx='" + last[0].toFixed(1) + "' cy='" + last[1].toFixed(1) + "' r='3'></circle>" +
    "</svg>";
  }

  function renderPortfolioSparklineHtml(data) {
    const snaps = getPortfolioHistorySnapshots(data);
    if (snaps.length < 2) return "";
    let primaryKey = "";
    let values = [];
    for (const k of ["risk_score", "avg_risk_score", "open_findings_unique", "open_findings", "posture_score"]) {
      const vals = snaps.map((s) => portNumOrNull(s[k])).filter((v) => v !== null);
      if (vals.length >= 2) {
        primaryKey = k;
        values = vals;
        break;
      }
    }
    if (!primaryKey || values.length < 2) return "";
    const firstVal = values[0];
    const lastVal = values[values.length - 1];
    const delta = lastVal - firstVal;
    const isScore = primaryKey === "posture_score";
    const metricName = primaryKey === "posture_score"
      ? "Posture Score"
      : (primaryKey.includes("risk") ? "Risk Score" : "Open Findings");
    const deltaText = (delta >= 0 ? "+" : "") + (Number.isInteger(delta) ? String(delta) : delta.toFixed(1));
    const deltaCls = delta === 0 ? "neutral" : ((isScore ? delta > 0 : delta < 0) ? "success" : "danger");

    const asvsVals = snaps
      .map((s) => portNumOrNull(s.asvs_readiness_pct) ?? portNumOrNull(s.asvs_pct) ?? portNumOrNull(s.owasp_readiness_pct))
      .filter((n) => n !== null);
    const asvsDelta = asvsVals.length >= 2 ? (asvsVals[asvsVals.length - 1] - asvsVals[0]) : null;
    const asvsPart = asvsVals.length >= 2
      ? "<span class='pill " + (asvsDelta > 0 ? "success" : (asvsDelta < 0 ? "danger" : "neutral")) + " tabular'>ASVS " + esc(asvsVals[asvsVals.length - 1].toFixed(1)) + "% (" + (asvsDelta >= 0 ? "+" : "") + esc(asvsDelta.toFixed(1)) + "%)</span>"
      : "";

    return "<div class='card mt-8 p-10'>" +
      "<div class='trend-sparkline-wrap justify-between'>" +
        "<div>" +
          "<div class='card-label'>Portfolio Posture Trend (" + esc(snaps.length) + " snapshots)</div>" +
          "<div class='actions-row mt-4'>" +
            "<span class='fw-600 text-sm'>" + esc(metricName) + ": <span class='mono tabular'>" + esc(Number.isInteger(lastVal) ? lastVal : lastVal.toFixed(1)) + "</span></span>" +
            "<span class='pill " + deltaCls + " tabular'>" + esc(deltaText) + "</span>" +
            asvsPart +
          "</div>" +
        "</div>" +
        buildSparklineSvg(values, "Portfolio " + metricName + " trend across " + snaps.length + " snapshots") +
      "</div>" +
    "</div>";
  }

  function resolvePortfolioProjectRef(data, refId, refName) {
    const projects = (data && Array.isArray(data.projects)) ? data.projects : [];
    for (const p of projects) {
      if (!p || typeof p !== "object") continue;
      if (refId && p.project_id === refId) return p;
      if (refName && (p.name === refName || p.path === refName || p.project === refName)) return p;
    }
    return null;
  }

  function renderPortfolioSbomLicensePanel(data) {
    const sbomEl = document.getElementById("port-sbom-panel");
    if (!sbomEl || !data || typeof data !== "object") return;
    const projects = Array.isArray(data.projects) ? data.projects : [];
    const deniedComps = [];
    const seenDenied = new Set();
    const pushDenied = (c, fallbackProjName, fallbackProjId) => {
      if (!c || typeof c !== "object") return;
      const key = [c.project_id || fallbackProjId || "", c.project_name || fallbackProjName || "", c.purl || c.name || c.package || "", c.version || "", c.license || c.spdx || ""].join("|");
      if (seenDenied.has(key)) return;
      seenDenied.add(key);
      deniedComps.push(Object.assign({
        project_id: c.project_id || fallbackProjId || "",
        project_name: c.project_name || fallbackProjName || ""
      }, c));
    };
    if (Array.isArray(data.denied_license_components)) {
      for (const c of data.denied_license_components) pushDenied(c, "", "");
    }
    if (Array.isArray(data.denied_license_matches)) {
      for (const c of data.denied_license_matches) pushDenied(c, "", "");
    }
    for (const p of projects) {
      if (p && Array.isArray(p.denied_license_components)) {
        for (const c of p.denied_license_components) pushDenied(c, p.name || basenamePath(p.path || p.project || ""), p.project_id || "");
      }
    }

    const deniedCountRaw = typeof data.denied_license_matches === "number"
      ? data.denied_license_matches
      : (data.summary && data.summary.denied_license_matches != null ? Number(data.summary.denied_license_matches) : deniedComps.length);
    const deniedCount = Math.max(deniedComps.length, Number.isFinite(deniedCountRaw) ? deniedCountRaw : 0);
    const sbomMatches = Array.isArray(data.cross_repo_sbom_matches) ? data.cross_repo_sbom_matches : [];

    if (!deniedComps.length && !sbomMatches.length && deniedCount <= 0) {
      sbomEl.innerHTML = "";
      return;
    }

    const snap = captureFocusAndScroll(sbomEl);
    const pf = state.portfolioFilter;
    const sbomTab = pf.sbomTab || "all";
    const sq = String(pf.sbomSearch || "").trim().toLowerCase();

    const filteredDenied = deniedComps.filter((c) => {
      if (!sq) return true;
      return [c.name, c.package, c.version, c.ecosystem, c.purl, c.license, c.spdx, c.spdx_id, c.project_name, c.project_id]
        .some((v) => v != null && String(v).toLowerCase().includes(sq));
    });

    const filteredSbom = sbomMatches.filter((m) => {
      if (!sq) return true;
      const flat = [
        m.package, m.name, m.ecosystem, m.purl,
        Array.isArray(m.versions) ? m.versions.join(" ") : "",
        Array.isArray(m.licenses) ? m.licenses.join(" ") : "",
        Array.isArray(m.cves) ? m.cves.join(" ") : "",
        Array.isArray(m.osv_ids) ? m.osv_ids.join(" ") : "",
        Array.isArray(m.project_names) ? m.project_names.join(" ") : ""
      ];
      return flat.some((v) => v != null && String(v).toLowerCase().includes(sq));
    });

    const renderRepoJumpPill = (projId, projName, extraLabel) => {
      const matched = resolvePortfolioProjectRef(data, projId, projName);
      const targetProj = matched ? (matched.path || matched.project || "") : "";
      const targetSd = matched ? (matched.state_dir || "") : "";
      const displayName = projName || (matched && (matched.name || basenamePath(targetProj))) || projId || "-";
      return "<button type='button' class='pill neutral cursor-pointer port-sbom-repo-btn' data-proj='" + esc(targetProj) + "' data-state-dir='" + esc(targetSd) + "' data-repo-name='" + esc(displayName) + "' title='" + esc(targetProj ? ("Load " + displayName + " in Overview") : ("Filter table by " + displayName)) + "'>" +
        esc(displayName + (extraLabel ? " (" + extraLabel + ")" : "")) +
      "</button>";
    };

    const showDenied = (sbomTab === "all" || sbomTab === "licenses") && (deniedComps.length > 0 || deniedCount > 0);
    const showSbom = (sbomTab === "all" || sbomTab === "sbom") && sbomMatches.length > 0;

    let deniedHtml = "";
    if (showDenied) {
      const deniedRows = filteredDenied.slice(0, 100).map((c) => {
        const compName = c.name || c.package || c.purl || "-";
        const ver = c.version ? "@" + c.version : "";
        const lic = c.license || c.spdx || c.spdx_id || "-";
        const repoName = c.project_name || c.project || c.project_id || "-";
        return "<tr>" +
          "<td data-label='Component'><div class='mono fw-600'>" + esc(compName + ver) + "</div>" +
            (c.purl || c.ecosystem ? "<div class='muted mono text-xs'>" + esc(c.purl || c.ecosystem) + "</div>" : "") +
          "</td>" +
          "<td data-label='License'><button type='button' class='pill danger cursor-pointer port-sbom-lic-btn' data-lic='" + esc(lic) + "' title='Filter portfolio by denied license " + esc(lic) + "'>" + esc(lic) + "</button></td>" +
          "<td data-label='Repository'><div class='actions-row'>" +
            renderRepoJumpPill(c.project_id, repoName, "") +
            "<button type='button' class='compact port-sbom-filter-btn' data-query='" + esc(repoName) + "' title='Filter portfolio table to this repo'>Filter</button>" +
          "</div></td>" +
        "</tr>";
      }).join("");
      deniedHtml = "<div class='mt-8'>" +
        "<div class='fw-600 text-sm mb-4'>Denied License Components (" + esc(filteredDenied.length) + (deniedCount > filteredDenied.length ? " / " + esc(deniedCount) + " total" : "") + ")</div>" +
        (filteredDenied.length
          ? "<div class='table-wrap'><table aria-label='Denied License Components'><thead><tr><th scope='col'>Component</th><th scope='col'>Denied License</th><th scope='col'>Affected Repository</th></tr></thead><tbody>" + deniedRows + "</tbody></table></div>"
          : "<div class='muted text-xs'>" + (deniedComps.length ? "No denied license components match the filter." : (esc(deniedCount) + " denied license match(es) flagged in portfolio summary.")) + "</div>") +
      "</div>";
    }

    let sbomHtml = "";
    if (showSbom) {
      const sbomRows = filteredSbom.slice(0, 100).map((m) => {
        const pkgName = m.package || m.name || m.purl || "-";
        const versions = Array.isArray(m.versions) && m.versions.length ? m.versions.join(", ") : "";
        const licenses = Array.isArray(m.licenses) && m.licenses.length ? m.licenses.join(", ") : "";
        const cves = [].concat(Array.isArray(m.cves) ? m.cves : [], Array.isArray(m.osv_ids) ? m.osv_ids : []);
        const repoItems = Array.isArray(m.projects) && m.projects.length
          ? m.projects.map((rp) => renderRepoJumpPill(rp.project_id, rp.name, rp.version || ""))
          : (Array.isArray(m.project_names) ? m.project_names.map((rn, rIdx) => renderRepoJumpPill(Array.isArray(m.project_ids) ? m.project_ids[rIdx] : "", rn, "")) : []);
        const pkgQuery = m.package || m.name || m.purl || "";
        const maxEpss = portNumOrNull(m.max_epss);
        return "<tr>" +
          "<td data-label='Package'><div class='mono fw-600'>" + esc(pkgName) + (versions ? " <span class='muted text-xs'>(" + esc(versions) + ")</span>" : "") + "</div>" +
            (m.purl || m.ecosystem ? "<div class='muted mono text-xs'>" + esc([m.ecosystem, m.purl].filter(Boolean).join(" \u00b7 ")) + "</div>" : "") +
          "</td>" +
          "<td data-label='Exposure'><div class='badge-row mt-0'>" +
            (m.kev ? "<span class='pill danger'>KEV</span>" : "") +
            (maxEpss !== null ? "<span class='pill warning tabular'>EPSS " + esc(maxEpss.toFixed(2)) + "</span>" : "") +
            (licenses ? "<span class='pill neutral'>" + esc(licenses) + "</span>" : "") +
            cves.slice(0, 3).map((cId) => "<button type='button' class='pill danger cursor-pointer port-sbom-cve-btn' data-cve='" + esc(cId) + "' title='Filter portfolio by " + esc(cId) + "'>" + esc(cId) + "</button>").join("") +
            (cves.length > 3 ? "<span class='muted mono text-xs'>+" + esc(cves.length - 3) + "</span>" : "") +
            (!m.kev && maxEpss === null && !licenses && !cves.length ? "<span class='muted'>-</span>" : "") +
          "</div></td>" +
          "<td data-label='Repositories'><div class='actions-row'>" +
            repoItems.join("") +
            (pkgQuery ? "<button type='button' class='compact port-sbom-filter-btn' data-pkg='" + esc(pkgQuery) + "' title='Filter portfolio table to repos with " + esc(pkgQuery) + "'>Filter Repos</button>" : "") +
          "</div></td>" +
        "</tr>";
      }).join("");
      sbomHtml = "<div class='mt-8'>" +
        "<div class='fw-600 text-sm mb-4'>Cross-Repo SBOM Matches (" + esc(filteredSbom.length) + ")</div>" +
        (filteredSbom.length
          ? "<div class='table-wrap'><table aria-label='Cross-Repo SBOM Matches'><thead><tr><th scope='col'>Package</th><th scope='col'>Exposure &amp; License</th><th scope='col'>Affected Repositories</th></tr></thead><tbody>" + sbomRows + "</tbody></table></div>"
          : "<div class='muted text-xs'>No cross-repo SBOM matches match the filter.</div>") +
      "</div>";
    }

    sbomEl.innerHTML = "<div class='card sbom-license-panel mt-8'>" +
      "<div class='card-title'>" +
        "<div class='actions-row'><strong>Denied Licenses &amp; Cross-Repo SBOM Matches</strong>" +
          (deniedCount > 0 ? "<span class='pill danger tabular'>" + esc(deniedCount) + " denied license</span>" : "") +
          (sbomMatches.length > 0 ? "<span class='pill info tabular'>" + esc(sbomMatches.length) + " SBOM match(es)</span>" : "") +
        "</div>" +
        "<div class='actions-row'>" +
          (deniedComps.length > 0 && sbomMatches.length > 0
            ? "<div class='seg-group' role='group' aria-label='SBOM and license view'>" +
                "<button type='button' class='compact chip-btn port-sbom-tab-btn" + (sbomTab === "all" ? " active" : "") + "' data-sbom-tab='all'>All</button>" +
                "<button type='button' class='compact chip-btn port-sbom-tab-btn" + (sbomTab === "licenses" ? " active" : "") + "' data-sbom-tab='licenses'>Licenses</button>" +
                "<button type='button' class='compact chip-btn port-sbom-tab-btn" + (sbomTab === "sbom" ? " active" : "") + "' data-sbom-tab='sbom'>SBOM</button>" +
              "</div>"
            : "") +
        "</div>" +
      "</div>" +
      "<div class='toolbar mb-6'>" +
        "<label for='port-sbom-search' class='sr-only'>Filter SBOM and license matches</label>" +
        "<input id='port-sbom-search' type='search' class='toolbar-input-grow' placeholder='Filter component, PURL, license, CVE, or affected repo...' value='" + esc(pf.sbomSearch || "") + "' />" +
        (sq ? "<button type='button' id='port-sbom-clear-btn' class='compact'>Clear</button>" : "") +
      "</div>" +
      deniedHtml +
      sbomHtml +
    "</div>";
    restoreFocusAndScroll(sbomEl, snap);
  }

  function countActivePortfolioFilters() {
    const pf = state.portfolioFilter;
    return [pf.cve, pf.pkg, pf.denyLicense].filter((v) => String(v || "").trim() !== "").length;
  }

  function syncPortfolioFilterBadge() {
    const badge = document.getElementById("port-filter-badge");
    if (!badge) return;
    const count = countActivePortfolioFilters();
    badge.textContent = count > 0 ? String(count) : "";
    badge.classList.toggle("hidden", count === 0);
  }

  function resolvePortfolioProjectInput() {
    const projInp = document.getElementById("project-input");
    const typed = projInp ? projInp.value.trim() : "";
    return state.projectPath || typed || "";
  }

  async function runPortfolioQuery(withDsse, scanOverride) {
    const data = state.tabData.portfolio;
    const pf = state.portfolioFilter;
    const searchEl = document.getElementById("port-search");
    const cveEl = document.getElementById("port-cve");
    const pkgEl = document.getElementById("port-package");
    const licEl = document.getElementById("port-license");
    const sortEl = document.getElementById("port-sort");
    const scanEl = document.getElementById("port-scan-chk") || document.getElementById("port-cold-scan-chk");
    if (searchEl) pf.search = searchEl.value;
    if (cveEl) pf.cve = cveEl.value;
    if (pkgEl) pf.pkg = pkgEl.value;
    if (licEl) pf.denyLicense = licEl.value;
    if (sortEl) pf.sort = sortEl.value;
    if (scanOverride !== undefined) pf.scan = Boolean(scanOverride);
    else if (scanEl) pf.scan = Boolean(scanEl.checked);
    syncPortfolioFilterBadge();

    let targets = resolvePortfolioTargets();
    if (!targets.length) {
      const typedProj = resolvePortfolioProjectInput();
      if (typedProj) targets = [typedProj];
    }
    const sd = state.stateDir || (data && data.state_dir) || "";
    if (state.hostCapabilities && state.hostCapabilities.serverTools && (targets.length || sd)) {
      const args = { sort: toServerPortfolioSort(pf.sort) };
      if (targets.length) args.projects = targets;
      if (sd) args.state_dir = sd;
      const searchQ = pf.search.trim();
      const cveQ = pf.cve.trim();
      const pkgQ = pf.pkg.trim();
      const licQ = pf.denyLicense.trim();
      if (searchQ) args.search = searchQ;
      if (cveQ) args.cve = cveQ;
      if (pkgQ) args.package = pkgQ;
      if (licQ) {
        const lics = licQ.split(",").map((s) => s.trim()).filter(Boolean);
        if (lics.length) args.deny_license = lics;
      }
      if (withDsse) args.dsse = true;
      if (pf.scan) args.scan = true;
      const reqSeq = ++portReqSeq;
      const reqEpoch = state.contextEpoch || 0;
      const targetProj = state.projectPath || "";
      setStatus("Updating portfolio...", "info");
      setToolRunning(true);
      try {
        const res = await callServerTool("appsec_portfolio", args);
        if (reqSeq !== portReqSeq || reqEpoch !== (state.contextEpoch || 0) || (state.projectPath || "") !== targetProj) {
          if (state.inFlightCount === 0) setToolRunning(false);
          return;
        }
        const isErr = !res || Boolean(res.isError);
        const parsed = !isErr && typeof parsePayload === "function" ? parsePayload(res) : null;
        if (!isErr) state.toolInput = args;
        applyToolResult(res, "appsec_portfolio");
        const nextPort = state.tabData.portfolio;
        const curPf = state.portfolioFilter || pf;
        if (!isErr && (!parsed || parsed.ok !== false) && nextPort && typeof nextPort === "object") {
          nextPort._pageOffset = null;
          nextPort._serverFiltered = Boolean(searchQ || cveQ || pkgQ || licQ);
          nextPort._serverAppliedFilters = {
            search: searchQ,
            cve: cveQ,
            pkg: pkgQ,
            denyLicense: licQ
          };
          if ((isPortfolioDataTruncated(nextPort) || nextPort._serverFiltered) && args.sort && curPf.sort !== args.sort && curPf.sort !== "gate_desc" && curPf.sort !== "gate_asc") {
            curPf.sort = args.sort;
            const postSortEl = document.getElementById("port-sort");
            if (postSortEl) postSortEl.value = curPf.sort;
          }
        }
        return;
      } catch (err) {
        if (reqSeq !== portReqSeq || reqEpoch !== (state.contextEpoch || 0)) return;
        setToolRunning(false);
        setStatus("Error", "danger");
        showBanner((err && err.message) || "Portfolio query failed.", "danger");
        if (typeof renderAll === "function") renderAll();
        else {
          renderPortfolio();
          applyBusyState(true);
          requestNotifySize();
        }
        return;
      }
    }
    if (state.hostCapabilities && state.hostCapabilities.serverTools && !targets.length && !sd) {
      showBanner("Enter a target project directory path first.", "warning");
      const projInp = document.getElementById("project-input");
      if (projInp && typeof projInp.focus === "function") projInp.focus();
      return;
    }
    renderPortfolio();
    applyBusyState(true);
    requestNotifySize();
  }

  async function loadMorePortfolioProjects() {
    const data = state.tabData.portfolio;
    if (!data || !state.hostCapabilities || !state.hostCapabilities.serverTools) return;
    const projects = Array.isArray(data.projects) ? data.projects : [];
    const reqOffset = data._pageOffset != null && Number.isFinite(Number(data._pageOffset))
      ? Math.max(0, Number(data._pageOffset))
      : projects.length;
    const args = {
      kind: "portfolio",
      offset: reqOffset,
      limit: 50
    };
    const sortObj = parsePortfolioSortObj(state.portfolioFilter && state.portfolioFilter.sort);
    const allowedPortPageSorts = new Set(["risk", "open", "asvs", "name", "sla", "kev"]);
    if (sortObj.key && allowedPortPageSorts.has(sortObj.key)) {
      args.sort = sortObj.key;
      args.sort_dir = sortObj.dir === "asc" ? "asc" : "desc";
    }
    const sd = state.stateDir || data.state_dir || "";
    if (sd) args.state_dir = sd;
    else if (state.projectPath) args.project = state.projectPath;
    if (state.portfolioFilter.search.trim()) args.search = state.portfolioFilter.search.trim();

    const reqSeq = ++portReqSeq;
    const reqEpoch = state.contextEpoch || 0;
    const targetProj = state.projectPath || "";
    const useHelper = typeof pageFindingsKind === "function";
    if (!useHelper) {
      setStatus("Loading more repositories...", "info");
      setToolRunning(true);
    }
    try {
      const rawRes = useHelper
        ? await pageFindingsKind("portfolio", args)
        : await callServerTool("appsec_ui_findings_page", args);
      if (reqSeq !== portReqSeq || reqEpoch !== (state.contextEpoch || 0) || (state.projectPath || "") !== targetProj) {
        if (!useHelper && state.inFlightCount === 0) setToolRunning(false);
        return;
      }
      if (!useHelper) setToolRunning(false);
      if (!rawRes) return;
      const parsed = (rawRes.structuredContent || Array.isArray(rawRes.content))
        ? parsePayload(rawRes)
        : rawRes;
      if (rawRes.isError) {
        if (!useHelper) {
          setStatus("Error", "danger");
          showBanner((rawRes.content && rawRes.content[0] && rawRes.content[0].text) || "Failed loading more repositories.", "danger");
        }
        return;
      } else if (parsed && parsed.cached && Array.isArray(parsed.items)) {
        const pageItems = parsed.items.filter((it) => it && typeof it === "object");
        indexSearchHaystacks(pageItems);
        const existingKeys = new Set(projects.map((p) => String((p && (p.path || p.project || p.name)) || "")).filter(Boolean));
        let added = 0;
        for (const item of pageItems) {
          const k = String((item.path || item.project || item.name) || "");
          if (k && existingKeys.has(k)) continue;
          if (k) existingKeys.add(k);
          projects.push(item);
          added++;
        }
        data.projects = projects;
        const retLen = portNumOrNull(parsed.returned) ?? pageItems.length;
        const baseOff = portNumOrNull(parsed.offset) ?? reqOffset;
        data._pageOffset = baseOff + retLen;
        const trueExhausted = !parsed.has_more || pageItems.length === 0;
        if (trueExhausted) {
          data.truncated = false;
          if (!data._serverFiltered && parsed.total != null) {
            data.total_projects = parsed.total;
          } else if (!data._serverFiltered && (data.total_projects == null || projects.length >= Number(data.total_projects))) {
            data.total_projects = projects.length;
          }
          if (data.projects_total != null && !data._serverFiltered) data.projects_total = projects.length;
          if (data.returned_projects != null) data.returned_projects = projects.length;
        } else {
          data.truncated = Boolean(parsed.has_more);
          if (parsed.total != null && data.total_projects == null) data.total_projects = parsed.total;
          if (added === 0 && typeof showToast === "function") {
            showToast("Loaded page overlapped existing repositories; click Load more to advance.", "info");
          }
        }
        if (!useHelper) restorePostureStatus();
      } else if (parsed) {
        data._pageCacheMiss = true;
        if (!useHelper) restorePostureStatus();
      }
    } catch (err) {
      if (reqSeq !== portReqSeq || reqEpoch !== (state.contextEpoch || 0)) return;
      if (!useHelper) {
        setToolRunning(false);
        setStatus("Error", "danger");
        showBanner((err && err.message) || "Failed loading more repositories.", "danger");
      }
      if (typeof renderAll === "function") renderAll();
      else {
        renderPortfolio();
        applyBusyState(true);
        requestNotifySize();
      }
      return;
    }
    if (typeof updateTabCounts === "function") updateTabCounts();
    renderPortfolio();
    applyBusyState(true);
    requestNotifySize();
  }

  function resolveSafeRowStateDir(proj, rowSd) {
    const portData = state.tabData.portfolio;
    const portSd = (portData && portData.state_dir) || "";
    const projects = (portData && Array.isArray(portData.projects)) ? portData.projects : [];
    const transitioningFromEmpty = !state.projectPath;
    const rowOwnsSd = Boolean(
      rowSd && (!transitioningFromEmpty || rowSd !== portSd || projects.length <= 1)
    );
    if (rowOwnsSd) return rowSd;
    if (state.stateDir && state.projectPath && proj === state.projectPath) return state.stateDir;
    return "";
  }

  async function loadProjectInOverview(proj, rowSd) {
    if (!proj) return;
    const sd = resolveSafeRowStateDir(proj, rowSd);
    if (!sd && (!state.projectPath || proj !== state.projectPath)) {
      state.stateDir = "";
    }
    syncProjectContext(proj, sd);
    if (state.hostCapabilities.serverTools) {
      await runProjectTool("appsec_status", proj, sd);
      return;
    }
    selectTab("overview");
    renderAll();
  }

  function wirePortfolioToolbar() {
    const pf = state.portfolioFilter;
    const filtersMenu = document.getElementById("port-filters-menu");
    const searchEl = document.getElementById("port-search");
    const cveEl = document.getElementById("port-cve");
    const pkgEl = document.getElementById("port-package");
    const licEl = document.getElementById("port-license");
    const sortSel = document.getElementById("port-sort");
    const scanChk = document.getElementById("port-scan-chk");
    const runBtn = document.getElementById("port-run-btn");
    const chartToggleBtn = document.getElementById("port-chart-toggle-btn");
    const applyBtn = document.getElementById("port-apply-btn");
    const clearBtn = document.getElementById("port-filters-clear-btn");
    const dsseBtn = document.getElementById("port-dsse-btn");

    const canFilterLocally = () => {
      const d = state.tabData.portfolio;
      return Boolean(d && !isPortfolioDataTruncated(d) && !d._serverFiltered);
    };

    const syncToolbarInputsToState = () => {
      if (searchEl) pf.search = searchEl.value;
      if (cveEl) pf.cve = cveEl.value;
      if (pkgEl) pf.pkg = pkgEl.value;
      if (licEl) pf.denyLicense = licEl.value;
      if (sortSel) pf.sort = sortSel.value;
      if (scanChk) pf.scan = Boolean(scanChk.checked);
    };

    const applyLocalOrServer = () => {
      syncToolbarInputsToState();
      syncPortfolioFilterBadge();
      if (canFilterLocally() && !pf.scan) {
        renderPortfolioResults();
        applyBusyState(true);
        requestNotifySize();
      } else {
        runPortfolioQuery(false);
      }
    };

    const debouncedSearch = debounce(() => {
      if (canFilterLocally()) {
        renderPortfolioResults();
        applyBusyState(true);
        requestNotifySize();
      } else {
        runPortfolioQuery(false);
      }
    }, 180);

    if (searchEl) {
      searchEl.addEventListener("input", () => {
        pf.search = searchEl.value;
        debouncedSearch();
      });
      searchEl.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter") {
          debouncedSearch.cancel();
          pf.search = searchEl.value;
          applyLocalOrServer();
        }
      });
    }

    const closeFilterMenuAndQuery = () => {
      if (filtersMenu && filtersMenu.open) filtersMenu.open = false;
      applyLocalOrServer();
    };

    if (applyBtn) applyBtn.addEventListener("click", closeFilterMenuAndQuery);
    if (clearBtn) {
      clearBtn.addEventListener("click", () => {
        pf.cve = "";
        pf.pkg = "";
        pf.denyLicense = "";
        if (cveEl) cveEl.value = "";
        if (pkgEl) pkgEl.value = "";
        if (licEl) licEl.value = "";
        syncPortfolioFilterBadge();
        closeFilterMenuAndQuery();
      });
    }

    for (const [inp, fieldKey] of [[cveEl, "cve"], [pkgEl, "pkg"], [licEl, "denyLicense"]]) {
      if (!inp) continue;
      inp.addEventListener("input", () => {
        pf[fieldKey] = inp.value;
        syncPortfolioFilterBadge();
      });
      inp.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter") {
          ev.preventDefault();
          closeFilterMenuAndQuery();
        }
      });
    }

    if (sortSel) {
      sortSel.addEventListener("change", () => {
        pf.sort = sortSel.value;
        if (canFilterLocally()) {
          renderPortfolioResults();
          applyBusyState(true);
          requestNotifySize();
        } else {
          runPortfolioQuery(false);
        }
      });
    }
    if (scanChk) {
      scanChk.addEventListener("change", () => {
        pf.scan = Boolean(scanChk.checked);
      });
    }
    if (runBtn) runBtn.addEventListener("click", () => runPortfolioQuery(false));
    if (chartToggleBtn) {
      chartToggleBtn.addEventListener("click", () => {
        pf.hideChart = !pf.hideChart;
        renderPortfolioResults();
        applyBusyState(true);
        requestNotifySize();
      });
    }
    if (dsseBtn) dsseBtn.addEventListener("click", () => runPortfolioQuery(true));
  }

  function wirePortfolioResultDelegation(containerEl) {
    if (!containerEl || containerEl.dataset.portDelegated === "1") return;
    containerEl.dataset.portDelegated = "1";

    const showDotTooltip = (dot) => {
      const tip = dot && dot.getAttribute("data-tip");
      const wrap = dot && dot.closest(".scatter-wrap");
      const tipEl = wrap && wrap.querySelector("#port-scatter-tooltip");
      const circle = dot && dot.querySelector("circle");
      if (!tip || !wrap || !tipEl || !circle) return;
      const wRect = wrap.getBoundingClientRect();
      const cRect = circle.getBoundingClientRect();
      const cx = (cRect.left + cRect.width / 2) - wRect.left;
      const cy = cRect.top - wRect.top;
      tipEl.textContent = tip;
      tipEl.classList.remove("hidden");
      const clampedX = Math.max(60, Math.min(Math.max(60, wRect.width - 60), cx));
      tipEl.style.left = Math.round(clampedX) + "px";
      tipEl.style.top = Math.round(Math.max(24, cy)) + "px";
    };

    const hideDotTooltip = () => {
      const tipEl = containerEl.querySelector("#port-scatter-tooltip");
      if (tipEl) tipEl.classList.add("hidden");
    };

    containerEl.addEventListener("mouseover", (ev) => {
      const dot = ev.target && ev.target.closest ? ev.target.closest(".port-scatter-dot") : null;
      if (dot) {
        showDotTooltip(dot);
        return;
      }
      const legPill = ev.target && ev.target.closest ? ev.target.closest(".port-scatter-legend-pill") : null;
      if (legPill) {
        const idx = legPill.getAttribute("data-idx");
        const matchingDot = idx != null ? containerEl.querySelector(".port-scatter-dot[data-idx='" + cssEsc(idx) + "']") : null;
        if (matchingDot) showDotTooltip(matchingDot);
      }
    });
    containerEl.addEventListener("mouseout", (ev) => {
      const dot = ev.target && ev.target.closest ? ev.target.closest(".port-scatter-dot, .port-scatter-legend-pill") : null;
      if (!dot) return;
      const rel = ev.relatedTarget;
      if (!rel || !dot.contains(rel)) hideDotTooltip();
    });
    containerEl.addEventListener("focusin", (ev) => {
      const dot = ev.target && ev.target.closest ? ev.target.closest(".port-scatter-dot") : null;
      if (dot) showDotTooltip(dot);
    });
    containerEl.addEventListener("focusout", (ev) => {
      const dot = ev.target && ev.target.closest ? ev.target.closest(".port-scatter-dot") : null;
      if (dot) hideDotTooltip();
    });

    const debouncedSbomSearch = debounce(() => {
      renderPortfolioSbomLicensePanel(state.tabData.portfolio);
      applyBusyState(true);
      requestNotifySize();
    }, 120);

    containerEl.addEventListener("input", (ev) => {
      if (ev.target && ev.target.id === "port-sbom-search") {
        state.portfolioFilter.sbomSearch = ev.target.value;
        debouncedSbomSearch();
      }
    });

    containerEl.addEventListener("change", (ev) => {
      if (ev.target && ev.target.id === "port-cold-scan-chk") {
        state.portfolioFilter.scan = Boolean(ev.target.checked);
      }
    });

    const handleAction = async (ev) => {
      const sortBtn = ev.target.closest("th [data-sort-key], th [data-sort], .th-sort-btn");
      if (sortBtn) {
        const nextKey = sortBtn.getAttribute("data-sort-key") || sortBtn.getAttribute("data-sort") || "";
        if (nextKey) {
          const pf = state.portfolioFilter;
          const d = state.tabData.portfolio;
          const cur = parsePortfolioSortObj(pf.sort);
          const defaultDir = (nextKey === "name" || nextKey === "asvs") ? "asc" : "desc";
          const nextObj = toggleSortState({ key: cur.key, dir: cur.dir }, nextKey, defaultDir);
          let nextSort = nextObj.key + "_" + nextObj.dir;
          const serverPagedOrFiltered = Boolean(d && (isPortfolioDataTruncated(d) || d._serverFiltered));
          let localOnlyGateSort = false;
          if (serverPagedOrFiltered && state.hostCapabilities && state.hostCapabilities.serverTools) {
            if (nextKey === "gate") {
              localOnlyGateSort = true;
              showToast("Server-side Gate sort is not supported by appsec_portfolio; sorting currently loaded repositories by Gate.", "info");
            } else {
              const srvSort = toServerPortfolioSort(nextSort);
              if (srvSort !== nextSort) {
                if (pf.sort === srvSort) {
                  showToast("Truncated portfolio supports '" + srvSort + "' server order; load all repositories to reverse sort.", "info");
                  return;
                }
                nextSort = srvSort;
              }
            }
          }
          pf.sort = nextSort;
          const sortSel = document.getElementById("port-sort");
          if (sortSel) {
            const dispObj = parsePortfolioSortObj(pf.sort);
            if (!sortSel.querySelector("option[value='" + cssEsc(pf.sort) + "']")) {
              sortSel.innerHTML += "<option value='" + esc(pf.sort) + "'>" + esc((dispObj.key || nextKey).toUpperCase() + (dispObj.dir === "asc" ? " \u2191" : " \u2193")) + "</option>";
            }
            sortSel.value = pf.sort;
          }
          if ((d && !serverPagedOrFiltered) || localOnlyGateSort) {
            renderPortfolioResults();
            applyBusyState(true);
            requestNotifySize();
          } else {
            runPortfolioQuery(false);
          }
        }
        return;
      }

      if (ev.target.closest("#port-sbom-clear-btn")) {
        debouncedSbomSearch.cancel();
        state.portfolioFilter.sbomSearch = "";
        renderPortfolioSbomLicensePanel(state.tabData.portfolio);
        applyBusyState(true);
        requestNotifySize();
        return;
      }

      const sbomTabBtn = ev.target.closest(".port-sbom-tab-btn");
      if (sbomTabBtn) {
        state.portfolioFilter.sbomTab = sbomTabBtn.getAttribute("data-sbom-tab") || "all";
        renderPortfolioSbomLicensePanel(state.tabData.portfolio);
        applyBusyState(true);
        requestNotifySize();
        return;
      }

      const sbomRepoBtn = ev.target.closest(".port-sbom-repo-btn");
      if (sbomRepoBtn) {
        const proj = sbomRepoBtn.getAttribute("data-proj") || "";
        const rowSd = sbomRepoBtn.getAttribute("data-state-dir") || "";
        const rName = sbomRepoBtn.getAttribute("data-repo-name") || "";
        if (proj) {
          loadProjectInOverview(proj, rowSd);
        } else if (rName) {
          state.portfolioFilter.search = rName;
          const sInp = document.getElementById("port-search");
          if (sInp) sInp.value = rName;
          const d = state.tabData.portfolio;
          if (d && !isPortfolioDataTruncated(d) && !d._serverFiltered) {
            renderPortfolioResults();
            applyBusyState(true);
            requestNotifySize();
          } else if (state.hostCapabilities && state.hostCapabilities.serverTools) {
            runPortfolioQuery(false);
          } else {
            renderPortfolioResults();
            applyBusyState(true);
            requestNotifySize();
          }
        }
        return;
      }

      const sbomFilterBtn = ev.target.closest(".port-sbom-filter-btn, .port-sbom-cve-btn, .port-sbom-lic-btn");
      if (sbomFilterBtn) {
        const pf = state.portfolioFilter;
        const pkg = sbomFilterBtn.getAttribute("data-pkg") || "";
        const cve = sbomFilterBtn.getAttribute("data-cve") || "";
        const lic = sbomFilterBtn.getAttribute("data-lic") || "";
        const qVal = sbomFilterBtn.getAttribute("data-query") || "";
        if (pkg) {
          pf.pkg = pkg;
          const pInp = document.getElementById("port-package");
          if (pInp) pInp.value = pkg;
        } else if (cve) {
          pf.cve = cve;
          const cInp = document.getElementById("port-cve");
          if (cInp) cInp.value = cve;
        } else if (lic) {
          pf.denyLicense = lic;
          const lInp = document.getElementById("port-license");
          if (lInp) lInp.value = lic;
        } else if (qVal) {
          pf.search = qVal;
          const sInp = document.getElementById("port-search");
          if (sInp) sInp.value = qVal;
        }
        syncPortfolioFilterBadge();
        const d = state.tabData.portfolio;
        const loadedProjs = (d && Array.isArray(d.projects)) ? d.projects : [];
        const hasEmbeddedForFilter = loadedProjs.some((p) => {
          if (!p || typeof p !== "object") return false;
          if (pkg) return extractProjectPackages(p).length > 0;
          if (cve) return extractProjectCves(p).length > 0;
          if (lic) return extractProjectLicenses(p).length > 0;
          return true;
        });
        const useLocal = Boolean(
          d && !isPortfolioDataTruncated(d) && !d._serverFiltered &&
          (hasEmbeddedForFilter || !(state.hostCapabilities && state.hostCapabilities.serverTools))
        );
        if (useLocal) {
          renderPortfolioResults();
          applyBusyState(true);
          requestNotifySize();
        } else {
          runPortfolioQuery(false);
        }
        return;
      }

      if (ev.target.closest("#port-cold-run-btn")) {
        const chk = document.getElementById("port-cold-scan-chk");
        runPortfolioQuery(false, chk ? Boolean(chk.checked) : state.portfolioFilter.scan);
        return;
      }

      if (ev.target.closest("#port-load-more-btn")) {
        loadMorePortfolioProjects();
        return;
      }

      const scanWsBtn = ev.target.closest("#port-scan-ws-btn");
      if (scanWsBtn) {
        const proj = resolvePortfolioProjectInput();
        if (!proj) {
          showBanner("Enter a target project directory path first.", "warning");
          const projInp = document.getElementById("project-input");
          if (projInp && typeof projInp.focus === "function") projInp.focus();
          return;
        }
        const sd = resolveSafeRowStateDir(proj, "");
        if (!sd && (!state.projectPath || proj !== state.projectPath)) state.stateDir = "";
        runProjectTool("appsec_scan", proj, sd);
        return;
      }

      const badgeJump = ev.target.closest(".port-badge-jump");
      if (badgeJump) {
        ev.stopPropagation();
        const proj = badgeJump.getAttribute("data-proj") || "";
        const rowSd = badgeJump.getAttribute("data-state-dir") || "";
        const triage = badgeJump.getAttribute("data-triage") || "all";
        const q = badgeJump.getAttribute("data-search") || "";
        const safeSd = resolveSafeRowStateDir(proj, rowSd);
        const jumpEpoch = state.contextEpoch || 0;
        if (proj && (proj !== state.projectPath || !state.tabData.scan) && state.hostCapabilities && state.hostCapabilities.serverTools) {
          if (!safeSd && (!state.projectPath || proj !== state.projectPath)) state.stateDir = "";
          const scanRes = await runProjectTool("appsec_scan", proj, safeSd);
          if ((state.projectPath || "") !== proj || !scanRes || scanRes.isError) return;
        } else if (proj && proj !== state.projectPath) {
          syncProjectContext(proj, safeSd);
        }
        if (!proj && jumpEpoch !== (state.contextEpoch || 0)) return;
        await jumpToFinding(null, q, { triage });
        return;
      }

      const gateBtn = ev.target.closest(".port-row-gate, .port-gate-badge");
      if (gateBtn) {
        ev.stopPropagation();
        const proj = gateBtn.getAttribute("data-proj") || "";
        const rowSd = gateBtn.getAttribute("data-state-dir") || "";
        const safeSd = resolveSafeRowStateDir(proj, rowSd);
        if (!safeSd && (!state.projectPath || proj !== state.projectPath)) state.stateDir = "";
        closeOpenMenus(null);
        runProjectTool("appsec_gate", proj, safeSd);
        return;
      }

      const scanBtn = ev.target.closest(".port-row-scan");
      if (scanBtn) {
        const proj = scanBtn.getAttribute("data-proj") || "";
        const rowSd = scanBtn.getAttribute("data-state-dir") || "";
        const safeSd = resolveSafeRowStateDir(proj, rowSd);
        if (!safeSd && (!state.projectPath || proj !== state.projectPath)) state.stateDir = "";
        closeOpenMenus(null);
        runProjectTool("appsec_scan", proj, safeSd);
        return;
      }

      const ovBtn = ev.target.closest(".port-row-overview");
      if (ovBtn) {
        const proj = ovBtn.getAttribute("data-proj") || "";
        const rowSd = ovBtn.getAttribute("data-state-dir") || "";
        closeOpenMenus(null);
        loadProjectInOverview(proj, rowSd);
        return;
      }

      const dot = ev.target.closest(".port-scatter-dot, .port-scatter-legend-pill");
      if (dot) {
        const clusterId = dot.getAttribute("data-cluster-id");
        if (clusterId) {
          const legs = containerEl.querySelectorAll(".cluster-legend");
          for (const lg of legs) lg.classList.remove("selected-row");
          const targetLeg = containerEl.querySelector(".cluster-legend[data-cluster-id='" + cssEsc(clusterId) + "']");
          if (targetLeg) {
            targetLeg.classList.add("selected-row");
            if (typeof targetLeg.scrollIntoView === "function") targetLeg.scrollIntoView({ block: "nearest" });
            const firstPill = targetLeg.querySelector(".port-scatter-legend-pill");
            if (firstPill && typeof firstPill.focus === "function") {
              try { firstPill.focus({ preventScroll: true }); } catch (_) {}
            }
          }
          return;
        }
        const proj = dot.getAttribute("data-proj") || "";
        const rowSd = dot.getAttribute("data-state-dir") || "";
        if (proj) loadProjectInOverview(proj, rowSd);
        return;
      }

      const row = ev.target.closest("tr.port-project-row");
      if (row && !shouldIgnoreRowClick(ev)) {
        const proj = row.getAttribute("data-proj") || "";
        const rowSd = row.getAttribute("data-state-dir") || "";
        loadProjectInOverview(proj, rowSd);
      }
    };

    containerEl.addEventListener("click", handleAction);
    containerEl.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" && ev.target && ev.target.id === "port-sbom-search") {
        debouncedSbomSearch.cancel();
        state.portfolioFilter.sbomSearch = ev.target.value;
        renderPortfolioSbomLicensePanel(state.tabData.portfolio);
        applyBusyState(true);
        requestNotifySize();
        return;
      }
      if (ev.key !== "Enter" && ev.key !== " ") return;
      const target = ev.target && ev.target.closest ? ev.target.closest(".port-scatter-dot, tr.port-project-row") : null;
      if (!target || ev.target !== target) return;
      ev.preventDefault();
      handleAction(ev);
    });
  }

  function renderPortfolioColdStartCard(msgText) {
    const canTools = Boolean(state.hostCapabilities && state.hostCapabilities.serverTools);
    const checkedAttr = state.portfolioFilter && state.portfolioFilter.scan ? " checked" : "";
    const actionsHtml = canTools
      ? "<div class='actions-row mt-8'>" +
          "<button type='button' id='port-cold-run-btn' class='cta busy-lock'>Run Portfolio</button>" +
          "<button type='button' id='port-scan-ws-btn' class='busy-lock'>Scan Current Repo</button>" +
          "<label class='inline-check text-xs' title='Force headless scan of passed projects before rollup'>" +
            "<input type='checkbox' id='port-cold-scan-chk' class='busy-lock'" + checkedAttr + " /> <span>Scan repos (<code>scan: true</code>)</span>" +
          "</label>" +
        "</div>"
      : "<div class='muted text-xs mt-6'>Trigger a portfolio rollup or repository scan from your MCP host to populate multi-repo posture metrics.</div>";
    return "<div class='card'>" +
      "<div class='card-title'><span>Multi-Repository Security Portfolio</span></div>" +
      "<div class='muted'>" + esc(msgText) + "</div>" +
      actionsHtml +
    "</div>";
  }

  function renderPortfolioResults() {
    const tabEl = document.getElementById("tab-portfolio");
    const analyticsEl = document.getElementById("port-analytics");
    const resultsEl = document.getElementById("port-results");
    const data = state.tabData.portfolio;
    if (!resultsEl || !data) return;
    wirePortfolioResultDelegation(tabEl || resultsEl);
    const focusRoot = tabEl || resultsEl;
    const snap = typeof captureFocusAndScroll === "function" ? captureFocusAndScroll(focusRoot) : null;

    const pf = state.portfolioFilter;
    const projects = Array.isArray(data.projects) ? data.projects.filter((p) => p && typeof p === "object") : [];
    const activeProj = resolvePortfolioProjectInput();

    const syncChartToggleBtn = (hasAnyChartSource) => {
      const chartBtn = document.getElementById("port-chart-toggle-btn");
      if (!chartBtn) return;
      chartBtn.classList.toggle("hidden", !hasAnyChartSource);
      chartBtn.textContent = pf.hideChart ? "Show Chart" : "Hide Chart";
      chartBtn.setAttribute("aria-pressed", pf.hideChart ? "true" : "false");
    };

    if (data.needs_project_selection && !projects.length) {
      if (analyticsEl) analyticsEl.innerHTML = "";
      syncChartToggleBtn(false);
      const msg = data.engine_ready === false
        ? "Select or enter a target repository path (infra-engine will be provisioned on first scan)."
        : "Enter a target repository path and run Portfolio or Scan Current Repo to initialize posture tracking.";
      resultsEl.innerHTML = renderPortfolioColdStartCard(msg);
      renderPortfolioSbomLicensePanel(data);
      return;
    }

    if (!projects.length) {
      if (analyticsEl) analyticsEl.innerHTML = "";
      syncChartToggleBtn(false);
      resultsEl.innerHTML = renderPortfolioColdStartCard("Portfolio ready (0 projects scanned yet). Run Portfolio or Scan Current Repo to populate posture metrics.");
      renderPortfolioSbomLicensePanel(data);
      return;
    }

    const needle = pf.search.trim().toLowerCase();
    const cveNeedle = pf.cve.trim().toLowerCase();
    const pkgNeedle = pf.pkg.trim().toLowerCase();
    const denyLicTokens = pf.denyLicense.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
    const srvApplied = (data && data._serverAppliedFilters) || null;

    const filtered = sortPortfolioRows(projects.filter((p) => {
      const hay = ensureSearchHaystack(p);
      if (needle && !hay.includes(needle)) return false;
      if (cveNeedle) {
        const cves = extractProjectCves(p);
        const srvMatched = Boolean(srvApplied && srvApplied.cve.toLowerCase() === cveNeedle && !cves.length);
        if (!srvMatched && !cves.some((c) => c.includes(cveNeedle))) return false;
      }
      if (pkgNeedle) {
        const pkgs = extractProjectPackages(p);
        const srvMatched = Boolean(srvApplied && srvApplied.pkg.toLowerCase() === pkgNeedle && !pkgs.length);
        if (!srvMatched && !pkgs.some((pk) => pk.includes(pkgNeedle))) return false;
      }
      if (denyLicTokens.length) {
        const lics = extractProjectLicenses(p);
        const srvMatched = Boolean(srvApplied && srvApplied.denyLicense.toLowerCase() === pf.denyLicense.trim().toLowerCase() && !lics.length);
        const hasDenied = lics.some((l) => denyLicTokens.some((tok) => l === tok || l.includes(tok)));
        if (!srvMatched && !hasDenied) return false;
      }
      return true;
    }), pf.sort);

    const rollupHtml = renderComplianceRollupCards(data.compliance_rollup);
    const scatterHtml = !pf.hideChart ? renderPortfolioScatterSvg(filtered) : "";
    const hasChartData = filtered.some((p) => {
      const f = getPortfolioProjectFields(p);
      return f.asvs !== null && f.risk !== null;
    });
    syncChartToggleBtn(hasChartData);
    if (analyticsEl) {
      if (rollupHtml || scatterHtml) {
        const noChartCls = (pf.hideChart || !scatterHtml) ? " no-chart" : "";
        analyticsEl.innerHTML = "<div class='port-analytics-grid" + noChartCls + "'>" + rollupHtml + scatterHtml + "</div>";
      } else {
        analyticsEl.innerHTML = "";
      }
    }

    const totalRepos = data.total_projects != null
      ? Number(data.total_projects)
      : (data.projects_total != null ? Number(data.projects_total) : projects.length);
    const isTruncated = isPortfolioDataTruncated(data);
    const truncBannerHtml = isTruncated
      ? "<div class='banner warning banner-row mb-8'>" +
          "<span>Showing " + esc(projects.length) + " of " + esc(totalRepos) + " repositories (portfolio payload truncated).</span>" +
          (state.hostCapabilities && state.hostCapabilities.serverTools && !data._pageCacheMiss
            ? "<button type='button' id='port-load-more-btn' class='compact primary busy-lock'>Load more</button>"
            : "") +
        "</div>"
      : "";

    const rows = filtered.map((p) => {
      const f = getPortfolioProjectFields(p);
      const scanTarget = p.path || p.project || "";
      const rowSd = p.state_dir || "";
      const menuItems = scanTarget
        ? [
            state.hostCapabilities.serverTools
              ? "<button type='button' role='menuitem' class='port-row-scan busy-lock' data-proj='" + esc(scanTarget) + "' data-state-dir='" + esc(rowSd) + "'>Scan</button>"
              : "",
            state.hostCapabilities.serverTools
              ? "<button type='button' role='menuitem' class='port-row-gate busy-lock' data-proj='" + esc(scanTarget) + "' data-state-dir='" + esc(rowSd) + "'>Gate</button>"
              : "",
            "<button type='button' role='menuitem' class='port-row-overview' data-proj='" + esc(scanTarget) + "' data-state-dir='" + esc(rowSd) + "'>Load in Overview</button>"
          ].filter(Boolean).join("")
        : "";
      const rowMenuHtml = menuItems
        ? "<details class='row-menu menu-dropdown'>" +
            "<summary class='menu-trigger-ghost' aria-haspopup='menu' aria-expanded='false' aria-label='" + esc("Actions for " + f.name) + "'>\u22ef</summary>" +
            "<div class='menu-popover' role='menu'>" + menuItems + "</div>" +
          "</details>"
        : "";

      const asvsNum = f.asvs;
      const asvsBarCls = asvsNum == null ? "" : (asvsNum >= 80 ? "good" : asvsNum >= 40 ? "warn" : "bad");
      const gateCls = gateDecisionClass(f.gate);
      const riskCls = f.riskLevel === "critical" || f.riskLevel === "high" ? "danger" : (f.riskLevel === "medium" ? "warning" : "neutral");
      const extraMeta = [];
      if (f.sla > 0) extraMeta.push("<button type='button' class='pill danger port-badge-jump cursor-pointer' data-proj='" + esc(scanTarget) + "' data-state-dir='" + esc(rowSd) + "' data-triage='sla_breached'>SLA " + esc(f.sla) + "</button>");
      if (f.kev > 0) extraMeta.push("<button type='button' class='pill danger port-badge-jump cursor-pointer' data-proj='" + esc(scanTarget) + "' data-state-dir='" + esc(rowSd) + "' data-triage='kev'>KEV " + esc(f.kev) + "</button>");
      if (Array.isArray(p.cves) && p.cves.length) {
        for (const cveId of p.cves.slice(0, 2)) {
          extraMeta.push("<button type='button' class='pill neutral port-badge-jump cursor-pointer' data-proj='" + esc(scanTarget) + "' data-state-dir='" + esc(rowSd) + "' data-search='" + esc(cveId) + "'>" + esc(cveId) + "</button>");
        }
        if (p.cves.length > 2) extraMeta.push("<span class='muted mono text-xs'>+" + esc(p.cves.length - 2) + "</span>");
      }

      const rowAttrs = scanTarget
        ? " class='clickable-row port-project-row" + (rowMenuHtml ? " has-row-menu" : "") + "' tabindex='0' data-proj='" + esc(scanTarget) + "' data-state-dir='" + esc(rowSd) + "'"
        : "";

      const gateHtml = f.gate
        ? (gateCls === "danger" && scanTarget && state.hostCapabilities.serverTools
            ? "<button type='button' class='pill " + gateCls + " port-gate-badge busy-lock cursor-pointer' data-proj='" + esc(scanTarget) + "' data-state-dir='" + esc(rowSd) + "' title='Run appsec_gate to inspect blockers'>" + esc(f.gate.replace(/_/g, " ")) + "</button>"
            : "<span class='pill " + gateCls + "'>" + esc(f.gate.replace(/_/g, " ")) + "</span>")
        : "-";

      return "<tr" + rowAttrs + ">" +
        "<td data-label='Project'><div class='fw-600'>" + esc(f.name) + "</div>" +
          (f.path && f.path !== f.name ? "<div class='mono muted'>" + esc(f.path) + "</div>" : "") +
          (extraMeta.length ? "<div class='badge-row'>" + extraMeta.join("") + "</div>" : "") +
        "</td>" +
        "<td class='tabular' data-label='Open'>" + esc(f.open != null ? f.open : "-") + "</td>" +
        "<td data-label='Risk'>" + (f.risk != null ? "<span class='pill " + riskCls + " tabular port-risk-pill'>" + (f.riskLevel ? esc(f.riskLevel.toUpperCase()) + " \u00b7 " : "") + esc(f.risk) + "</span>" : "-") + "</td>" +
        "<td data-label='ASVS'>" + (asvsNum != null
          ? "<div class='tabular fw-600'>" + esc(asvsNum.toFixed(1) + "%") + "</div>" +
            renderProgressBarSvg(asvsNum, asvsNum.toFixed(1) + "% ASVS readiness", asvsBarCls)
          : "-") + "</td>" +
        "<td data-label='Gate'>" + gateHtml + "</td>" +
        "<td class='row-menu-cell'>" + rowMenuHtml + "</td>" +
      "</tr>";
    }).join("");

    const singleScanHint = (projects.length === 1 && !state.tabData.scan && state.hostCapabilities.serverTools && activeProj)
      ? "<div class='banner info banner-row mt-8'><span>No active workspace scan loaded yet.</span><button type='button' id='port-scan-ws-btn' class='cta busy-lock'>Scan Current Repo</button></div>"
      : "";

    const sortObj = parsePortfolioSortObj(pf.sort);
    const headHtml = "<thead><tr>" +
      renderSortTh("Project", "name", sortObj) +
      renderSortTh("Open", "open", sortObj, "port-col-open") +
      renderSortTh("Risk", "risk", sortObj, "port-col-risk") +
      renderSortTh("ASVS", "asvs", sortObj, "port-col-asvs") +
      renderSortTh("Gate", "gate", sortObj, "port-col-gate") +
      "<th scope='col' class='row-menu-cell' aria-label='Actions'></th>" +
    "</tr></thead>";

    resultsEl.innerHTML = truncBannerHtml + (filtered.length
      ? "<div class='table-wrap'><table class='portfolio-table' aria-label='Portfolio Repositories'>" + headHtml + "<tbody>" + rows + "</tbody></table></div>" + singleScanHint
      : "<div class='card muted'>No repositories match the current portfolio filters.</div>");
    renderPortfolioSbomLicensePanel(data);
    if (typeof restoreFocusAndScroll === "function") restoreFocusAndScroll(focusRoot, snap);
  }

  function renderPortfolio() {
    const el = document.getElementById("tab-portfolio");
    if (!el) return;
    wirePortfolioResultDelegation(el);
    const data = state.tabData.portfolio;
    if (!data) {
      if (state.isToolRunning) {
        el.innerHTML = "<div class='grid-5'>" + [1, 2, 3, 4, 5].map(() => "<div class='card'><div class='skeleton-row sk-w-60'></div><div class='skeleton-row sk-w-40 sk-h-20'></div></div>").join("") + "</div>" + renderSkeletonCard(5);
        return;
      }
      el.innerHTML = renderPortfolioColdStartCard("Aggregate multi-repo AppSec posture, SBOM/CVE exposure, compliance readiness, and DSSE sign-off.");
      return;
    }

    if (!el.querySelector("#port-toolbar")) {
      el.innerHTML =
        "<div id='port-summary'></div>" +
        "<div id='port-analytics'></div>" +
        "<div id='port-toolbar' class='toolbar hidden'>" +
          "<label for='port-search' class='sr-only'>Search portfolio</label>" +
          "<input id='port-search' type='text' class='toolbar-input-grow' placeholder='Filter projects...' />" +
          "<details id='port-filters-menu' class='menu-dropdown'>" +
            "<summary class='menu-trigger' aria-haspopup='dialog' aria-expanded='false'>Filters <span id='port-filter-badge' class='tab-count hidden'></span> \u25be</summary>" +
            "<div class='menu-popover filter-popover' role='dialog' aria-label='Portfolio Filters'>" +
              "<div class='popover-header'>" +
                "<span>Portfolio Filters</span>" +
                "<button type='button' class='popover-close-btn' aria-label='Close Portfolio Filters'>&times;</button>" +
              "</div>" +
              "<label for='port-cve' class='popover-field-label'>CVE</label>" +
              "<input id='port-cve' type='text' placeholder='CVE-...' />" +
              "<label for='port-package' class='popover-field-label'>Package / PURL</label>" +
              "<input id='port-package' type='text' placeholder='Package/PURL...' />" +
              "<label for='port-license' class='popover-field-label'>Deny License</label>" +
              "<input id='port-license' type='text' placeholder='Deny license (GPL-3.0)' />" +
              "<div class='actions-row justify-end mt-6'>" +
                "<button type='button' id='port-filters-clear-btn' class='busy-lock'>Clear</button>" +
                "<button type='button' id='port-apply-btn' class='primary busy-lock'>Apply</button>" +
              "</div>" +
            "</div>" +
          "</details>" +
          "<label for='port-sort' class='sr-only'>Sort portfolio</label>" +
          selectWrapHtml("port-sort", "class='busy-lock' aria-label='Sort portfolio'",
            "<option value='risk_desc'>Risk \u2193</option>" +
            "<option value='open_desc'>Open \u2193</option>" +
            "<option value='asvs_asc'>ASVS \u2191</option>" +
            "<option value='name_asc'>Name \u2191</option>" +
            "<option value='sla_desc'>SLA \u2193</option>" +
            "<option value='kev_desc'>KEV \u2193</option>"
          ) +
          "<label class='inline-check text-xs' title='Force headless scan of passed repositories before rollup'><input type='checkbox' id='port-scan-chk' class='busy-lock' /> <span>Scan</span></label>" +
          "<button type='button' id='port-run-btn' class='compact busy-lock hidden'>Run</button>" +
          "<button type='button' id='port-chart-toggle-btn' class='hidden' aria-pressed='false'>Hide Chart</button>" +
          "<button type='button' id='port-dsse-btn' class='busy-lock hidden'>DSSE Sign-Off</button>" +
          "<span id='port-freshness'></span>" +
        "</div>" +
        "<div id='port-results'></div>" +
        "<div id='port-sbom-panel'></div>" +
        "<div id='port-signoff'></div>";
      wirePortfolioToolbar();
    }

    const pf = state.portfolioFilter;
    const projects = Array.isArray(data.projects) ? data.projects.filter((p) => p && typeof p === "object") : [];
    const toolbarEl = document.getElementById("port-toolbar");
    if (toolbarEl) toolbarEl.classList.toggle("hidden", projects.length === 0);

    const syncInp = (id, val) => {
      const inp = document.getElementById(id);
      if (inp && document.activeElement !== inp && inp.value !== val) inp.value = val;
    };
    syncInp("port-search", pf.search);
    syncInp("port-cve", pf.cve);
    syncInp("port-package", pf.pkg);
    syncInp("port-license", pf.denyLicense);
    const sortSel = document.getElementById("port-sort");
    if (sortSel) {
      if (pf.sort && !sortSel.querySelector("option[value='" + cssEsc(pf.sort) + "']")) {
        sortSel.innerHTML += "<option value='" + esc(pf.sort) + "'>" + esc(pf.sort.replace(/_/g, " ")) + "</option>";
      }
      if (sortSel.value !== pf.sort) sortSel.value = pf.sort;
    }
    const scanChk = document.getElementById("port-scan-chk");
    if (scanChk) scanChk.checked = Boolean(pf.scan);
    const scanChkLbl = scanChk ? scanChk.closest("label") : null;
    if (scanChkLbl) scanChkLbl.classList.toggle("hidden", !state.hostCapabilities.serverTools);
    const runBtn = document.getElementById("port-run-btn");
    if (runBtn) runBtn.classList.toggle("hidden", !state.hostCapabilities.serverTools);
    const dsseBtn = document.getElementById("port-dsse-btn");
    if (dsseBtn) dsseBtn.classList.toggle("hidden", !state.hostCapabilities.serverTools);
    const portFresh = document.getElementById("port-freshness");
    if (portFresh) portFresh.innerHTML = renderFreshnessHtml("portfolio", "appsec_portfolio");
    syncPortfolioFilterBadge();

    const summaryEl = document.getElementById("port-summary");
    const signoffEl = document.getElementById("port-signoff");
    if (summaryEl) {
      if (!projects.length) {
        summaryEl.innerHTML = "";
      } else {
        let aggOpen = 0;
        let aggBlocked = 0;
        let aggSla = 0;
        let aggKev = 0;
        let asvsSum = 0;
        let asvsCount = 0;
        for (const p of projects) {
          const f = getPortfolioProjectFields(p);
          aggOpen += f.open !== null ? f.open : 0;
          if (gateDecisionClass(f.gate) === "danger") aggBlocked++;
          aggSla += f.sla !== null ? f.sla : 0;
          aggKev += f.kev !== null ? f.kev : 0;
          if (f.asvs !== null) { asvsSum += f.asvs; asvsCount++; }
        }

        const isTruncated = isPortfolioDataTruncated(data);
        const totalRepos = portNumOrNull(data.total_projects) ?? portNumOrNull(data.projects_total) ?? projects.length;
        const srvOpen = portNumOrNull(data.open_findings_unique) ?? portNumOrNull(data.open_findings_raw);
        const totalOpen = srvOpen !== null ? srvOpen : aggOpen;
        const openFromSlice = isTruncated && srvOpen === null;
        const srvAsvs = portNumOrNull(data.owasp_avg_readiness_pct);
        const avgAsvs = srvAsvs !== null ? srvAsvs : (asvsCount > 0 ? asvsSum / asvsCount : null);
        const asvsFromSlice = isTruncated && srvAsvs === null && avgAsvs !== null;
        const srvBlocked = portNumOrNull(data.gate_blocked_projects);
        const blockedGates = srvBlocked !== null ? srvBlocked : aggBlocked;
        const blockedFromSlice = isTruncated && srvBlocked === null;
        const srvSla = portNumOrNull(data.sla_breached_count);
        const slaTot = srvSla !== null ? srvSla : aggSla;
        const srvKev = portNumOrNull(data.kev_open_count);
        const kevTot = srvKev !== null ? srvKev : aggKev;
        const slaKevFromSlice = isTruncated && (srvSla === null || srvKev === null);

        summaryEl.innerHTML = "<div class='grid-5'>" +
          "<div class='card'><div class='card-label'>Repositories</div><div class='card-val'>" + esc(totalRepos) + "</div>" +
            (totalRepos > projects.length ? "<div class='card-sub'>" + esc(projects.length) + " loaded</div>" : "") +
          "</div>" +
          "<div class='card'><div class='card-label'>Open Findings</div><div class='card-val'>" + esc(totalOpen) + "</div>" +
            (openFromSlice ? "<div class='card-sub'>Loaded slice (" + esc(projects.length) + ")</div>" : "") +
          "</div>" +
          "<div class='card'><div class='card-label'>Avg ASVS Readiness</div><div class='card-val'>" + (avgAsvs !== null ? esc(avgAsvs.toFixed(1) + "%") : "\u2014") + "</div>" +
            (asvsFromSlice ? "<div class='card-sub'>Loaded slice (" + esc(asvsCount) + ")</div>" : "") +
          "</div>" +
          "<div class='card'><div class='card-label'>Blocked Gates</div><div class='card-val" + (blockedGates > 0 ? " text-danger" : "") + "'>" + esc(blockedGates) + "</div>" +
            (blockedFromSlice ? "<div class='card-sub'>Loaded slice (" + esc(projects.length) + ")</div>" : "") +
          "</div>" +
          "<div class='card'><div class='card-label'>SLA / KEV</div><div class='card-val'>" + esc(slaTot) + " / " + esc(kevTot) + "</div><div class='card-sub'>Breaches \u00b7 KEV" + (slaKevFromSlice ? " \u00b7 loaded slice" : "") + "</div></div>" +
        "</div>" +
        renderPortfolioSparklineHtml(data);
      }
    }
    if (signoffEl) {
      signoffEl.innerHTML = (projects.length && data.signoff && typeof data.signoff === "object")
        ? "<div class='card mt-8'><div class='card-title'><span>Portfolio DSSE Sign-Off</span><span class='pill success'>Signed</span></div>" +
            "<details><summary class='muted cursor-pointer'>Inspect portfolio attestation</summary>" +
            "<pre class='diff plain-pre mt-6'>" + esc(JSON.stringify(data.signoff, null, 2)) + "</pre></details></div>"
        : "";
    }

    renderPortfolioResults();
  }

  function resolvePortfolioTargets() {
    if (Array.isArray(state.portfolioTargets) && state.portfolioTargets.length) {
      return state.portfolioTargets.slice();
    }
    if (Array.isArray(state.toolInput.projects) && state.toolInput.projects.length) {
      return state.toolInput.projects.slice();
    }
    if (state.portfolioProjects.length) {
      return state.portfolioProjects.slice();
    }
    if (state.projectPath) return [state.projectPath];
    return [];
  }
