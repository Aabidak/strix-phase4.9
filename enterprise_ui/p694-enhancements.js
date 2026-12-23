/**
 * Hybrid STRIX Phase 6.9.4 — Lazy-Loaded Advanced Visual Intelligence Enhancements.
 * Loaded on-demand via CSP-compliant dynamic script loader (0 bytes added to cold boot).
 * Covers:
 *   - DEBT-694-01: Architecture Explorer Semantic Zoom LOD, Static vs Observed Legend & Accessible Table Companion
 *   - DEBT-694-02: Knowledge Base Constellation/Honeycomb, Non-Overlapping Legend, 16-DB Inventory & Virtualized Skills Table (DISC-03)
 *   - Section 14 : Model Router Real Telemetry ECharts (Slot States, Provider Health, Latency/Tokens/Cache, Offline Fallback)
 *   - DEBT-694-05: Governance 7-Framework Mapping, Tech vs Business Risk, RBAC Matrix, Key Custody & Dual Audit Ledgers (DISC-05)
 *   - Section 16 : System Resources Host vs STRIX Process, Anon/File/Cgroup Cache Breakdown, DB Footprint & Cache Occupancy
 *   - Section 17 : Historical Activity Timeline with Category Chips, Duration, Source Attribution & Bounded Pagination
 */
(function (global) {
  "use strict";

  const _activeCharts = [];
  const _activeTables = [];
  const _themeUnsubs = [];
  const _resizeObs = [];
  let _archMountHandler = null;

  function _disposeCharts() {
    while (_activeCharts.length) {
      const ch = _activeCharts.pop();
      try { if (ch && !ch.isDisposed()) ch.dispose(); } catch (_) {}
    }
    while (_activeTables.length) {
      const t = _activeTables.pop();
      try { if (t && typeof t.destroy === "function") t.destroy(); } catch (_) {}
    }
    while (_themeUnsubs.length) {
      const u = _themeUnsubs.pop();
      try { if (typeof u === "function") u(); } catch (_) {}
    }
    while (_resizeObs.length) {
      const ro = _resizeObs.pop();
      try { if (ro && typeof ro.disconnect === "function") ro.disconnect(); } catch (_) {}
    }
    if (_archMountHandler) {
      try { document.removeEventListener("strix:vb-mounted", _archMountHandler); } catch (_) {}
      _archMountHandler = null;
    }
  }

  function _regTable(tbl) {
    if (tbl && typeof tbl.destroy === "function") _activeTables.push(tbl);
    return tbl;
  }

  function _esc(v) {
    return String(v == null ? "" : v)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }

  function _red(v) {
    const s = String(v == null ? "" : v);
    return (global.StrixRedaction && global.StrixRedaction.redact) ? global.StrixRedaction.redact(s) : s;
  }

  function _cssVar(name, fb) {
    try {
      const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
      return v || fb;
    } catch (_) { return fb; }
  }

  function _isAbortErr(err) {
    return Boolean(err && (err.name === "AbortError" || err.code === 20 || /aborted/i.test(String(err.message || ""))));
  }

  function _nonAbort(fallback) {
    return (err) => {
      if (_isAbortErr(err)) throw err;
      return typeof fallback === "function" ? fallback(err) : fallback;
    };
  }

  function _isStaleCtx(ctx) {
    return Boolean(ctx && ctx.renderToken !== undefined && ctx.state && ctx.renderToken !== ctx.state.renderToken);
  }

  async function _apiGet(url, signal) {
    const hdrs = (global.StrixAuth && global.StrixAuth.buildHeaders) ? global.StrixAuth.buildHeaders({}, false) : {};
    const fetchOpts = { headers: hdrs };
    if (signal) fetchOpts.signal = signal;
    const r = await fetch(url, fetchOpts);
    if (!r.ok) {
      let msg = `HTTP ${r.status}`;
      try { const j = await r.json(); if (j && j.detail) msg = String(j.detail); } catch (_) {}
      throw new Error(msg);
    }
    return r.json();
  }

  function _initChart(el, optionOrFn) {
    if (!el || !global.echarts) return null;
    try {
      const existing = global.echarts.getInstanceByDom(el);
      if (existing) existing.dispose();
      const ch = global.echarts.init(el, null, { renderer: "canvas" });
      const applyOpt = () => {
        if (ch.isDisposed()) return;
        const opt = typeof optionOrFn === "function" ? optionOrFn() : optionOrFn;
        if (opt) ch.setOption(opt, true);
      };
      applyOpt();
      _activeCharts.push(ch);
      if (typeof optionOrFn === "function" && global.StrixThemeEngine && typeof global.StrixThemeEngine.onChange === "function") {
        const unsub = global.StrixThemeEngine.onChange(() => {
          setTimeout(() => { try { applyOpt(); } catch (_) {} }, 16);
        });
        if (typeof unsub === "function") _themeUnsubs.push(unsub);
      }
      if (typeof ResizeObserver === "function") {
        const ro = new ResizeObserver(() => {
          try { if (!ch.isDisposed()) ch.resize(); } catch (_) {}
        });
        ro.observe(el);
        _resizeObs.push(ro);
      }
      return ch;
    } catch (_) { return null; }
  }

  function _humanPriority(raw) {
    const s = String(raw || "").toUpperCase();
    if (s.includes("VERIFY_FIRST")) return { label: "Verify First (Unverified)", cls: "st-pending" };
    if (s.includes("FALSE_POSITIVE") || s.includes("NONE_")) return { label: "Excluded (False Positive)", cls: "st-rejected" };
    if (s.includes("P1") || s.includes("IMMEDIATE") || s.includes("CRIT")) return { label: "Critical Priority (P1)", cls: "sev-critical" };
    if (s.includes("P2") || s.includes("URGENT") || s.includes("HIGH")) return { label: "High Priority (P2)", cls: "sev-high" };
    if (s.includes("P3") || s.includes("MED") || s.includes("PLANNED") || s.includes("STANDARD")) return { label: "Medium Priority (P3)", cls: "sev-medium" };
    if (s.includes("P4") || s.includes("LOW") || s.includes("ROUTINE")) return { label: "Low Priority (P4)", cls: "sev-low" };
    return { label: "Informational", cls: "sev-info" };
  }

  function _fmtUptime(sec) {
    const s = Math.max(0, Number(sec || 0));
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    return d > 0 ? `${d}d ${h}h ${m}m` : (h > 0 ? `${h}h ${m}m` : `${m}m`);
  }

  // =========================================================================
  // 1. ARCHITECTURE EXPLORER SEMANTIC ZOOM & ACCESSIBLE TABLE COMPANION
  // =========================================================================
  function attachArchitectureExplorerCompanion(container, getCy, getPayload) {
    if (!container || container.querySelector("#p694-arch-bar")) return;
    const studio = container.querySelector("#vb-studio-root") || container;
    const workspace = container.querySelector("#vb-workspace") || container.querySelector("#vb-canvas-stage") || container.querySelector(".vb-canvas-wrap");
    if (!workspace) return;

    const bar = document.createElement("div");
    bar.id = "p694-arch-bar";
    bar.className = "p694-toolbar-strip";
    bar.setAttribute("role", "region");
    bar.setAttribute("aria-label", "Architecture Semantic Zoom and View Controls");
    bar.innerHTML = `
      <div class="p694-strip-left">
        <span class="badge st-info" id="p694-lod-badge">LOD: Standard Cards (1.00x)</span>
        <span class="p694-edge-key"><i class="p694-line-static"></i> Static Architecture</span>
        <span class="p694-edge-key"><i class="p694-line-solid"></i> Observed Runtime</span>
      </div>
      <div class="p694-strip-right" role="group" aria-label="Architecture Presentation Mode">
        <button type="button" class="btn btn-sm btn-primary" data-arch-view="graph">Graph</button>
        <button type="button" class="btn btn-sm" data-arch-view="split">Split</button>
        <button type="button" class="btn btn-sm" data-arch-view="table">Accessible Table</button>
      </div>
    `;
    workspace.parentElement.insertBefore(bar, workspace);

    const tblCard = document.createElement("div");
    tblCard.id = "p694-arch-table-companion";
    tblCard.className = "card p694-mt-3";
    tblCard.style.margin = "12px 16px 16px";
    tblCard.hidden = true;
    tblCard.innerHTML = `
      <div class="card-header">
        <div>
          <h2 class="card-title">Architecture Component Inventory (Accessible Tabular Companion)</h2>
          <p class="card-sub">Full keyboard-navigable component status, availability taxonomy, observed events &amp; source provenance. Click any row to inspect.</p>
        </div>
        <span class="badge st-verified" id="p694-arch-tbl-count">—</span>
      </div>
      <div id="p694-arch-tbl-host"></div>
    `;
    studio.appendChild(tblCard);

    function _healthBadge(h) {
      const u = String(h || "").toUpperCase();
      const cls = (u === "HEALTHY" || u === "OK" || u === "ONLINE") ? "st-verified"
        : (u === "FAILED" || u === "ERROR" || u === "UNAVAILABLE") ? "st-error"
        : (u === "DEGRADED" || u === "CONDITIONAL") ? "st-warning" : "st-info";
      return `<span class="badge ${cls}">${_esc(u)}</span>`;
    }

    function syncTable() {
      const payload = typeof getPayload === "function" ? getPayload() : null;
      const host = document.getElementById("p694-arch-tbl-host");
      if (!payload || !host || !global.StrixDataTable) return;
      const nodes = Array.isArray(payload.nodes) ? payload.nodes : [];
      const cntEl = document.getElementById("p694-arch-tbl-count");
      if (cntEl) cntEl.textContent = `${nodes.length} Components`;
      _regTable(global.StrixDataTable.render(host, {
        columns: [
          { key: "name", label: "Component", sortable: true },
          { key: "group_id", label: "Group", sortable: true },
          { key: "health", label: "Health", sortable: true, render: (r) => _healthBadge(r.health) },
          { key: "availability_state", label: "Availability", sortable: true, render: (r) => `<span class="badge st-muted">${_esc(String(r.availability_state).replace(/_/g, " "))}</span>` },
          { key: "observed_events_count", label: "Observed Events", sortable: true, align: "right", mono: true, render: (r) => Number(r.observed_events_count || 0).toLocaleString() },
          { key: "source_module", label: "Source Module", sortable: true, mono: true },
        ],
        rows: nodes.map((n) => ({
          name: n.name || n.component_id || "—",
          group_id: String(n.group_id || "core").replace(/^grp:/, ""),
          health: String(n.health || "healthy").toUpperCase(),
          availability_state: String(n.availability_state || n.observable_status || "verified"),
          observed_events_count: Number(n.observed_events_count || 0),
          source_module: n.source_module || "—",
          _raw: n,
        })),
        searchable: true,
        pageSize: 15,
        emptyTitle: "No Architecture Components",
        emptyMessage: "No architecture components loaded for the active view.",
        onRowClick: (r) => {
          if (r._raw && global.StrixVisualBrainStudio && typeof global.StrixVisualBrainStudio.selectComponent === "function") {
            global.StrixVisualBrainStudio.selectComponent(r._raw.component_id || r._raw.id);
          }
        },
      }));
    }

    function updateLod() {
      const cy = typeof getCy === "function" ? getCy() : null;
      const badge = document.getElementById("p694-lod-badge");
      if (!cy || !badge) return;
      const z = cy.zoom();
      let tier = "Standard Cards";
      if (z < 0.65) {
        tier = "Overview Groups";
        cy.edges().style("opacity", 0.48);
        cy.nodes(":parent").style("font-size", Math.min(16, Math.max(12, Math.round(10 / Math.max(0.45, z)))));
        cy.nodes(":child").style("font-size", 11);
      } else if (z > 1.15) {
        tier = "Detailed Dependencies";
        cy.edges().style("opacity", 0.92);
        cy.nodes(":parent").style("font-size", 12);
        cy.nodes(":child").style("font-size", 11.5);
      } else {
        cy.edges().style("opacity", 0.72);
        cy.nodes(":parent").style("font-size", 12);
        cy.nodes(":child").style("font-size", 10.5);
      }
      badge.textContent = `LOD: ${tier} (${z.toFixed(2)}x)`;
    }

    const bindZoom = () => {
      const cy = typeof getCy === "function" ? getCy() : null;
      if (cy && !cy._p694LodBound) {
        cy._p694LodBound = true;
        cy.on("zoom", updateLod);
        if (cy.zoom() < 0.52) {
          try {
            cy.zoom({ level: 0.62, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } });
            cy.center();
          } catch (_) {}
        }
        updateLod();
      }
    };
    setTimeout(bindZoom, 250);
    setTimeout(bindZoom, 900);
    if (_archMountHandler) {
      try { document.removeEventListener("strix:vb-mounted", _archMountHandler); } catch (_) {}
    }
    _archMountHandler = () => {
      bindZoom();
      if (!tblCard.hidden) syncTable();
    };
    document.addEventListener("strix:vb-mounted", _archMountHandler);

    bar.querySelectorAll("[data-arch-view]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const mode = btn.getAttribute("data-arch-view");
        bar.querySelectorAll("[data-arch-view]").forEach((b) => b.classList.toggle("btn-primary", b === btn));
        if (mode === "graph") {
          workspace.hidden = false;
          tblCard.hidden = true;
        } else if (mode === "table") {
          workspace.hidden = true;
          tblCard.hidden = false;
          syncTable();
        } else {
          workspace.hidden = false;
          tblCard.hidden = false;
          syncTable();
        }
        const cy = typeof getCy === "function" ? getCy() : null;
        if (cy && !workspace.hidden) setTimeout(() => { try { cy.resize(); cy.fit(undefined, 28); } catch (_) {} }, 80);
      });
    });
  }

  // =========================================================================
  // 2. KNOWLEDGE BASE TRANSFORMATION (DEBT-694-02 & DISC-03)
  // =========================================================================
  async function renderKnowledgeBaseP694(container, ctx) {
    _disposeCharts();
    const sig = ctx && ctx.signal;
    container.innerHTML = `<div class="state-box"><h4>Loading Unified Knowledge Base Inventory...</h4><p>Reading 16 curated SQLite stores (?mode=ro) and skill catalog.</p></div>`;
    let kbInv = null, ov = null;
    try {
      [kbInv, ov] = await Promise.all([
        _apiGet("/api/observability/p69/knowledge", sig),
        _apiGet("/api/overview", sig).catch(_nonAbort(() => ({}))),
      ]);
      if (_isStaleCtx(ctx)) return;
    } catch (err) {
      if (_isAbortErr(err) || _isStaleCtx(ctx)) return;
      container.innerHTML = `<div class="state-box" role="alert"><h4>Knowledge Base Unavailable</h4><p>${_esc(err.message)}</p><button type="button" class="btn btn-sm" id="kb-retry-btn">Retry</button></div>`;
      const rb = document.getElementById("kb-retry-btn");
      if (rb) rb.addEventListener("click", () => renderKnowledgeBaseP694(container, ctx));
      return;
    }

    const dbs = Array.isArray(kbInv.databases) ? kbInv.databases : [];
    const skills = Array.isArray(ov && ov.skills) ? ov.skills : [];
    const prodDocs = Number(kbInv.production_kb_records || 0);
    const sharedCtf = Number(kbInv.shared_ctf_records || 0);
    const curatedTot = Number(kbInv.curated_documents || (prodDocs + sharedCtf));
    const edgesTot = Number(kbInv.graph_relationships || 0);
    const healthyDbs = Number(kbInv.databases_healthy || 0);
    const totalDbs = Number(kbInv.databases_total || dbs.length);
    const memTech = Number((kbInv.layer_c_memory && kbInv.layer_c_memory.techniques) || 0);

    container.innerHTML = `
      <div class="page-head">
        <div>
          <h1>Knowledge Base &amp; Skill Intelligence</h1>
          <p class="page-sub">Unified 16-store read-only inventory (?mode=ro) · DISC-03 reconciled · ${curatedTot.toLocaleString()} curated documents (${prodDocs.toLocaleString()} production VAPT + ${sharedCtf.toLocaleString()} shared CTF + 0 test stores).</p>
        </div>
        <div class="p694-head-actions">
          <span class="badge st-verified">${healthyDbs}/${totalDbs} SQLite Healthy</span>
          <span class="badge st-info">${Number(kbInv.total_size_mib || 0).toFixed(1)} MiB Footprint</span>
          <button type="button" class="btn btn-sm" id="kb-toggle-alt" aria-pressed="false">Textual Alternative</button>
        </div>
      </div>

      <div class="kpi-grid kpi-grid-5">
        <div class="kpi-card"><div class="kpi-label">Unified Curated Docs</div><div class="kpi-value mono">${curatedTot.toLocaleString()}</div><div class="kpi-sub">16 curated stores (DISC-03 unified)</div></div>
        <div class="kpi-card"><div class="kpi-label">Production VAPT Stores</div><div class="kpi-value mono">${prodDocs.toLocaleString()}</div><div class="kpi-sub">15 production SQLite databases</div></div>
        <div class="kpi-card"><div class="kpi-label">Shared CTF Store</div><div class="kpi-value mono">${sharedCtf.toLocaleString()}</div><div class="kpi-sub">Isolated educational store · 0 test stores</div></div>
        <div class="kpi-card"><div class="kpi-label">Knowledge Graph Edges</div><div class="kpi-value mono">${edgesTot.toLocaleString()}</div><div class="kpi-sub">Cross-linked kb_relationships</div></div>
        <div class="kpi-card"><div class="kpi-label">Registered Skills</div><div class="kpi-value mono">${skills.length}</div><div class="kpi-sub">Layer-C memory: ${memTech} techniques</div></div>
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Knowledge Constellation &amp; Store Proportional Map</h2>
            <p class="card-sub">Interactive non-overlapping visualization of all 16 SQLite knowledge stores grouped by store category. Use zoom/fit controls or switch to the accessible textual summary.</p>
          </div>
          <div class="p694-head-actions">
            <button type="button" class="btn btn-sm" id="kb-zoom-reset">Fit / Reset View</button>
          </div>
        </div>
        <div id="kb-constellation-chart" class="p694-chart-lg" role="img" aria-label="Knowledge Base 16-store treemap showing ${curatedTot} curated documents across production VAPT and shared CTF stores"></div>
        <div id="kb-textual-alt" class="p694-alt-panel" hidden>
          <p class="muted-xs">Accessible textual summary of all ${totalDbs} Knowledge Base SQLite stores:</p>
          <ul class="p694-alt-list">
            ${dbs.map((d) => `<li><strong>${_esc(d.name)}</strong> [${_esc(d.store_category || "production")}]: ${Number(d.curated_documents || 0).toLocaleString()} curated docs, ${Number(d.graph_relationships || 0).toLocaleString()} graph edges, ${Number(d.size_mib || 0).toFixed(2)} MiB, integrity <code>${_esc(d.integrity_status)}</code>, source: ${_esc(d.provenance)}.</li>`).join("")}
          </ul>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Read-Only Database Inventory &amp; Provenance (${totalDbs} Stores)</h2>
            <p class="card-sub">Integrity verified via cached <code>PRAGMA quick_check</code> (?mode=ro). Record volume reflects catalog reference size, not detection accuracy.</p>
          </div>
          <span class="badge st-online">Freshness: ${_esc(String(kbInv.measured_at_utc || "").slice(0, 19).replace("T", " "))}Z</span>
        </div>
        <div id="kb-db-table-host"></div>
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Knowledge Base Full-Text Search (FTS5)</h2>
            <p class="card-sub">Authorized read-only query across indexed methodologies, CVEs, VRT classes, and defensive references.</p>
          </div>
        </div>
        <div class="p694-search-row">
          <input type="search" id="kb-fts-input" class="input" placeholder="Search vulnerabilities, CWE, OWASP, techniques (e.g., SSRF, IDOR, JWT)..." aria-label="Search Knowledge Base"/>
          <button type="button" class="btn btn-primary btn-sm" id="kb-fts-btn">Search KB</button>
        </div>
        <div id="kb-fts-results" class="p694-mt-2"></div>
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Virtualized Skills Catalog (${skills.length} Registered — Zero Truncation)</h2>
            <p class="card-sub">Full virtualized <code>StrixDataTable</code> replacing legacy 140-row truncated HTML table.</p>
          </div>
        </div>
        <div id="kb-skills-table-host"></div>
      </div>
    `;

    // Render high-contrast WCAG >=5.5:1 ECharts Treemap with live 11-theme reactivity
    const prodPalette = ["#0C4A6E", "#075985", "#0369A1", "#0E7490", "#1E40AF"];
    const prodChildren = dbs.filter((d) => d.store_category !== "shared_ctf").map((d, idx) => {
      const cur = Number(d.curated_documents || 0);
      return {
        name: d.name,
        value: Math.max(120, Math.round(Math.sqrt(Math.max(1, cur)) * 38)),
        curated: cur,
        edges: Number(d.graph_relationships || 0),
        sizeMib: Number(d.size_mib || 0),
        integrity: d.integrity_status,
        provenance: d.provenance,
        itemStyle: { color: prodPalette[idx % prodPalette.length] },
      };
    });
    const ctfChildren = dbs.filter((d) => d.store_category === "shared_ctf").map((d) => {
      const cur = Number(d.curated_documents || 0);
      return {
        name: d.name,
        value: Math.max(920, Math.round(Math.sqrt(Math.max(1, cur)) * 180)),
        curated: cur,
        edges: Number(d.graph_relationships || 0),
        sizeMib: Number(d.size_mib || 0),
        integrity: d.integrity_status,
        provenance: d.provenance,
        itemStyle: { color: "#5B21B6" },
      };
    });

    const chartEl = document.getElementById("kb-constellation-chart");
    const ch = _initChart(chartEl, () => {
      const txtColor = _cssVar("--text-primary", "#F1F5F9");
      const surfBg = _cssVar("--surface-primary", "#121722");
      const borderCol = _cssVar("--border-subtle", "rgba(148,163,184,0.22)");
      return {
        backgroundColor: "transparent",
        tooltip: {
          backgroundColor: surfBg,
          borderColor: borderCol,
          textStyle: { color: txtColor, fontSize: 12 },
          formatter: (p) => {
            const d = p.data || {};
            if (d.curated == null) return `<strong>${_esc(p.name)}</strong>`;
            return `<strong>${_esc(p.name)}</strong><br/>Curated Docs: <strong>${d.curated.toLocaleString()}</strong><br/>Graph Edges: ${d.edges.toLocaleString()}<br/>Size: ${d.sizeMib.toFixed(2)} MiB · Integrity: ${_esc(d.integrity)}<br/><span style="opacity:.8">${_esc(d.provenance)}</span>`;
          },
        },
        series: [{
          name: "All 16 Knowledge Stores",
          type: "treemap",
          top: 6,
          left: 0,
          right: 0,
          bottom: 32,
          roam: "move",
          nodeClick: "zoomToNode",
          breadcrumb: { show: true, bottom: 4, itemStyle: { color: surfBg, borderColor: borderCol, textStyle: { color: txtColor } } },
          label: { show: true, formatter: (p) => (p.data && p.data.curated != null ? `${p.name}\n${p.data.curated.toLocaleString()}` : p.name), color: "#F8FAFC", fontSize: 11, fontWeight: 500 },
          upperLabel: { show: true, height: 24, formatter: (p) => p.name, color: txtColor, backgroundColor: surfBg, padding: [0, 8], fontWeight: 600 },
          itemStyle: { borderColor: surfBg, borderWidth: 2, gapWidth: 2 },
          levels: [
            { itemStyle: { borderWidth: 0, gapWidth: 4 } },
            { itemStyle: { gapWidth: 2 } },
          ],
          data: [
            { name: `Production VAPT Knowledge Stores (${prodDocs.toLocaleString()} docs)`, itemStyle: { color: "#075985" }, children: prodChildren },
            { name: `Shared CTF (${sharedCtf.toLocaleString()} docs)`, itemStyle: { color: "#5B21B6" }, children: ctfChildren },
          ],
        }],
      };
    });

    const resetBtn = document.getElementById("kb-zoom-reset");
    if (resetBtn && ch) resetBtn.addEventListener("click", () => { try { ch.dispatchAction({ type: "treemapRootToNode", targetNode: 0 }); ch.resize(); } catch (_) {} });

    const altBtn = document.getElementById("kb-toggle-alt");
    const altEl = document.getElementById("kb-textual-alt");
    if (altBtn && altEl && chartEl) {
      altBtn.addEventListener("click", () => {
        const showAlt = altEl.hidden;
        altEl.hidden = !showAlt;
        chartEl.hidden = showAlt;
        altBtn.setAttribute("aria-pressed", String(showAlt));
        altBtn.classList.toggle("btn-primary", showAlt);
      });
    }

    if (global.StrixDataTable) {
      _regTable(global.StrixDataTable.render(document.getElementById("kb-db-table-host"), {
        columns: [
          { key: "name", label: "Database Store", sortable: true },
          { key: "category", label: "Store Class", sortable: true, render: (r) => `<span class="badge ${r.category === "Shared CTF" ? "st-review" : "st-info"}">${_esc(r.category)}</span>` },
          { key: "curated", label: "Curated Docs", sortable: true, align: "right", mono: true, render: (r) => Number(r.curated || 0).toLocaleString() },
          { key: "edges", label: "Graph Edges", sortable: true, align: "right", mono: true, render: (r) => Number(r.edges || 0).toLocaleString() },
          { key: "size_mib", label: "Size (MiB)", sortable: true, align: "right", mono: true, sortValue: (r) => Number(r.size_mib || 0) },
          { key: "integrity", label: "Integrity", sortable: true, render: (r) => `<span class="badge ${r.integrity === "OK" ? "st-verified" : "st-warning"}">${_esc(r.integrity)}</span>` },
          { key: "freshness", label: "Updated UTC", sortable: true, mono: true, className: "u-nowrap" },
          { key: "provenance", label: "Provenance / License", sortable: true },
        ],
        rows: dbs.map((d) => ({
          name: d.name,
          category: d.store_category === "shared_ctf" ? "Shared CTF" : "Production VAPT",
          curated: Number(d.curated_documents || 0),
          edges: Number(d.graph_relationships || 0),
          size_mib: Number(d.size_mib || 0).toFixed(2),
          integrity: String(d.integrity_status || "ok").toUpperCase(),
          freshness: String(d.freshness_utc || "—").slice(0, 19).replace("T", " "),
          provenance: d.provenance || "local_curated",
        })),
        searchable: true,
        pageSize: 16,
      }));

      _regTable(global.StrixDataTable.render(document.getElementById("kb-skills-table-host"), {
        columns: [
          { key: "id", label: "Skill ID", sortable: true, mono: true },
          { key: "name", label: "Skill Name", sortable: true },
          { key: "category", label: "Category", sortable: true, render: (r) => `<span class="badge st-muted">${_esc(r.category)}</span>` },
          { key: "source", label: "Origin", sortable: true },
          { key: "enabled", label: "State", sortable: true, render: (r) => `<span class="badge ${r.enabled === "Enabled" ? "st-verified" : "st-muted"}">${_esc(r.enabled)}</span>` },
        ],
        rows: skills.map((s) => ({
          id: s.id || s.slug || "—",
          name: s.name || s.title || s.id || "—",
          category: s.category || s.domain || "general",
          source: s.origin || s.source || "curated",
          enabled: s.enabled === false ? "Disabled" : "Enabled",
        })),
        searchable: true,
        virtualize: true,
        viewportHeight: 360,
        pageSize: 500,
        emptyTitle: "No Skills Registered",
        emptyMessage: "No skills registered in the active catalog.",
      }));
    }

    const doSearch = async () => {
      const inp = document.getElementById("kb-fts-input");
      const out = document.getElementById("kb-fts-results");
      if (!inp || !out) return;
      const q = inp.value.trim();
      if (!q) { out.innerHTML = `<p class="muted-xs">Enter a keyword to search indexed STRIX knowledge stores.</p>`; return; }
      out.innerHTML = `<p class="muted-xs">Searching...</p>`;
      try {
        const res = await _apiGet(`/api/kb/search?q=${encodeURIComponent(q)}&limit=15`);
        const items = Array.isArray(res.results) ? res.results : (Array.isArray(res.items) ? res.items : []);
        if (!items.length) { out.innerHTML = `<p class="muted-xs">No matching knowledge records for "${_esc(q)}".</p>`; return; }
        global.StrixDataTable.render(out, {
          columns: [
            { key: "title", label: "Title", sortable: true },
            { key: "source", label: "Store", sortable: true },
            { key: "snippet", label: "Excerpt" },
          ],
          rows: items.map((it) => ({
            title: _red(it.title || it.name || it.id || "Record"),
            source: it.source || it.db || it.category || "kb",
            snippet: _red(String(it.snippet || it.summary || it.content || "").slice(0, 180)),
          })),
          pageSize: 15,
        });
      } catch (e) {
        out.innerHTML = `<div class="badge st-failed">Search failed: ${_esc(e.message)}</div>`;
      }
    };
    const ftsBtn = document.getElementById("kb-fts-btn");
    const ftsInp = document.getElementById("kb-fts-input");
    if (ftsBtn) ftsBtn.addEventListener("click", doSearch);
    if (ftsInp) ftsInp.addEventListener("keydown", (e) => { if (e.key === "Enter") doSearch(); });
  }

  // =========================================================================
  // 3. MODEL ROUTER TELEMETRY TRANSFORMATION (Section 14)
  // =========================================================================
  async function renderModelRouterP694(container, ctx) {
    _disposeCharts();
    const sig = ctx && ctx.signal;
    container.innerHTML = `<div class="state-box"><h4>Loading Model Router Telemetry...</h4><p>Reading strictly recorded provider slot states and token accounting.</p></div>`;
    let p69R = null, liveR = null, tokR = null;
    try {
      [p69R, liveR, tokR] = await Promise.all([
        _apiGet("/api/observability/p69/router", sig).catch(_nonAbort(null)),
        _apiGet("/api/ui/router-status", sig).catch(_nonAbort(null)),
        _apiGet("/api/ui/tokens-live", sig).catch(_nonAbort(null)),
      ]);
      if (_isStaleCtx(ctx)) return;
    } catch (err) {
      if (_isAbortErr(err) || _isStaleCtx(ctx)) return;
    }

    const online = Boolean((p69R && p69R.online) || (liveR && liveR.online));
    const slots = (liveR && Array.isArray(liveR.queue)) ? liveR.queue
      : ((liveR && Array.isArray(liveR.model_inventory)) ? liveR.model_inventory
      : ((tokR && Array.isArray(tokR.models)) ? tokR.models : []));
    const providersArr = (p69R && Array.isArray(p69R.providers)) ? p69R.providers : [];

    // Compute mutually exclusive slot state breakdown summing to EXACT configuredTotal (DEF-694-04)
    const ss = (liveR && liveR.state_summary && typeof liveR.state_summary === "object") ? liveR.state_summary : null;
    const configuredTotal = Number((p69R && p69R.configured_slots) || slots.length || 0);
    let stateCounts = { ready: 0, standby: 0, cooldown: 0, disabled: 0, quarantined: 0 };
    if (ss && Object.keys(ss).length) {
      for (const [k, v] of Object.entries(ss)) {
        const kl = String(k).toLowerCase();
        const nv = Number(v || 0);
        if (kl.includes("quarant") || kl.includes("error")) stateCounts.quarantined += nv;
        else if (kl.includes("cool") || kl.includes("rate")) stateCounts.cooldown += nv;
        else if (kl.includes("disabl") || kl.includes("unavail")) stateCounts.disabled += nv;
        else if (kl.includes("standby") || kl.includes("idle") || kl.includes("configured")) stateCounts.standby += nv;
        else stateCounts.ready += nv;
      }
    } else if (slots.length) {
      for (const sl of slots) {
        const st = String(sl.state || sl.status || "ready").toLowerCase();
        if (st.includes("quarant") || st.includes("error")) stateCounts.quarantined++;
        else if (st.includes("cool") || st.includes("rate")) stateCounts.cooldown++;
        else if (st.includes("disabl") || st.includes("unavail")) stateCounts.disabled++;
        else if (st.includes("standby") || st.includes("idle")) stateCounts.standby++;
        else stateCounts.ready++;
      }
    } else if (p69R) {
      stateCounts.ready = Number(p69R.ready_slots || 0);
      stateCounts.cooldown = Number(p69R.rate_limited_or_cooling_slots || 0);
      stateCounts.quarantined = Number(p69R.quarantined_or_error_slots || 0);
      stateCounts.disabled = Math.max(0, Number(p69R.disabled_slots || 0) - stateCounts.quarantined);
    }

    const provAgg = {};
    for (const p of providersArr) {
      const pn = String(p.provider || "unknown");
      provAgg[pn] = {
        slots: Number(p.configured_slots || 0),
        ready: Number(p.available_slots || 0),
        disabled: Number(p.disabled_slots || 0),
        quarantined: Number(p.quarantined_slots || 0),
      };
    }

    const tokSum = (tokR && tokR.summary) || {};
    const tokLife = (tokR && tokR.lifetime) || {};
    const tokSess = (tokR && tokR.session) || {};
    const tokModels = (tokR && Array.isArray(tokR.models)) ? tokR.models : [];
    const totalSuccess = Number(tokSum.lifetime_successful_requests || tokSum.successful_requests || tokLife.calls || (liveR && liveR.total_requests) || 0);
    const totalErrors = Number(tokSum.lifetime_failed_requests || tokSum.failed_requests || 0);
    const totalCalls = totalSuccess + totalErrors;
    const sessionFailovers = Number(tokSum.session_failovers != null ? tokSum.session_failovers : (tokSum.failovers || (liveR && liveR.total_failovers) || 0));
    const failovers = Number(tokSum.lifetime_failovers != null ? tokSum.lifetime_failovers : sessionFailovers);
    const errCats = {};
    if (failovers > 0) errCats.failovers = failovers;
    if (totalErrors > 0) errCats.failed_requests = totalErrors;

    const latVals = tokModels.map((m) => Number(m.last_ms || 0)).filter((v) => v > 0);
    const tokTotal = Number(tokLife.total || tokSess.total || 0);
    const sessTokTotal = Number(tokSess.total || 0);
    const cachedTok = Number(tokLife.cached || tokSess.cached || 0);
    const promptTok = Number(tokLife.prompt || tokSess.prompt || 0);
    const cachePct = promptTok > 0 ? `${(100.0 * cachedTok / promptTok).toFixed(1)}%` : "N/A";
    const avgLat = latVals.length ? `${Math.round(latVals.reduce((a, b) => a + b, 0) / latVals.length).toLocaleString()} ms` : "No active latency samples";
    const measuredAt = (p69R && p69R.measured_at_utc) || new Date().toISOString();
    const fmtTok = (n) => (n >= 1e9 ? `${(n / 1e9).toFixed(2)}B` : (n >= 1e6 ? `${(n / 1e6).toFixed(2)}M` : n.toLocaleString()));

    container.innerHTML = `
      <div class="page-head">
        <div>
          <h1>Model Router Telemetry &amp; Slot Health</h1>
          <p class="page-sub">Read-only provider slot visibility · Zero exposed API keys · Strictly recorded telemetry (no fabricated sparklines or synthetic history).</p>
        </div>
        <div class="p694-head-actions">
          <span class="badge ${online ? "st-online" : "st-warning"}">${online ? "CTF Router Online" : "Offline State Fallback"}</span>
          <span class="badge st-info">Window: Lifetime + Session · ${_esc(String(measuredAt).slice(0, 19).replace("T", " "))}Z</span>
        </div>
      </div>

      ${!online ? `<div class="p694-banner p694-banner-warn"><strong>Router Offline Fallback:</strong> Live endpoint <code>127.0.0.1:9192 (CTF Router)</code> did not respond; displaying last recorded local state read-only.</div>` : ""}

      <div class="kpi-grid kpi-grid-5">
        <div class="kpi-card"><div class="kpi-label">Configured Slots</div><div class="kpi-value mono">${configuredTotal}</div><div class="kpi-sub">${Object.keys(provAgg).length} providers · Active: ${_esc(String((liveR && liveR.active_model) || "standby").slice(0, 26))}</div></div>
        <div class="kpi-card"><div class="kpi-label">Ready / Standby</div><div class="kpi-value mono ok-txt">${stateCounts.ready} / ${stateCounts.standby}</div><div class="kpi-sub">Cooldown ${stateCounts.cooldown} · Quarantined ${stateCounts.quarantined} · Disabled ${stateCounts.disabled}</div></div>
        <div class="kpi-card"><div class="kpi-label">Lifetime Calls</div><div class="kpi-value mono">${totalCalls.toLocaleString()}</div><div class="kpi-sub">${totalSuccess.toLocaleString()} ok · ${totalErrors.toLocaleString()} errors · ${failovers} lifetime (${sessionFailovers} session) failovers</div></div>
        <div class="kpi-card"><div class="kpi-label">Lifetime / Session Tokens</div><div class="kpi-value mono">${fmtTok(tokTotal)}</div><div class="kpi-sub">Session: ${fmtTok(sessTokTotal)} · Cache hit: ${_esc(cachePct)}</div></div>
        <div class="kpi-card"><div class="kpi-label">Mean Recorded Latency</div><div class="kpi-value mono">${_esc(avgLat)}</div><div class="kpi-sub">${latVals.length} active model samples · Keys redacted</div></div>
      </div>

      <div class="p694-grid-2">
        <div class="card">
          <div class="card-header"><h2 class="card-title">Slot Operational States</h2><span class="muted-xs">Recorded state distribution</span></div>
          <div id="rt-chart-states" class="p694-chart-md" role="img" aria-label="Router slot state breakdown chart"></div>
        </div>
        <div class="card">
          <div class="card-header"><h2 class="card-title">Provider Availability &amp; Slot Inventory</h2><span class="muted-xs">Ready vs Total configured slots per provider</span></div>
          <div id="rt-chart-providers" class="p694-chart-md" role="img" aria-label="Provider slot readiness bar chart"></div>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Configured Provider Slots (${slots.length})</h2>
            <p class="card-sub">Searchable read-only slot ledger. API keys and provider secrets are never exposed to the dashboard.</p>
          </div>
          ${Object.keys(errCats).length ? `<span class="badge st-warning">Error Categories: ${_esc(Object.entries(errCats).map(([k, v]) => `${k.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase())}: ${Number(v).toLocaleString()}`).join(" · "))}</span>` : `<span class="badge st-verified">0 Active Error Categories</span>`}
        </div>
        <div id="rt-slots-table-host"></div>
      </div>
    `;

    _initChart(document.getElementById("rt-chart-states"), () => {
      const txtCol = _cssVar("--text-primary", "#F1F5F9");
      const mutCol = _cssVar("--text-muted", "#94A3B8");
      const gridCol = _cssVar("--border-subtle", "rgba(148,163,184,0.18)");
      const surfBg = _cssVar("--surface-primary", "#121722");
      return {
        backgroundColor: "transparent",
        tooltip: { trigger: "item", backgroundColor: surfBg, borderColor: gridCol, textStyle: { color: txtCol } },
        legend: { bottom: 0, textStyle: { color: mutCol, fontSize: 11 } },
        series: [{
          type: "pie", radius: ["44%", "70%"], center: ["50%", "44%"],
          label: { color: txtCol, fontSize: 11, formatter: "{b}: {c}" },
          data: [
            { name: "Ready", value: stateCounts.ready, itemStyle: { color: _cssVar("--status-success", "#4ADE80") } },
            { name: "Standby", value: stateCounts.standby, itemStyle: { color: _cssVar("--accent-primary", "#38BDF8") } },
            { name: "Cooldown", value: stateCounts.cooldown, itemStyle: { color: _cssVar("--status-warning", "#FBBF24") } },
            { name: "Quarantined", value: stateCounts.quarantined, itemStyle: { color: _cssVar("--status-error", "#F87171") } },
            { name: "Disabled", value: stateCounts.disabled, itemStyle: { color: _cssVar("--text-muted", "#64748B") } },
          ].filter((x) => x.value > 0),
        }],
      };
    });

    const pNames = Object.keys(provAgg).sort((a, b) => provAgg[b].slots - provAgg[a].slots);
    _initChart(document.getElementById("rt-chart-providers"), () => {
      const txtCol = _cssVar("--text-primary", "#F1F5F9");
      const mutCol = _cssVar("--text-muted", "#94A3B8");
      const gridCol = _cssVar("--border-subtle", "rgba(148,163,184,0.18)");
      const surfBg = _cssVar("--surface-primary", "#121722");
      const totalBarCol = _cssVar("--border-strong", "rgba(100,116,139,0.52)");
      return {
        backgroundColor: "transparent",
        tooltip: { trigger: "axis", axisPointer: { type: "shadow" }, backgroundColor: surfBg, borderColor: gridCol, textStyle: { color: txtCol } },
        legend: { top: 0, textStyle: { color: mutCol, fontSize: 11 } },
        grid: { left: 100, right: 20, top: 32, bottom: 24 },
        xAxis: { type: "value", axisLabel: { color: mutCol }, splitLine: { lineStyle: { color: gridCol } } },
        yAxis: { type: "category", inverse: true, data: pNames, axisLabel: { color: txtCol, fontSize: 11 } },
        series: [
          { name: "Ready Slots", type: "bar", data: pNames.map((k) => provAgg[k].ready), itemStyle: { color: _cssVar("--accent-primary", "#38BDF8"), borderRadius: [0, 3, 3, 0] } },
          { name: "Total Configured", type: "bar", data: pNames.map((k) => provAgg[k].slots), itemStyle: { color: totalBarCol, borderRadius: [0, 3, 3, 0] } },
        ],
      };
    });

    function _slotStateBadge(st) {
      const u = String(st || "READY").toUpperCase();
      const cls = u.includes("READY") ? "st-verified"
        : u.includes("STANDBY") ? "st-info"
        : u.includes("COOL") ? "st-warning"
        : (u.includes("QUARANT") || u.includes("ERROR")) ? "st-error" : "st-muted";
      return `<span class="badge ${cls}">${_esc(u)}</span>`;
    }

    if (global.StrixDataTable) {
      _regTable(global.StrixDataTable.render(document.getElementById("rt-slots-table-host"), {
        columns: [
          { key: "slot", label: "Slot / Model", sortable: true, mono: true },
          { key: "provider", label: "Provider", sortable: true },
          { key: "state", label: "State", sortable: true, render: (r) => _slotStateBadge(r.state) },
          { key: "calls", label: "Calls", sortable: true, align: "right", mono: true, render: (r) => Number(r.calls || 0).toLocaleString() },
          { key: "errors", label: "Errors", sortable: true, align: "right", mono: true, render: (r) => Number(r.errors || 0).toLocaleString() },
          { key: "latency", label: "Latency (ms)", sortable: true, align: "right", mono: true },
        ],
        rows: slots.map((s) => ({
          slot: _red(s.model || s.id || s.name || "slot"),
          provider: String(s.provider || String(s.id || "").split("/")[0] || "—"),
          state: String(s.state || s.status || "ready").toUpperCase(),
          calls: Number(s.calls || s.requests || s.total_calls || 0),
          errors: Number(s.errors || s.failures || 0),
          latency: s.avg_latency_ms ? Number(s.avg_latency_ms).toFixed(0) : (s.latency_ms ? Number(s.latency_ms).toFixed(0) : "—"),
        })),
        searchable: true,
        virtualize: true,
        viewportHeight: 340,
        pageSize: 200,
        emptyTitle: "No Router Slots",
        emptyMessage: "No router slots recorded in current telemetry.",
      }));
    }
  }

  // =========================================================================
  // 4. ENTERPRISE GOVERNANCE TRANSFORMATION (DEBT-694-05 & DISC-05)
  // =========================================================================
  async function renderGovernanceP694(container, ctx) {
    _disposeCharts();
    const pid = (ctx && ctx.projectId) || "";
    const sig = ctx && ctx.signal;
    container.innerHTML = `<div class="state-box"><h4>Loading Enterprise Governance...</h4><p>Verifying Ed25519 signatures, 7-framework mappings, RBAC matrix, and dual audit ledgers.</p></div>`;

    let ov = null, comp = null, rbac = null, aud = null;
    try {
      const q = pid ? `?project_id=${encodeURIComponent(pid)}` : "";
      [ov, comp, rbac, aud] = await Promise.all([
        _apiGet(`/api/enterprise/p65/overview${q}`, sig),
        _apiGet(`/api/enterprise/p65/compliance-risk${q}${q ? "&" : "?"}limit=100`, sig).catch(_nonAbort(() => ({}))),
        _apiGet("/api/enterprise/p65/rbac", sig).catch(_nonAbort(() => ({}))),
        _apiGet(`/api/enterprise/p65/audit-events?limit=50`, sig).catch(_nonAbort(() => ({}))),
      ]);
      if (_isStaleCtx(ctx)) return;
    } catch (err) {
      if (_isAbortErr(err) || _isStaleCtx(ctx)) return;
      container.innerHTML = `<div class="state-box" role="alert"><h4>Enterprise Governance Unavailable</h4><p>${_esc(err.message)}</p><button type="button" class="btn btn-sm" id="gov-retry-btn">Retry</button></div>`;
      const rb = document.getElementById("gov-retry-btn");
      if (rb) rb.addEventListener("click", () => renderGovernanceP694(container, ctx));
      return;
    }

    const fws = Array.isArray(ov.frameworks_supported) ? ov.frameworks_supported : ["owasp_top_10", "owasp_api_top_10", "cwe", "nist_800_53", "iso_27001", "pci_dss", "soc2"];
    const fwVersions = (comp && comp.framework_versions) || {};
    const FW_PRETTY = {
      owasp_top_10: "OWASP Top 10 (2021)",
      owasp_api_top_10: "OWASP API Top 10 (2023)",
      cwe: "MITRE CWE (4.14)",
      nist_800_53: "NIST SP 800-53 Rev. 5",
      iso_27001: "ISO/IEC 27001:2022",
      pci_dss: "PCI-DSS v4.0",
      soc2: "AICPA SOC 2 TSC",
    };
    const compRows = Array.isArray(comp && (comp.records || comp.findings || comp.items)) ? (comp.records || comp.findings || comp.items) : [];
    const dual = ov.dual_audit_ledgers || {};
    const govLed = dual.governance_audit || { ledger: "enterprise_audit.db", events_count: 0, valid: true };
    const docLed = dual.documentation_lifecycle_audit || { ledger: "doc_audit.db", events_count: 0 };
    const keys = Array.isArray(ov.signing_keys_public) ? ov.signing_keys_public : [];
    const chain = ov.audit_chain || {};
    const rolesObj = (rbac && (rbac.roles || rbac.role_permissions)) || {};
    const rolesList = Array.isArray(rolesObj) ? rolesObj : Object.entries(rolesObj).map(([r, perms]) => ({ role: r, permissions: Array.isArray(perms) ? perms : [] }));

    // Aggregate Technical Severity vs Business Risk + exact 7-framework potential_control_relevance counts
    const FW_PCR_KEYS = {
      owasp_top_10: "owasp_top_10_2021",
      owasp_api_top_10: "owasp_api_top_10_2023",
      cwe: "cwe_v4_14",
      nist_800_53: "nist_sp_800_53_rev5",
      iso_27001: "iso_27001_2022",
      pci_dss: "pci_dss_4_0",
      soc2: "soc2_tsc",
    };
    const FW_SHORT = {
      owasp_top_10_2021: "OWASP",
      owasp_api_top_10_2023: "API",
      cwe_v4_14: "CWE",
      nist_sp_800_53_rev5: "NIST",
      iso_27001_2022: "ISO",
      pci_dss_4_0: "PCI",
      soc2_tsc: "SOC2",
    };
    const techCounts = { critical: 0, high: 0, medium: 0, low: 0, verify_first: 0, excluded_fp: 0 };
    const bizCounts = { critical: 0, high: 0, medium: 0, low: 0, verify_first: 0, excluded_fp: 0 };
    const fwCounts = {};
    fws.forEach((f) => { fwCounts[f] = 0; });
    for (const r of compRows) {
      const ts = String(r.technical_severity || r.severity || "info").toLowerCase();
      if (techCounts[ts] != null) techCounts[ts]++;
      const br = String((r.business_risk && (r.business_risk.remediation_priority || r.business_risk.rating || r.business_risk.priority)) || r.business_priority || ts).toLowerCase();
      if (br.includes("verify_first")) bizCounts.verify_first++;
      else if (br.includes("false_positive") || br.includes("none_")) bizCounts.excluded_fp++;
      else if (br.includes("crit") || br.includes("p1")) bizCounts.critical++;
      else if (br.includes("high") || br.includes("p2")) bizCounts.high++;
      else if (br.includes("med") || br.includes("p3") || br.includes("standard")) bizCounts.medium++;
      else bizCounts.low++;
      const pcr = (r.compliance && (r.compliance.potential_control_relevance || r.compliance.mappings)) || {};
      for (const fk of fws) {
        const pcrKey = FW_PCR_KEYS[fk] || fk;
        const val = pcr[pcrKey] || pcr[fk] || (fk === "cwe" && (r.cwe || (r.compliance && r.compliance.security_finding && r.compliance.security_finding.cwe)));
        if (val && (!Array.isArray(val) || val.length > 0)) {
          fwCounts[fk] = (fwCounts[fk] || 0) + 1;
        }
      }
    }
    if (location.hash.replace(/^#/, "") !== "governance") return;

    container.innerHTML = `
      <div class="page-head">
        <div>
          <h1>Enterprise Governance, Compliance &amp; Custody</h1>
          <p class="page-sub">Project <code>${_esc(_red(ov.project_id || pid || "default"))}</code> · 7-Framework control mapping · 6-Role RBAC · Ed25519 cryptographic custody · Explicit dual-ledger separation (DISC-05).</p>
        </div>
        <div class="p694-head-actions">
          <span class="badge ${chain.valid ? "st-verified" : "st-failed"}">Ed25519 Chain: ${chain.valid ? "VERIFIED" : "CHECK"}</span>
          <button type="button" class="btn btn-sm" id="gov-p694-refresh">Refresh</button>
        </div>
      </div>

      <div class="p694-banner p694-banner-info">
        <strong>Governance Scope Notice:</strong> ${_esc(ov.compliance_certification_disclaimer || "Framework control mappings assist engineering remediation only and do NOT constitute formal compliance certification or legal attestation.")}
      </div>

      <div class="card">
        <div class="card-header"><h2 class="card-title">Seven-Framework Control Mapping Coverage</h2><span class="muted-xs">Mapped findings per framework (mapping only — not certification)</span></div>
        <div class="p694-fw-grid">
          ${fws.map((fw) => `<div class="p694-fw-card"><div class="p694-fw-name">${_esc(FW_PRETTY[fw] || (fwVersions[fw] && fwVersions[fw].name) || fw)}</div><div class="p694-fw-count mono">${Number(fwCounts[fw] || 0)}</div><div class="muted-xs">mapped findings</div></div>`).join("")}
        </div>
      </div>

      <div class="p694-grid-2">
        <div class="card">
          <div class="card-header"><h2 class="card-title">Technical Severity vs Business Risk</h2><span class="muted-xs">Human-readable risk comparison</span></div>
          <div id="gov-risk-chart" class="p694-chart-md" role="img" aria-label="Technical Severity versus Business Risk comparison bar chart"></div>
        </div>
        <div class="card">
          <div class="card-header"><h2 class="card-title">Dual Cryptographic Audit Ledgers (DISC-05) &amp; Ed25519 Key Custody</h2></div>
          <div class="p694-dual-grid">
            <div class="p694-ledger-box">
              <div class="kpi-label">Governance Audit Ledger</div>
              <div class="kpi-value mono">${Number(govLed.events_count || 0)}</div>
              <div class="muted-xs"><code>${_esc(govLed.ledger || "enterprise_audit.db")}</code> · RBAC, policy &amp; approval events</div>
            </div>
            <div class="p694-ledger-box">
              <div class="kpi-label">Documentation Lifecycle Ledger</div>
              <div class="kpi-value mono">${Number(docLed.events_count || 0)}</div>
              <div class="muted-xs"><code>${_esc(docLed.ledger || "doc_audit.db")}</code> · Report signing &amp; verification events</div>
            </div>
          </div>
          <div class="p694-mt-3">
            <div class="kpi-label">Ed25519 Signing Key Custody (${keys.length} Public Key(s) · Private Keys Never Exposed)</div>
            <div class="p694-mt-1">
              ${keys.length ? keys.map((k) => `<div class="mono muted-xs">Key ID: <b>${_esc(k.key_id || k.kid || "primary")}</b> · Alg: Ed25519 · Fingerprint: ${_esc(String(k.fingerprint || k.public_key_sha256 || k.public_key_b64 || "").slice(0, 24))}…</div>`).join("") : `<div class="muted-xs">Key manager initialized locally under <code>enterprise_p65_state/keys/</code>.</div>`}
            </div>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-header"><h2 class="card-title">Compliance &amp; Business Risk Attribution (${compRows.length} Findings)</h2><span class="muted-xs">Human-readable priority labels</span></div>
        <div id="gov-comp-table-host"></div>
      </div>

      <div class="p694-grid-2">
        <div class="card">
          <div class="card-header"><h2 class="card-title">RBAC 6-Role Authorization Matrix</h2><span class="badge st-info">Project Scope Enforced</span></div>
          <div id="gov-rbac-table-host"></div>
        </div>
        <div class="card">
          <div class="card-header"><h2 class="card-title">Enterprise Governance Audit Events (<code>enterprise_audit.db</code>)</h2><span class="muted-xs">${Number(govLed.events_count || 0)} recorded</span></div>
          <div id="gov-audit-table-host"></div>
        </div>
      </div>
    `;

    _initChart(document.getElementById("gov-risk-chart"), () => {
      const txtCol = _cssVar("--text-primary", "#F1F5F9");
      const mutCol = _cssVar("--text-muted", "#94A3B8");
      const gridCol = _cssVar("--border-subtle", "rgba(148,163,184,0.18)");
      const surfBg = _cssVar("--surface-primary", "#121722");
      const barLbl = { show: true, position: "top", color: txtCol, fontSize: 10.5, formatter: (p) => (p.value > 0 ? p.value : "") };
      return {
        backgroundColor: "transparent",
        tooltip: { trigger: "axis", axisPointer: { type: "shadow" }, backgroundColor: surfBg, borderColor: gridCol, textStyle: { color: txtCol } },
        legend: { top: 0, textStyle: { color: mutCol, fontSize: 11 } },
        grid: { left: 42, right: 16, top: 34, bottom: 26 },
        xAxis: { type: "category", data: ["Critical", "High", "Medium", "Low", "Verify First", "Excluded FP"], axisLabel: { color: txtCol, fontSize: 10.5 } },
        yAxis: { type: "value", axisLabel: { color: mutCol }, splitLine: { lineStyle: { color: gridCol } } },
        series: [
          { name: "Technical Severity", type: "bar", data: [techCounts.critical, techCounts.high, techCounts.medium, techCounts.low, 0, 0], itemStyle: { color: _cssVar("--chart-series-1", "#38BDF8"), borderRadius: [3, 3, 0, 0] }, label: barLbl },
          { name: "Business Priority", type: "bar", data: [bizCounts.critical, bizCounts.high, bizCounts.medium, bizCounts.low, bizCounts.verify_first, bizCounts.excluded_fp], itemStyle: { color: _cssVar("--chart-series-3", "#A78BFA"), borderRadius: [3, 3, 0, 0] }, label: barLbl },
        ],
      };
    });

    if (global.StrixDataTable) {
      _regTable(global.StrixDataTable.render(document.getElementById("gov-comp-table-host"), {
        columns: [
          { key: "finding_id", label: "Finding ID", sortable: true, mono: true, className: "u-nowrap" },
          { key: "title", label: "Finding Title", sortable: true },
          { key: "tech_sev", label: "Technical Severity", sortable: true, render: (r) => `<span class="badge sev-${_esc(String(r.tech_sev || "info").toLowerCase())}">${_esc(r.tech_sev)}</span>` },
          { key: "biz_pri", label: "Business Priority", sortable: true, render: (r) => `<span class="badge ${_esc(r.biz_cls || "st-info")}">${_esc(r.biz_pri)}</span>` },
          { key: "frameworks", label: "Mapped Controls" },
        ],
        rows: compRows.map((r) => {
          const hp = _humanPriority((r.business_risk && (r.business_risk.remediation_priority || r.business_risk.priority || r.business_risk.rating)) || r.technical_severity);
          const pcr = (r.compliance && r.compliance.potential_control_relevance) || {};
          const parts = [];
          for (const [pk, lbl] of Object.entries(FW_SHORT)) {
            const v = pcr[pk];
            if (!v || (Array.isArray(v) && !v.length)) continue;
            const s = Array.isArray(v) ? v[0].split(" ")[0] : String(v);
            parts.push(`${lbl}: ${s}`);
          }
          const mappedStr = parts.join(" · ") || (r.cwe ? `CWE: ${r.cwe}` : "—");
          return {
            finding_id: r.finding_id || "—",
            title: _red(r.title || "Untitled"),
            tech_sev: String(r.technical_severity || r.severity || "INFO").toUpperCase(),
            biz_pri: hp.label,
            biz_cls: hp.cls,
            frameworks: mappedStr,
          };
        }),
        searchable: true,
        pageSize: 12,
        emptyTitle: "No Mapped Findings",
        emptyMessage: "No mapped findings recorded for this project.",
      }));

      _regTable(global.StrixDataTable.render(document.getElementById("gov-rbac-table-host"), {
        columns: [
          { key: "role", label: "Role", sortable: true, mono: true },
          { key: "count", label: "Permissions", sortable: true, align: "right", mono: true },
          { key: "sample", label: "Authorized Capabilities" },
        ],
        rows: rolesList.map((rl) => ({
          role: String(rl.role || "role"),
          count: Array.isArray(rl.permissions) ? rl.permissions.length : 0,
          sample: Array.isArray(rl.permissions) ? rl.permissions.slice(0, 5).join(", ") : "—",
        })),
        searchable: false,
        pageSize: 10,
      }));

      const audRows = Array.isArray(aud && (aud.events || aud.items)) ? (aud.events || aud.items) : [];
      _regTable(global.StrixDataTable.render(document.getElementById("gov-audit-table-host"), {
        columns: [
          { key: "ts", label: "Timestamp", sortable: true, mono: true, className: "u-nowrap" },
          { key: "action", label: "Action", sortable: true },
          { key: "actor", label: "Actor", sortable: true, mono: true },
          { key: "hash", label: "Chain Hash", mono: true },
        ],
        rows: audRows.map((e) => ({
          ts: String(e.timestamp_utc || e.created_at || "—").slice(0, 19),
          action: e.action || e.event_type || "event",
          actor: e.actor || e.user_id || "system",
          hash: String(e.event_hash || e.sha256 || "—").slice(0, 14),
        })),
        searchable: false,
        pageSize: 10,
        emptyTitle: "0 Governance Policy Events",
        emptyMessage: `0 governance policy events in enterprise_audit.db (${Number(docLed.events_count || 0)} documentation lifecycle events are tracked separately in doc_audit.db).`,
      }));
    }

    const rbtn = document.getElementById("gov-p694-refresh");
    if (rbtn) rbtn.addEventListener("click", () => {
      if (ctx && typeof ctx.invalidateCache === "function") ctx.invalidateCache();
      renderGovernanceP694(container, ctx);
    });
  }

  // =========================================================================
  // 5. SYSTEM RESOURCES TRANSFORMATION (Section 16 — HOST VS PROCESS)
  // =========================================================================
  async function renderSystemResourcesP694(container, ctx) {
    _disposeCharts();
    const sig = ctx && ctx.signal;
    container.innerHTML = `<div class="state-box"><h4>Reading Host &amp; STRIX Process Telemetry...</h4><p>Direct /proc + cgroup v2 inspection (zero subprocess spawns).</p></div>`;
    let det = null;
    try {
      det = await _apiGet("/api/p610/resources/detailed", sig);
      if (_isStaleCtx(ctx)) return;
    } catch (err) {
      if (_isAbortErr(err) || _isStaleCtx(ctx)) return;
      container.innerHTML = `<div class="state-box" role="alert"><h4>System Resources Unavailable</h4><p>${_esc(err.message)}</p><button type="button" class="btn btn-sm" id="res-retry-btn">Retry</button></div>`;
      const rb = document.getElementById("res-retry-btn");
      if (rb) rb.addEventListener("click", () => renderSystemResourcesP694(container, ctx));
      return;
    }

    const host = det.host || {};
    const stx = det.strix_processes || {};
    const procs = Array.isArray(stx.processes) ? stx.processes : [];
    const dbf = det.database_footprint || {};
    const caches = Array.isArray(det.cache_occupancy) ? det.cache_occupancy : [];
    const pdfw = det.ephemeral_pdf_worker || {};
    const heapMb = (performance && performance.memory) ? (performance.memory.usedJSHeapSize / 1048576).toFixed(1) : "N/A";
    const dashProc = procs.find((p) => p.is_current_process) || procs.find((p) => p.service === "strix-skill-dashboard") || procs[0] || {};
    const fmtInt = (v) => Math.round(Number(v || 0)).toLocaleString();
    const fmt1 = (v) => Number(v || 0).toLocaleString(undefined, { minimumFractionDigits: 1, maximumFractionDigits: 1 });

    container.innerHTML = `
      <div class="page-head">
        <div>
          <h1>System Resources — Host vs STRIX Process Footprint</h1>
          <p class="page-sub">Measured directly from Linux <code>/proc</code> &amp; cgroup v2 (${det.subprocess_spawns || 0} subprocess spawns) · Units: MiB (RAM/DB), GiB (Disk) · ${_esc(String(det.measured_at_utc || "").slice(0, 19).replace("T", " "))}Z.</p>
        </div>
        <div class="p694-head-actions">
          <span class="badge st-online">Pure /proc Telemetry</span>
          <button type="button" class="btn btn-sm" id="res-p694-refresh">Refresh</button>
        </div>
      </div>

      <div class="p694-section-label">Host Machine Resources (OS-Wide)</div>
      <div class="kpi-grid kpi-grid-4">
        <div class="kpi-card"><div class="kpi-label">Host RAM Used</div><div class="kpi-value mono">${Number(host.ram_used_pct || 0).toFixed(1)}%</div><div class="kpi-sub">${fmtInt(host.ram_used_mib)} / ${fmtInt(host.ram_total_mib)} MiB (${fmtInt(host.ram_available_mib)} MiB avail)</div></div>
        <div class="kpi-card"><div class="kpi-label">Host Page Cache / Buffers</div><div class="kpi-value mono">${fmtInt(host.page_cache_buffers_mib)} MiB</div><div class="kpi-sub">Reclaimable OS filesystem cache</div></div>
        <div class="kpi-card"><div class="kpi-label">Host CPU Load (${host.cpu_cores || 1} Cores)</div><div class="kpi-value mono">${Number(host.load_avg_1m || 0).toFixed(2)}</div><div class="kpi-sub">5m: ${Number(host.load_avg_5m || 0).toFixed(2)} · 15m: ${Number(host.load_avg_15m || 0).toFixed(2)}</div></div>
        <div class="kpi-card"><div class="kpi-label">Host Disk Usage</div><div class="kpi-value mono">${Number(host.disk_used_pct || 0).toFixed(1)}%</div><div class="kpi-sub">${fmt1(host.disk_used_gib)} / ${fmt1(host.disk_total_gib)} GiB (${fmt1(host.disk_free_gib)} GiB free)</div></div>
      </div>

      <div class="p694-section-label">STRIX Process Footprint (Isolated From Host)</div>
      <div class="kpi-grid kpi-grid-5">
        <div class="kpi-card"><div class="kpi-label">Dashboard RSS / PSS</div><div class="kpi-value mono ok-txt">${fmt1(dashProc.rss_mib)} MiB</div><div class="kpi-sub">PSS ${fmt1(dashProc.pss_mib)} MiB · PID ${dashProc.pid || "—"}</div></div>
        <div class="kpi-card"><div class="kpi-label">Anon vs File-Backed</div><div class="kpi-value mono">${fmt1(dashProc.anon_mib)} MiB</div><div class="kpi-sub">File-backed: ${fmt1(dashProc.file_backed_mib)} MiB · Dirty: ${fmt1(dashProc.private_dirty_mib)} MiB</div></div>
        <div class="kpi-card"><div class="kpi-label">Cgroup vs Page Cache</div><div class="kpi-value mono">${dashProc.cgroup_memory_mib != null ? fmtInt(dashProc.cgroup_memory_mib) + " MiB" : "N/A"}</div><div class="kpi-sub">Reclaimable FS cache: ${dashProc.cgroup_reclaimable_file_cache_mib != null ? fmtInt(dashProc.cgroup_reclaimable_file_cache_mib) + " MiB" : "N/A"}</div></div>
        <div class="kpi-card"><div class="kpi-label">FDs / Threads / Uptime</div><div class="kpi-value mono">${dashProc.fds || 0} / ${dashProc.threads || 0}</div><div class="kpi-sub">Uptime ${_fmtUptime(dashProc.uptime_sec)} · Total STRIX RSS ${fmt1(stx.total_rss_mib)} MiB</div></div>
        <div class="kpi-card"><div class="kpi-label">Browser JS Heap</div><div class="kpi-value mono">${_esc(heapMb)} MiB</div><div class="kpi-sub">Active tab V8 heap · DBs ${fmt1(dbf.total_dbs_mib)} MiB${pdfw.invocations ? ` · PDF worker: ${pdfw.invocations} runs (${fmt1(pdfw.max_worker_peak_rss_mib)} MiB peak)` : ""}</div></div>
      </div>

      <div class="p694-grid-2">
        <div class="card">
          <div class="card-header"><h2 class="card-title">STRIX Daemon Memory Composition (MiB)</h2><span class="muted-xs">Anon vs File-Backed vs Shared</span></div>
          <div id="res-chart-mem" class="p694-chart-md" role="img" aria-label="STRIX process memory composition stacked chart"></div>
        </div>
        <div class="card">
          <div class="card-header"><h2 class="card-title">SQLite Database Footprint (${fmt1(dbf.total_dbs_mib)} MiB)</h2><span class="muted-xs">${dbf.project_dbs_count || 0} project · ${dbf.kb_dbs_count || 0} KB · ${dbf.platform_dbs_count || 0} platform</span></div>
          <div id="res-chart-db" class="p694-chart-md" role="img" aria-label="SQLite database disk footprint bar chart"></div>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Live STRIX Services (<code>/proc</code> Direct Inspection)</h2>
            <p class="card-sub">${_esc(stx.cgroup_explanation || "")}</p>
          </div>
        </div>
        <div id="res-procs-table-host"></div>
      </div>

      <div class="card">
        <div class="card-header"><h2 class="card-title">Bounded In-Memory Cache Occupancy &amp; Hit Telemetry</h2><span class="badge st-verified">All Caches Bounded LRU/TTL</span></div>
        <div id="res-cache-table-host"></div>
      </div>
    `;

    _initChart(document.getElementById("res-chart-mem"), () => {
      const txtCol = _cssVar("--text-primary", "#F1F5F9");
      const mutCol = _cssVar("--text-muted", "#94A3B8");
      const gridCol = _cssVar("--border-subtle", "rgba(148,163,184,0.18)");
      const surfBg = _cssVar("--surface-primary", "#121722");
      return {
        backgroundColor: "transparent",
        tooltip: { trigger: "axis", axisPointer: { type: "shadow" }, backgroundColor: surfBg, borderColor: gridCol, textStyle: { color: txtCol } },
        legend: { top: 0, textStyle: { color: mutCol, fontSize: 11 } },
        grid: { left: 135, right: 20, top: 32, bottom: 24 },
        xAxis: { type: "value", name: "MiB", axisLabel: { color: mutCol }, splitLine: { lineStyle: { color: gridCol } } },
        yAxis: { type: "category", data: procs.map((p) => `${p.service} (${p.pid})`), axisLabel: { color: txtCol, fontSize: 11 } },
        series: [
          { name: "Anonymous (Heap)", type: "bar", stack: "m", data: procs.map((p) => p.anon_mib), itemStyle: { color: _cssVar("--chart-series-1", "#38BDF8") } },
          { name: "File-Backed", type: "bar", stack: "m", data: procs.map((p) => p.file_backed_mib), itemStyle: { color: _cssVar("--chart-series-3", "#A78BFA") } },
          { name: "Shared Clean", type: "bar", stack: "m", data: procs.map((p) => p.shared_clean_mib), itemStyle: { color: _cssVar("--status-success", "#4ADE80") } },
        ],
      };
    });

    _initChart(document.getElementById("res-chart-db"), () => {
      const txtCol = _cssVar("--text-primary", "#F1F5F9");
      const mutCol = _cssVar("--text-muted", "#94A3B8");
      const gridCol = _cssVar("--border-subtle", "rgba(148,163,184,0.18)");
      const surfBg = _cssVar("--surface-primary", "#121722");
      return {
        backgroundColor: "transparent",
        tooltip: { trigger: "axis", axisPointer: { type: "shadow" }, backgroundColor: surfBg, borderColor: gridCol, textStyle: { color: txtCol } },
        grid: { left: 48, right: 20, top: 24, bottom: 32 },
        xAxis: { type: "category", data: [`Projects (${dbf.project_dbs_count || 0})`, `Knowledge (${dbf.kb_dbs_count || 0})`, `Platform (${dbf.platform_dbs_count || 0})`], axisLabel: { color: txtCol } },
        yAxis: { type: "value", name: "MiB", axisLabel: { color: mutCol }, splitLine: { lineStyle: { color: gridCol } } },
        series: [{ type: "bar", barMinHeight: 10, data: [dbf.project_dbs_mib || 0, dbf.kb_dbs_mib || 0, dbf.platform_dbs_mib || 0], itemStyle: { color: _cssVar("--chart-series-1", "#38BDF8"), borderRadius: [4, 4, 0, 0] }, label: { show: true, position: "top", color: txtCol, formatter: "{c} MiB" } }],
      };
    });

    if (global.StrixDataTable) {
      _regTable(global.StrixDataTable.render(document.getElementById("res-procs-table-host"), {
        columns: [
          { key: "service", label: "Service", sortable: true },
          { key: "pid", label: "PID", sortable: true, align: "right", mono: true },
          { key: "cpu", label: "Avg CPU %", sortable: true, align: "right", mono: true },
          { key: "rss", label: "RSS (MiB)", sortable: true, align: "right", mono: true },
          { key: "pss", label: "PSS (MiB)", sortable: true, align: "right", mono: true },
          { key: "anon", label: "Anon (MiB)", sortable: true, align: "right", mono: true },
          { key: "file", label: "File (MiB)", sortable: true, align: "right", mono: true },
          { key: "fds", label: "FDs", sortable: true, align: "right", mono: true },
          { key: "threads", label: "Threads", sortable: true, align: "right", mono: true },
          { key: "uptime", label: "Uptime", sortable: true, mono: true, className: "u-nowrap" },
        ],
        rows: procs.map((p) => ({
          service: p.service, pid: p.pid, cpu: Number(p.cpu_avg_pct || 0).toFixed(2),
          rss: Number(p.rss_mib || 0).toFixed(2), pss: Number(p.pss_mib || 0).toFixed(2),
          anon: Number(p.anon_mib || 0).toFixed(2), file: Number(p.file_backed_mib || 0).toFixed(2),
          fds: p.fds, threads: p.threads, uptime: _fmtUptime(p.uptime_sec),
        })),
        searchable: false,
        pageSize: 10,
      }));

      _regTable(global.StrixDataTable.render(document.getElementById("res-cache-table-host"), {
        columns: [
          { key: "name", label: "Cache Pool", sortable: true, mono: true },
          { key: "occ", label: "Occupancy", sortable: true, align: "right", mono: true },
          { key: "ttl", label: "TTL (s)", sortable: true, align: "right", mono: true },
          { key: "hits", label: "Hits", sortable: true, align: "right", mono: true },
          { key: "misses", label: "Misses", sortable: true, align: "right", mono: true },
          { key: "evictions", label: "Evictions", sortable: true, align: "right", mono: true },
        ],
        rows: caches.map((c) => ({
          name: c.name, occ: `${c.entries ?? c.size ?? 0} / ${c.maxsize ?? "?"}`,
          ttl: c.ttl_sec ?? "—", hits: c.hits ?? 0, misses: c.misses ?? 0, evictions: c.evictions ?? 0,
        })),
        searchable: false,
        pageSize: 15,
      }));
    }

    const rbtn = document.getElementById("res-p694-refresh");
    if (rbtn) rbtn.addEventListener("click", () => renderSystemResourcesP694(container));
  }

  // =========================================================================
  // 6. HISTORICAL ACTIVITY TIMELINE (Section 17)
  // =========================================================================
  async function renderActivityTimelineP694(container, ctx) {
    _disposeCharts();
    const pid = String((ctx && ctx.projectId) || "").trim();
    if (!pid || pid.toUpperCase() === "UNKNOWN") {
      container.innerHTML = `<div class="state-box"><h4>No Active CTF Session Selected</h4><p>Start or select an operator CTF session (<code>bin/strix --session My_CTF_2026</code>) to inspect the activity timeline.</p></div>`;
      return;
    }
    let curPage = 1, curCat = "", curQ = "";

    container.innerHTML = `
      <div class="page-head">
        <div>
          <h1>Historical Activity Timeline</h1>
          <p class="page-sub">Project-scoped chronological audit across executions, AG-12 verifications, findings, decisions &amp; traces · Secrets &amp; hidden reasoning redacted.</p>
        </div>
        <span class="badge st-verified">Read-Only · Bounded Pagination</span>
      </div>
      <div class="card">
        <div class="p694-toolbar-strip p694-mb-2">
          <div class="p694-chip-group" id="act-cat-chips" role="group" aria-label="Filter by Event Category"></div>
          <div class="p694-search-row">
            <input type="search" id="act-q-input" class="input" placeholder="Search component, event ID, status, source..." aria-label="Filter historical activity"/>
            <button type="button" class="btn btn-sm btn-primary" id="act-q-btn">Filter</button>
          </div>
        </div>
        <div id="act-table-host"></div>
        <div class="p694-pager" id="act-pager"></div>
      </div>
    `;

    function _actStatusBadge(st) {
      const u = String(st || "recorded").toUpperCase();
      const cls = (u.includes("CONFIRM") || u.includes("ACCEPT") || u.includes("VERIF") || u === "OK" || u === "COMPLETED" || u === "SUCCESS") ? "st-verified"
        : (u.includes("REJECT") || u.includes("FAIL") || u.includes("ERROR") || u.includes("BLOCK")) ? "st-error"
        : (u.includes("INCONC") || u.includes("WARN") || u.includes("PEND") || u.includes("INTERR")) ? "st-warning" : "st-muted";
      return `<span class="badge ${cls}">${_esc(u.replace(/_/g, " "))}</span>`;
    }
    function _actCatBadge(cat) {
      const u = String(cat || "event").toUpperCase();
      const cls = u === "VERIFICATION" ? "st-review" : (u === "FINDING" ? "st-warning" : (u === "EXECUTION" ? "st-info" : "st-muted"));
      return `<span class="badge ${cls}">${_esc(u)}</span>`;
    }

    async function load() {
      const host = document.getElementById("act-table-host");
      if (!host) return;
      host.innerHTML = `<div class="muted-xs" role="status" aria-live="polite">Loading activity timeline...</div>`;
      try {
        const url = `/api/p610/activity/timeline?project_id=${encodeURIComponent(pid)}&page=${curPage}&limit=25&category=${encodeURIComponent(curCat)}&q=${encodeURIComponent(curQ)}`;
        const data = await _apiGet(url, ctx && ctx.signal);
        if (_isStaleCtx(ctx) || !document.body.contains(host)) return;
        const chipsEl = document.getElementById("act-cat-chips");
        if (chipsEl) {
          const cats = data.categories || {};
          const keys = ["", ...Object.keys(cats).sort()];
          chipsEl.innerHTML = keys.map((k) => {
            const pretty = k ? k.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase()) : "All";
            const lbl = k ? `${pretty} (${cats[k]})` : `All (${data.total_events})`;
            return `<button type="button" class="btn btn-sm ${curCat === k ? "btn-primary" : ""}" aria-pressed="${curCat === k}" data-act-cat="${_esc(k)}">${_esc(lbl)}</button>`;
          }).join("");
          chipsEl.querySelectorAll("[data-act-cat]").forEach((b) => {
            b.addEventListener("click", () => { curCat = b.getAttribute("data-act-cat"); curPage = 1; load(); });
          });
        }
        if (global.StrixDataTable) {
          _regTable(global.StrixDataTable.render(host, {
            columns: [
              { key: "ts", label: "Timestamp", sortable: true, mono: true, render: (r) => `<span class="mono u-nowrap" style="font-size:11.5px;">${_esc(r.ts)}</span>` },
              { key: "component", label: "Component", sortable: true, render: (r) => `<span class="mono u-truncate" style="display:inline-block;max-width:165px;vertical-align:middle;" title="${_esc(r.component)}">${_esc(r.component)}</span>` },
              { key: "category", label: "Category", sortable: true, render: (r) => _actCatBadge(r.category) },
              { key: "status", label: "Recorded Status", sortable: true, render: (r) => _actStatusBadge(r.status) },
              { key: "duration", label: "Duration", sortable: true, align: "right", mono: true, className: "u-nowrap" },
              { key: "summary", label: "Sanitized Event Summary", render: (r) => `<span style="display:inline-block;max-width:300px;white-space:normal;word-break:break-word;line-height:1.35;">${_esc(r.summary)}</span>` },
              { key: "source", label: "Source Attribution", sortable: true, render: (r) => `<span class="mono u-truncate" style="display:inline-block;max-width:150px;vertical-align:middle;" title="${_esc(r.source)}">${_esc(r.source)}</span>` },
            ],
            rows: (data.items || []).map((ev) => ({
              ts: String(ev.timestamp || "—").slice(0, 19).replace("T", " "),
              component: ev.component || "—",
              category: String(ev.category || "event").toUpperCase(),
              status: ev.status || "recorded",
              duration: ev.duration_ms != null ? `${Number(ev.duration_ms).toFixed(0)} ms` : "—",
              summary: _red(ev.summary || ""),
              source: ev.source || "state.db",
              _raw: ev,
            })),
            searchable: false,
            columnToggle: true,
            pageSize: 25,
            serverTotalCount: Number(data.total_filtered || data.total_events || 0),
            emptyTitle: "No Matching Activity",
            emptyMessage: "No historical activity records match the active category or filter.",
            onRowClick: (r) => {
              if (typeof global.StrixOpenDrawer === "function") {
                const ev = r._raw || {};
                global.StrixOpenDrawer(`Activity Event: ${r.component} (${r.category})`, `
                  <div class="p610-detail-kv">
                    <div><span class="muted-xs">Timestamp (UTC)</span><div class="mono">${_esc(r.ts)}</div></div>
                    <div><span class="muted-xs">Component</span><div class="mono">${_esc(r.component)}</div></div>
                    <div><span class="muted-xs">Category</span><div>${_actCatBadge(r.category)}</div></div>
                    <div><span class="muted-xs">Recorded Status</span><div>${_actStatusBadge(r.status)}</div></div>
                    <div><span class="muted-xs">Duration</span><div class="mono">${_esc(r.duration)}</div></div>
                    <div><span class="muted-xs">Source</span><div class="mono">${_esc(r.source)}</div></div>
                  </div>
                  <div class="p694-mt-2"><div class="muted-xs">Full Sanitized Event Summary</div><pre class="p610-pre p610-pre-tall" tabindex="0">${_esc(_red(ev.summary || r.summary || "—"))}</pre></div>
                `);
              }
            },
          }));
        }
        const pager = document.getElementById("act-pager");
        if (pager) {
          pager.innerHTML = `
            <span class="muted-xs" aria-live="polite">Page ${data.page} of ${data.total_pages} (${Number(data.total_filtered || 0).toLocaleString()} matched / ${Number(data.total_events || 0).toLocaleString()} recorded) · ${_esc(data.privacy_notice)}</span>
            <div class="p694-head-actions">
              <button type="button" class="btn btn-sm" id="act-prev" ${data.page <= 1 ? "disabled" : ""}>Previous</button>
              <button type="button" class="btn btn-sm" id="act-next" ${data.page >= data.total_pages ? "disabled" : ""}>Next</button>
            </div>
          `;
          const pb = document.getElementById("act-prev"), nb = document.getElementById("act-next");
          if (pb) pb.addEventListener("click", () => { if (curPage > 1) { curPage--; load(); } });
          if (nb) nb.addEventListener("click", () => { if (curPage < data.total_pages) { curPage++; load(); } });
        }
      } catch (e) {
        host.innerHTML = `<div class="state-box" role="alert"><h4>Activity Timeline Error</h4><p>${_esc(e.message)}</p><button type="button" class="btn btn-sm" id="act-retry-btn">Retry</button></div>`;
        const rb = document.getElementById("act-retry-btn");
        if (rb) rb.addEventListener("click", load);
      }
    }

    const qBtn = document.getElementById("act-q-btn");
    const qInp = document.getElementById("act-q-input");
    if (qBtn) qBtn.addEventListener("click", () => { curQ = (qInp && qInp.value) || ""; curPage = 1; load(); });
    if (qInp) qInp.addEventListener("keydown", (e) => { if (e.key === "Enter") { curQ = qInp.value; curPage = 1; load(); } });
    await load();
  }

  global.StrixP694Enhancements = {
    attachArchitectureExplorerCompanion,
    renderKnowledgeBaseP694,
    renderModelRouterP694,
    renderGovernanceP694,
    renderSystemResourcesP694,
    renderActivityTimelineP694,
    dispose: _disposeCharts,
  };
})(window);
