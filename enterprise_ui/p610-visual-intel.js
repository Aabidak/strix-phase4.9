/**
 * Hybrid STRIX Phase 6.10 — Clean-Room ARTEX-Inspired Visual Intelligence Module (Lazy-Loaded).
 * Zero AGPL-3.0 code copied; independently implemented for STRIX's Obsidian Precision + Cytoscape + StrixDataTable.
 * Loaded on-demand via CSP-compliant script loader (0 bytes added to cold boot transfer).
 *
 * Covers:
 *   - Section 10: Project-Scoped Read-Only Asset Inventory Explorer (Graph + Cascading Folds + Tree + Table)
 *   - Section 11: 7-Layer Traceable Evidence Lineage Visualization (Recorded vs Documented Derived Edges)
 *   - Section 12: Read-Only Sanitized Historical HTTP Traffic Inspector (Zero Replay / Zero Proxy)
 *   - Section 18: Documentation Studio Archive Metadata, Retention Policy, Staleness & Attachment Index
 */
(function (global) {
  "use strict";

  const _cyInstances = [];
  const _activeTables = [];
  const _themeUnsubs = [];
  const _resizeObs = [];

  function _disposeCy() {
    while (_cyInstances.length) {
      const cy = _cyInstances.pop();
      try { if (cy && typeof cy.destroy === "function") cy.destroy(); } catch (_) {}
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
  }

  function _regTable(tbl) {
    if (tbl && typeof tbl.destroy === "function") _activeTables.push(tbl);
    return tbl;
  }

  function _bindCyLifecycle(cy, stageEl, buildStyleFn) {
    if (global.StrixThemeEngine && typeof global.StrixThemeEngine.onChange === "function" && typeof buildStyleFn === "function") {
      const unsub = global.StrixThemeEngine.onChange(() => {
        setTimeout(() => { try { if (cy && !cy.destroyed()) cy.style(buildStyleFn()); } catch (_) {} }, 16);
      });
      if (typeof unsub === "function") _themeUnsubs.push(unsub);
    }
    if (stageEl && typeof ResizeObserver === "function") {
      const ro = new ResizeObserver(() => {
        try { if (cy && !cy.destroyed()) cy.resize(); } catch (_) {}
      });
      ro.observe(stageEl);
      _resizeObs.push(ro);
    }
  }

  function _prettyType(t) {
    return String(t || "").replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
  }

  function _methodBadge(m) {
    const u = String(m || "GET").toUpperCase();
    const cls = u === "POST" ? "st-review" : (u === "PUT" || u === "PATCH") ? "st-warning" : u === "DELETE" ? "st-error" : "st-info";
    return `<span class="badge ${cls}">${_esc(u)}</span>`;
  }

  function _statusCodeBadge(code) {
    const n = Number(code);
    if (!n) return "";
    const cls = n >= 500 ? "st-error" : n >= 400 ? "st-warning" : n >= 300 ? "st-info" : "st-ok";
    return `<span class="badge ${cls}">${_esc(n)}</span>`;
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

  async function _apiGet(url) {
    const hdrs = (global.StrixAuth && global.StrixAuth.buildHeaders) ? global.StrixAuth.buildHeaders({}, false) : {};
    const r = await fetch(url, { headers: hdrs });
    if (!r.ok) {
      let msg = `HTTP ${r.status}`;
      try { const j = await r.json(); if (j && j.detail) msg = String(j.detail); } catch (_) {}
      throw new Error(msg);
    }
    return r.json();
  }

  async function _ensureCytoscape() {
    if (global.cytoscape) return global.cytoscape;
    if (global.StrixVisualBrainStudio && global.StrixVisualBrainStudio.loadCytoscape) {
      await global.StrixVisualBrainStudio.loadCytoscape();
      return global.cytoscape;
    }
    await new Promise((resolve, reject) => {
      const sc = document.createElement("script");
      sc.src = "/api/observability/p69/vendor/cytoscape/cytoscape.min.js";
      sc.onload = resolve;
      sc.onerror = reject;
      document.head.appendChild(sc);
    });
    return global.cytoscape;
  }

  function _openDetailDrawer(title, htmlBody) {
    if (typeof global.StrixOpenDrawer === "function") {
      global.StrixOpenDrawer(title, htmlBody);
      return;
    }
    const bd = document.getElementById("detail-drawer");
    const t = document.getElementById("drawer-title");
    const b = document.getElementById("drawer-body");
    if (!bd || !t || !b) return;
    t.textContent = title;
    b.innerHTML = htmlBody;
    bd.classList.add("open");
  }

  // =========================================================================
  // 1. PROJECT-SCOPED ASSET INVENTORY EXPLORER (Section 10)
  // =========================================================================
  async function renderAssetInventoryP610(container, ctx) {
    _disposeCy();
    const pid = String((ctx && ctx.projectId) || "").trim();
    if (!pid || pid.toUpperCase() === "UNKNOWN") {
      container.innerHTML = `<div class="state-box"><h4>No Active CTF Session Selected</h4><p>Start or select an operator CTF session (<code>bin/strix --session My_CTF_2026</code>) to inspect the asset inventory.</p></div>`;
      return;
    }
    container.innerHTML = `<div class="state-box"><h4>Loading Authorized Asset Inventory...</h4><p>Reading recorded project assets from <code>${_esc(pid)}/state.db</code> (?mode=ro).</p></div>`;

    let data = null;
    try {
      data = await _apiGet(`/api/p610/assets/inventory?project_id=${encodeURIComponent(pid)}`);
    } catch (err) {
      container.innerHTML = `<div class="state-box" role="alert"><h4>Asset Inventory Unavailable</h4><p>${_esc(err.message)}</p><button type="button" class="btn btn-sm" id="p610-asset-retry">Retry</button></div>`;
      const rb = document.getElementById("p610-asset-retry");
      if (rb) rb.addEventListener("click", () => renderAssetInventoryP610(container, ctx));
      return;
    }

    const sum = data.summary || {};
    const assets = Array.isArray(data.assets) ? data.assets : [];
    const byType = sum.by_type || {};
    const missing = Array.isArray(data.missing_data_indicators) ? data.missing_data_indicators : [];
    const dups = Array.isArray(data.duplicates) ? data.duplicates : [];
    const typeColors = {
      root_domain: "#38BDF8", subdomain: "#818CF8", endpoint: "#4ADE80",
      component: "#F59E0B", trust_boundary: "#F472B6", parameter: "#2DD4BF",
      application: "#A78BFA", fold_group: "#64748B",
    };
    let viewMode = "graph";
    let filterType = "", filterQ = "";

    container.innerHTML = `
      <div class="page-head">
        <div>
          <h1>Authorized Asset Inventory Explorer</h1>
          <p class="page-sub">Project <code>${_esc(_red(data.project_id))}</code> (${_esc(_red(data.primary_domain))}) · Read-only hierarchy, duplicate identification &amp; evidence attribution · Zero active discovery.</p>
        </div>
        <div class="p694-head-actions">
          <span class="badge st-verified">Read-Only Authorized Scope</span>
          <button type="button" class="btn btn-sm btn-primary" data-asset-view="graph">Hierarchy Graph</button>
          <button type="button" class="btn btn-sm" data-asset-view="tree">Expandable Tree</button>
          <button type="button" class="btn btn-sm" data-asset-view="table">Inventory Table</button>
        </div>
      </div>

      <div class="kpi-grid kpi-grid-5">
        <div class="kpi-card"><div class="kpi-label">Total Recorded Assets</div><div class="kpi-value mono">${Number(sum.total_assets || 0)}</div><div class="kpi-sub">${Object.keys(byType).length} canonical types</div></div>
        <div class="kpi-card"><div class="kpi-label">Subdomains / Domains</div><div class="kpi-value mono">${Number(byType.subdomain || 0) + Number(byType.root_domain || 0)}</div><div class="kpi-sub">${Number(byType.subdomain || 0)} subdomains · ${Number(byType.root_domain || 0)} root</div></div>
        <div class="kpi-card"><div class="kpi-label">Endpoints &amp; Services</div><div class="kpi-value mono">${Number(byType.endpoint || 0)}</div><div class="kpi-sub">${Number(byType.component || 0)} components · ${Number(byType.trust_boundary || 0)} boundaries</div></div>
        <div class="kpi-card"><div class="kpi-label">Duplicates Identified</div><div class="kpi-value mono">${Number(sum.duplicates_detected || 0)}</div><div class="kpi-sub">Cross-table canonical dedup</div></div>
        <div class="kpi-card"><div class="kpi-label">Cascading Fold Groups</div><div class="kpi-value mono">${Number(sum.folded_groups || 0)}</div><div class="kpi-sub">Cap: ${Number((data.graph && data.graph.fold_limit_per_group) || 20)}/group (click to expand)</div></div>
      </div>

      ${missing.length ? `<div class="p694-banner p694-banner-info"><strong>Data Provenance &amp; Missing-Data Indicators:</strong> ${_esc(missing.join(" · "))}</div>` : ""}

      <div class="card">
        <div class="p694-toolbar-strip p694-mb-2">
          <div class="p694-chip-group" id="p610-asset-type-chips" role="group" aria-label="Filter assets by type and color legend">
            <button type="button" class="btn btn-sm btn-primary" aria-pressed="true" data-atype="">All (${assets.length})</button>
            ${Object.entries(byType).sort((a, b) => b[1] - a[1]).map(([t, c]) => `<button type="button" class="btn btn-sm" aria-pressed="false" data-atype="${_esc(t)}"><span class="p610-type-dot" style="background:${typeColors[t] || "#94A3B8"}" aria-hidden="true"></span>${_esc(_prettyType(t))} (${c})</button>`).join("")}
          </div>
          <div class="p694-search-row">
            <input type="search" id="p610-asset-search" class="input" placeholder="Filter host, path, technology, provenance..." aria-label="Filter assets"/>
            <button type="button" class="btn btn-sm" id="p610-asset-zin" aria-label="Zoom in asset graph">+</button>
            <button type="button" class="btn btn-sm" id="p610-asset-zout" aria-label="Zoom out asset graph">&minus;</button>
            <button type="button" class="btn btn-sm" id="p610-asset-fit">Fit Graph</button>
          </div>
        </div>
        <div id="p610-asset-graph-stage" class="p610-graph-stage" role="region" aria-label="Authorized Asset Inventory Graph"></div>
        <div id="p610-asset-tree-stage" hidden></div>
        <div id="p610-asset-table-stage" hidden></div>
      </div>

      ${dups.length ? `
      <div class="card">
        <div class="card-header"><h2 class="card-title">Identified Cross-Table Duplicate Asset References (${dups.length})</h2><span class="muted-xs">Preserved without mutating source DBs</span></div>
        <div id="p610-asset-dups-host"></div>
      </div>` : ""}
    `;

    const assetById = {};
    assets.forEach((a) => { assetById[a.asset_id] = a; });

    function showAssetDetail(a) {
      if (!a) return;
      _openDetailDrawer(`Asset: ${_red(a.name)}`, `
        <div class="p610-detail-kv">
          <div><span class="muted-xs">Asset ID</span><div class="mono">${_esc(a.asset_id)}</div></div>
          <div><span class="muted-xs">Type</span><div><span class="badge st-info">${_esc(a.asset_type)}</span></div></div>
          <div><span class="muted-xs">Scope Status</span><div><span class="badge st-verified">${_esc(a.scope_status)}</span></div></div>
          <div><span class="muted-xs">Live Status</span><div>${_esc(a.live_status || "recorded")}</div></div>
          <div><span class="muted-xs">Evidence References</span><div class="mono">${Number(a.evidence_count || 0)}</div></div>
          <div><span class="muted-xs">Associated Findings</span><div class="mono">${Number(a.findings_count || 0)}</div></div>
          <div><span class="muted-xs">First Seen</span><div class="mono">${_esc(a.first_seen_at || "—")}</div></div>
          <div><span class="muted-xs">Last Seen</span><div class="mono">${_esc(a.last_seen_at || "—")}</div></div>
          <div><span class="muted-xs">Provenance</span><div class="mono">${_esc(a.provenance || "state.db")}</div></div>
          <div><span class="muted-xs">Technologies</span><div>${(a.technologies || []).length ? (a.technologies || []).map((t) => `<span class="badge">${_esc(t)}</span>`).join(" ") : "—"}</div></div>
        </div>
        ${a.url ? `<div class="p694-mt-2"><div class="muted-xs">Recorded URL</div><pre class="p610-pre">${_esc(_red(a.url))}</pre></div>` : ""}
      `);
    }

    let cyInst = null;
    async function mountGraph() {
      const stage = document.getElementById("p610-asset-graph-stage");
      if (!stage) return;
      const cytoscape = await _ensureCytoscape();

      const buildAssetStyle = () => {
        const surfBg = _cssVar("--surface-primary", "#121722");
        const txtCol = _cssVar("--text-primary", "#F1F5F9");
        const edgeCol = _cssVar("--graph-edge", "#64748B");
        const accCol = _cssVar("--accent-primary", "#38BDF8");
        return [
          {
            selector: "node",
            style: {
              label: "data(label)", "font-size": 11, "font-weight": 600, color: txtCol,
              "background-color": surfBg, "border-color": "data(color)", "border-width": 2,
              shape: "round-rectangle", width: "label", height: 28, padding: "7px 10px",
              "text-valign": "center", "text-halign": "center", "text-max-width": 165, "text-wrap": "ellipsis",
            },
          },
          { selector: "node[?folded]", style: { "border-style": "dashed", "background-color": "rgba(56,189,248,0.16)" } },
          {
            selector: "edge",
            style: {
              width: 1.5, "line-color": edgeCol, "target-arrow-color": edgeCol,
              "target-arrow-shape": "triangle", "curve-style": "bezier", opacity: 0.8,
            },
          },
          { selector: ":selected", style: { "border-width": 3, "border-color": accCol } },
        ];
      };

      const gNodes = (data.graph && data.graph.nodes) || [];
      const gEdges = (data.graph && data.graph.edges) || [];
      const elements = [
        ...gNodes.map((n) => ({
          data: {
            id: n.id, label: _red(n.label), asset_type: n.asset_type,
            color: typeColors[n.asset_type] || "#94A3B8",
            folded: Boolean(n.folded), hidden_ids: n.hidden_ids || [],
            findings_count: Number(n.findings_count || 0),
          },
        })),
        ...gEdges.map((e) => ({
          data: { id: e.id, source: e.source, target: e.target, relation: e.relation },
        })),
      ];

      if (cyInst) { try { cyInst.destroy(); } catch (_) {} }
      const stageW = Math.max(960, stage.clientWidth || 1100);
      const stageH = Math.max(430, stage.clientHeight || 470);
      cyInst = cytoscape({
        container: stage,
        elements,
        layout: {
          name: "cose",
          animate: false,
          boundingBox: { x1: 0, y1: 0, w: stageW, h: stageH },
          padding: 22,
          nodeRepulsion: () => 4800,
          idealEdgeLength: () => 74,
          nodeOverlap: 18,
          componentSpacing: 40,
          gravity: 1.5,
          fit: true,
        },
        style: buildAssetStyle(),
      });
      // Ensure wide horizontal readability (prevent narrow vertical aspect collapse)
      try {
        cyInst.resize();
        cyInst.fit(undefined, 22);
        if (cyInst.zoom() < 0.52) {
          cyInst.zoom({ level: 0.68, renderedPosition: { x: stageW / 2, y: stageH / 2 } });
          cyInst.center();
        }
      } catch (_) {}
      _cyInstances.push(cyInst);
      _bindCyLifecycle(cyInst, stage, buildAssetStyle);

      cyInst.on("tap", "node", (evt) => {
        const nd = evt.target;
        if (nd.data("folded")) {
          const hids = nd.data("hidden_ids") || [];
          const listHtml = hids.map((hid) => {
            const a = assetById[hid];
            return a ? `<li><strong>${_esc(_red(a.name))}</strong> · ${_esc(a.provenance)} · Findings: ${a.findings_count}</li>` : "";
          }).join("");
          _openDetailDrawer(`Folded Group (${hids.length} Assets)`, `<p class="muted-xs">Grouped to preserve graph legibility (top 20 shown directly on canvas). Click Inventory Table to search all items.</p><ul class="p694-alt-list">${listHtml}</ul>`);
        } else {
          showAssetDetail(assetById[nd.id()]);
        }
      });
    }

    function filteredAssets() {
      const ql = filterQ.trim().toLowerCase();
      return assets.filter((a) =>
        (!filterType || a.asset_type === filterType) &&
        (!ql || `${a.name} ${a.asset_type} ${a.provenance} ${(a.technologies || []).join(" ")}`.toLowerCase().includes(ql))
      );
    }

    function renderTree() {
      const host = document.getElementById("p610-asset-tree-stage");
      if (!host) return;
      const list = filteredAssets();
      const groups = {};
      list.forEach((a) => { (groups[a.asset_type] = groups[a.asset_type] || []).push(a); });
      host.innerHTML = Object.entries(groups).map(([tp, items]) => `
        <details class="p610-tree-group" open>
          <summary><strong>${_esc(tp.toUpperCase())}</strong> <span class="badge">${items.length}</span></summary>
          <div class="p610-tree-items">
            ${items.slice(0, 60).map((a) => `
              <button type="button" class="p610-tree-row" data-open-asset="${_esc(a.asset_id)}">
                <span class="mono">${_esc(_red(a.name))}</span>
                <span class="p694-head-actions">
                  <span class="badge">${_esc(a.scope_status)}</span>
                  <span class="badge ${a.findings_count > 0 ? "st-warning" : ""}">Findings: ${a.findings_count}</span>
                  <span class="muted-xs">Ev: ${a.evidence_count}</span>
                </span>
              </button>
            `).join("")}
            ${items.length > 60 ? `<div class="muted-xs p694-mt-1">Showing first 60 of ${items.length} in tree — switch to Inventory Table for virtualized browsing.</div>` : ""}
          </div>
        </details>
      `).join("") || `<p class="muted-xs">No assets match current filter.</p>`;
      host.querySelectorAll("[data-open-asset]").forEach((btn) => {
        btn.addEventListener("click", () => showAssetDetail(assetById[btn.getAttribute("data-open-asset")]));
      });
    }

    function renderTable() {
      const host = document.getElementById("p610-asset-table-stage");
      if (!host || !global.StrixDataTable) return;
      const list = filteredAssets();
      _regTable(global.StrixDataTable.render(host, {
        columns: [
          { key: "name", label: "Asset", sortable: true, mono: true },
          { key: "asset_type", label: "Type", sortable: true, render: (r) => `<span class="badge st-info">${_esc(_prettyType(r.asset_type))}</span>` },
          { key: "scope_status", label: "Scope", sortable: true, render: (r) => `<span class="badge st-verified">${_esc(_prettyType(r.scope_status))}</span>` },
          { key: "findings_count", label: "Findings", sortable: true, align: "right", mono: true },
          { key: "evidence_count", label: "Evidence", sortable: true, align: "right", mono: true },
          { key: "last_seen", label: "Last Seen", sortable: true, mono: true, className: "u-nowrap" },
          { key: "provenance", label: "Provenance", sortable: true, mono: true },
        ],
        rows: list.map((a) => ({
          name: _red(a.name), asset_type: a.asset_type, scope_status: a.scope_status,
          findings_count: Number(a.findings_count || 0), evidence_count: Number(a.evidence_count || 0),
          last_seen: String(a.last_seen_at || "—").slice(0, 19).replace("T", " "),
          provenance: a.provenance || "state.db", _aid: a.asset_id,
        })),
        searchable: false,
        columnToggle: true,
        virtualize: true,
        viewportHeight: 380,
        pageSize: 200,
        onRowClick: (r) => showAssetDetail(assetById[r._aid]),
      }));
    }

    function syncView() {
      const g = document.getElementById("p610-asset-graph-stage");
      const t = document.getElementById("p610-asset-tree-stage");
      const tb = document.getElementById("p610-asset-table-stage");
      if (g) g.hidden = viewMode !== "graph";
      if (t) t.hidden = viewMode !== "tree";
      if (tb) tb.hidden = viewMode !== "table";
      if (viewMode === "graph") {
        if (!cyInst) mountGraph();
        else setTimeout(() => { try { cyInst.resize(); cyInst.fit(undefined, 24); } catch (_) {} }, 50);
      } else if (viewMode === "tree") {
        renderTree();
      } else {
        renderTable();
      }
    }

    container.querySelectorAll("[data-asset-view]").forEach((btn) => {
      btn.addEventListener("click", () => {
        viewMode = btn.getAttribute("data-asset-view");
        container.querySelectorAll("[data-asset-view]").forEach((b) => b.classList.toggle("btn-primary", b === btn));
        syncView();
      });
    });
    container.querySelectorAll("[data-atype]").forEach((btn) => {
      btn.addEventListener("click", () => {
        filterType = btn.getAttribute("data-atype");
        container.querySelectorAll("[data-atype]").forEach((b) => {
          const isAct = b === btn;
          b.classList.toggle("btn-primary", isAct);
          b.setAttribute("aria-pressed", String(isAct));
        });
        if (viewMode === "graph" && cyInst) {
          cyInst.nodes().forEach((n) => n.style("opacity", (!filterType || n.data("asset_type") === filterType || n.data("asset_type") === "root_domain") ? 1 : 0.18));
        } else {
          syncView();
        }
      });
    });
    const searchEl = document.getElementById("p610-asset-search");
    if (searchEl) searchEl.addEventListener("input", () => {
      filterQ = searchEl.value;
      if (viewMode === "graph" && cyInst) {
        const ql = filterQ.trim().toLowerCase();
        const matched = cyInst.nodes().filter((n) => {
          const tOk = !filterType || n.data("asset_type") === filterType || n.data("asset_type") === "root_domain";
          const qOk = !ql || String(n.data("label") || "").toLowerCase().includes(ql) || String(n.data("asset_type") || "").toLowerCase().includes(ql);
          return tOk && qOk;
        });
        cyInst.nodes().style("opacity", 0.14);
        matched.style("opacity", 1);
        if (ql && matched.length > 0 && matched.length <= 15) {
          try { cyInst.fit(matched, 50); } catch (_) {}
        }
      } else {
        syncView();
      }
    });
    const fitBtn = document.getElementById("p610-asset-fit");
    if (fitBtn) fitBtn.addEventListener("click", () => { if (cyInst) try { cyInst.fit(undefined, 28); } catch (_) {} });
    const zinBtn = document.getElementById("p610-asset-zin");
    if (zinBtn) zinBtn.addEventListener("click", () => { if (cyInst) try { cyInst.zoom({ level: Math.min(2.4, cyInst.zoom() * 1.25), renderedPosition: { x: cyInst.width() / 2, y: cyInst.height() / 2 } }); } catch (_) {} });
    const zoutBtn = document.getElementById("p610-asset-zout");
    if (zoutBtn) zoutBtn.addEventListener("click", () => { if (cyInst) try { cyInst.zoom({ level: Math.max(0.25, cyInst.zoom() * 0.8), renderedPosition: { x: cyInst.width() / 2, y: cyInst.height() / 2 } }); } catch (_) {} });

    if (dups.length && global.StrixDataTable) {
      _regTable(global.StrixDataTable.render(document.getElementById("p610-asset-dups-host"), {
        columns: [
          { key: "asset_id", label: "Duplicate Ref", mono: true },
          { key: "canonical_key", label: "Canonical Key", mono: true },
          { key: "duplicate_of", label: "Primary Asset ID", mono: true },
          { key: "source", label: "Source", mono: true },
        ],
        rows: dups.map((d) => ({ asset_id: d.asset_id, canonical_key: _red(d.canonical_key), duplicate_of: d.duplicate_of, source: d.source || "state.db" })),
        searchable: false,
        pageSize: 10,
      }));
    }

    await mountGraph();
  }

  // =========================================================================
  // 2. 7-LAYER TRACEABLE EVIDENCE LINEAGE VISUALIZATION (Section 11)
  // =========================================================================
  async function renderEvidenceLineageP610(container, projectId) {
    _disposeCy();
    const pid = String(projectId || "").trim();
    if (!pid || pid.toUpperCase() === "UNKNOWN") {
      container.innerHTML = `<div class="state-box"><h4>No Active CTF Session Selected</h4><p>Start or select an operator CTF session (<code>bin/strix --session My_CTF_2026</code>) to inspect evidence lineage.</p></div>`;
      return;
    }
    container.innerHTML = `<div class="muted-xs">Building 7-layer Evidence Lineage DAG from stored SQLite records...</div>`;

    let data = null;
    try {
      data = await _apiGet(`/api/p610/evidence/lineage?project_id=${encodeURIComponent(pid)}`);
    } catch (err) {
      container.innerHTML = `<div class="state-box" role="alert"><h4>Evidence Lineage Unavailable</h4><p>${_esc(err.message)}</p><button type="button" class="btn btn-sm" id="lin-retry-btn">Retry</button></div>`;
      const rb = document.getElementById("lin-retry-btn");
      if (rb) rb.addEventListener("click", () => renderEvidenceLineageP610(container, projectId));
      return;
    }

    const sum = data.summary || {};
    const layers = Array.isArray(data.layers) ? data.layers : [];
    const nodes = Array.isArray(data.nodes) ? data.nodes : [];
    const edges = Array.isArray(data.edges) ? data.edges : [];

    container.innerHTML = `
      <div class="p694-banner p694-banner-info p694-mb-2">
        <strong>Evidence Lineage Provenance Policy:</strong> ${_esc(data.integrity_policy || "Every edge cites an exact source_table + source_id; zero fabricated links; zero finding mutations.")}
      </div>
      <div class="p694-toolbar-strip p694-mb-2">
        <div class="p694-strip-left">
          <span class="badge st-info">${Number(sum.total_nodes || 0)} Nodes</span>
          <span class="badge st-verified">Recorded Edges: ${Number(sum.recorded_edges || 0)}</span>
          <span class="badge st-warning">Documented Derived: ${Number(sum.documented_derived_edges || 0)}</span>
          <span class="p694-edge-key"><i class="p694-line-solid"></i> Recorded FK</span>
          <span class="p694-edge-key"><i class="p694-line-dashed"></i> Documented Derived</span>
        </div>
        <div class="p694-head-actions">
          <button type="button" class="btn btn-sm" id="lin-zin-btn" aria-label="Zoom in lineage DAG">+</button>
          <button type="button" class="btn btn-sm" id="lin-zout-btn" aria-label="Zoom out lineage DAG">&minus;</button>
          <button type="button" class="btn btn-sm" id="lin-fit-btn">Fit DAG</button>
          <button type="button" class="btn btn-sm" id="lin-toggle-tbl" aria-pressed="false">Edge Provenance Table</button>
        </div>
      </div>

      <div class="p610-layer-strip" role="group" aria-label="Focus evidence lineage layer">
        ${layers.map((l) => `<button type="button" class="p610-layer-pill" data-lin-layer="${l.layer}" aria-pressed="false"><span class="muted-xs">L${l.layer}</span><strong>${_esc(l.name)}</strong><span class="badge">${l.count}</span></button>`).join("")}
      </div>

      <div id="p610-lineage-graph" class="p610-graph-stage" role="region" aria-label="7-Layer Evidence Lineage Graph"></div>
      <div id="p610-lineage-inspector" class="p610-provenance-bar muted-xs" aria-live="polite">Click any node, edge, or layer pill above to inspect its traceable SQLite <code>source_table</code> and <code>source_id</code>.</div>
      <div id="p610-lineage-table-host" class="p694-mt-3" hidden></div>
    `;

    const cytoscape = await _ensureCytoscape();
    const stage = document.getElementById("p610-lineage-graph");
    const layerColors = ["#38BDF8", "#2DD4BF", "#A78BFA", "#F59E0B", "#4ADE80", "#818CF8", "#34D399"];

    const buildLineageStyle = () => {
      const surfBg = _cssVar("--surface-primary", "#121722");
      const txtCol = _cssVar("--text-primary", "#F1F5F9");
      const accCol = _cssVar("--accent-primary", "#38BDF8");
      const warnCol = _cssVar("--status-warning", "#F59E0B");
      return [
        {
          selector: "node",
          style: {
            label: "data(label)", "font-size": 11, color: txtCol,
            "background-color": surfBg, "border-color": "data(color)", "border-width": 2,
            shape: "round-rectangle", width: 178, height: 32,
            "text-valign": "center", "text-halign": "center", "text-max-width": 164, "text-wrap": "ellipsis",
          },
        },
        {
          selector: "edge[relationship_type = 'recorded']",
          style: { width: 1.5, "line-color": accCol, "target-arrow-color": accCol, "target-arrow-shape": "triangle", "curve-style": "bezier", opacity: 0.8 },
        },
        {
          selector: "edge[relationship_type = 'documented_derived']",
          style: { width: 1.4, "line-style": "dashed", "line-color": warnCol, "target-arrow-color": warnCol, "target-arrow-shape": "triangle", "curve-style": "bezier", opacity: 0.75 },
        },
        { selector: ":selected", style: { "border-width": 3, width: 2.5 } },
      ];
    };

    // Deterministic layered left-to-right coordinates (zero non-deterministic force jitter)
    const byLayer = {};
    nodes.forEach((n) => { (byLayer[n.layer] = byLayer[n.layer] || []).push(n); });
    const elements = [];
    for (const [lStr, lNodes] of Object.entries(byLayer)) {
      const li = Number(lStr);
      lNodes.forEach((n, idx) => {
        elements.push({
          data: { id: n.id, label: _red(n.label), layer: li, color: layerColors[li % layerColors.length], raw: n },
          position: { x: li * 215, y: idx * 50 },
        });
      });
    }
    edges.forEach((e) => {
      elements.push({
        data: {
          id: e.id, source: e.source, target: e.target,
          relation: e.relation, relationship_type: e.relationship_type, raw: e,
        },
      });
    });

    const cy = cytoscape({
      container: stage,
      elements,
      layout: { name: "preset", fit: true, padding: 26 },
      style: buildLineageStyle(),
    });
    _cyInstances.push(cy);
    _bindCyLifecycle(cy, stage, buildLineageStyle);

    const insp = document.getElementById("p610-lineage-inspector");
    cy.on("tap", "node", (evt) => {
      const r = evt.target.data("raw") || {};
      if (insp) insp.innerHTML = `<strong>[${_esc(r.layer_name)}] ${_esc(_red(r.full_label || r.label))}</strong> · Source: <code>${_esc(r.source_table)}</code> · ID: <code>${_esc(r.source_id)}</code> · Timestamp: <code>${_esc(r.timestamp || "—")}</code>`;
    });
    cy.on("tap", "edge", (evt) => {
      const r = evt.target.data("raw") || {};
      if (insp) insp.innerHTML = `<strong>Edge: ${_esc(r.relation)}</strong> <span class="badge ${r.relationship_type === "recorded" ? "st-verified" : "st-warning"}">${_esc(r.relationship_type)}</span> · Source: <code>${_esc(r.source_table)}</code> · Source ID: <code>${_esc(r.source_id)}</code> · ${_esc(_red(r.provenance_note))}`;
    });

    let activeLayer = null;
    container.querySelectorAll("[data-lin-layer]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const li = Number(btn.getAttribute("data-lin-layer"));
        activeLayer = activeLayer === li ? null : li;
        container.querySelectorAll("[data-lin-layer]").forEach((b) => {
          const on = activeLayer !== null && Number(b.getAttribute("data-lin-layer")) === activeLayer;
          b.classList.toggle("active", on);
          b.setAttribute("aria-pressed", String(on));
        });
        if (activeLayer === null) {
          cy.elements().style("opacity", 1);
          try { cy.fit(undefined, 26); } catch (_) {}
        } else {
          const matched = cy.nodes().filter((n) => n.data("layer") === activeLayer);
          cy.elements().style("opacity", 0.18);
          matched.style("opacity", 1);
          matched.connectedEdges().style("opacity", 0.85);
          if (matched.length) try { cy.fit(matched, 56); } catch (_) {}
        }
      });
    });

    const fitBtn = document.getElementById("lin-fit-btn");
    if (fitBtn) fitBtn.addEventListener("click", () => { try { cy.fit(undefined, 26); } catch (_) {} });
    const zinBtn = document.getElementById("lin-zin-btn");
    if (zinBtn) zinBtn.addEventListener("click", () => { try { cy.zoom({ level: Math.min(2.4, cy.zoom() * 1.25), renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } }); } catch (_) {} });
    const zoutBtn = document.getElementById("lin-zout-btn");
    if (zoutBtn) zoutBtn.addEventListener("click", () => { try { cy.zoom({ level: Math.max(0.25, cy.zoom() * 0.8), renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } }); } catch (_) {} });

    const tblBtn = document.getElementById("lin-toggle-tbl");
    const tblHost = document.getElementById("p610-lineage-table-host");
    if (tblBtn && tblHost) {
      tblBtn.addEventListener("click", () => {
        const show = tblHost.hidden;
        tblHost.hidden = !show;
        tblBtn.setAttribute("aria-pressed", String(show));
        tblBtn.classList.toggle("btn-primary", show);
        if (show && global.StrixDataTable) {
          _regTable(global.StrixDataTable.render(tblHost, {
            columns: [
              { key: "source", label: "From Node", sortable: true, mono: true },
              { key: "relation", label: "Relation", sortable: true },
              { key: "target", label: "To Node", sortable: true, mono: true },
              { key: "type", label: "Type", sortable: true, render: (r) => `<span class="badge ${r.type === "recorded" ? "st-verified" : "st-warning"}">${_esc(String(r.type).replace(/_/g, " "))}</span>` },
              { key: "table", label: "Source Table", sortable: true, mono: true },
              { key: "sid", label: "Source ID", mono: true },
            ],
            rows: edges.map((e) => ({
              source: e.source, relation: e.relation, target: e.target,
              type: e.relationship_type, table: e.source_table, sid: e.source_id,
            })),
            searchable: true,
            pageSize: 15,
          }));
        }
      });
    }
  }

  // =========================================================================
  // 3. READ-ONLY SANITIZED HISTORICAL TRAFFIC INSPECTOR (Section 12)
  // =========================================================================
  async function renderTrafficInspectorP610(container, ctx) {
    _disposeCy();
    const pid = String((ctx && ctx.projectId) || "").trim();
    if (!pid || pid.toUpperCase() === "UNKNOWN") {
      container.innerHTML = `<div class="state-box"><h4>No Active CTF Session Selected</h4><p>Start or select an operator CTF session (<code>bin/strix --session My_CTF_2026</code>) to inspect the asset inventory.</p></div>`;
      return;
    }
    const embedded = Boolean(ctx && ctx.embedded);
    let curPage = 1, curQ = "", curMethod = "", curStatus = "", curCT = "";
    let selectedItem = null;

    container.innerHTML = `
      ${!embedded ? `
      <div class="page-head">
        <div>
          <h1>Historical HTTP Traffic Evidence Inspector</h1>
          <p class="page-sub">Project <code>${_esc(_red(pid))}</code> · Strictly read-only sanitized recorded HTTP artifacts · Zero request replay, capture proxy, or active execution.</p>
        </div>
        <div class="p694-head-actions">
          <span class="badge st-verified">Credentials Redacted</span>
          <span class="badge st-info">Read-Only Evidence</span>
        </div>
      </div>` : ""}

      <div class="p694-banner p694-banner-info p694-mb-2">
        <strong>Read-Only Privacy Boundary:</strong> Displaying previously recorded authorized HTTP evidence only. Authorization headers, cookies, tokens, JWTs, and DSN credentials are redacted server-side prior to response; request replay and active tampering are permanently disabled.
      </div>

      <div class="card">
        <div class="p694-toolbar-strip p694-mb-2">
          <div class="p694-search-row">
            <input type="search" id="trf-q" class="input" placeholder="Search URL, evidence ID, finding, tool..." aria-label="Search historical HTTP traffic"/>
            <select id="trf-method" class="select" aria-label="Filter HTTP method"><option value="">All Methods</option><option>GET</option><option>POST</option><option>PUT</option><option>DELETE</option><option>HEAD</option><option>OPTIONS</option></select>
            <select id="trf-status" class="select" aria-label="Filter status class"><option value="">All Status</option><option value="2xx">2xx</option><option value="3xx">3xx</option><option value="4xx">4xx</option><option value="5xx">5xx</option></select>
            <select id="trf-ct" class="select" aria-label="Filter content type"><option value="">All Types</option><option value="application/json">JSON</option><option value="text/html">HTML</option><option value="text/plain">Plaintext</option><option value="application/xml">XML</option></select>
            <button type="button" class="btn btn-sm btn-primary" id="trf-apply">Filter</button>
            <button type="button" class="btn btn-sm" id="trf-reset" hidden>Reset</button>
          </div>
          <span class="muted-xs" id="trf-count-meta" aria-live="polite">Loading...</span>
        </div>

        <div class="p610-traffic-split">
          <div class="p610-traffic-list-pane">
            <div id="trf-list-host"></div>
            <div class="p694-pager" id="trf-pager"></div>
          </div>
          <div class="p610-traffic-detail-pane" id="trf-detail-pane" role="region" aria-label="Selected HTTP Evidence Detail">
            <div class="muted-xs">Select any recorded HTTP artifact on the left to inspect sanitized request/response headers, formatted JSON body, SHA-256 integrity, and truncation disclosure.</div>
          </div>
        </div>
      </div>
    `;

    function renderDetail(item) {
      selectedItem = item;
      const pane = document.getElementById("trf-detail-pane");
      if (!pane || !item) return;
      const reqH = Object.entries(item.request_headers || {});
      const respH = Object.entries(item.response_headers || {});
      const integPretty = String(item.artifact_integrity || "recorded").replace(/^recorded_sha256_present$/, "SHA-256 Present").replace(/_/g, " ");
      const bodyStr = _red(item.body_preview || "").trim();
      pane.innerHTML = `
        <div class="p610-detail-head">
          <div class="p694-head-actions">
            ${_methodBadge(item.method)}
            ${_statusCodeBadge(item.status_code)}
            <span class="badge">${_esc(item.content_type || "recorded")}</span>
            <span class="badge st-verified">Redacted · Untrusted Evidence</span>
          </div>
          <div class="mono muted-xs">${_esc(item.evidence_id)} · SHA256: ${_esc(item.sha256_prefix || "unhashed")}…</div>
        </div>
        <div class="mono p610-url-bar">${_esc(_red(item.url || "—"))}</div>
        <div class="p610-meta-row muted-xs">
          <span>Timestamp: <strong>${_esc(String(item.timestamp || "—").slice(0, 19).replace("T", " "))}</strong></span>
          <span>Tool: <strong>${_esc(item.tool_used || "—")}</strong></span>
          <span>Finding: <strong>${_esc(item.finding_id || "—")}</strong></span>
          <span>Integrity: <strong>${_esc(integPretty)}</strong></span>
          <span>Provenance: <code>${_esc(item.provenance || "state.db")}</code></span>
        </div>
        ${item.truncated ? `<div class="p694-banner p694-banner-warn p694-mt-2"><strong>Truncation Disclosure:</strong> Recorded artifact is ${Number(item.original_bytes || 0).toLocaleString()} bytes; preview bounded to ${Number(item.preview_cap_bytes || 16384).toLocaleString()} bytes.</div>` : ""}
        <div class="p694-mt-2">
          <div class="kpi-label">Recorded Request Headers (${reqH.length})</div>
          <pre class="p610-pre" tabindex="0">${reqH.length ? reqH.map(([k, v]) => `${_esc(k)}: ${_esc(_red(v))}`).join("\n") : "(No request headers recorded in artifact)"}</pre>
        </div>
        <div class="p694-mt-2">
          <div class="kpi-label">Recorded Response Headers (${respH.length})</div>
          <pre class="p610-pre" tabindex="0">${respH.length ? respH.map(([k, v]) => `${_esc(k)}: ${_esc(_red(v))}`).join("\n") : "(No response headers recorded in artifact)"}</pre>
        </div>
        <div class="p694-mt-2">
          <div class="kpi-label">Sanitized Recorded Body ${item.is_json ? "(Formatted JSON)" : "(Plaintext Excerpt)"}</div>
          ${bodyStr ? `<pre class="p610-pre p610-pre-tall" tabindex="0">${_esc(bodyStr)}</pre>` : `<div class="muted-xs p694-mt-1">(No response body preview recorded in this artifact)</div>`}
        </div>
      `;
    }

    async function load() {
      const host = document.getElementById("trf-list-host");
      if (!host) return;
      host.innerHTML = `<div class="muted-xs" role="status" aria-live="polite">Loading sanitized HTTP records...</div>`;
      const rst = document.getElementById("trf-reset");
      if (rst) rst.hidden = !(curQ || curMethod || curStatus || curCT);
      try {
        const url = `/api/p610/traffic/history?project_id=${encodeURIComponent(pid)}&page=${curPage}&limit=20&q=${encodeURIComponent(curQ)}&method=${encodeURIComponent(curMethod)}&status_class=${encodeURIComponent(curStatus)}&content_type=${encodeURIComponent(curCT)}`;
        const data = await _apiGet(url);
        const meta = document.getElementById("trf-count-meta");
        if (meta) meta.textContent = `${Number(data.total_filtered || 0).toLocaleString()} matched / ${Number(data.total_recorded || 0).toLocaleString()} recorded HTTP artifacts`;

        const items = Array.isArray(data.items) ? data.items : [];
        if (!items.length) {
          host.innerHTML = `<div class="muted-xs">No recorded HTTP evidence matches current filter.</div>`;
        } else {
          host.innerHTML = items.map((it, i) => {
            const isAct = Boolean(selectedItem && selectedItem.record_id === it.record_id);
            return `
            <button type="button" class="p610-trf-row ${isAct ? "active" : ""}" ${isAct ? 'aria-current="true"' : ""} data-trf-idx="${i}">
              <div class="p610-trf-top">
                ${_methodBadge(it.method)}
                ${_statusCodeBadge(it.status_code)}
                <span class="mono p610-trf-url">${_esc(_red(it.url || it.record_id))}</span>
              </div>
              <div class="p610-trf-bot muted-xs">
                <span>${_esc(it.tool_used || "recorded")}</span>
                <span>${_esc(it.content_type || "—")}</span>
                <span>${_esc(String(it.timestamp || "").slice(0, 19).replace("T", " "))}</span>
              </div>
            </button>`;
          }).join("");
          host.querySelectorAll("[data-trf-idx]").forEach((btn) => {
            btn.addEventListener("click", () => {
              host.querySelectorAll("[data-trf-idx]").forEach((b) => { b.classList.remove("active"); b.removeAttribute("aria-current"); });
              btn.classList.add("active");
              btn.setAttribute("aria-current", "true");
              renderDetail(items[Number(btn.getAttribute("data-trf-idx"))]);
            });
          });
          if (!selectedItem || !items.some((x) => x.record_id === selectedItem.record_id)) {
            renderDetail(items[0]);
            const firstBtn = host.querySelector("[data-trf-idx='0']");
            if (firstBtn) { firstBtn.classList.add("active"); firstBtn.setAttribute("aria-current", "true"); }
          }
        }

        const pager = document.getElementById("trf-pager");
        if (pager) {
          pager.innerHTML = `
            <span class="muted-xs">Page ${data.page} / ${data.total_pages}</span>
            <div class="p694-head-actions">
              <button type="button" class="btn btn-sm" id="trf-prev" ${data.page <= 1 ? "disabled" : ""}>Prev</button>
              <button type="button" class="btn btn-sm" id="trf-next" ${data.page >= data.total_pages ? "disabled" : ""}>Next</button>
            </div>
          `;
          const pb = document.getElementById("trf-prev"), nb = document.getElementById("trf-next");
          if (pb) pb.addEventListener("click", () => { if (curPage > 1) { curPage--; load(); } });
          if (nb) nb.addEventListener("click", () => { if (curPage < data.total_pages) { curPage++; load(); } });
        }
      } catch (e) {
        host.innerHTML = `<div class="state-box" role="alert"><h4>Traffic Inspector Error</h4><p>${_esc(e.message)}</p><button type="button" class="btn btn-sm" id="trf-retry-btn">Retry</button></div>`;
        const rb = document.getElementById("trf-retry-btn");
        if (rb) rb.addEventListener("click", load);
      }
    }

    const apply = () => {
      curQ = (document.getElementById("trf-q") || {}).value || "";
      curMethod = (document.getElementById("trf-method") || {}).value || "";
      curStatus = (document.getElementById("trf-status") || {}).value || "";
      curCT = (document.getElementById("trf-ct") || {}).value || "";
      curPage = 1;
      load();
    };
    const ab = document.getElementById("trf-apply");
    const qi = document.getElementById("trf-q");
    const ms = document.getElementById("trf-method");
    const ss = document.getElementById("trf-status");
    const cts = document.getElementById("trf-ct");
    const rstBtn = document.getElementById("trf-reset");
    if (ab) ab.addEventListener("click", apply);
    if (ms) ms.addEventListener("change", apply);
    if (ss) ss.addEventListener("change", apply);
    if (cts) cts.addEventListener("change", apply);
    if (qi) qi.addEventListener("keydown", (e) => { if (e.key === "Enter") apply(); });
    if (rstBtn) rstBtn.addEventListener("click", () => {
      if (qi) qi.value = "";
      if (ms) ms.value = "";
      if (ss) ss.value = "";
      if (cts) cts.value = "";
      apply();
    });
    await load();
  }

  // =========================================================================
  // 4. DOCUMENTATION STUDIO ARCHIVE & EVIDENCE ATTACHMENTS (Section 18)
  // =========================================================================
  async function renderDocsArchiveP610(container, projectId) {
    _disposeCy();
    const pid = String(projectId || "").trim();
    if (!pid || pid.toUpperCase() === "UNKNOWN" || pid.toUpperCase() === "STANDBY") {
      container.innerHTML = `<div class="state-box"><h4>Standby — No Active CTF Session Selected</h4><p>Start or select an operator CTF session (<code>bin/strix --session My_CTF_2026</code>) to inspect archived reports and evidence attachments.</p></div>`;
      return;
    }
    container.innerHTML = `<div class="muted-xs">Loading Documentation Archive, Retention Policy &amp; Evidence Attachments...</div>`;
    let data = null;
    try {
      data = await _apiGet(`/api/p610/docs/archive?project_id=${encodeURIComponent(pid)}`);
    } catch (err) {
      container.innerHTML = `<div class="state-box" role="alert"><h4>Archive Metadata Unavailable</h4><p>${_esc(err.message)}</p><button type="button" class="btn btn-sm" id="arch-retry-btn">Retry</button></div>`;
      const rb = document.getElementById("arch-retry-btn");
      if (rb) rb.addEventListener("click", () => renderDocsArchiveP610(container, projectId));
      return;
    }

    const sc = data.scope_counts || {};
    const ret = data.retention_policy || {};
    const stl = data.staleness || {};
    const docs = Array.isArray(data.project_documents) ? data.project_documents : [];
    const pairs = Array.isArray(data.version_comparison_pairs) ? data.version_comparison_pairs : [];
    const atts = (data.evidence_attachments && data.evidence_attachments.items) || [];
    const profilesSet = Array.from(new Set(docs.map((d) => String(d.report_type || "")).filter(Boolean)));

    const stlLabels = {
      NO_PROJECT_REPORT: "No Project Report",
      STALE_NEW_EVIDENCE: "STALE_NEW_EVIDENCE",
      STALE_EVIDENCE_UPDATED: "STALE_NEW_EVIDENCE",
      CURRENT: "Current & Synced",
      STANDBY: "Standby",
    };
    const stlUpper = String(stl.status || "").toUpperCase();
    const stlPretty = stlLabels[stlUpper] || String(stl.status || "Current");
    const stlBadgeCls = stl.report_stale_vs_evidence ? "st-pending" : (stlUpper === "CURRENT" ? "st-verified" : "st-muted");
    const latestEvTs = stl.latest_evidence_ts ? `${String(stl.latest_evidence_ts).slice(0, 19).replace("T", " ")}Z` : "—";

    container.innerHTML = `
      <div class="kpi-grid kpi-grid-4 p694-mb-2">
        <div class="kpi-card"><div class="kpi-label">Project Indexed Docs (DISC-04)</div><div class="kpi-value mono">${Number(sc.project_indexed_docs || 0)}</div><div class="kpi-sub">Scoped strictly to ${_esc(_red(pid))}</div></div>
        <div class="kpi-card"><div class="kpi-label">Platform Library Total (DISC-04)</div><div class="kpi-value mono">${Number(sc.platform_indexed_docs || 0)}</div><div class="kpi-sub">Authorized projects only</div></div>
        <div class="kpi-card"><div class="kpi-label">Evidence Staleness Status</div><div class="kpi-value mono" style="font-size:15px;"><span class="badge ${stlBadgeCls}">${_esc(stlPretty)}</span></div><div class="kpi-sub">Latest ev: ${_esc(latestEvTs)}</div></div>
        <div class="kpi-card"><div class="kpi-label">Retention Policy</div><div class="kpi-value mono" style="font-size:16px;">Local Immutable</div><div class="kpi-sub">Auto-purge: ${ret.auto_purge_enabled ? "On" : "Off"} · Ed25519 Signed</div></div>
      </div>

      ${pairs.length ? `
        <div class="card p694-mb-2">
          <div class="card-header">
            <h3 class="card-title">Version Diff Comparison (${pairs.length} Pair(s))</h3>
            <div class="u-flex-wrap u-items-center u-gap-2">
              <select id="p610-diff-pair-sel" class="form-input" aria-label="Select version comparison pair">
                ${pairs.map((p, idx) => `<option value="${idx}">${_esc(p.report_type || "report")}: v${_esc(p.older_version)} (${_esc(String(p.from_doc || p.older_id).slice(0, 18))}) -> v${_esc(p.newer_version)} (${_esc(String(p.to_doc || p.newer_id).slice(0, 18))})</option>`).join("")}
              </select>
              <button type="button" class="btn btn-sm btn-primary" id="p610-btn-run-diff">Compare Versions</button>
            </div>
          </div>
          <div id="p610-diff-result" class="u-text-sm u-muted"></div>
        </div>
      ` : ""}

      <div class="card p694-mb-2">
        <div class="card-header u-flex-wrap u-gap-2">
          <div>
            <h3 class="card-title">Versioned Project Archive Records (${docs.length})</h3>
            <span class="muted-xs">${(ret.supported_export_formats || []).length || 9} Export Formats: ${(ret.supported_export_formats || []).map((f) => f.toUpperCase()).join(" · ")}</span>
          </div>
          <div class="u-flex-wrap u-items-center u-gap-2">
            <input type="search" id="p610-arch-search" class="form-input" style="min-width:170px;" placeholder="Filter doc ID, title, SHA..." aria-label="Search archived reports" />
            <select id="p610-arch-profile" class="form-input" aria-label="Filter archive by profile">
              <option value="">All Profiles</option>
              ${profilesSet.map((pf) => `<option value="${_esc(pf)}">${_esc(pf)}</option>`).join("")}
            </select>
            <select id="p610-arch-status" class="form-input" aria-label="Filter archive by availability">
              <option value="">All Statuses</option>
              <option value="AVAILABLE">Available</option>
              <option value="MISSING_ON_DISK">MISSING_ON_DISK</option>
            </select>
          </div>
        </div>
        <div id="p610-arch-verify-out" class="u-mb-2"></div>
        <div id="p610-arch-docs-host"></div>
      </div>

      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Indexed Evidence Attachments (${Number((data.evidence_attachments && data.evidence_attachments.total_recorded) || 0)} recorded · showing ${atts.length})</h3>
          <span class="muted-xs">Read-only SHA-256 presence &amp; attribution</span>
        </div>
        <div id="p610-arch-atts-host"></div>
      </div>
    `;

    const diffBtn = container.querySelector("#p610-btn-run-diff");
    if (diffBtn) {
      diffBtn.addEventListener("click", async () => {
        const sel = container.querySelector("#p610-diff-pair-sel");
        const out = container.querySelector("#p610-diff-result");
        const pair = pairs[Number(sel ? sel.value : 0)];
        if (!pair || !out) return;
        out.textContent = "Computing canonical diff...";
        try {
          const fromId = pair.from_doc || pair.older_id;
          const toId = pair.to_doc || pair.newer_id;
          const d = await _apiGet(`/api/docs/project/${encodeURIComponent(pid)}/versions/diff?from_doc=${encodeURIComponent(fromId)}&to_doc=${encodeURIComponent(toId)}`);
          out.innerHTML = `<div class="u-flex-wrap u-gap-3"><span><strong>Snapshot Changed:</strong> <code>${_esc(String(d.snapshot_changed))}</code></span><span><strong>Template Changed:</strong> <code>${_esc(String(d.template_or_appearance_changed))}</code></span><span><strong>Added:</strong> <code>${(d.findings_added || []).length}</code></span><span><strong>Removed:</strong> <code>${(d.findings_removed || []).length}</code></span><span><strong>AG-12 Changes:</strong> <code>${(d.verification_state_changes || []).length}</code></span></div>`;
        } catch (err) {
          out.innerHTML = `<span class="badge st-error">Diff failed: ${_esc(err.message)}</span>`;
        }
      });
    }

    const docsHost = container.querySelector("#p610-arch-docs-host");
    const verifyOut = container.querySelector("#p610-arch-verify-out");
    let _docsTbl = null;

    function _renderFilteredDocs() {
      const q = (container.querySelector("#p610-arch-search")?.value || "").trim().toLowerCase();
      const pf = container.querySelector("#p610-arch-profile")?.value || "";
      const st = container.querySelector("#p610-arch-status")?.value || "";
      const filtered = docs.filter((d) => {
        const av = d.availability_status || (d.artifact_available === false ? "MISSING_ON_DISK" : "AVAILABLE");
        if (pf && String(d.report_type || "") !== pf) return false;
        if (st && av !== st) return false;
        if (q) {
          const hay = `${d.document_id || ""} ${d.title || ""} ${d.report_type || ""} ${d.snapshot_sha256 || ""}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });
      const rows = filtered.map((d) => ({
        doc_id: d.document_id,
        type: d.report_type || "report",
        ver: `v${d.version || 1}`,
        created: String(d.created_at_utc || "—").slice(0, 19).replace("T", " "),
        availability: d.availability_status || (d.artifact_available === false ? "MISSING_ON_DISK" : "AVAILABLE"),
        integrity: d.integrity_status || "signed",
        sha: String(d.snapshot_sha256 || "—").slice(0, 16),
      }));
      if (_docsTbl && typeof _docsTbl.setRows === "function") {
        _docsTbl.setRows(rows);
        return;
      }
      if (global.StrixDataTable) {
        _docsTbl = global.StrixDataTable.render(docsHost, {
          columns: [
            { key: "doc_id", label: "Document ID", sortable: true, mono: true },
            { key: "type", label: "Report Type", sortable: true },
            { key: "ver", label: "Version", sortable: true, mono: true },
            { key: "created", label: "Created UTC", sortable: true, mono: true, className: "u-nowrap" },
            {
              key: "availability", label: "Disk Status", sortable: true,
              render: (r) => `<span class="badge ${r.availability === "AVAILABLE" ? "st-verified" : "st-error"}">${_esc(r.availability)}</span>`,
            },
            { key: "integrity", label: "Integrity", sortable: true },
            { key: "sha", label: "SHA-256", mono: true },
            {
              key: "_actions", label: "Actions", sortable: false,
              render: (r) => `<span style="white-space:nowrap;display:inline-flex;gap:3px;flex-wrap:wrap;">` +
                `<button type="button" class="btn btn-sm" data-arch-view="${_esc(r.doc_id)}">View PDF</button>` +
                `<button type="button" class="btn btn-sm" data-arch-dl="${_esc(r.doc_id)}" data-arch-fmt="pdf" data-arch-ext="pdf">PDF</button>` +
                `<button type="button" class="btn btn-sm" data-arch-dl="${_esc(r.doc_id)}" data-arch-fmt="docx" data-arch-ext="docx">DOCX</button>` +
                `<button type="button" class="btn btn-sm" data-arch-dl="${_esc(r.doc_id)}" data-arch-fmt="html" data-arch-ext="html">HTML</button>` +
                `<button type="button" class="btn btn-sm" data-arch-dl="${_esc(r.doc_id)}" data-arch-fmt="md" data-arch-ext="md">MD</button>` +
                `<button type="button" class="btn btn-sm" data-arch-dl="${_esc(r.doc_id)}" data-arch-fmt="bundle_zip" data-arch-ext="bundle.zip">Bundle</button>` +
                `<button type="button" class="btn btn-sm" data-arch-verify="${_esc(r.doc_id)}">Verify</button>` +
                `</span>`,
            },
          ],
          rows,
          searchable: false,
          pageSize: 10,
          emptyTitle: "No Versioned Project Reports",
          emptyMessage: "No matching versioned project reports for this session (authorized platform library has " + Number(sc.platform_indexed_docs || 0) + " documents).",
        });
        _regTable(_docsTbl);
      }
    }
    _renderFilteredDocs();
    ["#p610-arch-search", "#p610-arch-profile", "#p610-arch-status"].forEach((sel) => {
      const el = container.querySelector(sel);
      if (el) el.addEventListener(sel === "#p610-arch-search" ? "input" : "change", _renderFilteredDocs);
    });
    if (docsHost) {
      docsHost.addEventListener("click", async (ev) => {
        const vb = ev.target.closest("[data-arch-view]");
        if (vb && global.StrixDocsStudio && typeof global.StrixDocsStudio.openTab === "function") {
          global.StrixDocsStudio.openTab("pdf", { pdfDocId: vb.getAttribute("data-arch-view") });
          return;
        }
        const dl = ev.target.closest("[data-arch-dl]");
        if (dl && global.StrixDocsStudio && typeof global.StrixDocsStudio.downloadFormat === "function") {
          global.StrixDocsStudio.downloadFormat(dl.getAttribute("data-arch-dl"), dl.getAttribute("data-arch-fmt"), dl.getAttribute("data-arch-ext"));
          return;
        }
        const vr = ev.target.closest("[data-arch-verify]");
        if (vr && verifyOut) {
          const did = vr.getAttribute("data-arch-verify");
          verifyOut.innerHTML = `<span class="u-text-xs u-muted">Verifying Ed25519 signature for <code>${_esc(did)}</code>...</span>`;
          try {
            const res = await _apiGet(`/api/docs/document/${encodeURIComponent(did)}/verify`);
            verifyOut.innerHTML = `<div class="notice-${res.valid ? "info" : "warn"} u-text-xs"><strong>${_esc(did)}</strong>: <span class="badge ${res.valid ? "st-verified" : "st-error"}">${_esc(res.status || (res.valid ? "VALID" : "INVALID"))}</span> · sig_valid=<code>${_esc(String(res.signature_valid))}</code> · key=<code>${_esc(res.key_id || "—")}</code></div>`;
          } catch (err) {
            verifyOut.innerHTML = `<div class="notice-warn u-text-xs">Verification failed: ${_esc(err.message)}</div>`;
          }
        }
      });
    }

    if (global.StrixDataTable) {
      _regTable(global.StrixDataTable.render(document.getElementById("p610-arch-atts-host"), {
        columns: [
          { key: "eid", label: "Evidence ID", sortable: true, mono: true, className: "u-nowrap" },
          { key: "fid", label: "Finding", sortable: true, mono: true, className: "u-nowrap" },
          { key: "tool", label: "Tool", sortable: true },
          { key: "file", label: "Artifact File", sortable: true, mono: true },
          { key: "present", label: "Disk Status", sortable: true, render: (r) => `<span class="badge ${r.is_present ? "st-verified" : "st-muted"}">${_esc(r.present)}</span>` },
          { key: "sha", label: "SHA-256 Prefix", mono: true },
        ],
        rows: atts.map((a) => ({
          eid: a.evidence_id, fid: a.finding_id || "—", tool: a.tool_used || "—",
          file: _red(a.filename || "—"), present: a.present_on_disk ? `PRESENT (${Number(a.bytes || 0).toLocaleString()} B)` : "METADATA ONLY",
          is_present: Boolean(a.present_on_disk),
          sha: a.sha256_prefix || "—",
        })),
        searchable: true,
        pageSize: 12,
        serverTotalCount: Number((data.evidence_attachments && data.evidence_attachments.total_recorded) || atts.length),
      }));
    }
  }

  global.StrixP610VisualIntel = {
    renderAssetInventoryP610,
    renderEvidenceLineageP610,
    renderTrafficInspectorP610,
    renderDocsArchiveP610,
    dispose: _disposeCy,
  };
})(window);
