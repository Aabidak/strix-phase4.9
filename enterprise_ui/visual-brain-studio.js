/* ============================================================================
   STRIX ENTERPRISE — PHASE 6.9 VISUAL BRAIN STUDIO (5-MODE CYTOSCAPE + DAGRE)
   12 Source-Verified Component Groups · 38 Real Modules · Zero Phantom Nodes
   5 Modes: Architecture | Health | Data Lifecycle | Historical Activity | Resources
   15-Field Component Inspector · Interactive Minimap · Reduced Motion · WCAG AA
   ============================================================================ */
(function (global) {
  "use strict";

  let _cyLoadPromise = null;
  let _cyInstance = null;
  let _activeMode = "architecture";
  let _activeProjectId = "";
  let _graphPayload = null;
  let _selectedNodeId = "";
  let _collapsedGroups = new Set();
  let _neighborhoodOnly = false;
  let _legacyOpen = false;
  let _themeUnsub = null;
  let _keyHandler = null;
  let _resizeObs = null;
  let _minimapRaf = 0;

  const MODES = [
    { id: "architecture",       label: "Architecture",        icon: "layers",       desc: "12 compound subsystem groups & 38 verified modules with static architecture dependencies." },
    { id: "health",             label: "Health",              icon: "shield-check", desc: "Real-time 10-state availability and health status across all verified subsystems." },
    { id: "lifecycle",          label: "Data Lifecycle",      icon: "git-branch",   desc: "Authoritative 6-stage pipeline from Scope & Engine through AG-12 Review to Signed Documentation." },
    { id: "evidence_assurance", label: "Evidence Assurance",  icon: "shield-check", desc: "Phase 6.7 read-only Finding -> Evidence -> Integrity -> Advisory -> AG-12 -> Snapshot -> Document observability." },
    { id: "activity",           label: "Historical Activity", icon: "activity",     desc: "Observed telemetry provenance — explicitly separates recorded runtime events from idle modules." },
    { id: "resources",          label: "Resources",           icon: "cpu",          desc: "Live /proc service RSS/PSS/FDs and read-only SQLite database storage per subsystem." },
  ];

  function _esc(v) {
    return String(v == null ? "" : v)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function _cssVar(name, fallback) {
    const val = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    return val || fallback;
  }

  function _loadScript(src) {
    return new Promise((resolve, reject) => {
      const existing = document.querySelector(`script[data-strix-vendor="${src}"]`);
      if (existing) {
        if (existing.getAttribute("data-loaded") === "1") return resolve();
        existing.addEventListener("load", () => resolve(), { once: true });
        existing.addEventListener("error", () => reject(new Error(`Failed to load ${src}`)), { once: true });
        return;
      }
      const s = document.createElement("script");
      s.src = src;
      s.async = false;
      s.setAttribute("data-strix-vendor", src);
      s.onload = () => { s.setAttribute("data-loaded", "1"); resolve(); };
      s.onerror = () => reject(new Error(`Failed to load ${src}`));
      document.head.appendChild(s);
    });
  }

  function loadCytoscapeDagre() {
    // Phase 6.9.2: cytoscape-dagre 4.1.0 bundles dagre.esm.js inline; skip legacy 277 KiB dagre.min.js!
    if (global.cytoscape && global.cytoscapeDagre) {
      return Promise.resolve(global.cytoscape);
    }
    if (!_cyLoadPromise) {
      _cyLoadPromise = (async () => {
        await _loadScript("/api/observability/p69/vendor/cytoscape/cytoscape.min.js");
        await _loadScript("/api/observability/p69/vendor/cytoscape/cytoscape-dagre.min.js");
        if (global.cytoscape && global.cytoscapeDagre && !global.__strixCyDagreRegistered) {
          global.cytoscape.use(global.cytoscapeDagre);
          global.__strixCyDagreRegistered = true;
        }
        return global.cytoscape;
      })().catch((err) => {
        _cyLoadPromise = null;
        throw err;
      });
    }
    return _cyLoadPromise;
  }

  function _nodeColorForMode(node, mode) {
    const health = String(node.health || "unknown").toLowerCase();
    const avail = String(node.availability_state || "unknown").toLowerCase();
    const cErr = _cssVar("--status-error", "#F87171");
    const cWarn = _cssVar("--status-warning", "#FBBF24");
    const cOk = _cssVar("--status-success", "#4ADE80");
    const cAcc = _cssVar("--accent-primary", "#38BDF8");
    const cRev = _cssVar("--status-review", "#C4B5FD");
    const cMuted = _cssVar("--text-muted", "#8B9BB2");
    if (mode === "health") {
      if (health === "failed" || avail === "unavailable") return cErr;
      if (health === "degraded" || health === "conditional" || avail === "conditional") return cWarn;
      if (avail === "currently_available" || health === "healthy") return cOk;
      if (avail === "functionally_tested") return cAcc;
      if (avail === "historically_observed") return cRev;
      return cMuted;
    }
    if (mode === "activity") {
      const n = Number(node.observed_events_count || 0);
      if (n > 0) return cAcc;
      if (node.historical_utilization_status === "historically_observed") return cRev;
      return cMuted;
    }
    if (mode === "resources") {
      const m = node.metrics || {};
      const dbMiB = m.size_mib ?? m.total_size_mib;
      if (m.rss_mib && m.rss_mib > 250) return cWarn;
      if (m.rss_mib || dbMiB || m.total_indexed_mib || m.ready_slots != null) return cOk;
      return cMuted;
    }
    if (mode === "evidence_assurance") {
      const st = String(node.observable_status || node.availability_state || "unknown").toLowerCase();
      if (st === "integrity_failed" || st === "conflicting_information") return cErr;
      if (st === "attribution_missing" || st === "review_pending" || st === "data_stale") return cWarn;
      if (st === "integrity_established" || st === "review_completed" || st === "documentation_published") return cOk;
      if (st === "record_available") return cAcc;
      return cMuted;
    }
    if (mode === "lifecycle") {
      if (node.group_id === "grp:independent_review" || node.group_id === "grp:evidence_management") return cRev;
      if (node.group_id === "grp:documentation") return cOk;
      return cAcc;
    }
    // Architecture mode: clean restrained semantic group border
    if (health === "failed") return cErr;
    if (health === "conditional" || health === "degraded") return cWarn;
    if (node.group_id === "grp:independent_review" || node.group_id === "grp:evidence_management") return cRev;
    if (node.group_id === "grp:documentation") return cOk;
    return cAcc;
  }

  function _nodeSubtitle(node, mode) {
    if (mode === "evidence_assurance") {
      return String(node.observable_status || node.availability_state || "unknown").replace(/_/g, " ");
    }
    if (mode === "health") {
      return String(node.availability_state || node.health || "unknown").replace(/_/g, " ");
    }
    if (mode === "activity") {
      const n = Number(node.observed_events_count || 0);
      return n > 0 ? `${n} recorded evt` : (node.historical_utilization_status === "historically_observed" ? "historical only" : "idle (0 evt)");
    }
    if (mode === "resources") {
      const m = node.metrics || {};
      const dbMiB = m.size_mib ?? m.total_size_mib;
      const dbCnt = m.healthy_dbs ?? m.databases_healthy;
      if (m.rss_mib != null) return `${m.rss_mib} MiB RSS`;
      if (dbMiB != null) return `${dbMiB} MiB (${dbCnt != null ? `${dbCnt} DBs` : `${m.records || 0} recs`})`;
      if (m.total_indexed_mib != null) return `${m.indexed_documents || 0} docs (${m.total_indexed_mib} MiB)`;
      if (m.ready_slots != null) return `${m.ready_slots}/${m.configured_slots || 0} slots`;
      return "stateless module";
    }
    if (mode === "lifecycle") {
      return `v${node.installed_version || "6.9"}`;
    }
    return `v${node.installed_version || "6.9"}`;
  }

  function _buildCyStyle() {
    const surface = _cssVar("--surface-primary", "#151B26");
    const surfaceSec = _cssVar("--surface-secondary", "#121721");
    const border = _cssVar("--border-default", "#263143");
    const textPrimary = _cssVar("--text-primary", "#EEF2F7");
    const textSec = _cssVar("--text-secondary", "#B2BDCE");
    const accent = _cssVar("--accent-primary", "#38BDF8");
    const edgeCol = _cssVar("--graph-edge", "rgba(148,163,184,0.40)");

    return [
      {
        selector: "node[kind = 'group']",
        style: {
          "shape": "round-rectangle",
          "background-color": surfaceSec,
          "background-opacity": 0.72,
          "border-color": border,
          "border-width": 1.2,
          "border-style": "solid",
          "label": "data(displayLabel)",
          "text-valign": "top",
          "text-halign": "left",
          "text-margin-x": 10,
          "text-margin-y": 14,
          "color": textSec,
          "font-family": "Inter, -apple-system, sans-serif",
          "font-size": 11,
          "font-weight": 600,
          "padding": 22,
        },
      },
      {
        selector: "node[kind = 'component']",
        style: {
          "shape": "round-rectangle",
          "width": 192,
          "height": 56,
          "background-color": surface,
          "border-color": "data(accentColor)",
          "border-width": 1.8,
          "label": "data(displayLabel)",
          "text-wrap": "wrap",
          "text-max-width": 176,
          "text-valign": "center",
          "text-halign": "center",
          "color": textPrimary,
          "font-family": "Inter, -apple-system, sans-serif",
          "font-size": 10.5,
          "font-weight": 500,
          "line-height": 1.25,
        },
      },
      {
        selector: "node:selected",
        style: {
          "border-width": 3,
          "border-color": accent,
          "overlay-color": accent,
          "overlay-opacity": 0.14,
        },
      },
      {
        selector: "edge",
        style: {
          "curve-style": "bezier",
          "target-arrow-shape": "triangle",
          "arrow-scale": 0.85,
          "width": 1.4,
          "line-color": edgeCol,
          "target-arrow-color": edgeCol,
          "line-style": "dashed",
          "opacity": 0.85,
        },
      },
      {
        selector: "edge[relationshipKind = 'observed_runtime']",
        style: {
          "line-style": "solid",
          "width": 2.1,
          "line-color": accent,
          "target-arrow-color": accent,
          "opacity": 0.95,
        },
      },
      {
        selector: "edge[relationshipKind = 'data_lifecycle']",
        style: {
          "line-style": "solid",
          "width": 2.2,
          "line-color": _cssVar("--status-success", "#4ADE80"),
          "target-arrow-color": _cssVar("--status-success", "#4ADE80"),
          "label": "data(label)",
          "font-size": 9.5,
          "color": textSec,
          "text-background-color": surfaceSec,
          "text-background-opacity": 0.92,
          "text-background-padding": 3,
        },
      },
      {
        selector: ".dimmed",
        style: {
          "opacity": 0.16,
        },
      },
      {
        selector: ".search-hit",
        style: {
          "border-width": 3,
          "border-color": _cssVar("--status-warning", "#FBBF24"),
        },
      },
    ];
  }

  function _drawMinimap() {
    if (!_cyInstance) return;
    const cv = document.getElementById("vb-minimap-canvas");
    if (!cv) return;
    const ctx = cv.getContext("2d");
    if (!ctx) return;
    const w = cv.width;
    const h = cv.height;
    ctx.clearRect(0, 0, w, h);

    const bb = _cyInstance.elements(":visible").boundingBox();
    if (!bb || !bb.w || !bb.h) return;
    const pad = 8;
    const scale = Math.min((w - pad * 2) / bb.w, (h - pad * 2) / bb.h);
    const ox = (w - bb.w * scale) / 2 - bb.x1 * scale;
    const oy = (h - bb.h * scale) / 2 - bb.y1 * scale;

    // Draw component dots
    _cyInstance.nodes("[kind = 'component']:visible").forEach((n) => {
      const p = n.position();
      ctx.fillStyle = n.data("accentColor") || "#38BDF8";
      ctx.fillRect(p.x * scale + ox - 2.5, p.y * scale + oy - 1.5, 5, 3);
    });

    // Draw current viewport box
    const ext = _cyInstance.extent();
    ctx.strokeStyle = _cssVar("--accent-primary", "#38BDF8");
    ctx.lineWidth = 1.4;
    ctx.strokeRect(
      ext.x1 * scale + ox,
      ext.y1 * scale + oy,
      Math.max(8, ext.w * scale),
      Math.max(8, ext.h * scale)
    );
  }

  function _scheduleMinimap() {
    if (_minimapRaf) return;
    _minimapRaf = requestAnimationFrame(() => {
      _minimapRaf = 0;
      _drawMinimap();
    });
  }

  function _applyHighlights() {
    if (!_cyInstance) return;
    _cyInstance.elements().removeClass("dimmed search-hit");
    const qInput = document.getElementById("vb-search-input");
    const q = (qInput && qInput.value || "").trim().toLowerCase();

    if (_neighborhoodOnly && _selectedNodeId) {
      const target = _cyInstance.getElementById(_selectedNodeId);
      if (target && target.length) {
        const hood = target.closedNeighborhood().union(target.ancestors());
        _cyInstance.elements().not(hood).addClass("dimmed");
      }
    }
    if (q) {
      const matched = _cyInstance.nodes("[kind = 'component']").filter((n) => {
        const hay = `${n.data("name")} ${n.id()} ${n.data("groupId")} ${n.data("sourceModule")} ${n.data("availabilityState")}`.toLowerCase();
        return hay.includes(q);
      });
      if (matched.length) {
        if (!_neighborhoodOnly) {
          const keep = matched.union(matched.ancestors()).union(matched.connectedEdges());
          _cyInstance.elements().not(keep).addClass("dimmed");
        }
        matched.addClass("search-hit");
      }
    }
  }

  function _renderInspectorEmpty(summary) {
    const body = document.getElementById("vb-inspector-body");
    if (!body) return;
    const s = summary || {};
    const avail = s.availability_counts || {};
    const IC = global.StrixIcons;
    body.innerHTML = `
      <div class="vb-field">
        <div class="vb-field-lbl">Selection</div>
        <div class="vb-field-val">Select any component node on the graph to inspect all 15 architectural, health, dependency, and telemetry fields.</div>
      </div>
      <div class="vb-field">
        <div class="vb-field-lbl">Active Graph Summary (${_esc(_activeMode)})</div>
        <div class="vb-chip-row">
          <span class="vb-chip">Groups: ${Number(s.groups_count || 0)}</span>
          <span class="vb-chip">Components: ${Number(s.nodes_count || 0)}</span>
          <span class="vb-chip">Edges: ${Number(s.edges_count || 0)}</span>
        </div>
      </div>
      <div class="vb-field">
        <div class="vb-field-lbl">10-State Availability Taxonomy</div>
        <div class="vb-chip-row">
          ${Object.entries(avail).map(([k, v]) => `${IC ? IC.stateBadge(k) : _esc(k)} <span class="mono" style="font-size:11px;margin-right:6px;">${Number(v)}</span>`).join("") || '<span class="muted">Loading states...</span>'}
        </div>
      </div>
      <div class="vb-field">
        <div class="vb-field-lbl">Edge Provenance Distinction</div>
        <div class="vb-field-val" style="font-size:11.5px;color:var(--text-secondary);">
          Dashed edges (${Number(s.static_edges_count || 0)}) represent verified static source architecture. Solid cyan edges (${Number(s.observed_edges_count || 0)}) represent observed runtime communication. Solid green edges (${Number(s.lifecycle_edges_count || 0)}) represent authoritative assessment lifecycle stages.
        </div>
      </div>
      <div class="vb-field">
        <div class="vb-field-lbl">Keyboard Navigation</div>
        <div class="vb-field-val mono" style="font-size:11px;color:var(--text-secondary);">
          1–6: Switch mode · +/−: Zoom · 0: Fit · Esc: Clear selection
        </div>
      </div>
    `;
  }

  async function _inspectComponent(componentId, ctx) {
    _selectedNodeId = componentId;
    const body = document.getElementById("vb-inspector-body");
    const hdrTitle = document.getElementById("vb-inspector-title");
    if (!body) return;
    if (hdrTitle) hdrTitle.textContent = "Loading component...";
    body.innerHTML = `<div class="vb-field"><div class="vb-field-val muted">Querying read-only component telemetry...</div></div>`;

    try {
      if (String(componentId || "").startsWith("ea:") && _graphPayload) {
        const eaNode = (_graphPayload.nodes || []).find((n) => n.component_id === componentId) || {};
        const eaEdges = (_graphPayload.edges || []).filter((e) => e.source === componentId || e.target === componentId);
        if (hdrTitle) hdrTitle.textContent = eaNode.name || componentId;
        const mEntries = Object.entries(eaNode.metrics || {});
        body.innerHTML = `
          <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;flex-wrap:wrap;">
            <span class="badge st-info">${_esc(String(eaNode.observable_status || "unknown").replace(/_/g, " "))}</span>
            <span class="p69-provenance prov-live">READ-ONLY · NO HIDDEN REASONING</span>
          </div>
          <div class="vb-field"><div class="vb-field-lbl">Evidence Assurance Node</div><div class="vb-field-val"><strong>${_esc(eaNode.name)}</strong> <span class="mono muted">(${_esc(componentId)})</span></div></div>
          <div class="vb-field"><div class="vb-field-lbl">Node Role</div><div class="vb-field-val mono">${_esc(eaNode.node_kind || "evidence_assurance")}</div></div>
          <div class="vb-field"><div class="vb-field-lbl">Observed Metrics</div><div class="vb-chip-row">${mEntries.length ? mEntries.map(([k, v]) => `<span class="vb-chip">${_esc(k)}: ${_esc(v)}</span>`).join("") : '<span class="muted">No numeric metrics</span>'}</div></div>
          <div class="vb-field"><div class="vb-field-lbl">Relationships (Static vs Recorded)</div><div class="vb-chip-row">${eaEdges.map((e) => `<span class="vb-chip">${_esc(e.label)} (${_esc(e.edge_kind || e.relationship_kind)})</span>`).join("")}</div></div>
        `;
        _applyHighlights();
        return;
      }
      const qs = _activeProjectId ? `?project_id=${encodeURIComponent(_activeProjectId)}` : "";
      const data = await ctx.apiGet(`/api/observability/p69/component/${encodeURIComponent(componentId)}${qs}`, { ttlMs: 5000 });
      const c = data.component || {};
      const IC = global.StrixIcons;
      if (hdrTitle) hdrTitle.textContent = c.name || componentId;

      const inEdges = data.incoming_relationships || [];
      const outEdges = data.outgoing_relationships || [];
      const relatedIds = Array.from(new Set([
        ...inEdges.map((e) => e.source),
        ...outEdges.map((e) => e.target),
      ]));
      const metricsEntries = Object.entries(c.metrics || {});
      const flags = c.availability_flags || {};
      const activeFlags = Object.entries(flags).filter(([, v]) => Boolean(v)).map(([k]) => k.replace(/_/g, " "));

      // All 15 mandatory Component Inspector fields (Section 12)
      body.innerHTML = `
        <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;flex-wrap:wrap;">
          ${IC ? IC.stateBadge(c.availability_state) : `<span class="badge">${_esc(c.availability_state)}</span>`}
          <span class="p69-provenance ${c.observed_events_count > 0 ? "prov-live" : "prov-historical"}">${c.observed_events_count > 0 ? "OBSERVED" : "STATIC / TESTED"}</span>
        </div>

        <div class="vb-field">
          <div class="vb-field-lbl">1. Component Name &amp; ID</div>
          <div class="vb-field-val"><strong>${_esc(c.name)}</strong> <span class="mono muted" style="font-size:11px;">(${_esc(c.component_id)})</span></div>
        </div>
        <div class="vb-field">
          <div class="vb-field-lbl">2. Subsystem Group &amp; Version</div>
          <div class="vb-field-val mono">${_esc(c.group_id)} · v${_esc(c.installed_version)}</div>
        </div>
        <div class="vb-field">
          <div class="vb-field-lbl">3. Purpose</div>
          <div class="vb-field-val">${_esc(c.purpose)}</div>
        </div>
        <div class="vb-field">
          <div class="vb-field-lbl">4. Source Location</div>
          <div class="vb-field-val mono" style="font-size:11px;">${_esc(c.source_module)}</div>
        </div>
        <div class="vb-field">
          <div class="vb-field-lbl">5. Availability State &amp; Flags</div>
          <div class="vb-field-val">${IC ? IC.stateBadge(c.availability_state) : _esc(c.availability_state)}</div>
          <div class="vb-chip-row">${activeFlags.map((f) => `<span class="vb-chip">${_esc(f)}</span>`).join("")}</div>
        </div>
        <div class="vb-field">
          <div class="vb-field-lbl">6. Dependencies</div>
          <div class="vb-chip-row">${(c.dependencies || []).length ? c.dependencies.map((d) => `<span class="vb-chip">${_esc(d)}</span>`).join("") : '<span class="muted">No external runtime dependencies</span>'}</div>
        </div>
        <div class="vb-field">
          <div class="vb-field-lbl">7. Compatibility Status</div>
          <div class="vb-field-val mono">${_esc(c.compatibility_status)}</div>
        </div>
        <div class="vb-field">
          <div class="vb-field-lbl">8. Functional Test Coverage</div>
          <div class="vb-field-val mono">${_esc(c.functional_test_status)}</div>
        </div>
        <div class="vb-field">
          <div class="vb-field-lbl">9. Historical Utilization</div>
          <div class="vb-field-val mono">${_esc(c.historical_utilization_status)}</div>
        </div>
        <div class="vb-field">
          <div class="vb-field-lbl">10. Intended Outcome</div>
          <div class="vb-field-val">${_esc(c.intended_outcome_status || "Verified architecture contract")}</div>
        </div>
        <div class="vb-field">
          <div class="vb-field-lbl">11. Last Recorded Activity &amp; Event Count</div>
          <div class="vb-field-val mono">${_esc(c.last_observed_activity)} · ${Number(c.observed_events_count || 0)} event(s)</div>
        </div>
        <div class="vb-field">
          <div class="vb-field-lbl">12. Error Summary</div>
          <div class="vb-field-val">${_esc(c.error_summary || "None observed")}</div>
        </div>
        <div class="vb-field">
          <div class="vb-field-lbl">13. Observed Metrics / Resource Usage</div>
          <div class="vb-chip-row">${metricsEntries.length ? metricsEntries.map(([k, v]) => `<span class="vb-chip">${_esc(k)}: ${_esc(v)}</span>`).join("") : '<span class="muted">Stateless / zero dedicated daemon overhead</span>'}</div>
        </div>
        <div class="vb-field">
          <div class="vb-field-lbl">14. Known Limitations &amp; Documentation</div>
          <div class="vb-field-val">${_esc(c.known_limitations || "None documented")} ${c.related_docs ? `<div class="mono muted" style="font-size:10.5px;margin-top:4px;">Ref: ${_esc(c.related_docs)}</div>` : ""}</div>
        </div>
        <div class="vb-field">
          <div class="vb-field-lbl">15. Related Components (${relatedIds.length})</div>
          <div class="vb-chip-row">
            ${relatedIds.length ? relatedIds.map((rid) => `<button type="button" class="vb-chip" data-jump-comp="${_esc(rid)}">${_esc(rid)}</button>`).join("") : '<span class="muted">No direct graph neighbors</span>'}
          </div>
        </div>

        <div style="display:flex;gap:8px;flex-wrap:wrap;padding-top:4px;">
          <button type="button" class="btn btn-sm" id="vb-insp-filter-events">${IC ? IC.svg("timeline", 13) : ""} View Component Events</button>
          <button type="button" class="btn btn-sm" id="vb-insp-focus-node">${IC ? IC.svg("crosshair", 13) : ""} Center on Graph</button>
        </div>
      `;

      body.querySelectorAll("[data-jump-comp]").forEach((btn) => {
        btn.onclick = () => {
          const targetId = btn.getAttribute("data-jump-comp");
          if (_cyInstance) {
            const el = _cyInstance.getElementById(targetId);
            if (el && el.length) {
              _cyInstance.elements().unselect();
              el.select();
              _cyInstance.animate({ center: { eles: el }, duration: 220 });
            }
          }
          _inspectComponent(targetId, ctx);
        };
      });

      const evtBtn = document.getElementById("vb-insp-filter-events");
      if (evtBtn) {
        evtBtn.onclick = () => {
          if (global.StrixObservabilityViews && global.StrixObservabilityViews.setEventComponentFilter) {
            global.StrixObservabilityViews.setEventComponentFilter(componentId);
          }
          ctx.navigate("events");
        };
      }
      const focBtn = document.getElementById("vb-insp-focus-node");
      if (focBtn) {
        focBtn.onclick = () => {
          if (_cyInstance) {
            const el = _cyInstance.getElementById(componentId);
            if (el && el.length) _cyInstance.fit(el.closedNeighborhood(), 60);
          }
        };
      }
      _applyHighlights();
    } catch (err) {
      if (hdrTitle) hdrTitle.textContent = "Inspector Error";
      body.innerHTML = `<div class="vb-field"><div class="vb-field-val" style="color:var(--status-error);">${_esc(err.message)}</div></div>`;
    }
  }

  function _mountCytoscapeGraph(payload, ctx) {
    const host = document.getElementById("vb-cy-canvas");
    if (!host || !global.cytoscape) return;
    if (_cyInstance) {
      try { _cyInstance.destroy(); } catch (_) {}
      _cyInstance = null;
    }

    const elements = [];
    const groups = payload.groups || [];
    const nodes = payload.nodes || [];
    const edges = payload.edges || [];

    groups.forEach((g) => {
      const members = nodes.filter((n) => n.group_id === g.id);
      const isCollapsed = _collapsedGroups.has(g.id);
      elements.push({
        group: "nodes",
        data: {
          id: `grp:${g.id}`,
          kind: "group",
          groupId: g.id,
          displayLabel: `${isCollapsed ? "▸" : "▾"} ${g.label} (${members.length})`,
        },
      });
    });

    const visibleNodeIds = new Set();
    const nodeToGroup = new Map();
    nodes.forEach((n) => {
      nodeToGroup.set(n.component_id, `grp:${n.group_id}`);
      if (_collapsedGroups.has(n.group_id)) return;
      visibleNodeIds.add(n.component_id);
      elements.push({
        group: "nodes",
        data: {
          id: n.component_id,
          parent: `grp:${n.group_id}`,
          kind: "component",
          groupId: n.group_id,
          name: n.name,
          sourceModule: n.source_module,
          availabilityState: n.availability_state,
          accentColor: _nodeColorForMode(n, _activeMode),
          displayLabel: `${n.name}\n${_nodeSubtitle(n, _activeMode)}`,
          rawNode: n,
        },
      });
    });

    // Phase 6.9.2: When a group is collapsed, bundle inter-group edges onto grp:<id>
    // instead of dropping all edges into floating disconnected boxes!
    const bundledEdges = new Map();
    edges.forEach((e) => {
      const effSrc = visibleNodeIds.has(e.source) ? e.source : nodeToGroup.get(e.source);
      const effDst = visibleNodeIds.has(e.target) ? e.target : nodeToGroup.get(e.target);
      if (!effSrc || !effDst || effSrc === effDst) return;
      const isBundled = effSrc !== e.source || effDst !== e.target;
      if (!isBundled) {
        elements.push({
          group: "edges",
          data: {
            id: e.id,
            source: effSrc,
            target: effDst,
            label: e.label || "",
            relationshipKind: e.relationship_kind || "static_architecture",
          },
        });
      } else {
        const bKey = `${effSrc}->${effDst}`;
        const prev = bundledEdges.get(bKey);
        if (prev) {
          prev.count += 1;
          if (e.relationship_kind === "observed_runtime") prev.relationshipKind = "observed_runtime";
        } else {
          bundledEdges.set(bKey, {
            id: `bundle:${bKey}`,
            source: effSrc,
            target: effDst,
            count: 1,
            firstLabel: e.label || "",
            relationshipKind: e.relationship_kind || "static_architecture",
          });
        }
      }
    });
    bundledEdges.forEach((b) => {
      elements.push({
        group: "edges",
        data: {
          id: b.id,
          source: b.source,
          target: b.target,
          label: b.count > 1 ? `${b.count} links` : b.firstLabel,
          relationshipKind: b.relationshipKind,
        },
      });
    });

    const reducedMotion = document.documentElement.getAttribute("data-reduced-motion") === "true"
      || (window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
    const rankDir = (payload.layout_hint && payload.layout_hint.rankDir) || (_activeMode === "lifecycle" ? "LR" : "TB");

    _cyInstance = global.cytoscape({
      container: host,
      elements,
      style: _buildCyStyle(),
      minZoom: 0.22,
      maxZoom: 2.5,
      wheelSensitivity: 0.25,
      layout: {
        name: "dagre",
        rankDir,
        nodeSep: 30,
        rankSep: 48,
        edgeSep: 14,
        padding: 40,
        animate: !reducedMotion,
        animationDuration: reducedMotion ? 0 : 240,
      },
    });
    host._cy = _cyInstance;

    _cyInstance.on("tap", "node[kind = 'component']", (ev) => {
      const cid = ev.target.id();
      _inspectComponent(cid, ctx);
    });

    _cyInstance.on("tap", "node[kind = 'group']", (ev) => {
      const gid = ev.target.data("groupId");
      if (!gid) return;
      if (_collapsedGroups.has(gid)) _collapsedGroups.delete(gid);
      else _collapsedGroups.add(gid);
      _mountCytoscapeGraph(_graphPayload, ctx);
    });

    _cyInstance.on("tap", (ev) => {
      if (ev.target === _cyInstance) {
        _selectedNodeId = "";
        _cyInstance.elements().removeClass("dimmed");
        _renderInspectorEmpty(payload.summary);
        const hdr = document.getElementById("vb-inspector-title");
        if (hdr) hdr.textContent = "Component Inspector";
      }
    });

    _cyInstance.on("viewport layoutstop", _scheduleMinimap);

    if (_selectedNodeId) {
      const sel = _cyInstance.getElementById(_selectedNodeId);
      if (sel && sel.length) sel.select();
    }
    _applyHighlights();
    _scheduleMinimap();
    try { document.dispatchEvent(new CustomEvent("strix:vb-mounted", { detail: { mode: _activeMode } })); } catch (_) {}
  }

  function _legendHtml(mode) {
    if (mode === "health") {
      return `
        <span class="vb-legend-item"><span class="vb-legend-dot" style="background:#4ADE80"></span>Available / Healthy</span>
        <span class="vb-legend-item"><span class="vb-legend-dot" style="background:#38BDF8"></span>Functionally Tested</span>
        <span class="vb-legend-item"><span class="vb-legend-dot" style="background:#C4B5FD"></span>Historically Observed</span>
        <span class="vb-legend-item"><span class="vb-legend-dot" style="background:#FBBF24"></span>Conditional / Degraded</span>
        <span class="vb-legend-item"><span class="vb-legend-dot" style="background:#F87171"></span>Unavailable / Failed</span>
      `;
    }
    if (mode === "evidence_assurance") {
      return `
        <span class="vb-legend-item"><span class="vb-legend-dot" style="background:#4ADE80"></span>Integrity Established / Completed / Published</span>
        <span class="vb-legend-item"><span class="vb-legend-dot" style="background:#38BDF8"></span>Record Available</span>
        <span class="vb-legend-item"><span class="vb-legend-dot" style="background:#FBBF24"></span>Review Pending / Attribution Missing / Stale</span>
        <span class="vb-legend-item"><span class="vb-legend-dot" style="background:#F87171"></span>Integrity Failed / Conflicting Info</span>
        <span class="vb-legend-item"><span class="vb-legend-dot" style="background:#94A3B8"></span>Unknown · Dashed=Static · Solid=Recorded</span>
      `;
    }
    if (mode === "lifecycle") {
      return `
        <span class="vb-legend-item"><span class="vb-legend-line" style="border-color:#4ADE80"></span>Data Lifecycle Stage</span>
        <span class="vb-legend-item"><span class="vb-legend-dot" style="background:#C4B5FD"></span>AG-12 Independent Review</span>
        <span class="vb-legend-item"><span class="vb-legend-dot" style="background:#4ADE80"></span>Signed Documentation Output</span>
      `;
    }
    if (mode === "activity") {
      return `
        <span class="vb-legend-item"><span class="vb-legend-dot" style="background:#38BDF8"></span>Observed Telemetry Events</span>
        <span class="vb-legend-item"><span class="vb-legend-dot" style="background:#C4B5FD"></span>Historical Records Only</span>
        <span class="vb-legend-item"><span class="vb-legend-dot" style="background:#64748B"></span>Idle (0 Recorded Events)</span>
        <span class="vb-legend-item"><span class="vb-legend-line" style="border-color:#38BDF8"></span>Observed Runtime Path</span>
      `;
    }
    if (mode === "resources") {
      return `
        <span class="vb-legend-item"><span class="vb-legend-dot" style="background:#4ADE80"></span>Measured Live /proc or DB Size</span>
        <span class="vb-legend-item"><span class="vb-legend-dot" style="background:#FBBF24"></span>&gt;250 MiB Resident Footprint</span>
        <span class="vb-legend-item"><span class="vb-legend-dot" style="background:#64748B"></span>Stateless Module</span>
      `;
    }
    return `
      <span class="vb-legend-item"><span class="vb-legend-dot" style="background:#C4B5FD"></span>AG-12 Review Boundary</span>
      <span class="vb-legend-item">Click component to inspect · Click group header to collapse/expand</span>
    `;
  }

  function unmount() {
    if (_minimapRaf) { cancelAnimationFrame(_minimapRaf); _minimapRaf = 0; }
    if (_cyInstance) { try { _cyInstance.destroy(); } catch (_) {} _cyInstance = null; }
    if (_themeUnsub) { try { _themeUnsub(); } catch (_) {} _themeUnsub = null; }
    if (_keyHandler) { document.removeEventListener("keydown", _keyHandler); _keyHandler = null; }
    if (_resizeObs) { try { _resizeObs.disconnect(); } catch (_) {} _resizeObs = null; }
  }

  async function render(ctx) {
    unmount();
    const IC = global.StrixIcons;
    const container = document.getElementById("page-container");
    if (!container) return;

    _activeProjectId = ctx.projectId || "";
    const reqSub = String(ctx.subTab || "").toLowerCase();
    if (MODES.some((m) => m.id === reqSub)) _activeMode = reqSub;

    // Preload offline Cytoscape + Dagre + initial graph BEFORE painting DOM so app.js 90ms skeleton timer never overwrites us!
    const initQs = `?mode=${encodeURIComponent(_activeMode)}${_activeProjectId ? `&project_id=${encodeURIComponent(_activeProjectId)}` : ""}`;
    let initialPayload = null;
    try {
      const [p] = await Promise.all([
        ctx.apiGet(`/api/observability/p69/visual-brain${initQs}`, { ttlMs: 8000 }),
        loadCytoscapeDagre(),
      ]);
      initialPayload = p;
    } catch (err) {
      if (err && err.name === "AbortError") return;
      container.classList.remove("flush");
      container.innerHTML = `<div class="state-box"><h4>Visual Brain Graph Unavailable</h4><p>${_esc(err.message)}</p></div>`;
      return;
    }

    container.classList.add("flush");
    const modeMeta = MODES.find((m) => m.id === _activeMode) || MODES[0];

    container.innerHTML = `
      <div class="vb-studio" id="vb-studio-root">
        <h1 class="sr-only">System Architecture Explorer</h1>
        <div class="vb-toolbar">
          <div class="vb-mode-tabs" role="tablist" aria-label="Visual Brain Visualization Modes">
            ${MODES.map((m) => `
              <button type="button" role="tab" aria-selected="${m.id === _activeMode ? "true" : "false"}" class="vb-mode-btn ${m.id === _activeMode ? "active" : ""}" data-vb-mode="${m.id}">
                ${IC ? IC.svg(m.icon, 13) : ""}
                <span>${_esc(m.label)}</span>
              </button>
            `).join("")}
          </div>

          <div class="vb-controls">
            <input id="vb-search-input" type="search" class="form-input" style="height:28px;width:190px;" placeholder="Filter components..." aria-label="Filter Visual Brain components" />
            <button type="button" class="btn btn-sm" id="vb-btn-hood" aria-pressed="${_neighborhoodOnly ? "true" : "false"}">${IC ? IC.svg("eye", 13) : ""} Focus Neighbors</button>
            <button type="button" class="btn btn-sm" id="vbs-tool-activity-btn" aria-expanded="false" title="Open read-only tool activity & component accountability overlay">${IC ? IC.svg("activity", 13) : ""} Tool Activity</button>
            <button type="button" class="btn btn-sm" id="vb-btn-collapse-all" title="Toggle all 12 compound groups">${IC ? IC.svg("layers", 13) : ""} ${_collapsedGroups.size ? "Expand Groups" : "Collapse Groups"}</button>
            <button type="button" class="btn btn-sm" id="vb-btn-legacy" aria-pressed="${_legacyOpen ? "true" : "false"}">${IC ? IC.svg("radio", 13) : ""} ${_legacyOpen ? "Return to 6-Mode Graph" : "Legacy Radial View"}</button>
            <button type="button" class="btn btn-sm" id="vb-btn-fs" aria-label="Toggle Visual Brain fullscreen">${IC ? IC.svg("maximize", 13) : ""}</button>
          </div>
        </div>

        <div class="vb-workspace" id="vb-workspace">
          <div class="vb-canvas-stage" id="vb-canvas-stage">
            <div class="vb-canvas-hud-top">
              <div class="vb-mode-caption" id="vb-mode-caption">
                <span class="p69-provenance prov-live">CYTOSCAPE + DAGRE</span>
                <span>${_esc(modeMeta.desc)}</span>
              </div>
              <div class="vb-zoom-bar">
                <button type="button" class="icon-btn" id="vb-zoom-in" aria-label="Zoom in" title="Zoom in (+)">${IC ? IC.svg("zoom-in", 14) : "+"}</button>
                <button type="button" class="icon-btn" id="vb-zoom-out" aria-label="Zoom out" title="Zoom out (-)">${IC ? IC.svg("zoom-out", 14) : "−"}</button>
                <button type="button" class="icon-btn" id="vb-zoom-fit" aria-label="Fit graph to screen" title="Fit to screen (0)">${IC ? IC.svg("crosshair", 14) : "Fit"}</button>
                <button type="button" class="icon-btn" id="vb-refresh" aria-label="Refresh graph telemetry" title="Refresh telemetry">${IC ? IC.svg("refresh", 14) : "↻"}</button>
              </div>
            </div>

            <div id="vb-cy-canvas" role="region" aria-label="Interactive Hybrid STRIX Architecture Graph"></div>

            <div class="vb-legend-strip" id="vb-legend-strip">${_legendHtml(_activeMode)}</div>
            <div class="vb-minimap" id="vb-minimap" title="Viewport overview minimap">
              <canvas id="vb-minimap-canvas" width="168" height="106"></canvas>
            </div>
            <section id="vbs-tool-activity-panel" aria-label="Read-Only Tool Activity and Component Accountability Overlay" hidden style="position:absolute;inset:48px 12px 12px 12px;z-index:24;background:var(--surface-primary,#111827);border:1px solid var(--border-default,#263143);border-radius:10px;display:none;flex-direction:column;overflow:hidden;box-shadow:0 16px 40px rgba(0,0,0,0.45);">
              <div style="display:flex;align-items:center;justify-content:space-between;padding:10px 14px;border-bottom:1px solid var(--border-default,#263143);gap:10px;flex-wrap:wrap;">
                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                  <strong style="font-size:13px;">Unified Tool Activity &amp; Component Accountability</strong>
                  <span class="p69-provenance prov-live" style="font-size:10px;">READ-ONLY · ZERO FABRICATION</span>
                  <span id="vbs-ta-summary-badge" class="mono muted" style="font-size:11px;">Loading…</span>
                </div>
                <div style="display:flex;align-items:center;gap:6px;">
                  <button type="button" class="btn btn-sm btn-primary" id="vbs-ta-tab-inv">Recorded Invocations</button>
                  <button type="button" class="btn btn-sm" id="vbs-ta-tab-acc">Component Accountability</button>
                  <button type="button" class="btn btn-sm" id="vbs-ta-close" aria-label="Close Tool Activity Overlay">✕</button>
                </div>
              </div>
              <div style="display:flex;align-items:center;gap:8px;padding:8px 14px;border-bottom:1px solid var(--border-default,#263143);flex-wrap:wrap;background:var(--surface-secondary,#0d131f);">
                <select id="vbs-ta-cat" class="form-input" style="height:28px;width:150px;font-size:11.5px;" aria-label="Filter by component category">
                  <option value="">All Categories</option>
                  <option value="kali_cli">Kali / CLI Tools</option>
                  <option value="typed_adapter">Typed Adapters</option>
                  <option value="cli_scheduler">CLI Scheduler</option>
                  <option value="mcp_core">MCP Core (4 Srv)</option>
                  <option value="mcp_extended">MCP Extended (3 Srv)</option>
                  <option value="native_builtin">Native Engine Tools</option>
                  <option value="runtime_cli">Runtime Utilities</option>
                </select>
                <select id="vbs-ta-status" class="form-input" style="height:28px;width:140px;font-size:11.5px;" aria-label="Filter by execution status">
                  <option value="">All Statuses</option>
                  <option value="running">Running</option>
                  <option value="completed">Completed</option>
                  <option value="failed">Failed</option>
                  <option value="blocked">Blocked</option>
                  <option value="interrupted">Interrupted</option>
                  <option value="unobserved">Unobserved (Static Only)</option>
                </select>
                <select id="vbs-ta-range" class="form-input" style="height:28px;width:130px;font-size:11.5px;" aria-label="Filter by time range">
                  <option value="all">All History</option>
                  <option value="latest_run">Latest Run Only</option>
                  <option value="1h">Last 1 Hour</option>
                  <option value="24h">Last 24 Hours</option>
                  <option value="7d">Last 7 Days</option>
                  <option value="30d">Last 30 Days</option>
                </select>
                <input id="vbs-ta-session" type="text" class="form-input" style="height:28px;width:155px;font-size:11.5px;" placeholder="Session / Run ID..." aria-label="Filter by session or run ID" />
                <input id="vbs-ta-search" type="search" class="form-input" style="height:28px;flex:1;min-width:150px;font-size:11.5px;" placeholder="Search tool, agent, server, provenance..." aria-label="Search tool activity" />
                <button type="button" class="btn btn-sm" id="vbs-ta-apply">Apply</button>
              </div>
              <div id="vbs-ta-body" style="flex:1;overflow:auto;padding:10px 14px;font-size:12px;"></div>
              <div id="vbs-ta-footer" style="display:flex;align-items:center;justify-content:space-between;padding:8px 14px;border-top:1px solid var(--border-default,#263143);font-size:11px;background:var(--surface-secondary,#0d131f);">
                <span id="vbs-ta-page-info" class="mono muted">—</span>
                <div style="display:flex;gap:6px;">
                  <button type="button" class="btn btn-sm" id="vbs-ta-prev" disabled>← Prev</button>
                  <button type="button" class="btn btn-sm" id="vbs-ta-next" disabled>Next →</button>
                </div>
              </div>
            </section>
          </div>

          <aside class="vb-inspector" aria-label="Component Inspector Panel">
            <div class="vb-inspector-hdr">
              <strong id="vb-inspector-title" style="font-size:13.5px;">Component Inspector</strong>
              <span class="mono muted" id="vb-freshness-tag" style="font-size:10.5px;">—</span>
            </div>
            <div class="vb-inspector-body" id="vb-inspector-body" tabindex="0"></div>
          </aside>
        </div>
      </div>
    `;

    // Phase 6.9.2: Route directly to persistent native #visual-brain instead of spawning a 3rd untracked iframe/SSE socket!
    const legacyBtn = document.getElementById("vb-btn-legacy");
    if (legacyBtn) {
      legacyBtn.onclick = () => {
        if (ctx && typeof ctx.navigate === "function") {
          ctx.navigate("visual-brain");
        } else {
          window.location.hash = "#visual-brain";
        }
      };
    }

    if (_legacyOpen) {
      _legacyOpen = false;
    }

    async function loadMode(modeId, forceRefresh) {
      _activeMode = modeId;
      document.querySelectorAll("[data-vb-mode]").forEach((b) => {
        const isAct = b.getAttribute("data-vb-mode") === modeId;
        b.classList.toggle("active", isAct);
        b.setAttribute("aria-selected", isAct ? "true" : "false");
      });
      const mm = MODES.find((m) => m.id === modeId) || MODES[0];
      const cap = document.getElementById("vb-mode-caption");
      if (cap) cap.innerHTML = `<span class="p69-provenance prov-live">CYTOSCAPE + DAGRE</span><span>${_esc(mm.desc)}</span>`;
      const leg = document.getElementById("vb-legend-strip");
      if (leg) leg.innerHTML = _legendHtml(modeId);

      const qs = `?mode=${encodeURIComponent(modeId)}${_activeProjectId ? `&project_id=${encodeURIComponent(_activeProjectId)}` : ""}`;
      const [payload] = await Promise.all([
        ctx.apiGet(`/api/observability/p69/visual-brain${qs}`, { force: !!forceRefresh, ttlMs: 8000 }),
        loadCytoscapeDagre(),
      ]);
      _graphPayload = payload;
      const ft = document.getElementById("vb-freshness-tag");
      if (ft && payload.measured_at_utc) {
        ft.textContent = `Fresh · ${String(payload.measured_at_utc).slice(11, 19)}Z`;
      }
      _mountCytoscapeGraph(payload, ctx);
      if (_selectedNodeId && (payload.nodes || []).some((n) => n.component_id === _selectedNodeId)) {
        _inspectComponent(_selectedNodeId, ctx);
      } else {
        _selectedNodeId = "";
        _renderInspectorEmpty(payload.summary);
      }
    }

    document.querySelectorAll("[data-vb-mode]").forEach((b) => {
      b.onclick = () => loadMode(b.getAttribute("data-vb-mode"), false);
    });

    const searchIn = document.getElementById("vb-search-input");
    if (searchIn) searchIn.oninput = _applyHighlights;

    const hoodBtn = document.getElementById("vb-btn-hood");
    if (hoodBtn) {
      hoodBtn.onclick = () => {
        _neighborhoodOnly = !_neighborhoodOnly;
        hoodBtn.setAttribute("aria-pressed", _neighborhoodOnly ? "true" : "false");
        hoodBtn.classList.toggle("btn-primary", _neighborhoodOnly);
        _applyHighlights();
      };
    }

    const colBtn = document.getElementById("vb-btn-collapse-all");
    if (colBtn) {
      colBtn.onclick = () => {
        if (!_graphPayload) return;
        if (_collapsedGroups.size) {
          _collapsedGroups.clear();
          colBtn.innerHTML = `${IC ? IC.svg("layers", 13) : ""} Collapse Groups`;
        } else {
          (_graphPayload.groups || []).forEach((g) => _collapsedGroups.add(g.id));
          colBtn.innerHTML = `${IC ? IC.svg("layers", 13) : ""} Expand Groups`;
        }
        _mountCytoscapeGraph(_graphPayload, ctx);
      };
    }

    // Unified Read-Only Tool Activity & Component Accountability Overlay (bounded paginated, 0 extra SSE!)
    const taBtn = document.getElementById("vbs-tool-activity-btn");
    const taPanel = document.getElementById("vbs-tool-activity-panel");
    const taClose = document.getElementById("vbs-ta-close");
    const taBody = document.getElementById("vbs-ta-body");
    const taSummary = document.getElementById("vbs-ta-summary-badge");
    const taPageInfo = document.getElementById("vbs-ta-page-info");
    const taPrev = document.getElementById("vbs-ta-prev");
    const taNext = document.getElementById("vbs-ta-next");
    const taTabInv = document.getElementById("vbs-ta-tab-inv");
    const taTabAcc = document.getElementById("vbs-ta-tab-acc");
    let _taView = "invocations";
    let _taOffset = 0;
    const _taLimit = 25;

    function _taStatusPill(st) {
      const s = String(st || "unobserved").toLowerCase();
      const map = {
        running:     ["#38BDF8", "rgba(56,189,248,0.16)", "RUNNING"],
        completed:   ["#4ADE80", "rgba(74,222,128,0.16)", "COMPLETED"],
        failed:      ["#F87171", "rgba(248,113,113,0.16)", "FAILED"],
        blocked:     ["#FBBF24", "rgba(251,191,36,0.16)", "BLOCKED"],
        interrupted: ["#FB923C", "rgba(251,146,60,0.16)", "INTERRUPTED"],
        unobserved:  ["#94A3B8", "rgba(148,163,184,0.14)", "UNOBSERVED"],
      };
      const [fg, bg, lbl] = map[s] || map.unobserved;
      return `<span style="display:inline-block;padding:2px 7px;border-radius:999px;font-size:10px;font-weight:700;color:${fg};background:${bg};border:1px solid ${fg}44;">${lbl}</span>`;
    }

    async function _loadToolActivityOverlay() {
      if (!taBody) return;
      const cat = (document.getElementById("vbs-ta-cat") || {}).value || "";
      const st = (document.getElementById("vbs-ta-status") || {}).value || "";
      const tr = (document.getElementById("vbs-ta-range") || {}).value || "all";
      const sess = ((document.getElementById("vbs-ta-session") || {}).value || "").trim();
      const q = ((document.getElementById("vbs-ta-search") || {}).value || "").trim();
      taBody.innerHTML = `<div class="muted" style="padding:18px;">Loading read-only tool telemetry…</div>`;
      try {
        if (_taView === "invocations") {
          const params = new URLSearchParams();
          if (_activeProjectId) params.set("project_id", _activeProjectId);
          if (cat) params.set("category", cat);
          if (st && st !== "unobserved") params.set("status", st);
          if (tr) params.set("time_range", tr);
          if (sess) params.set("session_id", sess);
          if (q) params.set("search", q);
          params.set("offset", String(_taOffset));
          params.set("limit", String(_taLimit));
          const data = await ctx.apiGet(`/api/brain/tool-activity?${params.toString()}`, { ttlMs: 5000 });
          const sum = data.summary || {};
          const pg = data.pagination || {};
          if (taSummary) {
            taSummary.textContent = `${(sum.total_invocations || 0).toLocaleString()} invocations · ${sum.distinct_observed_tools || 0} distinct tools · ${sum.deduplicated_duplicates || 0} duplicates merged`;
          }
          const rows = data.invocations || [];
          if (!rows.length) {
            taBody.innerHTML = `<div class="muted" style="padding:18px;">No observed tool executions matched the active filters (zero fabricated records).</div>`;
          } else {
            taBody.innerHTML = `
              <table class="data-table" style="width:100%;border-collapse:collapse;font-size:11.5px;">
                <thead><tr>
                  <th style="text-align:left;padding:6px;">Tool</th>
                  <th style="text-align:left;padding:6px;">Category / Server</th>
                  <th style="text-align:left;padding:6px;">Status</th>
                  <th style="text-align:left;padding:6px;">Agent</th>
                  <th style="text-align:left;padding:6px;">Duration</th>
                  <th style="text-align:left;padding:6px;">Started</th>
                  <th style="text-align:left;padding:6px;">Provenance</th>
                </tr></thead>
                <tbody>
                  ${rows.map((r) => `<tr style="border-top:1px solid var(--border-default,#263143);">
                    <td class="mono" style="padding:6px;font-weight:600;">${_esc(r.tool_name)}<div class="muted" style="font-size:10px;max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${_esc(r.command_preview || r.invocation_id)}</div></td>
                    <td class="mono" style="padding:6px;">${_esc(r.category)}<div class="muted" style="font-size:10px;">${_esc(r.adapter_or_mcp_server)}</div></td>
                    <td style="padding:6px;">${_taStatusPill(r.status)}${r.exit_code != null ? ` <span class="mono muted" style="font-size:10px;">rc=${_esc(r.exit_code)}</span>` : ""}</td>
                    <td class="mono" style="padding:6px;">${_esc(r.parent_agent || "—")}</td>
                    <td class="mono" style="padding:6px;">${r.elapsed_ms != null ? `${_esc(r.elapsed_ms)}ms` : "—"}</td>
                    <td class="mono" style="padding:6px;">${_esc(String(r.started_at || "—").slice(0, 19).replace("T", " "))}</td>
                    <td style="padding:6px;"><span style="font-size:10px;padding:1px 6px;border-radius:4px;background:rgba(56,189,248,0.12);color:#38BDF8;">OBSERVED</span> <span class="mono muted" style="font-size:10px;">${_esc(r.source_provenance)}</span></td>
                  </tr>`).join("")}
                </tbody>
              </table>`;
          }
          if (taPageInfo) taPageInfo.textContent = `Showing ${rows.length ? _taOffset + 1 : 0}–${_taOffset + rows.length} of ${pg.total_matched || 0} matched records`;
          if (taPrev) taPrev.disabled = _taOffset <= 0;
          if (taNext) taNext.disabled = !pg.has_more;
        } else {
          const params = new URLSearchParams();
          if (_activeProjectId) params.set("project_id", _activeProjectId);
          if (cat) params.set("category", cat);
          if (st) params.set("status", st);
          const data = await ctx.apiGet(`/api/brain/component-accountability?${params.toString()}`, { ttlMs: 8000 });
          const sum = data.summary || {};
          if (taSummary) {
            taSummary.textContent = `${sum.total_components || 0} components · ${sum.historically_observed || 0} observed · ${sum.unobserved || 0} unobserved · ${sum.mcp_servers_total || 7} MCP servers`;
          }
          let comps = data.components || [];
          if (q) {
            const ql = q.toLowerCase();
            comps = comps.filter((c) => `${c.name} ${c.category} ${c.adapter_or_server} ${c.observed_status}`.toLowerCase().includes(ql));
          }
          const pageRows = comps.slice(_taOffset, _taOffset + _taLimit);
          taBody.innerHTML = `
            <table class="data-table" style="width:100%;border-collapse:collapse;font-size:11.5px;">
              <thead><tr>
                <th style="text-align:left;padding:6px;">Component</th>
                <th style="text-align:left;padding:6px;">Category / Server</th>
                <th style="text-align:left;padding:6px;">Static Capability</th>
                <th style="text-align:left;padding:6px;">Observed State</th>
                <th style="text-align:left;padding:6px;">Invocations</th>
                <th style="text-align:left;padding:6px;">Provenance</th>
              </tr></thead>
              <tbody>
                ${pageRows.map((c) => `<tr style="border-top:1px solid var(--border-default,#263143);">
                  <td class="mono" style="padding:6px;font-weight:600;">${_esc(c.name)}</td>
                  <td class="mono" style="padding:6px;">${_esc(c.category)} <span class="muted">(${_esc(c.adapter_or_server)})</span></td>
                  <td class="mono" style="padding:6px;">${c.installed ? "installed" : "not-installed"} · ${c.available ? "available" : "unavailable"}</td>
                  <td style="padding:6px;">${_taStatusPill(c.observed_status)}</td>
                  <td class="mono" style="padding:6px;">${(c.counts && c.counts.total) || 0}</td>
                  <td style="padding:6px;">${c.historically_observed ? `<span style="font-size:10px;padding:1px 6px;border-radius:4px;background:rgba(74,222,128,0.15);color:#4ADE80;">OBSERVED EXECUTION</span>` : `<span style="font-size:10px;padding:1px 6px;border-radius:4px;background:rgba(148,163,184,0.14);color:#94A3B8;">STATIC CATALOG ONLY</span>`}</td>
                </tr>`).join("")}
              </tbody>
            </table>`;
          if (taPageInfo) taPageInfo.textContent = `Showing ${pageRows.length ? _taOffset + 1 : 0}–${_taOffset + pageRows.length} of ${comps.length} registered components`;
          if (taPrev) taPrev.disabled = _taOffset <= 0;
          if (taNext) taNext.disabled = (_taOffset + _taLimit) >= comps.length;
        }
      } catch (err) {
        taBody.innerHTML = `<div class="muted" style="padding:18px;color:#F87171;">Failed to load read-only tool telemetry: ${_esc(err.message || err)}</div>`;
      }
    }

    function _setTaOpen(open) {
      if (!taPanel || !taBtn) return;
      taPanel.hidden = !open;
      taPanel.style.display = open ? "flex" : "none";
      taBtn.setAttribute("aria-expanded", open ? "true" : "false");
      taBtn.classList.toggle("btn-primary", open);
      if (open) _loadToolActivityOverlay();
    }
    if (taBtn) taBtn.onclick = () => _setTaOpen(taPanel && taPanel.hidden);
    if (taClose) taClose.onclick = () => _setTaOpen(false);
    if (taTabInv) taTabInv.onclick = () => { _taView = "invocations"; _taOffset = 0; taTabInv.classList.add("btn-primary"); taTabAcc && taTabAcc.classList.remove("btn-primary"); _loadToolActivityOverlay(); };
    if (taTabAcc) taTabAcc.onclick = () => { _taView = "accountability"; _taOffset = 0; taTabAcc.classList.add("btn-primary"); taTabInv && taTabInv.classList.remove("btn-primary"); _loadToolActivityOverlay(); };
    const taApply = document.getElementById("vbs-ta-apply");
    if (taApply) taApply.onclick = () => { _taOffset = 0; _loadToolActivityOverlay(); };
    if (taPrev) taPrev.onclick = () => { _taOffset = Math.max(0, _taOffset - _taLimit); _loadToolActivityOverlay(); };
    if (taNext) taNext.onclick = () => { _taOffset += _taLimit; _loadToolActivityOverlay(); };

    const zi = document.getElementById("vb-zoom-in");
    if (zi) zi.onclick = () => { if (_cyInstance) _cyInstance.zoom({ level: _cyInstance.zoom() * 1.2, renderedPosition: { x: _cyInstance.width() / 2, y: _cyInstance.height() / 2 } }); };
    const zo = document.getElementById("vb-zoom-out");
    if (zo) zo.onclick = () => { if (_cyInstance) _cyInstance.zoom({ level: _cyInstance.zoom() * 0.82, renderedPosition: { x: _cyInstance.width() / 2, y: _cyInstance.height() / 2 } }); };
    const zf = document.getElementById("vb-zoom-fit");
    if (zf) zf.onclick = () => { if (_cyInstance) _cyInstance.fit(undefined, 28); };
    const rf = document.getElementById("vb-refresh");
    if (rf) rf.onclick = () => loadMode(_activeMode, true);
    const fsBtn = document.getElementById("vb-btn-fs");
    if (fsBtn) {
      fsBtn.onclick = () => {
        const root = document.getElementById("vb-studio-root");
        if (!document.fullscreenElement && root && root.requestFullscreen) root.requestFullscreen().catch(() => {});
        else if (document.fullscreenElement && document.exitFullscreen) document.exitFullscreen().catch(() => {});
      };
    }

    // Minimap click-to-pan
    const mmEl = document.getElementById("vb-minimap");
    if (mmEl) {
      mmEl.onclick = (ev) => {
        if (!_cyInstance) return;
        const rect = mmEl.getBoundingClientRect();
        const bb = _cyInstance.elements(":visible").boundingBox();
        if (!bb || !bb.w) return;
        const rx = (ev.clientX - rect.left) / rect.width;
        const ry = (ev.clientY - rect.top) / rect.height;
        const gx = bb.x1 + rx * bb.w;
        const gy = bb.y1 + ry * bb.h;
        const z = _cyInstance.zoom();
        _cyInstance.pan({ x: _cyInstance.width() / 2 - gx * z, y: _cyInstance.height() / 2 - gy * z });
      };
    }

    // Keyboard shortcuts while on Visual Brain
    _keyHandler = (e) => {
      const tag = (document.activeElement && document.activeElement.tagName || "").toUpperCase();
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
      if (e.key === "+" || e.key === "=") { zi && zi.click(); }
      else if (e.key === "-") { zo && zo.click(); }
      else if (e.key === "0") { zf && zf.click(); }
      else if (e.key === "Escape") {
        _selectedNodeId = "";
        _neighborhoodOnly = false;
        if (hoodBtn) {
          hoodBtn.setAttribute("aria-pressed", "false");
          hoodBtn.classList.remove("btn-primary");
        }
        if (_cyInstance) {
          _cyInstance.elements().unselect();
          _cyInstance.elements().removeClass("dimmed search-hit");
        }
        const hdr = document.getElementById("vb-inspector-title");
        if (hdr) hdr.textContent = "Component Inspector";
        if (_graphPayload) _renderInspectorEmpty(_graphPayload.summary);
      } else if (e.key >= "1" && e.key <= "6") {
        const targetMode = MODES[Number(e.key) - 1];
        if (targetMode) loadMode(targetMode.id, false);
      }
    };
    document.addEventListener("keydown", _keyHandler);

    if (global.StrixThemeEngine && global.StrixThemeEngine.onChange) {
      _themeUnsub = global.StrixThemeEngine.onChange(() => {
        if (_cyInstance) {
          _cyInstance.nodes("[kind = 'component']").forEach((cyNode) => {
            const raw = cyNode.data("rawNode");
            if (raw) cyNode.data("accentColor", _nodeColorForMode(raw, _activeMode));
          });
          _cyInstance.style(_buildCyStyle());
          _scheduleMinimap();
        }
      });
    }

    const stageEl = document.getElementById("vb-canvas-stage");
    if (stageEl && typeof ResizeObserver !== "undefined") {
      _resizeObs = new ResizeObserver(() => {
        if (_cyInstance) {
          _cyInstance.resize();
          _scheduleMinimap();
        }
      });
      _resizeObs.observe(stageEl);
    }

    try {
      if (initialPayload) {
        _graphPayload = initialPayload;
        const ft = document.getElementById("vb-freshness-tag");
        if (ft && initialPayload.measured_at_utc) {
          ft.textContent = `Fresh · ${String(initialPayload.measured_at_utc).slice(11, 19)}Z`;
        }
        _mountCytoscapeGraph(initialPayload, ctx);
        _renderInspectorEmpty(initialPayload.summary);
      } else {
        await loadMode(_activeMode, false);
      }
    } catch (err) {
      const cv = document.getElementById("vb-cy-canvas");
      if (cv) {
        cv.innerHTML = `<div class="state-box"><h4>Visual Brain Graph Unavailable</h4><p>${_esc(err.message)}</p></div>`;
      }
    }
  }

  let _activeCtx = null;

  global.StrixVisualBrainStudio = {
    render(ctx) { _activeCtx = ctx; return render(ctx); },
    unmount,
    loadCytoscapeDagre,
    loadCytoscape: loadCytoscapeDagre,
    getCy: () => _cyInstance,
    getPayload: () => _graphPayload,
    getActiveMode: () => _activeMode,
    getNodeCount: () => (_cyInstance ? _cyInstance.nodes("[kind = 'component']").length : 0),
    selectComponent: async (componentId) => {
      if (!_activeCtx) return false;
      if (_cyInstance) {
        const el = _cyInstance.getElementById(componentId);
        if (el && el.length) {
          _cyInstance.elements().unselect();
          el.select();
          _cyInstance.fit(el.closedNeighborhood(), 70);
        }
      }
      await _inspectComponent(componentId, _activeCtx);
      return true;
    },
  };
})(window);
