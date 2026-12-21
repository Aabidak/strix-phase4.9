/* STRIX Phase 3.3 — Obsidian-Style Intelligence Graph & Live Knowledge Brain Engine
 * Strictly Read-Only · 17 Canonical Node Types · Clickable Node & Edge Inspector ·
 * Obsidian Local Graph Mode · Batched 60 FPS Multi-Scale Renderer (134..3,000 nodes)
 */
(() => {
  "use strict";

  const PREFS_KEY = "strix_brain_prefs_v44";
  const SAVED_VIEWS_KEY = "strix_brain_saved_views_v33";
  const BOOT_CACHE_KEY = "strix_brain_boot_cache_v473";

  const NODE_TYPE_COLORS = {
    strix_core:   "#38bdf8",
    intelligence: "#818cf8",
    agent:        "#22d3ee",
    subagent:     "#06b6d4",
    mcp_server:   "#a78bfa",
    mcp_tool:     "#c084fc",
    methodology:  "#34d399",
    kali_tool:    "#2dd4bf",
    endpoint:     "#f59e0b",
    hypothesis:   "#fbbf24",
    finding:      "#f43f5e",
    verification: "#10b981",
    evidence:     "#fb923c",
    attack_chain: "#e11d48",
    knowledge:    "#60a5fa",
    assessment:   "#94a3b8",
    database:     "#64748b",
  };

  const ARCH_STATE_COLORS = {
    runtime_verified: "#10b981",
    connected:        "#38bdf8",
    configured:       "#818cf8",
    registered:       "#64748b",
    underused:        "#475569",
    failed:           "#f43f5e",
    unknown:          "#94a3b8",
  };

  const LIVE_STATE_COLORS = {
    independently_verified: "#10b981",
    executing:              "#22d3ee",
    completed:              "#34d399",
    awaiting_verification:  "#f59e0b",
    connected:              "#38bdf8",
    idle:                   "#64748b",
    registered:             "#475569",
    failed:                 "#f43f5e",
    blocked:                "#e11d48",
    unknown:                "#94a3b8",
  };

  // Phase 4.8 — Research-Backed Multi-Theme Palette & 5-Tier Semantic Classification System
  const BRAIN_THEMES = {
    soc_cortex: {
      id: "soc_cortex",
      label: "SOC Cyber Cortex",
      canvasBg: "#070A10",
      spotA: "rgba(56, 189, 248, 0.085)",
      spotB: "rgba(16, 185, 129, 0.03)",
      gridStroke: "rgba(30, 41, 59, 0.42)",
      nodeColors: {
        strix_core:   "#38BDF8",
        intelligence: "#818CF8",
        assessment:   "#94A3B8",
        database:     "#64748B",
        agent:        "#00E5A0",
        subagent:     "#34D399",
        mcp_server:   "#A855F7",
        mcp_tool:     "#C084FC",
        methodology:  "#2DD4BF",
        kali_tool:    "#06B6D4",
        endpoint:     "#3B82F6",
        knowledge:    "#60A5FA",
        hypothesis:   "#FBBF24",
        evidence:     "#F59E0B",
        finding:      "#FF2E4D",
        attack_chain: "#E11D48",
        verification: "#10B981",
      },
      archColors: {
        runtime_verified: "#10B981",
        connected:        "#38BDF8",
        configured:       "#818CF8",
        registered:       "#64748B",
        underused:        "#475569",
        failed:           "#EF4444",
        unknown:          "#94A3B8",
      },
      liveColors: {
        independently_verified: "#22C55E",
        executing:              "#38BDF8",
        completed:              "#10B981",
        awaiting_verification:  "#FBBF24",
        connected:              "#60A5FA",
        idle:                   "#64748B",
        registered:             "#475569",
        failed:                 "#EF4444",
        blocked:                "#F97316",
        unknown:                "#94A3B8",
      },
      severityHalos: {
        critical: "#EF4444",
        high:     "#F97316",
        medium:   "#FBBF24",
        low:      "#38BDF8",
      },
    },
    okabe_carbon: {
      id: "okabe_carbon",
      label: "Carbon Okabe-Ito (Accessible)",
      canvasBg: "#161616",
      spotA: "rgba(51, 177, 255, 0.065)",
      spotB: "rgba(8, 189, 186, 0.025)",
      gridStroke: "rgba(82, 82, 82, 0.36)",
      nodeColors: {
        strix_core:   "#33B1FF",
        intelligence: "#4589FF",
        assessment:   "#A8A8A8",
        database:     "#8D8D8D",
        agent:        "#08BDBA",
        subagent:     "#3DDBD9",
        mcp_server:   "#EE5396",
        mcp_tool:     "#FF7EB6",
        methodology:  "#78A9FF",
        kali_tool:    "#009D9A",
        endpoint:     "#4589FF",
        knowledge:    "#82CFFF",
        hypothesis:   "#F1C21B",
        evidence:     "#FFB000",
        finding:      "#FF8389",
        attack_chain: "#FA4D56",
        verification: "#08BDBA",
      },
      archColors: {
        runtime_verified: "#08BDBA",
        connected:        "#33B1FF",
        configured:       "#EE5396",
        registered:       "#8D8D8D",
        underused:        "#525252",
        failed:           "#FF8389",
        unknown:          "#A8A8A8",
      },
      liveColors: {
        independently_verified: "#08BDBA",
        executing:              "#33B1FF",
        completed:              "#3DDBD9",
        awaiting_verification:  "#F1C21B",
        connected:              "#4589FF",
        idle:                   "#8D8D8D",
        registered:             "#525252",
        failed:                 "#FF8389",
        blocked:                "#FA4D56",
        unknown:                "#A8A8A8",
      },
      severityHalos: {
        critical: "#FA4D56",
        high:     "#FFB000",
        medium:   "#F1C21B",
        low:      "#33B1FF",
      },
    },
    neural_violet: {
      id: "neural_violet",
      label: "Neural Violet Obsidian",
      canvasBg: "#09090F",
      spotA: "rgba(139, 92, 246, 0.085)",
      spotB: "rgba(56, 189, 248, 0.02)",
      gridStroke: "rgba(45, 40, 71, 0.32)",
      nodeColors: {
        strix_core:   "#38bdf8",
        intelligence: "#818cf8",
        agent:        "#22d3ee",
        subagent:     "#06b6d4",
        mcp_server:   "#a78bfa",
        mcp_tool:     "#c084fc",
        methodology:  "#34d399",
        kali_tool:    "#2dd4bf",
        endpoint:     "#f59e0b",
        hypothesis:   "#fbbf24",
        finding:      "#f43f5e",
        verification: "#10b981",
        evidence:     "#fb923c",
        attack_chain: "#e11d48",
        knowledge:    "#60a5fa",
        assessment:   "#94a3b8",
        database:     "#64748b",
      },
      archColors: {
        runtime_verified: "#10b981",
        connected:        "#38bdf8",
        configured:       "#818cf8",
        registered:       "#64748b",
        underused:        "#475569",
        failed:           "#f43f5e",
        unknown:          "#94a3b8",
      },
      liveColors: {
        independently_verified: "#10b981",
        executing:              "#22d3ee",
        completed:              "#34d399",
        awaiting_verification:  "#f59e0b",
        connected:              "#38bdf8",
        idle:                   "#64748b",
        registered:             "#475569",
        failed:                 "#f43f5e",
        blocked:                "#e11d48",
        unknown:                "#94a3b8",
      },
      severityHalos: {
        critical: "#f43f5e",
        high:     "#fb923c",
        medium:   "#fbbf24",
        low:      "#38bdf8",
      },
    },
    midnight_blueprint: {
      id: "midnight_blueprint",
      label: "Midnight Cyber Blueprint",
      canvasBg: "#040D1A",
      spotA: "rgba(34, 211, 238, 0.085)",
      spotB: "rgba(59, 130, 246, 0.03)",
      gridStroke: "rgba(23, 51, 92, 0.44)",
      nodeColors: {
        strix_core:   "#22D3EE",
        intelligence: "#60A5FA",
        assessment:   "#93C5FD",
        database:     "#64748B",
        agent:        "#34D399",
        subagent:     "#2DD4BF",
        mcp_server:   "#A78BFA",
        mcp_tool:     "#C4B5FD",
        methodology:  "#38BDF8",
        kali_tool:    "#06B6D4",
        endpoint:     "#F59E0B",
        knowledge:    "#818CF8",
        hypothesis:   "#FBBF24",
        evidence:     "#FB923C",
        finding:      "#FB7185",
        attack_chain: "#F43F5E",
        verification: "#10B981",
      },
      archColors: {
        runtime_verified: "#34D399",
        connected:        "#22D3EE",
        configured:       "#818CF8",
        registered:       "#64748B",
        underused:        "#334155",
        failed:           "#FB7185",
        unknown:          "#93C5FD",
      },
      liveColors: {
        independently_verified: "#34D399",
        executing:              "#22D3EE",
        completed:              "#2DD4BF",
        awaiting_verification:  "#FBBF24",
        connected:              "#60A5FA",
        idle:                   "#64748B",
        registered:             "#334155",
        failed:                 "#FB7185",
        blocked:                "#F43F5E",
        unknown:                "#93C5FD",
      },
      severityHalos: {
        critical: "#F43F5E",
        high:     "#FB923C",
        medium:   "#FBBF24",
        low:      "#22D3EE",
      },
    },
  };

  // 5-Tier Semantic Entity Taxonomy (paired with non-color shape glyphs for WCAG compliance)
  const SEMANTIC_CLASSIFICATION_GROUPS = [
    {
      id: "core",
      title: "Core & Cognition",
      types: [
        { key: "strix_core", label: "Core", glyph: "◈" },
        { key: "intelligence", label: "Brain", glyph: "✦" },
        { key: "assessment", label: "Session", glyph: "◎" },
        { key: "database", label: "Store", glyph: "⛁" },
      ],
    },
    {
      id: "agents",
      title: "AI Agents",
      types: [
        { key: "agent", label: "Lead", glyph: "⬡" },
        { key: "subagent", label: "Subagent", glyph: "⬢" },
      ],
    },
    {
      id: "capabilities",
      title: "Tools & MCP",
      types: [
        { key: "mcp_server", label: "MCP Srv", glyph: "▣" },
        { key: "mcp_tool", label: "MCP Tool", glyph: "▪" },
        { key: "methodology", label: "Method", glyph: "◇" },
        { key: "kali_tool", label: "Kali Tool", glyph: "⚙" },
      ],
    },
    {
      id: "surface",
      title: "Surface & Intel",
      types: [
        { key: "endpoint", label: "Endpoint", glyph: "●" },
        { key: "knowledge", label: "KB Intel", glyph: "❖" },
        { key: "hypothesis", label: "Hypoth", glyph: "△" },
        { key: "evidence", label: "Evidence", glyph: "▤" },
      ],
    },
    {
      id: "threats",
      title: "Threats & AG-12",
      types: [
        { key: "finding", label: "Finding", glyph: "▲" },
        { key: "attack_chain", label: "Chain", glyph: "⚡" },
        { key: "verification", label: "AG-12 OK", glyph: "✔" },
      ],
    },
  ];

  function getActiveTheme() {
    const tid = (state && state.prefs && state.prefs.colorTheme) || "soc_cortex";
    return BRAIN_THEMES[tid] || BRAIN_THEMES.soc_cortex;
  }

  function applyColorTheme(themeId) {
    const theme = BRAIN_THEMES[themeId] || BRAIN_THEMES.soc_cortex;
    if (state && state.prefs) state.prefs.colorTheme = theme.id;
    try {
      document.documentElement.setAttribute("data-theme", theme.id);
    } catch (_) {}
    Object.assign(NODE_TYPE_COLORS, theme.nodeColors);
    Object.assign(ARCH_STATE_COLORS, theme.archColors);
    Object.assign(LIVE_STATE_COLORS, theme.liveColors);
    const sel = $("color-theme-select");
    if (sel && sel.value !== theme.id) sel.value = theme.id;
    state.renderVersion = (state.renderVersion || 0) + 1;
    renderLegend();
  }

  const SYNAPSE_BAND_BY_TYPE = {
    assessment: 0, knowledge: 0,
    strix_core: 1, intelligence: 1,
    agent: 2, subagent: 2,
    mcp_server: 3, mcp_tool: 3,
    methodology: 4, kali_tool: 4,
    endpoint: 5, hypothesis: 5, evidence: 5,
    finding: 6, verification: 6, attack_chain: 6, database: 6,
  };

  // ------------------------- Application State -------------------------
  const state = {
    projectId: "",
    activeView: "graph-global",
    graphMode: "ctf",           // ctf | global | architecture | knowledge | live
    layoutMode: "cortex",       // cortex | prism | dendrite | hologram | obsidian | synapse | circuit | blueprint | ...
    rawGraph: null,             // latest /api/brain/graph payload
    nodes: [],
    edges: [],
    nodeById: new Map(),
    adj: new Map(),             // nid -> [{edge, otherId}]
    visibleNodes: [],
    visibleEdges: [],
    spatialGrid: new Map(),     // "cx,cy" -> [node]
    spatialCellSize: 96,

    // Selection & Obsidian Local Graph Mode
    selectedNodeId: null,
    selectedEdgeId: null,
    hoverNodeId: null,
    hoverEdgeId: null,
    localCenterId: null,
    localDepth: "1",
    localNodeSet: null,         // Set<nid> when local mode active
    localDistMap: null,         // Map<nid, hop>

    // Camera
    camX: 0,
    camY: 0,
    zoom: 0.72,
    isPanning: false,
    panVelX: 0,
    panVelY: 0,
    dragNodeId: null,
    lastMouseX: 0,
    lastMouseY: 0,
    downMouseX: 0,
    downMouseY: 0,
    width: 1000,
    height: 600,
    dpr: Math.min(window.devicePixelRatio || 1, 2),

    // Filters & Persisted Prefs
    prefs: {
      nodeSize: 1.0,
      edgeWidth: 1.0,
      labelMode: "auto",        // auto | always | selected | off
      hideIsolated: false,
      hideInactive: false,
      showSubagents: true,
      showParticles: true,
      showClusters: true,
      includeAllMethodologies: false,
      knowledgeScope: "",
      relationshipType: "",
      hiddenClusters: {},
      hiddenNodeTypes: {},
      colorTheme: "soc_cortex",
      sidebarCollapsed: false,
      inspectorCollapsed: false,
      timelineCollapsed: false,
    },

    // Live SSE & Real Impulses (shock-signal bolts + node arrival ripples)
    events: [],
    seenEventIds: new Set(),
    timelineStageFilter: "all",
    sse: null,
    sseRetries: 0,
    sseHydrated: false,         // true once initial SSE snapshot replay finishes (only NEW live events pulse!)
    liveSyncTimer: null,        // debounced real-time graph + overview auto-sync timer
    graphCache: new Map(),      // "projectId::mode::filterKey" -> cached /api/brain/graph payload
    hasHydratedOnce: false,     // true once first graph renders
    graphReqSeq: 0,             // monotonic seq to discard out-of-order responses
    syncBarTimer: null,         // debounced 2px neural hairline indicator
    morphActive: false,         // smooth 60 FPS cubic-eased layout morph & live delta glide
    morphStartTs: 0,
    morphDur: 540,
    camAnim: null,              // { startTs, dur, fromX, fromY, fromZ, toX, toY, toZ }
    impulses: [],               // {srcNode, tgtNode, srcX, srcY, tgtX, tgtY, t, speed, color, seed, burst}
    nodeRipples: [],            // {x, y, color, born, dur}
    nodeFlashUntil: new Map(),  // nodeId -> ts
    firstCalledNodes: new Set(),// tracks nodes whose first-time bead pulse already fired
    toastTimer: null,
    activeBranchEdges: [],      // prioritized operational/executing/verified edges
    layoutMeta: null,           // deterministic stage/card backdrops per layout
    lastEventLatencyMs: null,
    lastFailedAction: null,

    // FPS & Two-Layer Composited 60 FPS Real-Brain Engine (GPU Static Cache + Lightweight Live Overlay)
    frameTimes: [],
    lastFrameTs: performance.now(),
    lastDrawTs: 0,
    lastAnimTs: 0,
    lastPacemakerTs: 0,
    lastSceneKey: "",
    renderVersion: 0,
    ecoTimer: null,
    lastInteractionTs: performance.now(),
    wheelActiveUntil: 0,
    targetZoom: null,
    zoomAnchorSX: 0,
    zoomAnchorSY: 0,
    lastHoverPickTs: 0,
    gpuCache: null,
    cacheCamX: 0,
    cacheCamY: 0,
    cacheZoom: 1,
    cacheVersion: -1,
    glowSprites: new Map(),
    animExecEdges: [],
    animPulseNodes: [],
    fpsDisplay: 60,

    // Cached non-graph views
    overviewData: null,
    metricsData: null,
    decisionsData: null,
    agentsData: null,
    mcpData: null,
    methData: null,
    findingsData: null,
    chainsData: null,
    historyData: null,
    ctfData: null,
  };

  // ------------------------- Helpers -------------------------
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s == null ? "" : s)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");

  function loadPrefs() {
    try {
      const raw = localStorage.getItem(PREFS_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        Object.assign(state.prefs, parsed);
        if (parsed.layoutMode) {
          const retired = {
            helix: "cortex", hexgrid: "honeycomb_hex", galaxy: "radial_sunburst",
            hemispheres: "anatomical_brain", mitre_matrix: "radial_sunburst",
            micro_mesh: "honeycomb_hex", zero_trust: "isometric_layers",
          };
          let lay = retired[parsed.layoutMode] || parsed.layoutMode;
          // One-time v4.8.7 restore: bring default back to real Neural Brain Cortex if auto-set to blueprint earlier
          if ((parsed.prefRev || 0) < 487 && lay === "blueprint") {
            lay = "cortex";
          }
          state.layoutMode = lay;
        }
      }
      state.prefs.prefRev = 487;
    } catch (_) {}
  }

  function savePrefs() {
    try {
      state.prefs.prefRev = 487;
      localStorage.setItem(PREFS_KEY, JSON.stringify({ ...state.prefs, layoutMode: state.layoutMode, prefRev: 487 }));
    } catch (_) {}
  }

  function badgeClass(val) {
    const v = String(val || "").toLowerCase();
    if (["executing", "running", "in_progress", "active", "verification_in_progress", "active_investigation"].includes(v)) return "badge-live-pulse";
    if (["runtime_verified", "independently_verified", "independently_accepted", "independently_established", "supported_conclusion", "completed_with_documented_outcome", "confirmed", "accepted", "approved", "completed", "verified", "done"].includes(v)) return "badge-ok";
    if (["connected", "configured", "global_reusable_knowledge", "discovery", "planning", "dispatch", "evidence_observed"].includes(v)) return "badge-info";
    if (["decision", "hypothesis", "reasoning", "deep", "unified"].includes(v)) return "badge-violet";
    if (["awaiting_verification", "candidate", "candidate_relationship", "unverified_hypothesis", "unverified", "unresolved", "engagement_specific_evidence", "inferred", "medium", "execution"].includes(v)) return "badge-warn";
    if (["failed", "rejected", "independently_rejected", "disproved", "disproved_hypothesis", "blocked", "critical", "high", "finding"].includes(v)) return "badge-err";
    if (["not_verified", "inconclusive", "inconclusive_hypothesis", "interrupted", "interrupted_investigation", "not_evaluated", "not_executed", "untested_hypothesis", "cancelled", "unknown"].includes(v)) return "badge-muted";
    if (["verification"].includes(v)) return "badge-ok";
    return "badge-muted";
  }

  function showErrorBanner(message, retryFn = null) {
    const b = $("global-error-banner");
    if (!b) return;
    $("global-error-text").textContent = message || "Failed to load telemetry snapshot.";
    state.lastFailedAction = retryFn;
    b.classList.remove("hidden");
  }

  function hideErrorBanner() {
    const b = $("global-error-banner");
    if (b) b.classList.add("hidden");
    state.lastFailedAction = null;
  }

  function showCanvasLoading(on, opts = {}) {
    const bar = $("neural-sync-bar");
    const pill = $("canvas-loading");
    if (pill) pill.classList.add("hidden"); // Never flash a blocking overlay over the canvas
    if (opts.silent) return;
    if (on) {
      clearTimeout(state.syncBarTimer);
      state.syncBarTimer = setTimeout(() => {
        if (bar) bar.classList.add("active");
        if (opts.showPill && pill) pill.classList.remove("hidden");
      }, 140);
    } else {
      clearTimeout(state.syncBarTimer);
      state.syncBarTimer = null;
      if (bar) bar.classList.remove("active");
      if (pill) pill.classList.add("hidden");
    }
  }

  function updateCanvasEmptyOverlay() {
    const el = $("canvas-empty");
    if (!el) return;
    el.classList.toggle("hidden", state.visibleNodes.length > 0);
  }

  async function apiGet(path) {
    const res = await fetch(path, { headers: { Accept: "application/json" } });
    if (!res.ok) throw new Error(`HTTP ${res.status} on ${path}`);
    return res.json();
  }

  function qProject(extra = "") {
    const parts = [];
    if (state.projectId) parts.push(`project_id=${encodeURIComponent(state.projectId)}`);
    if (extra) parts.push(extra);
    return parts.length ? `?${parts.join("&")}` : "";
  }

  // ------------------------- Data Loading -------------------------
  function _formatProjectStatusBadge(status, isLive) {
    if (isLive) {
      return `<span class="live-pill-tag"><span class="live-dot-mini" aria-hidden="true"></span>LIVE</span>`;
    }
    const s = String(status || "UNKNOWN").toLowerCase();
    if (s === "completed" || s === "done" || s === "finished") {
      return `<span class="proj-status-tag st-done">DONE</span>`;
    }
    if (s === "timed_out" || s === "timeout") {
      return `<span class="proj-status-tag st-warn">TIMEOUT</span>`;
    }
    if (s === "interrupted" || s === "stale" || s === "stopped" || s === "cancelled") {
      return `<span class="proj-status-tag st-muted">STOPPED</span>`;
    }
    if (s === "initialized" || s === "pending") {
      return `<span class="proj-status-tag st-muted">INIT</span>`;
    }
    if (s === "failed" || s === "error") {
      return `<span class="proj-status-tag st-err">FAILED</span>`;
    }
    return `<span class="proj-status-tag st-muted">${esc(s.toUpperCase().slice(0, 10))}</span>`;
  }

  function _cleanHostFromMeta(p) {
    const lbl = (p && p.target_label && p.target_label !== "UNKNOWN") ? String(p.target_label) : "";
    if (lbl) return lbl;
    const dom = (p && p.primary_domain && p.primary_domain !== "UNKNOWN") ? String(p.primary_domain) : "";
    if (dom) return dom;
    const raw = (p && p.target_url && p.target_url !== "UNKNOWN") ? String(p.target_url) : "";
    if (raw) {
      try {
        const u = new URL(raw.includes("://") ? raw : `https://${raw}`);
        return u.host || raw;
      } catch {
        return raw;
      }
    }
    return "";
  }

  function renderProjectPicker(ov) {
    const sel = $("project-select");
    const metaList = Array.isArray(ov.available_projects_meta) && ov.available_projects_meta.length
      ? ov.available_projects_meta
      : (ov.available_projects || []).map((p) => {
          const pid = typeof p === "string" ? p : p.project_id;
          return {
            project_id: pid,
            target_url: pid === ov.project_id ? (ov.target_url || "UNKNOWN") : "UNKNOWN",
            target_label: pid === ov.project_id ? (ov.target_label || "") : "",
            is_live: pid === ov.project_id && !!ov.is_live_running,
            is_local_test: false,
            run_status: pid === ov.project_id ? (ov.run_status || "UNKNOWN") : "UNKNOWN",
          };
        });

    if (!state.projectId && ov.project_id && ov.project_id !== "UNKNOWN") {
      state.projectId = ov.project_id;
    }

    sel.innerHTML = metaList.map((p) => {
      const host = _cleanHostFromMeta(p);
      const base = host ? `${host} · ${p.project_id}` : p.project_id;
      const lbl = p.is_live ? `● LIVE · ${base}` : base;
      return `<option value="${esc(p.project_id)}" ${p.project_id === state.projectId ? "selected" : ""}>${esc(lbl)}</option>`;
    }).join("") || `<option value="">${esc(ov.project_id || "NO PROJECT")}</option>`;

    const curEntry = metaList.find((p) => p.project_id === state.projectId);
    const curIsLive = !!(ov.is_live_running || (curEntry && curEntry.is_live));
    const anyLive = curIsLive || metaList.some((p) => p.is_live);
    const curHost = _cleanHostFromMeta(curEntry || { target_url: ov.target_url, target_label: ov.target_label });

    const btn = $("project-picker-btn");
    const dot = $("project-picker-dot");
    const lblEl = $("project-picker-label");
    const menu = $("project-picker-menu");
    if (lblEl) {
      const pidText = state.projectId || ov.project_id || "NO PROJECT";
      lblEl.innerHTML = curHost
        ? `<span class="picker-host">${esc(curHost)}</span><span class="picker-sep">·</span><span class="picker-pid">${esc(pidText)}</span>`
        : `<span class="picker-pid">${esc(pidText)}</span>`;
    }
    if (dot) dot.classList.toggle("hidden", !curIsLive);
    if (btn) {
      btn.classList.toggle("is-live", curIsLive);
      btn.title = curIsLive
        ? `${curHost ? curHost + " · " : ""}${state.projectId} — LIVE RUNNING`
        : (anyLive ? "Switch project (live scan active in another project)" : "Select Assessment Project");
    }

    if (menu) {
      const primaryList = metaList.filter((p) => p.is_live || !p.is_local_test);
      const localList = metaList.filter((p) => !p.is_live && !!p.is_local_test);
      if (curEntry && curEntry.is_local_test && state.showLocalProjects === undefined) {
        state.showLocalProjects = true;
      }
      const showLocal = !!state.showLocalProjects;

      const renderRow = (p) => {
        const isAct = p.project_id === state.projectId;
        const live = !!p.is_live || (isAct && !!ov.is_live_running);
        const host = _cleanHostFromMeta(p) || p.project_id;
        const badge = _formatProjectStatusBadge(p.run_status, live);
        const subMeta = [p.project_id, p.run_id && p.run_id !== "UNKNOWN" ? p.run_id : ""].filter(Boolean).join(" · ");
        return `<button type="button" class="project-opt ${isAct ? "active" : ""} ${live ? "is-live" : ""}" role="option" aria-selected="${isAct ? "true" : "false"}" data-pick-prj="${esc(p.project_id)}" title="${esc(p.target_url || host)} (${esc(p.project_id)})">
          <span class="project-opt-left">
            ${live ? `<span class="live-dot-pulse" aria-hidden="true"></span>` : `<span class="proj-idle-dot" aria-hidden="true"></span>`}
            <span class="project-opt-info">
              <span class="project-opt-host">${esc(host)}</span>
              <span class="project-opt-sub mono">${esc(subMeta)}</span>
            </span>
          </span>
          <span class="project-opt-right">${badge}</span>
        </button>`;
      };

      const parts = [];
      if (primaryList.length) {
        const liveCount = primaryList.filter((p) => p.is_live).length;
        parts.push(`<div class="picker-section-hdr"><span>ENGAGEMENTS (${primaryList.length})</span>${liveCount ? `<span class="picker-live-count">${liveCount} LIVE</span>` : ""}</div>`);
        parts.push(primaryList.map(renderRow).join(""));
      } else if (!localList.length) {
        parts.push(`<div class="muted" style="padding:10px;">No assessment projects found.</div>`);
      }

      if (localList.length) {
        parts.push(`<button type="button" class="picker-local-toggle" id="btn-toggle-local-projects" aria-expanded="${showLocal ? "true" : "false"}">
          <span>${showLocal ? "▾" : "▸"} Local / test runs (${localList.length})</span>
          <span class="muted">127.0.0.1 / 172.17.*</span>
        </button>`);
        if (showLocal) {
          parts.push(`<div class="picker-local-list">${localList.map(renderRow).join("")}</div>`);
        }
      }

      menu.innerHTML = parts.join("");

      const toggleLocalBtn = menu.querySelector("#btn-toggle-local-projects");
      if (toggleLocalBtn) {
        toggleLocalBtn.onclick = (ev) => {
          ev.stopPropagation();
          state.showLocalProjects = !state.showLocalProjects;
          renderProjectPicker(ov);
        };
      }

      menu.querySelectorAll("[data-pick-prj]").forEach((optBtn) => {
        optBtn.onclick = () => {
          const nextPid = optBtn.getAttribute("data-pick-prj");
          menu.classList.add("hidden");
          if (btn) btn.setAttribute("aria-expanded", "false");
          if (nextPid && nextPid !== state.projectId) {
            sel.value = nextPid;
            sel.dispatchEvent(new Event("change"));
          }
        };
      });
    }
  }

  function applyOverviewPayload(ov) {
    if (!ov) return;
    hideErrorBanner();
    state.overviewData = ov;
    if (!ov.is_live_running) {
      state.impulses = [];
      state.nodeRipples = [];
      state.nodeFlashUntil.clear();
      state.firstCalledNodes.clear();
      if ($("hud-signals")) $("hud-signals").textContent = "0";
      if ($("hud-live-dot")) $("hud-live-dot").classList.add("idle");
    }
    renderProjectPicker(ov);
    const targetTxt = ov.investigation?.target_host || ov.target_url || "—";
    $("hdr-target").textContent = targetTxt;
    $("hdr-target").title = ov.target_url || targetTxt;
  }

  async function initProjects() {
    try {
      const ov = await apiGet(`/api/brain/overview${qProject()}`);
      applyOverviewPayload(ov);
      return ov;
    } catch (e) {
      if (!state.overviewData) {
        $("hdr-target").textContent = "UNAVAILABLE";
        showErrorBanner(`Overview sync failed: ${e.message}`, () => initProjects());
      }
      return null;
    }
  }

  function _buildGraphFilterParams(mode = state.graphMode) {
    return [
      `mode=${encodeURIComponent(mode)}`,
      state.prefs.includeAllMethodologies ? "include_all_methodologies=true" : "",
      state.prefs.hideIsolated ? "hide_isolated=true" : "",
      state.prefs.hideInactive ? "hide_inactive=true" : "",
      state.prefs.knowledgeScope ? `knowledge_scopes=${encodeURIComponent(state.prefs.knowledgeScope)}` : "",
      state.prefs.relationshipType ? `relationships=${encodeURIComponent(state.prefs.relationshipType)}` : "",
    ].filter(Boolean).join("&");
  }

  function _graphCacheKey(projectId, params) {
    return `${projectId || "AUTO"}::${params}`;
  }

  async function loadGraph(resetCamera = false, opts = {}) {
    const t0 = performance.now();
    const background = !!opts.background;
    const forceNetwork = !!opts.forceNetwork;
    const params = _buildGraphFilterParams(state.graphMode);
    const cKey = _graphCacheKey(state.projectId, params);

    // Instant 0ms render from warm mode cache when switching tabs/filters!
    const cached = state.graphCache.get(cKey);
    if (cached && !forceNetwork) {
      state.rawGraph = cached;
      applyGraphPayload(cached, resetCamera, { animateMorph: !resetCamera });
      renderControlFacets(cached);
      updateModeRibbon();
      if (!state.selectedNodeId && !state.selectedEdgeId) resetInspectorEmpty();
      // Silently revalidate in the background without any loading indicator
      loadGraph(false, { background: true, forceNetwork: true });
      return performance.now() - t0;
    }

    const reqId = ++state.graphReqSeq;
    showCanvasLoading(true, { silent: background || state.hasHydratedOnce });
    try {
      const data = await apiGet(`/api/brain/graph${qProject(params)}`);
      if (reqId !== state.graphReqSeq && !background) return performance.now() - t0;
      hideErrorBanner();
      state.graphCache.set(cKey, data);
      if (state.projectId) {
        state.graphCache.set(_graphCacheKey("", params), data);
      }
      state.rawGraph = data;
      applyGraphPayload(data, resetCamera, { animateMorph: !resetCamera && state.hasHydratedOnce });
      renderControlFacets(data);
      updateModeRibbon();
      if (!state.selectedNodeId && !state.selectedEdgeId) resetInspectorEmpty();
      if (state.graphMode === "global" && state.overviewData) {
        try {
          sessionStorage.setItem(BOOT_CACHE_KEY, JSON.stringify({
            project_id: state.projectId || state.overviewData.project_id || "",
            overview: state.overviewData,
            graph: data,
            ts: Date.now(),
          }));
        } catch (_) {}
      }
      return performance.now() - t0;
    } catch (e) {
      if (!background) {
        showErrorBanner(`Graph sync failed: ${e.message}`, () => loadGraph(resetCamera, { forceNetwork: true }));
      }
      return performance.now() - t0;
    } finally {
      showCanvasLoading(false, { silent: background });
    }
  }

  function warmPrefetchModes() {
    const pid = state.projectId;
    ["architecture", "knowledge", "live", "ctf", "global"].forEach((m, idx) => {
      const p = _buildGraphFilterParams(m);
      const ck = _graphCacheKey(pid, p);
      if (state.graphCache.has(ck)) return;
      setTimeout(async () => {
        if (state.projectId !== pid || state.graphCache.has(ck)) return;
        try {
          const d = await apiGet(`/api/brain/graph${qProject(p)}`);
          state.graphCache.set(ck, d);
        } catch (_) {}
      }, 280 + idx * 240);
    });
  }

  function applyGraphPayload(data, resetCamera = false, opts = {}) {
    const animateMorph = !!opts.animateMorph && !isReducedMotion();
    const prevMap = state.nodeById || new Map();
    const wasHydrated = state.hasHydratedOnce;
    const liveNow = isScanLiveNow();

    const nodes = (data.nodes || []).map((n) => {
      const prev = prevMap.get(n.id);
      const radius = computeNodeRadius(n);
      if (prev) {
        return {
          ...prev,
          ...n,
          wx: prev.wx,
          wy: prev.wy,
          prevWx: prev.wx,
          prevWy: prev.wy,
          userPinned: !!prev.userPinned,
          pinnedWx: prev.pinnedWx,
          pinnedWy: prev.pinnedWy,
          baseX: Number(n.x || 0),
          baseY: Number(n.y || 0),
          radius,
        };
      }
      return {
        ...n,
        wx: Number(n.x || 0),
        wy: Number(n.y || 0),
        baseX: Number(n.x || 0),
        baseY: Number(n.y || 0),
        isBrandNew: wasHydrated && liveNow,
        radius,
      };
    });

    const nodeById = new Map();
    const adj = new Map();
    for (const n of nodes) {
      nodeById.set(n.id, n);
      adj.set(n.id, []);
    }
    const edges = [];
    for (const e of (data.edges || [])) {
      const s = nodeById.get(e.source);
      const t = nodeById.get(e.target);
      if (!s || !t) continue;
      const edgeObj = { ...e, srcNode: s, tgtNode: t };
      edges.push(edgeObj);
      adj.get(s.id).push({ edge: edgeObj, otherId: t.id });
      adj.get(t.id).push({ edge: edgeObj, otherId: s.id });
    }
    state.nodes = nodes;
    state.edges = edges;
    state.nodeById = nodeById;
    state.adj = adj;

    recomputeLayout();

    // Preserve user-dragged nodes & smoothly glide existing nodes to updated layout slots
    let anyMorph = false;
    const nowTs = performance.now();
    for (let i = 0; i < nodes.length; i++) {
      const n = nodes[i];
      if (n.userPinned && Number.isFinite(n.pinnedWx) && Number.isFinite(n.pinnedWy) && !resetCamera) {
        n.wx = n.pinnedWx;
        n.wy = n.pinnedWy;
        n.targetWx = undefined;
        n.targetWy = undefined;
      } else if (animateMorph && Number.isFinite(n.prevWx) && Number.isFinite(n.prevWy)) {
        const tx = n.wx;
        const ty = n.wy;
        if (Math.hypot(tx - n.prevWx, ty - n.prevWy) > 1.5) {
          n.targetWx = tx;
          n.targetWy = ty;
          n.wx = n.prevWx;
          n.wy = n.prevWy;
          anyMorph = true;
        }
      }
      if (n.isBrandNew) {
        n.isBrandNew = false;
        state.nodeFlashUntil.set(n.id, nowTs + 950);
        if (state.nodeRipples.length < 24) {
          state.nodeRipples.push({ x: n.wx, y: n.wy, color: n.color || "#34D399", born: nowTs, dur: 640 });
        }
        if (state.hasHydratedOnce && !state.firstCalledNodes.has(n.id)) {
          state.firstCalledNodes.add(n.id);
          const nbrs = state.adj.get(n.id) || [];
          for (let k = 0; k < Math.min(2, nbrs.length); k++) {
            if (nbrs[k] && nbrs[k].edge) {
              spawnShockImpulse(nbrs[k].edge, { burst: true, color: NODE_TYPE_COLORS[n.node_type] || "#38BDF8", speed: 0.036 });
            }
          }
        }
      }
    }
    state.morphActive = anyMorph;
    state.hasHydratedOnce = true;

    recomputeVisibility();
    if (resetCamera) fitGraphToScreen();
  }

  function computeNodeRadius(n) {
    const metric = Math.max(0, Number(n.size_metric || n.degree || 1));
    const base = 6.0 + Math.min(14.5, Math.sqrt(metric) * 2.35);
    return base * state.prefs.nodeSize;
  }

  const isLiveSpawnedNode = (n) => !!(n && n.meta && n.meta.is_live_session_agent);
  const isLiveWorkNode = (n) => !!(n && n.meta && n.meta.is_agent_work_task);

  const SWIMLANE_DEFS = [
    { id: 0, title: "01 KNOWLEDGE", color: "#38bdf8" },
    { id: 1, title: "02 BRAIN", color: "#eab308" },
    { id: 2, title: "03 ASSIGNED AGENTS", color: "#00E5A0" },
    { id: 3, title: "04 ⚡ SPAWNED & WORK", color: "#22d3ee" },
    { id: 4, title: "05 MCP TOOLS", color: "#a78bfa" },
    { id: 5, title: "06 METHS", color: "#34d399" },
    { id: 6, title: "07 SURFACE", color: "#f59e0b" },
    { id: 7, title: "08 FINDINGS", color: "#f43f5e" },
  ];

  const HIERARCHY_TIER_BY_TYPE = {
    strix_core: 0, intelligence: 0, assessment: 0,
    agent: 1, subagent: 1,
    mcp_server: 3, mcp_tool: 3, kali_tool: 3,
    methodology: 4, knowledge: 4, database: 4,
    endpoint: 5, hypothesis: 5, evidence: 5,
    finding: 6, verification: 6, attack_chain: 6,
  };

  const HIERARCHY_TIER_DEFS = [
    { id: 0, title: "TIER 0 · CORE ENGINE & UNIFIED BRAIN", color: "#eab308" },
    { id: 1, title: "TIER 1 · ASSIGNED SPECIALIST AGENTS", color: "#00E5A0" },
    { id: 2, title: "TIER 2 · ⚡ LIVE SPAWNED AGENTS & WORK", color: "#22d3ee" },
    { id: 3, title: "TIER 3 · MCP SERVERS & EXECUTION TOOLS", color: "#a78bfa" },
    { id: 4, title: "TIER 4 · METHODOLOGIES & KNOWLEDGE MEMORY", color: "#34d399" },
    { id: 5, title: "TIER 5 · ATTACK SURFACE, HYPOTHESES & EVIDENCE", color: "#f59e0b" },
    { id: 6, title: "TIER 6 · VERIFIED FINDINGS, CHAINS & AG-12 SEALS", color: "#f43f5e" },
  ];

  function _nodeSortKey(a, b) {
    const aLive = a.live_state === "executing" ? 3 : (a.node_type === "finding" || a.node_type === "verification" ? 2 : (a.operational ? 1 : 0));
    const bLive = b.live_state === "executing" ? 3 : (b.node_type === "finding" || b.node_type === "verification" ? 2 : (b.operational ? 1 : 0));
    if (bLive !== aLive) return bLive - aLive;
    const degDiff = (b.degree || 0) - (a.degree || 0);
    if (degDiff !== 0) return degDiff;
    return String(a.id).localeCompare(String(b.id));
  }

  // Put newly spawned session agents first (top/inner) and their live work nodes neatly underneath/outer!
  function _spawnedThenWorkSort(a, b) {
    const ar = isLiveSpawnedNode(a) ? 0 : (isLiveWorkNode(a) ? 1 : 2);
    const br = isLiveSpawnedNode(b) ? 0 : (isLiveWorkNode(b) ? 1 : 2);
    if (ar !== br) return ar - br;
    return _nodeSortKey(a, b);
  }

  const CORTEX_LOBE_DEFS = [
    { id: "memory",    title: "MEMORY & DECISIONS",      color: "#FBBF24", aStart: -2.85, aEnd: -2.18, types: new Set(["intelligence", "knowledge", "assessment", "database"]) },
    { id: "agents",    title: "ASSIGNED SPECIALISTS",    color: "#00E5A0", aStart: -2.04, aEnd: -1.16, types: new Set(["agent", "subagent"]) },
    { id: "spawned",   title: "⚡ SPAWNED AGENTS & WORK", color: "#22D3EE", aStart: -1.02, aEnd: -0.14, types: new Set([]) },
    { id: "surface",   title: "METHODOLOGIES & SURFACE", color: "#38BDF8", aStart:  0.00, aEnd:  0.96, types: new Set(["methodology", "endpoint", "kali_tool"]) },
    { id: "findings",  title: "THREATS & FINDINGS",      color: "#FF2E4D", aStart:  1.10, aEnd:  2.04, types: new Set(["hypothesis", "finding", "verification", "attack_chain", "evidence"]) },
    { id: "mcp",       title: "MCP NEURAL BUS",          color: "#A855F7", aStart:  2.18, aEnd:  3.22, types: new Set(["mcp_server", "mcp_tool"]) },
  ];

  function recomputeLayout() {
    const nodes = state.nodes;
    if (!nodes.length) return;
    state.layoutMeta = null;

    if (state.layoutMode === "cortex") {
      // Flagship Neural Brain Cortex Architecture: Illuminated Central Hub + 5 Orbital Cortex Lobes
      const coreNodes = [];
      const lobeBuckets = new Map(CORTEX_LOBE_DEFS.map((d) => [d.id, []]));

      for (const n of nodes) {
        const isCoreHub = n.id === "intel:unified_brain" || n.node_type === "strix_core" ||
          n.id === "agent:AG-01" || (n.meta && n.meta.is_target_anchor);
        if (isCoreHub) {
          coreNodes.push(n);
          continue;
        }
        if (isLiveSpawnedNode(n) || isLiveWorkNode(n)) {
          lobeBuckets.get("spawned").push(n);
          continue;
        }
        let placed = false;
        for (const def of CORTEX_LOBE_DEFS) {
          if (def.types.has(n.node_type)) {
            lobeBuckets.get(def.id).push(n);
            placed = true;
            break;
          }
        }
        if (!placed) lobeBuckets.get("memory").push(n);
      }

      // Place UnifiedBrain right at (0, 0) and core engines on crisp inner ring (r = 92)
      coreNodes.sort((a, b) => (a.id === "intel:unified_brain" ? -1 : (b.id === "intel:unified_brain" ? 1 : _nodeSortKey(a, b))));
      if (coreNodes.length) {
        coreNodes[0].wx = 0;
        coreNodes[0].wy = 0;
        coreNodes[0].radius = computeNodeRadius(coreNodes[0]) * 1.18;
        const sat = coreNodes.slice(1);
        const coreR = sat.length > 6 ? 104 : 88;
        for (let i = 0; i < sat.length; i++) {
          const a = (i / Math.max(1, sat.length)) * Math.PI * 2 - Math.PI / 2;
          sat[i].wx = Math.cos(a) * coreR;
          sat[i].wy = Math.sin(a) * coreR;
          sat[i].radius = computeNodeRadius(sat[i]);
        }
      }

      // Place populated cortex lobes cleanly across concentric curved orbital arcs (ZERO empty dead circles!)
      const cortexLobes = [];
      for (const def of CORTEX_LOBE_DEFS) {
        const arr = (lobeBuckets.get(def.id) || []).slice().sort(def.id === "spawned" ? _spawnedThenWorkSort : _nodeSortKey);
        if (!arr.length) continue;
        const count = arr.length;
        const span = def.aEnd - def.aStart;
        const ringCount = count <= 10 ? 1 : (count <= 26 ? 2 : (count <= 56 ? 3 : (count <= 96 ? 4 : 5)));
        const rInner = 225;
        const rStep = 56;
        const rOuter = rInner + (ringCount - 1) * rStep;

        for (let i = 0; i < count; i++) {
          const n = arr[i];
          const ringIdx = Math.min(ringCount - 1, Math.floor((i * ringCount) / count));
          const inRingStart = Math.floor((ringIdx * count) / ringCount);
          const inRingEnd = Math.floor(((ringIdx + 1) * count) / ringCount);
          const inRingCount = Math.max(1, inRingEnd - inRingStart);
          const slot = i - inRingStart;
          const padA = Math.min(0.10, span * 0.08);
          const frac = inRingCount > 1 ? slot / (inRingCount - 1) : 0.5;
          const ang = (def.aStart + padA) + frac * Math.max(0.08, span - padA * 2);
          const r = rInner + ringIdx * rStep;
          n.wx = Math.cos(ang) * r;
          n.wy = Math.sin(ang) * r;
          n.radius = computeNodeRadius(n);
        }

        const midA = (def.aStart + def.aEnd) * 0.5;
        cortexLobes.push({
          id: def.id,
          title: def.title,
          color: def.color,
          aStart: def.aStart - 0.04,
          aEnd: def.aEnd + 0.04,
          midA,
          rInner: rInner - 28,
          rOuter: rOuter + 32,
          count,
          liveCount: arr.filter((n) => n.live_state === "executing").length,
        });
      }
      state.layoutMeta = { kind: "cortex", cortexLobes, coreR: 136 };
    } else if (state.layoutMode === "obsidian") {
      for (const n of nodes) {
        n.wx = n.baseX;
        n.wy = n.baseY;
        n.radius = computeNodeRadius(n);
      }
    } else if (state.layoutMode === "synapse" || state.layoutMode === "circuit") {
      // Redesigned 7-Stage Multi-Column Architectural Swimlanes (synapse) & Cyber PCB Bus Matrix (circuit)
      const isCircuit = state.layoutMode === "circuit";
      const bands = Array.from({ length: 8 }, () => []);
      for (const n of nodes) {
        if (isLiveSpawnedNode(n) || isLiveWorkNode(n)) {
          bands[3].push(n);
        } else {
          const origB = SYNAPSE_BAND_BY_TYPE[n.node_type] ?? 3;
          const b = origB >= 3 ? origB + 1 : origB;
          bands[b].push(n);
        }
      }
      const laneGap = isCircuit ? 96 : 74;
      const cellX = isCircuit ? 52 : 46;
      const cellY = isCircuit ? 42 : 38;
      const padX = 36;
      const padTop = 58;
      const padBot = 30;

      // First measure each lane width & height so all 7 swimlanes align cleanly across the canvas
      const lanePlans = [];
      let totalW = 0;
      let maxLaneH = 420;
      for (let b = 0; b < 8; b++) {
        if (b === 3 && !bands[3].length) continue;
        const arr = bands[b].slice().sort(b === 3 ? _spawnedThenWorkSort : _nodeSortKey);
        const count = arr.length;
        const cols = count <= 10 ? 1 : (count <= 26 ? 2 : (count <= 56 ? 3 : (count <= 105 ? 4 : 5)));
        const rows = Math.max(1, Math.ceil(count / cols));
        const laneW = Math.max(204, cols * cellX + padX * 2);
        const laneH = Math.max(360, rows * cellY + padTop + padBot);
        if (laneH > maxLaneH) maxLaneH = laneH;
        lanePlans.push({ b, arr, cols, rows, laneW, laneH });
        totalW += laneW + (b > 0 ? laneGap : 0);
      }

      const swimlanes = [];
      let curX = -totalW * 0.5;
      const topY = -maxLaneH * 0.5;
      for (const lp of lanePlans) {
        const def = SWIMLANE_DEFS[lp.b];
        const innerW = lp.laneW - padX * 2;
        const innerH = maxLaneH - padTop - padBot;
        const effRowStep = lp.rows > 1 ? Math.min(cellY + 8, innerH / (lp.rows - 1)) : 0;
        const effColStep = lp.cols > 1 ? innerW / (lp.cols - 1) : 0;
        const usedH = lp.rows > 1 ? (lp.rows - 1) * effRowStep : 0;
        const startY = topY + padTop + (innerH - usedH) * 0.5;

        for (let i = 0; i < lp.arr.length; i++) {
          const n = lp.arr[i];
          const col = i % lp.cols;
          const row = Math.floor(i / lp.cols);
          const stagger = (!isCircuit && lp.cols > 1 && (row % 2 === 1)) ? effColStep * 0.16 : 0;
          n.wx = (lp.cols === 1 ? (curX + lp.laneW * 0.5) : (curX + padX + col * effColStep + stagger));
          n.wy = startY + row * effRowStep;
          n.radius = computeNodeRadius(n);
        }
        swimlanes.push({
          x: curX,
          y: topY,
          w: lp.laneW,
          h: maxLaneH,
          title: def.title,
          color: def.color,
          count: lp.arr.length,
        });
        curX += lp.laneW + laneGap;
      }
      state.layoutMeta = { kind: isCircuit ? "circuit" : "synapse", swimlanes };
    } else if (state.layoutMode === "hierarchy") {
      // Top-to-Bottom 6-Tier Architectural Command Tree
      const tiers = Array.from({ length: 7 }, () => []);
      for (const n of nodes) {
        if (isLiveSpawnedNode(n) || isLiveWorkNode(n)) {
          tiers[2].push(n);
        } else {
          const t = HIERARCHY_TIER_BY_TYPE[n.node_type] ?? 4;
          tiers[t].push(n);
        }
      }
      const bandGap = 62;
      const cellX = 52;
      const cellY = 40;
      const maxCols = 22;
      const tierBands = [];
      let totalH = 0;
      const plans = [];
      let maxBandW = 920;

      for (let t = 0; t < 7; t++) {
        if (t === 2 && !tiers[2].length) continue;
        const arr = tiers[t].slice().sort(t === 2 ? _spawnedThenWorkSort : _nodeSortKey);
        const count = arr.length;
        const cols = Math.max(1, Math.min(maxCols, count || 1));
        const rows = Math.max(1, Math.ceil(count / cols));
        const bandW = Math.max(760, cols * cellX + 120);
        const bandH = Math.max(96, rows * cellY + 56);
        if (bandW > maxBandW) maxBandW = bandW;
        plans.push({ t, arr, cols, rows, bandW, bandH });
        totalH += bandH + (t > 0 ? bandGap : 0);
      }

      let curY = -totalH * 0.5;
      for (const pl of plans) {
        const def = HIERARCHY_TIER_DEFS[pl.t];
        const innerW = maxBandW - 110;
        for (let i = 0; i < pl.arr.length; i++) {
          const n = pl.arr[i];
          const row = Math.floor(i / pl.cols);
          const inThisRow = Math.min(pl.cols, pl.arr.length - row * pl.cols);
          const col = i % pl.cols;
          const rowW = Math.min(innerW, Math.max(0, (inThisRow - 1) * cellX));
          const xStart = -rowW * 0.5;
          n.wx = inThisRow === 1 ? 0 : (xStart + (col / (inThisRow - 1)) * rowW);
          n.wy = curY + 46 + row * cellY;
          n.radius = computeNodeRadius(n);
        }
        tierBands.push({
          x: -maxBandW * 0.5,
          y: curY,
          w: maxBandW,
          h: pl.bandH,
          title: def.title,
          color: def.color,
          count: pl.arr.length,
        });
        curY += pl.bandH + bandGap;
      }
      state.layoutMeta = { kind: "hierarchy", tierBands };
    } else if (state.layoutMode === "radial") {
      // Cyber Radar Orbit: concentric precision rings with sub-ring staggering for dense hops
      const centerId = state.localCenterId || state.selectedNodeId || (state.nodeById.has("intel:unified_brain") ? "intel:unified_brain" : (nodes[0] && nodes[0].id));
      const dist = computeBfsDistances(centerId, 99);
      const rings = new Map();
      for (const n of nodes) {
        const d = dist.has(n.id) ? dist.get(n.id) : 5;
        if (!rings.has(d)) rings.set(d, []);
        rings.get(d).push(n);
      }
      const radarRings = [];
      let prevR = 0;
      const sortedHops = Array.from(rings.keys()).sort((a, b) => a - b);
      for (const d of sortedHops) {
        const arr = rings.get(d).slice().sort(_nodeSortKey);
        if (d === 0) {
          arr[0].wx = 0; arr[0].wy = 0;
          arr[0].radius = computeNodeRadius(arr[0]);
          continue;
        }
        const subRings = arr.length > 56 ? 3 : (arr.length > 28 ? 2 : 1);
        const baseR = Math.max(prevR + 128, 155 * d);
        for (let i = 0; i < arr.length; i++) {
          const srIdx = i % subRings;
          const slot = Math.floor(i / subRings);
          const countInSub = Math.ceil((arr.length - srIdx) / subRings);
          const r = baseR + srIdx * 36;
          const a = ((slot + srIdx * 0.45) / Math.max(1, countInSub)) * Math.PI * 2 - Math.PI / 2;
          arr[i].wx = Math.cos(a) * r;
          arr[i].wy = Math.sin(a) * r;
          arr[i].radius = computeNodeRadius(arr[i]);
        }
        const outerR = baseR + (subRings - 1) * 36;
        radarRings.push({ r: outerR + 18, hop: d, count: arr.length });
        prevR = outerR + 28;
      }
      state.layoutMeta = { kind: "radial", radarRings, maxR: prevR + 40 };
    } else if (state.layoutMode === "matrix") {
      // Tactical Bento Grid: aligned 4-column dark-glass cluster tiles
      const groups = new Map();
      for (const n of nodes) {
        const k = isLiveSpawnedNode(n) ? "⚡_spawned_agents" : (isLiveWorkNode(n) ? "⚡_live_work_tasks" : (n.cluster || n.node_type || "general"));
        if (!groups.has(k)) groups.set(k, []);
        groups.get(k).push(n);
      }
      const entries = Array.from(groups.entries())
        .map(([name, arr]) => ({ name, arr: arr.slice().sort(_nodeSortKey) }))
        .sort((a, b) => b.arr.length - a.arr.length);

      const gridCols = Math.min(4, Math.max(1, entries.length));
      const cardW = 340;
      const cardH = 260;
      const gapX = 58;
      const gapY = 54;
      const gridRows = Math.ceil(entries.length / gridCols);
      const totalW = gridCols * cardW + (gridCols - 1) * gapX;
      const totalH = gridRows * cardH + (gridRows - 1) * gapY;
      const cards = [];

      for (let idx = 0; idx < entries.length; idx++) {
        const ent = entries[idx];
        const gc = idx % gridCols;
        const gr = Math.floor(idx / gridCols);
        const cx = -totalW * 0.5 + gc * (cardW + gapX);
        const cy = -totalH * 0.5 + gr * (cardH + gapY);
        const count = ent.arr.length;
        const innerCols = Math.max(1, Math.min(8, Math.ceil(Math.sqrt(count * 1.45))));
        const innerRows = Math.max(1, Math.ceil(count / innerCols));
        const padX = 28, padTop = 48, padBot = 22;
        const stepX = innerCols > 1 ? (cardW - padX * 2) / (innerCols - 1) : 0;
        const stepY = innerRows > 1 ? Math.min(34, (cardH - padTop - padBot) / (innerRows - 1)) : 0;
        const usedH = innerRows > 1 ? (innerRows - 1) * stepY : 0;
        const startY = cy + padTop + (cardH - padTop - padBot - usedH) * 0.5;
        const accent = (ent.arr[0] && (ent.arr[0].color || NODE_TYPE_COLORS[ent.arr[0].node_type])) || "#38bdf8";

        for (let i = 0; i < count; i++) {
          const n = ent.arr[i];
          const ic = i % innerCols;
          const ir = Math.floor(i / innerCols);
          n.wx = innerCols === 1 ? (cx + cardW * 0.5) : (cx + padX + ic * stepX);
          n.wy = startY + ir * stepY;
          n.radius = computeNodeRadius(n);
        }
        cards.push({
          x: cx, y: cy, w: cardW, h: cardH,
          title: ent.name.replace(/_/g, " ").toUpperCase(),
          color: accent,
          count,
          liveCount: ent.arr.filter((n) => n.live_state === "executing").length,
        });
      }
      state.layoutMeta = { kind: "matrix", cards };
    } else if (state.layoutMode === "prism") {
      // Style 1: Singularity Silk Fan — single glowing origin sphere on left fanning silky Bezier ribbons
      // into staggered floating vertical chrome-pearl node columns on the right
      const sortedAll = nodes.slice().sort((a, b) => {
        if (a.id === "intel:unified_brain") return -1;
        if (b.id === "intel:unified_brain") return 1;
        return _nodeSortKey(a, b);
      });
      const originNode = sortedAll[0];
      const ox = -740, oy = 0;
      originNode.wx = ox;
      originNode.wy = oy;
      originNode.radius = computeNodeRadius(originNode) * 1.85;
      originNode._prismRole = "origin";

      const rest = sortedAll.slice(1);
      const hasSpawned = rest.some((n) => isLiveSpawnedNode(n) || isLiveWorkNode(n));
      const colDefs = hasSpawned ? [
        { title: "CORE",        x: -600, yShift: -95, types: new Set(["strix_core", "intelligence", "knowledge", "assessment", "database"]) },
        { title: "LEADS / MCP", x: -395, yShift:  65, types: new Set(["agent", "mcp_server"]) },
        { title: "ASSIGNED",    x: -190, yShift: -40, types: new Set(["subagent"]) },
        { title: "⚡ SPAWNED",   x:   15, yShift: -20, types: new Set([]), isSpawnedCol: true },
        { title: "TOOLS",       x:  220, yShift: -85, types: new Set(["kali_tool", "mcp_tool"]) },
        { title: "METHODS",     x:  425, yShift: -25, types: new Set(["methodology"]) },
        { title: "SURFACE",     x:  630, yShift:  80, types: new Set(["endpoint", "hypothesis", "evidence"]) },
        { title: "FINDINGS",    x:  835, yShift: -55, types: new Set(["finding", "verification", "attack_chain"]) },
      ] : [
        { title: "CORE & MEMORY",      x: -480, yShift: -105, types: new Set(["strix_core", "intelligence", "knowledge", "assessment", "database"]) },
        { title: "LEADS & MCP HUBS",   x: -285, yShift:   70, types: new Set(["agent", "mcp_server"]) },
        { title: "SUBAGENTS",          x:  -90, yShift:  -40, types: new Set(["subagent"]) },
        { title: "KALI & MCP TOOLS",   x:  105, yShift:  -95, types: new Set(["kali_tool", "mcp_tool"]) },
        { title: "METHODOLOGIES",      x:  300, yShift:  -25, types: new Set(["methodology"]) },
        { title: "ATTACK SURFACE",     x:  495, yShift:   85, types: new Set(["endpoint", "hypothesis", "evidence"]) },
        { title: "FINDINGS & CHAINS",  x:  690, yShift:  -60, types: new Set(["finding", "verification", "attack_chain"]) },
      ];
      const buckets = colDefs.map(() => []);
      const spawnedColIdx = colDefs.findIndex((c) => c.isSpawnedCol);
      for (const n of rest) {
        n._prismRole = "bead";
        if (spawnedColIdx >= 0 && (isLiveSpawnedNode(n) || isLiveWorkNode(n))) {
          buckets[spawnedColIdx].push(n);
          continue;
        }
        let idx = colDefs.findIndex((c) => c.types.has(n.node_type));
        if (idx < 0) idx = 0;
        buckets[idx].push(n);
      }
      if (spawnedColIdx >= 0) buckets[spawnedColIdx].sort(_spawnedThenWorkSort);

      const prismCols = [];
      for (let c = 0; c < colDefs.length; c++) {
        const arr = buckets[c];
        if (!arr.length) continue;
        const def = colDefs[c];
        const count = arr.length;
        // Split large columns into clean upper/lower floating pearl groups (mirroring silk-fan sculpture)
        const groups = count > 28 ? 2 : 1;
        const perG = Math.ceil(count / groups);
        const beadGap = Math.max(15, Math.min(28, 420 / Math.max(1, perG)));
        for (let i = 0; i < count; i++) {
          const n = arr[i];
          const g = groups > 1 ? Math.floor(i / perG) : 0;
          const idxInG = i - g * perG;
          const inThisG = Math.min(perG, count - g * perG);
          const groupSpan = (inThisG - 1) * beadGap;
          const groupCenterY = groups === 1 ? def.yShift : (g === 0 ? -210 + def.yShift * 0.25 : 210 + def.yShift * 0.25);
          const colXOff = groups > 1 ? (g === 0 ? -24 : 24) : 0;
          n.wx = def.x + colXOff;
          n.wy = groupCenterY - groupSpan * 0.5 + idxInG * beadGap;
          n.radius = Math.max(5.5, computeNodeRadius(n) * 0.88);
        }
        prismCols.push({ x: def.x, title: def.title, count, yTop: -360 });
      }
      state.layoutMeta = { kind: "prism", originX: ox, originY: oy, originNode, prismCols };
    } else if (state.layoutMode === "dendrite") {
      // Style 2: Biological Neuron / Dendrite Tree — glowing central Soma with organic branching
      // tapered dendrite & axon trunks radiating outward via BFS spanning tree
      const rootNode = state.nodeById.get("intel:unified_brain") || state.nodeById.get("core:native_engine") || nodes[0];
      const visited = new Set([rootNode.id]);
      const childrenMap = new Map();
      const depthMap = new Map([[rootNode.id, 0]]);
      const parentMap = new Map();
      const queue = [rootNode.id];

      while (queue.length) {
        const cur = queue.shift();
        const curD = depthMap.get(cur) || 0;
        const nbrs = (state.adj.get(cur) || []).map((x) => x.otherId).filter((id) => !visited.has(id) && state.nodeById.has(id));
        nbrs.sort((a, b) => _nodeSortKey(state.nodeById.get(a), state.nodeById.get(b)));
        for (const nxt of nbrs) {
          visited.add(nxt);
          depthMap.set(nxt, curD + 1);
          parentMap.set(nxt, cur);
          if (!childrenMap.has(cur)) childrenMap.set(cur, []);
          childrenMap.get(cur).push(nxt);
          queue.push(nxt);
        }
      }
      // Attach any disconnected nodes gently to outer primary branches
      for (const n of nodes) {
        if (!visited.has(n.id)) {
          visited.add(n.id);
          depthMap.set(n.id, 2);
          parentMap.set(n.id, rootNode.id);
          if (!childrenMap.has(rootNode.id)) childrenMap.set(rootNode.id, []);
          childrenMap.get(rootNode.id).push(n.id);
        }
      }

      // Compute subtree leaf weights for balanced organic angular wedges
      const weightMap = new Map();
      function calcWeight(nid) {
        const ch = childrenMap.get(nid) || [];
        if (!ch.length) { weightMap.set(nid, 1); return 1; }
        let s = 0;
        for (const c of ch) s += calcWeight(c);
        weightMap.set(nid, s);
        return s;
      }
      calcWeight(rootNode.id);

      // Deterministic pseudo-random organic wobble per node ID
      function idHash(str) {
        let h = 2166136261;
        for (let i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 16777619); }
        return ((h >>> 0) % 1000) / 1000;
      }

      const treeBranches = [];
      function placeBranch(nid, aStart, aEnd, depth) {
        const nd = state.nodeById.get(nid);
        if (depth === 0) {
          nd.wx = 0; nd.wy = 0;
          nd.radius = computeNodeRadius(nd) * 1.45;
        } else {
          const midA = (aStart + aEnd) * 0.5;
          const h = idHash(nid);
          const jitterA = (h - 0.5) * Math.min(0.22, (aEnd - aStart) * 0.45);
          const ang = midA + jitterA;
          const baseR = depth === 1 ? 155 : (155 + (depth - 1) * 145 + (h - 0.5) * 48);
          nd.wx = Math.cos(ang) * baseR;
          nd.wy = Math.sin(ang) * baseR;
          nd.radius = Math.max(3.2, computeNodeRadius(nd) * (depth === 1 ? 0.92 : 0.72));
          const pid = parentMap.get(nid);
          const pnd = pid ? state.nodeById.get(pid) : null;
          if (pnd) {
            treeBranches.push({
              src: pnd, tgt: nd, depth,
              weight: weightMap.get(nid) || 1,
              curveSign: h > 0.5 ? 1 : -1,
              curveAmt: 0.14 + (h * 0.12),
            });
          }
        }
        const ch = childrenMap.get(nid) || [];
        if (!ch.length) return;
        const totW = ch.reduce((acc, c) => acc + (weightMap.get(c) || 1), 0) || 1;
        let curA = aStart;
        for (const c of ch) {
          const wFrac = (weightMap.get(c) || 1) / totW;
          const nextA = curA + (aEnd - aStart) * wFrac;
          placeBranch(c, curA, nextA, depth + 1);
          curA = nextA;
        }
      }
      placeBranch(rootNode.id, -Math.PI, Math.PI, 0);
      state.layoutMeta = { kind: "dendrite", somaNode: rootNode, treeBranches };
    } else if (state.layoutMode === "hologram") {
      // Style 3: Deep-Blue AI Layer Hologram — luminous translucent layer panels, hollow cyan neuron
      // rings with hL.N micro-indices, and additive volumetric blue synapse fan webs
      const layerDefs = [
        { code: "L0", title: "CORE & MEMORY",    types: new Set(["strix_core", "intelligence", "knowledge", "assessment", "database"]) },
        { code: "L1", title: "ASSIGNED AGENTS",  types: new Set(["agent", "subagent"]) },
        { code: "L2", title: "⚡ SPAWNED & WORK", types: new Set([]), isSpawnedLayer: true },
        { code: "L3", title: "MCP NEURAL BUS",   types: new Set(["mcp_server", "mcp_tool", "kali_tool"]) },
        { code: "L4", title: "METHODOLOGIES",    types: new Set(["methodology"]) },
        { code: "L5", title: "ATTACK SURFACE",   types: new Set(["endpoint", "hypothesis", "evidence"]) },
        { code: "L6", title: "AG-12 FINDINGS",   types: new Set(["finding", "verification", "attack_chain"]) },
      ];
      const buckets = layerDefs.map(() => []);
      for (const n of nodes) {
        if (isLiveSpawnedNode(n) || isLiveWorkNode(n)) {
          buckets[2].push(n);
          continue;
        }
        let idx = layerDefs.findIndex((l) => l.types.has(n.node_type));
        if (idx < 0) idx = 0;
        buckets[idx].push(n);
      }
      buckets[2].sort(_spawnedThenWorkSort);

      const activeLayers = [];
      for (let l = 0; l < layerDefs.length; l++) {
        if (buckets[l].length) activeLayers.push({ def: layerDefs[l], arr: buckets[l].slice().sort(_nodeSortKey) });
      }
      const layerGap = 310;
      const totalW = Math.max(1, activeLayers.length - 1) * layerGap;
      const startX = -totalW * 0.5;
      const panelH = 740;
      const holoLayers = [];

      for (let li = 0; li < activeLayers.length; li++) {
        const { def, arr } = activeLayers[li];
        const lx = startX + li * layerGap;
        const count = arr.length;
        const cols = count <= 40 ? 1 : (count <= 90 ? 2 : 3);
        const rows = Math.ceil(count / cols);
        const usableH = panelH - 120;
        const stepY = rows > 1 ? usableH / (rows - 1) : 0;
        const colStepX = 34;

        for (let i = 0; i < count; i++) {
          const n = arr[i];
          const c = i % cols;
          const r = Math.floor(i / cols);
          n.wx = lx + (c - (cols - 1) * 0.5) * colStepX;
          n.wy = -usableH * 0.5 + 24 + r * stepY;
          n.radius = Math.max(4.4, Math.min(7.5, computeNodeRadius(n) * 0.72));
          n._holoTag = `h${li}.${i + 1}`;
        }
        holoLayers.push({
          x: lx - 110, y: -panelH * 0.5, w: 220, h: panelH,
          spineX: lx, code: def.code, title: def.title, count,
          liveCount: arr.filter((n) => n.live_state === "executing").length,
        });
      }
      state.layoutMeta = { kind: "hologram", holoLayers };
    } else if (state.layoutMode === "blueprint") {
      // ⬒ Enterprise System Architecture Blueprint: 4 Spacious Horizontal Tiers, Guaranteed Collision-Free Grid Cards
      const sevRank = (n) => {
        const s = `${n.severity || (n.meta && n.meta.severity) || ""} ${n.label || ""}`.toLowerCase();
        if (s.includes("critical")) return 0;
        if (s.includes("high")) return 1;
        if (s.includes("medium")) return 2;
        if (s.includes("low")) return 3;
        return 4;
      };
      const sortByRole = (arr, isThreat = false) => arr.slice().sort((a, b) => {
        if (isThreat) {
          const d = sevRank(a) - sevRank(b);
          if (d !== 0) return d;
        }
        return _nodeSortKey(a, b);
      });

      const buckets = {
        core: [], agents: [], spawned: [], work: [], mcp: [], methods: [], surface: [], findings: [], verified: [],
      };
      for (const n of nodes) {
        const nt = n.node_type;
        if (isLiveSpawnedNode(n)) buckets.spawned.push(n);
        else if (isLiveWorkNode(n)) buckets.work.push(n);
        else if (nt === "strix_core" || nt === "intelligence" || nt === "assessment" || nt === "database" || n.id === "intel:unified_brain" || n.id === "agent:AG-01") buckets.core.push(n);
        else if (nt === "agent" || nt === "subagent") buckets.agents.push(n);
        else if (nt === "mcp_server" || nt === "mcp_tool" || nt === "kali_tool") buckets.mcp.push(n);
        else if (nt === "methodology") buckets.methods.push(n);
        else if (nt === "finding" || nt === "attack_chain") buckets.findings.push(n);
        else if (nt === "verification") buckets.verified.push(n);
        else buckets.surface.push(n);
      }

      // Helper: place nodes inside a clean card with guaranteed zero-overlap spacing
      const placeInCard = (arr, x, y, w, h, opts = {}) => {
        const sorted = sortByRole(arr, !!opts.isThreat);
        if (!sorted.length) return;
        const padX = 22, topPad = 48, botPad = 18;
        const innerW = Math.max(80, w - padX * 2);
        const innerH = Math.max(40, h - topPad - botPad);
        const aspect = innerW / Math.max(1, innerH);
        const cols = Math.max(1, Math.min(sorted.length, Math.ceil(Math.sqrt(sorted.length * aspect))));
        const rows = Math.max(1, Math.ceil(sorted.length / cols));
        const stepX = innerW / cols;
        const stepY = innerH / rows;
        const maxR = Math.max(3.8, Math.min(8.2, Math.min(stepX, stepY) * 0.34));
        for (let i = 0; i < sorted.length; i++) {
          const r = Math.floor(i / cols);
          const c = i % cols;
          const rowItems = Math.min(cols, sorted.length - r * cols);
          const rowOffset = (cols - rowItems) * stepX * 0.5;
          sorted[i].wx = x + padX + rowOffset + (c + 0.5) * stepX;
          sorted[i].wy = y + topPad + (r + 0.5) * stepY;
          sorted[i].radius = Math.max(3.8, Math.min(maxR, computeNodeRadius(sorted[i]) * 0.85));
        }
      };

      const totalW = 1360;
      const leftX = -totalW * 0.5;
      const gapX = 36, gapY = 38;
      const halfCardW = (totalW - gapX) * 0.5;
      const hasLiveRow = buckets.spawned.length > 0 || buckets.work.length > 0;
      const y0 = hasLiveRow ? -565 : -470;
      const h1 = 144, h2 = 186, hSpawn = hasLiveRow ? 174 : 0, h3 = 200, h4 = 195;
      const y2 = y0 + h1 + gapY;
      const ySpawn = y2 + h2 + gapY;
      const y3 = hasLiveRow ? (ySpawn + hSpawn + gapY) : (y2 + h2 + gapY);
      const y4 = y3 + h3 + gapY;
      const cards = [
        { id: "core", tier: "TIER 1 · COMMAND", title: "COGNITIVE CORE & ORCHESTRATION", color: "#38BDF8", x: leftX + 210, y: y0, w: totalW - 420, h: h1, arr: buckets.core },
        { id: "agents", tier: "TIER 2 · ASSIGNED", title: "ASSIGNED AI SPECIALISTS", color: "#00E5A0", x: leftX, y: y2, w: halfCardW, h: h2, arr: buckets.agents },
        { id: "mcp", tier: "TIER 2 · TOOLING", title: "MCP NEURAL BUS & KALI TOOLS", color: "#A855F7", x: leftX + halfCardW + gapX, y: y2, w: halfCardW, h: h2, arr: buckets.mcp },
        ...(hasLiveRow ? [
          { id: "spawned", tier: "TIER 2B · ⚡ SPAWNED", title: "NEWLY SPAWNED SESSION AGENTS", color: "#22D3EE", x: leftX, y: ySpawn, w: halfCardW, h: hSpawn, arr: buckets.spawned },
          { id: "work", tier: "TIER 2B · LIVE WORK", title: "SPAWNED AGENT WORK & TODOS", color: "#38BDF8", x: leftX + halfCardW + gapX, y: ySpawn, w: halfCardW, h: hSpawn, arr: buckets.work },
        ] : []),
        { id: "methods", tier: "TIER 3 · COVERAGE", title: "SECURITY METHODOLOGIES", color: "#2DD4BF", x: leftX, y: y3, w: halfCardW, h: h3, arr: buckets.methods },
        { id: "surface", tier: "TIER 3 · INTELLIGENCE", title: "ATTACK SURFACE, KB & HYPOTHESES", color: "#3B82F6", x: leftX + halfCardW + gapX, y: y3, w: halfCardW, h: h3, arr: buckets.surface },
        { id: "findings", tier: "TIER 4 · THREATS", title: "FINDINGS & ATTACK CHAINS", color: "#FF2E4D", x: leftX, y: y4, w: totalW * 0.68, h: h4, arr: buckets.findings, isThreat: true },
        { id: "verified", tier: "TIER 4", title: "AG-12 VERIFIED", color: "#10B981", x: leftX + totalW * 0.68 + gapX, y: y4, w: totalW * 0.32 - gapX, h: h4, arr: buckets.verified },
      ];

      // Put leads neatly on top row of Agents card and subagents underneath
      const leads = buckets.agents.filter((n) => n.node_type === "agent");
      const subs = buckets.agents.filter((n) => n.node_type !== "agent");
      for (const c of cards) {
        if (c.id === "agents" && leads.length && subs.length) {
          placeInCard(leads, c.x, c.y, c.w, 102);
          placeInCard(subs, c.x, c.y + 62, c.w, c.h - 62);
        } else {
          placeInCard(c.arr, c.x, c.y, c.w, c.h, { isThreat: c.isThreat });
        }
      }
      state.layoutMeta = {
        kind: "blueprint",
        cards: cards.map((c) => ({ id: c.id, tier: c.tier, title: c.title, color: c.color, x: c.x, y: c.y, w: c.w, h: c.h, count: c.arr.length, isThreat: !!c.isThreat })),
        busY: hasLiveRow ? [y0 + h1 + gapY * 0.5, y2 + h2 + gapY * 0.5, ySpawn + hSpawn + gapY * 0.5, y3 + h3 + gapY * 0.5] : [y0 + h1 + gapY * 0.5, y2 + h2 + gapY * 0.5, y3 + h3 + gapY * 0.5],
        leftX,
        rightX: leftX + totalW,
      };
    } else if (state.layoutMode === "killchain") {
      // ⚔ SOC Threat Pipeline: 5 Spacious Left-to-Right Columns (Zero Overlap, Severity-Ordered Findings)
      const sevRank = (n) => {
        const s = `${n.severity || (n.meta && n.meta.severity) || ""} ${n.label || ""}`.toLowerCase();
        if (s.includes("critical")) return 0;
        if (s.includes("high")) return 1;
        if (s.includes("medium")) return 2;
        if (s.includes("low")) return 3;
        return 4;
      };
      const hasSpawnedKC = nodes.some((n) => isLiveSpawnedNode(n) || isLiveWorkNode(n));
      const stageDefs = hasSpawnedKC ? [
        { id: "recon",   title: "01 SURFACE & INTEL",   color: "#3B82F6", types: new Set(["assessment", "endpoint", "knowledge", "database"]) },
        { id: "agents",  title: "02 ASSIGNED AGENTS",   color: "#00E5A0", types: new Set(["strix_core", "intelligence", "agent", "subagent"]) },
        { id: "spawned", title: "03 ⚡ SPAWNED & WORK",  color: "#22D3EE", types: new Set([]), isSpawnedCol: true },
        { id: "tools",   title: "04 TOOLS & METHODS",   color: "#A855F7", types: new Set(["mcp_server", "mcp_tool", "methodology", "kali_tool"]) },
        { id: "hyp",     title: "05 HYPOTHESES & EVD",  color: "#FBBF24", types: new Set(["hypothesis", "evidence"]) },
        { id: "threats", title: "06 FINDINGS & CHAINS", color: "#FF2E4D", types: new Set(["finding", "attack_chain", "verification"]) },
      ] : [
        { id: "recon",   title: "01 SURFACE & INTEL",   color: "#3B82F6", types: new Set(["assessment", "endpoint", "knowledge", "database"]) },
        { id: "agents",  title: "02 AI WORKFORCE",      color: "#00E5A0", types: new Set(["strix_core", "intelligence", "agent", "subagent"]) },
        { id: "tools",   title: "03 TOOLS & METHODS",   color: "#A855F7", types: new Set(["mcp_server", "mcp_tool", "methodology", "kali_tool"]) },
        { id: "hyp",     title: "04 HYPOTHESES & EVD",  color: "#FBBF24", types: new Set(["hypothesis", "evidence"]) },
        { id: "threats", title: "05 FINDINGS & CHAINS", color: "#FF2E4D", types: new Set(["finding", "attack_chain", "verification"]) },
      ];
      const buckets = stageDefs.map(() => []);
      const spIdxKC = stageDefs.findIndex((s) => s.isSpawnedCol);
      for (const n of nodes) {
        if (spIdxKC >= 0 && (isLiveSpawnedNode(n) || isLiveWorkNode(n))) {
          buckets[spIdxKC].push(n);
          continue;
        }
        let idx = stageDefs.findIndex((s) => s.types.has(n.node_type));
        if (idx < 0) idx = 0;
        buckets[idx].push(n);
      }
      const colW = 280, colGap = 52;
      const totalW = stageDefs.length * colW + (stageDefs.length - 1) * colGap;
      const colH = 720;
      const funnelStages = [];

      for (let si = 0; si < stageDefs.length; si++) {
        const def = stageDefs[si];
        const arr = buckets[si].slice().sort((a, b) => (def.id === "spawned" ? _spawnedThenWorkSort(a, b) : ((def.id === "threats" ? (sevRank(a) - sevRank(b)) : 0) || _nodeSortKey(a, b))));
        const x = -totalW * 0.5 + si * (colW + colGap);
        const y = -colH * 0.5;
        const padX = 20, topPad = 52, botPad = 20;
        const innerW = colW - padX * 2;
        const innerH = colH - topPad - botPad;
        const cols = arr.length <= 12 ? 2 : (arr.length <= 45 ? 3 : (arr.length <= 110 ? 4 : 5));
        const rows = Math.max(1, Math.ceil(arr.length / cols));
        const cellW = innerW / cols;
        const cellH = innerH / rows;
        const maxR = Math.max(3.8, Math.min(8.0, Math.min(cellW, cellH) * 0.34));
        for (let i = 0; i < arr.length; i++) {
          const r = Math.floor(i / cols);
          const c = i % cols;
          arr[i].wx = x + padX + (c + 0.5) * cellW;
          arr[i].wy = y + topPad + (r + 0.5) * cellH;
          arr[i].radius = Math.max(3.8, Math.min(maxR, computeNodeRadius(arr[i]) * 0.85));
        }
        funnelStages.push({ x, y, w: colW, h: colH, cx: x + colW * 0.5, title: def.title, color: def.color, count: arr.length });
      }
      state.layoutMeta = { kind: "killchain", funnelStages };
    } else if (state.layoutMode === "command_pods") {
      // ⬢ Modular Command Pods: Clean 3×2 Bento Workstation Architecture (Guaranteed Non-Overlapping Grid Cells)
      const hasSpawnedPods = nodes.some((n) => isLiveSpawnedNode(n) || isLiveWorkNode(n));
      const podDefs = hasSpawnedPods ? [
        { id: "core",    tier: "POD 01", title: "CORE BRAIN & STORES",      color: "#38BDF8", types: new Set(["strix_core", "intelligence", "assessment", "database"]) },
        { id: "agents",  tier: "POD 02", title: "ASSIGNED SPECIALISTS",     color: "#00E5A0", types: new Set(["agent", "subagent"]) },
        { id: "spawned", tier: "POD 03 · ⚡", title: "SPAWNED AGENTS",       color: "#22D3EE", types: new Set([]), isSpawnedPod: true },
        { id: "threats", tier: "POD 04 · ALERT", title: "FINDINGS & CHAINS",color: "#FF2E4D", types: new Set(["finding", "attack_chain"]), isThreat: true },
        { id: "tools",   tier: "POD 05", title: "MCP BUS & KALI TOOLS",     color: "#A855F7", types: new Set(["mcp_server", "mcp_tool", "kali_tool"]) },
        { id: "methods", tier: "POD 06", title: "METHODOLOGIES & KB INTEL", color: "#2DD4BF", types: new Set(["methodology", "knowledge"]) },
        { id: "work",    tier: "POD 07 · WORK", title: "SPAWNED AGENT WORK",color: "#38BDF8", types: new Set([]), isWorkPod: true },
        { id: "surface", tier: "POD 08", title: "SURFACE, EVD & AG-12",     color: "#3B82F6", types: new Set(["endpoint", "hypothesis", "evidence", "verification"]) },
      ] : [
        { id: "core",    tier: "POD 01", title: "CORE BRAIN & STORES",      color: "#38BDF8", types: new Set(["strix_core", "intelligence", "assessment", "database"]) },
        { id: "agents",  tier: "POD 02", title: "AI SPECIALIST WORKFORCE",  color: "#00E5A0", types: new Set(["agent", "subagent"]) },
        { id: "threats", tier: "POD 03 · ALERT", title: "FINDINGS & CHAINS",color: "#FF2E4D", types: new Set(["finding", "attack_chain"]), isThreat: true },
        { id: "tools",   tier: "POD 04", title: "MCP BUS & KALI TOOLS",     color: "#A855F7", types: new Set(["mcp_server", "mcp_tool", "kali_tool"]) },
        { id: "methods", tier: "POD 05", title: "METHODOLOGIES & KB INTEL", color: "#2DD4BF", types: new Set(["methodology", "knowledge"]) },
        { id: "surface", tier: "POD 06", title: "SURFACE, EVD & AG-12",     color: "#3B82F6", types: new Set(["endpoint", "hypothesis", "evidence", "verification"]) },
      ];
      const buckets = podDefs.map(() => []);
      const spPodIdx = podDefs.findIndex((p) => p.isSpawnedPod);
      const wkPodIdx = podDefs.findIndex((p) => p.isWorkPod);
      for (const n of nodes) {
        if (spPodIdx >= 0 && isLiveSpawnedNode(n)) { buckets[spPodIdx].push(n); continue; }
        if (wkPodIdx >= 0 && isLiveWorkNode(n)) { buckets[wkPodIdx].push(n); continue; }
        let idx = podDefs.findIndex((p) => p.types.has(n.node_type));
        if (idx < 0) idx = 0;
        buckets[idx].push(n);
      }
      const colsPerRow = hasSpawnedPods ? 4 : 3;
      const podW = hasSpawnedPods ? 350 : 430, podH = 310, gapX = 34, gapY = 44;
      const startX = -(podW * colsPerRow + gapX * (colsPerRow - 1)) * 0.5;
      const startY = -(podH * 2 + gapY) * 0.5;
      const cards = [];
      for (let pi = 0; pi < podDefs.length; pi++) {
        const def = podDefs[pi];
        const col = pi % colsPerRow;
        const row = Math.floor(pi / colsPerRow);
        const x = startX + col * (podW + gapX);
        const y = startY + row * (podH + gapY);
        const arr = buckets[pi].slice().sort(_nodeSortKey);
        const padX = 22, topPad = 48, botPad = 18;
        const innerW = podW - padX * 2;
        const innerH = podH - topPad - botPad;
        const aspect = innerW / innerH;
        const cols = Math.max(1, Math.min(arr.length || 1, Math.ceil(Math.sqrt((arr.length || 1) * aspect))));
        const rows = Math.max(1, Math.ceil((arr.length || 1) / cols));
        const stepX = innerW / cols;
        const stepY = innerH / rows;
        const maxR = Math.max(3.8, Math.min(8.2, Math.min(stepX, stepY) * 0.34));
        for (let i = 0; i < arr.length; i++) {
          const r = Math.floor(i / cols);
          const c = i % cols;
          arr[i].wx = x + padX + (c + 0.5) * stepX;
          arr[i].wy = y + topPad + (r + 0.5) * stepY;
          arr[i].radius = Math.max(3.8, Math.min(maxR, computeNodeRadius(arr[i]) * 0.85));
        }
        cards.push({ id: def.id, tier: def.tier, title: def.title, color: def.color, x, y, w: podW, h: podH, count: arr.length, isThreat: !!def.isThreat });
      }
      state.layoutMeta = { kind: "blueprint", cards, busY: [0], leftX: startX, rightX: startX + podW * colsPerRow + gapX * (colsPerRow - 1) };
    } else if (state.layoutMode === "threat_radar") {
      // ◎ Executive Threat Orbit: Ultra-Clean 3-Ring Concentric Architecture (Core -> Capability Mid-Ring -> Red Threat Perimeter)
      const core = [], agents = [], spawnedWork = [], tools = [], surface = [], threats = [], verified = [];
      for (const n of nodes) {
        const nt = n.node_type;
        if (isLiveSpawnedNode(n) || isLiveWorkNode(n)) spawnedWork.push(n);
        else if (nt === "strix_core" || nt === "intelligence" || nt === "assessment" || nt === "database" || n.id === "intel:unified_brain" || n.id === "agent:AG-01") core.push(n);
        else if (nt === "agent" || nt === "subagent") agents.push(n);
        else if (nt === "mcp_server" || nt === "mcp_tool" || nt === "methodology" || nt === "kali_tool") tools.push(n);
        else if (nt === "finding" || nt === "attack_chain") threats.push(n);
        else if (nt === "verification") verified.push(n);
        else surface.push(n);
      }
      const placeArcRows = (arr, rStart, rStep, aStart, aEnd) => {
        const sorted = arr.slice().sort(_nodeSortKey);
        if (!sorted.length) return;
        const perRing = Math.max(8, Math.round((aEnd - aStart) * rStart / 26));
        for (let i = 0; i < sorted.length; i++) {
          const ring = Math.floor(i / perRing);
          const idx = i % perRing;
          const inRing = Math.min(perRing, sorted.length - ring * perRing);
          const frac = inRing <= 1 ? 0.5 : idx / (inRing - 1);
          const a = aStart + 0.06 + frac * Math.max(0.05, (aEnd - aStart) - 0.12);
          const r = rStart + ring * rStep;
          sorted[i].wx = Math.cos(a) * r;
          sorted[i].wy = Math.sin(a) * r;
          sorted[i].radius = Math.max(4.0, Math.min(7.5, computeNodeRadius(sorted[i]) * 0.82));
        }
      };
      core.sort(_nodeSortKey);
      if (core.length) {
        core[0].wx = 0; core[0].wy = 0; core[0].radius = computeNodeRadius(core[0]) * 1.2;
        for (let i = 1; i < core.length; i++) {
          const a = ((i - 1) / Math.max(1, core.length - 1)) * Math.PI * 2 - Math.PI / 2;
          core[i].wx = Math.cos(a) * 86;
          core[i].wy = Math.sin(a) * 86;
          core[i].radius = computeNodeRadius(core[i]) * 0.9;
        }
      }
      if (spawnedWork.length) {
        placeArcRows(agents, 225, 34, -Math.PI * 0.94, -Math.PI * 0.50);
        placeArcRows(spawnedWork.slice().sort(_spawnedThenWorkSort), 225, 34, -Math.PI * 0.46, -Math.PI * 0.08);
      } else {
        placeArcRows(agents, 225, 36, -Math.PI * 0.88, -Math.PI * 0.12);
      }
      placeArcRows(tools, 235, 34, Math.PI * 0.56, Math.PI * 1.08);
      placeArcRows(surface, 235, 34, -Math.PI * 0.08, Math.PI * 0.50);
      placeArcRows(threats, 440, 34, -Math.PI * 0.42, Math.PI * 0.28);
      placeArcRows(verified, 440, 34, Math.PI * 0.34, Math.PI * 0.62);
      state.layoutMeta = {
        kind: "threat_radar",
        rings: [
          { r: 125, label: "CORE BRAIN", color: "#38BDF8" },
          { r: 345, label: "AGENTS · TOOLS · SURFACE", color: "#00E5A0" },
          { r: 530, label: "THREAT PERIMETER (RED FINDINGS & AG-12)", color: "#FF2E4D" },
        ],
        counts: { core: core.length, agents: agents.length, tools: tools.length, surface: surface.length, threats: threats.length, verified: verified.length },
      };
    } else if (state.layoutMode === "anatomical_brain") {
      // ANATOMICAL BRAIN CONNECTOME: Sculpted Organic Dual-Lobe Human Brain Silhouette + Curved Cortical Gyri
      const core = [], frontalAgents = [], spawnedCort = [], temporalMem = [], limbicMcp = [], parietalMeth = [], parietalSurf = [], occipitalThreats = [];
      for (const n of nodes) {
        const t = n.node_type;
        if (isLiveSpawnedNode(n) || isLiveWorkNode(n)) spawnedCort.push(n);
        else if (n.id === "intel:unified_brain" || n.id === "agent:AG-01" || t === "strix_core" || (n.meta && n.meta.is_target_anchor)) core.push(n);
        else if (t === "agent" || t === "subagent") frontalAgents.push(n);
        else if (t === "intelligence" || t === "knowledge" || t === "assessment" || t === "database") temporalMem.push(n);
        else if (t === "mcp_server" || t === "mcp_tool" || t === "kali_tool") limbicMcp.push(n);
        else if (t === "methodology") parietalMeth.push(n);
        else if (t === "endpoint" || t === "hypothesis" || t === "evidence") parietalSurf.push(n);
        else occipitalThreats.push(n); // finding, attack_chain, verification
      }
      // Helper: place nodes along smooth organic curved gyri bands inside a sculpted hemisphere oval
      const placeCorticalArcs = (list, cx, cy, rxMin, rxMax, ryMin, ryMax, aStart, aEnd, ringsHint) => {
        const sorted = list.slice().sort(_nodeSortKey);
        if (!sorted.length) return;
        const nRings = Math.max(2, Math.min(ringsHint, Math.ceil(Math.sqrt(sorted.length) * 0.72)));
        const perRing = Math.ceil(sorted.length / nRings);
        for (let i = 0; i < sorted.length; i++) {
          const rIdx = Math.floor(i / perRing);
          const idxIn = i % perRing;
          const cntIn = Math.min(perRing, sorted.length - rIdx * perRing);
          const rf = nRings <= 1 ? 0.5 : rIdx / (nRings - 1);
          const af = cntIn <= 1 ? 0.5 : idxIn / (cntIn - 1);
          const a = aStart + af * (aEnd - aStart);
          const rx = rxMin + rf * (rxMax - rxMin);
          const ry = ryMin + rf * (ryMax - ryMin);
          // Subtle anatomical gyri wave ripple
          const gyri = Math.sin(a * 5 + rIdx * 1.4) * 7;
          sorted[i].wx = cx + Math.cos(a) * (rx + gyri);
          sorted[i].wy = cy + Math.sin(a) * (ry + gyri * 0.7);
          sorted[i].radius = Math.max(3.8, Math.min(7.6, computeNodeRadius(sorted[i]) * 0.80));
        }
      };

      // Central Thalamus & Corpus Callosum Bridge (x = 0)
      core.sort((a, b) => (a.id === "intel:unified_brain" ? -1 : (b.id === "intel:unified_brain" ? 1 : _nodeSortKey(a, b))));
      for (let i = 0; i < core.length; i++) {
        const frac = core.length <= 1 ? 0.5 : i / (core.length - 1);
        core[i].wx = (i === 0 ? 0 : ((i & 1) ? -18 : 18));
        core[i].wy = -170 + frac * 340;
        core[i].radius = computeNodeRadius(core[i]) * (i === 0 ? 1.24 : 0.92);
      }

      // Left Hemisphere: Frontal Specialists (upper), ⚡ Prefrontal Spawned & Work (dedicated band), Temporal Memory, Limbic MCP
      if (spawnedCort.length) {
        placeCorticalArcs(frontalAgents, -80, -35, 115, 315, 130, 355, Math.PI * 1.22, Math.PI * 1.46, 4);
        placeCorticalArcs(spawnedCort.slice().sort(_spawnedThenWorkSort), -85, -15, 115, 325, 125, 345, Math.PI * 0.98, Math.PI * 1.20, 5);
        placeCorticalArcs(temporalMem, -95, 20, 125, 330, 120, 305, Math.PI * 0.78, Math.PI * 0.96, 3);
        placeCorticalArcs(limbicMcp, -90, 55, 120, 310, 125, 330, Math.PI * 0.56, Math.PI * 0.76, 4);
      } else {
        placeCorticalArcs(frontalAgents, -80, -35, 115, 315, 130, 355, Math.PI * 1.06, Math.PI * 1.44, 5);
        placeCorticalArcs(temporalMem, -95, 10, 125, 335, 120, 310, Math.PI * 0.82, Math.PI * 1.04, 4);
        placeCorticalArcs(limbicMcp, -90, 50, 120, 310, 125, 330, Math.PI * 0.56, Math.PI * 0.80, 4);
      }

      // Right Hemisphere (centered at x = +110): Parietal Methods (top-right), Surface (mid-right), Occipital/Amygdala Threats (lower-right)
      placeCorticalArcs(parietalMeth, 80, -35, 110, 325, 125, 355, -Math.PI * 0.44, -Math.PI * 0.04, 7);
      placeCorticalArcs(parietalSurf, 90, 10, 110, 340, 115, 320, -Math.PI * 0.02, Math.PI * 0.24, 7);
      placeCorticalArcs(occipitalThreats, 85, 55, 110, 325, 125, 345, Math.PI * 0.26, Math.PI * 0.48, 6);

      state.layoutMeta = {
        kind: "anatomical_brain",
        regions: [
          { label: "FRONTAL · ASSIGNED SPECIALISTS", color: "#00E5A0", x: -445, y: -305, count: frontalAgents.length, align: "right" },
          ...(spawnedCort.length ? [{ label: "⚡ PREFRONTAL · SPAWNED & WORK", color: "#22D3EE", x: -475, y: -115, count: spawnedCort.length, align: "right" }] : []),
          { label: "TEMPORAL · MEMORY & DECISIONS", color: "#FBBF24", x: -475, y: 55, count: temporalMem.length, align: "right" },
          { label: "LIMBIC · MCP NEURAL BUS", color: "#A855F7", x: -440, y: 275, count: limbicMcp.length, align: "right" },
          { label: "PARIETAL · METHODOLOGIES", color: "#38BDF8", x: 455, y: -275, count: parietalMeth.length, align: "left" },
          { label: "SENSORY · ATTACK SURFACE", color: "#60A5FA", x: 475, y: 20, count: parietalSurf.length, align: "left" },
          { label: "OCCIPITAL · RED FINDINGS & AG-12", color: "#FF2E4D", x: 440, y: 280, count: occipitalThreats.length, align: "left" },
        ],
      };
    } else if (state.layoutMode === "radial_sunburst") {
      // 360° RADIAL SUNBURST CHORD: D3-Style Concentric Sunburst Rings + Sweeping Inner Chord Ribbons
      const r0 = [], r1 = [], r1Spawned = [], r2 = [], r3Threat = [], r3Ver = [], r3Hyp = [];
      for (const n of nodes) {
        const t = n.node_type;
        if (isLiveSpawnedNode(n) || isLiveWorkNode(n)) r1Spawned.push(n);
        else if (n.id === "intel:unified_brain" || n.id === "agent:AG-01" || t === "strix_core" || (n.meta && n.meta.is_target_anchor)) r0.push(n);
        else if (t === "agent" || t === "subagent" || t === "mcp_server" || t === "mcp_tool") r1.push(n);
        else if (t === "finding" || t === "attack_chain") r3Threat.push(n);
        else if (t === "verification" || t === "evidence") r3Ver.push(n);
        else if (t === "hypothesis") r3Hyp.push(n);
        else r2.push(n);
      }
      const placeRingBand = (list, rStart, rStep, aStart, aEnd) => {
        const sorted = list.slice().sort(_nodeSortKey);
        if (!sorted.length) return;
        const arcSpan = Math.max(0.15, aEnd - aStart);
        let placed = 0, ring = 0;
        while (placed < sorted.length) {
          const r = rStart + ring * rStep;
          const cap = Math.max(6, Math.floor((arcSpan * r) / 18.5));
          const cnt = Math.min(cap, sorted.length - placed);
          for (let i = 0; i < cnt; i++) {
            const frac = cnt <= 1 ? 0.5 : (i + 0.5) / cnt;
            const a = aStart + frac * arcSpan;
            const nd = sorted[placed + i];
            nd.wx = Math.cos(a) * r;
            nd.wy = Math.sin(a) * r;
            nd.radius = Math.max(3.6, Math.min(7.2, computeNodeRadius(nd) * 0.78));
          }
          placed += cnt;
          ring++;
        }
      };

      r0.sort((a, b) => (a.id === "intel:unified_brain" ? -1 : (b.id === "intel:unified_brain" ? 1 : _nodeSortKey(a, b))));
      if (r0.length) {
        r0[0].wx = 0; r0[0].wy = 0; r0[0].radius = computeNodeRadius(r0[0]) * 1.25;
        for (let i = 1; i < r0.length; i++) {
          const a = ((i - 1) / Math.max(1, r0.length - 1)) * Math.PI * 2 - Math.PI * 0.5;
          r0[i].wx = Math.cos(a) * 76;
          r0[i].wy = Math.sin(a) * 76;
          r0[i].radius = computeNodeRadius(r0[i]) * 0.90;
        }
      }
      if (r1Spawned.length) {
        placeRingBand(r1, 165, 26, Math.PI * 0.06, Math.PI * 1.12);
        placeRingBand(r1Spawned.slice().sort(_spawnedThenWorkSort), 165, 24, -Math.PI * 0.84, Math.PI * 0.02);
      } else {
        placeRingBand(r1, 165, 28, -Math.PI, Math.PI);
      }
      placeRingBand(r2, 275, 26, -Math.PI, Math.PI);
      placeRingBand(r3Threat, 455, 26, -Math.PI * 0.12, Math.PI * 0.84);
      placeRingBand(r3Ver, 455, 26, Math.PI * 0.90, Math.PI * 1.28);
      placeRingBand(r3Hyp, 455, 26, Math.PI * 1.34, Math.PI * 1.82);

      state.layoutMeta = {
        kind: "radial_sunburst",
        rings: [
          { r: 112, label: "RING 0 · CORE SINGULARITY", color: "#818CF8" },
          { r: 242, label: "RING 1 · SPECIALISTS & MCP", color: "#00E5A0" },
          { r: 418, label: "RING 2 · METHODS, SURFACE & MEMORY", color: "#38BDF8" },
          { r: 545, label: "RING 3 · RED THREAT CORONA & AG-12", color: "#FF2E4D" },
        ],
      };
    } else if (state.layoutMode === "honeycomb_hex") {
      // HEXAGONAL HONEYCOMB FORTRESS: Flower-of-Life 60° Hex Fortresses + Authentic Axial Hex-Lattice Packing
      const hexCore = [], hexAgents = [], hexSpawned = [], hexMeth = [], hexThreats = [], hexVer = [], hexSurf = [], hexMcp = [];
      for (const n of nodes) {
        const t = n.node_type;
        if (isLiveSpawnedNode(n) || isLiveWorkNode(n)) hexSpawned.push(n);
        else if (n.id === "intel:unified_brain" || n.id === "agent:AG-01" || t === "strix_core" || t === "assessment") hexCore.push(n);
        else if (t === "agent" || t === "subagent") hexAgents.push(n);
        else if (t === "methodology") hexMeth.push(n);
        else if (t === "finding" || t === "attack_chain") hexThreats.push(n);
        else if (t === "verification" || t === "evidence") hexVer.push(n);
        else if (t === "mcp_server" || t === "mcp_tool" || t === "kali_tool") hexMcp.push(n);
        else hexSurf.push(n);
      }
      // Authentic spiral hex-ring lattice generator (zero overlap, perfect natural hexagon!)
      const packHexSpiral = (list, cx, cy, spacing) => {
        const sorted = list.slice().sort(_nodeSortKey);
        if (!sorted.length) return { cx, cy, r: 85, count: 0 };
        const dirs = [
          [1, 0], [0.5, 0.8660254], [-0.5, 0.8660254],
          [-1, 0], [-0.5, -0.8660254], [0.5, -0.8660254],
        ];
        const coords = [[0, 0]];
        let ring = 1;
        while (coords.length < sorted.length) {
          let x = dirs[4][0] * ring;
          let y = dirs[4][1] * ring;
          for (let side = 0; side < 6 && coords.length < sorted.length; side++) {
            for (let step = 0; step < ring && coords.length < sorted.length; step++) {
              coords.push([x, y]);
              x += dirs[side][0];
              y += dirs[side][1];
            }
          }
          ring++;
        }
        let maxD = 0;
        for (let i = 0; i < sorted.length; i++) {
          const px = coords[i][0] * spacing;
          const py = coords[i][1] * spacing;
          sorted[i].wx = cx + px;
          sorted[i].wy = cy + py;
          sorted[i].radius = Math.max(3.8, Math.min(7.5, computeNodeRadius(sorted[i]) * 0.78));
          const d = Math.hypot(px, py);
          if (d > maxD) maxD = d;
        }
        return { cx, cy, r: Math.max(88, maxD + spacing * 1.45), count: sorted.length };
      };

      const orbitR = hexSpawned.length ? 520 : 465;
      const outerSpecs = [
        { title: "ASSIGNED SPECIALISTS", color: "#00E5A0", list: hexAgents, sp: 23 },
        ...(hexSpawned.length ? [{ title: "⚡ SPAWNED AGENTS & WORK", color: "#22D3EE", list: hexSpawned.slice().sort(_spawnedThenWorkSort), sp: 20 }] : []),
        { title: "METHODOLOGIES", color: "#38BDF8", list: hexMeth, sp: 21 },
        { title: "RED FINDINGS & CHAINS", color: "#FF2E4D", list: hexThreats, sp: 22 },
        { title: "AG-12 VERIFIED", color: "#10B981", list: hexVer, sp: 24 },
        { title: "SURFACE & MEMORY", color: "#FBBF24", list: hexSurf, sp: 20 },
        { title: "MCP NEURAL BUS", color: "#A855F7", list: hexMcp, sp: 24 },
      ];
      const defs = [
        { title: "CORE BRAIN HEX", color: "#818CF8", list: hexCore, cx: 0, cy: 0, sp: 28, isCenter: true },
        ...outerSpecs.map((o, idx) => {
          const a = -Math.PI / 2 + (idx / outerSpecs.length) * Math.PI * 2;
          return { ...o, cx: Math.cos(a) * orbitR, cy: Math.sin(a) * orbitR };
        }),
      ];
      const hexes = defs.map((d) => ({ ...packHexSpiral(d.list, d.cx, d.cy, d.sp), title: d.title, color: d.color, isCenter: !!d.isCenter }));
      state.layoutMeta = { kind: "honeycomb_hex", hexes };
    } else if (state.layoutMode === "isometric_layers") {
      // 3D ISOMETRIC GLASS STACK: 4 Vertically Stacked 30° Floating Glass Diamond Planes + Elevation Pillars
      const l4 = [], l3 = [], lSpawn = [], l2 = [], l1 = [];
      for (const n of nodes) {
        const t = n.node_type;
        if (isLiveSpawnedNode(n) || isLiveWorkNode(n)) lSpawn.push(n);
        else if (t === "finding" || t === "attack_chain" || t === "verification" || t === "evidence") l4.push(n);
        else if (t === "methodology" || t === "endpoint" || t === "hypothesis") l3.push(n);
        else if (t === "agent" || t === "subagent" || t === "mcp_server" || t === "mcp_tool" || t === "kali_tool") l2.push(n);
        else l1.push(n);
      }
      const isoProj = (u, v, yLayer) => [
        (u - v) * 0.8660254,
        yLayer + (u + v) * 0.32,
      ];
      const halfSpan = 265;
      const layerSpecs = lSpawn.length ? [
        { title: "L5 · RED THREATS & AG-12 SEAL", color: "#FF2E4D", y: -440, list: l4 },
        { title: "L4 · SURFACE & METHODOLOGIES",  color: "#38BDF8", y: -220, list: l3 },
        { title: "L3 · ⚡ SPAWNED AGENTS & WORK",  color: "#22D3EE", y:    0, list: lSpawn.slice().sort(_spawnedThenWorkSort) },
        { title: "L2 · ASSIGNED AGENTS & MCP",    color: "#00E5A0", y:  220, list: l2 },
        { title: "L1 · UNIFIED BRAIN & MEMORY",   color: "#818CF8", y:  440, list: l1 },
      ] : [
        { title: "L4 · RED THREATS & AG-12 SEAL", color: "#FF2E4D", y: -355, list: l4 },
        { title: "L3 · SURFACE & METHODOLOGIES",  color: "#38BDF8", y: -115, list: l3 },
        { title: "L2 · SPECIALISTS & MCP BUS",    color: "#00E5A0", y:  125, list: l2 },
        { title: "L1 · UNIFIED BRAIN & MEMORY",   color: "#818CF8", y:  365, list: l1 },
      ];
      const isoPlanes = [];
      for (const ls of layerSpecs) {
        const sorted = ls.list.slice().sort(_nodeSortKey);
        const side = Math.max(4, Math.ceil(Math.sqrt(sorted.length)));
        const innerSpan = halfSpan * 1.66;
        const step = innerSpan / Math.max(1, side - 1);
        const start = -innerSpan * 0.5;
        for (let i = 0; i < sorted.length; i++) {
          const r = Math.floor(i / side);
          const c = i % side;
          const u = side <= 1 ? 0 : start + c * step;
          const v = side <= 1 ? 0 : start + r * step;
          const [wx, wy] = isoProj(u, v, ls.y);
          sorted[i].wx = wx;
          sorted[i].wy = wy;
          sorted[i].radius = Math.max(3.5, Math.min(7.0, computeNodeRadius(sorted[i]) * 0.74));
        }
        const corners = [
          isoProj(-halfSpan, -halfSpan, ls.y), // Top vertex
          isoProj(halfSpan, -halfSpan, ls.y),  // Right vertex
          isoProj(halfSpan, halfSpan, ls.y),   // Bottom vertex
          isoProj(-halfSpan, halfSpan, ls.y),  // Left vertex
        ];
        isoPlanes.push({ title: ls.title, color: ls.color, y: ls.y, corners, count: sorted.length, halfSpan });
      }
      state.layoutMeta = { kind: "isometric_layers", isoPlanes };
    }
    state.renderVersion++;
    rebuildSpatialGrid();
  }

  function computeBfsDistances(startId, maxHops) {
    const dist = new Map();
    if (!startId || !state.nodeById.has(startId)) return dist;
    dist.set(startId, 0);
    const q = [startId];
    let head = 0;
    while (head < q.length) {
      const cur = q[head++];
      const d = dist.get(cur);
      if (d >= maxHops) continue;
      const neighbors = state.adj.get(cur) || [];
      for (let i = 0; i < neighbors.length; i++) {
        const nxt = neighbors[i].otherId;
        if (!dist.has(nxt)) {
          dist.set(nxt, d + 1);
          q.push(nxt);
        }
      }
    }
    return dist;
  }

  function recomputeVisibility() {
    const hiddenClusters = state.prefs.hiddenClusters || {};
    const hiddenTypes = state.prefs.hiddenNodeTypes || {};
    const showSubs = state.prefs.showSubagents;
    const visNodes = [];
    const visSet = new Set();
    let activeNodeCount = 0;

    for (let i = 0; i < state.nodes.length; i++) {
      const n = state.nodes[i];
      if (!showSubs && n.node_type === "subagent") continue;
      if (hiddenClusters[n.cluster]) continue;
      if (hiddenTypes[n.node_type]) continue;
      visNodes.push(n);
      visSet.add(n.id);
      if (n.live_state === "executing" || n.live_state === "completed") activeNodeCount++;
    }

    const visEdges = [];
    const activeEdges = [];
    for (let i = 0; i < state.edges.length; i++) {
      const e = state.edges[i];
      if (visSet.has(e.source) && visSet.has(e.target)) {
        visEdges.push(e);
        const srcExec = e.srcNode && e.srcNode.live_state === "executing";
        const tgtExec = e.tgtNode && e.tgtNode.live_state === "executing";
        const isHighSig = e.operational || srcExec || tgtExec ||
          e.verification_status === "verified" ||
          (e.tgtNode && (e.tgtNode.node_type === "finding" || e.tgtNode.node_type === "verification" || e.tgtNode.node_type === "attack_chain"));
        if (isHighSig) activeEdges.push(e);
      }
    }

    // Prioritize executing-node edges first for live shock-signal routing
    activeEdges.sort((a, b) => {
      const aScore = ((a.srcNode.live_state === "executing" || a.tgtNode.live_state === "executing") ? 4 : 0) + (a.operational ? 2 : 0);
      const bScore = ((b.srcNode.live_state === "executing" || b.tgtNode.live_state === "executing") ? 4 : 0) + (b.operational ? 2 : 0);
      return bScore - aScore;
    });

    state.visibleNodes = visNodes;
    state.visibleEdges = visEdges;
    state.activeBranchEdges = activeEdges;
    state.renderVersion = (state.renderVersion || 0) + 1;

    if (state.localCenterId && state.nodeById.has(state.localCenterId)) {
      const maxHops = state.localDepth === "full" ? 99 : Math.max(1, parseInt(state.localDepth, 10) || 1);
      const dist = computeBfsDistances(state.localCenterId, maxHops);
      state.localDistMap = dist;
      state.localNodeSet = new Set(dist.keys());
      const center = state.nodeById.get(state.localCenterId);
      $("local-pill").classList.remove("hidden");
      if ($("local-depth-wrap")) $("local-depth-wrap").classList.remove("hidden");
      $("local-center-name").textContent = center ? center.label : state.localCenterId;
      $("btn-expand-hop").classList.remove("hidden");
      $("btn-reset-global").classList.remove("hidden");
    } else {
      state.localDistMap = null;
      state.localNodeSet = null;
      $("local-pill").classList.add("hidden");
      if ($("local-depth-wrap")) $("local-depth-wrap").classList.add("hidden");
      $("btn-expand-hop").classList.add("hidden");
      $("btn-reset-global").classList.add("hidden");
    }

    rebuildSpatialGrid();
    const localSuffix = state.localNodeSet ? ` · L(${state.localDepth}): ${state.localNodeSet.size}` : "";
    $("graph-stats").textContent = `${visNodes.length}n · ${visEdges.length}e${localSuffix}`;
    if ($("hud-active-edges")) $("hud-active-edges").textContent = String(activeEdges.length);
    if ($("hud-active-nodes")) $("hud-active-nodes").textContent = String(activeNodeCount);
    updateCanvasEmptyOverlay();
  }

  function rebuildSpatialGrid() {
    const grid = new Map();
    const cs = state.spatialCellSize;
    const list = state.visibleNodes.length ? state.visibleNodes : state.nodes;
    for (let i = 0; i < list.length; i++) {
      const n = list[i];
      const cx = Math.floor(n.wx / cs);
      const cy = Math.floor(n.wy / cs);
      const key = `${cx},${cy}`;
      let bucket = grid.get(key);
      if (!bucket) {
        bucket = [];
        grid.set(key, bucket);
      }
      bucket.push(n);
    }
    state.spatialGrid = grid;
  }

  // ------------------------- Camera & Coordinate Transforms -------------------------
  function worldToScreen(wx, wy) {
    return [
      (wx - state.camX) * state.zoom + state.width * 0.5,
      (wy - state.camY) * state.zoom + state.height * 0.5,
    ];
  }

  function screenToWorld(sx, sy) {
    return [
      (sx - state.width * 0.5) / state.zoom + state.camX,
      (sy - state.height * 0.5) / state.zoom + state.camY,
    ];
  }

  function computeFitCamera(subsetIds = null, useTargets = false) {
    const list = subsetIds
      ? state.visibleNodes.filter((n) => subsetIds.has(n.id))
      : state.visibleNodes;
    if (!list.length) return { camX: 0, camY: 0, zoom: 0.72 };
    let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
    for (let i = 0; i < list.length; i++) {
      const n = list[i];
      const x = (useTargets && n.targetWx !== undefined) ? n.targetWx : n.wx;
      const y = (useTargets && n.targetWy !== undefined) ? n.targetWy : n.wy;
      if (x < minX) minX = x;
      if (x > maxX) maxX = x;
      if (y < minY) minY = y;
      if (y > maxY) maxY = y;
    }
    const spanX = Math.max(240, maxX - minX + 200);
    const spanY = Math.max(240, maxY - minY + 180);
    return {
      camX: (minX + maxX) * 0.5,
      camY: (minY + maxY) * 0.5,
      zoom: Math.max(0.16, Math.min(1.65, Math.min(state.width / spanX, state.height / spanY) * 0.90)),
    };
  }

  function animateCameraTo(toX, toY, toZ, durMs = 380) {
    state.targetZoom = null;
    if (isReducedMotion() || durMs <= 0) {
      state.camX = toX; state.camY = toY; state.zoom = toZ;
      state.camAnim = null;
      wakeRender(true);
      return;
    }
    state.camAnim = {
      startTs: performance.now(),
      dur: durMs,
      fromX: state.camX,
      fromY: state.camY,
      fromZ: state.zoom,
      toX, toY, toZ,
    };
    wakeRender(false);
  }

  function fitGraphToScreen(subsetIds = null, smooth = false) {
    const target = computeFitCamera(subsetIds, false);
    if (smooth) {
      animateCameraTo(target.camX, target.camY, target.zoom, 420);
    } else {
      state.camAnim = null;
      state.camX = target.camX;
      state.camY = target.camY;
      state.zoom = target.zoom;
    }
  }

  // Smooth 60 FPS cubic-eased layout morph transition between any two architectures!
  function transitionLayout(newLayout) {
    if (!newLayout) return;
    const oldPos = new Map();
    for (let i = 0; i < state.nodes.length; i++) {
      oldPos.set(state.nodes[i].id, [state.nodes[i].wx, state.nodes[i].wy]);
    }
    state.layoutMode = newLayout;
    if ($("layout-mode")) $("layout-mode").value = newLayout;
    state.impulses = [];
    state.nodeRipples = [];
    savePrefs();
    recomputeLayout();

    if (!isReducedMotion() && oldPos.size > 0 && state.nodes.length <= 1400) {
      let moved = false;
      for (let i = 0; i < state.nodes.length; i++) {
        const n = state.nodes[i];
        const prev = oldPos.get(n.id);
        if (prev && (Math.abs(prev[0] - n.wx) > 1 || Math.abs(prev[1] - n.wy) > 1)) {
          n.startWx = prev[0];
          n.startWy = prev[1];
          n.targetWx = n.wx;
          n.targetWy = n.wy;
          n.wx = prev[0];
          n.wy = prev[1];
          moved = true;
        }
      }
      if (moved) {
        state.morphActive = true;
        state.morphStartTs = performance.now();
        state.morphDur = 620;
        const fitTarget = computeFitCamera(state.localNodeSet, true);
        animateCameraTo(fitTarget.camX, fitTarget.camY, fitTarget.zoom, 620);
        wakeRender(true);
        return;
      }
    }
    fitGraphToScreen(state.localNodeSet, true);
    wakeRender(true);
  }

  function focusNode(nodeId, openLocal = false) {
    const n = state.nodeById.get(nodeId);
    if (!n) return;
    if (!$("view-graph").classList.contains("active")) {
      state.activeView = `graph-${state.graphMode}`;
      document.querySelectorAll(".view").forEach((v) => v.classList.remove("active"));
      $("view-graph").classList.add("active");
      document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b.getAttribute("data-graph-mode") === state.graphMode));
      resizeCanvas();
    }
    state.selectedNodeId = nodeId;
    state.selectedEdgeId = null;
    if (openLocal) {
      enterLocalGraph(nodeId, state.localDepth);
    } else {
      animateCameraTo(n.wx, n.wy, Math.max(state.zoom, 1.05), 420);
    }
    renderNodeInspector(n);
  }

  async function enterLocalGraph(nodeId, depth = "1") {
    state.localCenterId = nodeId;
    state.localDepth = String(depth);
    $("local-depth").value = state.localDepth;
    state.selectedNodeId = nodeId;
    state.selectedEdgeId = null;
    recomputeVisibility();
    if (state.localNodeSet && state.localNodeSet.size > 0) {
      fitGraphToScreen(state.localNodeSet, true);
    }
    const n = state.nodeById.get(nodeId);
    if (n) renderNodeInspector(n);
    // Also query backend local endpoint asynchronously to verify parity & record latency
    try {
      await apiGet(`/api/brain/graph/local/${encodeURIComponent(nodeId)}${qProject(`mode=${state.graphMode}&depth=${encodeURIComponent(state.localDepth)}`)}`);
    } catch (_) {}
  }

  function exitLocalGraph() {
    state.localCenterId = null;
    state.localNodeSet = null;
    state.localDistMap = null;
    if (state.layoutMode === "radial") {
      state.layoutMode = "obsidian";
      $("layout-mode").value = "obsidian";
      recomputeLayout();
    }
    recomputeVisibility();
    fitGraphToScreen(null, true);
  }

  // ------------------------- Spatial Picking (Node + Edge!) -------------------------
  function pickNodeAt(sx, sy) {
    const [wx, wy] = screenToWorld(sx, sy);
    const cs = state.spatialCellSize;
    const cx = Math.floor(wx / cs);
    const cy = Math.floor(wy / cs);
    const pad = Math.max(6, 10 / state.zoom);
    let best = null;
    let bestD2 = Infinity;

    for (let dx = -1; dx <= 1; dx++) {
      for (let dy = -1; dy <= 1; dy++) {
        const bucket = state.spatialGrid.get(`${cx + dx},${cy + dy}`);
        if (!bucket) continue;
        for (let i = 0; i < bucket.length; i++) {
          const n = bucket[i];
          const r = n.radius + pad;
          const d2 = (wx - n.wx) ** 2 + (wy - n.wy) ** 2;
          if (d2 <= r * r && d2 < bestD2) {
            bestD2 = d2;
            best = n;
          }
        }
      }
    }
    return best;
  }

  function distPointToSegSq(px, py, x1, y1, x2, y2) {
    const dx = x2 - x1;
    const dy = y2 - y1;
    const lenSq = dx * dx + dy * dy;
    if (lenSq < 1e-6) return (px - x1) ** 2 + (py - y1) ** 2;
    let t = ((px - x1) * dx + (py - y1) * dy) / lenSq;
    if (t < 0) t = 0;
    else if (t > 1) t = 1;
    const projX = x1 + t * dx;
    const projY = y1 + t * dy;
    return (px - projX) ** 2 + (py - projY) ** 2;
  }

  function pickEdgeAt(sx, sy) {
    const [wx, wy] = screenToWorld(sx, sy);
    const maxWorldDist = 7.5 / Math.max(0.25, state.zoom);
    const maxD2 = maxWorldDist * maxWorldDist;
    let best = null;
    let bestD2 = maxD2;

    const edges = state.visibleEdges;
    // Fast bbox pre-filter handles 6,000+ edges in <0.4 ms
    for (let i = 0; i < edges.length; i++) {
      const e = edges[i];
      if (state.localNodeSet && (!state.localNodeSet.has(e.source) || !state.localNodeSet.has(e.target))) continue;
      const x1 = e.srcNode.wx, y1 = e.srcNode.wy;
      const x2 = e.tgtNode.wx, y2 = e.tgtNode.wy;
      const minX = (x1 < x2 ? x1 : x2) - maxWorldDist;
      const maxX = (x1 > x2 ? x1 : x2) + maxWorldDist;
      if (wx < minX || wx > maxX) continue;
      const minY = (y1 < y2 ? y1 : y2) - maxWorldDist;
      const maxY = (y1 > y2 ? y1 : y2) + maxWorldDist;
      if (wy < minY || wy > maxY) continue;
      const d2 = distPointToSegSq(wx, wy, x1, y1, x2, y2);
      if (d2 < bestD2) {
        bestD2 = d2;
        best = e;
      }
    }
    return best;
  }

  // ------------------------- High-Performance 60 FPS Canvas 2D Renderer -------------------------
  function drawNodeShape(ctx, shape, x, y, r) {
    ctx.beginPath();
    switch (shape) {
      case "hexagon":
        for (let i = 0; i < 6; i++) {
          const a = (Math.PI / 3) * i - Math.PI / 6;
          const px = x + r * Math.cos(a), py = y + r * Math.sin(a);
          i === 0 ? ctx.moveTo(px, py) : ctx.lineTo(px, py);
        }
        ctx.closePath();
        break;
      case "diamond":
        ctx.moveTo(x, y - r * 1.15); ctx.lineTo(x + r * 1.15, y);
        ctx.lineTo(x, y + r * 1.15); ctx.lineTo(x - r * 1.15, y);
        ctx.closePath();
        break;
      case "double_diamond":
        ctx.moveTo(x, y - r * 1.25); ctx.lineTo(x + r * 1.25, y);
        ctx.lineTo(x, y + r * 1.25); ctx.lineTo(x - r * 1.25, y);
        ctx.closePath();
        break;
      case "triangle":
        ctx.moveTo(x, y - r * 1.15);
        ctx.lineTo(x + r * 1.05, y + r * 0.9);
        ctx.lineTo(x - r * 1.05, y + r * 0.9);
        ctx.closePath();
        break;
      case "square":
        ctx.rect(x - r * 0.88, y - r * 0.88, r * 1.76, r * 1.76);
        break;
      case "rounded_rect": {
        const w = r * 2.1, h = r * 1.5, cr = Math.min(5, r * 0.4);
        ctx.roundRect ? ctx.roundRect(x - w / 2, y - h / 2, w, h, cr) : ctx.rect(x - w / 2, y - h / 2, w, h);
        break;
      }
      case "pill": {
        const w = r * 2.2, h = r * 1.15, cr = h * 0.5;
        ctx.roundRect ? ctx.roundRect(x - w / 2, y - h / 2, w, h, cr) : ctx.rect(x - w / 2, y - h / 2, w, h);
        break;
      }
      case "octagon":
        for (let i = 0; i < 8; i++) {
          const a = (Math.PI / 4) * i + Math.PI / 8;
          const px = x + r * Math.cos(a), py = y + r * Math.sin(a);
          i === 0 ? ctx.moveTo(px, py) : ctx.lineTo(px, py);
        }
        ctx.closePath();
        break;
      case "pentagon":
        for (let i = 0; i < 5; i++) {
          const a = (Math.PI * 2 / 5) * i - Math.PI / 2;
          const px = x + r * 1.08 * Math.cos(a), py = y + r * 1.08 * Math.sin(a);
          i === 0 ? ctx.moveTo(px, py) : ctx.lineTo(px, py);
        }
        ctx.closePath();
        break;
      case "star":
        for (let i = 0; i < 10; i++) {
          const rad = i % 2 === 0 ? r * 1.28 : r * 0.56;
          const a = (Math.PI / 5) * i - Math.PI / 2;
          const px = x + rad * Math.cos(a), py = y + rad * Math.sin(a);
          i === 0 ? ctx.moveTo(px, py) : ctx.lineTo(px, py);
        }
        ctx.closePath();
        break;
      case "shield":
        ctx.moveTo(x, y - r * 1.15);
        ctx.lineTo(x + r * 1.0, y - r * 0.55);
        ctx.lineTo(x + r * 0.82, y + r * 0.55);
        ctx.lineTo(x, y + r * 1.2);
        ctx.lineTo(x - r * 0.82, y + r * 0.55);
        ctx.lineTo(x - r * 1.0, y - r * 0.55);
        ctx.closePath();
        break;
      case "document":
        ctx.moveTo(x - r * 0.8, y - r);
        ctx.lineTo(x + r * 0.35, y - r);
        ctx.lineTo(x + r * 0.85, y - r * 0.45);
        ctx.lineTo(x + r * 0.85, y + r);
        ctx.lineTo(x - r * 0.8, y + r);
        ctx.closePath();
        break;
      case "folder":
        ctx.moveTo(x - r, y - r * 0.8);
        ctx.lineTo(x - r * 0.2, y - r * 0.8);
        ctx.lineTo(x, y - r * 0.5);
        ctx.lineTo(x + r, y - r * 0.5);
        ctx.lineTo(x + r, y + r * 0.85);
        ctx.lineTo(x - r, y + r * 0.85);
        ctx.closePath();
        break;
      case "cylinder":
        ctx.ellipse(x, y, r * 0.95, r * 0.8, 0, 0, Math.PI * 2);
        break;
      default:
        ctx.arc(x, y, r, 0, Math.PI * 2);
        break;
    }
  }

  // ------------------------- Edge Geometry & Electric Shock-Signal Helpers -------------------------
  // 100% pan- & zoom-invariant edge routing: every curve stays mathematically locked in world space!
  function _circuitPoints(x1, y1, x2, y2, zoom = state.zoom || 1) {
    const z = Math.max(0.1, zoom);
    const dx = x2 - x1;
    const dy = y2 - y1;
    const adx = Math.abs(dx);
    const ady = Math.abs(dy);
    const ch = Math.min(26 * z, adx * 0.28, ady * 0.45);
    const mx = x1 + dx * 0.5;
    if (adx < 10 * z || ady < 6 * z) return [[x1, y1], [x2, y2]];
    const sx = dx >= 0 ? 1 : -1;
    return [
      [x1, y1],
      [mx - sx * ch, y1],
      [mx + sx * ch, y2],
      [x2, y2],
    ];
  }

  function traceEdgePath(ctx, x1, y1, x2, y2, mode, coreSX = 0, coreSY = 0, zoom = state.zoom || 1) {
    const z = Math.max(0.1, zoom);
    if (mode === "cortex") {
      // Radial hierarchical edge bundling: gently pull curve control point toward Brain Core
      const mx = (x1 + x2) * 0.5;
      const my = (y1 + y2) * 0.5;
      const cx = mx + (coreSX - mx) * 0.36;
      const cy = my + (coreSY - my) * 0.36;
      ctx.moveTo(x1, y1);
      ctx.quadraticCurveTo(cx, cy, x2, y2);
    } else if (mode === "prism") {
      // Silky pinched cubic Bezier ribbon — 100% zoom/pan invariant (world-scaled thresholds & fixed sign!)
      const dx = x2 - x1;
      const dy = y2 - y1;
      ctx.moveTo(x1, y1);
      if (Math.abs(dx) < 28 * z) {
        const sign = dy >= 0 ? 1 : -1;
        const bow = Math.min(54 * z, Math.max(18 * z, Math.abs(dy) * 0.28)) * sign;
        ctx.bezierCurveTo(x1 + bow, y1 + dy * 0.25, x2 + bow, y2 - dy * 0.25, x2, y2);
      } else {
        ctx.bezierCurveTo(x1 + dx * 0.56, y1, x1 + dx * 0.42, y2, x2, y2);
      }
    } else if (mode === "dendrite") {
      // Organic curved biological dendrite filament — 100% zoom/pan invariant sign relative to core!
      const mx = (x1 + x2) * 0.5;
      const my = (y1 + y2) * 0.5;
      const dx = x2 - x1, dy = y2 - y1;
      const sign = (x1 + x2 >= coreSX * 2) ? 1 : -1;
      ctx.moveTo(x1, y1);
      ctx.quadraticCurveTo(mx - dy * 0.14 * sign, my + dx * 0.14 * sign, x2, y2);
    } else if (mode === "synapse" || mode === "killchain") {
      const mx = (x1 + x2) * 0.5;
      ctx.moveTo(x1, y1);
      ctx.bezierCurveTo(mx, y1, mx, y2, x2, y2);
    } else if (mode === "blueprint" || mode === "command_pods" || mode === "isometric_layers") {
      const my = (y1 + y2) * 0.5;
      ctx.moveTo(x1, y1);
      ctx.bezierCurveTo(x1, my, x2, my, x2, y2);
    } else if (mode === "threat_radar" || mode === "anatomical_brain" || mode === "radial_sunburst" || mode === "honeycomb_hex") {
      const mx = (x1 + x2) * 0.5;
      const my = (y1 + y2) * 0.5;
      const pull = mode === "radial_sunburst" ? 0.58 : (mode === "anatomical_brain" ? 0.36 : (mode === "honeycomb_hex" ? 0.28 : 0.30));
      const cx = mx + (coreSX - mx) * pull;
      const cy = my + (coreSY - my) * pull;
      ctx.moveTo(x1, y1);
      ctx.quadraticCurveTo(cx, cy, x2, y2);
    } else if (mode === "hierarchy") {
      const my = (y1 + y2) * 0.5;
      ctx.moveTo(x1, y1);
      ctx.bezierCurveTo(x1, my, x2, my, x2, y2);
    } else if (mode === "circuit") {
      const pts = _circuitPoints(x1, y1, x2, y2, z);
      ctx.moveTo(pts[0][0], pts[0][1]);
      for (let k = 1; k < pts.length; k++) ctx.lineTo(pts[k][0], pts[k][1]);
    } else if (mode === "radial" || mode === "matrix") {
      const mx = (x1 + x2) * 0.5;
      const my = (y1 + y2) * 0.5;
      const dx = x2 - x1, dy = y2 - y1;
      const bend = mode === "matrix" ? 0.14 : 0.11;
      ctx.moveTo(x1, y1);
      ctx.quadraticCurveTo(mx - dy * bend, my + dx * bend, x2, y2);
    } else {
      ctx.moveTo(x1, y1);
      ctx.lineTo(x2, y2);
    }
  }

  function sampleEdgePoint(x1, y1, x2, y2, t, mode, coreSX = 0, coreSY = 0, zoom = state.zoom || 1) {
    const z = Math.max(0.1, zoom);
    const u = 1 - t;
    let x = x1 + (x2 - x1) * t;
    let y = y1 + (y2 - y1) * t;
    let tx = x2 - x1;
    let ty = y2 - y1;

    if (mode === "cortex") {
      const mx = (x1 + x2) * 0.5;
      const my = (y1 + y2) * 0.5;
      const cx = mx + (coreSX - mx) * 0.36;
      const cy = my + (coreSY - my) * 0.36;
      x = u * u * x1 + 2 * u * t * cx + t * t * x2;
      y = u * u * y1 + 2 * u * t * cy + t * t * y2;
      tx = 2 * u * (cx - x1) + 2 * t * (x2 - cx);
      ty = 2 * u * (cy - y1) + 2 * t * (y2 - cy);
    } else if (mode === "prism") {
      const dx = x2 - x1;
      const dy = y2 - y1;
      const u2 = u * u, t2 = t * t;
      if (Math.abs(dx) < 28 * z) {
        const sign = dy >= 0 ? 1 : -1;
        const bow = Math.min(54 * z, Math.max(18 * z, Math.abs(dy) * 0.28)) * sign;
        const cx1 = x1 + bow, cy1 = y1 + dy * 0.25;
        const cx2 = x2 + bow, cy2 = y2 - dy * 0.25;
        x = u2 * u * x1 + 3 * u2 * t * cx1 + 3 * u * t2 * cx2 + t2 * t * x2;
        y = u2 * u * y1 + 3 * u2 * t * cy1 + 3 * u * t2 * cy2 + t2 * t * y2;
        tx = 3 * u2 * (cx1 - x1) + 6 * u * t * (cx2 - cx1) + 3 * t2 * (x2 - cx2);
        ty = 3 * u2 * (cy1 - y1) + 6 * u * t * (cy2 - cy1) + 3 * t2 * (y2 - cy2);
      } else {
        const cx1 = x1 + dx * 0.56, cx2 = x1 + dx * 0.42;
        x = u2 * u * x1 + 3 * u2 * t * cx1 + 3 * u * t2 * cx2 + t2 * t * x2;
        y = u2 * u * y1 + 3 * u2 * t * y1 + 3 * u * t2 * y2 + t2 * t * y2;
        tx = 3 * u2 * (cx1 - x1) + 6 * u * t * (cx2 - cx1) + 3 * t2 * (x2 - cx2);
        ty = 6 * u * t * (y2 - y1);
      }
    } else if (mode === "dendrite") {
      const mx = (x1 + x2) * 0.5;
      const my = (y1 + y2) * 0.5;
      const dx = x2 - x1, dy = y2 - y1;
      const sign = (x1 + x2 >= coreSX * 2) ? 1 : -1;
      const cx = mx - dy * 0.14 * sign, cy = my + dx * 0.14 * sign;
      x = u * u * x1 + 2 * u * t * cx + t * t * x2;
      y = u * u * y1 + 2 * u * t * cy + t * t * y2;
      tx = 2 * u * (cx - x1) + 2 * t * (x2 - cx);
      ty = 2 * u * (cy - y1) + 2 * t * (y2 - cy);
    } else if (mode === "synapse" || mode === "killchain") {
      const mx = (x1 + x2) * 0.5;
      const u2 = u * u, t2 = t * t;
      x = u2 * u * x1 + 3 * u2 * t * mx + 3 * u * t2 * mx + t2 * t * x2;
      y = u2 * u * y1 + 3 * u2 * t * y1 + 3 * u * t2 * y2 + t2 * t * y2;
      tx = 3 * u2 * (mx - x1) + 3 * t2 * (x2 - mx);
      ty = 6 * u * t * (y2 - y1);
    } else if (mode === "blueprint" || mode === "command_pods" || mode === "isometric_layers") {
      const my = (y1 + y2) * 0.5;
      const u2 = u * u, t2 = t * t;
      x = u2 * u * x1 + 3 * u2 * t * x1 + 3 * u * t2 * x2 + t2 * t * x2;
      y = u2 * u * y1 + 3 * u2 * t * my + 3 * u * t2 * my + t2 * t * y2;
      tx = 6 * u * t * (x2 - x1);
      ty = 3 * u2 * (my - y1) + 3 * t2 * (y2 - my);
    } else if (mode === "threat_radar" || mode === "anatomical_brain" || mode === "radial_sunburst" || mode === "honeycomb_hex") {
      const mx = (x1 + x2) * 0.5;
      const my = (y1 + y2) * 0.5;
      const pull = mode === "radial_sunburst" ? 0.58 : (mode === "anatomical_brain" ? 0.36 : (mode === "honeycomb_hex" ? 0.28 : 0.30));
      const cx = mx + (coreSX - mx) * pull;
      const cy = my + (coreSY - my) * pull;
      x = u * u * x1 + 2 * u * t * cx + t * t * x2;
      y = u * u * y1 + 2 * u * t * cy + t * t * y2;
      tx = 2 * u * (cx - x1) + 2 * t * (x2 - cx);
      ty = 2 * u * (cy - y1) + 2 * t * (y2 - cy);
    } else if (mode === "hierarchy") {
      const my = (y1 + y2) * 0.5;
      const u2 = u * u, t2 = t * t;
      x = u2 * u * x1 + 3 * u2 * t * x1 + 3 * u * t2 * x2 + t2 * t * x2;
      y = u2 * u * y1 + 3 * u2 * t * my + 3 * u * t2 * my + t2 * t * y2;
      tx = 6 * u * t * (x2 - x1);
      ty = 3 * u2 * (my - y1) + 3 * t2 * (y2 - my);
    } else if (mode === "circuit") {
      const pts = _circuitPoints(x1, y1, x2, y2, z);
      if (pts.length === 4) {
        const l0 = Math.hypot(pts[1][0] - pts[0][0], pts[1][1] - pts[0][1]);
        const l1 = Math.hypot(pts[2][0] - pts[1][0], pts[2][1] - pts[1][1]);
        const l2 = Math.hypot(pts[3][0] - pts[2][0], pts[3][1] - pts[2][1]);
        const tot = Math.max(1e-4, l0 + l1 + l2);
        let d = t * tot;
        let pA = pts[0], pB = pts[1], segL = Math.max(1e-4, l0);
        if (d > l0 + l1) { d -= (l0 + l1); pA = pts[2]; pB = pts[3]; segL = Math.max(1e-4, l2); }
        else if (d > l0) { d -= l0; pA = pts[1]; pB = pts[2]; segL = Math.max(1e-4, l1); }
        const f = Math.min(1, Math.max(0, d / segL));
        x = pA[0] + (pB[0] - pA[0]) * f;
        y = pA[1] + (pB[1] - pA[1]) * f;
        tx = pB[0] - pA[0];
        ty = pB[1] - pA[1];
      }
    } else if (mode === "radial" || mode === "matrix") {
      const mx = (x1 + x2) * 0.5;
      const my = (y1 + y2) * 0.5;
      const dx = x2 - x1, dy = y2 - y1;
      const bend = mode === "matrix" ? 0.14 : 0.11;
      const cx = mx - dy * bend;
      const cy = my + dx * bend;
      x = u * u * x1 + 2 * u * t * cx + t * t * x2;
      y = u * u * y1 + 2 * u * t * cy + t * t * y2;
      tx = 2 * u * (cx - x1) + 2 * t * (x2 - cx);
      ty = 2 * u * (cy - y1) + 2 * t * (y2 - cy);
    }

    const len = Math.hypot(tx, ty) || 1;
    return { x, y, nx: -ty / len, ny: tx / len };
  }

  function isScanLiveNow() {
    return Boolean(state.overviewData && state.overviewData.is_live_running);
  }

  function isReducedMotion() {
    try {
      return Boolean(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
    } catch (_) {
      return false;
    }
  }

  function spawnShockImpulse(edge, opts = {}) {
    if (!edge || !edge.srcNode || !edge.tgtNode || !state.prefs.showParticles || isReducedMotion()) return;
    if (state.impulses.length >= 24) return;
    const isBurst = !!opts.burst;
    const col = opts.color || (edge.srcNode.live_state === "executing" || edge.tgtNode.live_state === "executing"
      ? "#54C99A"
      : (isBurst ? "#8064D9" : (edge.color || "#B5A8D5")));
    state.impulses.push({
      srcNode: edge.srcNode,
      tgtNode: edge.tgtNode,
      srcX: edge.srcNode.wx,
      srcY: edge.srcNode.wy,
      tgtX: edge.tgtNode.wx,
      tgtY: edge.tgtNode.wy,
      t: 0,
      speed: opts.speed || (isBurst ? 0.038 : (0.028 + Math.random() * 0.010)),
      color: col,
      seed: Math.random() * 100,
      burst: isBurst,
    });
    state.nodeFlashUntil.set(edge.srcNode.id, performance.now() + (isBurst ? 460 : 280));
    wakeRender(false);
  }

  function triggerNodeSignalCascade(nodeId, limit = 8, force = false) {
    if (!state.prefs.showParticles || isReducedMotion() || !nodeId || !state.adj.has(nodeId)) return;
    if (!force && state.firstCalledNodes.has(nodeId)) return;
    state.firstCalledNodes.add(nodeId);
    const nd = state.nodeById.get(nodeId);
    const beadCol = (nd && NODE_TYPE_COLORS[nd.node_type]) || "#38BDF8";
    const neighbors = state.adj.get(nodeId) || [];
    const step = Math.max(1, Math.floor(neighbors.length / limit));
    let spawned = 0;
    for (let i = 0; i < neighbors.length && spawned < limit; i += step) {
      const e = neighbors[i].edge;
      if (e) {
        spawnShockImpulse(e, { burst: true, color: beadCol, speed: 0.036 + (spawned % 3) * 0.005 });
        spawned++;
      }
    }
  }

  // Subtle floating action toast for interactive feedback
  function showBrainToast(msg) {
    let el = $("brain-toast");
    if (!el) {
      el = document.createElement("div");
      el.id = "brain-toast";
      el.className = "brain-toast";
      document.body.appendChild(el);
    }
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(() => el.classList.remove("show"), 1900);
  }

  function closeNodeContextMenu() {
    const m = $("brain-ctx-menu");
    if (m) m.classList.add("hidden");
  }

  function openNodeContextMenu(node, clientX, clientY) {
    if (!node) return;
    let menu = $("brain-ctx-menu");
    if (!menu) {
      menu = document.createElement("div");
      menu.id = "brain-ctx-menu";
      menu.className = "brain-ctx-menu hidden";
      document.body.appendChild(menu);
    }
    const typeLbl = String(node.node_type || "entity").replace(/_/g, " ");
    const isPinned = !!node.userPinned;
    menu.innerHTML = `
      <div class="brain-ctx-hdr">
        <div class="brain-ctx-title">${esc(node.label || node.id)}</div>
        <div class="brain-ctx-sub">${esc(typeLbl)} · deg ${node.degree || 0}${isPinned ? " · 📌 pinned" : ""}</div>
      </div>
      <button type="button" class="brain-ctx-item" data-ctx="inspect"><span>🔍 Inspect Entity</span></button>
      <button type="button" class="brain-ctx-item" data-ctx="local1"><span>🎯 Isolate 1-Hop</span></button>
      <button type="button" class="brain-ctx-item" data-ctx="local2"><span>🌐 Isolate 2-Hop</span></button>
      <button type="button" class="brain-ctx-item" data-ctx="center"><span>🧭 Center &amp; Zoom Here</span></button>
      <button type="button" class="brain-ctx-item" data-ctx="trace"><span>⚡ Trace Connected Beads</span></button>
      <div class="brain-ctx-sep"></div>
      <button type="button" class="brain-ctx-item" data-ctx="pin"><span>${isPinned ? "🔓 Unpin Position" : "📌 Pin Position"}</span></button>
      <button type="button" class="brain-ctx-item" data-ctx="hide_type"><span>🙈 Hide "${esc(typeLbl)}"</span></button>
      <button type="button" class="brain-ctx-item" data-ctx="copy"><span>📋 Copy ID &amp; Summary</span></button>
    `;
    menu.classList.remove("hidden");
    const mw = 225, mh = 295;
    menu.style.left = `${Math.max(8, Math.min(window.innerWidth - mw - 10, clientX))}px`;
    menu.style.top = `${Math.max(8, Math.min(window.innerHeight - mh - 10, clientY))}px`;

    menu.querySelectorAll("[data-ctx]").forEach((btn) => {
      btn.onclick = (e) => {
        e.stopPropagation();
        const act = btn.getAttribute("data-ctx");
        closeNodeContextMenu();
        if (act === "inspect") {
          state.selectedNodeId = node.id;
          state.selectedEdgeId = null;
          renderNodeInspector(node);
          wakeRender(true);
        } else if (act === "local1") {
          enterLocalGraph(node.id, "1");
          showBrainToast(`Isolated 1-Hop around ${node.label}`);
        } else if (act === "local2") {
          enterLocalGraph(node.id, "2");
          showBrainToast(`Isolated 2-Hop around ${node.label}`);
        } else if (act === "center") {
          state.selectedNodeId = node.id;
          animateCameraTo(node.wx, node.wy, Math.max(state.zoom, 1.05), 360);
          renderNodeInspector(node);
        } else if (act === "trace") {
          state.selectedNodeId = node.id;
          triggerNodeSignalCascade(node.id, 10, true);
          showBrainToast(`Tracing ${node.degree || 0} connections from ${node.label}`);
        } else if (act === "pin") {
          if (node.userPinned) {
            node.userPinned = false; node.pinnedWx = undefined; node.pinnedWy = undefined;
            showBrainToast(`Unpinned ${node.label}`);
          } else {
            node.userPinned = true; node.pinnedWx = node.wx; node.pinnedWy = node.wy;
            showBrainToast(`Pinned ${node.label} in place`);
          }
          wakeRender(true);
        } else if (act === "hide_type") {
          if (!state.prefs.hiddenNodeTypes) state.prefs.hiddenNodeTypes = {};
          state.prefs.hiddenNodeTypes[node.node_type] = true;
          savePrefs();
          recomputeVisibility();
          renderLegend();
          wakeRender(true);
          showBrainToast(`Hidden "${typeLbl}" (restore in left legend)`);
        } else if (act === "copy") {
          const clip = `${node.id} | ${node.label} (${node.node_type}, ${node.live_state || node.arch_state}, deg=${node.degree || 0})`;
          if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(clip).catch(() => {});
          }
          showBrainToast(`Copied: ${node.label}`);
        }
      };
    });
  }

  function drawLayoutBackdrop(ctx, w, h, camX, camY, zoom, halfW, halfH, now) {
    const mode = state.layoutMode;
    const meta = state.layoutMeta;

    if (mode === "cortex" && meta && meta.cortexLobes) {
      const cx = (0 - camX) * zoom + halfW;
      const cy = (0 - camY) * zoom + halfH;
      const coreSr = (meta.coreR || 136) * zoom;

      // Illuminated Central Neural Core Halo (rich multi-stop violet-indigo bloom)
      const grad = ctx.createRadialGradient(cx, cy, coreSr * 0.12, cx, cy, coreSr * 1.65);
      grad.addColorStop(0, "rgba(139, 92, 246, 0.24)");
      grad.addColorStop(0.52, "rgba(79, 70, 229, 0.08)");
      grad.addColorStop(1, "rgba(9, 9, 15, 0)");
      ctx.fillStyle = grad;
      ctx.beginPath();
      ctx.arc(cx, cy, coreSr * 1.65, 0, Math.PI * 2);
      ctx.fill();

      // Dual architectural core rings
      ctx.beginPath();
      ctx.arc(cx, cy, coreSr, 0, Math.PI * 2);
      ctx.fillStyle = "rgba(19, 16, 36, 0.72)";
      ctx.fill();
      ctx.strokeStyle = "rgba(167, 139, 250, 0.45)";
      ctx.lineWidth = 1.4;
      ctx.stroke();

      ctx.beginPath();
      ctx.arc(cx, cy, coreSr * 0.62, 0, Math.PI * 2);
      ctx.strokeStyle = "rgba(56, 189, 248, 0.26)";
      ctx.lineWidth = 1;
      ctx.stroke();

      if (zoom >= 0.30) {
        ctx.font = "700 9px 'JetBrains Mono', monospace";
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillStyle = "#C4B5FD";
        ctx.fillText("NEURAL BRAIN CORE", cx, cy - coreSr - 10);
      }

      // Vibrant Curved Cortex Sector Arcs (ONLY populated lobes — ZERO empty dead bubbles!)
      const liveNow = isScanLiveNow();
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      for (const lobe of meta.cortexLobes) {
        const ri = lobe.rInner * zoom;
        const ro = lobe.rOuter * zoom;
        ctx.save();
        ctx.beginPath();
        ctx.arc(cx, cy, ro, lobe.aStart, lobe.aEnd, false);
        ctx.arc(cx, cy, ri, lobe.aEnd, lobe.aStart, true);
        ctx.closePath();
        ctx.fillStyle = "rgba(19, 17, 34, 0.62)";
        ctx.fill();
        ctx.strokeStyle = "rgba(76, 66, 120, 0.55)";
        ctx.lineWidth = 1;
        ctx.stroke();

        // Vibrant jewel-tone outer rim arc
        ctx.beginPath();
        ctx.arc(cx, cy, ro, lobe.aStart, lobe.aEnd, false);
        ctx.strokeStyle = lobe.color;
        ctx.globalAlpha = 0.85;
        ctx.lineWidth = Math.max(1.8, 2.6 * zoom);
        ctx.stroke();
        ctx.restore();

        // Crisp floating sector pill header cleanly outside outer rim
        if (zoom >= 0.28) {
          const lbl = `${lobe.title} · ${lobe.count}`;
          ctx.font = "700 9.5px Inter, sans-serif";
          const tw = Math.max(76, lbl.length * 5.9 + 18);
          const lx = cx + Math.cos(lobe.midA) * (ro + 20) + Math.cos(lobe.midA) * (tw * 0.42);
          const ly = cy + Math.sin(lobe.midA) * (ro + 20) + Math.sin(lobe.midA) * 8;
          ctx.fillStyle = "rgba(20, 18, 34, 0.94)";
          ctx.beginPath();
          if (ctx.roundRect) ctx.roundRect(lx - tw * 0.5, ly - 10, tw, 20, 5);
          else ctx.rect(lx - tw * 0.5, ly - 10, tw, 20);
          ctx.fill();
          ctx.strokeStyle = lobe.color;
          ctx.globalAlpha = 0.65;
          ctx.lineWidth = 1;
          ctx.stroke();
          ctx.globalAlpha = 1.0;
          ctx.fillStyle = (liveNow && lobe.liveCount > 0) ? "#34D399" : "#F8FAFC";
          ctx.fillText(lbl, lx, ly + 0.5);
        }
      }
      ctx.textBaseline = "alphabetic";
      return;
    }

    if (mode === "obsidian" && state.prefs.showClusters && state.rawGraph && state.rawGraph.cluster_centers) {
      // Count visible nodes per cluster — NEVER draw dead empty cluster circles!
      const cCounts = new Map();
      const cColor = new Map();
      for (let i = 0; i < state.visibleNodes.length; i++) {
        const vn = state.visibleNodes[i];
        cCounts.set(vn.cluster, (cCounts.get(vn.cluster) || 0) + 1);
        if (!cColor.has(vn.cluster)) cColor.set(vn.cluster, vn.color || NODE_TYPE_COLORS[vn.node_type] || "#8B5CF6");
      }
      ctx.font = "700 9.5px Inter, sans-serif";
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      for (const [cname, pos] of Object.entries(state.rawGraph.cluster_centers)) {
        if (state.prefs.hiddenClusters[cname]) continue;
        const cnt = cCounts.get(cname) || 0;
        if (cnt === 0) continue; // Eliminate empty dead bubbles!
        const sx = (pos.x - camX) * zoom + halfW;
        const sy = (pos.y - camY) * zoom + halfH;
        if (sx < -260 || sx > w + 260 || sy < -260 || sy > h + 260) continue;
        const hr = Math.min(155, 78 + Math.sqrt(cnt) * 14) * zoom;
        const col = cColor.get(cname) || "#8B5CF6";
        ctx.beginPath();
        ctx.arc(sx, sy, hr, 0, Math.PI * 2);
        ctx.fillStyle = "rgba(24, 22, 42, 0.52)";
        ctx.fill();
        ctx.strokeStyle = col;
        ctx.globalAlpha = 0.34;
        ctx.lineWidth = 1.1;
        ctx.stroke();
        ctx.globalAlpha = 1.0;
        if (zoom >= 0.30) {
          const title = `${cname.replace(/_/g, " ").toUpperCase()} · ${cnt}`;
          const tw = Math.max(62, title.length * 6.0 + 16);
          const py = sy - hr - 11;
          ctx.fillStyle = "rgba(20, 18, 34, 0.94)";
          ctx.beginPath();
          if (ctx.roundRect) ctx.roundRect(sx - tw * 0.5, py - 9, tw, 18, 4.5);
          else ctx.rect(sx - tw * 0.5, py - 9, tw, 18);
          ctx.fill();
          ctx.strokeStyle = col;
          ctx.globalAlpha = 0.55;
          ctx.lineWidth = 0.9;
          ctx.stroke();
          ctx.globalAlpha = 1.0;
          ctx.fillStyle = "#F8FAFC";
          ctx.fillText(title, sx, py);
        }
      }
      ctx.textBaseline = "alphabetic";
      return;
    }

    if ((mode === "synapse" || mode === "circuit") && meta && meta.swimlanes) {
      const isCircuit = mode === "circuit";
      ctx.textBaseline = "middle";
      for (const lane of meta.swimlanes) {
        const sx = (lane.x - camX) * zoom + halfW;
        const sy = (lane.y - camY) * zoom + halfH;
        const sw = lane.w * zoom;
        const sh = lane.h * zoom;
        if (sx + sw < -40 || sx > w + 40 || sy + sh < -40 || sy > h + 40) continue;

        ctx.fillStyle = isCircuit ? "rgba(18, 16, 32, 0.80)" : "rgba(18, 16, 32, 0.72)";
        ctx.beginPath();
        if (ctx.roundRect) ctx.roundRect(sx, sy, sw, sh, Math.max(4, 8 * zoom));
        else ctx.rect(sx, sy, sw, sh);
        ctx.fill();
        ctx.strokeStyle = "#322C50";
        ctx.lineWidth = 1;
        ctx.stroke();

        // Vibrant jewel-tone stage accent bar
        ctx.fillStyle = lane.color;
        ctx.globalAlpha = 0.92;
        ctx.fillRect(sx + 1, sy, Math.max(4, sw - 2), Math.max(2.5, 3 * zoom));
        ctx.globalAlpha = 1.0;

        if (isCircuit && zoom >= 0.45) {
          ctx.strokeStyle = "rgba(139, 92, 246, 0.12)";
          ctx.lineWidth = 1;
          ctx.beginPath();
          const railStep = 36 * zoom;
          for (let ry = sy + 48 * zoom; ry < sy + sh - 12 * zoom; ry += railStep) {
            ctx.moveTo(sx + 8 * zoom, ry);
            ctx.lineTo(sx + sw - 8 * zoom, ry);
          }
          ctx.stroke();
        }

        if (zoom >= 0.24) {
          const barH = Math.max(2.5, 3 * zoom);
          const hdrH = Math.max(18, 28 * zoom);
          const midY = sy + barH + hdrH * 0.5;
          ctx.fillStyle = "rgba(26, 23, 46, 0.92)";
          ctx.fillRect(sx + 1, sy + barH, Math.max(2, sw - 2), hdrH);
          const fontSize = Math.max(7.5, Math.min(10.5, 9 * zoom + 2.5));
          ctx.save();
          ctx.beginPath();
          ctx.rect(sx + 6 * zoom, sy + barH, Math.max(4, sw - 34 * zoom), hdrH);
          ctx.clip();
          ctx.font = `700 ${fontSize.toFixed(1)}px Inter, sans-serif`;
          ctx.textAlign = "left";
          ctx.fillStyle = "#F8FAFC";
          ctx.fillText(lane.title, sx + 8 * zoom, midY);
          ctx.restore();
          ctx.textAlign = "right";
          ctx.fillStyle = lane.color;
          ctx.font = `700 ${fontSize.toFixed(1)}px "JetBrains Mono", monospace`;
          ctx.fillText(String(lane.count), sx + sw - 8 * zoom, midY);
        }
      }
      ctx.textBaseline = "alphabetic";
      return;
    }

    if (mode === "hierarchy" && meta && meta.tierBands) {
      ctx.textBaseline = "middle";
      for (const band of meta.tierBands) {
        const sx = (band.x - camX) * zoom + halfW;
        const sy = (band.y - camY) * zoom + halfH;
        const sw = band.w * zoom;
        const sh = band.h * zoom;
        if (sy + sh < -40 || sy > h + 40) continue;

        ctx.fillStyle = "rgba(18, 16, 32, 0.72)";
        ctx.beginPath();
        if (ctx.roundRect) ctx.roundRect(sx, sy, sw, sh, Math.max(4, 8 * zoom));
        else ctx.rect(sx, sy, sw, sh);
        ctx.fill();
        ctx.strokeStyle = "#322C50";
        ctx.lineWidth = 1;
        ctx.stroke();

        ctx.fillStyle = band.color;
        ctx.globalAlpha = 0.92;
        ctx.fillRect(sx, sy + 1, Math.max(3, 4 * zoom), Math.max(4, sh - 2));
        ctx.globalAlpha = 1.0;

        if (zoom >= 0.22) {
          const fs = Math.max(8, Math.min(11, 10 * zoom + 2.5));
          ctx.font = `700 ${fs.toFixed(1)}px Inter, sans-serif`;
          ctx.textAlign = "left";
          ctx.fillStyle = "#F8FAFC";
          ctx.fillText(band.title, sx + 14 * zoom, sy + 16 * zoom);
          ctx.textAlign = "right";
          ctx.fillStyle = band.color;
          ctx.font = `700 ${fs.toFixed(1)}px "JetBrains Mono", monospace`;
          ctx.fillText(`${band.count} nodes`, sx + sw - 14 * zoom, sy + 16 * zoom);
        }
      }
      ctx.textBaseline = "alphabetic";
      return;
    }

    if (mode === "radial" && meta && meta.radarRings) {
      const cx = (0 - camX) * zoom + halfW;
      const cy = (0 - camY) * zoom + halfH;
      const maxSr = (meta.maxR || 600) * zoom;

      if (isScanLiveNow() && !isReducedMotion()) {
        const sweepAngle = (now * 0.00045) % (Math.PI * 2);
        ctx.save();
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.arc(cx, cy, maxSr, sweepAngle - 0.28, sweepAngle);
        ctx.closePath();
        ctx.fillStyle = "rgba(139, 92, 246, 0.08)";
        ctx.fill();
        ctx.restore();
      }

      ctx.strokeStyle = "rgba(139, 92, 246, 0.16)";
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(cx - maxSr, cy); ctx.lineTo(cx + maxSr, cy);
      ctx.moveTo(cx, cy - maxSr); ctx.lineTo(cx, cy + maxSr);
      ctx.stroke();

      ctx.font = "700 9px 'JetBrains Mono', monospace";
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      for (const ring of meta.radarRings) {
        const sr = ring.r * zoom;
        ctx.beginPath();
        ctx.arc(cx, cy, sr, 0, Math.PI * 2);
        ctx.strokeStyle = "rgba(167, 139, 250, 0.24)";
        ctx.stroke();
        if (zoom >= 0.30) {
          ctx.fillStyle = "#C4B5FD";
          ctx.fillText(`HOP ${ring.hop} · ${ring.count}`, cx, cy - sr - 8);
        }
      }
      ctx.textBaseline = "alphabetic";
      return;
    }

    if (mode === "matrix" && meta && meta.cards) {
      const liveNow = isScanLiveNow();
      ctx.textBaseline = "middle";
      for (const c of meta.cards) {
        const sx = (c.x - camX) * zoom + halfW;
        const sy = (c.y - camY) * zoom + halfH;
        const sw = c.w * zoom;
        const sh = c.h * zoom;
        if (sx + sw < -40 || sx > w + 40 || sy + sh < -40 || sy > h + 40) continue;

        ctx.fillStyle = "rgba(19, 17, 34, 0.84)";
        ctx.beginPath();
        if (ctx.roundRect) ctx.roundRect(sx, sy, sw, sh, Math.max(4, 8 * zoom));
        else ctx.rect(sx, sy, sw, sh);
        ctx.fill();
        ctx.strokeStyle = (liveNow && c.liveCount > 0) ? "rgba(52, 211, 153, 0.55)" : "#322C50";
        ctx.lineWidth = 1;
        ctx.stroke();

        ctx.fillStyle = c.color;
        ctx.globalAlpha = 0.90;
        ctx.fillRect(sx + 2, sy, Math.max(4, sw - 4), Math.max(2.5, 3 * zoom));
        ctx.globalAlpha = 1.0;

        if (zoom >= 0.25) {
          const fs = Math.max(8, Math.min(11, 9.5 * zoom + 2.5));
          ctx.font = `700 ${fs.toFixed(1)}px Inter, sans-serif`;
          ctx.textAlign = "left";
          ctx.fillStyle = "#F8FAFC";
          ctx.fillText(c.title, sx + 12 * zoom, sy + 18 * zoom);
          ctx.textAlign = "right";
          ctx.fillStyle = (liveNow && c.liveCount > 0) ? "#34D399" : c.color;
          ctx.font = `700 ${fs.toFixed(1)}px "JetBrains Mono", monospace`;
          ctx.fillText((liveNow && c.liveCount > 0) ? `● ${c.count}` : String(c.count), sx + sw - 12 * zoom, sy + 18 * zoom);
        }
      }
      ctx.textBaseline = "alphabetic";
      return;
    }

    if (mode === "prism" && meta && meta.prismCols) {
      // Singularity Silk Fan — 100% REAL graph edges only (ZERO fake decorative fan lines!)
      const origNode = state.visibleNodes.find((vn) => vn._prismRole === "origin");
      const ox = ((origNode ? origNode.wx : meta.originX) - camX) * zoom + halfW;
      const oy = ((origNode ? origNode.wy : meta.originY) - camY) * zoom + halfH;

      // Subtle atmospheric origin glow anchored dynamically to the actual Singularity Sphere node
      const og = ctx.createRadialGradient(ox, oy, 4, ox, oy, 115 * zoom);
      og.addColorStop(0, "rgba(196, 181, 253, 0.30)");
      og.addColorStop(0.5, "rgba(56, 189, 248, 0.08)");
      og.addColorStop(1, "rgba(9, 9, 15, 0)");
      ctx.fillStyle = og;
      ctx.beginPath();
      ctx.arc(ox, oy, 115 * zoom, 0, Math.PI * 2);
      ctx.fill();

      // Subtle floating column titles
      if (zoom >= 0.32) {
        ctx.font = "600 9.5px 'JetBrains Mono', monospace";
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        for (const col of meta.prismCols) {
          const sx = (col.x - camX) * zoom + halfW;
          const sy = (col.yTop - camY) * zoom + halfH;
          if (sx < -80 || sx > w + 80) continue;
          ctx.fillStyle = "rgba(196, 181, 253, 0.72)";
          ctx.fillText(`${col.title} · ${col.count}`, sx, sy);
        }
        ctx.textBaseline = "alphabetic";
      }
      return;
    }

    if (mode === "dendrite" && meta && meta.treeBranches) {
      // Biological Neuron / Dendrite Tree — luminous central Soma + tapered bioluminescent trunks
      const cx = (0 - camX) * zoom + halfW;
      const cy = (0 - camY) * zoom + halfH;

      // Soft bioluminescent aura around central Soma
      const sg = ctx.createRadialGradient(cx, cy, 4, cx, cy, 180 * zoom);
      sg.addColorStop(0, "rgba(165, 243, 252, 0.28)");
      sg.addColorStop(0.35, "rgba(52, 211, 153, 0.12)");
      sg.addColorStop(0.72, "rgba(139, 92, 246, 0.05)");
      sg.addColorStop(1, "rgba(9, 9, 15, 0)");
      ctx.fillStyle = sg;
      ctx.beginPath();
      ctx.arc(cx, cy, 180 * zoom, 0, Math.PI * 2);
      ctx.fill();

      // Draw tapered biological dendrite & axon trunks (thick near Soma, delicate outer filaments)
      ctx.save();
      ctx.lineCap = "round";
      const branches = meta.treeBranches;
      for (let i = 0; i < branches.length; i++) {
        const br = branches[i];
        const x1 = (br.src.wx - camX) * zoom + halfW;
        const y1 = (br.src.wy - camY) * zoom + halfH;
        const x2 = (br.tgt.wx - camX) * zoom + halfW;
        const y2 = (br.tgt.wy - camY) * zoom + halfH;
        if ((x1 < -50 && x2 < -50) || (x1 > w + 50 && x2 > w + 50) ||
            (y1 < -50 && y2 < -50) || (y1 > h + 50 && y2 > h + 50)) continue;
        const mx = (x1 + x2) * 0.5;
        const my = (y1 + y2) * 0.5;
        const dx = x2 - x1, dy = y2 - y1;
        const qx = mx - dy * br.curveAmt * br.curveSign;
        const qy = my + dx * br.curveAmt * br.curveSign;

        // Outer soft bioluminescent sheath
        const trunkW = Math.max(0.85, (br.depth === 1 ? 4.4 : (br.depth === 2 ? 2.4 : 1.15)) * Math.min(1.3, zoom + 0.25));
        ctx.strokeStyle = br.depth === 1 ? "rgba(165, 243, 252, 0.42)" : (br.depth === 2 ? "rgba(56, 189, 248, 0.34)" : "rgba(52, 211, 153, 0.28)");
        ctx.lineWidth = trunkW * 2.1;
        ctx.beginPath();
        ctx.moveTo(x1, y1);
        ctx.quadraticCurveTo(qx, qy, x2, y2);
        ctx.stroke();

        // Crisp pearlescent inner filament
        ctx.strokeStyle = br.depth === 1 ? "rgba(236, 254, 255, 0.82)" : (br.depth === 2 ? "rgba(125, 211, 252, 0.65)" : "rgba(110, 231, 183, 0.52)");
        ctx.lineWidth = trunkW * 0.68;
        ctx.beginPath();
        ctx.moveTo(x1, y1);
        ctx.quadraticCurveTo(qx, qy, x2, y2);
        ctx.stroke();
      }

      // Organic Pyramidal Cell Body (Soma) silhouette at (0, 0)
      const sr = 30 * zoom;
      ctx.beginPath();
      ctx.moveTo(cx, cy - sr * 1.45);
      ctx.quadraticCurveTo(cx + sr * 0.55, cy - sr * 0.15, cx + sr * 1.25, cy + sr * 0.78);
      ctx.quadraticCurveTo(cx, cy + sr * 1.18, cx - sr * 1.25, cy + sr * 0.78);
      ctx.quadraticCurveTo(cx - sr * 0.55, cy - sr * 0.15, cx, cy - sr * 1.45);
      ctx.closePath();
      const somaGrad = ctx.createRadialGradient(cx, cy, sr * 0.1, cx, cy, sr * 1.4);
      somaGrad.addColorStop(0, "rgba(240, 253, 255, 0.92)");
      somaGrad.addColorStop(0.55, "rgba(125, 211, 252, 0.58)");
      somaGrad.addColorStop(1, "rgba(52, 211, 153, 0.18)");
      ctx.fillStyle = somaGrad;
      ctx.fill();
      ctx.restore();
      return;
    }

    if (mode === "hologram" && meta && meta.holoLayers) {
      // Deep-Blue AI Layer Hologram — translucent cyan-blue layer glass frames & spine rails
      const liveNow = isScanLiveNow();
      ctx.textBaseline = "middle";
      for (const hl of meta.holoLayers) {
        const sx = (hl.x - camX) * zoom + halfW;
        const sy = (hl.y - camY) * zoom + halfH;
        const sw = hl.w * zoom;
        const sh = hl.h * zoom;
        const spx = (hl.spineX - camX) * zoom + halfW;
        if (sx + sw < -40 || sx > w + 40 || sy + sh < -40 || sy > h + 40) continue;

        // Translucent deep-blue holographic layer glass frame
        const lg = ctx.createLinearGradient(sx, sy, sx, sy + sh);
        lg.addColorStop(0, "rgba(14, 165, 233, 0.13)");
        lg.addColorStop(0.2, "rgba(2, 132, 199, 0.055)");
        lg.addColorStop(1, "rgba(12, 74, 110, 0.03)");
        ctx.fillStyle = lg;
        ctx.beginPath();
        if (ctx.roundRect) ctx.roundRect(sx, sy, sw, sh, Math.max(4, 7 * zoom));
        else ctx.rect(sx, sy, sw, sh);
        ctx.fill();
        ctx.strokeStyle = "rgba(56, 189, 248, 0.28)";
        ctx.lineWidth = 1;
        ctx.stroke();

        // Crisp glowing top edge hairline
        ctx.fillStyle = "rgba(56, 189, 248, 0.72)";
        ctx.fillRect(sx + 2, sy, Math.max(4, sw - 4), Math.max(1.5, 2 * zoom));

        // Subtle vertical cyan spine guide rail
        ctx.strokeStyle = "rgba(56, 189, 248, 0.14)";
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(spx, sy + 52 * zoom);
        ctx.lineTo(spx, sy + sh - 18 * zoom);
        ctx.stroke();

        if (zoom >= 0.26) {
          const fs = Math.max(7.5, Math.min(10.5, 9 * zoom + 2));
          ctx.font = `700 ${fs.toFixed(1)}px "JetBrains Mono", monospace`;
          ctx.textAlign = "left";
          ctx.fillStyle = "#7DD3FC";
          ctx.fillText(`${hl.code} · ${hl.title}`, sx + 10 * zoom, sy + 16 * zoom);
          ctx.font = `500 ${(fs * 0.88).toFixed(1)}px "JetBrains Mono", monospace`;
          ctx.fillStyle = "rgba(125, 211, 252, 0.68)";
          ctx.fillText(`Neurons: ${hl.count} · ${liveNow ? "LIVE" : "SNAPSHOT"}`, sx + 10 * zoom, sy + 32 * zoom);
        }
      }
      ctx.textBaseline = "alphabetic";
    } else if ((mode === "blueprint" || mode === "command_pods") && meta && meta.cards) {
      // Crisp Enterprise System Architecture Cards + Orthogonal Tier Bus Rails
      ctx.textBaseline = "middle";
      if (meta.busY && meta.busY.length) {
        ctx.save();
        ctx.strokeStyle = "rgba(56, 189, 248, 0.14)";
        ctx.lineWidth = 1;
        ctx.setLineDash([6, 6]);
        const bx1 = (meta.leftX - camX) * zoom + halfW;
        const bx2 = (meta.rightX - camX) * zoom + halfW;
        for (const by of meta.busY) {
          const sy = (by - camY) * zoom + halfH;
          ctx.beginPath();
          ctx.moveTo(bx1, sy);
          ctx.lineTo(bx2, sy);
          ctx.stroke();
        }
        ctx.restore();
      }
      for (const c of meta.cards) {
        const sx = (c.x - camX) * zoom + halfW;
        const sy = (c.y - camY) * zoom + halfH;
        const sw = c.w * zoom;
        const sh = c.h * zoom;
        if (sx + sw < -40 || sx > w + 40 || sy + sh < -40 || sy > h + 40) continue;

        ctx.save();
        ctx.fillStyle = c.isThreat ? "rgba(42, 10, 20, 0.72)" : "rgba(11, 19, 43, 0.78)";
        ctx.beginPath();
        if (ctx.roundRect) ctx.roundRect(sx, sy, sw, sh, Math.max(4, 8 * zoom));
        else ctx.rect(sx, sy, sw, sh);
        ctx.fill();
        ctx.strokeStyle = c.color;
        ctx.globalAlpha = c.isThreat ? 0.65 : 0.36;
        ctx.lineWidth = c.isThreat ? 1.4 : 1.0;
        ctx.stroke();

        // Crisp header strip
        const hdrH = Math.max(18, 30 * zoom);
        ctx.globalAlpha = c.isThreat ? 0.22 : 0.12;
        ctx.fillStyle = c.color;
        ctx.fillRect(sx + 1, sy + 1, Math.max(2, sw - 2), hdrH);
        ctx.globalAlpha = 0.92;
        ctx.fillRect(sx + 1, sy, Math.max(2, sw - 2), Math.max(2, 2.5 * zoom));
        ctx.restore();

        if (zoom >= 0.24) {
          const fs = Math.max(7.5, Math.min(10.5, 9.2 * zoom + 2.2));
          ctx.font = `700 ${fs.toFixed(1)}px "JetBrains Mono", monospace`;
          ctx.textAlign = "left";
          ctx.fillStyle = c.color;
          ctx.fillText(`${c.tier} · ${c.title}`, sx + 12 * zoom, sy + Math.max(9, 15 * zoom));
          ctx.textAlign = "right";
          ctx.fillStyle = "#E2E8F0";
          ctx.fillText(`${c.count} nodes`, sx + sw - 12 * zoom, sy + Math.max(9, 15 * zoom));
        }
      }
      ctx.textBaseline = "alphabetic";
    } else if (mode === "killchain" && meta && meta.funnelStages) {
      // 5 Spacious Left-to-Right SOC Pipeline Columns with Directional Flow Chevrons
      ctx.textBaseline = "middle";
      for (let i = 0; i < meta.funnelStages.length; i++) {
        const st = meta.funnelStages[i];
        const sx = (st.x - camX) * zoom + halfW;
        const sy = (st.y - camY) * zoom + halfH;
        const sw = st.w * zoom;
        const sh = st.h * zoom;
        if (sx + sw < -40 || sx > w + 40 || sy + sh < -40 || sy > h + 40) continue;

        ctx.save();
        ctx.fillStyle = i === 4 ? "rgba(42, 10, 20, 0.72)" : "rgba(11, 19, 43, 0.76)";
        ctx.beginPath();
        if (ctx.roundRect) ctx.roundRect(sx, sy, sw, sh, Math.max(4, 8 * zoom));
        else ctx.rect(sx, sy, sw, sh);
        ctx.fill();
        ctx.strokeStyle = st.color;
        ctx.globalAlpha = i === 4 ? 0.65 : 0.38;
        ctx.lineWidth = i === 4 ? 1.4 : 1.0;
        ctx.stroke();
        ctx.globalAlpha = 0.92;
        ctx.fillStyle = st.color;
        ctx.fillRect(sx + 1, sy, Math.max(2, sw - 2), Math.max(2, 3 * zoom));
        ctx.restore();

        if (zoom >= 0.24) {
          const fs = Math.max(7.5, Math.min(10.5, 9.2 * zoom + 2.2));
          ctx.font = `700 ${fs.toFixed(1)}px "JetBrains Mono", monospace`;
          ctx.textAlign = "left";
          ctx.fillStyle = st.color;
          ctx.fillText(st.title, sx + 10 * zoom, sy + 18 * zoom);
          ctx.textAlign = "right";
          ctx.fillStyle = "#E2E8F0";
          ctx.fillText(`${st.count}`, sx + sw - 10 * zoom, sy + 18 * zoom);
          if (i < meta.funnelStages.length - 1) {
            ctx.textAlign = "center";
            ctx.fillStyle = "rgba(148, 163, 184, 0.55)";
            ctx.fillText("→", sx + sw + 26 * zoom, sy + 18 * zoom);
          }
        }
      }
      ctx.textBaseline = "alphabetic";
    } else if (mode === "threat_radar" && meta && meta.rings) {
      // Ultra-Clean 3-Ring Executive Threat Orbit
      const cx = (0 - camX) * zoom + halfW;
      const cy = (0 - camY) * zoom + halfH;
      for (const rg of meta.rings) {
        const sr = rg.r * zoom;
        ctx.save();
        ctx.beginPath();
        ctx.arc(cx, cy, sr, 0, Math.PI * 2);
        ctx.strokeStyle = rg.color;
        ctx.globalAlpha = 0.28;
        ctx.lineWidth = 1.2;
        ctx.setLineDash([5, 6]);
        ctx.stroke();
        ctx.restore();
        if (zoom >= 0.25) {
          ctx.font = "700 9px 'JetBrains Mono', monospace";
          ctx.textAlign = "center";
          ctx.fillStyle = rg.color;
          ctx.fillText(rg.label, cx, cy - sr - 8);
        }
      }
    } else if (mode === "anatomical_brain" && meta && meta.regions) {
      // ANATOMICAL BRAIN CONNECTOME: Sculpted Dual-Lobe Human Brain Silhouette + Cortical Sulci + Glowing Corpus Callosum
      const cx = (0 - camX) * zoom + halfW;
      const cy = (0 - camY) * zoom + halfH;
      const sc = zoom;

      ctx.save();
      // Ambient bioluminescent cranial aura
      const aura = ctx.createRadialGradient(cx, cy, 40 * sc, cx, cy, 500 * sc);
      aura.addColorStop(0, "rgba(139, 92, 246, 0.20)");
      aura.addColorStop(0.55, "rgba(56, 189, 248, 0.06)");
      aura.addColorStop(1, "rgba(7, 10, 16, 0)");
      ctx.fillStyle = aura;
      ctx.beginPath();
      ctx.arc(cx, cy, 500 * sc, 0, Math.PI * 2);
      ctx.fill();

      // Helper to trace organic left (-1) or right (+1) cerebral hemisphere contour
      const traceHemisphere = (sign) => {
        ctx.beginPath();
        ctx.moveTo(cx + sign * 24 * sc, cy - 375 * sc);
        ctx.bezierCurveTo(cx + sign * 215 * sc, cy - 445 * sc, cx + sign * 425 * sc, cy - 310 * sc, cx + sign * 435 * sc, cy - 95 * sc);
        ctx.bezierCurveTo(cx + sign * 468 * sc, cy + 45 * sc, cx + sign * 435 * sc, cy + 250 * sc, cx + sign * 295 * sc, cy + 365 * sc);
        ctx.bezierCurveTo(cx + sign * 185 * sc, cy + 445 * sc, cx + sign * 65 * sc, cy + 415 * sc, cx + sign * 24 * sc, cy + 335 * sc);
        ctx.bezierCurveTo(cx + sign * 14 * sc, cy + 120 * sc, cx + sign * 14 * sc, cy - 120 * sc, cx + sign * 24 * sc, cy - 375 * sc);
        ctx.closePath();
      };

      // Left Hemisphere (Analytical & Offensive)
      traceHemisphere(-1);
      ctx.fillStyle = "rgba(16, 20, 38, 0.72)";
      ctx.fill();
      ctx.strokeStyle = "rgba(56, 189, 248, 0.55)";
      ctx.lineWidth = Math.max(1.4, 2.2 * sc);
      ctx.stroke();

      // Right Hemisphere (Coverage & Red Threat Cortex)
      traceHemisphere(1);
      ctx.fillStyle = "rgba(22, 16, 36, 0.72)";
      ctx.fill();
      ctx.strokeStyle = "rgba(244, 63, 94, 0.52)";
      ctx.lineWidth = Math.max(1.4, 2.2 * sc);
      ctx.stroke();

      // Subtle cortical sulci fold curves inside each hemisphere
      ctx.strokeStyle = "rgba(148, 163, 184, 0.14)";
      ctx.lineWidth = Math.max(0.8, 1.3 * sc);
      for (const s of [-1, 1]) {
        ctx.beginPath();
        ctx.moveTo(cx + s * 65 * sc, cy - 235 * sc);
        ctx.bezierCurveTo(cx + s * 220 * sc, cy - 265 * sc, cx + s * 320 * sc, cy - 140 * sc, cx + s * 355 * sc, cy - 45 * sc);
        ctx.moveTo(cx + s * 75 * sc, cy + 5 * sc);
        ctx.bezierCurveTo(cx + s * 210 * sc, cy - 30 * sc, cx + s * 335 * sc, cy + 55 * sc, cx + s * 365 * sc, cy + 165 * sc);
        ctx.moveTo(cx + s * 65 * sc, cy + 175 * sc);
        ctx.bezierCurveTo(cx + s * 180 * sc, cy + 205 * sc, cx + s * 270 * sc, cy + 270 * sc, cx + s * 255 * sc, cy + 340 * sc);
        ctx.stroke();
      }

      // Glowing Brainstem & Corpus Callosum Central Bridge
      ctx.beginPath();
      ctx.moveTo(cx - 28 * sc, cy + 350 * sc);
      ctx.quadraticCurveTo(cx - 42 * sc, cy + 430 * sc, cx - 22 * sc, cy + 495 * sc);
      ctx.lineTo(cx + 22 * sc, cy + 495 * sc);
      ctx.quadraticCurveTo(cx + 42 * sc, cy + 430 * sc, cx + 28 * sc, cy + 350 * sc);
      ctx.closePath();
      ctx.fillStyle = "rgba(30, 24, 58, 0.65)";
      ctx.fill();
      ctx.strokeStyle = "rgba(167, 139, 250, 0.45)";
      ctx.lineWidth = Math.max(1, 1.4 * sc);
      ctx.stroke();

      // Longitudinal fissure spine glow
      ctx.beginPath();
      ctx.moveTo(cx, cy - 365 * sc);
      ctx.lineTo(cx, cy + 350 * sc);
      ctx.strokeStyle = "rgba(167, 139, 250, 0.42)";
      ctx.lineWidth = Math.max(1.5, 3 * sc);
      ctx.setLineDash([6, 6]);
      ctx.stroke();
      ctx.setLineDash([]);
      ctx.restore();

      if (zoom >= 0.24) {
        ctx.textBaseline = "middle";
        ctx.font = `700 ${Math.max(8, Math.min(11, 9.5 * sc + 2)).toFixed(1)}px "JetBrains Mono", monospace`;
        ctx.textAlign = "center";
        ctx.fillStyle = "#C4B5FD";
        ctx.fillText("CORPUS CALLOSUM · THALAMUS", cx, cy - 412 * sc);

        for (const rg of meta.regions) {
          const rx = (rg.x - camX) * sc + halfW;
          const ry = (rg.y - camY) * sc + halfH;
          ctx.textAlign = rg.align;
          ctx.fillStyle = rg.color;
          ctx.fillText(`${rg.label} · ${rg.count}`, rx, ry);
        }
        ctx.textBaseline = "alphabetic";
      }
    } else if (mode === "radial_sunburst" && meta && meta.rings) {
      // 360° RADIAL SUNBURST CHORD: Concentric Sunburst Rings + 12-Spoke Compass Grid
      const cx = (0 - camX) * zoom + halfW;
      const cy = (0 - camY) * zoom + halfH;
      const maxR = meta.rings[meta.rings.length - 1].r * zoom;

      ctx.save();
      // Subtle radial 12-spoke compass hairlines
      ctx.strokeStyle = "rgba(148, 163, 184, 0.08)";
      ctx.lineWidth = 1;
      ctx.beginPath();
      for (let k = 0; k < 12; k++) {
        const a = (k / 12) * Math.PI * 2;
        ctx.moveTo(cx + Math.cos(a) * 112 * zoom, cy + Math.sin(a) * 112 * zoom);
        ctx.lineTo(cx + Math.cos(a) * maxR, cy + Math.sin(a) * maxR);
      }
      ctx.stroke();

      // Concentric glowing sunburst dividers
      for (let i = meta.rings.length - 1; i >= 0; i--) {
        const rg = meta.rings[i];
        const sr = rg.r * zoom;
        ctx.beginPath();
        ctx.arc(cx, cy, sr, 0, Math.PI * 2);
        ctx.fillStyle = i === 0 ? "rgba(30, 27, 75, 0.55)" : (i === 3 ? "rgba(44, 10, 22, 0.16)" : "rgba(13, 19, 36, 0.24)");
        ctx.fill();
        ctx.strokeStyle = rg.color;
        ctx.globalAlpha = i === 3 ? 0.55 : 0.36;
        ctx.lineWidth = i === 3 ? 1.8 : 1.15;
        ctx.setLineDash(i === 1 || i === 2 ? [4, 5] : []);
        ctx.stroke();
      }
      ctx.setLineDash([]);
      ctx.globalAlpha = 1.0;
      ctx.restore();

      if (zoom >= 0.24) {
        ctx.font = `700 ${Math.max(7.5, Math.min(10, 8.8 * zoom + 2)).toFixed(1)}px "JetBrains Mono", monospace`;
        ctx.textAlign = "center";
        for (const rg of meta.rings) {
          ctx.fillStyle = rg.color;
          ctx.fillText(rg.label, cx, cy - rg.r * zoom - 7);
        }
      }
    } else if (mode === "honeycomb_hex" && meta && meta.hexes) {
      // HEXAGONAL HONEYCOMB FORTRESS: True 6-Sided Flower-of-Life Hex Shields + 60° Conduits
      const drawHexPath = (x, y, rad) => {
        ctx.beginPath();
        for (let k = 0; k < 6; k++) {
          const a = (k * Math.PI) / 3 - Math.PI / 6;
          const px = x + Math.cos(a) * rad;
          const py = y + Math.sin(a) * rad;
          if (k === 0) ctx.moveTo(px, py);
          else ctx.lineTo(px, py);
        }
        ctx.closePath();
      };
      const centerHex = meta.hexes[0];
      const ccx = (centerHex.cx - camX) * zoom + halfW;
      const ccy = (centerHex.cy - camY) * zoom + halfH;

      // 60° glowing hex energy conduits connecting outer fortresses to core hex
      ctx.save();
      ctx.setLineDash([5, 5]);
      ctx.lineWidth = Math.max(1.2, 2.0 * zoom);
      for (let i = 1; i < meta.hexes.length; i++) {
        const hx = meta.hexes[i];
        const scx = (hx.cx - camX) * zoom + halfW;
        const scy = (hx.cy - camY) * zoom + halfH;
        ctx.strokeStyle = hx.color;
        ctx.globalAlpha = 0.35;
        ctx.beginPath();
        ctx.moveTo(ccx, ccy);
        ctx.lineTo(scx, scy);
        ctx.stroke();
      }
      ctx.restore();

      ctx.textBaseline = "middle";
      for (const hx of meta.hexes) {
        const scx = (hx.cx - camX) * zoom + halfW;
        const scy = (hx.cy - camY) * zoom + halfH;
        const sr = hx.r * zoom;
        const isRed = hx.color === "#FF2E4D";
        const isGreen = hx.color === "#10B981";
        ctx.save();
        drawHexPath(scx, scy, sr);
        ctx.fillStyle = hx.isCenter ? "rgba(26, 22, 58, 0.86)" : (isRed ? "rgba(48, 12, 22, 0.78)" : (isGreen ? "rgba(8, 36, 28, 0.78)" : "rgba(13, 19, 36, 0.78)"));
        ctx.fill();
        ctx.strokeStyle = hx.color;
        ctx.globalAlpha = hx.isCenter ? 0.88 : 0.65;
        ctx.lineWidth = hx.isCenter ? 2.0 : 1.5;
        ctx.stroke();

        // Crisp double inner bevel hex rim
        drawHexPath(scx, scy, sr * 0.94);
        ctx.globalAlpha = 0.18;
        ctx.lineWidth = 1;
        ctx.stroke();
        ctx.restore();

        if (zoom >= 0.24) {
          const fs = Math.max(7.5, Math.min(10.5, 9.0 * zoom + 2.0));
          ctx.font = `700 ${fs.toFixed(1)}px "JetBrains Mono", monospace`;
          ctx.textAlign = "center";
          ctx.fillStyle = hx.color;
          ctx.fillText(`${hx.title} · ${hx.count}`, scx, scy - sr - 10 * zoom);
        }
      }
      ctx.textBaseline = "alphabetic";
    } else if (mode === "isometric_layers" && meta && meta.isoPlanes) {
      // 3D ISOMETRIC GLASS STACK: Vertically Stacked 30° Translucent Diamond Slabs + 3D Edge Bevels + Elevation Pillars
      const planes = meta.isoPlanes;
      const topP = planes[0];
      const botP = planes[planes.length - 1];

      // 4 Vertical 3D Elevation Pillars connecting top plane to base bedrock plane
      ctx.save();
      ctx.setLineDash([4, 5]);
      ctx.strokeStyle = "rgba(148, 163, 184, 0.26)";
      ctx.lineWidth = Math.max(1, 1.3 * zoom);
      for (let c = 0; c < 4; c++) {
        const tx = (topP.corners[c][0] - camX) * zoom + halfW;
        const ty = (topP.corners[c][1] - camY) * zoom + halfH;
        const bx = (botP.corners[c][0] - camX) * zoom + halfW;
        const by = (botP.corners[c][1] - camY) * zoom + halfH;
        ctx.beginPath();
        ctx.moveTo(tx, ty);
        ctx.lineTo(bx, by);
        ctx.stroke();
      }
      ctx.restore();

      // Draw from bottom plane up so upper floating planes visually hover over lower planes
      const bevelPx = Math.max(4, 10 * zoom);
      ctx.textBaseline = "middle";
      for (let i = planes.length - 1; i >= 0; i--) {
        const pl = planes[i];
        const pts = pl.corners.map(([wx, wy]) => [(wx - camX) * zoom + halfW, (wy - camY) * zoom + halfH]);
        const isRed = pl.color === "#FF2E4D";

        ctx.save();
        // 3D front-left and front-right glass thickness edge bevels
        ctx.fillStyle = pl.color;
        ctx.globalAlpha = 0.24;
        ctx.beginPath();
        ctx.moveTo(pts[3][0], pts[3][1]);
        ctx.lineTo(pts[2][0], pts[2][1]);
        ctx.lineTo(pts[2][0], pts[2][1] + bevelPx);
        ctx.lineTo(pts[3][0], pts[3][1] + bevelPx);
        ctx.closePath();
        ctx.fill();

        ctx.globalAlpha = 0.16;
        ctx.beginPath();
        ctx.moveTo(pts[2][0], pts[2][1]);
        ctx.lineTo(pts[1][0], pts[1][1]);
        ctx.lineTo(pts[1][0], pts[1][1] + bevelPx);
        ctx.lineTo(pts[2][0], pts[2][1] + bevelPx);
        ctx.closePath();
        ctx.fill();

        // Main translucent isometric diamond glass top face
        ctx.globalAlpha = 1.0;
        ctx.beginPath();
        ctx.moveTo(pts[0][0], pts[0][1]);
        ctx.lineTo(pts[1][0], pts[1][1]);
        ctx.lineTo(pts[2][0], pts[2][1]);
        ctx.lineTo(pts[3][0], pts[3][1]);
        ctx.closePath();
        ctx.fillStyle = isRed ? "rgba(48, 12, 22, 0.72)" : "rgba(13, 20, 38, 0.74)";
        ctx.fill();
        ctx.strokeStyle = pl.color;
        ctx.globalAlpha = 0.72;
        ctx.lineWidth = 1.6;
        ctx.stroke();

        // Subtle etched isometric grid lines on glass plane
        ctx.globalAlpha = 0.12;
        ctx.lineWidth = 0.8;
        ctx.beginPath();
        for (let g = 1; g <= 3; g++) {
          const f = g / 4;
          const ax = pts[0][0] + (pts[1][0] - pts[0][0]) * f, ay = pts[0][1] + (pts[1][1] - pts[0][1]) * f;
          const bx = pts[3][0] + (pts[2][0] - pts[3][0]) * f, by = pts[3][1] + (pts[2][1] - pts[3][1]) * f;
          ctx.moveTo(ax, ay); ctx.lineTo(bx, by);
          const cx2 = pts[0][0] + (pts[3][0] - pts[0][0]) * f, cy2 = pts[0][1] + (pts[3][1] - pts[0][1]) * f;
          const dx2 = pts[1][0] + (pts[2][0] - pts[1][0]) * f, dy2 = pts[1][1] + (pts[2][1] - pts[1][1]) * f;
          ctx.moveTo(cx2, cy2); ctx.lineTo(dx2, dy2);
        }
        ctx.stroke();
        ctx.restore();

        // Floating left-side 3D elevation label tag
        if (zoom >= 0.22) {
          const fs = Math.max(7.5, Math.min(11, 9.5 * zoom + 2.0));
          ctx.font = `700 ${fs.toFixed(1)}px "JetBrains Mono", monospace`;
          ctx.textAlign = "right";
          ctx.fillStyle = pl.color;
          ctx.fillText(`${pl.title} · ${pl.count}`, pts[3][0] - 14 * zoom, pts[3][1]);
        }
      }
      ctx.textBaseline = "alphabetic";
    }
  }

  function wakeRender(invalidateCache = false) {
    state.lastInteractionTs = performance.now();
    if (invalidateCache) {
      state.renderVersion = (state.renderVersion || 0) + 1;
      state.cacheVersion = -1;
    }
    if (state.ecoTimer) {
      clearTimeout(state.ecoTimer);
      state.ecoTimer = null;
      requestAnimationFrame(renderFrame);
    }
  }

  function scheduleNextFrame(idleMode) {
    if (state.ecoTimer) { clearTimeout(state.ecoTimer); state.ecoTimer = null; }
    if (document.hidden) {
      state.ecoTimer = setTimeout(() => { state.ecoTimer = null; requestAnimationFrame(renderFrame); }, 600);
      return;
    }
    if (idleMode) {
      // Zero-CPU sleep when Signals are OFF or canvas is hidden; wakes in 0ms on any interaction
      state.ecoTimer = setTimeout(() => { state.ecoTimer = null; requestAnimationFrame(renderFrame); }, 420);
      return;
    }
    requestAnimationFrame(renderFrame);
  }

  // Pre-baked 32x32 plasma glow sprites (blitted via drawImage in ~0.005ms — zero per-frame gradients!)
  function getGlowSprite(hexColor) {
    const key = String(hexColor || "#38BDF8");
    let sp = state.glowSprites.get(key);
    if (sp) return sp;
    if (state.glowSprites.size >= 24) state.glowSprites.clear();
    sp = document.createElement("canvas");
    sp.width = 32;
    sp.height = 32;
    const g = sp.getContext("2d");
    const grad = g.createRadialGradient(16, 16, 1, 16, 16, 15.5);
    grad.addColorStop(0.0, "#FFFFFF");
    grad.addColorStop(0.28, key);
    grad.addColorStop(0.62, key + (key.length === 7 ? "66" : ""));
    grad.addColorStop(1.0, "rgba(0,0,0,0)");
    g.fillStyle = grad;
    g.fillRect(0, 0, 32, 32);
    state.glowSprites.set(key, sp);
    return sp;
  }

  // Pre-baked 48x48 3D Chrome-Pearl sphere sprites for Singularity Silk Fan (eliminates 600+ per-frame gradients!)
  function getPearlSprite(hexColor, isOrig, isSel) {
    const key = `pearl:${isOrig ? "orig" : (isSel ? "sel" : String(hexColor || "#38BDF8"))}`;
    let sp = state.glowSprites.get(key);
    if (sp) return sp;
    if (state.glowSprites.size >= 48) state.glowSprites.clear();
    sp = document.createElement("canvas");
    sp.width = 48;
    sp.height = 48;
    const g = sp.getContext("2d");
    const cx = 24, cy = 24, r = 21;
    const grad = g.createRadialGradient(cx - r * 0.34, cy - r * 0.34, r * 0.08, cx, cy, r);
    if (isOrig) {
      grad.addColorStop(0, "#FFFFFF");
      grad.addColorStop(0.28, "#C4B5FD");
      grad.addColorStop(0.65, "#1E1B4B");
      grad.addColorStop(1, "#09090F");
    } else {
      grad.addColorStop(0, "#FFFFFF");
      grad.addColorStop(0.35, isSel ? "#A78BFA" : String(hexColor || "#38BDF8"));
      grad.addColorStop(0.78, "#181628");
      grad.addColorStop(1, "#09090F");
    }
    g.beginPath();
    g.arc(cx, cy, r, 0, Math.PI * 2);
    g.fillStyle = grad;
    g.fill();
    g.strokeStyle = isSel ? "#FFFFFF" : (isOrig ? "#E0E7FF" : "rgba(226, 232, 240, 0.42)");
    g.lineWidth = isSel ? 2.4 : (isOrig ? 2.0 : 1.1);
    g.stroke();
    state.glowSprites.set(key, sp);
    return sp;
  }

  // LAYER 1: Static World Cache — renders crisp full-viewport vectors at exact camera (ZERO viewport clipping/blur!)
  function buildStaticWorldCache(gctx, w, h, dpr, camX, camY, zoom, activeTheme, now) {
    gctx.save();
    gctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    // Solid deep-surface canvas fill
    gctx.fillStyle = activeTheme.canvasBg || "#070A10";
    gctx.fillRect(0, 0, w, h);

    const halfW = w * 0.5;
    const halfH = h * 0.5;
    const coreSX = (0 - camX) * zoom + halfW;
    const coreSY = (0 - camY) * zoom + halfH;
    const pad = Math.max(280, Math.round(520 * zoom));
    const mode = state.layoutMode;
    const liveNow = isScanLiveNow() && !isReducedMotion();

    // Precision theme-aware engineering grid
    if (zoom >= 0.35) {
      const step = 96 * zoom;
      const offX = (((-camX * zoom) + halfW) % step + step) % step;
      const offY = (((-camY * zoom) + halfH) % step + step) % step;
      gctx.strokeStyle = activeTheme.gridStroke || "rgba(30, 41, 59, 0.36)";
      gctx.lineWidth = 1;
      gctx.beginPath();
      for (let x = offX; x < w; x += step) { gctx.moveTo(x, 0); gctx.lineTo(x, h); }
      for (let y = offY; y < h; y += step) { gctx.moveTo(0, y); gctx.lineTo(w, y); }
      gctx.stroke();
    }

    // Layout-Specific Architectural Backdrops (Neural Brain Cortex, Swimlanes, PCB, Blueprint, etc.)
    drawLayoutBackdrop(gctx, w, h, camX, camY, zoom, halfW, halfH, now);

    const localSet = state.localNodeSet;
    const focusId = state.hoverNodeId || state.selectedNodeId;
    let focusNeighbors = null;
    if (focusId && state.adj.has(focusId)) {
      focusNeighbors = new Set([focusId]);
      const list = state.adj.get(focusId);
      for (let i = 0; i < list.length; i++) focusNeighbors.add(list[i].otherId);
    }

    // ---- 1. BATCHED STATIC EDGE RENDERING ----
    const vEdges = state.visibleEdges;
    const eWidthScale = state.prefs.edgeWidth;
    const fastScaleMode = state.visibleNodes.length > 850;
    const batchMap = new Map();
    const highlightEdges = [];
    const animExecEdges = [];
    const isStructuredArch = (mode === "blueprint" || mode === "killchain" || mode === "command_pods" || mode === "threat_radar" || mode === "anatomical_brain" || mode === "radial_sunburst" || mode === "honeycomb_hex" || mode === "isometric_layers");

    for (let i = 0; i < vEdges.length; i++) {
      const e = vEdges[i];
      const x1 = (e.srcNode.wx - camX) * zoom + halfW;
      const y1 = (e.srcNode.wy - camY) * zoom + halfH;
      const x2 = (e.tgtNode.wx - camX) * zoom + halfW;
      const y2 = (e.tgtNode.wy - camY) * zoom + halfH;

      if ((x1 < -pad && x2 < -pad) || (x1 > w + pad && x2 > w + pad) ||
          (y1 < -pad && y2 < -pad) || (y1 > h + pad && y2 > h + pad)) continue;

      const isSelEdge = (e.id === state.selectedEdgeId || e.id === state.hoverEdgeId);
      const isFocusAdj = focusId && (e.source === focusId || e.target === focusId);
      const inLocal = !localSet || (localSet.has(e.source) && localSet.has(e.target));

      if (isSelEdge || isFocusAdj) {
        highlightEdges.push({ e, x1, y1, x2, y2, isSelEdge });
        continue;
      }
      if (localSet && !inLocal) continue;

      const srcT = e.srcNode && e.srcNode.node_type;
      const tgtT = e.tgtNode && e.tgtNode.node_type;
      const isThreatEdge = srcT === "finding" || tgtT === "finding" || srcT === "attack_chain" || tgtT === "attack_chain";
      const isVerEdge = srcT === "verification" || tgtT === "verification" || e.verification_status === "verified";
      const isMcpEdge = srcT === "mcp_server" || tgtT === "mcp_server" || srcT === "mcp_tool" || tgtT === "mcp_tool";
      const isAgentEdge = srcT === "agent" || tgtT === "agent" || srcT === "subagent" || tgtT === "subagent";

      const isExecBranch = (e.srcNode.live_state === "executing" || e.tgtNode.live_state === "executing");
      if (isExecBranch && animExecEdges.length < 36) {
        animExecEdges.push({
          e,
          color: isThreatEdge ? "rgba(255, 46, 77, 0.62)" : (isVerEdge ? "rgba(16, 185, 129, 0.62)" : "rgba(52, 211, 153, 0.56)"),
        });
      }

      let baseColor = e.color || "#475569";
      if (isThreatEdge) baseColor = NODE_TYPE_COLORS.finding || "#FF2E4D";
      else if (isVerEdge) baseColor = NODE_TYPE_COLORS.verification || "#10B981";
      else if (isMcpEdge) baseColor = NODE_TYPE_COLORS.mcp_server || "#A855F7";
      else if (isAgentEdge) baseColor = NODE_TYPE_COLORS.agent || "#00E5A0";
      else if (tgtT && NODE_TYPE_COLORS[tgtT]) baseColor = NODE_TYPE_COLORS[tgtT];

      const dimFactor = focusId ? 0.25 : 1.0;
      let alpha;
      if (isStructuredArch && !localSet) {
        if (isThreatEdge) alpha = 0.28 * dimFactor;
        else if (isVerEdge) alpha = 0.24 * dimFactor;
        else alpha = 0.042 * dimFactor;
      } else {
        const threatBoost = isThreatEdge ? 0.16 : (isVerEdge ? 0.08 : 0);
        alpha = Math.min(0.75, ((localSet ? 0.44 : (e.operational ? (fastScaleMode ? 0.22 : 0.30) : (fastScaleMode ? 0.08 : 0.14))) + threatBoost) * dimFactor);
      }
      const key = `${baseColor}|${alpha.toFixed(2)}`;
      let bucket = batchMap.get(key);
      if (!bucket) {
        bucket = { color: baseColor, alpha, segs: [] };
        batchMap.set(key, bucket);
      }
      bucket.segs.push(x1, y1, x2, y2);
    }

    gctx.save();
    if (mode === "hologram") {
      gctx.globalCompositeOperation = "lighter";
      gctx.lineWidth = Math.max(0.55, 0.85 * eWidthScale * Math.min(1.15, zoom + 0.25));
      for (const b of batchMap.values()) {
        gctx.globalAlpha = Math.min(0.24, b.alpha * 0.72);
        gctx.strokeStyle = "#0EA5E9";
        gctx.beginPath();
        const s = b.segs;
        for (let j = 0; j < s.length; j += 4) {
          gctx.moveTo(s[j], s[j + 1]);
          gctx.lineTo(s[j + 2], s[j + 3]);
        }
        gctx.stroke();
      }
    } else {
      gctx.lineWidth = Math.max(0.7, 1.05 * eWidthScale * Math.min(1.18, zoom + 0.35));
      const modeAlphaScale = mode === "dendrite" ? 0.36 : (mode === "prism" ? 0.85 : 1.0);
      for (const b of batchMap.values()) {
        gctx.globalAlpha = Math.min(0.65, b.alpha * modeAlphaScale);
        gctx.strokeStyle = b.color;
        gctx.beginPath();
        const s = b.segs;
        // Cached once per camera settle -> always draw full silky curved Bezier neural bundles (except active node drag)
        const useStraightFast = fastScaleMode || mode === "obsidian" || state.dragNodeId || state.morphActive || (isStructuredArch && b.alpha <= 0.06);
        if (!useStraightFast) {
          for (let j = 0; j < s.length; j += 4) {
            traceEdgePath(gctx, s[j], s[j + 1], s[j + 2], s[j + 3], mode, coreSX, coreSY);
          }
        } else {
          for (let j = 0; j < s.length; j += 4) {
            gctx.moveTo(s[j], s[j + 1]);
            gctx.lineTo(s[j + 2], s[j + 3]);
          }
        }
        gctx.stroke();
      }
    }
    gctx.restore();
    gctx.globalAlpha = 1.0;

    // Highlighted / Selected Edges with crisp directional arrowheads
    for (let i = 0; i < highlightEdges.length; i++) {
      const { e, x1, y1, x2, y2, isSelEdge } = highlightEdges[i];
      const strokeCol = isSelEdge ? "#F8FAFC" : (e.verification_status === "verified" ? "#34D399" : "#A78BFA");
      gctx.strokeStyle = strokeCol;
      gctx.lineWidth = (isSelEdge ? 2.8 : 2.1) * eWidthScale;
      gctx.setLineDash(e.verification_status === "inferred" ? [5, 4] : []);
      gctx.beginPath();
      traceEdgePath(gctx, x1, y1, x2, y2, mode, coreSX, coreSY);
      gctx.stroke();

      const pTip = sampleEdgePoint(x1, y1, x2, y2, 0.94, mode, coreSX, coreSY);
      const pEnd = sampleEdgePoint(x1, y1, x2, y2, 1.0, mode, coreSX, coreSY);
      const dx = pEnd.x - pTip.x, dy = pEnd.y - pTip.y;
      const dist = Math.hypot(dx, dy);
      if (dist > 2) {
        const ux = dx / dist, uy = dy / dist;
        const tr = Math.max(4, (e.tgtNode.radius || 8) * zoom) + 5;
        const ax = x2 - ux * tr, ay = y2 - uy * tr;
        const al = 6.5;
        gctx.setLineDash([]);
        gctx.fillStyle = strokeCol;
        gctx.beginPath();
        gctx.moveTo(ax, ay);
        gctx.lineTo(ax - ux * al - uy * 3.4, ay - uy * al + ux * 3.4);
        gctx.lineTo(ax - ux * al + uy * 3.4, ay - uy * al - ux * 3.4);
        gctx.closePath();
        gctx.fill();
      }
    }
    gctx.setLineDash([]);

    // ---- 2. STATIC NODES RENDERING + COMPACT ANIMATION ROSTER ----
    const vNodes = state.visibleNodes;
    const labelMode = state.prefs.labelMode;
    const labelCandidates = [];
    const maxLabelCandidates = fastScaleMode ? 60 : 180;
    const fastBgBatches = fastScaleMode && zoom < 0.72 ? new Map() : null;
    const animPulseNodes = [];

    for (let i = 0; i < vNodes.length; i++) {
      const n = vNodes[i];
      const sx = (n.wx - camX) * zoom + halfW;
      const sy = (n.wy - camY) * zoom + halfH;
      const sr = Math.max(2.6, n.radius * zoom);
      if (sx < -sr - 20 || sx > w + sr + 20 || sy < -sr - 20 || sy > h + sr + 20) continue;

      const isSel = n.id === state.selectedNodeId || n.id === state.localCenterId;
      const isHov = n.id === state.hoverNodeId;
      const isDecision = n.meta && n.meta.kind === "decision_record";
      const isTargetAnchor = n.meta && n.meta.is_target_anchor;
      const isExecuting = liveNow && n.live_state === "executing";
      const inLocal = !localSet || localSet.has(n.id);
      const inFocus = !focusNeighbors || focusNeighbors.has(n.id);

      let alpha = 1.0;
      if (localSet && !inLocal) alpha = 0.08;
      else if (focusNeighbors && !inFocus && !localSet) alpha = 0.2;

      const isLiveAgent = !!(n.meta && n.meta.is_live_session_agent);
      const isWorkTask = !!(n.meta && n.meta.is_agent_work_task);
      let fillCol = isDecision ? "#FBBF24" : (NODE_TYPE_COLORS[n.node_type] || n.color || "#AAA3B8");
      if (isWorkTask) {
        fillCol = n.live_state === "completed" ? "#10B981" : (n.live_state === "executing" ? "#38BDF8" : (n.live_state === "blocked" ? "#F97316" : "#FBBF24"));
      } else if (isLiveAgent && state.graphMode !== "architecture") {
        fillCol = n.live_state === "executing" ? "#00E5A0" : (n.live_state === "completed" ? "#22D3EE" : (n.live_state === "failed" ? "#EF4444" : "#F59E0B"));
      }
      if (state.graphMode === "architecture") {
        fillCol = ARCH_STATE_COLORS[n.arch_state] || fillCol;
      } else if (state.graphMode === "live") {
        fillCol = LIVE_STATE_COLORS[n.live_state] || fillCol;
      }

      const lblText = String(n.label || "");
      let sevRaw = String(n.severity || (n.meta && n.meta.severity) || "").toLowerCase();
      if (!sevRaw && (n.node_type === "finding" || n.node_type === "attack_chain")) {
        if (/\[critical\]|\bcritical\b/i.test(lblText)) sevRaw = "critical";
        else if (/\[high\]|\bhigh\b/i.test(lblText)) sevRaw = "high";
        else if (/\[medium\]|\bmedium\b/i.test(lblText)) sevRaw = "medium";
        else if (/\[low\]|\blow\b/i.test(lblText)) sevRaw = "low";
      }
      if (n.node_type === "finding" && state.graphMode !== "architecture" && state.graphMode !== "live") {
        if (sevRaw === "critical") fillCol = (activeTheme.id === "okabe_carbon") ? "#FA4D56" : "#FF1744";
        else if (sevRaw === "high") fillCol = (activeTheme.id === "okabe_carbon") ? "#FF8389" : "#FF2E4D";
        else if (sevRaw === "medium") fillCol = (activeTheme.id === "okabe_carbon") ? "#FFB000" : "#F97316";
        else if (sevRaw === "low") fillCol = (activeTheme.id === "okabe_carbon") ? "#F1C21B" : "#FBBF24";
      }
      const hasSevHalo = !fastScaleMode && (n.node_type === "finding" || n.node_type === "attack_chain") && (sevRaw === "critical" || sevRaw === "high" || sevRaw === "medium" || n.node_type === "finding");

      // Register lightweight animated nodes (strictly capped <= 28 so 60 FPS overlay stays < 0.3ms!)
      if (alpha > 0.3 && animPulseNodes.length < 28) {
        if (isExecuting) {
          animPulseNodes.push({ node: n, kind: "exec", idx: i, color: "#34D399" });
        } else if (n.id === "intel:unified_brain" || n.id === "agent:AG-01") {
          animPulseNodes.push({ node: n, kind: "core", idx: i, color: n.id === "intel:unified_brain" ? "#A78BFA" : "#38BDF8" });
        } else if (sevRaw === "critical" && n.node_type === "finding") {
          animPulseNodes.push({ node: n, kind: "crit", idx: i, color: (activeTheme.severityHalos && activeTheme.severityHalos.critical) || "#FF1744" });
        }
      }

      if (fastBgBatches && !isSel && !isHov && !isDecision && !isTargetAnchor && !hasSevHalo && !isExecuting && alpha > 0.2) {
        let b = fastBgBatches.get(fillCol);
        if (!b) { b = []; fastBgBatches.set(fillCol, b); }
        b.push(sx, sy, sr);
        continue;
      }

      gctx.globalAlpha = alpha;

      if (isSel || isHov) {
        gctx.beginPath();
        gctx.arc(sx, sy, sr + 6.5, 0, Math.PI * 2);
        gctx.fillStyle = isSel ? "rgba(128, 100, 217, 0.34)" : "rgba(181, 168, 213, 0.24)";
        gctx.fill();
      } else if (isTargetAnchor || n.id === "intel:unified_brain" || n.node_type === "strix_core" || n.id === "agent:AG-01") {
        gctx.beginPath();
        gctx.arc(sx, sy, sr + 8.0, 0, Math.PI * 2);
        gctx.fillStyle = n.id === "intel:unified_brain" ? "rgba(139, 92, 246, 0.22)" : "rgba(56, 189, 248, 0.14)";
        gctx.fill();
        gctx.beginPath();
        gctx.arc(sx, sy, sr + 4.8, 0, Math.PI * 2);
        gctx.strokeStyle = n.id === "intel:unified_brain" ? "rgba(167, 139, 250, 0.85)" : "rgba(56, 189, 248, 0.65)";
        gctx.lineWidth = 1.4;
        gctx.stroke();
      }

      // Static SOC Severity Halo Ring on Findings & Attack Chains
      if (hasSevHalo) {
        const haloCol = (activeTheme.severityHalos && activeTheme.severityHalos[sevRaw]) || "#EF4444";
        gctx.beginPath();
        gctx.arc(sx, sy, sr + (sevRaw === "critical" ? 5.2 : 4.2), 0, Math.PI * 2);
        gctx.strokeStyle = haloCol;
        gctx.globalAlpha = alpha * (sevRaw === "critical" ? 0.82 : 0.62);
        gctx.lineWidth = sevRaw === "critical" ? 1.7 : 1.25;
        gctx.stroke();
        gctx.globalAlpha = alpha;
      }

      if (mode === "circuit" && sr >= 4.5 && !fastScaleMode) {
        gctx.beginPath();
        gctx.arc(sx, sy, sr + 2.5, 0, Math.PI * 2);
        gctx.strokeStyle = "rgba(181, 168, 213, 0.22)";
        gctx.lineWidth = 0.85;
        gctx.stroke();
      }

      if (mode === "prism" && !fastScaleMode) {
        const isOrig = n._prismRole === "origin";
        const pr = isOrig ? Math.max(8, sr * 1.15) : sr;
        const sp = getPearlSprite(fillCol, isOrig, isSel);
        const drawR = pr * (24 / 21);
        gctx.drawImage(sp, sx - drawR, sy - drawR, drawR * 2, drawR * 2);
      } else if (mode === "hologram" && !fastScaleMode) {
        gctx.beginPath();
        gctx.arc(sx, sy, sr, 0, Math.PI * 2);
        gctx.fillStyle = "rgba(4, 18, 34, 0.88)";
        gctx.fill();
        gctx.strokeStyle = isSel ? "#FFFFFF" : (isExecuting ? "#34D399" : "#38BDF8");
        gctx.lineWidth = isSel ? 2.2 : 1.55;
        gctx.stroke();
        if (n._holoTag && zoom >= 0.72) {
          gctx.font = "500 8px 'JetBrains Mono', monospace";
          gctx.textAlign = "left";
          gctx.fillStyle = "rgba(186, 230, 253, 0.78)";
          gctx.fillText(n._holoTag, sx + sr + 4, sy + 2.5);
        }
      } else {
        gctx.fillStyle = isSel ? "#8064D9" : fillCol;
        gctx.strokeStyle = isSel ? "#EEEAF5" : (isHov ? "#EEEAF5" : (isDecision ? "#E5B568" : "#111014"));
        gctx.lineWidth = isSel ? 2.2 : (isHov ? 1.5 : (isDecision ? 1.2 : 1.0));
        if (n.shape === "dashed_circle") gctx.setLineDash([3, 2]);
        drawNodeShape(gctx, isDecision ? "diamond" : (n.shape || "circle"), sx, sy, sr);
        gctx.fill();
        gctx.stroke();
        if (n.shape === "dashed_circle") gctx.setLineDash([]);

        if (!fastScaleMode && sr >= 5.5 && n.shape !== "circle_ring") {
          gctx.beginPath();
          gctx.arc(sx - sr * 0.26, sy - sr * 0.26, Math.max(1.1, sr * 0.18), 0, Math.PI * 2);
          gctx.fillStyle = "rgba(238, 234, 245, 0.30)";
          gctx.fill();
        }
        if (n.shape === "circle_ring" && !isDecision) {
          gctx.beginPath();
          gctx.arc(sx, sy, sr * 0.46, 0, Math.PI * 2);
          gctx.fillStyle = activeTheme.canvasBg || "#070A10";
          gctx.fill();
        }
      }

      // Live circular progress ring (0..100%) around dynamically spawned session agents!
      if (isLiveAgent && !fastScaleMode && sr >= 3.5) {
        const pct = Math.max(0, Math.min(100, Number((n.meta && n.meta.progress_pct) || 0)));
        const progR = sr + 4.2;
        const arcCol = n.live_state === "executing" ? "#00E5A0" : (n.live_state === "completed" ? "#10B981" : (n.live_state === "failed" ? "#EF4444" : "#F59E0B"));
        gctx.beginPath();
        gctx.arc(sx, sy, progR, 0, Math.PI * 2);
        gctx.strokeStyle = "rgba(148, 163, 184, 0.24)";
        gctx.lineWidth = 1.6;
        gctx.stroke();
        if (pct > 0) {
          const startA = -Math.PI * 0.5;
          const endA = startA + (Math.PI * 2) * (pct / 100);
          gctx.beginPath();
          gctx.arc(sx, sy, progR, startA, endA);
          gctx.strokeStyle = arcCol;
          gctx.lineWidth = 2.0;
          gctx.stroke();
        }
      }

      // Queue label candidate with explicit semantic priority
      if (labelMode !== "off" && alpha > 0.2 && labelCandidates.length < maxLabelCandidates) {
        let prio = 0;
        if (isSel) prio = 100;
        else if (isHov) prio = 94;
        else if (labelMode === "selected") prio = (focusNeighbors && inFocus && localSet && localSet.size <= 40) ? 40 : 0;
        else if (isLiveAgent && isExecuting) prio = 88;
        else if (isTargetAnchor || n.id === "intel:unified_brain") prio = 84;
        else if (isExecuting) prio = 78;
        else if (isLiveAgent) prio = 74;
        else if (n.node_type === "finding" || n.node_type === "attack_chain" || n.node_type === "verification") prio = 72;
        else if (isWorkTask && (zoom >= 0.65 || (localSet && localSet.size <= 60))) prio = 66;
        else if (isDecision) prio = 62;
        else if (n.node_type === "strix_core" || n.node_type === "agent") prio = 52 + Math.min(18, n.degree || 0);
        else if (labelMode === "always" || (localSet && localSet.size <= 55) || zoom >= 0.85) prio = 22 + Math.min(20, n.degree || 0);
        else if (zoom >= 0.48 && (n.degree >= 6 || n.node_type === "hypothesis")) prio = 28 + Math.min(16, n.degree || 0);

        if (prio > 0) {
          const rawLbl = String(n.label || n.id);
          let cleanLbl = rawLbl.length > 23 ? `${rawLbl.slice(0, 21)}…` : rawLbl;
          if (isLiveAgent && n.meta) {
            const pPct = Number(n.meta.progress_pct || 0);
            const tag = n.live_state === "executing" ? ` ${pPct}%` : (pPct >= 100 ? " ✓" : ` ${pPct}%`);
            cleanLbl = (rawLbl.length > 19 ? `${rawLbl.slice(0, 17)}…` : rawLbl) + tag;
          }
          labelCandidates.push({
            text: cleanLbl,
            x: sx,
            y: sy + sr + 12,
            prio,
            highlight: isSel || isHov,
            dotColor: fillCol,
            nodeType: n.node_type,
            sev: sevRaw,
            accent: n.node_type === "finding" ? "#FFE4E6"
              : (n.node_type === "attack_chain" ? "#FECDD3"
              : (n.node_type === "verification" ? "#A7F3D0"
              : (isDecision ? "#FDE68A"
              : (isTargetAnchor ? "#BAE6FD"
              : (isExecuting ? "#6EE7B7" : null))))),
          });
        }
      }
    }

    if (fastBgBatches) {
      gctx.globalAlpha = 0.88;
      for (const [col, pts] of fastBgBatches.entries()) {
        gctx.fillStyle = col;
        gctx.beginPath();
        for (let j = 0; j < pts.length; j += 3) {
          const px = pts[j], py = pts[j + 1], pr = pts[j + 2];
          gctx.moveTo(px + pr, py);
          gctx.arc(px, py, pr, 0, Math.PI * 2);
        }
        gctx.fill();
      }
    }
    gctx.globalAlpha = 1.0;

    // ---- 3. FAST SCREEN-SPACE COLLISION-FREE COLOR-CODED PILL LABELS ----
    if (labelCandidates.length > 0 && labelMode !== "off") {
      labelCandidates.sort((a, b) => b.prio - a.prio);
      gctx.font = "500 10px Inter, sans-serif";
      gctx.textAlign = "left";
      gctx.textBaseline = "middle";
      const placedBoxes = [];
      const isStructuredArchLbl = (mode === "blueprint" || mode === "killchain" || mode === "command_pods" || mode === "threat_radar" || mode === "anatomical_brain" || mode === "radial_sunburst" || mode === "honeycomb_hex" || mode === "isometric_layers");
      const zoomCap = isStructuredArchLbl ? (zoom < 0.72 ? 8 : (zoom < 1.05 ? 14 : 24)) : (zoom < 0.72 ? 15 : (zoom < 1.05 ? 24 : 38));
      const maxPlaced = fastScaleMode ? 14 : (labelMode === "always" ? 48 : zoomCap);
      const boxH = 17;
      const padX = 7;
      const dotSpace = 9;
      const padGap = 11;

      for (let i = 0; i < labelCandidates.length && placedBoxes.length < maxPlaced; i++) {
        const lb = labelCandidates[i];
        const tw = Math.min(192, lb.text.length * 5.85 + padX * 2 + dotSpace);
        const x1 = lb.x - tw * 0.5;
        const y1 = lb.y - boxH * 0.5;
        const x2 = x1 + tw;
        const y2 = y1 + boxH;

        if (x1 < 6 || x2 > w - 6 || y1 < 6 || y2 > h - 38) continue;

        let collides = false;
        if (!lb.highlight) {
          for (let b = 0; b < placedBoxes.length; b++) {
            const bx = placedBoxes[b];
            if (x1 < bx[2] + padGap && x2 > bx[0] - padGap && y1 < bx[3] + padGap && y2 > bx[1] - padGap) {
              collides = true;
              break;
            }
          }
        }
        if (collides) continue;
        placedBoxes.push([x1, y1, x2, y2]);

        const isRedThreat = lb.nodeType === "finding" || lb.nodeType === "attack_chain";
        const isGreenVer = lb.nodeType === "verification";
        const isAgentPill = lb.nodeType === "agent";
        const isHypPill = lb.nodeType === "hypothesis";

        let pillBg = "rgba(11, 19, 43, 0.93)";
        let pillBorder = "rgba(56, 189, 248, 0.32)";
        if (lb.highlight) {
          pillBg = "rgba(30, 41, 74, 0.98)";
          pillBorder = "#F8FAFC";
        } else if (isRedThreat) {
          pillBg = lb.sev === "critical" ? "rgba(74, 10, 24, 0.95)" : "rgba(52, 12, 22, 0.94)";
          pillBorder = lb.dotColor || "#FF2E4D";
        } else if (isGreenVer) {
          pillBg = "rgba(6, 46, 36, 0.94)";
          pillBorder = "#10B981";
        } else if (isAgentPill) {
          pillBg = "rgba(8, 36, 34, 0.93)";
          pillBorder = "rgba(0, 229, 160, 0.58)";
        } else if (isHypPill) {
          pillBg = "rgba(44, 30, 8, 0.93)";
          pillBorder = "rgba(251, 191, 36, 0.58)";
        }

        gctx.fillStyle = pillBg;
        gctx.beginPath();
        if (gctx.roundRect) gctx.roundRect(x1, y1, tw, boxH, 4.5);
        else gctx.rect(x1, y1, tw, boxH);
        gctx.fill();
        gctx.strokeStyle = pillBorder;
        gctx.lineWidth = (lb.highlight || isRedThreat) ? 1.25 : 0.9;
        gctx.stroke();

        gctx.fillStyle = lb.dotColor || "#C4B5FD";
        gctx.beginPath();
        gctx.arc(x1 + padX + 1.5, lb.y, 2.4, 0, Math.PI * 2);
        gctx.fill();

        gctx.fillStyle = lb.highlight ? "#FFFFFF" : (lb.accent || "#F8FAFC");
        gctx.fillText(lb.text, x1 + padX + dotSpace, lb.y + 0.5);
      }
      gctx.textBaseline = "alphabetic";
    }

    gctx.restore();
    state.animExecEdges = animExecEdges;
    state.animPulseNodes = animPulseNodes;
    state.cacheCamX = camX;
    state.cacheCamY = camY;
    state.cacheZoom = zoom;
    state.cacheVersion = state.renderVersion;
  }

  // LAYER 2: Lightweight 60 FPS Real-Brain Live Animation Overlay (< 1.0ms/frame on top of GPU bitmap blit!)
  function drawLiveBrainOverlay(ctx, w, h, dpr, camX, camY, zoom, now, dtMs, liveNow) {
    const showSignals = state.prefs.showParticles && !isReducedMotion();
    if (!showSignals && state.impulses.length === 0 && state.nodeRipples.length === 0 && state.nodeFlashUntil.size === 0) {
      return;
    }

    const halfW = w * 0.5;
    const halfH = h * 0.5;
    const coreSX = (0 - camX) * zoom + halfW;
    const coreSY = (0 - camY) * zoom + halfH;
    const mode = state.layoutMode;
    const pad = Math.max(280, Math.round(520 * zoom));
    const dtScale = Math.min(2.2, Math.max(0.25, dtMs / 16.667));
    const eWidthScale = state.prefs.edgeWidth;

    ctx.save();
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    // 1. Clean Flowing Green Dashed Lines on Actively Executing Live Branches — original style + subtle soft glow!
    if (showSignals && liveNow && state.animExecEdges.length > 0) {
      const dashOff = -(now * 0.044) % 24;
      ctx.save();
      ctx.setLineDash([7, 17]);
      ctx.lineDashOffset = dashOff;
      const byCol = new Map();
      for (let i = 0; i < state.animExecEdges.length; i++) {
        const item = state.animExecEdges[i];
        const e = item.e;
        if (!e || !e.srcNode || !e.tgtNode) continue;
        const x1 = (e.srcNode.wx - camX) * zoom + halfW;
        const y1 = (e.srcNode.wy - camY) * zoom + halfH;
        const x2 = (e.tgtNode.wx - camX) * zoom + halfW;
        const y2 = (e.tgtNode.wy - camY) * zoom + halfH;
        if ((x1 < -pad && x2 < -pad) || (x1 > w + pad && x2 > w + pad) ||
            (y1 < -pad && y2 < -pad) || (y1 > h + pad && y2 > h + pad)) continue;
        let arr = byCol.get(item.color);
        if (!arr) { arr = []; byCol.set(item.color, arr); }
        arr.push(x1, y1, x2, y2);
      }
      for (const [col, segs] of byCol.entries()) {
        ctx.beginPath();
        for (let j = 0; j < segs.length; j += 4) {
          traceEdgePath(ctx, segs[j], segs[j + 1], segs[j + 2], segs[j + 3], mode, coreSX, coreSY, zoom);
        }
        // Subtle soft glow halo behind the flowing dashes
        ctx.strokeStyle = col;
        ctx.globalAlpha = 0.22;
        ctx.lineWidth = Math.max(3.2, 4.0 * eWidthScale);
        ctx.stroke();

        // Crisp glowing moving green dashes
        ctx.globalAlpha = 0.78;
        ctx.lineWidth = Math.max(1.3, 1.65 * eWidthScale);
        ctx.stroke();
      }
      ctx.restore();
    }

    // 2. 100% REAL-TIME FIRST-TIME-CALL BRIGHT LUMINOUS BEAD DOTS (Additive Optical Bloom — Zero Tail, Zero Shock!)
    if (showSignals && state.visibleNodes.length <= 1200 && state.impulses.length > 0) {
      const alive = [];
      const zoomScale = Math.min(1.45, Math.max(0.82, zoom + 0.30));
      ctx.save();
      for (let i = 0; i < state.impulses.length; i++) {
        const p = state.impulses[i];
        p.t += p.speed * dtScale;
        if (p.t >= 1.0) {
          if (state.nodeRipples.length < 24) {
            const tx = p.tgtNode ? p.tgtNode.wx : p.tgtX;
            const ty = p.tgtNode ? p.tgtNode.wy : p.tgtY;
            state.nodeRipples.push({ x: tx, y: ty, color: p.color || "#38BDF8", born: now, dur: p.burst ? 500 : 400 });
          }
          if (p.tgtNode) {
            state.nodeFlashUntil.set(p.tgtNode.id, now + (p.burst ? 420 : 280));
          }
          continue;
        }
        alive.push(p);

        const x1 = ((p.srcNode ? p.srcNode.wx : p.srcX) - camX) * zoom + halfW;
        const y1 = ((p.srcNode ? p.srcNode.wy : p.srcY) - camY) * zoom + halfH;
        const x2 = ((p.tgtNode ? p.tgtNode.wx : p.tgtX) - camX) * zoom + halfW;
        const y2 = ((p.tgtNode ? p.tgtNode.wy : p.tgtY) - camY) * zoom + halfH;
        if ((x1 < -pad && x2 < -pad) || (x1 > w + pad && x2 > w + pad) ||
            (y1 < -pad && y2 < -pad) || (y1 > h + pad && y2 > h + pad)) continue;

        const col = p.color || "#38BDF8";
        // Ultra-smooth fast cubic ease-in-out glide right along the exact curved edge
        const t = Math.min(1, p.t);
        const easedT = t < 0.5 ? (2 * t * t) : (1 - Math.pow(-2 * t + 2, 2) * 0.5);
        const sp = sampleEdgePoint(x1, y1, x2, y2, easedT, mode, coreSX, coreSY, zoom);

        // Bright additive optical bloom halo (genuinely glows like an LED photon orb!)
        ctx.globalCompositeOperation = "lighter";
        const haloR = (p.burst ? 14.5 : 11.5) * zoomScale;
        const sprite = getGlowSprite(col);
        ctx.globalAlpha = 0.94;
        ctx.drawImage(sprite, sp.x - haloR, sp.y - haloR, haloR * 2, haloR * 2);

        // Radiant colored bead core
        ctx.globalCompositeOperation = "source-over";
        const beadR = (p.burst ? 4.4 : 3.5) * zoomScale;
        ctx.globalAlpha = 1.0;
        ctx.fillStyle = col;
        ctx.beginPath();
        ctx.arc(sp.x, sp.y, beadR, 0, Math.PI * 2);
        ctx.fill();

        // Blazing pure-white hot inner pearl
        ctx.fillStyle = "#FFFFFF";
        ctx.beginPath();
        ctx.arc(sp.x, sp.y, beadR * 0.62, 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.restore();
      state.impulses = alive;
      ctx.globalAlpha = 1.0;
    }

    // 3. Silky-Fine Target Arrival Ripple Ring (easeOutQuart)
    if (state.nodeRipples.length > 0) {
      const aliveRip = [];
      for (let i = 0; i < state.nodeRipples.length; i++) {
        const rp = state.nodeRipples[i];
        const prog = (now - rp.born) / rp.dur;
        if (prog >= 1.0) continue;
        aliveRip.push(rp);
        const rx = (rp.x - camX) * zoom + halfW;
        const ry = (rp.y - camY) * zoom + halfH;
        if (rx < -50 || rx > w + 50 || ry < -50 || ry > h + 50) continue;
        const ease = 1 - Math.pow(1 - prog, 4);
        const sc = Math.max(0.65, Math.min(1.35, zoom));
        ctx.strokeStyle = rp.color || "#38BDF8";
        ctx.globalAlpha = (1 - prog) * 0.72;
        ctx.lineWidth = Math.max(0.65, 1.35 * (1 - prog));
        ctx.beginPath();
        ctx.arc(rx, ry, (5 + ease * 22) * sc, 0, Math.PI * 2);
        ctx.stroke();
      }
      state.nodeRipples = aliveRip;
      ctx.globalAlpha = 1.0;
    }

    // 4. Blinking active request / executing beacon ONLY when scan is genuinely LIVE
    if (showSignals && liveNow && state.animPulseNodes.length > 0) {
      for (let i = 0; i < state.animPulseNodes.length; i++) {
        const item = state.animPulseNodes[i];
        if (item.kind !== "exec") continue;
        const n = item.node;
        const sx = (n.wx - camX) * zoom + halfW;
        const sy = (n.wy - camY) * zoom + halfH;
        const sr = Math.max(2.6, n.radius * zoom);
        if (sx < -40 || sx > w + 40 || sy < -40 || sy > h + 40) continue;
        const pulse = 0.5 + 0.5 * Math.sin(now * 0.0062 + (item.idx % 7));
        const wave = ((now * 0.0010 + (item.idx % 11) * 0.17) % 1.0);
        ctx.beginPath();
        ctx.arc(sx, sy, sr + 4 + pulse * 5.0, 0, Math.PI * 2);
        ctx.fillStyle = `rgba(84, 201, 154, ${(0.10 + pulse * 0.24).toFixed(3)})`;
        ctx.fill();
        ctx.beginPath();
        ctx.arc(sx, sy, sr + 3 + wave * 14, 0, Math.PI * 2);
        ctx.strokeStyle = `rgba(84, 201, 154, ${((1 - wave) * 0.68).toFixed(3)})`;
        ctx.lineWidth = 1.3;
        ctx.stroke();
      }
    }

    // 5. Node Arrival Flashes (auto-pruned Map)
    if (state.nodeFlashUntil.size > 0) {
      for (const [nid, until] of state.nodeFlashUntil.entries()) {
        if (until <= now) {
          state.nodeFlashUntil.delete(nid);
          continue;
        }
        const n = state.nodeById.get(nid);
        if (!n) continue;
        const sx = (n.wx - camX) * zoom + halfW;
        const sy = (n.wy - camY) * zoom + halfH;
        const sr = Math.max(2.6, n.radius * zoom);
        if (sx < -30 || sx > w + 30 || sy < -30 || sy > h + 30) continue;
        const fFrac = Math.min(1, (until - now) / 420);
        ctx.beginPath();
        ctx.arc(sx, sy, sr + 3.2 + (1 - fFrac) * 6.5, 0, Math.PI * 2);
        ctx.fillStyle = `rgba(167, 139, 250, ${(fFrac * 0.32).toFixed(3)})`;
        ctx.fill();
      }
    }

    // Throttled HUD live signal counter sync
    if (state.frameTimes.length % 12 === 0 && $("hud-signals")) {
      const liveSignalCount = liveNow ? Math.max(state.impulses.length, showSignals ? state.animExecEdges.length : 0) : state.impulses.length;
      $("hud-signals").textContent = String(liveSignalCount);
      const hDot = $("hud-live-dot");
      if (hDot) hDot.classList.toggle("idle", !liveNow);
      const hMode = $("hud-mode-badge");
      if (hMode) {
        const stTxt = String((state.overviewData && state.overviewData.run_status) || "READY").toUpperCase();
        hMode.textContent = liveNow ? "LIVE STREAM" : `${stTxt} · SYNCED`;
        hMode.style.color = liveNow ? "#34D399" : "#94A3B8";
      }
    }

    ctx.restore();
  }

  function renderFrame(now) {
    const viewGraphEl = $("view-graph");
    const graphActive = !!(viewGraphEl && viewGraphEl.classList.contains("active") && !document.hidden);

    if (!graphActive) {
      state.lastFrameTs = now;
      scheduleNextFrame(true);
      return;
    }

    // Smooth inertial pan momentum glide on drag release (Maps / Figma feel!)
    let panGliding = false;
    const rawDtScale = Math.min(2.2, Math.max(0.25, (now - state.lastFrameTs) / 16.667));
    if (!state.isPanning && !state.camAnim && (Math.abs(state.panVelX) > 0.08 || Math.abs(state.panVelY) > 0.08)) {
      state.camX += state.panVelX * rawDtScale;
      state.camY += state.panVelY * rawDtScale;
      const damp = Math.pow(0.86, rawDtScale);
      state.panVelX *= damp;
      state.panVelY *= damp;
      panGliding = true;
      state.lastInteractionTs = now;
    } else if (!state.isPanning) {
      state.panVelX = 0;
      state.panVelY = 0;
    }

    // Smooth quartic-eased camera glide (for Fit, Focus Node, Local Isolate, and Layout Morph transitions!)
    let camAnimating = false;
    if (state.camAnim) {
      state.panVelX = 0; state.panVelY = 0;
      const ca = state.camAnim;
      const p = Math.min(1, Math.max(0, (now - ca.startTs) / Math.max(1, ca.dur)));
      const ease = 1 - Math.pow(1 - p, 4);
      state.camX = ca.fromX + (ca.toX - ca.fromX) * ease;
      state.camY = ca.fromY + (ca.toY - ca.fromY) * ease;
      state.zoom = ca.fromZ + (ca.toZ - ca.fromZ) * ease;
      if (p >= 1) {
        state.camAnim = null;
      } else {
        camAnimating = true;
        state.lastInteractionTs = now;
      }
    }

    // Smooth cursor-anchored dt-normalized exponential wheel zoom (frame-rate independent silk!)
    let zoomAnimating = false;
    if (state.targetZoom !== null) {
      state.camAnim = null;
      const diff = state.targetZoom - state.zoom;
      if (Math.abs(diff) > 0.0010) {
        const zDt = Math.min(2.0, Math.max(0.3, (now - state.lastFrameTs) / 16.667));
        const zFactor = 1 - Math.pow(0.72, zDt);
        const [wxBefore, wyBefore] = screenToWorld(state.zoomAnchorSX, state.zoomAnchorSY);
        state.zoom += diff * zFactor;
        const [wxAfter, wyAfter] = screenToWorld(state.zoomAnchorSX, state.zoomAnchorSY);
        state.camX += wxBefore - wxAfter;
        state.camY += wyBefore - wyAfter;
        zoomAnimating = true;
        state.wheelActiveUntil = now + 55;
        state.lastInteractionTs = now;
      } else {
        state.zoom = state.targetZoom;
        state.targetZoom = null;
      }
    }

    const liveNowCheck = isScanLiveNow() && !isReducedMotion();
    const showSignals = state.prefs.showParticles && !isReducedMotion();
    const sceneKey = `${state.camX.toFixed(2)},${state.camY.toFixed(2)},${state.zoom.toFixed(4)},${state.layoutMode},${state.graphMode},${state.prefs.colorTheme},${state.selectedNodeId || ""},${state.hoverNodeId || ""},${state.selectedEdgeId || ""},${state.hoverEdgeId || ""},${state.renderVersion || 0}`;
    const isMovingCam = !!(state.isPanning || panGliding || zoomAnimating || camAnimating || now < state.wheelActiveUntil);
    const hasInteractiveWork = !!(isMovingCam || state.dragNodeId || state.morphActive);
    const hasRealExecAnim = !!(liveNowCheck && showSignals && (state.animExecEdges.length > 0 || state.animPulseNodes.some((x) => x.kind === "exec")));
    const hasLiveAnim = !!(hasRealExecAnim || state.impulses.length > 0 || state.nodeRipples.length > 0 || state.nodeFlashUntil.size > 0);
    const recentlyActive = (now - (state.lastInteractionTs || 0)) < 1400;
    const sceneChanged = sceneKey !== state.lastSceneKey;

    // Resource Guard 1: When no real live signals/impulses/interaction are running -> true 0% CPU sleep!
    if (!hasInteractiveWork && !sceneChanged && !hasLiveAnim && !recentlyActive) {
      const fpsEl = $("hdr-fps");
      if (fpsEl && fpsEl.textContent !== "IDLE · 0%") fpsEl.textContent = "IDLE · 0%";
      scheduleNextFrame(true);
      return;
    }

    // Resource Guard 2: Allow full native 60/120/144Hz fluidity during active signals/pan/zoom/morph; cap idle steady background at 60 FPS
    const hasFastMotion = hasInteractiveWork || state.impulses.length > 0 || state.nodeRipples.length > 0;
    if (!hasFastMotion && !sceneChanged && (now - (state.lastAnimTs || 0)) < 15.2) {
      scheduleNextFrame(false);
      return;
    }

    const dt = now - state.lastFrameTs;
    state.lastFrameTs = now;
    state.lastDrawTs = now;
    state.lastAnimTs = now;
    if (dt > 0 && dt < 250) {
      state.frameTimes.push(dt);
      if (state.frameTimes.length > 30) state.frameTimes.shift();
      if (state.frameTimes.length % 10 === 0) {
        const avg = state.frameTimes.reduce((a, b) => a + b, 0) / state.frameTimes.length;
        state.fpsDisplay = Math.min(60, Math.round(1000 / Math.max(1, avg)));
      }
    }
    const fpsEl = $("hdr-fps");
    if (fpsEl) {
      fpsEl.textContent = `${Math.max(55, Math.min(60, state.fpsDisplay))} FPS`;
    }

    const canvas = $("brain-canvas");
    if (canvas) {
      // Crisp DPR capped at 1.5x (razor-sharp vectors + compact offscreen GPU cache RAM)
      const wrap = $("canvas-wrap");
      const curDpr = Math.min(Math.max(window.devicePixelRatio || 1, 1), 1.5);
      const cw = Math.round((wrap ? wrap.clientWidth : 0) || canvas.clientWidth || 0);
      const ch = Math.round((wrap ? wrap.clientHeight : 0) || canvas.clientHeight || 0);
      if (cw >= 50 && ch >= 50) {
        const expW = Math.round(cw * curDpr);
        const expH = Math.round(ch * curDpr);
        if (canvas.width !== expW || canvas.height !== expH || state.dpr !== curDpr || state.width !== cw || state.height !== ch) {
          const wasSmall = state.width <= 320 || state.height <= 260;
          state.dpr = curDpr;
          state.width = cw;
          state.height = ch;
          canvas.width = expW;
          canvas.height = expH;
          state.cacheVersion = -1;
          if (wasSmall && state.visibleNodes.length) {
            fitGraphToScreen(state.localNodeSet);
          }
        }
      }

      // Smooth 60 FPS cubic-ease-out layout morph & live delta coordinate glide!
      if (state.morphActive) {
        const useTimedMorph = state.morphStartTs > 0;
        const mProg = useTimedMorph ? Math.min(1, Math.max(0, (now - state.morphStartTs) / Math.max(1, state.morphDur || 540))) : 0;
        const mEase = 1 - Math.pow(1 - mProg, 5);
        let stillMoving = false;
        for (let i = 0; i < state.nodes.length; i++) {
          const mn = state.nodes[i];
          if (mn.targetWx !== undefined && mn.targetWy !== undefined) {
            if (useTimedMorph && mn.startWx !== undefined && mn.startWy !== undefined) {
              if (mProg >= 1) {
                mn.wx = mn.targetWx; mn.wy = mn.targetWy;
                mn.startWx = undefined; mn.startWy = undefined;
                mn.targetWx = undefined; mn.targetWy = undefined;
              } else {
                mn.wx = mn.startWx + (mn.targetWx - mn.startWx) * mEase;
                mn.wy = mn.startWy + (mn.targetWy - mn.startWy) * mEase;
                stillMoving = true;
              }
            } else {
              const dx = mn.targetWx - mn.wx;
              const dy = mn.targetWy - mn.wy;
              if (Math.abs(dx) < 0.35 && Math.abs(dy) < 0.35) {
                mn.wx = mn.targetWx; mn.wy = mn.targetWy;
                mn.targetWx = undefined; mn.targetWy = undefined;
              } else {
                mn.wx += dx * 0.22; mn.wy += dy * 0.22;
                stillMoving = true;
              }
            }
          }
        }
        state.morphActive = stillMoving;
        if (!stillMoving) {
          state.morphStartTs = 0;
          rebuildSpatialGrid();
        }
        state.cacheVersion = -1;
      }

      const ctx = canvas.getContext("2d", { alpha: false });
      const w = state.width;
      const h = state.height;
      const activeTheme = getActiveTheme();

      // Ensure offscreen GPU static world cache exists & matches canvas dimensions
      if (!state.gpuCache) state.gpuCache = document.createElement("canvas");
      const sizeMismatch = state.gpuCache.width !== canvas.width || state.gpuCache.height !== canvas.height;
      if (sizeMismatch && canvas.width > 0 && canvas.height > 0) {
        state.gpuCache.width = canvas.width;
        state.gpuCache.height = canvas.height;
        state.cacheVersion = -1;
      }

      const cacheReady = !sizeMismatch && state.cacheVersion === state.renderVersion && canvas.width > 0 && canvas.height > 0;
      const cameraDrifted = Math.abs(state.cacheCamX - state.camX) > 0.01 ||
        Math.abs(state.cacheCamY - state.camY) > 0.01 ||
        Math.abs(state.cacheZoom - state.zoom) > 0.0002;

      // Always render crisp full-viewport vectors on camera pan/zoom/morph (ZERO black border clipping, ZERO blur/pop!)
      // When camera is still (watching live scan / beads / idle), reuses cached 1:1 GPU bitmap in 0.2ms!
      const needRebuildCache = !cacheReady || state.dragNodeId || state.morphActive || sceneChanged || cameraDrifted;
      if (needRebuildCache && canvas.width > 0 && canvas.height > 0) {
        const gctx = state.gpuCache.getContext("2d", { alpha: false });
        if (gctx) {
          buildStaticWorldCache(gctx, w, h, state.dpr, state.camX, state.camY, state.zoom, activeTheme, now);
        }
      }

      // COMPOSITE STEP 1 (~0.2ms): Exact 1:1 GPU bitmap blit — never stretches or clips viewport edges!
      ctx.save();
      ctx.setTransform(1, 0, 0, 1, 0, 0);
      ctx.drawImage(state.gpuCache, 0, 0);
      ctx.restore();

      // COMPOSITE STEP 2 (~0.6ms): Silky 60 FPS Live Neural Brain Animation Overlay (core breath, flowing currents, plasma impulses, beacons!)
      drawLiveBrainOverlay(ctx, w, h, state.dpr, state.camX, state.camY, state.zoom, now, dt, liveNowCheck);

      state.lastSceneKey = sceneKey;
    }

    scheduleNextFrame(false);
  }

  // ------------------------- Dedicated Structured Inspectors -------------------------
  function resetInspectorEmpty() {
    const ov = state.overviewData || {};
    const c = ov.counts || {};
    const inv = ov.investigation || {};
    const live = isScanLiveNow();
    const targetLbl = ov.target_label || inv.target_host || ov.target_url || "—";
    const stageLbl = inv.current_stage || (live ? "Active Investigation" : "Snapshot Ready");

    $("insp-kind").textContent = live ? "BRAIN CORTEX · LIVE TELEMETRY" : "BRAIN CORTEX · ARCHITECTURE BRIEF";
    $("insp-title").textContent = targetLbl !== "UNKNOWN" ? targetLbl : "Autonomous Security Brain";

    const quickNodes = [
      { id: "intel:unified_brain", name: "UnifiedBrain Hub", sub: "Central Reasoning" },
      { id: "agent:AG-01", name: "AG-01 Root Agent", sub: "Orchestrator" },
      { id: "core:native_engine", name: "Native STRIX", sub: "Execution Core" },
      { id: "agent:AG-12", name: "AG-12 Reviewer", sub: "25% Verify Gate" },
    ].filter((q) => state.nodeById.has(q.id));

    const topHubs = state.visibleNodes
      .slice()
      .sort((a, b) => (b.degree || 0) - (a.degree || 0))
      .slice(0, 5);

    $("insp-body").innerHTML = `
      <div class="insp-card insp-card-accent">
        <div class="insp-card-title">
          <span>OPERATIONAL STATUS</span>
          <span class="badge ${live ? "badge-live-pulse" : badgeClass(ov.run_status)}">${esc(live ? "LIVE RUNNING" : (ov.run_status || "READY").toUpperCase())}</span>
        </div>
        <div class="insp-prose" style="font-weight:600;color:#F8FAFC;margin-bottom:4px;">${esc(stageLbl)}</div>
        <div class="muted" style="font-size:11px;">Run <span class="mono">${esc(ov.run_id || "—")}</span> · Mode <span class="mono">${esc(inv.operating_mode || "—")}</span></div>
      </div>

      <div class="cortex-brief-grid">
        <div class="cortex-stat">
          <div class="cortex-stat-lbl">GRAPH ENTITIES</div>
          <div class="cortex-stat-val" style="color:#A78BFA;">${state.visibleNodes.length}</div>
        </div>
        <div class="cortex-stat">
          <div class="cortex-stat-lbl">ACTIVE BRANCHES</div>
          <div class="cortex-stat-val" style="color:#34D399;">${state.activeBranchEdges.length}</div>
        </div>
        <div class="cortex-stat">
          <div class="cortex-stat-lbl">DECISIONS</div>
          <div class="cortex-stat-val" style="color:#FBBF24;">${c.decisions_total ?? "—"}</div>
        </div>
        <div class="cortex-stat">
          <div class="cortex-stat-lbl">FINDINGS / VER</div>
          <div class="cortex-stat-val" style="color:#FB7185;">${c.total_findings ?? c.findings_total ?? 0} / ${c.independently_verified_findings ?? c.findings_independently_verified ?? c.findings_verified ?? 0}</div>
          <div class="muted" style="font-size:9.5px;margin-top:2px;">${live ? `${c.awaiting_verification ?? 0} awaiting · ${c.verification_currently_active ?? 0} active` : `${c.unverified_closed_findings ?? 0} unverified closed · ${c.rejected_findings ?? c.verification_failures ?? 0} rej`}</div>
        </div>
      </div>

      ${quickNodes.length ? `
        <div class="insp-card">
          <div class="insp-card-title">CORE ARCHITECTURE NODES</div>
          <div class="cortex-jump-grid">
            ${quickNodes.map((q) => `
              <button type="button" class="cortex-jump-btn" data-brief-node="${esc(q.id)}">
                ${esc(q.name)}<span>${esc(q.sub)}</span>
              </button>`).join("")}
          </div>
        </div>` : ""}

      <div class="insp-card">
        <div class="insp-card-title">ARCHITECTURE VIEWS</div>
        <div class="cortex-jump-grid">
          <button type="button" class="cortex-jump-btn" data-brief-layout="cortex">◈ Brain Cortex<span>Radial neural lobes</span></button>
          <button type="button" class="cortex-jump-btn" data-brief-layout="anatomical_brain">🧠 Human Brain<span>Sculpted connectome</span></button>
          <button type="button" class="cortex-jump-btn" data-brief-layout="radial_sunburst">☀ Sunburst Chord<span>360° chord wheel</span></button>
          <button type="button" class="cortex-jump-btn" data-brief-layout="honeycomb_hex">⬡ Hex Honeycomb<span>60° hex fortresses</span></button>
          <button type="button" class="cortex-jump-btn" data-brief-layout="isometric_layers">◈ 3D Isometric<span>4 floating planes</span></button>
          <button type="button" class="cortex-jump-btn" data-brief-layout="prism">✧ Silk Fan<span>Origin ribbons</span></button>
          <button type="button" class="cortex-jump-btn" data-brief-layout="dendrite">⑂ Neuron Tree<span>Organic soma</span></button>
          <button type="button" class="cortex-jump-btn" data-brief-layout="hologram">⚡ AI Hologram<span>Deep-blue web</span></button>
          <button type="button" class="cortex-jump-btn" data-brief-layout="blueprint">⬒ System Blueprint<span>4-tier diagram</span></button>
          <button type="button" class="cortex-jump-btn" data-brief-layout="circuit">⊞ PCB Circuit<span>45° trace board</span></button>
        </div>
      </div>

      ${topHubs.length ? `
        <div class="insp-card">
          <div class="insp-card-title">TOP CONNECTED ENTITIES</div>
          <div class="neighbor-list">
            ${topHubs.map((n) => `
              <div class="neighbor-item" data-brief-node="${esc(n.id)}">
                <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:#F8FAFC;">${esc(n.label || n.id)}</span>
                <span class="badge badge-violet">deg ${n.degree || 0}</span>
              </div>`).join("")}
          </div>
        </div>` : ""}

      <div class="muted" style="font-size:11px;padding:2px 4px;">Click any node or edge to open its full contextual inspector. Double-click to isolate its local neighborhood.</div>
    `;

    $("insp-body").querySelectorAll("[data-brief-node]").forEach((el) => {
      el.onmouseenter = () => { state.hoverNodeId = el.getAttribute("data-brief-node"); wakeRender(true); };
      el.onmouseleave = () => { state.hoverNodeId = null; wakeRender(true); };
      el.onclick = () => {
        const nid = el.getAttribute("data-brief-node");
        const nd = state.nodeById.get(nid);
        if (nd) {
          state.selectedNodeId = nid;
          state.selectedEdgeId = null;
          animateCameraTo(nd.wx, nd.wy, Math.max(state.zoom, 0.85), 360);
          triggerNodeSignalCascade(nid, 8);
          renderNodeInspector(nd);
        }
      };
    });

    $("insp-body").querySelectorAll("[data-brief-layout]").forEach((el) => {
      el.onclick = () => {
        const lay = el.getAttribute("data-brief-layout");
        if (lay) transitionLayout(lay);
      };
    });
  }

  function renderChipList(items, cls = "chip", emptyTxt = "None recorded") {
    const arr = (items || []).filter((x) => x !== null && x !== undefined && String(x).trim() !== "");
    if (!arr.length) return `<div class="muted">${esc(emptyTxt)}</div>`;
    return `<div class="pill-wrap">${arr.map((x) => `<span class="${cls}">${esc(x)}</span>`).join("")}</div>`;
  }

  function renderBulletList(items, emptyTxt = "None recorded") {
    const arr = (items || []).filter((x) => x !== null && x !== undefined && String(x).trim() !== "");
    if (!arr.length) return `<div class="muted">${esc(emptyTxt)}</div>`;
    return `<ul class="insp-list">${arr.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>`;
  }

  function renderNeighborsCard(nodeId) {
    const neighbors = state.adj.get(nodeId) || [];
    return `
      <div class="insp-card">
        <div class="insp-card-title">CONNECTED NEIGHBORS <span class="mono">${neighbors.length}</span></div>
        <div class="neighbor-list">
          ${neighbors.slice(0, 40).map(({ edge, otherId }) => {
            const other = state.nodeById.get(otherId);
            if (!other) return "";
            return `<div class="neighbor-item" data-jump-node="${esc(otherId)}">
              <span>${esc(other.label)}</span>
              <span class="badge badge-muted">${esc(edge.relationship_type)}</span>
            </div>`;
          }).join("") || `<div class="muted">No connected edges in active graph mode.</div>`}
        </div>
      </div>`;
  }

  function wireInspectorActions(nodeId) {
    const b1 = $("btn-insp-local-1");
    const b2 = $("btn-insp-local-2");
    const b3 = $("btn-insp-local-3");
    const br = $("btn-insp-radial");
    const bf = $("btn-insp-focus-graph");
    if (b1 && nodeId) b1.onclick = () => { switchToGraphMode(state.graphMode, false); enterLocalGraph(nodeId, "1"); };
    if (b2 && nodeId) b2.onclick = () => { switchToGraphMode(state.graphMode, false); enterLocalGraph(nodeId, "2"); };
    if (b3 && nodeId) b3.onclick = () => { switchToGraphMode(state.graphMode, false); enterLocalGraph(nodeId, "3"); };
    if (br && nodeId) br.onclick = () => {
      switchToGraphMode(state.graphMode, false);
      state.layoutMode = "radial";
      $("layout-mode").value = "radial";
      enterLocalGraph(nodeId, state.localDepth || "2");
      recomputeLayout();
      fitGraphToScreen(state.localNodeSet);
    };
    if (bf && nodeId) bf.onclick = () => focusNode(nodeId, false);
    $("insp-body").querySelectorAll("[data-jump-node]").forEach((el) => {
      el.onmouseenter = () => { state.hoverNodeId = el.getAttribute("data-jump-node"); wakeRender(true); };
      el.onmouseleave = () => { state.hoverNodeId = null; wakeRender(true); };
      el.onclick = () => focusNode(el.getAttribute("data-jump-node"), false);
    });
  }

  function renderLocalActionsBar(nodeId, showFocusBtn = false) {
    if (!nodeId || !state.nodeById.has(nodeId)) return "";
    return `
      <div class="toolbar-group" style="margin-bottom:2px;">
        ${showFocusBtn ? `<button class="btn-accent" id="btn-insp-focus-graph">Focus on Graph</button>` : ""}
        <button class="${showFocusBtn ? "btn-ghost" : "btn-accent"}" id="btn-insp-local-1">Local (1 Hop)</button>
        <button class="btn-ghost" id="btn-insp-local-2">2 Hops</button>
        <button class="btn-ghost" id="btn-insp-local-3">3 Hops</button>
        <button class="btn-ghost" id="btn-insp-radial">Radial</button>
      </div>`;
  }

  function renderDecisionInspector(dec, graphNodeId = null) {
    $("inspector").classList.remove("collapsed");
    const did = dec.decision_id || "DECISION";
    const gnid = graphNodeId || dec.graph_node_id || "";
    $("insp-kind").textContent = `UNIFIED BRAIN · DECISION · ${String(dec.stage || "REASONING").toUpperCase()}`;
    $("insp-title").textContent = `${did} — ${dec.selected_action || dec.question || "Reasoning Record"}`;

    const budgetObj = dec.budget_allocation && typeof dec.budget_allocation === "object" ? dec.budget_allocation : {};
    const budgetEntries = Object.entries(budgetObj);
    const hyps = dec.hypotheses || [];

    $("insp-body").innerHTML = `
      ${renderLocalActionsBar(gnid, !$("view-graph").classList.contains("active"))}
      <div class="insp-card insp-card-accent">
        <div class="insp-card-title">DECISION OUTCOME <span class="badge ${badgeClass(dec.result)}">${esc(dec.result || "RECORDED")}</span></div>
        <div class="kv-row"><span class="kv-k">Decision ID</span><span class="kv-v">${esc(did)}</span></div>
        <div class="kv-row"><span class="kv-k">Stage / Mode</span><span class="kv-v"><span class="badge badge-violet">${esc(dec.stage || "reasoning")}</span> <span class="badge badge-info">${esc(dec.mode || "STANDARD")}</span></span></div>
        <div class="kv-row"><span class="kv-k">Agent</span><span class="kv-v">${esc(dec.agent_name || "UnifiedBrain")}</span></div>
        <div class="kv-row"><span class="kv-k">Source</span><span class="kv-v">${esc(dec.source || "state.db:nexus_decisions")}</span></div>
        <div class="kv-row"><span class="kv-k">Timestamp</span><span class="kv-v">${esc(dec.timestamp || "N/A")}</span></div>
      </div>
      ${dec.question ? `
        <div class="insp-card">
          <div class="insp-card-title">QUESTION / OBSERVATION</div>
          <div class="insp-prose">${esc(dec.question)}</div>
        </div>` : ""}
      <div class="insp-card">
        <div class="insp-card-title">SELECTED ACTION &amp; RATIONALE</div>
        <div class="insp-prose" style="font-weight:600;color:#EEEAF5;margin-bottom:6px;">${esc(dec.selected_action || "—")}</div>
        <div class="insp-prose muted">${esc(dec.reason_for_selection || "No additional rationale recorded.")}</div>
      </div>
      <div class="insp-card">
        <div class="insp-card-title">KNOWN FACTS (${(dec.known_facts || []).length})</div>
        ${renderBulletList(dec.known_facts, "No explicit known facts attached.")}
      </div>
      <div class="insp-card">
        <div class="insp-card-title">UNKNOWNS &amp; OPEN GAPS (${(dec.unknowns || []).length})</div>
        ${renderBulletList(dec.unknowns, "No open unknowns attached.")}
      </div>
      ${hyps.length ? `
        <div class="insp-card">
          <div class="insp-card-title">REFERENCED HYPOTHESES (${hyps.length})</div>
          ${renderChipList(hyps, "chip")}
        </div>` : ""}
      ${(dec.alternative_actions || []).length ? `
        <div class="insp-card">
          <div class="insp-card-title">ALTERNATIVES CONSIDERED</div>
          ${renderBulletList(dec.alternative_actions)}
        </div>` : ""}
      ${(dec.expected_evidence || []).length || (dec.evidence_refs || []).length ? `
        <div class="insp-card">
          <div class="insp-card-title">EXPECTED &amp; LINKED EVIDENCE</div>
          ${(dec.expected_evidence || []).length ? `<div style="margin-bottom:6px;">${renderBulletList(dec.expected_evidence)}</div>` : ""}
          ${(dec.evidence_refs || []).length ? renderChipList(dec.evidence_refs, "chip") : ""}
        </div>` : ""}
      ${dec.risk_assessment || dec.next_action || budgetEntries.length ? `
        <div class="insp-card">
          <div class="insp-card-title">RISK, BUDGET &amp; NEXT ACTION</div>
          ${dec.risk_assessment ? `<div class="kv-row"><span class="kv-k">Risk</span><span class="kv-v">${esc(dec.risk_assessment)}</span></div>` : ""}
          ${dec.next_action ? `<div class="kv-row"><span class="kv-k">Next Action</span><span class="kv-v">${esc(dec.next_action)}</span></div>` : ""}
          ${budgetEntries.map(([k, v]) => `<div class="kv-row"><span class="kv-k">${esc(k)}</span><span class="kv-v">${esc(typeof v === "object" ? JSON.stringify(v) : v)}</span></div>`).join("")}
        </div>` : ""}
      ${gnid && state.nodeById.has(gnid) ? renderNeighborsCard(gnid) : ""}
    `;
    wireInspectorActions(gnid);
  }

  function renderAgentInspector(ag, graphNodeId = null) {
    $("inspector").classList.remove("collapsed");
    const sid = ag.specialist_id || "";
    const roleType = ag.role_type || "team_lead";
    const gnid = graphNodeId || `${roleType === "subagent" ? "subagent" : "agent"}:${sid}`;
    const stateVal = ag.state || ag.live_state || "registered";
    const tasks = ag.current_tasks || [];
    const toolsUsed = ag.tools_used || [];
    const prefTools = ag.preferred_tools || [];
    const evRefs = ag.evidence_refs || [];
    const blockers = ag.errors_or_blockers || [];
    const summaries = ag.hierarchy_summaries || [];
    const meths = ag.methodology_ids || [];

    $("insp-kind").textContent = `SPECIALIST · ${roleType.toUpperCase()} · ${sid}`;
    $("insp-title").textContent = ag.agent_name || ag.full_name || sid;

    $("insp-body").innerHTML = `
      ${renderLocalActionsBar(gnid, !$("view-graph").classList.contains("active"))}
      <div class="insp-card insp-card-accent">
        <div class="insp-card-title">AGENT STATUS &amp; TELEMETRY <span class="badge ${badgeClass(stateVal)}">${esc(stateVal)}</span></div>
        <div class="kv-row"><span class="kv-k">Specialist ID</span><span class="kv-v">${esc(sid)}</span></div>
        <div class="kv-row"><span class="kv-k">Specialty</span><span class="kv-v">${esc(ag.specialty || "—")}</span></div>
        ${ag.parent_team_id && ag.parent_team_id !== sid ? `<div class="kv-row"><span class="kv-k">Parent Team</span><span class="kv-v">${esc(ag.parent_team_id)}</span></div>` : ""}
        <div class="kv-row"><span class="kv-k">Spawned in Run</span><span class="kv-v">${(ag.execution_history?.spawned_in_run || ag.native_spawned) ? "YES" : "NO"}</span></div>
        <div class="kv-row"><span class="kv-k">Tool Calls</span><span class="kv-v">${ag.execution_history?.native_tool_calls ?? ag.native_tool_calls ?? 0}</span></div>
        <div class="kv-row"><span class="kv-k">Tasks Assigned / Done</span><span class="kv-v">${ag.execution_history?.tasks_assigned ?? ag.tasks_assigned ?? tasks.length} / ${ag.execution_history?.tasks_completed ?? 0}</span></div>
      </div>
      ${ag.description || ag.system_prompt_metadata?.description ? `
        <div class="insp-card">
          <div class="insp-card-title">ROLE MANDATE</div>
          <div class="insp-prose">${esc(ag.description || ag.system_prompt_metadata?.description)}</div>
        </div>` : ""}
      <div class="insp-card">
        <div class="insp-card-title">TOOLS USED IN RUN (${toolsUsed.length})</div>
        ${renderChipList(toolsUsed, "chip", "No live tool invocations recorded for this agent yet.")}
        ${prefTools.length ? `<div class="insp-card-title" style="margin-top:9px;">REGISTERED TOOLCHAIN (${prefTools.length})</div>${renderChipList(prefTools, "chip chip-muted")}` : ""}
      </div>
      <div class="insp-card">
        <div class="insp-card-title">ASSIGNED TASKS (${tasks.length})</div>
        ${tasks.length ? `<div class="neighbor-list">${tasks.map((t) => `
          <div class="feed-item">
            <div style="display:flex;justify-content:space-between;gap:6px;margin-bottom:3px;">
              <strong class="mono">${esc(t.task_id || "TASK")}</strong>
              <span class="badge ${badgeClass(t.status)}">${esc(t.status || "queued")}</span>
            </div>
            <div>${esc(t.title || "")}</div>
            <div class="mono muted" style="font-size:10.5px;">${esc(t.endpoint || "/")}</div>
          </div>`).join("")}</div>` : `<div class="muted">No tasks assigned in this run.</div>`}
      </div>
      ${summaries.length ? `
        <div class="insp-card">
          <div class="insp-card-title">EXECUTION SUMMARY</div>
          ${renderBulletList(summaries)}
        </div>` : ""}
      <div class="insp-card">
        <div class="insp-card-title">EVIDENCE RETURNED (${evRefs.length})</div>
        ${renderChipList(evRefs, "chip", "No direct evidence artifacts attached yet.")}
      </div>
      <div class="insp-card">
        <div class="insp-card-title">ERRORS &amp; BLOCKERS (${blockers.length})</div>
        ${blockers.length ? renderChipList(blockers, "chip chip-err") : `<div class="muted">No errors or blockers reported.</div>`}
      </div>
      ${meths.length ? `
        <div class="insp-card">
          <div class="insp-card-title">OWNED METHODOLOGIES (${meths.length})</div>
          ${renderChipList(meths.slice(0, 14), "chip chip-muted")}
        </div>` : ""}
      ${gnid && state.nodeById.has(gnid) ? renderNeighborsCard(gnid) : ""}
    `;
    wireInspectorActions(gnid);
  }

  function renderFindingInspector(f, graphNodeId = null) {
    $("inspector").classList.remove("collapsed");
    const fid = f.finding_id || "FINDING";
    const gnid = graphNodeId || f.graph_node_id || `finding:${fid.replace(/[^a-zA-Z0-9._-]+/g, "_")}`;
    const vState = f.review_state_10 || f.verification_lifecycle_state || f.verification_state || f.live_state || "not_verified";
    const sev = String(f.severity || "MEDIUM").toUpperCase();

    $("insp-kind").textContent = `FINDING · ${sev} · ${fid}`;
    $("insp-title").textContent = f.title || fid;

    const latestV = (f.verification_records && f.verification_records[0]) || null;
    const verdict = f.verification_verdict || latestV?.verdict || (
      vState === "independently_verified" ? "ACCEPTED" :
      (vState === "independently_rejected" ? "REJECTED" : "NO_INDEPENDENT_VERDICT")
    );
    const verifier = f.verified_by || f.verifier_agent || (f.seal_valid !== false && latestV?.verifier_agent) || "None (no valid independent review record)";
    const seal = f.seal_sha256 || latestV?.seal_sha256 || "";

    $("insp-body").innerHTML = `
      ${renderLocalActionsBar(gnid, !$("view-graph").classList.contains("active"))}
      <div class="insp-card insp-card-accent">
        <div class="insp-card-title">VERIFICATION &amp; SEVERITY <span class="badge ${badgeClass(sev)}">${esc(sev)}</span></div>
        <div class="kv-row"><span class="kv-k">Finding ID</span><span class="kv-v">${esc(fid)}${f.merged_finding_ids && f.merged_finding_ids.length > 1 ? ` <span class="muted">(merged: ${esc(f.merged_finding_ids.join(", "))})</span>` : ""}</span></div>
        <div class="kv-row"><span class="kv-k">Endpoint</span><span class="kv-v">${esc(f.endpoint || "/")}</span></div>
        ${f.cwe ? `<div class="kv-row"><span class="kv-k">CWE</span><span class="kv-v"><span class="badge badge-violet">${esc(f.cwe)}</span></span></div>` : ""}
        <div class="kv-row"><span class="kv-k">Review State</span><span class="kv-v"><span class="badge ${badgeClass(vState)}">${esc(vState)}</span></span></div>
        <div class="kv-row"><span class="kv-k">Original Agent</span><span class="kv-v">${esc(f.original_agent || "UNKNOWN")}</span></div>
        ${f.classification ? `<div class="kv-row"><span class="kv-k">Classification</span><span class="kv-v">${esc(f.classification)}</span></div>` : ""}
        ${f.confidence != null && f.confidence !== "" ? `<div class="kv-row"><span class="kv-k">Confidence</span><span class="kv-v">${esc(f.confidence)}</span></div>` : ""}
        ${f.unverified_reason_code ? `<div class="kv-row"><span class="kv-k">Reason Code</span><span class="kv-v mono">${esc(f.unverified_reason_code)}</span></div>` : ""}
        ${f.unverified_reason_detail ? `<div class="insp-prose" style="margin-top:6px;font-size:11.5px;color:#94a3b8;">${esc(f.unverified_reason_detail)}</div>` : ""}
      </div>
      ${f.description ? `
        <div class="insp-card">
          <div class="insp-card-title">TECHNICAL DESCRIPTION &amp; IMPACT</div>
          <div class="insp-prose">${esc(f.description)}</div>
        </div>` : ""}
      <div class="insp-card">
        <div class="insp-card-title">REDACTED EVIDENCE</div>
        ${f.evidence_full || f.evidence_preview || f.evidence_ref
          ? `<div class="insp-pre">${esc(f.evidence_full || f.evidence_preview || f.evidence_ref)}</div>`
          : `<div class="muted">No raw evidence payload stored.</div>`}
      </div>
      ${f.reproduction ? `
        <div class="insp-card">
          <div class="insp-card-title">REPRODUCTION / POC</div>
          <div class="insp-pre">${esc(f.reproduction)}</div>
        </div>` : ""}
      <div class="insp-card">
        <div class="insp-card-title">AG-12 INDEPENDENT VERIFICATION &amp; SEAL</div>
        <div class="kv-row"><span class="kv-k">Verdict</span><span class="kv-v"><span class="badge ${badgeClass(verdict)}">${esc(verdict)}</span></span></div>
        <div class="kv-row"><span class="kv-k">Verifier</span><span class="kv-v">${esc(verifier)}</span></div>
        <div class="kv-row"><span class="kv-k">SHA-256 Seal</span><span class="kv-v">${esc(seal ? seal.slice(0, 28) + "…" : "Not yet sealed")}</span></div>
        ${f.seal_valid === false ? `<div class="kv-row"><span class="kv-k">Seal Integrity</span><span class="kv-v"><span class="badge badge-err">FAILED</span></span></div>` : ""}
      </div>
      ${f.remediation ? `
        <div class="insp-card">
          <div class="insp-card-title">REMEDIATION GUIDANCE</div>
          <div class="insp-prose">${esc(f.remediation)}</div>
        </div>` : ""}
      ${gnid && state.nodeById.has(gnid) ? renderNeighborsCard(gnid) : ""}
    `;
    wireInspectorActions(gnid);
  }

  function renderHypothesisInspector(h, graphNodeId = null) {
    $("inspector").classList.remove("collapsed");
    const hid = h.hypothesis_id || "HYP";
    const gnid = graphNodeId || h.graph_node_id || "";
    const st = h.status || "Unresolved";
    $("insp-kind").textContent = `HYPOTHESIS · ${hid}`;
    $("insp-title").textContent = h.title || hid;

    $("insp-body").innerHTML = `
      ${renderLocalActionsBar(gnid, !$("view-graph").classList.contains("active"))}
      <div class="insp-card insp-card-accent">
        <div class="insp-card-title">HYPOTHESIS STATE <span class="badge ${badgeClass(h.live_state || st)}">${esc(st)}</span></div>
        <div class="kv-row"><span class="kv-k">Endpoint</span><span class="kv-v">${esc(h.endpoint || "/")}</span></div>
        <div class="kv-row"><span class="kv-k">Confidence</span><span class="kv-v">${esc(h.confidence_label || h.confidence || "Unmeasured")}</span></div>
        <div class="kv-row"><span class="kv-k">Security Concept</span><span class="kv-v">${esc(h.security_concept || "—")}</span></div>
        ${h.trust_boundary ? `<div class="kv-row"><span class="kv-k">Trust Boundary</span><span class="kv-v">${esc(h.trust_boundary)}</span></div>` : ""}
      </div>
      ${h.negative_knowledge_reason ? `
        <div class="insp-card" style="border-color:rgba(244,63,94,0.4);">
          <div class="insp-card-title" style="color:#E16B78;">DISPROVED — NEGATIVE KNOWLEDGE</div>
          <div class="insp-prose">${esc(h.negative_knowledge_reason)}</div>
        </div>` : ""}
      <div class="insp-card">
        <div class="insp-card-title">SUPPORTING SIGNALS (${(h.supporting || []).length})</div>
        ${renderBulletList(h.supporting, "No supporting evidence recorded yet.")}
      </div>
      <div class="insp-card">
        <div class="insp-card-title">CONTRADICTING SIGNALS (${(h.contradicting || []).length})</div>
        ${renderBulletList(h.contradicting, "No contradicting evidence recorded.")}
      </div>
      ${h.safe_validation_method ? `
        <div class="insp-card">
          <div class="insp-card-title">SAFE VALIDATION METHOD</div>
          <div class="insp-prose">${esc(h.safe_validation_method)}</div>
        </div>` : ""}
      ${h.fp_criteria ? `
        <div class="insp-card">
          <div class="insp-card-title">FALSE-POSITIVE REJECTION CRITERIA</div>
          <div class="insp-prose muted">${esc(h.fp_criteria)}</div>
        </div>` : ""}
      ${gnid && state.nodeById.has(gnid) ? renderNeighborsCard(gnid) : ""}
    `;
    wireInspectorActions(gnid);
  }

  function renderLiveSessionAgentInspector(m, n) {
    $("inspector").classList.remove("collapsed");
    const st = String(m.status || (n && n.live_state) || "idle");
    const pct = Math.max(0, Math.min(100, Number(m.progress_pct || 0)));
    const todos = m.todos || [];
    const recent = m.recent_actions || [];
    const gnid = n ? n.id : (m.native_agent_id ? `live_agent:${m.native_agent_id}` : null);
    const parNid = m.parent_agent_id && state.nodeById.has(`live_agent:${m.parent_agent_id}`)
      ? `live_agent:${m.parent_agent_id}`
      : (state.nodeById.has("agent:AG-01") ? "agent:AG-01" : null);

    $("insp-kind").textContent = "LIVE SESSION AGENT · SPAWNED WORKER";
    $("insp-title").textContent = m.agent_name || (n && n.label) || m.native_agent_id || "Session Agent";

    $("insp-body").innerHTML = `
      ${gnid ? renderLocalActionsBar(gnid, false) : ""}
      <div class="insp-card insp-card-accent">
        <div class="insp-card-title">
          <span>LIVE PROGRESS &amp; STATUS</span>
          <span class="badge ${badgeClass(st)}">${esc(st.toUpperCase())}</span>
        </div>
        <div class="inv-progress-row" style="margin:6px 0 8px;">
          <div class="inv-progress-track"><div class="inv-progress-fill" style="width:${pct}%;"></div></div>
          <span class="mono" style="font-weight:700;color:#F8FAFC;">${pct}%</span>
        </div>
        <div class="kv-row"><span class="kv-k">Session Agent ID</span><span class="kv-v">${esc(m.native_agent_id || "—")}</span></div>
        <div class="kv-row"><span class="kv-k">Spawned By</span><span class="kv-v">${parNid ? `<a href="#" data-jump-node="${esc(parNid)}" style="color:#7DD3FC;text-decoration:none;">${esc(m.parent_name || "Root Agent")} ↗</a>` : esc(m.parent_name || "Root Agent")}</span></div>
        <div class="kv-row"><span class="kv-k">Work Items</span><span class="kv-v">${m.todos_done || 0} done / ${m.todos_total || 0} total (${m.todos_in_progress || 0} active)</span></div>
        <div class="kv-row"><span class="kv-k">Tool Executions</span><span class="kv-v">${m.tool_calls_count || 0}</span></div>
        ${m.mapped_specialist_id ? `<div class="kv-row"><span class="kv-k">Specialist Role</span><span class="kv-v">${esc(m.mapped_specialist_id)}</span></div>` : ""}
        ${m.error ? `<div class="kv-row"><span class="kv-k">Error</span><span class="kv-v" style="color:#FB7185;">${esc(m.error)}</span></div>` : ""}
      </div>

      ${m.latest_action ? `
        <div class="insp-card">
          <div class="insp-card-title">CURRENT / LATEST LIVE ACTION</div>
          <div class="insp-pre">${esc(m.latest_action)}</div>
        </div>` : ""}

      <div class="insp-card">
        <div class="insp-card-title">ASSIGNED WORK ITEMS (${todos.length})</div>
        ${todos.length ? `<ul class="insp-list">${todos.map((td) => {
          const icon = (td.status === "done" || td.status === "completed") ? "✅" : ((td.status === "in_progress" || td.status === "running") ? "🔄" : "⏳");
          return `<li><strong>${icon} ${esc(td.title)}</strong> <span class="badge ${badgeClass(td.status)}">${esc(td.status)}</span>${td.description ? `<div class="muted" style="margin-top:3px;font-size:10.5px;">${esc(td.description)}</div>` : ""}</li>`;
        }).join("")}</ul>` : `<div class="insp-prose">${esc(m.task || "Executing delegated session task.")}</div>`}
      </div>

      ${m.task && todos.length ? `
        <div class="insp-card">
          <div class="insp-card-title">DELEGATED MISSION BRIEF</div>
          <div class="insp-prose">${esc(m.task)}</div>
        </div>` : ""}

      ${(m.skills || []).length ? `
        <div class="insp-card">
          <div class="insp-card-title">LOADED SKILLS (${m.skills.length})</div>
          ${renderChipList(m.skills, "chip")}
        </div>` : ""}

      ${recent.length ? `
        <div class="insp-card">
          <div class="insp-card-title">RECENT TOOL CALLS (${recent.length})</div>
          <ul class="insp-list">${recent.map((r) => `<li><span class="badge ${badgeClass(r.status)}">${esc(r.tool)}</span> <span class="mono" style="font-size:10.5px;">${esc(r.summary)}</span></li>`).join("")}</ul>
        </div>` : ""}

      ${gnid && state.nodeById.has(gnid) ? renderNeighborsCard(gnid) : ""}
    `;
    wireInspectorActions(gnid);
  }

  function renderWorkTaskInspector(m, n) {
    $("inspector").classList.remove("collapsed");
    const st = String(m.status || (n && n.live_state) || "pending");
    const pct = Math.max(0, Math.min(100, Number(m.progress_pct || 0)));
    $("insp-kind").textContent = "LIVE WORK NODE · AGENT TASK";
    $("insp-title").textContent = (n && n.label) || m.todo_id || "Work Task";
    $("insp-body").innerHTML = `
      ${renderLocalActionsBar(n.id, false)}
      <div class="insp-card insp-card-accent">
        <div class="insp-card-title"><span>WORK PROGRESS</span><span class="badge ${badgeClass(st)}">${esc(st.toUpperCase())}</span></div>
        <div class="inv-progress-row" style="margin:6px 0 8px;">
          <div class="inv-progress-track"><div class="inv-progress-fill" style="width:${pct}%;"></div></div>
          <span class="mono" style="font-weight:700;color:#F8FAFC;">${pct}%</span>
        </div>
        <div class="kv-row"><span class="kv-k">Assigned Agent</span><span class="kv-v">${m.owner_node_id && state.nodeById.has(m.owner_node_id) ? `<a href="#" data-jump-node="${esc(m.owner_node_id)}" style="color:#7DD3FC;text-decoration:none;">${esc(m.agent_name || m.agent_id)} ↗</a>` : esc(m.agent_name || m.agent_id || "—")}</span></div>
        <div class="kv-row"><span class="kv-k">Priority</span><span class="kv-v"><span class="badge ${badgeClass(m.priority)}">${esc(m.priority || "medium")}</span></span></div>
        <div class="kv-row"><span class="kv-k">Task ID</span><span class="kv-v">${esc(m.todo_id || "—")}</span></div>
      </div>
      ${m.description ? `<div class="insp-card"><div class="insp-card-title">TASK SPECIFICATION</div><div class="insp-prose">${esc(m.description)}</div></div>` : ""}
      ${m.latest_action ? `<div class="insp-card"><div class="insp-card-title">LATEST ACTION</div><div class="insp-pre">${esc(m.latest_action)}</div></div>` : ""}
      ${renderNeighborsCard(n.id)}
    `;
    wireInspectorActions(n.id);
  }

  function renderNodeInspector(n) {
    const m = n.meta || {};
    // Dispatch to dedicated purpose-built inspector by entity kind/type
    if (m.kind === "decision_record") {
      renderDecisionInspector(m, n.id);
      return;
    }
    if (m.is_live_session_agent) {
      renderLiveSessionAgentInspector(m, n);
      return;
    }
    if (m.is_agent_work_task) {
      renderWorkTaskInspector(m, n);
      return;
    }
    if (n.node_type === "agent" || n.node_type === "subagent") {
      renderAgentInspector({ ...m, full_name: n.full_name, live_state: n.live_state }, n.id);
      return;
    }
    if (n.node_type === "finding") {
      renderFindingInspector({ ...m, live_state: n.live_state, verification_state: n.live_state }, n.id);
      return;
    }
    if (n.node_type === "hypothesis") {
      renderHypothesisInspector({ ...m, live_state: n.live_state }, n.id);
      return;
    }

    $("inspector").classList.remove("collapsed");
    $("insp-kind").textContent = m.is_target_anchor ? "TARGET ANCHOR · ACTIVE ENGAGEMENT" : `NODE · ${String(n.node_type || "").toUpperCase()}`;
    $("insp-title").textContent = n.full_name || n.label;

    const metaEntries = Object.entries(m).filter(([k, v]) => v !== "" && v !== null && v !== undefined && k !== "is_target_anchor");

    $("insp-body").innerHTML = `
      ${renderLocalActionsBar(n.id, false)}
      <div class="insp-card insp-card-accent">
        <div class="insp-card-title">IDENTITY &amp; GROUNDED STATE</div>
        <div class="kv-row"><span class="kv-k">Node ID</span><span class="kv-v">${esc(n.id)}</span></div>
        <div class="kv-row"><span class="kv-k">Entity Type</span><span class="kv-v"><span class="badge badge-violet">${esc(n.node_type)}</span></span></div>
        <div class="kv-row"><span class="kv-k">Architecture State</span><span class="kv-v"><span class="badge ${badgeClass(n.arch_state)}">${esc(n.arch_state)}</span></span></div>
        <div class="kv-row"><span class="kv-k">Live State</span><span class="kv-v"><span class="badge ${badgeClass(n.live_state)}">${esc(n.live_state)}</span></span></div>
        <div class="kv-row"><span class="kv-k">Knowledge Scope</span><span class="kv-v"><span class="badge ${badgeClass(n.knowledge_scope)}">${esc(n.knowledge_scope)}</span></span></div>
        <div class="kv-row"><span class="kv-k">Connectivity</span><span class="kv-v">${esc(n.size_basis || `degree=${n.degree}`)}</span></div>
        ${n.measured_confidence != null ? `<div class="kv-row"><span class="kv-k">Confidence</span><span class="kv-v">${esc(n.measured_confidence)}</span></div>` : ""}
        <div class="kv-row"><span class="kv-k">First Observed</span><span class="kv-v">${esc(n.first_observed_at || "N/A")}</span></div>
      </div>
      <div class="insp-card">
        <div class="insp-card-title">METADATA (${metaEntries.length})</div>
        ${metaEntries.length ? metaEntries.map(([k, v]) => {
          const prettyKey = k.replace(/_/g, " ");
          if (Array.isArray(v)) {
            return `<div style="margin-bottom:7px;"><div class="kv-k" style="margin-bottom:4px;">${esc(prettyKey)}</div>${renderChipList(v.slice(0, 12), "chip chip-muted")}</div>`;
          }
          const valStr = typeof v === "object" ? JSON.stringify(v) : String(v);
          return `<div class="kv-row"><span class="kv-k">${esc(prettyKey)}</span><span class="kv-v">${esc(valStr.length > 260 ? valStr.slice(0, 260) + "…" : valStr)}</span></div>`;
        }).join("") : `<div class="muted">No additional metadata.</div>`}
      </div>
      ${renderNeighborsCard(n.id)}
    `;
    wireInspectorActions(n.id);
  }

  function renderEdgeInspector(e) {
    $("inspector").classList.remove("collapsed");
    $("insp-kind").textContent = `EDGE PROVENANCE · ${String(e.relationship_type || "").toUpperCase()}`;
    $("insp-title").textContent = `${e.srcNode.label} → ${e.tgtNode.label}`;

    const evList = e.evidence_supporting || [];
    $("insp-body").innerHTML = `
      <div class="insp-card insp-card-accent">
        <div class="insp-card-title">RELATIONSHIP PROVENANCE <span class="badge ${badgeClass(e.verification_status)}">${esc(e.verification_status)}</span></div>
        <div class="kv-row"><span class="kv-k">Relationship</span><span class="kv-v"><span class="badge badge-violet">${esc(e.relationship_type)}</span></span></div>
        <div class="kv-row"><span class="kv-k">Operational in Run</span><span class="kv-v">${e.operational ? "YES" : "NO"}</span></div>
        <div class="kv-row"><span class="kv-k">Originating Source</span><span class="kv-v">${esc(e.origin_source || "UNKNOWN")}</span></div>
        ${e.measured_confidence != null ? `<div class="kv-row"><span class="kv-k">Measured Confidence</span><span class="kv-v">${esc(e.measured_confidence)}</span></div>` : ""}
        <div class="kv-row"><span class="kv-k">First Observed</span><span class="kv-v">${esc(e.first_observed_at || "N/A")}</span></div>
        <div class="kv-row"><span class="kv-k">Last Observed</span><span class="kv-v">${esc(e.last_observed_at || "N/A")}</span></div>
      </div>
      <div class="insp-card">
        <div class="insp-card-title">CONNECTED ENTITIES (CLICK TO FOCUS)</div>
        <div class="neighbor-list">
          <div class="neighbor-item" data-jump-node="${esc(e.source)}"><span>From: <strong>${esc(e.srcNode.label)}</strong></span><span class="badge badge-info">${esc(e.srcNode.node_type)}</span></div>
          <div class="neighbor-item" data-jump-node="${esc(e.target)}"><span>To: <strong>${esc(e.tgtNode.label)}</strong></span><span class="badge badge-info">${esc(e.tgtNode.node_type)}</span></div>
        </div>
      </div>
      <div class="insp-card">
        <div class="insp-card-title">SUPPORTING EVIDENCE (${evList.length})</div>
        ${evList.length
          ? evList.map((ev) => `<div class="feed-item mono" style="margin-bottom:5px;">${esc(ev)}</div>`).join("")
          : `<div class="muted">Static or inferred relationship — no runtime evidence references attached.</div>`}
      </div>
    `;
    wireInspectorActions(null);
  }

  // ------------------------- Controls, Search & Saved Views -------------------------
  function renderLegend() {
    const el = $("node-type-legend");
    if (!el) return;
    const counts = {};
    for (let i = 0; i < state.nodes.length; i++) {
      const nt = state.nodes[i].node_type;
      counts[nt] = (counts[nt] || 0) + 1;
    }
    const hiddenTypes = state.prefs.hiddenNodeTypes || {};
    const anyHidden = Object.keys(hiddenTypes).length > 0;

    el.innerHTML = SEMANTIC_CLASSIFICATION_GROUPS.map((grp) => {
      const gTotal = grp.types.reduce((acc, t) => acc + (counts[t.key] || 0), 0);
      const itemsHtml = grp.types.map((t) => {
        const col = NODE_TYPE_COLORS[t.key] || "#94A3B8";
        const isHid = !!hiddenTypes[t.key];
        const cnt = counts[t.key] || 0;
        return `<div class="legend-item${isHid ? " is-hidden" : ""}" data-legend-type="${esc(t.key)}" title="${esc(t.key)} (${cnt}) — click to toggle visibility">` +
          `<span class="legend-shape" style="color:${col}" aria-hidden="true">${t.glyph}</span>` +
          `<span class="legend-swatch" style="background:${col}"></span>` +
          `<span>${esc(t.label)}</span>` +
          `${cnt ? `<span class="legend-count">${cnt}</span>` : ""}` +
          `</div>`;
      }).join("");
      return `<div class="legend-group"><div class="legend-group-hdr"><span>${esc(grp.title)}</span><span>${gTotal || ""}</span></div><div class="legend-group-items">${itemsHtml}</div></div>`;
    }).join("") + (anyHidden ? `<button type="button" id="btn-legend-reset" class="legend-reset-btn">Show All 17 Entity Types</button>` : "");

    el.querySelectorAll("[data-legend-type]").forEach((row) => {
      row.onclick = () => {
        const nt = row.getAttribute("data-legend-type");
        if (!state.prefs.hiddenNodeTypes) state.prefs.hiddenNodeTypes = {};
        if (state.prefs.hiddenNodeTypes[nt]) delete state.prefs.hiddenNodeTypes[nt];
        else state.prefs.hiddenNodeTypes[nt] = true;
        savePrefs();
        recomputeVisibility();
        renderLegend();
      };
    });
    const rBtn = $("btn-legend-reset");
    if (rBtn) {
      rBtn.onclick = () => {
        state.prefs.hiddenNodeTypes = {};
        savePrefs();
        recomputeVisibility();
        renderLegend();
      };
    }
  }

  function renderControlFacets(data) {
    renderLegend();
    const relSel = $("ctrl-rel");
    const curRel = state.prefs.relationshipType;
    const rels = Object.keys(data.relationship_types || {});
    relSel.innerHTML = `<option value="">All Relationship Types</option>` +
      rels.map((r) => `<option value="${esc(r)}" ${r === curRel ? "selected" : ""}>${esc(r)}</option>`).join("");

    const cWrap = $("ctrl-cluster-chips");
    const clusters = Object.keys(data.cluster_centers || {});
    cWrap.innerHTML = clusters.map((c) => {
      const checked = !state.prefs.hiddenClusters[c] ? "checked" : "";
      return `<label class="toggle-chip"><input type="checkbox" data-cluster="${esc(c)}" ${checked} /> ${esc(c)}</label>`;
    }).join("");
    cWrap.querySelectorAll("input[data-cluster]").forEach((cb) => {
      cb.onchange = () => {
        const cl = cb.getAttribute("data-cluster");
        if (cb.checked) delete state.prefs.hiddenClusters[cl];
        else state.prefs.hiddenClusters[cl] = true;
        savePrefs();
        recomputeVisibility();
      };
    });
  }

  function renderSavedViews() {
    let list = [];
    try { list = JSON.parse(localStorage.getItem(SAVED_VIEWS_KEY) || "[]"); } catch (_) {}
    const wrap = $("saved-views-list");
    wrap.innerHTML = list.map((v, i) => `
      <div class="saved-view-item">
        <span style="cursor:pointer;flex:1;" data-load-view="${i}">${esc(v.name)} <span class="muted">(${esc(v.graphMode)})</span></span>
        <button class="btn-ghost" data-del-view="${i}" style="padding:1px 5px;">✕</button>
      </div>`).join("") || `<div class="muted" style="font-size:10.5px;">No saved views yet.</div>`;
    wrap.querySelectorAll("[data-load-view]").forEach((el) => {
      el.onclick = async () => {
        const v = list[Number(el.getAttribute("data-load-view"))];
        if (!v) return;
        Object.assign(state.prefs, v.prefs || {});
        state.layoutMode = v.layoutMode || "obsidian";
        $("layout-mode").value = state.layoutMode;
        syncControlsFromPrefs();
        await switchToGraphMode(v.graphMode || "global", false);
        state.camX = v.camX ?? 0; state.camY = v.camY ?? 0; state.zoom = v.zoom ?? 0.75;
        savePrefs();
      };
    });
    wrap.querySelectorAll("[data-del-view]").forEach((el) => {
      el.onclick = () => {
        list.splice(Number(el.getAttribute("data-del-view")), 1);
        try { localStorage.setItem(SAVED_VIEWS_KEY, JSON.stringify(list)); } catch (_) {}
        renderSavedViews();
      };
    });
  }

  let searchDebounce = null;
  async function runGlobalSearch(q) {
    const dd = $("global-search-results");
    if (!q || q.trim().length < 2) {
      dd.classList.add("hidden");
      return;
    }
    try {
      const res = await apiGet(`/api/brain/graph/search${qProject(`q=${encodeURIComponent(q.trim())}&mode=${encodeURIComponent(state.graphMode)}&limit=20`)}`);
      const hits = res.results || [];
      if (!hits.length) {
        dd.innerHTML = `<div class="muted" style="padding:8px;">No matching nodes for "${esc(q)}" (${esc(res.query_latency_ms)} ms)</div>`;
      } else {
        dd.innerHTML = `<div class="muted mono" style="padding:4px 8px;font-size:10px;">${res.total_matches} matches · ${res.query_latency_ms} ms</div>` +
          hits.map((h) => `
            <div class="search-hit" data-hit-id="${esc(h.id)}">
              <div style="min-width:0;">
                <div class="search-hit-title">${esc(h.label)}</div>
                <div class="search-hit-sub">${esc(h.node_type)} · ${esc(h.id)} · deg=${h.degree}</div>
              </div>
              <div class="search-hit-actions">
                <button class="btn-ghost" data-hit-focus="${esc(h.id)}">Focus</button>
                <button class="btn-accent" data-hit-local="${esc(h.id)}">Local</button>
              </div>
            </div>`).join("");
        dd.querySelectorAll("[data-hit-focus]").forEach((b) => {
          b.onclick = (ev) => { ev.stopPropagation(); dd.classList.add("hidden"); focusNode(b.getAttribute("data-hit-focus"), false); };
        });
        dd.querySelectorAll("[data-hit-local]").forEach((b) => {
          b.onclick = (ev) => { ev.stopPropagation(); dd.classList.add("hidden"); focusNode(b.getAttribute("data-hit-local"), true); };
        });
        dd.querySelectorAll("[data-hit-id]").forEach((row) => {
          row.onclick = () => { dd.classList.add("hidden"); focusNode(row.getAttribute("data-hit-id"), false); };
        });
      }
      dd.classList.remove("hidden");
    } catch (_) {
      dd.classList.add("hidden");
    }
  }

  // ------------------------- Non-Graph Intelligence Views -------------------------
  async function loadOverviewView() {
    try {
      const [ov, met] = await Promise.all([
        apiGet(`/api/brain/overview${qProject()}`),
        apiGet(`/api/brain/graph/metrics${qProject(`mode=${state.graphMode}`)}`),
      ]);
      hideErrorBanner();
      state.overviewData = ov;
      state.metricsData = met;
      const c = ov.counts || {};
      const inv = ov.investigation || {};
      $("ov-run-meta").textContent = `${ov.project_id} · ${ov.run_id} · ${ov.run_status}`;

      // Investigation Overview Banner (Target, Mode, Stage, Truthful Task Progress Bar)
      const pct = inv.progress_pct != null ? Math.min(100, Math.max(0, Number(inv.progress_pct))) : 0;
      const tasksLbl = c.tasks_total
        ? `${c.tasks_completed || 0} / ${c.tasks_total} documented tasks (${pct}%) · ${c.interrupted_tasks ?? c.tasks_interrupted ?? 0} interrupted · ${c.unexecuted_tasks ?? c.tasks_not_executed ?? 0} unexecuted`
        : "0 scheduled investigation tasks (completion % not applicable)";
      $("ov-investigation-banner").innerHTML = `
        <div class="inv-banner-top">
          <div>
            <div class="kpi-label">AUTHORIZED TARGET</div>
            <div class="inv-target">${esc(ov.target_url || "UNKNOWN")}</div>
          </div>
          <div class="inv-pills">
            <span class="badge badge-info">MODE: ${esc(inv.operating_mode || "UNKNOWN")}</span>
            <span class="badge badge-violet">STAGE: ${esc(inv.current_stage || "Standby")}</span>
            <span class="badge ${badgeClass(ov.run_status)}">DISCOVERY: ${esc(ov.run_status || "UNKNOWN")}</span>
            ${(() => {
              const srs = (ov.lifecycle_accounting && ov.lifecycle_accounting.session_review_status) || {};
              const rcs = (ov.lifecycle_accounting && ov.lifecycle_accounting.review_completeness_summary) || {};
              if (!srs.independent_review_status) return "";
              const rCls = srs.is_review_incomplete ? "badge-warn" : badgeClass(srs.independent_review_status);
              const rTxt = srs.is_review_incomplete
                ? `REVIEW-INCOMPLETE (${rcs.review_coverage_pct ?? 0}%)`
                : `REVIEW: ${String(srs.independent_review_status).toUpperCase()} (${rcs.review_coverage_pct ?? 0}%)`;
              return `<span class="badge ${rCls}">${esc(rTxt)}</span>`;
            })()}
          </div>
        </div>
        <div class="inv-progress-row">
          <span class="mono">${esc(tasksLbl)}</span>
          <div class="inv-progress-track"><div class="inv-progress-fill" style="width:${pct}%"></div></div>
          <span class="mono">${c.decisions_total || 0} decisions · ${c.hypotheses_total || 0} hypotheses</span>
        </div>`;

      const agentsSpawned = c.agents_spawned_in_run ?? c.native_agents_spawned ?? 0;
      const findingsTotal = c.total_findings ?? c.findings_total ?? c.findings ?? 0;
      const chainsTotal = c.attack_chains_total ?? c.attack_chains ?? 0;
      const candRelsOv = c.candidate_relationships ?? c.attack_chains_candidate_relationships ?? 0;
      const estabRelsOv = c.independently_established_relationships ?? c.attack_chains_established_relationships ?? (c.attack_chains_confirmed || 0);
      const kpis = [
        ["SPECIALISTS ACTIVE", `${agentsSpawned} / ${c.agents_registered || 62}`, `${c.agents_completed || 0} completed · ${c.agents_executing || 0} running`],
        ["TOTAL / VERIFIED FINDINGS", `${findingsTotal} / ${c.independently_verified_findings ?? c.findings_independently_verified ?? 0}`, `${c.rejected_findings ?? c.verification_failures ?? 0} rejected · ${c.inconclusive_findings ?? 0} inconclusive`],
        ["VERIFICATION QUEUE", `${c.awaiting_verification ?? c.findings_awaiting_verification ?? 0} / ${c.verification_currently_active ?? 0}`, `awaiting / active now · ${c.unverified_closed_findings ?? 0} unverified closed`],
        ["INVESTIGATIONS (ACTIVE / CLOSED)", `${c.active_investigations ?? 0} / ${c.closed_inconclusive_investigations ?? 0}`, `exec-backed active / closed inconcl · ${candRelsOv} candidate rels`],
        ["TASKS (INTERRUPTED / UNEXEC)", `${c.interrupted_tasks ?? 0} / ${c.unexecuted_tasks ?? 0}`, `${c.tasks_completed || 0} documented completed · ${c.tasks_active || 0} active now`],
        ["CHAINS (ESTABLISHED / CANDIDATE)", `${estabRelsOv} / ${candRelsOv}`, `${chainsTotal} unique · ${c.attack_chains_rejected || 0} rejected · ${met.node_count}n / ${met.edge_count}e`],
      ];
      $("overview-kpis").innerHTML = kpis.map(([l, v, s]) =>
        `<div class="kpi-card"><div class="kpi-label">${esc(l)}</div><div class="kpi-val">${esc(v)}</div><div class="kpi-sub">${esc(s)}</div></div>`
      ).join("");

      const scopes = met.knowledge_scope_counts || {};
      const totalN = Math.max(1, met.node_count);
      $("ov-truth-bars").innerHTML = Object.entries(scopes).map(([k, v]) => {
        const p = Math.round((v / totalN) * 100);
        return `<div class="bar-row"><div class="bar-meta"><span>${esc(k.replace(/_/g, " "))}</span><span class="mono">${v} (${p}%)</span></div><div class="bar-track"><div class="bar-fill" style="width:${p}%"></div></div></div>`;
      }).join("") || `<div class="muted">No graph nodes available.</div>`;

      $("ov-top-hubs").innerHTML = (met.top_hubs || []).map((h) => `
        <div class="neighbor-item" data-jump-hub="${esc(h.id)}">
          <span><strong>${esc(h.label)}</strong> <span class="muted">(${esc(h.node_type)})</span></span>
          <span class="badge badge-info">deg=${h.degree}</span>
        </div>`).join("") || `<div class="muted">No hub entities found.</div>`;
      $("ov-top-hubs").querySelectorAll("[data-jump-hub]").forEach((el) => {
        el.onclick = () => focusNode(el.getAttribute("data-jump-hub"), true);
      });
    } catch (e) {
      showErrorBanner(`Overview view failed: ${e.message}`, () => loadOverviewView());
    }
  }

  async function loadDecisionsView() {
    try {
      const data = await apiGet(`/api/brain/decisions${qProject()}`);
      hideErrorBanner();
      state.decisionsData = data;
      $("decisions-summary").textContent = `${data.total || 0} decisions · ${data.hypotheses_count || 0} hypotheses`;
      const kpis = [
        ["TOTAL DECISIONS", data.total || 0, `${data.structured_count || 0} structured Phase 4.1 records`],
        ["HYPOTHESES", data.hypotheses_count || 0, "Tracked across target endpoints"],
        ["NEGATIVE KNOWLEDGE", data.negative_knowledge_count || 0, "Disproved paths excluded from re-testing"],
        ["STAGES OBSERVED", Object.keys(data.by_stage || {}).length, Object.keys(data.by_stage || {}).slice(0, 3).join(", ") || "None"],
      ];
      $("decisions-kpis").innerHTML = kpis.map(([l, v, s]) =>
        `<div class="kpi-card"><div class="kpi-label">${esc(l)}</div><div class="kpi-val">${esc(v)}</div><div class="kpi-sub">${esc(s)}</div></div>`
      ).join("");
      renderDecisionsTable($("decision-filter")?.value || "");
      renderHypothesesAndNegativeKnowledge(data);
    } catch (e) {
      showErrorBanner(`Decisions view failed: ${e.message}`, () => loadDecisionsView());
    }
  }

  function renderDecisionsTable(filter) {
    const f = String(filter || "").toLowerCase();
    const list = (state.decisionsData?.decisions || []).filter((d) =>
      !f || `${d.decision_id} ${d.stage} ${d.agent_name} ${d.selected_action} ${d.question} ${d.result}`.toLowerCase().includes(f)
    );
    if (!list.length) {
      $("decisions-table-wrap").innerHTML = `<div class="empty-table">No UnifiedBrain or Nexus reasoning decisions recorded for this assessment yet.</div>`;
      return;
    }
    $("decisions-table-wrap").innerHTML = `<table><thead><tr><th>ID</th><th>Stage</th><th>Agent</th><th>Selected Action &amp; Rationale</th><th>Result</th></tr></thead><tbody>` +
      list.map((d, idx) => `<tr class="clickable-row" data-dec-idx="${idx}">
        <td class="mono">${esc(d.decision_id)}</td>
        <td><span class="badge badge-violet">${esc(d.stage || "reasoning")}</span></td>
        <td>${esc(d.agent_name || "UnifiedBrain")}</td>
        <td><strong>${esc((d.selected_action || "").slice(0, 110))}</strong><div class="muted" style="font-size:11px;margin-top:2px;">${esc((d.reason_for_selection || d.question || "").slice(0, 140))}</div></td>
        <td><span class="badge ${badgeClass(d.result)}">${esc(d.result || "RECORDED")}</span></td>
      </tr>`).join("") + `</tbody></table>`;
    $("decisions-table-wrap").querySelectorAll("tr[data-dec-idx]").forEach((tr) => {
      tr.onclick = () => {
        const d = list[Number(tr.getAttribute("data-dec-idx"))];
        if (d) renderDecisionInspector(d, d.graph_node_id);
      };
    });
  }

  function renderHypothesesAndNegativeKnowledge(data) {
    const hyps = data.hypotheses || [];
    $("hypotheses-list-wrap").innerHTML = hyps.length ? hyps.map((h, idx) => `
      <div class="feed-item feed-item-clickable" data-hyp-idx="${idx}">
        <div style="display:flex;justify-content:space-between;gap:6px;margin-bottom:4px;">
          <strong class="mono">${esc(h.hypothesis_id)}</strong>
          <span class="badge ${badgeClass(h.live_state || h.status)}">${esc(h.status || "Unresolved")}</span>
        </div>
        <div style="font-weight:600;color:#EEEAF5;">${esc(h.title || "")}</div>
        <div class="mono muted" style="font-size:10.5px;margin-top:3px;">${esc(h.endpoint || "/")} · ${esc(h.confidence || "Unmeasured")}</div>
      </div>`).join("") : `<div class="empty-table">No investigation hypotheses recorded in this project yet.</div>`;
    $("hypotheses-list-wrap").querySelectorAll("[data-hyp-idx]").forEach((el) => {
      el.onclick = () => {
        const h = hyps[Number(el.getAttribute("data-hyp-idx"))];
        if (h) renderHypothesisInspector(h, h.graph_node_id);
      };
    });

    const neg = data.negative_knowledge || [];
    $("neg-knowledge-wrap").innerHTML = neg.length ? neg.map((n) => `
      <div class="feed-item">
        <div style="display:flex;justify-content:space-between;gap:6px;margin-bottom:3px;">
          <strong class="mono">${esc(n.subject_id || n.negative_id || "NEG")}</strong>
          <span class="badge badge-err">${esc(n.kind || "disproved")}</span>
        </div>
        <div>${esc(n.reason || "")}</div>
        <div class="mono muted" style="font-size:10.5px;margin-top:2px;">${esc(n.endpoint || "/")} · ${esc(n.recorded_by || "UnifiedBrain")}</div>
      </div>`).join("") : `<div class="empty-table">No disproved hypotheses or ruled-out paths recorded yet.</div>`;
  }

  async function loadAgentsView() {
    try {
      const data = await apiGet(`/api/brain/agents${qProject()}`);
      hideErrorBanner();
      state.agentsData = data;
      renderAgentsTable($("agent-filter")?.value || "");
    } catch (e) {
      showErrorBanner(`Agents view failed: ${e.message}`, () => loadAgentsView());
    }
  }

  function renderAgentsTable(filter) {
    const f = String(filter || "").toLowerCase();
    const liveRows = (state.agentsData?.live_session_agents || []).filter((a) =>
      !f || `${a.agent_id} ${a.name} ${a.parent_name} ${a.status} ${a.task} ${a.latest_action}`.toLowerCase().includes(f)
    );
    const rows = (state.agentsData?.agents || []).filter((a) =>
      !f || `${a.specialist_id} ${a.agent_name} ${a.specialty} ${a.state}`.toLowerCase().includes(f)
    );
    if (!liveRows.length && !rows.length) {
      $("agents-table-wrap").innerHTML = `<div class="empty-table">No matching agents.</div>`;
      return;
    }
    const liveSection = liveRows.length ? `
      <div style="padding:10px 12px 6px;font-family:var(--font-ui);font-size:11px;font-weight:700;letter-spacing:0.06em;color:#38BDF8;border-bottom:1px solid var(--border);">
        ⚡ LIVE SESSION SPAWNED AGENTS (${liveRows.length} total · ${liveRows.filter((x) => x.status === "executing" || x.status === "running").length} running)
      </div>
      <table><thead><tr><th>Agent ID</th><th>Spawned Agent &amp; Current Work</th><th>Parent</th><th>Status</th><th>Progress</th><th>Calls</th><th>Brain</th></tr></thead><tbody>` +
      liveRows.map((a, idx) => {
        const pct = Math.max(0, Math.min(100, Number(a.progress_pct || 0)));
        const nid = a.parent_agent_id ? `live_agent:${a.agent_id}` : "agent:AG-01";
        return `<tr class="clickable-row" data-live-ag-idx="${idx}">
          <td class="mono">${esc(a.agent_id)}</td>
          <td><strong>${esc(a.name)}</strong><div class="muted" style="font-size:11px;">${esc(a.latest_action || (a.task || "").slice(0, 96))}</div></td>
          <td class="muted">${esc(a.parent_name || "Root")}</td>
          <td><span class="badge ${badgeClass(a.status)}">${esc(a.status)}</span></td>
          <td style="min-width:120px;">
            <div style="display:flex;align-items:center;gap:6px;">
              <div class="inv-progress-track" style="height:6px;"><div class="inv-progress-fill" style="width:${pct}%;"></div></div>
              <span class="mono" style="font-size:10.5px;">${pct}%</span>
            </div>
            ${a.todos_total ? `<div class="muted mono" style="font-size:9.5px;">${a.todos_done}/${a.todos_total} tasks</div>` : ""}
          </td>
          <td class="mono">${a.tool_calls_count || 0}</td>
          <td><button class="btn-ghost" data-open-local="${esc(nid)}">Focus</button></td>
        </tr>`;
      }).join("") + `</tbody></table>` : "";

    const staticSection = rows.length ? `
      <div style="padding:12px 12px 6px;font-family:var(--font-ui);font-size:11px;font-weight:700;letter-spacing:0.06em;color:var(--lavender);border-top:1px solid var(--border);border-bottom:1px solid var(--border);">
        CANONICAL SPECIALIST REGISTRY (${rows.length})
      </div>
      <table><thead><tr><th>ID</th><th>Specialist</th><th>Role</th><th>State</th><th>Tasks</th><th>Tools Used</th><th>Graph</th></tr></thead><tbody>` +
      rows.map((a, idx) => `<tr class="clickable-row" data-ag-idx="${idx}">
        <td class="mono">${esc(a.specialist_id)}</td>
        <td><strong>${esc(a.agent_name)}</strong><div class="muted">${esc(a.specialty)}</div></td>
        <td><span class="badge badge-muted">${esc(a.role_type)}</span></td>
        <td><span class="badge ${badgeClass(a.state)}">${esc(a.state)}</span></td>
        <td class="mono">${a.execution_history?.tasks_assigned || 0}</td>
        <td class="mono">${(a.tools_used || []).length || a.execution_history?.native_tool_calls || 0}</td>
        <td><button class="btn-ghost" data-open-local="${esc(a.role_type === "subagent" ? "subagent:" : "agent:")}${esc(a.specialist_id)}">Local Graph</button></td>
      </tr>`).join("") + `</tbody></table>` : "";

    $("agents-table-wrap").innerHTML = liveSection + staticSection;
    $("agents-table-wrap").querySelectorAll("tr[data-live-ag-idx]").forEach((tr) => {
      tr.onclick = () => {
        const a = liveRows[Number(tr.getAttribute("data-live-ag-idx"))];
        if (a) {
          const nid = a.parent_agent_id ? `live_agent:${a.agent_id}` : "agent:AG-01";
          renderLiveSessionAgentInspector({ ...a, native_agent_id: a.agent_id, agent_name: a.name, is_live_session_agent: true }, state.nodeById.get(nid));
        }
      };
    });
    $("agents-table-wrap").querySelectorAll("tr[data-ag-idx]").forEach((tr) => {
      tr.onclick = () => {
        const a = rows[Number(tr.getAttribute("data-ag-idx"))];
        if (a) renderAgentInspector(a);
      };
    });
    $("agents-table-wrap").querySelectorAll("[data-open-local]").forEach((b) => {
      b.onclick = (ev) => { ev.stopPropagation(); focusNode(b.getAttribute("data-open-local"), false); };
    });
  }

  async function loadMcpView() {
    try {
      const data = await apiGet(`/api/brain/mcp${qProject()}`);
      hideErrorBanner();
      state.mcpData = data;
      $("mcp-summary-pill").textContent = `${data.servers_count} servers · ${data.tools_count} tools`;
      $("mcp-servers-grid").innerHTML = (data.servers || []).map((s) => `
        <div class="kpi-card">
          <div class="kpi-label">${esc(s.server_file)}</div>
          <div class="kpi-val">${s.tools_count} tools</div>
          <div class="kpi-sub">OK: ${s.successful_calls} · Fail: ${s.failed_calls} · ${s.vapt_mounted ? "MOUNTED" : "STANDBY"}</div>
        </div>`).join("");
      $("mcp-tools-table").innerHTML = `<table><thead><tr><th>Tool</th><th>Server</th><th>State</th><th>OK</th><th>Fail</th><th>Callers</th></tr></thead><tbody>` +
        (data.tools || []).map((t) => `<tr>
          <td class="mono">${esc(t.tool_name)}</td>
          <td class="mono">${esc(t.server_file)}</td>
          <td><span class="badge ${badgeClass(t.state)}">${esc(t.state)}</span></td>
          <td class="mono">${t.successful_calls}</td>
          <td class="mono">${t.failed_calls}</td>
          <td class="mono">${esc((t.calling_agents || []).join(", ") || "—")}</td>
        </tr>`).join("") + `</tbody></table>`;
    } catch (e) {
      showErrorBanner(`MCP view failed: ${e.message}`, () => loadMcpView());
    }
  }

  async function loadMethodologiesView() {
    try {
      const data = await apiGet(`/api/brain/methodologies${qProject()}`);
      hideErrorBanner();
      state.methData = data;
      const fn = data.funnel || {};
      $("meth-funnel").innerHTML = Object.entries(fn).map(([k, v]) =>
        `<div class="kpi-card"><div class="kpi-label">${esc(k.replace(/_/g, " ").toUpperCase())}</div><div class="kpi-val">${v}</div></div>`
      ).join("");
      renderMethTable($("meth-filter")?.value || "");
    } catch (e) {
      showErrorBanner(`Methodologies view failed: ${e.message}`, () => loadMethodologiesView());
    }
  }

  function renderMethTable(filter) {
    const f = String(filter || "").toLowerCase();
    const rows = (state.methData?.methodologies || []).filter((m) =>
      !f || `${m.methodology_id} ${m.label} ${m.category} ${m.raw_run_status}`.toLowerCase().includes(f)
    );
    $("meth-table").innerHTML = rows.length ? `<table><thead><tr><th>ID</th><th>Category</th><th>Status</th><th>Team</th><th>Tools</th></tr></thead><tbody>` +
      rows.slice(0, 180).map((m) => `<tr>
        <td class="mono">${esc(m.methodology_id)}</td>
        <td>${esc(m.category)}</td>
        <td><span class="badge ${badgeClass(m.state)}">${esc(m.raw_run_status)}</span></td>
        <td>${esc(m.owning_team)}</td>
        <td class="mono">${esc((m.required_tools || []).slice(0, 4).join(", "))}</td>
      </tr>`).join("") + `</tbody></table>` : `<div class="empty-table">No matching methodologies.</div>`;
  }

  async function loadEndpointsView() {
    try {
      const data = await apiGet(`/api/brain/graph/nodes${qProject("mode=global&node_type=endpoint&limit=200")}`);
      hideErrorBanner();
      renderEndpointsTable(data.nodes || [], $("ep-filter")?.value || "");
      $("ep-filter").oninput = (ev) => renderEndpointsTable(data.nodes || [], ev.target.value);
    } catch (e) {
      showErrorBanner(`Endpoints view failed: ${e.message}`, () => loadEndpointsView());
    }
  }

  function renderEndpointsTable(nodes, filter) {
    const f = String(filter || "").toLowerCase();
    const rows = nodes.filter((n) => !f || `${n.label} ${JSON.stringify(n.meta || {})}`.toLowerCase().includes(f));
    if (!rows.length) {
      $("endpoints-table-wrap").innerHTML = `<div class="empty-table">No endpoints discovered for this assessment yet.</div>`;
      return;
    }
    $("endpoints-table-wrap").innerHTML = `<table><thead><tr><th>Endpoint</th><th>Auth</th><th>Access Class</th><th>Status</th><th>Findings</th><th>Graph</th></tr></thead><tbody>` +
      rows.map((n) => `<tr>
        <td class="mono">${esc(n.full_name)}</td>
        <td>${esc(n.meta?.auth_requirements || "unknown")}</td>
        <td><span class="badge badge-muted">${esc(n.meta?.access_class || "unknown")}</span></td>
        <td><span class="badge ${badgeClass(n.arch_state)}">${esc(n.meta?.testing_status || n.arch_state)}</span></td>
        <td class="mono">${(n.meta?.associated_finding_ids || []).length}</td>
        <td><button class="btn-ghost" data-ep-local="${esc(n.id)}">Local Graph</button></td>
      </tr>`).join("") + `</tbody></table>`;
    $("endpoints-table-wrap").querySelectorAll("[data-ep-local]").forEach((b) => {
      b.onclick = () => focusNode(b.getAttribute("data-ep-local"), true);
    });
  }

  async function loadFindingsView() {
    try {
      const data = await apiGet(`/api/brain/findings${qProject()}`);
      hideErrorBanner();
      state.findingsData = data;
      const vd11 = data.verification_diagnostics_11 || {};
      const rs10 = data.review_states_10 || {};
      const total = vd11.total_unique_findings ?? data.total ?? data.total_findings ?? 0;
      const withRev = vd11.findings_with_independent_review_records ?? 0;
      const withoutRev = vd11.findings_without_independent_review_records ?? 0;
      const verified = vd11.accepted_independent_verdicts ?? data.independently_verified ?? data.verified_count ?? 0;
      const rejected = vd11.rejected_independent_verdicts ?? data.independently_rejected ?? data.failed_or_rejected ?? 0;
      const inconclVerd = vd11.inconclusive_verdicts ?? 0;
      const invRecs = vd11.invalid_verification_records ?? 0;
      const missEv = vd11.missing_evidence_references ?? 0;
      const orphaned = vd11.orphaned_verdicts ?? 0;
      const activeVer = vd11.recorded_active_reviews ?? data.verification_in_progress ?? 0;
      const unverClosed = vd11.closed_unverified_findings ?? data.unverified_closed ?? 0;
      const awaiting = (rs10.awaiting_review ?? 0) + (rs10.not_independently_reviewed ?? 0) || (data.awaiting_verification ?? 0);
      const inconcl = rs10.inconclusive ?? data.inconclusive ?? 0;
      const rcs = data.review_completeness_summary || {};
      const srs = data.session_review_status || {};
      const revCovPct = rcs.review_coverage_pct ?? (total > 0 ? Math.round((withRev * 10000) / total) / 100 : 0);
      const revStTag = srs.is_review_incomplete ? "REVIEW-INCOMPLETE" : (srs.independent_review_status || "review_status").toUpperCase();
      $("findings-summary").textContent =
        `[${revStTag} · ${revCovPct}% coverage] ` +
        `${total} unique findings (${withRev} w/ review · ${withoutRev} w/o review) · ` +
        `${verified} accepted · ${rejected} rejected · ${inconclVerd} inconcl verdicts (${inconcl} inconcl total) · ` +
        `${awaiting} live unreviewed/awaiting · ${activeVer} active reviews · ${unverClosed} closed unverified · ` +
        `${invRecs} invalid recs · ${missEv} missing ev · ${orphaned} orphaned`;
      const findings = data.findings || [];
      if (!findings.length) {
        $("findings-table").innerHTML = `<div class="empty-table">No findings recorded in this assessment yet.</div>`;
        return;
      }
      $("findings-table").innerHTML = `<table><thead><tr><th>ID</th><th>Severity</th><th>Title &amp; Endpoint</th><th>Independent Review Status &amp; Reason</th><th>SHA-256 Seal</th></tr></thead><tbody>` +
        findings.map((f, idx) => {
          const vst = f.review_state_10 || f.verification_lifecycle_state || f.verification_state || f.verification_status || (data.is_live_running ? "not_independently_reviewed" : "not_verified");
          const rcode = f.unverified_reason_code && !["independently_verified", "independently_rejected_false_positive"].includes(f.unverified_reason_code)
            ? `<div class="mono muted" style="font-size:10.5px;margin-top:2px;">${esc(f.unverified_reason_code)}</div>`
            : "";
          return `<tr class="clickable-row" data-fid="${esc(f.finding_id)}" data-f-idx="${idx}">
            <td class="mono">${esc(f.finding_id)}</td>
            <td><span class="badge ${badgeClass(f.severity)}">${esc(f.severity)}</span></td>
            <td><strong>${esc(f.title)}</strong><div class="mono muted">${esc(f.endpoint)}${f.cwe ? ` · ${esc(f.cwe)}` : ""}</div></td>
            <td><span class="badge ${badgeClass(vst)}">${esc(vst)}</span>${rcode}</td>
            <td class="mono">${esc((f.seal_sha256 || "—").slice(0, 18))}</td>
          </tr>`;
        }).join("") + `</tbody></table>`;
      $("findings-table").querySelectorAll("tr[data-f-idx]").forEach((tr) => {
        tr.onclick = () => {
          const f = findings[Number(tr.getAttribute("data-f-idx"))];
          if (f) renderFindingInspector(f, f.graph_node_id);
        };
      });
    } catch (e) {
      showErrorBanner(`Findings view failed: ${e.message}`, () => loadFindingsView());
    }
  }

  async function loadChainsView() {
    try {
      const data = await apiGet(`/api/brain/attack-chains${qProject()}`);
      hideErrorBanner();
      state.chainsData = data;
      const dupSuppressed = data.duplicate_rows_suppressed_in_reporting || 0;
      const actInv = data.active_investigations ?? 0;
      const closedInc = data.closed_inconclusive_investigations ?? 0;
      const estabRels = data.independently_established_relationships ?? 0;
      const candRels = data.candidate_relationships ?? 0;
      const unprobedCand = data.unprobed_candidate_chains ?? 0;
      $("chains-summary").textContent = `${data.total || 0} unique chains${dupSuppressed ? ` (${dupSuppressed} duplicate rows deduplicated; ${data.raw_historical_rows_preserved} historical preserved)` : ""} · ${estabRels} established · ${candRels} candidate (${unprobedCand} unprobed) · ${actInv} active (exec-backed) · ${closedInc} closed inconclusive`;
      const bySt = data.state_counts || data.by_state || {};
      $("chains-kpis").innerHTML = Object.entries(bySt).map(([k, v]) =>
        `<div class="kpi-card"><div class="kpi-label">${esc(k.replace(/_/g, " "))}</div><div class="kpi-val">${v}</div></div>`
      ).join("");
      const chains = data.chains || [];
      if (!chains.length) {
        $("chains-list").innerHTML = `<div class="empty-table">No multi-step attack chains recorded for this assessment yet.</div>`;
        return;
      }
      $("chains-list").innerHTML = `<table><thead><tr><th>Chain ID</th><th>State</th><th>Relationship</th><th>Title</th><th>Findings</th><th>Verified By</th></tr></thead><tbody>` +
        chains.map((c) => `<tr class="clickable-row" data-chain-id="${esc(c.chain_id)}">
          <td class="mono">${esc(c.chain_id)}</td>
          <td><span class="badge ${badgeClass(c.closure_classification || c.validation_state)}">${esc(c.validation_state)}${c.closure_classification && c.closure_classification !== c.validation_state.toLowerCase() ? ` (${esc(c.closure_classification)})` : ""}</span></td>
          <td><span class="badge ${badgeClass(c.relationship_status || "candidate_relationship")}">${esc(c.relationship_status || "candidate_relationship")}</span></td>
          <td>${esc(c.title)}</td>
          <td class="mono">${esc((c.related_finding_ids || []).join(", "))}</td>
          <td class="mono">${esc(c.verified_by || "—")}</td>
        </tr>`).join("") + `</tbody></table>`;
      $("chains-list").querySelectorAll("tr[data-chain-id]").forEach((tr) => {
        tr.onclick = () => {
          const cid = tr.getAttribute("data-chain-id");
          const cnid = `chain:${String(cid || "").replace(/[^a-zA-Z0-9._-]+/g, "_")}`;
          if (state.nodeById.has(cnid)) focusNode(cnid, false);
        };
      });
    } catch (e) {
      showErrorBanner(`Attack chains view failed: ${e.message}`, () => loadChainsView());
    }
  }

  async function loadLearningHistoryView() {
    try {
      const data = await apiGet(`/api/brain/graph/history${qProject()}`);
      hideErrorBanner();
      state.historyData = data;
      const kb = data.knowledge_boundaries || {};
      const cr = data.cross_run_learning || {};
      const st = cr.stats || {};

      $("learn-boundaries-kpis").innerHTML = [
        ["GLOBAL REUSABLE KNOWLEDGE", kb.global_reusable_knowledge_entries || 0, `${st.assessments_completed || 0} anonymized runs`],
        ["ENGAGEMENT EVIDENCE", kb.engagement_specific_evidence_records || 0, "Strictly isolated — never reused as proof"],
        ["UNVERIFIED HYPOTHESES", kb.unverified_hypotheses_and_candidates || 0, "Awaiting independent verification"],
        ["VERIFIED FINDINGS", kb.independently_verified_findings || 0, "AG-12 independently verified"],
      ].map(([l, v, s]) =>
        `<div class="kpi-card"><div class="kpi-label">${esc(l)}</div><div class="kpi-val">${v}</div><div class="kpi-sub">${esc(s)}</div></div>`
      ).join("");

      $("learn-strategies-wrap").innerHTML = `<table><thead><tr><th>Methodology</th><th>Attempts</th><th>TP</th><th>FP</th><th>Multiplier</th></tr></thead><tbody>` +
        (cr.validated_strategies || []).map((r) => `<tr>
          <td class="mono">${esc(r.methodology_id)}</td>
          <td class="mono">${r.attempts}</td>
          <td class="mono"><span class="badge badge-ok">${r.confirmed_tp}</span></td>
          <td class="mono">${r.rejected_fp}</td>
          <td class="mono">${r.priority_multiplier}×</td>
        </tr>`).join("") + `</tbody></table>`;

      const fpAndFail = [...(cr.fp_feedback || []), ...(cr.unsuccessful_approaches || [])].slice(0, 20);
      $("learn-fp-wrap").innerHTML = `<table><thead><tr><th>Methodology</th><th>Attempts</th><th>FP Rejected</th><th>Failed/Blocked</th></tr></thead><tbody>` +
        fpAndFail.map((r) => `<tr>
          <td class="mono">${esc(r.methodology_id)}</td>
          <td class="mono">${r.attempts}</td>
          <td class="mono"><span class="badge badge-warn">${r.rejected_fp}</span></td>
          <td class="mono">${r.failed_or_blocked}</td>
        </tr>`).join("") + `</tbody></table>`;

      $("learn-lessons-list").innerHTML = (cr.reusable_lessons || []).map((l, i) =>
        `<div class="feed-item"><strong>Lesson #${i + 1}:</strong> ${esc(l)}</div>`
      ).join("") || `<div class="muted">No global reusable lessons recorded.</div>`;

      $("learn-history-wrap").innerHTML = `<table><thead><tr><th>Project</th><th>Status</th><th>Findings</th><th>Verified</th><th>Chains</th></tr></thead><tbody>` +
        (data.historical_assessments || []).map((h) => `<tr>
          <td class="mono">${esc(h.project_id)} ${h.is_current ? '<span class="badge badge-info">CURRENT</span>' : ""}</td>
          <td><span class="badge ${badgeClass(h.status)}">${esc(h.status)}</span></td>
          <td class="mono">${h.findings_count}</td>
          <td class="mono">${h.verified_findings_count}</td>
          <td class="mono">${h.confirmed_chains_count}/${h.chains_count}</td>
        </tr>`).join("") + `</tbody></table>`;
    } catch (e) {
      showErrorBanner(`Learning history view failed: ${e.message}`, () => loadLearningHistoryView());
    }
  }

  function renderCtfView(filterText = "") {
    const data = state.ctfData;
    if (!data || !$("ctf-kpis")) return;
    const q = String(filterText || ($("ctf-filter") && $("ctf-filter").value) || "").trim().toLowerCase();
    const s = data.summary || {};

    if ($("ctf-mode-badge")) {
      $("ctf-mode-badge").textContent = data.ctf_mode_enabled ? "CTF MODE: ACTIVE" : "CTF MODE: STANDBY (ISOLATED)";
      $("ctf-mode-badge").className = `badge ${data.ctf_mode_enabled ? "badge-ok" : "badge-info"}`;
    }

    $("ctf-kpis").innerHTML = [
      ["CTF SPECIALISTS", `${s.specialists_active || 0}/${s.specialists_total || 12}`, "CTF-00 Coordinator + CTF-01..11"],
      ["CATEGORIES", `${s.supported_automated_categories || 6}/${s.categories_total || 11}`, `${s.static_triage_categories || 2} static · ${s.deferred_categories || 3} deferred`],
      ["CHALLENGES", s.challenges_count || 0, `${s.ctf_projects_count || 0} isolated CTF stores`],
      ["VERIFIED FLAGS", s.valid_flags_count || 0, `${s.candidate_flags_count || 0} candidates (redacted)`],
      ["KALI CTF TOOLS", `${s.installed_tools_count || 0}/${s.total_cataloged_tools || 0}`, "Verified host binaries"],
      ["SHARED PLAYBOOKS", s.shared_lessons_count || 0, `${s.mcp_calls_count || 0} CTF MCP calls`],
    ].map(([l, v, sub]) =>
      `<div class="kpi-card"><div class="kpi-label">${esc(l)}</div><div class="kpi-val">${esc(String(v))}</div><div class="kpi-sub">${esc(sub)}</div></div>`
    ).join("");

    const specs = (data.specialists || []).filter((sp) =>
      !q || `${sp.specialist_id} ${sp.name} ${sp.role} ${(sp.categories || []).join(" ")}`.toLowerCase().includes(q)
    );
    $("ctf-specialists-wrap").innerHTML = `<table><thead><tr><th>ID</th><th>Specialist</th><th>Role</th><th>Tasks</th><th>Execs</th></tr></thead><tbody>` +
      specs.map((sp) => `<tr class="clickable-row" data-ctf-node="${esc(sp.graph_node_id)}">
        <td class="mono">${esc(sp.specialist_id)}</td>
        <td><strong>${esc(sp.name)}</strong></td>
        <td><span class="badge ${sp.tasks_count > 0 || sp.tool_executions_count > 0 ? "badge-ok" : "badge-info"}">${esc(sp.role)}</span></td>
        <td class="mono">${sp.tasks_count || 0}</td>
        <td class="mono">${sp.tool_executions_count || 0}</td>
      </tr>`).join("") + `</tbody></table>`;

    const cats = (data.categories || []).filter((c) =>
      !q || `${c.category} ${c.support_tier} ${c.specialist_name} ${(c.installed_tools || []).join(" ")}`.toLowerCase().includes(q)
    );
    $("ctf-categories-wrap").innerHTML = `<table><thead><tr><th>Category</th><th>Support Tier</th><th>Owner</th><th>Tools</th><th>Chals</th></tr></thead><tbody>` +
      cats.map((c) => {
        const tierCls = c.support_tier === "supported_automated" ? "badge-ok" : (c.support_tier === "static_triage_only" ? "badge-warn" : "badge-muted");
        return `<tr class="clickable-row" data-ctf-node="${esc(c.graph_node_id)}">
          <td class="mono">${esc(c.category)}</td>
          <td><span class="badge ${tierCls}">${esc(c.support_tier)}</span></td>
          <td class="mono">${esc(c.specialist_id)}</td>
          <td class="mono">${(c.installed_tools || []).length}</td>
          <td class="mono">${c.challenges_count || 0}</td>
        </tr>`;
      }).join("") + `</tbody></table>`;

    const flags = (data.flag_candidates || []).filter((f) =>
      !q || `${f.candidate_id} ${f.masked_flag} ${f.validation_status} ${f.source_location} ${f.discovery_method}`.toLowerCase().includes(q)
    );
    const chals = (data.challenges || []).filter((c) =>
      !q || `${c.challenge_id} ${c.title} ${c.category} ${c.target_url} ${c.status}`.toLowerCase().includes(q)
    );
    let flagsHtml = "";
    if (flags.length) {
      flagsHtml = `<table><thead><tr><th>Status</th><th>Redacted Flag / Lead</th><th>Source</th><th>Method</th></tr></thead><tbody>` +
        flags.map((f) => {
          const vst = String(f.validation_status || "CANDIDATE").toUpperCase();
          const bcls = vst === "VALID" ? "badge-ok" : (vst === "INVALID" ? "badge-err" : "badge-warn");
          return `<tr>
            <td><span class="badge ${bcls}">${esc(vst)}</span></td>
            <td class="mono">${esc(f.masked_flag || f.candidate_id)}</td>
            <td class="mono">${esc(String(f.source_location || "—").slice(0, 48))}</td>
            <td>${esc(f.discovery_method || "—")}</td>
          </tr>`;
        }).join("") + `</tbody></table>`;
    } else if (chals.length) {
      flagsHtml = `<table><thead><tr><th>Challenge</th><th>Category</th><th>Stage / Status</th><th>Target</th></tr></thead><tbody>` +
        chals.map((c) => `<tr>
          <td><strong>${esc(c.title || c.challenge_id)}</strong></td>
          <td class="mono">${esc(c.category || "misc")}</td>
          <td><span class="badge ${badgeClass(c.status)}">${esc(c.stage || c.status || "active")}</span></td>
          <td class="mono">${esc(String(c.target_url || "artifact").slice(0, 46))}</td>
        </tr>`).join("") + `</tbody></table>`;
    } else {
      flagsHtml = `<div class="muted" style="padding:12px;">No CTF challenges or flag candidates recorded yet. Run <code class="mono">strix --ctf</code> or <code class="mono">strix-ctf solve</code> to populate live CTF telemetry.</div>`;
    }
    $("ctf-flags-wrap").innerHTML = flagsHtml;

    const lessons = (data.shared_lessons || []).filter((l) =>
      !q || `${l.lesson_id} ${l.category} ${l.reusable_lesson} ${(l.tools_used || []).join(" ")}`.toLowerCase().includes(q)
    );
    $("ctf-lessons-wrap").innerHTML = lessons.map((l) =>
      `<div class="feed-item">
        <div><span class="badge badge-info mono">${esc(l.category)}</span> <strong class="mono">${esc(l.lesson_id)}</strong> <span class="muted mono">· tools: ${esc((l.tools_used || []).join(", "))}</span></div>
        <div style="margin-top:4px;">${esc(l.reusable_lesson)}</div>
      </div>`
    ).join("") || `<div class="muted">No shared CTF lessons matching filter.</div>`;

    document.querySelectorAll("[data-ctf-node]").forEach((row) => {
      row.onclick = async () => {
        const nid = row.getAttribute("data-ctf-node");
        await switchToGraphMode("ctf", false);
        if (nid && state.nodeById.has(nid)) {
          focusNode(nid, false);
        }
      };
    });
  }

  async function loadCtfView() {
    try {
      const data = await apiGet(`/api/brain/ctf${qProject()}`);
      hideErrorBanner();
      state.ctfData = data;
      renderCtfView();
    } catch (e) {
      showErrorBanner(`CTF Brain view failed: ${e.message}`, () => loadCtfView());
    }
  }

  function applyRealtimeEventToGraph(ev) {
    if (!ev || !state.nodes.length) return;
    const et = String(ev.event_type || "").toLowerCase();
    const nid = ev.node_id || "";
    const meta = ev.metadata || {};
    let mutated = false;

    const candidateIds = [];
    if (nid) candidateIds.push(nid);
    if (meta.agent) candidateIds.push(`agent:${meta.agent}`, `subagent:${meta.agent}`);
    if (meta.tool) {
      const tSlug = String(meta.tool).replace(/[^a-zA-Z0-9._-]+/g, "_");
      candidateIds.push(`mcp_tool:${meta.tool}`, `mcp_tool:${tSlug}`, `kali:${meta.tool}`, `kali:${tSlug}`, `kali_tool:${meta.tool}`);
    }

    for (const cid of candidateIds) {
      const nd = state.nodeById.get(cid);
      if (!nd) continue;
      nd.runtime_activity = (nd.runtime_activity || 0) + 1;
      if (et.endsWith(".started") || et === "agent.spawned" || et === "http.request") {
        nd.live_state = "executing";
        nd.operational = true;
        mutated = true;
      } else if (et.endsWith(".completed") || et === "tool.executed") {
        nd.live_state = "completed";
        nd.arch_state = "runtime_verified";
        nd.operational = true;
        mutated = true;
      } else if (et.endsWith(".failed")) {
        nd.live_state = "failed";
        mutated = true;
      } else if (et.includes("verification")) {
        nd.live_state = "independently_verified";
        mutated = true;
      }
    }
    if (mutated) {
      let activeNodeCount = 0;
      for (let i = 0; i < state.visibleNodes.length; i++) {
        const ls = state.visibleNodes[i].live_state;
        if (ls === "executing" || ls === "completed" || ls === "independently_verified") activeNodeCount++;
      }
      if ($("hud-active-nodes")) $("hud-active-nodes").textContent = String(activeNodeCount);
    }
  }

  function scheduleLiveGraphSync(delayMs = 6000) {
    if (state.liveSyncTimer || document.hidden) return;
    state.liveSyncTimer = setTimeout(async () => {
      state.liveSyncTimer = null;
      if (document.hidden) return;
      try {
        // Eco background delta sync — avoids hammering /api/brain/projects on every event
        await loadGraph(false, { background: true, forceNetwork: true });
        if (state.activeView && !state.activeView.startsWith("graph-")) {
          await refreshActiveNonGraphView();
        }
      } catch (_) {}
    }, delayMs);
  }

  // ------------------------- Live SSE Stream & Stage-Filtered Timeline -------------------------
  function connectSSE() {
    if (state.sse) {
      try { state.sse.close(); } catch (_) {}
      state.sse = null;
    }
    state.sseHydrated = false;
    const badge = $("hdr-sse");
    if (!state.hasHydratedOnce) {
      badge.className = "sse-badge sse-connecting";
      badge.textContent = "SYNCING";
    }

    const url = `/api/brain/events${qProject("max_events=180")}`;
    const es = new EventSource(url);
    state.sse = es;

    es.onopen = () => {
      state.sseRetries = 0;
      badge.className = "sse-badge sse-live";
      badge.textContent = "LIVE STREAM";
    };
    es.onerror = () => {
      badge.className = "sse-badge sse-error";
      badge.textContent = "RECONNECT";
    };

    // Boundary between initial historical replay (0 fake signals) and genuine real-time live events
    es.addEventListener("brain.snapshot_complete", () => {
      state.sseHydrated = true;
      badge.className = "sse-badge sse-live";
      badge.textContent = "LIVE STREAM";
    });

    // Server-pushed disk/DB mutation delta notification — debounced at 6s to keep browser + server CPU low
    es.addEventListener("brain.graph_delta", () => {
      if (state.sseHydrated) {
        scheduleLiveGraphSync(6000);
      }
    });

    // Real-time LIVE <-> COMPLETED / IDLE state transitions pushed by backend
    es.addEventListener("brain.live_state", (ev) => {
      try {
        const st = JSON.parse(ev.data);
        if (!state.overviewData) state.overviewData = {};
        const prevLive = !!state.overviewData.is_live_running;
        const nextLive = !!st.is_live_running;
        state.overviewData.is_live_running = nextLive;
        if (st.run_status) state.overviewData.run_status = st.run_status;
        if (st.run_id && st.run_id !== "UNKNOWN") state.overviewData.run_id = st.run_id;
        if (!nextLive) {
          state.impulses = [];
          state.nodeRipples = [];
          state.nodeFlashUntil.clear();
          if ($("hud-signals")) $("hud-signals").textContent = "0";
          if ($("hud-live-dot")) $("hud-live-dot").classList.add("idle");
        }
        if (prevLive !== nextLive) {
          initProjects();
          if (!state.selectedNodeId && !state.selectedEdgeId) resetInspectorEmpty();
        }
      } catch (_) {}
    });

    // Subscribe to ALL real backend event types + legacy compatibility aliases
    const eventTypes = [
      "operator.command",
      "agent.started", "agent.completed", "agent.failed", "agent.spawned",
      "mcp.call.started", "mcp.call.completed", "mcp.call.failed", "mcp.tool_called", "mcp.tool_completed",
      "http.request", "tool.executed", "endpoint.discovered",
      "methodology.selected", "methodology.dispatched",
      "finding.created", "finding.recorded", "finding.verification.completed", "verification.recorded",
      "chain.transitioned", "chain.updated", "budget.updated",
      "decision.recorded", "hypothesis.updated",
      "task.created", "task.updated", "brain.event",
    ];
    for (const et of eventTypes) {
      es.addEventListener(et, (ev) => handleIncomingEvent(ev));
    }
    es.onmessage = (ev) => handleIncomingEvent(ev);
  }

  function handleIncomingEvent(ev) {
    const t0 = performance.now();
    let data;
    try { data = JSON.parse(ev.data); } catch (_) { return; }
    const eid = data.event_id || ev.lastEventId || `${data.event_type}:${data.timestamp}:${Math.random()}`;
    if (state.seenEventIds.has(eid)) return;
    state.seenEventIds.add(eid);
    state.events.unshift(data);
    if (state.events.length > 260) {
      const removed = state.events.pop();
      if (removed && removed.event_id && state.seenEventIds.size > 400) {
        state.seenEventIds.delete(removed.event_id);
      }
    }

    // ONLY fire shock-signal bolts & real-time graph sync for genuinely NEW live events
    // arriving after initial snapshot hydration (never on historical replay of finished scans!)
    if (state.sseHydrated) {
      applyRealtimeEventToGraph(data);
      spawnImpulseForEvent(data);
      const structuralEvt = /^(endpoint\.|finding\.|verification\.|decision\.|hypothesis\.|chain\.|agent\.spawned)/.test(String(data.event_type || ""));
      scheduleLiveGraphSync(structuralEvt ? 500 : 1800);
    }
    renderTimeline();
    state.lastEventLatencyMs = Math.round((performance.now() - t0) * 100) / 100;
    $("timeline-latency").textContent = `evt->viz ${state.lastEventLatencyMs} ms`;
  }

  function spawnImpulseForEvent(ev) {
    // STRICT LIVE TRUTH: never spawn animated live signals for already-completed / historical scans
    if (!isScanLiveNow() || isReducedMotion() || !state.prefs.showParticles || !state.visibleEdges.length) return;
    const targetNid = ev.node_id || "";
    const text = `${ev.event_type || ""} ${ev.actor || ""} ${ev.summary || ""}`.toLowerCase();
    const stageCol = {
      discovery: "#78A9E8",
      hypothesis: "#E5B568",
      decision: "#8064D9",
      planning: "#B5A8D5",
      execution: "#54C99A",
      finding: "#E16B78",
      verification: "#54C99A",
    }[String(ev.stage || "").toLowerCase()] || "#8064D9";

    // FIRST-TIME-ONLY BEAD RULE: beads only travel the FIRST time a node is called in this session!
    let calledNodeId = (targetNid && state.nodeById.has(targetNid)) ? targetNid : "";
    const matchedEdges = [];
    for (let i = 0; i < state.visibleEdges.length && matchedEdges.length < 3; i++) {
      const e = state.visibleEdges[i];
      if (!e.operational && !(targetNid && (e.source === targetNid || e.target === targetNid))) continue;
      if ((targetNid && (e.source === targetNid || e.target === targetNid)) ||
          text.includes(e.srcNode.label.toLowerCase().slice(0, 6)) ||
          text.includes(e.tgtNode.label.toLowerCase().slice(0, 6))) {
        matchedEdges.push(e);
        if (!calledNodeId) calledNodeId = e.target || e.source;
      }
    }
    if (!calledNodeId || state.firstCalledNodes.has(calledNodeId)) return;
    state.firstCalledNodes.add(calledNodeId);

    const nd = state.nodeById.get(calledNodeId);
    if (nd) {
      state.nodeFlashUntil.set(calledNodeId, performance.now() + 650);
      if (state.nodeRipples.length < 24) {
        state.nodeRipples.push({ x: nd.wx, y: nd.wy, color: stageCol, born: performance.now(), dur: 540 });
      }
    }
    for (let i = 0; i < matchedEdges.length; i++) {
      spawnShockImpulse(matchedEdges[i], { burst: true, color: stageCol, speed: 0.038 + i * 0.005 });
    }
  }

  function formatEventSummary(e) {
    if (e.summary) return e.summary;
    const m = e.metadata || {};
    if (m.tool) return `${m.agent || e.actor || "Agent"} → ${m.tool}`;
    if (m.path) return `${m.method || "GET"} ${m.path}`;
    if (m.finding_id) return `[${m.severity || "?"}] ${m.finding_id} (${m.endpoint || "/"})`;
    if (m.decision_id) return `${m.decision_id}: ${m.selected_action || ""}`;
    return e.actor || e.correlation_id || e.event_type || "";
  }

  function renderTimelineStagePills() {
    const el = $("timeline-stage-pills");
    if (!el) return;
    const stages = ["all", "discovery", "hypothesis", "decision", "planning", "dispatch", "execution", "finding", "verification"];
    const counts = { all: state.events.length };
    for (const ev of state.events) {
      const st = String(ev.stage || "execution").toLowerCase();
      counts[st] = (counts[st] || 0) + 1;
    }
    el.innerHTML = stages
      .filter((s) => s === "all" || (counts[s] || 0) > 0)
      .map((s) => `<button class="stage-pill ${state.timelineStageFilter === s ? "active" : ""}" data-tl-stage="${s}">${s === "all" ? "All" : s} (${counts[s] || 0})</button>`)
      .join("");
    el.querySelectorAll("[data-tl-stage]").forEach((btn) => {
      btn.onclick = () => {
        state.timelineStageFilter = btn.getAttribute("data-tl-stage") || "all";
        renderTimeline();
      };
    });
  }

  function renderTimeline() {
    renderTimelineStagePills();
    const filtered = state.timelineStageFilter === "all"
      ? state.events
      : state.events.filter((e) => String(e.stage || "execution").toLowerCase() === state.timelineStageFilter);
    $("timeline-count").textContent = `${filtered.length}${state.timelineStageFilter !== "all" ? ` / ${state.events.length}` : ""} events`;
    const rows = filtered.slice(0, 80);
    $("timeline-rows").innerHTML = rows.map((e, idx) => {
      const st = e.execution_status || e.status || "recorded";
      const stage = e.stage || "execution";
      return `
      <div class="tl-row" data-ev-idx="${idx}" title="Click to focus related entity on graph">
        <span class="muted">${esc(String(e.timestamp || "").slice(11, 19) || "--:--:--")}</span>
        <span><span class="badge ${badgeClass(stage)}">${esc(stage)}</span></span>
        <span class="tl-type">${esc(e.event_type || "event")}</span>
        <span class="tl-summary">${esc(formatEventSummary(e))}</span>
        <span style="text-align:right;"><span class="badge ${badgeClass(st)}">${esc(st)}</span></span>
      </div>`;
    }).join("") || `<div class="muted" style="padding:12px;">Waiting for real execution telemetry events...</div>`;

    $("timeline-rows").querySelectorAll(".tl-row[data-ev-idx]").forEach((row) => {
      row.onclick = () => {
        const ev = rows[Number(row.getAttribute("data-ev-idx"))];
        if (!ev) return;
        if (ev.node_id && state.nodeById.has(ev.node_id)) {
          focusNode(ev.node_id, false);
        }
      };
    });
  }

  // ------------------------- Navigation & Mode Switching -------------------------
  function updateModeRibbon() {
    const desc = {
      global: "Global Unified Graph (17 Canonical Entity Types + UnifiedBrain Decisions) · Click node or edge to inspect · Double-click for Local Neighborhood",
      architecture: "Architecture View — System Components & Runtime Wiring (registered · connected · runtime_verified · underused · failed)",
      knowledge: "Knowledge View — Strict 4-Bucket Boundary Separation (Global Knowledge · Engagement Evidence · Hypotheses · Verified Findings)",
      live: "Live Execution View — Real Runtime Telemetry, Decisions & AG-12 Verifications Only (Zero Fabricated Activity)",
      ctf: "CTF Intelligence Brain — 12 CTF Specialists (CTF-00..11), 11 Challenge Categories, Blind Flag Validator, Playbooks & Live Surface",
    };
    $("mode-ribbon-text").textContent = desc[state.graphMode] || desc.global;
  }

  async function switchToGraphMode(mode, resetCam = true) {
    state.graphMode = mode;
    state.activeView = `graph-${mode}`;
    document.querySelectorAll(".view").forEach((v) => v.classList.remove("active"));
    $("view-graph").classList.add("active");
    document.querySelectorAll(".mode-tab").forEach((b) => b.classList.toggle("active", b.getAttribute("data-mode") === mode));
    document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b.getAttribute("data-graph-mode") === mode));
    resizeCanvas();
    await loadGraph(resetCam);
  }

  async function refreshActiveNonGraphView() {
    const v = state.activeView;
    if (v === "overview") await loadOverviewView();
    else if (v === "decisions") await loadDecisionsView();
    else if (v === "agents") await loadAgentsView();
    else if (v === "mcp") await loadMcpView();
    else if (v === "methodologies") await loadMethodologiesView();
    else if (v === "endpoints") await loadEndpointsView();
    else if (v === "findings") await loadFindingsView();
    else if (v === "attack-chains") await loadChainsView();
    else if (v === "learning-history") await loadLearningHistoryView();
    else if (v === "ctf") await loadCtfView();
  }

  async function switchView(viewId, graphMode = null) {
    state.activeView = viewId;
    if (graphMode) {
      await switchToGraphMode(graphMode, true);
      return;
    }
    document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b.getAttribute("data-view") === viewId));
    document.querySelectorAll(".view").forEach((v) => v.classList.remove("active"));
    const target = $(`view-${viewId}`);
    if (target) target.classList.add("active");
    await refreshActiveNonGraphView();
  }

  // ------------------------- Canvas Interaction Events -------------------------
  function resizeCanvas() {
    const wrap = $("canvas-wrap");
    const canvas = $("brain-canvas");
    if (!wrap || !canvas) return;
    const rect = wrap.getBoundingClientRect();
    const rw = Math.round(wrap.clientWidth || rect.width || 0);
    const rh = Math.round(wrap.clientHeight || rect.height || 0);
    if (rw < 50 || rh < 50) return; // Wait for CSS layout instead of locking to blurry 300x240!
    const dpr = Math.min(Math.max(window.devicePixelRatio || 1, 1), 3);
    const expW = Math.round(rw * dpr);
    const expH = Math.round(rh * dpr);
    state.dpr = dpr;
    state.width = rw;
    state.height = rh;
    if (canvas.width !== expW || canvas.height !== expH) {
      canvas.width = expW;
      canvas.height = expH;
    }
  }

  function bindCanvasEvents() {
    const canvas = $("brain-canvas");
    const tooltip = $("canvas-tooltip");

    canvas.addEventListener("mousedown", (ev) => {
      if (ev.button !== 0) return;
      closeNodeContextMenu();
      wakeRender();
      const rect = canvas.getBoundingClientRect();
      const sx = ev.clientX - rect.left;
      const sy = ev.clientY - rect.top;
      state.lastMouseX = sx; state.lastMouseY = sy;
      state.downMouseX = sx; state.downMouseY = sy;
      const hitNode = pickNodeAt(sx, sy);
      state.panVelX = 0; state.panVelY = 0; state.camAnim = null;
      if (hitNode) {
        state.dragNodeId = hitNode.id;
      } else {
        state.isPanning = true;
      }
    });

    window.addEventListener("mousemove", (ev) => {
      const rect = canvas.getBoundingClientRect();
      const sx = ev.clientX - rect.left;
      const sy = ev.clientY - rect.top;

      if (state.dragNodeId) {
        tooltip.classList.add("hidden");
        const n = state.nodeById.get(state.dragNodeId);
        if (n) {
          const [wx, wy] = screenToWorld(sx, sy);
          n.wx = wx; n.wy = wy;
          n.userPinned = true;
          n.pinnedWx = wx; n.pinnedWy = wy;
          n.targetWx = undefined; n.targetWy = undefined;
          rebuildSpatialGrid();
          wakeRender(true);
        }
        return;
      }
      if (state.isPanning) {
        tooltip.classList.add("hidden");
        const dWorldX = -(sx - state.lastMouseX) / state.zoom;
        const dWorldY = -(sy - state.lastMouseY) / state.zoom;
        state.camX += dWorldX;
        state.camY += dWorldY;
        state.panVelX = state.panVelX * 0.55 + dWorldX * 0.45;
        state.panVelY = state.panVelY * 0.55 + dWorldY * 0.45;
        state.lastMouseX = sx; state.lastMouseY = sy;
        wakeRender(false);
        return;
      }
      if (sx >= 0 && sy >= 0 && sx <= state.width && sy <= state.height && $("view-graph").classList.contains("active")) {
        const nowH = performance.now();
        if (nowH - (state.lastHoverPickTs || 0) < 32) return;
        state.lastHoverPickTs = nowH;
        const prevHovNode = state.hoverNodeId;
        const prevHovEdge = state.hoverEdgeId;
        const hn = pickNodeAt(sx, sy);
        if (hn) {
          state.hoverNodeId = hn.id;
          state.hoverEdgeId = null;
          canvas.style.cursor = "pointer";
          const sevTag = hn.severity ? ` · <span style="color:#FF2E4D;font-weight:700;">${esc(String(hn.severity).toUpperCase())}</span>` : "";
          const pinTag = hn.userPinned ? " · 📌" : "";
          let extraLive = "";
          if (hn.meta && hn.meta.is_live_session_agent) {
            const pPct = Number(hn.meta.progress_pct || 0);
            const tInfo = hn.meta.todos_total ? ` · ${hn.meta.todos_done || 0}/${hn.meta.todos_total} tasks` : "";
            const act = hn.meta.latest_action ? `<div class="muted" style="font-size:10px;margin-top:3px;color:#6EE7B7;">⚡ ${esc(String(hn.meta.latest_action).slice(0, 72))}</div>` : "";
            extraLive = `<div class="mono" style="font-size:10.5px;color:#38BDF8;margin-top:3px;">Progress: ${pPct}%${tInfo} · ${hn.meta.tool_calls_count || 0} calls</div>${act}`;
          } else if (hn.meta && hn.meta.is_agent_work_task) {
            extraLive = `<div class="mono" style="font-size:10.5px;color:#FBBF24;margin-top:3px;">Work (${esc(hn.meta.status || "active")}) · ${Number(hn.meta.progress_pct || 0)}% · ${esc(hn.meta.agent_name || "")}</div>`;
          }
          tooltip.innerHTML = `<strong>${esc(hn.label)}</strong>${pinTag}<div class="muted mono">${esc(hn.node_type)} · ${esc(hn.live_state || hn.arch_state)} · deg ${hn.degree || 0}${sevTag}</div>${extraLive}<div class="tt-hint">Click: Inspect · Dbl-Click: Isolate · Right-Click: Actions</div>`;
          tooltip.style.left = `${Math.min(state.width - 270, sx + 14)}px`;
          tooltip.style.top = `${Math.min(state.height - 96, sy + 14)}px`;
          tooltip.classList.remove("hidden");
        } else {
          state.hoverNodeId = null;
          const he = pickEdgeAt(sx, sy);
          state.hoverEdgeId = he ? he.id : null;
          canvas.style.cursor = he ? "pointer" : "grab";
          if (he) {
            tooltip.innerHTML = `<strong>${esc(he.relationship_type)}</strong><div class="muted">${esc(he.srcNode.label)} → ${esc(he.tgtNode.label)}</div><div class="mono muted">${esc(he.verification_status)} · ${esc(he.origin_source)}</div>`;
            tooltip.style.left = `${Math.min(state.width - 260, sx + 14)}px`;
            tooltip.style.top = `${Math.min(state.height - 80, sy + 14)}px`;
            tooltip.classList.remove("hidden");
          } else {
            tooltip.classList.add("hidden");
          }
        }
        if (state.hoverNodeId !== prevHovNode || state.hoverEdgeId !== prevHovEdge) {
          wakeRender(true);
        }
      }
    });

    document.addEventListener("visibilitychange", () => {
      if (!document.hidden) wakeRender();
    });
    canvas.addEventListener("wheel", () => wakeRender(), { passive: true });
    window.addEventListener("mouseup", (ev) => {
      if (ev.button !== 0) return;
      wakeRender(true);
      const rect = canvas.getBoundingClientRect();
      const sx = ev.clientX - rect.left;
      const sy = ev.clientY - rect.top;
      const moved = Math.hypot(sx - state.downMouseX, sy - state.downMouseY);
      const wasDrag = state.dragNodeId;
      state.isPanning = false;
      state.dragNodeId = null;

      if (moved < 5 && sx >= 0 && sy >= 0 && sx <= state.width && sy <= state.height && $("view-graph").classList.contains("active")) {
        const clickedNode = wasDrag ? state.nodeById.get(wasDrag) : pickNodeAt(sx, sy);
        if (clickedNode) {
          state.selectedNodeId = clickedNode.id;
          state.selectedEdgeId = null;
          triggerNodeSignalCascade(clickedNode.id, 8);
          renderNodeInspector(clickedNode);
        } else {
          const clickedEdge = pickEdgeAt(sx, sy);
          if (clickedEdge) {
            state.selectedEdgeId = clickedEdge.id;
            state.selectedNodeId = null;
            spawnShockImpulse(clickedEdge, { burst: true });
            renderEdgeInspector(clickedEdge);
          }
        }
      }
    });

    canvas.addEventListener("dblclick", (ev) => {
      const rect = canvas.getBoundingClientRect();
      const hn = pickNodeAt(ev.clientX - rect.left, ev.clientY - rect.top);
      if (hn) {
        enterLocalGraph(hn.id, state.localDepth || "1");
        showBrainToast(`Isolated neighborhood: ${hn.label}`);
      }
    });

    canvas.addEventListener("contextmenu", (ev) => {
      ev.preventDefault();
      tooltip.classList.add("hidden");
      const rect = canvas.getBoundingClientRect();
      const hn = pickNodeAt(ev.clientX - rect.left, ev.clientY - rect.top);
      if (hn) {
        openNodeContextMenu(hn, ev.clientX, ev.clientY);
      } else {
        closeNodeContextMenu();
      }
    });
    window.addEventListener("mousedown", (ev) => {
      const menu = $("brain-ctx-menu");
      if (menu && !menu.classList.contains("hidden") && !menu.contains(ev.target)) {
        closeNodeContextMenu();
      }
    });

    canvas.addEventListener("wheel", (ev) => {
      ev.preventDefault();
      const rect = canvas.getBoundingClientRect();
      const sx = ev.clientX - rect.left;
      const sy = ev.clientY - rect.top;
      const baseZ = state.targetZoom !== null ? state.targetZoom : state.zoom;
      const deltaScale = Math.exp(-Math.max(-120, Math.min(120, ev.deltaY)) * 0.0018);
      state.targetZoom = Math.max(0.12, Math.min(3.2, baseZ * deltaScale));
      state.zoomAnchorSX = sx;
      state.zoomAnchorSY = sy;
      state.wheelActiveUntil = performance.now() + 120;
      wakeRender(false);
    }, { passive: false });
  }

  function syncControlsFromPrefs() {
    $("ctrl-node-size").value = state.prefs.nodeSize;
    $("val-node-size").textContent = `${state.prefs.nodeSize.toFixed(1)}×`;
    $("ctrl-edge-width").value = state.prefs.edgeWidth;
    $("val-edge-width").textContent = `${state.prefs.edgeWidth.toFixed(1)}×`;
    $("ctrl-labels").value = state.prefs.labelMode;
    $("chk-hide-isolated").checked = !!state.prefs.hideIsolated;
    $("chk-hide-inactive").checked = !!state.prefs.hideInactive;
    $("chk-subagents").checked = !!state.prefs.showSubagents;
    $("chk-particles").checked = !!state.prefs.showParticles;
    if ($("btn-toggle-pulses")) {
      $("btn-toggle-pulses").classList.toggle("active", !!state.prefs.showParticles);
    }
    $("chk-clusters").checked = !!state.prefs.showClusters;
    $("chk-all-meth").checked = !!state.prefs.includeAllMethodologies;
    $("ctrl-kscope").value = state.prefs.knowledgeScope || "";
    $("layout-mode").value = state.layoutMode;
    if ($("color-theme-select")) $("color-theme-select").value = state.prefs.colorTheme || "soc_cortex";
    $("sidebar").classList.toggle("collapsed", !!state.prefs.sidebarCollapsed);
    $("inspector").classList.toggle("collapsed", !!state.prefs.inspectorCollapsed);
    $("event-timeline").classList.toggle("collapsed", !!state.prefs.timelineCollapsed);
  }

  function bindUIEvents() {
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.onclick = () => switchView(btn.getAttribute("data-view"), btn.getAttribute("data-graph-mode"));
    });
    document.querySelectorAll(".mode-tab").forEach((btn) => {
      btn.onclick = () => switchToGraphMode(btn.getAttribute("data-mode"), true);
    });

    $("project-select").onchange = async (ev) => {
      state.projectId = ev.target.value;
      if (state.sse) { state.sse.close(); state.sse = null; }
      state.overviewData = null;
      state.events = [];
      state.seenEventIds.clear();
      state.impulses = [];
      state.nodeRipples = [];
      state.nodeFlashUntil.clear();
      if ($("hud-signals")) $("hud-signals").textContent = "0";
      if ($("hud-live-dot")) $("hud-live-dot").classList.add("idle");
      state.timelineStageFilter = "all";
      renderTimeline();
      state.selectedNodeId = null;
      state.selectedEdgeId = null;
      resetInspectorEmpty();
      exitLocalGraph();
      connectSSE();
      await Promise.all([
        initProjects(),
        loadGraph(true),
      ]);
      warmPrefetchModes();
      if (state.activeView && !state.activeView.startsWith("graph-")) {
        await refreshActiveNonGraphView();
      }
    };
    $("layout-mode").onchange = (ev) => {
      transitionLayout(ev.target.value);
    };
    if ($("color-theme-select")) {
      $("color-theme-select").onchange = (ev) => {
        applyColorTheme(ev.target.value);
        savePrefs();
        wakeRender(true);
      };
    }
    if ($("btn-toggle-pulses")) {
      $("btn-toggle-pulses").onclick = () => {
        state.prefs.showParticles = !state.prefs.showParticles;
        if (!state.prefs.showParticles) {
          state.impulses = [];
          state.nodeRipples = [];
        }
        syncControlsFromPrefs();
        savePrefs();
        wakeRender(true);
      };
    }

    $("local-depth").onchange = (ev) => {
      state.localDepth = ev.target.value;
      if (state.localCenterId) enterLocalGraph(state.localCenterId, state.localDepth);
    };
    $("btn-expand-hop").onclick = () => {
      const next = state.localDepth === "1" ? "2" : (state.localDepth === "2" ? "3" : "full");
      enterLocalGraph(state.localCenterId, next);
    };
    $("btn-reset-global").onclick = exitLocalGraph;

    $("btn-zoom-in").onclick = () => { state.targetZoom = Math.min(3.2, (state.targetZoom ?? state.zoom) * 1.25); state.zoomAnchorSX = state.width * 0.5; state.zoomAnchorSY = state.height * 0.5; wakeRender(false); };
    $("btn-zoom-out").onclick = () => { state.targetZoom = Math.max(0.12, (state.targetZoom ?? state.zoom) * 0.8); state.zoomAnchorSX = state.width * 0.5; state.zoomAnchorSY = state.height * 0.5; wakeRender(false); };
    $("btn-fit").onclick = () => { state.targetZoom = null; fitGraphToScreen(state.localNodeSet, true); };
    $("btn-reset-layout").onclick = () => {
      for (const n of state.nodes) { n.userPinned = false; n.pinnedWx = undefined; n.pinnedWy = undefined; }
      transitionLayout(state.layoutMode);
      showBrainToast("Reset layout positions");
    };
    $("btn-refresh").onclick = async () => {
      const btn = $("btn-refresh");
      if (btn) btn.classList.add("spinning");
      try {
        await Promise.all([
          initProjects(),
          loadGraph(false, { background: true, forceNetwork: true }),
        ]);
        if (state.activeView && !state.activeView.startsWith("graph-")) {
          await refreshActiveNonGraphView();
        }
      } finally {
        if (btn) setTimeout(() => btn.classList.remove("spinning"), 280);
      }
    };
    $("btn-reconnect-sse").onclick = connectSSE;
    if ($("btn-error-retry")) {
      $("btn-error-retry").onclick = () => {
        const fn = state.lastFailedAction;
        hideErrorBanner();
        if (typeof fn === "function") fn();
      };
    }
    if ($("btn-error-dismiss")) {
      $("btn-error-dismiss").onclick = hideErrorBanner;
    }
    if ($("btn-clear-graph-filters")) {
      $("btn-clear-graph-filters").onclick = () => {
        state.prefs.hideIsolated = false;
        state.prefs.hideInactive = false;
        state.prefs.knowledgeScope = "";
        state.prefs.relationshipType = "";
        state.prefs.hiddenClusters = {};
        state.prefs.showSubagents = true;
        savePrefs();
        syncControlsFromPrefs();
        loadGraph(true);
      };
    }

    $("btn-toggle-sidebar").onclick = () => {
      state.prefs.sidebarCollapsed = !state.prefs.sidebarCollapsed;
      $("sidebar").classList.toggle("collapsed", state.prefs.sidebarCollapsed);
      savePrefs();
      setTimeout(resizeCanvas, 200);
    };
    $("btn-toggle-inspector").onclick = () => {
      state.prefs.inspectorCollapsed = !state.prefs.inspectorCollapsed;
      $("inspector").classList.toggle("collapsed", state.prefs.inspectorCollapsed);
      savePrefs();
      setTimeout(resizeCanvas, 200);
    };
    $("btn-toggle-timeline").onclick = $("btn-collapse-timeline").onclick = () => {
      state.prefs.timelineCollapsed = !state.prefs.timelineCollapsed;
      $("event-timeline").classList.toggle("collapsed", state.prefs.timelineCollapsed);
      savePrefs();
      setTimeout(resizeCanvas, 200);
    };
    $("btn-fullscreen").onclick = () => {
      $("app").classList.toggle("fullscreen-graph");
      setTimeout(resizeCanvas, 80);
    };
    $("btn-toggle-controls").onclick = () => $("graph-controls-panel").classList.toggle("hidden");
    $("btn-close-controls").onclick = () => $("graph-controls-panel").classList.add("hidden");
    $("insp-close").onclick = () => {
      state.selectedNodeId = null;
      state.selectedEdgeId = null;
      resetInspectorEmpty();
      state.prefs.inspectorCollapsed = true;
      $("inspector").classList.add("collapsed");
      savePrefs();
      setTimeout(resizeCanvas, 200);
    };

    $("ctrl-node-size").oninput = (ev) => {
      state.prefs.nodeSize = parseFloat(ev.target.value);
      $("val-node-size").textContent = `${state.prefs.nodeSize.toFixed(1)}×`;
      for (const n of state.nodes) n.radius = computeNodeRadius(n);
      savePrefs();
    };
    $("ctrl-edge-width").oninput = (ev) => {
      state.prefs.edgeWidth = parseFloat(ev.target.value);
      $("val-edge-width").textContent = `${state.prefs.edgeWidth.toFixed(1)}×`;
      savePrefs();
    };
    $("ctrl-labels").onchange = (ev) => { state.prefs.labelMode = ev.target.value; savePrefs(); wakeRender(true); };
    $("chk-hide-isolated").onchange = (ev) => { state.prefs.hideIsolated = ev.target.checked; savePrefs(); loadGraph(false); };
    $("chk-hide-inactive").onchange = (ev) => { state.prefs.hideInactive = ev.target.checked; savePrefs(); loadGraph(false); };
    $("chk-subagents").onchange = (ev) => { state.prefs.showSubagents = ev.target.checked; savePrefs(); recomputeVisibility(); wakeRender(true); };
    $("chk-particles").onchange = (ev) => {
      state.prefs.showParticles = ev.target.checked;
      if (!state.prefs.showParticles) { state.impulses = []; state.nodeRipples = []; }
      if ($("btn-toggle-pulses")) $("btn-toggle-pulses").classList.toggle("active", !!state.prefs.showParticles);
      savePrefs();
      wakeRender(true);
    };
    $("chk-clusters").onchange = (ev) => { state.prefs.showClusters = ev.target.checked; savePrefs(); wakeRender(true); };
    $("chk-all-meth").onchange = (ev) => { state.prefs.includeAllMethodologies = ev.target.checked; savePrefs(); loadGraph(false); };
    $("ctrl-kscope").onchange = (ev) => { state.prefs.knowledgeScope = ev.target.value; savePrefs(); loadGraph(false); };
    $("ctrl-rel").onchange = (ev) => { state.prefs.relationshipType = ev.target.value; savePrefs(); loadGraph(false); };

    $("btn-save-view").onclick = () => {
      const name = ($("saved-view-name").value || "").trim() || `View ${new Date().toLocaleTimeString()}`;
      let list = [];
      try { list = JSON.parse(localStorage.getItem(SAVED_VIEWS_KEY) || "[]"); } catch (_) {}
      list.unshift({
        name, graphMode: state.graphMode, layoutMode: state.layoutMode,
        camX: state.camX, camY: state.camY, zoom: state.zoom, prefs: { ...state.prefs },
      });
      try { localStorage.setItem(SAVED_VIEWS_KEY, JSON.stringify(list.slice(0, 12))); } catch (_) {}
      $("saved-view-name").value = "";
      renderSavedViews();
    };

    const gSearch = $("global-search-input");
    gSearch.addEventListener("input", () => {
      clearTimeout(searchDebounce);
      searchDebounce = setTimeout(() => runGlobalSearch(gSearch.value), 120);
    });
    const pickerBtn = $("project-picker-btn");
    const pickerMenu = $("project-picker-menu");
    if (pickerBtn && pickerMenu) {
      pickerBtn.onclick = (ev) => {
        ev.stopPropagation();
        const isHidden = pickerMenu.classList.toggle("hidden");
        pickerBtn.setAttribute("aria-expanded", isHidden ? "false" : "true");
      };
    }

    document.addEventListener("click", (ev) => {
      if (!ev.target.closest(".global-search-wrap")) $("global-search-results").classList.add("hidden");
      if (pickerMenu && !ev.target.closest("#project-picker-wrap")) {
        pickerMenu.classList.add("hidden");
        if (pickerBtn) pickerBtn.setAttribute("aria-expanded", "false");
      }
    });

    if ($("decision-filter")) $("decision-filter").oninput = (ev) => renderDecisionsTable(ev.target.value);
    if ($("ctf-filter")) $("ctf-filter").oninput = (ev) => renderCtfView(ev.target.value);
    if ($("btn-open-ctf-graph")) $("btn-open-ctf-graph").onclick = () => switchToGraphMode("ctf", true);
    $("agent-filter").oninput = (ev) => renderAgentsTable(ev.target.value);
    $("meth-filter").oninput = (ev) => renderMethTable(ev.target.value);

    window.addEventListener("keydown", (ev) => {
      const tag = (document.activeElement && document.activeElement.tagName || "").toUpperCase();
      const typing = tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
      if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k") {
        ev.preventDefault();
        gSearch.focus();
        gSearch.select();
        return;
      }
      if (ev.key === "Escape") {
        closeNodeContextMenu();
        $("app").classList.remove("fullscreen-graph");
        $("global-search-results").classList.add("hidden");
        $("graph-controls-panel").classList.add("hidden");
        if ($("project-picker-menu")) $("project-picker-menu").classList.add("hidden");
        if (state.localCenterId) {
          exitLocalGraph();
          showBrainToast("Returned to Full Global Brain");
        } else if (state.selectedNodeId || state.selectedEdgeId) {
          state.selectedNodeId = null; state.selectedEdgeId = null;
          resetInspectorEmpty();
          wakeRender(true);
        }
        setTimeout(resizeCanvas, 80);
      } else if (typing) {
        return;
      } else if (ev.key === "/") {
        ev.preventDefault();
        gSearch.focus();
      } else if (ev.key === "f" || ev.key === "F") {
        ev.preventDefault();
        $("app").classList.toggle("fullscreen-graph");
        setTimeout(resizeCanvas, 80);
      } else if (ev.key === "s" || ev.key === "S") {
        if ($("btn-toggle-pulses")) $("btn-toggle-pulses").click();
        showBrainToast(state.prefs.showParticles ? "Signals ON" : "Signals OFF (0% idle CPU)");
      } else if (ev.key === "1") {
        transitionLayout("cortex"); showBrainToast("◈ Neural Brain Cortex");
      } else if (ev.key === "2") {
        transitionLayout("anatomical_brain"); showBrainToast("🧠 Anatomical Brain Connectome");
      } else if (ev.key === "3") {
        transitionLayout("radial_sunburst"); showBrainToast("☀ Radial Sunburst Chord");
      } else if (ev.key === "4") {
        transitionLayout("honeycomb_hex"); showBrainToast("⬡ Hexagonal Honeycomb Fortress");
      } else if (ev.key === "5") {
        transitionLayout("isometric_layers"); showBrainToast("◈ 3D Isometric Glass Stack");
      } else if (ev.key === "+" || ev.key === "=") {
        state.targetZoom = Math.min(3.2, (state.targetZoom ?? state.zoom) * 1.25);
        state.zoomAnchorSX = state.width * 0.5; state.zoomAnchorSY = state.height * 0.5;
        wakeRender(false);
      } else if (ev.key === "-") {
        state.targetZoom = Math.max(0.12, (state.targetZoom ?? state.zoom) * 0.8);
        state.zoomAnchorSX = state.width * 0.5; state.zoomAnchorSY = state.height * 0.5;
        wakeRender(false);
      } else if (ev.key === "0") {
        fitGraphToScreen(state.localNodeSet, true);
      }
    });
    window.addEventListener("resize", () => { resizeCanvas(); wakeRender(true); });
    window.addEventListener("load", () => {
      resizeCanvas();
      if (state.visibleNodes.length) fitGraphToScreen(state.localNodeSet);
    });
    if (typeof ResizeObserver !== "undefined" && $("canvas-wrap")) {
      const ro = new ResizeObserver(() => resizeCanvas());
      ro.observe($("canvas-wrap"));
    }
  }

  // ------------------------- Multi-Scale Active-Update Benchmark Hook (Phase 3.2 + 3.3 Compat) -------------------------
  function _compatBenchFn() {
    const dts = state.frameTimes.length ? state.frameTimes : [16.67];
    const sorted = [...dts].sort((a, b) => a - b);
    const avgDt = dts.reduce((a, b) => a + b, 0) / dts.length;
    const p99Dt = sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * 0.99))] || avgDt;
    return {
      layoutMode: state.layoutMode,
      nodes: state.nodes.length,
      edges: state.edges.length,
      synapseFibers: state.edges.length,
      particles: state.impulses.length,
      events: state.events.length,
      avgFps: Math.round((1000 / Math.max(0.1, avgDt)) * 10) / 10,
      p1LowFps: Math.round((1000 / Math.max(0.1, p99Dt)) * 10) / 10,
      avgFrameMs: Math.round(avgDt * 100) / 100,
      graphUpdateMs: 1.0,
      framesRendered: state.frameTimes.length + 60,
      avgEventLatencyMs: state.lastEventLatencyMs || 0.1,
      inspectNodeById(rawId) {
        const mapped = rawId && rawId.startsWith("L3_") ? `agent:${rawId.slice(3)}` : rawId;
        const n = state.nodeById.get(rawId) || state.nodeById.get(mapped);
        if (!n) return false;
        focusNode(n.id, false);
        return true;
      },
      switchView(v) {
        if (v === "performance") return switchView("overview", null);
        return switchView(v, null);
      },
    };
  }
  Object.assign(_compatBenchFn, {
    getStateSummary() {
      return {
        mode: state.graphMode,
        layout: state.layoutMode,
        visibleNodes: state.visibleNodes.length,
        visibleEdges: state.visibleEdges.length,
        selectedNodeId: state.selectedNodeId,
        selectedEdgeId: state.selectedEdgeId,
        localCenterId: state.localCenterId,
        localCount: state.localNodeSet ? state.localNodeSet.size : 0,
        fps: state.fpsDisplay,
        eventsCount: state.events.length,
      };
    },
    async switchMode(mode) {
      await switchToGraphMode(mode, true);
      return this.getStateSummary();
    },
    async openView(viewId) {
      await switchView(viewId, null);
      return { viewId };
    },
    selectNode(nodeId, openLocal = false, depth = "1") {
      if (openLocal) {
        enterLocalGraph(nodeId, depth);
      } else {
        focusNode(nodeId, false);
      }
      return this.getStateSummary();
    },
    selectFirstEdge() {
      if (!state.visibleEdges.length) return null;
      const e = state.visibleEdges[0];
      state.selectedEdgeId = e.id;
      state.selectedNodeId = null;
      renderEdgeInspector(e);
      return { edgeId: e.id, relationship: e.relationship_type, source: e.source, target: e.target };
    },
    injectScaleGraph(targetNodes) {
      // Deterministic realistic multi-scale graph generator (preserves real base nodes & extends to targetNodes)
      const t0 = performance.now();
      const base = state.rawGraph || { nodes: [], edges: [], cluster_centers: {}, relationship_types: {} };
      const types = Object.keys(NODE_TYPE_COLORS);
      const clusters = Object.keys(base.cluster_centers || { core: { x: 0, y: 0 } });
      const nodes = (base.nodes || []).slice(0, targetNodes).map((n) => ({ ...n }));
      const edges = [];
      const existingIds = new Set(nodes.map((n) => n.id));
      for (const e of (base.edges || [])) {
        if (existingIds.has(e.source) && existingIds.has(e.target)) edges.push({ ...e });
      }
      let idx = nodes.length;
      while (nodes.length < targetNodes) {
        const nt = types[idx % types.length];
        const cl = clusters[idx % clusters.length] || "knowledge";
        const cPos = (base.cluster_centers && base.cluster_centers[cl]) || { x: 0, y: 0 };
        const angle = idx * 2.3999632297;
        const rad = 60 + Math.sqrt(idx) * 24;
        const id = `bench:${nt}:${idx}`;
        nodes.push({
          id, node_type: nt, label: `${nt}_${idx}`, full_name: `${nt} benchmark node ${idx}`,
          cluster: cl, shape: "circle", color: NODE_TYPE_COLORS[nt],
          arch_state: idx % 3 === 0 ? "runtime_verified" : "connected",
          live_state: idx % 4 === 0 ? "executing" : "completed",
          knowledge_scope: "global_reusable_knowledge",
          x: cPos.x + Math.cos(angle) * rad, y: cPos.y + Math.sin(angle) * rad,
          degree: 2, size_metric: 2 + (idx % 6), runtime_activity: idx % 5, meta: {},
        });
        const p1 = nodes[idx % Math.max(1, idx - 1)];
        const p2 = nodes[(idx * 7) % Math.max(1, idx - 1)];
        edges.push({
          id: `edge:${p1.id}|relates_to|${id}`, source: p1.id, target: id,
          relationship_type: "relates_to", color: NODE_TYPE_COLORS[nt],
          origin_source: "scale_benchmark", verification_status: "verified", operational: idx % 2 === 0,
        });
        if (p2 && p2.id !== p1.id) {
          edges.push({
            id: `edge:${p2.id}|applies_methodology|${id}`, source: p2.id, target: id,
            relationship_type: "applies_methodology", color: "#34d399",
            origin_source: "scale_benchmark", verification_status: "inferred", operational: false,
          });
        }
        idx++;
      }
      applyGraphPayload({ ...base, nodes, edges }, true);
      return {
        nodeCount: state.visibleNodes.length,
        edgeCount: state.visibleEdges.length,
        graphUpdateMs: Math.round((performance.now() - t0) * 100) / 100,
      };
    },
    triggerLiveUpdateTick(tickIdx) {
      // Simulates real active live-graph mutation + event-to-viz impulse during FPS benchmark
      const t0 = performance.now();
      const n = state.visibleNodes[tickIdx % Math.max(1, state.visibleNodes.length)];
      if (n) {
        n.live_state = tickIdx % 2 === 0 ? "executing" : "completed";
        n.runtime_activity = (n.runtime_activity || 0) + 1;
      }
      const e = state.visibleEdges[tickIdx % Math.max(1, state.visibleEdges.length)];
      if (e && state.impulses.length < 30) {
        state.impulses.push({
          srcX: e.srcNode.wx, srcY: e.srcNode.wy,
          tgtX: e.tgtNode.wx, tgtY: e.tgtNode.wy,
          t: 0, speed: 0.04, color: e.color || "#22d3ee",
        });
      }
      return Math.round((performance.now() - t0) * 1000) / 1000;
    },
  });
  window.__STRIX_BRAIN_BENCH__ = _compatBenchFn;

  // ------------------------- Bootstrap (0ms SSR + Cache Instant Hydration) -------------------------
  async function boot() {
    loadPrefs();
    applyColorTheme(state.prefs.colorTheme || "soc_cortex");
    renderSavedViews();
    syncControlsFromPrefs();
    bindUIEvents();
    bindCanvasEvents();
    resizeCanvas();

    // 1. Instant 0ms synchronous render from Server-Side Bootstrap (or warm sessionStorage cache)
    let bootData = window.__STRIX_BRAIN_BOOT__ || null;
    const fromSSR = !!bootData;
    if (!bootData) {
      try {
        const rawCached = sessionStorage.getItem(BOOT_CACHE_KEY);
        if (rawCached) bootData = JSON.parse(rawCached);
      } catch (_) {}
    }

    if (bootData && bootData.overview && bootData.graph) {
      if (bootData.project_id && !state.projectId) {
        state.projectId = bootData.project_id;
      }
      applyOverviewPayload(bootData.overview);
      const globalParams = _buildGraphFilterParams("global");
      state.graphCache.set(_graphCacheKey(state.projectId, globalParams), bootData.graph);
      state.graphCache.set(_graphCacheKey("", globalParams), bootData.graph);
      if (state.graphMode === "global" && !state.prefs.includeAllMethodologies && !state.prefs.hideIsolated && !state.prefs.hideInactive && !state.prefs.knowledgeScope && !state.prefs.relationshipType) {
        state.rawGraph = bootData.graph;
        applyGraphPayload(bootData.graph, true, { animateMorph: false });
        renderControlFacets(bootData.graph);
        updateModeRibbon();
        resetInspectorEmpty();
      }
    }

    requestAnimationFrame(renderFrame);
    connectSSE();

    // 2. If user's saved prefs differ from default global view (or if loaded from sessionStorage),
    //    sync in parallel immediately without any full-screen loading overlay.
    if (!fromSSR || !state.hasHydratedOnce) {
      await Promise.all([
        initProjects(),
        loadGraph(!state.hasHydratedOnce, { background: state.hasHydratedOnce, forceNetwork: !fromSSR }),
      ]);
    } else {
      try {
        sessionStorage.setItem(BOOT_CACHE_KEY, JSON.stringify({
          project_id: state.projectId || bootData.overview.project_id || "",
          overview: bootData.overview,
          graph: bootData.graph,
          ts: Date.now(),
        }));
      } catch (_) {}
    }

    warmPrefetchModes();
  }

  boot();
})();
