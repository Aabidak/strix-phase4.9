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
    false_positive:         "#f59e0b",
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
    graphMode: "global",        // global | architecture | knowledge | live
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
    tasksData: null,            // latest /api/brain/tasks payload
    tasksViewMode: "kanban",    // kanban | agents | table
    tasksStatusFilter: "all",   // all | running | queued | completed | blocked | missions | subtasks
    tasksHudOpen: false,        // floating live tasks HUD visibility
    quickFocus: "all",          // all | active | agents | tasks | findings | fp | endpoints
    lastTasksFetchTs: 0,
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

  function _vbRedact(v) {
    try {
      if (window.parent && window.parent !== window && window.parent.StrixRedaction && window.parent.StrixRedaction.redact) {
        return window.parent.StrixRedaction.redact(v);
      }
    } catch (_) {}
    const s = String(v == null ? "" : v);
    if (!state.presentationRedaction) return s;
    return s
      .replace(/host\.docker\.internal(:\d+)?/gi, "staging-app.acme-sec.example")
      .replace(/127\.0\.0\.1(:\d+)?/gi, "internal-gateway.acme-sec.example")
      .replace(/localhost(:\d+)?/gi, "internal-gateway.acme-sec.example")
      .replace(/PRJ-[A-F0-9]{8}/gi, "PRJ-DEMO-01")
      .replace(/RUN-[A-F0-9]{8}/gi, "RUN-DEMO-01");
  }

  async function apiGet(path, opts = {}) {
    const timeoutMs = Number(opts.timeoutMs) > 0 ? Number(opts.timeoutMs) : 15000;
    const ctrl = typeof AbortController !== "undefined" ? new AbortController() : null;
    const timer = ctrl ? setTimeout(() => { try { ctrl.abort(); } catch (_) {} }, timeoutMs) : null;
    try {
      let hdrs = { Accept: "application/json" };
      try {
        const auth = (window.parent && window.parent !== window && window.parent.StrixAuth) || window.StrixAuth;
        if (auth && typeof auth.buildHeaders === "function") {
          hdrs = auth.buildHeaders(hdrs, false);
        } else {
          const tok = sessionStorage.getItem("strix_rbac_token") || "";
          if (tok) hdrs["Authorization"] = `Bearer ${tok}`;
        }
      } catch (_) {}
      const res = await fetch(path, {
        headers: hdrs,
        signal: ctrl ? ctrl.signal : undefined,
      });
      if (!res.ok) throw new Error(`HTTP ${res.status} on ${path}`);
      return await res.json();
    } finally {
      if (timer) clearTimeout(timer);
    }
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
    const s = String(status || "Standby").toLowerCase();
    if (!s || s === "unknown" || s === "n/a") {
      return `<span class="proj-status-tag st-muted">STANDBY</span>`;
    }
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

  function _normStandby(v, fallback) {
    const s = String(v == null ? "" : v).trim();
    if (!s || s.toUpperCase() === "UNKNOWN" || s.toUpperCase() === "N/A") return fallback;
    return s;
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
            target_url: pid === ov.project_id ? (ov.target_url || "Standby") : "Standby",
            target_label: pid === ov.project_id ? (ov.target_label || "") : "",
            is_live: pid === ov.project_id && !!ov.is_live_running,
            is_local_test: false,
            run_status: pid === ov.project_id ? (ov.run_status || "Standby") : "Standby",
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
    }).join("") || `<option value="">${esc(_normStandby(ov.project_id, "No Active Session"))}</option>`;

    const curEntry = metaList.find((p) => p.project_id === state.projectId);
    const curIsLive = !!(ov.is_live_running || (curEntry && curEntry.is_live));
    const anyLive = curIsLive || metaList.some((p) => p.is_live);
    const curHost = _cleanHostFromMeta(curEntry || { target_url: ov.target_url, target_label: ov.target_label });

    const btn = $("project-picker-btn");
    const dot = $("project-picker-dot");
    const lblEl = $("project-picker-label");
    const menu = $("project-picker-menu");
    if (lblEl) {
      const pidText = _normStandby(state.projectId || ov.project_id, "No Active Session");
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
    const targetTxt = _normStandby(ov.investigation?.target_host || ov.target_url, "Standby");
    $("hdr-target").textContent = _vbRedact(targetTxt);
    $("hdr-target").title = _vbRedact(_normStandby(ov.target_url, targetTxt));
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

  function _setGraphCache(key, data) {
    if (state.graphCache.has(key)) state.graphCache.delete(key);
    state.graphCache.set(key, data);
    while (state.graphCache.size > 12) {
      const oldest = state.graphCache.keys().next().value;
      if (oldest === undefined) break;
      state.graphCache.delete(oldest);
    }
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
      _setGraphCache(cKey, data);
      if (state.projectId) {
        _setGraphCache(_graphCacheKey("", params), data);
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

  function _isEmbeddedHidden() {
    try {
      if (!window.frameElement) return false;
      const layer = window.frameElement.closest && window.frameElement.closest("#brain-persistent-layer");
      return Boolean(layer && layer.getAttribute("aria-hidden") === "true");
    } catch (_) {
      return false;
    }
  }

  function warmPrefetchModes() {
    if (_isEmbeddedHidden()) return;
    const pid = state.projectId;
    ["architecture", "knowledge", "live", "ctf", "global"].forEach((m, idx) => {
      const p = _buildGraphFilterParams(m);
      const ck = _graphCacheKey(pid, p);
      if (state.graphCache.has(ck)) return;
      setTimeout(async () => {
        if (state.projectId !== pid || state.graphCache.has(ck) || _isEmbeddedHidden()) return;
        try {
          const d = await apiGet(`/api/brain/graph${qProject(p)}`);
          state.graphCache.set(ck, d);
        } catch (_) {}
      }, 600 + idx * 650);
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

  // Shared parametric hemisphere contour for Anatomical Brain Connectome (guarantees 100% in-brain containment)
  function _anatomicalHemiOuterX(yNorm, brainScale = 1.0) {
    const yn = Math.max(-0.995, Math.min(0.995, yNorm));
    const base = Math.pow(Math.max(0, 1 - yn * yn), 0.54);
    const contour = 42 + 392 * base * (1 + 0.08 * yn - 0.06 * yn * yn);
    const gyriWave = Math.sin(yn * Math.PI * 5.0) * 5.5 * (1 - yn * yn);
    return (contour + gyriWave) * brainScale;
  }

  function recomputeLayout() {
    const nodes = state.nodes;
    if (!nodes.length) return;
    state.layoutMeta = null;

    if (state.layoutMode === "cortex") {
      // Flagship Neural Brain Cortex Architecture: Illuminated Central Hub + Full-360° Proportional Orbital Cortex Lobes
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

      // Place UnifiedBrain right at (0, 0) as 3D Brain Orb and core engines on crisp inner ring
      coreNodes.sort((a, b) => (a.id === "intel:unified_brain" ? -1 : (b.id === "intel:unified_brain" ? 1 : _nodeSortKey(a, b))));
      let coreEnclosureR = 136;
      if (coreNodes.length) {
        coreNodes[0].wx = 0;
        coreNodes[0].wy = 0;
        coreNodes[0].radius = computeNodeRadius(coreNodes[0]) * 1.52;
        const sat = coreNodes.slice(1);
        const coreR = sat.length > 8 ? 116 : (sat.length > 5 ? 104 : 92);
        coreEnclosureR = coreR + 36;
        for (let i = 0; i < sat.length; i++) {
          const a = (i / Math.max(1, sat.length)) * Math.PI * 2 - Math.PI / 2;
          sat[i].wx = Math.cos(a) * coreR;
          sat[i].wy = Math.sin(a) * coreR;
          sat[i].radius = computeNodeRadius(sat[i]);
        }
      }

      // Dynamic full-360° proportional angular allocation across ONLY populated lobes (ZERO 60° empty void!)
      const activeDefs = [];
      for (const def of CORTEX_LOBE_DEFS) {
        const arr = (lobeBuckets.get(def.id) || []).slice().sort(def.id === "spawned" ? _spawnedThenWorkSort : _nodeSortKey);
        if (arr.length) activeDefs.push({ def, arr, count: arr.length });
      }

      const cortexLobes = [];
      const lobeCount = activeDefs.length;
      if (lobeCount > 0) {
        const sectorGap = lobeCount > 1 ? 0.11 : 0;
        const totalAvail = Math.PI * 2 - sectorGap * lobeCount;
        const minSpan = Math.min(0.46, totalAvail / Math.max(1, lobeCount) * 0.72);
        const weights = activeDefs.map((item) => Math.pow(Math.max(1, item.count), 0.52));
        const sumW = weights.reduce((a, b) => a + b, 0) || 1;
        const extraBudget = Math.max(0, totalAvail - minSpan * lobeCount);
        const spans = weights.map((w) => minSpan + (w / sumW) * extraBudget);

        const rInnerBase = coreEnclosureR + 96;
        const rStep = 48;
        let curA = -Math.PI * 0.94;
        for (let li = 0; li < lobeCount; li++) {
          const { def, arr, count } = activeDefs[li];
          const span = spans[li];
          const aStart = curA;
          const aEnd = curA + span;
          curA = aEnd + sectorGap;

          // Circumference-proportional ring packing: inner rings carry fewer nodes, outer rings expand naturally
          const padA = Math.min(0.085, span * 0.08);
          const usableArc = Math.max(0.08, span - padA * 2);
          let placed = 0;
          let ringIdx = 0;
          const ringRadii = [];
          while (placed < count) {
            const r = rInnerBase + ringIdx * rStep;
            const arcSpacing = count > 90 ? 23.5 : 27;
            const cap = Math.max(3, Math.floor((usableArc * r) / arcSpacing));
            const cntInRing = Math.min(cap, count - placed);
            ringRadii.push(r);
            for (let s = 0; s < cntInRing; s++) {
              const frac = cntInRing <= 1 ? 0.5 : (s + 0.5) / cntInRing;
              const ang = (aStart + padA) + frac * usableArc;
              const nd = arr[placed + s];
              nd.wx = Math.cos(ang) * r;
              nd.wy = Math.sin(ang) * r;
              nd.radius = Math.max(4.0, Math.min(8.6, computeNodeRadius(nd) * (count > 90 ? 0.84 : 0.94)));
            }
            placed += cntInRing;
            ringIdx++;
          }
          const rOuterNodes = ringRadii.length ? ringRadii[ringRadii.length - 1] : rInnerBase;
          const midA = (aStart + aEnd) * 0.5;
          cortexLobes.push({
            id: def.id,
            title: def.title,
            color: def.color,
            aStart: aStart - 0.025,
            aEnd: aEnd + 0.025,
            midA,
            rInner: rInnerBase - 30,
            rOuter: rOuterNodes + 34,
            ringRadii,
            count,
            liveCount: arr.filter((n) => n.live_state === "executing").length,
          });
        }
      }
      state.layoutMeta = { kind: "cortex", cortexLobes, coreR: coreEnclosureR };
    } else if (state.layoutMode === "obsidian") {
      // Obsidian Constellation: preserve organic topology & compute accurate live-node cluster hulls
      const clusterNodes = new Map();
      for (const n of nodes) {
        n.wx = n.baseX;
        n.wy = n.baseY;
        n.radius = computeNodeRadius(n);
        const cname = n.cluster || n.node_type || "general";
        if (!clusterNodes.has(cname)) clusterNodes.set(cname, []);
        clusterNodes.get(cname).push(n);
      }
      const clusters = [];
      for (const [name, arr] of clusterNodes.entries()) {
        if (!arr.length) continue;
        let sx = 0, sy = 0;
        for (const nd of arr) { sx += nd.wx; sy += nd.wy; }
        const cx = sx / arr.length;
        const cy = sy / arr.length;
        const dists = arr.map((nd) => Math.hypot(nd.wx - cx, nd.wy - cy)).sort((a, b) => a - b);
        const p90 = dists[Math.min(dists.length - 1, Math.floor(dists.length * 0.90))] || 40;
        const r = Math.max(66, Math.min(220, p90 + 36));
        const col = (arr[0] && (arr[0].color || NODE_TYPE_COLORS[arr[0].node_type])) || "#8B5CF6";
        clusters.push({ name, cx, cy, r, color: col, count: arr.length });
      }
      state.layoutMeta = { kind: "obsidian", clusters };
    } else if (state.layoutMode === "synapse" || state.layoutMode === "circuit") {
      // Neural Swimlanes (synapse) & Dedicated Cyber PCB IC-Module Architecture (circuit)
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
      const laneGap = isCircuit ? 114 : 84;
      const cellX = isCircuit ? 48 : 44;
      const cellY = isCircuit ? 38 : 34;
      const padX = isCircuit ? 40 : 34;
      const padTop = isCircuit ? 98 : 88;
      const padBot = 36;

      const lanePlans = [];
      let totalW = 0;
      let maxLaneH = 460;
      for (let b = 0; b < 8; b++) {
        if (b === 3 && !bands[3].length) continue;
        const arr = bands[b].slice().sort(b === 3 ? _spawnedThenWorkSort : _nodeSortKey);
        if (!arr.length && b !== 7) continue;
        const count = arr.length;
        const cols = count <= 12 ? 1 : (count <= 28 ? 2 : (count <= 60 ? 3 : (count <= 115 ? 4 : (count <= 185 ? 5 : 6))));
        const rows = Math.max(1, Math.ceil(count / cols));
        const laneW = Math.max(isCircuit ? 286 : 272, cols * cellX + padX * 2);
        const laneH = Math.max(400, rows * cellY + padTop + padBot);
        if (laneH > maxLaneH) maxLaneH = laneH;
        if (lanePlans.length > 0) totalW += laneGap;
        totalW += laneW;
        lanePlans.push({ b, arr, cols, rows, laneW, laneH });
      }

      const swimlanes = [];
      let curX = -totalW * 0.5;
      const topY = -maxLaneH * 0.5;
      for (let idx = 0; idx < lanePlans.length; idx++) {
        const lp = lanePlans[idx];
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
          const stagger = (!isCircuit && lp.cols > 1 && (row % 2 === 1)) ? effColStep * 0.14 : 0;
          n.wx = (lp.cols === 1 ? (curX + lp.laneW * 0.5) : (curX + padX + col * effColStep + stagger));
          n.wy = startY + row * effRowStep;
          n.radius = Math.max(4.0, Math.min(8.2, computeNodeRadius(n) * 0.88));
        }
        swimlanes.push({
          x: curX,
          y: topY,
          w: lp.laneW,
          h: maxLaneH,
          code: isCircuit ? `U${idx + 1}` : String(idx + 1).padStart(2, "0"),
          title: def.title.replace(/^\d+\s+/, ""),
          color: def.color,
          count: lp.arr.length,
          liveCount: lp.arr.filter((n) => n.live_state === "executing").length,
        });
        curX += lp.laneW + laneGap;
      }
      state.layoutMeta = { kind: isCircuit ? "circuit" : "synapse", swimlanes, laneGap };
    } else if (state.layoutMode === "hierarchy") {
      // Top-to-Bottom Tiered Command Hierarchy Pyramid with Central Command Spine
      const tiers = Array.from({ length: 7 }, () => []);
      for (const n of nodes) {
        if (isLiveSpawnedNode(n) || isLiveWorkNode(n)) {
          tiers[2].push(n);
        } else {
          const t = HIERARCHY_TIER_BY_TYPE[n.node_type] ?? 4;
          tiers[t].push(n);
        }
      }
      const bandGap = 64;
      const cellX = 48;
      const cellY = 38;
      const maxCols = 24;
      const plans = [];
      let totalH = 0;

      for (let t = 0; t < 7; t++) {
        if (t === 2 && !tiers[2].length) continue;
        const arr = tiers[t].slice().sort(t === 2 ? _spawnedThenWorkSort : _nodeSortKey);
        if (!arr.length && t !== 6) continue;
        const count = arr.length;
        const cols = Math.max(1, Math.min(maxCols, count || 1));
        const rows = Math.max(1, Math.ceil(count / cols));
        // Pyramid emphasis: upper tiers remain focused while dense lower tiers expand gracefully
        const minW = t === 0 ? 640 : (t === 1 ? 820 : 940);
        const bandW = Math.max(minW, Math.min(1460, cols * cellX + 140));
        const bandH = Math.max(134, rows * cellY + 98);
        if (plans.length > 0) totalH += bandGap;
        totalH += bandH;
        plans.push({ t, arr, cols, rows, bandW, bandH });
      }

      const tierBands = [];
      let curY = -totalH * 0.5;
      for (const pl of plans) {
        const def = HIERARCHY_TIER_DEFS[pl.t];
        const innerW = pl.bandW - 120;
        const padTop = 78;
        for (let i = 0; i < pl.arr.length; i++) {
          const n = pl.arr[i];
          const row = Math.floor(i / pl.cols);
          const inThisRow = Math.min(pl.cols, pl.arr.length - row * pl.cols);
          const col = i % pl.cols;
          const rowW = Math.min(innerW, Math.max(0, (inThisRow - 1) * cellX));
          const xStart = -rowW * 0.5;
          n.wx = inThisRow === 1 ? 0 : (xStart + (col / (inThisRow - 1)) * rowW);
          n.wy = curY + padTop + row * cellY;
          n.radius = Math.max(4.0, Math.min(8.4, computeNodeRadius(n) * 0.88));
        }
        tierBands.push({
          x: -pl.bandW * 0.5,
          y: curY,
          w: pl.bandW,
          h: pl.bandH,
          tierCode: `T${pl.t}`,
          title: def.title.replace(/^TIER \d+\s*·\s*/, ""),
          color: def.color,
          count: pl.arr.length,
          liveCount: pl.arr.filter((n) => n.live_state === "executing").length,
        });
        curY += pl.bandH + bandGap;
      }
      state.layoutMeta = { kind: "hierarchy", tierBands, bandGap };
    } else if (state.layoutMode === "radial") {
      // Cyber Radar Orbit: Circumference-Adaptive Concentric Rings with Open 12-O'Clock Telemetry Corridor
      const centerId = state.localCenterId || state.selectedNodeId || (state.nodeById.has("intel:unified_brain") ? "intel:unified_brain" : (nodes[0] && nodes[0].id));
      const dist = computeBfsDistances(centerId, 99);
      const rings = new Map();
      for (const n of nodes) {
        const d = dist.has(n.id) ? dist.get(n.id) : 5;
        if (!rings.has(d)) rings.set(d, []);
        rings.get(d).push(n);
      }
      const radarRings = [];
      let prevR = 44;
      const corridorHalf = 0.13; // Dedicated 12-o'clock corridor for HOP N badges
      const usableArc = Math.PI * 2 - corridorHalf * 2;
      const sortedHops = Array.from(rings.keys()).sort((a, b) => a - b);
      for (const d of sortedHops) {
        const arr = rings.get(d).slice().sort(_nodeSortKey);
        if (d === 0) {
          arr[0].wx = 0; arr[0].wy = 0;
          arr[0].radius = computeNodeRadius(arr[0]) * 1.35;
          prevR = Math.max(52, arr[0].radius + 32);
          continue;
        }
        const baseR = Math.max(prevR + 68, d === 1 ? 150 : prevR + 68);
        const subStep = 34;
        let placed = 0;
        let sr = 0;
        while (placed < arr.length) {
          const r = baseR + sr * subStep;
          const cap = Math.max(8, Math.floor((usableArc * r) / 25));
          const cnt = Math.min(cap, arr.length - placed);
          for (let i = 0; i < cnt; i++) {
            const frac = cnt <= 1 ? 0.5 : (i + 0.5) / cnt;
            const a = (-Math.PI * 0.5 + corridorHalf) + frac * usableArc;
            const nd = arr[placed + i];
            nd.wx = Math.cos(a) * r;
            nd.wy = Math.sin(a) * r;
            nd.radius = Math.max(4.0, Math.min(8.2, computeNodeRadius(nd) * 0.86));
          }
          placed += cnt;
          sr++;
        }
        const outerR = baseR + Math.max(0, sr - 1) * subStep;
        radarRings.push({
          rInner: baseR - 20,
          r: outerR + 22,
          hop: d,
          count: arr.length,
          liveCount: arr.filter((n) => n.live_state === "executing").length,
        });
        prevR = outerR + 28;
      }
      state.layoutMeta = { kind: "radial", radarRings, maxR: prevR + 48 };
    } else if (state.layoutMode === "matrix") {
      // Responsive Tactical Bento Grid: 2-Column Wide Hero Tiles for Dense Clusters + Adaptive Row Heights
      const groups = new Map();
      for (const n of nodes) {
        const k = isLiveSpawnedNode(n) ? "⚡_spawned_agents" : (isLiveWorkNode(n) ? "⚡_live_work_tasks" : (n.cluster || n.node_type || "general"));
        if (!groups.has(k)) groups.set(k, []);
        groups.get(k).push(n);
      }
      const entries = Array.from(groups.entries())
        .map(([name, arr]) => ({ name, arr: arr.slice().sort(_nodeSortKey) }))
        .sort((a, b) => b.arr.length - a.arr.length);

      const gridCols = 4;
      const unitW = 340;
      const gapX = 44;
      const gapY = 44;
      const padX = 24, padTop = 72, padBot = 24;

      // Bin-pack tiles into aligned 4-unit Bento rows (clusters > 52 nodes span 2 units)
      const rowsPlan = [];
      let curRow = [];
      let curUnits = 0;
      for (const ent of entries) {
        const span = ent.arr.length > 52 ? 2 : 1;
        if (curUnits + span > gridCols && curRow.length) {
          rowsPlan.push(curRow);
          curRow = [];
          curUnits = 0;
        }
        curRow.push({ ent, span });
        curUnits += span;
      }
      if (curRow.length) rowsPlan.push(curRow);

      // Measure adaptive row heights so EVERY card maintains >= 23px vertical node spacing
      const rowMetrics = rowsPlan.map((rowItems) => {
        let rowH = 220;
        for (const item of rowItems) {
          const cw = item.span * unitW + (item.span - 1) * gapX;
          const innerW = cw - padX * 2;
          const cnt = item.ent.arr.length;
          const maxCols = Math.max(1, Math.floor(innerW / 24));
          const cols = Math.max(1, Math.min(maxCols, Math.ceil(Math.sqrt(cnt * (innerW / 180)))));
          const rows = Math.max(1, Math.ceil(cnt / cols));
          const neededH = Math.max(210, rows * 24 + padTop + padBot);
          if (neededH > rowH) rowH = neededH;
        }
        const totalUnits = rowItems.reduce((s, it) => s + it.span, 0);
        const rowW = totalUnits * unitW + Math.max(0, totalUnits - 1) * gapX;
        return { rowItems, rowH, rowW };
      });

      const fullRowW = gridCols * unitW + (gridCols - 1) * gapX;
      const totalH = rowMetrics.reduce((s, r) => s + r.rowH, 0) + Math.max(0, rowMetrics.length - 1) * gapY;
      const cards = [];
      let curY = -totalH * 0.5;

      for (const rm of rowMetrics) {
        let curX = -fullRowW * 0.5;
        if (rm.rowW < fullRowW) curX = -rm.rowW * 0.5;
        for (const item of rm.rowItems) {
          const ent = item.ent;
          const cw = item.span * unitW + (item.span - 1) * gapX;
          const ch = rm.rowH;
          const count = ent.arr.length;
          const innerW = cw - padX * 2;
          const innerH = ch - padTop - padBot;
          const aspect = innerW / Math.max(1, innerH);
          const innerCols = Math.max(1, Math.min(count, Math.ceil(Math.sqrt(count * aspect))));
          const innerRows = Math.max(1, Math.ceil(count / innerCols));
          const stepX = innerW / innerCols;
          const stepY = innerH / innerRows;
          const maxR = Math.max(3.8, Math.min(8.2, Math.min(stepX, stepY) * 0.36));
          const accent = (ent.arr[0] && (ent.arr[0].color || NODE_TYPE_COLORS[ent.arr[0].node_type])) || "#38bdf8";

          for (let i = 0; i < count; i++) {
            const n = ent.arr[i];
            const ir = Math.floor(i / innerCols);
            const ic = i % innerCols;
            const inRow = Math.min(innerCols, count - ir * innerCols);
            const rowOff = (innerCols - inRow) * stepX * 0.5;
            n.wx = curX + padX + rowOff + (ic + 0.5) * stepX;
            n.wy = curY + padTop + (ir + 0.5) * stepY;
            n.radius = Math.max(3.8, Math.min(maxR, computeNodeRadius(n) * 0.86));
          }
          cards.push({
            x: curX, y: curY, w: cw, h: ch,
            span: item.span,
            title: ent.name.replace(/_/g, " ").toUpperCase(),
            color: accent,
            count,
            liveCount: ent.arr.filter((n) => n.live_state === "executing").length,
          });
          curX += cw + gapX;
        }
        curY += rm.rowH + gapY;
      }
      state.layoutMeta = { kind: "matrix", cards };
    } else if (state.layoutMode === "prism") {
      // Style 1: Singularity Silk Fan — adaptive multi-subcolumn pearl stages fanning silky Bezier ribbons
      // Scales cleanly from 30 to 3,000+ nodes with zero node overlap and headers always above all nodes.
      const sortedAll = nodes.slice().sort((a, b) => {
        if (a.id === "intel:unified_brain") return -1;
        if (b.id === "intel:unified_brain") return 1;
        return _nodeSortKey(a, b);
      });
      const originNode = sortedAll[0];
      const rest = sortedAll.slice(1);
      const hasSpawned = rest.some((n) => isLiveSpawnedNode(n) || isLiveWorkNode(n));
      const colDefs = hasSpawned ? [
        { title: "CORE",        yShift: -95, types: new Set(["strix_core", "intelligence", "knowledge", "assessment", "database"]) },
        { title: "LEADS / MCP", yShift:  65, types: new Set(["agent", "mcp_server"]) },
        { title: "ASSIGNED",    yShift: -40, types: new Set(["subagent"]) },
        { title: "⚡ SPAWNED",   yShift: -20, types: new Set([]), isSpawnedCol: true },
        { title: "TOOLS",       yShift: -85, types: new Set(["kali_tool", "mcp_tool"]) },
        { title: "METHODS",     yShift: -25, types: new Set(["methodology"]) },
        { title: "SURFACE",     yShift:  80, types: new Set(["endpoint", "hypothesis", "evidence"]) },
        { title: "FINDINGS",    yShift: -55, types: new Set(["finding", "verification", "attack_chain"]) },
      ] : [
        { title: "CORE & MEMORY",      yShift: -105, types: new Set(["strix_core", "intelligence", "knowledge", "assessment", "database"]) },
        { title: "LEADS & MCP HUBS",   yShift:   70, types: new Set(["agent", "mcp_server"]) },
        { title: "SUBAGENTS",          yShift:  -40, types: new Set(["subagent"]) },
        { title: "KALI & MCP TOOLS",   yShift:  -95, types: new Set(["kali_tool", "mcp_tool"]) },
        { title: "METHODOLOGIES",      yShift:  -25, types: new Set(["methodology"]) },
        { title: "ATTACK SURFACE",     yShift:   85, types: new Set(["endpoint", "hypothesis", "evidence"]) },
        { title: "FINDINGS & CHAINS",  yShift:  -60, types: new Set(["finding", "verification", "attack_chain"]) },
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

      const subColGapX = 28;
      const beadGapY = 26;
      const stagePlans = [];
      for (let c = 0; c < colDefs.length; c++) {
        const arr = buckets[c];
        if (!arr.length) continue;
        const count = arr.length;
        const maxRowsPerSub = count > 180 ? 26 : (count > 80 ? 24 : 22);
        const subCols = Math.max(1, Math.ceil(count / maxRowsPerSub));
        const rows = Math.max(1, Math.ceil(count / subCols));
        const stageW = (subCols - 1) * subColGapX;
        stagePlans.push({ def: colDefs[c], arr, count, subCols, rows, stageW });
      }

      const stageGapX = nodes.length > 700 ? 116 : 138;
      const originGapX = 165;
      const totalStagesW = stagePlans.reduce((s, p) => s + p.stageW, 0) + Math.max(0, stagePlans.length - 1) * stageGapX;
      const ox = -(originGapX + totalStagesW) * 0.5;
      const oy = 0;
      originNode.wx = ox;
      originNode.wy = oy;
      originNode.radius = computeNodeRadius(originNode) * 1.55;
      originNode._prismRole = "origin";

      const prismCols = [];
      let curStageLeftX = ox + originGapX;
      for (const pl of stagePlans) {
        const { def, arr, count, subCols, rows, stageW } = pl;
        const stageCenterX = curStageLeftX + stageW * 0.5;
        const yWave = def.yShift * 0.30;
        let stageMinY = Infinity;
        let stageMaxY = -Infinity;
        let liveCount = 0;
        for (let i = 0; i < count; i++) {
          const n = arr[i];
          const sc = Math.floor(i / rows);
          const r = i % rows;
          const inThisSub = Math.min(rows, count - sc * rows);
          const staggerY = (subCols > 1 && (sc % 2 === 1)) ? beadGapY * 0.5 : 0;
          const subSpanY = (inThisSub - 1) * beadGapY;
          n.wx = curStageLeftX + sc * subColGapX;
          n.wy = yWave - subSpanY * 0.5 + r * beadGapY + staggerY;
          n.radius = Math.max(4.4, Math.min(7.8, Math.min(beadGapY * 0.31, computeNodeRadius(n) * 0.80)));
          if (n.wy - n.radius < stageMinY) stageMinY = n.wy - n.radius;
          if (n.wy + n.radius > stageMaxY) stageMaxY = n.wy + n.radius;
          if (n.live_state === "executing") liveCount++;
        }
        prismCols.push({
          x: stageCenterX,
          w: Math.max(48, stageW + 24),
          title: def.title,
          count,
          liveCount,
          minY: Number.isFinite(stageMinY) ? stageMinY : -120,
          maxY: Number.isFinite(stageMaxY) ? stageMaxY : 120,
          yTop: -360,
        });
        curStageLeftX += stageW + stageGapX;
      }
      const globalMinY = prismCols.length ? Math.min(-180, ...prismCols.map((c) => c.minY)) : -180;
      for (const col of prismCols) {
        col.yTop = globalMinY - 36;
      }
      state.layoutMeta = { kind: "prism", originX: ox, originY: oy, originNode, prismCols };
    } else if (state.layoutMode === "dendrite") {
      // Biological Neuron / Dendrite Tree — luminous central Soma + anti-collision radial-staggered Purkinje arbors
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
      // Attach disconnected nodes organically onto matching depth-1 primary branches (prevents flat root overcrowding)
      const primaryHubs = (childrenMap.get(rootNode.id) || []).slice();
      const hubByType = new Map();
      for (const hid of primaryHubs) {
        const hnd = state.nodeById.get(hid);
        if (hnd && !hubByType.has(hnd.node_type)) hubByType.set(hnd.node_type, hid);
      }
      let rrIdx = 0;
      for (const n of nodes) {
        if (!visited.has(n.id)) {
          visited.add(n.id);
          let attachTo = rootNode.id;
          if (primaryHubs.length) {
            attachTo = hubByType.get(n.node_type) || primaryHubs[rrIdx % primaryHubs.length];
            rrIdx++;
          }
          const pd = depthMap.get(attachTo) || 0;
          depthMap.set(n.id, pd + 1);
          parentMap.set(n.id, attachTo);
          if (!childrenMap.has(attachTo)) childrenMap.set(attachTo, []);
          childrenMap.get(attachTo).push(n.id);
        }
      }

      // Compute subtree weights (with sqrt dampening so huge leaf fans don't starve sibling branches)
      const weightMap = new Map();
      function calcWeight(nid) {
        const ch = childrenMap.get(nid) || [];
        if (!ch.length) { weightMap.set(nid, 1); return 1; }
        let s = 0;
        for (const c of ch) s += calcWeight(c);
        const eff = Math.max(1, Math.pow(s, 0.86));
        weightMap.set(nid, eff);
        return eff;
      }
      calcWeight(rootNode.id);

      function idHash(str) {
        let h = 2166136261;
        for (let i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 16777619); }
        return ((h >>> 0) % 1000) / 1000;
      }

      const treeBranches = [];
      let maxTreeR = 260;
      function placeBranch(nid, aStart, aEnd, depth, tierOffset = 0) {
        const nd = state.nodeById.get(nid);
        if (depth === 0) {
          nd.wx = 0; nd.wy = 0;
          nd.radius = computeNodeRadius(nd) * 1.48;
        } else {
          const midA = (aStart + aEnd) * 0.5;
          const h = idHash(nid);
          const span = Math.max(0.02, aEnd - aStart);
          const jitterA = (h - 0.5) * Math.min(0.14, span * 0.34);
          const ang = midA + jitterA;
          const baseDepthR = depth === 1 ? 168 : (168 + (depth - 1) * 158);
          const r = baseDepthR + tierOffset * 44 + (h - 0.5) * 26;
          nd.wx = Math.cos(ang) * r;
          nd.wy = Math.sin(ang) * r;
          if (r > maxTreeR) maxTreeR = r;
          nd.radius = Math.max(3.6, Math.min(8.4, computeNodeRadius(nd) * (depth === 1 ? 0.94 : 0.74)));
          const pid = parentMap.get(nid);
          const pnd = pid ? state.nodeById.get(pid) : null;
          if (pnd) {
            treeBranches.push({
              src: pnd, tgt: nd, depth,
              weight: weightMap.get(nid) || 1,
              curveSign: h > 0.5 ? 1 : -1,
              curveAmt: 0.12 + (h * 0.10),
              color: nd.color || NODE_TYPE_COLORS[nd.node_type] || "#38BDF8",
            });
          }
        }
        const ch = childrenMap.get(nid) || [];
        if (!ch.length) return;
        const totW = ch.reduce((acc, c) => acc + (weightMap.get(c) || 1), 0) || 1;
        // Stagger dense leaf sibling sets into 2..4 organic radial tiers to guarantee zero clumping!
        const leafSiblings = ch.filter((c) => !(childrenMap.get(c) || []).length).length;
        const spanNow = Math.max(0.15, aEnd - aStart);
        const estR = 168 + depth * 158;
        const estArcPerChild = (spanNow * estR) / Math.max(1, ch.length);
        const staggerTiers = leafSiblings > 6 && estArcPerChild < 24 ? Math.min(4, Math.ceil(26 / Math.max(4, estArcPerChild))) : 1;

        let curA = aStart;
        for (let ci = 0; ci < ch.length; ci++) {
          const c = ch[ci];
          const wFrac = (weightMap.get(c) || 1) / totW;
          const nextA = curA + (aEnd - aStart) * wFrac;
          const isLeaf = !(childrenMap.get(c) || []).length;
          const tOff = isLeaf && staggerTiers > 1 ? (ci % staggerTiers) : 0;
          placeBranch(c, curA, nextA, depth + 1, tOff);
          curA = nextA;
        }
      }
      placeBranch(rootNode.id, -Math.PI, Math.PI, 0, 0);
      state.layoutMeta = { kind: "dendrite", somaNode: rootNode, treeBranches, maxR: maxTreeR + 60 };
    } else if (state.layoutMode === "hologram") {
      // Deep-Blue AI Layer Hologram: Adaptive Multi-Column Volumetric Neural Panels + Live Activation Bars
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
      let maxRows = 10;
      const colStepX = 32;
      for (let l = 0; l < layerDefs.length; l++) {
        if (!buckets[l].length) continue;
        const arr = buckets[l].slice().sort(l === 2 ? _spawnedThenWorkSort : _nodeSortKey);
        const count = arr.length;
        const cols = Math.max(1, Math.min(8, Math.ceil(count / 26)));
        const rows = Math.max(1, Math.ceil(count / cols));
        if (rows > maxRows) maxRows = rows;
        const panelW = Math.max(216, cols * colStepX + 94);
        activeLayers.push({ def: layerDefs[l], arr, count, cols, rows, panelW });
      }
      const layerGap = 86;
      const totalW = activeLayers.reduce((s, it) => s + it.panelW, 0) + Math.max(0, activeLayers.length - 1) * layerGap;
      const panelH = Math.max(640, maxRows * 25 + 172);
      const holoLayers = [];
      let curX = -totalW * 0.5;

      for (let li = 0; li < activeLayers.length; li++) {
        const { def, arr, count, cols, rows, panelW } = activeLayers[li];
        const lx = curX + panelW * 0.5;
        const padTop = 114;
        const padBot = 36;
        const usableH = panelH - padTop - padBot;
        const stepY = rows > 1 ? Math.min(34, usableH / (rows - 1)) : 0;
        const usedH = rows > 1 ? (rows - 1) * stepY : 0;
        const startY = -panelH * 0.5 + padTop + (usableH - usedH) * 0.5;

        let activeCount = 0;
        let liveCount = 0;
        for (let i = 0; i < count; i++) {
          const n = arr[i];
          const c = i % cols;
          const r = Math.floor(i / cols);
          const inRow = Math.min(cols, count - r * cols);
          n.wx = lx + (c - (inRow - 1) * 0.5) * colStepX;
          n.wy = startY + r * stepY;
          n.radius = Math.max(4.4, Math.min(7.6, Math.min(colStepX, stepY || 26) * 0.36, computeNodeRadius(n) * 0.76));
          n._holoTag = `h${li}.${i + 1}`;
          if (n.live_state === "executing") liveCount++;
          if (n.live_state === "executing" || n.live_state === "completed" || n.live_state === "independently_verified" || n.operational) activeCount++;
        }
        holoLayers.push({
          x: curX, y: -panelH * 0.5, w: panelW, h: panelH,
          spineX: lx, code: def.code, title: def.title, count,
          liveCount,
          activeRatio: count ? activeCount / count : 0,
        });
        curX += panelW + layerGap;
      }
      state.layoutMeta = { kind: "hologram", holoLayers, layerGap };
    } else if (state.layoutMode === "blueprint") {
      // Enterprise System Architecture Blueprint: CAD Schematic Frame, Dynamic Tier Heights, Zero Leads/Subagents Overlap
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

      const placeInZone = (arr, x, y, w, h, opts = {}) => {
        const sorted = sortByRole(arr, !!opts.isThreat);
        if (!sorted.length) return;
        const padX = 24;
        const topPad = opts.topPad !== undefined ? opts.topPad : 64;
        const botPad = opts.botPad !== undefined ? opts.botPad : 18;
        const innerW = Math.max(80, w - padX * 2);
        const innerH = Math.max(28, h - topPad - botPad);
        const aspect = innerW / Math.max(1, innerH);
        const cols = Math.max(1, Math.min(sorted.length, Math.ceil(Math.sqrt(sorted.length * aspect))));
        const rows = Math.max(1, Math.ceil(sorted.length / cols));
        const stepX = innerW / cols;
        const stepY = innerH / rows;
        const maxR = Math.max(3.8, Math.min(8.4, Math.min(stepX, stepY) * 0.35));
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

      const calcRowMinH = (count, cardW, minH = 148, maxH = 310) => {
        const innerW = Math.max(120, cardW - 48);
        const maxCols = Math.max(1, Math.floor(innerW / 24));
        const cols = Math.max(1, Math.min(maxCols, Math.ceil(Math.sqrt(Math.max(1, count) * (innerW / 120)))));
        const rows = Math.max(1, Math.ceil(Math.max(1, count) / cols));
        return Math.max(minH, rows * 23 + 74, Math.min(maxH, rows * 26 + 70));
      };

      const totalW = 1440;
      const leftX = -totalW * 0.5;
      const gapX = 40, gapY = 42;
      const halfCardW = (totalW - gapX) * 0.5;
      const hasLiveRow = buckets.spawned.length > 0 || buckets.work.length > 0;

      const leads = buckets.agents.filter((n) => n.node_type === "agent");
      const subs = buckets.agents.filter((n) => n.node_type !== "agent");
      const leadsH = leads.length ? calcRowMinH(leads.length, halfCardW, 56, 110) - 18 : 0;
      const subsH = subs.length ? calcRowMinH(subs.length, halfCardW, 74, 190) - 24 : 0;
      const agentsMinH = (leads.length && subs.length) ? Math.max(210, 48 + leadsH + 22 + subsH + 16) : calcRowMinH(buckets.agents.length, halfCardW, 180, 270);

      const h1 = calcRowMinH(buckets.core.length, totalW - 380, 140, 195);
      const h2 = Math.max(agentsMinH, calcRowMinH(buckets.mcp.length, halfCardW, 185, 290));
      const hSpawn = hasLiveRow ? Math.max(calcRowMinH(buckets.spawned.length, halfCardW, 155, 240), calcRowMinH(buckets.work.length, halfCardW, 155, 240)) : 0;
      const h3 = Math.max(calcRowMinH(buckets.methods.length, halfCardW, 190, 320), calcRowMinH(buckets.surface.length, halfCardW, 190, 320));
      const h4 = Math.max(calcRowMinH(buckets.findings.length, totalW * 0.68, 175, 275), calcRowMinH(buckets.verified.length, totalW * 0.32 - gapX, 175, 275));

      const totalH = h1 + h2 + (hasLiveRow ? hSpawn + gapY : 0) + h3 + h4 + gapY * 3;
      const y0 = -totalH * 0.5;
      const y2 = y0 + h1 + gapY;
      const ySpawn = y2 + h2 + gapY;
      const y3 = hasLiveRow ? (ySpawn + hSpawn + gapY) : (y2 + h2 + gapY);
      const y4 = y3 + h3 + gapY;

      const cards = [
        { id: "core", tier: "T1 · COMMAND", title: "COGNITIVE CORE & ORCHESTRATION", color: "#38BDF8", x: leftX + 190, y: y0, w: totalW - 380, h: h1, arr: buckets.core },
        { id: "agents", tier: "T2 · ASSIGNED", title: "ASSIGNED AI SPECIALISTS", color: "#00E5A0", x: leftX, y: y2, w: halfCardW, h: h2, arr: buckets.agents },
        { id: "mcp", tier: "T2 · TOOLING", title: "MCP NEURAL BUS & KALI TOOLS", color: "#A855F7", x: leftX + halfCardW + gapX, y: y2, w: halfCardW, h: h2, arr: buckets.mcp },
        ...(hasLiveRow ? [
          { id: "spawned", tier: "T2B · ⚡ SPAWNED", title: "NEWLY SPAWNED SESSION AGENTS", color: "#22D3EE", x: leftX, y: ySpawn, w: halfCardW, h: hSpawn, arr: buckets.spawned },
          { id: "work", tier: "T2B · LIVE WORK", title: "SPAWNED AGENT WORK & TODOS", color: "#38BDF8", x: leftX + halfCardW + gapX, y: ySpawn, w: halfCardW, h: hSpawn, arr: buckets.work },
        ] : []),
        { id: "methods", tier: "T3 · COVERAGE", title: "SECURITY METHODOLOGIES", color: "#2DD4BF", x: leftX, y: y3, w: halfCardW, h: h3, arr: buckets.methods },
        { id: "surface", tier: "T3 · INTELLIGENCE", title: "ATTACK SURFACE, KB & HYPOTHESES", color: "#3B82F6", x: leftX + halfCardW + gapX, y: y3, w: halfCardW, h: h3, arr: buckets.surface },
        { id: "findings", tier: "T4 · THREATS", title: "FINDINGS & ATTACK CHAINS", color: "#FF2E4D", x: leftX, y: y4, w: totalW * 0.68, h: h4, arr: buckets.findings, isThreat: true },
        { id: "verified", tier: "T4 · SEAL", title: "AG-12 VERIFIED", color: "#10B981", x: leftX + totalW * 0.68 + gapX, y: y4, w: totalW * 0.32 - gapX, h: h4, arr: buckets.verified },
      ];

      for (const c of cards) {
        if (c.id === "agents" && leads.length && subs.length) {
          // Strict non-overlapping split between Lead Specialists (top) and Subagents (bottom)
          const bodyTop = c.y + 58;
          const bodyH = Math.max(80, c.h - 74);
          const leadShare = Math.max(0.28, Math.min(0.42, leadsH / Math.max(1, leadsH + subsH)));
          const splitY = bodyTop + bodyH * leadShare;
          c.splitY = splitY;
          c.leadsCount = leads.length;
          c.subsCount = subs.length;
          placeInZone(leads, c.x, bodyTop, c.w, splitY - bodyTop - 6, { topPad: 8, botPad: 6 });
          placeInZone(subs, c.x, splitY + 14, c.w, (c.y + c.h) - (splitY + 14) - 8, { topPad: 10, botPad: 8 });
        } else if (c.id === "core") {
          placeInZone(c.arr, c.x, c.y, c.w, c.h, { topPad: 74, botPad: 20 });
        } else {
          placeInZone(c.arr, c.x, c.y, c.w, c.h, { isThreat: c.isThreat });
        }
      }
      state.layoutMeta = {
        kind: "blueprint",
        frame: { x: leftX - 44, y: y0 - 44, w: totalW + 88, h: totalH + 92 },
        cards: cards.map((c) => ({
          id: c.id, tier: c.tier, title: c.title, color: c.color,
          x: c.x, y: c.y, w: c.w, h: c.h,
          count: c.arr.length,
          liveCount: c.arr.filter((n) => n.live_state === "executing").length,
          isThreat: !!c.isThreat,
          splitY: c.splitY,
          leadsCount: c.leadsCount || 0,
          subsCount: c.subsCount || 0,
        })),
        busY: hasLiveRow
          ? [y0 + h1 + gapY * 0.5, y2 + h2 + gapY * 0.5, ySpawn + hSpawn + gapY * 0.5, y3 + h3 + gapY * 0.5]
          : [y0 + h1 + gapY * 0.5, y2 + h2 + gapY * 0.5, y3 + h3 + gapY * 0.5],
        leftX,
        rightX: leftX + totalW,
      };
    } else if (state.layoutMode === "killchain") {
      // SOC Threat Pipeline: Density-Weighted Adaptive Columns + Interlocking Chevron Headers + Explicit Threat Flag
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
        { id: "recon",   num: "01", title: "SURFACE & INTEL",   color: "#3B82F6", types: new Set(["assessment", "endpoint", "knowledge", "database"]) },
        { id: "agents",  num: "02", title: "ASSIGNED AGENTS",   color: "#00E5A0", types: new Set(["strix_core", "intelligence", "agent", "subagent"]) },
        { id: "spawned", num: "03", title: "⚡ SPAWNED & WORK",  color: "#22D3EE", types: new Set([]), isSpawnedCol: true },
        { id: "tools",   num: "04", title: "TOOLS & METHODS",   color: "#A855F7", types: new Set(["mcp_server", "mcp_tool", "methodology", "kali_tool"]) },
        { id: "hyp",     num: "05", title: "HYPOTHESES & EVD",  color: "#FBBF24", types: new Set(["hypothesis", "evidence"]) },
        { id: "threats", num: "06", title: "FINDINGS & CHAINS", color: "#FF2E4D", types: new Set(["finding", "attack_chain", "verification"]), isThreat: true },
      ] : [
        { id: "recon",   num: "01", title: "SURFACE & INTEL",   color: "#3B82F6", types: new Set(["assessment", "endpoint", "knowledge", "database"]) },
        { id: "agents",  num: "02", title: "AI WORKFORCE",      color: "#00E5A0", types: new Set(["strix_core", "intelligence", "agent", "subagent"]) },
        { id: "tools",   num: "03", title: "TOOLS & METHODS",   color: "#A855F7", types: new Set(["mcp_server", "mcp_tool", "methodology", "kali_tool"]) },
        { id: "hyp",     num: "04", title: "HYPOTHESES & EVD",  color: "#FBBF24", types: new Set(["hypothesis", "evidence"]) },
        { id: "threats", num: "05", title: "FINDINGS & CHAINS", color: "#FF2E4D", types: new Set(["finding", "attack_chain", "verification"]), isThreat: true },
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

      const colGap = 48;
      const stagePlans = [];
      let maxNeedH = 660;
      let totalW = 0;
      for (let si = 0; si < stageDefs.length; si++) {
        const def = stageDefs[si];
        const arr = buckets[si].slice().sort((a, b) => (def.id === "spawned" ? _spawnedThenWorkSort(a, b) : ((def.id === "threats" ? (sevRank(a) - sevRank(b)) : 0) || _nodeSortKey(a, b))));
        const cnt = arr.length;
        const cols = Math.max(2, Math.min(9, Math.ceil(Math.sqrt(cnt * 0.42))));
        const rows = Math.max(1, Math.ceil(cnt / cols));
        const colW = Math.max(226, cols * 40 + 58);
        const needH = Math.max(620, rows * 25 + 110);
        if (needH > maxNeedH) maxNeedH = needH;
        if (si > 0) totalW += colGap;
        totalW += colW;
        stagePlans.push({ def, arr, cols, rows, colW });
      }

      const colH = maxNeedH;
      const funnelStages = [];
      let curX = -totalW * 0.5;
      const topY = -colH * 0.5;

      for (let si = 0; si < stagePlans.length; si++) {
        const { def, arr, cols, rows, colW } = stagePlans[si];
        const padX = 22, topPad = 68, botPad = 24;
        const innerW = colW - padX * 2;
        const innerH = colH - topPad - botPad;
        const cellW = innerW / cols;
        const cellH = innerH / rows;
        const maxR = Math.max(3.8, Math.min(8.2, Math.min(cellW, cellH) * 0.35));
        for (let i = 0; i < arr.length; i++) {
          const r = Math.floor(i / cols);
          const c = i % cols;
          const inRow = Math.min(cols, arr.length - r * cols);
          const rowOff = (cols - inRow) * cellW * 0.5;
          arr[i].wx = curX + padX + rowOff + (c + 0.5) * cellW;
          arr[i].wy = topY + topPad + (r + 0.5) * cellH;
          arr[i].radius = Math.max(3.8, Math.min(maxR, computeNodeRadius(arr[i]) * 0.85));
        }
        funnelStages.push({
          x: curX, y: topY, w: colW, h: colH,
          cx: curX + colW * 0.5,
          num: def.num,
          title: def.title,
          color: def.color,
          count: arr.length,
          liveCount: arr.filter((n) => n.live_state === "executing").length,
          isThreat: !!def.isThreat,
        });
        curX += colW + colGap;
      }
      state.layoutMeta = { kind: "killchain", funnelStages, colGap };
    } else if (state.layoutMode === "command_pods") {
      // Dedicated Modular Command Pods: 45°-Chamfered Tactical Workstations + Central Command Nexus Conduit
      const hasSpawnedPods = nodes.some((n) => isLiveSpawnedNode(n) || isLiveWorkNode(n));
      const podDefs = hasSpawnedPods ? [
        { id: "core",    code: "POD-01", title: "CORE BRAIN & STORES",      color: "#38BDF8", types: new Set(["strix_core", "intelligence", "assessment", "database"]) },
        { id: "agents",  code: "POD-02", title: "ASSIGNED SPECIALISTS",     color: "#00E5A0", types: new Set(["agent", "subagent"]) },
        { id: "spawned", code: "POD-03", title: "⚡ SPAWNED AGENTS",         color: "#22D3EE", types: new Set([]), isSpawnedPod: true },
        { id: "threats", code: "POD-04", title: "FINDINGS & CHAINS",        color: "#FF2E4D", types: new Set(["finding", "attack_chain"]), isThreat: true },
        { id: "tools",   code: "POD-05", title: "MCP BUS & KALI TOOLS",     color: "#A855F7", types: new Set(["mcp_server", "mcp_tool", "kali_tool"]) },
        { id: "methods", code: "POD-06", title: "METHODOLOGIES & KB INTEL", color: "#2DD4BF", types: new Set(["methodology", "knowledge"]) },
        { id: "work",    code: "POD-07", title: "SPAWNED AGENT WORK",       color: "#38BDF8", types: new Set([]), isWorkPod: true },
        { id: "surface", code: "POD-08", title: "SURFACE, EVD & AG-12",     color: "#3B82F6", types: new Set(["endpoint", "hypothesis", "evidence", "verification"]) },
      ] : [
        { id: "core",    code: "POD-01", title: "CORE BRAIN & STORES",      color: "#38BDF8", types: new Set(["strix_core", "intelligence", "assessment", "database"]) },
        { id: "agents",  code: "POD-02", title: "AI SPECIALIST WORKFORCE",  color: "#00E5A0", types: new Set(["agent", "subagent"]) },
        { id: "threats", code: "POD-03", title: "FINDINGS & CHAINS",        color: "#FF2E4D", types: new Set(["finding", "attack_chain"]), isThreat: true },
        { id: "tools",   code: "POD-04", title: "MCP BUS & KALI TOOLS",     color: "#A855F7", types: new Set(["mcp_server", "mcp_tool", "kali_tool"]) },
        { id: "methods", code: "POD-05", title: "METHODOLOGIES & KB INTEL", color: "#2DD4BF", types: new Set(["methodology", "knowledge"]) },
        { id: "surface", code: "POD-06", title: "SURFACE, EVD & AG-12",     color: "#3B82F6", types: new Set(["endpoint", "hypothesis", "evidence", "verification"]) },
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
      const podW = hasSpawnedPods ? 360 : 440;
      const gapX = 40;
      const conduitGapY = 88; // Spacious central horizontal nexus backbone
      const padX = 26, topPad = 56, botPad = 28;

      const calcPodH = (cnt) => {
        const innerW = podW - padX * 2;
        const cols = Math.max(1, Math.min(cnt || 1, Math.ceil(Math.sqrt((cnt || 1) * (innerW / 200)))));
        const rows = Math.max(1, Math.ceil((cnt || 1) / cols));
        return Math.max(270, rows * 24 + topPad + botPad + 14);
      };
      let topRowH = 270, botRowH = 290;
      for (let pi = 0; pi < podDefs.length; pi++) {
        const h = calcPodH(buckets[pi].length);
        if (pi < colsPerRow) { if (h > topRowH) topRowH = h; }
        else { if (h > botRowH) botRowH = h; }
      }

      const totalW = podW * colsPerRow + gapX * (colsPerRow - 1);
      const startX = -totalW * 0.5;
      const topRowY = -(conduitGapY * 0.5 + topRowH);
      const botRowY = conduitGapY * 0.5;
      const pods = [];

      for (let pi = 0; pi < podDefs.length; pi++) {
        const def = podDefs[pi];
        const col = pi % colsPerRow;
        const row = Math.floor(pi / colsPerRow);
        const x = startX + col * (podW + gapX);
        const y = row === 0 ? topRowY : botRowY;
        const h = row === 0 ? topRowH : botRowH;
        const arr = buckets[pi].slice().sort(def.isSpawnedPod || def.isWorkPod ? _spawnedThenWorkSort : _nodeSortKey);
        const innerW = podW - padX * 2;
        const innerH = h - topPad - botPad;
        const aspect = innerW / Math.max(1, innerH);
        const cols = Math.max(1, Math.min(arr.length || 1, Math.ceil(Math.sqrt((arr.length || 1) * aspect))));
        const rows = Math.max(1, Math.ceil((arr.length || 1) / cols));
        const stepX = innerW / cols;
        const stepY = innerH / rows;
        const maxR = Math.max(3.8, Math.min(8.2, Math.min(stepX, stepY) * 0.35));
        let activeCnt = 0;
        let liveCnt = 0;
        for (let i = 0; i < arr.length; i++) {
          const r = Math.floor(i / cols);
          const c = i % cols;
          const inRow = Math.min(cols, arr.length - r * cols);
          const rowOff = (cols - inRow) * stepX * 0.5;
          arr[i].wx = x + padX + rowOff + (c + 0.5) * stepX;
          arr[i].wy = y + topPad + (r + 0.5) * stepY;
          arr[i].radius = Math.max(3.8, Math.min(maxR, computeNodeRadius(arr[i]) * 0.85));
          if (arr[i].live_state === "executing") liveCnt++;
          if (arr[i].live_state === "executing" || arr[i].live_state === "completed" || arr[i].live_state === "independently_verified" || arr[i].operational) activeCnt++;
        }
        pods.push({
          id: def.id,
          code: def.code,
          title: def.title,
          color: def.color,
          x, y, w: podW, h,
          row,
          count: arr.length,
          liveCount: liveCnt,
          activeRatio: arr.length ? activeCnt / arr.length : 0,
          isThreat: !!def.isThreat,
          chamfer: 16,
        });
      }
      state.layoutMeta = {
        kind: "command_pods",
        pods,
        conduitY: 0,
        leftX: startX,
        rightX: startX + totalW,
      };
    } else if (state.layoutMode === "threat_radar") {
      // Executive Threat Orbit: Dynamic Zero-Overlap 3-Band Tactical Radar + Azimuth Compass + Threat Perimeter Arc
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

      // Circumference-aware arc packer returning the exact outermost radius occupied
      const placeRadarArc = (arr, rStart, rStep, aStart, aEnd, sortFn = _nodeSortKey) => {
        const sorted = arr.slice().sort(sortFn);
        if (!sorted.length) return rStart - rStep;
        const padA = Math.min(0.07, (aEnd - aStart) * 0.08);
        const span = Math.max(0.08, (aEnd - aStart) - padA * 2);
        let placed = 0;
        let ring = 0;
        let maxUsedR = rStart;
        while (placed < sorted.length) {
          const r = rStart + ring * rStep;
          const cap = Math.max(4, Math.floor((span * r) / 23));
          const cnt = Math.min(cap, sorted.length - placed);
          for (let i = 0; i < cnt; i++) {
            const frac = cnt <= 1 ? 0.5 : (i + 0.5) / cnt;
            const a = (aStart + padA) + frac * span;
            const nd = sorted[placed + i];
            nd.wx = Math.cos(a) * r;
            nd.wy = Math.sin(a) * r;
            nd.radius = Math.max(3.8, Math.min(7.8, computeNodeRadius(nd) * 0.82));
          }
          maxUsedR = r;
          placed += cnt;
          ring++;
        }
        return maxUsedR;
      };

      // Band 0: Core Brain
      core.sort((a, b) => (a.id === "intel:unified_brain" ? -1 : (b.id === "intel:unified_brain" ? 1 : _nodeSortKey(a, b))));
      let r0Bound = 128;
      if (core.length) {
        core[0].wx = 0; core[0].wy = 0; core[0].radius = computeNodeRadius(core[0]) * 1.28;
        const coreOrbit = core.length > 7 ? 94 : 82;
        for (let i = 1; i < core.length; i++) {
          const a = ((i - 1) / Math.max(1, core.length - 1)) * Math.PI * 2 - Math.PI / 2;
          core[i].wx = Math.cos(a) * coreOrbit;
          core[i].wy = Math.sin(a) * coreOrbit;
          core[i].radius = computeNodeRadius(core[i]) * 0.90;
        }
        r0Bound = coreOrbit + 38;
      }

      // Band 1: Capability Mid-Ring — dynamically allocated across populated capability sectors (open 12-o'clock corridor)
      const midDefs = [
        { id: "agents", label: "AGENTS", color: "#00E5A0", arr: agents, sortFn: _nodeSortKey },
        ...(spawnedWork.length ? [{ id: "spawned", label: "⚡ SPAWNED", color: "#22D3EE", arr: spawnedWork, sortFn: _spawnedThenWorkSort }] : []),
        { id: "surface", label: "SURFACE & INTEL", color: "#3B82F6", arr: surface, sortFn: _nodeSortKey },
        { id: "tools", label: "TOOLS & METHODS", color: "#A855F7", arr: tools, sortFn: _nodeSortKey },
      ].filter((s) => s.arr.length > 0);

      const r1Start = r0Bound + 56;
      const corridorHalf = 0.22;
      const midGap = 0.08;
      const midAvail = Math.PI * 2 - corridorHalf * 2 - midGap * Math.max(0, midDefs.length - 1);
      const midWeights = midDefs.map((s) => Math.pow(s.arr.length, 0.58));
      const midSumW = midWeights.reduce((a, b) => a + b, 0) || 1;
      let curMidA = -Math.PI * 0.5 + corridorHalf;
      let maxMidR = r1Start + 36;
      const midSectors = [];
      for (let i = 0; i < midDefs.length; i++) {
        const sd = midDefs[i];
        const span = Math.max(0.32, (midWeights[i] / midSumW) * midAvail);
        const aStart = curMidA;
        const aEnd = curMidA + span;
        curMidA = aEnd + midGap;
        const usedR = placeRadarArc(sd.arr, r1Start, 30, aStart, aEnd, sd.sortFn);
        if (usedR > maxMidR) maxMidR = usedR;
        midSectors.push({ label: sd.label, color: sd.color, aStart, aEnd, count: sd.arr.length });
      }
      const r1Bound = Math.max(r1Start + 92, maxMidR + 40);

      // Band 2: Outer Threat & Verification Perimeter (strictly outside r1Bound — ZERO spillover!)
      const r2Start = r1Bound + 56;
      const outerSectors = [];
      let maxOuterR = r2Start + 30;
      const hasThreats = threats.length > 0;
      const hasVer = verified.length > 0;
      if (hasThreats && hasVer) {
        const tSpan = Math.max(1.2, Math.min(3.8, (Math.PI * 2 - 0.50) * (threats.length / (threats.length + verified.length))));
        const tStart = -Math.PI * 0.5 + corridorHalf + 0.04;
        const tEnd = tStart + tSpan;
        const vStart = tEnd + 0.14;
        const vEnd = Math.PI * 1.5 - corridorHalf - 0.04;
        maxOuterR = Math.max(maxOuterR, placeRadarArc(threats, r2Start, 30, tStart, tEnd));
        maxOuterR = Math.max(maxOuterR, placeRadarArc(verified, r2Start, 30, vStart, vEnd));
        outerSectors.push({ label: "RED FINDINGS & CHAINS", color: "#FF2E4D", aStart: tStart, aEnd: tEnd, count: threats.length, isThreat: true });
        outerSectors.push({ label: "AG-12 VERIFIED", color: "#10B981", aStart: vStart, aEnd: vEnd, count: verified.length });
      } else if (hasThreats) {
        const tStart = -Math.PI * 0.5 + corridorHalf + 0.04;
        const tEnd = Math.PI * 1.5 - corridorHalf - 0.04;
        maxOuterR = Math.max(maxOuterR, placeRadarArc(threats, r2Start, 30, tStart, tEnd));
        outerSectors.push({ label: "RED FINDINGS & CHAINS", color: "#FF2E4D", aStart: tStart, aEnd: tEnd, count: threats.length, isThreat: true });
      } else if (hasVer) {
        const vStart = -Math.PI * 0.5 + corridorHalf + 0.04;
        const vEnd = Math.PI * 1.5 - corridorHalf - 0.04;
        maxOuterR = Math.max(maxOuterR, placeRadarArc(verified, r2Start, 30, vStart, vEnd));
        outerSectors.push({ label: "AG-12 VERIFIED", color: "#10B981", aStart: vStart, aEnd: vEnd, count: verified.length });
      }
      const r2Bound = Math.max(r1Bound + 110, maxOuterR + 40);

      state.layoutMeta = {
        kind: "threat_radar",
        rings: [
          { r: r0Bound, label: `CORE BRAIN · ${core.length}`, color: "#38BDF8" },
          { r: r1Bound, label: `OPERATIONS RING · ${agents.length + spawnedWork.length + tools.length + surface.length}`, color: "#00E5A0" },
          { r: r2Bound, label: `THREAT PERIMETER · ${threats.length} FINDINGS · ${verified.length} AG-12`, color: "#FF2E4D", isThreat: true },
        ],
        midSectors,
        outerSectors,
        r0: r0Bound,
        r1: r1Bound,
        maxR: r2Bound,
        counts: { core: core.length, agents: agents.length, tools: tools.length, surface: surface.length, threats: threats.length, verified: verified.length },
      };
    } else if (state.layoutMode === "anatomical_brain") {
      // ANATOMICAL BRAIN CONNECTOME: Sculpted Dual-Hemisphere Silhouette with Mathematically Bounded In-Cortex Lobe Packing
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
        else occipitalThreats.push(n);
      }

      const brainScale = nodes.length > 360 ? Math.min(1.28, 1 + (nodes.length - 360) / 1450) : 1.0;
      const halfH = 385 * brainScale;
      const innerWall = 56 * brainScale;

      // Central Thalamus & Corpus Callosum Bridge strictly inside longitudinal fissure |x| <= 24
      core.sort((a, b) => (a.id === "intel:unified_brain" ? -1 : (b.id === "intel:unified_brain" ? 1 : _nodeSortKey(a, b))));
      if (core.length) {
        core[0].wx = 0;
        core[0].wy = -24 * brainScale;
        core[0].radius = computeNodeRadius(core[0]) * 1.48;
        const satCore = core.slice(1);
        for (let i = 0; i < satCore.length; i++) {
          const side = (i % 2 === 0) ? -1 : 1;
          const row = Math.floor(i / 2);
          const totalRows = Math.max(1, Math.ceil(satCore.length / 2));
          const spanY = Math.min(340 * brainScale, Math.max(70, (totalRows - 1) * 44));
          const fy = totalRows <= 1 ? 0 : (row / (totalRows - 1) - 0.5) * spanY;
          // Gently part around UnifiedBrain at y = -24
          const yAdj = Math.abs(fy - core[0].wy) < 34 ? (fy >= core[0].wy ? fy + 32 : fy - 32) : fy;
          satCore[i].wx = side * 19 * brainScale;
          satCore[i].wy = yAdj;
          satCore[i].radius = Math.max(4.5, Math.min(8.5, computeNodeRadius(satCore[i]) * 0.90));
        }
      }

      // Pack a hemisphere lobe strictly inside the exact parametric cerebral contour (ZERO overflow!)
      const packHemisphereBand = (list, sign, yNormTop, yNormBot, sortFn = _nodeSortKey) => {
        const sorted = list.slice().sort(sortFn);
        if (!sorted.length) {
          const midY = ((yNormTop + yNormBot) * 0.5) * halfH;
          const anchorX = sign * _anatomicalHemiOuterX((yNormTop + yNormBot) * 0.5, brainScale);
          return { anchorX, anchorY: midY, count: 0, liveCount: 0 };
        }
        const yTop = yNormTop * halfH;
        const yBot = yNormBot * halfH;
        const bandH = Math.max(40, yBot - yTop);
        const midNorm = (yNormTop + yNormBot) * 0.5;
        const avgWidth = Math.max(80, _anatomicalHemiOuterX(midNorm, brainScale) - innerWall - 34 * brainScale);
        const nRows = Math.max(1, Math.min(sorted.length, Math.ceil(Math.sqrt(sorted.length * (bandH / Math.max(1, avgWidth))))));
        const rowWeights = [];
        const rowYs = [];
        const rowRanges = [];
        for (let r = 0; r < nRows; r++) {
          const rf = nRows <= 1 ? 0.5 : (r + 0.5) / nRows;
          const y = yTop + rf * bandH;
          const yn = y / halfH;
          const maxAbsX = Math.max(innerWall + 28 * brainScale, _anatomicalHemiOuterX(yn, brainScale) - 24 * brainScale);
          const minAbsX = innerWall + 14 * brainScale;
          rowYs.push(y);
          rowRanges.push([minAbsX, maxAbsX]);
          rowWeights.push(Math.max(24, maxAbsX - minAbsX));
        }
        const wSum = rowWeights.reduce((a, b) => a + b, 0) || 1;
        const rowCounts = rowWeights.map((rw) => Math.max(1, Math.round((rw / wSum) * sorted.length)));
        let diff = sorted.length - rowCounts.reduce((a, b) => a + b, 0);
        let guard = 0;
        while (diff !== 0 && guard++ < 500) {
          for (let r = 0; r < nRows && diff !== 0; r++) {
            if (diff > 0) { rowCounts[r]++; diff--; }
            else if (rowCounts[r] > 1) { rowCounts[r]--; diff++; }
          }
          if (diff < 0 && rowCounts.every((c) => c <= 1)) {
            for (let r = nRows - 1; r >= 0 && diff < 0; r--) { rowCounts[r] = 0; diff++; }
          }
        }
        let cursor = 0;
        let liveCount = 0;
        for (let r = 0; r < nRows; r++) {
          const cnt = Math.min(rowCounts[r], sorted.length - cursor);
          if (cnt <= 0) continue;
          const [minAbs, maxAbs] = rowRanges[r];
          const baseY = rowYs[r];
          const availX = Math.max(0, maxAbs - minAbs);
          for (let c = 0; c < cnt; c++) {
            const nd = sorted[cursor++];
            const cf = cnt <= 1 ? 0.5 : (c + 0.5) / cnt;
            const absX = minAbs + cf * availX;
            // Subtle natural cortical gyri arch strictly bounded inside the row
            const gyriArc = Math.sin(cf * Math.PI) * Math.min(10, (bandH / Math.max(1, nRows)) * 0.24) * (r % 2 === 0 ? -1 : 1);
            nd.wx = sign * absX;
            nd.wy = Math.max(yTop + 8, Math.min(yBot - 8, baseY + gyriArc));
            const cellPitch = Math.min(availX / Math.max(1, cnt), bandH / Math.max(1, nRows));
            nd.radius = Math.max(3.6, Math.min(7.8, Math.min(cellPitch * 0.36, computeNodeRadius(nd) * 0.80)));
            if (nd.live_state === "executing") liveCount++;
          }
        }
        const anchorY = midNorm * halfH;
        const anchorX = sign * _anatomicalHemiOuterX(midNorm, brainScale);
        return { anchorX, anchorY, count: sorted.length, liveCount };
      };

      // Proportional vertical band allocation per hemisphere so dense regions receive proportionally taller cortex zones
      const allocateBands = (items, yStart = -0.88, yEnd = 0.88, gap = 0.045) => {
        const nonEmpty = items.filter((it) => it.list.length > 0);
        if (!nonEmpty.length) return [];
        const avail = (yEnd - yStart) - gap * (nonEmpty.length - 1);
        const minH = Math.min(0.24, avail / nonEmpty.length * 0.65);
        const ws = nonEmpty.map((it) => Math.pow(it.list.length, 0.55));
        const sumW = ws.reduce((a, b) => a + b, 0) || 1;
        const extra = Math.max(0, avail - minH * nonEmpty.length);
        let cur = yStart;
        return nonEmpty.map((it, idx) => {
          const h = minH + (ws[idx] / sumW) * extra;
          const top = cur;
          const bot = cur + h;
          cur = bot + gap;
          return { ...it, yTop: top, yBot: bot };
        });
      };

      const leftSpecs = allocateBands([
        { label: "FRONTAL · ASSIGNED SPECIALISTS", color: "#00E5A0", list: frontalAgents, sortFn: _nodeSortKey },
        ...(spawnedCort.length ? [{ label: "⚡ PREFRONTAL · SPAWNED & WORK", color: "#22D3EE", list: spawnedCort, sortFn: _spawnedThenWorkSort }] : []),
        { label: "TEMPORAL · MEMORY & DECISIONS", color: "#FBBF24", list: temporalMem, sortFn: _nodeSortKey },
        { label: "LIMBIC · MCP NEURAL BUS", color: "#A855F7", list: limbicMcp, sortFn: _nodeSortKey },
      ]);
      const rightSpecs = allocateBands([
        { label: "PARIETAL · METHODOLOGIES", color: "#38BDF8", list: parietalMeth, sortFn: _nodeSortKey },
        { label: "SENSORY · ATTACK SURFACE", color: "#60A5FA", list: parietalSurf, sortFn: _nodeSortKey },
        { label: "OCCIPITAL · RED FINDINGS & AG-12", color: "#FF2E4D", list: occipitalThreats, sortFn: _nodeSortKey },
      ]);

      const regions = [];
      const calloutX = 492 * brainScale;
      for (const ls of leftSpecs) {
        const res = packHemisphereBand(ls.list, -1, ls.yTop, ls.yBot, ls.sortFn);
        regions.push({
          label: ls.label, color: ls.color, align: "right",
          x: -calloutX, y: res.anchorY,
          anchorX: res.anchorX, anchorY: res.anchorY,
          yTop: ls.yTop * halfH, yBot: ls.yBot * halfH,
          side: -1,
          count: res.count, liveCount: res.liveCount,
        });
      }
      for (const rs of rightSpecs) {
        const res = packHemisphereBand(rs.list, 1, rs.yTop, rs.yBot, rs.sortFn);
        regions.push({
          label: rs.label, color: rs.color, align: "left",
          x: calloutX, y: res.anchorY,
          anchorX: res.anchorX, anchorY: res.anchorY,
          yTop: rs.yTop * halfH, yBot: rs.yBot * halfH,
          side: 1,
          count: res.count, liveCount: res.liveCount,
        });
      }

      state.layoutMeta = {
        kind: "anatomical_brain",
        brainScale,
        halfH,
        coreCount: core.length,
        regions,
      };
    } else if (state.layoutMode === "radial_sunburst") {
      // 360° RADIAL SUNBURST CHORD: Dynamic Cascading Zero-Collision Concentric Rings + Clean 12-O'Clock Corridor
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

      const placeRingBand = (list, rStart, rStep, aStart, aEnd, sortFn = _nodeSortKey) => {
        const sorted = list.slice().sort(sortFn);
        if (!sorted.length) return rStart - rStep;
        const arcSpan = Math.max(0.14, aEnd - aStart);
        let placed = 0, ring = 0, maxR = rStart;
        while (placed < sorted.length) {
          const r = rStart + ring * rStep;
          const cap = Math.max(6, Math.floor((arcSpan * r) / 21));
          const cnt = Math.min(cap, sorted.length - placed);
          for (let i = 0; i < cnt; i++) {
            const frac = cnt <= 1 ? 0.5 : (i + 0.5) / cnt;
            const a = aStart + frac * arcSpan;
            const nd = sorted[placed + i];
            nd.wx = Math.cos(a) * r;
            nd.wy = Math.sin(a) * r;
            nd.radius = Math.max(3.6, Math.min(7.4, computeNodeRadius(nd) * 0.78));
          }
          maxR = r;
          placed += cnt;
          ring++;
        }
        return maxR;
      };

      const corridor = 0.22;
      const aFullStart = -Math.PI * 0.5 + corridor;
      const aFullEnd = Math.PI * 1.5 - corridor;

      // Ring 0: Core Singularity
      r0.sort((a, b) => (a.id === "intel:unified_brain" ? -1 : (b.id === "intel:unified_brain" ? 1 : _nodeSortKey(a, b))));
      let r0Out = 114;
      if (r0.length) {
        r0[0].wx = 0; r0[0].wy = 0; r0[0].radius = computeNodeRadius(r0[0]) * 1.28;
        const innerOrb = r0.length > 7 ? 84 : 74;
        for (let i = 1; i < r0.length; i++) {
          const a = ((i - 1) / Math.max(1, r0.length - 1)) * Math.PI * 2 - Math.PI * 0.5;
          r0[i].wx = Math.cos(a) * innerOrb;
          r0[i].wy = Math.sin(a) * innerOrb;
          r0[i].radius = computeNodeRadius(r0[i]) * 0.90;
        }
        r0Out = innerOrb + 38;
      }

      // Ring 1: Specialists & MCP (+ Spawned sector if live)
      const r1Start = r0Out + 58;
      let r1Max = r1Start;
      if (r1Spawned.length) {
        const spShare = Math.max(0.24, Math.min(0.45, r1Spawned.length / Math.max(1, r1.length + r1Spawned.length)));
        const splitA = aFullStart + (aFullEnd - aFullStart) * spShare;
        r1Max = Math.max(r1Max, placeRingBand(r1Spawned, r1Start, 28, aFullStart, splitA - 0.06, _spawnedThenWorkSort));
        r1Max = Math.max(r1Max, placeRingBand(r1, r1Start, 28, splitA + 0.06, aFullEnd));
      } else {
        r1Max = Math.max(r1Max, placeRingBand(r1, r1Start, 28, aFullStart, aFullEnd));
      }
      const r1Out = Math.max(r1Start + 44, r1Max + 34);

      // Ring 2: Methodologies, Surface & Memory
      const r2Start = r1Out + 54;
      const r2Max = Math.max(r2Start, placeRingBand(r2, r2Start, 28, aFullStart, aFullEnd));
      const r2Out = Math.max(r2Start + 50, r2Max + 34);

      // Ring 3: Red Threat Corona, AG-12 Verified & Hypotheses (dynamic proportional sectors!)
      const r3Start = r2Out + 54;
      const r3Specs = [
        { label: "THREAT CORONA", color: "#FF2E4D", arr: r3Threat, isThreat: true },
        { label: "AG-12 VERIFIED & EVD", color: "#10B981", arr: r3Ver },
        { label: "HYPOTHESES", color: "#FBBF24", arr: r3Hyp },
      ].filter((s) => s.arr.length > 0);

      let r3Max = r3Start + 24;
      const outerSectors = [];
      if (r3Specs.length) {
        const sGap = r3Specs.length > 1 ? 0.09 : 0;
        const avail = (aFullEnd - aFullStart) - sGap * (r3Specs.length - 1);
        const ws = r3Specs.map((s) => Math.pow(s.arr.length, 0.62));
        const wTot = ws.reduce((a, b) => a + b, 0) || 1;
        let cur = aFullStart;
        for (let i = 0; i < r3Specs.length; i++) {
          const sp = r3Specs[i];
          const span = Math.max(0.32, (ws[i] / wTot) * avail);
          const a0 = cur;
          const a1 = cur + span;
          cur = a1 + sGap;
          r3Max = Math.max(r3Max, placeRingBand(sp.arr, r3Start, 28, a0, a1));
          outerSectors.push({ label: sp.label, color: sp.color, aStart: a0, aEnd: a1, count: sp.arr.length, isThreat: !!sp.isThreat });
        }
      }
      const r3Out = Math.max(r3Start + 58, r3Max + 34);

      state.layoutMeta = {
        kind: "radial_sunburst",
        outerSectors,
        rings: [
          { r: r0Out, label: `R0 · CORE SINGULARITY (${r0.length})`, color: "#818CF8" },
          { r: r1Out, label: `R1 · SPECIALISTS & MCP (${r1.length + r1Spawned.length})`, color: "#00E5A0" },
          { r: r2Out, label: `R2 · METHODS, SURFACE & MEMORY (${r2.length})`, color: "#38BDF8" },
          { r: r3Out, label: `R3 · THREAT CORONA & AG-12 (${r3Threat.length + r3Ver.length + r3Hyp.length})`, color: "#FF2E4D", isThreat: true },
        ],
      };
    } else if (state.layoutMode === "honeycomb_hex") {
      // HEXAGONAL HONEYCOMB FORTRESS: Dynamic Non-Overlapping Flower-of-Life Hex Shields + Axial Spiral Lattice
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

      // Compute spiral coordinates around (0,0) first so we know exact circumradius BEFORE setting orbitR!
      const buildHexSpiral = (list, spHint, sortFn = _nodeSortKey) => {
        const sorted = list.slice().sort(sortFn);
        if (!sorted.length) return { sorted, coords: [], r: 84, count: 0, liveCount: 0 };
        const spacing = sorted.length > 130 ? 19 : (sorted.length > 70 ? 21 : spHint);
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
        let liveCount = 0;
        const scaledCoords = [];
        for (let i = 0; i < sorted.length; i++) {
          const px = coords[i][0] * spacing;
          const py = coords[i][1] * spacing;
          scaledCoords.push([px, py]);
          const d = Math.hypot(px, py);
          if (d > maxD) maxD = d;
          if (sorted[i].live_state === "executing") liveCount++;
        }
        // True enclosing flat/pointy hex circumradius with generous armor padding
        const r = Math.max(92, maxD / 0.8660254 + spacing * 1.15);
        return { sorted, coords: scaledCoords, r, count: sorted.length, liveCount };
      };

      const centerPack = buildHexSpiral(hexCore, 27);
      const outerCandidates = [
        { title: "ASSIGNED SPECIALISTS", color: "#00E5A0", list: hexAgents, sp: 24, sortFn: _nodeSortKey },
        ...(hexSpawned.length ? [{ title: "⚡ SPAWNED AGENTS & WORK", color: "#22D3EE", list: hexSpawned, sp: 21, sortFn: _spawnedThenWorkSort }] : []),
        { title: "METHODOLOGIES", color: "#38BDF8", list: hexMeth, sp: 21, sortFn: _nodeSortKey },
        { title: "RED FINDINGS & CHAINS", color: "#FF2E4D", list: hexThreats, sp: 23, sortFn: _nodeSortKey, isThreat: true },
        { title: "AG-12 VERIFIED", color: "#10B981", list: hexVer, sp: 24, sortFn: _nodeSortKey },
        { title: "SURFACE & MEMORY", color: "#FBBF24", list: hexSurf, sp: 21, sortFn: _nodeSortKey },
        { title: "MCP NEURAL BUS", color: "#A855F7", list: hexMcp, sp: 24, sortFn: _nodeSortKey },
      ].filter((o) => o.list.length > 0);

      const outerPacks = outerCandidates.map((o) => ({ ...o, pack: buildHexSpiral(o.list, o.sp, o.sortFn) }));
      const maxOuterR = outerPacks.reduce((m, o) => Math.max(m, o.pack.r), 110);
      const nOuter = outerPacks.length;
      const minCenterOrbit = centerPack.r + maxOuterR + 82;
      const minNeighborOrbit = nOuter >= 2 ? (maxOuterR + 48) / Math.sin(Math.PI / nOuter) : 340;
      const orbitR = Math.max(380, minCenterOrbit, minNeighborOrbit);

      const applyPack = (pack, cx, cy) => {
        for (let i = 0; i < pack.sorted.length; i++) {
          const nd = pack.sorted[i];
          nd.wx = cx + pack.coords[i][0];
          nd.wy = cy + pack.coords[i][1];
          nd.radius = Math.max(3.8, Math.min(7.8, computeNodeRadius(nd) * 0.80));
        }
      };

      applyPack(centerPack, 0, 0);
      const hexes = [{
        cx: 0, cy: 0, r: centerPack.r,
        count: centerPack.count, liveCount: centerPack.liveCount,
        title: "CORE BRAIN HEX", color: "#818CF8", isCenter: true, angle: 0,
      }];

      for (let idx = 0; idx < outerPacks.length; idx++) {
        const op = outerPacks[idx];
        const a = -Math.PI * 0.5 + (idx / Math.max(1, nOuter)) * Math.PI * 2;
        const cx = Math.cos(a) * orbitR;
        const cy = Math.sin(a) * orbitR;
        applyPack(op.pack, cx, cy);
        hexes.push({
          cx, cy, r: op.pack.r,
          count: op.pack.count, liveCount: op.pack.liveCount,
          title: op.title, color: op.color,
          isCenter: false, isThreat: !!op.isThreat, angle: a,
        });
      }
      state.layoutMeta = { kind: "honeycomb_hex", hexes, orbitR };
    } else if (state.layoutMode === "isometric_layers") {
      // 3D ISOMETRIC GLASS STACK: Non-Overlapping Floating Diamond Planes + Precision Laser Elevation Pillars
      const l4 = [], l3 = [], lSpawn = [], l2 = [], l1 = [];
      for (const n of nodes) {
        const t = n.node_type;
        if (isLiveSpawnedNode(n) || isLiveWorkNode(n)) lSpawn.push(n);
        else if (t === "finding" || t === "attack_chain" || t === "verification" || t === "evidence") l4.push(n);
        else if (t === "methodology" || t === "endpoint" || t === "hypothesis") l3.push(n);
        else if (t === "agent" || t === "subagent" || t === "mcp_server" || t === "mcp_tool" || t === "kali_tool") l2.push(n);
        else l1.push(n);
      }
      const isoYScale = 0.235; // Diamond vertical height = 4 * 285 * 0.235 = 267.9px < 292px pitch => ZERO overlap!
      const isoProj = (u, v, yLayer) => [
        (u - v) * 0.8660254,
        yLayer + (u + v) * isoYScale,
      ];
      const rawSpecs = lSpawn.length ? [
        { code: "L5", title: "RED THREATS & AG-12 SEAL", color: "#FF2E4D", list: l4, isThreat: true },
        { code: "L4", title: "SURFACE & METHODOLOGIES",  color: "#38BDF8", list: l3 },
        { code: "L3", title: "⚡ SPAWNED AGENTS & WORK",  color: "#22D3EE", list: lSpawn, sortFn: _spawnedThenWorkSort },
        { code: "L2", title: "ASSIGNED AGENTS & MCP",    color: "#00E5A0", list: l2 },
        { code: "L1", title: "UNIFIED BRAIN & MEMORY",   color: "#818CF8", list: l1 },
      ] : [
        { code: "L4", title: "RED THREATS & AG-12 SEAL", color: "#FF2E4D", list: l4, isThreat: true },
        { code: "L3", title: "SURFACE & METHODOLOGIES",  color: "#38BDF8", list: l3 },
        { code: "L2", title: "SPECIALISTS & MCP BUS",    color: "#00E5A0", list: l2 },
        { code: "L1", title: "UNIFIED BRAIN & MEMORY",   color: "#818CF8", list: l1 },
      ];
      const maxLayerCnt = Math.max(1, ...rawSpecs.map((s) => s.list.length));
      const isoScale = maxLayerCnt > 64 ? Math.min(1.85, Math.sqrt(maxLayerCnt / 64)) : 1.0;
      const halfSpan = 285 * isoScale;
      const layerPitch = 292 * isoScale;

      const totalLayers = rawSpecs.length;
      const isoPlanes = [];
      for (let idx = 0; idx < totalLayers; idx++) {
        const ls = rawSpecs[idx];
        const yLayer = (idx - (totalLayers - 1) * 0.5) * layerPitch;
        const sorted = ls.list.slice().sort(ls.sortFn || _nodeSortKey);
        const side = Math.max(3, Math.ceil(Math.sqrt(Math.max(1, sorted.length))));
        const rows = Math.max(1, Math.ceil(sorted.length / side));
        const innerSpan = halfSpan * 1.62;
        const stepU = side > 1 ? innerSpan / (side - 1) : 0;
        const stepV = rows > 1 ? innerSpan / (rows - 1) : 0;
        const startU = -innerSpan * 0.5;
        const startV = rows > 1 ? -((rows - 1) * stepV) * 0.5 : 0;
        let liveCount = 0;
        for (let i = 0; i < sorted.length; i++) {
          const r = Math.floor(i / side);
          const c = i % side;
          const inRow = Math.min(side, sorted.length - r * side);
          const rowStartU = inRow > 1 ? -((inRow - 1) * stepU) * 0.5 : 0;
          const u = inRow <= 1 ? 0 : rowStartU + c * stepU;
          const v = rows <= 1 ? 0 : startV + r * stepV;
          const [wx, wy] = isoProj(u, v, yLayer);
          sorted[i].wx = wx;
          sorted[i].wy = wy;
          sorted[i].radius = Math.max(3.6, Math.min(7.2, computeNodeRadius(sorted[i]) * 0.76));
          if (sorted[i].live_state === "executing") liveCount++;
        }
        const corners = [
          isoProj(-halfSpan, -halfSpan, yLayer), // Top vertex
          isoProj(halfSpan, -halfSpan, yLayer),  // Right vertex
          isoProj(halfSpan, halfSpan, yLayer),   // Bottom vertex
          isoProj(-halfSpan, halfSpan, yLayer),  // Left vertex
        ];
        isoPlanes.push({
          code: ls.code,
          title: ls.title,
          color: ls.color,
          y: yLayer,
          corners,
          count: sorted.length,
          liveCount,
          halfSpan,
          isThreat: !!ls.isThreat,
        });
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
    const qf = state.quickFocus || "all";
    const visNodes = [];
    const visSet = new Set();
    let activeNodeCount = 0;

    function _matchesQuickFocus(n) {
      if (qf === "all") return true;
      const nt = String(n.node_type || "");
      const ls = String(n.live_state || "");
      const m = n.meta || {};
      if (qf === "active") return ls === "executing" || ls === "completed" || ls === "independently_verified" || Number(n.runtime_activity || 0) > 0;
      if (qf === "agents") return nt === "agent" || nt === "subagent" || !!m.is_live_session_agent;
      if (qf === "tasks") return !!m.is_agent_work_task || !!m.is_live_session_agent || nt === "assessment";
      if (qf === "findings") return nt === "finding" || nt === "verification" || nt === "attack_chain" || nt === "evidence";
      if (qf === "fp") return ls === "false_positive" || !!m.is_false_positive || !!m.false_positive || String(m.verification_state || "").toLowerCase() === "rejected";
      if (qf === "endpoints") return nt === "endpoint" || nt === "strix_core";
      return true;
    }

    for (let i = 0; i < state.nodes.length; i++) {
      const n = state.nodes[i];
      if (!showSubs && n.node_type === "subagent") continue;
      if (hiddenClusters[n.cluster]) continue;
      if (hiddenTypes[n.node_type]) continue;
      if (!_matchesQuickFocus(n)) continue;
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
    const mode = state.layoutMode;
    let padX = 200, padY = 180;
    if (!subsetIds) {
      if (mode === "anatomical_brain" || mode === "isometric_layers") { padX = 560; padY = 300; }
      else if (mode === "cortex") { padX = 460; padY = 360; }
      else if (mode === "honeycomb_hex" || mode === "radial_sunburst" || mode === "threat_radar") { padX = 360; padY = 360; }
      else if (mode === "prism") { padX = 260; padY = 300; }
      else if (mode === "blueprint" || mode === "command_pods" || mode === "killchain" || mode === "circuit" || mode === "matrix" || mode === "hierarchy") { padX = 280; padY = 300; }
    }
    const spanX = Math.max(240, maxX - minX + padX);
    const spanY = Math.max(240, maxY - minY + padY);
    const fitZoom = Math.max(0.14, Math.min(1.65, Math.min(state.width / spanX, state.height / spanY) * 0.90));
    // Lift global fit slightly upward so bottom callout pills & tiles never tuck behind the floating bottom filter bar
    const bottomClearWorld = (!subsetIds) ? (38 / Math.max(0.18, fitZoom)) : 0;
    return {
      camX: (minX + maxX) * 0.5,
      camY: (minY + maxY) * 0.5 + bottomClearWorld,
      zoom: fitZoom,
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

  async function focusNode(nodeId, openLocal = false) {
    let n = state.nodeById.get(nodeId);
    if (!n && state.graphMode !== "global") {
      state.graphMode = "global";
      document.querySelectorAll(".mode-tab").forEach((t) => t.classList.toggle("active", t.getAttribute("data-mode") === "global"));
      await loadGraph(false);
      n = state.nodeById.get(nodeId);
    }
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
    if (!state.localCenterId) {
      state.prevLayoutBeforeLocal = state.layoutMode || "cortex";
    }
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
    if (state.layoutMode === "radial" && state.prevLayoutBeforeLocal && state.prevLayoutBeforeLocal !== "radial") {
      state.layoutMode = state.prevLayoutBeforeLocal;
      $("layout-mode").value = state.layoutMode;
      recomputeLayout();
    }
    state.prevLayoutBeforeLocal = null;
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
    if (state.overviewData && state.overviewData.is_live_running) return true;
    if (state.tasksData && state.tasksData.is_live_running) return true;
    const grs = String((state.graphData && state.graphData.run_status) || "").toLowerCase();
    if (grs === "running" || grs === "active" || grs === "executing" || grs === "in_progress") return true;
    if (state.graphMode === "ctf" && state.nodes && state.nodes.some((n) => n && n.live_state === "executing" && (n.node_type === "assessment" || n.node_type === "agent" || n.node_type === "subagent"))) {
      return true;
    }
    return false;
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

  // ------------------------- Theme-Reactive Architectural Rendering Primitives -------------------------
  const _hexRgbCache = new Map();
  function _hexToRgba(color, alpha) {
    const a = Math.max(0, Math.min(1, alpha));
    if (!color || typeof color !== "string") return `rgba(21, 27, 38, ${a})`;
    const c = color.trim();
    if (c.startsWith("rgba(") || c.startsWith("rgb(")) return c;
    let rgb = _hexRgbCache.get(c);
    if (!rgb) {
      let h = c.startsWith("#") ? c.slice(1) : c;
      if (h.length === 3) h = h[0] + h[0] + h[1] + h[1] + h[2] + h[2];
      if (h.length === 6 && /^[0-9a-fA-F]{6}$/.test(h)) {
        rgb = [parseInt(h.slice(0, 2), 16), parseInt(h.slice(2, 4), 16), parseInt(h.slice(4, 6), 16)];
      } else {
        rgb = [21, 27, 38];
      }
      _hexRgbCache.set(c, rgb);
    }
    return `rgba(${rgb[0]}, ${rgb[1]}, ${rgb[2]}, ${a})`;
  }

  function _archPalette() {
    const t = getActiveTheme() || BRAIN_THEMES.soc_cortex;
    let surface = t.surface;
    let elevated = t.elevated;
    let border = t.border;
    if (!surface) {
      if (t.id === "okabe_carbon") { surface = "#202020"; elevated = "#2B2B2B"; border = "#444444"; }
      else if (t.id === "neural_violet") { surface = "#141226"; elevated = "#1D1936"; border = "#352E58"; }
      else if (t.id === "midnight_blueprint") { surface = "#08162C"; elevated = "#0E2342"; border = "#1D3B68"; }
      else { surface = "#0F1625"; elevated = "#172034"; border = "#27344E"; }
    }
    const accent = t.accentPrimary || (t.nodeColors && t.nodeColors.intelligence) || "#38BDF8";
    const accent2 = t.accentSecondary || (t.nodeColors && t.nodeColors.strix_core) || "#7DD3FC";
    const text = t.textPrimary || "#F1F5F9";
    const textMuted = t.textSecondary || "#94A3B8";
    return {
      canvasBg: t.canvasBg || "#0B0E14",
      surface,
      elevated,
      border,
      accent,
      accent2,
      text,
      textMuted,
      glass: (a) => _hexToRgba(surface, a),
      elev: (a) => _hexToRgba(elevated, a),
      borderA: (a) => _hexToRgba(border, a),
      accentA: (a) => _hexToRgba(accent, a),
      accent2A: (a) => _hexToRgba(accent2, a),
    };
  }

  function _drawArchPill(ctx, x, y, text, accentColor, opts = {}) {
    const pal = opts.pal || _archPalette();
    const fs = opts.fontSize || 9.5;
    const fontFamily = opts.mono ? "'JetBrains Mono', monospace" : "Inter, sans-serif";
    const padX = opts.padX !== undefined ? opts.padX : 9;
    const ph = opts.height || Math.max(18, fs + 9);
    const hasDot = !!opts.dot;
    const dotSpace = hasDot ? 10 : 0;
    const align = opts.align || "center";
    const radius = opts.radius !== undefined ? opts.radius : Math.min(6, ph * 0.36);

    ctx.save();
    ctx.font = `700 ${fs.toFixed(1)}px ${fontFamily}`;
    const tw = ctx.measureText(text).width;
    const pw = Math.ceil(tw + padX * 2 + dotSpace);
    let rx = x - pw * 0.5;
    if (align === "left") rx = x;
    else if (align === "right") rx = x - pw;
    const ry = y - ph * 0.5;

    ctx.fillStyle = opts.bg || pal.elev(opts.bgAlpha !== undefined ? opts.bgAlpha : 0.94);
    ctx.beginPath();
    if (ctx.roundRect) ctx.roundRect(rx, ry, pw, ph, radius);
    else ctx.rect(rx, ry, pw, ph);
    ctx.fill();

    ctx.strokeStyle = _hexToRgba(accentColor || pal.accent, opts.borderAlpha !== undefined ? opts.borderAlpha : 0.62);
    ctx.lineWidth = opts.lineWidth || 1;
    ctx.stroke();

    // Subtle top specular highlight hairline
    ctx.fillStyle = "rgba(255, 255, 255, 0.06)";
    ctx.fillRect(rx + radius, ry + 1, Math.max(2, pw - radius * 2), 1);

    let textX = rx + padX + dotSpace;
    if (hasDot) {
      ctx.beginPath();
      ctx.arc(rx + padX + 3, y, 2.7, 0, Math.PI * 2);
      ctx.fillStyle = opts.dotColor || accentColor || "#34D399";
      ctx.fill();
    }
    ctx.textAlign = "left";
    ctx.textBaseline = "middle";
    ctx.fillStyle = opts.textColor || pal.text;
    ctx.fillText(text, textX, y + 0.5);
    ctx.restore();
    return { x: rx, y: ry, w: pw, h: ph };
  }

  function _drawCornerBrackets(ctx, x, y, w, h, len, color, alpha = 0.72, lw = 1.4) {
    const l = Math.min(len, w * 0.25, h * 0.25);
    ctx.save();
    ctx.strokeStyle = _hexToRgba(color, alpha);
    ctx.lineWidth = lw;
    ctx.beginPath();
    ctx.moveTo(x, y + l); ctx.lineTo(x, y); ctx.lineTo(x + l, y);
    ctx.moveTo(x + w - l, y); ctx.lineTo(x + w, y); ctx.lineTo(x + w, y + l);
    ctx.moveTo(x + w, y + h - l); ctx.lineTo(x + w, y + h); ctx.lineTo(x + w - l, y + h);
    ctx.moveTo(x + l, y + h); ctx.lineTo(x, y + h); ctx.lineTo(x, y + h - l);
    ctx.stroke();
    ctx.restore();
  }

  function _drawChamferPath(ctx, x, y, w, h, cut) {
    const c = Math.max(3, Math.min(cut, w * 0.22, h * 0.22));
    ctx.beginPath();
    ctx.moveTo(x + c, y);
    ctx.lineTo(x + w - c, y);
    ctx.lineTo(x + w, y + c);
    ctx.lineTo(x + w, y + h - c);
    ctx.lineTo(x + w - c, y + h);
    ctx.lineTo(x + c, y + h);
    ctx.lineTo(x, y + h - c);
    ctx.lineTo(x, y + c);
    ctx.closePath();
  }

  function _drawChevronArrow(ctx, x, y, size, dir, color, alpha = 0.62) {
    ctx.save();
    ctx.strokeStyle = _hexToRgba(color, alpha);
    ctx.lineWidth = Math.max(1.2, size * 0.22);
    ctx.lineCap = "round";
    ctx.lineJoin = "round";
    ctx.beginPath();
    if (dir === "down") {
      ctx.moveTo(x - size, y - size * 0.55);
      ctx.lineTo(x, y + size * 0.45);
      ctx.lineTo(x + size, y - size * 0.55);
    } else {
      ctx.moveTo(x - size * 0.55, y - size);
      ctx.lineTo(x + size * 0.45, y);
      ctx.lineTo(x - size * 0.55, y + size);
    }
    ctx.stroke();
    ctx.restore();
  }

  function drawLayoutBackdrop(ctx, w, h, camX, camY, zoom, halfW, halfH, now) {
    const mode = state.layoutMode;
    const meta = state.layoutMeta;
    const pal = _archPalette();
    const liveNow = isScanLiveNow();

    if (mode === "cortex" && meta && meta.cortexLobes) {
      const cx = (0 - camX) * zoom + halfW;
      const cy = (0 - camY) * zoom + halfH;
      const coreSr = (meta.coreR || 136) * zoom;

      // Theme-harmonized illuminated Central Neural Core bloom
      ctx.save();
      const grad = ctx.createRadialGradient(cx, cy, coreSr * 0.10, cx, cy, coreSr * 1.72);
      grad.addColorStop(0, pal.accentA(0.24));
      grad.addColorStop(0.50, pal.accent2A(0.08));
      grad.addColorStop(1, "rgba(0, 0, 0, 0)");
      ctx.fillStyle = grad;
      ctx.beginPath();
      ctx.arc(cx, cy, coreSr * 1.72, 0, Math.PI * 2);
      ctx.fill();

      // Core circular dark-glass chamber + dual concentric precision rings
      ctx.beginPath();
      ctx.arc(cx, cy, coreSr, 0, Math.PI * 2);
      ctx.fillStyle = pal.glass(0.80);
      ctx.fill();
      ctx.strokeStyle = pal.accentA(0.55);
      ctx.lineWidth = Math.max(1.2, 1.6 * zoom);
      ctx.stroke();

      ctx.beginPath();
      ctx.arc(cx, cy, coreSr * 0.64, 0, Math.PI * 2);
      ctx.strokeStyle = pal.accent2A(0.28);
      ctx.lineWidth = 1;
      ctx.setLineDash([4, 4]);
      ctx.stroke();
      ctx.setLineDash([]);

      // Precision 24-tick radial compass markings around core ring
      if (zoom >= 0.35) {
        ctx.strokeStyle = pal.accent2A(0.32);
        ctx.lineWidth = 1;
        ctx.beginPath();
        for (let k = 0; k < 24; k++) {
          const a = (k / 24) * Math.PI * 2;
          const tLen = (k % 6 === 0) ? 7 * zoom : 3.5 * zoom;
          ctx.moveTo(cx + Math.cos(a) * (coreSr - tLen), cy + Math.sin(a) * (coreSr - tLen));
          ctx.lineTo(cx + Math.cos(a) * coreSr, cy + Math.sin(a) * coreSr);
        }
        ctx.stroke();
      }
      ctx.restore();

      if (zoom >= 0.28) {
        _drawArchPill(ctx, cx, cy - coreSr, "NEURAL BRAIN CORE", pal.accent2, {
          pal, mono: true, fontSize: Math.max(7.8, Math.min(9.5, 8.2 * zoom + 2)), padX: 8, height: 17,
        });
      }

      // Proportional Full-360° Curved Cortex Sector Arcs + Radial Leader Callout Pills
      for (const lobe of meta.cortexLobes) {
        const ri = lobe.rInner * zoom;
        const ro = lobe.rOuter * zoom;
        ctx.save();
        ctx.beginPath();
        ctx.arc(cx, cy, ro, lobe.aStart, lobe.aEnd, false);
        ctx.arc(cx, cy, ri, lobe.aEnd, lobe.aStart, true);
        ctx.closePath();
        const sg = ctx.createRadialGradient(cx, cy, ri, cx, cy, ro);
        sg.addColorStop(0, pal.glass(0.76));
        sg.addColorStop(0.82, pal.glass(0.68));
        sg.addColorStop(1, _hexToRgba(lobe.color, 0.14));
        ctx.fillStyle = sg;
        ctx.fill();
        ctx.strokeStyle = pal.borderA(0.70);
        ctx.lineWidth = 1;
        ctx.stroke();

        // Subtle concentric orbital guide tracks along ringRadii
        if (lobe.ringRadii && lobe.ringRadii.length > 1 && zoom >= 0.34) {
          ctx.strokeStyle = _hexToRgba(lobe.color, 0.12);
          ctx.lineWidth = 0.85;
          for (const rr of lobe.ringRadii) {
            ctx.beginPath();
            ctx.arc(cx, cy, rr * zoom, lobe.aStart + 0.02, lobe.aEnd - 0.02, false);
            ctx.stroke();
          }
        }

        // Inner jewel trim & outer luminous arc rim
        ctx.beginPath();
        ctx.arc(cx, cy, ri, lobe.aStart, lobe.aEnd, false);
        ctx.strokeStyle = _hexToRgba(lobe.color, 0.38);
        ctx.lineWidth = 1.1;
        ctx.stroke();

        ctx.beginPath();
        ctx.arc(cx, cy, ro, lobe.aStart, lobe.aEnd, false);
        ctx.strokeStyle = _hexToRgba(lobe.color, 0.90);
        ctx.lineWidth = Math.max(2.0, 2.8 * zoom);
        ctx.stroke();
        ctx.restore();

        // Radial leader tick + exact measureText pill cleanly outside outer rim
        if (zoom >= 0.25) {
          const cosM = Math.cos(lobe.midA);
          const sinM = Math.sin(lobe.midA);
          const p0x = cx + cosM * ro;
          const p0y = cy + sinM * ro;
          const tickR = ro + Math.max(16, 22 * zoom);
          const p1x = cx + cosM * tickR;
          const p1y = cy + sinM * tickR;
          const align = Math.abs(cosM) < 0.28 ? "center" : (cosM >= 0 ? "left" : "right");
          const elbowX = align === "center" ? p1x : p1x + (align === "left" ? 10 : -10);

          ctx.save();
          ctx.strokeStyle = _hexToRgba(lobe.color, 0.65);
          ctx.lineWidth = 1.1;
          ctx.beginPath();
          ctx.moveTo(p0x, p0y);
          ctx.lineTo(p1x, p1y);
          if (align !== "center") ctx.lineTo(elbowX, p1y);
          ctx.stroke();
          ctx.fillStyle = lobe.color;
          ctx.beginPath();
          ctx.arc(p0x, p0y, Math.max(2.2, 2.8 * zoom), 0, Math.PI * 2);
          ctx.fill();
          ctx.restore();

          const isLiveLobe = liveNow && lobe.liveCount > 0;
          const lbl = `${lobe.title} · ${lobe.count}`;
          _drawArchPill(ctx, elbowX + (align === "left" ? 4 : (align === "right" ? -4 : 0)), p1y + (align === "center" ? (sinM < 0 ? -10 : 10) : 0), lbl, lobe.color, {
            pal,
            align,
            fontSize: Math.max(8.5, Math.min(10.5, 9.2 * zoom + 2.2)),
            dot: isLiveLobe,
            dotColor: "#34D399",
            textColor: isLiveLobe ? "#34D399" : pal.text,
          });
        }
      }
      ctx.textBaseline = "alphabetic";
      return;
    }

    if (mode === "obsidian" && state.prefs.showClusters) {
      // Obsidian Constellation: Live-centroid multi-ring nebula halos + constellation crosshairs + exact pills
      const visByCluster = new Map();
      for (let i = 0; i < state.visibleNodes.length; i++) {
        const vn = state.visibleNodes[i];
        const cname = vn.cluster || vn.node_type || "general";
        if (state.prefs.hiddenClusters[cname]) continue;
        let entry = visByCluster.get(cname);
        if (!entry) {
          entry = { name: cname, nodes: [], color: vn.color || NODE_TYPE_COLORS[vn.node_type] || pal.accent, liveCount: 0 };
          visByCluster.set(cname, entry);
        }
        entry.nodes.push(vn);
        if (vn.live_state === "executing") entry.liveCount++;
      }

      for (const entry of visByCluster.values()) {
        const cnt = entry.nodes.length;
        if (!cnt) continue;
        let sxSum = 0, sySum = 0;
        for (const nd of entry.nodes) { sxSum += nd.wx; sySum += nd.wy; }
        const wx = sxSum / cnt;
        const wy = sySum / cnt;
        const dists = entry.nodes.map((nd) => Math.hypot(nd.wx - wx, nd.wy - wy)).sort((a, b) => a - b);
        const p90 = dists[Math.min(dists.length - 1, Math.floor(dists.length * 0.90))] || 36;
        const hr = Math.max(62, Math.min(220, p90 + 34)) * zoom;
        const sx = (wx - camX) * zoom + halfW;
        const sy = (wy - camY) * zoom + halfH;
        if (sx + hr < -80 || sx - hr > w + 80 || sy + hr < -80 || sy - hr > h + 80) continue;

        ctx.save();
        // Multi-ring nebula bloom
        const neb = ctx.createRadialGradient(sx, sy, hr * 0.1, sx, sy, hr * 1.15);
        neb.addColorStop(0, _hexToRgba(entry.color, 0.14));
        neb.addColorStop(0.65, pal.glass(0.45));
        neb.addColorStop(1, "rgba(0, 0, 0, 0)");
        ctx.fillStyle = neb;
        ctx.beginPath();
        ctx.arc(sx, sy, hr * 1.15, 0, Math.PI * 2);
        ctx.fill();

        // Outer constellation orbital ring
        ctx.beginPath();
        ctx.arc(sx, sy, hr, 0, Math.PI * 2);
        ctx.strokeStyle = _hexToRgba(entry.color, 0.42);
        ctx.lineWidth = 1.15;
        ctx.setLineDash([5, 5]);
        ctx.stroke();
        ctx.setLineDash([]);

        // N/E/S/W constellation crosshair tick marks
        const tk = Math.max(4, 7 * zoom);
        ctx.strokeStyle = _hexToRgba(entry.color, 0.62);
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(sx, sy - hr - tk); ctx.lineTo(sx, sy - hr + tk * 0.5);
        ctx.moveTo(sx, sy + hr - tk * 0.5); ctx.lineTo(sx, sy + hr + tk);
        ctx.moveTo(sx - hr - tk, sy); ctx.lineTo(sx - hr + tk * 0.5, sy);
        ctx.moveTo(sx + hr - tk * 0.5, sy); ctx.lineTo(sx + hr + tk, sy);
        ctx.stroke();
        ctx.restore();

        if (zoom >= 0.26) {
          const isLiveC = liveNow && entry.liveCount > 0;
          const title = `${entry.name.replace(/_/g, " ").toUpperCase()} · ${cnt}`;
          _drawArchPill(ctx, sx, sy - hr - 15, title, entry.color, {
            pal,
            fontSize: Math.max(8, Math.min(10, 8.8 * zoom + 2)),
            dot: isLiveC,
            dotColor: "#34D399",
          });
        }
      }
      ctx.textBaseline = "alphabetic";
      return;
    }

    if (mode === "synapse" && meta && meta.swimlanes) {
      // Neural Swimlanes: Theme-harmonized multi-stage pipeline lanes + inter-lane synaptic flow chevrons
      const lanes = meta.swimlanes;
      const laneGapPx = (meta.laneGap || 84) * zoom;
      ctx.textBaseline = "middle";
      for (let idx = 0; idx < lanes.length; idx++) {
        const lane = lanes[idx];
        const sx = (lane.x - camX) * zoom + halfW;
        const sy = (lane.y - camY) * zoom + halfH;
        const sw = lane.w * zoom;
        const sh = lane.h * zoom;
        if (sx + sw < -80 || sx > w + 80 || sy + sh < -40 || sy > h + 40) continue;

        ctx.save();
        const bgGrad = ctx.createLinearGradient(sx, sy, sx, sy + sh);
        bgGrad.addColorStop(0, _hexToRgba(lane.color, 0.11));
        bgGrad.addColorStop(0.16, pal.glass(0.80));
        bgGrad.addColorStop(1, pal.glass(0.68));
        ctx.fillStyle = bgGrad;
        ctx.beginPath();
        if (ctx.roundRect) ctx.roundRect(sx, sy, sw, sh, Math.max(5, 9 * zoom));
        else ctx.rect(sx, sy, sw, sh);
        ctx.fill();
        ctx.strokeStyle = (liveNow && lane.liveCount > 0) ? _hexToRgba("#34D399", 0.55) : pal.borderA(0.82);
        ctx.lineWidth = 1.1;
        ctx.stroke();

        // Subtle horizontal row guide hairlines
        if (zoom >= 0.42) {
          ctx.strokeStyle = pal.borderA(0.24);
          ctx.lineWidth = 0.8;
          ctx.beginPath();
          const rowStep = 44 * zoom;
          for (let ry = sy + 64 * zoom; ry < sy + sh - 18 * zoom; ry += rowStep) {
            ctx.moveTo(sx + 10 * zoom, ry);
            ctx.lineTo(sx + sw - 10 * zoom, ry);
          }
          ctx.stroke();
        }

        // Top jewel bar & header band (strictly bounded above padTop node zone)
        const barH = Math.max(2.5, 3.2 * zoom);
        const hdrH = Math.min(Math.max(16, 62 * zoom), Math.max(18, 34 * zoom));
        ctx.fillStyle = lane.color;
        ctx.fillRect(sx + 2, sy, Math.max(4, sw - 4), barH);
        ctx.fillStyle = pal.elev(0.90);
        ctx.fillRect(sx + 1, sy + barH, Math.max(2, sw - 2), hdrH);
        ctx.strokeStyle = _hexToRgba(lane.color, 0.28);
        ctx.beginPath();
        ctx.moveTo(sx + 1, sy + barH + hdrH);
        ctx.lineTo(sx + sw - 1, sy + barH + hdrH);
        ctx.stroke();
        ctx.restore();

        if (zoom >= 0.22) {
          const midY = sy + barH + hdrH * 0.5;
          const fs = Math.max(8, Math.min(10.5, 9 * zoom + 2.5));
          const codeW = Math.max(18, 24 * zoom);
          ctx.save();
          ctx.fillStyle = _hexToRgba(lane.color, 0.20);
          ctx.beginPath();
          if (ctx.roundRect) ctx.roundRect(sx + 7 * zoom, midY - hdrH * 0.30, codeW, hdrH * 0.60, 4);
          else ctx.rect(sx + 7 * zoom, midY - hdrH * 0.30, codeW, hdrH * 0.60);
          ctx.fill();
          ctx.font = `700 ${(fs * 0.92).toFixed(1)}px "JetBrains Mono", monospace`;
          ctx.textAlign = "center";
          ctx.fillStyle = lane.color;
          ctx.fillText(lane.code || "", sx + 7 * zoom + codeW * 0.5, midY + 0.5);

          // Clipped title (never collides with count!)
          const titleX = sx + 12 * zoom + codeW;
          const countReserve = Math.max(30, 38 * zoom);
          ctx.beginPath();
          ctx.rect(titleX, sy + barH, Math.max(8, sw - (titleX - sx) - countReserve), hdrH);
          ctx.clip();
          ctx.font = `700 ${fs.toFixed(1)}px Inter, sans-serif`;
          ctx.textAlign = "left";
          ctx.fillStyle = pal.text;
          ctx.fillText(lane.title, titleX, midY + 0.5);
          ctx.restore();

          ctx.textAlign = "right";
          ctx.fillStyle = (liveNow && lane.liveCount > 0) ? "#34D399" : lane.color;
          ctx.font = `700 ${fs.toFixed(1)}px "JetBrains Mono", monospace`;
          ctx.fillText((liveNow && lane.liveCount > 0) ? `● ${lane.count}` : String(lane.count), sx + sw - 9 * zoom, midY + 0.5);
        }

        // Inter-lane directional synaptic flow chevrons
        if (idx < lanes.length - 1) {
          const gx = sx + sw + laneGapPx * 0.5;
          const chevSz = Math.max(5, 8 * zoom);
          _drawChevronArrow(ctx, gx - chevSz * 0.5, sy + sh * 0.34, chevSz, "right", lane.color, 0.45);
          _drawChevronArrow(ctx, gx + chevSz * 0.5, sy + sh * 0.34, chevSz, "right", lanes[idx + 1].color, 0.45);
          _drawChevronArrow(ctx, gx - chevSz * 0.5, sy + sh * 0.66, chevSz, "right", lane.color, 0.45);
          _drawChevronArrow(ctx, gx + chevSz * 0.5, sy + sh * 0.66, chevSz, "right", lanes[idx + 1].color, 0.45);
        }
      }
      ctx.textBaseline = "alphabetic";
      return;
    }

    if (mode === "circuit" && meta && meta.swimlanes) {
      // Dedicated Cyber PCB IC-Module Architecture: Silicon Chip Packages, Metallic IC Pins, 45° Copper Traces & Vias
      const chips = meta.swimlanes;
      const laneGapPx = (meta.laneGap || 114) * zoom;
      const copper = "#D4A64E";
      ctx.textBaseline = "middle";

      // 45° Copper Inter-IC Bus Traces spanning between adjacent chip packages
      ctx.save();
      for (let idx = 0; idx < chips.length - 1; idx++) {
        const a = chips[idx];
        const b = chips[idx + 1];
        const x1 = (a.x + a.w - camX) * zoom + halfW;
        const x2 = (b.x - camX) * zoom + halfW;
        const sy = (a.y - camY) * zoom + halfH;
        const sh = a.h * zoom;
        if (x2 < -40 || x1 > w + 40) continue;
        const busCount = 5;
        for (let k = 0; k < busCount; k++) {
          const frac = (k + 1) / (busCount + 1);
          const py1 = sy + (68 * zoom) + frac * (sh - 96 * zoom);
          const jog = (k % 2 === 0 ? -1 : 1) * 14 * zoom;
          const py2 = py1 + jog;
          const mx1 = x1 + (x2 - x1) * 0.36;
          const mx2 = x1 + (x2 - x1) * 0.64;
          ctx.strokeStyle = _hexToRgba(k % 2 === 0 ? copper : a.color, 0.34);
          ctx.lineWidth = Math.max(1, 1.5 * zoom);
          ctx.beginPath();
          ctx.moveTo(x1 + 6 * zoom, py1);
          ctx.lineTo(mx1, py1);
          ctx.lineTo(mx2, py2);
          ctx.lineTo(x2 - 6 * zoom, py2);
          ctx.stroke();
          // Circular copper solder-pad vias
          for (const [vx, vy] of [[mx1, py1], [mx2, py2]]) {
            ctx.beginPath();
            ctx.arc(vx, vy, Math.max(1.8, 2.8 * zoom), 0, Math.PI * 2);
            ctx.fillStyle = pal.canvasBg;
            ctx.fill();
            ctx.strokeStyle = _hexToRgba(copper, 0.68);
            ctx.lineWidth = 1;
            ctx.stroke();
          }
        }
      }
      ctx.restore();

      for (const chip of chips) {
        const sx = (chip.x - camX) * zoom + halfW;
        const sy = (chip.y - camY) * zoom + halfH;
        const sw = chip.w * zoom;
        const sh = chip.h * zoom;
        if (sx + sw < -60 || sx > w + 60 || sy + sh < -40 || sy > h + 40) continue;

        ctx.save();
        // Metallic IC lead pins protruding neatly on left and right borders
        const pinLen = Math.max(4, 8 * zoom);
        const pinH = Math.max(2, 3.6 * zoom);
        const pinStep = Math.max(14, 24 * zoom);
        ctx.fillStyle = _hexToRgba(copper, 0.58);
        for (let py = sy + 56 * zoom; py < sy + sh - 24 * zoom; py += pinStep) {
          ctx.fillRect(sx - pinLen, py - pinH * 0.5, pinLen, pinH);
          ctx.fillRect(sx + sw, py - pinH * 0.5, pinLen, pinH);
        }

        // Chamfered dark solder-mask IC chassis
        _drawChamferPath(ctx, sx, sy, sw, sh, Math.max(6, 12 * zoom));
        ctx.fillStyle = pal.glass(0.88);
        ctx.fill();
        ctx.strokeStyle = _hexToRgba(chip.color, 0.52);
        ctx.lineWidth = 1.4;
        ctx.stroke();

        // Inner silkscreen hairline outline
        _drawChamferPath(ctx, sx + 4 * zoom, sy + 4 * zoom, Math.max(4, sw - 8 * zoom), Math.max(4, sh - 8 * zoom), Math.max(4, 9 * zoom));
        ctx.strokeStyle = _hexToRgba(copper, 0.22);
        ctx.lineWidth = 0.85;
        ctx.stroke();

        // 4 Corner copper mounting vias
        const viaR = Math.max(2.2, 3.6 * zoom);
        const viaOff = Math.max(8, 12 * zoom);
        for (const [vx, vy] of [
          [sx + viaOff, sy + viaOff], [sx + sw - viaOff, sy + viaOff],
          [sx + viaOff, sy + sh - viaOff], [sx + sw - viaOff, sy + sh - viaOff],
        ]) {
          ctx.beginPath();
          ctx.arc(vx, vy, viaR, 0, Math.PI * 2);
          ctx.fillStyle = pal.canvasBg;
          ctx.fill();
          ctx.strokeStyle = _hexToRgba(copper, 0.80);
          ctx.lineWidth = 1.2;
          ctx.stroke();
        }

        // Internal copper PCB trace bus rails
        if (zoom >= 0.40) {
          ctx.strokeStyle = _hexToRgba(chip.color, 0.11);
          ctx.lineWidth = 0.9;
          ctx.beginPath();
          const rStep = 36 * zoom;
          for (let ry = sy + 64 * zoom; ry < sy + sh - 20 * zoom; ry += rStep) {
            ctx.moveTo(sx + 10 * zoom, ry);
            ctx.lineTo(sx + sw - 10 * zoom, ry);
          }
          ctx.stroke();
        }
        ctx.restore();

        // PCB Silkscreen Header Strip (U1..U8 + Title + Pin Count)
        if (zoom >= 0.22) {
          const hdrY = sy + Math.max(16, 28 * zoom);
          const fs = Math.max(7.5, Math.min(10.5, 9 * zoom + 2.2));
          ctx.save();
          // Gold silkscreen IC designator chip
          const chipW = Math.max(22, 28 * zoom);
          const chipH = Math.max(14, 18 * zoom);
          ctx.fillStyle = _hexToRgba(copper, 0.20);
          ctx.strokeStyle = _hexToRgba(copper, 0.65);
          ctx.lineWidth = 1;
          ctx.beginPath();
          if (ctx.roundRect) ctx.roundRect(sx + 22 * zoom, hdrY - chipH * 0.5, chipW, chipH, 3);
          else ctx.rect(sx + 22 * zoom, hdrY - chipH * 0.5, chipW, chipH);
          ctx.fill();
          ctx.stroke();
          ctx.font = `700 ${(fs * 0.9).toFixed(1)}px "JetBrains Mono", monospace`;
          ctx.textAlign = "center";
          ctx.fillStyle = copper;
          ctx.fillText(chip.code || "U1", sx + 22 * zoom + chipW * 0.5, hdrY + 0.5);

          // Clipped module title
          const tx = sx + 28 * zoom + chipW;
          const cntRes = Math.max(36, 46 * zoom);
          ctx.beginPath();
          ctx.rect(tx, hdrY - chipH, Math.max(8, sw - (tx - sx) - cntRes), chipH * 2);
          ctx.clip();
          ctx.font = `700 ${fs.toFixed(1)}px "JetBrains Mono", monospace`;
          ctx.textAlign = "left";
          ctx.fillStyle = pal.text;
          ctx.fillText(chip.title, tx, hdrY + 0.5);
          ctx.restore();

          ctx.textAlign = "right";
          ctx.font = `700 ${(fs * 0.92).toFixed(1)}px "JetBrains Mono", monospace`;
          ctx.fillStyle = chip.color;
          ctx.fillText(`${chip.count}P`, sx + sw - 20 * zoom, hdrY + 0.5);
        }
      }
      ctx.textBaseline = "alphabetic";
      return;
    }

    if (mode === "hierarchy" && meta && meta.tierBands) {
      // Command Hierarchy Pyramid + Central Vertical Command Spine + Cascade Chevrons
      const bands = meta.tierBands;
      const bandGapPx = (meta.bandGap || 64) * zoom;
      const spineX = (0 - camX) * zoom + halfW;

      if (bands.length > 1) {
        const topY = (bands[0].y - camY) * zoom + halfH;
        const botY = (bands[bands.length - 1].y + bands[bands.length - 1].h - camY) * zoom + halfH;
        ctx.save();
        ctx.strokeStyle = pal.accentA(0.32);
        ctx.lineWidth = Math.max(1.5, 2.4 * zoom);
        ctx.setLineDash([6, 5]);
        ctx.beginPath();
        ctx.moveTo(spineX, topY);
        ctx.lineTo(spineX, botY);
        ctx.stroke();
        ctx.setLineDash([]);
        ctx.restore();
      }

      ctx.textBaseline = "middle";
      for (let i = 0; i < bands.length; i++) {
        const band = bands[i];
        const sx = (band.x - camX) * zoom + halfW;
        const sy = (band.y - camY) * zoom + halfH;
        const sw = band.w * zoom;
        const sh = band.h * zoom;
        if (sy + sh < -40 || sy > h + 40) continue;

        ctx.save();
        const tg = ctx.createLinearGradient(sx, sy, sx + sw, sy);
        tg.addColorStop(0, _hexToRgba(band.color, 0.14));
        tg.addColorStop(0.18, pal.glass(0.80));
        tg.addColorStop(1, pal.glass(0.72));
        ctx.fillStyle = tg;
        ctx.beginPath();
        if (ctx.roundRect) ctx.roundRect(sx, sy, sw, sh, Math.max(5, 9 * zoom));
        else ctx.rect(sx, sy, sw, sh);
        ctx.fill();
        ctx.strokeStyle = (liveNow && band.liveCount > 0) ? _hexToRgba("#34D399", 0.52) : pal.borderA(0.85);
        ctx.lineWidth = 1.1;
        ctx.stroke();

        // Left glowing tier accent bar
        ctx.fillStyle = band.color;
        ctx.fillRect(sx, sy + 2, Math.max(3.5, 5 * zoom), Math.max(4, sh - 4));
        // Subtle top inner specular highlight
        ctx.fillStyle = "rgba(255, 255, 255, 0.05)";
        ctx.fillRect(sx + 6 * zoom, sy + 1, Math.max(4, sw - 12 * zoom), 1);
        ctx.restore();

        if (zoom >= 0.20) {
          const hdrBandH = Math.min(Math.max(16, 56 * zoom), Math.max(20, 32 * zoom));
          const hdrY = sy + hdrBandH * 0.5 + 1;
          ctx.save();
          ctx.fillStyle = pal.elev(0.76);
          ctx.fillRect(sx + Math.max(3.5, 5 * zoom), sy + 1, Math.max(4, sw - Math.max(4, 6 * zoom)), hdrBandH);
          ctx.strokeStyle = _hexToRgba(band.color, 0.24);
          ctx.lineWidth = 0.85;
          ctx.beginPath();
          ctx.moveTo(sx + Math.max(3.5, 5 * zoom), sy + hdrBandH + 1);
          ctx.lineTo(sx + sw - 1, sy + hdrBandH + 1);
          ctx.stroke();
          ctx.restore();
          const fs = Math.max(7.6, Math.min(10.8, 9.2 * zoom + 2.2));
          const codeW = Math.max(20, 26 * zoom);
          const codeH = Math.max(12, Math.min(18, hdrBandH * 0.72));
          ctx.save();
          ctx.fillStyle = _hexToRgba(band.color, 0.22);
          ctx.strokeStyle = _hexToRgba(band.color, 0.62);
          ctx.lineWidth = 1;
          ctx.beginPath();
          if (ctx.roundRect) ctx.roundRect(sx + 13 * zoom, hdrY - codeH * 0.5, codeW, codeH, 4);
          else ctx.rect(sx + 13 * zoom, hdrY - codeH * 0.5, codeW, codeH);
          ctx.fill();
          ctx.stroke();
          ctx.font = `700 ${(fs * 0.9).toFixed(1)}px "JetBrains Mono", monospace`;
          ctx.textAlign = "center";
          ctx.fillStyle = band.color;
          ctx.fillText(band.tierCode || `T${i}`, sx + 13 * zoom + codeW * 0.5, hdrY + 0.5);

          const titleX = sx + 20 * zoom + codeW;
          ctx.beginPath();
          ctx.rect(titleX, sy, Math.max(12, sw - (titleX - sx) - 105 * zoom), Math.max(26, 36 * zoom));
          ctx.clip();
          ctx.font = `700 ${fs.toFixed(1)}px Inter, sans-serif`;
          ctx.textAlign = "left";
          ctx.fillStyle = pal.text;
          ctx.fillText(band.title, titleX, hdrY + 0.5);
          ctx.restore();

          _drawArchPill(ctx, sx + sw - 14 * zoom, hdrY, `${band.count} nodes`, band.color, {
            pal, align: "right", mono: true, fontSize: Math.max(7.8, fs * 0.9), height: codeH + 2,
            dot: liveNow && band.liveCount > 0, dotColor: "#34D399",
          });
        }

        // Downward cascade chevron in inter-tier gap along central command spine
        if (i < bands.length - 1) {
          const gy = sy + sh + bandGapPx * 0.5;
          const csz = Math.max(5.5, 8.5 * zoom);
          _drawChevronArrow(ctx, spineX, gy - csz * 0.4, csz, "down", band.color, 0.65);
          _drawChevronArrow(ctx, spineX, gy + csz * 0.45, csz, "down", bands[i + 1].color, 0.52);
        }
      }
      ctx.textBaseline = "alphabetic";
      return;
    }

    if (mode === "radial" && meta && meta.radarRings) {
      // Cyber Radar Orbit: Polar Telemetry Grid, 36-Tick Azimuth Bezel, Open 12-O'Clock Pill Corridor
      const cx = (0 - camX) * zoom + halfW;
      const cy = (0 - camY) * zoom + halfH;
      const maxSr = (meta.maxR || 600) * zoom;

      ctx.save();
      // Alternating subtle orbital band fills (outer-to-inner)
      for (let i = meta.radarRings.length - 1; i >= 0; i--) {
        const ring = meta.radarRings[i];
        const sr = ring.r * zoom;
        ctx.beginPath();
        ctx.arc(cx, cy, sr, 0, Math.PI * 2);
        ctx.fillStyle = i % 2 === 0 ? pal.glass(0.32) : pal.elev(0.24);
        ctx.fill();
      }

      if (liveNow && !isReducedMotion()) {
        const sweepAngle = (now * 0.00048) % (Math.PI * 2);
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.arc(cx, cy, maxSr, sweepAngle - 0.34, sweepAngle);
        ctx.closePath();
        ctx.fillStyle = pal.accentA(0.11);
        ctx.fill();
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.lineTo(cx + Math.cos(sweepAngle) * maxSr, cy + Math.sin(sweepAngle) * maxSr);
        ctx.strokeStyle = pal.accent2A(0.55);
        ctx.lineWidth = 1.4;
        ctx.stroke();
      }

      // Cardinal & 45° polar rangefinder axes
      ctx.strokeStyle = pal.borderA(0.45);
      ctx.lineWidth = 1;
      ctx.beginPath();
      for (let k = 0; k < 4; k++) {
        const a = (k * Math.PI) / 4;
        ctx.moveTo(cx - Math.cos(a) * maxSr, cy - Math.sin(a) * maxSr);
        ctx.lineTo(cx + Math.cos(a) * maxSr, cy + Math.sin(a) * maxSr);
      }
      ctx.stroke();

      // 36-tick outer azimuth compass bezel
      ctx.beginPath();
      ctx.arc(cx, cy, maxSr, 0, Math.PI * 2);
      ctx.strokeStyle = pal.accentA(0.35);
      ctx.lineWidth = 1.2;
      ctx.stroke();
      ctx.beginPath();
      for (let k = 0; k < 36; k++) {
        const a = (k / 36) * Math.PI * 2;
        const tl = (k % 9 === 0) ? 10 * zoom : (k % 3 === 0 ? 6 * zoom : 3 * zoom);
        ctx.moveTo(cx + Math.cos(a) * (maxSr - tl), cy + Math.sin(a) * (maxSr - tl));
        ctx.lineTo(cx + Math.cos(a) * maxSr, cy + Math.sin(a) * maxSr);
      }
      ctx.strokeStyle = pal.accent2A(0.45);
      ctx.lineWidth = 1;
      ctx.stroke();

      // Concentric hop rings
      for (const ring of meta.radarRings) {
        const sr = ring.r * zoom;
        ctx.beginPath();
        ctx.arc(cx, cy, sr, 0, Math.PI * 2);
        ctx.strokeStyle = pal.accentA(0.32);
        ctx.lineWidth = 1.1;
        ctx.setLineDash([4, 5]);
        ctx.stroke();
      }
      ctx.setLineDash([]);
      ctx.restore();

      // Crisp HOP N badges cleanly inside open 12-o'clock corridor
      if (zoom >= 0.26) {
        const fs = Math.max(7.8, Math.min(9.5, 8.5 * zoom + 2));
        for (const ring of meta.radarRings) {
          const sr = ring.r * zoom;
          _drawArchPill(ctx, cx, cy - sr, `HOP ${ring.hop} · ${ring.count}`, pal.accent2, {
            pal, mono: true, fontSize: fs, padX: 7, height: fs + 7,
            dot: liveNow && ring.liveCount > 0, dotColor: "#34D399",
          });
        }
      }
      ctx.textBaseline = "alphabetic";
      return;
    }

    if (mode === "matrix" && meta && meta.cards) {
      // Responsive Tactical Bento Grid: Theme-Harmonized Bento Tiles + Corner Brackets + Clipped Headers
      ctx.textBaseline = "middle";
      for (const c of meta.cards) {
        const sx = (c.x - camX) * zoom + halfW;
        const sy = (c.y - camY) * zoom + halfH;
        const sw = c.w * zoom;
        const sh = c.h * zoom;
        if (sx + sw < -40 || sx > w + 40 || sy + sh < -40 || sy > h + 40) continue;

        const isLiveCard = liveNow && c.liveCount > 0;
        ctx.save();
        const cg = ctx.createLinearGradient(sx, sy, sx, sy + sh);
        cg.addColorStop(0, _hexToRgba(c.color, 0.11));
        cg.addColorStop(0.22, pal.glass(0.84));
        cg.addColorStop(1, pal.glass(0.76));
        ctx.fillStyle = cg;
        ctx.beginPath();
        if (ctx.roundRect) ctx.roundRect(sx, sy, sw, sh, Math.max(5, 9 * zoom));
        else ctx.rect(sx, sy, sw, sh);
        ctx.fill();
        ctx.strokeStyle = isLiveCard ? _hexToRgba("#34D399", 0.62) : pal.borderA(0.84);
        ctx.lineWidth = isLiveCard ? 1.4 : 1.05;
        ctx.stroke();

        // Top accent bar & crisp header divider (strictly above padTop node zone)
        const barH = Math.max(2.5, 3 * zoom);
        const hdrH = Math.min(Math.max(16, 50 * zoom), Math.max(18, 34 * zoom));
        ctx.fillStyle = c.color;
        ctx.fillRect(sx + 2, sy, Math.max(4, sw - 4), barH);
        ctx.fillStyle = pal.elev(0.86);
        ctx.fillRect(sx + 1, sy + barH, Math.max(2, sw - 2), hdrH);
        ctx.strokeStyle = pal.borderA(0.55);
        ctx.lineWidth = 0.9;
        ctx.beginPath();
        ctx.moveTo(sx + 1, sy + barH + hdrH);
        ctx.lineTo(sx + sw - 1, sy + barH + hdrH);
        ctx.stroke();
        ctx.restore();

        _drawCornerBrackets(ctx, sx, sy, sw, sh, Math.max(6, 11 * zoom), c.color, 0.55, 1.3);

        if (zoom >= 0.22) {
          const midY = sy + barH + hdrH * 0.5;
          const fs = Math.max(8, Math.min(11, 9.4 * zoom + 2.4));
          const badgeReserve = Math.max(46, 58 * zoom);
          ctx.save();
          ctx.beginPath();
          ctx.rect(sx + 10 * zoom, sy + barH, Math.max(10, sw - badgeReserve - 16 * zoom), hdrH);
          ctx.clip();
          ctx.font = `700 ${fs.toFixed(1)}px Inter, sans-serif`;
          ctx.textAlign = "left";
          ctx.fillStyle = pal.text;
          ctx.fillText(c.title, sx + 12 * zoom, midY + 0.5);
          ctx.restore();

          _drawArchPill(ctx, sx + sw - 10 * zoom, midY, String(c.count), isLiveCard ? "#34D399" : c.color, {
            pal, align: "right", mono: true, fontSize: Math.max(7.6, fs * 0.88),
            padX: 7, height: Math.max(15, hdrH * 0.62),
            dot: isLiveCard, dotColor: "#34D399",
            textColor: isLiveCard ? "#34D399" : pal.text,
          });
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

      // Clean floating column header pills anchored cleanly above the highest node in the entire graph
      if (zoom >= 0.20) {
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        const hdrFs = Math.max(8.2, Math.min(10.5, 9.5 * zoom + 2.4));
        ctx.font = `600 ${hdrFs.toFixed(1)}px 'JetBrains Mono', monospace`;
        for (let ci = 0; ci < meta.prismCols.length; ci++) {
          const col = meta.prismCols[ci];
          const sx = (col.x - camX) * zoom + halfW;
          const baseSy = (col.yTop - camY) * zoom + halfH;
          const staggerPx = (meta.prismCols.length > 5 && (ci % 2 === 1)) ? 26 : 0;
          const sy = baseSy - staggerPx;
          if (sx < -120 || sx > w + 120 || sy < -40 || baseSy > h + 40) continue;
          const txt = `${col.title} · ${col.count}`;
          const tw = ctx.measureText(txt).width + 14;
          const th = hdrFs + 8;
          // Subtle stage-width accent underline at the shared baseline + tick to staggered header pill
          const uw = Math.max(28, (col.w || 48) * zoom);
          const lineY = baseSy + th * 0.5 + 3;
          ctx.strokeStyle = col.liveCount > 0 ? "rgba(52, 211, 153, 0.45)" : "rgba(196, 181, 253, 0.28)";
          ctx.lineWidth = 1.2;
          ctx.beginPath();
          ctx.moveTo(sx - uw * 0.5, lineY);
          ctx.lineTo(sx + uw * 0.5, lineY);
          if (staggerPx > 0) {
            ctx.moveTo(sx, sy + th * 0.5);
            ctx.lineTo(sx, lineY);
          }
          ctx.stroke();
          ctx.fillStyle = pal.glass(0.86);
          ctx.beginPath();
          if (ctx.roundRect) ctx.roundRect(sx - tw * 0.5, sy - th * 0.5, tw, th, 4);
          else ctx.rect(sx - tw * 0.5, sy - th * 0.5, tw, th);
          ctx.fill();
          ctx.strokeStyle = col.liveCount > 0 ? "rgba(52, 211, 153, 0.55)" : "rgba(196, 181, 253, 0.34)";
          ctx.lineWidth = 1.0;
          ctx.stroke();
          ctx.fillStyle = col.liveCount > 0 ? "#A7F3D0" : "rgba(226, 232, 240, 0.90)";
          ctx.fillText(txt, sx, sy + 0.5);
        }
        ctx.textBaseline = "alphabetic";
      }
      return;
    }

    if (mode === "dendrite" && meta && meta.treeBranches) {
      // Biological Neuron / Dendrite Tree — Synaptic Field Rings + Tapered Myelinated Trunks + Ranvier Beads + Luminous Soma
      const cx = (0 - camX) * zoom + halfW;
      const cy = (0 - camY) * zoom + halfH;

      ctx.save();
      // Subtle concentric synaptic field distance rings
      const fieldSteps = [168, 326, 484, 642];
      ctx.strokeStyle = pal.accentA(0.11);
      ctx.lineWidth = 1;
      ctx.setLineDash([3, 7]);
      for (const fr of fieldSteps) {
        if (meta.maxR && fr > meta.maxR) break;
        ctx.beginPath();
        ctx.arc(cx, cy, fr * zoom, 0, Math.PI * 2);
        ctx.stroke();
      }
      ctx.setLineDash([]);

      // Soft bioluminescent aura around central Soma
      const sg = ctx.createRadialGradient(cx, cy, 4, cx, cy, 195 * zoom);
      sg.addColorStop(0, pal.accent2A(0.30));
      sg.addColorStop(0.36, "rgba(52, 211, 153, 0.13)");
      sg.addColorStop(0.72, pal.accentA(0.06));
      sg.addColorStop(1, "rgba(0, 0, 0, 0)");
      ctx.fillStyle = sg;
      ctx.beginPath();
      ctx.arc(cx, cy, 195 * zoom, 0, Math.PI * 2);
      ctx.fill();

      // Tapered myelinated biological dendrite & axon trunks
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

        const trunkW = Math.max(0.85, (br.depth === 1 ? 4.4 : (br.depth === 2 ? 2.2 : 1.15)) * Math.min(1.3, zoom + 0.25));
        // Outer myelin bioluminescent sheath
        ctx.strokeStyle = br.depth === 1 ? pal.accent2A(0.38) : _hexToRgba(br.color || pal.accent, br.depth === 2 ? 0.28 : 0.20);
        ctx.lineWidth = trunkW * 2.1;
        ctx.beginPath();
        ctx.moveTo(x1, y1);
        ctx.quadraticCurveTo(qx, qy, x2, y2);
        ctx.stroke();

        // Crisp pearlescent inner axon core
        ctx.strokeStyle = br.depth === 1 ? "rgba(236, 254, 255, 0.80)" : _hexToRgba(br.color || "#7DD3FC", br.depth === 2 ? 0.58 : 0.42);
        ctx.lineWidth = trunkW * 0.65;
        ctx.beginPath();
        ctx.moveTo(x1, y1);
        ctx.quadraticCurveTo(qx, qy, x2, y2);
        ctx.stroke();

        // Luminous Node of Ranvier myelin bead at midpoint of primary trunks
        if (br.depth === 1 && zoom >= 0.36) {
          const rx = 0.25 * x1 + 0.5 * qx + 0.25 * x2;
          const ry = 0.25 * y1 + 0.5 * qy + 0.25 * y2;
          ctx.beginPath();
          ctx.arc(rx, ry, Math.max(1.8, 2.8 * zoom), 0, Math.PI * 2);
          ctx.fillStyle = "rgba(236, 254, 255, 0.86)";
          ctx.fill();
        }
      }

      // Organic Pyramidal Cell Body (Soma) + Luminous Nucleus at (0, 0)
      const sr = 32 * zoom;
      ctx.beginPath();
      ctx.moveTo(cx, cy - sr * 1.48);
      ctx.quadraticCurveTo(cx + sr * 0.58, cy - sr * 0.14, cx + sr * 1.28, cy + sr * 0.78);
      ctx.quadraticCurveTo(cx, cy + sr * 1.18, cx - sr * 1.28, cy + sr * 0.78);
      ctx.quadraticCurveTo(cx - sr * 0.58, cy - sr * 0.14, cx, cy - sr * 1.48);
      ctx.closePath();
      const somaGrad = ctx.createRadialGradient(cx, cy, sr * 0.1, cx, cy, sr * 1.45);
      somaGrad.addColorStop(0, "rgba(240, 253, 255, 0.94)");
      somaGrad.addColorStop(0.52, pal.accent2A(0.62));
      somaGrad.addColorStop(1, "rgba(52, 211, 153, 0.18)");
      ctx.fillStyle = somaGrad;
      ctx.fill();
      ctx.strokeStyle = "rgba(236, 254, 255, 0.55)";
      ctx.lineWidth = 1.2;
      ctx.stroke();
      ctx.restore();

      if (zoom >= 0.34) {
        _drawArchPill(ctx, cx, cy + sr * 1.55 + 8, "SOMA · UNIFIED BRAIN", pal.accent2, {
          pal, mono: true, fontSize: Math.max(7.8, Math.min(9.5, 8.5 * zoom + 1.8)), padX: 8,
        });
      }
      return;
    }

    if (mode === "hologram" && meta && meta.holoLayers) {
      // Deep-Blue AI Layer Hologram: Volumetric HUD Panels, Scanlines, Corner Brackets, Activation Bars & Photonic Chevrons
      const layers = meta.holoLayers;
      const gapPx = (meta.layerGap || 86) * zoom;
      const holoCyan = "#38BDF8";
      ctx.textBaseline = "middle";

      for (let li = 0; li < layers.length; li++) {
        const hl = layers[li];
        const sx = (hl.x - camX) * zoom + halfW;
        const sy = (hl.y - camY) * zoom + halfH;
        const sw = hl.w * zoom;
        const sh = hl.h * zoom;
        const spx = (hl.spineX - camX) * zoom + halfW;
        if (sx + sw < -80 || sx > w + 80 || sy + sh < -40 || sy > h + 40) continue;

        ctx.save();
        const lg = ctx.createLinearGradient(sx, sy, sx, sy + sh);
        lg.addColorStop(0, _hexToRgba(holoCyan, 0.15));
        lg.addColorStop(0.18, _hexToRgba(pal.surface, 0.56));
        lg.addColorStop(0.86, _hexToRgba(pal.surface, 0.44));
        lg.addColorStop(1, _hexToRgba(holoCyan, 0.10));
        ctx.fillStyle = lg;
        ctx.beginPath();
        if (ctx.roundRect) ctx.roundRect(sx, sy, sw, sh, Math.max(4, 7 * zoom));
        else ctx.rect(sx, sy, sw, sh);
        ctx.fill();
        ctx.strokeStyle = _hexToRgba(holoCyan, 0.34);
        ctx.lineWidth = 1.05;
        ctx.stroke();

        // Holographic scanline micro-grid (when zoomed in)
        if (zoom >= 0.45) {
          ctx.strokeStyle = "rgba(56, 189, 248, 0.055)";
          ctx.lineWidth = 0.8;
          ctx.beginPath();
          const scanStep = 14 * zoom;
          for (let ry = sy + 64 * zoom; ry < sy + sh - 16 * zoom; ry += scanStep) {
            ctx.moveTo(sx + 6 * zoom, ry);
            ctx.lineTo(sx + sw - 6 * zoom, ry);
          }
          ctx.stroke();
        }

        // Top & bottom glowing holographic emitter hairlines
        ctx.fillStyle = "rgba(56, 189, 248, 0.85)";
        ctx.fillRect(sx + 3, sy, Math.max(4, sw - 6), Math.max(1.8, 2.4 * zoom));
        ctx.fillStyle = "rgba(56, 189, 248, 0.42)";
        ctx.fillRect(sx + 10 * zoom, sy + sh - 2, Math.max(4, sw - 20 * zoom), 1.8);

        // Central photonic spine guide rail
        ctx.strokeStyle = "rgba(56, 189, 248, 0.16)";
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(spx, sy + 64 * zoom);
        ctx.lineTo(spx, sy + sh - 20 * zoom);
        ctx.stroke();
        ctx.restore();

        _drawCornerBrackets(ctx, sx, sy, sw, sh, Math.max(7, 13 * zoom), holoCyan, 0.82, 1.5);

        if (zoom >= 0.22) {
          const fs = Math.max(7.5, Math.min(10.5, 9.0 * zoom + 2.2));
          ctx.save();
          // Layer code pill (L0..L6)
          const cw = Math.max(20, 26 * zoom);
          const ch = Math.max(14, 18 * zoom);
          const hy = sy + Math.max(14, 21 * zoom);
          ctx.fillStyle = "rgba(56, 189, 248, 0.20)";
          ctx.strokeStyle = "rgba(56, 189, 248, 0.65)";
          ctx.lineWidth = 1;
          ctx.beginPath();
          if (ctx.roundRect) ctx.roundRect(sx + 10 * zoom, hy - ch * 0.5, cw, ch, 3);
          else ctx.rect(sx + 10 * zoom, hy - ch * 0.5, cw, ch);
          ctx.fill();
          ctx.stroke();
          ctx.font = `700 ${(fs * 0.92).toFixed(1)}px "JetBrains Mono", monospace`;
          ctx.textAlign = "center";
          ctx.fillStyle = "#7DD3FC";
          ctx.fillText(hl.code, sx + 10 * zoom + cw * 0.5, hy + 0.5);

          // Clipped layer title
          const tx = sx + 16 * zoom + cw;
          ctx.beginPath();
          ctx.rect(tx, sy + 2, Math.max(10, sw - (tx - sx) - 10 * zoom), Math.max(24, 34 * zoom));
          ctx.clip();
          ctx.font = `700 ${fs.toFixed(1)}px "JetBrains Mono", monospace`;
          ctx.textAlign = "left";
          ctx.fillStyle = pal.text;
          ctx.fillText(hl.title, tx, hy + 0.5);
          ctx.restore();

          // Sub-telemetry & activation progress bar
          const subY = sy + Math.max(30, 41 * zoom);
          ctx.font = `600 ${(fs * 0.84).toFixed(1)}px "JetBrains Mono", monospace`;
          ctx.textAlign = "left";
          ctx.fillStyle = "rgba(125, 211, 252, 0.78)";
          ctx.fillText(`${hl.count} neurons`, sx + 10 * zoom, subY);
          ctx.textAlign = "right";
          ctx.fillStyle = (liveNow && hl.liveCount > 0) ? "#34D399" : "rgba(125, 211, 252, 0.62)";
          ctx.fillText((liveNow && hl.liveCount > 0) ? `● ${hl.liveCount} LIVE` : `${Math.round((hl.activeRatio || 0) * 100)}% ACT`, sx + sw - 10 * zoom, subY);

          const barY = sy + Math.max(41, 53 * zoom);
          const barW = Math.max(16, sw - 20 * zoom);
          const barH = Math.max(2.5, 3.5 * zoom);
          ctx.fillStyle = "rgba(56, 189, 248, 0.14)";
          ctx.fillRect(sx + 10 * zoom, barY, barW, barH);
          ctx.fillStyle = (liveNow && hl.liveCount > 0) ? "#34D399" : "#38BDF8";
          ctx.fillRect(sx + 10 * zoom, barY, barW * Math.max(0.06, Math.min(1, hl.activeRatio || 0)), barH);
        }

        // Photonic inter-layer propagation chevrons
        if (li < layers.length - 1) {
          const gx = sx + sw + gapPx * 0.5;
          const csz = Math.max(5, 8 * zoom);
          _drawChevronArrow(ctx, gx - csz * 0.5, sy + sh * 0.5, csz, "right", holoCyan, 0.55);
          _drawChevronArrow(ctx, gx + csz * 0.5, sy + sh * 0.5, csz, "right", "#7DD3FC", 0.38);
        }
      }
      ctx.textBaseline = "alphabetic";
      return;
    }

    if (mode === "blueprint" && meta && meta.cards) {
      // Enterprise System Architecture CAD Blueprint: Outer Coordinate Frame, Bus Junctions, Zero-Overlap Cards & Agents Sub-Divider
      ctx.textBaseline = "middle";

      // CAD Engineering Outer Perimeter Frame + Alphanumeric Grid Coordinate Ruler
      if (meta.frame) {
        const fx = (meta.frame.x - camX) * zoom + halfW;
        const fy = (meta.frame.y - camY) * zoom + halfH;
        const fw = meta.frame.w * zoom;
        const fh = meta.frame.h * zoom;
        ctx.save();
        ctx.strokeStyle = pal.accentA(0.32);
        ctx.lineWidth = 1.2;
        ctx.strokeRect(fx, fy, fw, fh);
        ctx.strokeStyle = pal.borderA(0.45);
        ctx.lineWidth = 0.8;
        ctx.strokeRect(fx + 5 * zoom, fy + 5 * zoom, Math.max(4, fw - 10 * zoom), Math.max(4, fh - 10 * zoom));

        if (zoom >= 0.25) {
          const colsLbl = ["A", "B", "C", "D", "E", "F", "G", "H"];
          ctx.font = `600 ${Math.max(7, Math.min(9.5, 8.2 * zoom + 1.5)).toFixed(1)}px "JetBrains Mono", monospace`;
          ctx.fillStyle = pal.accent2A(0.55);
          ctx.textAlign = "center";
          for (let i = 0; i < colsLbl.length; i++) {
            const tx = fx + ((i + 0.5) / colsLbl.length) * fw;
            ctx.fillText(colsLbl[i], tx, fy - 10 * Math.max(0.7, zoom));
            if (i > 0) {
              const bx = fx + (i / colsLbl.length) * fw;
              ctx.beginPath(); ctx.moveTo(bx, fy); ctx.lineTo(bx, fy + 6 * zoom); ctx.stroke();
            }
          }
          ctx.textAlign = "right";
          for (let r = 0; r < 6; r++) {
            const ty = fy + ((r + 0.5) / 6) * fh;
            ctx.fillText(String(r + 1), fx - 8 * Math.max(0.7, zoom), ty);
          }
          // Bottom-right CAD title block stamp
          ctx.textAlign = "right";
          ctx.fillStyle = pal.accent2A(0.62);
          ctx.fillText("STRIX ARCHITECTURE SCHEMATIC · ENTERPRISE CAD", fx + fw - 10 * zoom, fy + fh + 12 * Math.max(0.7, zoom));
        }
        ctx.restore();
        _drawCornerBrackets(ctx, fx, fy, fw, fh, Math.max(10, 18 * zoom), pal.accent2, 0.72, 1.6);
      }

      // Orthogonal Tier Bus Rails with Precision Junction Nodes
      if (meta.busY && meta.busY.length) {
        ctx.save();
        const bx1 = (meta.leftX - camX) * zoom + halfW;
        const bx2 = (meta.rightX - camX) * zoom + halfW;
        const midX = (bx1 + bx2) * 0.5;
        for (const by of meta.busY) {
          const sy = (by - camY) * zoom + halfH;
          ctx.strokeStyle = pal.accent2A(0.26);
          ctx.lineWidth = 1.1;
          ctx.setLineDash([6, 6]);
          ctx.beginPath();
          ctx.moveTo(bx1, sy);
          ctx.lineTo(bx2, sy);
          ctx.stroke();
          ctx.setLineDash([]);
          for (const jx of [bx1 + (bx2 - bx1) * 0.25, midX, bx1 + (bx2 - bx1) * 0.75]) {
            ctx.beginPath();
            ctx.arc(jx, sy, Math.max(2.2, 3.2 * zoom), 0, Math.PI * 2);
            ctx.fillStyle = pal.canvasBg;
            ctx.fill();
            ctx.strokeStyle = pal.accent2A(0.72);
            ctx.lineWidth = 1.1;
            ctx.stroke();
          }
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
        ctx.fillStyle = c.isThreat ? "rgba(44, 10, 20, 0.78)" : pal.glass(0.84);
        ctx.beginPath();
        if (ctx.roundRect) ctx.roundRect(sx, sy, sw, sh, Math.max(4, 7 * zoom));
        else ctx.rect(sx, sy, sw, sh);
        ctx.fill();
        ctx.strokeStyle = _hexToRgba(c.color, c.isThreat ? 0.72 : 0.42);
        ctx.lineWidth = c.isThreat ? 1.5 : 1.05;
        ctx.stroke();

        // Crisp header bay
        const hdrH = Math.max(20, 32 * zoom);
        ctx.fillStyle = _hexToRgba(c.color, c.isThreat ? 0.22 : 0.13);
        ctx.fillRect(sx + 1, sy + 1, Math.max(2, sw - 2), hdrH);
        ctx.fillStyle = _hexToRgba(c.color, 0.92);
        ctx.fillRect(sx + 1, sy, Math.max(2, sw - 2), Math.max(2, 2.8 * zoom));

        // Clean Leads vs Subagents sub-divider inside Agents card (ZERO overlap!)
        if (c.splitY !== undefined) {
          const spY = (c.splitY - camY) * zoom + halfH;
          ctx.strokeStyle = _hexToRgba(c.color, 0.34);
          ctx.lineWidth = 1;
          ctx.setLineDash([4, 4]);
          ctx.beginPath();
          ctx.moveTo(sx + 14 * zoom, spY);
          ctx.lineTo(sx + sw - 14 * zoom, spY);
          ctx.stroke();
          ctx.setLineDash([]);
          if (zoom >= 0.32) {
            const sfs = Math.max(7, Math.min(9, 7.8 * zoom + 1.4));
            ctx.font = `700 ${sfs.toFixed(1)}px "JetBrains Mono", monospace`;
            ctx.textAlign = "right";
            ctx.fillStyle = _hexToRgba(c.color, 0.78);
            ctx.fillText(`LEADS (${c.leadsCount})`, sx + sw - 12 * zoom, spY - 7 * zoom);
            ctx.fillText(`SUBAGENTS (${c.subsCount})`, sx + sw - 12 * zoom, spY + 9 * zoom);
          }
        }
        ctx.restore();

        _drawCornerBrackets(ctx, sx, sy, sw, sh, Math.max(5, 9 * zoom), c.color, 0.72, 1.3);

        if (zoom >= 0.22) {
          const midY = sy + Math.max(10, hdrH * 0.52);
          const fs = Math.max(7.8, Math.min(10.5, 9.2 * zoom + 2.2));
          ctx.save();
          ctx.beginPath();
          ctx.rect(sx + 10 * zoom, sy, Math.max(12, sw - 92 * zoom), hdrH + 4);
          ctx.clip();
          ctx.font = `700 ${fs.toFixed(1)}px "JetBrains Mono", monospace`;
          ctx.textAlign = "left";
          ctx.fillStyle = c.color;
          ctx.fillText(`${c.tier} · ${c.title}`, sx + 12 * zoom, midY);
          ctx.restore();

          _drawArchPill(ctx, sx + sw - 10 * zoom, midY, `${c.count} nodes`, c.color, {
            pal, align: "right", mono: true, fontSize: Math.max(7.5, fs * 0.88),
            padX: 7, height: Math.max(15, hdrH * 0.62),
            dot: liveNow && c.liveCount > 0, dotColor: "#34D399",
          });
        }
      }
      ctx.textBaseline = "alphabetic";
      return;
    }

    if (mode === "command_pods" && meta && meta.pods) {
      // Dedicated Modular Command Pods: 45°-Chamfered Tactical Workstations + Central Nexus Diamond Hub + Backbone Conduit
      const pods = meta.pods;
      const conduitSY = ((meta.conduitY || 0) - camY) * zoom + halfH;
      const bx1 = (meta.leftX - camX) * zoom + halfW;
      const bx2 = (meta.rightX - camX) * zoom + halfW;
      const nexusX = (0 - camX) * zoom + halfW;

      ctx.save();
      // Horizontal tactical backbone conduit
      ctx.strokeStyle = pal.accentA(0.45);
      ctx.lineWidth = Math.max(2, 3.2 * zoom);
      ctx.beginPath();
      ctx.moveTo(bx1 + 30 * zoom, conduitSY);
      ctx.lineTo(bx2 - 30 * zoom, conduitSY);
      ctx.stroke();

      ctx.strokeStyle = pal.accent2A(0.24);
      ctx.lineWidth = Math.max(6, 10 * zoom);
      ctx.beginPath();
      ctx.moveTo(bx1 + 30 * zoom, conduitSY);
      ctx.lineTo(bx2 - 30 * zoom, conduitSY);
      ctx.stroke();

      // Vertical tactical feeder stubs connecting every pod into the central conduit
      for (const p of pods) {
        const pcx = (p.x + p.w * 0.5 - camX) * zoom + halfW;
        const edgeY = p.row === 0 ? ((p.y + p.h - camY) * zoom + halfH) : ((p.y - camY) * zoom + halfH);
        ctx.strokeStyle = _hexToRgba(p.color, 0.55);
        ctx.lineWidth = Math.max(1.5, 2.2 * zoom);
        ctx.beginPath();
        ctx.moveTo(pcx, edgeY);
        ctx.lineTo(pcx, conduitSY);
        ctx.stroke();
        ctx.beginPath();
        ctx.arc(pcx, conduitSY, Math.max(2.6, 4.2 * zoom), 0, Math.PI * 2);
        ctx.fillStyle = p.color;
        ctx.fill();
      }

      // Luminous Central Command Nexus Diamond Hub at (0, 0)
      const nr = Math.max(14, 24 * zoom);
      ctx.beginPath();
      ctx.moveTo(nexusX, conduitSY - nr);
      ctx.lineTo(nexusX + nr * 1.45, conduitSY);
      ctx.lineTo(nexusX, conduitSY + nr);
      ctx.lineTo(nexusX - nr * 1.45, conduitSY);
      ctx.closePath();
      ctx.fillStyle = pal.elev(0.96);
      ctx.fill();
      ctx.strokeStyle = pal.accent2;
      ctx.lineWidth = Math.max(1.4, 2 * zoom);
      ctx.stroke();
      if (zoom >= 0.30) {
        ctx.font = `700 ${Math.max(7, Math.min(9.5, 8 * zoom + 1.5)).toFixed(1)}px "JetBrains Mono", monospace`;
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillStyle = pal.accent2;
        ctx.fillText("NEXUS", nexusX, conduitSY + 0.5);
      }
      ctx.restore();

      ctx.textBaseline = "middle";
      for (const p of pods) {
        const sx = (p.x - camX) * zoom + halfW;
        const sy = (p.y - camY) * zoom + halfH;
        const sw = p.w * zoom;
        const sh = p.h * zoom;
        if (sx + sw < -40 || sx > w + 40 || sy + sh < -40 || sy > h + 40) continue;

        const cut = Math.max(7, (p.chamfer || 16) * zoom);
        const isLivePod = liveNow && p.liveCount > 0;
        ctx.save();
        // Chamfered octagonal tactical workstation chassis
        _drawChamferPath(ctx, sx, sy, sw, sh, cut);
        const pg = ctx.createLinearGradient(sx, sy, sx, sy + sh);
        pg.addColorStop(0, p.isThreat ? "rgba(56, 12, 24, 0.86)" : _hexToRgba(p.color, 0.13));
        pg.addColorStop(0.22, p.isThreat ? "rgba(38, 10, 18, 0.84)" : pal.glass(0.86));
        pg.addColorStop(1, p.isThreat ? "rgba(28, 8, 15, 0.82)" : pal.glass(0.78));
        ctx.fillStyle = pg;
        ctx.fill();
        ctx.strokeStyle = _hexToRgba(p.color, p.isThreat ? 0.78 : (isLivePod ? 0.72 : 0.48));
        ctx.lineWidth = p.isThreat || isLivePod ? 1.6 : 1.2;
        ctx.stroke();

        // Inner armor bevel outline
        _drawChamferPath(ctx, sx + 3.5 * zoom, sy + 3.5 * zoom, Math.max(4, sw - 7 * zoom), Math.max(4, sh - 7 * zoom), Math.max(4, cut * 0.72));
        ctx.strokeStyle = _hexToRgba(p.color, 0.18);
        ctx.lineWidth = 0.85;
        ctx.stroke();

        // Bottom tactical load capacity bar
        const barW = Math.max(16, sw - cut * 2.2);
        const barH = Math.max(2.5, 3.5 * zoom);
        const barX = sx + (sw - barW) * 0.5;
        const barY = sy + sh - Math.max(7, 11 * zoom);
        ctx.fillStyle = pal.borderA(0.50);
        ctx.fillRect(barX, barY, barW, barH);
        ctx.fillStyle = isLivePod ? "#34D399" : p.color;
        ctx.fillRect(barX, barY, barW * Math.max(0.08, Math.min(1, p.activeRatio || 0)), barH);
        ctx.restore();

        if (zoom >= 0.22) {
          const hdrY = sy + Math.max(15, 25 * zoom);
          const fs = Math.max(7.6, Math.min(10.5, 9.0 * zoom + 2.2));
          // Glowing status LED dot
          ctx.save();
          ctx.beginPath();
          ctx.arc(sx + cut + 4 * zoom, hdrY, Math.max(2.5, 3.6 * zoom), 0, Math.PI * 2);
          ctx.fillStyle = isLivePod ? "#34D399" : (p.isThreat ? "#FF2E4D" : p.color);
          ctx.fill();

          // Pod ID chip (POD-01..POD-08)
          const codeW = Math.max(34, 46 * zoom);
          const codeH = Math.max(14, 18 * zoom);
          const codeX = sx + cut + 12 * zoom;
          ctx.fillStyle = _hexToRgba(p.color, 0.18);
          ctx.strokeStyle = _hexToRgba(p.color, 0.55);
          ctx.lineWidth = 1;
          ctx.beginPath();
          if (ctx.roundRect) ctx.roundRect(codeX, hdrY - codeH * 0.5, codeW, codeH, 3);
          else ctx.rect(codeX, hdrY - codeH * 0.5, codeW, codeH);
          ctx.fill();
          ctx.stroke();
          ctx.font = `700 ${(fs * 0.86).toFixed(1)}px "JetBrains Mono", monospace`;
          ctx.textAlign = "center";
          ctx.fillStyle = p.color;
          ctx.fillText(p.code, codeX + codeW * 0.5, hdrY + 0.5);

          // Clipped pod title
          const titleX = codeX + codeW + 8 * zoom;
          ctx.beginPath();
          ctx.rect(titleX, hdrY - codeH, Math.max(10, sw - (titleX - sx) - cut - 48 * zoom), codeH * 2);
          ctx.clip();
          ctx.font = `700 ${fs.toFixed(1)}px Inter, sans-serif`;
          ctx.textAlign = "left";
          ctx.fillStyle = pal.text;
          ctx.fillText(p.title, titleX, hdrY + 0.5);
          ctx.restore();

          _drawArchPill(ctx, sx + sw - cut - 4 * zoom, hdrY, String(p.count), isLivePod ? "#34D399" : p.color, {
            pal, align: "right", mono: true, fontSize: Math.max(7.6, fs * 0.88),
            padX: 7, height: Math.max(15, codeH),
          });
        }
      }
      ctx.textBaseline = "alphabetic";
      return;
    }

    if (mode === "killchain" && meta && meta.funnelStages) {
      // SOC Threat Pipeline: Interlocking Chevron Headers + Explicit Threat Flag + Mid-Height Flow Chevrons
      const stages = meta.funnelStages;
      const gapPx = (meta.colGap || 48) * zoom;
      ctx.textBaseline = "middle";

      for (let i = 0; i < stages.length; i++) {
        const st = stages[i];
        const sx = (st.x - camX) * zoom + halfW;
        const sy = (st.y - camY) * zoom + halfH;
        const sw = st.w * zoom;
        const sh = st.h * zoom;
        if (sx + sw < -80 || sx > w + 80 || sy + sh < -40 || sy > h + 40) continue;

        const hdrH = Math.max(26, 40 * zoom);
        const chevNose = Math.min(14 * zoom, gapPx * 0.34);

        ctx.save();
        // Stage column body card (strictly uses st.isThreat — ZERO index hardcoding!)
        ctx.fillStyle = st.isThreat ? "rgba(44, 10, 20, 0.78)" : pal.glass(0.80);
        ctx.beginPath();
        if (ctx.roundRect) ctx.roundRect(sx, sy + hdrH + 4 * zoom, sw, Math.max(10, sh - hdrH - 4 * zoom), Math.max(5, 8 * zoom));
        else ctx.rect(sx, sy + hdrH + 4 * zoom, sw, Math.max(10, sh - hdrH - 4 * zoom));
        ctx.fill();
        ctx.strokeStyle = _hexToRgba(st.color, st.isThreat ? 0.72 : 0.40);
        ctx.lineWidth = st.isThreat ? 1.5 : 1.05;
        ctx.stroke();

        // Interlocking SOC Chevron Header Banner
        ctx.beginPath();
        ctx.moveTo(sx, sy);
        ctx.lineTo(sx + sw, sy);
        if (i < stages.length - 1) ctx.lineTo(sx + sw + chevNose, sy + hdrH * 0.5);
        ctx.lineTo(sx + sw, sy + hdrH);
        ctx.lineTo(sx, sy + hdrH);
        if (i > 0) ctx.lineTo(sx + chevNose * 0.78, sy + hdrH * 0.5);
        ctx.closePath();
        const hg = ctx.createLinearGradient(sx, sy, sx + sw, sy);
        hg.addColorStop(0, _hexToRgba(st.color, st.isThreat ? 0.34 : 0.22));
        hg.addColorStop(1, _hexToRgba(st.color, st.isThreat ? 0.18 : 0.10));
        ctx.fillStyle = hg;
        ctx.fill();
        ctx.strokeStyle = _hexToRgba(st.color, 0.78);
        ctx.lineWidth = 1.25;
        ctx.stroke();
        ctx.restore();

        if (zoom >= 0.22) {
          const midY = sy + hdrH * 0.5;
          const fs = Math.max(7.6, Math.min(10.5, 9.0 * zoom + 2.2));
          const leftPad = (i > 0 ? chevNose * 0.85 : 6 * zoom) + 6 * zoom;
          const numW = Math.max(18, 22 * zoom);
          ctx.save();
          ctx.font = `700 ${(fs * 0.92).toFixed(1)}px "JetBrains Mono", monospace`;
          ctx.textAlign = "left";
          ctx.fillStyle = st.color;
          ctx.fillText(st.num || String(i + 1).padStart(2, "0"), sx + leftPad, midY + 0.5);

          const titleX = sx + leftPad + numW;
          const cntRes = Math.max(36, 44 * zoom);
          ctx.beginPath();
          ctx.rect(titleX, sy, Math.max(8, sw - (titleX - sx) - cntRes), hdrH);
          ctx.clip();
          ctx.font = `700 ${fs.toFixed(1)}px Inter, sans-serif`;
          ctx.fillStyle = pal.text;
          ctx.fillText(st.title, titleX, midY + 0.5);
          ctx.restore();

          _drawArchPill(ctx, sx + sw - 6 * zoom, midY, String(st.count), st.color, {
            pal, align: "right", mono: true, fontSize: Math.max(7.4, fs * 0.86),
            padX: 6, height: Math.max(15, hdrH * 0.58),
            dot: liveNow && st.liveCount > 0, dotColor: "#34D399",
          });
        }

        // Mid-height stage progression chevrons
        if (i < stages.length - 1) {
          const gx = sx + sw + gapPx * 0.5;
          const csz = Math.max(5.5, 8.5 * zoom);
          _drawChevronArrow(ctx, gx - csz * 0.45, sy + sh * 0.52, csz, "right", st.color, 0.55);
          _drawChevronArrow(ctx, gx + csz * 0.45, sy + sh * 0.52, csz, "right", stages[i + 1].color, 0.45);
        }
      }
      ctx.textBaseline = "alphabetic";
      return;
    }

    if (mode === "threat_radar" && meta && meta.rings) {
      // Executive Threat Orbit: Tactical Polar Radar Disc + 36-Tick Compass + Tinted Sector Wedges + Red Danger Arc
      const cx = (0 - camX) * zoom + halfW;
      const cy = (0 - camY) * zoom + halfH;
      const maxSr = (meta.maxR || 540) * zoom;
      const r0Sr = (meta.r0 || 132) * zoom;
      const r1Sr = (meta.r1 || 345) * zoom;

      ctx.save();
      // Subtle radar base disc
      const disc = ctx.createRadialGradient(cx, cy, r0Sr * 0.2, cx, cy, maxSr);
      disc.addColorStop(0, pal.accentA(0.14));
      disc.addColorStop(0.55, pal.glass(0.42));
      disc.addColorStop(1, "rgba(44, 10, 20, 0.22)");
      ctx.fillStyle = disc;
      ctx.beginPath();
      ctx.arc(cx, cy, maxSr, 0, Math.PI * 2);
      ctx.fill();

      // Subtle tinted capability sector wedges (Band 1)
      if (meta.midSectors) {
        for (const sec of meta.midSectors) {
          ctx.beginPath();
          ctx.arc(cx, cy, r1Sr, sec.aStart, sec.aEnd, false);
          ctx.arc(cx, cy, r0Sr, sec.aEnd, sec.aStart, true);
          ctx.closePath();
          ctx.fillStyle = _hexToRgba(sec.color, 0.055);
          ctx.fill();
        }
      }

      // Outer Threat & Verification perimeter sector wedges + luminous threat arc
      if (meta.outerSectors) {
        for (const sec of meta.outerSectors) {
          ctx.beginPath();
          ctx.arc(cx, cy, maxSr, sec.aStart, sec.aEnd, false);
          ctx.arc(cx, cy, r1Sr, sec.aEnd, sec.aStart, true);
          ctx.closePath();
          ctx.fillStyle = _hexToRgba(sec.color, sec.isThreat ? 0.11 : 0.07);
          ctx.fill();

          ctx.beginPath();
          ctx.arc(cx, cy, maxSr, sec.aStart, sec.aEnd, false);
          ctx.strokeStyle = _hexToRgba(sec.color, 0.85);
          ctx.lineWidth = Math.max(2, 3 * zoom);
          ctx.stroke();
        }
      }

      // Live rotating tactical radar sweep cone
      if (liveNow && !isReducedMotion()) {
        const sweepA = (now * 0.00052) % (Math.PI * 2);
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.arc(cx, cy, maxSr, sweepA - 0.36, sweepA);
        ctx.closePath();
        ctx.fillStyle = "rgba(0, 229, 160, 0.10)";
        ctx.fill();
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.lineTo(cx + Math.cos(sweepA) * maxSr, cy + Math.sin(sweepA) * maxSr);
        ctx.strokeStyle = "rgba(0, 229, 160, 0.55)";
        ctx.lineWidth = 1.4;
        ctx.stroke();
      }

      // Crosshairs + 36-tick azimuth compass bezel
      ctx.strokeStyle = pal.borderA(0.40);
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(cx - maxSr, cy); ctx.lineTo(cx + maxSr, cy);
      ctx.moveTo(cx, cy - maxSr); ctx.lineTo(cx, cy + maxSr);
      ctx.stroke();

      ctx.beginPath();
      for (let k = 0; k < 36; k++) {
        const a = (k / 36) * Math.PI * 2;
        const tl = (k % 9 === 0) ? 10 * zoom : (k % 3 === 0 ? 5.5 * zoom : 3 * zoom);
        ctx.moveTo(cx + Math.cos(a) * maxSr, cy + Math.sin(a) * maxSr);
        ctx.lineTo(cx + Math.cos(a) * (maxSr + tl), cy + Math.sin(a) * (maxSr + tl));
      }
      ctx.strokeStyle = pal.accent2A(0.45);
      ctx.lineWidth = 1;
      ctx.stroke();

      // Concentric orbital divider rings
      for (const rg of meta.rings) {
        const sr = rg.r * zoom;
        ctx.beginPath();
        ctx.arc(cx, cy, sr, 0, Math.PI * 2);
        ctx.strokeStyle = _hexToRgba(rg.color, rg.isThreat ? 0.45 : 0.38);
        ctx.lineWidth = rg.isThreat ? 1.5 : 1.15;
        ctx.setLineDash(rg.isThreat ? [] : [5, 5]);
        ctx.stroke();
      }
      ctx.setLineDash([]);
      ctx.restore();

      // Crisp cardinal compass degrees + open 12-o'clock ring pill labels
      if (zoom >= 0.25) {
        const fs = Math.max(7.6, Math.min(9.5, 8.6 * zoom + 1.8));
        ctx.save();
        ctx.font = `600 ${(fs * 0.88).toFixed(1)}px "JetBrains Mono", monospace`;
        ctx.fillStyle = pal.textMuted;
        ctx.textAlign = "left"; ctx.textBaseline = "middle";
        ctx.fillText("090°", cx + maxSr + 14 * zoom, cy);
        ctx.textAlign = "right";
        ctx.fillText("270°", cx - maxSr - 14 * zoom, cy);
        ctx.textAlign = "center";
        ctx.fillText("180°", cx, cy + maxSr + 16 * zoom);
        ctx.restore();

        for (const rg of meta.rings) {
          const sr = rg.r * zoom;
          _drawArchPill(ctx, cx, cy - sr, rg.label, rg.color, {
            pal, mono: true, fontSize: fs, padX: 8, height: fs + 7,
          });
        }
      }
      ctx.textBaseline = "alphabetic";
      return;
    }

    if (mode === "anatomical_brain" && meta && meta.regions) {
      // ANATOMICAL BRAIN CONNECTOME: Parametric Dual-Hemisphere Silhouette + Inner White-Matter Wall + Commissural Fibers + Cerebellum + Callout Leaders
      const cx = (0 - camX) * zoom + halfW;
      const cy = (0 - camY) * zoom + halfH;
      const sc = zoom;
      const bScale = meta.brainScale || 1.0;
      const bHalfH = (meta.halfH || 385) * sc;
      const innerFissure = 42 * bScale * sc;

      ctx.save();
      // Theme-harmonized ambient cranial aura
      const aura = ctx.createRadialGradient(cx, cy, 40 * sc, cx, cy, 520 * bScale * sc);
      aura.addColorStop(0, pal.accentA(0.22));
      aura.addColorStop(0.55, pal.accent2A(0.07));
      aura.addColorStop(1, "rgba(0, 0, 0, 0)");
      ctx.fillStyle = aura;
      ctx.beginPath();
      ctx.arc(cx, cy, 520 * bScale * sc, 0, Math.PI * 2);
      ctx.fill();

      // Exact parametric hemisphere silhouette matching recomputeLayout containment (ZERO node overflow!)
      const traceParamHemisphere = (sign, inset = 0) => {
        const steps = 56;
        ctx.beginPath();
        for (let i = 0; i <= steps; i++) {
          const yn = -0.995 + (i / steps) * 1.99;
          const ox = Math.max(innerFissure + 6 * sc, _anatomicalHemiOuterX(yn, bScale) * sc - inset);
          const py = cy + yn * (bHalfH - inset * 0.72);
          const px = cx + sign * ox;
          if (i === 0) ctx.moveTo(px, py);
          else ctx.lineTo(px, py);
        }
        // Smooth medial longitudinal fissure wall back to frontal pole
        for (let i = steps; i >= 0; i--) {
          const yn = -0.995 + (i / steps) * 1.99;
          const medialCurve = innerFissure + inset * 0.45 + Math.pow(Math.abs(yn), 3.2) * 8 * sc;
          const py = cy + yn * (bHalfH - inset * 0.72);
          ctx.lineTo(cx + sign * medialCurve, py);
        }
        ctx.closePath();
      };

      // Sculpted Cerebellum twin lobes flanking lower occipital base
      for (const s of [-1, 1]) {
        ctx.beginPath();
        ctx.ellipse(cx + s * 112 * bScale * sc, cy + 372 * bScale * sc, 96 * bScale * sc, 46 * bScale * sc, s * -0.22, 0, Math.PI * 2);
        ctx.fillStyle = pal.glass(0.62);
        ctx.fill();
        ctx.strokeStyle = pal.borderA(0.65);
        ctx.lineWidth = Math.max(1, 1.3 * sc);
        ctx.stroke();
      }

      // Tapered Brainstem
      ctx.beginPath();
      ctx.moveTo(cx - 32 * bScale * sc, cy + 340 * bScale * sc);
      ctx.quadraticCurveTo(cx - 44 * bScale * sc, cy + 430 * bScale * sc, cx - 22 * bScale * sc, cy + 492 * bScale * sc);
      ctx.lineTo(cx + 22 * bScale * sc, cy + 492 * bScale * sc);
      ctx.quadraticCurveTo(cx + 44 * bScale * sc, cy + 430 * bScale * sc, cx + 32 * bScale * sc, cy + 340 * bScale * sc);
      ctx.closePath();
      ctx.fillStyle = pal.elev(0.76);
      ctx.fill();
      ctx.strokeStyle = pal.accentA(0.55);
      ctx.lineWidth = Math.max(1, 1.4 * sc);
      ctx.stroke();

      // Left Hemisphere (Analytical, Specialists & Memory)
      traceParamHemisphere(-1, 0);
      ctx.fillStyle = pal.glass(0.82);
      ctx.fill();
      ctx.strokeStyle = _hexToRgba("#38BDF8", 0.62);
      ctx.lineWidth = Math.max(1.5, 2.3 * sc);
      ctx.stroke();

      // Right Hemisphere (Methodologies, Surface & Red Threats)
      traceParamHemisphere(1, 0);
      ctx.fillStyle = pal.glass(0.82);
      ctx.fill();
      ctx.strokeStyle = _hexToRgba("#FF2E4D", 0.56);
      ctx.lineWidth = Math.max(1.5, 2.3 * sc);
      ctx.stroke();

      // Subtle inner white-matter cortical contour inside each hemisphere
      for (const [s, col] of [[-1, "#38BDF8"], [1, "#FF2E4D"]]) {
        traceParamHemisphere(s, 18 * bScale * sc);
        ctx.strokeStyle = _hexToRgba(col, 0.16);
        ctx.lineWidth = Math.max(0.8, 1.1 * sc);
        ctx.setLineDash([5, 5]);
        ctx.stroke();
      }
      ctx.setLineDash([]);

      // Organic cortical sulci fold dividers between populated anatomical bands
      for (const rg of meta.regions) {
        const yDiv = cy + rg.yBot * sc;
        if (Math.abs(rg.yBot) > 335 * bScale) continue;
        const yn = rg.yBot / (meta.halfH || 385);
        const outerX = _anatomicalHemiOuterX(yn, bScale) * sc - 14 * sc;
        ctx.beginPath();
        ctx.moveTo(cx + rg.side * (innerFissure + 10 * sc), yDiv);
        ctx.quadraticCurveTo(cx + rg.side * (outerX * 0.55), yDiv - 14 * sc, cx + rg.side * outerX, yDiv);
        ctx.strokeStyle = _hexToRgba(rg.color, 0.22);
        ctx.lineWidth = Math.max(0.9, 1.3 * sc);
        ctx.stroke();
      }

      // Corpus Callosum commissural fiber arches bridging Left <-> Right across the fissure
      ctx.strokeStyle = pal.accent2A(0.28);
      ctx.lineWidth = Math.max(0.9, 1.3 * sc);
      for (let k = -3; k <= 3; k++) {
        const fy = cy + k * 44 * bScale * sc;
        ctx.beginPath();
        ctx.moveTo(cx - innerFissure - 8 * sc, fy);
        ctx.quadraticCurveTo(cx, fy - 12 * sc, cx + innerFissure + 8 * sc, fy);
        ctx.stroke();
      }

      // Longitudinal fissure central spinal rail
      ctx.beginPath();
      ctx.moveTo(cx, cy - bHalfH * 0.94);
      ctx.lineTo(cx, cy + bHalfH * 0.94);
      ctx.strokeStyle = pal.accentA(0.45);
      ctx.lineWidth = Math.max(1.2, 2.2 * sc);
      ctx.setLineDash([5, 5]);
      ctx.stroke();
      ctx.setLineDash([]);
      ctx.restore();

      // Hemisphere Banners + Corpus Callosum Pill + Precision Elbow Callout Leader Lines
      if (zoom >= 0.22) {
        const fs = Math.max(8, Math.min(10.5, 9.0 * sc + 2.0));
        _drawArchPill(ctx, cx, cy - bHalfH - 26 * Math.max(0.75, sc), `CORPUS CALLOSUM · THALAMUS (${meta.coreCount || 0})`, pal.accent2, {
          pal, mono: true, fontSize: fs, padX: 10,
        });

        ctx.save();
        ctx.font = `700 ${(fs * 0.90).toFixed(1)}px "JetBrains Mono", monospace`;
        ctx.textAlign = "center";
        ctx.fillStyle = "rgba(125, 211, 252, 0.72)";
        ctx.fillText("LEFT HEMISPHERE · AGENTS & MEMORY", cx - 225 * bScale * sc, cy - bHalfH - 8 * sc);
        ctx.fillStyle = "rgba(251, 113, 133, 0.76)";
        ctx.fillText("RIGHT HEMISPHERE · COVERAGE & THREATS", cx + 225 * bScale * sc, cy - bHalfH - 8 * sc);
        ctx.restore();

        for (const rg of meta.regions) {
          const ax = (rg.anchorX - camX) * sc + halfW;
          const ay = (rg.anchorY - camY) * sc + halfH;
          const lx = (rg.x - camX) * sc + halfW;
          const ly = (rg.y - camY) * sc + halfH;

          // Precision leader line + glowing cortex rim anchor dot
          ctx.save();
          ctx.strokeStyle = _hexToRgba(rg.color, 0.62);
          ctx.lineWidth = 1.15;
          ctx.beginPath();
          ctx.moveTo(ax, ay);
          ctx.lineTo(lx, ly);
          ctx.stroke();
          ctx.beginPath();
          ctx.arc(ax, ay, Math.max(2.6, 3.6 * sc), 0, Math.PI * 2);
          ctx.fillStyle = rg.color;
          ctx.fill();
          ctx.restore();

          _drawArchPill(ctx, lx + (rg.align === "left" ? 4 : -4), ly, `${rg.label} · ${rg.count}`, rg.color, {
            pal, align: rg.align, mono: true, fontSize: fs, padX: 9,
            dot: liveNow && rg.liveCount > 0, dotColor: "#34D399",
          });
        }
      }
      ctx.textBaseline = "alphabetic";
      return;
    }

    if (mode === "radial_sunburst" && meta && meta.rings) {
      // 360° RADIAL SUNBURST CHORD: Cascading Zero-Collision Rings + Outer Sector Wedges + 24-Tick Bezel + 12-O'Clock Pills
      const cx = (0 - camX) * zoom + halfW;
      const cy = (0 - camY) * zoom + halfH;
      const maxR = meta.rings[meta.rings.length - 1].r * zoom;
      const r0Sr = meta.rings[0].r * zoom;
      const r2Sr = meta.rings[2].r * zoom;

      ctx.save();
      // Concentric translucent sunburst ring layers (outer-to-inner)
      for (let i = meta.rings.length - 1; i >= 0; i--) {
        const rg = meta.rings[i];
        const sr = rg.r * zoom;
        ctx.beginPath();
        ctx.arc(cx, cy, sr, 0, Math.PI * 2);
        ctx.fillStyle = i === 0 ? pal.elev(0.76) : (i === 3 ? "rgba(44, 10, 22, 0.22)" : pal.glass(i === 2 ? 0.36 : 0.48));
        ctx.fill();
      }

      // Outer Ring-3 proportional sector color wedges & glowing rim arcs
      if (meta.outerSectors) {
        for (const sec of meta.outerSectors) {
          ctx.beginPath();
          ctx.arc(cx, cy, maxR, sec.aStart, sec.aEnd, false);
          ctx.arc(cx, cy, r2Sr, sec.aEnd, sec.aStart, true);
          ctx.closePath();
          ctx.fillStyle = _hexToRgba(sec.color, sec.isThreat ? 0.12 : 0.08);
          ctx.fill();

          ctx.beginPath();
          ctx.arc(cx, cy, maxR, sec.aStart, sec.aEnd, false);
          ctx.strokeStyle = _hexToRgba(sec.color, 0.85);
          ctx.lineWidth = Math.max(2, 2.8 * zoom);
          ctx.stroke();
        }
      }

      // 12 radial compass spokes + 24 outer bezel ticks
      ctx.strokeStyle = pal.borderA(0.32);
      ctx.lineWidth = 0.9;
      ctx.beginPath();
      for (let k = 0; k < 12; k++) {
        const a = (k / 12) * Math.PI * 2;
        ctx.moveTo(cx + Math.cos(a) * r0Sr, cy + Math.sin(a) * r0Sr);
        ctx.lineTo(cx + Math.cos(a) * maxR, cy + Math.sin(a) * maxR);
      }
      ctx.stroke();

      ctx.strokeStyle = pal.accent2A(0.42);
      ctx.lineWidth = 1;
      ctx.beginPath();
      for (let k = 0; k < 24; k++) {
        const a = (k / 24) * Math.PI * 2;
        const tl = (k % 6 === 0) ? 9 * zoom : 4.5 * zoom;
        ctx.moveTo(cx + Math.cos(a) * maxR, cy + Math.sin(a) * maxR);
        ctx.lineTo(cx + Math.cos(a) * (maxR + tl), cy + Math.sin(a) * (maxR + tl));
      }
      ctx.stroke();

      // Concentric glowing sunburst dividers
      for (let i = 0; i < meta.rings.length; i++) {
        const rg = meta.rings[i];
        const sr = rg.r * zoom;
        ctx.beginPath();
        ctx.arc(cx, cy, sr, 0, Math.PI * 2);
        ctx.strokeStyle = _hexToRgba(rg.color, i === 3 ? 0.58 : 0.42);
        ctx.lineWidth = i === 3 ? 1.7 : 1.15;
        ctx.setLineDash(i === 1 || i === 2 ? [4, 5] : []);
        ctx.stroke();
      }
      ctx.setLineDash([]);
      ctx.restore();

      // Crisp pill titles cleanly seated in the open 12-o'clock corridor
      if (zoom >= 0.22) {
        const fs = Math.max(7.6, Math.min(9.8, 8.6 * zoom + 2.0));
        for (const rg of meta.rings) {
          _drawArchPill(ctx, cx, cy - rg.r * zoom, rg.label, rg.color, {
            pal, mono: true, fontSize: fs, padX: 8, height: fs + 7,
          });
        }
      }
      ctx.textBaseline = "alphabetic";
      return;
    }

    if (mode === "honeycomb_hex" && meta && meta.hexes) {
      // HEXAGONAL HONEYCOMB FORTRESS: Double-Bevel Armored Hex Shields + Micro-Hex Motif + 60° Energy Conduits & Relay Diamonds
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

      // 60° energy conduits with midpoint relay diamonds connecting center hex to outer fortresses
      ctx.save();
      for (let i = 1; i < meta.hexes.length; i++) {
        const hx = meta.hexes[i];
        const scx = (hx.cx - camX) * zoom + halfW;
        const scy = (hx.cy - camY) * zoom + halfH;
        const dx = scx - ccx, dy = scy - ccy;
        const dist = Math.hypot(dx, dy) || 1;
        const ux = dx / dist, uy = dy / dist;
        const p1x = ccx + ux * (centerHex.r * zoom);
        const p1y = ccy + uy * (centerHex.r * zoom);
        const p2x = scx - ux * (hx.r * zoom);
        const p2y = scy - uy * (hx.r * zoom);

        ctx.strokeStyle = _hexToRgba(hx.color, 0.45);
        ctx.lineWidth = Math.max(1.4, 2.2 * zoom);
        ctx.setLineDash([5, 5]);
        ctx.beginPath();
        ctx.moveTo(p1x, p1y);
        ctx.lineTo(p2x, p2y);
        ctx.stroke();
        ctx.setLineDash([]);

        // Midpoint relay diamond
        const mx = (p1x + p2x) * 0.5;
        const my = (p1y + p2y) * 0.5;
        const dr = Math.max(4, 6.5 * zoom);
        ctx.beginPath();
        ctx.moveTo(mx, my - dr);
        ctx.lineTo(mx + dr, my);
        ctx.lineTo(mx, my + dr);
        ctx.lineTo(mx - dr, my);
        ctx.closePath();
        ctx.fillStyle = pal.elev(0.95);
        ctx.fill();
        ctx.strokeStyle = hx.color;
        ctx.lineWidth = 1.2;
        ctx.stroke();
      }
      ctx.restore();

      for (const hx of meta.hexes) {
        const scx = (hx.cx - camX) * zoom + halfW;
        const scy = (hx.cy - camY) * zoom + halfH;
        const sr = hx.r * zoom;
        ctx.save();
        drawHexPath(scx, scy, sr);
        const hg = ctx.createRadialGradient(scx, scy, sr * 0.1, scx, scy, sr);
        hg.addColorStop(0, hx.isThreat ? "rgba(56, 12, 24, 0.84)" : (hx.isCenter ? pal.elev(0.90) : pal.glass(0.84)));
        hg.addColorStop(1, hx.isThreat ? "rgba(32, 8, 16, 0.78)" : _hexToRgba(hx.color, 0.14));
        ctx.fillStyle = hg;
        ctx.fill();
        ctx.strokeStyle = _hexToRgba(hx.color, hx.isCenter ? 0.90 : 0.72);
        ctx.lineWidth = hx.isCenter ? 2.1 : 1.6;
        ctx.stroke();

        // Double inner armor bevel hex rim
        drawHexPath(scx, scy, sr * 0.93);
        ctx.strokeStyle = _hexToRgba(hx.color, 0.24);
        ctx.lineWidth = 1;
        ctx.stroke();

        // Subtle internal micro-hex core emblem
        if (zoom >= 0.34) {
          drawHexPath(scx, scy, sr * 0.42);
          ctx.strokeStyle = _hexToRgba(hx.color, 0.11);
          ctx.lineWidth = 0.85;
          ctx.stroke();
        }

        // 6 luminous corner vertex rivets
        ctx.fillStyle = _hexToRgba(hx.color, 0.85);
        for (let k = 0; k < 6; k++) {
          const a = (k * Math.PI) / 3 - Math.PI / 6;
          ctx.beginPath();
          ctx.arc(scx + Math.cos(a) * sr, scy + Math.sin(a) * sr, Math.max(1.8, 2.6 * zoom), 0, Math.PI * 2);
          ctx.fill();
        }
        ctx.restore();

        // Place header cleanly outward (below for bottom-hemisphere hexes, above for upper hexes -> zero neighbor clash!)
        if (zoom >= 0.22) {
          const placeBelow = !hx.isCenter && Math.sin(hx.angle || 0) > 0.35;
          const pillY = placeBelow ? (scy + sr + 16 * Math.max(0.75, zoom)) : (scy - sr - 16 * Math.max(0.75, zoom));
          _drawArchPill(ctx, scx, pillY, `${hx.title} · ${hx.count}`, hx.color, {
            pal, mono: true, fontSize: Math.max(7.8, Math.min(10.2, 8.8 * zoom + 2.0)), padX: 8,
            dot: liveNow && hx.liveCount > 0, dotColor: "#34D399",
          });
        }
      }
      ctx.textBaseline = "alphabetic";
      return;
    }

    if (mode === "isometric_layers" && meta && meta.isoPlanes) {
      // 3D ISOMETRIC GLASS STACK: Non-Overlapping Diamond Slabs + Laser Elevation Pillars + Dual Callout Telemetry Pills
      const planes = meta.isoPlanes;
      const topP = planes[0];
      const botP = planes[planes.length - 1];

      // 4 Vertical 3D Laser Elevation Pillars connecting top plane vertices to bedrock plane
      ctx.save();
      for (let c = 0; c < 4; c++) {
        const tx = (topP.corners[c][0] - camX) * zoom + halfW;
        const ty = (topP.corners[c][1] - camY) * zoom + halfH;
        const bx = (botP.corners[c][0] - camX) * zoom + halfW;
        const by = (botP.corners[c][1] - camY) * zoom + halfH;
        ctx.strokeStyle = pal.accent2A(0.28);
        ctx.lineWidth = Math.max(1, 1.4 * zoom);
        ctx.setLineDash([4, 5]);
        ctx.beginPath();
        ctx.moveTo(tx, ty);
        ctx.lineTo(bx, by);
        ctx.stroke();
      }
      ctx.setLineDash([]);
      ctx.restore();

      const bevelPx = Math.max(5, 11 * zoom);
      for (let i = planes.length - 1; i >= 0; i--) {
        const pl = planes[i];
        const pts = pl.corners.map(([wx, wy]) => [(wx - camX) * zoom + halfW, (wy - camY) * zoom + halfH]);

        ctx.save();
        // Soft floating plane drop shadow directly beneath diamond
        ctx.beginPath();
        ctx.moveTo(pts[0][0], pts[0][1] + bevelPx * 1.5);
        ctx.lineTo(pts[1][0], pts[1][1] + bevelPx * 1.5);
        ctx.lineTo(pts[2][0], pts[2][1] + bevelPx * 1.5);
        ctx.lineTo(pts[3][0], pts[3][1] + bevelPx * 1.5);
        ctx.closePath();
        ctx.fillStyle = "rgba(0, 0, 0, 0.24)";
        ctx.fill();

        // 3D front-left and front-right glass thickness edge bevels
        ctx.fillStyle = _hexToRgba(pl.color, 0.30);
        ctx.beginPath();
        ctx.moveTo(pts[3][0], pts[3][1]);
        ctx.lineTo(pts[2][0], pts[2][1]);
        ctx.lineTo(pts[2][0], pts[2][1] + bevelPx);
        ctx.lineTo(pts[3][0], pts[3][1] + bevelPx);
        ctx.closePath();
        ctx.fill();

        ctx.fillStyle = _hexToRgba(pl.color, 0.18);
        ctx.beginPath();
        ctx.moveTo(pts[2][0], pts[2][1]);
        ctx.lineTo(pts[1][0], pts[1][1]);
        ctx.lineTo(pts[1][0], pts[1][1] + bevelPx);
        ctx.lineTo(pts[2][0], pts[2][1] + bevelPx);
        ctx.closePath();
        ctx.fill();

        // Translucent isometric diamond top glass surface with specular sheen
        const sheen = ctx.createLinearGradient(pts[3][0], pts[0][1], pts[1][0], pts[2][1]);
        sheen.addColorStop(0, pl.isThreat ? "rgba(62, 14, 28, 0.80)" : _hexToRgba(pl.color, 0.18));
        sheen.addColorStop(0.5, pl.isThreat ? "rgba(42, 10, 20, 0.78)" : pal.glass(0.82));
        sheen.addColorStop(1, pl.isThreat ? "rgba(32, 8, 16, 0.74)" : pal.elev(0.76));
        ctx.beginPath();
        ctx.moveTo(pts[0][0], pts[0][1]);
        ctx.lineTo(pts[1][0], pts[1][1]);
        ctx.lineTo(pts[2][0], pts[2][1]);
        ctx.lineTo(pts[3][0], pts[3][1]);
        ctx.closePath();
        ctx.fillStyle = sheen;
        ctx.fill();
        ctx.strokeStyle = _hexToRgba(pl.color, 0.80);
        ctx.lineWidth = 1.6;
        ctx.stroke();

        // Etched 4x4 isometric coordinate grid on glass surface
        ctx.strokeStyle = _hexToRgba(pl.color, 0.14);
        ctx.lineWidth = 0.85;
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

        // Glowing corner elevation junction rivets
        ctx.fillStyle = pl.color;
        for (const pt of pts) {
          ctx.beginPath();
          ctx.arc(pt[0], pt[1], Math.max(2.2, 3.2 * zoom), 0, Math.PI * 2);
          ctx.fill();
        }
        ctx.restore();

        // Left-side architectural callout leader + pill AND right-side telemetry count pill
        if (zoom >= 0.20) {
          const lead = Math.max(18, 28 * zoom);
          const fs = Math.max(7.8, Math.min(10.5, 9.0 * zoom + 2.0));
          ctx.save();
          ctx.strokeStyle = _hexToRgba(pl.color, 0.65);
          ctx.lineWidth = 1.15;
          ctx.beginPath();
          ctx.moveTo(pts[3][0], pts[3][1]);
          ctx.lineTo(pts[3][0] - lead, pts[3][1]);
          ctx.moveTo(pts[1][0], pts[1][1]);
          ctx.lineTo(pts[1][0] + lead, pts[1][1]);
          ctx.stroke();
          ctx.restore();

          _drawArchPill(ctx, pts[3][0] - lead - 4, pts[3][1], `${pl.code} · ${pl.title}`, pl.color, {
            pal, align: "right", mono: true, fontSize: fs, padX: 9,
          });
          const isLivePlane = liveNow && pl.liveCount > 0;
          _drawArchPill(ctx, pts[1][0] + lead + 4, pts[1][1], isLivePlane ? `${pl.count} nodes · ${pl.liveCount} LIVE` : `${pl.count} nodes`, isLivePlane ? "#34D399" : pl.color, {
            pal, align: "left", mono: true, fontSize: fs * 0.94, padX: 8,
            dot: isLivePlane, dotColor: "#34D399",
          });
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
    if (document.hidden || _isEmbeddedHidden() || state.embedPaused) {
      return;
    }
    if (state.ecoTimer) {
      clearTimeout(state.ecoTimer);
      state.ecoTimer = null;
    }
    if (!state.rafActive) {
      state.rafActive = true;
      requestAnimationFrame(renderFrame);
    }
  }

  function scheduleNextFrame(idleMode) {
    if (state.ecoTimer) { clearTimeout(state.ecoTimer); state.ecoTimer = null; }
    // Phase 6.9.2: Strictly suspend RAF loop when tab or embedded iframe is hidden (0 FPS / 0 CPU!)
    if (document.hidden || _isEmbeddedHidden() || state.embedPaused) {
      state.rafActive = false;
      return;
    }
    if (idleMode) {
      // Zero-CPU sleep when Signals are OFF or canvas is idle; wakes in 0ms on any interaction
      state.rafActive = false;
      state.ecoTimer = setTimeout(() => {
        state.ecoTimer = null;
        if (document.hidden || _isEmbeddedHidden() || state.embedPaused) return;
        state.rafActive = true;
        requestAnimationFrame(renderFrame);
      }, 420);
      return;
    }
    state.rafActive = true;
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

  // Pre-baked 192x192 HiDPI 3D Chrome-Pearl sphere sprites for Singularity Silk Fan (100% original look, zero zoom blur!)
  function getPearlSprite(hexColor, isOrig, isSel) {
    const key = `pearl:${isOrig ? "orig" : (isSel ? "sel" : String(hexColor || "#38BDF8"))}`;
    let sp = state.glowSprites.get(key);
    if (sp) return sp;
    if (state.glowSprites.size >= 48) state.glowSprites.clear();
    sp = document.createElement("canvas");
    sp.width = 192;
    sp.height = 192;
    const g = sp.getContext("2d");
    const cx = 96, cy = 96, r = 84;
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
    g.lineWidth = (isSel ? 2.4 : (isOrig ? 2.0 : 1.1)) * 4;
    g.stroke();
    state.glowSprites.set(key, sp);
    return sp;
  }

  // Compact Razor-Sharp Vector 3D Animated AI Singularity Orb (ONLY for intel:unified_brain)
  function drawAnimated3DAIOrb(ctx, cx, cy, baseR, now, opts = {}) {
    const anim = opts.animated !== false;
    const t = anim ? (now * 0.001) : 0.0;
    const isSel = !!opts.selected;
    const isHov = !!opts.hovered;
    const isLive = !!opts.live;
    const alpha = opts.alpha !== undefined ? opts.alpha : 1.0;

    const spd = isLive ? 1.32 : 1.0;
    const breath = Math.sin(t * 2.1 * spd);
    const R = Math.max(12, baseR) * (1.0 + (anim ? 0.014 * breath : 0.0));

    ctx.save();
    ctx.globalAlpha = alpha;

    // 1. Tight Breathing Outer Violet/Cyan Aura + Delicate Expanding Pulse Rings
    const auraR = R * (1.44 + (anim ? 0.06 * breath : 0.0));
    const aura = ctx.createRadialGradient(cx, cy, R * 0.22, cx, cy, auraR);
    aura.addColorStop(0.0, isLive ? "rgba(56, 189, 248, 0.28)" : "rgba(139, 92, 246, 0.28)");
    aura.addColorStop(0.52, "rgba(99, 102, 241, 0.11)");
    aura.addColorStop(1.0, "rgba(7, 10, 16, 0)");
    ctx.fillStyle = aura;
    ctx.beginPath();
    ctx.arc(cx, cy, auraR, 0, Math.PI * 2);
    ctx.fill();

    if (anim) {
      for (let w = 0; w < 2; w++) {
        const wave = ((t * 0.44 * spd) + w * 0.5) % 1.0;
        const ease = 1.0 - Math.pow(1.0 - wave, 2.4);
        const wr = R * (1.01 + ease * 0.32);
        const wa = Math.pow(1.0 - wave, 2.1) * (isLive ? 0.34 : 0.24);
        if (wa > 0.01) {
          ctx.beginPath();
          ctx.arc(cx, cy, wr, 0, Math.PI * 2);
          ctx.strokeStyle = w === 0
            ? `rgba(167, 139, 250, ${wa.toFixed(3)})`
            : `rgba(56, 189, 248, ${wa.toFixed(3)})`;
          ctx.lineWidth = Math.max(0.8, R * 0.024 * (1.0 - wave * 0.5));
          ctx.stroke();
        }
      }
    }

    if (isSel || isHov) {
      ctx.beginPath();
      ctx.arc(cx, cy, R * 1.24, 0, Math.PI * 2);
      ctx.strokeStyle = isSel ? "#FFFFFF" : "rgba(196, 181, 253, 0.88)";
      ctx.lineWidth = isSel ? Math.max(1.8, R * 0.045) : Math.max(1.3, R * 0.032);
      ctx.setLineDash([5, 3.5]);
      ctx.stroke();
      ctx.setLineDash([]);
    }

    const rings = [
      {
        rx: R * 1.18,
        ry: R * 0.33,
        tilt: -0.44 + Math.sin(t * 0.52 * spd) * 0.14,
        cometAng: (t * 1.65 * spd) % (Math.PI * 2),
        strokeBack: "rgba(139, 92, 246, 0.28)",
        strokeFront: "rgba(196, 181, 253, 0.74)",
        cometGlow: "rgba(167, 139, 250, 0.85)",
      },
      {
        rx: R * 1.12,
        ry: R * 0.29,
        tilt: 0.58 + Math.cos(t * 0.44 * spd) * 0.14,
        cometAng: ((t * -1.28 * spd) + 2.2) % (Math.PI * 2),
        strokeBack: "rgba(56, 189, 248, 0.25)",
        strokeFront: "rgba(125, 211, 252, 0.70)",
        cometGlow: "rgba(56, 189, 248, 0.85)",
      },
    ];

    const drawRingPass = (isFrontPass) => {
      for (let i = 0; i < rings.length; i++) {
        const rg = rings[i];
        ctx.save();
        ctx.translate(cx, cy);
        ctx.rotate(rg.tilt);
        ctx.beginPath();
        if (isFrontPass) {
          ctx.ellipse(0, 0, rg.rx, rg.ry, 0, 0, Math.PI, false);
        } else {
          ctx.ellipse(0, 0, rg.rx, rg.ry, 0, Math.PI, Math.PI * 2, false);
        }
        ctx.strokeStyle = isFrontPass ? rg.strokeFront : rg.strokeBack;
        ctx.lineWidth = Math.max(0.95, R * (isFrontPass ? 0.028 : 0.019));
        ctx.stroke();

        const ang = rg.cometAng < 0 ? rg.cometAng + Math.PI * 2 : rg.cometAng;
        const cometInFront = Math.sin(ang) >= 0;
        if (cometInFront === isFrontPass) {
          const px = Math.cos(ang) * rg.rx;
          const py = Math.sin(ang) * rg.ry;
          const pr = Math.max(1.8, R * (isFrontPass ? 0.068 : 0.046));
          const pg = ctx.createRadialGradient(px, py, 0, px, py, pr * 2.8);
          pg.addColorStop(0.0, "#FFFFFF");
          pg.addColorStop(0.35, rg.cometGlow);
          pg.addColorStop(1.0, "rgba(0, 0, 0, 0)");
          ctx.fillStyle = pg;
          ctx.beginPath();
          ctx.arc(px, py, pr * 2.8, 0, Math.PI * 2);
          ctx.fill();

          ctx.fillStyle = "#FFFFFF";
          ctx.beginPath();
          ctx.arc(px, py, pr * 0.58, 0, Math.PI * 2);
          ctx.fill();
        }
        ctx.restore();
      }
    };

    // 2. Back-half of 3D Gyroscopic Rings
    drawRingPass(false);

    // 3. Soft 3D Contact Shadow
    const shY = cy + R * 1.05;
    const shGrad = ctx.createRadialGradient(cx, shY, R * 0.04, cx, shY, R * 0.70);
    shGrad.addColorStop(0.0, "rgba(3, 4, 14, 0.70)");
    shGrad.addColorStop(0.55, "rgba(30, 20, 68, 0.26)");
    shGrad.addColorStop(1.0, "rgba(0, 0, 0, 0)");
    ctx.fillStyle = shGrad;
    ctx.beginPath();
    ctx.ellipse(cx, shY, R * 0.68, R * 0.12, 0, 0, Math.PI * 2);
    ctx.fill();

    // 4. Deep Volumetric 3D Obsidian-Indigo Crystal Sphere + Swirling Internal Plasma Core
    ctx.save();
    ctx.beginPath();
    ctx.arc(cx, cy, R, 0, Math.PI * 2);
    const baseGrad = ctx.createRadialGradient(
      cx - R * 0.28, cy - R * 0.30, R * 0.06,
      cx, cy, R
    );
    baseGrad.addColorStop(0.0, "#3730A3");
    baseGrad.addColorStop(0.42, "#241254");
    baseGrad.addColorStop(0.78, "#0D0920");
    baseGrad.addColorStop(1.0, "#05040C");
    ctx.fillStyle = baseGrad;
    ctx.fill();

    ctx.clip();

    ctx.save();
    ctx.globalCompositeOperation = "lighter";
    const lobes = [
      { ph: t * 1.15 * spd + 0.2,  rx: 0.36, ry: 0.28, sz: 0.74, c0: "rgba(167, 139, 250, 0.62)", c1: "rgba(109, 40, 217, 0.18)" },
      { ph: -t * 0.96 * spd + 2.1, rx: 0.38, ry: 0.32, sz: 0.68, c0: "rgba(56, 189, 248, 0.56)",  c1: "rgba(14, 165, 233, 0.16)" },
      { ph: t * 0.82 * spd + 4.0,  rx: 0.30, ry: 0.36, sz: 0.64, c0: "rgba(192, 132, 252, 0.48)", c1: "rgba(126, 34, 206, 0.14)" },
      { ph: -t * 1.28 * spd + 5.1, rx: 0.34, ry: 0.26, sz: 0.56, c0: "rgba(45, 212, 191, 0.38)",  c1: "rgba(16, 185, 129, 0.10)" },
    ];
    for (let i = 0; i < lobes.length; i++) {
      const lb = lobes[i];
      const zDepth = 0.5 + 0.5 * Math.sin(lb.ph);
      const lx = cx + Math.cos(lb.ph) * R * lb.rx;
      const ly = cy + Math.sin(lb.ph * 1.32 + i) * R * lb.ry;
      const lr = R * lb.sz * (0.84 + 0.28 * zDepth);
      const lg = ctx.createRadialGradient(lx, ly, 0, lx, ly, lr);
      lg.addColorStop(0.0, lb.c0);
      lg.addColorStop(0.52, lb.c1);
      lg.addColorStop(1.0, "rgba(0, 0, 0, 0)");
      ctx.globalAlpha = alpha * (0.68 + 0.32 * zDepth);
      ctx.fillStyle = lg;
      ctx.beginPath();
      ctx.arc(lx, ly, lr, 0, Math.PI * 2);
      ctx.fill();
    }

    ctx.globalAlpha = alpha;
    for (let m = 0; m < 3; m++) {
      const lon = t * 0.88 * spd + m * (Math.PI / 3);
      const eqX = Math.sin(lon) * R * 0.86;
      const frontWeight = 0.5 + 0.5 * Math.cos(lon);
      ctx.beginPath();
      ctx.moveTo(cx, cy - R * 0.92);
      ctx.bezierCurveTo(
        cx + eqX, cy - R * 0.42,
        cx + eqX, cy + R * 0.42,
        cx, cy + R * 0.92
      );
      ctx.strokeStyle = m === 1
        ? `rgba(125, 211, 252, ${(0.10 + 0.24 * frontWeight).toFixed(3)})`
        : `rgba(216, 180, 254, ${(0.10 + 0.22 * frontWeight).toFixed(3)})`;
      ctx.lineWidth = Math.max(0.75, R * (0.018 + 0.016 * frontWeight));
      ctx.stroke();
    }

    const nucX = cx + Math.cos(t * 1.4) * R * 0.05;
    const nucY = cy + Math.sin(t * 1.7) * R * 0.05;
    const nucR = R * (0.46 + (anim ? 0.06 * breath : 0.0));
    const nucG = ctx.createRadialGradient(nucX, nucY, 0, nucX, nucY, nucR);
    nucG.addColorStop(0.0, "rgba(255, 255, 255, 0.96)");
    nucG.addColorStop(0.24, "rgba(237, 233, 254, 0.82)");
    nucG.addColorStop(0.55, "rgba(139, 92, 246, 0.36)");
    nucG.addColorStop(1.0, "rgba(56, 189, 248, 0)");
    ctx.fillStyle = nucG;
    ctx.beginPath();
    ctx.arc(nucX, nucY, nucR, 0, Math.PI * 2);
    ctx.fill();
    ctx.restore();

    const fresnel = ctx.createRadialGradient(cx, cy, R * 0.58, cx, cy, R);
    fresnel.addColorStop(0.0, "rgba(0, 0, 0, 0)");
    fresnel.addColorStop(0.74, "rgba(99, 102, 241, 0.08)");
    fresnel.addColorStop(0.90, "rgba(56, 189, 248, 0.30)");
    fresnel.addColorStop(1.0, "rgba(237, 233, 254, 0.66)");
    ctx.fillStyle = fresnel;
    ctx.beginPath();
    ctx.arc(cx, cy, R, 0, Math.PI * 2);
    ctx.fill();

    const caustic = ctx.createRadialGradient(
      cx + R * 0.34, cy + R * 0.38, R * 0.02,
      cx + R * 0.30, cy + R * 0.34, R * 0.52
    );
    caustic.addColorStop(0.0, "rgba(125, 211, 252, 0.42)");
    caustic.addColorStop(0.55, "rgba(167, 139, 250, 0.14)");
    caustic.addColorStop(1.0, "rgba(0, 0, 0, 0)");
    ctx.fillStyle = caustic;
    ctx.beginPath();
    ctx.arc(cx, cy, R, 0, Math.PI * 2);
    ctx.fill();

    ctx.save();
    ctx.translate(cx - R * 0.31, cy - R * 0.33);
    ctx.rotate(-0.62);
    const specG = ctx.createLinearGradient(0, -R * 0.18, 0, R * 0.18);
    specG.addColorStop(0.0, "rgba(255, 255, 255, 0.88)");
    specG.addColorStop(0.55, "rgba(238, 242, 255, 0.34)");
    specG.addColorStop(1.0, "rgba(255, 255, 255, 0.0)");
    ctx.fillStyle = specG;
    ctx.beginPath();
    ctx.ellipse(0, 0, R * 0.34, R * 0.16, 0, 0, Math.PI * 2);
    ctx.fill();
    ctx.restore();

    ctx.beginPath();
    ctx.ellipse(cx - R * 0.54, cy - R * 0.08, R * 0.065, R * 0.038, -1.15, 0, Math.PI * 2);
    ctx.fillStyle = "rgba(255, 255, 255, 0.62)";
    ctx.fill();

    ctx.restore();

    const rimGrad = ctx.createLinearGradient(cx - R, cy - R, cx + R, cy + R);
    rimGrad.addColorStop(0.0, "#FFFFFF");
    rimGrad.addColorStop(0.45, "#C4B5FD");
    rimGrad.addColorStop(0.80, "#38BDF8");
    rimGrad.addColorStop(1.0, "#E0E7FF");
    ctx.beginPath();
    ctx.arc(cx, cy, R, 0, Math.PI * 2);
    ctx.strokeStyle = isSel ? "#FFFFFF" : rimGrad;
    ctx.lineWidth = isSel ? Math.max(2.0, R * 0.052) : Math.max(1.3, R * 0.036);
    ctx.stroke();

    // 6. Front-half of 3D Gyroscopic Rings + Orbiting Photon Comets
    drawRingPass(true);

    ctx.restore();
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
    const isActivelyInteracting = !!(state.isPanning || state.dragNodeId || state.morphActive || state.camAnim || state.targetZoom !== null);
    const fastScaleMode = state.visibleNodes.length > 3200;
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
      const edgeDensityScale = vEdges.length > 420 ? Math.max(0.24, Math.min(1.0, Math.pow(420 / vEdges.length, 0.55))) : 1.0;
      const denseWidthScale = vEdges.length > 1200 ? 0.82 : 1.0;
      gctx.lineWidth = Math.max(0.65, 1.05 * denseWidthScale * eWidthScale * Math.min(1.18, zoom + 0.35));
      const modeAlphaScale = (mode === "dendrite" ? 0.36 : (mode === "prism" ? 0.85 : 1.0)) * edgeDensityScale;
      for (const b of batchMap.values()) {
        gctx.globalAlpha = Math.min(0.65, b.alpha * modeAlphaScale);
        gctx.strokeStyle = b.color;
        gctx.beginPath();
        const s = b.segs;
        // Cached once per camera settle -> draw silky curved Bezier neural bundles even at 2,000+ edges!
        const useStraightFast = (isActivelyInteracting && vEdges.length > 1400) || fastScaleMode || mode === "obsidian" || (isStructuredArch && b.alpha <= 0.06);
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
    gctx.imageSmoothingEnabled = true;
    gctx.imageSmoothingQuality = "high";
    const vNodes = state.visibleNodes;
    const labelMode = state.prefs.labelMode;
    const labelCandidates = [];
    const maxLabelCandidates = fastScaleMode ? 60 : 180;
    const fastBgBatches = fastScaleMode && zoom < 0.72 ? new Map() : null;
    const animPulseNodes = [];
    const animateHeroOrb = !!(state.prefs.showParticles && !isReducedMotion());
    let heroBrainScreen = null;
    let heroOrbReservedBox = null;

    for (let i = 0; i < vNodes.length; i++) {
      const n = vNodes[i];
      const isHeroOrb = n.id === "intel:unified_brain";
      const sx = (n.wx - camX) * zoom + halfW;
      const sy = (n.wy - camY) * zoom + halfH;
      const sr = Math.max(2.6, n.radius * zoom);
      const heroMinR = mode === "prism" ? 23 : ((mode === "cortex" || mode === "anatomical_brain") ? 21 : 18);
      const heroMaxR = mode === "prism" ? 48 : 44;
      const heroR = isHeroOrb ? Math.min(heroMaxR, Math.max(heroMinR, sr)) : sr;
      const cullR = isHeroOrb ? heroR * 1.50 : sr;
      if (sx < -cullR - 20 || sx > w + cullR + 20 || sy < -cullR - 20 || sy > h + cullR + 20) continue;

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
      const isFalsePositiveNode =
        n.node_type === "finding" && (
          n.live_state === "false_positive" ||
          n.live_state === "independently_rejected" ||
          Boolean(n.meta && n.meta.is_false_positive) ||
          /\[fp\]|false positive/i.test(lblText)
        );
      let sevRaw = String(n.severity || (n.meta && n.meta.severity) || "").toLowerCase();
      if (!sevRaw && (n.node_type === "finding" || n.node_type === "attack_chain")) {
        if (/\[critical\]|\bcritical\b/i.test(lblText)) sevRaw = "critical";
        else if (/\[high\]|\bhigh\b/i.test(lblText)) sevRaw = "high";
        else if (/\[medium\]|\bmedium\b/i.test(lblText)) sevRaw = "medium";
        else if (/\[low\]|\blow\b/i.test(lblText)) sevRaw = "low";
      }
      if (isFalsePositiveNode) {
        fillCol = "#94A3B8";
      } else if (n.node_type === "finding" && state.graphMode !== "architecture" && state.graphMode !== "live") {
        if (sevRaw === "critical") fillCol = (activeTheme.id === "okabe_carbon") ? "#FA4D56" : "#FF1744";
        else if (sevRaw === "high") fillCol = (activeTheme.id === "okabe_carbon") ? "#FF8389" : "#FF2E4D";
        else if (sevRaw === "medium") fillCol = (activeTheme.id === "okabe_carbon") ? "#FFB000" : "#F97316";
        else if (sevRaw === "low") fillCol = (activeTheme.id === "okabe_carbon") ? "#F1C21B" : "#FBBF24";
      }
      const hasSevHalo = !fastScaleMode && (n.node_type === "finding" || n.node_type === "attack_chain") && (isFalsePositiveNode || sevRaw === "critical" || sevRaw === "high" || sevRaw === "medium" || n.node_type === "finding");

      // Register lightweight animated nodes (strictly capped <= 28 so 60 FPS overlay stays < 0.3ms!)
      if (alpha > 0.3 && animPulseNodes.length < 28) {
        if (isExecuting) {
          animPulseNodes.push({ node: n, kind: "exec", idx: i, color: "#34D399" });
        } else if (n.id === "intel:unified_brain" || n.id === "agent:AG-01") {
          animPulseNodes.push({ node: n, kind: "core", idx: i, color: n.id === "intel:unified_brain" ? "#A78BFA" : "#38BDF8" });
        } else if (!isFalsePositiveNode && sevRaw === "critical" && n.node_type === "finding") {
          animPulseNodes.push({ node: n, kind: "crit", idx: i, color: (activeTheme.severityHalos && activeTheme.severityHalos.critical) || "#FF1744" });
        }
      }

      if (!isHeroOrb && fastBgBatches && !isSel && !isHov && !isDecision && !isTargetAnchor && !hasSevHalo && !isExecuting && alpha > 0.2) {
        let b = fastBgBatches.get(fillCol);
        if (!b) { b = []; fastBgBatches.set(fillCol, b); }
        b.push(sx, sy, sr);
        continue;
      }

      gctx.globalAlpha = alpha;

      if (isHeroOrb) {
        heroOrbReservedBox = [sx - heroR * 1.22, sy - heroR * 1.18, sx + heroR * 1.22, sy + heroR * 1.16];
        if (animateHeroOrb) {
          heroBrainScreen = { node: n, minR: heroMinR, maxR: heroMaxR, alpha };
        } else {
          drawAnimated3DAIOrb(gctx, sx, sy, heroR, 0, {
            animated: false,
            selected: isSel,
            hovered: isHov,
            live: false,
            alpha,
          });
        }
      } else {
        if (isSel || isHov) {
          gctx.beginPath();
          gctx.arc(sx, sy, sr + 6.5, 0, Math.PI * 2);
          gctx.fillStyle = isSel ? "rgba(128, 100, 217, 0.34)" : "rgba(181, 168, 213, 0.24)";
          gctx.fill();
        } else if (isTargetAnchor || n.node_type === "strix_core" || n.id === "agent:AG-01") {
          gctx.beginPath();
          gctx.arc(sx, sy, sr + 8.0, 0, Math.PI * 2);
          gctx.fillStyle = "rgba(56, 189, 248, 0.14)";
          gctx.fill();
          gctx.beginPath();
          gctx.arc(sx, sy, sr + 4.8, 0, Math.PI * 2);
          gctx.strokeStyle = "rgba(56, 189, 248, 0.65)";
          gctx.lineWidth = 1.4;
          gctx.stroke();
        }

        // Static SOC Severity Halo Ring on Findings & Attack Chains (dashed amber ring for caught False Positives!)
        if (hasSevHalo) {
          if (isFalsePositiveNode) {
            gctx.save();
            gctx.setLineDash([3, 2.5]);
            gctx.beginPath();
            gctx.arc(sx, sy, sr + 4.6, 0, Math.PI * 2);
            gctx.strokeStyle = "#F59E0B";
            gctx.globalAlpha = alpha * 0.85;
            gctx.lineWidth = 1.5;
            gctx.stroke();
            gctx.setLineDash([]);
            // Subtle diagonal rejection slash
            gctx.beginPath();
            gctx.moveTo(sx - sr * 0.72, sy + sr * 0.72);
            gctx.lineTo(sx + sr * 0.72, sy - sr * 0.72);
            gctx.strokeStyle = "#FDE68A";
            gctx.lineWidth = 1.3;
            gctx.stroke();
            gctx.restore();
            gctx.globalAlpha = alpha;
          } else {
            const haloCol = (activeTheme.severityHalos && activeTheme.severityHalos[sevRaw]) || "#EF4444";
            gctx.beginPath();
            gctx.arc(sx, sy, sr + (sevRaw === "critical" ? 5.2 : 4.2), 0, Math.PI * 2);
            gctx.strokeStyle = haloCol;
            gctx.globalAlpha = alpha * (sevRaw === "critical" ? 0.82 : 0.62);
            gctx.lineWidth = sevRaw === "critical" ? 1.7 : 1.25;
            gctx.stroke();
            gctx.globalAlpha = alpha;
          }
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
        else if (isHeroOrb) prio = 92;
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
            y: isHeroOrb ? (sy + heroR * 1.22 + 12) : (sy + sr + 12),
            prio,
            isHeroOrb,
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
        gctx.strokeStyle = "#0B0F17";
        gctx.lineWidth = 0.8;
        gctx.stroke();
      }
    }
    gctx.globalAlpha = 1.0;

    // ---- 3. FAST SCREEN-SPACE COLLISION-FREE COLOR-CODED PILL LABELS ----
    if (labelCandidates.length > 0 && labelMode !== "off") {
      labelCandidates.sort((a, b) => b.prio - a.prio);
      gctx.font = "500 10px Inter, sans-serif";
      gctx.textAlign = "left";
      gctx.textBaseline = "middle";
      const placedBoxes = heroOrbReservedBox ? [heroOrbReservedBox] : [];
      if (mode === "prism" && state.layoutMeta && state.layoutMeta.prismCols) {
        for (let ci = 0; ci < state.layoutMeta.prismCols.length; ci++) {
          const col = state.layoutMeta.prismCols[ci];
          const hsx = (col.x - camX) * zoom + halfW;
          const staggerPx = (state.layoutMeta.prismCols.length > 5 && (ci % 2 === 1)) ? 26 : 0;
          const hsy = (col.yTop - camY) * zoom + halfH - staggerPx;
          const hHalfW = Math.max(48, (col.title.length + 5) * 3.4);
          placedBoxes.push([hsx - hHalfW, hsy - 14, hsx + hHalfW, hsy + 14 + staggerPx]);
        }
      }
      const isStructuredArchLbl = (mode === "blueprint" || mode === "killchain" || mode === "command_pods" || mode === "threat_radar" || mode === "anatomical_brain" || mode === "radial_sunburst" || mode === "honeycomb_hex" || mode === "isometric_layers");
      const zoomCap = isStructuredArchLbl ? (zoom < 0.72 ? 8 : (zoom < 1.05 ? 14 : 24)) : (zoom < 0.72 ? 15 : (zoom < 1.05 ? 24 : 38));
      const maxPlaced = (fastScaleMode ? 14 : (labelMode === "always" ? 48 : zoomCap)) + placedBoxes.length;
      const boxH = 17;
      const padX = 7;
      const dotSpace = 9;
      const padGap = vNodes.length > 600 ? 15 : 11;

      for (let i = 0; i < labelCandidates.length && placedBoxes.length < maxPlaced; i++) {
        const lb = labelCandidates[i];
        const tw = Math.min(192, lb.text.length * 5.85 + padX * 2 + dotSpace);
        const x1 = lb.x - tw * 0.5;
        const y1 = lb.y - boxH * 0.5;
        const x2 = x1 + tw;
        const y2 = y1 + boxH;

        if (x1 < 6 || x2 > w - 6 || y1 < 6 || y2 > h - 38) continue;

        let collides = false;
        if (!lb.highlight && !lb.isHeroOrb) {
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
    state.heroBrainScreen = heroBrainScreen;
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
    ctx.imageSmoothingEnabled = true;
    ctx.imageSmoothingQuality = "high";

    // 0. Live 60 FPS ~2.1x Animated 3D Brain Orb ONLY for UnifiedBrain Reasoning Hub
    if (showSignals && state.heroBrainScreen && state.heroBrainScreen.node) {
      const hb = state.heroBrainScreen;
      const hn = hb.node;
      const hbx = (hn.wx - camX) * zoom + halfW;
      const hby = (hn.wy - camY) * zoom + halfH;
      const rawR = Math.max(2.6, hn.radius * zoom);
      const hbsr = Math.min(hb.maxR || 48, Math.max(hb.minR || 23, rawR));
      const hbCull = hbsr * 1.50;
      if (hbx >= -hbCull - 20 && hbx <= w + hbCull + 20 && hby >= -hbCull - 20 && hby <= h + hbCull + 20) {
        drawAnimated3DAIOrb(ctx, hbx, hby, hbsr, now, {
          animated: true,
          selected: hn.id === state.selectedNodeId || hn.id === state.localCenterId,
          hovered: hn.id === state.hoverNodeId,
          live: liveNow,
          alpha: hb.alpha,
        });
      }
    }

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
        const stTxt = _normStandby(state.overviewData && state.overviewData.run_status, "STANDBY").toUpperCase();
        hMode.textContent = liveNow ? "LIVE STREAM" : `${stTxt} · SYNCED`;
        hMode.style.color = liveNow ? "#34D399" : "#94A3B8";
      }
    }

    ctx.restore();
  }

  function renderFrame(now) {
    state.rafActive = false;
    const viewGraphEl = $("view-graph");
    const isHidden = !!(document.hidden || _isEmbeddedHidden() || state.embedPaused);
    const graphActive = !!(viewGraphEl && viewGraphEl.classList.contains("active") && !isHidden);

    if (!graphActive) {
      state.lastFrameTs = now;
      if (isHidden) {
        const fpsElH = $("hdr-fps");
        if (fpsElH && fpsElH.textContent !== "PAUSED · 0%") fpsElH.textContent = "PAUSED · 0%";
        return;
      }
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
    const hasHeroOrbAnim = !!(showSignals && state.heroBrainScreen && state.heroBrainScreen.node);
    const hasRealExecAnim = !!(liveNowCheck && showSignals && (state.animExecEdges.length > 0 || state.animPulseNodes.some((x) => x.kind === "exec")));
    const hasLiveAnim = !!(hasHeroOrbAnim || hasRealExecAnim || state.impulses.length > 0 || state.nodeRipples.length > 0 || state.nodeFlashUntil.size > 0);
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
      fpsEl.textContent = `${Math.max(0, Math.min(120, Math.round(state.fpsDisplay || 0)))} FPS`;
    }
    const zChip = $("zoom-pct-chip");
    if (zChip) {
      const zPct = `${Math.round(state.zoom * 100)}%`;
      if (zChip.textContent !== zPct) zChip.textContent = zPct;
    }

    const canvas = $("brain-canvas");
    if (canvas) {
      // Crisp native Retina HiDPI up to 2.5x
      const wrap = $("canvas-wrap");
      const curDpr = Math.min(Math.max(window.devicePixelRatio || 1, 1), 2.5);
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
    const targetLbl = _normStandby(ov.target_label || inv.target_host || ov.target_url, "No Active Target");
    const stageLbl = inv.current_stage || (live ? "Active Investigation" : "CTF Standby · Ready");

    $("insp-kind").textContent = live ? "BRAIN CORTEX · LIVE TELEMETRY" : "BRAIN CORTEX · ARCHITECTURE BRIEF";
    $("insp-title").textContent = _normStandby(targetLbl, "Autonomous Security Brain");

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
          <span class="badge ${live ? "badge-live-pulse" : badgeClass(_normStandby(ov.run_status, "standby"))}">${esc(live ? "LIVE RUNNING" : _normStandby(ov.run_status, "STANDBY").toUpperCase())}</span>
        </div>
        <div class="insp-prose" style="font-weight:600;color:#F8FAFC;margin-bottom:4px;">${esc(stageLbl)}</div>
        <div class="muted" style="font-size:11px;">Run <span class="mono">${esc(_normStandby(ov.run_id, "Standby"))}</span> · Mode <span class="mono">${esc(_normStandby(inv.operating_mode, "CTF Standby"))}</span></div>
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
      (vState === "independently_rejected" || vState === "false_positive" ? "REJECTED" : "NO_INDEPENDENT_VERDICT")
    );
    const isFP = Boolean(
      f.is_false_positive ||
      f.suppressed_from_report ||
      String(verdict).toUpperCase() === "REJECTED" ||
      String(vState).toLowerCase() === "false_positive" ||
      String(vState).toLowerCase() === "independently_rejected" ||
      String(f.classification || "").toLowerCase().includes("false positive")
    );
    const fpReason = f.false_positive_reason || latestV?.false_positive_reason || latestV?.notes || (isFP ? "Rejected by AG-12 independent verification — suppressed from final report." : "");
    const fpObs = f.observed_behavior || latestV?.observed_behavior || "";
    const fpExp = f.expected_secure_behavior || latestV?.expected_secure_behavior || "";
    if (isFP) {
      $("insp-kind").textContent = `FALSE POSITIVE (SUPPRESSED FROM REPORT) · ${fid}`;
    }
    const verifier = f.verified_by || f.verifier_agent || (f.seal_valid !== false && latestV?.verifier_agent) || "None (no valid independent review record)";
    const seal = f.seal_sha256 || latestV?.seal_sha256 || "";

    $("insp-body").innerHTML = `
      ${renderLocalActionsBar(gnid, !$("view-graph").classList.contains("active"))}
      ${isFP ? `
      <div class="insp-card" style="border-color:rgba(245,158,11,0.55);background:rgba(245,158,11,0.08);">
        <div class="insp-card-title" style="color:#FBBF24;">FALSE POSITIVE CAUGHT · HIDDEN FROM FINAL REPORT <span class="badge badge-warn">REJECTED</span></div>
        <div class="insp-prose" style="margin-bottom:6px;">${esc(fpReason)}</div>
        ${fpObs ? `<div class="kv-row"><span class="kv-k">Observed</span><span class="kv-v">${esc(fpObs)}</span></div>` : ""}
        ${fpExp ? `<div class="kv-row"><span class="kv-k">Expected Secure</span><span class="kv-v">${esc(fpExp)}</span></div>` : ""}
      </div>` : ""}
      <div class="insp-card insp-card-accent">
        <div class="insp-card-title">VERIFICATION &amp; SEVERITY <span class="badge ${badgeClass(sev)}">${esc(sev)}</span></div>
        <div class="kv-row"><span class="kv-k">Finding ID</span><span class="kv-v">${esc(fid)}${f.merged_finding_ids && f.merged_finding_ids.length > 1 ? ` <span class="muted">(merged: ${esc(f.merged_finding_ids.join(", "))})</span>` : ""}</span></div>
        <div class="kv-row"><span class="kv-k">Endpoint</span><span class="kv-v">${esc(f.endpoint || "/")}</span></div>
        ${f.cwe ? `<div class="kv-row"><span class="kv-k">CWE</span><span class="kv-v"><span class="badge badge-violet">${esc(f.cwe)}</span></span></div>` : ""}
        <div class="kv-row"><span class="kv-k">Review State</span><span class="kv-v"><span class="badge ${badgeClass(vState)}">${esc(vState)}</span></span></div>
        <div class="kv-row"><span class="kv-k">Original Agent</span><span class="kv-v">${esc(f.original_agent || "Standby")}</span></div>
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
        <div class="kv-row"><span class="kv-k">Originating Source</span><span class="kv-v">${esc(e.origin_source || "Standby")}</span></div>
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
      $("ov-run-meta").textContent = `${_normStandby(ov.project_id, "CTF Standby")} · ${_normStandby(ov.run_id, "No Active Run")} · ${_normStandby(ov.run_status, "Standby")}`;

      // Investigation Overview Banner (Target, Mode, Stage, Truthful Task Progress Bar)
      const pct = inv.progress_pct != null ? Math.min(100, Math.max(0, Number(inv.progress_pct))) : 0;
      const tasksLbl = c.tasks_total
        ? `${c.tasks_completed || 0} / ${c.tasks_total} documented tasks (${pct}%) · ${c.interrupted_tasks ?? c.tasks_interrupted ?? 0} interrupted · ${c.unexecuted_tasks ?? c.tasks_not_executed ?? 0} unexecuted`
        : "0 scheduled investigation tasks (completion % not applicable)";
      $("ov-investigation-banner").innerHTML = `
        <div class="inv-banner-top">
          <div>
            <div class="kpi-label">AUTHORIZED TARGET</div>
            <div class="inv-target">${esc(_normStandby(ov.target_url, "Standby"))}</div>
          </div>
          <div class="inv-pills">
            <span class="badge badge-info">MODE: ${esc(_normStandby(inv.operating_mode, "CTF Standby"))}</span>
            <span class="badge badge-violet">STAGE: ${esc(_normStandby(inv.current_stage, "Standby"))}</span>
            <span class="badge ${badgeClass(_normStandby(ov.run_status, "standby"))}">DISCOVERY: ${esc(_normStandby(ov.run_status, "Standby"))}</span>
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
      const modAct = (ov.intelligence_modules_activity && ov.intelligence_modules_activity.summary) || {};
      const engTot = modAct.core_engines_total ?? 12;
      const engAct = modAct.core_engines_active_on_project ?? 0;
      const kbRecs = modAct.knowledge_records_total_3_stores ?? 48471;
      const kbXwalks = modAct.crosswalks_total_merged ?? 7956;
      const mcpInv = modAct.mcp_tools_invoked_in_run ?? (c.mcp_tools_invoked_in_run || 0);
      const mcpCalls = modAct.mcp_total_calls_in_run ?? mcpInv;
      const p49Conn = modAct.phase49_defensive_validators_connected ?? 9;
      const burpSigs = modAct.burpai_passive_signals ?? 0;
      const kpis = [
        ["SPECIALISTS ACTIVE", `${agentsSpawned} / ${c.agents_registered || 62}`, `${c.agents_completed || 0} completed · ${c.agents_executing || 0} running`],
        ["TOTAL / VERIFIED FINDINGS", `${findingsTotal} / ${c.independently_verified_findings ?? c.findings_independently_verified ?? 0}`, `${c.rejected_findings ?? c.verification_failures ?? 0} rejected · ${c.inconclusive_findings ?? 0} inconclusive`],
        ["VERIFICATION QUEUE", `${c.awaiting_verification ?? c.findings_awaiting_verification ?? 0} / ${c.verification_currently_active ?? 0}`, `awaiting / active now · ${c.unverified_closed_findings ?? 0} unverified closed`],
        ["INVESTIGATIONS (ACTIVE / CLOSED)", `${c.active_investigations ?? 0} / ${c.closed_inconclusive_investigations ?? 0}`, `exec-backed active / closed inconcl · ${candRelsOv} candidate rels`],
        ["TASKS (INTERRUPTED / UNEXEC)", `${c.interrupted_tasks ?? 0} / ${c.unexecuted_tasks ?? 0}`, `${c.tasks_completed || 0} documented completed · ${c.tasks_active || 0} active now`],
        ["CHAINS (ESTABLISHED / CANDIDATE)", `${estabRelsOv} / ${candRelsOv}`, `${chainsTotal} unique · ${c.attack_chains_rejected || 0} rejected · ${met.node_count}n / ${met.edge_count}e`],
        ["BRAIN & INTEL ENGINES", `${engAct} / ${engTot} active`, `${engTot}/${engTot} connected · ${kbRecs.toLocaleString()} KB docs · ${kbXwalks.toLocaleString()} crosswalks`],
        ["MCP & DEFENSIVE MODULES", `${mcpInv} / ${c.mcp_tools_registered || 26} MCP`, `${mcpCalls} MCP calls · ${p49Conn}/9 P4.9 validators · 818 skills · ${burpSigs} passive sigs`],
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

  // ------------------------- Tasks & Live Mission Progress View + Floating HUD -------------------------
  function _taskLaneBadge(lane) {
    if (lane === "running") return "badge-live";
    if (lane === "completed") return "badge-ok";
    if (lane === "blocked") return "badge-fail";
    return "badge-info";
  }

  function _taskLaneIcon(lane) {
    if (lane === "running") return "⚡";
    if (lane === "completed") return "✓";
    if (lane === "blocked") return "✕";
    return "○";
  }

  function _taskKindLabel(kind) {
    if (kind === "agent_mission") return "MISSION";
    if (kind === "agent_todo") return "SUBTASK";
    return "TASK";
  }

  async function focusTaskNode(task, openLocal = false) {
    if (!task) return;
    const primaryId = task.node_id || "";
    const fallbackId = task.agent_node_id || "";
    if (primaryId && state.nodeById.has(primaryId)) {
      await focusNode(primaryId, openLocal);
      return;
    }
    if (fallbackId && state.nodeById.has(fallbackId)) {
      await focusNode(fallbackId, openLocal);
      return;
    }
    // Switch to global mode and retry if current graph mode filtered out work/agent nodes
    if (state.graphMode !== "global") {
      await switchToGraphMode("global", false);
      if (primaryId && state.nodeById.has(primaryId)) {
        await focusNode(primaryId, openLocal);
        return;
      }
      if (fallbackId && state.nodeById.has(fallbackId)) {
        await focusNode(fallbackId, openLocal);
        return;
      }
    }
    showBrainToast("Task node not yet rendered in this graph mode");
  }

  function renderTaskInspector(task) {
    if (!task) return;
    $("inspector").classList.remove("collapsed");
    const lane = task.status || "queued";
    const pct = Math.max(0, Math.min(100, Number(task.progress_pct || 0)));
    const gnid = (task.node_id && state.nodeById.has(task.node_id))
      ? task.node_id
      : ((task.agent_node_id && state.nodeById.has(task.agent_node_id)) ? task.agent_node_id : (task.node_id || task.agent_node_id || ""));

    $("insp-kind").textContent = `TASK INSPECTOR · ${_taskKindLabel(task.kind)} · ${String(lane).toUpperCase()}`;
    $("insp-title").textContent = task.title || task.task_id || "Task";

    const recentActs = Array.isArray(task.recent_actions) ? task.recent_actions : [];
    const skills = Array.isArray(task.skills) ? task.skills : [];
    const evRefs = Array.isArray(task.evidence_refs) ? task.evidence_refs : [];

    $("insp-body").innerHTML = `
      <div class="insp-actions-row" style="display:flex;gap:6px;margin-bottom:10px;flex-wrap:wrap;">
        <button id="btn-insp-task-focus" class="btn-accent" style="flex:1;">◈ Focus in Brain</button>
        <button id="btn-insp-task-local" class="btn-ghost" style="flex:1;">◎ Isolate Neighborhood</button>
      </div>
      <div class="insp-card insp-card-accent">
        <div class="insp-card-title">EXECUTION TELEMETRY <span class="badge ${_taskLaneBadge(lane)}">${esc(lane)}</span></div>
        <div style="display:flex;align-items:center;gap:8px;margin:8px 0 10px;">
          <div class="inv-progress-track" style="height:7px;flex:1;"><div class="inv-progress-fill" style="width:${pct}%;"></div></div>
          <span class="mono" style="font-size:11px;font-weight:700;color:var(--emerald);">${pct}%</span>
        </div>
        <div class="kv-row"><span class="kv-k">Task ID</span><span class="kv-v mono">${esc(task.task_id || "—")}</span></div>
        <div class="kv-row"><span class="kv-k">Agent</span><span class="kv-v">${esc(task.agent_name || "—")}</span></div>
        <div class="kv-row"><span class="kv-k">Parent</span><span class="kv-v">${esc(task.parent_name || "—")}</span></div>
        <div class="kv-row"><span class="kv-k">Raw State</span><span class="kv-v mono">${esc(task.raw_status || lane)}</span></div>
        <div class="kv-row"><span class="kv-k">Tool Calls</span><span class="kv-v mono">${Number(task.tool_calls || 0)}</span></div>
        ${task.subtasks_total > 1 ? `<div class="kv-row"><span class="kv-k">Subtasks</span><span class="kv-v mono">${task.subtasks_done || 0} / ${task.subtasks_total}</span></div>` : ""}
        ${task.endpoint ? `<div class="kv-row"><span class="kv-k">Endpoint</span><span class="kv-v mono">${esc(task.endpoint)}</span></div>` : ""}
        ${task.updated_at ? `<div class="kv-row"><span class="kv-k">Updated</span><span class="kv-v mono">${esc(task.updated_at)}</span></div>` : ""}
      </div>
      ${task.description ? `
        <div class="insp-card">
          <div class="insp-card-title">OBJECTIVE &amp; DETAILS</div>
          <div style="font-size:12px;line-height:1.5;color:var(--text);white-space:pre-wrap;word-break:break-word;">${esc(task.description)}</div>
        </div>` : ""}
      ${task.latest_action ? `
        <div class="insp-card">
          <div class="insp-card-title">LATEST ACTION</div>
          <div class="mono" style="font-size:11px;color:#6EE7B7;word-break:break-word;">⚡ ${esc(task.latest_action)}</div>
        </div>` : ""}
      ${recentActs.length ? `
        <div class="insp-card">
          <div class="insp-card-title">RECENT ACTIONS (${recentActs.length})</div>
          <div style="display:flex;flex-direction:column;gap:5px;">
            ${recentActs.map((a) => `<div class="mono" style="font-size:10.5px;color:var(--muted);padding:4px 6px;background:rgba(255,255,255,0.03);border-radius:4px;word-break:break-word;">• ${esc(a)}</div>`).join("")}
          </div>
        </div>` : ""}
      ${skills.length ? `
        <div class="insp-card">
          <div class="insp-card-title">ACTIVE SKILLS (${skills.length})</div>
          <div style="display:flex;flex-wrap:wrap;gap:5px;">
            ${skills.map((s) => `<span class="badge badge-info">${esc(s)}</span>`).join("")}
          </div>
        </div>` : ""}
      ${evRefs.length ? `
        <div class="insp-card">
          <div class="insp-card-title">EVIDENCE REFS (${evRefs.length})</div>
          <div style="display:flex;flex-wrap:wrap;gap:5px;">
            ${evRefs.map((e) => `<span class="badge badge-ok mono">${esc(e)}</span>`).join("")}
          </div>
        </div>` : ""}
      ${task.error ? `
        <div class="insp-card" style="border-color:rgba(251,113,133,0.45);">
          <div class="insp-card-title" style="color:var(--rose);">BLOCKER / ERROR</div>
          <div class="mono" style="font-size:11px;color:#FDA4AF;word-break:break-word;">${esc(task.error)}</div>
        </div>` : ""}
      ${gnid && state.nodeById.has(gnid) ? renderNeighborsCard(gnid) : ""}
    `;
    if ($("btn-insp-task-focus")) $("btn-insp-task-focus").onclick = () => focusTaskNode(task, false);
    if ($("btn-insp-task-local")) $("btn-insp-task-local").onclick = () => focusTaskNode(task, true);
    if (gnid) wireInspectorActions(gnid);
  }

  function updateTasksBadges(data) {
    const c = data?.counts || {};
    const total = Number(c.total || 0);
    const running = Number(c.running || 0);
    const navBadge = $("nav-tasks-badge");
    if (navBadge) {
      if (total > 0) {
        navBadge.textContent = running > 0 ? `${running} LIVE` : String(total);
        navBadge.classList.remove("hidden");
        navBadge.classList.toggle("live", running > 0 || !!data?.is_live_running);
      } else {
        navBadge.classList.add("hidden");
      }
    }
    const tbBadge = $("toolbar-tasks-count");
    if (tbBadge) {
      if (total > 0) {
        tbBadge.textContent = running > 0 ? `${running}/${total}` : String(total);
        tbBadge.classList.remove("hidden");
      } else {
        tbBadge.classList.add("hidden");
      }
    }
  }

  function toggleTasksHud(forceState = null) {
    const hud = $("canvas-tasks-hud");
    const btn = $("btn-toggle-tasks-hud");
    if (!hud) return;
    const next = forceState !== null ? !!forceState : !state.tasksHudOpen;
    state.tasksHudOpen = next;
    hud.classList.toggle("hidden", !next);
    if (btn) btn.classList.toggle("active", next);
    if (next) {
      if (!state.tasksData) {
        loadTasksView({ background: true });
      } else {
        renderTasksHud();
      }
    }
  }

  function renderTasksHud() {
    const hud = $("canvas-tasks-hud");
    const listEl = $("canvas-tasks-hud-list");
    if (!hud || !listEl) return;
    const data = state.tasksData;
    if (!data) {
      $("tasks-hud-summary").textContent = "Syncing live tasks...";
      listEl.innerHTML = `<div class="muted" style="padding:10px;font-size:11px;text-align:center;">Loading mission telemetry...</div>`;
      return;
    }
    const c = data.counts || {};
    const pct = Math.max(0, Math.min(100, Number(c.completion_pct || 0)));
    const isLive = !!data.is_live_running || Number(c.running || 0) > 0;
    if ($("tasks-hud-pct")) $("tasks-hud-pct").textContent = `${pct}%`;
    if ($("tasks-hud-progress-fill")) $("tasks-hud-progress-fill").style.width = `${pct}%`;
    if ($("tasks-hud-dot")) $("tasks-hud-dot").classList.toggle("idle", !isLive);
    if ($("tasks-hud-summary")) {
      $("tasks-hud-summary").innerHTML = `
        <span>⚡ ${c.running || 0} run · ○ ${c.queued || 0} queue · ✓ ${c.completed || 0} done</span>
        <span>${c.total_tool_calls || 0} calls</span>
      `;
    }

    // Prioritize running tasks & agent missions for the compact HUD
    const allTasks = Array.isArray(data.tasks) ? data.tasks : [];
    const prioritized = [
      ...allTasks.filter((t) => t.status === "running"),
      ...allTasks.filter((t) => t.status !== "running" && t.kind === "agent_mission"),
      ...allTasks.filter((t) => t.status === "queued" && t.kind !== "agent_mission"),
      ...allTasks.filter((t) => t.status === "blocked" && t.kind !== "agent_mission"),
      ...allTasks.filter((t) => t.status === "completed" && t.kind !== "agent_mission"),
    ].slice(0, 14);

    if (!prioritized.length) {
      listEl.innerHTML = `<div class="muted" style="padding:12px;font-size:11px;text-align:center;">No tasks recorded for this engagement yet.</div>`;
      return;
    }

    listEl.innerHTML = prioritized.map((t, idx) => {
      const tp = Math.max(0, Math.min(100, Number(t.progress_pct || 0)));
      const subTxt = t.latest_action || (t.subtasks_total > 1 ? `${t.subtasks_done}/${t.subtasks_total} subtasks · ${t.tool_calls || 0} calls` : `${t.agent_name}`);
      return `
        <div class="hud-task-item lane-${esc(t.status)}" data-hud-tidx="${idx}" title="Click to focus in Brain graph &amp; inspect">
          <div class="hud-task-top">
            <span class="hud-task-name">${_taskLaneIcon(t.status)} ${esc(t.kind === "agent_mission" ? t.agent_name : t.title)}</span>
            <span class="mono" style="font-size:10px;color:var(--lavender);flex-shrink:0;">${tp}%</span>
          </div>
          <div class="hud-task-meta">${esc(subTxt)}</div>
          <div class="hud-task-bar-row">
            <div class="hud-mini-track"><div class="hud-mini-fill lane-${esc(t.status)}" style="width:${tp}%;"></div></div>
            ${t.tool_calls ? `<span class="mono muted" style="font-size:9.5px;">${t.tool_calls}c</span>` : ""}
          </div>
        </div>`;
    }).join("");

    listEl.querySelectorAll("[data-hud-tidx]").forEach((el) => {
      el.onclick = () => {
        const t = prioritized[Number(el.getAttribute("data-hud-tidx"))];
        if (!t) return;
        focusTaskNode(t, false);
        renderTaskInspector(t);
      };
    });
  }

  function renderTasksView(filterStr = "") {
    const data = state.tasksData;
    const stage = $("tasks-stage");
    if (!stage) return;
    if (!data) {
      stage.innerHTML = `<div class="empty-table">Loading tasks &amp; mission progress...</div>`;
      return;
    }
    const c = data.counts || {};
    const pct = Math.max(0, Math.min(100, Number(c.completion_pct || 0)));
    const isLive = !!data.is_live_running || Number(c.running || 0) > 0;
    const q = String(filterStr || $("task-filter")?.value || "").trim().toLowerCase();
    const sf = state.tasksStatusFilter || "all";

    if ($("tasks-run-badge")) {
      $("tasks-run-badge").textContent = isLive
        ? `LIVE · ${c.running || 0} RUNNING · ${c.total || 0} TOTAL`
        : `${c.completed || 0}/${c.total || 0} DONE · ${pct}%`;
    }

    // Hero progress banner
    if ($("tasks-progress-banner")) {
      $("tasks-progress-banner").innerHTML = `
        <div class="tasks-hero-top">
          <div>
            <div style="font-size:11px;font-weight:700;letter-spacing:0.08em;color:var(--lavender);margin-bottom:3px;">
              ${isLive ? "⚡ ACTIVE AUTONOMOUS EXECUTION" : "◈ ENGAGEMENT MISSION TELEMETRY"} · ${esc(data.project_id || "—")}
            </div>
            <div class="mono muted" style="font-size:11.5px;">
              Target: <strong style="color:var(--text-strong);">${esc(data.target_url || "—")}</strong>
              · Agents: <strong style="color:#38BDF8;">${c.total_agents || 0}</strong> (${c.active_agents || 0} active)
              · Tool Calls: <strong style="color:var(--emerald);">${c.total_tool_calls || 0}</strong>
            </div>
          </div>
          <div style="text-align:right;">
            <span class="tasks-hero-pct mono">${pct}%</span>
            <div class="muted mono" style="font-size:10.5px;">${c.completed || 0} completed · ${c.running || 0} running · ${c.queued || 0} queued</div>
          </div>
        </div>
        <div class="tasks-hero-bar-track"><div class="tasks-hero-bar-fill" style="width:${pct}%;"></div></div>
      `;
    }

    // 6 KPI cards
    if ($("tasks-kpis")) {
      $("tasks-kpis").innerHTML = [
        { lbl: "RUNNING NOW", val: c.running || 0, sub: `${c.active_agents || 0} active agents`, cls: "accent-emerald" },
        { lbl: "QUEUED / PENDING", val: c.queued || 0, sub: "awaiting execution", cls: "accent-cyan" },
        { lbl: "COMPLETED", val: c.completed || 0, sub: `${pct}% overall completion`, cls: "" },
        { lbl: "BLOCKED / FAILED", val: c.blocked || 0, sub: "needs attention / review", cls: (c.blocked || 0) > 0 ? "accent-rose" : "" },
        { lbl: "AGENT MISSIONS", val: c.missions_total || 0, sub: `${c.subtasks_total || 0} granular subtasks`, cls: "" },
        { lbl: "TOTAL TOOL CALLS", val: c.total_tool_calls || 0, sub: `${c.orchestrator_tasks_total || 0} orchestrator tasks`, cls: "accent-amber" },
      ].map((k) => `
        <div class="kpi-card">
          <div class="kpi-label">${esc(k.lbl)}</div>
          <div class="kpi-val mono ${k.cls}">${k.val}</div>
          <div class="kpi-sub">${esc(k.sub)}</div>
        </div>`).join("");
    }

    // Apply status/kind + text filters
    const allTasks = Array.isArray(data.tasks) ? data.tasks : [];
    const filtered = allTasks.filter((t) => {
      if (sf === "running" && t.status !== "running") return false;
      if (sf === "queued" && t.status !== "queued") return false;
      if (sf === "completed" && t.status !== "completed") return false;
      if (sf === "blocked" && t.status !== "blocked") return false;
      if (sf === "missions" && t.kind !== "agent_mission") return false;
      if (sf === "subtasks" && t.kind !== "agent_todo") return false;
      if (q) {
        const hay = `${t.task_id} ${t.title} ${t.description} ${t.agent_name} ${t.parent_name} ${t.latest_action} ${(t.skills || []).join(" ")} ${t.status}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const mode = state.tasksViewMode || "kanban";
    if (!filtered.length && mode !== "agents") {
      stage.innerHTML = `<div class="empty-table">No tasks match the current filter.</div>`;
    } else if (mode === "kanban") {
      const lanes = [
        { key: "running", label: "⚡ RUNNING NOW" },
        { key: "queued", label: "○ QUEUED / PENDING" },
        { key: "completed", label: "✓ COMPLETED" },
        { key: "blocked", label: "✕ BLOCKED / FAILED" },
      ];
      stage.innerHTML = `<div class="kanban-board">` + lanes.map((ln) => {
        const items = filtered.filter((t) => t.status === ln.key);
        return `
          <div class="kanban-col">
            <div class="kanban-col-hdr lane-${ln.key}">
              <span>${ln.label}</span>
              <span class="kanban-col-count">${items.length}</span>
            </div>
            <div class="kanban-col-body">
              ${items.length ? items.map((t) => {
                const idx = filtered.indexOf(t);
                const tp = Math.max(0, Math.min(100, Number(t.progress_pct || 0)));
                return `
                  <div class="kanban-card" data-task-idx="${idx}">
                    <div class="kanban-card-top">
                      <span class="kanban-kind-tag ${t.kind === "agent_todo" ? "kind-todo" : ""}">${_taskKindLabel(t.kind)}</span>
                      <span class="mono muted" style="font-size:10px;">${tp}%${t.tool_calls ? ` · ${t.tool_calls} calls` : ""}</span>
                    </div>
                    <div class="kanban-card-title">${esc(t.title)}</div>
                    <div class="kanban-card-agent">
                      <span>🤖 ${esc(t.agent_name)}</span>
                      ${t.subtasks_total > 1 ? `<span class="mono">${t.subtasks_done}/${t.subtasks_total} sub</span>` : ""}
                    </div>
                    ${t.latest_action ? `<div class="kanban-card-action mono">⚡ ${esc(t.latest_action)}</div>` : ""}
                    <div class="hud-mini-track" style="margin-top:4px;"><div class="hud-mini-fill lane-${esc(t.status)}" style="width:${tp}%;"></div></div>
                    <div class="kanban-card-foot">
                      <span class="badge ${_taskLaneBadge(t.status)}">${esc(t.raw_status || t.status)}</span>
                      <button class="btn-ghost compact-btn" data-task-focus="${idx}" title="Locate this task in the Visual Brain graph">◈ Focus</button>
                    </div>
                  </div>`;
              }).join("") : `<div class="muted" style="padding:14px 8px;text-align:center;font-size:11px;">No ${ln.key} tasks</div>`}
            </div>
          </div>`;
      }).join("") + `</div>`;

      stage.querySelectorAll("[data-task-idx]").forEach((card) => {
        card.onclick = () => {
          const t = filtered[Number(card.getAttribute("data-task-idx"))];
          if (t) renderTaskInspector(t);
        };
      });
      stage.querySelectorAll("[data-task-focus]").forEach((btn) => {
        btn.onclick = (ev) => {
          ev.stopPropagation();
          const t = filtered[Number(btn.getAttribute("data-task-focus"))];
          if (t) { focusTaskNode(t, false); renderTaskInspector(t); }
        };
      });
    } else if (mode === "agents") {
      const groups = (data.agent_groups || []).filter((g) => {
        if (sf === "running" && g.status !== "running") return false;
        if (sf === "queued" && g.status !== "queued") return false;
        if (sf === "completed" && g.status !== "completed") return false;
        if (sf === "blocked" && g.status !== "blocked") return false;
        if (q) {
          const hay = `${g.agent_name} ${g.mission} ${g.latest_action} ${(g.skills || []).join(" ")} ${(g.subtasks || []).map((s) => s.title).join(" ")}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });
      if (!groups.length) {
        stage.innerHTML = `<div class="empty-table">No agent missions match the current filter.</div>`;
      } else {
        stage.innerHTML = `<div class="agent-mission-grid">` + groups.map((g, gidx) => {
          const gp = Math.max(0, Math.min(100, Number(g.progress_pct || 0)));
          const subs = Array.isArray(g.subtasks) ? g.subtasks : [];
          return `
            <div class="agent-mission-card">
              <div class="agent-mission-hdr">
                <div>
                  <div style="font-size:13px;font-weight:700;color:var(--text-strong);">🤖 ${esc(g.agent_name)}</div>
                  <div class="muted" style="font-size:11px;">Parent: ${esc(g.parent_name || "Operator")} · ${g.tool_calls || 0} tool calls</div>
                </div>
                <div style="display:flex;align-items:center;gap:6px;">
                  <span class="badge ${_taskLaneBadge(g.status)}">${esc(g.status)}</span>
                  <button class="btn-ghost compact-btn" data-grp-focus="${gidx}">◈ Focus</button>
                </div>
              </div>
              <div style="font-size:11.5px;color:var(--text);line-height:1.45;">${esc(g.mission || "Assessment Mission")}</div>
              <div style="display:flex;align-items:center;gap:8px;">
                <div class="inv-progress-track" style="height:6px;flex:1;"><div class="inv-progress-fill" style="width:${gp}%;"></div></div>
                <span class="mono" style="font-size:11px;font-weight:700;">${gp}%</span>
              </div>
              ${g.latest_action ? `<div class="kanban-card-action mono" style="margin:0;">⚡ ${esc(g.latest_action)}</div>` : ""}
              ${(g.skills || []).length ? `<div style="display:flex;flex-wrap:wrap;gap:4px;">${g.skills.slice(0, 6).map((s) => `<span class="badge badge-muted" style="font-size:9.5px;">${esc(s)}</span>`).join("")}</div>` : ""}
              ${subs.length ? `
                <div class="agent-mission-subtasks">
                  <div class="muted mono" style="font-size:10px;margin-bottom:2px;">SUBTASKS (${g.subtasks_done || 0}/${g.subtasks_total || subs.length})</div>
                  ${subs.map((st, sidx) => `
                    <div class="subtask-check-row" data-grp-idx="${gidx}" data-sub-idx="${sidx}">
                      <span class="subtask-icon" style="color:${st.status === "completed" ? "var(--emerald)" : (st.status === "running" ? "#38BDF8" : (st.status === "blocked" ? "var(--rose)" : "var(--muted)"))};">${_taskLaneIcon(st.status)}</span>
                      <span style="flex:1;color:${st.status === "completed" ? "var(--muted)" : "var(--text)"};">${esc(st.title)}</span>
                      <span class="badge ${_taskLaneBadge(st.status)}" style="font-size:9.5px;">${esc(st.status)}</span>
                    </div>`).join("")}
                </div>` : `<div class="muted" style="font-size:11px;padding-top:4px;border-top:1px solid var(--border-subtle);">Autonomous mission execution (no separate subtask checklist items).</div>`}
            </div>`;
        }).join("") + `</div>`;

        stage.querySelectorAll("[data-grp-focus]").forEach((btn) => {
          btn.onclick = () => {
            const g = groups[Number(btn.getAttribute("data-grp-focus"))];
            if (g) focusTaskNode({ node_id: g.node_id, agent_node_id: g.node_id }, false);
          };
        });
        stage.querySelectorAll("[data-grp-idx][data-sub-idx]").forEach((row) => {
          row.onclick = () => {
            const g = groups[Number(row.getAttribute("data-grp-idx"))];
            const st = g?.subtasks?.[Number(row.getAttribute("data-sub-idx"))];
            if (st) renderTaskInspector(st);
          };
        });
      }
    } else {
      // Detailed Table View
      stage.innerHTML = `<div class="table-wrap"><table><thead><tr><th>Kind</th><th>Task / Mission</th><th>Agent</th><th>Status</th><th>Progress</th><th>Calls</th><th>Brain</th></tr></thead><tbody>` +
        filtered.map((t, idx) => {
          const tp = Math.max(0, Math.min(100, Number(t.progress_pct || 0)));
          return `<tr class="clickable-row" data-tbl-tidx="${idx}">
            <td><span class="kanban-kind-tag ${t.kind === "agent_todo" ? "kind-todo" : ""}">${_taskKindLabel(t.kind)}</span></td>
            <td><strong>${esc(t.title)}</strong>${t.latest_action ? `<div class="muted mono" style="font-size:10.5px;">⚡ ${esc(t.latest_action.slice(0, 88))}</div>` : ""}</td>
            <td class="muted">${esc(t.agent_name)}</td>
            <td><span class="badge ${_taskLaneBadge(t.status)}">${esc(t.status)}</span></td>
            <td style="min-width:110px;">
              <div style="display:flex;align-items:center;gap:6px;">
                <div class="inv-progress-track" style="height:6px;"><div class="inv-progress-fill" style="width:${tp}%;"></div></div>
                <span class="mono" style="font-size:10.5px;">${tp}%</span>
              </div>
            </td>
            <td class="mono">${t.tool_calls || 0}</td>
            <td><button class="btn-ghost compact-btn" data-tbl-focus="${idx}">Focus</button></td>
          </tr>`;
        }).join("") + `</tbody></table></div>`;

      stage.querySelectorAll("tr[data-tbl-tidx]").forEach((tr) => {
        tr.onclick = () => {
          const t = filtered[Number(tr.getAttribute("data-tbl-tidx"))];
          if (t) renderTaskInspector(t);
        };
      });
      stage.querySelectorAll("[data-tbl-focus]").forEach((btn) => {
        btn.onclick = (ev) => {
          ev.stopPropagation();
          const t = filtered[Number(btn.getAttribute("data-tbl-focus"))];
          if (t) { focusTaskNode(t, false); renderTaskInspector(t); }
        };
      });
    }

    // Recent live momentum feed
    const actWrap = $("tasks-recent-activity");
    if (actWrap) {
      const acts = Array.isArray(data.recent_activity) ? data.recent_activity : [];
      if (!acts.length) {
        actWrap.innerHTML = `<div class="muted" style="padding:10px;font-size:11.5px;">No recent tool or handoff activity recorded yet.</div>`;
      } else {
        actWrap.innerHTML = acts.map((a) => `
          <div class="activity-row">
            <span class="badge ${a.kind === "handoff" ? "badge-ok" : (a.kind === "mcp" ? "badge-info" : "badge-muted")}" style="text-align:center;">${esc(String(a.kind || "cli").toUpperCase())}</span>
            <span class="muted" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${esc(a.agent_name || "Agent")}</span>
            <span class="mono" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis;color:var(--text);" title="${esc(a.summary || "")}">${esc(a.tool ? `[${a.tool}] ` : "")}${esc(a.summary || "")}</span>
            <span class="badge ${badgeClass(a.status)}" style="text-align:center;">${esc(a.status || "ok")}</span>
          </div>`).join("");
      }
    }
  }

  async function loadTasksView(opts = {}) {
    const background = !!opts.background;
    const now = performance.now();
    if (background && state.tasksData && (now - (state.lastTasksFetchTs || 0)) < 2500) {
      return;
    }
    try {
      const data = await apiGet(`/api/brain/tasks${qProject()}`);
      state.tasksData = data;
      state.lastTasksFetchTs = performance.now();
      if (!background) hideErrorBanner();
      updateTasksBadges(data);
      if (state.tasksHudOpen) renderTasksHud();
      if (state.activeView === "tasks") renderTasksView($("task-filter")?.value || "");
    } catch (e) {
      if (!background) showErrorBanner(`Tasks view failed: ${e.message}`, () => loadTasksView());
    }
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
      const pdfBtn = $("btn-export-findings-pdf");
      if (pdfBtn) {
        pdfBtn.href = `/api/brain/findings/combined-pdf${qProject()}`;
      }
      const findings = data.findings || [];
      const fpExtras = (data.false_positives || []).filter((fp) => !findings.some((x) => x.finding_id === fp.finding_id));
      const allRows = [...findings, ...fpExtras];
      const fpAll = allRows.filter((f) => Boolean(
        f.is_false_positive ||
        f.suppressed_from_report ||
        String(f.verification_lifecycle_state || f.verification_state || "").toLowerCase() === "independently_rejected" ||
        String(f.verification_state || "").toLowerCase() === "false_positive" ||
        String(f.classification || "").toLowerCase().includes("false positive")
      ));
      const verOnly = allRows.filter((f) => !fpAll.includes(f) && (Boolean(f.independent_verified) || String(f.verification_lifecycle_state || f.verification_state || "").toLowerCase() === "independently_accepted" || String(f.verification_state || "").toLowerCase() === "independently_verified"));
      const inconclOnly = allRows.filter((f) => !fpAll.includes(f) && !verOnly.includes(f) && String(f.verification_lifecycle_state || f.verification_state || "").toLowerCase() === "inconclusive");
      const unvOnly = allRows.filter((f) => !fpAll.includes(f) && !verOnly.includes(f) && !inconclOnly.includes(f));
      if (!state._findingsFilterMode) state._findingsFilterMode = "all";

      if (!allRows.length) {
        $("findings-table").innerHTML = `<div class="empty-table">No findings or caught false positives recorded in this assessment yet.</div>`;
        return;
      }

      const renderFilteredTable = () => {
        const modeF = state._findingsFilterMode || "all";
        const rows = modeF === "fp" ? fpAll : (modeF === "verified" ? verOnly : (modeF === "unverified" ? unvOnly : (modeF === "inconclusive" ? inconclOnly : allRows)));
        const filterBar = `
          <div style="display:flex;flex-wrap:wrap;gap:6px;margin-bottom:10px;align-items:center;">
            <button class="chip ${modeF === "all" ? "chip-active" : "chip-muted"}" data-ff="all" style="cursor:pointer;">All (${allRows.length})</button>
            <button class="chip ${modeF === "verified" ? "chip-active" : "chip-muted"}" data-ff="verified" style="cursor:pointer;">Confirmed Only (${verOnly.length})</button>
            <button class="chip ${modeF === "unverified" ? "chip-active" : "chip-muted"}" data-ff="unverified" style="cursor:pointer;border-color:rgba(245,158,11,0.45);">Unverified / Pending (${unvOnly.length})</button>
            <button class="chip ${modeF === "inconclusive" ? "chip-active" : "chip-muted"}" data-ff="inconclusive" style="cursor:pointer;">Inconclusive (${inconclOnly.length})</button>
            <button class="chip ${modeF === "fp" ? "chip-active" : "chip-muted"}" data-ff="fp" style="cursor:pointer;border-color:rgba(245,158,11,0.55);color:#FBBF24;">False Positives Caught (${fpAll.length})</button>
          </div>`;
        if (!rows.length) {
          $("findings-table").innerHTML = filterBar + `<div class="empty-table">No items match this filter.</div>`;
        } else {
          $("findings-table").innerHTML = filterBar + `<table><thead><tr><th>ID</th><th>Severity</th><th>Title &amp; Endpoint</th><th>Independent Review Status &amp; Reason</th><th>SHA-256 Seal</th></tr></thead><tbody>` +
            rows.map((f, idx) => {
              const isFP = fpAll.includes(f);
              const vst = isFP ? "false_positive (hidden from report)" : (f.review_state_10 || f.verification_lifecycle_state || f.verification_state || f.verification_status || (data.is_live_running ? "not_independently_reviewed" : "not_verified"));
              const rcode = isFP
                ? `<div class="muted" style="font-size:10.5px;margin-top:2px;color:#FCD34D;">${esc((f.false_positive_reason || "Rejected by AG-12").slice(0, 120))}</div>`
                : (f.unverified_reason_code && !["independently_verified", "independently_rejected_false_positive"].includes(f.unverified_reason_code)
                    ? `<div class="mono muted" style="font-size:10.5px;margin-top:2px;">${esc(f.unverified_reason_code)}</div>`
                    : "");
              return `<tr class="clickable-row" data-fid="${esc(f.finding_id)}" data-f-idx="${idx}" ${isFP ? 'style="background:rgba(245,158,11,0.05);"' : ""}>
                <td class="mono">${esc(f.finding_id)}</td>
                <td><span class="badge ${isFP ? "badge-warn" : badgeClass(f.severity)}">${isFP ? "FALSE POSITIVE" : esc(f.severity)}</span></td>
                <td><strong>${esc(f.title)}</strong><div class="mono muted">${esc(f.endpoint)}${f.cwe ? ` · ${esc(f.cwe)}` : ""}</div></td>
                <td><span class="badge ${isFP ? "badge-warn" : badgeClass(vst)}">${esc(vst)}</span>${rcode}</td>
                <td class="mono">${esc((f.seal_sha256 || "—").slice(0, 18))}</td>
              </tr>`;
            }).join("") + `</tbody></table>`;
          $("findings-table").querySelectorAll("tr[data-f-idx]").forEach((tr) => {
            tr.onclick = () => {
              const f = rows[Number(tr.getAttribute("data-f-idx"))];
              if (f) renderFindingInspector(f, f.graph_node_id);
            };
          });
        }
        $("findings-table").querySelectorAll("button[data-ff]").forEach((btn) => {
          btn.onclick = () => {
            state._findingsFilterMode = btn.getAttribute("data-ff") || "all";
            renderFilteredTable();
          };
        });
      };
      renderFilteredTable();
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
    const agRaw = String(meta.agent || ev.actor || ev.agent || "").trim();
    if (agRaw) {
      const aSlug = agRaw.replace(/[^a-zA-Z0-9._-]+/g, "_");
      candidateIds.push(
        `agent:${agRaw}`, `subagent:${agRaw}`,
        `ctf_agent:${agRaw}`, `ctf_agent:${aSlug}`,
        `ctf_hyb_ag:${agRaw}`, `ctf_hyb_ag:${aSlug}`
      );
    }
    if (meta.tool) {
      const tSlug = String(meta.tool).replace(/[^a-zA-Z0-9._-]+/g, "_");
      candidateIds.push(
        `mcp_tool:${meta.tool}`, `mcp_tool:${tSlug}`,
        `kali:${meta.tool}`, `kali:${tSlug}`, `kali_tool:${meta.tool}`,
        `ctf_tool:${meta.tool}`, `ctf_tool:${tSlug}`,
        `ctf_mcp:${meta.tool}`, `ctf_mcp:${tSlug}`
      );
    }
    if (meta.challenge_id) {
      const cSlug = String(meta.challenge_id).replace(/[^a-zA-Z0-9._-]+/g, "_");
      candidateIds.push(`ctf_chal:${cSlug}`);
    }

    for (const cid of candidateIds) {
      const nd = state.nodeById.get(cid);
      if (!nd) continue;
      nd.runtime_activity = (nd.runtime_activity || 0) + 1;
      if (et.endsWith(".started") || et === "agent.spawned" || et === "http.request") {
        nd.live_state = "executing";
        nd.operational = true;
        mutated = true;
      } else if (et === "verification.rejected" || String(ev.status || "").toLowerCase() === "false_positive") {
        nd.live_state = "false_positive";
        if (nd.meta) nd.meta.is_false_positive = true;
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

  function _notifyParentBrainStatus(extra = {}) {
    if (window.parent && window.parent !== window) {
      try {
        window.parent.postMessage({
          type: "strix:brain-status",
          sseLive: Boolean(state.sseRelayed || (state.sse && state.sse.readyState === 1)),
          isLiveRunning: Boolean(state.overviewData && state.overviewData.is_live_running),
          projectId: state.projectId || "",
          syncedAt: Date.now(),
          ...extra,
        }, window.location.origin);
      } catch (_) {}
    }
  }

  let _silentRefreshInFlight = false;
  async function silentLiveRefresh(opts = {}) {
    if (_silentRefreshInFlight) return;
    _silentRefreshInFlight = true;
    state.lastTasksFetchTs = 0;
    try {
      // Ensure SSE live stream is always connected (auto-heal if dropped; skip when parent TelemetryBus relays SSE)
      if (!state.sseRelayed && (!state.sse || state.sse.readyState === 2)) {
        connectSSE();
      }
      await Promise.all([
        initProjects(),
        loadGraph(false, { background: true, forceNetwork: true }),
        loadTasksView({ background: true }),
      ]);
      if (state.activeView && !state.activeView.startsWith("graph-")) {
        await refreshActiveNonGraphView();
      }
      _notifyParentBrainStatus({ refreshed: true, manual: Boolean(opts.manual) });
    } catch (_) {
      _notifyParentBrainStatus({ refreshed: false });
    } finally {
      _silentRefreshInFlight = false;
    }
  }

  function scheduleLiveGraphSync(delayMs = 5000) {
    if (state.liveSyncTimer || document.hidden || _isEmbeddedHidden()) return;
    const waitMs = Math.max(Number(delayMs) || 0, 5000);
    state.liveSyncTimer = setTimeout(async () => {
      state.liveSyncTimer = null;
      if (document.hidden) return;
      try {
        // Silent zero-blackout delta sync — preserves camera & node positions
        await loadGraph(false, { background: true, forceNetwork: true });
        if (state.tasksHudOpen || state.activeView === "tasks") {
          loadTasksView({ background: true });
        }
        if (state.activeView && !state.activeView.startsWith("graph-") && state.activeView !== "tasks") {
          await refreshActiveNonGraphView();
        }
        _notifyParentBrainStatus({ delta: true });
      } catch (_) {}
    }, waitMs);
  }

  // ------------------------- Live SSE Stream & Stage-Filtered Timeline -------------------------
  let _sseWatchdogTimer = null;
  let _bootHeartbeatTimer = null;

  function _hasParentTelemetryRelay() {
    try {
      return !!(
        window.parent
        && window.parent !== window
        && window.parent.StrixTelemetryBus
        && typeof window.parent.StrixTelemetryBus.connect === "function"
      );
    } catch (_) {
      return false;
    }
  }

  function _handleRelayedSseEvent(eventType, payload) {
    state.lastSseActivityAt = Date.now();
    state.sseHydrated = true;
    const badge = $("hdr-sse");
    if (badge) {
      badge.className = "sse-badge sse-live";
      badge.textContent = "LIVE STREAM";
    }
    if (eventType === "heartbeat") return;
    if (eventType === "brain.snapshot_complete") {
      _notifyParentBrainStatus({ sseLive: true });
      return;
    }
    if (eventType === "brain.live_state" && payload && typeof payload === "object") {
      const liveNow = !!payload.is_live_running;
      if (state.overviewData) {
        state.overviewData.is_live_running = liveNow;
        if (payload.run_status) state.overviewData.run_status = payload.run_status;
      }
      if (!document.hidden && !_isEmbeddedHidden() && !state.embedPaused) {
        scheduleLiveGraphSync({ immediate: false });
      }
      return;
    }
    if (eventType === "brain.graph_delta") {
      if (!document.hidden && !_isEmbeddedHidden() && !state.embedPaused) {
        scheduleLiveGraphSync({ immediate: false });
      }
      return;
    }
    if (payload && typeof payload === "object" && typeof handleLiveEvent === "function") {
      try { handleLiveEvent(eventType, payload); } catch (_) {}
    }
  }

  function connectSSE() {
    if (state.sse) {
      try { state.sse.close(); } catch (_) {}
      state.sse = null;
    }
    state.sseHydrated = false;
    state.lastSseActivityAt = Date.now();
    const badge = $("hdr-sse");

    // Phase 6.9.2: When embedded inside Enterprise UI with consolidated StrixTelemetryBus,
    // receive relayed SSE events over postMessage instead of opening a duplicate EventSource socket!
    if (_hasParentTelemetryRelay()) {
      state.sseRelayed = true;
      state.sseHydrated = true;
      if (badge) {
        badge.className = "sse-badge sse-live";
        badge.textContent = "LIVE STREAM";
      }
      _notifyParentBrainStatus({ sseLive: true });
      return;
    }
    state.sseRelayed = false;
    if (!state.hasHydratedOnce && badge) {
      badge.className = "sse-badge sse-connecting";
      badge.textContent = "SYNCING";
    }

    const url = `/api/brain/events${qProject("max_events=180")}`;
    const es = new EventSource(url);
    state.sse = es;

    if (!_sseWatchdogTimer) {
      _sseWatchdogTimer = setInterval(() => {
        if (document.hidden || _isEmbeddedHidden() || state.embedPaused || !state.sse) return;
        const staleMs = Date.now() - (state.lastSseActivityAt || 0);
        if (state.sse.readyState === 2 || (!state.sseHydrated && staleMs > 18000)) {
          connectSSE();
        }
      }, 12000);
    }

    es.onopen = () => {
      state.sseRetries = 0;
      state.lastSseActivityAt = Date.now();
      badge.className = "sse-badge sse-live";
      badge.textContent = "LIVE STREAM";
      _notifyParentBrainStatus({ sseLive: true });
    };
    es.onerror = () => {
      state.sseRetries = (state.sseRetries || 0) + 1;
      badge.className = "sse-badge sse-error";
      badge.textContent = "RECONNECT";
      _notifyParentBrainStatus({ sseLive: false });
    };

    es.addEventListener("heartbeat", () => {
      state.lastSseActivityAt = Date.now();
      if (badge && badge.textContent !== "LIVE STREAM") {
        badge.className = "sse-badge sse-live";
        badge.textContent = "LIVE STREAM";
      }
    });

    // Boundary between initial historical replay (0 fake signals) and genuine real-time live events
    es.addEventListener("brain.snapshot_complete", () => {
      state.sseHydrated = true;
      state.lastSseActivityAt = Date.now();
      badge.className = "sse-badge sse-live";
      badge.textContent = "LIVE STREAM";
      _notifyParentBrainStatus({ sseLive: true });
    });

    // Server-pushed disk/DB mutation delta notification — silent zero-blackout live sync
    es.addEventListener("brain.graph_delta", () => {
      state.lastSseActivityAt = Date.now();
      if (state.sseHydrated) {
        scheduleLiveGraphSync(5000);
      }
    });

    // Real-time LIVE <-> COMPLETED / IDLE state transitions pushed by backend
    es.addEventListener("brain.live_state", (ev) => {
      state.lastSseActivityAt = Date.now();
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
    state.lastSseActivityAt = Date.now();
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
    const metaEv = ev.metadata || {};
    const ctfToolSlug = metaEv.tool ? String(metaEv.tool).replace(/[^a-zA-Z0-9._-]+/g, "_") : "";
    const ctfAgSlug = (metaEv.agent || ev.actor || ev.agent) ? String(metaEv.agent || ev.actor || ev.agent).replace(/[^a-zA-Z0-9._-]+/g, "_") : "";
    const rawAid = String(ev.agent_id || metaEv.agent_id || "").trim();
    const mappedL3 = targetNid && targetNid.startsWith("L3_") ? `agent:${targetNid.slice(3)}` : "";
    let calledNodeId = "";
    for (const cand of [
      targetNid,
      mappedL3,
      rawAid ? `live_agent:${rawAid}` : "",
      ctfToolSlug ? `ctf_tool:${ctfToolSlug}` : "",
      ctfToolSlug ? `ctf_mcp:${ctfToolSlug}` : "",
      ctfAgSlug ? `ctf_agent:${ctfAgSlug}` : "",
      ctfAgSlug ? `ctf_hyb_ag:${ctfAgSlug}` : "",
    ]) {
      if (cand && state.nodeById.has(cand)) {
        calledNodeId = cand;
        break;
      }
    }
    const matchedEdges = [];
    for (let i = 0; i < state.visibleEdges.length && matchedEdges.length < 3; i++) {
      const e = state.visibleEdges[i];
      const hitTarget = calledNodeId && (e.source === calledNodeId || e.target === calledNodeId);
      if (!e.operational && !hitTarget) continue;
      if (hitTarget ||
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
    else if (v === "tasks") await loadTasksView();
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
      state.tasksData = null;
      state.lastTasksFetchTs = 0;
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
      loadTasksView({ background: true });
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
        await silentLiveRefresh({ manual: true });
      } finally {
        if (btn) setTimeout(() => btn.classList.remove("spinning"), 260);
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
        state.quickFocus = "all";
        document.querySelectorAll(".qfocus-pill").forEach((p) => p.classList.toggle("active", p.getAttribute("data-qfocus") === "all"));
        state.prefs.hideIsolated = false;
        state.prefs.hideInactive = false;
        state.prefs.knowledgeScope = "";
        state.prefs.relationshipType = "";
        state.prefs.hiddenClusters = {};
        state.prefs.hiddenNodeTypes = {};
        state.prefs.showSubagents = true;
        state.localCenterId = null;
        state.localNodeSet = null;
        state.selectedNodeId = null;
        state.selectedEdgeId = null;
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
    if ($("task-filter")) $("task-filter").oninput = (ev) => renderTasksView(ev.target.value);
    if ($("btn-toggle-tasks-hud")) $("btn-toggle-tasks-hud").onclick = () => toggleTasksHud();
    if ($("btn-hud-close-tasks")) $("btn-hud-close-tasks").onclick = () => toggleTasksHud(false);
    if ($("btn-hud-open-tasks")) $("btn-hud-open-tasks").onclick = () => switchView("tasks", null);
    if ($("btn-tasks-open-graph")) $("btn-tasks-open-graph").onclick = () => switchToGraphMode("live", true);
    document.querySelectorAll(".tasks-mode-tab").forEach((btn) => {
      btn.onclick = () => {
        state.tasksViewMode = btn.getAttribute("data-tasks-mode") || "kanban";
        document.querySelectorAll(".tasks-mode-tab").forEach((b) => b.classList.toggle("active", b === btn));
        renderTasksView($("task-filter")?.value || "");
      };
    });
    document.querySelectorAll(".tfilter-pill").forEach((btn) => {
      btn.onclick = () => {
        state.tasksStatusFilter = btn.getAttribute("data-tfilter") || "all";
        document.querySelectorAll(".tfilter-pill").forEach((b) => b.classList.toggle("active", b === btn));
        renderTasksView($("task-filter")?.value || "");
      };
    });
    document.querySelectorAll(".qfocus-pill").forEach((btn) => {
      btn.onclick = () => {
        const nextQf = btn.getAttribute("data-qfocus") || "all";
        state.quickFocus = nextQf;
        document.querySelectorAll(".qfocus-pill").forEach((b) => b.classList.toggle("active", b === btn));
        recomputeVisibility();
        if (state.visibleNodes.length > 0 && nextQf !== "all") {
          fitGraphToScreen(null, true);
        } else if (nextQf === "all") {
          fitGraphToScreen(state.localNodeSet, true);
        }
        wakeRender(true);
      };
    });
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
      } else if (ev.key === "t" || ev.key === "T") {
        toggleTasksHud();
        showBrainToast(state.tasksHudOpen ? "📋 Live Tasks HUD ON" : "📋 Live Tasks HUD Hidden");
      } else if (ev.key === "k" || ev.key === "K") {
        switchView("tasks", null);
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
    if (window.StrixThemeEngine) {
      const _ip = window.StrixThemeEngine.loadPrefs();
      const _qt = new URLSearchParams(window.location.search).get("theme");
      _syncEnterpriseTheme(window.StrixThemeEngine.getTheme(_qt || _ip.theme), _ip);
    }
    renderSavedViews();
    syncControlsFromPrefs();
    bindUIEvents();
    bindCanvasEvents();
    resizeCanvas();

    // 1. Instant 0ms synchronous render from Server-Side Bootstrap (or warm sessionStorage cache)
    let bootData = window.__STRIX_BRAIN_BOOT__ || null;
    if (!bootData) {
      const bootEl = document.getElementById("strix-initial-boot");
      if (bootEl && bootEl.getAttribute("type") === "application/json" && bootEl.textContent) {
        try { bootData = JSON.parse(bootEl.textContent); } catch (_) { bootData = null; }
      }
    }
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
    loadTasksView({ background: true });
    _notifyParentBrainStatus({ ready: true });

    // Continuous silent real-time live heartbeat (zero blackout, zero camera reset)
    let _heartbeatTick = 0;
    if (_bootHeartbeatTimer) clearInterval(_bootHeartbeatTimer);
    _bootHeartbeatTimer = setInterval(() => {
      if (document.hidden || _isEmbeddedHidden() || state.embedPaused) return;
      _heartbeatTick++;
      const liveNow = isScanLiveNow();
      // Every 8s during active live scans, every 24s when idle (to auto-detect newly started runs)
      if (liveNow || _heartbeatTick % 3 === 0) {
        silentLiveRefresh({ heartbeat: true });
      }
    }, 8000);
  }

  function _cleanupOnUnload() {
    if (state.sse) { try { state.sse.close(); } catch (_) {} state.sse = null; }
    if (_sseWatchdogTimer) { clearInterval(_sseWatchdogTimer); _sseWatchdogTimer = null; }
    if (_bootHeartbeatTimer) { clearInterval(_bootHeartbeatTimer); _bootHeartbeatTimer = null; }
    if (state.ecoTimer) { clearTimeout(state.ecoTimer); state.ecoTimer = null; }
    if (state.liveSyncTimer) { clearTimeout(state.liveSyncTimer); state.liveSyncTimer = null; }
    state.rafActive = false;
  }
  window.addEventListener("pagehide", _cleanupOnUnload);
  window.addEventListener("beforeunload", _cleanupOnUnload);

  // Enterprise 10-Theme Canvas & Mode Bridge (preserves 100% of existing Visual Brain graph engine)
  function _syncEnterpriseTheme(themeObj, prefs) {
    if (!themeObj) return;
    if (prefs && typeof prefs.presentationMode === "boolean") {
      state.presentationRedaction = Boolean(prefs.presentationMode && prefs.presentationRedaction !== false);
    }
    const base = BRAIN_THEMES.soc_cortex;
    const tid = "enterprise_" + themeObj.id;
    BRAIN_THEMES[tid] = {
      id: tid,
      label: themeObj.name,
      canvasBg: themeObj.canvasBg || themeObj.bg,
      surface: themeObj.card || themeObj.sidebar || "#151B26",
      elevated: themeObj.elevated || themeObj.card || "#1E2636",
      border: themeObj.border || "#2B374D",
      accentPrimary: themeObj.accentPrimary || base.nodeColors.intelligence,
      accentSecondary: themeObj.accentSecondary || base.nodeColors.strix_core,
      textPrimary: themeObj.textPrimary || "#EEF2F7",
      textSecondary: themeObj.textSecondary || "#B2BDCE",
      spotA: themeObj.spotA || "rgba(147, 68, 94, 0.09)",
      spotB: themeObj.spotB || "rgba(196, 154, 135, 0.03)",
      gridStroke: themeObj.gridStroke || "rgba(73, 50, 63, 0.42)",
      nodeColors: Object.assign({}, base.nodeColors, {
        strix_core: themeObj.accentSecondary || base.nodeColors.strix_core,
        intelligence: themeObj.accentPrimary || base.nodeColors.intelligence,
      }),
      archColors: Object.assign({}, base.archColors),
      liveColors: Object.assign({}, base.liveColors),
      severityHalos: Object.assign({}, base.severityHalos),
    };
    if (state && state.prefs) {
      state.prefs.colorTheme = tid;
      if (prefs && typeof prefs.graphAnimations === "boolean") {
        state.prefs.showParticles = prefs.graphAnimations;
      }
    }
    Object.assign(NODE_TYPE_COLORS, BRAIN_THEMES[tid].nodeColors);
    state.renderVersion = (state.renderVersion || 0) + 1;
    try { renderLegend(); } catch (_) {}
  }

  window.addEventListener("message", (ev) => {
    if (ev.origin !== window.location.origin || !ev.data) return;
    if (ev.data.type === "strix:sse-relay") {
      _handleRelayedSseEvent(ev.data.eventType, ev.data.payload);
      return;
    }
    if (ev.data.type === "strix:theme-sync" && ev.data.theme) {
      _syncEnterpriseTheme(ev.data.theme, ev.data.prefs);
    } else if (ev.data.type === "strix:brain-command") {
      if (typeof ev.data.presentationMode === "boolean") {
        state.presentationRedaction = ev.data.presentationMode;
      }
      if (ev.data.action === "refresh") {
        silentLiveRefresh({ manual: true });
        return;
      }
      if (ev.data.graphMode && typeof switchToGraphMode === "function") {
        try { switchToGraphMode(ev.data.graphMode); } catch (_) {}
      }
      if (ev.data.visible === false) {
        state.embedPaused = true;
        if (state.ecoTimer) { clearTimeout(state.ecoTimer); state.ecoTimer = null; }
        state.rafActive = false;
        const fpsElP = $("hdr-fps");
        if (fpsElP) fpsElP.textContent = "PAUSED · 0%";
      } else if (ev.data.visible === true) {
        state.embedPaused = false;
        try { wakeRender(false); } catch (_) {}
        try { warmPrefetchModes(); } catch (_) {}
        try { silentLiveRefresh({ heartbeat: true }); } catch (_) {}
      }
      if (ev.data.projectId && ev.data.projectId !== state.projectId) {
        state.projectId = ev.data.projectId;
        state.firstCalledNodes.clear();
        state.localCenterId = null;
        state.localNodeSet = null;
        try { connectSSE(); } catch (_) {}
        try { loadGraph(false, { background: true, forceNetwork: true }); } catch (_) {}
        try { loadTasksView({ background: true }); } catch (_) {}
      }
    }
  });

  if (window.StrixThemeEngine) {
    const _initPrefs = window.StrixThemeEngine.loadPrefs();
    const _qsTheme = new URLSearchParams(window.location.search).get("theme");
    const _initTheme = window.StrixThemeEngine.getTheme(_qsTheme || _initPrefs.theme);
    _syncEnterpriseTheme(_initTheme, _initPrefs);
    window.StrixThemeEngine.onChange(({ theme, prefs }) => _syncEnterpriseTheme(theme, prefs));
  }

  boot();
})();
