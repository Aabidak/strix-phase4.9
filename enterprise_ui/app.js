/* ============================================================================
   STRIX ENTERPRISE SECURITY OPERATIONS PLATFORM — UNIFIED APPLICATION ENGINE
   19 Integrated Workspaces · 10-Theme Engine · Real STRIX Telemetry · WCAG AA
   ============================================================================ */
(() => {
  "use strict";

  const TE = window.StrixThemeEngine;

  // ------------------------- Application State -------------------------
  const state = {
    route: "overview",
    subTab: "",
    projectId: "",
    workspace: "enterprise-soc",
    trendMode: "weekly",
    tokenRange: "session",
    tokenRangeUserSelected: false,
    overview: null,
    tokens: null,
    routerStatus: null,
    notifications: [],
    sse: null,
    sseStatus: "connecting",
    refreshTimer: null,
    brainMounted: false,
    brainMode: "global",
    findingsFilter: { q: "", sev: "", status: "", root: "", sub: "", meth: "" },
    findingsSort: { key: "default", dir: "asc" },
    methFilter: { q: "", state: "", cat: "" },
    methTab: "selector",
    methCatTab: "ALL",
    methStatusFilter: "all",
    methMode: "full",
    methPreset: "recommended",
    methProfileName: "Recommended",
    methSelected: null,
    agentsFilter: { q: "" },
    agentsTab: "specialists",
    decisionsTab: "decisions",
    assetsTab: "endpoints",
    assetsSubFilter: { scope: "", live: "", q: "" },
    ctfTab: "challenges",
    toolsTab: "toolchain",
    toolsFilter: { q: "", status: "", cat: "" },
    routerFilter: { q: "", state: "" },
    selectedAssessmentId: "",
    assessmentTab: "overview",
    lastUpdated: null,
    renderToken: 0,
    sidebarBuilt: false,
    apiCache: new Map(),
    inFlightGets: new Map(),
    sseProjectId: "",
    sseSnapshotReady: false,
    liveRefreshTimer: null,
    refreshTick: 0,
    forceNextFetch: false,
    bgRefreshBusy: false,
    fgRenderBusy: false,
    lastLiveRefreshAt: 0,
    ovRiskMode: "verified",
    ovFindingStatus: "all",
    _activePageTables: [],
    _lastDrawerOpener: null,
    _lastModalOpener: null,
    _lastPaletteOpener: null,
  };

  function registerPageTable(handle) {
    if (handle && typeof handle.destroy === "function") {
      state._activePageTables.push(handle);
    }
    return handle;
  }

  function disposePageTables() {
    while (state._activePageTables.length) {
      const h = state._activePageTables.pop();
      try { h.destroy(); } catch (_) {}
    }
  }

  function _ic(name, size = 14) {
    return window.StrixIcons && window.StrixIcons.svg ? window.StrixIcons.svg(name, size) : "";
  }

  // ------------------------- Crisp Lucide-Style SVG Icons -------------------------
  const ICONS = {
    overview: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M3 10.5L12 3l9 7.5"/><path d="M5 9.5V20h14V9.5"/><path d="M9 20v-6h6v6"/></svg>`,
    brain: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M9.5 3a3.5 3.5 0 0 0-3.2 4.9A3.5 3.5 0 0 0 5 14a3.5 3.5 0 0 0 3.5 5H11V3H9.5z"/><path d="M14.5 3a3.5 3.5 0 0 1 3.2 4.9A3.5 3.5 0 0 1 19 14a3.5 3.5 0 0 1-3.5 5H13V3h1.5z"/></svg>`,
    tokens: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v6c0 1.66 3.58 3 8 3s8-1.34 8-3V5"/><path d="M4 11v6c0 1.66 3.58 3 8 3s8-1.34 8-3v-6"/></svg>`,
    assessments: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4"/><line x1="12" y1="2" x2="12" y2="5"/><line x1="12" y1="19" x2="12" y2="22"/><line x1="2" y1="12" x2="5" y2="12"/><line x1="19" y1="12" x2="22" y2="12"/></svg>`,
    findings: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2l7 4v6c0 5-3.5 8.5-7 10-3.5-1.5-7-5-7-10V6l7-4z"/><path d="M9.5 12.2l1.8 1.8 3.5-3.8"/></svg>`,
    assets: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 12 12 17 22 12"/><polyline points="2 17 12 22 22 17"/></svg>`,
    ag12: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/></svg>`,
    evidence: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><circle cx="11.5" cy="14.5" r="2.5"/><line x1="13.5" y1="16.5" x2="16" y2="19"/></svg>`,
    agents: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="19" r="2.5"/><circle cx="19" cy="19" r="2.5"/><path d="M12 7.5V12m0 0L6.8 17m5.2-5l5.2 5"/></svg>`,
    decisions: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M6 3v12"/><circle cx="18" cy="6" r="3"/><circle cx="6" cy="18" r="3"/><path d="M18 9a9 9 0 0 1-9 9"/></svg>`,
    methodologies: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/><line x1="9" y1="7" x2="16" y2="7"/><line x1="9" y1="11" x2="16" y2="11"/></svg>`,
    knowledge: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/><path d="M3 12c0 1.66 4 3 9 3s9-1.34 9-3"/></svg>`,
    ctf: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M4 15s1-1 4-1 5 2 8 2 4-1 4-1V3s-1 1-4 1-5-2-8-2-4 1-4 1z"/><line x1="4" y1="22" x2="4" y2="15"/></svg>`,
    router: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><line x1="9" y1="1" x2="9" y2="4"/><line x1="15" y1="1" x2="15" y2="4"/><line x1="9" y1="20" x2="9" y2="23"/><line x1="15" y1="20" x2="15" y2="23"/><line x1="20" y1="9" x2="23" y2="9"/><line x1="20" y1="14" x2="23" y2="14"/><line x1="1" y1="9" x2="4" y2="9"/><line x1="1" y1="14" x2="4" y2="14"/></svg>`,
    tools: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z"/></svg>`,
    health: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>`,
    reports: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="20" x2="18" y2="10"/><line x1="12" y1="20" x2="12" y2="4"/><line x1="6" y1="20" x2="6" y2="14"/></svg>`,
    audit: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg>`,
    settings: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.85 1 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>`,
    risk: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>`,
  };

  // ------------------------- Exact Approved Sidebar Schema -------------------------
  const NAV_GROUPS = [
    {
      id: "workspace",
      label: "WORKSPACE",
      items: [
        { id: "overview", label: "Overview", icon: "overview" },
        { id: "visual-brain", label: "Visual Brain", icon: "brain" },
        { id: "events", label: "Event Timeline", icon: "decisions" },
        { id: "tokens", label: "Live Token Usage", icon: "tokens", liveDot: true },
      ],
    },
    {
      id: "secops",
      label: "SECURITY OPERATIONS",
      items: [
        { id: "assessments", label: "Assessments", icon: "assessments" },
        { id: "findings", label: "Findings", icon: "findings" },
        { id: "reports", label: "Documentation & Reports", icon: "reports" },
        { id: "assets", label: "Assets & Surface", icon: "assets" },
        { id: "ag12", label: "AG-12 Verification", icon: "ag12" },
        { id: "evidence", label: "Evidence Explorer", icon: "evidence" },
        { id: "traffic", label: "Historical Traffic", icon: "evidence" },
      ],
    },
    {
      id: "intelligence",
      label: "INTELLIGENCE",
      items: [
        { id: "agents", label: "Agents & Tasks", icon: "agents" },
        { id: "decisions", label: "Decisions & Reasoning", icon: "decisions" },
        { id: "methodologies", label: "Methodologies", icon: "methodologies" },
        { id: "knowledge", label: "Knowledge Base", icon: "knowledge" },
        { id: "ctf", label: "CTF Brain", icon: "ctf" },
      ],
    },
    {
      id: "platform",
      label: "PLATFORM",
      items: [
        { id: "router", label: "Model Router", icon: "router" },
        { id: "tools", label: "Tools & MCP", icon: "tools" },
        { id: "architecture-graph", label: "Architecture Graph", icon: "brain" },
        { id: "resources", label: "System Resources", icon: "health" },
        { id: "health", label: "System Health", icon: "health" },
        { id: "audit", label: "Audit Logs", icon: "audit" },
        { id: "governance", label: "Enterprise Governance", icon: "audit" },
        { id: "settings", label: "Settings", icon: "settings" },
      ],
    },
  ];

  // ------------------------- Helpers -------------------------
  const $ = (id) => document.getElementById(id);

  function esc(v) {
    return String(v == null ? "" : v)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;")
      .replace(/\\/g, "&#92;");
  }

  function fmtNum(n) {
    if (n == null || Number.isNaN(Number(n))) return "N/A";
    return Number(n).toLocaleString("en-US");
  }

  function fmtCompact(n) {
    if (n == null || Number.isNaN(Number(n))) return "N/A";
    const x = Number(n);
    if (Math.abs(x) >= 1e9) return (x / 1e9).toFixed(2) + "B";
    if (Math.abs(x) >= 1e6) return (x / 1e6).toFixed(2) + "M";
    if (Math.abs(x) >= 1e3) return (x / 1e3).toFixed(1) + "K";
    return String(Math.round(x));
  }

  function fmtUsd(v) {
    if (v == null || Number.isNaN(Number(v))) return "N/A";
    return "$" + Number(v).toFixed(Number(v) < 1 ? 3 : 2);
  }

  function _pad2(n) { return String(n).padStart(2, "0"); }

  function fmtTime(iso) {
    if (!iso || iso === "—") return "—";
    try {
      const sNorm = String(iso).trim().replace(/^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2})(?: UTC| GMT)?$/i, "$1T$2+00:00");
      const d = new Date(sNorm);
      if (Number.isNaN(d.getTime())) return String(iso).slice(0, 19);
      return `${d.getFullYear()}-${_pad2(d.getMonth() + 1)}-${_pad2(d.getDate())} ${_pad2(d.getHours())}:${_pad2(d.getMinutes())}`;
    } catch (_) {
      return String(iso).slice(0, 16);
    }
  }

  function fmtClock(iso) {
    if (!iso || iso === "—") return "—";
    try {
      const sNorm = String(iso).trim().replace(/^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2})(?: UTC| GMT)?$/i, "$1T$2+00:00");
      const d = new Date(sNorm);
      if (Number.isNaN(d.getTime())) return String(iso).slice(11, 19) || String(iso).slice(0, 8);
      return `${_pad2(d.getHours())}:${_pad2(d.getMinutes())}:${_pad2(d.getSeconds())}`;
    } catch (_) {
      return String(iso).slice(11, 19);
    }
  }

  function redactTarget(str) {
    const prefs = TE.loadPrefs();
    const s = String(str == null ? "—" : str);
    if (!prefs.presentationMode || !prefs.presentationRedaction) return s;
    return s
      .replace(/Bearer\s+[A-Za-z0-9._\-]{8,}/gi, "Bearer [REDACTED]")
      .replace(/\b(?:sk-[A-Za-z0-9_\-]{12,}|AIza[0-9A-Za-z_\-]{20,}|ghp_[A-Za-z0-9]{20,})\b/g, "[REDACTED_TOKEN]")
      .replace(/host\.docker\.internal(:\d+)?/gi, "staging-app.acme-sec.example")
      .replace(/127\.0\.0\.1(:\d+)?/gi, "internal-gateway.acme-sec.example")
      .replace(/localhost(:\d+)?/gi, "internal-gateway.acme-sec.example")
      .replace(/\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b/g, "10.0.0.x")
      .replace(/\b(?:\d{1,3}\.){3}\d{1,3}(:\d+)?\b/g, "203.0.113.x")
      .replace(/https?:\/\/([a-z0-9\-]+\.)+[a-z]{2,}(:\d+)?/gi, "https://target.redacted.example")
      .replace(/\b([a-z0-9\-]+\.)+(?:com|net|org|io|dev|app|co|gov|edu|ai|cloud|internal|local|corp)(:\d+)?\b/gi, "target.redacted.example")
      .replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, "redacted@example.invalid")
      .replace(/\/home\/[A-Za-z0-9._\-]+\/[^\s"'<>]+/g, "/redacted/local/path")
      .replace(/PRJ-[A-F0-9]{8}/gi, "PRJ-DEMO-01")
      .replace(/RUN-[A-F0-9]{8}/gi, "RUN-DEMO-01");
  }

  window.StrixRedaction = {
    isActive: () => {
      const p = TE.loadPrefs();
      return Boolean(p.presentationMode && p.presentationRedaction);
    },
    redact: redactTarget,
  };

  // Phase 6.9.2: Centralized Auth Token Manager (in-memory + sessionStorage ONLY; migrates & purges CWE-922 localStorage tokens)
  const StrixAuth = (() => {
    let _memBearer = "";
    let _memAdmin = "";
    try {
      ["strix_rbac_token", "strix_auth_token"].forEach((k) => {
        const legacy = localStorage.getItem(k);
        if (legacy) {
          if (!sessionStorage.getItem("strix_rbac_token")) sessionStorage.setItem("strix_rbac_token", legacy);
          localStorage.removeItem(k);
        }
      });
      const legacyAdm = localStorage.getItem("STRIX_ADMIN_TOKEN");
      if (legacyAdm) {
        if (!sessionStorage.getItem("STRIX_ADMIN_TOKEN")) sessionStorage.setItem("STRIX_ADMIN_TOKEN", legacyAdm);
        localStorage.removeItem("STRIX_ADMIN_TOKEN");
      }
    } catch (_) {}

    function getBearerToken() {
      if (_memBearer) return _memBearer;
      try { return sessionStorage.getItem("strix_rbac_token") || ""; } catch (_) { return ""; }
    }
    function setBearerToken(tok) {
      _memBearer = String(tok || "").trim();
      try {
        if (_memBearer) sessionStorage.setItem("strix_rbac_token", _memBearer);
        else sessionStorage.removeItem("strix_rbac_token");
        localStorage.removeItem("strix_rbac_token");
        localStorage.removeItem("strix_auth_token");
      } catch (_) {}
    }
    function getAdminToken() {
      if (_memAdmin) return _memAdmin;
      try { return sessionStorage.getItem("STRIX_ADMIN_TOKEN") || ""; } catch (_) { return ""; }
    }
    function setAdminToken(tok) {
      _memAdmin = String(tok || "").trim();
      try {
        if (_memAdmin) sessionStorage.setItem("STRIX_ADMIN_TOKEN", _memAdmin);
        else sessionStorage.removeItem("STRIX_ADMIN_TOKEN");
        localStorage.removeItem("STRIX_ADMIN_TOKEN");
      } catch (_) {}
    }
    function clearAll() {
      setBearerToken("");
      setAdminToken("");
    }
    function buildHeaders(extra, isMutation) {
      const hdrs = Object.assign({}, extra || {});
      const bearer = getBearerToken();
      if (bearer && !hdrs["Authorization"]) {
        hdrs["Authorization"] = `Bearer ${bearer}`;
      }
      if (isMutation) {
        const adm = getAdminToken();
        if (adm && !hdrs["X-Strix-Admin-Token"] && !hdrs["Authorization"]) {
          hdrs["X-Strix-Admin-Token"] = adm;
        }
      }
      return hdrs;
    }
    return { getBearerToken, setBearerToken, getAdminToken, setAdminToken, clearAll, buildHeaders };
  })();
  window.StrixAuth = StrixAuth;

  function toast(msg) {
    const box = $("toast-container");
    if (!box) return;
    const el = document.createElement("div");
    el.className = "toast";
    el.textContent = msg;
    box.appendChild(el);
    setTimeout(() => {
      el.classList.add("leaving");
      setTimeout(() => el.remove(), 220);
    }, 2800);
  }

  let _focusRerenderTimer = null;
  function _rerenderPreservingFocus(renderFn) {
    const active = document.activeElement;
    const fid = active && active.id ? active.id : "";
    const selStart = active && typeof active.selectionStart === "number" ? active.selectionStart : null;
    const selEnd = active && typeof active.selectionEnd === "number" ? active.selectionEnd : null;
    if (_focusRerenderTimer) clearTimeout(_focusRerenderTimer);
    _focusRerenderTimer = setTimeout(async () => {
      _focusRerenderTimer = null;
      await renderFn();
      if (fid) {
        const nextEl = $(fid);
        if (nextEl && typeof nextEl.focus === "function") {
          nextEl.focus({ preventScroll: true });
          if (selStart != null && typeof nextEl.setSelectionRange === "function") {
            try { nextEl.setSelectionRange(selStart, selEnd != null ? selEnd : selStart); } catch (_) {}
          }
        }
      }
      ensurePageAccessibility();
    }, 110);
  }

  function ensurePageAccessibility() {
    const root = $("page-container");
    if (!root) return;
    root.querySelectorAll(".table-wrap").forEach((w) => {
      if (!w.hasAttribute("tabindex")) w.setAttribute("tabindex", "0");
    });
    root.querySelectorAll("select").forEach((sel, i) => {
      if (!sel.getAttribute("aria-label") && !sel.getAttribute("aria-labelledby")) {
        const firstOpt = sel.options && sel.options[0] ? sel.options[0].textContent.trim() : "";
        sel.setAttribute("aria-label", firstOpt || sel.id || `Filter selector ${i + 1}`);
      }
    });
    root.querySelectorAll("input:not([type='hidden'])").forEach((inp, i) => {
      const id = inp.id;
      const hasLabel = id && root.querySelector(`label[for="${CSS.escape(id)}"]`);
      const wrapped = inp.closest && inp.closest("label");
      if (!hasLabel && !wrapped && !inp.getAttribute("aria-label") && !inp.getAttribute("aria-labelledby")) {
        inp.setAttribute("aria-label", inp.getAttribute("placeholder") || inp.id || `Input field ${i + 1}`);
      }
    });
    root.querySelectorAll("[role='tablist'] > button:not([role])").forEach((b) => {
      b.setAttribute("role", "tab");
    });
    root.querySelectorAll("[role='listbox']").forEach((lb) => {
      if (!lb.querySelector("[role='option']")) {
        lb.setAttribute("role", "region");
      }
    });
    root.querySelectorAll("span[aria-label], div[aria-label]").forEach((el) => {
      if (!el.getAttribute("role")) {
        el.removeAttribute("aria-label");
      }
    });
  }

  function updateBreadcrumbs() {
    const trail = $("breadcrumb-trail");
    const themeTag = $("breadcrumb-theme-name");
    const grp = NAV_GROUPS.find((g) => g.items.some((it) => it.id === state.route));
    const item = grp ? grp.items.find((it) => it.id === state.route) : null;
    if (trail) {
      trail.innerHTML = `
        <a href="#overview" id="bc-home-link">STRIX</a>
        ${grp ? `<span class="breadcrumb-sep" aria-hidden="true">/</span><span>${esc(grp.label)}</span>` : ""}
        <span class="breadcrumb-sep" aria-hidden="true">/</span>
        <span class="breadcrumb-current">${esc(item ? item.label : state.route)}</span>
        ${state.subTab ? `<span class="breadcrumb-sep" aria-hidden="true">/</span><span class="mono" style="font-size:11px;">${esc(state.subTab)}</span>` : ""}
      `;
      const hl = $("bc-home-link");
      if (hl) hl.onclick = (e) => { e.preventDefault(); navigate("overview"); };
    }
    if (themeTag && TE) {
      const curId = TE.getPreviewThemeId() || document.documentElement.getAttribute("data-strix-theme") || TE.loadPrefs().theme;
      const th = TE.getTheme(curId);
      themeTag.textContent = th ? th.shortName : "Black Diamond";
    }
  }

  async function apiGet(url, opts) {
    const force = Boolean((opts && opts.force) || state.forceNextFetch);
    const ttlMs = (opts && opts.ttlMs) || 8000;
    const now = Date.now();
    if (!force && state.apiCache.has(url)) {
      const hit = state.apiCache.get(url);
      if ((now - hit.ts) < ttlMs) {
        return hit.data;
      }
    }
    let fetchUrl = url;
    if (force && url.startsWith("/api/ui/") && !/[?&]fresh=/.test(url)) {
      fetchUrl += (url.includes("?") ? "&" : "?") + "fresh=1";
    }
    const signal = (opts && opts.signal) || (state.pageAbort && state.pageAbort.signal);
    const hitFlight = !force && state.inFlightGets.get(fetchUrl);
    if (hitFlight && (!hitFlight.signal || !hitFlight.signal.aborted)) {
      return hitFlight.promise;
    }
    const promise = (async () => {
      try {
        const hdrs = StrixAuth.buildHeaders({ Accept: "application/json" }, false);
        const r = await fetch(fetchUrl, { cache: "no-store", headers: hdrs, signal });
        if (!r.ok) {
          let detail = `HTTP ${r.status} from ${url}`;
          if (r.status === 401) detail = `Authentication required (401) for ${url} — configure RBAC Bearer token in session.`;
          else if (r.status === 403) detail = `Access forbidden (403) by RBAC/project scope for ${url}.`;
          throw new Error(detail);
        }
        const data = await r.json();
        if (state.apiCache.size >= 60 && !state.apiCache.has(url)) {
          const oldestKey = state.apiCache.keys().next().value;
          if (oldestKey !== undefined) state.apiCache.delete(oldestKey);
        }
        state.apiCache.set(url, { ts: Date.now(), data });
        return data;
      } finally {
        const cur = state.inFlightGets.get(fetchUrl);
        if (cur && cur.promise === promise) {
          state.inFlightGets.delete(fetchUrl);
        }
      }
    })();
    state.inFlightGets.set(fetchUrl, { promise, signal });
    return promise;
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

  function invalidateCache(prefix = "") {
    if (!prefix) { state.apiCache.clear(); return; }
    for (const k of state.apiCache.keys()) {
      if (k.startsWith(prefix)) state.apiCache.delete(k);
    }
  }

  function renderPageSkeleton(title) {
    return `
      <div class="page-header">
        <div>
          <h1 class="page-title">${esc(title)}</h1>
          <div class="skeleton-line" style="width:280px;height:12px;margin-top:8px;"></div>
        </div>
      </div>
      <div class="kpi-row-4" style="margin-bottom:16px;">
        ${Array.from({ length: 4 }).map(() => `<div class="kpi-card"><div class="skeleton-line" style="width:55%;height:11px;"></div><div class="skeleton-line" style="width:42%;height:26px;margin-top:8px;"></div><div class="skeleton-line" style="width:78%;height:10px;margin-top:6px;"></div></div>`).join("")}
      </div>
      <div class="card">
        <div class="skeleton-line" style="width:30%;height:16px;margin-bottom:14px;"></div>
        <div class="skeleton-line" style="width:100%;height:34px;"></div>
        <div class="skeleton-line" style="width:100%;height:34px;"></div>
        <div class="skeleton-line" style="width:92%;height:34px;"></div>
      </div>
    `;
  }

  function _buildMutHeaders(extra) {
    return StrixAuth.buildHeaders(Object.assign({ "Content-Type": "application/json" }, extra || {}), true);
  }

  async function apiPost(url, body) {
    const r = await fetch(url, {
      method: "POST",
      headers: _buildMutHeaders(),
      body: JSON.stringify(body || {}),
    });
    if (!r.ok) {
      let detail = `HTTP ${r.status} from ${url}`;
      try {
        const j = await r.json();
        if (j && j.detail) detail = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail);
      } catch (_) {}
      throw new Error(detail);
    }
    return r.json();
  }

  async function apiDelete(url) {
    const r = await fetch(url, {
      method: "DELETE",
      headers: _buildMutHeaders(),
    });
    if (!r.ok) {
      let detail = `HTTP ${r.status} from ${url}`;
      try {
        const j = await r.json();
        if (j && j.detail) detail = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail);
      } catch (_) {}
      throw new Error(detail);
    }
    return r.json();
  }

  // ------------------------- Reusable Badges & Components -------------------------
  function normStandby(raw, fallback = "Standby") {
    const s = String(raw == null ? "" : raw).trim();
    if (!s || s === "—" || s.toUpperCase() === "UNKNOWN" || s.toUpperCase() === "N/A") return fallback;
    return s;
  }

  function cleanOwner(raw) {
    const s = String(raw || "—").trim();
    if (!s || s === "—" || s.toUpperCase() === "UNKNOWN") return "STRIX Engine";
    if (s.includes("AG-12")) return "AG-12 Verifier";
    if (s.includes("(")) return s.split("(")[0].replace(/_/g, " ").trim() || s;
    if (s.includes(":") && s.length > 22) return s.split(":")[0].replace(/_/g, " ").trim();
    return s.replace(/_/g, " ");
  }

  function safePolicyVal(v, fallback = "Policy Active") {
    if (v === true) return "Enabled";
    if (v === false) return "Disabled";
    const s = String(v == null ? "" : v).trim();
    if (!s || s === "[REDACTED]") return fallback;
    return s;
  }

  function formatOwningTeam(raw) {
    if (!raw) return "—";
    if (Array.isArray(raw)) {
      const ids = raw.map((x) => (x && (x.agent_id || x.id)) || "").filter(Boolean);
      return ids.length ? `${ids.length}-Stage · ${ids.slice(0, 4).join(" → ")}${ids.length > 4 ? " …" : ""}` : "Multi-Agent";
    }
    const s = String(raw).trim();
    if (s.startsWith("[") && s.includes("agent_id")) {
      const matches = Array.from(s.matchAll(/['"]agent_id['"]\s*:\s*['"]([^'"]+)['"]/g)).map((m) => m[1]);
      if (matches.length) {
        return `${matches.length}-Stage · ${matches.slice(0, 4).join(" → ")}${matches.length > 4 ? " …" : ""}`;
      }
    }
    return s.length > 42 ? s.slice(0, 40) + "…" : s;
  }

  function downloadBlob(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    setTimeout(() => { URL.revokeObjectURL(url); a.remove(); }, 250);
  }

  function sevBadge(sev) {
    const s = String(sev || "info").toLowerCase();
    const map = {
      critical: ["sev-critical", "▲ Critical"],
      high: ["sev-high", "◆ High"],
      medium: ["sev-medium", "● Medium"],
      low: ["sev-low", "▪ Low"],
      info: ["sev-info", "○ Info"],
    };
    const [cls, txt] = map[s] || map.info;
    return `<span class="badge ${cls}">${txt}</span>`;
  }

  function statusBadge(st) {
    const s = String(st || "pending").toLowerCase().replace(/\s+/g, "_");
    const canonLabels = {
      pending_review: "Pending Review",
      awaiting_verification: "Pending Review",
      review_in_progress: "Review In Progress",
      verification_in_progress: "Review In Progress",
      verified: "Verified",
      independently_verified: "Verified",
      independently_accepted: "Verified",
      not_verified: "Not Verified",
      inconclusive: "Inconclusive",
      false_positive: "False Positive",
      independently_rejected: "False Positive",
      rejected: "False Positive",
      review_interrupted: "Review Interrupted",
      interrupted: "Review Interrupted",
      review_error: "Review Error",
    };
    const label = canonLabels[s] || s.replace(/_/g, " ");
    if (["verified", "confirmed", "independently_verified", "independently_accepted", "accepted", "completed", "online", "ready", "ok", "working"].includes(s)) {
      return `<span class="badge st-verified">✓ ${esc(label)}</span>`;
    }
    if (["review_in_progress", "verification_in_progress", "running", "executing", "in_review", "active"].includes(s)) {
      return `<span class="badge st-review">◉ ${esc(label)}</span>`;
    }
    if (["pending", "pending_review", "candidate", "awaiting_verification", "not_verified", "unverified", "inconclusive", "cooldown", "degraded", "partial", "interrupted", "review_interrupted", "warning"].includes(s)) {
      return `<span class="badge st-pending">◷ ${esc(label)}</span>`;
    }
    if (["review_error", "failed", "error", "offline", "blocked", "quarantined", "broken", "missing"].includes(s)) {
      return `<span class="badge st-error">✕ ${esc(label)}</span>`;
    }
    return `<span class="badge st-rejected">• ${esc(label)}</span>`;
  }

  function renderVerificationLifecycleSummaryCard(counts8, revComp, sessRev, freshness, unvReasons) {
    const c8 = counts8 || {};
    const states = [
      ["pending_review", "Pending Review", "st-pending"],
      ["review_in_progress", "In Progress", "st-review"],
      ["verified", "Verified", "st-verified"],
      ["not_verified", "Not Verified", "st-pending"],
      ["inconclusive", "Inconclusive", "st-pending"],
      ["false_positive", "False Positive", "st-rejected"],
      ["review_interrupted", "Interrupted", "st-pending"],
      ["review_error", "Review Error", "st-error"],
    ];
    const total = states.reduce((acc, [k]) => acc + Number(c8[k] || 0), 0);
    const covPct = (revComp && revComp.review_coverage_pct != null) ? revComp.review_coverage_pct : (total ? ((100 * (Number(c8.verified || 0) + Number(c8.false_positive || 0) + Number(c8.inconclusive || 0))) / total).toFixed(1) : "0.0");
    const freshTs = (freshness && (freshness.snapshot_generated_at || freshness.latest_review_at || freshness.run_ended_at)) || "";
    const banner = (sessRev && sessRev.status_banner) || "";
    const rList = Object.entries(unvReasons || {}).slice(0, 4);
    return `
      <div class="card" id="verification-lifecycle-summary" style="margin-bottom:16px;">
        <div class="card-header" style="flex-wrap:wrap;gap:8px;">
          <div>
            <h2 class="card-title">Verification Lifecycle Summary (8-State Assurance)</h2>
            <p class="card-subtitle">${esc(banner || `Review coverage ${covPct}% · Traceable 8-state AG-12 accounting across ${fmtNum(total)} canonical records`)}</p>
          </div>
          <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
            <span class="badge st-info">Coverage: ${esc(covPct)}%</span>
            ${freshTs ? `<span class="badge st-muted mono" title="Data freshness timestamp">Freshness: ${esc(fmtTime(freshTs))}</span>` : ""}
          </div>
        </div>
        <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(135px,1fr));gap:8px;margin-bottom:${rList.length ? "10px" : "0"};">
          ${states.map(([k, lbl, cls]) => `
            <div style="padding:8px 10px;border:1px solid var(--border-subtle);border-radius:var(--radius-sm);background:var(--surface-input);">
              <div style="font-size:11px;color:var(--text-muted);margin-bottom:4px;">${esc(lbl)}</div>
              <div style="display:flex;align-items:center;justify-content:space-between;">
                <strong class="mono" style="font-size:16px;">${fmtNum(c8[k] || 0)}</strong>
                <span class="badge ${cls}" style="font-size:10px;">${total ? ((100 * Number(c8[k] || 0)) / total).toFixed(0) : 0}%</span>
              </div>
            </div>
          `).join("")}
        </div>
        ${rList.length ? `
          <div style="display:flex;gap:8px;flex-wrap:wrap;font-size:11.5px;color:var(--text-secondary);">
            <span class="muted">Unresolved reasons:</span>
            ${rList.map(([rc, cnt]) => `<span class="badge st-muted mono">${esc(rc)}: ${fmtNum(typeof cnt === "object" ? (cnt.count ?? 0) : cnt)}</span>`).join("")}
          </div>
        ` : ""}
      </div>`;
  }

  function renderSparklineSvg(points, strokeColor) {
    const vals = (points && points.length >= 2) ? points : [1, 1, 1, 1, 1];
    const w = 160, h = 26, pad = 3;
    const min = Math.min(...vals);
    const max = Math.max(...vals);
    const span = max - min || 1;
    const coords = vals.map((v, i) => {
      const x = pad + (i / (vals.length - 1)) * (w - pad * 2);
      const y = h - pad - ((v - min) / span) * (h - pad * 2);
      return [x.toFixed(1), y.toFixed(1)];
    });
    const d = coords.map((c, i) => `${i === 0 ? "M" : "L"}${c[0]},${c[1]}`).join(" ");
    const dots = coords.map((c) => `<circle cx="${c[0]}" cy="${c[1]}" r="1.8" fill="${strokeColor}"/>`).join("");
    return `<svg class="kpi-spark" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-hidden="true">
      <path d="${d}" fill="none" stroke="${strokeColor}" stroke-width="1.6" stroke-linejoin="round" stroke-linecap="round"/>
      ${dots}
    </svg>`;
  }

  function renderTrendLineChart(trends) {
    if (!trends || !trends.length) {
      return `<div class="state-box"><h4>No Trend Telemetry Yet</h4><p>Assessment trend points populate automatically from historical STRIX runs.</p></div>`;
    }
    const W = 620, H = 220, pL = 38, pR = 16, pT = 14, pB = 30;
    const plotW = W - pL - pR;
    const plotH = H - pT - pB;
    const maxVal = Math.max(
      5,
      ...trends.map((t) => Math.max(t.assessments || 0, t.findings_all || 0, t.verified || 0))
    );
    const stepY = Math.ceil(maxVal / 5 / 5) * 5 || Math.ceil(maxVal / 5) || 1;
    const yMax = stepY * 5;

    let grid = "";
    for (let i = 0; i <= 5; i++) {
      const yv = i * stepY;
      const y = pT + plotH - (yv / yMax) * plotH;
      grid += `<line x1="${pL}" y1="${y.toFixed(1)}" x2="${W - pR}" y2="${y.toFixed(1)}" stroke="var(--chart-grid)" stroke-width="1"/>`;
      grid += `<text x="${pL - 8}" y="${(y + 4).toFixed(1)}" text-anchor="end" fill="var(--text-muted)" font-size="10.5" font-family="var(--font-mono)">${yv}</text>`;
    }

    const xFor = (idx) => pL + (trends.length === 1 ? plotW / 2 : (idx / (trends.length - 1)) * plotW);
    const yFor = (val) => pT + plotH - (Math.min(yMax, val) / yMax) * plotH;

    let xLabels = "";
    trends.forEach((t, idx) => {
      if (trends.length > 8 && idx % 2 === 1 && idx !== trends.length - 1) return;
      xLabels += `<text x="${xFor(idx).toFixed(1)}" y="${H - 8}" text-anchor="middle" fill="var(--text-muted)" font-size="10.5" font-family="var(--font-mono)">${esc(t.label)}</text>`;
    });

    const seriesDefs = [
      { key: "findings_all", color: "var(--chart-series-1)", name: "Findings (All)" },
      { key: "assessments", color: "var(--chart-series-2)", name: "Assessments" },
      { key: "verified", color: "var(--chart-series-4)", name: "Verified Findings" },
    ];

    let paths = "";
    seriesDefs.forEach((s) => {
      const pts = trends.map((t, i) => [xFor(i), yFor(t[s.key] || 0)]);
      const d = pts.map((p, i) => `${i === 0 ? "M" : "L"}${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(" ");
      paths += `<path d="${d}" fill="none" stroke="${s.color}" stroke-width="2" stroke-linejoin="round"/>`;
      pts.forEach((p, i) => {
        const row = trends[i];
        paths += `<circle class="chart-pt-hit" cx="${p[0].toFixed(1)}" cy="${p[1].toFixed(1)}" r="3.6" fill="var(--surface-primary)" stroke="${s.color}" stroke-width="2" data-tip-title="${esc(row.label)}" data-tip-body="Assessments: ${row.assessments || 0} · Findings: ${row.findings_all || 0} · Verified: ${row.verified || 0}"><title>${esc(s.name)} (${esc(row.label)}): ${row[s.key] || 0}</title></circle>`;
      });
    });

    return `
      <div class="chart-wrap-rel">
        <div class="chart-legend" role="list" aria-label="Trend series legend">
          ${seriesDefs.map((s) => `<span class="legend-item" role="listitem"><span class="legend-swatch" style="background:${s.color}"></span>${s.name}</span>`).join("")}
        </div>
        <svg viewBox="0 0 ${W} ${H}" style="width:100%;height:auto;display:block;" role="img" aria-label="Assessment and findings trend chart">
          ${grid}${paths}${xLabels}
        </svg>
        <div class="chart-float-tip" aria-hidden="true"></div>
      </div>`;
  }

  function renderRiskDonut(dist, subtitle) {
    const items = [
      { key: "critical", label: "Critical", color: "var(--sev-critical)" },
      { key: "high", label: "High", color: "var(--sev-high)" },
      { key: "medium", label: "Medium", color: "var(--sev-medium)" },
      { key: "low", label: "Low", color: "var(--sev-low)" },
      { key: "info", label: "Info", color: "var(--sev-info)" },
    ];
    const total = items.reduce((a, it) => a + Number((dist && dist[it.key]) || 0), 0);
    const r = 56, cx = 76, cy = 76, circ = 2 * Math.PI * r;
    let offset = 0;
    let segs = "";
    if (total === 0) {
      segs = `<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="var(--surface-elevated)" stroke-width="18"/>`;
    } else {
      items.forEach((it) => {
        const val = Number((dist && dist[it.key]) || 0);
        if (!val) return;
        const len = (val / total) * circ;
        const pct = ((100 * val) / total).toFixed(1);
        segs += `<circle class="donut-seg-hit" cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="${it.color}" stroke-width="18" stroke-dasharray="${len.toFixed(2)} ${(circ - len).toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}" transform="rotate(-90 ${cx} ${cy})" data-tip-title="${it.label} Severity" data-tip-body="${val} verified finding${val === 1 ? "" : "s"} (${pct}%)"><title>${it.label}: ${val} (${pct}%)</title></circle>`;
        offset += len;
      });
    }
    return `
      <div class="donut-layout chart-wrap-rel">
        <svg viewBox="0 0 152 152" width="152" height="152" role="img" aria-label="Risk severity distribution donut chart">
          ${segs}
          <text x="${cx}" y="${cy - 2}" text-anchor="middle" fill="var(--text-primary)" font-size="24" font-weight="700" font-family="var(--font-mono)">${total}</text>
          <text x="${cx}" y="${cy + 16}" text-anchor="middle" fill="var(--text-muted)" font-size="11">${esc(subtitle || "Findings")}</text>
        </svg>
        <div class="donut-list">
          ${items.map((it) => {
            const val = Number((dist && dist[it.key]) || 0);
            const pct = total ? ((100 * val) / total).toFixed(1) + "%" : "0.0%";
            return `<div class="donut-row">
              <span class="legend-dot" style="background:${it.color}"></span>
              <span class="donut-row-label">${it.label}</span>
              <span class="donut-row-count">${val}</span>
              <span class="donut-row-pct">(${pct})</span>
            </div>`;
          }).join("")}
        </div>
        <div class="chart-float-tip" aria-hidden="true"></div>
      </div>`;
  }

  function attachChartTooltips(root) {
    if (!root) return;
    root.querySelectorAll(".chart-wrap-rel").forEach((wrap) => {
      const tip = wrap.querySelector(".chart-float-tip");
      if (!tip) return;
      wrap.querySelectorAll("[data-tip-title]").forEach((el) => {
        el.addEventListener("mouseenter", (ev) => {
          tip.innerHTML = `<div style="font-weight:600;color:var(--accent-secondary);margin-bottom:2px;">${esc(el.getAttribute("data-tip-title"))}</div><div class="mono" style="font-size:11px;color:var(--text-primary);">${esc(el.getAttribute("data-tip-body"))}</div>`;
          const rect = wrap.getBoundingClientRect();
          const lx = Math.min(rect.width - 180, Math.max(8, ev.clientX - rect.left + 12));
          const ty = Math.max(8, ev.clientY - rect.top - 52);
          tip.style.left = `${lx}px`;
          tip.style.top = `${ty}px`;
          tip.classList.add("visible");
        });
        el.addEventListener("mouseleave", () => tip.classList.remove("visible"));
      });
    });
  }

  function renderHorizBars(rows, labelKey, valKey, fmtFn = fmtCompact, color = "var(--accent-primary)") {
    if (!rows || !rows.length) {
      return `<div class="state-box"><p>No telemetry recorded in selected window.</p></div>`;
    }
    const maxV = Math.max(1, ...rows.map((r) => Number(r[valKey] || 0)));
    return `<div style="display:flex;flex-direction:column;gap:9px;">
      ${rows.slice(0, 8).map((r) => {
        const v = Number(r[valKey] || 0);
        const pct = Math.max(2, (100 * v) / maxV);
        return `<div>
          <div style="display:flex;justify-content:space-between;font-size:12px;margin-bottom:4px;gap:8px;">
            <span class="mono" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--text-primary);" title="${esc(r[labelKey])}">${esc(r[labelKey])}</span>
            <span class="mono" style="color:var(--text-secondary);flex-shrink:0;">${esc(fmtFn(v))}</span>
          </div>
          <div class="progress-track"><div class="progress-fill" style="width:${pct.toFixed(1)}%;background:${color};"></div></div>
        </div>`;
      }).join("")}
    </div>`;
  }

  // ------------------------- Synthetic Fictional Presentation Dataset (Strictly Opt-In) -------------------------
  function getSyntheticDemoOverview() {
    return {
      is_synthetic_demo: true,
      project_id: "DEMO-ACME-01",
      run_id: "RUN-SYNTHETIC-DEMO",
      target_label: "portal.acme-fictional.example (Synthetic Demo)",
      run_status: "running",
      is_live_running: true,
      kpis: {
        active_assessments: { value: 4, sub: "SYNTHETIC DEMO · 12 fictional projects" },
        verified_findings: { value: 18, sub: "SYNTHETIC DEMO · 6 pending review · 9 rejected" },
        risk_score: { value: 6.8, scale: 10, sub: "SYNTHETIC DEMO · Verified severity index" },
        coverage: { value: 84.5, sub: "SYNTHETIC DEMO · 152/180 applicable checked" },
        token_consumption: { session_tokens: 14820000, cache_hit_pct: 84.2, router_online: true, sub: "SYNTHETIC DEMO · 84.2% cache hit" },
      },
      trends: [
        { label: "Nov 02", assessments: 6, findings_all: 22, verified: 9 },
        { label: "Nov 09", assessments: 8, findings_all: 31, verified: 14 },
        { label: "Nov 16", assessments: 9, findings_all: 38, verified: 17 },
        { label: "Nov 23", assessments: 11, findings_all: 42, verified: 19 },
        { label: "Nov 30", assessments: 12, findings_all: 47, verified: 21 },
        { label: "Dec 07", assessments: 10, findings_all: 39, verified: 18 },
      ],
      risk_distribution_verified: { critical: 2, high: 5, medium: 6, low: 3, info: 2 },
      recent_findings: [
        { id: "DEMO-104", title: "Synthetic IDOR in Fictional Account API", severity: "critical", status: "verified", is_verified: true, asset: "api.acme-fictional.example", owner: "AG-08 / AG-12", discovered: "2026-12-11 18:10", cwe: "CWE-639", summary: "Synthetic demonstration record only (not a real target)." },
        { id: "DEMO-103", title: "Synthetic SQL Parameterization Gap in Export", severity: "high", status: "verified", is_verified: true, asset: "console.acme-fictional.example", owner: "AG-11 / AG-12", discovered: "2026-12-11 16:45", cwe: "CWE-89", summary: "Synthetic demonstration record only." },
        { id: "DEMO-102", title: "Synthetic Stored XSS in Profile Bio", severity: "high", status: "in_review", is_verified: false, asset: "portal.acme-fictional.example", owner: "AG-05", discovered: "2026-12-11 14:22", cwe: "CWE-79", summary: "Synthetic demonstration record only." },
        { id: "DEMO-101", title: "Synthetic Permissive CORS Reflection", severity: "medium", status: "verified", is_verified: true, asset: "partner.acme-fictional.example", owner: "AG-04 / AG-12", discovered: "2026-12-10 21:05", cwe: "CWE-942", summary: "Synthetic demonstration record only." },
      ],
      live_activity: [
        { title: "Synthetic Assessment Active", detail: "portal.acme-fictional.example (Demo Only)", stage: "ok", timestamp: "1 min ago" },
        { title: "AG-12 Verification Completed", detail: "DEMO-104 independently verified (SHA-256 sealed)", stage: "ok", timestamp: "4 min ago" },
        { title: "Coverage Ledger Updated", detail: "152/180 methodologies evaluated", stage: "info", timestamp: "9 min ago" },
      ],
      agent_health: { registered: 62, running: 6, spawned_in_run: 14, idle: 56, failed: 0 },
      system_health: [
        { name: "Brain Cortex (Reasoning)", status: "online" },
        { name: "UnifiedBrain (Orchestration)", status: "online" },
        { name: "AG-12 Verifier (Independent)", status: "online" },
        { name: "Knowledge Retrieval (51,000+)", status: "online" },
        { name: "MCP Integration (52 Tools)", status: "online" },
        { name: "LLM Model Router (CTF Router)", status: "online" },
      ],
      platform_inventory: { core_version: "v5.5 Enterprise", registered_agents: 62, installed_tools: 58, kb_total_records: 51763, methodologies_total: 180 },
    };
  }

  // ------------------------- Sidebar & Header Wiring -------------------------
  function syncSidebarActive() {
    const nav = $("sidebar-nav");
    if (!nav) return;
    nav.querySelectorAll(".nav-item[data-nav]").forEach((btn) => {
      const isAct = btn.getAttribute("data-nav") === state.route;
      btn.classList.toggle("active", isAct);
      btn.setAttribute("aria-current", isAct ? "page" : "false");
    });
  }

  function renderSidebar() {
    const nav = $("sidebar-nav");
    if (!nav) return;
    if (state.sidebarBuilt && nav.children.length > 0) {
      syncSidebarActive();
      return;
    }
    state.sidebarBuilt = true;
    const prefs = TE.loadPrefs();
    const collapsedSet = new Set(Array.isArray(prefs.navCollapsedGroups) ? prefs.navCollapsedGroups : []);
    nav.innerHTML = NAV_GROUPS.map((grp) => {
      const isCol = collapsedSet.has(grp.id);
      return `
      <div class="nav-group ${isCol ? "collapsed" : ""}" data-group="${grp.id}">
        <button class="nav-group-header" type="button" data-toggle-group="${grp.id}" aria-expanded="${isCol ? "false" : "true"}">
          <span class="nav-group-label">${grp.label}</span>
          <span class="nav-chevron" aria-hidden="true">${_ic("chevron-down", 12)}</span>
        </button>
        <div class="nav-group-items">
          <div class="nav-group-items-inner">
            ${grp.items.map((it) => `
              <button type="button" class="nav-item ${state.route === it.id ? "active" : ""}" data-nav="${it.id}" title="${esc(it.label)}" aria-current="${state.route === it.id ? "page" : "false"}">
                ${ICONS[it.icon] || ""}
                <span class="nav-label">${esc(it.label)}</span>
                ${it.liveDot ? `<span class="nav-live-dot" title="Live telemetry stream"></span>` : ""}
              </button>
            `).join("")}
          </div>
        </div>
      </div>
    `;
    }).join("");

    nav.querySelectorAll("[data-toggle-group]").forEach((btn) => {
      btn.onclick = () => {
        const g = btn.closest(".nav-group");
        const gid = btn.getAttribute("data-toggle-group");
        const collapsed = g.classList.toggle("collapsed");
        btn.setAttribute("aria-expanded", collapsed ? "false" : "true");
        const curPrefs = TE.loadPrefs();
        const curSet = new Set(Array.isArray(curPrefs.navCollapsedGroups) ? curPrefs.navCollapsedGroups : []);
        if (collapsed) curSet.add(gid);
        else curSet.delete(gid);
        TE.savePrefs({ navCollapsedGroups: Array.from(curSet) });
      };
    });

    nav.querySelectorAll("[data-nav]").forEach((btn) => {
      btn.onclick = () => navigate(btn.getAttribute("data-nav"));
    });

    const syncScrollShadow = () => {
      nav.classList.toggle("has-scroll-top", nav.scrollTop > 4);
      nav.classList.toggle("has-scroll-bottom", (nav.scrollHeight - nav.clientHeight - nav.scrollTop) > 4);
    };
    nav.addEventListener("scroll", syncScrollShadow, { passive: true });
    requestAnimationFrame(syncScrollShadow);
  }

  function updateSidebarFooter(inv, runId, isLive) {
    document.body.classList.toggle("strix-has-live-run", Boolean(isLive));
    if (!inv) return;
    if ($("pf-agents")) $("pf-agents").textContent = fmtNum(inv.registered_agents || 62);
    if ($("pf-tools")) $("pf-tools").textContent = inv.installed_tools ? `${inv.installed_tools}/${inv.cataloged_tools || inv.installed_tools}` : "—";
    if ($("pf-kb")) $("pf-kb").textContent = fmtCompact(inv.kb_total_records || 0);
    if ($("pf-methods")) $("pf-methods").textContent = fmtNum(inv.platform_methodologies_total || inv.methodologies_total || 228);
    if ($("sidebar-run-pill")) {
      const runLbl = normStandby(runId ? redactTarget(runId) : "", "Standby");
      $("sidebar-run-pill").textContent = runLbl;
      $("sidebar-run-pill").title = runLbl;
    }
    const badge = $("pf-status-badge");
    if (badge) {
      badge.className = `badge ${isLive ? "st-running" : "st-online"}`;
      badge.textContent = isLive ? "Active Run" : "Online";
    }
  }

  function populateProjectsDropdown(projects, activePid) {
    const sel = $("project-select");
    if (!Array.isArray(projects)) return;
    const cleanId = (v) => {
      const s = String(v || "").trim();
      return (!s || s === "—" || s.toUpperCase() === "UNKNOWN" || s.toUpperCase() === "N/A") ? "" : s;
    };
    state.projectsList = projects.slice(0, 500);
    const normActive = cleanId(activePid);
    const prev = cleanId(state.projectId) || normActive;
    state.projectId = cleanId(state.projectId) || normActive;
    if (sel) {
      sel.innerHTML = state.projectsList.map((p) => {
        const pid = p.project_id || p.id || "";
        const rawLbl = cleanId(p.target_label) || cleanId(p.target) || pid;
        const lbl = redactTarget(rawLbl);
        return `<option value="${esc(pid)}" ${pid === prev ? "selected" : ""}>${esc(lbl)} (${esc(pid)})</option>`;
      }).join("") || `<option value="">No projects found</option>`;
    }
    updateProjectPickerButton();
    renderProjectPickerMenu();
  }

  function updateProjectPickerButton() {
    const list = state.projectsList || [];
    const cur = list.find((p) => (p.project_id || p.id) === state.projectId) || list[0] || null;
    const btn = $("project-picker-btn");
    const dot = $("project-picker-dot");
    const lbl = $("project-picker-label");
    const pill = $("project-picker-live-pill");
    if (!btn || !lbl) return;
    if (!cur) {
      lbl.textContent = "No projects";
      if (dot) dot.style.display = "none";
      if (pill) pill.style.display = "none";
      btn.classList.remove("is-live");
      return;
    }
    const cleanLbl = (v) => {
      const s = String(v || "").trim();
      return (!s || s === "—" || s.toUpperCase() === "UNKNOWN" || s.toUpperCase() === "N/A") ? "" : s;
    };
    const isLive = Boolean(cur.is_live || String(cur.run_status || cur.status || "").toLowerCase() === "running");
    const baseName = redactTarget(cleanLbl(cur.target_label) || cleanLbl(cur.target) || cleanLbl(cur.project_id) || "Active Project");
    const name = cur.session_name && !baseName.includes(cur.session_name) ? `${cur.session_name} (${baseName})` : baseName;
    lbl.textContent = name;
    lbl.title = `${name} (${cur.project_id || ""})`;
    btn.classList.toggle("is-live", isLive);
    if (dot) dot.style.display = isLive ? "inline-block" : "none";
    if (pill) pill.style.display = isLive ? "inline-flex" : "none";
  }

  function positionProjectPickerMenu() {
    const btn = $("project-picker-btn");
    const menu = $("project-picker-menu");
    if (!btn || !menu) return;
    const hdrLeft = $("project-picker-wrap") && $("project-picker-wrap").parentElement;
    if (hdrLeft) {
      hdrLeft.scrollTop = 0;
      hdrLeft.scrollLeft = 0;
    }
    const rect = btn.getBoundingClientRect();
    const menuW = Math.min(400, Math.max(240, window.innerWidth - 24));
    const left = Math.max(8, Math.min(Math.round(rect.left), window.innerWidth - menuW - 8));
    const top = Math.max(8, Math.round(rect.bottom + 6));
    menu.style.width = `${menuW}px`;
    menu.style.left = `${left}px`;
    menu.style.top = `${top}px`;
    menu.style.maxHeight = `${Math.max(180, Math.min(460, window.innerHeight - top - 16))}px`;
  }

  function renderProjectPickerMenu(filterText = "") {
    const menu = $("project-picker-menu");
    if (!menu) return;
    const list = state.projectsList || [];
    const ql = (filterText || "").toLowerCase();
    const filtered = list.filter((p) => {
      if (!ql) return true;
      return `${p.session_name || ""} ${p.target_label || ""} ${p.target || ""} ${p.project_id || ""} ${p.run_id || ""}`.toLowerCase().includes(ql);
    });
    const liveItems = filtered.filter((p) => Boolean(p.is_live || String(p.run_status || p.status || "").toLowerCase() === "running"));
    const otherItems = filtered.filter((p) => !liveItems.includes(p));

    const cleanOptLbl = (v) => {
      const s = String(v || "").trim();
      return (!s || s === "—" || s.toUpperCase() === "UNKNOWN" || s.toUpperCase() === "N/A") ? "" : s;
    };
    const renderOpt = (p, isLive) => {
      const pid = p.project_id || p.id || "";
      const baseName = redactTarget(cleanOptLbl(p.target_label) || cleanOptLbl(p.target) || pid);
      const name = p.session_name && !baseName.includes(p.session_name) ? `${p.session_name} (${baseName})` : baseName;
      const st = String(p.run_status || p.status || "idle").toLowerCase();
      const selected = pid === state.projectId;
      return `
        <button type="button" class="project-picker-opt ${selected ? "selected" : ""} ${isLive ? "live-opt" : ""}" data-pick-header-proj="${esc(pid)}" role="option" aria-selected="${selected ? "true" : "false"}">
          <span style="display:flex;align-items:center;gap:9px;min-width:0;flex:1;">
            ${isLive ? `<span class="live-blink-dot" aria-hidden="true"></span>` : `<span class="status-dot ${st === "completed" ? "" : (st === "interrupted" ? "warn" : "muted")}" aria-hidden="true"></span>`}
            <span style="display:flex;flex-direction:column;min-width:0;">
              <span style="font-size:12.5px;font-weight:600;color:var(--text-primary);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${esc(name)}</span>
              <span class="mono" style="font-size:10.5px;color:var(--text-muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${esc(redactTarget(pid))}${p.run_id ? ` · ${esc(p.run_id)}` : ""}${p.session_name ? ` · ${esc(p.session_name)}` : ""}</span>
            </span>
          </span>
          ${isLive
            ? `<span class="proj-live-pill">LIVE</span>`
            : `<span class="badge st-muted" style="font-size:10px;padding:1px 6px;">${esc(st)}</span>`
          }
        </button>
      `;
    };

    const existingInput = $("project-picker-search-input");
    const keepFocus = existingInput && document.activeElement === existingInput;
    if (!existingInput) {
      menu.innerHTML = `
        <div class="project-picker-search">
          <input id="project-picker-search-input" class="input" style="width:100%;height:28px;font-size:12px;" placeholder="Filter projects or targets..." value="${esc(filterText)}" />
        </div>
        <div id="project-picker-list" class="project-picker-list"></div>
      `;
      $("project-picker-search-input").oninput = (e) => renderProjectPickerMenu(e.target.value);
      $("project-picker-search-input").onclick = (e) => e.stopPropagation();
    }

    const listEl = $("project-picker-list");
    if (!listEl) return;
    let html = "";
    if (liveItems.length) {
      html += `<div class="project-picker-section"><span class="live-blink-dot" style="width:6px;height:6px;"></span>LIVE ASSESSMENTS (${liveItems.length})</div>`;
      html += liveItems.map((p) => renderOpt(p, true)).join("");
    }
    if (otherItems.length) {
      html += `<div class="project-picker-section" style="margin-top:${liveItems.length ? "6px" : "0"};">RECENT PROJECTS (${otherItems.length})</div>`;
      html += otherItems.map((p) => renderOpt(p, false)).join("");
    }
    if (!html) {
      html = `<div style="padding:14px;text-align:center;color:var(--text-muted);font-size:12px;">No matching projects</div>`;
    }
    listEl.innerHTML = html;

    listEl.querySelectorAll("[data-pick-header-proj]").forEach((opt) => {
      opt.onclick = () => {
        const pid = opt.getAttribute("data-pick-header-proj");
        selectProject(pid);
        closeProjectPicker();
      };
    });
    if (keepFocus && $("project-picker-search-input")) {
      try { $("project-picker-search-input").focus({ preventScroll: true }); } catch (_) { $("project-picker-search-input").focus(); }
    }
  }

  function closeProjectPicker() {
    const menu = $("project-picker-menu");
    const btn = $("project-picker-btn");
    if (menu) menu.classList.remove("open");
    if (btn) btn.setAttribute("aria-expanded", "false");
  }

  function selectProject(pid) {
    const cleanPid = (!pid || String(pid).trim().toUpperCase() === "UNKNOWN" || String(pid).trim().toUpperCase() === "N/A") ? "" : String(pid).trim();
    if (!cleanPid || cleanPid === state.projectId) return;
    state.projectId = cleanPid;
    state.selectedAssessmentId = cleanPid;
    state.overview = null;
    if ($("project-select")) $("project-select").value = pid;
    updateProjectPickerButton();
    renderProjectPickerMenu();
    invalidateCache();
    connectLiveStream(pid, true);
    renderPage({ force: true });
    const iframe = $("brain-iframe");
    if (iframe && iframe.contentWindow) {
      try { iframe.contentWindow.postMessage({ type: "strix:brain-command", projectId: state.projectId }, window.location.origin); } catch (_) {}
    }
  }

  // ------------------------- Drawer & Modal -------------------------
  function openDrawer(title, htmlContent) {
    state._lastDrawerOpener = document.activeElement;
    $("drawer-title").textContent = title;
    $("drawer-body").innerHTML = htmlContent;
    $("detail-drawer").classList.add("open");
    const closeBtn = $("btn-drawer-close");
    if (closeBtn) setTimeout(() => closeBtn.focus(), 20);
  }
  window.StrixOpenDrawer = openDrawer;

  function _hidePopover(el) {
    if (!el) return;
    try {
      if (typeof el.hidePopover === "function" && el.matches && el.matches(":popover-open")) {
        el.hidePopover();
      }
    } catch (_) {}
    el.classList.remove("open");
  }

  function closeDrawer() {
    const dr = $("detail-drawer");
    const wasOpen = dr && dr.classList.contains("open");
    if (dr) dr.classList.remove("open");
    if (window.StrixDocsStudio && typeof window.StrixDocsStudio.disposeDrawer === "function") {
      try { window.StrixDocsStudio.disposeDrawer(); } catch (_) {}
    }
    if (wasOpen && state._lastDrawerOpener && state._lastDrawerOpener.isConnected) {
      try { state._lastDrawerOpener.focus(); } catch (_) {}
      state._lastDrawerOpener = null;
    }
  }

  function openModal(title, htmlContent) {
    state._lastModalOpener = document.activeElement;
    $("modal-title").textContent = title;
    $("modal-body").innerHTML = htmlContent;
    $("global-modal").classList.add("open");
    const closeBtn = $("btn-modal-close");
    if (closeBtn) setTimeout(() => closeBtn.focus(), 20);
  }

  function closeModal() {
    const m = $("global-modal");
    const wasOpen = m && m.classList.contains("open");
    if (m) m.classList.remove("open");
    if (wasOpen && state._lastModalOpener && state._lastModalOpener.isConnected) {
      try { state._lastModalOpener.focus(); } catch (_) {}
      state._lastModalOpener = null;
    }
  }

  async function runExhaustiveVerification(findingIds = null, triggerBtn = null, opts = {}) {
    const origLabel = triggerBtn ? triggerBtn.innerHTML : "";
    if (triggerBtn) {
      triggerBtn.disabled = true;
      triggerBtn.textContent = "Testing all possibilities...";
    }
    try {
      const payload = {
        project_id: state.projectId,
        include_inconclusive: true,
        max_findings: findingIds && findingIds.length ? Math.max(5, findingIds.length) : 30,
      };
      if (findingIds && findingIds.length) payload.finding_ids = findingIds;
      const res = await apiPost("/api/ui/verify-unverified", payload);
      const cnt = (res && res.counts) || {};
      invalidateCache();
      toast(`Exhaustive Verification: tested ${cnt.tested || 0} (${cnt.confirmed || 0} confirmed · ${cnt.false_positive || 0} FP · ${cnt.inconclusive || 0} inconclusive)`);
      if (opts && opts.closeDrawer) closeDrawer();
      await renderPage({ silent: false, force: true });
      return res;
    } catch (err) {
      toast(`Verification error: ${err.message}`, "error");
      return null;
    } finally {
      if (triggerBtn) {
        triggerBtn.disabled = false;
        triggerBtn.innerHTML = origLabel;
      }
    }
  }

  function _stripMdFences(raw) {
    const s = String(raw || "");
    if (!s.includes("```")) return s.trim();
    return s.replace(/^[ \t]*```[A-Za-z0-9_.+-]*[ \t]*\r?\n?/gm, "").trim();
  }

  function _detectCodeLang(raw) {
    const m = String(raw || "").match(/^[ \t]*```([A-Za-z0-9_.+-]+)/m);
    return m ? m[1].toLowerCase() : "code";
  }

  function _formatInlineCode(raw) {
    let s = esc(raw || "");
    if (s.includes("`")) {
      s = s.replace(/`([^`\n]{1,220})`/g, '<code class="fnd-inline-code">$1</code>');
    }
    if (s.includes("**")) {
      s = s.replace(/\*\*([^*\n]{1,180})\*\*/g, "<strong>$1</strong>");
    }
    return s;
  }

  function _copyToClipboard(text, okMsg) {
    const val = String(text || "");
    if (!val) { toast("Nothing to copy."); return; }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(val).then(() => toast(okMsg)).catch(() => {
        toast("Clipboard permission denied.");
      });
    } else {
      try {
        const ta = document.createElement("textarea");
        ta.value = val;
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        document.execCommand("copy");
        ta.remove();
        toast(okMsg);
      } catch (_) {
        toast("Clipboard unavailable.");
      }
    }
  }

  function _buildFindingMarkdown(f) {
    const lines = [
      `# ${f.id} — ${redactTarget(f.title)}`,
      "",
      `- **Severity:** ${String(f.severity || "info").toUpperCase()}${f.cvss_score ? ` (CVSS ${f.cvss_score})` : ""}`,
      `- **Verification State:** ${f.verification_state_8 || f.status || "not_verified"}`,
      `- **Endpoint / Asset:** \`${f.http_method ? `${f.http_method} ` : ""}${redactTarget(f.asset)}\``,
      `- **CWE:** ${f.cwe || "Unmapped"}`,
      `- **Reviewer Attribution:** ${f.reviewer_attribution || (f.is_verified ? f.owner_full : "None")}`,
      "",
      "## Description",
      f.summary || "No technical description recorded.",
    ];
    if (f.technical_analysis && f.technical_analysis !== f.summary) {
      lines.push("", "## Technical Analysis", f.technical_analysis);
    }
    if (f.security_impact) {
      lines.push("", "## Security Impact", f.security_impact);
    }
    if (f.evidence_observations) {
      lines.push("", "## Recorded Evidence & Observations", "```text", _stripMdFences(f.evidence_observations), "```");
    }
    if (f.reproduction || f.poc_code) {
      lines.push("", `## Proof of Concept (${f.is_verified ? "AG-12 Verified Reproduction" : "Recorded Proposer PoC"})`);
      if (f.reproduction) lines.push(_stripMdFences(f.reproduction));
      if (f.poc_code) {
        const lang = _detectCodeLang(f.poc_code);
        lines.push("", "```" + (lang === "code" ? "" : lang), _stripMdFences(f.poc_code), "```");
      }
    }
    if (f.counterevidence) {
      lines.push("", "## Counterevidence & Verification Notes", f.counterevidence);
    }
    if (f.remediation) {
      lines.push("", "## Remediation Guidance", f.remediation);
    }
    return lines.join("\n");
  }

  function openFindingDrawer(f) {
    const att = Array.isArray(f.attempted_possibilities) ? f.attempted_possibilities : [];
    const plan = (f.verification_plan && Array.isArray(f.verification_plan.possibilities)) ? f.verification_plan.possibilities : [];
    const revHist = Array.isArray(f.review_history) ? f.review_history : [];
    const dupInd = f.duplicate_indicator && typeof f.duplicate_indicator === "object" ? f.duplicate_indicator : {};
    const fresh = f.data_freshness && typeof f.data_freshness === "object" ? f.data_freshness : {};
    const v8 = f.verification_state_8 || f.status || "not_verified";
    const evAvail = f.evidence_availability || (f.evidence_available ? "sealed" : "none");
    const canVerify = !f.is_verified && f.status !== "rejected";
    const hasPoc = Boolean(f.reproduction || f.poc_code);
    const cleanPocCode = _stripMdFences(f.poc_code || "");
    const cleanPocSteps = _stripMdFences(f.reproduction || "");
    const cleanObs = _stripMdFences(f.evidence_observations || "");
    const codeLang = _detectCodeLang(f.poc_code || "");
    const epDisplay = `${f.http_method ? `${f.http_method} ` : ""}${redactTarget(f.asset)}`;

    openDrawer(`${f.id} — ${redactTarget(f.title)}`, `
      <div style="display:flex;gap:7px;flex-wrap:wrap;align-items:center;margin-bottom:10px;">
        ${sevBadge(f.severity)} ${statusBadge(v8)}
        ${f.cvss_score ? `<span class="badge mono">CVSS ${esc(f.cvss_score)}</span>` : ""}
        ${f.cwe ? `<span class="badge mono">${esc(f.cwe)}</span>` : ""}
        ${hasPoc ? `<span class="fnd-poc-pill">PoC Recorded</span>` : ""}
        ${evAvail === "sealed" ? `<span class="badge st-verified">Evidence Sealed</span>` : (evAvail === "integrity_error" ? `<span class="badge st-error">Evidence Integrity Error</span>` : (evAvail === "proposer_only" ? `<span class="badge st-pending">Proposer Evidence Only</span>` : `<span class="badge st-muted">No Evidence Ref</span>`))}
        ${dupInd.is_merged_duplicate ? `<span class="badge st-info">Merged +${fmtNum(dupInd.merged_count || 1)}</span>` : ""}
      </div>

      <div class="fnd-drawer-actions">
        <button type="button" class="btn btn-sm btn-primary" id="btn-drawer-design-one" title="Open this finding in the 10-Template Report Designer">${_ic("file-text", 13)} Design Report</button>
        ${hasPoc ? `<button type="button" class="btn btn-sm" id="btn-drawer-copy-poc" title="Copy recorded PoC script / reproduction steps">${_ic("copy", 13)} Copy PoC</button>` : ""}
        <button type="button" class="btn btn-sm" id="btn-drawer-copy-md" title="Copy complete Native-STRIX Markdown vulnerability report">Copy Markdown</button>
        ${canVerify ? `<button type="button" class="btn btn-sm" id="btn-drawer-verify-one" style="margin-left:auto;">Test Every Possibility</button>` : ""}
      </div>

      <div class="fnd-drawer-tabs" role="tablist" aria-label="Finding inspector tabs">
        <button type="button" role="tab" aria-selected="true" class="fnd-drawer-tab active" data-fnd-dtab="tech">Technical &amp; PoC${hasPoc ? " · PoC" : ""}</button>
        <button type="button" role="tab" aria-selected="false" class="fnd-drawer-tab" data-fnd-dtab="audit">AG-12 Audit &amp; Trace (${revHist.length})</button>
      </div>

      <div id="fnd-dpanel-tech">
        <div class="card" style="margin-bottom:12px;">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:6px;flex-wrap:wrap;">
            <div class="card-title" style="margin:0;">Summary &amp; Affected Endpoint</div>
            <span class="mono" style="font-size:11px;color:var(--accent-primary);word-break:break-all;">${esc(epDisplay)}</span>
          </div>
          <p style="margin:0;color:var(--text-secondary);white-space:pre-wrap;line-height:1.58;font-size:12.8px;">${_formatInlineCode(f.summary || "No detailed description recorded in source database.")}</p>
        </div>

        ${(f.technical_analysis && f.technical_analysis.trim() !== (f.summary || "").trim()) ? `
        <div class="card" style="margin-bottom:12px;">
          <div class="card-title" style="margin-bottom:6px;">Technical Analysis</div>
          <p style="margin:0;color:var(--text-secondary);white-space:pre-wrap;line-height:1.58;font-size:12.6px;">${_formatInlineCode(f.technical_analysis)}</p>
        </div>` : ""}

        ${f.security_impact ? `
        <div class="card" style="margin-bottom:12px;">
          <div class="card-title" style="margin-bottom:6px;">${f.status === "rejected" ? "Original Claimed Impact (Rejected / False Positive)" : "Security Impact"}</div>
          <p style="margin:0;color:var(--text-secondary);white-space:pre-wrap;line-height:1.58;font-size:12.6px;">${_formatInlineCode(f.security_impact)}</p>
        </div>` : ""}

        ${hasPoc ? `
        <div class="card" style="margin-bottom:12px;border-color:color-mix(in srgb, var(--accent-primary) 45%, var(--border-default));">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:8px;flex-wrap:wrap;">
            <div class="card-title" style="margin:0;">Proof of Concept</div>
            <span class="badge ${f.is_verified ? "st-verified" : "st-pending"}">${f.is_verified ? "AG-12 Verified Reproduction" : `Recorded Proposer PoC — ${esc(v8)}`}</span>
          </div>
          ${cleanPocSteps ? `<div class="fnd-poc-steps" style="margin-bottom:${cleanPocCode ? "10px" : "0"};">${_formatInlineCode(cleanPocSteps)}</div>` : ""}
          ${cleanPocCode ? `
            <div class="fnd-code-wrap">
              <div class="fnd-code-bar">
                <span>${esc(codeLang.toUpperCase())} · Recorded Verification Script</span>
                <button type="button" class="btn btn-sm" id="btn-drawer-copy-code" style="padding:2px 8px;font-size:11px;">Copy Code</button>
              </div>
              <pre class="fnd-code-pre">${esc(cleanPocCode)}</pre>
            </div>
          ` : ""}
        </div>` : `
        <div class="card" style="margin-bottom:12px;">
          <div class="card-title" style="margin-bottom:4px;">Proof of Concept</div>
          <p class="muted" style="margin:0;font-size:12px;">No reproduction steps or PoC script recorded in source database for this item (zero fabrication enforced).</p>
        </div>`}

        ${cleanObs ? `
        <div class="card" style="margin-bottom:12px;">
          <div class="card-title" style="margin-bottom:6px;">Recorded Evidence &amp; Observations</div>
          <pre class="fnd-code-pre" style="background:var(--surface-input);border:1px solid var(--border-subtle);border-radius:var(--radius-sm);">${esc(cleanObs)}</pre>
        </div>` : ""}

        ${f.counterevidence ? `
        <div class="card" style="margin-bottom:12px;">
          <div class="card-title" style="margin-bottom:6px;">Counterevidence &amp; Verification Notes</div>
          <p style="margin:0;color:var(--text-secondary);white-space:pre-wrap;line-height:1.55;font-size:12.5px;">${_formatInlineCode(f.counterevidence)}</p>
        </div>` : ""}

        ${f.remediation ? `
        <div class="card" style="margin-bottom:12px;">
          <div class="card-title" style="margin-bottom:6px;">Remediation Guidance</div>
          <p style="margin:0;color:var(--text-secondary);white-space:pre-wrap;line-height:1.58;font-size:12.6px;">${_formatInlineCode(f.remediation)}</p>
        </div>` : ""}
      </div>

      <div id="fnd-dpanel-audit" hidden>
        <div class="card" style="margin-bottom:12px;">
          <div class="card-title" style="margin-bottom:8px;">Provenance &amp; Verification Audit</div>
          <div style="display:grid;grid-template-columns:145px 1fr;gap:6px;font-size:12.5px;">
            <span class="muted">Verification State</span><span>${statusBadge(v8)} <span class="mono muted" style="font-size:11px;">(${esc(v8)})</span></span>
            <span class="muted">Asset / Endpoint</span><span class="mono" style="word-break:break-all;">${esc(epDisplay)}</span>
            <span class="muted">Reviewer Attribution</span><span>${esc(f.reviewer_attribution || (f.is_verified ? f.owner_full : "None (no independent AG-12 review)"))}</span>
            <span class="muted">Original Proposer</span><span>${esc(f.proposer_agent || f.owner_full || f.owner || "—")}</span>
            <span class="muted">Review Timestamp</span><span class="mono">${esc(f.review_timestamp ? fmtTime(f.review_timestamp) : "Not reviewed")}</span>
            <span class="muted">Finding Observed</span><span class="mono">${esc(fmtTime(f.discovered))}</span>
            <span class="muted">Evidence Availability</span><span class="mono">${esc(evAvail)}</span>
            ${f.validation_method ? `<span class="muted">Validation Method</span><span class="mono">${esc(f.validation_method)}</span>` : ""}
            ${f.unverified_reason_code ? `<span class="muted">Reason Code</span><span class="mono">${esc(f.unverified_reason_code)}${f.unverified_reason_detail ? " — " + esc(f.unverified_reason_detail) : ""}</span>` : ""}
            ${f.review_error ? `<span class="muted" style="color:var(--status-error);">Review Error</span><span class="mono" style="color:var(--status-error);">${esc(f.review_error)}</span>` : ""}
            ${dupInd.note || (dupInd.merged_finding_ids && dupInd.merged_finding_ids.length > 1) ? `<span class="muted">Duplicate Indicator</span><span class="mono">${esc(dupInd.note || (dupInd.merged_finding_ids || []).join(", "))}</span>` : ""}
            ${fresh.snapshot_generated_at ? `<span class="muted">Data Freshness</span><span class="mono">${esc(fmtTime(fresh.snapshot_generated_at))} (${esc(fresh.run_status || "unknown")})</span>` : ""}
            ${f.seal_sha256 ? `<span class="muted">Evidence Seal</span><span class="mono" style="font-size:11px;word-break:break-all;">${esc(f.seal_sha256)}</span>` : ""}
            <span class="muted">Classification</span><span>${f.is_verified ? "Independently Verified (AG-12 internal verification — distinct from external bounty acceptance)" : esc(f.classification || "Unverified / Candidate / Review")}</span>
          </div>
        </div>
        ${revHist.length ? `
        <div class="card" style="margin-bottom:12px;">
          <div class="card-title" style="margin-bottom:8px;">Review History (${revHist.length})</div>
          <div class="sys-health-list">
            ${revHist.map((rh) => `
              <div class="sys-health-row" style="align-items:flex-start;gap:8px;">
                <div style="min-width:0;">
                  <div class="mono" style="font-size:11.5px;font-weight:600;">${esc(rh.verification_id || rh.task_id || rh.event_type || rh.kind)} · ${esc(rh.verdict || rh.status || "")}</div>
                  <div style="font-size:11.5px;color:var(--text-secondary);">Actor: ${esc(rh.actor || "—")} ${rh.timestamp ? `· ${esc(fmtTime(rh.timestamp))}` : ""}</div>
                  ${rh.summary ? `<div class="muted" style="font-size:11px;">${esc(rh.summary)}</div>` : ""}
                </div>
                ${rh.seal_sha256 ? `<span class="badge st-muted mono">${esc(rh.seal_sha256.slice(0, 10))}</span>` : ""}
              </div>
            `).join("")}
          </div>
        </div>` : ""}
        ${(att.length || plan.length) ? `
        <div class="card" style="margin-bottom:12px;">
          <div class="card-title" style="margin-bottom:8px;">Exhaustive Verification Possibilities (${att.length ? `${att.length} tested` : `${plan.length} planned`})</div>
          ${att.length ? `
            <div class="sys-health-list" style="margin-bottom:8px;">
              ${att.map((a) => `
                <div class="sys-health-row" style="align-items:flex-start;gap:8px;">
                  <div style="min-width:0;">
                    <div class="mono" style="font-size:11.5px;font-weight:600;">${esc(a.vector_id || a.vuln_class || "check")} ${a.http_status != null ? `· HTTP ${esc(a.http_status)}` : ""}</div>
                    <div style="font-size:11.5px;color:var(--text-secondary);">${esc(a.description || "")}</div>
                    ${a.reason ? `<div class="mono muted" style="font-size:11px;">${esc(a.reason)}</div>` : ""}
                  </div>
                  ${statusBadge(a.status === "REPRODUCED" ? "verified" : (a.status === "CONTROL_ENFORCED" ? "rejected" : "inconclusive"))}
                </div>
              `).join("")}
            </div>
          ` : `
            <div class="sys-health-list">
              ${plan.map((p) => `
                <div class="sys-health-row">
                  <span style="font-size:12px;"><strong class="mono">${esc(p.vector_id)}</strong> — ${esc(p.description)}</span>
                  <span class="badge st-pending">${esc(p.method || "PROBE")}</span>
                </div>
              `).join("")}
            </div>
          `}
        </div>` : ""}
        <div class="card">
          <div class="card-header">
            <h4 class="card-title">Deep Investigation Trace</h4>
            <button type="button" class="btn btn-sm" id="btn-drawer-inv-hist">Load Investigation Trace</button>
          </div>
          <div id="drawer-inv-hist-body" class="muted" style="font-size:12px;">Click "Load Investigation Trace" to query deep recursive investigation history for ${esc(f.id)}.</div>
        </div>
      </div>
    `);

    const drawerEl = $("drawer-body");
    if (drawerEl) {
      drawerEl.querySelectorAll("[data-fnd-dtab]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const target = btn.getAttribute("data-fnd-dtab");
          drawerEl.querySelectorAll("[data-fnd-dtab]").forEach((b) => {
            const act = b.getAttribute("data-fnd-dtab") === target;
            b.classList.toggle("active", act);
            b.setAttribute("aria-selected", String(act));
          });
          const pTech = $("fnd-dpanel-tech");
          const pAud = $("fnd-dpanel-audit");
          if (pTech) pTech.hidden = target !== "tech";
          if (pAud) pAud.hidden = target !== "audit";
        });
      });
    }
    if ($("btn-drawer-design-one")) {
      $("btn-drawer-design-one").onclick = () => {
        state.docsInitialTab = "designer";
        state.designerPreselectedFindings = [f.id];
        closeDrawer();
        navigate("reports");
      };
    }
    if ($("btn-drawer-copy-poc")) {
      $("btn-drawer-copy-poc").onclick = () => _copyToClipboard(cleanPocCode || cleanPocSteps, `Copied PoC for ${f.id}`);
    }
    if ($("btn-drawer-copy-code")) {
      $("btn-drawer-copy-code").onclick = () => _copyToClipboard(cleanPocCode, `Copied PoC code for ${f.id}`);
    }
    if ($("btn-drawer-copy-md")) {
      $("btn-drawer-copy-md").onclick = () => _copyToClipboard(_buildFindingMarkdown(f), `Copied Markdown dossier for ${f.id}`);
    }
    if ($("btn-drawer-verify-one")) {
      $("btn-drawer-verify-one").onclick = () => runExhaustiveVerification([f.id], $("btn-drawer-verify-one"), { closeDrawer: true });
    }
    const invBtn = $("btn-drawer-inv-hist");
    if (invBtn) {
      invBtn.onclick = async () => {
        const box = $("drawer-inv-hist-body");
        if (box) box.textContent = "Loading deep investigation trace...";
        try {
          const hist = await apiGet(`/api/investigation/finding/${encodeURIComponent(f.id)}?project_id=${encodeURIComponent(state.projectId)}`);
          if (box) box.innerHTML = `<pre class="pre-code">${esc(JSON.stringify(hist, null, 2))}</pre>`;
        } catch (e) {
          if (box) box.textContent = `No deep investigation trace recorded (${e.message}).`;
        }
      };
    }
  }

  // ------------------------- Quick Theme Popover -------------------------
  function renderQuickThemePopover() {
    const pop = $("theme-popover");
    if (!pop) return;
    const prefs = TE.loadPrefs();
    const activeId = TE.getPreviewThemeId() || prefs.theme;
    const darkThemes = TE.DARK_THEMES || TE.THEMES.filter((t) => !t.isLight);
    const lightThemes = TE.LIGHT_THEMES || TE.THEMES.filter((t) => t.isLight);
    const renderItem = (t) => `
      <button type="button" class="popover-item ${t.id === activeId ? "active" : ""}" data-quick-theme="${t.id}" role="menuitem">
        <span style="display:flex;align-items:center;gap:8px;min-width:0;">
          <span style="display:inline-flex;gap:2px;">
            <span class="theme-swatch" style="width:12px;height:12px;background:${t.bg};"></span>
            <span class="theme-swatch" style="width:12px;height:12px;background:${t.accentPrimary};"></span>
            <span class="theme-swatch" style="width:12px;height:12px;background:${t.accentSecondary};"></span>
          </span>
          <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${esc(t.shortName)}</span>
        </span>
        ${t.isDefault
          ? `<span class="badge st-info" style="font-size:9.5px;padding:1px 5px;">Obsidian</span>`
          : (t.isLight ? `<span class="badge st-pending" style="font-size:9.5px;padding:1px 5px;">Light</span>` : "")}
      </button>
    `;
    pop.innerHTML = `
      <div style="padding:4px 8px 8px;border-bottom:1px solid var(--border-subtle);margin-bottom:6px;display:flex;justify-content:space-between;align-items:center;">
        <strong style="font-size:12px;">Themes (10 Dark + 1 Light)</strong>
        <button type="button" class="card-link" id="pop-open-appearance">Customize ${_ic("arrow-right", 12)}</button>
      </div>
      <div class="popover-section-label">${_ic("moon", 11)} Dark Themes (${darkThemes.length})</div>
      ${darkThemes.map(renderItem).join("")}
      ${lightThemes.length ? `
        <div class="popover-section-label" style="margin-top:6px;">${_ic("sun", 11)} Optional Light Theme</div>
        ${lightThemes.map(renderItem).join("")}
      ` : ""}
    `;
    pop.querySelectorAll("[data-quick-theme]").forEach((btn) => {
      btn.onclick = () => {
        const tid = btn.getAttribute("data-quick-theme");
        TE.applyTheme(tid);
        _hidePopover(pop);
        toast(`Theme applied: ${TE.getTheme(tid).name}`);
        if (state.route === "settings") renderPage();
      };
    });
    const cust = $("pop-open-appearance");
    if (cust) {
      cust.onclick = () => {
        _hidePopover(pop);
        navigate("settings", "appearance");
      };
    }
  }

  // ------------------------- PAGE 1: INTELLIGENT OVERVIEW -------------------------
  async function renderOverview() {
    const container = $("page-container");
    container.classList.remove("flush");
    const prefs = TE.loadPrefs();
    if (!(prefs.presentationMode && prefs.presentationDemoData)
        && window.StrixObservabilityViews
        && window.StrixObservabilityViews.renderIntelligentOverview) {
      await window.StrixObservabilityViews.renderIntelligentOverview({
        projectId: state.projectId,
        subTab: state.subTab,
        apiGet,
        navigate,
        openReportDesigner: () => {
          state.docsInitialTab = "designer";
          navigate("reports");
        },
        redactTarget,
        reload: (force) => { invalidateCache(); renderPage({ silent: false, force: !!force }); },
        onLegacyOverview: (data) => {
          state.overview = data;
          if (data.project_id) {
            state.apiCache.set(`/api/ui/overview-summary?project_id=${encodeURIComponent(data.project_id)}&trend_mode=${encodeURIComponent(state.trendMode)}`, { ts: Date.now(), data });
          }
          state.lastUpdated = data.generated_at;
          populateProjectsDropdown(data.available_projects, data.project_id);
          updateSidebarFooter(data.platform_inventory, data.run_id, data.is_live_running);
        },
      });
      return;
    }
    let data = null;
    if (prefs.presentationMode && prefs.presentationDemoData) {
      data = getSyntheticDemoOverview();
    } else {
      try {
        const q = `?project_id=${encodeURIComponent(state.projectId)}&trend_mode=${encodeURIComponent(state.trendMode)}`;
        data = await apiGet(`/api/ui/overview-summary${q}`);
        state.overview = data;
        if (data.project_id) {
          state.apiCache.set(`/api/ui/overview-summary?project_id=${encodeURIComponent(data.project_id)}&trend_mode=${encodeURIComponent(state.trendMode)}`, { ts: Date.now(), data });
        }
        state.lastUpdated = data.generated_at;
        populateProjectsDropdown(data.available_projects, data.project_id);
        updateSidebarFooter(data.platform_inventory, data.run_id, data.is_live_running);
      } catch (err) {
        if (err && err.name === "AbortError") return;
        container.innerHTML = `<div class="state-box"><h4>Telemetry Connection Error</h4><p>${esc(err.message)}</p><div style="margin-top:12px;"><button type="button" class="btn btn-primary" id="btn-telem-retry">Retry</button></div></div>`;
        const rb = $("btn-telem-retry");
        if (rb) rb.onclick = () => location.reload();
        return;
      }
    }

    const k = data.kpis;
    const trendPtsA = (data.trends || []).map((t) => t.assessments || 0);
    const trendPtsF = (data.trends || []).map((t) => t.findings_all || 0);
    const trendPtsV = (data.trends || []).map((t) => t.verified || 0);
    const ah = data.agent_health || { registered: 62, running: 0, spawned_in_run: 0, idle: 62, failed: 0 };
    const totalSegs = 24;
    const activeCount = data.is_live_running ? (ah.running || 0) : (ah.spawned_in_run || ah.running || 0);
    const activeLbl = data.is_live_running ? "Running" : "Executed";
    const runSegs = Math.round((activeCount / Math.max(1, ah.registered)) * totalSegs);
    const failSegs = Math.round((ah.failed / Math.max(1, ah.registered)) * totalSegs);

    const riskDisp = k.risk_score.value != null
      ? `<span class="kpi-value">${esc(k.risk_score.value)}</span><span class="kpi-unit">/ 10</span>`
      : `<span class="kpi-value" style="font-size:22px;">N/A</span>`;

    const tokDisp = (k.token_consumption.project_tokens || 0) > 0
      ? fmtCompact(k.token_consumption.project_tokens)
      : (k.token_consumption.router_online
          ? fmtCompact(k.token_consumption.session_tokens)
          : fmtCompact(k.token_consumption.historical_tokens));

    container.innerHTML = `
      ${data.is_synthetic_demo ? `<div class="notice-bar warn"><span><strong>SYNTHETIC DEMO DATASET ACTIVE:</strong> Displaying fictional ACME records for presentation only. Real assessment records remain strictly isolated.</span></div>` : ""}

      <div class="page-header">
        <div>
          <h1 class="page-title">Overview</h1>
          <p class="page-subtitle">Unified security assessment, analysis and verification with STRIX · Target: <span class="mono">${esc(redactTarget(data.target_label))}</span></p>
        </div>
        <div class="page-actions">
          <span class="mono" style="font-size:11px;color:var(--text-muted);" title="Last telemetry update">Updated ${esc(fmtTime(data.generated_at))}</span>
          <button id="btn-ov-refresh" class="btn" title="Refresh overview telemetry">${_ic("refresh", 13)} Refresh</button>
        </div>
      </div>

      <!-- EXECUTIVE POSTURE CONTEXT STRIP -->
      <div class="exec-context-strip" role="region" aria-label="Active Assessment Context">
        <div class="exec-context-meta">
          ${data.is_live_running
            ? `<span class="badge st-online"><span class="live-blink-dot" aria-hidden="true"></span> LIVE ASSESSMENT</span>`
            : `<span class="badge ${data.run_status === "completed" ? "st-verified" : "st-pending"}">${esc(normStandby(data.run_status, "Standby").toUpperCase())}</span>`}
          <span>Project <strong class="mono" style="color:var(--text-primary);">${esc(normStandby(redactTarget(data.project_id || ""), "No Active Session"))}</strong></span>
          <span class="exec-context-sep">•</span>
          <span>Run <strong class="mono" style="color:var(--text-primary);">${esc(normStandby(redactTarget(data.run_id || ""), "Standby"))}</strong></span>
          <span class="exec-context-sep">•</span>
          <span>Scope <strong style="color:var(--status-success);">Fail-Closed Enforced</strong></span>
        </div>
        <div class="exec-context-actions">
          <button type="button" class="btn btn-sm" id="btn-ov-brain">Open Visual Brain ${_ic("arrow-right", 13)}</button>
          <a class="btn btn-sm btn-primary" style="text-decoration:none;" href="/api/findings/combined-pdf?project_id=${encodeURIComponent(data.project_id || state.projectId)}" target="_blank" rel="noopener noreferrer">Export Executive PDF</a>
        </div>
      </div>

      <div class="overview-shell">
        <div class="overview-main">
          <!-- TOP 5 KPI ROW -->
          <section class="kpi-row-5" aria-label="Key Performance Indicators">
            <div class="kpi-card">
              <div class="kpi-top"><span class="kpi-icon">${ICONS.assessments}</span><span class="kpi-label">Active Assessments</span></div>
              <div class="kpi-value-row"><span class="kpi-value">${fmtNum(k.active_assessments.value)}</span></div>
              <div class="kpi-delta">${esc(k.active_assessments.sub)}</div>
              ${renderSparklineSvg(trendPtsA.length > 1 ? trendPtsA : [1, 2, 2, 3, 3, 4], "var(--chart-series-1)")}
            </div>

            <div class="kpi-card">
              <div class="kpi-top"><span class="kpi-icon">${ICONS.findings}</span><span class="kpi-label">Verified Findings</span></div>
              <div class="kpi-value-row"><span class="kpi-value">${fmtNum(k.verified_findings.value)}</span></div>
              <div class="kpi-delta ${k.verified_findings.value > 0 ? "pos" : ""}">${esc(k.verified_findings.sub)}</div>
              ${renderSparklineSvg(trendPtsV.length > 1 ? trendPtsV : [0, 0, 1, 1, 2, 2], "var(--status-success)")}
            </div>

            <div class="kpi-card" title="${esc(k.risk_score.formula || "")}">
              <div class="kpi-top"><span class="kpi-icon">${ICONS.risk}</span><span class="kpi-label">Risk Score</span></div>
              <div class="kpi-value-row">${riskDisp}</div>
              <div class="kpi-delta">${esc(k.risk_score.sub)}</div>
              ${renderSparklineSvg(trendPtsF.length > 1 ? trendPtsF : [2, 2, 2, 2, 2], "var(--status-warning)")}
            </div>

            <div class="kpi-card">
              <div class="kpi-top"><span class="kpi-icon">${ICONS.assets}</span><span class="kpi-label">Coverage</span></div>
              <div class="kpi-value-row"><span class="kpi-value">${esc(k.coverage.value)}%</span></div>
              <div class="kpi-delta">${esc(k.coverage.sub)}</div>
              ${renderSparklineSvg([10, 22, 38, 55, Math.max(10, k.coverage.value || 12)], "var(--chart-series-2)")}
            </div>

            <div class="kpi-card" style="cursor:pointer;" id="kpi-tokens-jump" title="Open Live Token Usage">
              <div class="kpi-top"><span class="kpi-icon">${ICONS.tokens}</span><span class="kpi-label">Token Consumption</span></div>
              <div class="kpi-value-row"><span class="kpi-value">${esc(tokDisp)}</span></div>
              <div class="kpi-delta ${k.token_consumption.router_online ? "pos" : "warn"}">${esc(k.token_consumption.sub)}</div>
              ${renderSparklineSvg([12, 19, 17, 25, 29, 34], "var(--accent-secondary)")}
            </div>
          </section>

          <!-- CENTRAL ANALYTICS ROW -->
          <section class="analytics-row" aria-label="Assessment Analytics">
            <div class="card">
              <div class="card-header">
                <div>
                  <h2 class="card-title">Assessment Trend</h2>
                  <p class="card-subtitle">Platform-wide run telemetry · Findings (All) vs independently verified findings</p>
                </div>
                <div class="seg-control" role="tablist" aria-label="Trend granularity">
                  ${["daily", "weekly", "monthly"].map((m) => `<button type="button" class="seg-btn ${state.trendMode === m ? "active" : ""}" data-trend-mode="${m}">${m[0].toUpperCase() + m.slice(1)}</button>`).join("")}
                </div>
              </div>
              <div id="ov-trend-chart" class="tab-panel-smooth">${renderTrendLineChart((data.trends_by_mode && data.trends_by_mode[state.trendMode]) || data.trends)}</div>
            </div>

            <div class="card">
              <div class="card-header">
                <div>
                  <h2 class="card-title" id="ov-risk-title">${state.ovRiskMode === "unverified" ? "Risk Distribution (Unverified)" : (state.ovRiskMode === "all" ? "Risk Distribution (All)" : "Risk Distribution (Verified)")}</h2>
                  <p class="card-subtitle" id="ov-risk-sub">${state.ovRiskMode === "unverified" ? "Candidate, not verified & inconclusive findings" : (state.ovRiskMode === "all" ? "All unique recorded findings" : "Independently AG-12 verified findings only")}</p>
                </div>
                <div class="seg-control" role="tablist" aria-label="Risk distribution scope">
                  ${[
                    ["verified", "Verified"],
                    ["unverified", "Unverified"],
                    ["all", "All"],
                  ].map(([rm, lbl]) => `<button type="button" class="seg-btn ${state.ovRiskMode === rm ? "active" : ""}" data-ov-risk="${rm}">${lbl}</button>`).join("")}
                </div>
              </div>
              <div id="ov-risk-donut-wrap">${renderRiskDonut(
                state.ovRiskMode === "unverified" ? (data.risk_distribution_unverified || {}) : (state.ovRiskMode === "all" ? (data.risk_distribution_all || {}) : data.risk_distribution_verified),
                state.ovRiskMode === "unverified" ? "Unverified" : (state.ovRiskMode === "all" ? "All" : "Verified")
              )}</div>
              ${data.findings_status_counts ? `
                <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:10px;font-size:11px;">
                  <button type="button" class="badge st-verified" data-ov-jump-fnd="verified" style="cursor:pointer;border:none;">✓ ${fmtNum(data.findings_status_counts.verified)} Verified</button>
                  <button type="button" class="badge st-pending" data-ov-jump-fnd="unverified" style="cursor:pointer;border:none;">◷ ${fmtNum(data.findings_status_counts.unverified)} Unverified</button>
                  <button type="button" class="badge st-pending" data-ov-jump-fnd="inconclusive" style="cursor:pointer;border:none;">? ${fmtNum(data.findings_status_counts.inconclusive)} Inconclusive</button>
                  <button type="button" class="badge st-rejected" data-ov-jump-fnd="rejected" style="cursor:pointer;border:none;">• ${fmtNum(data.findings_status_counts.rejected)} FP</button>
                </div>
              ` : ""}
            </div>
          </section>

          ${renderVerificationLifecycleSummaryCard(data.verification_states_8_counts, data.review_completeness_summary, data.session_review_status, data.data_freshness, data.unverified_reasons_summary)}

          <!-- LOWER MAIN WORKSPACE: RECENT FINDINGS (VERIFIED + UNVERIFIED) -->
          ${(() => {
            const ovAllF = data.recent_findings || [];
            const ovStCnts = data.findings_status_counts || {
              all: ovAllF.length,
              verified: ovAllF.filter((x) => x.is_verified).length,
              unverified: ovAllF.filter((x) => !x.is_verified && x.status !== "rejected" && x.status !== "inconclusive").length,
              inconclusive: ovAllF.filter((x) => x.status === "inconclusive").length,
              rejected: ovAllF.filter((x) => x.status === "rejected").length,
            };
            const curOvF = state.ovFindingStatus || "all";
            const shownOv = ovAllF.filter((f) => {
              if (curOvF === "verified") return f.is_verified;
              if (curOvF === "unverified") return !f.is_verified && f.status !== "rejected" && f.status !== "inconclusive";
              if (curOvF === "inconclusive") return f.status === "inconclusive";
              if (curOvF === "rejected") return f.status === "rejected";
              return true;
            });
            const pendingVerifyTotal = (ovStCnts.unverified || 0) + (ovStCnts.inconclusive || 0);
            return `
          <section class="card" aria-label="Recent Findings">
            <div class="card-header" style="flex-wrap:wrap;gap:8px;">
              <div class="card-title-group">
                <span style="color:var(--accent-secondary);display:inline-flex;">${ICONS.findings}</span>
                <h2 class="card-title">Findings Overview</h2>
              </div>
              <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
                ${pendingVerifyTotal > 0 ? `<button type="button" class="btn btn-sm btn-primary" id="btn-ov-verify-all" title="Test every authorized verification possibility on unverified findings">⚡ Test Unverified (${pendingVerifyTotal})</button>` : ""}
                <button type="button" class="card-link" id="btn-view-all-findings">View All Findings ${_ic("arrow-right", 12)}</button>
              </div>
            </div>
            <div class="pill-tabs" style="margin-bottom:10px;" role="tablist" aria-label="Filter overview findings">
              ${[
                ["all", "All", ovStCnts.total ?? ovAllF.length],
                ["unverified", "Unverified", ovStCnts.unverified || 0],
                ["verified", "Verified", ovStCnts.verified || 0],
                ["inconclusive", "Inconclusive", ovStCnts.inconclusive || 0],
                ["rejected", "FP", ovStCnts.rejected || 0],
              ].map(([val, lbl, cnt]) => `<button type="button" class="pill-tab ${curOvF === val ? "active" : ""}" data-ov-fstat="${val}">${lbl} <span class="pill-tab-count">${cnt}</span></button>`).join("")}
            </div>
            ${shownOv.length ? `
              <div class="table-wrap">
                <table class="data-table">
                  <thead>
                    <tr>
                      <th>#</th>
                      <th>Finding Title</th>
                      <th>Severity</th>
                      <th>Status</th>
                      <th>Asset</th>
                      <th>Owner</th>
                      <th>Discovered</th>
                    </tr>
                  </thead>
                  <tbody>
                    ${shownOv.slice(0, 15).map((f) => {
                      const origIdx = ovAllF.indexOf(f);
                      return `
                      <tr class="clickable" data-ov-finding="${origIdx}">
                        <td class="cell-id">${esc(f.id)}</td>
                        <td style="font-weight:500;">${esc(f.title)}</td>
                        <td>${sevBadge(f.severity)}</td>
                        <td>${statusBadge(f.verification_state_8 || f.status)}</td>
                        <td class="cell-asset" title="${esc(redactTarget(f.asset))}">${esc(redactTarget(f.asset))}</td>
                        <td class="cell-owner" title="${esc(f.owner_full || f.owner)}">${esc(cleanOwner(f.owner))}</td>
                        <td class="mono" style="color:var(--text-muted);white-space:nowrap;">${esc(fmtTime(f.discovered))}</td>
                      </tr>`;
                    }).join("")}
                  </tbody>
                </table>
              </div>
            ` : `<div class="state-box"><h4>No Findings Match "${esc(curOvF)}" Filter</h4><p>Switch filter tabs or click View All Findings to inspect every candidate, inconclusive, and verified item.</p></div>`}
          </section>`;
          })()}
        </div>

        <!-- RIGHT TELEMETRY RAIL -->
        <aside class="overview-rail" aria-label="Live Operational Telemetry">
          <div class="card">
            <div class="card-header">
              <div class="card-title-group">
                <span style="color:var(--accent-secondary);display:inline-flex;">${ICONS.health}</span>
                <h2 class="card-title">${data.is_live_running ? "Live Activity" : "Assessment Activity"}</h2>
              </div>
              <span id="ov-realtime-badge" class="badge ${data.is_live_running && state.sseStatus === "live" ? "st-online" : (data.is_live_running ? "st-pending" : "st-muted")}" style="font-size:10.5px;">
                ${data.is_live_running
                  ? (state.sseStatus === "live" ? `<span class="live-blink-dot" aria-hidden="true"></span> Real-time` : `● Polling`)
                  : `Historical · ${esc(data.run_status || "saved")}`}
              </span>
            </div>
            <div class="activity-list" id="overview-activity-list">
              ${(data.live_activity && data.live_activity.length) ? data.live_activity.slice(0, 6).map((ev) => `
                <div class="activity-item">
                  <span class="activity-icon ${ev.status === "error" ? "err" : (ev.stage === "verification" ? "ok" : "")}">•</span>
                  <div style="min-width:0;">
                    <div class="activity-title">${esc(ev.title)}</div>
                    <div class="activity-detail" title="${esc(redactTarget(ev.detail) || ev.stage)}">${esc(redactTarget(ev.detail) || ev.stage)}</div>
                  </div>
                  <span class="activity-time" title="${esc(ev.timestamp || "")}">${esc(fmtClock(ev.timestamp))}</span>
                </div>
              `).join("") : `<div class="state-box"><p>No recent live events in current project.</p></div>`}
            </div>
          </div>

          <div class="card">
            <div class="card-header">
              <div class="card-title-group">
                <span style="color:var(--accent-secondary);display:inline-flex;">${ICONS.agents}</span>
                <h2 class="card-title">Agent Health</h2>
              </div>
              <span class="mono" style="font-size:11.5px;color:var(--accent-secondary);">${activeCount} ${activeLbl} / ${ah.registered} Reg.</span>
            </div>
            <div class="health-bars" aria-label="Agent pool distribution">
              ${Array.from({ length: totalSegs }).map((_, idx) => {
                const cls = idx < runSegs ? "running" : (idx < runSegs + failSegs ? "failed" : "ready");
                return `<span class="health-bar-seg ${cls}"></span>`;
              }).join("")}
            </div>
            <div class="health-triple">
              <div><div class="health-triple-num">${activeCount}</div><div class="health-triple-lbl">${activeLbl}</div></div>
              <div><div class="health-triple-num">${ah.idle}</div><div class="health-triple-lbl">Idle / Standby</div></div>
              <div><div class="health-triple-num">${ah.failed}</div><div class="health-triple-lbl">Failed</div></div>
            </div>
          </div>

          <div class="card">
            <div class="card-header">
              <div class="card-title-group">
                <span style="color:var(--accent-secondary);display:inline-flex;">${ICONS.router}</span>
                <h2 class="card-title">System Health</h2>
              </div>
            </div>
            <div class="sys-health-list">
              ${(data.system_health || []).map((sh) => `
                <div class="sys-health-row" title="${esc(sh.detail || "")}">
                  <span class="sys-health-left">
                    <span class="status-dot ${sh.status === "online" ? "" : (sh.status === "offline" ? "err" : "warn")}"></span>
                    <span>${esc(sh.name)}</span>
                  </span>
                  ${statusBadge(sh.status)}
                </div>
              `).join("")}
            </div>
          </div>
        </aside>
      </div>
    `;

    attachChartTooltips(container);
    $("btn-ov-refresh").onclick = () => { invalidateCache("/api/ui/overview-summary"); renderPage({ silent: true, force: true }); };
    if ($("btn-ov-brain")) $("btn-ov-brain").onclick = () => navigate("visual-brain");
    $("kpi-tokens-jump").onclick = () => navigate("tokens");
    $("btn-view-all-findings").onclick = () => { state.findingsFilter.status = state.ovFindingStatus === "all" ? "" : state.ovFindingStatus; navigate("findings"); };
    if ($("btn-ov-verify-all")) $("btn-ov-verify-all").onclick = () => runExhaustiveVerification(null, $("btn-ov-verify-all"));
    container.querySelectorAll("[data-ov-jump-fnd]").forEach((b) => {
      b.onclick = () => {
        state.findingsFilter.status = b.getAttribute("data-ov-jump-fnd") || "";
        navigate("findings");
      };
    });
    container.querySelectorAll("[data-ov-risk]").forEach((b) => {
      b.onclick = () => {
        const rm = b.getAttribute("data-ov-risk") || "verified";
        state.ovRiskMode = rm;
        renderOverview();
      };
    });
    container.querySelectorAll("[data-ov-fstat]").forEach((b) => {
      b.onclick = () => {
        state.ovFindingStatus = b.getAttribute("data-ov-fstat") || "all";
        renderOverview();
      };
    });
    container.querySelectorAll("[data-trend-mode]").forEach((b) => {
      b.onclick = () => {
        const nextMode = b.getAttribute("data-trend-mode");
        if (!nextMode || nextMode === state.trendMode) return;
        state.trendMode = nextMode;
        container.querySelectorAll("[data-trend-mode]").forEach((x) => x.classList.toggle("active", x === b));
        const chartEl = $("ov-trend-chart");
        if (chartEl && data.trends_by_mode && data.trends_by_mode[nextMode]) {
          chartEl.classList.remove("tab-panel-smooth");
          chartEl.innerHTML = renderTrendLineChart(data.trends_by_mode[nextMode]);
          attachChartTooltips(chartEl);
          void chartEl.offsetWidth;
          chartEl.classList.add("tab-panel-smooth");
        } else {
          renderOverview();
        }
      };
    });
    container.querySelectorAll("[data-ov-finding]").forEach((tr) => {
      tr.onclick = () => {
        const idx = Number(tr.getAttribute("data-ov-finding"));
        if (data.recent_findings[idx]) openFindingDrawer(data.recent_findings[idx]);
      };
    });
  }

  // ------------------------- PAGE 2: VISUAL BRAIN (PERSISTENT KEEP-ALIVE, 0ms SWITCH) -------------------------
  function ensureVisualBrainMounted() {
    const layer = $("brain-persistent-layer");
    if (!layer || state.brainMounted) return;
    state.brainMounted = true;
    const prefs = TE.loadPrefs();
    const tid = TE.getPreviewThemeId() || prefs.theme;
    const src = `/brain?embed=1&theme=${encodeURIComponent(tid)}${state.projectId ? `&project_id=${encodeURIComponent(state.projectId)}` : ""}`;

    layer.innerHTML = `
      <div class="brain-host" id="brain-host">
        <h1 class="sr-only">STRIX Visual Brain</h1>
        <div class="brain-host-bar">
          <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
            <strong style="color:var(--text-primary);">STRIX Visual Brain</strong>
            <span id="vb-live-pill" class="badge st-online" style="font-size:10.5px;">
              <span class="live-blink-dot" aria-hidden="true"></span> LIVE · Real-time
            </span>
            <span class="badge st-muted" style="font-size:10.5px;">18 Layouts · Zero-Blackout Sync</span>
            <span id="vb-sync-ts" class="mono" style="font-size:11px;color:var(--text-muted);">Live stream active</span>
          </div>
          <div style="display:flex;align-items:center;gap:6px;">
            <button type="button" class="btn btn-sm" id="btn-vb-refresh" title="Silent live refresh (no blackout or camera reset)">
              <span id="vb-refresh-icon" class="vb-refresh-icon" aria-hidden="true">${_ic("refresh", 13)}</span> Refresh
            </button>
            <button type="button" class="btn btn-sm" id="btn-vb-arch-studio" title="Open System Architecture &amp; Evidence Graph">${_ic("brain", 13)} Architecture Graph</button>
            <button type="button" class="btn btn-sm" id="btn-vb-fullscreen">${_ic("maximize", 13)} Fullscreen Presentation</button>
            <a href="/brain" target="_blank" rel="noopener noreferrer" class="btn btn-sm" style="text-decoration:none;">${_ic("external-link", 13)} Standalone</a>
          </div>
        </div>
        <iframe id="brain-iframe" class="brain-iframe" src="${src}" title="STRIX Interactive Visual Brain Graph"></iframe>
      </div>
    `;

    const iframe = $("brain-iframe");
    iframe.onload = () => {
      TE.broadcastToFrames(TE.loadPrefs(), TE.getPreviewThemeId() || undefined);
      if (state.brainMode && state.brainMode !== "global") {
        try {
          iframe.contentWindow.postMessage({ type: "strix:brain-command", graphMode: state.brainMode }, window.location.origin);
        } catch (_) {}
      }
    };

    const triggerBrainSilentRefresh = () => {
      const ico = $("vb-refresh-icon");
      if (ico) ico.classList.add("spinning");
      if (iframe && iframe.contentWindow) {
        try {
          iframe.contentWindow.postMessage({ type: "strix:brain-command", action: "refresh" }, window.location.origin);
        } catch (_) {}
      }
      setTimeout(() => { if (ico) ico.classList.remove("spinning"); }, 1200);
    };
    $("btn-vb-refresh").onclick = triggerBrainSilentRefresh;
    if ($("btn-vb-arch-studio")) $("btn-vb-arch-studio").onclick = () => navigate("architecture-graph");

    if (!state._brainStatusListenerBound) {
      state._brainStatusListenerBound = true;
      window.addEventListener("message", (ev) => {
        if (ev.origin !== window.location.origin || !ev.data || ev.data.type !== "strix:brain-status") return;
        const ico = $("vb-refresh-icon");
        if (ico) ico.classList.remove("spinning");
        const pill = $("vb-live-pill");
        const tsEl = $("vb-sync-ts");
        if (pill) {
          if (ev.data.sseLive !== false) {
            pill.className = "badge st-online";
            pill.innerHTML = `<span class="live-blink-dot" aria-hidden="true"></span> LIVE · Real-time`;
          } else {
            pill.className = "badge st-pending";
            pill.innerHTML = `● Reconnecting`;
          }
        }
        if (tsEl && ev.data.syncedAt) {
          const d = new Date(ev.data.syncedAt);
          const hhmmss = d.toTimeString().slice(0, 8);
          tsEl.textContent = `Synced ${hhmmss}`;
        }
        if (ev.data.manual && ev.data.refreshed) {
          toast("Visual Brain synced live (zero blackout)");
        }
      });
    }

    $("btn-vb-fullscreen").onclick = () => {
      const host = $("brain-host");
      if (!document.fullscreenElement) {
        host.requestFullscreen && host.requestFullscreen().catch(() => {});
      } else {
        document.exitFullscreen && document.exitFullscreen().catch(() => {});
      }
    };
  }

  // Phase 6.9.4 + 6.10 CSP-compliant on-demand lazy loaders (0 bytes added to cold boot transfer)
  const _lazyCache = {};
  function _ensureLazyCss(href) {
    if (_lazyCache[href]) return;
    _lazyCache[href] = true;
    const lk = document.createElement("link");
    lk.rel = "stylesheet";
    lk.href = href;
    document.head.appendChild(lk);
  }
  function _ensureLazyScript(src) {
    if (_lazyCache[src]) return _lazyCache[src];
    _lazyCache[src] = new Promise((resolve, reject) => {
      const sc = document.createElement("script");
      sc.src = src;
      sc.onload = resolve;
      sc.onerror = reject;
      document.head.appendChild(sc);
    });
    return _lazyCache[src];
  }
  async function _strixLoadP694() {
    _ensureLazyCss("/enterprise-ui/p610-visual-intel.css?v=7.0.0");
    if (window.StrixCharts && window.StrixCharts.loadECharts) {
      await window.StrixCharts.loadECharts().catch(() => {});
    } else if (window.StrixDocsStudio && window.StrixDocsStudio.ensureEcharts) {
      await window.StrixDocsStudio.ensureEcharts().catch(() => {});
    }
    await _ensureLazyScript("/enterprise-ui/p694-enhancements.js?v=1.0.5");
  }
  async function _strixLoadP610() {
    _ensureLazyCss("/enterprise-ui/p610-visual-intel.css?v=7.0.0");
    await _ensureLazyScript("/enterprise-ui/p610-visual-intel.js?v=1.0.7");
  }
  async function _strixLoadV8() {
    await _ensureLazyScript("/enterprise-ui/v8-intelligence.js?v=8.2.2");
  }
  const _V8_ROUTE_MODULE_MAP = {
    "architecture-graph": "app_understanding",
    knowledge: "knowledge_assurance",
    evidence: "evidence_validator",
    decisions: "reasoning_evaluator",
  };
  async function _attachV8PanelIfRoute(routeId, container) {
    const modKey = _V8_ROUTE_MODULE_MAP[routeId];
    if (!modKey || !container) return;
    try {
      await _strixLoadV8();
      if (window.StrixV8Intelligence && window.StrixV8Intelligence.attachReadOnlyPanel) {
        window.StrixV8Intelligence.attachReadOnlyPanel({
          container,
          moduleKey: modKey,
          apiGet,
          projectId: state.projectId,
        });
      }
    } catch (_) {}
  }
  window._strixLoadP694 = _strixLoadP694;
  window._strixLoadP610 = _strixLoadP610;
  window._strixLoadV8 = _strixLoadV8;

  async function renderArchitectureGraph(myToken) {
    const stack = document.querySelector(".main-stage-stack");
    const layer = $("brain-persistent-layer");
    const pc = $("page-container");
    if (stack) stack.classList.remove("brain-active");
    if (layer) layer.setAttribute("aria-hidden", "true");
    if (pc) { pc.removeAttribute("aria-hidden"); pc.inert = false; }
    if (!window.StrixVisualBrainStudio) {
      await _ensureLazyScript("/enterprise-ui/visual-brain-studio.js?v=8.2.1-obs").catch(() => {});
      if (myToken !== undefined && myToken !== state.renderToken) return;
    }
    if (window.StrixVisualBrainStudio && window.StrixVisualBrainStudio.render) {
      await window.StrixVisualBrainStudio.render({
        projectId: state.projectId,
        subTab: state.subTab,
        renderToken: myToken,
        apiGet,
        navigate,
        toast,
      });
      try {
        await _strixLoadP694();
        if (window.StrixP694Enhancements && window.StrixP694Enhancements.attachArchitectureExplorerCompanion) {
          window.StrixP694Enhancements.attachArchitectureExplorerCompanion(
            $("page-container"),
            () => window.StrixVisualBrainStudio.getCy && window.StrixVisualBrainStudio.getCy(),
            () => window.StrixVisualBrainStudio.getPayload && window.StrixVisualBrainStudio.getPayload()
          );
        }
      } catch (_) {}
    }
  }

  async function renderVisualBrain() {
    // Explicit deep-link to Phase 6.7 Evidence Assurance or Studio mode only;
    // default #visual-brain ALWAYS restores the original persistent 18-Layout Neural Brain Cortex (/brain).
    if (state.subTab === "evidence_assurance" || state.subTab === "studio") {
      await renderArchitectureGraph();
      return;
    }
    ensureVisualBrainMounted();
    const stack = document.querySelector(".main-stage-stack");
    const layer = $("brain-persistent-layer");
    const pc = $("page-container");
    if (stack) stack.classList.add("brain-active");
    if (layer) layer.setAttribute("aria-hidden", "false");
    if (pc) { pc.setAttribute("aria-hidden", "true"); pc.inert = true; }
    TE.broadcastToFrames(TE.loadPrefs(), TE.getPreviewThemeId() || undefined);
    const iframe = $("brain-iframe");
    if (iframe && iframe.contentWindow) {
      try {
        const mode = (state.subTab && ["global", "architecture", "knowledge", "live", "ctf"].includes(state.subTab))
          ? state.subTab
          : (state.brainMode || "global");
        const pPref = TE.loadPrefs();
        iframe.contentWindow.postMessage({
          type: "strix:brain-command",
          graphMode: mode,
          projectId: state.projectId,
          visible: true,
          presentationMode: Boolean(pPref.presentationMode && pPref.presentationRedaction),
        }, window.location.origin);
      } catch (_) {}
    }
  }

  async function renderEventTimelineRoute(myToken) {
    const container = $("page-container");
    container.classList.remove("flush");
    try {
      await _strixLoadP694();
      if (myToken !== undefined && myToken !== state.renderToken) return;
      if (window.StrixP694Enhancements && window.StrixP694Enhancements.renderActivityTimelineP694) {
        await window.StrixP694Enhancements.renderActivityTimelineP694(container, { projectId: state.projectId, renderToken: myToken, state, signal: state.pageAbort && state.pageAbort.signal });
        return;
      }
    } catch (err) { if (_isAbortErr(err) || (myToken !== undefined && myToken !== state.renderToken)) return; }
    if (myToken !== undefined && myToken !== state.renderToken) return;
    if (window.StrixObservabilityViews && window.StrixObservabilityViews.renderEventTimelinePage) {
      await window.StrixObservabilityViews.renderEventTimelinePage({
        projectId: state.projectId,
        apiGet,
        navigate,
        redactTarget,
        reload: (force) => { invalidateCache("/api/observability/p69/events"); renderPage({ silent: false, force: !!force }); },
      });
    }
  }

  async function renderResourcesRoute(myToken) {
    const container = $("page-container");
    container.classList.remove("flush");
    try {
      await _strixLoadP694();
      if (myToken !== undefined && myToken !== state.renderToken) return;
      if (window.StrixP694Enhancements && window.StrixP694Enhancements.renderSystemResourcesP694) {
        await window.StrixP694Enhancements.renderSystemResourcesP694(container, { renderToken: myToken, state, signal: state.pageAbort && state.pageAbort.signal });
        return;
      }
    } catch (err) { if (_isAbortErr(err) || (myToken !== undefined && myToken !== state.renderToken)) return; }
    if (myToken !== undefined && myToken !== state.renderToken) return;
    if (window.StrixObservabilityViews && window.StrixObservabilityViews.renderResourcesPage) {
      await window.StrixObservabilityViews.renderResourcesPage({
        projectId: state.projectId,
        apiGet,
        navigate,
        reload: (force) => { invalidateCache("/api/observability/p69/resources"); renderPage({ silent: false, force: !!force }); },
      });
    }
  }

  async function renderTrafficPage(myToken) {
    const container = $("page-container");
    container.classList.remove("flush");
    await _strixLoadP610();
    if (myToken !== undefined && myToken !== state.renderToken) return;
    if (window.StrixP610VisualIntel && window.StrixP610VisualIntel.renderTrafficInspectorP610) {
      await window.StrixP610VisualIntel.renderTrafficInspectorP610(container, { projectId: state.projectId, embedded: false });
    }
  }

  // ------------------------- PAGE 3: LIVE TOKEN USAGE (DEDICATED FIRST-CLASS PAGE) -------------------------
  async function renderTokensPage(myToken) {
    const container = $("page-container");
    container.classList.remove("flush");
    let data;
    try {
      data = await apiGet(`/api/ui/tokens-live?time_range=${encodeURIComponent(state.tokenRange)}`);
      if (myToken !== undefined && myToken !== state.renderToken) return;
      if (
        state.tokenRange === "session"
        && !state.tokenRangeUserSelected
        && data
        && !data.has_active_session_tokens
        && Number(data.historical_total_tokens || 0) > 0
      ) {
        state.tokenRange = "all";
        data = await apiGet("/api/ui/tokens-live?time_range=all");
        if (myToken !== undefined && myToken !== state.renderToken) return;
      }
      state.tokens = data;
    } catch (err) {
      if (_isAbortErr(err) || (myToken !== undefined && myToken !== state.renderToken)) return;
      container.innerHTML = `<div class="state-box"><h4>Live Token Telemetry Unavailable</h4><p>${esc(err.message)}</p></div>`;
      return;
    }

    const s = data.summary || {};
    const inPct = s.total_tokens ? ((100 * s.uncached_input_tokens) / s.total_tokens).toFixed(1) : 0;
    const cacPct = s.total_tokens ? ((100 * s.cached_tokens) / s.total_tokens).toFixed(1) : 0;
    const outPct = s.total_tokens ? ((100 * s.output_tokens) / s.total_tokens).toFixed(1) : 0;

    container.innerHTML = `
      <div class="page-header">
        <div>
          <h1 class="page-title">Live Token Usage</h1>
          <p class="page-subtitle">Real-time LLM router consumption, prefix caching, latency percentiles and metered vs. estimated spend · Active: <span class="mono">${esc(data.active_model)}</span></p>
        </div>
        <div class="page-actions">
          <div class="seg-control">
            ${[["session","Live Session"],["24h","24h"],["7d","7 Days"],["30d","30 Days"],["all","All Runs"]].map(([r, lbl]) => `
              <button type="button" class="seg-btn ${state.tokenRange === r ? "active" : ""}" data-tok-range="${r}">${lbl}</button>
            `).join("")}
          </div>
          <button type="button" class="btn" id="btn-tok-fs">${_ic("maximize", 13)} Fullscreen</button>
          <button type="button" class="btn" id="btn-tok-refresh">${_ic("refresh", 13)} Refresh</button>
        </div>
      </div>

      ${!data.router_online ? `<div class="notice-bar warn"><span>Model Router at <code>127.0.0.1:9192 (CTF Router)</code> is currently offline. Showing historical run telemetry only.</span></div>` : ""}

      <section class="kpi-row-6" style="margin-bottom:16px;">
        <div class="kpi-card">
          <div class="kpi-label">Total Tokens</div>
          <div class="kpi-value">${fmtCompact(s.total_tokens)}</div>
          <div class="kpi-delta">In ${fmtCompact(s.input_tokens)} · Out ${fmtCompact(s.output_tokens)}</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Cache Utilization</div>
          <div class="kpi-value">${esc(s.cache_hit_pct)}%</div>
          <div class="kpi-delta pos">${fmtCompact(s.cached_tokens)} cached input</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Requests (OK / Fail)</div>
          <div class="kpi-value">${fmtCompact(s.total_requests)}</div>
          <div class="kpi-delta">${fmtNum(s.successful_requests)} ok · ${fmtNum(s.failed_requests)} fail · ${fmtNum(s.failovers)} failovers</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Reasoning Tokens</div>
          <div class="kpi-value" style="font-size:${s.reasoning_tokens == null ? "20px" : "27px"};">${s.reasoning_tokens != null ? fmtCompact(s.reasoning_tokens) : "Unreported"}</div>
          <div class="kpi-delta">${esc(s.reasoning_note)}</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Actual Metered Spend</div>
          <div class="kpi-value">${fmtUsd(s.actual_metered_cost_usd)}</div>
          <div class="kpi-delta">Est. Equiv: ${fmtUsd(s.estimated_cost_v4_flash_usd)} Flash / ${fmtUsd(s.estimated_cost_v4_pro_usd)} Pro</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Latency (Avg / P50 / P95)</div>
          <div class="kpi-value" style="font-size:21px;">${s.avg_latency_ms != null ? `${(s.avg_latency_ms/1000).toFixed(1)}s` : "N/A"}</div>
          <div class="kpi-delta">P50 ${s.median_latency_ms != null ? `${(s.median_latency_ms/1000).toFixed(1)}s` : "N/A"} · P95 ${s.p95_latency_ms != null ? `${(s.p95_latency_ms/1000).toFixed(1)}s` : "N/A"} · 429s: ${fmtNum(s.rate_limit_events)}</div>
        </div>
      </section>

      <!-- Token Composition & Free/Paid Split -->
      <section class="card" style="margin-bottom:16px;">
        <div class="card-header">
          <div>
            <h2 class="card-title">Input / Cached / Output Breakdown &amp; Free vs. Paid Mix</h2>
            <p class="card-subtitle">Measured expenditure is strictly separated from estimated commercial API equivalents</p>
          </div>
          <div style="display:flex;gap:8px;align-items:center;">
            <span class="badge st-verified">Free Pool: ${s.free_calls_pct != null ? s.free_calls_pct + "%" : "N/A"}</span>
            <span class="badge st-muted">Paid Pool: ${s.paid_calls_pct != null ? s.paid_calls_pct + "%" : "N/A"}</span>
            <span class="badge st-info">Ready Slots: ${data.ready_models}/${data.total_models}</span>
          </div>
        </div>
        <div style="display:flex;height:14px;border-radius:6px;overflow:hidden;border:1px solid var(--border-default);margin-bottom:8px;">
          <div style="width:${cacPct}%;background:var(--status-success);" title="Cached Input: ${cacPct}%"></div>
          <div style="width:${inPct}%;background:var(--accent-primary);" title="Uncached Input: ${inPct}%"></div>
          <div style="width:${outPct}%;background:var(--accent-secondary);" title="Output: ${outPct}%"></div>
        </div>
        <div style="display:flex;gap:18px;font-size:12px;color:var(--text-secondary);flex-wrap:wrap;">
          <span class="legend-item"><span class="legend-dot" style="background:var(--status-success);"></span>Cached Input: <strong class="mono">${fmtNum(s.cached_tokens)}</strong> (${cacPct}%)</span>
          <span class="legend-item"><span class="legend-dot" style="background:var(--accent-primary);"></span>Uncached Input: <strong class="mono">${fmtNum(s.uncached_input_tokens)}</strong> (${inPct}%)</span>
          <span class="legend-item"><span class="legend-dot" style="background:var(--accent-secondary);"></span>Output: <strong class="mono">${fmtNum(s.output_tokens)}</strong> (${outPct}%)</span>
        </div>
      </section>

      <div class="two-col-grid" style="margin-bottom:16px;">
        <div class="card">
          <div class="card-header"><h2 class="card-title">Model-Wise Consumption</h2><span class="mono" style="font-size:11.5px;color:var(--text-muted);">${(data.models||[]).length} active models</span></div>
          ${renderHorizBars(data.models, "model", "total", fmtCompact, "var(--accent-primary)")}
        </div>
        <div class="card">
          <div class="card-header"><h2 class="card-title">Provider-Wise Consumption</h2><span class="mono" style="font-size:11.5px;color:var(--text-muted);">${(data.providers||[]).length} providers</span></div>
          ${renderHorizBars(data.providers, "provider", "total", fmtCompact, "var(--accent-secondary)")}
        </div>
      </div>

      <div class="card" style="margin-bottom:16px;">
        <div class="card-header"><h2 class="card-title">Model Performance &amp; Token Breakdown</h2></div>
        ${(data.models && data.models.length) ? `
          <div class="table-wrap">
            <table class="data-table">
              <thead><tr><th>Model</th><th class="num">Calls</th><th class="num">Input Tokens</th><th class="num">Cached Tokens</th><th class="num">Cache %</th><th class="num">Output Tokens</th><th class="num">Total</th><th>Tier</th></tr></thead>
              <tbody>
                ${data.models.map((m) => `
                  <tr>
                    <td class="mono">${esc(m.model)}</td>
                    <td class="num mono">${fmtNum(m.calls)}</td>
                    <td class="num mono">${fmtNum(m.prompt)}</td>
                    <td class="num mono">${fmtNum(m.cached)}</td>
                    <td class="num mono">${m.cache_pct}%</td>
                    <td class="num mono">${fmtNum(m.completion)}</td>
                    <td class="num mono" style="font-weight:600;">${fmtCompact(m.total)}</td>
                    <td><span class="badge st-muted">${esc(m.tier)}</span></td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>
        ` : `<div class="state-box"><p>No per-model session calls recorded yet.</p></div>`}
      </div>

      <div class="two-col-grid">
        <div class="card">
          <div class="card-header"><h2 class="card-title">Session / Run Token History</h2></div>
          <div class="table-wrap">
            <table class="data-table">
              <thead><tr><th>Run</th><th>Target</th><th class="num">Reqs</th><th class="num">Input</th><th class="num">Cached</th><th class="num">Output</th></tr></thead>
              <tbody>
                ${(data.sessions || []).slice(0, 12).map((r) => `
                  <tr>
                    <td class="mono">${esc(r.run_name.slice(0, 22))}</td>
                    <td class="mono" style="color:var(--text-secondary);">${esc(redactTarget(r.target).slice(0, 28))}</td>
                    <td class="num mono">${fmtNum(r.requests)}</td>
                    <td class="num mono">${fmtCompact(r.input_tokens)}</td>
                    <td class="num mono">${fmtCompact(r.cached_tokens)}</td>
                    <td class="num mono">${fmtCompact(r.output_tokens)}</td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>
        </div>

        <div class="card">
          <div class="card-header"><h2 class="card-title">Recent Router Requests</h2></div>
          ${(data.recent_requests && data.recent_requests.length) ? `
            <div class="table-wrap">
              <table class="data-table">
                <thead><tr><th>Model</th><th class="num">Prompt</th><th class="num">Cached</th><th class="num">Out</th><th class="num">Latency</th><th>Meter</th></tr></thead>
                <tbody>
                  ${data.recent_requests.slice(0, 12).map((rq) => `
                    <tr>
                      <td class="mono" style="max-width:190px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${esc(rq.model)}</td>
                      <td class="num mono">${fmtCompact(rq.prompt)}</td>
                      <td class="num mono">${fmtCompact(rq.cached)}</td>
                      <td class="num mono">${fmtCompact(rq.completion)}</td>
                      <td class="num mono">${rq.ms != null ? `${(rq.ms/1000).toFixed(1)}s` : "—"}</td>
                      <td><span class="badge ${rq.exact ? "st-verified" : "st-pending"}">${rq.exact ? "Exact" : "Est"}</span></td>
                    </tr>
                  `).join("")}
                </tbody>
              </table>
            </div>
          ` : `<div class="state-box"><p>No recent individual request entries available.</p></div>`}
        </div>
      </div>
    `;

    container.querySelectorAll("[data-tok-range]").forEach((b) => {
      b.onclick = () => {
        state.tokenRangeUserSelected = true;
        state.tokenRange = b.getAttribute("data-tok-range");
        renderPage();
      };
    });
    $("btn-tok-refresh").onclick = () => { invalidateCache("/api/ui/tokens-live"); renderPage({ silent: true, force: true }); };
    $("btn-tok-fs").onclick = () => {
      if (!document.fullscreenElement) container.requestFullscreen && container.requestFullscreen().catch(() => {});
      else document.exitFullscreen && document.exitFullscreen().catch(() => {});
    };
  }

  // ------------------------- PAGE 4: ASSESSMENTS -------------------------
  async function renderAssessmentsPage(myToken) {
    const container = $("page-container");
    container.classList.remove("flush");
    const data = await apiGet("/api/ui/assessments");
    if (myToken !== undefined && myToken !== state.renderToken) return;
    const projects = data.projects || [];
    const selPid = state.selectedAssessmentId || state.projectId || (projects[0] && projects[0].project_id) || "";
    const activeProj = projects.find((p) => p.project_id === selPid) || projects[0] || null;

    container.innerHTML = `
      <div class="page-header">
        <div>
          <h1 class="page-title">Assessments</h1>
          <p class="page-subtitle">${fmtNum(data.projects_count)} enterprise projects · ${fmtNum(data.native_runs_count)} recorded native STRIX runs</p>
        </div>
        <div class="page-actions">
          <button class="btn" id="btn-assess-refresh">${_ic("refresh", 13)} Refresh</button>
        </div>
      </div>

      ${activeProj ? `
        <div class="card" style="margin-bottom:16px;">
          <div class="card-header">
            <div>
              <h2 class="card-title">Selected Assessment: <span class="mono">${esc(redactTarget(activeProj.project_id))}</span></h2>
              <p class="card-subtitle">Target: <span class="mono">${esc(redactTarget(activeProj.target))}</span> · Scope: ${esc(activeProj.scope)} · Run: <span class="mono">${esc(activeProj.run_id || "—")}</span></p>
            </div>
            ${statusBadge(activeProj.status)}
          </div>
          <div class="tabs-bar">
            ${["overview","assets","tasks","findings","verification","evidence","activity","reports"].map((t) => `
              <button type="button" class="tab-btn ${state.assessmentTab === t ? "active" : ""}" data-as-tab="${t}">${t[0].toUpperCase() + t.slice(1)}</button>
            `).join("")}
          </div>
          <div id="assessment-detail-body"><div class="skeleton-line"></div><div class="skeleton-line" style="width:70%;"></div></div>
        </div>
      ` : ""}

      <div class="card">
        <div class="card-header"><h2 class="card-title">All Assessments &amp; Projects</h2></div>
        <div class="table-wrap">
          <table class="data-table">
            <thead><tr><th>Assessment / Project ID</th><th>Authorized Target</th><th>Scope</th><th>Status</th><th>Started</th><th class="num">Candidates</th><th class="num">Verified</th><th class="num">Evidence</th></tr></thead>
            <tbody>
              ${projects.slice(0, 40).map((p) => `
                <tr class="clickable" data-pick-proj="${esc(p.project_id)}">
                  <td class="mono" style="font-weight:600;">${esc(redactTarget(p.project_id))}</td>
                  <td class="mono">${esc(redactTarget(p.target))}</td>
                  <td><span class="badge">${esc(p.scope)}</span></td>
                  <td>${statusBadge(p.status)}</td>
                  <td class="mono" style="color:var(--text-muted);">${esc(fmtTime(p.started_at))}</td>
                  <td class="num mono">${fmtNum(p.candidate_findings)}</td>
                  <td class="num mono">${fmtNum(p.verified_findings)}</td>
                  <td class="num mono">${fmtNum(p.evidence_count)}</td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>
      </div>
    `;

    $("btn-assess-refresh").onclick = () => { invalidateCache("/api/ui/assessments"); renderPage({ silent: true, force: true }); };
    container.querySelectorAll("[data-pick-proj]").forEach((tr) => {
      tr.onclick = () => {
        const pid = tr.getAttribute("data-pick-proj");
        state.selectedAssessmentId = pid;
        state.projectId = pid;
        state.overview = null;
        if ($("project-select")) $("project-select").value = pid;
        updateProjectPickerButton();
        renderProjectPickerMenu();
        invalidateCache();
        renderAssessmentsPage();
      };
    });
    container.querySelectorAll("[data-as-tab]").forEach((b) => {
      b.onclick = () => {
        state.assessmentTab = b.getAttribute("data-as-tab");
        renderAssessmentsPage();
      };
    });

    if (activeProj) {
      loadAssessmentSubTab(activeProj.project_id, state.assessmentTab);
    }
  }

  async function loadAssessmentSubTab(pid, tab) {
    const el = $("assessment-detail-body");
    if (!el) return;
    try {
      if (tab === "overview") {
        const cov = await apiGet(`/api/brain/coverage-assurance?project_id=${encodeURIComponent(pid)}`);
        const term = cov.assessment_termination || {};
        const led = (cov.coverage_ledger_9 && (cov.coverage_ledger_9.counts_9 || cov.coverage_ledger_9.counts)) || {};
        const nVal = (x) => (typeof x === "number" ? x : (Number.isFinite(Number(x)) ? Number(x) : 0));
        el.innerHTML = `<div class="kpi-row-4">
          <div class="kpi-card"><div class="kpi-label">Termination Status</div><div class="kpi-value" style="font-size:18px;">${esc(term.overall_status || "Standby")}</div><div class="kpi-delta">${esc(term.termination_reason || "—")}</div></div>
          <div class="kpi-card"><div class="kpi-label">Completed Methodologies</div><div class="kpi-value">${fmtNum(nVal(led.applicable_completed))}</div><div class="kpi-delta">Pending: ${fmtNum(nVal(led.applicable_pending))}</div></div>
          <div class="kpi-card"><div class="kpi-label">Blocked (Auth / Deps)</div><div class="kpi-value">${fmtNum(nVal(led.blocked_authorization) + nVal(led.blocked_dependencies))}</div><div class="kpi-delta">Auth: ${fmtNum(nVal(led.blocked_authorization))} · Deps: ${fmtNum(nVal(led.blocked_dependencies))}</div></div>
          <div class="kpi-card"><div class="kpi-label">Not Evaluated / N/A</div><div class="kpi-value">${fmtNum(nVal(led.not_evaluated) + nVal(led.interrupted))}</div><div class="kpi-delta">N/A: ${fmtNum(nVal(led.not_applicable))} · Interrupted: ${fmtNum(nVal(led.interrupted))}</div></div>
        </div>`;
      } else if (tab === "tasks") {
        const d = await apiGet(`/api/brain/tasks?project_id=${encodeURIComponent(pid)}`);
        const tasks = d.tasks || [];
        el.innerHTML = tasks.length ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Task</th><th>Type</th><th>Agent</th><th>Status</th></tr></thead><tbody>${tasks.slice(0, 20).map((t) => `<tr><td>${esc(t.title || t.task_id)}</td><td><span class="badge">${esc(t.kind || "task")}</span></td><td class="mono">${esc(cleanOwner(t.agent_name || t.assigned_agent || "—"))}</td><td>${statusBadge(t.status)}</td></tr>`).join("")}</tbody></table></div>` : `<div class="state-box"><p>No tasks recorded for this project.</p></div>`;
      } else if (tab === "findings" || tab === "verification") {
        const d = await apiGet(`/api/brain/findings?project_id=${encodeURIComponent(pid)}`);
        const rows = d.findings || [];
        el.innerHTML = rows.length ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>ID</th><th>Title</th><th>Severity</th><th>Verification</th></tr></thead><tbody>${rows.slice(0, 20).map((f) => `<tr><td class="cell-id">${esc(f.finding_id || f.id)}</td><td>${esc(f.title)}</td><td>${sevBadge(f.severity)}</td><td>${statusBadge(f.independent_verified ? "verified" : (f.verification_state || f.classification || f.status))}</td></tr>`).join("")}</tbody></table></div>` : `<div class="state-box"><p>No findings recorded for this project.</p></div>`;
      } else if (tab === "assets") {
        const d = await apiGet(`/api/brain/coverage-assurance?project_id=${encodeURIComponent(pid)}`);
        const assets = (d.discovered_assets || {}).assets || [];
        el.innerHTML = assets.length ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Asset</th><th>Scope Class</th><th>Auth Policy</th><th>Source</th></tr></thead><tbody>${assets.slice(0, 20).map((a) => `<tr><td class="mono">${esc(redactTarget(a.asset_value))}</td><td>${statusBadge(a.scope_classification)}</td><td>${statusBadge(safePolicyVal(a.authorization_status, "in_scope"))}</td><td>${esc(a.source_provenance)}</td></tr>`).join("")}</tbody></table></div>` : `<div class="state-box"><p>No discovered assets recorded in coverage ledger for this project.</p></div>`;
      } else if (tab === "evidence") {
        const d = await apiGet(`/api/ui/evidence?project_id=${encodeURIComponent(pid)}`);
        el.innerHTML = (d.items && d.items.length) ? `<p class="muted">${fmtNum(d.total)} sealed evidence records available. Open Evidence Explorer for full SHA-256 inspection.</p>` : `<div class="state-box"><p>No evidence records stored for this project.</p></div>`;
      } else if (tab === "activity") {
        const d = await apiGet(`/api/brain/timeline?project_id=${encodeURIComponent(pid)}`);
        const evs = (d.events || []).slice(-12).reverse();
        el.innerHTML = evs.length ? `<div class="activity-list">${evs.map((e) => `<div class="activity-item"><span class="activity-icon">•</span><div><div class="activity-title">${esc(e.event_type || e.stage)}</div><div class="activity-detail">${esc(redactTarget(e.summary || e.message || ""))}</div></div><span class="activity-time">${esc(fmtTime(e.timestamp))}</span></div>`).join("")}</div>` : `<div class="state-box"><p>No activity recorded.</p></div>`;
      } else if (tab === "reports") {
        el.innerHTML = `<div style="display:flex;gap:10px;align-items:center;"><a class="btn btn-primary" style="text-decoration:none;" href="/api/findings/combined-pdf?project_id=${encodeURIComponent(pid)}" target="_blank" rel="noopener noreferrer">Download Combined Findings PDF</a><button type="button" class="btn" id="btn-drawer-open-reports">Open Reports Library</button></div>`;
        const openRepBtn = el.querySelector("#btn-drawer-open-reports");
        if (openRepBtn) openRepBtn.onclick = () => { window.location.hash = "#reports"; };
      }
    } catch (e) {
      el.innerHTML = `<div class="state-box"><p>${esc(e.message)}</p></div>`;
    }
  }

  // ------------------------- PAGE 5: FINDINGS -------------------------
  async function renderFindingsPage(myToken) {
    const container = $("page-container");
    container.classList.remove("flush");
    const [d, fLegacy] = await Promise.all([
      apiGet(`/api/brain/findings?project_id=${encodeURIComponent(state.projectId)}`),
      apiGet(`/api/findings?project_id=${encodeURIComponent(state.projectId)}&include_false_positives=true`).catch(_nonAbort(() => ({ facets: {}, summary: {} }))),
    ]);
    if (myToken !== undefined && myToken !== state.renderToken) return;
    const raw = d.findings || [];
    const facets = fLegacy.facets || {};
    const legacyById = new Map();
    (fLegacy.findings || []).forEach((lf) => {
      const k = String(lf.id || lf.finding_id || "").trim();
      if (k && !legacyById.has(k)) legacyById.set(k, lf);
    });
    const mapped = raw.map((f) => {
      const fid = String(f.finding_id || f.id || "—");
      const lf = legacyById.get(fid) || {};
      const vState = String(f.verification_state || f.verification_status || "").toLowerCase();
      const clsRaw = String(f.classification || f.status || "candidate").trim();
      const clsLow = clsRaw.toLowerCase().replace(/\s+/g, "_");
      const isVer = Boolean(f.independent_verified) || ["independently_verified", "verified", "confirmed"].includes(vState) || ["confirmed", "verified", "independently_verified", "accepted"].includes(clsLow);
      const isRej = ["false_positive", "rejected", "independently_rejected"].includes(vState) || ["false_positive", "rejected", "dismissed"].includes(clsLow);
      const isInc = vState === "inconclusive" || clsLow === "inconclusive";
      const normSt = isVer ? "verified" : (isRej ? "rejected" : (isInc ? "inconclusive" : "unverified"));
      const vState8 = String(f.verification_state_8 || (isVer ? "verified" : (isRej ? "false_positive" : (isInc ? "inconclusive" : (["review_error", "review_interrupted", "review_in_progress", "pending_review", "not_verified"].includes(vState) ? vState : (vState === "interrupted" || vState === "blocked" ? "review_interrupted" : (vState === "verification_in_progress" ? "review_in_progress" : (vState === "awaiting_verification" ? "pending_review" : "not_verified"))))))));
      const ownerFull = String(f.reviewer_attribution || f.verified_by || f.original_agent || f.validation_method || f.reviewer || f.agent || "—");
      const assetStr = String(f.endpoint || f.asset || f.url || lf.endpoint || lf.affected_url || lf.affected_asset || "—");
      let derivedSub = String(f.subdomain || lf.subdomain || "");
      let derivedRoot = String(f.root_domain || lf.root_domain || "");
      if (!derivedSub && assetStr.includes("://")) {
        try { derivedSub = new URL(assetStr).hostname; } catch (_) {}
      }
      if (!derivedRoot && derivedSub) {
        const parts = derivedSub.split(".");
        derivedRoot = parts.length >= 2 ? parts.slice(-2).join(".") : derivedSub;
      }
      const reproText = String(f.reproduction || f.poc_description || lf.poc_description || lf.reproduction_steps || "");
      const pocCodeText = String(f.poc_script_code || lf.poc_script_code || "");
      const techAnalysis = String(f.technical_analysis || lf.technical_analysis || lf.technical_explanation || "");
      const secImpact = String(f.security_impact || f.impact || lf.security_impact || lf.impact || "");
      const evObs = String(f.evidence || lf.evidence || lf.reproduction_evidence || lf.sanitized_evidence || lf.original_observation || "");
      const ctrEv = String(f.counterevidence || lf.counterevidence || lf.contradictory_evidence || "");
      const remText = String(f.remediation || f.remediation_steps || lf.remediation_steps || lf.remediation || "");
      const cvssVal = String(f.cvss_v31_score || f.cvss || lf.cvss_v31_score || lf.cvss || "");
      const httpMethod = String(f.method || lf.method || "").toUpperCase();
      return {
        id: fid,
        title: f.title || f.name || lf.title || "Untitled Finding",
        severity: String(f.severity || "info").toLowerCase().replace("informational", "info"),
        status: normSt,
        verification_state_8: vState8,
        verification_state_label: f.verification_state_label || "",
        review_timestamp: String(f.review_timestamp || ""),
        reviewer_attribution: String(f.reviewer_attribution || f.verified_by || ""),
        proposer_agent: String(f.original_agent || lf.agent_name || ""),
        evidence_availability: String(f.evidence_availability || (f.seal_valid || f.seal_sha256 ? "sealed" : (evObs || reproText ? "proposer_only" : "none"))),
        review_error: String(f.review_error || ""),
        duplicate_indicator: f.duplicate_indicator && typeof f.duplicate_indicator === "object" ? f.duplicate_indicator : {},
        review_history: Array.isArray(f.review_history) ? f.review_history : [],
        data_freshness: f.data_freshness && typeof f.data_freshness === "object" ? f.data_freshness : (d.data_freshness || {}),
        classification: clsRaw,
        is_verified: isVer,
        asset: assetStr,
        subdomain: derivedSub,
        root_domain: derivedRoot,
        methodology: String(f.methodology_id || f.methodology || f.category || lf.methodology_id || ""),
        owner: cleanOwner(ownerFull),
        owner_full: ownerFull,
        discovered: f.recorded_at || f.created_at || f.discovered_at || lf.timestamp || "—",
        updated: f.updated_at || f.recorded_at || f.created_at || "—",
        evidence_available: Boolean(f.seal_valid || f.seal_sha256 || f.evidence_hash || reproText || evObs),
        seal_sha256: String(f.seal_sha256 || ""),
        validation_method: String(f.validation_method || ""),
        cwe: f.cwe || lf.cwe || "",
        cvss_score: cvssVal,
        http_method: httpMethod,
        summary: String(f.description || lf.description || f.impact || lf.impact || reproText || ""),
        technical_analysis: techAnalysis,
        security_impact: secImpact,
        evidence_observations: evObs,
        reproduction: reproText,
        poc_code: pocCodeText,
        has_poc: Boolean(reproText || pocCodeText),
        counterevidence: ctrEv,
        remediation: remText,
        unverified_reason_code: String(f.unverified_reason_code || ""),
        unverified_reason_detail: String(f.unverified_reason_detail || ""),
        attempted_possibilities: Array.isArray(f.attempted_possibilities) ? f.attempted_possibilities : [],
        verification_plan: f.verification_plan && typeof f.verification_plan === "object" ? f.verification_plan : {},
      };
    });

    const rootOpts = Array.from(new Set([...(facets.root_domains || []), ...mapped.map((x) => x.root_domain).filter(Boolean)])).sort();
    const subOpts = Array.from(new Set([...(facets.subdomains || []), ...mapped.map((x) => x.subdomain).filter(Boolean)])).sort();
    const methOpts = Array.from(new Set([...(facets.methodologies || []), ...mapped.map((x) => x.methodology).filter(Boolean)])).sort();

    const cntAll = mapped.length;
    const cntVer = mapped.filter((x) => x.status === "verified").length;
    const cntUnv = mapped.filter((x) => x.status === "unverified").length;
    const cntInc = mapped.filter((x) => x.status === "inconclusive").length;
    const cntRej = mapped.filter((x) => x.status === "rejected").length;
    const cntPoc = mapped.filter((x) => x.has_poc).length;
    const sevRank = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    const stRank = { verified: 0, unverified: 1, inconclusive: 2, rejected: 3 };

    const getFilteredSorted = () => {
      const fq = state.findingsFilter.q.toLowerCase();
      const out = mapped.filter((f) => {
        if (state.findingsFilter.pocOnly && !f.has_poc) return false;
        if (state.findingsFilter.sev && f.severity !== state.findingsFilter.sev) return false;
        if (state.findingsFilter.root && f.root_domain !== state.findingsFilter.root) return false;
        if (state.findingsFilter.sub && f.subdomain !== state.findingsFilter.sub && !f.asset.includes(state.findingsFilter.sub)) return false;
        if (state.findingsFilter.meth && f.methodology !== state.findingsFilter.meth) return false;
        if (state.findingsFilter.status) {
          const sfSt = state.findingsFilter.status;
          if (sfSt === "candidate" || sfSt === "unverified") {
            if (f.status !== "unverified") return false;
          } else if (["pending_review", "review_in_progress", "not_verified", "false_positive", "review_interrupted", "review_error"].includes(sfSt)) {
            if (f.verification_state_8 !== sfSt) return false;
          } else if (f.status !== sfSt && f.verification_state_8 !== sfSt) {
            return false;
          }
        }
        if (fq && !`${f.id} ${f.title} ${f.asset} ${f.cwe} ${f.owner} ${f.methodology} ${f.technical_analysis} ${f.reproduction} ${f.poc_code}`.toLowerCase().includes(fq)) return false;
        return true;
      });
      const { key: sk, dir: sd } = state.findingsSort;
      const mult = sd === "desc" ? -1 : 1;
      out.sort((a, b) => {
        if (sk === "severity") return mult * ((sevRank[a.severity] ?? 5) - (sevRank[b.severity] ?? 5));
        if (sk === "status") return mult * ((stRank[a.status] ?? 5) - (stRank[b.status] ?? 5));
        if (sk === "asset") return mult * a.asset.localeCompare(b.asset);
        if (sk === "discovered") return mult * String(a.discovered).localeCompare(String(b.discovered));
        const dr = (stRank[a.status] ?? 5) - (stRank[b.status] ?? 5);
        return dr !== 0 ? dr : ((sevRank[a.severity] ?? 5) - (sevRank[b.severity] ?? 5));
      });
      return out;
    };

    const c8 = d.verification_states_8_counts || {};
    const revComp = d.review_completeness_summary || {};
    const covPct = revComp.review_coverage_pct != null
      ? revComp.review_coverage_pct
      : (cntAll ? ((100 * (cntVer + cntRej + cntInc)) / cntAll).toFixed(1) : "0.0");
    const dupSup = Number(d.duplicate_findings_suppressed || 0);
    const rejTotal = cntRej;
    const rawFpNote = Number(d.false_positives_caught || 0) > cntRej
      ? `Canonical rejected: ${cntRej} (raw FP events: ${Number(d.false_positives_caught || 0)})`
      : `Canonical rejected false positives: ${cntRej}`;

    container.innerHTML = `
      <div class="findings-page-compact">
        <div class="page-header">
          <div>
            <h1 class="page-title">Findings</h1>
            <p class="page-subtitle">Strict separation of independently verified vulnerabilities, unverified candidates, inconclusive items, and rejected false positives</p>
          </div>
          <div class="page-actions">
            ${(cntUnv + cntInc) > 0 ? `<button type="button" class="btn btn-primary btn-sm" id="btn-fnd-verify-all" title="Test all safe verification vectors on unverified &amp; inconclusive findings">${_ic("zap", 13)} Test Every Possibility (${cntUnv + cntInc})</button>` : ""}
            <button type="button" class="btn btn-primary btn-sm" id="btn-fnd-design-report" title="Open these findings in the Report Designer &amp; Multi-Format Export Studio">${_ic("file-text", 13)} Design Report</button>
            <button type="button" class="btn btn-sm" id="btn-fnd-csv">Export CSV</button>
            <button type="button" class="btn btn-sm" id="btn-fnd-json">Export JSON</button>
            <a class="btn btn-sm" style="text-decoration:none;" href="/api/findings/combined-pdf?project_id=${encodeURIComponent(state.projectId)}" target="_blank" rel="noopener noreferrer">Combined PDF</a>
          </div>
        </div>

        <div class="findings-summary-strip">
          <div class="findings-strip-tabs" role="tablist" aria-label="Filter findings by verification class">
            ${[
              ["", "All Unique", cntAll, ""],
              ["verified", "Confirmed (AG-12)", cntVer, "st-verified"],
              ["unverified", "Unverified", cntUnv, "st-pending"],
              ["inconclusive", "Inconclusive", cntInc, "st-review"],
              ["rejected", "Rejected / FP", rejTotal, "st-rejected"],
            ].map(([val, lbl, cnt, tone]) => {
              const isAct = state.findingsFilter.status === val || (val === "unverified" && state.findingsFilter.status === "candidate");
              return `
              <button type="button" role="tab" aria-selected="${isAct ? "true" : "false"}" class="findings-strip-chip ${isAct ? "active" : ""}" data-fnd-pill="${val}">
                <span class="findings-strip-label">${lbl}</span>
                <span class="findings-strip-val mono ${tone}">${fmtNum(cnt)}</span>
              </button>`;
            }).join("")}
            <button type="button" id="btn-fnd-poc-only" aria-pressed="${state.findingsFilter.pocOnly ? "true" : "false"}" class="findings-strip-chip ${state.findingsFilter.pocOnly ? "active" : ""}" title="Filter findings with recorded Proof of Concept / reproduction steps">
              <span class="findings-strip-label">With PoC</span>
              <span class="findings-strip-val mono st-info">${fmtNum(cntPoc)}</span>
            </button>
          </div>
          <div class="findings-strip-meta">
            <span class="badge st-muted mono" title="Canonical duplicates suppressed">Dupes: ${fmtNum(dupSup)}</span>
            <span class="badge st-info mono" title="Independent review coverage">Review: ${esc(covPct)}%</span>
            <details class="findings-lifecycle-disclosure">
              <summary class="btn btn-sm" title="Expand 8-state verification breakdown">8-State Details</summary>
              <div class="findings-lifecycle-popover">
                ${renderVerificationLifecycleSummaryCard(c8, revComp, d.session_review_status, d.data_freshness, d.unverified_reasons_summary)}
              </div>
            </details>
          </div>
        </div>

        <div class="card findings-table-card" id="findings-panel">
          <div class="filter-bar findings-toolbar-compact">
            <input id="fnd-search" class="input" style="flex:1;min-width:170px;" placeholder="Search finding ID, title, asset, CWE, methodology..." value="${esc(state.findingsFilter.q)}" />
            <select id="fnd-f-sev" class="select">
              <option value="">All Severities</option>
              ${["critical","high","medium","low","info"].map((s) => `<option value="${s}" ${state.findingsFilter.sev === s ? "selected" : ""}>${s.toUpperCase()}</option>`).join("")}
            </select>
            <select id="fnd-f-val" class="select">
              <option value="">All States (8-State)</option>
              <option value="verified" ${state.findingsFilter.status === "verified" ? "selected" : ""}>Verified</option>
              <option value="pending_review" ${state.findingsFilter.status === "pending_review" ? "selected" : ""}>Pending Review</option>
              <option value="review_in_progress" ${state.findingsFilter.status === "review_in_progress" ? "selected" : ""}>Review In Progress</option>
              <option value="not_verified" ${state.findingsFilter.status === "not_verified" ? "selected" : ""}>Not Verified</option>
              <option value="inconclusive" ${state.findingsFilter.status === "inconclusive" ? "selected" : ""}>Inconclusive</option>
              <option value="false_positive" ${state.findingsFilter.status === "false_positive" ? "selected" : ""}>False Positive</option>
              <option value="review_interrupted" ${state.findingsFilter.status === "review_interrupted" ? "selected" : ""}>Review Interrupted</option>
              <option value="review_error" ${state.findingsFilter.status === "review_error" ? "selected" : ""}>Review Error</option>
              <option value="unverified" ${(state.findingsFilter.status === "unverified" || state.findingsFilter.status === "candidate") ? "selected" : ""}>All Unverified</option>
            </select>
            ${rootOpts.length ? `<select id="fnd-f-root" class="select">
              <option value="">Root Domains (${rootOpts.length})</option>
              ${rootOpts.map((r) => `<option value="${esc(r)}" ${state.findingsFilter.root === r ? "selected" : ""}>${esc(redactTarget(r))}</option>`).join("")}
            </select>` : ""}
            ${subOpts.length ? `<select id="fnd-f-sub" class="select">
              <option value="">Subdomains (${subOpts.length})</option>
              ${subOpts.map((s) => `<option value="${esc(s)}" ${state.findingsFilter.sub === s ? "selected" : ""}>${esc(redactTarget(s))}</option>`).join("")}
            </select>` : ""}
            ${methOpts.length ? `<select id="fnd-f-meth" class="select">
              <option value="">Methodologies (${methOpts.length})</option>
              ${methOpts.map((m) => `<option value="${esc(m)}" ${state.findingsFilter.meth === m ? "selected" : ""}>${esc(m)}</option>`).join("")}
            </select>` : ""}
            <button type="button" class="btn btn-sm" id="btn-fnd-clear">Clear</button>
          </div>

          <div id="fnd-table-region"></div>
        </div>
      </div>
    `;

    let currentRows = [];
    let findingsTableHandle = null;
    const fndCols = [
      {
        key: "id",
        label: "Finding ID",
        className: "cell-id",
        render: (f) => {
          const dupInd = f.duplicate_indicator || {};
          const dupTag = dupInd.is_merged_duplicate
            ? ` <span class="badge st-info" title="${esc(dupInd.note || "")}">+${fmtNum(dupInd.merged_count || 1)}</span>`
            : (dupInd.severity_divergence_detected ? ` <span class="badge st-pending" title="${esc(dupInd.note || "")}">Cluster</span>` : "");
          const pocTag = f.has_poc ? `<span class="fnd-poc-pill" title="Recorded Proof of Concept available">PoC</span>` : "";
          return `${esc(f.id)}${dupTag}${pocTag}`;
        },
      },
      {
        key: "title",
        label: "Title",
        render: (f) => `<span style="font-weight:500;">${esc(redactTarget(f.title))}</span>`,
      },
      {
        key: "asset",
        label: "Asset",
        className: "cell-asset",
        render: (f) => `<span title="${esc(redactTarget(f.asset))}">${esc(redactTarget(f.asset))}</span>`,
      },
      {
        key: "severity",
        label: "Severity",
        sortValue: (f) => sevRank[f.severity] ?? 5,
        render: (f) => sevBadge(f.severity),
      },
      {
        key: "status",
        label: "Verification",
        sortValue: (f) => stRank[f.status] ?? 5,
        render: (f) => statusBadge(f.verification_state_8 || f.status),
      },
      {
        key: "gap",
        label: "Possibilities / Gap",
        mono: true,
        sortable: false,
        render: (f) => {
          const attN = (f.attempted_possibilities || []).length;
          const planN = (f.verification_plan && f.verification_plan.possibility_count) || 0;
          const gapTxt = f.is_verified
            ? (attN ? `${attN} verified` : "AG-12 verified")
            : (attN ? `${attN} tried` : (planN ? `${planN} queued` : (f.unverified_reason_code || "—").replace(/_/g, " ")));
          return `<span style="font-size:11px;color:var(--text-secondary);" title="${esc(f.review_error || f.unverified_reason_detail || f.unverified_reason_code || gapTxt)}">${esc(f.review_error ? "review error" : gapTxt)}</span>`;
        },
      },
      {
        key: "evidence_availability",
        label: "Evidence",
        render: (f) => f.evidence_availability === "sealed"
          ? `<span class="badge st-verified">Sealed</span>`
          : (f.evidence_availability === "integrity_error"
            ? `<span class="badge st-error">Error</span>`
            : (f.evidence_availability === "proposer_only" ? `<span class="badge st-pending">Proposer</span>` : `<span class="badge st-muted">None</span>`)),
      },
      {
        key: "owner",
        label: "Reviewer",
        className: "cell-owner",
        render: (f) => {
          const revLine = f.review_timestamp ? `<div class="mono muted" style="font-size:10px;">${esc(fmtTime(f.review_timestamp))}</div>` : "";
          return `<span title="${esc(f.reviewer_attribution || f.owner_full)}">${esc(f.reviewer_attribution ? cleanOwner(f.reviewer_attribution) : (f.is_verified ? f.owner : "Unreviewed"))}</span>${revLine}`;
        },
      },
      {
        key: "discovered",
        label: "Observed",
        mono: true,
        render: (f) => `<span style="color:var(--text-muted);white-space:nowrap;">${esc(fmtTime(f.discovered))}</span>`,
      },
    ];

    const paintFindingsTable = () => {
      currentRows = getFilteredSorted();
      const reg = $("fnd-table-region");
      if (!reg) return;
      if (window.StrixDataTable && typeof window.StrixDataTable.render === "function") {
        if (findingsTableHandle) {
          findingsTableHandle.setRows(currentRows);
          return;
        }
        findingsTableHandle = registerPageTable(window.StrixDataTable.render(reg, {
          id: "findings-main",
          ariaLabel: "Canonical findings inventory",
          columns: fndCols,
          rows: currentRows,
          searchable: false,
          columnToggle: true,
          pageSize: 50,
          virtualThreshold: 120,
          viewportHeight: 540,
          rowHeight: 38,
          emptyTitle: "No Matching Findings",
          emptyMessage: "Coverage placeholders are excluded from vulnerability counts. Adjust filters or select another project.",
          onRowClick: (row) => openFindingDrawer(row),
        }));
      } else {
        reg.innerHTML = `<div class="state-box"><h4>Findings table module unavailable</h4></div>`;
      }
    };

    paintFindingsTable();
    $("fnd-search").oninput = (e) => { state.findingsFilter.q = e.target.value; paintFindingsTable(); };
    if ($("fnd-f-sev")) $("fnd-f-sev").onchange = (e) => { state.findingsFilter.sev = e.target.value; paintFindingsTable(); };
    const _syncFndPills = (stVal) => {
      container.querySelectorAll("[data-fnd-pill]").forEach((x) => {
        const pv = x.getAttribute("data-fnd-pill");
        const act = stVal === pv || (pv === "unverified" && stVal === "candidate");
        x.classList.toggle("active", act);
        x.setAttribute("aria-selected", act ? "true" : "false");
      });
    };
    if ($("fnd-f-val")) $("fnd-f-val").onchange = (e) => {
      state.findingsFilter.status = e.target.value;
      _syncFndPills(e.target.value);
      paintFindingsTable();
    };
    if ($("fnd-f-root")) $("fnd-f-root").onchange = (e) => { state.findingsFilter.root = e.target.value; paintFindingsTable(); };
    if ($("fnd-f-sub")) $("fnd-f-sub").onchange = (e) => { state.findingsFilter.sub = e.target.value; paintFindingsTable(); };
    if ($("fnd-f-meth")) $("fnd-f-meth").onchange = (e) => { state.findingsFilter.meth = e.target.value; paintFindingsTable(); };
    if ($("btn-fnd-clear")) $("btn-fnd-clear").onclick = () => {
      state.findingsFilter = { q: "", sev: "", status: "", root: "", sub: "", meth: "", pocOnly: false };
      renderFindingsPage();
    };
    if ($("btn-fnd-poc-only")) {
      $("btn-fnd-poc-only").onclick = () => {
        state.findingsFilter.pocOnly = !state.findingsFilter.pocOnly;
        const b = $("btn-fnd-poc-only");
        b.classList.toggle("active", Boolean(state.findingsFilter.pocOnly));
        b.setAttribute("aria-pressed", String(Boolean(state.findingsFilter.pocOnly)));
        paintFindingsTable();
      };
    }
    container.querySelectorAll("[data-fnd-pill]").forEach((b) => {
      b.onclick = () => {
        const pv = b.getAttribute("data-fnd-pill");
        state.findingsFilter.status = pv;
        if ($("fnd-f-val")) $("fnd-f-val").value = pv;
        _syncFndPills(pv);
        paintFindingsTable();
      };
    });
    $("btn-fnd-csv").onclick = () => {
      const hdr = ["id", "title", "severity", "status", "asset", "owner", "cwe", "discovered"];
      const escCsv = (v) => {
        let s = String(v == null ? "" : v);
        if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
        return `"${s.replace(/"/g, '""')}"`;
      };
      const csv = [hdr.join(","), ...currentRows.map((f) => hdr.map((k) => escCsv(f[k])).join(","))].join("\n");
      downloadBlob(`strix-findings-${state.projectId || "export"}.csv`, csv, "text/csv;charset=utf-8");
      toast(`Exported ${currentRows.length} findings to CSV`);
    };
    $("btn-fnd-json").onclick = () => {
      downloadBlob(`strix-findings-${state.projectId || "export"}.json`, JSON.stringify(currentRows, null, 2), "application/json");
      toast(`Exported ${currentRows.length} findings to JSON`);
    };
    if ($("btn-fnd-design-report")) {
      $("btn-fnd-design-report").onclick = () => {
        const hasFilter = Boolean(
          state.findingsFilter.q || state.findingsFilter.sev || state.findingsFilter.status ||
          state.findingsFilter.root || state.findingsFilter.sub || state.findingsFilter.meth ||
          state.findingsFilter.pocOnly
        );
        state.docsInitialTab = "designer";
        state.designerPreselectedFindings = hasFilter ? currentRows.map((r) => r.id).filter(Boolean) : null;
        navigate("reports");
      };
    }
    if ($("btn-fnd-verify-all")) {
      $("btn-fnd-verify-all").onclick = () => runExhaustiveVerification(null, $("btn-fnd-verify-all"));
    }
  }

  // ------------------------- PAGE 6: ASSETS & SURFACE -------------------------
  async function renderAssetsPage(myToken) {
    const container = $("page-container");
    container.classList.remove("flush");
    const [cov, eps, subs, authMeta, subPolData, actScope] = await Promise.all([
      apiGet(`/api/brain/coverage-assurance?project_id=${encodeURIComponent(state.projectId)}`),
      apiGet(`/api/endpoint-inventory?project_id=${encodeURIComponent(state.projectId)}`).catch(_nonAbort(() => ({ endpoints: [] }))),
      apiGet(`/api/subdomains?project_id=${encodeURIComponent(state.projectId)}`).catch(_nonAbort(() => ({ subdomains: [], summary: {} }))),
      apiGet(`/api/target-authority?project_id=${encodeURIComponent(state.projectId)}`).catch(_nonAbort(() => ({ available: false }))),
      apiGet(`/api/subdomain-scope?project_id=${encodeURIComponent(state.projectId)}`).catch(_nonAbort(() => ({ subdomain_scope_policy: {} }))),
      apiGet(`/api/scope/active?project_id=${encodeURIComponent(state.projectId)}`).catch(_nonAbort(() => ({ available: false }))),
    ]);
    if (myToken !== undefined && myToken !== state.renderToken) return;
    const da = cov.discovered_assets || {};
    const assets = da.assets || [];
    const queue = da.operator_review_queue || [];
    const endpoints = eps.endpoints || eps.items || [];
    const subdomains = subs.subdomains || [];
    const subSum = subs.summary || {};
    const authSubs = subs.authorized_subdomains || [];
    const subPol = subPolData.subdomain_scope_policy || subs.subdomain_scope_policy || {};
    const tab = state.assetsTab || "endpoints";
    const sf = state.assetsSubFilter || { scope: "", live: "", q: "" };
    const filteredSubs = subdomains.filter((s) => {
      if (sf.scope && String(s.scope_status || "").toLowerCase() !== sf.scope.toLowerCase()) return false;
      if (sf.live && String(s.live_status || "").toLowerCase() !== sf.live.toLowerCase()) return false;
      if (sf.q) {
        const blob = `${s.hostname || ""} ${(s.ips || []).join(" ")} ${(s.technologies || []).join(" ")} ${(s.methodologies_run || []).join(" ")} ${s.assessment_status || ""}`.toLowerCase();
        if (!blob.includes(sf.q.toLowerCase())) return false;
      }
      return true;
    });
    const histTargets = (authMeta.previously_assessed_targets || []).slice(0, 6);

    container.innerHTML = `
      <div class="page-header">
        <div>
          <h1 class="page-title">Assets &amp; Attack Surface</h1>
          <p class="page-subtitle">Strict separation of discovery vs. authorization · Root domain: <span class="mono">${esc(redactTarget(subs.root_domain || "—"))}</span> · Authorized patterns: <span class="mono">${esc(authSubs.map(redactTarget).join(", ") || "Strict target only")}</span></p>
        </div>
        <div class="page-actions">
          <button type="button" class="btn" id="btn-assets-refresh">${_ic("refresh", 13)} Refresh Assets &amp; Scope</button>
        </div>
      </div>

      <div class="card authority-banner" id="target-authority-banner">
        <div style="display:flex;justify-content:space-between;align-items:flex-start;flex-wrap:wrap;gap:12px;">
          <div>
            <div style="font-size:11px;font-weight:700;color:var(--status-success);letter-spacing:0.05em;text-transform:uppercase;">CURRENT RUN TARGET (AUTHORITATIVE — CLI -t SOLE SOURCE OF AUTHORITY)</div>
            <div class="mono" id="ta-current-target" style="font-size:17px;font-weight:700;color:var(--text-primary);margin-top:4px;">${esc(redactTarget(authMeta.current_run_target || authMeta.saved_project_target || "No active target bound"))}</div>
            <div class="muted" id="ta-run-meta" style="font-size:12px;margin-top:3px;">
              Run: <span class="mono">${esc(authMeta.current_run_id || "—")}</span> · Manifest Lock: <strong>${authMeta.run_manifest_locked ? "LOCKED (Immutable)" : "Unlocked"}</strong>
              ${authMeta.manifest_sha256 ? ` · SHA-256: <span class="mono">${esc(String(authMeta.manifest_sha256).slice(0, 14))}</span>` : ""}
            </div>
          </div>
          <div style="text-align:right;min-width:240px;">
            <div style="font-size:11px;font-weight:600;color:var(--text-muted);text-transform:uppercase;">SAVED PROJECT TARGET (HISTORICAL / DEFAULT METADATA ONLY)</div>
            <div class="mono" id="ta-saved-target" style="font-size:13px;color:var(--text-secondary);margin-top:3px;">${esc(redactTarget(authMeta.saved_project_target || "—"))}</div>
            <div style="margin-top:4px;">
              ${authMeta.saved_project_differs_from_run ? `<span class="badge st-pending">Differs from current run (CLI -t enforced)</span>` : `<span class="badge st-verified">Synchronized</span>`}
              ${(authMeta.target_mismatches || []).length ? `<span class="badge st-error">${fmtNum(authMeta.target_mismatches.length)} Mismatch Blocks</span>` : ""}
            </div>
          </div>
        </div>
        ${histTargets.length ? `<div style="margin-top:10px;padding-top:8px;border-top:1px solid var(--border-subtle);font-size:11.5px;color:var(--text-muted);">
          <strong>Previously Assessed Targets (History Only):</strong> ${histTargets.map((h) => `<span class="badge" style="margin-left:4px;">${esc(redactTarget(h.target))} (${esc(h.status || "recorded")})</span>`).join("")}
        </div>` : ""}
      </div>

      <div class="kpi-row-5" style="margin-bottom:16px;">
        <div class="kpi-card"><div class="kpi-label">Mapped Endpoints</div><div class="kpi-value">${fmtNum(eps.total_endpoints || endpoints.length)}</div><div class="kpi-delta pos">${fmtNum(eps.tested_endpoints || 0)} tested · ${fmtNum(eps.endpoints_with_findings || 0)} with findings</div></div>
        <div class="kpi-card"><div class="kpi-label">Subdomains Discovered</div><div class="kpi-value">${fmtNum(subSum.total || subdomains.length)}</div><div class="kpi-delta">${fmtNum(subSum.in_scope || 0)} in-scope · ${fmtNum(subSum.out_of_scope || 0)} out-of-scope</div></div>
        <div class="kpi-card"><div class="kpi-label">Discovered Assets</div><div class="kpi-value">${fmtNum(da.total || assets.length)}</div><div class="kpi-delta">Deduplicated ledger</div></div>
        <div class="kpi-card"><div class="kpi-label">Operator Review Queue</div><div class="kpi-value">${fmtNum(queue.length)}</div><div class="kpi-delta ${queue.length ? "warn" : ""}">Awaiting scope approval</div></div>
        <div class="kpi-card"><div class="kpi-label">Scope Lock Policy</div><div class="kpi-value" style="font-size:18px;">${actScope.available && actScope.scope_version ? `v${esc(actScope.scope_version)} Locked` : "Fail-Closed"}</div><div class="kpi-delta pos">${subPol.allow_all_subdomains ? "Wildcard root authorized" : "Explicit allowlist only"}</div></div>
      </div>

      <div class="card">
        <div class="tabs-bar" role="tablist">
          <button type="button" class="tab-btn ${tab === "endpoints" ? "active" : ""}" data-asset-tab="endpoints">HTTP / API Endpoints (${endpoints.length})</button>
          <button type="button" class="tab-btn ${tab === "subdomains" ? "active" : ""}" data-asset-tab="subdomains">Subdomains &amp; Scope Policy (${subdomains.length})</button>
          <button type="button" class="tab-btn ${tab === "midrun-scope" ? "active" : ""}" data-asset-tab="midrun-scope">Active Run Scope Manifest</button>
          <button type="button" class="tab-btn ${tab === "inventory" ? "active" : ""}" data-asset-tab="inventory">Discovered Asset Ledger (${assets.length})</button>
          <button type="button" class="tab-btn ${tab === "queue" ? "active" : ""}" data-asset-tab="queue">Operator Review Queue (${queue.length})</button>
        </div>

        <div class="tab-panel-smooth">
          ${tab === "endpoints" ? (endpoints.length ? `
            <div class="table-wrap" tabindex="0" style="max-height:540px;overflow-y:auto;">
              <table class="data-table">
                <thead><tr><th>Method</th><th>Endpoint / URL Path</th><th>Auth Requirement</th><th>Discovery Source</th><th>Testing Status</th><th>Last Tested</th></tr></thead>
                <tbody>
                  ${endpoints.map((e) => `
                    <tr>
                      <td><span class="badge mono">${esc(e.http_method || e.method || "GET")}</span></td>
                      <td class="mono" style="color:var(--text-primary);word-break:break-all;">${esc(redactTarget(e.url_path || e.path || e.url || e.endpoint || "—"))}</td>
                      <td><span class="badge ${String(e.auth_requirements || "").toLowerCase().includes("auth") ? "st-info" : "st-muted"}">${esc(e.auth_requirements || "unauthenticated")}</span></td>
                      <td class="mono" style="color:var(--text-muted);">${esc(e.discovery_source || "crawl")}</td>
                      <td>${statusBadge(e.testing_status || "discovered")}</td>
                      <td class="mono" style="color:var(--text-muted);white-space:nowrap;">${esc(fmtTime(e.last_tested_at))}</td>
                    </tr>
                  `).join("")}
                </tbody>
              </table>
            </div>
          ` : `<div class="state-box"><p>No HTTP or API endpoints cataloged yet in this project.</p></div>`) : ""}

          ${tab === "subdomains" ? `
            <div class="card" id="subdomain-panel" style="margin-bottom:14px;background:var(--surface-secondary);">
              <div class="card-header">
                <div>
                  <h3 class="card-title">Subdomain Scope &amp; Allowlist Policy</h3>
                  <p class="card-subtitle">Saves persistently in ~/strix-ctf/strix_config.json and applies to future scope checks (active run scope_manifest.json remains immutable unless explicitly updated in Active Run Scope Manifest)</p>
                </div>
                <span class="badge ${subPol.allow_all_subdomains ? "st-verified" : "st-info"}" id="sub-pol-badge">${subPol.allow_all_subdomains ? "Wildcard *.root Enabled" : "Strict Explicit Scope"}</span>
              </div>
              <label class="pol-row">
                <input type="checkbox" id="sub-allow-all" ${subPol.allow_all_subdomains ? "checked" : ""} />
                <div>
                  <div class="pref-label">Allow All Subdomains of Authorized Target Domain (*.target-domain)</div>
                  <div class="pref-desc">Exclusions and third-party domains ALWAYS remain strictly blocked regardless of wildcard selection.</div>
                </div>
              </label>
              <div class="two-col-grid" style="margin-bottom:10px;">
                <div>
                  <div class="pref-desc" style="margin-bottom:4px;"><strong>Explicitly Included Subdomains</strong> (comma separated)</div>
                  <input id="sub-inc-list" class="input" style="width:100%;" placeholder="api.target.com, staging.target.com" value="${esc((subPol.included_subdomains || []).join(", "))}" />
                </div>
                <div>
                  <div class="pref-desc" style="margin-bottom:4px;"><strong>Excluded Subdomains / Assets</strong> (highest precedence)</div>
                  <input id="sub-exc-list" class="input" style="width:100%;" placeholder="payments.target.com, legacy.target.com" value="${esc((subPol.excluded_subdomains || []).join(", "))}" />
                </div>
              </div>
              <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
                <button type="button" class="btn btn-primary btn-sm" id="btn-save-sub-scope">Save Subdomain Scope Policy</button>
                <span id="sub-pol-msg" class="muted" style="font-size:12px;"></span>
              </div>
            </div>

            <div class="filter-bar">
              <select id="sub-f-scope" class="select">
                <option value="">All Scope States</option>
                <option value="in_scope" ${sf.scope === "in_scope" ? "selected" : ""}>IN_SCOPE (Authorized)</option>
                <option value="scope_uncertain" ${sf.scope === "scope_uncertain" ? "selected" : ""}>SCOPE_UNCERTAIN (Inventory Only)</option>
                <option value="out_of_scope" ${sf.scope === "out_of_scope" ? "selected" : ""}>OUT_OF_SCOPE (Excluded)</option>
              </select>
              <select id="sub-f-live" class="select">
                <option value="">All Live States</option>
                <option value="live" ${sf.live === "live" ? "selected" : ""}>Live HTTP/HTTPS</option>
                <option value="unreachable" ${sf.live === "unreachable" ? "selected" : ""}>Unreachable</option>
                <option value="not_probed_uncertain" ${sf.live === "not_probed_uncertain" ? "selected" : ""}>Not Probed (Uncertain)</option>
                <option value="not_probed_out_of_scope" ${sf.live === "not_probed_out_of_scope" ? "selected" : ""}>Not Probed (Out of Scope)</option>
              </select>
              <input id="sub-q" class="input" style="flex:1;min-width:220px;" placeholder="Filter subdomains by host, IP, technology, methodology..." value="${esc(sf.q)}" />
            </div>

            ${filteredSubs.length ? `
              <div class="table-wrap" style="max-height:480px;overflow-y:auto;">
                <table class="data-table">
                  <thead><tr><th>Hostname</th><th>Scope Status</th><th>Live Status</th><th>HTTP / Server</th><th>Assessment</th><th>Findings</th><th>Actions</th></tr></thead>
                  <tbody>
                    ${filteredSubs.map((s) => `
                      <tr>
                        <td class="mono" style="font-weight:600;">${esc(redactTarget(s.hostname))}</td>
                        <td>${statusBadge(s.scope_status || "in_scope")}</td>
                        <td>${statusBadge(s.live_status || "unknown")}</td>
                        <td class="mono" style="color:var(--text-secondary);">${esc(s.http_status || "—")} · ${esc(s.web_server || "—")}</td>
                        <td>${statusBadge(s.assessment_status || "observed")}</td>
                        <td class="mono" style="font-size:11.5px;">${fmtNum(s.confirmed_findings || 0)} conf / ${fmtNum(s.candidate_findings || 0)} cand</td>
                        <td style="white-space:nowrap;">
                          <button type="button" class="btn btn-sm" data-sub-scope-act="include" data-sub-host="${esc(s.hostname)}">Include</button>
                          <button type="button" class="btn btn-sm btn-danger" data-sub-scope-act="exclude" data-sub-host="${esc(s.hostname)}">Exclude</button>
                          <button type="button" class="btn btn-sm" data-sub-findings="${esc(s.hostname)}">Findings →</button>
                        </td>
                      </tr>
                    `).join("")}
                  </tbody>
                </table>
              </div>
            ` : `<div class="state-box"><p>No matching subdomains recorded for this project.</p></div>`}
          ` : ""}

          ${tab === "midrun-scope" ? `
            <div class="card" style="background:var(--surface-secondary);">
              <div class="card-header">
                <div>
                  <h3 class="card-title">Authenticated Mid-Run Scope Manifest</h3>
                  <p class="card-subtitle">Active Run: <span class="mono">${esc(actScope.run_id || "—")}</span> · Version: <strong>${esc(actScope.scope_version || 1)}</strong> · Passive Discovery: <strong>${actScope.passive_discovery_allowed !== false ? "Allowed" : "Restricted"}</strong></p>
                </div>
                ${actScope.manifest_sha256 ? `<span class="badge st-verified mono">SHA-256: ${esc(String(actScope.manifest_sha256).slice(0, 14))}</span>` : `<span class="badge st-muted">No Active Run Manifest</span>`}
              </div>
              <div class="two-col-grid" style="margin-bottom:12px;">
                <div class="card">
                  <div class="card-title" style="margin-bottom:6px;">Current Authorized Subdomains</div>
                  <div class="mono" style="font-size:12px;color:var(--text-secondary);word-break:break-all;">${esc((actScope.authorized_subdomains || (actScope.manifest && actScope.manifest.authorized_subdomains) || []).map(redactTarget).join(", ") || "Primary target only")}</div>
                </div>
                <div class="card">
                  <div class="card-title" style="margin-bottom:6px;">Excluded Assets (Highest Precedence)</div>
                  <div class="mono" style="font-size:12px;color:var(--text-secondary);word-break:break-all;">${esc((actScope.excluded_assets || (actScope.manifest && actScope.manifest.excluded_assets) || []).map(redactTarget).join(", ") || "None")}</div>
                </div>
              </div>
              <div class="card">
                <div class="card-title" style="margin-bottom:8px;">Apply Authenticated Scope Update (Run <span class="mono">${esc(actScope.run_id || "active")}</span>)</div>
                <div class="two-col-grid" style="margin-bottom:10px;">
                  <div><div class="pref-desc" style="margin-bottom:4px;">Add Authorized Subdomains (comma separated)</div><input id="mr-add-subs" class="input" style="width:100%;" placeholder="api.target.com, auth.target.com" /></div>
                  <div><div class="pref-desc" style="margin-bottom:4px;">Remove Authorized Subdomains</div><input id="mr-rem-subs" class="input" style="width:100%;" placeholder="old.target.com" /></div>
                  <div><div class="pref-desc" style="margin-bottom:4px;">Add Excluded Assets</div><input id="mr-add-excl" class="input" style="width:100%;" placeholder="payments.target.com" /></div>
                  <div><div class="pref-desc" style="margin-bottom:4px;">Audit Reason (Required)</div><input id="mr-reason" class="input" style="width:100%;" placeholder="Operator scope expansion approved in engagement" /></div>
                </div>
                <label class="pol-row">
                  <input type="checkbox" id="mr-passive-ok" ${actScope.passive_discovery_allowed !== false ? "checked" : ""} />
                  <div><div class="pref-label">Passive Discovery Allowed</div><div class="pref-desc">Controls whether passive subdomain discovery operates inside the active run manifest.</div></div>
                </label>
                <button type="button" class="btn btn-primary btn-sm" id="btn-mr-scope-apply">Update Active Scope Manifest</button>
              </div>
            </div>
          ` : ""}

          ${tab === "inventory" ? (assets.length ? `
            <div class="table-wrap" tabindex="0" style="max-height:540px;overflow-y:auto;">
              <table class="data-table">
                <thead><tr><th>Asset Value</th><th>Scope Classification</th><th>Authorization</th><th>Source Provenance</th></tr></thead>
                <tbody>
                  ${assets.slice(0, 60).map((a) => `
                    <tr>
                      <td class="mono">${esc(redactTarget(a.asset_value))}</td>
                      <td>${statusBadge(a.scope_classification || "observed")}</td>
                      <td>${statusBadge(safePolicyVal(a.authorization_status, "in_scope"))}</td>
                      <td>${esc(a.source_provenance || "discovery")}</td>
                    </tr>
                  `).join("")}
                </tbody>
              </table>
            </div>
          ` : `<div class="state-box"><p>No additional discovered assets in the coverage assurance ledger.</p></div>`) : ""}

          ${tab === "queue" ? (queue.length ? `
            <div class="table-wrap">
              <table class="data-table">
                <thead><tr><th>Asset</th><th>Classification</th><th>Reason</th><th>Discovered</th></tr></thead>
                <tbody>
                  ${queue.map((q) => `
                    <tr>
                      <td class="mono">${esc(redactTarget(q.asset_value || q.asset || "—"))}</td>
                      <td>${statusBadge(q.scope_classification || "pending_review")}</td>
                      <td style="color:var(--text-secondary);">${esc(q.reason || q.ownership_status || "Requires operator confirmation")}</td>
                      <td class="mono" style="color:var(--text-muted);">${esc(fmtTime(q.discovered_at))}</td>
                    </tr>
                  `).join("")}
                </tbody>
              </table>
            </div>
          ` : `<div class="state-box"><h4>Operator Review Queue Clear</h4><p>No out-of-scope or ownership-uncertain assets require manual review in this project.</p></div>`) : ""}
        </div>
      </div>
    `;

    if ($("btn-assets-refresh")) $("btn-assets-refresh").onclick = () => { invalidateCache(); renderPage({ silent: true, force: true }); };
    container.querySelectorAll("[data-asset-tab]").forEach((b) => {
      b.onclick = () => { state.assetsTab = b.getAttribute("data-asset-tab"); renderAssetsPage(); };
    });
    if ($("sub-f-scope")) $("sub-f-scope").onchange = (e) => { state.assetsSubFilter.scope = e.target.value; renderAssetsPage(); };
    if ($("sub-f-live")) $("sub-f-live").onchange = (e) => { state.assetsSubFilter.live = e.target.value; renderAssetsPage(); };
    if ($("sub-q")) $("sub-q").oninput = (e) => { state.assetsSubFilter.q = e.target.value; _rerenderPreservingFocus(renderAssetsPage); };
    if ($("btn-save-sub-scope")) {
      $("btn-save-sub-scope").onclick = async () => {
        try {
          const r = await apiPost(`/api/subdomain-scope?project_id=${encodeURIComponent(state.projectId)}`, {
            allow_all_subdomains: Boolean($("sub-allow-all") && $("sub-allow-all").checked),
            included_subdomains: ($("sub-inc-list") && $("sub-inc-list").value) || "",
            excluded_subdomains: ($("sub-exc-list") && $("sub-exc-list").value) || "",
            project_id: state.projectId,
          });
          toast(r.note || "Subdomain scope policy saved");
          renderAssetsPage();
        } catch (e) { toast(`Scope save failed: ${e.message}`); }
      };
    }
    container.querySelectorAll("[data-sub-scope-act]").forEach((btn) => {
      btn.onclick = async () => {
        const act = btn.getAttribute("data-sub-scope-act");
        const host = btn.getAttribute("data-sub-host");
        const body = act === "include" ? { include_host: host, project_id: state.projectId } : { exclude_host: host, project_id: state.projectId };
        try {
          await apiPost(`/api/subdomain-scope?project_id=${encodeURIComponent(state.projectId)}`, body);
          toast(`${act === "include" ? "Included" : "Excluded"} ${host}`);
          renderAssetsPage();
        } catch (e) { toast(`Scope update failed: ${e.message}`); }
      };
    });
    container.querySelectorAll("[data-sub-findings]").forEach((btn) => {
      btn.onclick = () => {
        state.findingsFilter.sub = btn.getAttribute("data-sub-findings");
        navigate("findings");
      };
    });
    if ($("btn-mr-scope-apply")) {
      $("btn-mr-scope-apply").onclick = async () => {
        const splitCsv = (id) => String($(id) ? $(id).value : "").split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean);
        try {
          const r = await apiPost(`/api/scope/update?project_id=${encodeURIComponent(state.projectId)}`, {
            project_id: state.projectId,
            run_id: actScope.run_id || "",
            reason: ($("mr-reason") && $("mr-reason").value.trim()) || "Operator scope update via Enterprise UI",
            add_subdomains: splitCsv("mr-add-subs"),
            remove_subdomains: splitCsv("mr-rem-subs"),
            add_excluded_assets: splitCsv("mr-add-excl"),
            passive_discovery_allowed: Boolean($("mr-passive-ok") && $("mr-passive-ok").checked),
          });
          toast(`Scope updated cleanly (v${r.scope_version || ""})`);
          renderAssetsPage();
        } catch (e) { toast(`Mid-run scope update blocked: ${e.message}`); }
      };
    }
  }

  // ------------------------- PAGE 7: AG-12 VERIFICATION -------------------------
  async function renderAg12Page(myToken) {
    const container = $("page-container");
    container.classList.remove("flush");
    const [fa, diag, bf] = await Promise.all([
      apiGet(`/api/finding-accuracy?project_id=${encodeURIComponent(state.projectId)}&findings_limit=0`).catch(_nonAbort(() => ({}))),
      apiGet(`/api/verification-diagnostics?project_id=${encodeURIComponent(state.projectId)}`).catch(_nonAbort(() => ({}))),
      apiGet(`/api/brain/findings?project_id=${encodeURIComponent(state.projectId)}`).catch(_nonAbort(() => ({ findings: [] }))),
    ]);
    if (myToken !== undefined && myToken !== state.renderToken) return;
    const unverifiedQueue = (bf.findings || []).filter((f) => {
      const vs = String(f.verification_lifecycle_state || f.verification_state || "").toLowerCase();
      return !f.independent_verified && vs !== "independently_rejected" && String(f.classification || "").toLowerCase() !== "false positive";
    });
    const stCounts = fa.state_counts || {};
    const revComp = fa.review_completeness_summary || {};
    const prov = fa.verification_provenance_audit || {};
    const sessRev = fa.session_review_status || {};
    const records = fa.verification_records || [];
    const checklist = fa.manual_reviewer_checklist || [];
    const unvReasons = fa.unverified_reasons_summary || {};

    const totalUniq = Number(fa.total_unique_findings ?? fa.total_findings ?? 0);
    const verCnt = Number(fa.findings_independently_verified ?? fa.independently_accepted_findings ?? stCounts.CONFIRMED ?? 0);
    const rejCnt = Number(fa.independently_rejected_findings ?? fa.rejected_findings ?? stCounts.REJECTED ?? 0);
    const incCnt = Number(fa.inconclusive_findings ?? stCounts.INCONCLUSIVE ?? 0);
    const unvCnt = Number(fa.findings_not_verified ?? stCounts.NOT_VERIFIED ?? 0);
    const reviewedCnt = Number(revComp.findings_with_independent_review ?? (verCnt + rejCnt));
    const revPct = totalUniq ? ((100 * reviewedCnt) / totalUniq).toFixed(1) : "0.0";

    const pVer = totalUniq ? (100 * verCnt / totalUniq).toFixed(1) : 0;
    const pRej = totalUniq ? (100 * rejCnt / totalUniq).toFixed(1) : 0;
    const pInc = totalUniq ? (100 * incCnt / totalUniq).toFixed(1) : 0;
    const pUnv = Math.max(0, 100 - Number(pVer) - Number(pRej) - Number(pInc)).toFixed(1);

    container.innerHTML = `
      <div class="page-header">
        <div>
          <h1 class="page-title">AG-12 Independent Verification</h1>
          <p class="page-subtitle">Proposer ≠ Verifier enforcement · SHA-256 content-sealed evidence · Internal verification is strictly distinct from external bug bounty acceptance</p>
        </div>
        <div class="page-actions" style="display:flex;gap:8px;align-items:center;">
          ${unverifiedQueue.length ? `<button type="button" class="btn btn-sm btn-primary" id="btn-ag12-verify-all">${_ic("zap", 13)} Test All Unverified (${unverifiedQueue.length})</button>` : ""}
          ${statusBadge(sessRev.independent_review_status || (verCnt > 0 ? "verified" : "pending"))}
        </div>
      </div>

      <div class="kpi-row-5" style="margin-bottom:16px;">
        <div class="kpi-card"><div class="kpi-label">Independently Verified</div><div class="kpi-value">${fmtNum(verCnt)}</div><div class="kpi-delta pos">Confirmed by AG-12 verifier</div></div>
        <div class="kpi-card"><div class="kpi-label">Review Coverage</div><div class="kpi-value">${revPct}%</div><div class="kpi-delta">${fmtNum(reviewedCnt)}/${fmtNum(totalUniq)} independently reviewed</div></div>
        <div class="kpi-card"><div class="kpi-label">False Positives Rejected</div><div class="kpi-value">${fmtNum(rejCnt)}</div><div class="kpi-delta">FP rate: ${fa.false_positive_rate != null ? (Number(fa.false_positive_rate) * 100).toFixed(1) + "%" : "N/A"}</div></div>
        <div class="kpi-card"><div class="kpi-label">Unverified / Inconclusive</div><div class="kpi-value">${fmtNum(unvCnt + incCnt)}</div><div class="kpi-delta warn">${fmtNum(unvCnt)} not verified · ${fmtNum(incCnt)} inconclusive</div></div>
        <div class="kpi-card"><div class="kpi-label">Verification Records</div><div class="kpi-value">${fmtNum(records.length)}</div><div class="kpi-delta">Evidence completeness: ${fa.evidence_completeness_rate != null ? (Number(fa.evidence_completeness_rate) * 100).toFixed(0) + "%" : "—"}</div></div>
      </div>

      <!-- LIFECYCLE DISTRIBUTION BAR -->
      ${renderVerificationLifecycleSummaryCard(fa.verification_states_8_counts || bf.verification_states_8_counts, revComp, sessRev, fa.data_freshness || bf.data_freshness, unvReasons)}
      <div class="card" style="margin-bottom:16px;">
        <div class="card-header">
          <div>
            <h2 class="card-title">Verification Lifecycle Breakdown (${fmtNum(totalUniq)} Unique Findings)</h2>
            <p class="card-subtitle">Every finding requires an independent verifier record before entering Confirmed state</p>
          </div>
          <span class="badge st-info">Seal Mechanism: ${esc(prov.seal_mechanism || "SHA-256 Content Digest")}</span>
        </div>
        <div class="ag12-meter-bar" style="margin-bottom:10px;">
          <div style="width:${pVer}%;background:var(--status-success);" title="Verified: ${verCnt}"></div>
          <div style="width:${pRej}%;background:var(--sev-info);" title="Rejected FP: ${rejCnt}"></div>
          <div style="width:${pInc}%;background:var(--status-warning);" title="Inconclusive: ${incCnt}"></div>
          <div style="width:${pUnv}%;background:var(--border-strong);" title="Not Verified: ${unvCnt}"></div>
        </div>
        <div style="display:flex;gap:18px;flex-wrap:wrap;font-size:12px;color:var(--text-secondary);">
          <span class="legend-item"><span class="legend-dot" style="background:var(--status-success);"></span>Confirmed (${verCnt})</span>
          <span class="legend-item"><span class="legend-dot" style="background:var(--sev-info);"></span>Rejected FP (${rejCnt})</span>
          <span class="legend-item"><span class="legend-dot" style="background:var(--status-warning);"></span>Inconclusive (${incCnt})</span>
          <span class="legend-item"><span class="legend-dot" style="background:var(--border-strong);"></span>Not Verified (${unvCnt})</span>
          ${fa.integrity_rejected_records ? `<span class="legend-item"><span class="legend-dot" style="background:var(--status-error);"></span>Integrity Rejected (${fa.integrity_rejected_records})</span>` : ""}
        </div>
      </div>

      <!-- UNVERIFIED & INCONCLUSIVE QUEUE -->
      <div class="card" style="margin-bottom:16px;">
        <div class="card-header">
          <div>
            <h2 class="card-title">Unverified &amp; Inconclusive Findings Queue (${unverifiedQueue.length})</h2>
            <p class="card-subtitle">Candidates &amp; inconclusive observations pending multi-vector verification — click Test to exercise every non-destructive check</p>
          </div>
        </div>
        ${unverifiedQueue.length ? `
          <div class="table-wrap" style="max-height:360px;overflow-y:auto;">
            <table class="data-table">
              <thead><tr><th>Finding ID</th><th>Title</th><th>Endpoint</th><th>Status</th><th>Reason / Checks</th><th>Action</th></tr></thead>
              <tbody>
                ${unverifiedQueue.map((u) => {
                  const attCnt = (u.attempted_possibilities || []).length;
                  const planCnt = (u.verification_plan && u.verification_plan.possibility_count) || 0;
                  return `
                  <tr>
                    <td class="cell-id">${esc(u.finding_id)}</td>
                    <td style="font-weight:500;">${esc(u.title)}</td>
                    <td class="cell-asset">${esc(redactTarget(u.endpoint))}</td>
                    <td>${statusBadge(u.verification_lifecycle_state || u.verification_state || "not_verified")}</td>
                    <td class="mono" style="font-size:11px;color:var(--text-secondary);">${esc((u.unverified_reason_code || "pending").replace(/_/g, " "))}${attCnt ? ` · ${attCnt} tried` : (planCnt ? ` · ${planCnt} vectors ready` : "")}</td>
                    <td><button type="button" class="btn btn-sm" data-ag12-verify-fid="${esc(u.finding_id)}">${_ic("zap", 12)} Test All Vectors</button></td>
                  </tr>`;
                }).join("")}
              </tbody>
            </table>
          </div>
        ` : `<div class="state-box"><h4>Zero Unverified Backlog</h4><p>All candidates in this project have independent confirmation, rejection, or explicit diagnostic resolution.</p></div>`}
      </div>

      <!-- VERIFICATION RECORDS TABLE -->
      <div class="card" style="margin-bottom:16px;">
        <div class="card-header">
          <h2 class="card-title">Independent Verification Records (${records.length})</h2>
          <span class="muted" style="font-size:12px;">Click any record to inspect Proposer vs. Verifier evidence</span>
        </div>
        ${records.length ? `
          <div class="table-wrap" style="max-height:420px;overflow-y:auto;">
            <table class="data-table">
              <thead><tr><th>Record ID</th><th>Target Finding</th><th>Proposer</th><th>Independent Verifier</th><th>Reproduced</th><th>Verdict</th><th>Seal SHA-256</th><th>Timestamp</th></tr></thead>
              <tbody>
                ${records.map((r, idx) => `
                  <tr class="clickable" data-ag12-rec="${idx}">
                    <td class="cell-id">${esc(r.verification_id || "—")}</td>
                    <td class="cell-id">${esc(r.target_id || "—")}</td>
                    <td class="cell-owner">${esc(cleanOwner(r.original_agent))}</td>
                    <td class="cell-owner" style="font-weight:500;color:var(--text-primary);">${esc(cleanOwner(r.verifier_agent || r.verifier_specialist_id))}</td>
                    <td>${r.reproduced ? `<span class="badge st-verified">Yes</span>` : `<span class="badge st-muted">No</span>`}</td>
                    <td>${statusBadge(r.resulting_state || r.verdict || (r.independent_verified ? "confirmed" : "rejected"))}</td>
                    <td class="mono" style="font-size:11px;color:var(--text-muted);">${esc((r.seal_sha256 || "—").slice(0, 14))}</td>
                    <td class="mono" style="color:var(--text-muted);white-space:nowrap;">${esc(fmtTime(r.created_at))}</td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>
        ` : `<div class="state-box"><h4>No AG-12 Verification Records in Current Project</h4><p>Independent verification records appear once AG-12 reviews candidate findings.</p></div>`}
      </div>

      <div class="two-col-grid" style="margin-bottom:16px;">
        <div class="card">
          <div class="card-header"><h2 class="card-title">Unverified Reasons Breakdown</h2></div>
          ${Object.keys(unvReasons).length ? `
            <div class="sys-health-list">
              ${Object.entries(unvReasons).map(([code, cnt]) => `
                <div class="sys-health-row">
                  <span class="mono" style="font-size:12px;">${esc(code.replace(/_/g, " "))}</span>
                  <span class="badge st-pending">${fmtNum(typeof cnt === "object" ? (cnt.count ?? 0) : cnt)}</span>
                </div>
              `).join("")}
            </div>
          ` : `<div class="state-box"><p>No unverified finding bottlenecks recorded.</p></div>`}
        </div>

        <div class="card">
          <div class="card-header"><h2 class="card-title">Manual Reviewer Quality Checklist (${checklist.length})</h2></div>
          ${checklist.length ? `
            <div class="ag12-checklist">
              ${checklist.map((item) => `
                <div class="ag12-check-item">
                  <span style="color:var(--accent-secondary);font-weight:700;">✓</span>
                  <span>${esc(typeof item === "string" ? item : (item.check || item.description || item.title || JSON.stringify(item)))}</span>
                </div>
              `).join("")}
            </div>
          ` : `<div class="state-box"><p>Standard AG-12 verification policy active.</p></div>`}
        </div>
      </div>

      <details class="card dev-only" style="cursor:pointer;">
        <summary style="font-size:12.5px;font-weight:600;color:var(--text-secondary);">Developer Raw Verification Diagnostics JSON</summary>
        <pre class="mono" style="margin:12px 0 0;padding:12px;background:var(--surface-input);border:1px solid var(--border-subtle);border-radius:var(--radius-sm);overflow:auto;max-height:360px;font-size:11.5px;color:var(--text-secondary);">${esc(JSON.stringify({ provenance_audit: prov, session_review_status: sessRev, diagnostics: diag }, null, 2))}</pre>
      </details>
    `;

    if ($("btn-ag12-verify-all")) {
      $("btn-ag12-verify-all").onclick = () => runExhaustiveVerification(null, $("btn-ag12-verify-all"));
    }
    container.querySelectorAll("[data-ag12-verify-fid]").forEach((b) => {
      b.onclick = (ev) => {
        ev.stopPropagation();
        runExhaustiveVerification([b.getAttribute("data-ag12-verify-fid")], b);
      };
    });
    container.querySelectorAll("[data-ag12-rec]").forEach((tr) => {
      tr.onclick = () => {
        const r = records[Number(tr.getAttribute("data-ag12-rec"))];
        openDrawer(`AG-12 Record — ${r.verification_id || r.target_id}`, `
          <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px;">
            ${statusBadge(r.resulting_state || r.verdict)}
            ${r.reproduced ? `<span class="badge st-verified">Independently Reproduced</span>` : `<span class="badge st-muted">Not Reproduced</span>`}
            ${r.preconditions_met ? `<span class="badge st-info">Preconditions Met</span>` : ""}
          </div>
          <div class="card" style="margin-bottom:12px;">
            <div class="card-title" style="margin-bottom:8px;">Proposer vs. Verifier Separation</div>
            <div style="display:grid;grid-template-columns:130px 1fr;gap:6px;font-size:12.5px;">
              <span class="muted">Target Finding</span><span class="mono">${esc(r.target_id)}</span>
              <span class="muted">Original Proposer</span><span>${esc(r.original_agent || "—")}</span>
              <span class="muted">Verifier Agent</span><span>${esc(r.verifier_agent || r.verifier_specialist_id || "—")}</span>
              <span class="muted">State Transition</span><span class="mono">${esc(r.previous_state || "—")} → ${esc(r.resulting_state || "—")}</span>
              <span class="muted">SHA-256 Digest</span><span class="mono" style="font-size:11px;word-break:break-all;">${esc(r.seal_sha256 || "—")}</span>
            </div>
          </div>
          ${r.expected_secure_behavior ? `<div class="card" style="margin-bottom:12px;"><div class="card-title" style="margin-bottom:4px;">Expected Secure Behavior</div><p style="margin:0;color:var(--text-secondary);">${esc(r.expected_secure_behavior)}</p></div>` : ""}
          ${r.observed_behavior ? `<div class="card" style="margin-bottom:12px;"><div class="card-title" style="margin-bottom:4px;">Observed Behavior</div><p style="margin:0;color:var(--text-secondary);">${esc(r.observed_behavior)}</p></div>` : ""}
          ${r.false_positive_reason ? `<div class="card" style="margin-bottom:12px;"><div class="card-title" style="margin-bottom:4px;">False Positive Rejection Reason</div><p style="margin:0;color:var(--text-secondary);">${esc(r.false_positive_reason)}</p></div>` : ""}
          ${r.notes ? `<div class="card"><div class="card-title" style="margin-bottom:4px;">Verifier Notes</div><p style="margin:0;color:var(--text-secondary);white-space:pre-wrap;">${esc(r.notes)}</p></div>` : ""}
        `);
      };
    });
  }

  // ------------------------- PAGE 8: EVIDENCE ASSURANCE CENTER (PHASE 6.7) -------------------------
  async function renderEvidencePage(myToken) {
    const container = $("page-container");
    container.classList.remove("flush");
    if (!window.StrixEvidenceAssurance) {
      await _ensureLazyScript("/enterprise-ui/evidence-assurance.js?v=7.0.0").catch(() => {});
      if (myToken !== undefined && myToken !== state.renderToken) return;
    }
    if (window.StrixEvidenceAssurance && typeof window.StrixEvidenceAssurance.render === "function") {
      try {
        await window.StrixEvidenceAssurance.render(container, {
          projectId: state.projectId,
          renderToken: myToken,
          state,
          apiGet,
          apiPost,
          redactTarget,
          openDrawer,
          navigate,
        });
        return;
      } catch (err) {
        if (_isAbortErr(err) || (myToken !== undefined && myToken !== state.renderToken) || state.route !== "evidence") return;
        console.warn("[STRIX] Evidence Assurance Center fallback to legacy explorer:", err);
      }
    }
    if ((myToken !== undefined && myToken !== state.renderToken) || state.route !== "evidence") return;
    const data = await apiGet(`/api/ui/evidence?project_id=${encodeURIComponent(state.projectId)}`);
    if ((myToken !== undefined && myToken !== state.renderToken) || state.route !== "evidence") return;
    const items = data.items || [];
    container.innerHTML = `
      <div class="page-header">
        <div>
          <h1 class="page-title">Evidence Explorer</h1>
          <p class="page-subtitle">Redacted evidence artifacts and SHA-256 provenance records for project <span class="mono">${esc(redactTarget(data.project_id || "active"))}</span></p>
        </div>
      </div>
      <div class="card">
        ${items.length ? `
          <div class="table-wrap">
            <table class="data-table">
              <thead><tr><th>Evidence ID</th><th>Type</th><th>Title / Path</th><th>Hash / Size</th><th>Source</th><th>Collected</th></tr></thead>
              <tbody>
                ${items.map((it, i) => `
                  <tr class="clickable" data-ev-idx="${i}">
                    <td class="mono">${esc(it.id)}</td>
                    <td><span class="badge">${esc(it.type)}</span></td>
                    <td>${esc(it.title)}</td>
                    <td class="mono">${esc(it.hash)}</td>
                    <td>${esc(it.source)}</td>
                    <td class="mono" style="color:var(--text-muted);">${esc(fmtTime(it.created_at))}</td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>
        ` : `<div class="state-box"><h4>No Evidence Artifacts Found</h4><p>Redacted request/response proofs and sealed verification records will populate here.</p></div>`}
      </div>
    `;
    container.querySelectorAll("[data-ev-idx]").forEach((tr) => {
      tr.onclick = () => {
        const it = items[Number(tr.getAttribute("data-ev-idx"))];
        openDrawer(`Evidence — ${it.id}`, `<p class="muted">Hash / Size: <code class="mono">${esc(it.hash)}</code> · Source: ${esc(it.source)}</p><pre class="mono" style="padding:12px;background:var(--surface-input);border:1px solid var(--border-default);border-radius:6px;white-space:pre-wrap;font-size:12px;">${esc(it.preview || "(empty)")}</pre>`);
      };
    });
  }

  // ------------------------- PAGE 9: AGENTS & TASKS -------------------------
  async function renderAgentsPage(myToken) {
    const container = $("page-container");
    container.classList.remove("flush");
    const [ag, tk, hier] = await Promise.all([
      apiGet(`/api/brain/agents?project_id=${encodeURIComponent(state.projectId)}`),
      apiGet(`/api/brain/tasks?project_id=${encodeURIComponent(state.projectId)}`),
      apiGet(`/api/agent-hierarchy?project_id=${encodeURIComponent(state.projectId)}`).catch(_nonAbort(() => ({ hierarchy_nodes: [], team_leads: [], limits: {} }))),
    ]);
    if (myToken !== undefined && myToken !== state.renderToken) return;
    const agents = ag.agents || [];
    const liveSess = ag.live_session_agents || [];
    const comms = ag.communications || [];
    const handoffs = ag.subagent_handoffs || [];
    const tasks = tk.tasks || [];
    const hierNodes = hier.hierarchy_nodes || hier.nodes || [];
    const teamLeads = hier.team_leads || hier.methodology_teams || [];
    const hLim = hier.limits || hier.config || {};
    const running = ag.live_running_count || 0;
    const spawned = ag.spawned_in_run || 0;
    const total = ag.total_roles || agents.length || 62;
    const failed = agents.filter((a) => ["failed", "error"].includes(String(a.state || a.status || "").toLowerCase())).length;
    const tab = state.agentsTab || "specialists";
    const aq = (state.agentsFilter.q || "").toLowerCase();

    const filteredAgents = agents.filter((a) => !aq || `${a.specialist_id || ""} ${a.agent_name || ""} ${a.specialty || ""} ${a.role_type || ""} ${a.state || ""}`.toLowerCase().includes(aq));
    const filteredTasks = tasks.filter((t) => !aq || `${t.task_id || ""} ${t.title || ""} ${t.agent_name || ""} ${t.kind || ""} ${t.status || ""}`.toLowerCase().includes(aq));

    container.innerHTML = `
      <div class="page-header">
        <div>
          <h1 class="page-title">Agents &amp; Tasks</h1>
          <p class="page-subtitle">Authoritative 62-specialist hierarchy — separating registered definitions from genuinely running or executed agents</p>
        </div>
        <div class="page-actions">
          <button type="button" class="btn" id="btn-ag-refresh">${_ic("refresh", 13)} Refresh Agents &amp; Hierarchy</button>
        </div>
      </div>

      <div class="kpi-row-5" style="margin-bottom:16px;">
        <div class="kpi-card"><div class="kpi-label">Registered Specialists</div><div class="kpi-value">${fmtNum(total)}</div><div class="kpi-delta">16 Team Leads · 46 Subagents</div></div>
        <div class="kpi-card"><div class="kpi-label">Running / Session</div><div class="kpi-value">${fmtNum(running || liveSess.length)}</div><div class="kpi-delta pos">${running ? "Live active processes" : `${liveSess.length} session agents`}</div></div>
        <div class="kpi-card"><div class="kpi-label">Executed in Run</div><div class="kpi-value">${fmtNum(spawned)}</div><div class="kpi-delta">Distinct specialists invoked</div></div>
        <div class="kpi-card"><div class="kpi-label">Tracked Tasks</div><div class="kpi-value">${fmtNum(tasks.length)}</div><div class="kpi-delta">${fmtNum(comms.length)} msgs · ${fmtNum(handoffs.length)} handoffs</div></div>
        <div class="kpi-card"><div class="kpi-label">Failed / Blocked</div><div class="kpi-value">${fmtNum(failed)}</div><div class="kpi-delta">Idle standby: ${fmtNum(Math.max(0, total - Math.max(running, spawned) - failed))}</div></div>
      </div>

      <div class="card" id="hierarchy-panel">
        <div class="tabs-bar" role="tablist">
          <button type="button" class="tab-btn ${tab === "specialists" ? "active" : ""}" data-ag-tab="specialists">Specialist Registry (${agents.length})</button>
          <button type="button" class="tab-btn ${tab === "hierarchy" ? "active" : ""}" data-ag-tab="hierarchy">3-Level Hierarchy &amp; Limits (${hierNodes.length})</button>
          <button type="button" class="tab-btn ${tab === "session" ? "active" : ""}" data-ag-tab="session">Session Agents (${liveSess.length})</button>
          <button type="button" class="tab-btn ${tab === "tasks" ? "active" : ""}" data-ag-tab="tasks">Task Execution Queue (${tasks.length})</button>
          <button type="button" class="tab-btn ${tab === "comms" ? "active" : ""}" data-ag-tab="comms">Agent Messages (${comms.length})</button>
          <button type="button" class="tab-btn ${tab === "handoffs" ? "active" : ""}" data-ag-tab="handoffs">Subagent Handoffs (${handoffs.length})</button>
        </div>

        ${(tab === "specialists" || tab === "tasks") ? `
          <div class="filter-bar">
            <input id="ag-search" class="input" style="flex:1;min-width:220px;" placeholder="Filter by specialist ID, name, domain, task or state..." value="${esc(state.agentsFilter.q)}" />
          </div>
        ` : ""}

        <div class="tab-panel-smooth">
          ${tab === "hierarchy" ? `
            <div class="card" style="background:var(--surface-secondary);margin-bottom:14px;">
              <div class="card-header">
                <div><h3 class="card-title">Bounded Hierarchy, Concurrency &amp; Budget Limits</h3><p class="card-subtitle">Saved directly to ~/strix-ctf/strix_config.json [agent_hierarchy] and enforced by HierarchicalAgentManager</p></div>
                <button type="button" class="btn btn-primary btn-sm" id="btn-save-ah-cfg">Save Hierarchy Limits</button>
              </div>
              <div class="control-bar" style="margin-bottom:0;">
                <label class="pref-desc">Max Depth <input id="ah-lim-depth" type="number" class="input" min="1" max="3" style="width:68px;" value="${esc(hLim.max_hierarchy_depth ?? 3)}" /></label>
                <label class="pref-desc">Max Agents <input id="ah-lim-conc" type="number" class="input" min="1" max="16" style="width:68px;" value="${esc(hLim.max_concurrent_agents ?? 6)}" /></label>
                <label class="pref-desc">Subs/Parent <input id="ah-lim-subp" type="number" class="input" min="1" max="6" style="width:68px;" value="${esc(hLim.max_concurrent_subagents_per_parent ?? 3)}" /></label>
                <label class="pref-desc">Agent Budget <input id="ah-lim-abud" type="number" class="input" min="2" max="100" style="width:74px;" value="${esc(hLim.max_total_agent_budget ?? 24)}" /></label>
                <label class="pref-desc">Task Budget <input id="ah-lim-tbud" type="number" class="input" min="10" max="1000" style="width:76px;" value="${esc(hLim.max_total_task_budget ?? 180)}" /></label>
                <label class="pref-desc">Inv Rounds <input id="ah-lim-rnd" type="number" min="1" max="8" class="input" style="width:68px;" value="${esc(hLim.max_investigation_rounds ?? 3)}" /></label>
                <label class="pref-desc">Req Budget <input id="ah-lim-req" type="number" min="10" max="2000" class="input" style="width:80px;" value="${esc(hLim.per_target_request_budget ?? 200)}" /></label>
                <label class="pref-desc">Time(s) <input id="ah-lim-sec" type="number" min="15" max="3600" class="input" style="width:78px;" value="${esc(hLim.per_target_time_budget_sec ?? 300)}" /></label>
              </div>
            </div>

            <div class="two-col-grid">
              <div class="card">
                <div class="card-header"><h3 class="card-title">Observed Parent-Child Agent Hierarchy</h3><span class="muted" style="font-size:11.5px;">Click node to inspect</span></div>
                ${hierNodes.length ? `
                  <div class="table-wrap" style="max-height:420px;overflow-y:auto;">
                    <table class="data-table">
                      <thead><tr><th>Node</th><th>Level / Parent</th><th>Status</th><th>Tools / Finds</th></tr></thead>
                      <tbody>
                        ${hierNodes.map((n) => `
                          <tr class="clickable" data-ah-inspect="${esc(n.agent_id || n.specialist_id || n.id || "")}">
                            <td class="mono" style="font-weight:600;">${esc(n.agent_name || n.agent_id || "—")}</td>
                            <td class="mono" style="font-size:11.5px;color:var(--text-muted);">L${esc(n.depth ?? n.level ?? 1)} · ${esc(n.parent_agent_id || "Root")}</td>
                            <td>${statusBadge(n.status || "idle")}</td>
                            <td class="mono" style="font-size:11.5px;">${fmtNum((n.tools_executed || n.tools || []).length)}t / ${fmtNum(n.findings_count || 0)}f</td>
                          </tr>
                        `).join("")}
                      </tbody>
                    </table>
                  </div>
                ` : `<div class="state-box"><p>No hierarchy execution nodes recorded yet for this project.</p></div>`}
              </div>
              <div class="card">
                <div class="card-header"><h3 class="card-title">228-Methodology Team Lead Routing</h3></div>
                ${teamLeads.length ? `
                  <div class="table-wrap" style="max-height:420px;overflow-y:auto;">
                    <table class="data-table">
                      <thead><tr><th>Team Lead</th><th>Domain</th><th>Subagents</th><th>Methodologies</th></tr></thead>
                      <tbody>
                        ${teamLeads.map((t) => `
                          <tr class="clickable" data-ah-inspect="${esc(t.specialist_id || t.agent_id || "")}">
                            <td class="mono" style="font-weight:600;">${esc(t.specialist_id || t.agent_id)} · ${esc(t.agent_name || t.name || "—")}</td>
                            <td style="color:var(--text-secondary);">${esc(t.domain_key || t.specialty || "—")}</td>
                            <td class="num mono">${fmtNum((t.subagents || []).length)}</td>
                            <td class="num mono">${fmtNum(t.executable_count ?? t.methodology_count ?? (t.methodologies || []).length)}</td>
                          </tr>
                        `).join("")}
                      </tbody>
                    </table>
                  </div>
                ` : `<div class="state-box"><p>Team lead routing follows specialist registry assignments.</p></div>`}
              </div>
            </div>
          ` : ""}

          ${tab === "specialists" ? `
            <div class="table-wrap" tabindex="0" style="max-height:540px;overflow-y:auto;">
              <table class="data-table">
                <thead><tr><th>Specialist ID</th><th>Name</th><th>Role</th><th>Specialty / Domain</th><th>State</th><th class="num">Methodologies</th><th class="num">Tools Used</th></tr></thead>
                <tbody>
                  ${filteredAgents.map((a) => `
                    <tr>
                      <td class="cell-id">${esc(a.specialist_id || a.agent_id || a.id || "—")}</td>
                      <td style="font-weight:500;">${esc(a.agent_name || a.name || "—")}</td>
                      <td><span class="badge">${esc(a.role_type || "specialist")}</span></td>
                      <td style="color:var(--text-secondary);">${esc(a.specialty || a.domain_key || "—")}</td>
                      <td>${statusBadge(a.state || a.status || "registered")}</td>
                      <td class="num mono">${fmtNum((a.executed_methodologies || []).length)}</td>
                      <td class="num mono">${fmtNum((a.tools_used || []).length)}</td>
                    </tr>
                  `).join("")}
                </tbody>
              </table>
            </div>
          ` : ""}

          ${tab === "session" ? (liveSess.length ? `
            <div class="table-wrap" tabindex="0" style="max-height:540px;overflow-y:auto;">
              <table class="data-table">
                <thead><tr><th>Agent Name</th><th>Parent</th><th>Status</th><th class="num">Tool Calls</th><th>Assigned Task</th></tr></thead>
                <tbody>
                  ${liveSess.map((s) => `
                    <tr>
                      <td class="mono" style="font-weight:600;">${esc(s.name || s.id || "—")}</td>
                      <td class="mono" style="color:var(--text-muted);">${esc(s.parent_name || "Root")}</td>
                      <td>${statusBadge(s.status || "completed")}</td>
                      <td class="num mono">${fmtNum(s.tool_calls_count || 0)}</td>
                      <td style="color:var(--text-secondary);max-width:420px;">${esc(String(s.task || "—").slice(0, 160))}</td>
                    </tr>
                  `).join("")}
                </tbody>
              </table>
            </div>
          ` : `<div class="state-box"><p>No spawned session agent records in the selected project.</p></div>`) : ""}

          ${tab === "tasks" ? (filteredTasks.length ? `
            <div class="table-wrap" tabindex="0" style="max-height:540px;overflow-y:auto;">
              <table class="data-table">
                <thead><tr><th>Task ID</th><th>Type</th><th>Title</th><th>Assigned Agent</th><th>Parent</th><th>Status</th></tr></thead>
                <tbody>
                  ${filteredTasks.slice(0, 100).map((t) => `
                    <tr>
                      <td class="cell-id">${esc(t.task_id || "—")}</td>
                      <td><span class="badge">${esc(t.kind || t.task_type || "task")}</span></td>
                      <td style="font-weight:500;">${esc(t.title || t.description || t.task_id)}</td>
                      <td class="cell-owner">${esc(cleanOwner(t.agent_name || t.assigned_agent || t.to_agent || "—"))}</td>
                      <td class="mono" style="color:var(--text-muted);">${esc(t.parent_name || "—")}</td>
                      <td>${statusBadge(t.status || "queued")}</td>
                    </tr>
                  `).join("")}
                </tbody>
              </table>
            </div>
          ` : `<div class="state-box"><p>No matching tasks recorded in current project.</p></div>`) : ""}

          ${tab === "comms" ? (comms.length ? `
            <div class="table-wrap" tabindex="0" style="max-height:540px;overflow-y:auto;">
              <table class="data-table">
                <thead><tr><th>From Agent</th><th>To Agent</th><th>Channel</th><th>Summary</th><th>Timestamp</th></tr></thead>
                <tbody>
                  ${comms.slice(0, 80).map((c) => `
                    <tr>
                      <td class="mono" style="font-weight:500;">${esc(c.from_agent_name || c.from_agent || "—")}</td>
                      <td class="mono">${esc(c.to_agent_name || c.to_agent || "—")}</td>
                      <td><span class="badge">${esc(c.channel || "bus")}</span></td>
                      <td style="color:var(--text-secondary);">${esc(String(c.summary || c.message || "—").slice(0, 160))}</td>
                      <td class="mono" style="color:var(--text-muted);white-space:nowrap;">${esc(fmtTime(c.timestamp))}</td>
                    </tr>
                  `).join("")}
                </tbody>
              </table>
            </div>
          ` : `<div class="state-box"><p>No inter-agent communications logged for this project.</p></div>`) : ""}

          ${tab === "handoffs" ? (handoffs.length ? `
            <div class="table-wrap" tabindex="0" style="max-height:540px;overflow-y:auto;">
              <table class="data-table">
                <thead><tr><th>Subagent</th><th>Returned To</th><th>Result Summary</th><th>Timestamp</th></tr></thead>
                <tbody>
                  ${handoffs.slice(0, 60).map((h) => `
                    <tr>
                      <td class="mono" style="font-weight:600;">${esc(h.agent_name || "—")}</td>
                      <td class="mono">${esc(h.to_parent_name || "Orchestrator")}</td>
                      <td style="color:var(--text-secondary);">${esc(String(h.result_summary || "—").slice(0, 180))}</td>
                      <td class="mono" style="color:var(--text-muted);white-space:nowrap;">${esc(fmtTime(h.timestamp))}</td>
                    </tr>
                  `).join("")}
                </tbody>
              </table>
            </div>
          ` : `<div class="state-box"><p>No subagent completion handoffs recorded for this project.</p></div>`) : ""}
        </div>
      </div>
    `;

    if ($("btn-ag-refresh")) $("btn-ag-refresh").onclick = () => { invalidateCache(); renderPage({ silent: true, force: true }); };
    container.querySelectorAll("[data-ag-tab]").forEach((b) => {
      b.onclick = () => { state.agentsTab = b.getAttribute("data-ag-tab"); renderAgentsPage(); };
    });
    if ($("ag-search")) {
      $("ag-search").oninput = (e) => { state.agentsFilter.q = e.target.value; _rerenderPreservingFocus(renderAgentsPage); };
    }
    if ($("btn-save-ah-cfg")) {
      $("btn-save-ah-cfg").onclick = async () => {
        try {
          await apiPost("/api/agent-hierarchy/config", {
            max_hierarchy_depth: Number($("ah-lim-depth").value),
            max_concurrent_agents: Number($("ah-lim-conc").value),
            max_concurrent_subagents_per_parent: Number($("ah-lim-subp").value),
            max_total_agent_budget: Number($("ah-lim-abud").value),
            max_total_task_budget: Number($("ah-lim-tbud").value),
            max_investigation_rounds: Number($("ah-lim-rnd").value),
            per_target_request_budget: Number($("ah-lim-req").value),
            per_target_time_budget_sec: Number($("ah-lim-sec").value),
          });
          toast("Agent hierarchy & budget limits saved to STRIX");
          renderAgentsPage();
        } catch (e) { toast(`Save failed: ${e.message}`); }
      };
    }
    container.querySelectorAll("[data-ah-inspect]").forEach((tr) => {
      tr.onclick = async () => {
        const aid = tr.getAttribute("data-ah-inspect");
        if (!aid) return;
        try {
          const det = await apiGet(`/api/agent-hierarchy/${encodeURIComponent(aid)}?project_id=${encodeURIComponent(state.projectId)}`);
          openDrawer(`Agent Detail — ${aid}`, `<pre class="pre-code">${esc(JSON.stringify(det, null, 2))}</pre>`);
        } catch (e) { toast(`Detail unavailable for ${aid}: ${e.message}`); }
      };
    });
  }

  // ------------------------- PAGE 10: DECISIONS & REASONING -------------------------
  async function renderDecisionsPage(myToken) {
    const container = $("page-container");
    container.classList.remove("flush");
    const tab = state.decisionsTab || "decisions";
    const [dec, ch, disc, dynR, invData, p4Obs] = await Promise.all([
      apiGet(`/api/brain/decisions?project_id=${encodeURIComponent(state.projectId)}`, { ttlMs: 30000 }),
      apiGet(`/api/brain/attack-chains?project_id=${encodeURIComponent(state.projectId)}`, { ttlMs: 30000 }).catch(_nonAbort(() => ({ chains: [], total: 0 }))),
      tab === "discovery-intel" ? apiGet(`/api/discovery-intelligence?project_id=${encodeURIComponent(state.projectId)}`, { ttlMs: 30000 }).catch(_nonAbort(() => ({ hypotheses: [], domain_profile: {}, coverage_8state: {} }))) : Promise.resolve({ hypotheses: [], domain_profile: {}, coverage_8state: {} }),
      tab === "reasoning-engine" ? apiGet(`/api/dynamic-reasoning?project_id=${encodeURIComponent(state.projectId)}`, { ttlMs: 30000 }).catch(_nonAbort(() => ({}))) : Promise.resolve({}),
      tab === "deep-inv" ? apiGet(`/api/investigation?project_id=${encodeURIComponent(state.projectId)}`, { ttlMs: 30000 }).catch(_nonAbort(() => ({ metrics: {}, config: {}, chains: [], followup_tasks: [], subdomains: [] }))) : Promise.resolve({ metrics: {}, config: {}, chains: [], followup_tasks: [], subdomains: [] }),
      tab === "reasoning-engine" ? apiGet(`/api/phase4-observability?project_id=${encodeURIComponent(state.projectId)}`, { ttlMs: 30000 }).catch(_nonAbort(() => ({}))) : Promise.resolve({}),
    ]);
    if (myToken !== undefined && myToken !== state.renderToken) return;
    const decisions = dec.decisions || [];
    const hyps = dec.hypotheses || [];
    const negs = dec.negative_knowledge || [];
    const chains = ch.chains || ch.attack_chains || [];
    const oobHyps = disc.hypotheses || disc.out_of_the_box_hypotheses || [];
    const invCfg = invData.config || invData.limits || {};
    const invMetrics = invData.metrics || {};
    const invGaps = invData.followup_tasks || invData.remaining_gaps || [];
    const invSubs = invData.subdomains || invData.subdomain_history || [];

    container.innerHTML = `
      <div class="page-header">
        <div>
          <h1 class="page-title">Decisions &amp; Reasoning</h1>
          <p class="page-subtitle">Structured UnifiedBrain decision summaries, OOB discovery hypotheses, dynamic reasoning telemetry, and deep recursive investigation (private model CoT never exposed)</p>
        </div>
        <div class="page-actions">
          <button type="button" class="btn" id="btn-dec-refresh">${_ic("refresh", 13)} Refresh Intelligence</button>
        </div>
      </div>

      <div class="kpi-row-4" style="margin-bottom:16px;">
        <div class="kpi-card"><div class="kpi-label">Structured Decisions</div><div class="kpi-value">${fmtNum(dec.total || decisions.length)}</div><div class="kpi-delta">Auditable action selections</div></div>
        <div class="kpi-card"><div class="kpi-label">Security Hypotheses</div><div class="kpi-value">${fmtNum(dec.hypotheses_count || hyps.length)}</div><div class="kpi-delta">Tested against trust boundaries</div></div>
        <div class="kpi-card"><div class="kpi-label">Negative Knowledge</div><div class="kpi-value">${fmtNum(dec.negative_knowledge_count || negs.length)}</div><div class="kpi-delta">Disproven paths (prevents loops)</div></div>
        <div class="kpi-card"><div class="kpi-label">Correlated Attack Chains</div><div class="kpi-value">${fmtNum(ch.total || chains.length)}</div><div class="kpi-delta">${fmtNum(ch.candidate_relationships || 0)} candidate · ${fmtNum(ch.independently_established_relationships || 0)} verified</div></div>
      </div>

      <div class="card">
        <div class="tabs-bar" role="tablist">
          <button type="button" class="tab-btn ${tab === "decisions" ? "active" : ""}" data-dec-tab="decisions">Structured Decisions (${dec.total || decisions.length})</button>
          <button type="button" class="tab-btn ${tab === "hypotheses" ? "active" : ""}" data-dec-tab="hypotheses">Hypotheses (${hyps.length})</button>
          <button type="button" class="tab-btn ${tab === "negative" ? "active" : ""}" data-dec-tab="negative">Negative Knowledge (${negs.length})</button>
          <button type="button" class="tab-btn ${tab === "chains" ? "active" : ""}" data-dec-tab="chains">Attack Chains (${ch.total || chains.length})</button>
          <button type="button" class="tab-btn ${tab === "discovery-intel" ? "active" : ""}" data-dec-tab="discovery-intel">Domain &amp; OOB Intelligence</button>
          <button type="button" class="tab-btn ${tab === "reasoning-engine" ? "active" : ""}" data-dec-tab="reasoning-engine">Dynamic Reasoning &amp; Telemetry</button>
          <button type="button" class="tab-btn ${tab === "deep-inv" ? "active" : ""}" data-dec-tab="deep-inv">Deep Investigation Config</button>
        </div>

        <div class="tab-panel-smooth">
          ${tab === "decisions" ? (decisions.length ? `
            <div class="table-wrap" tabindex="0" style="max-height:540px;overflow-y:auto;">
              <table class="data-table">
                <thead><tr><th>Decision ID</th><th>Stage</th><th>Agent</th><th>Selected Action</th><th>Rationale</th></tr></thead>
                <tbody>
                  ${decisions.slice(0, 80).map((d, idx) => `
                    <tr class="clickable" data-dec-row="${idx}">
                      <td class="cell-id">${esc(d.decision_id || "—")}</td>
                      <td><span class="badge">${esc(d.stage || "reasoning")}</span></td>
                      <td class="cell-owner">${esc(cleanOwner(d.agent_name || "UnifiedBrain"))}</td>
                      <td style="font-weight:500;">${esc(String(d.selected_action || d.question || d.decision || "—").slice(0, 110))}</td>
                      <td style="color:var(--text-secondary);max-width:340px;">${esc(String(d.reason_for_selection || d.evidence_basis || d.rationale || "—").slice(0, 140))}</td>
                    </tr>
                  `).join("")}
                </tbody>
              </table>
            </div>
          ` : `<div class="state-box"><p>No structured reasoning decisions recorded yet in current project.</p></div>`) : ""}

          ${tab === "hypotheses" ? (hyps.length ? `
            <div class="table-wrap">
              <table class="data-table">
                <thead><tr><th>ID</th><th>Hypothesis Title</th><th>Concept</th><th>Endpoint</th><th>Status</th><th>Confidence</th></tr></thead>
                <tbody>
                  ${hyps.map((h) => `
                    <tr>
                      <td class="cell-id">${esc(h.hypothesis_id || "—")}</td>
                      <td style="font-weight:500;">${esc(h.title || "—")}</td>
                      <td><span class="badge">${esc(h.security_concept || "—")}</span></td>
                      <td class="cell-asset">${esc(redactTarget(h.endpoint || "—"))}</td>
                      <td>${statusBadge(h.status || "candidate")}</td>
                      <td class="mono">${esc(h.confidence != null ? h.confidence : "—")}</td>
                    </tr>
                  `).join("")}
                </tbody>
              </table>
            </div>
          ` : `<div class="state-box"><p>No hypotheses logged for this project.</p></div>`) : ""}

          ${tab === "negative" ? (negs.length ? `
            <div class="table-wrap">
              <table class="data-table">
                <thead><tr><th>ID</th><th>Kind</th><th>Endpoint / Methodology</th><th>Reason Excluded</th><th>Recorded By</th></tr></thead>
                <tbody>
                  ${negs.map((n) => `
                    <tr>
                      <td class="cell-id">${esc(n.negative_id || "—")}</td>
                      <td><span class="badge st-muted">${esc(n.kind || "negative")}</span></td>
                      <td class="mono" style="color:var(--text-secondary);">${esc(redactTarget(n.endpoint || n.methodology_id || "—"))}</td>
                      <td>${esc(n.reason || "—")}</td>
                      <td class="cell-owner">${esc(cleanOwner(n.recorded_by))}</td>
                    </tr>
                  `).join("")}
                </tbody>
              </table>
            </div>
          ` : `<div class="state-box"><p>No negative knowledge records stored for this project.</p></div>`) : ""}

          ${tab === "chains" ? (chains.length ? `
            <div class="table-wrap" tabindex="0" style="max-height:540px;overflow-y:auto;">
              <table class="data-table">
                <thead><tr><th>Chain ID</th><th>Attack Path Title</th><th>Validation State</th><th>Relationship</th><th>Findings Linked</th><th>Seal</th></tr></thead>
                <tbody>
                  ${chains.slice(0, 80).map((c, idx) => `
                    <tr class="clickable" data-chain-row="${idx}">
                      <td class="cell-id">${esc(c.chain_id || "—")}</td>
                      <td style="font-weight:500;">${esc(c.title || "Correlated Attack Path")}</td>
                      <td>${statusBadge(c.validation_state || c.closure_classification || "candidate")}</td>
                      <td><span class="badge">${esc(c.relationship_status || "candidate")}</span></td>
                      <td class="mono">${esc((c.related_finding_ids || []).slice(0, 3).join(", ") || "—")}</td>
                      <td>${c.seal_valid ? `<span class="badge st-verified">Sealed</span>` : `<span class="badge st-muted">Candidate</span>`}</td>
                    </tr>
                  `).join("")}
                </tbody>
              </table>
            </div>
          ` : `<div class="state-box"><p>No correlated attack chains recorded in this project.</p></div>`) : ""}
          ${tab === "discovery-intel" ? `
            <div class="two-col-grid">
              <div class="card">
                <div class="card-header"><h3 class="card-title">Out-of-the-Box Multi-Agent Hypotheses</h3></div>
                ${oobHyps.length ? `
                  <div class="table-wrap" style="max-height:420px;overflow-y:auto;">
                    <table class="data-table">
                      <thead><tr><th>Agent</th><th>Hypothesis &amp; Component</th><th>Scanner Blind Spot / Assumption</th></tr></thead>
                      <tbody>
                        ${oobHyps.map((h) => `
                          <tr>
                            <td class="mono">${esc(cleanOwner(h.agent || h.specialist_id || "STRIX"))}</td>
                            <td><strong>${esc(h.title || h.component || h.hypothesis || "—")}</strong></td>
                            <td style="color:var(--text-secondary);">${esc(h.assumption_failure || h.rationale || h.blind_spot || "—")}</td>
                          </tr>
                        `).join("")}
                      </tbody>
                    </table>
                  </div>
                ` : `<div class="state-box"><p>No pre-testing OOB hypotheses stored for this project yet.</p></div>`}
              </div>
              <div class="card">
                <div class="card-header"><h3 class="card-title">Target Profile &amp; 8-State Coverage Matrix</h3></div>
                <pre class="pre-code" style="max-height:420px;">${esc(JSON.stringify({ domain_profile: disc.domain_profile || {}, coverage_8state: disc.coverage_8state || disc.coverage || {}, summary: disc.summary || {} }, null, 2))}</pre>
              </div>
            </div>
          ` : ""}

          ${tab === "reasoning-engine" ? `
            <div class="two-col-grid">
              <div class="card">
                <div class="card-header"><h3 class="card-title">Phase 4.9.1 Dynamic Reasoning Telemetry</h3></div>
                <pre class="pre-code" style="max-height:440px;">${esc(JSON.stringify(dynR, null, 2))}</pre>
              </div>
              <div class="card">
                <div class="card-header"><h3 class="card-title">Phase 4 NextGen Intelligence Observability</h3></div>
                <pre class="pre-code" style="max-height:440px;">${esc(JSON.stringify(p4Obs, null, 2))}</pre>
              </div>
            </div>
          ` : ""}

          ${tab === "deep-inv" ? `
            <div class="card" id="deep-inv-panel" style="background:var(--surface-secondary);margin-bottom:14px;">
              <div class="card-header">
                <div><h3 class="card-title">Deep Recursive Investigation Limits</h3><p class="card-subtitle">Controls Discovery → Follow-Up Testing → New Discoveries → Validation depth</p></div>
                <button type="button" class="btn btn-primary btn-sm" id="btn-save-di-cfg">Save DEEP Limits</button>
              </div>
              <div class="control-bar" style="margin-bottom:0;">
                <label class="pref-desc">Max Depth <input id="di-max-depth" type="number" class="input" min="1" max="8" style="width:68px;" value="${esc(invCfg.max_depth ?? 3)}" /></label>
                <label class="pref-desc">Follow-Ups/Finding <input id="di-max-fup" type="number" class="input" min="1" max="25" style="width:70px;" value="${esc(invCfg.max_followups_per_finding ?? 6)}" /></label>
                <label class="pref-desc">Max Requests <input id="di-max-req" type="number" class="input" min="10" max="2000" style="width:80px;" value="${esc(invCfg.max_total_requests ?? 120)}" /></label>
                <label class="pref-desc">Time Budget(s) <input id="di-time-b" type="number" class="input" min="15" max="7200" style="width:82px;" value="${esc(invCfg.time_budget_sec ?? 300)}" /></label>
              </div>
            </div>
            <div class="two-col-grid">
              <div class="card">
                <div class="card-header"><h3 class="card-title">Remaining Follow-Up Investigation Tasks (${invGaps.length})</h3></div>
                ${invGaps.length ? `
                  <div class="table-wrap" style="max-height:360px;overflow-y:auto;">
                    <table class="data-table">
                      <thead><tr><th>Finding / Task</th><th>Endpoint</th><th>Reason</th></tr></thead>
                      <tbody>${invGaps.slice(0, 60).map((g) => `<tr><td class="mono">${esc(g.finding_id || g.task_id || "—")}</td><td class="mono" style="font-size:11.5px;">${esc(redactTarget(g.endpoint || "—"))}</td><td style="color:var(--text-secondary);">${esc(g.reason || g.status || "—")}</td></tr>`).join("")}</tbody>
                    </table>
                  </div>
                ` : `<div class="state-box"><p>No pending follow-up investigation tasks in this project.</p></div>`}
              </div>
              <div class="card">
                <div class="card-header"><h3 class="card-title">Subdomain Investigation Summary (${invSubs.length})</h3></div>
                ${invSubs.length ? `
                  <div class="table-wrap" style="max-height:360px;overflow-y:auto;">
                    <table class="data-table">
                      <thead><tr><th>Subdomain</th><th>Endpoints</th><th>New / Confirmed</th><th>Depth</th></tr></thead>
                      <tbody>${invSubs.map((s) => `<tr><td class="mono">${esc(redactTarget(s.subdomain || s.hostname || "—"))}</td><td class="num mono">${fmtNum(s.endpoints_count || 0)}</td><td class="num mono">${fmtNum(s.new_findings || 0)} / ${fmtNum(s.confirmed || 0)}</td><td class="num mono">${fmtNum(s.max_depth_reached || 0)}</td></tr>`).join("")}</tbody>
                    </table>
                  </div>
                ` : `<div class="state-box"><p>No deep subdomain investigation records yet.</p></div>`}
              </div>
            </div>
          ` : ""}
        </div>
      </div>
    `;

    if ($("btn-dec-refresh")) $("btn-dec-refresh").onclick = () => renderDecisionsPage();
    if ($("btn-save-di-cfg")) {
      $("btn-save-di-cfg").onclick = async () => {
        try {
          await apiPost("/api/investigation/config", {
            max_depth: Number($("di-max-depth").value),
            max_followups_per_finding: Number($("di-max-fup").value),
            max_total_requests: Number($("di-max-req").value),
            time_budget_sec: Number($("di-time-b").value),
          });
          toast("Deep recursive investigation limits saved to STRIX");
          renderDecisionsPage();
        } catch (e) { toast(`Save failed: ${e.message}`); }
      };
    }
    container.querySelectorAll("[data-dec-tab]").forEach((b) => {
      b.onclick = () => { state.decisionsTab = b.getAttribute("data-dec-tab"); renderDecisionsPage(); };
    });
    container.querySelectorAll("[data-dec-row]").forEach((tr) => {
      tr.onclick = () => {
        const d = decisions[Number(tr.getAttribute("data-dec-row"))];
        openDrawer(`Decision — ${d.decision_id || d.stage}`, `
          <div class="card" style="margin-bottom:12px;">
            <div class="card-title" style="margin-bottom:6px;">Question / Context</div>
            <p style="margin:0;color:var(--text-secondary);">${esc(d.question || "—")}</p>
          </div>
          <div class="card" style="margin-bottom:12px;">
            <div class="card-title" style="margin-bottom:6px;">Selected Action</div>
            <p style="margin:0;color:var(--text-primary);font-weight:500;">${esc(d.selected_action || "—")}</p>
          </div>
          <div class="card" style="margin-bottom:12px;">
            <div class="card-title" style="margin-bottom:6px;">Reason for Selection</div>
            <p style="margin:0;color:var(--text-secondary);white-space:pre-wrap;">${esc(d.reason_for_selection || "—")}</p>
          </div>
          ${(d.known_facts && d.known_facts.length) ? `<div class="card"><div class="card-title" style="margin-bottom:6px;">Known Facts</div><ul style="margin:0;padding-left:18px;color:var(--text-secondary);font-size:12.5px;">${d.known_facts.map((x) => `<li>${esc(typeof x === "string" ? x : JSON.stringify(x))}</li>`).join("")}</ul></div>` : ""}
        `);
      };
    });
    container.querySelectorAll("[data-chain-row]").forEach((tr) => {
      tr.onclick = () => {
        const c = chains[Number(tr.getAttribute("data-chain-row"))];
        openDrawer(`Attack Chain — ${c.chain_id}`, `
          <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px;">
            ${statusBadge(c.validation_state || "candidate")}
            <span class="badge">${esc(c.relationship_status || "candidate")}</span>
          </div>
          <div class="card" style="margin-bottom:12px;">
            <div class="card-title" style="margin-bottom:6px;">${esc(c.title || "Attack Chain")}</div>
            <p class="muted" style="margin:0;font-size:12px;">Linked Findings: <span class="mono">${esc((c.related_finding_ids || []).join(", ") || "None")}</span></p>
            <p class="muted" style="margin:6px 0 0;font-size:12px;">Endpoints: <span class="mono">${esc((c.endpoints || []).map(redactTarget).join(", ") || "None")}</span></p>
            ${c.seal_sha256 ? `<p class="muted" style="margin:6px 0 0;font-size:11px;">SHA-256: <span class="mono">${esc(c.seal_sha256)}</span></p>` : ""}
          </div>
        `);
      };
    });
  }

  // ------------------------- PAGE 11: METHODOLOGIES (RED TEAM CONTROL CENTER + COVERAGE) -------------------------
  async function renderMethodologiesPage(myToken) {
    const container = $("page-container");
    container.classList.remove("flush");
    const [mdata, cov, setRes, p5acc] = await Promise.all([
      apiGet(`/api/brain/methodologies?project_id=${encodeURIComponent(state.projectId)}`, { ttlMs: 30000 }),
      apiGet(`/api/brain/coverage-assurance?project_id=${encodeURIComponent(state.projectId)}`, { ttlMs: 30000 }),
      apiGet(`/api/settings?project_id=${encodeURIComponent(state.projectId)}`, { ttlMs: 30000 }).catch(_nonAbort(() => ({ catalog: [], profiles: { last_used: {}, built_in: {}, custom: {} }, scheduler: {}, live: {} }))),
      apiGet("/api/phase5/accountability", { ttlMs: 60000 }).catch(_nonAbort(() => ({}))),
    ]);
    if (myToken !== undefined && myToken !== state.renderToken) return;
    const catCounts = setRes.catalog_counts || {};
    const mSum = p5acc.methodologies_summary || {};
    const coreMethCnt = catCounts.core ?? mSum.core_catalog ?? 180;
    const extMethCnt = catCounts.extended ?? mSum.extended_total ?? ((mSum.mobile_masvs_extended || 36) + (mSum.cloud_and_sast_extended || 12));
    const fullMethCnt = catCounts.full_runtime ?? mSum.combined_total ?? (coreMethCnt + extMethCnt);
    state.methSettings = setRes;
    const catList = setRes.catalog || [];
    const profiles = setRes.profiles || { last_used: {}, built_in: {}, custom: {} };
    if (!(state.methSelected instanceof Set)) {
      const lu = profiles.last_used || {};
      const initIds = lu.selected_ids || catList.filter((m) => m.selected).map((m) => m.id) || [];
      state.methSelected = new Set(initIds);
      state.methMode = lu.mode || "full";
      state.methPreset = lu.preset || "recommended";
      state.methProfileName = lu.profile_name || "Recommended";
    }
    const selSet = state.methSelected;
    const catById = {};
    catList.forEach((m) => { catById[m.id] = m; });

    const resolveWithDeps = (idsSet) => {
      const out = new Set(idsSet);
      const q = Array.from(out);
      const depsAdded = [];
      while (q.length) {
        const mid = q.shift();
        const meta = catById[mid];
        const deps = (meta && (meta.dependencies || meta.requires || [])) || [];
        deps.forEach((dep) => {
          if (catById[dep] && !out.has(dep)) {
            out.add(dep);
            q.push(dep);
            depsAdded.push(dep);
          }
        });
      }
      return { effective: out, depsAdded };
    };
    const depCalc = resolveWithDeps(selSet);
    const readyCnt = Array.from(depCalc.effective).filter((id) => {
      const st = (catById[id] || {}).readiness_status || "READY";
      return st === "READY" || st === "COMPLETED";
    }).length;
    const gatedCnt = depCalc.effective.size - readyCnt;

    const list = mdata.methodologies || [];
    const funnel = mdata.funnel || {};
    const led = (cov.coverage_ledger_9 && (cov.coverage_ledger_9.counts_9 || cov.coverage_ledger_9.counts)) || {};
    const nVal = (x) => (typeof x === "number" ? x : (Number.isFinite(Number(x)) ? Number(x) : 0));

    const categories = Array.from(new Set(list.map((m) => m.category).filter(Boolean))).sort();
    const q = state.methFilter.q.toLowerCase();
    const filtered = list.filter((m) => {
      const mid = String(m.methodology_id || m.id || "");
      const mname = String(m.label || m.name || mid);
      const st = String(m.state || m.execution_state || m.status || "untested").toLowerCase();
      if (state.methFilter.state && !st.includes(state.methFilter.state)) return false;
      if (state.methFilter.cat && String(m.category || "") !== state.methFilter.cat) return false;
      if (q && !`${mid} ${mname} ${m.category || ""} ${m.owning_team || ""}`.toLowerCase().includes(q)) return false;
      return true;
    });

    const fMax = Math.max(1, nVal(funnel.registered) || list.length || 180);
    const funnelSteps = [
      { lbl: "Registered", val: nVal(funnel.registered) || list.length },
      { lbl: "Selected", val: nVal(funnel.selected) },
      { lbl: "Dispatched", val: nVal(funnel.dispatched) },
      { lbl: "Executed", val: nVal(funnel.executed) },
      { lbl: "Tool Invocations", val: nVal(funnel.tool_invoked), noPct: true },
      { lbl: "Findings Validated", val: nVal(funnel.findings_validated), noPct: true },
    ];

    const mTab = state.methTab || "selector";
    const ctrlCategories = (setRes.categories && setRes.categories.length ? setRes.categories : Array.from(new Set(catList.map((m) => m.category).filter(Boolean))));
    const sQ = (state.methSearch || "").toLowerCase().trim();
    const sFlt = state.methStatusFilter || "all";
    const ctrlItems = catList.filter((m) => {
      if (state.methCatTab !== "ALL" && m.category !== state.methCatTab) return false;
      const rst = m.readiness_status || "READY";
      if (sFlt === "SELECTED" && !selSet.has(m.id)) return false;
      else if (sFlt === "BLOCKED" && !["BLOCKED", "TOOL MISSING", "SCOPE REQUIRED", "FAILED"].includes(rst)) return false;
      else if (sFlt !== "all" && sFlt !== "SELECTED" && sFlt !== "BLOCKED" && rst !== sFlt) return false;
      if (sQ && !`${m.id} ${m.label} ${m.category} ${m.description} ${(m.agents || []).join(" ")} ${(m.required_tools || []).join(" ")} ${rst} ${m.blocker_reason || ""}`.toLowerCase().includes(sQ)) return false;
      return true;
    });

    const builtInProfs = profiles.built_in || {};
    const customProfs = profiles.custom || {};
    const sched = setRes.scheduler || { agents_per_methodology: 5, max_concurrency: 4, per_agent_limit: 1, sequential_only: false };
    const lv = setRes.live || {};
    const lc = lv.counts || {};

    container.innerHTML = `
      <div class="page-header">
        <div>
          <h1 class="page-title">Methodologies &amp; Red Team Control Center</h1>
          <p class="page-subtitle">${fmtNum(catList.length || coreMethCnt)} active target methodologies (${fmtNum(coreMethCnt)} core + ${fmtNum(extMethCnt)} extended = ${fmtNum(fullMethCnt)} runtime catalog) · Modes (Passive / Active / Full), custom profiles, scheduler limits &amp; live STRIX hot-reload</p>
        </div>
        <div class="page-actions">
          <button class="btn" id="btn-meth-settings">Approvals &amp; Readiness Policies ${_ic("arrow-right", 13)}</button>
        </div>
      </div>

      <!-- EXECUTION COVERAGE FUNNEL -->
      <div class="funnel-strip" aria-label="Methodology Execution Funnel">
        ${funnelSteps.map((fs) => {
          const pct = fs.noPct ? (fs.val > 0 ? 100 : 0) : Math.min(100, Math.round((100 * fs.val) / fMax));
          return `
            <div class="funnel-step">
              <div class="funnel-step-num">${fmtNum(fs.val)}</div>
              <div class="funnel-step-lbl">${fs.lbl}</div>
              <div class="funnel-step-bar"><span style="width:${pct}%;"></span></div>
            </div>
          `;
        }).join("")}
      </div>

      <div class="kpi-row-5" style="margin-bottom:16px;">
        <div class="kpi-card"><div class="kpi-label">Selected (+Deps)</div><div class="kpi-value">${fmtNum(selSet.size)}</div><div class="kpi-delta">+${fmtNum(depCalc.depsAdded.length)} auto-deps · ${fmtNum(readyCnt)} ready</div></div>
        <div class="kpi-card"><div class="kpi-label">Applicable Completed</div><div class="kpi-value">${fmtNum(nVal(led.applicable_completed))}</div><div class="kpi-delta pos">Evidence-backed</div></div>
        <div class="kpi-card"><div class="kpi-label">Applicable Pending</div><div class="kpi-value">${fmtNum(nVal(led.applicable_pending))}</div></div>
        <div class="kpi-card"><div class="kpi-label">Gated / Blocked</div><div class="kpi-value">${fmtNum(gatedCnt)}</div><div class="kpi-delta warn">${fmtNum(nVal(led.blocked_authorization) + nVal(led.blocked_dependencies))} ledger blocked</div></div>
        <div class="kpi-card"><div class="kpi-label">Active Mode</div><div class="kpi-value" style="font-size:19px;">${esc(String(state.methMode || "full").toUpperCase())}</div><div class="kpi-delta">${esc(state.methProfileName || "Custom")}</div></div>
      </div>

      <div class="card">
        <div class="tabs-bar" role="tablist">
          <button type="button" role="tab" aria-selected="${mTab === "selector" ? "true" : "false"}" class="tab-btn ${mTab === "selector" ? "active" : ""}" data-meth-tab="selector">Red Team Control Center (${fmtNum(catList.length || coreMethCnt)})</button>
          <button type="button" role="tab" aria-selected="${mTab === "coverage" ? "true" : "false"}" class="tab-btn ${mTab === "coverage" ? "active" : ""}" data-meth-tab="coverage">Coverage &amp; Execution Ledger (${list.length})</button>
          <button type="button" role="tab" aria-selected="${mTab === "live-control" ? "true" : "false"}" class="tab-btn ${mTab === "live-control" ? "active" : ""}" data-meth-tab="live-control">Live Control &amp; Scheduler</button>
        </div>

        <div class="tab-panel-smooth">
          ${mTab === "selector" ? `
            <div class="mode-grid">
              ${[
                ["passive", "PASSIVE MODE", "OSINT, DNS, HTTP headers, JS passive analysis & TLS — zero intrusive payloads."],
                ["active", "ACTIVE MODE", "Authorized vulnerability verification & active probes (honors 3-tier approval gates)."],
                ["full", "FULL HYBRID", "Complete intelligence pipeline combining passive recon, active testing, SAST & reporting."],
              ].map(([mk, mt, md]) => `
                <button type="button" class="mode-card ${state.methMode === mk ? "active" : ""}" data-set-mode="${mk}">
                  <div class="mode-card-title">${mt}</div>
                  <div class="mode-card-desc">${md}</div>
                </button>
              `).join("")}
            </div>

            <div class="control-bar">
              <select id="set-builtin-sel" class="select" style="min-width:190px;">
                <option value="">-- Load Built-In Preset --</option>
                ${Object.entries(builtInProfs).map(([pk, pv]) => `<option value="${esc(pk)}" ${state.methPreset === pk ? "selected" : ""}>${esc(pv.label || pk)} (${(pv.selected_ids || []).length})</option>`).join("")}
              </select>
              <select id="set-custom-sel" class="select" style="min-width:190px;">
                <option value="">-- Custom Saved Profile (${Object.keys(customProfs).length}) --</option>
                ${Object.entries(customProfs).map(([ck, cv]) => `<option value="${esc(ck)}">${esc(ck)} (${(cv.selected_ids || []).length})</option>`).join("")}
              </select>
              <input id="set-custom-name" class="input" style="min-width:160px;" placeholder="New profile name..." />
              <button type="button" class="btn btn-sm" id="btn-prof-save">Save Profile</button>
              <button type="button" class="btn btn-sm" id="btn-prof-ren">Rename</button>
              <button type="button" class="btn btn-sm" id="btn-prof-dup">Duplicate</button>
              <button type="button" class="btn btn-sm btn-danger" id="btn-prof-del">Delete</button>
            </div>

            <div class="control-bar">
              <button type="button" class="btn btn-primary btn-sm" id="btn-sel-all">SELECT ALL (A)</button>
              <button type="button" class="btn btn-sm" id="btn-desel-all">DESELECT ALL (D)</button>
              <button type="button" class="btn btn-sm" id="btn-sel-impl">SELECT ALL IMPLEMENTED</button>
              <button type="button" class="btn btn-sm" id="btn-sel-passive">SELECT ALL PASSIVE</button>
              <button type="button" class="btn btn-sm" id="btn-sel-active">SELECT ALL ACTIVE</button>
              <button type="button" class="btn btn-sm" id="btn-sel-redteam">SELECT ALL RED TEAM</button>
              <button type="button" class="btn btn-sm" id="btn-sel-cat">SELECT CATEGORY</button>
              <button type="button" class="btn btn-sm" id="btn-sel-inv">INVERT SELECTION</button>
            </div>

            <div class="cat-tabs">
              <button type="button" class="cat-tab ${state.methCatTab === "ALL" ? "active" : ""}" data-cat-tab="ALL">ALL (${catList.length})</button>
              ${ctrlCategories.map((ct) => `<button type="button" class="cat-tab ${state.methCatTab === ct ? "active" : ""}" data-cat-tab="${esc(ct)}">${esc(ct)}</button>`).join("")}
            </div>

            <div class="filter-bar">
              <input id="set-search" class="input" style="flex:1;min-width:220px;" placeholder="Search methodologies by ID, label, agent, tool, blocker..." value="${esc(state.methSearch || "")}" />
              <select id="set-status-filter" class="select">
                <option value="all" ${sFlt === "all" ? "selected" : ""}>All Readiness States (${catList.length})</option>
                <option value="SELECTED" ${sFlt === "SELECTED" ? "selected" : ""}>Selected Only (${selSet.size})</option>
                <option value="READY" ${sFlt === "READY" ? "selected" : ""}>READY</option>
                <option value="APPROVAL REQUIRED" ${sFlt === "APPROVAL REQUIRED" ? "selected" : ""}>APPROVAL REQUIRED</option>
                <option value="CONFIGURATION REQUIRED" ${sFlt === "CONFIGURATION REQUIRED" ? "selected" : ""}>CONFIGURATION REQUIRED</option>
                <option value="SCOPE REQUIRED" ${sFlt === "SCOPE REQUIRED" ? "selected" : ""}>SCOPE REQUIRED</option>
                <option value="TOOL MISSING" ${sFlt === "TOOL MISSING" ? "selected" : ""}>TOOL MISSING</option>
                <option value="BLOCKED" ${sFlt === "BLOCKED" ? "selected" : ""}>BLOCKED</option>
                <option value="NOT IMPLEMENTED" ${sFlt === "NOT IMPLEMENTED" ? "selected" : ""}>NOT IMPLEMENTED</option>
              </select>
              <button type="button" class="btn btn-sm" id="btn-save-defaults">Save Defaults</button>
              <button type="button" class="btn btn-primary btn-sm" id="btn-save-apply">Save &amp; Apply to Active STRIX</button>
              <button type="button" class="btn btn-sm btn-danger" id="btn-reset-defaults">Reset</button>
            </div>

            <div class="summary-strip">
              SELECTED: ${selSet.size} · AUTO-DEPS: +${depCalc.depsAdded.length} · EFFECTIVE: ${depCalc.effective.size}/${catList.length} · READY: ${readyCnt} · GATED: ${gatedCnt}
            </div>

            <div class="meth-grid">
              ${ctrlItems.map((m) => {
                const isSel = selSet.has(m.id);
                const rst = m.readiness_status || "READY";
                const isGated = rst !== "READY" && rst !== "COMPLETED";
                return `
                  <div class="mcard ${isSel ? "sel" : ""} ${isGated && !isSel ? "unav" : ""}">
                    <input type="checkbox" data-meth-chk="${esc(m.id)}" ${isSel ? "checked" : ""} />
                    <div style="flex:1;min-width:0;">
                      <div style="display:flex;justify-content:space-between;gap:6px;align-items:center;">
                        <strong style="font-size:12.5px;color:var(--text-primary);">${esc(m.label)}</strong>
                        <span class="badge ${m.execution_mode === "passive" ? "st-info" : "st-pending"}">${esc(String(m.execution_mode || "full").toUpperCase())}</span>
                      </div>
                      <div style="font-size:11.5px;color:var(--text-secondary);margin:4px 0;line-height:1.35;">${esc(m.description)}</div>
                      ${(m.blocker_reason && m.blocker_reason !== "no_approval_required" && isGated) ? `<div style="font-size:11px;color:var(--status-warning);margin-bottom:4px;">⚠ ${esc(m.blocker_reason)}</div>` : ""}
                      <div style="display:flex;flex-wrap:wrap;gap:4px;align-items:center;">
                        ${statusBadge(rst.toLowerCase())}
                        ${(m.approval_required && rst === "APPROVAL REQUIRED") ? `<button type="button" class="btn btn-sm" data-quick-appr="${esc(m.id)}" style="height:22px;font-size:10.5px;">Approve</button>` : ""}
                        <span class="badge">${esc((m.team_agents || m.agents || []).slice(0, 2).join(", ") || "—")}</span>
                        <span class="badge mono">${esc((m.required_tools || []).slice(0, 2).join(", ") || "internal")}</span>
                      </div>
                    </div>
                  </div>
                `;
              }).join("")}
            </div>
          ` : ""}

          ${mTab === "coverage" ? `
            <div class="filter-bar">
              <input id="meth-q" class="input" style="flex:1;min-width:220px;" placeholder="Filter ${fmtNum(list.length || coreMethCnt)} methodologies by ID, name, category, or owning team..." value="${esc(state.methFilter.q)}" />
              <select id="meth-cat" class="select">
                <option value="">All Categories (${categories.length})</option>
                ${categories.map((c) => `<option value="${esc(c)}" ${state.methFilter.cat === c ? "selected" : ""}>${esc(c)}</option>`).join("")}
              </select>
              <select id="meth-st" class="select">
                <option value="">All States (${list.length})</option>
                <option value="completed" ${state.methFilter.state === "completed" ? "selected" : ""}>Completed</option>
                <option value="executed" ${state.methFilter.state === "executed" ? "selected" : ""}>Executed</option>
                <option value="selected" ${state.methFilter.state === "selected" ? "selected" : ""}>Selected / Pending</option>
                <option value="not_applicable" ${state.methFilter.state === "not_applicable" ? "selected" : ""}>Not Applicable</option>
                <option value="blocked" ${state.methFilter.state === "blocked" ? "selected" : ""}>Blocked</option>
              </select>
            </div>
            <div class="table-wrap" tabindex="0" style="max-height:540px;overflow-y:auto;">
              <table class="data-table">
                <thead><tr><th>Methodology ID</th><th>Name</th><th>Category</th><th>State</th><th>Owning Team</th><th>Compatible Agents</th></tr></thead>
                <tbody>
                  ${filtered.map((m, idx) => {
                    const mid = m.methodology_id || m.id || "—";
                    const mname = m.label || m.name || mid;
                    const mst = m.state || m.execution_state || m.status || "untested";
                    const agentsList = (m.compatible_agents || m.agents || []).slice(0, 3).join(", ");
                    return `
                      <tr class="clickable" data-meth-row="${idx}">
                        <td class="cell-id">${esc(mid)}</td>
                        <td style="font-weight:500;">${esc(mname)}</td>
                        <td style="color:var(--text-secondary);">${esc(m.category || "—")}</td>
                        <td>${statusBadge(mst)}</td>
                        <td class="mono" style="color:var(--text-secondary);white-space:nowrap;">${esc(formatOwningTeam(m.owning_team))}</td>
                        <td class="mono" style="color:var(--text-muted);font-size:11px;">${esc(agentsList || "—")}</td>
                      </tr>
                    `;
                  }).join("")}
                </tbody>
              </table>
            </div>
          ` : ""}

          ${mTab === "live-control" ? `
            <div class="kpi-row-5" style="margin-bottom:14px;">
              <div class="kpi-card"><div class="kpi-label">Selected</div><div class="kpi-value">${fmtNum(lc.selected ?? selSet.size)}</div></div>
              <div class="kpi-card"><div class="kpi-label">Running</div><div class="kpi-value">${fmtNum(lc.running || 0)}</div></div>
              <div class="kpi-card"><div class="kpi-label">Completed</div><div class="kpi-value">${fmtNum(lc.completed || 0)}</div></div>
              <div class="kpi-card"><div class="kpi-label">Blocked / Failed</div><div class="kpi-value">${fmtNum((lc.blocked || 0) + (lc.failed || 0))}</div></div>
              <div class="kpi-card"><div class="kpi-label">Evidence / Confirmed</div><div class="kpi-value">${fmtNum(lv.evidence_count || 0)}</div><div class="kpi-delta pos">${fmtNum(lv.findings_confirmed || 0)} confirmed</div></div>
            </div>

            <div class="control-bar">
              <strong style="font-size:12px;">Live Engine Control:</strong>
              <button type="button" class="btn btn-sm" data-live-act="pause">⏸ Pause Scan</button>
              <button type="button" class="btn btn-sm" data-live-act="resume">▶ Resume Scan</button>
              <button type="button" class="btn btn-sm btn-danger" data-live-act="stop">⏹ Emergency Stop</button>
              <button type="button" class="btn btn-sm" data-live-act="clear_stop">Clear Stop</button>
              <span class="mono" style="font-size:11.5px;color:var(--text-muted);margin-left:auto;">
                Status: <strong>${esc(lv.native_run_status || "idle")}</strong> · Emergency Stop: <strong>${lv.emergency_stopped ? "ACTIVE" : "OFF"}</strong>
              </span>
            </div>

            <div class="card" style="background:var(--surface-secondary);margin-bottom:14px;">
              <div class="card-header">
                <div><h3 class="card-title">Multi-Agent Team &amp; Scheduler Configuration</h3><p class="card-subtitle">Synchronized to settings_profiles.json, strix_config.json &amp; active methodology plan</p></div>
                <button type="button" class="btn btn-primary btn-sm" id="btn-save-sched-meth">Save Scheduler Config</button>
              </div>
              <div class="control-bar" style="margin-bottom:0;">
                <label class="pref-desc">Agents/Methodology <input id="sch-apm" type="number" class="input" min="1" max="6" style="width:68px;" value="${esc(sched.agents_per_methodology ?? 5)}" /></label>
                <label class="pref-desc">Max Concurrency <input id="sch-conc" type="number" class="input" min="1" max="8" style="width:68px;" value="${esc(sched.max_concurrency ?? 4)}" /></label>
                <label class="pref-desc">Per-Agent Limit <input id="sch-pal" type="number" class="input" min="1" max="3" style="width:68px;" value="${esc(sched.per_agent_limit ?? 1)}" /></label>
                <label class="pref-desc" style="display:inline-flex;align-items:center;gap:6px;"><input id="sch-seq" type="checkbox" ${sched.sequential_only ? "checked" : ""} /> Sequential Only</label>
              </div>
            </div>

            <pre class="pre-code" style="max-height:360px;">${esc(JSON.stringify({
              native_engine: { run_id: lv.current_run_id || "", status: lv.native_run_status || "idle", agents: lv.native_agents || [], skills_loaded: lv.native_skills_loaded || [], tools_invoked: lv.native_tools_invoked || [], mcp_calls_count: lv.mcp_calls_count || 0 },
              findings: lv.recent_findings || [],
              evidence: lv.recent_evidence || [],
              truth_counts: lv.truth_counts || {},
              failed_tasks: lv.failed_tasks || [],
              blocked: (lv.blocked || []).slice(0, 10),
            }, null, 2))}</pre>
          ` : ""}
        </div>
      </div>
    `;

    $("btn-meth-settings").onclick = () => navigate("settings", "controls");
    container.querySelectorAll("[data-meth-tab]").forEach((b) => {
      b.onclick = () => { state.methTab = b.getAttribute("data-meth-tab"); renderMethodologiesPage(); };
    });

    if (mTab === "selector") {
      container.querySelectorAll("[data-set-mode]").forEach((b) => {
        b.onclick = () => {
          state.methMode = b.getAttribute("data-set-mode");
          if (state.methMode === "passive") {
            state.methSelected = new Set(Array.from(state.methSelected).filter((id) => (catById[id] || {}).execution_mode === "passive"));
          }
          renderMethodologiesPage();
        };
      });
      container.querySelectorAll("[data-cat-tab]").forEach((b) => {
        b.onclick = () => { state.methCatTab = b.getAttribute("data-cat-tab"); renderMethodologiesPage(); };
      });
      container.querySelectorAll("[data-meth-chk]").forEach((chk) => {
        chk.onchange = () => {
          const id = chk.getAttribute("data-meth-chk");
          if (chk.checked) state.methSelected.add(id); else state.methSelected.delete(id);
          renderMethodologiesPage();
        };
      });
      container.querySelectorAll("[data-quick-appr]").forEach((b) => {
        b.onclick = async () => {
          const mid = b.getAttribute("data-quick-appr");
          try {
            await apiPost(`/api/readiness/approval-policy?project_id=${encodeURIComponent(state.projectId)}`, { methodology_id: mid, approved: true });
            toast(`Approved ${mid} for authorized targets`);
            renderMethodologiesPage();
          } catch (e) { toast(`Approve failed: ${e.message}`); }
        };
      });
      $("set-search").oninput = (e) => { state.methSearch = e.target.value; _rerenderPreservingFocus(renderMethodologiesPage); };
      $("set-status-filter").onchange = (e) => { state.methStatusFilter = e.target.value; renderMethodologiesPage(); };
      $("set-builtin-sel").onchange = () => {
        const pk = $("set-builtin-sel").value;
        if (!pk || !builtInProfs[pk]) return;
        state.methPreset = pk;
        state.methProfileName = builtInProfs[pk].label || pk;
        state.methMode = builtInProfs[pk].mode || "full";
        state.methSelected = new Set(builtInProfs[pk].selected_ids || []);
        renderMethodologiesPage();
      };
      $("set-custom-sel").onchange = () => {
        const ck = $("set-custom-sel").value;
        if (!ck || !customProfs[ck]) return;
        state.methPreset = "custom";
        state.methProfileName = ck;
        state.methMode = customProfs[ck].mode || "full";
        state.methSelected = new Set(customProfs[ck].selected_ids || []);
        renderMethodologiesPage();
      };
      $("btn-sel-all").onclick = () => { state.methSelected = new Set(catList.map((m) => m.id)); renderMethodologiesPage(); };
      $("btn-desel-all").onclick = () => { state.methSelected = new Set(); renderMethodologiesPage(); };
      $("btn-sel-impl").onclick = () => { state.methSelected = new Set(catList.filter((m) => m.availability_status !== "not_implemented").map((m) => m.id)); renderMethodologiesPage(); };
      $("btn-sel-passive").onclick = () => { state.methMode = "passive"; state.methSelected = new Set(catList.filter((m) => m.execution_mode === "passive").map((m) => m.id)); renderMethodologiesPage(); };
      $("btn-sel-active").onclick = () => { state.methMode = "active"; state.methSelected = new Set(catList.filter((m) => m.execution_mode !== "passive").map((m) => m.id)); renderMethodologiesPage(); };
      $("btn-sel-redteam").onclick = () => { state.methMode = "full"; state.methPreset = "red_team_full"; state.methSelected = new Set(catList.map((m) => m.id)); renderMethodologiesPage(); };
      $("btn-sel-cat").onclick = () => {
        const tgts = state.methCatTab === "ALL" ? catList : catList.filter((m) => m.category === state.methCatTab);
        tgts.forEach((m) => state.methSelected.add(m.id));
        renderMethodologiesPage();
      };
      $("btn-sel-inv").onclick = () => {
        const next = new Set();
        catList.forEach((m) => { if (!state.methSelected.has(m.id)) next.add(m.id); });
        state.methSelected = next;
        renderMethodologiesPage();
      };
      $("btn-prof-save").onclick = async () => {
        const nm = $("set-custom-name").value.trim() || state.methProfileName;
        if (!nm) { toast("Enter a custom profile name first"); return; }
        try {
          await apiPost("/api/settings/profiles", { name: nm, mode: state.methMode, selected_ids: Array.from(state.methSelected) });
          state.methProfileName = nm;
          toast(`Saved custom profile "${nm}"`);
          renderMethodologiesPage();
        } catch (e) { toast(`Save profile failed: ${e.message}`); }
      };
      $("btn-prof-ren").onclick = async () => {
        const oldNm = $("set-custom-sel").value;
        const newNm = $("set-custom-name").value.trim();
        if (!oldNm || !newNm) { toast("Select a custom profile and enter new name"); return; }
        try {
          await apiPost("/api/settings/profiles/rename", { old_name: oldNm, new_name: newNm });
          toast(`Renamed "${oldNm}" -> "${newNm}"`);
          renderMethodologiesPage();
        } catch (e) { toast(`Rename failed: ${e.message}`); }
      };
      $("btn-prof-dup").onclick = async () => {
        const src = $("set-custom-sel").value || $("set-builtin-sel").value || state.methPreset;
        if (!src) return;
        try {
          const r = await apiPost("/api/settings/profiles/duplicate", { source_name: src, new_name: $("set-custom-name").value.trim() });
          toast(`Duplicated as "${r.new_name}"`);
          renderMethodologiesPage();
        } catch (e) { toast(`Duplicate failed: ${e.message}`); }
      };
      $("btn-prof-del").onclick = async () => {
        const ck = $("set-custom-sel").value;
        if (!ck) { toast("Select a custom profile to delete"); return; }
        try {
          await apiDelete(`/api/settings/profiles/${encodeURIComponent(ck)}`);
          toast(`Deleted profile "${ck}"`);
          renderMethodologiesPage();
        } catch (e) { toast(`Delete failed: ${e.message}`); }
      };
      $("btn-save-defaults").onclick = async () => {
        try {
          await apiPost("/api/settings/save", { mode: state.methMode, preset: state.methPreset, profile_name: state.methProfileName, selected_ids: Array.from(state.methSelected), project_id: state.projectId });
          toast("Methodology defaults saved to STRIX");
        } catch (e) { toast(`Save failed: ${e.message}`); }
      };
      $("btn-save-apply").onclick = async () => {
        try {
          const r = await apiPost("/api/settings/apply", { mode: state.methMode, preset: state.methPreset, profile_name: state.methProfileName, selected_ids: Array.from(state.methSelected), project_id: state.projectId });
          toast(`Applied settings to STRIX${r.applied_to_project ? ` (${r.applied_to_project})` : ""}`);
          invalidateCache("/api/");
          renderMethodologiesPage();
        } catch (e) { toast(`Apply failed: ${e.message}`); }
      };
      $("btn-reset-defaults").onclick = async () => {
        try {
          const r = await apiPost("/api/settings/reset", {});
          const d = r.defaults || {};
          state.methSelected = new Set(d.selected_ids || []);
          state.methMode = d.mode || "full";
          state.methPreset = d.preset || "recommended";
          state.methProfileName = d.profile_name || "Recommended";
          toast("Reset to STRIX recommended defaults");
          renderMethodologiesPage();
        } catch (e) { toast(`Reset failed: ${e.message}`); }
      };
    }

    if (mTab === "coverage") {
      $("meth-q").oninput = (e) => { state.methFilter.q = e.target.value; _rerenderPreservingFocus(renderMethodologiesPage); };
      $("meth-cat").onchange = (e) => { state.methFilter.cat = e.target.value; renderMethodologiesPage(); };
      $("meth-st").onchange = (e) => { state.methFilter.state = e.target.value; renderMethodologiesPage(); };
      container.querySelectorAll("[data-meth-row]").forEach((tr) => {
        tr.onclick = () => {
          const m = filtered[Number(tr.getAttribute("data-meth-row"))];
          openDrawer(`${m.methodology_id || m.id} — ${m.label || m.name}`, `
            <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px;">
              ${statusBadge(m.state || m.status || "untested")}
              <span class="badge">${esc(m.category || "—")}</span>
              ${m.owning_team ? `<span class="badge mono">${esc(formatOwningTeam(m.owning_team))}</span>` : ""}
            </div>
            <div class="card" style="margin-bottom:12px;">
              <div class="card-title" style="margin-bottom:6px;">Assessment Objective &amp; Description</div>
              <p style="margin:0;color:var(--text-secondary);line-height:1.55;">${esc(m.description || "Registered STRIX methodology check.")}</p>
            </div>
            <div class="card">
              <div class="card-title" style="margin-bottom:8px;">Execution Binding</div>
              <div style="display:grid;grid-template-columns:130px 1fr;gap:6px;font-size:12.5px;">
                <span class="muted">Compatible Agents</span><span class="mono">${esc((m.compatible_agents || []).join(", ") || "—")}</span>
                <span class="muted">Required Tools</span><span class="mono">${esc((m.required_tools || []).join(", ") || "Native STRIX")}</span>
                <span class="muted">Execution Handler</span><span class="mono">${esc(m.execution_handler || "native_strix")}</span>
                <span class="muted">Raw Run Status</span><span class="mono">${esc(m.raw_run_status || "—")}</span>
              </div>
            </div>
          `);
        };
      });
    }

    if (mTab === "live-control") {
      container.querySelectorAll("[data-live-act]").forEach((b) => {
        b.onclick = async () => {
          const act = b.getAttribute("data-live-act");
          if (act === "stop" && !window.confirm("Trigger EMERGENCY_STOP on the active STRIX project?")) return;
          try {
            const res = await apiPost(`/api/settings/control/${encodeURIComponent(act)}?project_id=${encodeURIComponent(state.projectId)}`, {});
            toast(res.message || `Executed ${act}`);
            invalidateCache("/api/settings");
            renderMethodologiesPage();
          } catch (e) { toast(`Control failed: ${e.message}`); }
        };
      });
      if ($("btn-save-sched-meth")) {
        $("btn-save-sched-meth").onclick = async () => {
          try {
            await apiPost(`/api/settings/scheduler?project_id=${encodeURIComponent(state.projectId)}`, {
              agents_per_methodology: Number($("sch-apm").value),
              max_concurrency: Number($("sch-conc").value),
              per_agent_limit: Number($("sch-pal").value),
              sequential_only: Boolean($("sch-seq").checked),
            });
            toast("Scheduler configuration saved & synced to STRIX");
            invalidateCache("/api/settings");
            renderMethodologiesPage();
          } catch (e) { toast(`Scheduler save failed: ${e.message}`); }
        };
      }
    }
  }

  // ------------------------- PAGE 12: KNOWLEDGE BASE — OBSIDIAN FLOATING HONEYCOMB -------------------------
  let _kbRafId = null;

  function _stopKbGraphLoop() {
    if (_kbRafId != null) {
      cancelAnimationFrame(_kbRafId);
      _kbRafId = null;
    }
  }

  async function renderKnowledgePage(myToken) {
    _stopKbGraphLoop();
    const container = $("page-container");
    container.classList.remove("flush");
    const [ov, summary] = await Promise.all([
      apiGet("/api/overview", { ttlMs: 60000 }).catch(_nonAbort(() => ({ skills: [] }))),
      state.overview
        ? Promise.resolve(state.overview)
        : apiGet(`/api/ui/overview-summary?project_id=${encodeURIComponent(state.projectId)}`, { ttlMs: 60000 }).catch(_nonAbort(() => ({}))),
    ]);
    if (myToken !== undefined && myToken !== state.renderToken) return;
    const skills = ov.skills || [];
    const skParity = ov.skill_parity || ov.builtin_skill_inventory || {};
    const kbInv = (summary.platform_inventory && summary.platform_inventory.kb_breakdown) || {};
    const kbTotal = (summary.platform_inventory && summary.platform_inventory.kb_total_records) || 0;

    // Group real skills by category
    const catMap = {};
    skills.forEach((s) => {
      const c = String(s.category || "custom");
      catMap[c] = (catMap[c] || 0) + 1;
    });
    const skillCats = Object.entries(catMap).sort((a, b) => b[1] - a[1]);

    // Real KB domain nodes
    const kbDomains = [
      { id: "kb-dual", label: "Dual KB Vault", count: kbInv.dual_kb || 0, query: "owasp", desc: "RedStack Vault + HackTricks + OWASP FTS5" },
      { id: "kb-core", label: "STRIX KB", count: kbInv.strix_kb || 0, query: "idor", desc: "Primary local security knowledge docs" },
      { id: "kb-semgrep", label: "Semgrep SAST", count: kbInv.semgrep_rules || 0, query: "injection", desc: "Offline community Semgrep rules" },
      { id: "kb-burp", label: "Anthropic + Burp", count: kbInv.anthropic_burp || 0, query: "auth", desc: "Anthropic Cybersecurity + Burp passive intel" },
      { id: "kb-vrt", label: "Bugcrowd VRT", count: kbInv.vrt_entries || 0, query: "xss", desc: "Vulnerability Rating Taxonomy entries" },
      { id: "kb-cur500", label: "Curated 500", count: kbInv.curated_500 || 0, query: "api", desc: "Product-matched security skill records" },
      { id: "kb-mob300", label: "Mobile 300", count: kbInv.mobile_300 || 0, query: "masvs", desc: "Android & iOS OWASP MASVS/MASTG skills" },
    ];

    let activeSkillCat = "";

    container.innerHTML = `
      <div class="page-header">
        <div>
          <h1 class="page-title">Knowledge Base &amp; Skill Registry</h1>
          <p class="page-subtitle">Interactive Obsidian floating honeycomb explorer across ${fmtNum(kbTotal)} indexed records &amp; ${fmtNum(skills.length)} registered skills</p>
        </div>
        <div class="page-actions">
          <button type="button" class="btn btn-primary" id="btn-kb-open-vb">Open in Visual Brain ${_ic("arrow-right", 13)}</button>
        </div>
      </div>

      <!-- INTERACTIVE OBSIDIAN FLOATING HONEYCOMB GRAPH -->
      <section class="card kb-graph-card" aria-label="Obsidian Floating Honeycomb Knowledge Graph">
        <div class="kb-graph-toolbar">
          <div style="display:flex;align-items:center;gap:10px;">
            <strong style="font-size:13px;color:var(--text-primary);">Knowledge Graph Explorer</strong>
            <div class="seg-control" role="tablist" aria-label="Knowledge graph layout">
              <button type="button" class="seg-btn active" data-kb-layout="honeycomb">⬡ Floating Honeycomb</button>
              <button type="button" class="seg-btn" data-kb-layout="obsidian">✦ Obsidian Constellation</button>
            </div>
          </div>
          <div style="display:flex;align-items:center;gap:6px;">
            <span id="kb-active-filter-chip" class="badge st-info" style="display:none;"></span>
            <button type="button" class="btn btn-sm" id="btn-kb-clear-filter" style="display:none;">Clear Filter</button>
            <button type="button" class="btn btn-sm" id="btn-kb-zoom-in" title="Zoom in">+</button>
            <button type="button" class="btn btn-sm" id="btn-kb-fit" title="Reset view">Fit</button>
            <button type="button" class="btn btn-sm" id="btn-kb-zoom-out" title="Zoom out">−</button>
          </div>
        </div>
        <div class="kb-graph-stage" id="kb-graph-stage">
          <canvas id="kb-honeycomb-canvas" class="kb-graph-canvas"></canvas>
          <div id="kb-graph-tooltip" class="kb-graph-tooltip"></div>
          <div class="kb-graph-hud">
            <span class="legend-item"><span class="legend-dot" style="background:var(--accent-secondary);"></span>KB Core (${fmtCompact(kbTotal)})</span>
            <span class="legend-item"><span class="legend-dot" style="background:var(--accent-primary);"></span>Knowledge DBs (${kbDomains.length})</span>
            <span class="legend-item"><span class="legend-dot" style="background:var(--status-success);"></span>Skill Clusters (${skillCats.length})</span>
            <span style="color:var(--text-muted);">Click any hex to search/filter · Drag to pan · Scroll to zoom</span>
          </div>
        </div>
      </section>

      <div class="card" style="margin-bottom:16px;">
        <div class="card-header"><h2 class="card-title">Search Knowledge Base (SQLite FTS5)</h2></div>
        <div class="filter-bar">
          <input id="kb-query" class="input" style="flex:1;" placeholder="Search vulnerabilities, OWASP, IDOR, SQLi, JWT, Kubernetes, MASVS..." />
          <button id="btn-kb-search" class="btn btn-primary">Search KB</button>
        </div>
        <div id="kb-results"><p class="muted" style="margin:0;font-size:12px;">Click any floating Knowledge DB hex above or enter a topic to query SQLite FTS5.</p></div>
      </div>

      <div class="card" style="margin-bottom:16px;">
        <div class="card-header">
          <h2 class="card-title" id="kb-skills-heading">Registered Skills (${skills.length})</h2>
          <span class="mono" style="font-size:11.5px;color:var(--text-muted);">
            Enabled: ${ov.enabled_count || 0} · QA Verified: ${ov.tested_count || 0}${skParity.bundled_total ? ` · Built-In: ${fmtNum(skParity.bundled_total)} (${fmtNum(skParity.user_selectable_total || 67)} selectable + ${fmtNum(skParity.internal_runner_total || 10)} internal · ${skParity.in_sync ? "Synced" : "Drift"})` : ""}
          </span>
        </div>
        <div class="filter-bar">
          <input id="sk-search" class="input" style="flex:1;min-width:200px;" placeholder="Filter skills by name, source repo, trigger..." />
          <select id="sk-agent" class="select">
            <option value="">All Agents</option>
            ${Array.from(new Set(skills.map((s) => s.associated_agent).filter(Boolean))).sort().map((a) => `<option value="${esc(a)}">${esc(a)}</option>`).join("")}
          </select>
          <select id="sk-src" class="select">
            <option value="">All Sources</option>
            <option value="external_curated">Curated Upstream</option>
            <option value="strix_existing">Pre-Existing STRIX</option>
          </select>
          <select id="sk-stat" class="select">
            <option value="">All Statuses</option>
            <option value="enabled">Enabled</option>
            <option value="disabled">Disabled</option>
          </select>
        </div>
        <div class="table-wrap" style="max-height:440px;overflow-y:auto;">
          <table class="data-table">
            <thead><tr><th>Skill ID</th><th>Category</th><th>Agent</th><th>Source</th><th>Status</th><th>Actions</th></tr></thead>
            <tbody id="kb-skills-tbody"></tbody>
          </table>
        </div>
      </div>

      <div class="two-col-grid">
        <div class="card">
          <div class="card-header">
            <h2 class="card-title">Contextual Skill Routing Simulator</h2>
            <button type="button" class="btn btn-primary btn-sm" id="btn-run-route">Route Skills</button>
          </div>
          <div class="filter-bar">
            <input id="rt-target" class="input" style="flex:1;" value="https://api.example.local/graphql" />
            <input id="rt-instr" class="input" style="flex:1;" value="Discovered login, GraphQL API, and file upload" />
          </div>
          <pre id="rt-out" class="pre-code">Click "Route Skills" to test contextual agent &amp; skill selection...</pre>
        </div>
        <div class="card">
          <div class="card-header">
            <h2 class="card-title">Tracked Repositories &amp; Validation</h2>
            <div style="display:flex;gap:6px;">
              <button type="button" class="btn btn-sm" id="btn-chk-updates">Check Updates</button>
              <button type="button" class="btn btn-primary btn-sm" id="btn-reval-all">Revalidate All</button>
            </div>
          </div>
          <div class="table-wrap" style="max-height:240px;overflow-y:auto;">
            <table class="data-table">
              <thead><tr><th>Repository</th><th>Status / Version</th></tr></thead>
              <tbody>
                ${(ov.source_repositories || []).slice(0, 25).map((r) => `<tr><td class="mono" style="font-size:11.5px;">${esc(typeof r === "string" ? r : (r.name || r.repo || r.url || JSON.stringify(r)))}</td><td><span class="badge">${esc((typeof r === "object" && r && (r.version || r.status || r.license)) || "tracked")}</span></td></tr>`).join("") || `<tr><td colspan="2" class="muted">No tracked external repositories reported.</td></tr>`}
              </tbody>
            </table>
          </div>
          <pre id="kb-reval-out" class="pre-code" style="margin-top:8px;max-height:110px;">Snapshots: ${(ov.snapshots || []).length} · Recent events: ${esc((ov.history || []).slice(0, 3).map((h) => h.action || h.event || "event").join(", ") || "idle")}</pre>
        </div>
      </div>
    `;

    const renderSkillsTable = (catFilter = "") => {
      activeSkillCat = catFilter;
      const qSk = ($("sk-search") && $("sk-search").value || "").toLowerCase().trim();
      const agSk = ($("sk-agent") && $("sk-agent").value) || "";
      const srcSk = ($("sk-src") && $("sk-src").value) || "";
      const stSk = ($("sk-stat") && $("sk-stat").value) || "";
      const rows = skills.filter((s) => {
        if (catFilter && String(s.category || "") !== catFilter) return false;
        if (agSk && String(s.associated_agent || "") !== agSk) return false;
        if (srcSk && String(s.source_type || s.source || "") !== srcSk && !String(s.source || "").includes(srcSk)) return false;
        if (stSk === "enabled" && !s.enabled) return false;
        if (stSk === "disabled" && s.enabled) return false;
        if (qSk && !`${s.id || s.skill_id} ${s.category || ""} ${s.source || ""} ${s.associated_agent || ""}`.toLowerCase().includes(qSk)) return false;
        return true;
      });
      const tb = $("kb-skills-tbody");
      const hd = $("kb-skills-heading");
      const chip = $("kb-active-filter-chip");
      const clr = $("btn-kb-clear-filter");
      if (hd) hd.textContent = catFilter ? `Registered Skills — ${catFilter} (${rows.length})` : `Registered Skills (${rows.length})`;
      if (chip && clr) {
        if (catFilter) {
          chip.textContent = `Category: ${catFilter}`;
          chip.style.display = "inline-flex";
          clr.style.display = "inline-flex";
        } else {
          chip.style.display = "none";
          clr.style.display = "none";
        }
      }
      if (!tb) return;
      tb.innerHTML = rows.slice(0, 140).map((s) => {
        const sid = s.id || s.skill_id;
        return `
        <tr>
          <td class="mono">${esc(sid)}</td>
          <td><span class="badge">${esc(s.category || "—")}</span></td>
          <td class="mono" style="font-size:11.5px;color:var(--text-secondary);">${esc(s.associated_agent || "—")}</td>
          <td style="color:var(--text-muted);">${esc(s.source || "local")}</td>
          <td>${statusBadge(s.enabled ? "online" : "rejected")}</td>
          <td style="white-space:nowrap;">
            <button class="btn btn-sm" data-view-skill="${esc(sid)}">Inspect</button>
            <button class="btn btn-sm" data-toggle-skill="${esc(sid)}" data-next-enabled="${!s.enabled}">${s.enabled ? "Disable" : "Enable"}</button>
          </td>
        </tr>
      `;
      }).join("");
      tb.querySelectorAll("[data-view-skill]").forEach((btn) => {
        btn.onclick = async () => {
          const sid = btn.getAttribute("data-view-skill");
          try {
            const r = await apiGet(`/api/skills/${encodeURIComponent(sid)}/source`);
            openDrawer(`Skill — ${sid}`, `<pre class="mono" style="white-space:pre-wrap;font-size:12px;background:var(--surface-input);padding:12px;border-radius:6px;border:1px solid var(--border-default);">${esc(r.content || r.source || JSON.stringify(r, null, 2))}</pre>`);
          } catch (e) {
            toast(`Failed to load skill: ${e.message}`);
          }
        };
      });
      tb.querySelectorAll("[data-toggle-skill]").forEach((btn) => {
        btn.onclick = async () => {
          const sid = btn.getAttribute("data-toggle-skill");
          const nxt = btn.getAttribute("data-next-enabled") === "true";
          try {
            await apiPost(`/api/skills/${encodeURIComponent(sid)}/toggle`, { enabled: nxt });
            toast(`${nxt ? "Enabled" : "Disabled"} skill ${sid} (persisted in STRIX registry)`);
            invalidateCache("/api/overview");
            renderKnowledgePage();
          } catch (e) { toast(`Toggle failed: ${e.message}`); }
        };
      });
    };
    renderSkillsTable("");
    ["sk-search", "sk-agent", "sk-src", "sk-stat"].forEach((id) => {
      if ($(id)) $(id).addEventListener(id === "sk-search" ? "input" : "change", () => renderSkillsTable(activeSkillCat));
    });
    if ($("btn-run-route")) $("btn-run-route").onclick = async () => {
      try {
        const res = await apiPost("/api/route", { target: $("rt-target").value, instruction: $("rt-instr").value });
        $("rt-out").textContent = JSON.stringify(res, null, 2);
      } catch (e) { $("rt-out").textContent = `Route failed: ${e.message}`; }
    };
    if ($("btn-chk-updates")) $("btn-chk-updates").onclick = async () => {
      try {
        const res = await apiPost("/api/check-updates", {});
        $("kb-reval-out").textContent = JSON.stringify(res, null, 2);
        toast("Upstream update check finished");
      } catch (e) { toast(`Update check failed: ${e.message}`); }
    };
    if ($("btn-reval-all")) $("btn-reval-all").onclick = async () => {
      toast("Running skills integration revalidation...");
      try {
        const res = await apiPost("/api/revalidate", {});
        $("kb-reval-out").textContent = `RC=${res.returncode}\n${res.output || ""}`;
      } catch (e) { $("kb-reval-out").textContent = `Revalidate failed: ${e.message}`; }
    };

    const doKbSearch = async (overrideQ) => {
      const q = (overrideQ != null ? overrideQ : $("kb-query").value).trim();
      if (!q) return;
      if ($("kb-query")) $("kb-query").value = q;
      $("kb-results").innerHTML = `<div class="skeleton-line"></div>`;
      try {
        const res = await apiGet(`/api/kb/search?q=${encodeURIComponent(q)}&limit=12`);
        const hits = res.results || res.hits || [];
        $("kb-results").innerHTML = hits.length ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Document</th><th>Source / Category</th><th>Snippet</th></tr></thead><tbody>${hits.map((h) => `<tr><td class="mono">${esc(h.title || h.id || "—")}</td><td><span class="badge">${esc(h.category || h.source || "kb")}</span></td><td style="color:var(--text-secondary);">${esc((h.snippet || h.content || "").slice(0, 180))}</td></tr>`).join("")}</tbody></table></div>` : `<div class="state-box"><p>No KB matches for "${esc(q)}".</p></div>`;
      } catch (e) {
        $("kb-results").innerHTML = `<div class="state-box"><p>${esc(e.message)}</p></div>`;
      }
    };
    $("btn-kb-search").onclick = () => doKbSearch();
    $("kb-query").onkeydown = (e) => { if (e.key === "Enter") doKbSearch(); };
    $("btn-kb-clear-filter").onclick = () => renderSkillsTable("");
    $("btn-kb-open-vb").onclick = () => {
      state.brainMode = "knowledge";
      navigate("visual-brain");
    };

    // ------------------------- 60 FPS OBSIDIAN FLOATING HONEYCOMB ENGINE -------------------------
    const canvas = $("kb-honeycomb-canvas");
    const stage = $("kb-graph-stage");
    const tip = $("kb-graph-tooltip");
    if (!canvas || !stage) return;
    const ctx = canvas.getContext("2d");

    // Build real graph nodes & edges
    const nodes = [];
    const edges = [];
    const hexR = 52;
    const dxHex = hexR * 2.12;
    const dyHex = hexR * 1.86;

    // Axial honeycomb coordinates around center (0,0)
    const ring1Axial = [[1,0],[0,1],[-1,1],[-1,0],[0,-1],[1,-1],[2,-1]];
    const ring2Axial = [
      [2,0],[1,1],[0,2],[-1,2],[-2,2],[-2,1],[-2,0],[-1,-1],[0,-2],[1,-2],[2,-2],[3,-1],[-3,1],[3,-2]
    ];
    const axialToXY = (q, r) => [
      dxHex * (q + r * 0.5),
      dyHex * r,
    ];

    // Core node
    nodes.push({
      id: "core",
      kind: "core",
      label: "STRIX KB",
      sub: fmtCompact(kbTotal) + " docs",
      desc: `Unified FTS5 Knowledge Core · ${fmtNum(kbTotal)} indexed records across ${kbDomains.length} SQLite databases`,
      r: 50,
      hx: 0, hy: 0,
      ox: 0, oy: 0,
      x: 0, y: 0,
      phase: 0,
      amp: 2.2,
    });

    // Ring 1: Real Knowledge Databases
    kbDomains.forEach((kd, idx) => {
      const [aq, ar] = ring1Axial[idx % ring1Axial.length];
      const [hx, hy] = axialToXY(aq, ar);
      const ang = (idx / kbDomains.length) * Math.PI * 2 - Math.PI / 2;
      const ox = Math.cos(ang) * 145;
      const oy = Math.sin(ang) * 115;
      nodes.push({
        id: kd.id,
        kind: "db",
        label: kd.label,
        sub: fmtCompact(kd.count),
        desc: `${kd.desc} (${fmtNum(kd.count)} records) — click to query`,
        query: kd.query,
        r: 40,
        hx, hy, ox, oy, x: hx, y: hy,
        phase: idx * 0.9 + 0.4,
        amp: 4.5,
      });
      edges.push({ a: "core", b: kd.id });
    });

    // Ring 2: Real Skill Categories
    skillCats.slice(0, 14).forEach(([cat, cnt], idx) => {
      const [aq, ar] = ring2Axial[idx % ring2Axial.length];
      const [hx, hy] = axialToXY(aq, ar);
      const ang = (idx / Math.min(14, skillCats.length)) * Math.PI * 2 - Math.PI / 2 + 0.22;
      const ox = Math.cos(ang) * 330;
      const oy = Math.sin(ang) * 185;
      const parentDb = kbDomains[idx % kbDomains.length].id;
      const cleanLabel = String(cat).replace(/^[A-Z]\.\s*/, "").trim();
      nodes.push({
        id: "cat-" + cat,
        kind: "skill",
        cat,
        label: cleanLabel,
        sub: `${cnt} skills`,
        desc: `${cnt} registered STRIX skills in "${cat}" — click to filter table`,
        r: 42,
        hx, hy, ox, oy, x: hx, y: hy,
        phase: idx * 0.7 + 1.2,
        amp: 6.0,
      });
      edges.push({ a: parentDb, b: "cat-" + cat });
      if (idx > 0) edges.push({ a: "cat-" + skillCats[(idx - 1) % skillCats.length][0], b: "cat-" + cat, soft: true });
    });

    const nodeById = Object.fromEntries(nodes.map((n) => [n.id, n]));
    const neighbors = {};
    nodes.forEach((n) => { neighbors[n.id] = new Set([n.id]); });
    edges.forEach((e) => {
      if (neighbors[e.a]) neighbors[e.a].add(e.b);
      if (neighbors[e.b]) neighbors[e.b].add(e.a);
    });

    let layoutMode = "honeycomb"; // honeycomb | obsidian
    let camX = 0, camY = 0, zoom = 0.96, targetZoom = 0.96;
    let dragging = false, dragMoved = false, lastMX = 0, lastMY = 0;
    let hoverNode = null;
    let selectedId = null;

    function resize() {
      const dpr = Math.min(2, window.devicePixelRatio || 1);
      const w = stage.clientWidth || 960;
      const h = stage.clientHeight || 440;
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    }
    resize();

    function drawHexPath(x, y, rad) {
      ctx.beginPath();
      for (let i = 0; i < 6; i++) {
        const a = (Math.PI / 3) * i - Math.PI / 6; // pointy-top honeycomb
        const px = x + rad * Math.cos(a);
        const py = y + rad * Math.sin(a);
        if (i === 0) ctx.moveTo(px, py); else ctx.lineTo(px, py);
      }
      ctx.closePath();
    }

    function screenToWorld(sx, sy) {
      const w = stage.clientWidth || 960;
      const h = stage.clientHeight || 440;
      return [(sx - w / 2) / zoom - camX, (sy - h / 2) / zoom - camY];
    }

    function hitTest(wx, wy) {
      for (let i = nodes.length - 1; i >= 0; i--) {
        const n = nodes[i];
        const dx = wx - n.x, dy = wy - n.y;
        if (dx * dx + dy * dy <= n.r * n.r) return n;
      }
      return null;
    }

    function getTokens() {
      const cs = getComputedStyle(document.documentElement);
      const g = (k, fb) => (cs.getPropertyValue(k) || "").trim() || fb;
      return {
        bg: g("--graph-background", "#100C11"),
        surface: g("--surface-primary", "#231A23"),
        elev: g("--surface-elevated", "#34232F"),
        border: g("--border-default", "#49323F"),
        borderHi: g("--border-strong", "#6A475B"),
        accent1: g("--accent-primary", "#93445E"),
        accent2: g("--accent-secondary", "#C49A87"),
        text: g("--text-primary", "#F0E9E7"),
        textSec: g("--text-secondary", "#A99EA8"),
        success: g("--status-success", "#4DBB91"),
        grid: g("--chart-grid", "rgba(73,50,63,0.35)"),
      };
    }

    let startTs = performance.now();
    function frame(now) {
      if (state.route !== "knowledge" || !document.body.contains(canvas)) {
        _kbRafId = null;
        return;
      }
      const reduced = document.documentElement.getAttribute("data-reduced-motion") === "true";
      const t = reduced ? 0 : (now - startTs) / 1000;
      const w = stage.clientWidth || 960;
      const h = stage.clientHeight || 440;
      const tk = getTokens();

      // Smooth zoom & morph interpolation
      zoom += (targetZoom - zoom) * 0.14;
      nodes.forEach((n) => {
        const tx = layoutMode === "honeycomb" ? n.hx : n.ox;
        const ty = layoutMode === "honeycomb" ? n.hy : n.oy;
        const bobX = reduced ? 0 : Math.cos(t * 0.75 + n.phase) * (n.amp * 0.55);
        const bobY = reduced ? 0 : Math.sin(t * 1.05 + n.phase) * n.amp;
        n.x += ((tx + bobX) - n.x) * 0.12;
        n.y += ((ty + bobY) - n.y) * 0.12;
      });

      // Background
      ctx.fillStyle = tk.bg;
      ctx.fillRect(0, 0, w, h);

      // Subtle architectural dot grid
      ctx.fillStyle = tk.grid;
      const step = 36;
      for (let gx = (w / 2 + camX * zoom) % step; gx < w; gx += step) {
        for (let gy = (h / 2 + camY * zoom) % step; gy < h; gy += step) {
          ctx.fillRect(gx, gy, 1.3, 1.3);
        }
      }

      ctx.save();
      ctx.translate(w / 2, h / 2);
      ctx.scale(zoom, zoom);
      ctx.translate(camX, camY);

      const focusId = (hoverNode && hoverNode.id) || selectedId;
      const focusSet = focusId ? neighbors[focusId] : null;

      // Obsidian curved synapse edges
      edges.forEach((e) => {
        const na = nodeById[e.a], nb = nodeById[e.b];
        if (!na || !nb) return;
        const isLit = focusId && (e.a === focusId || e.b === focusId);
        const isDim = focusId && !isLit;
        ctx.beginPath();
        const mx = (na.x + nb.x) / 2;
        const my = (na.y + nb.y) / 2 - (e.soft ? 10 : 14);
        ctx.moveTo(na.x, na.y);
        ctx.quadraticCurveTo(mx, my, nb.x, nb.y);
        ctx.strokeStyle = isLit ? tk.accent2 : (e.soft ? tk.grid : tk.border);
        ctx.globalAlpha = isDim ? 0.14 : (isLit ? 0.92 : (e.soft ? 0.35 : 0.65));
        ctx.lineWidth = isLit ? 2.1 : (e.soft ? 0.9 : 1.25);
        ctx.stroke();
      });
      ctx.globalAlpha = 1;

      // Floating Honeycomb Hexes / Obsidian Nodes
      nodes.forEach((n) => {
        const isFocus = focusId === n.id;
        const isNeighbor = !focusSet || focusSet.has(n.id);
        ctx.save();
        ctx.globalAlpha = isNeighbor ? 1 : 0.26;

        const rad = n.r * (isFocus ? 1.07 : 1);
        const accent = n.kind === "core" ? tk.accent2 : (n.kind === "db" ? tk.accent1 : tk.success);

        if (layoutMode === "honeycomb") {
          // Crisp layered honeycomb hexagon
          drawHexPath(n.x, n.y, rad);
          ctx.fillStyle = isFocus ? tk.elev : tk.surface;
          ctx.fill();
          ctx.lineWidth = isFocus ? 2.2 : (n.kind === "core" ? 1.8 : 1.2);
          ctx.strokeStyle = isFocus ? tk.accent2 : accent;
          ctx.stroke();

          // Subtle inner hex bezel
          drawHexPath(n.x, n.y, rad - 5);
          ctx.lineWidth = 0.7;
          ctx.strokeStyle = tk.border;
          ctx.stroke();
        } else {
          // Obsidian Constellation floating circular node
          ctx.beginPath();
          ctx.arc(n.x, n.y, rad * 0.84, 0, Math.PI * 2);
          ctx.fillStyle = isFocus ? tk.elev : tk.surface;
          ctx.fill();
          ctx.lineWidth = isFocus ? 2.4 : 1.5;
          ctx.strokeStyle = isFocus ? tk.accent2 : accent;
          ctx.stroke();
        }

        // Top indicator pip
        ctx.beginPath();
        ctx.arc(n.x, n.y - rad * 0.48, 3, 0, Math.PI * 2);
        ctx.fillStyle = accent;
        ctx.fill();

        // Node title & count
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillStyle = tk.text;
        ctx.font = `${n.kind === "core" ? "700 12px" : "600 10.5px"} Inter, sans-serif`;
        const lbl = n.label.length > 14 ? n.label.slice(0, 13) + "…" : n.label;
        ctx.fillText(lbl, n.x, n.y - 4);

        ctx.fillStyle = isFocus ? tk.accent2 : tk.textSec;
        ctx.font = `600 10px "JetBrains Mono", monospace`;
        ctx.fillText(n.sub, n.x, n.y + 12);

        ctx.restore();
      });

      ctx.restore();
      if (!canvas.isConnected || state.route !== "knowledge") {
        _kbRafId = null;
        return;
      }
      if (!document.hidden && (dragging || hoverNode || _kbFrameBudget > 0)) {
        _kbFrameBudget = Math.max(0, _kbFrameBudget - 1);
        _kbRafId = requestAnimationFrame(frame);
      } else {
        _kbRafId = null;
      }
    }

    let _kbFrameBudget = 90;
    function _wakeKbLoop() {
      _kbFrameBudget = 45;
      if (!_kbRafId && canvas.isConnected && state.route === "knowledge") {
        _kbRafId = requestAnimationFrame(frame);
      }
    }
    _kbRafId = requestAnimationFrame(frame);

    // Canvas mouse interactions
    canvas.onmousemove = (ev) => {
      _wakeKbLoop();
      const rect = canvas.getBoundingClientRect();
      const sx = ev.clientX - rect.left;
      const sy = ev.clientY - rect.top;
      if (dragging) {
        const dx = (ev.clientX - lastMX) / zoom;
        const dy = (ev.clientY - lastMY) / zoom;
        if (Math.abs(dx) > 1 || Math.abs(dy) > 1) dragMoved = true;
        camX += dx;
        camY += dy;
        lastMX = ev.clientX;
        lastMY = ev.clientY;
        return;
      }
      const [wx, wy] = screenToWorld(sx, sy);
      const hit = hitTest(wx, wy);
      hoverNode = hit;
      canvas.style.cursor = hit ? "pointer" : "grab";
      if (hit && tip) {
        tip.innerHTML = `<div style="font-weight:600;margin-bottom:2px;">${esc(hit.label)} <span class="mono" style="color:var(--accent-secondary);">(${esc(hit.sub)})</span></div><div style="font-size:11.5px;color:var(--text-secondary);">${esc(hit.desc)}</div>`;
        tip.classList.add("visible");
      } else if (tip) {
        tip.classList.remove("visible");
      }
    };
    canvas.onmousedown = (ev) => { dragging = true; dragMoved = false; lastMX = ev.clientX; lastMY = ev.clientY; _wakeKbLoop(); };
    if (window.__strixKbMouseUp) {
      window.removeEventListener("mouseup", window.__strixKbMouseUp);
    }
    window.__strixKbMouseUp = () => { dragging = false; };
    window.addEventListener("mouseup", window.__strixKbMouseUp);
    canvas.onclick = (ev) => {
      if (dragMoved) return;
      const rect = canvas.getBoundingClientRect();
      const [wx, wy] = screenToWorld(ev.clientX - rect.left, ev.clientY - rect.top);
      const hit = hitTest(wx, wy);
      if (!hit) { selectedId = null; return; }
      selectedId = hit.id;
      if (hit.kind === "skill" && hit.cat) {
        renderSkillsTable(hit.cat);
        toast(`Filtered skills: ${hit.cat}`);
      } else if (hit.kind === "db" && hit.query) {
        doKbSearch(hit.query);
        toast(`Querying ${hit.label}...`);
      } else if (hit.kind === "core") {
        renderSkillsTable("");
      }
    };
    canvas.onwheel = (ev) => {
      ev.preventDefault();
      targetZoom = Math.max(0.45, Math.min(2.0, targetZoom * (ev.deltaY < 0 ? 1.12 : 0.89)));
    };

    container.querySelectorAll("[data-kb-layout]").forEach((btn) => {
      btn.onclick = () => {
        layoutMode = btn.getAttribute("data-kb-layout");
        container.querySelectorAll("[data-kb-layout]").forEach((x) => x.classList.toggle("active", x === btn));
      };
    });
    $("btn-kb-zoom-in").onclick = () => { targetZoom = Math.min(2.0, targetZoom * 1.18); };
    $("btn-kb-zoom-out").onclick = () => { targetZoom = Math.max(0.45, targetZoom * 0.84); };
    $("btn-kb-fit").onclick = () => { camX = 0; camY = 0; targetZoom = 0.88; selectedId = null; };
  }

  // ------------------------- PAGE 13: CTF BRAIN -------------------------
  async function renderCtfPage(myToken) {
    const container = $("page-container");
    container.classList.remove("flush");
    const [st, chs, ctfTools, ctfKb, ctfOv, ctfInv] = await Promise.all([
      apiGet("/api/ctf/status").catch(_nonAbort(() => ({}))),
      apiGet("/api/ctf/challenges").catch(_nonAbort(() => ({ challenges: [] }))),
      apiGet("/api/ctf/tools").catch(_nonAbort(() => ({ tools: [] }))),
      apiGet("/api/ctf/knowledge?limit=40").catch(_nonAbort(() => ({ lessons: [], edu_concepts: [] }))),
      apiGet("/api/ctf/overview").catch(_nonAbort(() => ({ sessions: [], verification_totals: {} }))),
      apiGet("/api/ctf/inventory-reconciliation").catch(_nonAbort(() => ({ mcp_policy: { mounted_servers: [] }, reconciliation: {} }))),
    ]);
    if (myToken !== undefined && myToken !== state.renderToken) return;
    const sm = st.summary || {};
    const ti = st.tool_inventory || {};
    const list = st.challenges || chs.challenges || [];
    const flags = st.recent_flags || [];
    const failedHyps = st.failed_hypotheses || [];
    const lessons = st.shared_lessons || [];
    const ctfToolList = ctfTools.tools || ctfTools.installed_tools || [];
    const eduConcepts = ctfKb.edu_concepts || ctfKb.educational_concepts || [];
    const ctfLessonsKb = ctfKb.lessons || ctfKb.knowledge || [];
    const ctfSessions = ctfOv.sessions || [];
    const mcpServers = (ctfInv.mcp_policy && ctfInv.mcp_policy.mounted_servers) || [];
    const tab = state.ctfTab || "sessions";

    container.innerHTML = `
      <div class="page-header">
        <div>
          <h1 class="page-title">Hybrid STRIX CTF — Intelligence &amp; Session Brain</h1>
          <p class="page-subtitle">Isolated CTF training &amp; competition intelligence workspace (${esc(ctfOv.edition || "STRIX Hybrid CTF V1 (V1.0.0)")}) · 0 persistent agent daemons</p>
        </div>
        <div class="page-actions">
          <span class="badge ${st.ctf_mode_enabled !== false ? "st-verified" : "st-pending"}" id="ctf-mode-badge">${st.ctf_mode_enabled !== false ? "CTF MODE: ENABLED" : "CTF MODE: STANDBY"}</span>
          <button type="button" class="btn btn-sm" id="btn-ctf-mode-toggle">${st.ctf_mode_enabled !== false ? "Disable CTF Mode" : "Enable CTF Mode"}</button>
          <span class="badge st-info">Enterprise Isolation: Verified</span>
          <button class="btn btn-primary" id="btn-open-ctf-graph">Open CTF Brain Graph ${_ic("arrow-right", 13)}</button>
        </div>
      </div>
      <div class="kpi-row-5" style="margin-bottom:16px;">
        <div class="kpi-card"><div class="kpi-label">Recorded CTF Sessions</div><div class="kpi-value">${fmtNum(ctfOv.sessions_count ?? ctfSessions.length)}</div><div class="kpi-delta">${fmtNum(ctfOv.total_challenges || 0)} documented challenges</div></div>
        <div class="kpi-card"><div class="kpi-label">Verified Flags (7-State)</div><div class="kpi-value">${fmtNum(ctfOv.verified_flags ?? (sm.valid_flags || 0))}</div><div class="kpi-delta">${fmtNum(ctfOv.unverified_flags ?? (sm.candidate_flags || 0))} unverified candidates</div></div>
        <div class="kpi-card"><div class="kpi-label">Read-Only CTF KB Docs</div><div class="kpi-value">${fmtNum(ctfOv.knowledge_base_total || 33755)}</div><div class="kpi-delta">strix_kb + ctf_expanded (?mode=ro)</div></div>
        <div class="kpi-card"><div class="kpi-label">CTF Tools Available</div><div class="kpi-value">${fmtNum(ti.installed ?? (Array.isArray(ctfToolList) ? ctfToolList.length : Object.keys(ctfToolList || {}).length))}</div><div class="kpi-delta">of ${fmtNum(ti.total_cataloged ?? 0)} cataloged</div></div>
        <div class="kpi-card"><div class="kpi-label">Active Agent Daemons</div><div class="kpi-value">${fmtNum(ctfOv.active_daemons ?? 0)}</div><div class="kpi-delta">Router :${esc(String((ctfOv.services && ctfOv.services.router_port) || "9192"))} ${(ctfOv.services && ctfOv.services.router_online) ? "ONLINE" : "STANDBY"}</div></div>
      </div>
      <div class="card" id="ctf-intelligence-panel">
        <div class="tabs-bar" role="tablist">
          <button type="button" class="tab-btn ${tab === "sessions" ? "active" : ""}" data-ctf-tab="sessions">Sessions &amp; Docs (${ctfSessions.length})</button>
          <button type="button" class="tab-btn ${tab === "challenges" ? "active" : ""}" data-ctf-tab="challenges">Challenges (${list.length})</button>
          <button type="button" class="tab-btn ${tab === "flags" ? "active" : ""}" data-ctf-tab="flags">Flag Candidates (${flags.length})</button>
          <button type="button" class="tab-btn ${tab === "inventory" ? "active" : ""}" data-ctf-tab="inventory">MCP &amp; Stems (${mcpServers.length})</button>
          <button type="button" class="tab-btn ${tab === "lessons" ? "active" : ""}" data-ctf-tab="lessons">Reusable Lessons (${lessons.length})</button>
          <button type="button" class="tab-btn ${tab === "failed" ? "active" : ""}" data-ctf-tab="failed">Failed Hypotheses (${failedHyps.length})</button>
          <button type="button" class="tab-btn ${tab === "tools" ? "active" : ""}" data-ctf-tab="tools">CTF Tools (${Array.isArray(ctfToolList) ? ctfToolList.length : (ctfToolList && typeof ctfToolList === "object" ? Object.keys(ctfToolList).length : 0)})</button>
          <button type="button" class="tab-btn ${tab === "edu-kb" ? "active" : ""}" data-ctf-tab="edu-kb">Educational CTF KB (${fmtNum(ctfKb.total_curated_ctf_kb_docs || (eduConcepts.length + ctfLessonsKb.length))})</button>
        </div>

        <div class="tab-panel-smooth">
          ${tab === "sessions" ? (ctfSessions.length ? `
            <div class="table-wrap">
              <table class="data-table">
                <thead><tr><th>Session Name</th><th>Challenges</th><th>Verified</th><th>Unverified</th><th>Updated</th><th>Downloads</th></tr></thead>
                <tbody>
                  ${ctfSessions.map((s) => {
                    const sc = s.status_counts || {};
                    const sn = encodeURIComponent(s.session_name || "");
                    return `<tr>
                      <td class="cell-id">${esc(s.session_name || "—")}</td>
                      <td>${fmtNum(s.challenge_count || 0)}</td>
                      <td><span class="badge st-verified">${fmtNum((sc.SOLVED_VERIFIED || 0) + (sc.FLAG_FOUND_UNSUBMITTED || 0))}</span></td>
                      <td><span class="badge st-pending">${fmtNum(sc.FLAG_UNVERIFIED || 0)}</span></td>
                      <td class="mono" style="color:var(--text-muted);">${esc(fmtTime(s.updated_at_utc))}</td>
                      <td>
                        <button type="button" class="btn btn-xs" data-open-ctf-session="${esc(s.session_name || "")}">Writeups</button>
                        ${s.has_summary_md ? `<a class="btn btn-xs" href="/api/ctf/sessions/${sn}/download/Session_Summary.md" download>MD</a>` : ""}
                        ${s.has_report_html ? `<a class="btn btn-xs" href="/api/ctf/sessions/${sn}/download/Session_Report.html" target="_blank">HTML</a>` : ""}
                        ${s.has_report_pdf ? `<a class="btn btn-xs" href="/api/ctf/sessions/${sn}/download/Session_Report.pdf" download>PDF</a>` : ""}
                      </td>
                    </tr>`;
                  }).join("")}
                </tbody>
              </table>
            </div>
          ` : `<div class="state-box"><p>No operator CTF sessions recorded yet under <code>~/Desktop/${esc(ctfOv.desktop_root_name || "Strix_Hybrid-CTF_V1")}/</code>. Start with <code>bin/strix --session My_CTF_2026</code>.</p></div>`) : ""}

          ${tab === "inventory" ? `
            <div class="table-wrap" style="margin-bottom:14px;">
              <table class="data-table">
                <thead><tr><th>Mounted CTF MCP Server</th><th>Registered</th><th>Permitted</th><th>Restricted (Policy)</th></tr></thead>
                <tbody>
                  ${mcpServers.map((m) => `<tr>
                    <td class="cell-id">${esc(m.name)}</td>
                    <td>${fmtNum(m.registered)}</td>
                    <td><span class="badge st-verified">${fmtNum(m.permitted)}</span></td>
                    <td><span class="badge st-muted">${fmtNum(m.restricted)}</span></td>
                  </tr>`).join("")}
                </tbody>
              </table>
            </div>
            <pre class="pre-code" style="max-height:360px;">${esc(JSON.stringify(ctfInv.reconciliation || {}, null, 2))}</pre>
          ` : ""}
          ${tab === "challenges" ? (list.length ? `
            <div class="table-wrap">
              <table class="data-table">
                <thead><tr><th>Challenge ID</th><th>Title</th><th>Category</th><th>Agent</th><th>Stage</th><th>Status</th><th>Writeup</th></tr></thead>
                <tbody>
                  ${list.map((c) => {
                    const hasWr = Boolean(c.session_name && c.report_basename);
                    const cSn = encodeURIComponent(c.session_name || "");
                    const cRb = encodeURIComponent(c.report_basename || "");
                    return `
                    <tr>
                      <td class="cell-id">${esc(c.challenge_id || c.id || "—")}</td>
                      <td style="font-weight:500;">${esc(c.title || c.name || "—")}</td>
                      <td><span class="badge">${esc(c.category || "ctf")}</span></td>
                      <td class="mono" style="font-size:11px;color:var(--text-secondary);">${esc(c.contributor_id || "—")}</td>
                      <td class="mono" style="color:var(--text-secondary);">${esc(c.stage || "—")}</td>
                      <td>${statusBadge(c.status || "recorded")}</td>
                      <td style="white-space:nowrap;">${hasWr ? `<button type="button" class="btn btn-xs" data-ctf-prev="${esc(c.session_name)}|${esc(c.report_file || c.report_basename)}|${esc(c.report_basename)}">Preview</button> <a class="btn btn-xs" href="/api/ctf/sessions/${cSn}/download/${cRb}" download>.MD</a>` : "—"}</td>
                    </tr>`;
                  }).join("")}
                </tbody>
              </table>
            </div>
          ` : `<div class="state-box"><p>No CTF challenges recorded in isolated <code>ctf_projects/</code> workspace.</p></div>`) : ""}

          ${tab === "flags" ? (flags.length ? `
            <div class="table-wrap">
              <table class="data-table">
                <thead><tr><th>Candidate ID</th><th>Challenge</th><th>Discovery Method</th><th>Format Match</th><th>Validation</th><th>Confidence</th><th>Writeup</th></tr></thead>
                <tbody>
                  ${flags.map((fl) => {
                    const hasWr = Boolean(fl.session_name && fl.report_basename);
                    const fSn = encodeURIComponent(fl.session_name || "");
                    const fRb = encodeURIComponent(fl.report_basename || "");
                    return `
                    <tr>
                      <td class="cell-id">${esc(fl.candidate_id || "—")}</td>
                      <td class="mono">${esc(fl.challenge_id || "—")}</td>
                      <td><span class="badge">${esc(fl.discovery_method || "—")}</span></td>
                      <td>${fl.format_matched ? `<span class="badge st-verified">Matched</span>` : `<span class="badge st-muted">No</span>`}</td>
                      <td>${statusBadge(fl.validation_status || "candidate")}</td>
                      <td class="mono">${fl.confidence != null ? `${Math.round(Number(fl.confidence) * 100)}%` : "—"}</td>
                      <td style="white-space:nowrap;">${hasWr ? `<button type="button" class="btn btn-xs" data-ctf-prev="${esc(fl.session_name)}|${esc(fl.report_file || fl.report_basename)}|${esc(fl.report_basename)}">Preview</button> <a class="btn btn-xs" href="/api/ctf/sessions/${fSn}/download/${fRb}" download>.MD</a>` : "—"}</td>
                    </tr>`;
                  }).join("")}
                </tbody>
              </table>
            </div>
          ` : `<div class="state-box"><p>No flag candidates recorded yet.</p></div>`) : ""}

          ${tab === "lessons" ? (lessons.length ? `
            <div class="table-wrap" style="max-height:480px;overflow-y:auto;">
              <table class="data-table">
                <thead><tr><th>Category</th><th>Reusable Lesson</th><th>Tools</th><th class="num">Successes</th></tr></thead>
                <tbody>
                  ${lessons.map((ls) => `
                    <tr>
                      <td><span class="badge">${esc(ls.category || "general")}</span></td>
                      <td style="color:var(--text-primary);">${esc(ls.reusable_lesson || "—")}</td>
                      <td class="mono" style="color:var(--text-muted);font-size:11px;">${esc((ls.tools_used || []).join(", ") || "—")}</td>
                      <td class="num mono">${fmtNum(ls.success_count || 0)}</td>
                    </tr>
                  `).join("")}
                </tbody>
              </table>
            </div>
          ` : `<div class="state-box"><p>No reusable CTF lessons recorded yet.</p></div>`) : ""}

          ${tab === "failed" ? (failedHyps.length ? `
            <div class="table-wrap">
              <table class="data-table">
                <thead><tr><th>Hypothesis</th><th>Category</th><th>Specialist</th><th>Failure Reason</th></tr></thead>
                <tbody>
                  ${failedHyps.map((fh) => `
                    <tr>
                      <td style="font-weight:500;">${esc(fh.title || fh.hypothesis_id)}</td>
                      <td><span class="badge">${esc(fh.category || "ctf")}</span></td>
                      <td class="mono">${esc(fh.specialist_id || "—")}</td>
                      <td style="color:var(--text-secondary);">${esc(fh.failure_reason || fh.rationale || "—")}</td>
                    </tr>
                  `).join("")}
                </tbody>
              </table>
            </div>
          ` : `<div class="state-box"><p>No failed CTF hypotheses logged.</p></div>`) : ""}

          ${tab === "tools" ? `
            <pre class="pre-code" style="max-height:480px;">${esc(JSON.stringify(ctfTools, null, 2))}</pre>
          ` : ""}

          ${tab === "edu-kb" ? `
            ${eduConcepts.length ? `
              <div class="table-wrap" style="max-height:460px;overflow-y:auto;margin-bottom:12px;">
                <table class="data-table">
                  <thead><tr><th>Concept</th><th>Category</th><th>Difficulty</th><th>CWE / Repo</th></tr></thead>
                  <tbody>
                    ${eduConcepts.map((c) => `
                      <tr>
                        <td style="font-weight:500;">${esc(c.concept_name || c.title || c.record_id || "—")}</td>
                        <td><span class="badge">${esc(c.knowledge_category || c.category || "ctf")}</span></td>
                        <td class="mono">${esc(c.difficulty || "—")}</td>
                        <td class="mono" style="font-size:11px;color:var(--text-muted);">${esc(c.source_repository || c.source_repo || c.cwe_references || "—")}</td>
                      </tr>
                    `).join("")}
                  </tbody>
                </table>
              </div>
            ` : `<pre class="pre-code" style="max-height:460px;">${esc(JSON.stringify(ctfKb, null, 2))}</pre>`}
          ` : ""}
        </div>
      </div>
    `;
    if ($("btn-ctf-mode-toggle")) {
      $("btn-ctf-mode-toggle").onclick = async () => {
        try {
          const r = await apiPost("/api/ctf/mode", { enabled: !st.ctf_mode_enabled });
          toast(`CTF Mode ${r.ctf_mode_enabled ? "ENABLED" : "DISABLED"}`);
          invalidateCache("/api/ctf/");
          renderCtfPage();
        } catch (e) { toast(`CTF mode switch failed: ${e.message}`); }
      };
    }
    container.querySelectorAll("[data-ctf-tab]").forEach((b) => {
      b.onclick = () => { state.ctfTab = b.getAttribute("data-ctf-tab"); renderCtfPage(); };
    });
    container.querySelectorAll("[data-open-ctf-session]").forEach((b) => {
      b.onclick = () => { state.ctfTab = "challenges"; renderCtfPage(); };
    });
    container.querySelectorAll("[data-ctf-prev]").forEach((b) => {
      b.onclick = async () => {
        const parts = String(b.getAttribute("data-ctf-prev") || "").split("|");
        const sn = parts[0] || "";
        const rf = parts[1] || "";
        const rb = parts[2] || rf;
        if (!sn || !rf) return;
        try {
          const rp = `ctf_session/${sn}/${rf}`;
          const dlUrl = `/api/ui/reports/download?rel_path=${encodeURIComponent(rp)}`;
          if (!window.StrixMarkdownPreview) {
            await _ensureLazyScript("/enterprise-ui/docs-studio.js?v=1.0.7").catch(() => {});
          }
          const p = await apiGet(`/api/ui/reports/preview?rel_path=${encodeURIComponent(rp)}`);
          const rawTxt = String(p.content || "");
          const hasMd = window.StrixMarkdownPreview && typeof window.StrixMarkdownPreview.toHtml === "function";
          openDrawer(`Challenge Writeup — ${p.name || rb}`, `
            <div style="display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin-bottom:10px;">
              ${hasMd ? `<button type="button" class="btn btn-sm btn-primary" id="ctf-md-fmt">Formatted</button><button type="button" class="btn btn-sm" id="ctf-md-raw">Raw Markdown</button>` : ""}
              <a class="btn btn-sm" style="text-decoration:none;margin-left:auto;" href="${esc(dlUrl)}" download>Download MD</a>
            </div>
            ${p.truncated ? `<div class="notice-warn" style="margin-bottom:8px;font-size:12px;">Preview truncated at 256 KiB — use Download MD for the full file.</div>` : ""}
            <div id="ctf-md-host">${hasMd ? window.StrixMarkdownPreview.toHtml(rawTxt) : `<pre class="mono" style="white-space:pre-wrap;font-size:12px;background:var(--surface-input);padding:12px;border-radius:6px;border:1px solid var(--border-default);">${esc(rawTxt)}</pre>`}</div>
          `);
          if (hasMd) {
            const db = $("drawer-body");
            const mh = db && db.querySelector("#ctf-md-host");
            const bf = db && db.querySelector("#ctf-md-fmt");
            const br = db && db.querySelector("#ctf-md-raw");
            if (bf && mh) bf.onclick = () => { mh.innerHTML = window.StrixMarkdownPreview.toHtml(rawTxt); bf.classList.add("btn-primary"); if (br) br.classList.remove("btn-primary"); };
            if (br && mh) br.onclick = () => { mh.innerHTML = `<pre class="mono" style="white-space:pre-wrap;font-size:12px;background:var(--surface-input);padding:12px;border-radius:6px;border:1px solid var(--border-default);">${esc(rawTxt)}</pre>`; br.classList.add("btn-primary"); if (bf) bf.classList.remove("btn-primary"); };
          }
        } catch (e) {
          toast(`Preview failed: ${e.message}`);
        }
      };
    });
    $("btn-open-ctf-graph").onclick = () => {
      state.brainMode = "ctf";
      navigate("visual-brain");
    };
  }

  // ------------------------- PAGE 14: MODEL ROUTER -------------------------
  async function renderRouterPage(myToken) {
    const container = $("page-container");
    container.classList.remove("flush");
    const st = await apiGet("/api/ui/router-status");
    if (myToken !== undefined && myToken !== state.renderToken) return;
    state.routerStatus = st;
    if (!st.online) {
      container.innerHTML = `<div class="page-header"><h1 class="page-title">Model Router</h1></div><div class="state-box"><h4>Model Router Offline</h4><p>${esc(st.error)}</p></div>`;
      return;
    }
    const ss = st.state_summary || {};
    const queue = st.queue || [];
    const rq = state.routerFilter.q.toLowerCase();
    const filtered = queue.filter((slot) => {
      const slSt = String(slot.state || slot.status || "").toUpperCase();
      if (state.routerFilter.state && slSt !== state.routerFilter.state) return false;
      if (rq && !`${slot.id} ${slot.provider} ${slot.model}`.toLowerCase().includes(rq)) return false;
      return true;
    });

    container.innerHTML = `
      <div class="page-header">
        <div>
          <h1 class="page-title">Model Router</h1>
          <p class="page-subtitle">Unified Multi-Provider Auto-Router on <code>127.0.0.1:9192 (CTF Router)</code> · Active: <span class="mono">${esc(st.active_model)}</span> · Profile: <span class="mono">${esc(st.last_profile)}</span></p>
        </div>
        <div class="page-actions"><button type="button" class="btn" id="btn-rt-refresh">${_ic("refresh", 13)} Refresh</button></div>
      </div>
      <div class="kpi-row-5" style="margin-bottom:16px;">
        <div class="kpi-card"><div class="kpi-label">Ready Slots</div><div class="kpi-value">${fmtNum(ss.READY || 0)}</div><div class="kpi-delta pos">of ${fmtNum(queue.length)} configured</div></div>
        <div class="kpi-card"><div class="kpi-label">Cooldown</div><div class="kpi-value">${fmtNum(ss.COOLDOWN || 0)}</div><div class="kpi-delta warn">Rate-limit / timeout backoff</div></div>
        <div class="kpi-card"><div class="kpi-label">Quarantined</div><div class="kpi-value">${fmtNum(st.quarantined_slots_count || ss.QUARANTINED || 0)}</div><div class="kpi-delta neg">Auth / credit / 404 isolated</div></div>
        <div class="kpi-card"><div class="kpi-label">Total Requests</div><div class="kpi-value">${fmtNum(st.total_requests || 0)}</div><div class="kpi-delta">Failovers: ${fmtNum(st.total_failovers || 0)}</div></div>
        <div class="kpi-card"><div class="kpi-label">Providers Active</div><div class="kpi-value">${fmtNum((st.model_inventory || {}).providers_count || 0)}</div><div class="kpi-delta">Zero credentials exposed</div></div>
      </div>
      <div class="card">
        <div class="filter-bar">
          <input id="rt-q" class="input" style="flex:1;min-width:220px;" placeholder="Filter slots by provider or model ID..." value="${esc(state.routerFilter.q)}" />
          <select id="rt-st" class="select">
            <option value="">All States (${queue.length})</option>
            ${["READY","COOLDOWN","QUARANTINED","STANDBY","DISABLED"].map((x) => `<option value="${x}" ${state.routerFilter.state === x ? "selected" : ""}>${x}</option>`).join("")}
          </select>
        </div>
        <div id="rt-table-host"></div>
      </div>
    `;
    const rtHost = $("rt-table-host");
    if (rtHost && window.StrixDataTable && window.StrixDataTable.render) {
      registerPageTable(window.StrixDataTable.render(rtHost, {
        id: "router-slots",
        ariaLabel: "Model router slots",
        searchable: false,
        columnToggle: true,
        pageSize: 50,
        virtualThreshold: 100,
        viewportHeight: 500,
        rows: filtered,
        columns: [
          { key: "rank", label: "Rank", mono: true, sortValue: (q) => Number(q.rank ?? 9999), render: (q) => esc(q.rank ?? "—") },
          { key: "id", label: "Slot ID", mono: true, render: (q) => esc(q.id || q.model) },
          { key: "provider", label: "Provider", render: (q) => `<span class="badge">${esc(q.provider || "—")}</span>` },
          { key: "state", label: "State", render: (q) => statusBadge(q.state || q.status || "ready") },
          { key: "hist_ok", label: "Hist OK", align: "right", mono: true, sortValue: (q) => Number(q.hist_ok || 0), render: (q) => fmtNum(q.hist_ok || 0) },
          { key: "hist_fail", label: "Hist Fail", align: "right", mono: true, sortValue: (q) => Number(q.hist_fail || 0), render: (q) => fmtNum(q.hist_fail || 0) },
          { key: "hist_429", label: "429s", align: "right", mono: true, sortValue: (q) => Number(q.hist_429 || 0), render: (q) => fmtNum(q.hist_429 || 0) },
          { key: "last_ms", label: "Last Latency", align: "right", mono: true, sortValue: (q) => Number(q.last_ms || 0), render: (q) => q.last_ms ? `${(q.last_ms / 1000).toFixed(1)}s` : "—" },
        ],
        emptyTitle: "No matching router slots",
        emptyMessage: "Adjust slot filter or state selection.",
      }));
    }
    $("btn-rt-refresh").onclick = () => { invalidateCache("/api/ui/router-status"); renderPage({ silent: true, force: true }); };
    $("rt-q").oninput = (e) => { state.routerFilter.q = e.target.value; _rerenderPreservingFocus(renderRouterPage); };
    $("rt-st").onchange = (e) => { state.routerFilter.state = e.target.value; renderRouterPage(); };
  }

  // ------------------------- PAGE 15: TOOLS & MCP -------------------------
  async function renderToolsPage(myToken) {
    const container = $("page-container");
    container.classList.remove("flush");
    const tab = state.toolsTab || "toolchain";
    const [th, mcp, p5acc, web100, cliEng, tiData, mobData] = await Promise.all([
      apiGet("/api/tool-health", { ttlMs: 45000 }).catch(_nonAbort(() => ({ tools: [], summary: {} }))),
      apiGet(`/api/brain/mcp?project_id=${encodeURIComponent(state.projectId)}`, { ttlMs: 30000 }).catch(_nonAbort(() => ({ servers: [], tools: [] }))),
      apiGet("/api/phase5/accountability", { ttlMs: 60000 }).catch(_nonAbort(() => ({}))),
      tab === "web100" ? apiGet("/api/web-tools-100", { ttlMs: 60000 }).catch(_nonAbort(() => ({ tools: [], summary: {} }))) : Promise.resolve({ tools: [], summary: {} }),
      tab === "cli-engine" ? apiGet(`/api/cli-tool-engine?project_id=${encodeURIComponent(state.projectId)}`, { ttlMs: 60000 }).catch(_nonAbort(() => ({ registry: [], summary: {} }))) : Promise.resolve({ registry: [], summary: {} }),
      tab === "tool-intel" ? apiGet(`/api/tool-intelligence?project_id=${encodeURIComponent(state.projectId)}`, { ttlMs: 60000 }).catch(_nonAbort(() => ({ tools: [], metrics: {}, categories: [] }))) : Promise.resolve({ tools: [], metrics: {}, categories: [] }),
      tab === "mobile300" ? apiGet("/api/mobile-300-ecosystem", { ttlMs: 60000 }).catch(_nonAbort(() => ({ stats: {}, tools: [] }))) : Promise.resolve({ stats: {}, tools: [] }),
    ]);
    if (myToken !== undefined && myToken !== state.renderToken) return;
    const adpSummary = p5acc.adapter_summary || {};
    const adpTotal = cliEng.adapter_schemas_count || adpSummary.total_adapters || 54;
    const schedImps = (adpSummary.scheduler_importers || []).length;
    const tools = th.tools || [];
    const sm = th.summary || {};
    const servers = mcp.servers || [];
    const mtools = mcp.tools || [];
    const wTools = web100.tools || [];
    const cliTools = cliEng.tools || cliEng.registry || [];
    const tiTools = tiData.tools || [];
    const mobTools = mobData.tools || [];
    const tf = state.toolsFilter || { q: "", status: "", cat: "" };
    const filteredTh = tools.filter((t) => {
      const st = String(t.operational_status || t.status || (t.available ? "working" : "missing")).toLowerCase();
      if (tf.status && st !== tf.status.toLowerCase()) return false;
      if (tf.q && !`${t.name || t.tool || ""} ${t.executable || ""} ${t.category || ""} ${t.version || ""}`.toLowerCase().includes(tf.q.toLowerCase())) return false;
      return true;
    });

    container.innerHTML = `
      <div class="page-header">
        <div>
          <h1 class="page-title">Tools, CLI Engine &amp; MCP</h1>
          <p class="page-subtitle">Host Kali toolchain health, 116 Web App tools, ${fmtNum(adpTotal)} Typed ADAPTER_SCHEMAS${schedImps ? ` (Scheduler wired: ${fmtNum(schedImps)} modules)` : ""}, Phase 4.9 CLI Engine, Mobile 300 Ecosystem &amp; MCP servers</p>
        </div>
        <div class="page-actions">
          <button class="btn" id="btn-th-refresh">${_ic("refresh", 13)} Refresh Tool Health</button>
          <button class="btn btn-primary" id="btn-ti-rediscover">Re-Discover Kali Tools</button>
        </div>
      </div>

      <div class="kpi-row-5" style="margin-bottom:16px;">
        <div class="kpi-card"><div class="kpi-label">Working Toolchain</div><div class="kpi-value">${fmtNum(sm.working ?? sm.ok ?? 0)}</div><div class="kpi-delta pos">of ${fmtNum(th.total_tools || tools.length)} audited</div></div>
        <div class="kpi-card"><div class="kpi-label">Web App 100+ Catalog</div><div class="kpi-value">${fmtNum(wTools.length || 116)}</div><div class="kpi-delta">${wTools.length ? `${fmtNum((web100.summary || {}).installed || wTools.filter((x) => x.installed).length)} installed` : "Click tab to inspect"}</div></div>
        <div class="kpi-card"><div class="kpi-label">Phase 4.9 CLI Engine</div><div class="kpi-value">${fmtNum(cliTools.length || 81)}</div><div class="kpi-delta">${cliTools.length ? `${fmtNum((cliEng.summary || {}).installed || 0)} installed` : "9 categories A–I"}</div></div>
        <div class="kpi-card"><div class="kpi-label">Mobile 300 Ecosystem</div><div class="kpi-value">${fmtNum(mobTools.length || 33)}</div><div class="kpi-delta">300 skills/TTPs + 33 tools</div></div>
        <div class="kpi-card"><div class="kpi-label">MCP Servers &amp; Tools</div><div class="kpi-value">${fmtNum(mcp.servers_count || servers.length)} / ${fmtNum(mcp.tools_count || mtools.length)}</div><div class="kpi-delta">${fmtNum((sm.missing || 0) + (sm.broken || 0))} toolchain missing</div></div>
      </div>

      <div class="card">
        <div class="tabs-bar" role="tablist">
          <button type="button" class="tab-btn ${tab === "toolchain" ? "active" : ""}" data-tools-tab="toolchain">Toolchain Health (${tools.length}) &amp; MCP</button>
          <button type="button" class="tab-btn ${tab === "web100" ? "active" : ""}" data-tools-tab="web100">Kali Web App Tools</button>
          <button type="button" class="tab-btn ${tab === "cli-engine" ? "active" : ""}" data-tools-tab="cli-engine">Phase 4.9 CLI Engine</button>
          <button type="button" class="tab-btn ${tab === "tool-intel" ? "active" : ""}" data-tools-tab="tool-intel">Dynamic Tool Selector &amp; Ledger</button>
          <button type="button" class="tab-btn ${tab === "mobile300" ? "active" : ""}" data-tools-tab="mobile300">Mobile 300 Ecosystem</button>
        </div>

        <div class="tab-panel-smooth">
          ${tab === "toolchain" ? `
            <div class="filter-bar">
              <input id="th-q" class="input" style="flex:1;min-width:200px;" placeholder="Filter tools by name, executable path, category..." value="${esc(tf.q)}" />
              <select id="th-filter" class="select">
                <option value="">All Statuses</option>
                <option value="working" ${tf.status === "working" ? "selected" : ""}>Working</option>
                <option value="broken" ${tf.status === "broken" ? "selected" : ""}>Broken</option>
                <option value="missing" ${tf.status === "missing" ? "selected" : ""}>Missing</option>
                <option value="inaccessible" ${tf.status === "inaccessible" ? "selected" : ""}>Inaccessible</option>
                <option value="unverified" ${tf.status === "unverified" ? "selected" : ""}>Unverified</option>
              </select>
            </div>
            <div class="two-col-grid">
              <div class="card">
                <div class="card-header"><h2 class="card-title">Kali Toolchain Health (${filteredTh.length})</h2></div>
                <div class="table-wrap" style="max-height:500px;overflow-y:auto;">
                  <table class="data-table">
                    <thead><tr><th>Tool</th><th>Status</th><th>Path / Version</th></tr></thead>
                    <tbody>
                      ${filteredTh.map((t) => `
                        <tr>
                          <td class="mono" style="font-weight:600;">${esc(t.name || t.tool)}</td>
                          <td>${statusBadge(t.operational_status || t.status || (t.available ? "working" : "missing"))}</td>
                          <td class="mono" style="color:var(--text-muted);font-size:11.5px;">${esc(t.executable || t.resolved_path || t.error || "—")}</td>
                        </tr>
                      `).join("")}
                    </tbody>
                  </table>
                </div>
              </div>
              <div class="card">
                <div class="card-header"><h2 class="card-title">MCP Servers &amp; Tools</h2></div>
                <div class="table-wrap" style="max-height:500px;overflow-y:auto;">
                  <table class="data-table">
                    <thead><tr><th>Server / Tool</th><th>Status</th><th>Run-Bound OK / Total</th><th>Historical / Mocked</th></tr></thead>
                    <tbody>
                      ${[...servers, ...(mcp.extended_servers || [])].map((s) => {
                        const tb = s.telemetry_breakdown || {};
                        const rbOk = tb.run_bound_successes ?? s.run_bound_successes ?? 0;
                        const rbAll = tb.run_bound_calls ?? s.run_bound_calls ?? 0;
                        const curOk = s.current_project_successes ?? s.successful_calls ?? 0;
                        const histUnb = tb.historical_unbound_calls ?? s.historical_unbound_calls ?? 0;
                        const mockOk = tb.mocked_successes ?? s.mocked_successes ?? 0;
                        const mockAll = tb.mocked_calls ?? s.mocked_calls ?? 0;
                        const isCond = s.conditional_only || s.gate_env;
                        return `<tr><td class="mono" style="font-weight:600;">[${isCond ? "COND" : "SRV"}] ${esc(s.server_file || s.server_id || s.name || s.server || "mcp")}</td><td>${statusBadge(s.connection_state || s.status || (isCond ? "conditional" : "online"))}</td><td class="num mono">${fmtNum(rbOk)} / ${fmtNum(rbAll)} <span class="text-muted">(proj ${fmtNum(curOk)})</span></td><td class="num mono">${fmtNum(histUnb)} hist · ${fmtNum(mockOk)}/${fmtNum(mockAll)} mock</td></tr>`;
                      }).join("")}
                      ${mtools.slice(0, 60).map((t) => `<tr><td class="mono">${esc(t.name || t.tool_name)}</td><td>${statusBadge(t.status || "ready")}</td><td class="num mono">${fmtNum(t.successful_calls || 0)}✓ / ${fmtNum(t.calls || t.invocations || t.successful_calls || 0)}</td><td class="num mono text-muted">proj</td></tr>`).join("")}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          ` : ""}

          ${tab === "web100" ? `
            <div class="table-wrap" tabindex="0" style="max-height:540px;overflow-y:auto;">
              <table class="data-table">
                <thead><tr><th>Tool</th><th>Domain</th><th>Primary Agent</th><th>Status</th><th>Capabilities &amp; Methodologies</th></tr></thead>
                <tbody>
                  ${wTools.map((t) => `
                    <tr>
                      <td class="mono" style="font-weight:600;">${esc(t.display_name || t.tool_id)}</td>
                      <td><span class="badge">${esc(t.domain || "web")}</span></td>
                      <td class="mono">${esc(t.primary_agent || "—")}</td>
                      <td>${statusBadge(t.installed ? "working" : "missing")}</td>
                      <td style="font-size:11.5px;color:var(--text-secondary);">${esc((t.mapped_methodologies || t.capabilities || []).slice(0, 3).join(", ") || "—")}</td>
                    </tr>
                  `).join("")}
                </tbody>
              </table>
            </div>
          ` : ""}

          ${tab === "cli-engine" ? `
            <div class="table-wrap" tabindex="0" style="max-height:540px;overflow-y:auto;">
              <table class="data-table">
                <thead><tr><th>Tool ID</th><th>Category</th><th>Status</th><th>Risk Tier</th><th>Executable / Version</th></tr></thead>
                <tbody>
                  ${cliTools.map((t) => `
                    <tr>
                      <td class="mono" style="font-weight:600;">${esc(t.display_name || t.tool_id)}</td>
                      <td><span class="badge">${esc(t.category || "—")}</span></td>
                      <td>${statusBadge(String(t.install_status || t.status || "INSTALLED").toLowerCase().replace("installed", "working"))}</td>
                      <td><span class="badge">${esc(t.risk_tier || t.execution_mode || "passive")}</span></td>
                      <td class="mono" style="font-size:11.5px;color:var(--text-muted);">${esc(t.executable_path || t.version || "—")}</td>
                    </tr>
                  `).join("")}
                </tbody>
              </table>
            </div>
          ` : ""}

          ${tab === "tool-intel" ? `
            <div class="card" id="tool-intel-panel" style="background:var(--surface-secondary);margin-bottom:14px;">
              <div class="card-header">
                <div><h3 class="card-title">Interactive Dynamic Tool Selection Reasoner</h3><p class="card-subtitle">Tests contextual capability-based multi-tool selection against the current Kali inventory</p></div>
                <button type="button" class="btn btn-primary btn-sm" id="btn-ti-select">Select Complementary Tools</button>
              </div>
              <div class="filter-bar">
                <input id="ti-sel-task" class="input" style="flex:2;min-width:220px;" value="JavaScript SPA with hidden GraphQL API and CORS issues" />
                <input id="ti-sel-tech" class="input" style="flex:1;min-width:160px;" value="React, Express, Nginx" placeholder="Technologies (comma separated)" />
              </div>
              <pre id="ti-sel-out" class="pre-code">Click "Select Complementary Tools" to test dynamic capability-based tool selection...</pre>
            </div>
            <div class="table-wrap" style="max-height:420px;overflow-y:auto;">
              <table class="data-table">
                <thead><tr><th>Tool</th><th>Status</th><th>Categories</th><th>Integration / Policy</th></tr></thead>
                <tbody>
                  ${tiTools.slice(0, 120).map((t) => `
                    <tr>
                      <td class="mono" style="font-weight:600;">${esc(t.name || t.tool_name || t.tool_id)}</td>
                      <td>${statusBadge(t.status || (t.available ? "functional" : "missing"))}</td>
                      <td style="font-size:11.5px;">${esc((t.categories || []).join(", ") || t.category || "—")}</td>
                      <td style="font-size:11.5px;color:var(--text-secondary);">${esc(t.policy_tier || t.integration_status || "mapped")}</td>
                    </tr>
                  `).join("")}
                </tbody>
              </table>
            </div>
          ` : ""}

          ${tab === "mobile300" ? `
            <div class="table-wrap" tabindex="0" style="max-height:540px;overflow-y:auto;">
              <table class="data-table">
                <thead><tr><th>Tool / Utility</th><th>Platform</th><th>Status</th><th>Mapped Specialists</th></tr></thead>
                <tbody>
                  ${mobTools.map((t) => `
                    <tr>
                      <td class="mono" style="font-weight:600;">${esc(t.name || t.tool_id || "—")}</td>
                      <td><span class="badge">${esc(t.platform || "android/ios")}</span></td>
                      <td>${statusBadge(t.installed || t.available ? "working" : "missing")}</td>
                      <td class="mono" style="font-size:11.5px;color:var(--text-muted);">${esc((t.specialists || t.mapped_specialists || []).join(", ") || "AG-13..16")}</td>
                    </tr>
                  `).join("")}
                </tbody>
              </table>
            </div>
          ` : ""}
        </div>
      </div>
    `;
    container.querySelectorAll("[data-tools-tab]").forEach((b) => {
      b.onclick = () => { state.toolsTab = b.getAttribute("data-tools-tab"); renderToolsPage(); };
    });
    if ($("th-q")) $("th-q").oninput = (e) => { state.toolsFilter.q = e.target.value; _rerenderPreservingFocus(renderToolsPage); };
    if ($("th-filter")) $("th-filter").onchange = (e) => { state.toolsFilter.status = e.target.value; renderToolsPage(); };
    $("btn-th-refresh").onclick = async () => {
      toast("Refreshing host toolchain health...");
      await apiPost("/api/tool-health/refresh", {}).catch(() => {});
      invalidateCache("/api/tool-health");
      renderToolsPage();
    };
    if ($("btn-ti-rediscover")) $("btn-ti-rediscover").onclick = async () => {
      toast("Re-discovering Kali tools...");
      await apiPost(`/api/tool-intelligence/discover?project_id=${encodeURIComponent(state.projectId)}`, {}).catch(() => {});
      invalidateCache("/api/tool-intelligence");
      renderToolsPage();
    };
    if ($("btn-ti-select")) $("btn-ti-select").onclick = async () => {
      try {
        const techs = String($("ti-sel-tech").value || "").split(",").map((x) => x.trim()).filter(Boolean);
        const res = await apiPost("/api/tool-intelligence/select", { task: $("ti-sel-task").value, technologies: techs });
        $("ti-sel-out").textContent = JSON.stringify(res, null, 2);
      } catch (e) { $("ti-sel-out").textContent = `Selection failed: ${e.message}`; }
    };
  }

  // ------------------------- PAGE 16: SYSTEM HEALTH -------------------------
  async function renderHealthPage(myToken) {
    const container = $("page-container");
    container.classList.remove("flush");
    const obsUrl = state.forceNextFetch ? "/api/phase6/component-observability?force=true" : "/api/phase6/component-observability";
    const [hlth, obs, p6obs, p5acc] = await Promise.all([
      apiGet(`/api/brain/health?project_id=${encodeURIComponent(state.projectId)}`),
      apiGet("/api/observability/status").catch(_nonAbort(() => ({}))),
      apiGet(obsUrl).catch(_nonAbort(() => ({ ok: false, components: [], summary: {} }))),
      apiGet("/api/phase5/accountability", { ttlMs: 60000 }).catch(_nonAbort(() => ({}))),
    ]);
    if (myToken !== undefined && myToken !== state.renderToken) return;
    const mcInfo = p6obs.methodology_counts || p5acc.methodologies_summary || {};
    const skInfo = p6obs.skill_parity || p5acc.skill_parity || {};
    const adpInfo = p6obs.adapter_wiring || p5acc.adapter_summary || {};
    const p5Wire = p6obs.phase5_wiring || (p5acc.phase5_6_wiring && p5acc.phase5_6_wiring.phase5_wiring) || {};
    const ubInfo = p5Wire.unified_brain || {};
    const peInfo = p5Wire.pentagi_engine || {};
    const corrInfo = p5Wire.correlator || {};
    const services = hlth.services || {};
    const sec = hlth.security_controls || {};
    const bins = hlth.binaries || {};
    const isSvcOnline = (v) => {
      if (v === true) return true;
      if (typeof v === "string") return ["online", "ok", "up", "running", "healthy", "active"].includes(v.trim().toLowerCase());
      if (v && typeof v === "object") return Boolean(v.online || v.ok || ["ok", "online", "running"].includes(String(v.status || "").toLowerCase()));
      return false;
    };
    const fmtControlLabel = (k) => k.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
    const fmtControlVal = (k, v) => {
      if (k === "secret_redaction_active") return safePolicyVal(v, "Active (Redacting)");
      if (k === "emergency_stop_active") return v === true ? "ACTIVE (Halted)" : "Disarmed (Normal)";
      if (typeof v === "boolean") return v ? "Enforced" : "Inactive";
      return redactTarget(safePolicyVal(v, "Enforced"));
    };

    container.innerHTML = `
      <div class="page-header">
        <div>
          <h1 class="page-title">System Health</h1>
          <p class="page-subtitle">Real-time service health, binary integrity digests, security controls, and SQLite persistence status</p>
        </div>
        <div class="page-actions">
          <button type="button" class="btn" id="btn-hlth-refresh">${_ic("refresh", 13)} Refresh</button>
        </div>
      </div>

      <div class="kpi-row-4" style="margin-bottom:16px;">
        <div class="kpi-card"><div class="kpi-label">Native STRIX Binary</div><div class="kpi-value" style="font-size:19px;">${bins.native_engine_present ? "Verified" : "Check"}</div><div class="kpi-delta mono">${esc((bins.bin_strix_real_sha256 || "—").slice(0, 16))}</div></div>
        <div class="kpi-card"><div class="kpi-label">Launcher Wrapper</div><div class="kpi-value" style="font-size:19px;">${bins.launcher_present ? "Verified" : "Check"}</div><div class="kpi-delta mono">${esc((bins.bin_strix_sha256 || "—").slice(0, 16))}</div></div>
        <div class="kpi-card"><div class="kpi-label">SQLite Persistence</div><div class="kpi-value">${fmtNum(hlth.database_tables || 0)}</div><div class="kpi-delta pos">Authoritative state tables</div></div>
        <div class="kpi-card"><div class="kpi-label">MCP Servers Registered</div><div class="kpi-value">${fmtNum(hlth.mcp_servers_registered || 0)}</div><div class="kpi-delta">Local stdio bridge</div></div>
      </div>

      <div class="two-col-grid" style="margin-bottom:16px;">
        <div class="card">
          <div class="card-header"><h2 class="card-title">Platform Services</h2></div>
          <div class="sys-health-list">
            ${Object.entries(services).map(([k, v]) => {
              const ok = isSvcOnline(v);
              const label = k
                .replace(/^llm_router_(\d+)$/i, "LLM Model Router (:$1)")
                .replace(/^control_center_(\d+)$/i, "Control Center & UI (:$1)")
                .replace(/_/g, " ")
                .replace(/\b\w/g, (c) => c.toUpperCase());
              return `<div class="sys-health-row"><span class="sys-health-left"><span class="status-dot ${ok ? "" : "err"}"></span><span style="font-weight:500;">${esc(label)}</span></span>${statusBadge(ok ? "online" : String(v || "offline"))}</div>`;
            }).join("")}
          </div>
        </div>
        <div class="card">
          <div class="card-header"><h2 class="card-title">Security &amp; Governance Controls</h2></div>
          <div class="sys-health-list">
            ${Object.entries(sec).map(([k, v]) => {
              const isAlert = k === "emergency_stop_active" && v === true;
              return `<div class="sys-health-row"><span class="sys-health-left"><span class="status-dot ${isAlert ? "err" : ""}"></span><span>${esc(fmtControlLabel(k))}</span></span><span class="badge ${isAlert ? "st-error" : "st-verified"}">${esc(fmtControlVal(k, v))}</span></div>`;
            }).join("")}
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-header"><h2 class="card-title">Observability &amp; Telemetry Pipeline</h2></div>
        <div class="kpi-row-4">
          <div class="kpi-card"><div class="kpi-label">OTEL Export</div><div class="kpi-value" style="font-size:18px;">${esc(String(obs.otel_status || "Local JSONL").toLowerCase() === "disabled" ? "Local JSONL Only" : (obs.otel_status || "Local JSONL"))}</div><div class="kpi-delta">Zero external telemetry egress</div></div>
          <div class="kpi-card"><div class="kpi-label">Langfuse Tracing</div><div class="kpi-value" style="font-size:18px;">${esc(String(obs.langfuse_status || "Optional").toLowerCase() === "disabled" ? "Standby (Optional)" : (obs.langfuse_status || "Optional"))}</div><div class="kpi-delta">Opt-in enterprise bridge</div></div>
          <div class="kpi-card"><div class="kpi-label">Active SSE Streams</div><div class="kpi-value">${fmtNum(obs.active_sse_connections ?? 1)}</div><div class="kpi-delta pos">Real-time browser subscribers</div></div>
          <div class="kpi-card"><div class="kpi-label">Remote Egress Policy</div><div class="kpi-value" style="font-size:18px;">${obs.remote_export_allowed ? "Allowed" : "Localhost Only"}</div><div class="kpi-delta pos">Air-gapped safe default</div></div>
        </div>
      </div>

      <div class="card" style="margin-top:16px;" id="p6-obs-card">
        <div class="card-header" style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
          <div>
            <h2 class="card-title">Phase 5 &amp; Phase 6 Component Observability Matrix</h2>
            <p class="page-subtitle" style="margin:2px 0 0 0;">Live AST callsite, module parity &amp; runtime telemetry across ${fmtNum((p6obs.components || []).length)} components</p>
          </div>
          <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
            <select id="p6-obs-cat" class="form-input" style="min-width:170px;">
              <option value="ALL">All Categories (${fmtNum(new Set((p6obs.components || []).map((c) => c.category)).size)})</option>
              ${Array.from(new Set((p6obs.components || []).map((c) => c.category))).sort().map((cat) => `<option value="${esc(cat)}">${esc(cat)}</option>`).join("")}
            </select>
            <select id="p6-obs-filter" class="form-input" style="min-width:170px;">
              <option value="ALL">All Classifications (${fmtNum((p6obs.components || []).length)})</option>
              ${Object.entries((p6obs.summary || {}).by_classification || {}).map(([k, cnt]) => `<option value="${esc(k)}">${esc(k)} (${fmtNum(cnt)})</option>`).join("")}
            </select>
            <input type="search" id="p6-obs-search" class="form-input" placeholder="Filter components..." style="min-width:190px;" />
          </div>
        </div>
        <div class="kpi-row-4" style="padding:0 16px 12px 16px;">
          <div class="kpi-card">
            <div class="kpi-label">Runtime Methodologies</div>
            <div class="kpi-value" style="font-size:19px;">${fmtNum(mcInfo.core_catalog ?? 180)} + ${fmtNum(mcInfo.extended_total ?? 48)} = ${fmtNum(mcInfo.full_runtime_total ?? mcInfo.combined_total ?? 228)}</div>
            <div class="kpi-delta ${mcInfo.extended_runtime_integrated ? "pos" : ""}">${fmtNum(mcInfo.mobile_masvs_extended ?? 36)} MASVS + ${fmtNum(mcInfo.cloud_and_sast_extended ?? 12)} Cloud/SAST · ${fmtNum(mcInfo.wired_stages_count ?? 0)}/${fmtNum(mcInfo.total_stages ?? 6)} stages</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Skill Reconciliation</div>
            <div class="kpi-value" style="font-size:19px;">${fmtNum(skInfo.bundled_total ?? 77)} Built-In</div>
            <div class="kpi-delta ${skInfo.in_sync ? "pos" : ""}">${fmtNum(skInfo.user_selectable_total ?? 67)} selectable + ${fmtNum(skInfo.internal_runner_total ?? 10)} internal · ${fmtNum(skInfo.custom_skills_total ?? 0)} custom (${skInfo.in_sync ? "Synced" : "Check"})</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Typed Adapters &amp; Scheduler</div>
            <div class="kpi-value" style="font-size:19px;">${fmtNum(adpInfo.non_usb_adapters ?? 48)} + ${fmtNum(adpInfo.usb_device_adapters ?? 6)} = ${fmtNum(adpInfo.total_adapters ?? 54)}</div>
            <div class="kpi-delta ${adpInfo.fully_wired ? "pos" : ""}">${adpInfo.fully_wired ? "Scheduler & execute_adapter wired" : "Partial wiring"} (${fmtNum((adpInfo.scheduler_importers || []).length)} importers)</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Phase 5 &amp; UnifiedBrain</div>
            <div class="kpi-value" style="font-size:19px;">${fmtNum(ubInfo.pipeline_wired ?? 0)}/${fmtNum(ubInfo.public_methods ?? 0)} UB · ${fmtNum(ubInfo.phase5_hooks_wired ?? 0)}/${fmtNum(ubInfo.phase5_hooks_total ?? 8)} P5</div>
            <div class="kpi-delta ${ubInfo.ag12_wired ? "pos" : ""}">Correlator ${fmtNum(corrInfo.external_wired ?? 0)}/${fmtNum(corrInfo.public_symbols ?? 0)} · Pentagi ${fmtNum(peInfo.pipeline_wired ?? 0)}/${fmtNum(peInfo.public_symbols ?? 0)}</div>
          </div>
        </div>
        <div style="display:flex;gap:6px;flex-wrap:wrap;padding:0 16px 12px 16px;">
          ${Object.entries((p6obs.summary || {}).by_classification || {}).filter(([, c]) => Number(c) > 0).map(([k, cnt]) => {
            const cMap = { VERIFIED: "st-verified", AVAILABLE: "st-verified", CONDITIONAL: "st-review", PARTIAL: "st-pending", UNTESTED: "st-pending", DEPRECATED: "st-pending", BROKEN: "st-error", DISABLED: "st-rejected", "NOT APPLICABLE": "st-rejected" };
            return `<span class="badge ${cMap[k] || "st-rejected"}">${esc(k)}: ${fmtNum(cnt)}</span>`;
          }).join("")}
        </div>
        <div class="table-wrap" style="max-height:460px;overflow:auto;">
          <table class="data-table">
            <thead>
              <tr>
                <th>Component</th>
                <th>Status</th>
                <th>I / R / C / V</th>
                <th>Calls (OK / Fail)</th>
                <th>Conditional &amp; Deps</th>
                <th>Tests &amp; Non-Verified Explanation</th>
              </tr>
            </thead>
            <tbody id="p6-obs-tbody"></tbody>
          </table>
        </div>
      </div>

      <div class="card" style="margin-top:16px;" id="p641-acct-card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Evidence Provenance &amp; System Accountability Ledger (Phase 6.4.3)</h2>
            <p class="page-subtitle" style="margin:2px 0 0 0;">Every metric specifies its exact denominator, timestamp, evidence source, and classification (${esc(String((p6obs.accountability_evidence || {}).computed_at || p6obs.computed_at || "live").slice(0, 19))})</p>
          </div>
        </div>
        <div class="table-wrap" style="max-height:380px;overflow:auto;">
          <table class="data-table">
            <thead>
              <tr>
                <th>Subsystem Domain</th>
                <th>Measured Scope / Denominator</th>
                <th>Evidence Source</th>
                <th>Classification &amp; Notes</th>
              </tr>
            </thead>
            <tbody>
              ${Object.entries(p6obs.accountability_evidence || {}).filter(([k, v]) => k !== "computed_at" && v && typeof v === "object").map(([dom, info]) => `
                <tr>
                  <td><strong>${esc(dom.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase()))}</strong></td>
                  <td class="mono" style="font-size:12px;">${esc(String(info.denominator ?? info.numerator ?? "—"))}</td>
                  <td style="font-size:12px;">${esc(String(info.source || "—"))}</td>
                  <td style="font-size:12px;"><span class="badge st-verified">${esc(String(info.classification || "Verified"))}</span>${info.reconciliation_note ? `<div style="font-size:11px;opacity:.78;margin-top:4px;">${esc(info.reconciliation_note)}</div>` : ""}</td>
                </tr>
              `).join("") || `<tr><td colspan="4" style="text-align:center;opacity:.7;padding:12px;">Reload dashboard API to populate Phase 6.4.1 provenance rows.</td></tr>`}
            </tbody>
          </table>
        </div>
      </div>
    `;
    const _p6Badge = (cls) => {
      const cMap = { VERIFIED: "st-verified", AVAILABLE: "st-verified", CONDITIONAL: "st-review", PARTIAL: "st-pending", UNTESTED: "st-pending", DEPRECATED: "st-pending", BROKEN: "st-error", DISABLED: "st-rejected", "NOT APPLICABLE": "st-rejected" };
      return `<span class="badge ${cMap[cls] || "st-rejected"}">${esc(cls)}</span>`;
    };
    const _renderP6Rows = () => {
      const cVal = ($("p6-obs-cat") && $("p6-obs-cat").value) || "ALL";
      const fVal = ($("p6-obs-filter") && $("p6-obs-filter").value) || "ALL";
      const qVal = (($("p6-obs-search") && $("p6-obs-search").value) || "").trim().toLowerCase();
      const rows = (p6obs.components || []).filter((it) => {
        if (cVal !== "ALL" && it.category !== cVal) return false;
        if (fVal !== "ALL" && it.classification !== fVal) return false;
        if (qVal && !`${it.name} ${it.category} ${it.status_reason} ${it.known_limitations}`.toLowerCase().includes(qVal)) return false;
        return true;
      });
      const tb = $("p6-obs-tbody");
      if (!tb) return;
      tb.innerHTML = rows.length ? rows.map((it) => {
        const flags = [it.installed ? "I" : "-", it.registered ? "R" : "-", it.configured ? "C" : "-", it.interface_validated ? "V" : "-"].join(" / ");
        const tb = it.telemetry_breakdown;
        const calls = it.historical_invocations === null || it.historical_invocations === undefined
          ? `<span class="text-muted">Event-level</span>`
          : tb
            ? `<strong>${fmtNum(it.historical_invocations)}</strong> run-bound <span class="text-muted">(${fmtNum(tb.run_bound_successes || 0)}✓ / ${fmtNum(tb.run_bound_failures || 0)}✕)</span><div style="font-size:11px;opacity:.75;">Hist unbound: ${fmtNum(tb.historical_unbound_calls || 0)} · Mock: ${fmtNum(tb.mocked_successes || 0)}/${fmtNum(tb.mocked_calls || 0)}✓</div><div style="font-size:11px;opacity:.75;">${esc(String(it.last_observed_at || "").slice(0, 19))}</div>`
            : `<strong>${fmtNum(it.historical_invocations)}</strong> <span class="text-muted">(${fmtNum(it.historical_successes || 0)}✓ / ${fmtNum(it.historical_failures || 0)}✕)</span><div style="font-size:11px;opacity:.75;">${esc(String(it.last_observed_at || "").slice(0, 19))}</div>`;
        return `<tr>
          <td><strong>${esc(it.name)}</strong><div style="font-size:11px;opacity:.75;">${esc(it.category)}</div></td>
          <td>${_p6Badge(it.classification)}</td>
          <td class="mono" style="font-size:11px;white-space:nowrap;">${esc(flags)}</td>
          <td style="white-space:nowrap;">${calls}</td>
          <td style="font-size:12px;"><div>${esc(it.conditional_availability)}</div><div style="font-size:11px;opacity:.75;">Deps: ${esc(it.dependency_health)}</div></td>
          <td style="font-size:12px;"><div>${esc(it.status_reason)}</div><div style="font-size:11px;opacity:.75;">Tests: ${esc(it.test_coverage)} | Limits: ${esc(it.known_limitations)}</div></td>
        </tr>`;
      }).join("") : `<tr><td colspan="6" style="text-align:center;opacity:.7;padding:16px;">No matching components</td></tr>`;
    };
    _renderP6Rows();
    if ($("p6-obs-cat")) $("p6-obs-cat").onchange = _renderP6Rows;
    if ($("p6-obs-filter")) $("p6-obs-filter").onchange = _renderP6Rows;
    if ($("p6-obs-search")) $("p6-obs-search").oninput = _renderP6Rows;
    $("btn-hlth-refresh").onclick = () => {
      invalidateCache("/api/brain/health");
      invalidateCache("/api/phase6/component-observability");
      invalidateCache("/api/phase5/accountability");
      renderPage({ silent: true, force: true });
    };
  }

  // ------------------------- PAGE 17: DOCUMENTATION & REPORTS CENTER -------------------------
  async function renderReportsPage(myToken) {
    const container = $("page-container");
    container.classList.remove("flush");
    if (!window.StrixDocsStudio) {
      await _ensureLazyScript("/enterprise-ui/docs-studio.js?v=1.0.7").catch(() => {});
      if (myToken !== undefined && myToken !== state.renderToken) return;
    }
    if (window.StrixDocsStudio && typeof window.StrixDocsStudio.renderDocumentationCenter === "function") {
      try {
        await window.StrixDocsStudio.renderDocumentationCenter({
          container, state, renderToken: myToken, apiGet, apiPost, invalidateCache, esc, fmtTime, openDrawer, toast,
        });
        return;
      } catch (err) {
        if (_isAbortErr(err) || (myToken !== undefined && myToken !== state.renderToken)) return;
        console.error("StrixDocsStudio fallback:", err);
      }
    }
    if (myToken !== undefined && myToken !== state.renderToken) return;
    const data = await apiGet(`/api/ui/reports?project_id=${encodeURIComponent(state.projectId)}`);
    if (myToken !== undefined && myToken !== state.renderToken) return;
    const reps = data.reports || [];
    container.innerHTML = `
      <div class="page-header">
        <div>
          <h1 class="page-title">Reports &amp; Deliverables</h1>
          <p class="page-subtitle">Generated Markdown, HTML, PDF, SARIF, JSON, and 35-sheet Enterprise Excel workbooks</p>
        </div>
        <div class="page-actions">
          <a class="btn btn-primary" style="text-decoration:none;" href="/api/findings/combined-pdf?project_id=${encodeURIComponent(state.projectId)}" target="_blank" rel="noopener noreferrer">Generate Combined Findings PDF</a>
        </div>
      </div>
      <div class="card">
        ${reps.length ? `
          <div class="table-wrap">
            <table class="data-table">
              <thead><tr><th>Report Name</th><th>Format</th><th>Location</th><th class="num">Size</th><th>Modified</th><th>Action</th></tr></thead>
              <tbody>
                ${reps.map((r, i) => `
                  <tr>
                    <td style="font-weight:500;">${esc(r.name)}</td>
                    <td><span class="badge">${esc(r.format)}</span></td>
                    <td class="mono" style="color:var(--text-muted);font-size:11.5px;">${esc(r.rel_path)}</td>
                    <td class="num mono">${fmtCompact(r.size_bytes)} B</td>
                    <td class="mono" style="color:var(--text-muted);">${esc(fmtTime(r.modified_at))}</td>
                    <td><span style="white-space:nowrap;">${r.previewable ? `<button class="btn btn-sm" data-rep-prev="${esc(r.rel_path)}">Preview</button>` : ""}<a class="btn btn-sm" style="text-decoration:none;margin-left:${r.previewable ? "4px" : "0"};" href="/api/ui/reports/download?rel_path=${encodeURIComponent(r.rel_path)}" download>Download</a></span></td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>
        ` : `<div class="state-box"><p>No report files found yet.</p></div>`}
      </div>
    `;
    const repByPath = new Map(reps.map((x) => [String(x.rel_path || ""), x]));
    container.querySelectorAll("[data-rep-prev]").forEach((btn) => {
      btn.onclick = async () => {
        const rp = btn.getAttribute("data-rep-prev") || "";
        const r = repByPath.get(rp);
        if (!r) return;
        const dlUrl = `/api/ui/reports/download?rel_path=${encodeURIComponent(rp)}`;
        try {
          const p = await apiGet(`/api/ui/reports/preview?rel_path=${encodeURIComponent(rp)}`);
          if (String(r.format || "").toUpperCase() === "PDF" && p.inline_url) {
            openDrawer(`Report Preview — ${p.name}`, `<div style="margin-bottom:8px;"><a class="btn btn-sm btn-primary" style="text-decoration:none;" href="${esc(dlUrl)}" download>Download PDF</a></div><iframe src="${esc(p.inline_url)}" style="width:100%;height:72vh;border:1px solid var(--border-default);border-radius:6px;background:#fff;" title="PDF Preview"></iframe>`);
            return;
          }
          if (String(r.format || "").toUpperCase() === "HTML") {
            openDrawer(`Report Preview — ${p.name}`, `<div style="margin-bottom:8px;"><a class="btn btn-sm" style="text-decoration:none;" href="${esc(dlUrl)}" download>Download HTML</a></div><div id="fb-html-host"></div>`);
            const h = $("drawer-body") && $("drawer-body").querySelector("#fb-html-host");
            if (h) {
              const ifr = document.createElement("iframe");
              ifr.setAttribute("sandbox", "");
              ifr.style.cssText = "width:100%;height:72vh;border:1px solid var(--border-default);border-radius:6px;background:#fff;";
              ifr.srcdoc = p.content || "";
              h.appendChild(ifr);
            }
            return;
          }
          openDrawer(`Report Preview — ${p.name}`, `<div style="margin-bottom:8px;"><a class="btn btn-sm" style="text-decoration:none;" href="${esc(dlUrl)}" download>Download</a></div><pre class="mono" style="white-space:pre-wrap;font-size:12px;background:var(--surface-input);padding:12px;border-radius:6px;border:1px solid var(--border-default);">${esc(p.content)}</pre>`);
        } catch (e) {
          toast(`Preview failed: ${e.message}`);
        }
      };
    });
  }

  // ------------------------- PAGE 18: AUDIT LOGS -------------------------
  async function renderAuditPage(myToken) {
    const container = $("page-container");
    container.classList.remove("flush");
    const data = await apiGet("/api/ui/audit-logs?limit=250");
    if (myToken !== undefined && myToken !== state.renderToken) return;
    const entries = data.entries || [];
    container.innerHTML = `
      <div class="page-header">
        <div>
          <h1 class="page-title">Audit Logs</h1>
          <p class="page-subtitle">Redacted MCP invocation ledger and OpenTelemetry execution spans</p>
        </div>
        <div class="page-actions"><button type="button" class="btn" id="btn-audit-refresh">${_ic("refresh", 13)} Refresh</button></div>
      </div>
      <div class="card" id="audit-table-host"></div>
    `;
    const host = $("audit-table-host");
    if (host && window.StrixDataTable && window.StrixDataTable.render) {
      registerPageTable(window.StrixDataTable.render(host, {
        id: "audit-logs",
        ariaLabel: "Audit logs ledger",
        searchable: true,
        searchPlaceholder: "Filter audit logs by source, action, status, or detail...",
        columnToggle: true,
        pageSize: 50,
        virtualThreshold: 120,
        viewportHeight: 540,
        rows: entries,
        columns: [
          { key: "timestamp", label: "Timestamp", mono: true, render: (e) => `<span style="color:var(--text-muted);">${esc(fmtTime(e.timestamp))}</span>` },
          { key: "source", label: "Source", render: (e) => `<span class="badge">${esc(e.source)}</span>` },
          { key: "action", label: "Action / Tool", mono: true, render: (e) => esc(e.action) },
          { key: "status", label: "Status", render: (e) => statusBadge(e.status) },
          { key: "duration_ms", label: "Duration", align: "right", mono: true, sortValue: (e) => Number(e.duration_ms || 0), render: (e) => e.duration_ms != null ? `${Number(e.duration_ms).toFixed(0)}ms` : "—" },
          { key: "detail", label: "Detail", mono: true, render: (e) => `<span style="color:var(--text-secondary);display:inline-block;max-width:340px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${esc(redactTarget(e.detail))}">${esc(redactTarget(e.detail))}</span>` },
        ],
        emptyTitle: "No audit log entries",
        emptyMessage: "No redacted MCP invocation ledger or span entries recorded yet.",
      }));
    }
    $("btn-audit-refresh").onclick = () => renderAuditPage();
  }

  // ------------------------- PAGE 18B: ENTERPRISE GOVERNANCE (PHASE 6.5) -------------------------
  async function renderGovernancePage(myToken) {
    const container = $("page-container");
    container.classList.remove("flush");
    const pid = encodeURIComponent(state.projectId || "");
    const [ov, comp, aud, rbac, prov] = await Promise.all([
      apiGet(`/api/enterprise/p65/overview?project_id=${pid}`).catch(_nonAbort(() => ({}))),
      apiGet(`/api/enterprise/p65/compliance-risk?project_id=${pid}&limit=100&offset=0`).catch(_nonAbort(() => ({}))),
      apiGet(`/api/enterprise/p65/audit-events?project_id=${pid}&limit=100&offset=0`).catch(_nonAbort(() => ({}))),
      apiGet(`/api/enterprise/p65/rbac`).catch(_nonAbort(() => ({}))),
      apiGet(`/api/enterprise/p65/provenance`).catch(_nonAbort(() => ({}))),
    ]);
    if (myToken !== undefined && myToken !== state.renderToken) return;
    const ex = ov.executive_summary || {};
    const compItems = comp.items || [];
    const audItems = aud.items || [];
    const rolesObj = rbac.roles || {};
    container.innerHTML = `
      <div class="page-header">
        <div>
          <h1 class="page-title">Enterprise Governance &amp; Assurance (Phase 6.5)</h1>
          <p class="page-subtitle">Ed25519 evidence integrity, 7-framework compliance mapping, separated business risk, 6-role RBAC &amp; signed audit trail</p>
        </div>
        <div class="page-actions">
          <a class="btn" style="text-decoration:none;" href="/api/enterprise/p65/sarif?project_id=${pid}" target="_blank" rel="noopener noreferrer">Export SARIF 2.1.0</a>
          <button type="button" class="btn" id="btn-gov-refresh">${_ic("refresh", 13)} Refresh</button>
        </div>
      </div>
      <div class="kpi-grid-4" style="margin-bottom:16px;">
        <div class="kpi-card"><div class="kpi-label">Canonical Findings</div><div class="kpi-value">${fmtNum(ex.unique_findings_total || 0)}</div><div class="kpi-sub">Confirmed: ${fmtNum(ex.confirmed || 0)} · Unverified: ${fmtNum(ex.unverified || 0)} · Source: ${esc(ov.data_source || "p65")}</div></div>
        <div class="kpi-card"><div class="kpi-label">Ed25519 Signing Keys</div><div class="kpi-value">${fmtNum((ov.signing_keys_public || []).length)}</div><div class="kpi-sub">Private keys 0600 separate from exports</div></div>
        <div class="kpi-card"><div class="kpi-label">Audit Chain Integrity</div><div class="kpi-value" style="${(aud.chain_integrity && aud.chain_integrity.valid === false) ? 'color:var(--status-error);' : ''}">${!aud.chain_integrity ? "UNAVAILABLE" : (!aud.chain_integrity.valid ? "TAMPERED" : (((aud.chain_integrity.events_checked || 0) === 0) ? "EMPTY" : "VALID"))}</div><div class="kpi-sub">${fmtNum((aud.pagination && aud.pagination.total) || 0)} signed hash-chained events</div></div>
        <div class="kpi-card"><div class="kpi-label">RBAC Roles</div><div class="kpi-value">${fmtNum(Object.keys(rolesObj).length)}</div><div class="kpi-sub">Least-privilege scrypt + revocable sessions</div></div>
      </div>
      <div class="card" style="margin-bottom:16px;">
        <div class="card-header"><h2 class="card-title">Compliance Mapping &amp; Separated Business Risk</h2><span class="badge st-info">Advisory — No Certification Claimed</span></div>
        <div id="gov-comp-host"></div>
      </div>
      <div class="card" style="margin-bottom:16px;">
        <h2 class="card-title">6-Role Enterprise RBAC &amp; Selective Zen Provenance</h2>
        <div style="font-size:12px;margin-bottom:8px;color:var(--text-secondary);">Upstream Reference: <code>${esc(prov.repository_url || "")}</code> @ <code>${esc(String(prov.pinned_commit_sha || "").slice(0, 12))}</code> (${esc(prov.upstream_license || "MIT")})</div>
        <div class="table-wrap"><table class="data-table">
          <thead><tr><th>Role</th><th>Granted Least-Privilege Permissions</th></tr></thead>
          <tbody>${Object.entries(rolesObj).map(([r, ps]) => `<tr><td class="mono"><strong>${esc(r)}</strong></td><td style="font-size:11.5px;">${esc((ps || []).join(", "))}</td></tr>`).join("")}</tbody>
        </table></div>
      </div>
      <div class="card">
        <div class="card-header"><h2 class="card-title">Signed Hash-Chained Enterprise Audit Events (${fmtNum((aud.pagination && aud.pagination.total) || 0)})</h2></div>
        <div id="gov-audit-host"></div>
      </div>
    `;
    if (window.StrixDataTable && window.StrixDataTable.render) {
      if ($("gov-comp-host")) {
        registerPageTable(window.StrixDataTable.render($("gov-comp-host"), {
          id: "gov-compliance",
          ariaLabel: "Compliance mapping and business risk",
          searchable: true,
          searchPlaceholder: "Filter findings, OWASP/NIST controls, priority...",
          columnToggle: true,
          pageSize: 25,
          viewportHeight: 360,
          rows: compItems,
          columns: [
            { key: "finding_id", label: "Finding", mono: true, render: (it) => `${esc(it.finding_id)}<div style="font-size:11px;color:var(--text-secondary);font-family:var(--font-sans);">${esc(redactTarget(it.title))}</div>` },
            { key: "verification_bucket", label: "AG-12 State", render: (it) => statusBadge(it.verification_bucket) },
            { key: "technical_severity", label: "Technical Sev", render: (it) => sevBadge(it.technical_severity) },
            {
              key: "owasp",
              label: "OWASP / NIST 800-53",
              sortable: false,
              render: (it) => {
                const pcr = (it.compliance && it.compliance.potential_control_relevance) || {};
                return `<div style="font-size:11.5px;">${esc((pcr.owasp_top_10_2021 || []).join(", ").slice(0, 60))}</div><div style="font-size:11px;color:var(--text-muted);">${esc((pcr.nist_sp_800_53_rev5 || []).join(", "))}</div>`;
              },
            },
            { key: "business_impact", label: "Business Impact", sortValue: (it) => (it.business_risk || {}).business_impact || "", render: (it) => esc((it.business_risk || {}).business_impact || "unknown") },
            { key: "priority", label: "Priority", mono: true, sortValue: (it) => (it.business_risk || {}).remediation_priority || "", render: (it) => esc((it.business_risk || {}).remediation_priority || "—") },
            { key: "remediation_status", label: "Status", sortValue: (it) => (it.business_risk || {}).remediation_status || "", render: (it) => esc((it.business_risk || {}).remediation_status || "open") },
          ],
          emptyTitle: "No findings in selected project",
          emptyMessage: "Select a project with findings to inspect compliance mapping.",
        }));
      }
      if ($("gov-audit-host")) {
        registerPageTable(window.StrixDataTable.render($("gov-audit-host"), {
          id: "gov-audit-events",
          ariaLabel: "Signed hash-chained enterprise audit events",
          searchable: true,
          searchPlaceholder: "Filter signed audit events...",
          columnToggle: true,
          pageSize: 25,
          viewportHeight: 300,
          rows: audItems,
          columns: [
            { key: "event_id", label: "Event ID", mono: true },
            { key: "event_type", label: "Type", mono: true },
            { key: "actor_id", label: "Actor / Role", render: (e) => `${esc(e.actor_id)} (${esc(e.actor_role)})` },
            { key: "outcome", label: "Outcome", render: (e) => statusBadge(e.outcome) },
            { key: "event_sha256", label: "Event SHA-256", mono: true, render: (e) => `<span style="font-size:11px;">${esc(String(e.event_sha256 || "").slice(0, 16))}…</span>` },
          ],
          emptyTitle: "No signed enterprise audit events",
          emptyMessage: "No hash-chained enterprise audit events recorded yet.",
        }));
      }
    }
    if ($("btn-gov-refresh")) $("btn-gov-refresh").onclick = () => renderGovernancePage();
  }

  // ------------------------- PAGE 19: SETTINGS (APPEARANCE + CONTROLS) -------------------------
  async function renderSettingsPage(myToken) {
    const container = $("page-container");
    container.classList.remove("flush");
    const activeTab = state.subTab || "appearance";
    const prefs = TE.loadPrefs();
    const previewId = TE.getPreviewThemeId();
    const activeThemeId = previewId || prefs.theme;

    let ctrlData = null;
    if (activeTab !== "appearance") {
      ctrlData = await Promise.all([
        apiGet(`/api/readiness?project_id=${encodeURIComponent(state.projectId)}`).catch(_nonAbort(() => ({}))),
        apiGet("/api/approval-profiles").catch(_nonAbort(() => ({ built_in: {}, custom: {}, active_profile: "strict_manual" }))),
        apiGet("/api/auth-profiles").catch(_nonAbort(() => ({ profiles: {}, external_requirements: {} }))),
        apiGet(`/api/settings?compact=1&limit=0&project_id=${encodeURIComponent(state.projectId)}`).catch(_nonAbort(() => ({ live: {}, scheduler: {} }))),
      ]);
      if (myToken !== undefined && myToken !== state.renderToken) return;
    }

    container.innerHTML = `
      <div class="page-header">
        <div>
          <h1 class="page-title">Settings</h1>
          <p class="page-subtitle">Appearance, Obsidian Precision &amp; 10 preserved dark themes, optional Daylight Clarity light theme, density, presentation controls &amp; STRIX readiness</p>
        </div>
        <div class="page-actions">
          <button type="button" class="btn" id="btn-set-to-meth">228-Methodology Control Center ${_ic("arrow-right", 13)}</button>
        </div>
      </div>

      <div class="tabs-bar" role="tablist">
        <button type="button" class="tab-btn ${activeTab === "appearance" ? "active" : ""}" data-set-tab="appearance" role="tab">Appearance &amp; Themes (10 Dark + 1 Light)</button>
        <button type="button" class="tab-btn ${activeTab === "controls" ? "active" : ""}" data-set-tab="controls" role="tab">Assessment Policy &amp; Readiness</button>
      </div>

      <div id="settings-body"></div>
    `;

    if ($("btn-set-to-meth")) $("btn-set-to-meth").onclick = () => navigate("methodologies", "selector");

    container.querySelectorAll("[data-set-tab]").forEach((b) => {
      b.onclick = () => {
        state.subTab = b.getAttribute("data-set-tab");
        renderSettingsPage();
      };
    });

    const body = $("settings-body");
    if (!body) return;
    if (activeTab === "appearance") {
      const darkThemes = TE.DARK_THEMES || TE.THEMES.filter((t) => !t.isLight);
      const lightThemes = TE.LIGHT_THEMES || TE.THEMES.filter((t) => t.isLight);
      const renderThemeCard = (t) => {
        const isSelected = t.id === prefs.theme && !previewId;
        const isPreview = t.id === previewId;
        return `
          <article class="theme-card ${t.id === activeThemeId ? "selected" : ""}" data-theme-card="${t.id}">
            <div class="theme-mini-preview" style="background:${t.bg};border-color:${t.border};">
              <div style="grid-row:1/3;background:${t.sidebar};border-right:1px solid ${t.border};padding:7px 5px;display:flex;flex-direction:column;gap:4px;">
                <div style="height:6px;width:28px;border-radius:2px;background:${t.accentSecondary};"></div>
                <div style="height:8px;width:100%;border-radius:3px;background:${t.accentPrimary};margin-top:4px;"></div>
                <div style="height:5px;width:82%;border-radius:2px;background:${t.border};"></div>
                <div style="height:5px;width:74%;border-radius:2px;background:${t.border};"></div>
                <div style="height:5px;width:65%;border-radius:2px;background:${t.border};"></div>
              </div>
              <div style="background:${t.sidebar};border-bottom:1px solid ${t.border};padding:5px 8px;display:flex;align-items:center;justify-content:space-between;">
                <div style="height:6px;width:54px;border-radius:2px;background:${t.border};"></div>
                <div style="height:7px;width:24px;border-radius:99px;background:${t.accentPrimary};"></div>
              </div>
              <div style="padding:7px;display:grid;grid-template-columns:1fr 1fr 1fr;grid-template-rows:22px 1fr;gap:5px;">
                <div style="background:${t.card};border:1px solid ${t.border};border-radius:3px;padding:3px;"><div style="height:4px;width:60%;background:${t.accentSecondary};border-radius:2px;"></div></div>
                <div style="background:${t.card};border:1px solid ${t.border};border-radius:3px;padding:3px;"><div style="height:4px;width:50%;background:#34D399;border-radius:2px;"></div></div>
                <div style="background:${t.card};border:1px solid ${t.border};border-radius:3px;padding:3px;"><div style="height:4px;width:70%;background:${t.accentPrimary};border-radius:2px;"></div></div>
                <div style="grid-column:1/3;background:${t.card};border:1px solid ${t.border};border-radius:3px;padding:4px;display:flex;align-items:flex-end;gap:3px;">
                  <div style="height:35%;flex:1;background:${t.accentPrimary};border-radius:1px;"></div>
                  <div style="height:60%;flex:1;background:${t.accentPrimary};border-radius:1px;"></div>
                  <div style="height:85%;flex:1;background:${t.accentSecondary};border-radius:1px;"></div>
                  <div style="height:55%;flex:1;background:${t.accentPrimary};border-radius:1px;"></div>
                </div>
                <div style="background:${t.card};border:1px solid ${t.border};border-radius:3px;display:grid;place-items:center;">
                  <div style="width:20px;height:20px;border-radius:50%;border:3px solid ${t.accentSecondary};border-top-color:${t.accentPrimary};"></div>
                </div>
              </div>
            </div>

            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
              <div>
                <div style="font-weight:600;font-size:13px;color:var(--text-primary);">${String(t.index).padStart(2, "0")} · ${esc(t.name)}</div>
                <div class="mono" style="font-size:10.5px;color:var(--text-muted);">${esc(t.id)}</div>
              </div>
              ${isPreview ? `<span class="badge st-pending">Previewing</span>` : (isSelected ? `<span class="badge st-verified">Selected</span>` : (t.isDefault ? `<span class="badge st-info">Default</span>` : (t.isLight ? `<span class="badge st-pending">Light</span>` : "")))}
            </div>

            <p style="margin:0;font-size:11.5px;color:var(--text-secondary);">${esc(t.description)}</p>

            <div class="theme-swatches" aria-label="Color palette swatches">
              ${[t.bg, t.sidebar, t.card, t.accentPrimary, t.accentSecondary, t.textPrimary].map((hex) => `<span class="theme-swatch" style="background:${hex};" title="${hex}"></span>`).join("")}
            </div>

            <div class="theme-card-actions">
              <button type="button" class="btn btn-sm" style="flex:1;" data-preview-theme="${t.id}">Preview</button>
              <button type="button" class="btn btn-primary btn-sm" style="flex:1;" data-apply-theme="${t.id}">${isSelected ? "Applied" : "Apply"}</button>
            </div>
          </article>
        `;
      };

      body.innerHTML = `
        ${previewId ? `
          <div class="preview-banner">
            <div><strong>Live Theme Preview:</strong> ${esc(TE.getTheme(previewId).name)} <span class="muted">(not saved yet)</span></div>
            <div style="display:flex;gap:8px;">
              <button type="button" class="btn btn-primary btn-sm" id="btn-apply-preview">Apply Theme</button>
              <button type="button" class="btn btn-sm" id="btn-cancel-preview">Cancel Preview</button>
            </div>
          </div>
        ` : ""}

        <div class="card" style="margin-bottom:16px;">
          <div class="card-header">
            <div>
              <h2 class="card-title">Enterprise Dark Themes (10 Preserved)</h2>
              <p class="card-subtitle">Default: <strong>Black Diamond (Obsidian Precision)</strong> (<code>black-diamond</code> — refined Phase 6.9.3 charcoal, slate &amp; restrained cyan palette). All 10 existing dark themes are preserved in <code>strix-themes.css</code> and update Overview, Visual Brain HUD, charts, and tables instantaneously.</p>
            </div>
            <button type="button" class="btn btn-sm" id="btn-restore-default">Restore Default</button>
          </div>
          <div class="theme-grid">
            ${darkThemes.map(renderThemeCard).join("")}
          </div>
        </div>

        ${lightThemes.length ? `
        <div class="card" style="margin-bottom:16px;">
          <div class="card-header">
            <div>
              <h2 class="card-title">Optional Light Theme (Daylight Clarity)</h2>
              <p class="card-subtitle">High-contrast WCAG 2.2 AA daylight palette (<code>daylight-clarity</code>) for bright rooms, executive presentations, and printed reviews.</p>
            </div>
          </div>
          <div class="theme-grid">
            ${lightThemes.map(renderThemeCard).join("")}
          </div>
        </div>` : ""}

        <div class="card">
          <div class="card-header"><h2 class="card-title">Interface &amp; Presentation Preferences</h2></div>
          <div class="pref-row">
            <div><div class="pref-label">Interface Density</div><div class="pref-desc">Adjust spacing across tables, cards, and headers.</div></div>
            <div class="seg-control">
              <button type="button" class="seg-btn ${prefs.density === "comfortable" ? "active" : ""}" data-pref-density="comfortable">Comfortable</button>
              <button type="button" class="seg-btn ${prefs.density === "compact" ? "active" : ""}" data-pref-density="compact">Compact</button>
            </div>
          </div>
          <div class="pref-row">
            <div><div class="pref-label">Collapsed Icon-Only Sidebar</div><div class="pref-desc">Maximize workspace canvas width with accessible hover tooltips.</div></div>
            <input type="checkbox" id="pref-sidebar" ${prefs.sidebarCollapsed ? "checked" : ""} />
          </div>
          <div class="pref-row">
            <div><div class="pref-label">Reduced Motion</div><div class="pref-desc">Minimize transitions for accessibility (WCAG 2.2 AA).</div></div>
            <input type="checkbox" id="pref-motion" ${prefs.reducedMotion ? "checked" : ""} />
          </div>
          <div class="pref-row">
            <div><div class="pref-label">Visual Brain Live Signal Pulses</div><div class="pref-desc">Enable or disable active telemetry signal animations on graph branches.</div></div>
            <input type="checkbox" id="pref-graph-anim" ${prefs.graphAnimations !== false ? "checked" : ""} />
          </div>
          <div class="pref-row">
            <div><div class="pref-label">Enterprise Presentation Mode</div><div class="pref-desc">Redacts internal hostnames/IDs and hides developer controls for executive demonstrations.</div></div>
            <input type="checkbox" id="pref-pres" ${prefs.presentationMode ? "checked" : ""} />
          </div>
        </div>
      `;

      body.querySelectorAll("[data-preview-theme]").forEach((b) => {
        b.onclick = () => {
          TE.previewTheme(b.getAttribute("data-preview-theme"));
          renderSettingsPage();
        };
      });
      body.querySelectorAll("[data-apply-theme]").forEach((b) => {
        b.onclick = () => {
          const tid = b.getAttribute("data-apply-theme");
          TE.applyTheme(tid);
          toast(`Applied theme: ${TE.getTheme(tid).name}`);
          renderSettingsPage();
        };
      });
      if ($("btn-apply-preview")) $("btn-apply-preview").onclick = () => {
        TE.applyTheme(previewId);
        toast(`Saved theme: ${TE.getTheme(previewId).name}`);
        renderSettingsPage();
      };
      if ($("btn-cancel-preview")) $("btn-cancel-preview").onclick = () => {
        TE.cancelPreview();
        renderSettingsPage();
      };
      $("btn-restore-default").onclick = () => {
        TE.restoreDefault();
        applyShellPreferences();
        toast("Restored default theme: Black Diamond");
        renderSettingsPage();
      };
      body.querySelectorAll("[data-pref-density]").forEach((b) => {
        b.onclick = () => {
          TE.savePrefs({ density: b.getAttribute("data-pref-density") });
          renderSettingsPage();
        };
      });
      $("pref-sidebar").onchange = (e) => { TE.savePrefs({ sidebarCollapsed: e.target.checked }); applyShellPreferences(); };
      $("pref-motion").onchange = (e) => { TE.savePrefs({ reducedMotion: e.target.checked }); };
      $("pref-graph-anim").onchange = (e) => { TE.savePrefs({ graphAnimations: e.target.checked }); };
      $("pref-pres").onchange = (e) => { TE.savePrefs({ presentationMode: e.target.checked }); applyShellPreferences(); };
    } else {
      const [rd, apData, authData, setInfo] = ctrlData || [{}, {}, {}, {}];
      const pol = rd.approval_policy || {};
      const rdSum = rd.summary || {};
      const exSum = rd.execution_state_counts || {};
      const extReqs = rd.external_requirements || authData.external_requirements || {};
      const rdCats = rd.categories || [];
      const rdRows = rd.methodologies || [];
      const lv = setInfo.live || {};
      const catCounts = setInfo.catalog_counts || {};
      const activeTotalMeth = rdSum.total ?? catCounts.active_for_target ?? 180;
      const fullRuntimeMeth = catCounts.full_runtime ?? 228;
      const builtInAp = apData.built_in || {};
      const customAp = apData.custom || {};
      const savedAuthProfs = authData.profiles || {};
      const activeProfile = rd.active_profile || "standard_web_api";

      body.innerHTML = `
        <div class="card" id="readiness-panel" style="margin-bottom:16px;">
          <div class="card-header">
            <div>
              <h2 class="card-title">${fmtNum(activeTotalMeth)}-Methodology Readiness (${fmtNum(fullRuntimeMeth)} Runtime Catalog), Bulk Workflow &amp; Configuration</h2>
              <p class="card-subtitle">All configuration, approval, and profile edits persist to ~/strix-ctf/strix_config.json and reflect across STRIX runs</p>
            </div>
            <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
              <select id="rd-profile" class="select">
                <option value="standard_web_api" ${activeProfile === "standard_web_api" ? "selected" : ""}>Profile: Standard Web &amp; API</option>
                <option value="local_lab" ${activeProfile === "local_lab" ? "selected" : ""}>Profile: Local Lab</option>
                <option value="passive_recon" ${activeProfile === "passive_recon" ? "selected" : ""}>Profile: Passive Only</option>
                <option value="full_enterprise" ${activeProfile === "full_enterprise" ? "selected" : ""}>Profile: Full Enterprise</option>
                <option value="ci_supply_chain" ${activeProfile === "ci_supply_chain" ? "selected" : ""}>Profile: CI / Supply Chain</option>
              </select>
              <button type="button" class="btn btn-sm" id="btn-rd-check">CHECK ALL READINESS</button>
            </div>
          </div>

          <div class="control-bar">
            <strong style="font-size:12px;">BULK WORKFLOW:</strong>
            <button type="button" class="btn btn-sm" id="btn-bulk-sel-180">1. SELECT ALL (${fmtNum(activeTotalMeth)})</button>
            <button type="button" class="btn btn-sm" id="btn-bulk-approve">2. APPROVE ALL ELIGIBLE</button>
            <button type="button" class="btn btn-sm" id="btn-rd-fix">3. FIX ALL CONFIGURATION</button>
            <button type="button" class="btn btn-primary btn-sm" id="btn-bulk-full">RUN FULL BULK WORKFLOW</button>
            <label class="pref-desc" style="display:inline-flex;align-items:center;gap:6px;margin-left:auto;">
              <input type="checkbox" id="rd-inc-intrusive" /> Include Tier-2 Intrusive
            </label>
          </div>

          <div class="summary-strip" id="rd-summary-strip">
            SELECTED: ${fmtNum(rdSum.selected ?? rdSum.implemented ?? 180)}/${fmtNum(rdSum.total ?? 180)} | PREREQ READY: ${fmtNum(rdSum.ready ?? 0)} | Prereqs Met: ${fmtNum(rdSum.prereqs_met ?? rdSum.ready ?? 0)} | APPROVAL REQUIRED: ${fmtNum(rdSum.approval_required ?? 0)} | CONFIG REQUIRED: ${fmtNum(rdSum.configuration_required ?? 0)} | SCOPE REQUIRED: ${fmtNum(rdSum.scope_required ?? 0)} | BLOCKED: ${fmtNum(rdSum.blocked ?? 0)} | NOT IMPLEMENTED: ${fmtNum(rdSum.not_implemented ?? 0)} | CONFIRMED: ${fmtNum(exSum.CONFIRMED ?? 0)}
          </div>
          <div class="summary-strip" id="rd-native-live-strip">
            NATIVE ENGINE (strix.real): Run=${esc(lv.current_run_id || "—")} · Status=${esc(lv.native_run_status || "idle")} · Agents=${fmtNum((lv.native_agents || []).length)} · Tools=${fmtNum((lv.native_tools_invoked || []).length)} · MCP Calls=${fmtNum(lv.mcp_calls_count || 0)} · Emergency Stop=${lv.emergency_stopped ? "ACTIVE" : "OFF"}
          </div>
          <pre id="rd-fix-log" class="pre-code" style="display:none;margin-bottom:10px;"></pre>
        </div>

        <div class="two-col-grid" style="margin-bottom:16px;">
          <div class="card">
            <div class="card-header">
              <div><h2 class="card-title">Persistent 3-Tier Operator Approval Policy</h2><p class="card-subtitle">Profile: <span class="mono">${esc(pol.active_approval_profile || "strict_manual")}</span> · Designated Approver: Authorized Local Operator</p></div>
              <button type="button" class="btn btn-primary btn-sm" id="btn-save-pol">Save Approval Policy</button>
            </div>
            <label class="pol-row">
              <input type="checkbox" id="pol-t1" ${pol.routine_non_destructive ? "checked" : ""} />
              <div>
                <div class="pref-label">Tier 1: Routine Non-Destructive Testing</div>
                <div class="pref-desc">Active DNS/subdomain enum, port &amp; service detection, vhost &amp; network posture on authorized targets.</div>
              </div>
            </label>
            <label class="pol-row">
              <input type="checkbox" id="pol-t2" ${pol.intrusive_verification ? "checked" : ""} />
              <div>
                <div class="pref-label">Tier 2: Intrusive Vulnerability Verification</div>
                <div class="pref-desc">SQLi, XSS, SSRF, LFI/RFI, CMDi, SSTI, XXE, smuggling &amp; cache poisoning verification checks.</div>
              </div>
            </label>
            <label class="pol-row">
              <input type="checkbox" id="pol-t3" ${pol.state_changing_disruptive ? "checked" : ""} />
              <div>
                <div class="pref-label">Tier 3: State-Changing &amp; Disruptive Testing (Explicit Confirmation)</div>
                <div class="pref-desc">Business-logic transactions, race conditions, file uploads &amp; stored XSS (isolated test environments only).</div>
              </div>
            </label>
            <div class="control-bar" style="margin-top:8px;margin-bottom:0;">
              <select id="rd-ap-select" class="select" style="min-width:170px;">
                <option value="">-- Approval Profile --</option>
                ${Object.keys(builtInAp).map((k) => `<option value="${esc(k)}">[Built-In] ${esc(k)}</option>`).join("")}
                ${Object.keys(customAp).map((k) => `<option value="${esc(k)}">[Custom] ${esc(k)}</option>`).join("")}
              </select>
              <button type="button" class="btn btn-sm" id="btn-ap-load">Load</button>
              <input id="rd-ap-name" class="input" style="flex:1;min-width:120px;" placeholder="New profile name..." />
              <button type="button" class="btn btn-sm" id="btn-ap-save">Save</button>
              <button type="button" class="btn btn-sm btn-danger" id="btn-ap-del">Delete</button>
            </div>
          </div>

          <div class="card">
            <div class="card-header">
              <div><h2 class="card-title">Synthetic Account Profiles (AuthSessionManager) &amp; External Inputs</h2><p class="card-subtitle">All 5 target surface inputs stored safely in strix_config.json (never fabricated)</p></div>
              <span class="badge ${extReqs.auth_profile && extReqs.auth_profile.ready ? "st-verified" : "st-pending"}">${extReqs.auth_profile && extReqs.auth_profile.ready ? "Auth Ready" : "Unconfigured"}</span>
            </div>
            <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px;">
              ${Object.entries(extReqs).map(([ek, ev]) => `<span class="badge ${ev && ev.ready ? "st-verified" : "st-muted"}">${esc(ek)}: ${ev && ev.ready ? "Ready" : "Missing"}</span>`).join("")}
            </div>
            <div class="filter-bar">
              <input id="rd-auth-name" class="input" style="width:140px;" placeholder="Profile name" />
              <input id="rd-auth-path" class="input" style="flex:1;min-width:170px;" placeholder="/path/to/synthetic_accounts.json" value="${esc((extReqs.auth_profile && extReqs.auth_profile.profile_path) || "")}" />
            </div>
            <div class="control-bar">
              <button type="button" class="btn btn-sm" id="btn-auth-val">Validate Path</button>
              <button type="button" class="btn btn-primary btn-sm" id="btn-auth-reg">Register &amp; Activate</button>
              <select id="rd-auth-select" class="select" style="flex:1;">
                <option value="">-- Saved Auth Profiles (${Object.keys(savedAuthProfs).length}) --</option>
                ${Object.keys(savedAuthProfs).map((nm) => `<option value="${esc(nm)}" ${nm === authData.active_profile ? "selected" : ""}>${esc(nm)}</option>`).join("")}
              </select>
            </div>
            <div class="two-col-grid" style="margin-bottom:8px;">
              <input id="ext-target" class="input" placeholder="authorized_target (https://...)" value="${esc((extReqs.authorized_scope && extReqs.authorized_scope.target) || "")}" />
              <input id="ext-src-dir" class="input" placeholder="local_source_dir (/path/to/repo)" value="${esc((extReqs.local_source_dir && extReqs.local_source_dir.path) || "")}" />
              <input id="ext-img" class="input" placeholder="container_image (tag or tarball)" value="${esc((extReqs.container_image && extReqs.container_image.ref) || "")}" />
              <input id="ext-infra" class="input" placeholder="infra_source_dir (/path/to/iac)" value="${esc((extReqs.infra_source_dir && extReqs.infra_source_dir.path) || "")}" />
            </div>
            <button type="button" class="btn btn-sm" id="btn-save-ext-inputs">Save External Inputs</button>
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <div><h2 class="card-title">Readiness Breakdown &amp; ${fmtNum(activeTotalMeth)}-Methodology Matrix</h2><p class="card-subtitle">Separates Implementation, Readiness, Execution State &amp; Validation Status cleanly</p></div>
          </div>
          ${rdCats.length ? `<div class="rcat-grid">${rdCats.map((c) => {
            const pct = c.total ? Math.round((100 * (c.ready || 0)) / c.total) : 0;
            return `<div class="rcat"><div style="display:flex;justify-content:space-between;font-size:12px;"><strong>${esc(c.category)}</strong><span class="mono">${fmtNum(c.ready)}/${fmtNum(c.total)}</span></div><div class="rbar"><div class="rbar-fill" style="width:${pct}%;"></div></div><div class="muted" style="font-size:11px;">Impl: ${fmtNum(c.implemented)} · Gated: ${fmtNum((c.approval_required || 0) + (c.configuration_required || 0) + (c.scope_required || 0))}</div></div>`;
          }).join("")}</div>` : ""}
          <div class="pill-tabs" id="rd-filters" role="tablist">
            ${[
              ["", "Show All"],
              ["READY", "Ready"],
              ["APPROVAL REQUIRED", "Approval Required"],
              ["CONFIGURATION REQUIRED", "Configuration Required"],
              ["SCOPE REQUIRED", "Scope Required"],
              ["BLOCKED", "Blocked"],
              ["TOOL MISSING", "Tool Missing"],
              ["NOT IMPLEMENTED", "Not Implemented"],
              ["FAILED", "Failed"],
            ].map(([fv, fl], idx) => `<button type="button" class="pill-tab ${idx === 0 ? "active" : ""}" data-rd-quick="${esc(fv)}">${esc(fl)}</button>`).join("")}
          </div>
          <div class="filter-bar">
            <select id="rd-f-cat" class="select"><option value="">All Categories</option>${rdCats.map((c) => `<option value="${esc(c.category)}">${esc(c.category)}</option>`).join("")}</select>
            <select id="rd-f-exec" class="select">
              <option value="">All Execution States</option>
              ${["READY","QUEUED","RUNNING","EXECUTED","CANDIDATE_FOUND","VALIDATING","CONFIRMED","NOT_CONFIRMED","INCONCLUSIVE","BLOCKED_APPROVAL","BLOCKED_CONFIG","BLOCKED_SCOPE","NOT_SELECTED","NOT_APPLICABLE","FAILED"].map((s) => `<option value="${s}">${s}</option>`).join("")}
            </select>
            <select id="rd-f-type" class="select">
              <option value="">All Test Classes</option>
              ${["ACTIVE_SECURITY_TEST","CONFIGURATION_AUDIT","SURFACE_DISCOVERY","PASSIVE_ANALYSIS","STATIC_ANALYSIS","REPORTING_ONLY"].map((s) => `<option value="${s}">${s}</option>`).join("")}
            </select>
            <select id="rd-f-val" class="select">
              <option value="">All Validation Tiers</option>
              ${["INDEPENDENTLY_VERIFIED","TARGET_TESTED","LOCALLY_TESTED","IMPLEMENTED"].map((s) => `<option value="${s}">${s}</option>`).join("")}
            </select>
            <input id="rd-q" class="input" style="flex:1;min-width:200px;" placeholder="Filter readiness matrix by ID, agent, tool, blocker..." />
          </div>
          <div class="table-wrap" style="max-height:440px;overflow-y:auto;">
            <table class="data-table">
              <thead><tr><th>Methodology</th><th>Category</th><th>Execution State</th><th>Validation</th><th>Readiness</th><th>Action</th></tr></thead>
              <tbody id="rd-tbody"></tbody>
            </table>
          </div>
        </div>
      `;

      let activeQuickRst = "";
      const paintReadinessRows = () => {
        const fc = ($("rd-f-cat") && $("rd-f-cat").value) || "";
        const fe = ($("rd-f-exec") && $("rd-f-exec").value) || "";
        const ft = ($("rd-f-type") && $("rd-f-type").value) || "";
        const fv = ($("rd-f-val") && $("rd-f-val").value) || "";
        const fq = ($("rd-q") && $("rd-q").value || "").toLowerCase().trim();
        const rows = rdRows.filter((m) => {
          if (activeQuickRst && String(m.readiness_status || "") !== activeQuickRst) return false;
          if (fc && m.category !== fc) return false;
          if (fe && m.execution_state !== fe) return false;
          if (ft && m.test_class !== ft && m.test_type !== ft) return false;
          if (fv && m.validation_status !== fv) return false;
          if (fq && !`${m.id} ${m.label} ${m.category} ${m.readiness_status} ${m.blocker_reason || ""}`.toLowerCase().includes(fq)) return false;
          return true;
        });
        const tb = $("rd-tbody");
        if (!tb) return;
        tb.innerHTML = rows.map((m) => `
          <tr>
            <td class="mono">${esc(m.id)}<div style="font-size:11px;color:var(--text-secondary);font-family:var(--font-sans);">${esc(m.label)}</div></td>
            <td><span class="badge">${esc(m.category)}</span></td>
            <td>${statusBadge(String(m.execution_state || "ready").toLowerCase())}</td>
            <td class="mono" style="font-size:11px;">${esc(m.validation_status || "IMPLEMENTED")}</td>
            <td>${statusBadge(String(m.readiness_status || "READY").toLowerCase())}${m.blocker_reason && m.readiness_status !== "READY" ? `<div class="muted" style="font-size:10.5px;">${esc(m.blocker_reason)}</div>` : ""}</td>
            <td>${m.readiness_status === "APPROVAL REQUIRED" ? `<button type="button" class="btn btn-sm" data-rd-appr="${esc(m.id)}">Approve</button>` : `<span class="muted">—</span>`}</td>
          </tr>
        `).join("");
        tb.querySelectorAll("[data-rd-appr]").forEach((b) => {
          b.onclick = async () => {
            try {
              await apiPost(`/api/readiness/approval-policy?project_id=${encodeURIComponent(state.projectId)}`, { methodology_id: b.getAttribute("data-rd-appr"), approved: true });
              toast(`Approved ${b.getAttribute("data-rd-appr")}`);
              renderSettingsPage();
            } catch (e) { toast(`Approve failed: ${e.message}`); }
          };
        });
      };
      paintReadinessRows();
      container.querySelectorAll("[data-rd-quick]").forEach((b) => {
        b.onclick = () => {
          activeQuickRst = b.getAttribute("data-rd-quick") || "";
          container.querySelectorAll("[data-rd-quick]").forEach((x) => x.classList.toggle("active", x === b));
          paintReadinessRows();
        };
      });
      ["rd-f-cat", "rd-f-exec", "rd-f-type", "rd-f-val", "rd-q"].forEach((id) => {
        if ($(id)) $(id).addEventListener(id === "rd-q" ? "input" : "change", paintReadinessRows);
      });

      $("btn-rd-check").onclick = async () => { await apiPost(`/api/readiness/check-all?project_id=${encodeURIComponent(state.projectId)}`, {}).catch(() => {}); toast("Readiness audit completed"); renderSettingsPage(); };
      $("btn-rd-fix").onclick = async () => {
        const res = await apiPost(`/api/readiness/fix-config?project_id=${encodeURIComponent(state.projectId)}`, {}).catch((e) => ({ error: e.message }));
        const log = $("rd-fix-log");
        if (log) { log.style.display = "block"; log.textContent = JSON.stringify(res.fix_result || res, null, 2); }
        toast("Safe configuration fixes applied");
        renderSettingsPage();
      };
      $("rd-profile").onchange = async () => {
        await apiPost(`/api/readiness/config-profile?project_id=${encodeURIComponent(state.projectId)}`, { profile_name: $("rd-profile").value }).catch(() => {});
        toast(`Applied config profile ${$("rd-profile").value}`);
        renderSettingsPage();
      };
      $("btn-bulk-sel-180").onclick = async () => {
        await apiPost(`/api/readiness/bulk-workflow?project_id=${encodeURIComponent(state.projectId)}`, { select_all: true, approve_eligible: false, include_intrusive: false, fix_config: false, run_local_tests: false });
        toast(`All ${fmtNum(activeTotalMeth)} methodologies selected in STRIX`);
        renderSettingsPage();
      };
      $("btn-bulk-approve").onclick = async () => {
        const inc = Boolean($("rd-inc-intrusive").checked);
        if (inc && !window.confirm("Approve Tier-1 Routine AND Tier-2 Intrusive checks? Tier-3 state-changing remains gated.")) return;
        await apiPost(`/api/readiness/approve-eligible?project_id=${encodeURIComponent(state.projectId)}`, { include_intrusive: inc });
        toast("Eligible checks approved");
        renderSettingsPage();
      };
      $("btn-bulk-full").onclick = async () => {
        const inc = Boolean($("rd-inc-intrusive").checked);
        if (inc && !window.confirm("Run Full Bulk Workflow including Tier-2 Intrusive checks? Tier-3 remains gated.")) return;
        await apiPost(`/api/readiness/bulk-workflow?project_id=${encodeURIComponent(state.projectId)}`, { select_all: true, approve_eligible: true, include_intrusive: inc, fix_config: true, run_local_tests: false });
        toast("Full Bulk Readiness Workflow completed");
        renderSettingsPage();
      };
      $("btn-save-pol").onclick = async () => {
        if ($("pol-t3").checked && !pol.state_changing_disruptive) {
          if (!window.confirm("Enable TIER 3 State-Changing & Disruptive Testing on explicitly authorized isolated lab targets?")) {
            $("pol-t3").checked = false;
            return;
          }
        }
        try {
          await apiPost(`/api/readiness/approval-policy?project_id=${encodeURIComponent(state.projectId)}`, {
            routine_non_destructive: $("pol-t1").checked,
            intrusive_verification: $("pol-t2").checked,
            state_changing_disruptive: $("pol-t3").checked,
          });
          toast("3-tier approval policy saved to strix_config.json");
          renderSettingsPage();
        } catch (e) { toast(`Save failed: ${e.message}`); }
      };
      $("btn-ap-load").onclick = async () => {
        const nm = $("rd-ap-select").value;
        if (!nm) return;
        if (nm === "isolated_lab_full" && !window.confirm("Load isolated_lab_full? Enables all 3 tiers!")) return;
        try {
          await apiPost(`/api/approval-profiles/load?project_id=${encodeURIComponent(state.projectId)}`, { name: nm });
          toast(`Loaded approval profile "${nm}"`);
          renderSettingsPage();
        } catch (e) { toast(`Load failed: ${e.message}`); }
      };
      $("btn-ap-save").onclick = async () => {
        const nm = $("rd-ap-name").value.trim();
        if (!nm) { toast("Enter an approval profile name"); return; }
        try {
          await apiPost("/api/approval-profiles", {
            name: nm,
            routine_non_destructive: $("pol-t1").checked,
            intrusive_verification: $("pol-t2").checked,
            state_changing_disruptive: $("pol-t3").checked,
          });
          toast(`Saved approval profile "${nm}"`);
          renderSettingsPage();
        } catch (e) { toast(`Save profile failed: ${e.message}`); }
      };
      $("btn-ap-del").onclick = async () => {
        const nm = $("rd-ap-select").value;
        if (!nm) return;
        try {
          await apiDelete(`/api/approval-profiles/${encodeURIComponent(nm)}`);
          toast(`Deleted approval profile "${nm}"`);
          renderSettingsPage();
        } catch (e) { toast(`Delete failed: ${e.message}`); }
      };
      $("btn-auth-val").onclick = async () => {
        const p = $("rd-auth-path").value.trim();
        if (!p) { toast("Enter synthetic account JSON path"); return; }
        try {
          const r = await apiPost("/api/auth-profiles/validate", { profile_path: p });
          toast(r.ready ? `Valid auth profile (${r.identities_count} identities)` : `Incomplete: ${(r.missing_details || [r.reason]).join("; ")}`);
        } catch (e) { toast(`Validation error: ${e.message}`); }
      };
      $("btn-auth-reg").onclick = async () => {
        const nm = $("rd-auth-name").value.trim(), p = $("rd-auth-path").value.trim();
        if (!nm || !p) { toast("Enter both profile name and path"); return; }
        try {
          await apiPost(`/api/auth-profiles/register?project_id=${encodeURIComponent(state.projectId)}`, { name: nm, profile_path: p, activate: true });
          toast(`Registered & activated auth profile "${nm}"`);
          renderSettingsPage();
        } catch (e) { toast(`Register failed: ${e.message}`); }
      };
      $("rd-auth-select").onchange = async () => {
        const nm = $("rd-auth-select").value;
        if (!nm) return;
        try {
          await apiPost(`/api/auth-profiles/activate?project_id=${encodeURIComponent(state.projectId)}`, { name: nm });
          toast(`Activated auth profile "${nm}"`);
          renderSettingsPage();
        } catch (e) { toast(`Activate failed: ${e.message}`); }
      };
      $("btn-save-ext-inputs").onclick = async () => {
        try {
          await apiPost(`/api/readiness/config-profile?project_id=${encodeURIComponent(state.projectId)}`, {
            profile_name: $("rd-profile").value,
            authorized_target: $("ext-target").value.trim(),
            auth_profile_path: $("rd-auth-path").value.trim(),
            local_source_dir: $("ext-src-dir").value.trim(),
            container_image: $("ext-img").value.trim(),
            infra_source_dir: $("ext-infra").value.trim(),
          });
          toast("External inputs persisted to strix_config.json");
          renderSettingsPage();
        } catch (e) { toast(`Save failed: ${e.message}`); }
      };
    }
  }

  // ------------------------- Router & Lifecycle -------------------------
  const PAGE_RENDERERS = {
    overview: renderOverview,
    "visual-brain": renderVisualBrain,
    events: renderEventTimelineRoute,
    tokens: renderTokensPage,
    assessments: renderAssessmentsPage,
    findings: renderFindingsPage,
    assets: async (myToken) => {
      const container = $("page-container");
      container.classList.remove("flush");
      try {
        await _strixLoadP610();
        if (myToken !== undefined && myToken !== state.renderToken) return;
        if (window.StrixP610VisualIntel && window.StrixP610VisualIntel.renderAssetInventoryP610) {
          await window.StrixP610VisualIntel.renderAssetInventoryP610(container, { projectId: state.projectId, renderToken: myToken, state });
          return;
        }
      } catch (err) { if (_isAbortErr(err) || (myToken !== undefined && myToken !== state.renderToken)) return; }
      if (myToken !== undefined && myToken !== state.renderToken) return;
      return renderAssetsPage(myToken);
    },
    ag12: renderAg12Page,
    evidence: renderEvidencePage,
    traffic: renderTrafficPage,
    agents: renderAgentsPage,
    decisions: renderDecisionsPage,
    methodologies: renderMethodologiesPage,
    knowledge: async (myToken) => {
      const container = $("page-container");
      container.classList.remove("flush");
      try {
        await _strixLoadP694();
        if (myToken !== undefined && myToken !== state.renderToken) return;
        if (window.StrixP694Enhancements && window.StrixP694Enhancements.renderKnowledgeBaseP694) {
          await window.StrixP694Enhancements.renderKnowledgeBaseP694(container, { projectId: state.projectId, renderToken: myToken, state, signal: state.pageAbort && state.pageAbort.signal });
          return;
        }
      } catch (err) { if (_isAbortErr(err) || (myToken !== undefined && myToken !== state.renderToken)) return; }
      if (myToken !== undefined && myToken !== state.renderToken) return;
      return renderKnowledgePage(myToken);
    },
    ctf: renderCtfPage,
    router: async (myToken) => {
      const container = $("page-container");
      container.classList.remove("flush");
      try {
        await _strixLoadP694();
        if (myToken !== undefined && myToken !== state.renderToken) return;
        if (window.StrixP694Enhancements && window.StrixP694Enhancements.renderModelRouterP694) {
          await window.StrixP694Enhancements.renderModelRouterP694(container, { renderToken: myToken, state, signal: state.pageAbort && state.pageAbort.signal });
          return;
        }
      } catch (err) { if (_isAbortErr(err) || (myToken !== undefined && myToken !== state.renderToken)) return; }
      if (myToken !== undefined && myToken !== state.renderToken) return;
      return renderRouterPage(myToken);
    },
    tools: renderToolsPage,
    "architecture-graph": renderArchitectureGraph,
    resources: renderResourcesRoute,
    health: renderHealthPage,
    reports: renderReportsPage,
    audit: renderAuditPage,
    governance: async (myToken) => {
      const container = $("page-container");
      container.classList.remove("flush");
      try {
        await _strixLoadP694();
        if (myToken !== undefined && myToken !== state.renderToken) return;
        if (window.StrixP694Enhancements && window.StrixP694Enhancements.renderGovernanceP694) {
          await window.StrixP694Enhancements.renderGovernanceP694(container, { projectId: state.projectId, invalidateCache, renderToken: myToken, state, signal: state.pageAbort && state.pageAbort.signal });
          return;
        }
      } catch (err) { if (_isAbortErr(err) || (myToken !== undefined && myToken !== state.renderToken)) return; }
      if (myToken !== undefined && myToken !== state.renderToken) return;
      return renderGovernancePage(myToken);
    },
    settings: renderSettingsPage,
  };

  function _closeMobileSidebar() {
    const sh = $("app-shell");
    const bd = $("sidebar-backdrop");
    const btn = $("btn-mobile-nav");
    if (sh) sh.classList.remove("mobile-sidebar-open");
    if (bd) bd.classList.remove("open");
    if (btn) btn.setAttribute("aria-expanded", "false");
  }

  function navigate(routeId, subTab = "") {
    if (!PAGE_RENDERERS[routeId]) routeId = "overview";
    if (window.StrixP694Enhancements && window.StrixP694Enhancements.dispose) window.StrixP694Enhancements.dispose();
    if (window.StrixP610VisualIntel && window.StrixP610VisualIntel.dispose) window.StrixP610VisualIntel.dispose();
    if (window.StrixDocsStudio && window.StrixDocsStudio.dispose) window.StrixDocsStudio.dispose();
    state.route = routeId;
    state.subTab = subTab;
    const hash = subTab ? `#${routeId}/${subTab}` : `#${routeId}`;
    if (window.location.hash !== hash) {
      history.replaceState(null, "", hash);
    }
    _closeMobileSidebar();
    updateBreadcrumbs();
    renderSidebar();
    renderPage();
  }

  const LIVE_AUTO_REFRESH_ROUTES = new Set([
    "overview", "events", "resources", "tokens", "assessments", "findings", "assets",
    "ag12", "evidence", "agents", "decisions", "methodologies",
    "router", "tools", "health", "audit",
  ]);

  function _isUserInteracting() {
    if (document.hidden) return true;
    const dlg = $("cmd-palette-dialog");
    if (dlg && dlg.open) return true;
    const modal = $("global-modal");
    if (modal && modal.classList.contains("open")) return true;
    const drawer = $("detail-drawer");
    if (drawer && drawer.classList.contains("open")) return true;
    const picker = $("project-picker-menu");
    if (picker && picker.classList.contains("open")) return true;
    const active = document.activeElement;
    if (active && active.closest && active.closest("#page-container")) {
      const tag = (active.tagName || "").toUpperCase();
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return true;
    }
    return false;
  }

  const MIN_LIVE_REFRESH_GAP_MS = 6000;

  function scheduleLiveRefresh(reason = "sse") {
    if (!LIVE_AUTO_REFRESH_ROUTES.has(state.route)) return;
    if (_isUserInteracting() || state.bgRefreshBusy || state.fgRenderBusy) return;
    const elapsed = Date.now() - (state.lastLiveRefreshAt || 0);
    const waitMs = Math.max(1500, MIN_LIVE_REFRESH_GAP_MS - elapsed);
    if (state.liveRefreshTimer) clearTimeout(state.liveRefreshTimer);
    state.liveRefreshTimer = setTimeout(() => {
      state.liveRefreshTimer = null;
      if (_isUserInteracting() || state.bgRefreshBusy || state.fgRenderBusy || !LIVE_AUTO_REFRESH_ROUTES.has(state.route)) return;
      if ((Date.now() - (state.lastLiveRefreshAt || 0)) < MIN_LIVE_REFRESH_GAP_MS) return;
      invalidateCache();
      renderPage({ silent: true, force: false });
      if (state.route !== "overview") hydrateShellMetadata(false);
    }, waitMs);
  }

  async function renderPage(opts = {}) {
    const silent = Boolean(opts && opts.silent);
    const force = Boolean(opts && opts.force);
    if (silent && (state.bgRefreshBusy || state.fgRenderBusy)) return;
    if (!silent) {
      if (state.liveRefreshTimer) {
        clearTimeout(state.liveRefreshTimer);
        state.liveRefreshTimer = null;
      }
      state.fgRenderBusy = true;
    }
    if (!silent && state.pageAbort) {
      try { state.pageAbort.abort(); } catch (_) {}
    }
    if (!silent || !state.pageAbort) {
      state.pageAbort = new AbortController();
    }
    if (silent) state.bgRefreshBusy = true;
    const myToken = silent ? state.renderToken : (++state.renderToken);
    const stack = document.querySelector(".main-stage-stack");
    const brainLayer = $("brain-persistent-layer");

    if (!silent) {
      disposePageTables();
      if (window.StrixVisualBrainStudio && window.StrixVisualBrainStudio.unmount) {
        window.StrixVisualBrainStudio.unmount();
      }
      if (window.StrixEvidenceAssurance && window.StrixEvidenceAssurance.dispose) {
        window.StrixEvidenceAssurance.dispose();
      }
      if (window.StrixDocsStudio && window.StrixDocsStudio.dispose) {
        window.StrixDocsStudio.dispose();
      }
      if (window.StrixCharts && window.StrixCharts.disposeAll) {
        window.StrixCharts.disposeAll();
      }
    }
    updateBreadcrumbs();

    if (state.route === "visual-brain" && state.subTab !== "evidence_assurance" && state.subTab !== "studio") {
      renderVisualBrain();
      return;
    }

    if (stack) stack.classList.remove("brain-active");
    if (brainLayer) brainLayer.setAttribute("aria-hidden", "true");
    const _pcUninert = $("page-container");
    if (_pcUninert) { _pcUninert.removeAttribute("aria-hidden"); _pcUninert.inert = false; }
    if (state.brainMounted) {
      const iframe = $("brain-iframe");
      if (iframe && iframe.contentWindow) {
        try { iframe.contentWindow.postMessage({ type: "strix:brain-command", visible: false }, window.location.origin); } catch (_) {}
      }
    }

    const fn = PAGE_RENDERERS[state.route] || renderOverview;
    const pc = $("page-container");
    const prevScroll = pc ? pc.scrollTop : 0;
    const routeMeta = NAV_GROUPS.flatMap((g) => g.items).find((x) => x.id === state.route);
    let skelTimer = null;
    if (pc && !silent) {
      pc.classList.remove("page-enter");
      const prevFirstChild = pc.firstElementChild;
      // Brief subtle skeleton if page takes >90ms before painting its shell (never overwrites already-painted content!)
      skelTimer = setTimeout(() => {
        if (myToken === state.renderToken && pc && pc.firstElementChild === prevFirstChild) {
          pc.innerHTML = renderPageSkeleton(routeMeta ? routeMeta.label : "Loading");
        }
      }, 90);
    }
    const prevForce = state.forceNextFetch;
    if (force) state.forceNextFetch = true;
    try {
      await fn(myToken);
      if (skelTimer) clearTimeout(skelTimer);
      if (myToken === state.renderToken && pc) {
        if (!silent) {
          await _attachV8PanelIfRoute(state.route, pc);
        }
        ensurePageAccessibility();
        if (silent) {
          pc.scrollTop = prevScroll;
        } else {
          pc.scrollTop = 0;
          void pc.offsetWidth;
          pc.classList.add("page-enter");
        }
      }
    } catch (err) {
      if (skelTimer) clearTimeout(skelTimer);
      if (err && (err.name === "AbortError" || myToken !== state.renderToken)) return;
      if (!silent) {
        $("page-container").innerHTML = `<div class="state-box" role="alert"><h4>View Render Error</h4><p>${esc(err.message)}</p><button type="button" class="btn btn-sm" id="strix-view-retry">Retry</button></div>`;
        const _rb = $("strix-view-retry");
        if (_rb) _rb.onclick = () => renderPage({ force: true });
      }
    } finally {
      state.forceNextFetch = prevForce;
      state.lastLiveRefreshAt = Date.now();
      if (silent) state.bgRefreshBusy = false;
      else if (myToken === state.renderToken) state.fgRenderBusy = false;
    }
  }

  let _shellMetaAbort = null;
  async function hydrateShellMetadata(force = false) {
    try {
      if (_shellMetaAbort && force) {
        try { _shellMetaAbort.abort(); } catch (_) {}
      }
      if (!_shellMetaAbort || _shellMetaAbort.signal.aborted) {
        _shellMetaAbort = new AbortController();
      }
      const qPid = state.projectId ? `project_id=${encodeURIComponent(state.projectId)}&compact=1` : "compact=1";
      const d = await apiGet(`/api/ui/overview-summary?${qPid}`, { force, ttlMs: 8000, signal: _shellMetaAbort.signal });
      if (!d) return;
      state.overview = d;
      populateProjectsDropdown(d.available_projects, d.project_id);
      updateSidebarFooter(d.platform_inventory, d.run_id, d.is_live_running);
      if (state.shellRetryTimer) {
        clearTimeout(state.shellRetryTimer);
        state.shellRetryTimer = null;
      }
    } catch (_) {
      if (!state.overview && !state.shellRetryTimer) {
        state.shellRetryTimer = setTimeout(() => {
          state.shellRetryTimer = null;
          if (!state.overview) hydrateShellMetadata(false);
        }, 2500);
      }
    }
  }

  // ------------------------- Native Dialog Command Palette (Ctrl+K) & Help Modal -------------------------
  let _cmdPaletteBound = false;
  let _cmdPaletteTimer = 0;
  let _cmdPaletteAbort = null;
  let _cmdPaletteActions = [];
  let _cmdPaletteActiveIdx = 0;

  function closeCommandPalette() {
    const dlg = $("cmd-palette-dialog");
    clearTimeout(_cmdPaletteTimer);
    if (_cmdPaletteAbort) {
      try { _cmdPaletteAbort.abort(); } catch (_) {}
      _cmdPaletteAbort = null;
    }
    if (dlg && dlg.open) {
      try { dlg.close(); } catch (_) {}
    }
    if (state._lastPaletteOpener && state._lastPaletteOpener.isConnected) {
      try { state._lastPaletteOpener.focus(); } catch (_) {}
      state._lastPaletteOpener = null;
    }
  }

  function openGlobalSearch() {
    const dlg = $("cmd-palette-dialog");
    const inp = $("cmd-palette-input");
    const listEl = $("cmd-palette-list");
    const statusEl = $("cmd-palette-status");
    if (!dlg || !inp || !listEl) return;

    const allPages = NAV_GROUPS.flatMap((g) => g.items.map((it) => ({ ...it, group: g.label })));
    const archModes = [
      { id: "architecture", label: "Architecture Explorer · System Architecture", sub: "12 compound subsystem groups & 38 verified modules" },
      { id: "health", label: "Architecture Explorer · Component Health", sub: "10-state availability taxonomy & service probes" },
      { id: "lifecycle", label: "Architecture Explorer · Data Lifecycle", sub: "End-to-end assessment & verification flow" },
      { id: "evidence_assurance", label: "Architecture Explorer · Evidence Assurance", sub: "4-pillar integrity, provenance & AG-12 graph" },
      { id: "activity", label: "Architecture Explorer · Historical Activity", sub: "Observed runtime events & MCP telemetry" },
      { id: "resources", label: "Architecture Explorer · System Resources", sub: "Live /proc footprint & SQLite storage map" },
    ];

    const syncActiveOption = () => {
      const opts = listEl.querySelectorAll(".cmd-palette-item[data-cp-idx]");
      if (!opts.length) {
        inp.removeAttribute("aria-activedescendant");
        return;
      }
      if (_cmdPaletteActiveIdx < 0) _cmdPaletteActiveIdx = opts.length - 1;
      if (_cmdPaletteActiveIdx >= opts.length) _cmdPaletteActiveIdx = 0;
      opts.forEach((btn, i) => {
        const isAct = i === _cmdPaletteActiveIdx;
        btn.classList.toggle("active", isAct);
        btn.setAttribute("aria-selected", isAct ? "true" : "false");
        if (isAct) {
          inp.setAttribute("aria-activedescendant", btn.id);
          btn.scrollIntoView({ block: "nearest" });
        }
      });
    };

    const renderResults = (query, remote = {}) => {
      const ql = String(query || "").trim().toLowerCase();
      _cmdPaletteActions = [];
      const groupsHtml = [];

      // 1. Dashboard Routes & Architecture Explorer Modes
      const routeHits = allPages
        .filter((p) => !ql || `${p.label} ${p.group} ${p.id}`.toLowerCase().includes(ql))
        .slice(0, ql ? 10 : 8);
      const archHits = ql
        ? archModes.filter((m) => `${m.label} ${m.sub} ${m.id}`.toLowerCase().includes(ql))
        : [];
      if (routeHits.length || archHits.length) {
        const itemsHtml = [
          ...routeHits.map((p) => {
            const idx = _cmdPaletteActions.length;
            _cmdPaletteActions.push(() => { closeCommandPalette(); navigate(p.id); });
            return `<button type="button" id="cp-opt-${idx}" role="option" aria-selected="false" class="cmd-palette-item" data-cp-idx="${idx}">
              <span class="cmd-palette-item-main">${ICONS[p.icon] || _ic("arrow-right", 14)}<span>${esc(p.label)}</span></span>
              <span class="badge st-muted">${esc(p.group)}</span>
            </button>`;
          }),
          ...archHits.map((m) => {
            const idx = _cmdPaletteActions.length;
            _cmdPaletteActions.push(() => { closeCommandPalette(); navigate("architecture-graph", m.id); });
            return `<button type="button" id="cp-opt-${idx}" role="option" aria-selected="false" class="cmd-palette-item" data-cp-idx="${idx}">
              <span class="cmd-palette-item-main">${_ic("brain", 14)}<span>${esc(m.label)}</span></span>
              <span class="badge st-info">Mode</span>
            </button>`;
          }),
        ];
        groupsHtml.push(`<div class="cmd-palette-group-label">Navigation &amp; Views</div>${itemsHtml.join("")}`);
      }

      // 2. Authorized Current-Project Findings
      const localFnds = (state.overview && state.overview.recent_findings) || [];
      const remoteFnds = Array.isArray(remote.findings) ? remote.findings : [];
      const seenF = new Set();
      const mergedFnds = [];
      [...remoteFnds, ...localFnds].forEach((f) => {
        const fid = String(f.finding_id || f.id || "");
        if (!fid || seenF.has(fid)) return;
        const txt = `${fid} ${f.title || ""} ${f.asset || f.endpoint || ""} ${f.cwe || ""}`.toLowerCase();
        if (!ql || txt.includes(ql)) {
          seenF.add(fid);
          mergedFnds.push(f);
        }
      });
      if (mergedFnds.length) {
        const fHtml = mergedFnds.slice(0, 6).map((f) => {
          const idx = _cmdPaletteActions.length;
          const fid = String(f.finding_id || f.id || "—");
          _cmdPaletteActions.push(() => {
            closeCommandPalette();
            openFindingDrawer({
              id: fid,
              title: f.title || "Finding",
              severity: String(f.severity || "info").toLowerCase(),
              status: f.status || f.verification_state || "unverified",
              verification_state_8: f.verification_state_8 || f.verification_state || f.status || "not_verified",
              is_verified: Boolean(f.is_verified || f.independent_verified),
              asset: f.asset || f.endpoint || "—",
              owner: f.owner || f.reviewer_attribution || "Unreviewed",
              owner_full: f.owner_full || f.reviewer_attribution || "Unreviewed",
              discovered: f.discovered || f.recorded_at || f.created_at || "—",
              cwe: f.cwe || "",
              summary: f.summary || f.description || "",
            });
          });
          return `<button type="button" id="cp-opt-${idx}" role="option" aria-selected="false" class="cmd-palette-item" data-cp-idx="${idx}">
            <span class="cmd-palette-item-main"><span class="mono" style="font-size:11px;color:var(--text-muted);">${esc(fid)}</span><span>${esc(redactTarget(f.title || "Untitled"))}</span></span>
            ${sevBadge(f.severity)}
          </button>`;
        });
        groupsHtml.push(`<div class="cmd-palette-group-label">Authorized Project Findings</div>${fHtml.join("")}`);
      }

      // 3. Authorized Indexed Documentation (SQLite FTS5)
      const docsHits = Array.isArray(remote.docs) ? remote.docs : [];
      if (docsHits.length) {
        const dHtml = docsHits.slice(0, 5).map((doc) => {
          const idx = _cmdPaletteActions.length;
          _cmdPaletteActions.push(() => { closeCommandPalette(); navigate("reports"); });
          return `<button type="button" id="cp-opt-${idx}" role="option" aria-selected="false" class="cmd-palette-item" data-cp-idx="${idx}">
            <span class="cmd-palette-item-main">${_ic("file-text", 14)}<span>${esc(doc.title || doc.doc_id || "Document")}</span></span>
            <span class="badge st-info mono">Doc</span>
          </button>`;
        });
        groupsHtml.push(`<div class="cmd-palette-group-label">Documentation (FTS5)</div>${dHtml.join("")}`);
      }

      // 4. Knowledge Base (Authorized Read-Only)
      const kbHits = Array.isArray(remote.kb) ? remote.kb : [];
      if (kbHits.length) {
        const kHtml = kbHits.slice(0, 5).map((k) => {
          const idx = _cmdPaletteActions.length;
          _cmdPaletteActions.push(() => { closeCommandPalette(); navigate("knowledge"); });
          return `<button type="button" id="cp-opt-${idx}" role="option" aria-selected="false" class="cmd-palette-item" data-cp-idx="${idx}">
            <span class="cmd-palette-item-main">${_ic("book-open", 14)}<span>${esc(k.title || k.name || k.id || "KB Entry")}</span></span>
            <span class="badge st-muted">${esc(k.category || k.source || "KB")}</span>
          </button>`;
        });
        groupsHtml.push(`<div class="cmd-palette-group-label">Knowledge Base</div>${kHtml.join("")}`);
      }

      // 5. Read-Only Display & Theme Controls (zero mutating/scan commands)
      const prefs = TE.loadPrefs();
      const ctrlItems = [
        {
          label: prefs.density === "compact" ? "Switch to Comfortable Density" : "Switch to Compact Density",
          meta: "Layout",
          icon: "columns",
          run: () => {
            const next = TE.loadPrefs().density === "compact" ? "comfortable" : "compact";
            TE.savePrefs({ density: next });
            closeCommandPalette();
            toast(next === "compact" ? "Compact layout density enabled" : "Comfortable layout density enabled");
          },
        },
        {
          label: prefs.presentationMode ? "Disable Presentation Redaction Mode" : "Enable Presentation Redaction Mode",
          meta: "Privacy",
          icon: "shield",
          run: () => {
            const cur = TE.loadPrefs().presentationMode;
            TE.savePrefs({ presentationMode: !cur });
            applyShellPreferences();
            closeCommandPalette();
            renderPage();
            toast(cur ? "Exited Presentation Mode" : "Enterprise Presentation Mode Enabled");
          },
        },
        ...TE.THEMES.map((t) => ({
          label: `Theme: ${t.name}${t.isLight ? " (Light)" : ""}`,
          meta: t.id === prefs.theme ? "Active" : (t.isLight ? "Light" : "Dark"),
          icon: t.isLight ? "sun" : "moon",
          run: () => {
            TE.applyTheme(t.id);
            closeCommandPalette();
            toast(`Theme applied: ${t.name}`);
            if (state.route === "settings") renderPage();
          },
        })),
      ].filter((c) => !ql || `${c.label} ${c.meta} theme density presentation light dark`.toLowerCase().includes(ql));

      if (ctrlItems.length) {
        const cHtml = ctrlItems.slice(0, ql ? 8 : 4).map((c) => {
          const idx = _cmdPaletteActions.length;
          _cmdPaletteActions.push(c.run);
          return `<button type="button" id="cp-opt-${idx}" role="option" aria-selected="false" class="cmd-palette-item" data-cp-idx="${idx}">
            <span class="cmd-palette-item-main">${_ic(c.icon, 14)}<span>${esc(c.label)}</span></span>
            <span class="badge st-muted">${esc(c.meta)}</span>
          </button>`;
        });
        groupsHtml.push(`<div class="cmd-palette-group-label">Display &amp; Themes (Read-Only)</div>${cHtml.join("")}`);
      }

      if (!groupsHtml.length) {
        listEl.innerHTML = `<div class="state-box" style="margin:8px;"><p>No matching routes, findings, documents, or display controls for "${esc(query)}".</p></div>`;
      } else {
        listEl.innerHTML = groupsHtml.join("");
        listEl.querySelectorAll(".cmd-palette-item[data-cp-idx]").forEach((btn) => {
          btn.onclick = () => {
            const fn = _cmdPaletteActions[Number(btn.getAttribute("data-cp-idx"))];
            if (fn) fn();
          };
          btn.onmouseenter = () => {
            _cmdPaletteActiveIdx = Number(btn.getAttribute("data-cp-idx"));
            syncActiveOption();
          };
        });
      }
      _cmdPaletteActiveIdx = 0;
      syncActiveOption();
    };

    const scheduleRemoteSearch = (query) => {
      clearTimeout(_cmdPaletteTimer);
      if (_cmdPaletteAbort) {
        try { _cmdPaletteAbort.abort(); } catch (_) {}
        _cmdPaletteAbort = null;
      }
      const trimmed = String(query || "").trim();
      if (trimmed.length < 2) {
        if (statusEl) statusEl.textContent = "Read-only authorized search · Project scope enforced";
        return;
      }
      if (statusEl) statusEl.textContent = `Searching authorized findings, docs (FTS5), and KB for "${trimmed}"...`;
      _cmdPaletteTimer = setTimeout(async () => {
        const ac = new AbortController();
        _cmdPaletteAbort = ac;
        const pid = encodeURIComponent(state.projectId || "");
        const qEnc = encodeURIComponent(trimmed);
        try {
          const [fRes, dRes, kRes] = await Promise.all([
            apiGet(`/api/findings?project_id=${pid}&q=${qEnc}&limit=8`, { ttlMs: 3000, signal: ac.signal }).catch(() => ({ findings: [] })),
            apiGet(`/api/docs/search?q=${qEnc}&project_id=${pid}&limit=6`, { ttlMs: 3000, signal: ac.signal }).catch(() => ({ results: [] })),
            apiGet(`/api/kb/search?q=${qEnc}&limit=6`, { ttlMs: 5000, signal: ac.signal }).catch(() => ({ results: [] })),
          ]);
          if (ac.signal.aborted || !dlg.open) return;
          const findings = fRes.findings || fRes.items || [];
          const docs = dRes.results || dRes.documents || dRes.items || [];
          const kb = kRes.results || kRes.items || kRes.records || [];
          renderResults(trimmed, { findings, docs, kb });
          if (statusEl) {
            statusEl.textContent = `Found ${findings.length} finding(s), ${docs.length} doc(s), ${kb.length} KB record(s) · Authorized scope`;
          }
        } catch (_) {}
      }, 180);
    };

    if (!_cmdPaletteBound) {
      _cmdPaletteBound = true;
      inp.addEventListener("input", (e) => {
        renderResults(e.target.value);
        scheduleRemoteSearch(e.target.value);
      });
      inp.addEventListener("keydown", (e) => {
        if (e.key === "ArrowDown") {
          e.preventDefault();
          _cmdPaletteActiveIdx += 1;
          syncActiveOption();
        } else if (e.key === "ArrowUp") {
          e.preventDefault();
          _cmdPaletteActiveIdx -= 1;
          syncActiveOption();
        } else if (e.key === "Enter") {
          const fn = _cmdPaletteActions[_cmdPaletteActiveIdx];
          if (fn) {
            e.preventDefault();
            fn();
          }
        }
      });
      const closeBtn = $("btn-cmd-palette-close");
      if (closeBtn) closeBtn.addEventListener("click", closeCommandPalette);
      dlg.addEventListener("click", (e) => {
        if (e.target === dlg) closeCommandPalette();
      });
      dlg.addEventListener("cancel", () => {
        clearTimeout(_cmdPaletteTimer);
        if (_cmdPaletteAbort) { try { _cmdPaletteAbort.abort(); } catch (_) {} _cmdPaletteAbort = null; }
      });
      dlg.addEventListener("close", () => {
        if (state._lastPaletteOpener && state._lastPaletteOpener.isConnected) {
          try { state._lastPaletteOpener.focus(); } catch (_) {}
          state._lastPaletteOpener = null;
        }
      });
    }

    state._lastPaletteOpener = document.activeElement;
    inp.value = "";
    renderResults("");
    if (!dlg.open) {
      try { dlg.showModal(); } catch (_) { dlg.setAttribute("open", ""); }
    }
    setTimeout(() => inp.focus(), 15);
  }

  function openHelpModal() {
    openModal("STRIX Enterprise — Keyboard Shortcuts & Platform Guide", `
      <div class="table-wrap">
        <table class="data-table">
          <thead><tr><th>Shortcut / Feature</th><th>Action</th></tr></thead>
          <tbody>
            <tr><td class="mono">Ctrl + K</td><td>Open native Command Palette (read-only authorized routes, findings, docs FTS5, KB &amp; themes)</td></tr>
            <tr><td class="mono">Esc</td><td>Close open command palette, drawer, modal, or popover</td></tr>
            <tr><td>Left Sidebar / Visual Brain</td><td>Full interactive 18-layout Visual Brain Cortex preserved verbatim inside unified shell</td></tr>
            <tr><td>Left Sidebar / Architecture Graph</td><td>Six-mode interactive Cytoscape System Architecture Explorer</td></tr>
            <tr><td>Settings / Appearance</td><td>10 preserved dark themes (Obsidian Precision / Black Diamond default), optional Daylight Clarity light theme, density &amp; presentation redaction</td></tr>
          </tbody>
        </table>
      </div>
    `);
  }

  // ------------------------- Single Shared SSE Connection -------------------------
  const SSE_NAMED_EVENTS = [
    "brain.snapshot_complete",
    "brain.live_state",
    "brain.graph_delta",
    "brain.server_shutdown",
    "tool.executed",
    "http.request",
    "agent.started",
    "agent.spawned",
    "agent.completed",
    "agent.failed",
    "mcp.call.started",
    "mcp.call.completed",
    "mcp.call.failed",
    "finding.created",
    "finding.recorded",
    "finding.verification.completed",
    "methodology.selected",
    "methodology.dispatched",
    "decision.recorded",
    "hypothesis.updated",
    "chain.transitioned",
    "operator.command",
    "budget.updated",
    "endpoint.discovered",
  ];

  function _handleSseEvent(eventType, ev) {
    setConnState("live", "Real-time");
    let msg = {};
    try {
      msg = ev && ev.data ? JSON.parse(ev.data) : {};
    } catch (_) {
      msg = {};
    }
    const effType = String(eventType || msg.event_type || msg.type || "event");
    if (effType === "brain.snapshot_complete") {
      state.sseSnapshotReady = true;
      return;
    }
    if (effType === "brain.server_shutdown") {
      setConnState("degraded", "Reconnecting");
      return;
    }
    if (effType === "brain.live_state") {
      if (typeof msg.is_live_running === "boolean" && state.overview && (!msg.project_id || msg.project_id === state.overview.project_id)) {
        if (state.overview.is_live_running !== msg.is_live_running) {
          scheduleLiveRefresh("live_state");
        }
      }
      return;
    }
    if (!state.sseSnapshotReady) return;
    if (effType === "brain.graph_delta") {
      if (Number(msg.new_events || 0) > 0) {
        scheduleLiveRefresh("graph_delta");
      }
      return;
    }
    if (effType !== "heartbeat") {
      const detail = msg.summary || msg.message || effType;
      state.notifications.unshift({
        title: effType,
        detail,
        ts: msg.timestamp || new Date().toISOString(),
      });
      state.notifications = state.notifications.slice(0, 20);
      if ($("notif-dot")) $("notif-dot").hidden = false;
      scheduleLiveRefresh(effType);
    }
  }

  let _busBound = false;
  function connectLiveStream(projectId = "", reconnect = false) {
    const targetPid = String(projectId || state.projectId || "");
    if (window.StrixTelemetryBus) {
      if (!_busBound) {
        _busBound = true;
        window.StrixTelemetryBus.onStatus((st) => {
          const cssSt = st.status === "live" ? "live"
            : (st.status === "disconnected" ? "offline" : "degraded");
          setConnState(cssSt, st.label);
        });
        window.StrixTelemetryBus.subscribe((effType, msg, rec, snapshotReady) => {
          if (effType === "brain.live_state") {
            if (typeof msg.is_live_running === "boolean" && state.overview && (!msg.project_id || msg.project_id === state.overview.project_id)) {
              if (state.overview.is_live_running !== msg.is_live_running) {
                scheduleLiveRefresh("live_state");
              }
            }
            return;
          }
          if (!snapshotReady) return;
          if (effType === "brain.graph_delta") {
            if (Number(msg.new_events || 0) > 0) scheduleLiveRefresh("graph_delta");
            return;
          }
          if (effType !== "heartbeat" && effType !== "brain.snapshot_complete") {
            state.notifications.unshift({
              title: effType,
              detail: rec.summary,
              ts: rec.timestamp,
            });
            state.notifications = state.notifications.slice(0, 20);
            if ($("notif-dot")) $("notif-dot").hidden = false;
            scheduleLiveRefresh(effType);
          }
        });
      }
      window.StrixTelemetryBus.connect(targetPid, reconnect);
      return;
    }
    if (state.sse) {
      if (!reconnect && state.sseProjectId === targetPid) return;
      try { state.sse.close(); } catch (_) {}
      state.sse = null;
    }
    state.sseProjectId = targetPid;
    state.sseSnapshotReady = false;
    try {
      const url = targetPid
        ? `/api/brain/events?project_id=${encodeURIComponent(targetPid)}`
        : "/api/brain/events";
      const es = new EventSource(url);
      state.sse = es;
      es.onopen = () => setConnState("live", "Live");
      es.onmessage = (ev) => _handleSseEvent("message", ev);
      SSE_NAMED_EVENTS.forEach((evtName) => {
        es.addEventListener(evtName, (ev) => _handleSseEvent(evtName, ev));
      });
      es.onerror = () => setConnState("degraded", "Reconnecting");
    } catch (_) {
      setConnState("offline", "Disconnected");
    }
  }

  function setConnState(st, label) {
    state.sseStatus = st;
    const pill = $("live-conn-pill");
    if (pill) {
      pill.className = `conn-pill ${st}`;
      if ($("live-conn-label")) $("live-conn-label").textContent = label;
    }
    const ovBadge = $("ov-realtime-badge");
    if (ovBadge) {
      ovBadge.className = `badge ${st === "live" ? "st-online" : "st-pending"}`;
      ovBadge.innerHTML = st === "live"
        ? `<span class="live-blink-dot" aria-hidden="true"></span> Real-time`
        : `● ${esc(label)}`;
    }
  }

  function applyShellPreferences() {
    const prefs = TE.loadPrefs();
    const shell = $("app-shell");
    if (shell) shell.classList.toggle("sidebar-collapsed", !!prefs.sidebarCollapsed);
    if ($("btn-presentation-toggle")) $("btn-presentation-toggle").classList.toggle("active", !!prefs.presentationMode);
    if ($("pres-demo-toggle")) $("pres-demo-toggle").checked = !!prefs.presentationDemoData;
  }

  // ------------------------- Initialization -------------------------
  async function boot() {
    await TE.syncFromServer();
    applyShellPreferences();

    // Parse initial hash
    const rawHash = (window.location.hash || "#overview").replace(/^#/, "");
    const [r0, r1] = rawHash.split("/");
    state.route = PAGE_RENDERERS[r0] ? r0 : "overview";
    state.subTab = r1 || "";

    renderSidebar();
    if (state.route !== "overview") hydrateShellMetadata(false);

    // Header bindings
    $("btn-sidebar-collapse").onclick = () => {
      const p = TE.loadPrefs();
      TE.savePrefs({ sidebarCollapsed: !p.sidebarCollapsed });
      applyShellPreferences();
    };
    if ($("btn-mobile-nav")) {
      $("btn-mobile-nav").onclick = () => {
        const sh = $("app-shell");
        const bd = $("sidebar-backdrop");
        const open = sh && !sh.classList.contains("mobile-sidebar-open");
        if (sh) sh.classList.toggle("mobile-sidebar-open", open);
        if (bd) bd.classList.toggle("open", open);
        $("btn-mobile-nav").setAttribute("aria-expanded", open ? "true" : "false");
      };
    }
    if ($("sidebar-backdrop")) {
      $("sidebar-backdrop").onclick = _closeMobileSidebar;
    }
    if ($("btn-density-toggle")) {
      const syncDensBtn = () => {
        const isComp = TE.loadPrefs().density === "compact";
        $("btn-density-toggle").classList.toggle("active", isComp);
        $("btn-density-toggle").setAttribute("aria-pressed", isComp ? "true" : "false");
      };
      syncDensBtn();
      $("btn-density-toggle").onclick = () => {
        const cur = TE.loadPrefs().density === "compact" ? "comfortable" : "compact";
        TE.savePrefs({ density: cur });
        syncDensBtn();
        toast(cur === "compact" ? "Compact layout density enabled" : "Regular layout density enabled");
      };
    }
    if (TE && TE.onChange) {
      TE.onChange(() => updateBreadcrumbs());
    }
    $("project-select").onchange = (e) => selectProject(e.target.value);
    $("project-picker-btn").onclick = (e) => {
      e.stopPropagation();
      _hidePopover($("theme-popover"));
      _hidePopover($("notif-popover"));
      const menu = $("project-picker-menu");
      const opening = !menu.classList.contains("open");
      if (opening) {
        renderProjectPickerMenu("");
        positionProjectPickerMenu();
        menu.classList.add("open");
        $("project-picker-btn").setAttribute("aria-expanded", "true");
        setTimeout(() => {
          const inp = $("project-picker-search-input");
          if (inp) {
            try { inp.focus({ preventScroll: true }); } catch (_) { inp.focus(); }
          }
          positionProjectPickerMenu();
        }, 40);
      } else {
        closeProjectPicker();
      }
    };
    window.addEventListener("resize", () => {
      const menu = $("project-picker-menu");
      if (menu && menu.classList.contains("open")) positionProjectPickerMenu();
    });
    window.addEventListener("blur", () => {
      setTimeout(() => {
        if (document.activeElement && document.activeElement.tagName === "IFRAME") {
          closeProjectPicker();
          _hidePopover($("theme-popover"));
          _hidePopover($("notif-popover"));
        }
      }, 0);
    });
    $("workspace-select").onchange = (e) => {
      state.workspace = e.target.value;
      const selOpt = e.target.options && e.target.selectedIndex >= 0 ? e.target.options[e.target.selectedIndex] : null;
      const wsLabel = selOpt ? selOpt.textContent.trim() : state.workspace;
      if ($("user-workspace-label")) $("user-workspace-label").textContent = wsLabel;
      const wsRouteMap = {
        "ctf-ops": "overview",
        "ctf-lab": "ctf",
        "enterprise-soc": "agents",
        "bug-bounty": "findings",
      };
      const targetRoute = wsRouteMap[state.workspace] || "overview";
      navigate(targetRoute);
      updateBreadcrumbs();
      toast(`Workspace switched to ${wsLabel}`);
    };
    $("btn-global-search").onclick = openGlobalSearch;
    if ($("btn-hdr-report-designer")) {
      $("btn-hdr-report-designer").onclick = () => {
        state.docsInitialTab = "designer";
        window.__strixDesiredStudioTab = "designer";
        if (state.route === "reports" && window.StrixDocsStudio && typeof window.StrixDocsStudio.openTab === "function") {
          window.StrixDocsStudio.openTab("designer");
        } else {
          navigate("reports");
        }
      };
    }
    $("btn-help").onclick = openHelpModal;
    $("btn-user-menu").onclick = () => navigate("settings", "appearance");

    $("btn-quick-theme").onclick = (e) => {
      renderQuickThemePopover();
      const tp = $("theme-popover");
      if (!tp || typeof tp.showPopover !== "function") {
        e.stopPropagation();
        if ($("notif-popover")) $("notif-popover").classList.remove("open");
        if (tp) tp.classList.toggle("open");
      }
    };
    if ($("theme-popover")) {
      $("theme-popover").addEventListener("toggle", (ev) => {
        $("btn-quick-theme") && $("btn-quick-theme").setAttribute("aria-expanded", String(ev.newState === "open"));
      });
    }
    if ($("notif-popover")) {
      $("notif-popover").addEventListener("toggle", (ev) => {
        $("btn-notifications") && $("btn-notifications").setAttribute("aria-expanded", String(ev.newState === "open"));
      });
    }

    $("btn-notifications").onclick = (e) => {
      const np = $("notif-popover");
      if (np) {
        np.innerHTML = `
          <div style="padding:4px 8px 8px;border-bottom:1px solid var(--border-subtle);margin-bottom:6px;font-weight:600;font-size:12px;">Live Telemetry Notifications</div>
          ${state.notifications.length ? state.notifications.slice(0, 8).map((n) => `<div style="padding:7px 8px;border-bottom:1px solid var(--border-subtle);font-size:12px;"><strong>${esc(n.title)}</strong><div class="muted" style="font-size:11px;">${esc(redactTarget(n.detail))}</div></div>`).join("") : `<div style="padding:12px;font-size:12px;color:var(--text-muted);">No new alerts in current session.</div>`}
        `;
      }
      if ($("notif-dot")) $("notif-dot").hidden = true;
      if (!np || typeof np.showPopover !== "function") {
        e.stopPropagation();
        if ($("theme-popover")) $("theme-popover").classList.remove("open");
        if (np) np.classList.toggle("open");
      }
    };

    $("btn-presentation-toggle").onclick = () => {
      const p = TE.loadPrefs();
      TE.savePrefs({ presentationMode: !p.presentationMode });
      applyShellPreferences();
      renderPage();
      toast(p.presentationMode ? "Exited Presentation Mode" : "Enterprise Presentation Mode Enabled");
    };
    $("btn-exit-presentation").onclick = () => {
      TE.savePrefs({ presentationMode: false, presentationDemoData: false });
      applyShellPreferences();
      renderPage();
    };
    $("pres-demo-toggle").onchange = (e) => {
      TE.savePrefs({ presentationDemoData: e.target.checked });
      renderPage();
    };

    $("btn-drawer-close").onclick = closeDrawer;
    $("detail-drawer").onclick = (e) => { if (e.target === $("detail-drawer")) closeDrawer(); };
    $("btn-modal-close").onclick = closeModal;
    $("global-modal").onclick = (e) => { if (e.target === $("global-modal")) closeModal(); };

    document.addEventListener("click", (e) => {
      if (!e.target.closest("#theme-popover") && !e.target.closest("#btn-quick-theme")) $("theme-popover").classList.remove("open");
      if (!e.target.closest("#notif-popover") && !e.target.closest("#btn-notifications")) $("notif-popover").classList.remove("open");
      if (!e.target.closest("#project-picker-wrap")) closeProjectPicker();
    });

    document.addEventListener("keydown", (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        openGlobalSearch();
      } else if (e.key === "Escape") {
        closeCommandPalette();
        closeDrawer();
        closeModal();
        closeProjectPicker();
        _hidePopover($("theme-popover"));
        _hidePopover($("notif-popover"));
      } else if (e.key === "Tab") {
        // WCAG 2.2 AA dialog/drawer focus trap
        const openDlg = ($("global-modal") && $("global-modal").classList.contains("open") && $("global-modal"))
          || ($("detail-drawer") && $("detail-drawer").classList.contains("open") && $("detail-drawer"));
        if (openDlg) {
          const focusables = Array.from(openDlg.querySelectorAll('a[href],button:not([disabled]),input:not([disabled]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])')).filter((el) => el.offsetParent !== null);
          if (focusables.length) {
            const first = focusables[0], last = focusables[focusables.length - 1];
            if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
            else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
          }
        }
      } else if (e.key === "ArrowLeft" || e.key === "ArrowRight" || e.key === "Home" || e.key === "End") {
        // Delegated WAI-ARIA tablist keyboard navigation across all routes
        const tab = document.activeElement && document.activeElement.closest ? document.activeElement.closest('[role="tab"]') : null;
        const tablist = tab && tab.closest ? tab.closest('[role="tablist"]') : null;
        if (tab && tablist) {
          const tabs = Array.from(tablist.querySelectorAll('[role="tab"]:not([disabled])'));
          const idx = tabs.indexOf(tab);
          if (idx >= 0 && tabs.length > 1) {
            e.preventDefault();
            const nextIdx = e.key === "Home" ? 0 : e.key === "End" ? tabs.length - 1 : (idx + (e.key === "ArrowRight" ? 1 : -1) + tabs.length) % tabs.length;
            tabs[nextIdx].focus();
            tabs[nextIdx].click();
          }
        }
      }
    });

    window.addEventListener("hashchange", () => {
      const h = (window.location.hash || "#overview").replace(/^#/, "");
      const [r0, r1] = h.split("/");
      if (PAGE_RENDERERS[r0] && (r0 !== state.route || (r1 || "") !== state.subTab)) {
        if (window.StrixP694Enhancements && window.StrixP694Enhancements.dispose) window.StrixP694Enhancements.dispose();
        if (window.StrixP610VisualIntel && window.StrixP610VisualIntel.dispose) window.StrixP610VisualIntel.dispose();
        if (window.StrixDocsStudio && window.StrixDocsStudio.dispose) window.StrixDocsStudio.dispose();
        state.route = r0;
        state.subTab = r1 || "";
        _closeMobileSidebar();
        updateBreadcrumbs();
        renderSidebar();
        renderPage();
      }
    });

    // Real-time background refresh: 12s cadence during live runs / tokens / router, 60s when idle (SSE handles immediate push wakeups)
    if (state.refreshTimer) clearInterval(state.refreshTimer);
    state.refreshTimer = setInterval(() => {
      if (document.hidden || _isUserInteracting() || state.bgRefreshBusy || state.fgRenderBusy) return;
      if (!LIVE_AUTO_REFRESH_ROUTES.has(state.route)) return;
      if ((Date.now() - (state.lastLiveRefreshAt || 0)) < MIN_LIVE_REFRESH_GAP_MS) return;
      state.refreshTick = (state.refreshTick + 1) % 5;
      const isFastLive = Boolean(
        (state.overview && state.overview.is_live_running)
        || state.route === "tokens"
        || state.route === "router"
        || state.route === "health"
      );
      if (!isFastLive && state.refreshTick !== 0) return;
      invalidateCache();
      renderPage({ silent: true, force: false });
      if (state.route !== "overview") hydrateShellMetadata(false);
    }, 12000);

    // Cleanly release SSE streams when closing tab / unloading, and pause eager polling when backgrounded
    const _cleanupSseOnUnload = () => {
      try { if (state.sse) { state.sse.close(); state.sse = null; } } catch (_) {}
      try { if (state.refreshTimer) { clearInterval(state.refreshTimer); state.refreshTimer = null; } } catch (_) {}
    };
    window.addEventListener("beforeunload", _cleanupSseOnUnload);
    window.addEventListener("pagehide", _cleanupSseOnUnload);
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden && LIVE_AUTO_REFRESH_ROUTES.has(state.route)) {
        const ageMs = Date.now() - (state.lastLiveRefreshAt || 0);
        if (ageMs >= 15000 && !state.bgRefreshBusy) {
          invalidateCache();
          renderPage({ silent: true, force: false });
        }
      }
    });

    await renderPage();
    if (state.overview && state.overview.project_id && !state.projectId) {
      state.projectId = state.overview.project_id;
    }
    connectLiveStream(state.projectId, true);

    // Pre-warm lightweight live router telemetry once on first paint; Visual Brain loads strictly lazily when opened
    setTimeout(() => {
      if (!document.hidden && state.route === "overview") {
        apiGet("/api/ui/tokens-live?time_range=session").catch(() => {});
      }
    }, 1400);
  }

  boot();
})();
