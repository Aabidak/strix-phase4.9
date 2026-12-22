/* ============================================================================
   STRIX ENTERPRISE — PHASE 6.9 OBSERVABILITY VIEWS & LIFECYCLE-SAFE ECHARTS
   1. Window.StrixCharts: Lazy offline ECharts 6.1.0 + ResizeObserver + Theme Sync + Clean Dispose
   2. Intelligent Overview (answers all 8 Section 7 operator questions, zero fake sparklines)
   3. Chronological Visual Event Timeline (#events) with filters, provenance & JSON/CSV export
   4. Unified Resource Monitoring (#resources) separating Live /proc vs Isolated Benchmarks
   ============================================================================ */
(function (global) {
  "use strict";

  // -------------------- 1. Lifecycle-Safe Local Apache ECharts Manager --------------------
  let _echartsPromise = null;
  const _activeCharts = new Set(); // { instance, el, optionFactory, ro }
  let _themeHooked = false;

  function _cssVar(name, fb) {
    return getComputedStyle(document.documentElement).getPropertyValue(name).trim() || fb;
  }

  function loadECharts() {
    if (global.echarts) return Promise.resolve(global.echarts);
    if (!_echartsPromise) {
      _echartsPromise = new Promise((resolve, reject) => {
        const s = document.createElement("script");
        s.src = "/api/docs/vendor/echarts/echarts.min.js";
        s.async = true;
        s.onload = () => resolve(global.echarts);
        s.onerror = () => { _echartsPromise = null; reject(new Error("Failed to load local Apache ECharts")); };
        document.head.appendChild(s);
      });
    }
    return _echartsPromise;
  }

  function _applyThemeDefaultsToOption(opt) {
    if (!opt || typeof opt !== "object") return opt;
    const elev = _cssVar("--surface-elevated", "#1A2232");
    const border = _cssVar("--border-default", "rgba(148, 163, 184, 0.22)");
    const fg = _cssVar("--text-primary", "#F1F5F9");
    const reduced = document.documentElement.getAttribute("data-reduced-motion") === "true"
      || (global.matchMedia && global.matchMedia("(prefers-reduced-motion: reduce)").matches);
    const out = Object.assign({}, opt);
    if (reduced) out.animation = false;
    else if (out.animationDuration == null) out.animationDuration = 220;
    if (out.tooltip && typeof out.tooltip === "object") {
      out.tooltip = Object.assign({
        backgroundColor: elev,
        borderColor: border,
        borderWidth: 1,
        textStyle: { color: fg, fontSize: 12 },
      }, out.tooltip);
    }
    return out;
  }

  function _ensureThemeHook() {
    if (_themeHooked || !global.StrixThemeEngine || !global.StrixThemeEngine.onChange) return;
    _themeHooked = true;
    global.StrixThemeEngine.onChange(() => {
      _activeCharts.forEach((entry) => {
        try {
          if (entry.instance && !entry.instance.isDisposed() && entry.optionFactory) {
            entry.instance.setOption(_applyThemeDefaultsToOption(entry.optionFactory()), { notMerge: true });
          }
        } catch (_) {}
      });
    });
  }

  async function mountChart(el, optionFactory) {
    if (!el) return null;
    const echarts = await loadECharts();
    if (!el.isConnected) return null;
    // Dispose any existing chart bound to the same element
    const existing = echarts.getInstanceByDom(el);
    if (existing) { try { existing.dispose(); } catch (_) {} }
    const inst = echarts.init(el, null, { renderer: "canvas" });
    inst.setOption(_applyThemeDefaultsToOption(optionFactory()));
    if (!el.getAttribute("role")) el.setAttribute("role", "img");
    if (!el.getAttribute("aria-label")) el.setAttribute("aria-label", "Interactive telemetry chart");
    let ro = null;
    if (typeof ResizeObserver !== "undefined") {
      ro = new ResizeObserver(() => {
        try { if (!inst.isDisposed()) inst.resize(); } catch (_) {}
      });
      ro.observe(el);
    }
    const rec = { instance: inst, el, optionFactory, ro };
    _activeCharts.add(rec);
    _ensureThemeHook();
    return inst;
  }

  let _ovBusUnsub = null;
  function disposeAll() {
    if (_ovBusUnsub) { try { _ovBusUnsub(); } catch (_) {} _ovBusUnsub = null; }
    _activeCharts.forEach((rec) => {
      try { if (rec.ro) rec.ro.disconnect(); } catch (_) {}
      try { if (rec.instance && !rec.instance.isDisposed()) rec.instance.dispose(); } catch (_) {}
    });
    _activeCharts.clear();
  }

  global.StrixCharts = { loadECharts, mountChart, disposeAll, count: () => _activeCharts.size };

  // -------------------- Shared Formatters --------------------
  function _esc(v) {
    return String(v == null ? "" : v)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function _num(n) {
    if (n == null || Number.isNaN(Number(n))) return "0";
    return Number(n).toLocaleString("en-US");
  }

  function _uptime(sec) {
    const s = Math.max(0, Math.floor(Number(sec) || 0));
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    if (d > 0) return `${d}d ${h}h ${m}m`;
    if (h > 0) return `${h}h ${m}m`;
    return `${m}m ${s % 60}s`;
  }

  function _shortTs(iso) {
    if (!iso) return "—";
    const s = String(iso);
    return s.length >= 19 ? `${s.slice(0, 10)} ${s.slice(11, 19)}Z` : s;
  }

  // -------------------- 2. INTELLIGENT OVERVIEW (SECTION 7 — ALL 8 ANSWERS) --------------------
  async function renderIntelligentOverview(ctx) {
    disposeAll();
    const IC = global.StrixIcons;
    const container = document.getElementById("page-container");
    if (!container) return;
    container.classList.remove("flush");

    const qPid = ctx.projectId ? `?project_id=${encodeURIComponent(ctx.projectId)}` : "";
    let p69 = null;
    let legacyOv = null;
    try {
      // Phase 6.9.2: Fetch canonical legacy summary & P6.9 overview, then re-align if project_id diverged
      const qCompact = ctx.projectId ? `?project_id=${encodeURIComponent(ctx.projectId)}&compact=1` : "?compact=1";
      const [pRes, lRes] = await Promise.allSettled([
        ctx.apiGet(`/api/observability/p69/overview${qPid}`, { ttlMs: 8000 }),
        ctx.apiGet(`/api/ui/overview-summary${qCompact}`, { ttlMs: 8000 }),
      ]);
      if (pRes.status === "fulfilled") p69 = pRes.value;
      if (lRes.status === "fulfilled") legacyOv = lRes.value;
      if (!p69 && !legacyOv) {
        throw new Error((pRes.reason && pRes.reason.message) || "Observability endpoints unavailable");
      }
      // Eliminate split-brain: if empty project_id resolved to different projects on pre-reload servers, re-fetch P6.9 for canonical project!
      const canonPid = (legacyOv && legacyOv.project_id) || "";
      if (!ctx.projectId && canonPid && p69 && p69.project_id && p69.project_id !== canonPid) {
        try {
          p69 = await ctx.apiGet(`/api/observability/p69/overview?project_id=${encodeURIComponent(canonPid)}`, { ttlMs: 8000 });
        } catch (_) {}
      }
    } catch (err) {
      if (err && err.name === "AbortError") return;
      container.innerHTML = `<div class="state-box"><h4>Observability Overview Unavailable</h4><p>${_esc(err.message)}</p><button type="button" class="btn btn-sm" id="ov-retry">Retry</button></div>`;
      const rb = document.getElementById("ov-retry");
      if (rb) rb.onclick = () => ctx.reload(true);
      return;
    }

    // Hydrate shell dropdown & sidebar footer from legacy summary if available
    if (legacyOv && ctx.onLegacyOverview) {
      ctx.onLegacyOverview(legacyOv);
    }

    const ans = (p69 && p69.operator_answers) || {};
    const sysH = ans.is_system_healthy || { state: "unknown", summary: "Unavailable" };
    const svcA = ans.services_available || { router_online: false, services_running: 0 };
    const compWork = ans.completed_work || { authorized_projects: 0, confirmed_findings: 0, indexed_documents: 0 };
    const repAv = ans.reports_available || { documents_count: 0, signature_status: "NOT_GENERATED" };
    const evInt = ans.evidence_intact || { intact_or_recorded: 0, missing: 0, rejected_out_of_scope: 0 };
    const resHead = ans.resource_headroom || { mem_used_pct: 0, disk_used_pct: 0, load_avg_1m: 0 };
    const attn = ans.requires_attention || [];
    const kb = (p69 && p69.database_integrity) || { healthy: 0, total: 0, total_records: 0, size_mib: 0 };
    const evRev = (p69 && p69.evidence_and_review) || {};
    const revDist = evRev.review_distribution || { confirmed: 0, unverified: 0, inconclusive: 0, false_positive: 0, interrupted_review: 0 };
    const sevDist = evRev.severity_distribution || { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    const compReadiness = (p69 && p69.component_readiness) || {};
    const recentEvents = (p69 && p69.recent_events) || [];
    const liveRes = (p69 && p69.resources_summary) || {};
    const liveHost = liveRes.host || {};
    const liveServices = liveRes.services || [];
    const audit = (p69 && p69.enterprise_audit) || {};

    const isLiveRun = Boolean(legacyOv && legacyOv.is_live_running);
    const activeTarget = (legacyOv && legacyOv.target) || (p69 && p69.project_id) || (ctx.projectId || "No active project selected");
    const busState = global.StrixTelemetryBus ? global.StrixTelemetryBus.getState() : { status: "live", label: "Live" };
    const bannerHeadline = isLiveRun
      ? "Active Assessment Session Running"
      : (sysH.state === "healthy"
        ? "System Healthy — Standby (No Live Assessment Running)"
        : (sysH.state === "degraded"
          ? "System Operational — Standby (Degraded Subsystems Present)"
          : "System Attention Required — Failed Component Detected"));

    container.innerHTML = `
      <div class="page-header" style="margin-bottom:14px;">
        <div>
          <h1 class="page-title">System Observability Overview</h1>
          <p class="page-subtitle">Evidence-based runtime status · Target: <span class="mono">${_esc(ctx.redactTarget(activeTarget))}</span> · Measured ${_esc(_shortTs(p69 && p69.measured_at_utc))}</p>
        </div>
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
          <span class="p69-provenance prov-live">LIVE READ-ONLY PROBE</span>
          <button type="button" class="btn btn-sm btn-primary" id="ov-open-designer">${IC ? IC.svg("file-text", 13) : ""} Report Designer</button>
          <button type="button" class="btn btn-sm" id="ov-open-vb">${IC ? IC.svg("layers", 13) : ""} Visual Brain</button>
          <button type="button" class="btn btn-sm" id="ov-open-events">${IC ? IC.svg("timeline", 13) : ""} Event Timeline</button>
          <button type="button" class="btn btn-sm" id="ov-refresh-btn">${IC ? IC.svg("refresh", 13) : ""} Refresh</button>
        </div>
      </div>

      <!-- Question 1 & 2 & 3: System Health, Live Session State & Data Freshness Banner -->
      <div class="p69-banner ${isLiveRun ? "state-live" : (sysH.state === "healthy" ? "state-idle" : "state-warn")}">
        <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
          ${IC ? IC.stateBadge(isLiveRun ? "active" : sysH.state) : ""}
          <strong>${_esc(bannerHeadline)}</strong>
          <span class="muted">·</span>
          <span>${_esc(sysH.summary)}</span>
        </div>
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
          <span class="badge ${svcA.router_online ? "st-verified" : "st-warning"}">${IC ? IC.svg("cpu", 12) : ""} CTF Router ${svcA.router_online ? "Online" : "Offline Fallback"}</span>
          <span class="badge st-info">${IC ? IC.svg("server", 12) : ""} ${Number(svcA.services_running || 0)} Services</span>
          <span id="ov-stream-badge" class="badge ${busState.status === "live" ? "st-verified" : "st-pending"}">${IC ? IC.svg("radio", 12) : ""} Stream: ${_esc(busState.label)}</span>
        </div>
      </div>

      <!-- Fast Operator Launchpad Strip -->
      <div class="ov-launchpad" role="navigation" aria-label="Quick workspace launchpad">
        <button type="button" class="ov-launch-tile" id="ov-ql-designer">
          <div class="ov-launch-top">${IC ? IC.svg("file-text", 15) : ""}<span class="badge st-info">10 Templates + PoCs</span></div>
          <div class="ov-launch-title">Report Designer Studio</div>
          <div class="ov-launch-sub">Live PDF/HTML/DOCX preview with recorded PoCs, custom branding &amp; Ed25519 manifests</div>
        </button>
        <button type="button" class="ov-launch-tile" id="ov-ql-findings">
          <div class="ov-launch-top">${IC ? IC.svg("shield-check", 15) : ""}<span class="badge st-verified">${_num(evRev.findings_total || 0)} Findings</span></div>
          <div class="ov-launch-title">Findings &amp; PoC Inspector</div>
          <div class="ov-launch-sub">Inspect technical analysis, copyable PoC scripts, evidence &amp; AG-12 verdicts</div>
        </button>
        <button type="button" class="ov-launch-tile" id="ov-ql-brain">
          <div class="ov-launch-top">${IC ? IC.svg("layers", 15) : ""}<span class="badge st-online">18 Layouts</span></div>
          <div class="ov-launch-title">Visual Brain Cortex</div>
          <div class="ov-launch-sub">Real-time neural topology, live agents, signals &amp; tool execution telemetry</div>
        </button>
        <button type="button" class="ov-launch-tile" id="ov-ql-arch">
          <div class="ov-launch-top">${IC ? IC.svg("cpu", 15) : ""}<span class="badge st-muted">6 Modes</span></div>
          <div class="ov-launch-title">Architecture &amp; Tool Graph</div>
          <div class="ov-launch-sub">System modules, tool activity overlay, data lifecycle &amp; evidence lineage</div>
        </button>
      </div>

      <!-- 4 Core Real-Telemetry KPIs (Zero fake sparklines, zero arbitrary readiness %) -->
      <div class="p69-grid-4">
        <div class="p69-kpi">
          <div class="p69-kpi-top"><span>Authorized Projects &amp; Runs</span>${IC ? IC.svg("layers", 14) : ""}</div>
          <div class="p69-kpi-val">${_num(compWork.authorized_projects)}</div>
          <div class="p69-kpi-foot">
            <span>${isLiveRun ? "1 live session active" : "0 live sessions active"}</span>
            <span class="p69-provenance prov-historical">PROJECT DB</span>
          </div>
        </div>

        <div class="p69-kpi">
          <div class="p69-kpi-top"><span>AG-12 Independently Verified</span>${IC ? IC.svg("shield-check", 14) : ""}</div>
          <div class="p69-kpi-val">${_num(revDist.confirmed)} <span style="font-size:13px;font-weight:500;color:var(--text-muted);">/ ${_num(evRev.findings_total || 0)}</span></div>
          <div class="p69-kpi-foot">
            <span>${_num(revDist.unverified)} not verified · ${_num(revDist.inconclusive)} inconclusive · ${_num(revDist.false_positive)} FP${Number(revDist.interrupted_review || 0) ? ` · ${_num(revDist.interrupted_review)} intr` : ""}</span>
            <span class="p69-provenance prov-historical">AG-12 ONLY</span>
          </div>
        </div>

        <div class="p69-kpi">
          <div class="p69-kpi-top"><span>Knowledge Infrastructure</span>${IC ? IC.svg("database", 14) : ""}</div>
          <div class="p69-kpi-val">${_num(kb.healthy)} / ${_num(kb.total)} <span style="font-size:13px;font-weight:500;color:var(--text-muted);">DBs</span></div>
          <div class="p69-kpi-foot">
            <span>${kb.curated_documents ? `${_num(kb.curated_documents)} curated (${_num(kb.production_kb_records || kb.curated_documents)} prod + ${_num(kb.shared_ctf_records || 0)} CTF) · ${_num(kb.graph_relationships || 0)} edges` : `${_num(kb.total_records)} catalog records`} · ${kb.size_mib || 0} MiB</span>
            <span class="p69-provenance prov-live">?mode=ro</span>
          </div>
        </div>

        <div class="p69-kpi">
          <div class="p69-kpi-top"><span>Host Resource Headroom</span>${IC ? IC.svg("cpu", 14) : ""}</div>
          <div class="p69-kpi-val">${resHead.mem_used_pct || 0}% <span style="font-size:13px;font-weight:500;color:var(--text-muted);">RAM</span></div>
          <div class="p69-kpi-foot">
            <span>Disk ${resHead.disk_used_pct || 0}% · Load ${resHead.load_avg_1m || 0}</span>
            <span class="p69-provenance prov-live">LIVE /proc</span>
          </div>
        </div>
      </div>

      <!-- Attention Queue + Evidence, Documentation & Audit Integrity -->
      <div class="p69-grid-split">
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Findings &amp; Independent AG-12 Review State</h2>
              <p class="card-subtitle" title="${_esc(ctx.redactTarget ? ctx.redactTarget(evRev.data_source || "read-only") : (evRev.data_source || "read-only"))}">Separates unverified discoveries from independently verified AG-12 findings · Read-only project snapshot</p>
            </div>
            <button type="button" class="btn btn-sm" id="ov-open-findings">Open Findings</button>
          </div>
          <div id="ov-chart-ag12" style="height:220px;width:100%;" role="img" aria-label="AG-12 verification distribution chart"></div>
          <div style="margin-top:8px;font-size:11.5px;color:var(--text-muted);display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px;">
            <span>Evidence intact/recorded: <strong class="mono" style="color:var(--text-primary);">${_num(evInt.intact_or_recorded)}</strong> · Missing: <strong class="mono">${_num(evInt.missing)}</strong></span>
            <span>Severity: Crit ${sevDist.critical || 0} · High ${sevDist.high || 0} · Med ${sevDist.medium || 0} · Low ${sevDist.low || 0}</span>
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Requires Attention &amp; Governance Status</h2>
              <p class="card-subtitle">Explicit operational checks, reports, and signed audit ledger</p>
            </div>
          </div>
          <div style="display:flex;flex-direction:column;gap:8px;margin-bottom:12px;">
            ${attn.map((it) => `
              <div style="padding:8px 10px;border-radius:var(--radius-sm);border:1px solid var(--border-subtle);background:var(--surface-secondary);display:flex;align-items:flex-start;gap:8px;font-size:12px;">
                ${IC ? IC.svg(it.severity === "warning" ? "alert-triangle" : "check-circle", 14) : ""}
                <div><strong>${_esc(it.area)}:</strong> ${_esc(ctx.redactTarget ? ctx.redactTarget(it.message) : it.message)}</div>
              </div>
            `).join("")}
          </div>
          <div style="display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;">
            <button type="button" id="ov-gov-docs" style="text-align:left;cursor:pointer;padding:9px 11px;border-radius:var(--radius-sm);border:1px solid var(--border-subtle);background:var(--surface-input);color:inherit;">
              <div style="font-size:11px;color:var(--text-muted);">Documentation Studio</div>
              <div class="mono" style="font-size:13px;font-weight:600;margin-top:2px;">${_num(repAv.project_indexed_docs ?? repAv.documents_count)} Project · ${_num(repAv.platform_indexed_docs ?? 0)} Platform</div>
              <div style="font-size:11px;color:var(--text-secondary);margin-top:2px;">Signature: ${_esc(repAv.signature_status)}</div>
            </button>
            <button type="button" id="ov-gov-audit" style="text-align:left;cursor:pointer;padding:9px 11px;border-radius:var(--radius-sm);border:1px solid var(--border-subtle);background:var(--surface-input);color:inherit;">
              <div style="font-size:11px;color:var(--text-muted);">Signed Audit Ledgers</div>
              <div class="mono" style="font-size:13px;font-weight:600;margin-top:2px;">Gov ${_num(audit.governance_audit_events ?? 0)} · Docs ${_num(audit.doc_lifecycle_audit_events ?? audit.events_checked)}</div>
              <div style="font-size:11px;color:var(--text-secondary);margin-top:2px;">Read-only cryptographic logs</div>
            </button>
          </div>
        </div>
      </div>

      <!-- Component Readiness Breakdown + Live Service Footprint -->
      <div class="p69-grid-2">
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Component Availability Taxonomy (38 Verified Modules)</h2>
              <p class="card-subtitle">Never conflates installation with live runtime execution</p>
            </div>
            <button type="button" class="btn btn-sm" id="ov-open-vb-health">Health Graph</button>
          </div>
          <div id="ov-chart-readiness" style="height:210px;width:100%;" role="img" aria-label="Component availability taxonomy chart"></div>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Live STRIX Services &amp; Process Footprint</h2>
              <p class="card-subtitle">Observed directly via /proc (${_esc(liveHost.mem_used_mib || 0)} / ${_esc(liveHost.mem_total_mib || 0)} MiB host RAM)</p>
            </div>
            <button type="button" class="btn btn-sm" id="ov-open-resources">Full Resources</button>
          </div>
          <div class="table-wrap" tabindex="0">
            <table class="data-table">
              <thead><tr><th>Service</th><th>PID</th><th class="num">CPU %</th><th class="num">RSS MiB</th><th class="num">PSS MiB</th><th class="num">FDs</th><th>Uptime</th></tr></thead>
              <tbody>
                ${liveServices.length ? liveServices.map((s) => `
                  <tr>
                    <td class="mono" style="font-size:11.5px;">${_esc(s.service)}</td>
                    <td class="mono">${_num(s.pid)}</td>
                    <td class="num mono">${Number(s.cpu_pct || 0).toFixed(1)}%</td>
                    <td class="num mono">${Number(s.rss_mib || 0).toFixed(1)}</td>
                    <td class="num mono">${Number(s.pss_mib || 0).toFixed(1)}</td>
                    <td class="num mono">${_num(s.fds)}</td>
                    <td class="mono" style="font-size:11px;">${_esc(_uptime(s.uptime_sec))}</td>
                  </tr>
                `).join("") : `<tr><td colspan="7" class="muted" style="text-align:center;padding:12px;">No STRIX background daemons detected via /proc.</td></tr>`}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <!-- Recent Sanitized Backend Events -->
      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Recent Recorded Backend Events (Sanitized)</h2>
            <p class="card-subtitle">Chronological audit, documentation, verification, and MCP records — hidden CoT &amp; credentials excluded</p>
          </div>
          <div style="display:flex;gap:8px;">
            <button type="button" class="btn btn-sm" id="ov-open-docs">Documentation Studio</button>
            <button type="button" class="btn btn-sm" id="ov-open-all-events">Open Full Timeline</button>
          </div>
        </div>
        <div class="table-wrap" tabindex="0">
          <table class="data-table">
            <thead><tr><th>Timestamp</th><th>Component</th><th>Category</th><th>State</th><th>Provenance</th><th>Summary</th></tr></thead>
            <tbody>
              ${recentEvents.length ? recentEvents.map((e) => `
                <tr>
                  <td class="mono" style="font-size:11px;white-space:nowrap;">${_esc(_shortTs(e.timestamp))}</td>
                  <td class="mono" style="font-size:11px;">${_esc(e.component_id)}</td>
                  <td><span class="badge st-muted">${_esc(e.event_category)}</span></td>
                  <td>${IC ? IC.stateBadge(e.health_state) : _esc(e.health_state)}</td>
                  <td><span class="p69-provenance ${e.provenance === "observed_event" ? "prov-live" : "prov-historical"}">${_esc(e.provenance)}</span></td>
                  <td style="font-size:12px;">${_esc(ctx.redactTarget ? ctx.redactTarget(e.summary) : e.summary)}</td>
                </tr>
              `).join("") : `<tr><td colspan="6" class="muted" style="text-align:center;padding:14px;">No backend events recorded for the current filter.</td></tr>`}
            </tbody>
          </table>
        </div>
        ${(p69 && p69.known_limitations && p69.known_limitations.length) ? `
          <div style="margin-top:10px;padding-top:8px;border-top:1px solid var(--border-subtle);font-size:11.5px;color:var(--text-muted);">
            <strong>Transparency &amp; Scope Notes:</strong> ${p69.known_limitations.map((x) => _esc(x)).join(" · ")}
          </div>
        ` : ""}
      </div>
    `;

    // Wire buttons
    const bindNav = (id, route, sub) => { const el = document.getElementById(id); if (el) el.onclick = () => ctx.navigate(route, sub || ""); };
    const openDesignerNow = () => {
      if (ctx.openReportDesigner) { ctx.openReportDesigner(); return; }
      ctx.navigate("reports", "designer");
    };
    const dBtn = document.getElementById("ov-open-designer");
    if (dBtn) dBtn.onclick = openDesignerNow;
    const qlDes = document.getElementById("ov-ql-designer");
    if (qlDes) qlDes.onclick = openDesignerNow;
    bindNav("ov-ql-findings", "findings");
    bindNav("ov-ql-brain", "visual-brain");
    bindNav("ov-ql-arch", "architecture-graph");
    bindNav("ov-gov-docs", "reports");
    bindNav("ov-gov-audit", "audit");
    bindNav("ov-open-vb", "visual-brain");
    bindNav("ov-open-vb-health", "architecture-graph", "health");
    bindNav("ov-open-events", "events");
    bindNav("ov-open-all-events", "events");
    bindNav("ov-open-findings", "findings");
    bindNav("ov-open-resources", "resources");
    bindNav("ov-open-docs", "reports");
    const rfBtn = document.getElementById("ov-refresh-btn");
    if (rfBtn) rfBtn.onclick = () => ctx.reload(true);

    if (global.StrixTelemetryBus && global.StrixTelemetryBus.onStatus) {
      _ovBusUnsub = global.StrixTelemetryBus.onStatus((st) => {
        const badge = document.getElementById("ov-stream-badge");
        if (!badge) return;
        badge.className = `badge ${st.status === "live" ? "st-verified" : (st.status === "disconnected" ? "st-error" : "st-pending")}`;
        badge.innerHTML = `${IC ? IC.svg("radio", 12) : ""} Stream: ${_esc(st.label)}`;
      });
    }

    // Mount lifecycle-safe ECharts
    mountChart(document.getElementById("ov-chart-ag12"), () => ({
      backgroundColor: "transparent",
      tooltip: { trigger: "axis", axisPointer: { type: "shadow" } },
      grid: { left: 42, right: 16, top: 18, bottom: 28 },
      xAxis: {
        type: "category",
        data: ["Confirmed", "Unverified", "Inconclusive", "False Pos", "Interrupted"],
        axisLabel: { color: _cssVar("--text-secondary", "#B2BDCE"), fontSize: 11 },
        axisLine: { lineStyle: { color: _cssVar("--border-default", "#263143") } },
      },
      yAxis: {
        type: "value",
        minInterval: 1,
        axisLabel: { color: _cssVar("--text-muted", "#93A2B7"), fontSize: 11 },
        splitLine: { lineStyle: { color: _cssVar("--chart-grid", "rgba(56,72,98,0.4)") } },
      },
      series: [{
        type: "bar",
        barMaxWidth: 42,
        data: [
          { value: Number(revDist.confirmed || 0), itemStyle: { color: "#4ADE80", borderRadius: [4, 4, 0, 0] } },
          { value: Number(revDist.unverified || 0), itemStyle: { color: "#FBBF24", borderRadius: [4, 4, 0, 0] } },
          { value: Number(revDist.inconclusive || 0), itemStyle: { color: "#C4B5FD", borderRadius: [4, 4, 0, 0] } },
          { value: Number(revDist.false_positive || 0), itemStyle: { color: "#94A3B8", borderRadius: [4, 4, 0, 0] } },
          { value: Number(revDist.interrupted_review || 0), itemStyle: { color: "#F87171", borderRadius: [4, 4, 0, 0] } },
        ],
      }],
    })).catch(() => {});

    const readKeys = Object.keys(compReadiness);
    const readVals = readKeys.map((k) => Number(compReadiness[k] || 0));
    mountChart(document.getElementById("ov-chart-readiness"), () => ({
      backgroundColor: "transparent",
      tooltip: { trigger: "axis", axisPointer: { type: "shadow" } },
      grid: { left: 138, right: 20, top: 12, bottom: 24 },
      xAxis: {
        type: "value",
        minInterval: 1,
        axisLabel: { color: _cssVar("--text-muted", "#93A2B7"), fontSize: 11 },
        splitLine: { lineStyle: { color: _cssVar("--chart-grid", "rgba(56,72,98,0.4)") } },
      },
      yAxis: {
        type: "category",
        data: readKeys.map((k) => k.replace(/_/g, " ")),
        axisLabel: { color: _cssVar("--text-secondary", "#B2BDCE"), fontSize: 11 },
      },
      series: [{
        type: "bar",
        barMaxWidth: 20,
        data: readVals.map((v, i) => {
          const k = readKeys[i];
          const col = k === "currently_available" ? "#4ADE80"
            : k === "functionally_tested" ? "#38BDF8"
            : k === "historically_observed" ? "#C4B5FD"
            : k === "conditional" ? "#FBBF24"
            : k === "unavailable" ? "#F87171" : "#94A3B8";
          return { value: v, itemStyle: { color: col, borderRadius: [0, 4, 4, 0] } };
        }),
      }],
    })).catch(() => {});
  }

  // -------------------- 3. CHRONOLOGICAL VISUAL EVENT TIMELINE (#events) --------------------
  const _evFilter = { component: "", category: "", health: "", provenance: "", q: "" };
  let _evPage = 1;
  const _EV_PAGE_SIZE = 30;

  function setEventComponentFilter(componentId) {
    _evFilter.component = componentId || "";
    _evPage = 1;
  }

  async function renderEventTimelinePage(ctx) {
    disposeAll();
    const IC = global.StrixIcons;
    const container = document.getElementById("page-container");
    if (!container) return;
    container.classList.remove("flush");

    let pack;
    try {
      const qs = new URLSearchParams();
      if (ctx.projectId) qs.set("project_id", ctx.projectId);
      qs.set("limit", "250");
      pack = await ctx.apiGet(`/api/observability/p69/events?${qs.toString()}`, { ttlMs: 5000 });
    } catch (err) {
      if (err && err.name === "AbortError") return;
      container.innerHTML = `<div class="state-box"><h4>Event Timeline Unavailable</h4><p>${_esc(err.message)}</p></div>`;
      return;
    }

    const rawEvents = pack.events || [];
    const components = Array.from(new Set(rawEvents.map((e) => e.component_id).filter(Boolean))).sort();
    const categories = Array.from(new Set(rawEvents.map((e) => e.event_category).filter(Boolean))).sort();

    container.innerHTML = `
      <div class="page-header" style="margin-bottom:14px;">
        <div>
          <h1 class="page-title">Chronological Visual Event Timeline</h1>
          <p class="page-subtitle">${_esc(pack.privacy_notice || "Sanitized chronological backend activity")}</p>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <a class="btn btn-sm" style="text-decoration:none;" href="/api/observability/p69/events/export?format=json${ctx.projectId ? `&project_id=${encodeURIComponent(ctx.projectId)}` : ""}" download>${IC ? IC.svg("download", 13) : ""} Export JSON</a>
          <a class="btn btn-sm" style="text-decoration:none;" href="/api/observability/p69/events/export?format=csv${ctx.projectId ? `&project_id=${encodeURIComponent(ctx.projectId)}` : ""}" download>${IC ? IC.svg("download", 13) : ""} Export CSV</a>
          <button type="button" class="btn btn-sm btn-primary" id="tl-refresh">${IC ? IC.svg("refresh", 13) : ""} Refresh</button>
        </div>
      </div>

      <div class="tl-filter-bar">
        <input id="tl-q" type="search" class="form-input" style="flex:1;min-width:200px;" placeholder="Search event ID, summary, source..." value="${_esc(_evFilter.q)}" aria-label="Search timeline events" />
        <select id="tl-comp" class="form-input" aria-label="Filter by component">
          <option value="">All Components (${components.length})</option>
          ${components.map((c) => `<option value="${_esc(c)}" ${_evFilter.component === c ? "selected" : ""}>${_esc(c)}</option>`).join("")}
        </select>
        <select id="tl-cat" class="form-input" aria-label="Filter by event category">
          <option value="">All Categories</option>
          ${categories.map((c) => `<option value="${_esc(c)}" ${_evFilter.category === c ? "selected" : ""}>${_esc(c)}</option>`).join("")}
        </select>
        <select id="tl-health" class="form-input" aria-label="Filter by health state">
          <option value="">All Health States</option>
          <option value="healthy" ${_evFilter.health === "healthy" ? "selected" : ""}>Healthy</option>
          <option value="conditional" ${_evFilter.health === "conditional" ? "selected" : ""}>Conditional</option>
          <option value="failed" ${_evFilter.health === "failed" ? "selected" : ""}>Failed</option>
          <option value="info" ${_evFilter.health === "info" ? "selected" : ""}>Info</option>
        </select>
        <select id="tl-prov" class="form-input" aria-label="Filter by provenance">
          <option value="">All Provenance</option>
          <option value="observed_event" ${_evFilter.provenance === "observed_event" ? "selected" : ""}>Observed Event</option>
          <option value="historical_record" ${_evFilter.provenance === "historical_record" ? "selected" : ""}>Historical Record</option>
          <option value="synthetic_demonstration" ${_evFilter.provenance === "synthetic_demonstration" ? "selected" : ""}>Synthetic Demo</option>
        </select>
        <button type="button" class="btn btn-sm" id="tl-clear">Clear Filters</button>
      </div>

      <div id="tl-summary-strip" style="margin-bottom:10px;font-size:12px;color:var(--text-secondary);display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;"></div>
      <div id="tl-list" class="tl-list"></div>
      <div id="tl-pager" style="margin-top:12px;display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;"></div>
    `;

    function paintRows() {
      const ql = (_evFilter.q || "").trim().toLowerCase();
      const matched = rawEvents.filter((e) => {
        if (_evFilter.component && e.component_id !== _evFilter.component) return false;
        if (_evFilter.category && e.event_category !== _evFilter.category) return false;
        if (_evFilter.health && e.health_state !== _evFilter.health) return false;
        if (_evFilter.provenance && e.provenance !== _evFilter.provenance) return false;
        if (ql && !`${e.event_id} ${e.component_id} ${e.event_type} ${e.summary} ${e.data_source} ${e.project_context}`.toLowerCase().includes(ql)) return false;
        return true;
      });

      const totalPages = Math.max(1, Math.ceil(matched.length / _EV_PAGE_SIZE));
      if (_evPage > totalPages) _evPage = totalPages;
      const start = (_evPage - 1) * _EV_PAGE_SIZE;
      const slice = matched.slice(start, start + _EV_PAGE_SIZE);

      const strip = document.getElementById("tl-summary-strip");
      if (strip) {
        strip.innerHTML = `
          <span>Showing <strong>${slice.length}</strong> of <strong>${matched.length}</strong> sanitized events (total loaded: ${rawEvents.length})</span>
          <span class="mono">Measured ${_esc(_shortTs(pack.measured_at_utc))}</span>
        `;
      }

      const listEl = document.getElementById("tl-list");
      if (!listEl) return;
      if (!slice.length) {
        listEl.innerHTML = `<div class="state-box"><h4>No Matching Events</h4><p>Adjust your search query or filters to inspect recorded backend activity.</p></div>`;
      } else {
        listEl.innerHTML = slice.map((e, idx) => {
          const stCls = e.health_state === "failed" ? "st-err"
            : (e.health_state === "conditional" || e.health_state === "degraded") ? "st-warn"
            : e.health_state === "healthy" ? "st-ok" : "st-info";
          return `
            <article class="tl-item ${stCls}">
              <div class="tl-item-head">
                <div class="tl-item-meta">
                  <span class="mono" style="font-size:11.5px;color:var(--text-secondary);">${_esc(_shortTs(e.timestamp))}</span>
                  <span class="vb-chip">${_esc(e.component_id)}</span>
                  <span class="badge st-muted">${_esc(e.event_category)}</span>
                  ${IC ? IC.stateBadge(e.health_state) : _esc(e.health_state)}
                  <span class="p69-provenance ${e.provenance === "observed_event" ? "prov-live" : "prov-historical"}">${_esc(e.provenance)}</span>
                </div>
                <button type="button" class="btn btn-sm" data-tl-toggle="${idx}" aria-expanded="false">Details</button>
              </div>
              <div class="tl-item-summary">${_esc(ctx.redactTarget ? ctx.redactTarget(e.summary) : e.summary)}</div>
              <div class="tl-item-details" id="tl-det-${idx}" style="display:none;">${_esc(ctx.redactTarget ? ctx.redactTarget(JSON.stringify({
                event_id: e.event_id,
                event_type: e.event_type,
                data_source: e.data_source,
                data_freshness: e.data_freshness,
                project_context: e.project_context || null,
                duration_ms: e.duration_ms ?? null,
                detail: e.detail || {},
              }, null, 2)) : JSON.stringify({
                event_id: e.event_id,
                event_type: e.event_type,
                data_source: e.data_source,
                data_freshness: e.data_freshness,
                project_context: e.project_context || null,
                duration_ms: e.duration_ms ?? null,
                detail: e.detail || {},
              }, null, 2))}</div>
            </article>
          `;
        }).join("");

        listEl.querySelectorAll("[data-tl-toggle]").forEach((btn) => {
          btn.onclick = () => {
            const det = document.getElementById(`tl-det-${btn.getAttribute("data-tl-toggle")}`);
            if (!det) return;
            const open = det.style.display === "none";
            det.style.display = open ? "block" : "none";
            btn.setAttribute("aria-expanded", open ? "true" : "false");
            btn.textContent = open ? "Hide" : "Details";
          };
        });
      }

      const pager = document.getElementById("tl-pager");
      if (pager) {
        pager.innerHTML = `
          <span class="muted" style="font-size:12px;">Page ${_evPage} of ${totalPages}</span>
          <div style="display:flex;gap:6px;">
            <button type="button" class="btn btn-sm" id="tl-prev" ${_evPage <= 1 ? "disabled" : ""}>Previous</button>
            <button type="button" class="btn btn-sm" id="tl-next" ${_evPage >= totalPages ? "disabled" : ""}>Next</button>
          </div>
        `;
        const prev = document.getElementById("tl-prev");
        const next = document.getElementById("tl-next");
        if (prev) prev.onclick = () => { _evPage = Math.max(1, _evPage - 1); paintRows(); };
        if (next) next.onclick = () => { _evPage = Math.min(totalPages, _evPage + 1); paintRows(); };
      }
    }

    // Bind filter controls WITHOUT re-rendering input elements (zero focus loss!)
    document.getElementById("tl-q").oninput = (e) => { _evFilter.q = e.target.value; _evPage = 1; paintRows(); };
    document.getElementById("tl-comp").onchange = (e) => { _evFilter.component = e.target.value; _evPage = 1; paintRows(); };
    document.getElementById("tl-cat").onchange = (e) => { _evFilter.category = e.target.value; _evPage = 1; paintRows(); };
    document.getElementById("tl-health").onchange = (e) => { _evFilter.health = e.target.value; _evPage = 1; paintRows(); };
    document.getElementById("tl-prov").onchange = (e) => { _evFilter.provenance = e.target.value; _evPage = 1; paintRows(); };
    document.getElementById("tl-clear").onclick = () => {
      _evFilter.component = ""; _evFilter.category = ""; _evFilter.health = ""; _evFilter.provenance = ""; _evFilter.q = ""; _evPage = 1;
      document.getElementById("tl-q").value = "";
      document.getElementById("tl-comp").value = "";
      document.getElementById("tl-cat").value = "";
      document.getElementById("tl-health").value = "";
      document.getElementById("tl-prov").value = "";
      paintRows();
    };
    document.getElementById("tl-refresh").onclick = () => ctx.reload(true);

    paintRows();
  }

  // -------------------- 4. UNIFIED RESOURCE MONITORING (#resources) --------------------
  async function renderResourcesPage(ctx) {
    disposeAll();
    const IC = global.StrixIcons;
    const container = document.getElementById("page-container");
    if (!container) return;
    container.classList.remove("flush");

    let data;
    try {
      data = await ctx.apiGet("/api/observability/p69/resources", { ttlMs: 5000 });
    } catch (err) {
      if (err && err.name === "AbortError") return;
      container.innerHTML = `<div class="state-box"><h4>Resource Telemetry Unavailable</h4><p>${_esc(err.message)}</p></div>`;
      return;
    }

    const live = data.live_measurements || {};
    const host = live.host || {};
    const svcs = live.services || [];
    const dbs = live.databases || {};
    const bench = data.isolated_benchmarks_reference || {};
    const soak = bench.soak_2h_summary || {};
    const soakSum = soak.summary_metrics || {};
    const samples = soak.samples || [];

    container.innerHTML = `
      <div class="page-header" style="margin-bottom:14px;">
        <div>
          <h1 class="page-title">System Resource Observability</h1>
          <p class="page-subtitle">${_esc(data.separation_notice || "Live /proc measurements strictly separated from isolated benchmarks")}</p>
        </div>
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
          <span class="p69-provenance prov-live">LIVE /proc</span>
          <span class="p69-provenance prov-benchmark">ISOLATED BENCHMARK REF</span>
          <button type="button" class="btn btn-sm btn-primary" id="res-refresh">${IC ? IC.svg("refresh", 13) : ""} Refresh</button>
        </div>
      </div>

      <!-- SECTION A: LIVE HOST & SERVICE MEASUREMENTS -->
      <div class="p69-grid-4">
        <div class="p69-kpi">
          <div class="p69-kpi-top"><span>Host CPU Load (1m / 5m)</span>${IC ? IC.svg("cpu", 14) : ""}</div>
          <div class="p69-kpi-val">${host.load_avg_1m || 0} <span style="font-size:13px;color:var(--text-muted);">/ ${host.cpu_cores || 1} cores</span></div>
          <div class="p69-kpi-foot"><span>5m: ${host.load_avg_5m || 0} · 15m: ${host.load_avg_15m || 0}</span><span class="p69-provenance prov-live">LIVE</span></div>
        </div>
        <div class="p69-kpi">
          <div class="p69-kpi-top"><span>Host RAM Utilization</span>${IC ? IC.svg("server", 14) : ""}</div>
          <div class="p69-kpi-val">${host.mem_used_pct || 0}%</div>
          <div class="p69-kpi-foot"><span>${_num(host.mem_used_mib)} / ${_num(host.mem_total_mib)} MiB · Swap ${host.swap_used_mib || 0} MiB</span></div>
        </div>
        <div class="p69-kpi">
          <div class="p69-kpi-top"><span>Storage Volume</span>${IC ? IC.svg("database", 14) : ""}</div>
          <div class="p69-kpi-val">${host.disk_used_pct || 0}%</div>
          <div class="p69-kpi-foot"><span>${host.disk_used_gib || 0} / ${host.disk_total_gib || 0} GiB (${host.disk_free_gib || 0} GiB free)</span></div>
        </div>
        <div class="p69-kpi">
          <div class="p69-kpi-top"><span>SQLite Footprint</span>${IC ? IC.svg("database", 14) : ""}</div>
          <div class="p69-kpi-val">${((Number(dbs.knowledge_dbs_mib || 0) + Number(dbs.project_dbs_mib || 0))).toFixed(1)} <span style="font-size:13px;color:var(--text-muted);">MiB</span></div>
          <div class="p69-kpi-foot"><span>${dbs.knowledge_dbs_count || 0} KB DBs · ${dbs.project_dbs_count || 0} Project DBs</span></div>
        </div>
      </div>

      <div class="p69-grid-2">
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Live Daemon Process Footprint</h2>
              <p class="card-subtitle">Observed directly via Linux /proc (RSS, PSS, FDs, threads, uptime)</p>
            </div>
            <span class="p69-provenance prov-live">LIVE OBSERVED</span>
          </div>
          <div class="table-wrap" tabindex="0">
            <table class="data-table" style="font-size:11.5px;">
              <thead><tr><th>Service</th><th>PID</th><th class="num">CPU</th><th class="num">RSS</th><th class="num">PSS</th><th class="num">Thr</th><th class="num">FDs</th><th>Up</th></tr></thead>
              <tbody>
                ${svcs.length ? svcs.map((s) => `
                  <tr>
                    <td class="mono" style="font-size:11px;max-width:130px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${_esc(s.service)}">${_esc(String(s.service || "").replace(/^strix-/, ""))}</td>
                    <td class="mono" style="padding-left:6px;padding-right:6px;">${_num(s.pid)}</td>
                    <td class="num mono" style="padding-left:6px;padding-right:6px;">${Number(s.cpu_pct || 0).toFixed(1)}%</td>
                    <td class="num mono" style="padding-left:6px;padding-right:6px;">${Number(s.rss_mib || 0).toFixed(1)}M</td>
                    <td class="num mono" style="padding-left:6px;padding-right:6px;">${Number(s.pss_mib || 0).toFixed(1)}M</td>
                    <td class="num mono" style="padding-left:6px;padding-right:6px;">${_num(s.threads)}</td>
                    <td class="num mono" style="padding-left:6px;padding-right:6px;">${_num(s.fds)}</td>
                    <td class="mono" style="font-size:10.5px;white-space:nowrap;padding-left:6px;padding-right:6px;">${_esc(_uptime(s.uptime_sec))}</td>
                  </tr>
                `).join("") : `<tr><td colspan="8" class="muted" style="text-align:center;padding:12px;">No STRIX services currently running.</td></tr>`}
              </tbody>
            </table>
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Live Database &amp; Storage Breakdown</h2>
              <p class="card-subtitle">Read-only stat() inventory across local SQLite stores</p>
            </div>
            <span class="p69-provenance prov-live">LIVE STAT</span>
          </div>
          <div id="res-chart-storage" style="height:210px;width:100%;" role="img" aria-label="Database storage breakdown chart"></div>
        </div>
      </div>

      <!-- SECTION B: ISOLATED BENCHMARK REFERENCE (STRICTLY SEPARATED FROM LIVE) -->
      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Isolated 2-Hour Stability &amp; Benchmark Reference (Historical Soak)</h2>
            <p class="card-subtitle">Isolated soak telemetry from ${_esc(bench.source_artifact || "Phase 6.6 / 6.7 soak baseline")} — NOT live production load</p>
          </div>
          <span class="p69-provenance prov-benchmark">ISOLATED BENCHMARK</span>
        </div>
        <div class="p69-grid-4" style="margin-bottom:12px;">
          <div style="padding:10px;border:1px solid var(--border-subtle);border-radius:var(--radius-sm);background:var(--surface-secondary);">
            <div style="font-size:11px;color:var(--text-muted);">Soak Duration</div>
            <div class="mono" style="font-size:18px;font-weight:700;">${soak.duration_hours || "—"} h</div>
          </div>
          <div style="padding:10px;border:1px solid var(--border-subtle);border-radius:var(--radius-sm);background:var(--surface-secondary);">
            <div style="font-size:11px;color:var(--text-muted);">HTTP Requests / Errors</div>
            <div class="mono" style="font-size:18px;font-weight:700;">${_num(soak.http_requests)} / ${_num(soak.http_errors)}</div>
          </div>
          <div style="padding:10px;border:1px solid var(--border-subtle);border-radius:var(--radius-sm);background:var(--surface-secondary);">
            <div style="font-size:11px;color:var(--text-muted);">Settled Dashboard RSS Slope</div>
            <div class="mono" style="font-size:18px;font-weight:700;">${soakSum.dash_rss_slope_mib_per_hr_settled != null ? `${Number(soakSum.dash_rss_slope_mib_per_hr_settled).toFixed(4)} MiB/h` : "—"}</div>
          </div>
          <div style="padding:10px;border:1px solid var(--border-subtle);border-radius:var(--radius-sm);background:var(--surface-secondary);">
            <div style="font-size:11px;color:var(--text-muted);">Peak FDs (Dash / Router)</div>
            <div class="mono" style="font-size:18px;font-weight:700;">${soakSum.dash_fds_max != null ? `${soakSum.dash_fds_max} / ${soakSum.router_fds_max || 0}` : "—"}</div>
          </div>
        </div>
        <div id="res-chart-soak" style="height:230px;width:100%;" role="img" aria-label="Isolated 2-hour memory stability chart"></div>
      </div>
    `;

    document.getElementById("res-refresh").onclick = () => ctx.reload(true);

    mountChart(document.getElementById("res-chart-storage"), () => ({
      backgroundColor: "transparent",
      tooltip: { trigger: "axis", axisPointer: { type: "shadow" } },
      grid: { left: 118, right: 64, top: 12, bottom: 24 },
      xAxis: {
        type: "value",
        name: "MiB",
        axisLabel: { color: _cssVar("--text-muted", "#93A2B7"), fontSize: 11 },
        splitLine: { lineStyle: { color: _cssVar("--chart-grid", "rgba(56,72,98,0.4)") } },
      },
      yAxis: {
        type: "category",
        data: ["Knowledge DBs", "Project DBs", "Governance DBs", "Doc Platform DBs"],
        axisLabel: { color: _cssVar("--text-secondary", "#B2BDCE"), fontSize: 11 },
      },
      series: [{
        type: "bar",
        barMaxWidth: 22,
        barMinHeight: 4,
        label: {
          show: true,
          position: "right",
          color: _cssVar("--text-secondary", "#B2BDCE"),
          fontSize: 10.5,
          formatter: (p) => `${Number(p.value || 0).toFixed(2)} MiB`,
        },
        data: [
          { value: Number(dbs.knowledge_dbs_mib || 0), itemStyle: { color: "#38BDF8" } },
          { value: Number(dbs.project_dbs_mib || 0), itemStyle: { color: "#4ADE80" } },
          { value: Number(dbs.governance_dbs_mib || 0), itemStyle: { color: "#C4B5FD" } },
          { value: Number(dbs.doc_platform_dbs_mib || 0), itemStyle: { color: "#FBBF24" } },
        ],
      }],
    })).catch(() => {});

    if (samples.length) {
      mountChart(document.getElementById("res-chart-soak"), () => ({
        backgroundColor: "transparent",
        tooltip: { trigger: "axis" },
        legend: { top: 0, textStyle: { color: _cssVar("--text-secondary", "#B2BDCE"), fontSize: 11 } },
        grid: { left: 50, right: 20, top: 30, bottom: 26 },
        xAxis: {
          type: "category",
          data: samples.map((s, i) => s.elapsed_sec != null ? `${Math.round(s.elapsed_sec / 60)}m` : `#${i + 1}`),
          axisLabel: { color: _cssVar("--text-muted", "#93A2B7"), fontSize: 10.5 },
        },
        yAxis: {
          type: "value",
          name: "MiB",
          axisLabel: { color: _cssVar("--text-muted", "#93A2B7"), fontSize: 10.5 },
          splitLine: { lineStyle: { color: _cssVar("--chart-grid", "rgba(56,72,98,0.4)") } },
        },
        series: [
          { name: "Dashboard RSS (MiB)", type: "line", smooth: false, symbol: "none", data: samples.map((s) => s.dash_rss_mib ?? s.rss_mib ?? 0), lineStyle: { color: "#38BDF8", width: 2 } },
          { name: "Dashboard PSS (MiB)", type: "line", smooth: false, symbol: "none", data: samples.map((s) => s.dash_pss_mib ?? s.pss_mib ?? 0), lineStyle: { color: "#4ADE80", width: 2 } },
          { name: "Router RSS (MiB)", type: "line", smooth: false, symbol: "none", data: samples.map((s) => s.router_rss_mib ?? 0), lineStyle: { color: "#C4B5FD", width: 1.8 } },
        ],
      })).catch(() => {});
    }
  }

  global.StrixObservabilityViews = {
    renderIntelligentOverview,
    renderEventTimelinePage,
    renderResourcesPage,
    setEventComponentFilter,
  };
})(window);
