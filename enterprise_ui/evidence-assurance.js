/* ============================================================================
   STRIX ENTERPRISE — PHASE 6.9.3 EVIDENCE ASSURANCE CENTER (4-PILLAR UX)
   Four Distinct Pillars:
     1. Artifact Hash Integrity
     2. Provenance & Attribution
     3. Independent Review State (Canonical AG-12 Parity)
     4. Conclusion Support & Consistency (incl. dc.mismatches & 5-Tier Queue)
   Accessible StrixDataTable · Keyboard Detail Drawers · Zero Auto-Promotion
   Zero localStorage auth reads · Zero inline handlers · All 11 Themes (10 Dark + Light)
   ============================================================================ */
(function (global) {
  "use strict";

  let _activeTab = "inventory";
  let _page = 1;
  let _pageSize = 25;
  let _search = "";
  let _reviewFilter = "";
  let _integrityFilter = "";
  let _chartIntegrity = null;
  let _chartHist = null;
  let _activeTables = [];

  function _esc(v) {
    return String(v == null ? "" : v)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function _cssVar(name, fallback) {
    try {
      const val = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
      return val || fallback;
    } catch (_) {
      return fallback;
    }
  }

  function _icon(name, size) {
    return (global.StrixIcons && typeof global.StrixIcons.svg === "function")
      ? global.StrixIcons.svg(name, size || 14)
      : "";
  }

  function _disposeTables() {
    _activeTables.forEach((t) => { try { t && t.destroy && t.destroy(); } catch (_) {} });
    _activeTables = [];
  }

  function _disposeCharts() {
    _disposeTables();
    if (_chartIntegrity) { try { _chartIntegrity.dispose(); } catch (_) {} _chartIntegrity = null; }
    if (_chartHist) { try { _chartHist.dispose(); } catch (_) {} _chartHist = null; }
  }

  function _statusBadge(val) {
    const s = String(val || "unknown").toLowerCase();
    let cls = "st-muted";
    if (["confirmed", "verified", "complete", "consistent", "established", "complete_separated", "valid_ed25519", "available", "supported_by_recorded_evidence"].includes(s)) cls = "st-ok";
    else if (["failed", "failed_mismatch", "invalid_signature", "conflicts_detected", "mismatch_detected", "conflict_self_attribution", "unsupported_claim", "unsupported_integrity_failure", "missing"].includes(s)) cls = "st-error";
    else if (["inconclusive", "interrupted_review", "incomplete_or_unverifiable", "valid_incomplete", "partial", "proposer_only_no_reviewer", "needs_clarification_or_evidence"].includes(s)) cls = "st-warn";
    else if (["false_positive", "not_applicable"].includes(s)) cls = "st-info";
    return `<span class="badge ${cls}">${_esc(s.replace(/_/g, " "))}</span>`;
  }

  function _red(v) {
    return (global.StrixRedaction && typeof global.StrixRedaction.redact === "function")
      ? global.StrixRedaction.redact(v)
      : String(v == null ? "" : v);
  }

  async function _ensureEcharts() {
    if (global.echarts) return global.echarts;
    if (global.StrixDocsStudio && typeof global.StrixDocsStudio.ensureEcharts === "function") {
      return await global.StrixDocsStudio.ensureEcharts();
    }
    return await new Promise((resolve) => {
      const existing = document.querySelector('script[data-strix-vendor="echarts"]');
      if (existing) {
        existing.addEventListener("load", () => resolve(global.echarts || null), { once: true });
        return;
      }
      const s = document.createElement("script");
      s.src = "/api/docs/vendor/echarts/echarts.min.js";
      s.setAttribute("data-strix-vendor", "echarts");
      s.onload = () => resolve(global.echarts || null);
      s.onerror = () => resolve(null);
      document.head.appendChild(s);
    });
  }

  async function _renderCharts(ov) {
    if (_chartIntegrity) { try { _chartIntegrity.dispose(); } catch (_) {} _chartIntegrity = null; }
    if (_chartHist) { try { _chartHist.dispose(); } catch (_) {} _chartHist = null; }
    const mount = (global.StrixCharts && typeof global.StrixCharts.mountChart === "function")
      ? global.StrixCharts.mountChart
      : null;
    const ec = mount ? null : await _ensureEcharts();
    if (!mount && !ec) return;

    const el1 = document.getElementById("ea-chart-completeness");
    const ps = ov.project_summary || {};
    if (el1) {
      const optFn1 = () => {
        const fg = _cssVar("--text-primary", "#F1F5F9");
        const muted = _cssVar("--text-secondary", "#B6C2D4");
        const cOk = _cssVar("--status-success", "#4ADE80");
        const cWarn = _cssVar("--status-warning", "#FBBF24");
        const cErr = _cssVar("--status-error", "#FCA5A5");
        const complete = Number(ps.complete_records || 0);
        const validInc = Number(ps.valid_incomplete_records || 0);
        const unv = Number(ps.incomplete_or_unverifiable_records || 0);
        return {
          backgroundColor: "transparent",
          tooltip: { trigger: "axis", axisPointer: { type: "shadow" } },
          grid: { left: 148, right: 34, top: 14, bottom: 24 },
          xAxis: { type: "value", minInterval: 1, axisLabel: { color: muted, fontSize: 10 }, splitLine: { lineStyle: { color: _cssVar("--chart-grid", "rgba(148,163,184,0.16)") } } },
          yAxis: { type: "category", data: ["Complete", "Valid Incomplete", "Incomplete / Unverif."], axisLabel: { color: fg, fontSize: 11 } },
          series: [{
            name: "Records",
            type: "bar",
            barMaxWidth: 22,
            data: [
              { value: complete, itemStyle: { color: cOk, borderRadius: [0, 4, 4, 0] } },
              { value: validInc, itemStyle: { color: cWarn, borderRadius: [0, 4, 4, 0] } },
              { value: unv, itemStyle: { color: cErr, borderRadius: [0, 4, 4, 0] } },
            ],
            label: { show: true, position: "right", color: fg, fontSize: 11 },
          }],
        };
      };
      if (mount) {
        await mount(el1, optFn1);
      } else {
        _chartIntegrity = ec.init(el1);
        _chartIntegrity.setOption(optFn1());
      }
    }

    const el2 = document.getElementById("ea-chart-historical");
    const hp = ov.historical_platform_summary || {};
    const cats = ov.historical_invalid_primary_categories || {};
    const entries = Object.entries(cats).filter(([, v]) => Number(v) > 0);
    if (el2) {
      if (hp.restricted_by_project_scope) {
        el2.innerHTML = `<div class="state-box" style="height:100%;display:flex;align-items:center;justify-content:center;padding:12px;"><p style="margin:0;">Platform-wide historical scan restricted by project-scoped RBAC policy.</p></div>`;
      } else if (!entries.length) {
        el2.innerHTML = `<div class="state-box" style="height:100%;display:flex;align-items:center;justify-content:center;padding:12px;"><p style="margin:0;">0 invalid historical verification records detected in current project scope.</p></div>`;
      } else {
        const optFn2 = () => {
          const fg = _cssVar("--text-primary", "#F1F5F9");
          const muted = _cssVar("--text-secondary", "#B6C2D4");
          const grid = _cssVar("--chart-grid", "rgba(148,163,184,0.16)");
          const accent = _cssVar("--accent-primary", "#38BDF8");
          return {
            backgroundColor: "transparent",
            tooltip: { trigger: "axis", axisPointer: { type: "shadow" } },
            grid: { left: 148, right: 34, top: 12, bottom: 24 },
            xAxis: { type: "value", minInterval: 1, axisLabel: { color: muted, fontSize: 10 }, splitLine: { lineStyle: { color: grid } } },
            yAxis: { type: "category", data: entries.map(([k]) => k.replace(/_/g, " ")), axisLabel: { color: fg, fontSize: 11 } },
            series: [{
              name: "Historical Invalid VRs",
              type: "bar",
              barMaxWidth: 20,
              data: entries.map(([, v]) => Number(v)),
              itemStyle: { color: accent, borderRadius: [0, 4, 4, 0] },
              label: { show: true, position: "right", color: fg, fontSize: 11 },
            }],
          };
        };
        if (mount) {
          await mount(el2, optFn2);
        } else {
          _chartHist = ec.init(el2);
          _chartHist.setOption(optFn2());
        }
      }
    }
  }

  async function _openRecordDrawer(projectId, evidenceId, ctx) {
    if (!evidenceId) return;
    try {
      const d = await ctx.apiGet(`/api/evidence-assurance/p67/record/${encodeURIComponent(projectId)}/${encodeURIComponent(evidenceId)}`);
      const rec = d.record || {};
      const dims = (d.assurance_dimensions_12 || {}).dimensions || {};
      const comp = d.completeness || {};
      const proc = d.procedure_traceability || {};
      const html = `
        <div class="notice u-mb-3">
          <strong>12 Separate Assurance Dimensions (Never Collapsed into One Score)</strong> ·
          Schema: <code class="mono">${_esc(rec.schema_version)}</code> ·
          Project: <code class="mono">${_esc(_red(rec.project_id))}</code>
        </div>
        <div class="table-wrap u-mb-3">
          <table class="data-table">
            <thead><tr><th>Dimension</th><th>Status</th><th>Evidence / Rationale</th></tr></thead>
            <tbody>
              ${Object.entries(dims).map(([k, v]) => `
                <tr>
                  <td class="mono">${_esc(k)}</td>
                  <td>${_statusBadge(v.status)}</td>
                  <td class="u-text-sm">${_esc(_red(v.detail || (v.limitations ? v.limitations.join("; ") : "")))}</td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>
        <h4 style="margin:10px 0 6px;">Pillar 1 &amp; 4 — Completeness (Explicit Denominator, Not Detection Accuracy)</h4>
        <p class="u-text-sm">${_esc(comp.rationale || "")}</p>
        <p class="mono u-text-xs u-muted">Present: ${comp.required_present_count || 0}/${comp.applicable_required_total || 0} required · Missing: ${_esc((comp.required_missing || []).join(", ") || "none")} · N/A excluded: ${_esc((comp.required_non_applicable || []).join(", ") || "none")}</p>
        <h4 style="margin:12px 0 6px;">Pillar 2 — Recorded-Procedure Traceability (Zero Command Fabrication)</h4>
        <p class="u-text-sm">Classification: ${_statusBadge(proc.procedure_classification)} — ${_esc(_red(proc.traceability_note || ""))}</p>
        <p class="mono u-text-xs">Source Ref: ${_esc(_red(proc.original_observation_ref || "—"))} · Tool: ${_esc(proc.recorded_tool_attribution || "—")} · Reconstructed Commands: false</p>
        <h4 style="margin:12px 0 6px;">Sanitized Canonical Record</h4>
        <pre class="mono" style="padding:10px;background:var(--surface-input);border:1px solid var(--border-default);border-radius:6px;white-space:pre-wrap;font-size:11px;max-height:280px;overflow:auto;">${_esc(_red(JSON.stringify(rec, null, 2)))}</pre>
      `;
      ctx.openDrawer(`Evidence Assurance — ${evidenceId}`, html);
    } catch (err) {
      ctx.openDrawer(`Evidence Assurance — ${evidenceId}`, `<div class="state-box"><p>${_esc(err.message)}</p></div>`);
    }
  }

  function _openHumanQueueDrawer(item, pid, ctx) {
    const auth = item.authority_separation || {};
    const html = `
      <div class="notice-warn u-mb-3">
        <strong>Human Accountability Record — Zero Automatic Promotion:</strong>
        Authoritative State: ${_statusBadge(item.current_authoritative_status)} ·
        Substantive Conflicts Auto-Resolved: <code>false</code>
      </div>
      <h4 style="margin:8px 0 6px;">5-Tier Authority Separation</h4>
      <div class="table-wrap u-mb-3">
        <table class="data-table">
          <thead><tr><th>Authority Tier</th><th>Recorded Value</th></tr></thead>
          <tbody>
            <tr><td>Deterministic Integrity</td><td class="mono">${_esc(auth.deterministic_integrity_status || "—")}</td></tr>
            <tr><td>Machine Advisory (Non-Authoritative)</td><td class="mono">${_esc(auth.machine_advisory_conclusion || "—")}</td></tr>
            <tr><td>AG-12 Independent Reviewer</td><td class="mono">${_esc(auth.ag12_independent_reviewer || "unassigned")}</td></tr>
            <tr><td>Human Approved Decision</td><td class="mono">${_esc(String(auth.human_approved_decision_recorded || false))}</td></tr>
            <tr><td>Historical Unresolved</td><td class="mono">${_esc(String(auth.historical_unresolved || false))}</td></tr>
          </tbody>
        </table>
      </div>
      <p class="u-text-sm"><strong>Reason for Review:</strong> ${_esc(_red(item.reason_for_review || "—"))}</p>
      <p class="u-text-sm"><strong>Missing Information (${(item.missing_information || []).length}):</strong> ${_esc((item.missing_information || []).join(", ") || "none")}</p>
      <p class="u-text-sm"><strong>Conflicting Information (${(item.conflicting_information || []).length}):</strong> ${_esc((item.conflicting_information || []).join("; ") || "none")}</p>
      <p class="u-text-sm"><strong>Existing Supporting References (${(item.existing_supporting_references || []).length}):</strong> <code class="mono">${_esc(_red((item.existing_supporting_references || []).join(", ") || "none"))}</code></p>
      <div style="margin-top:12px;">
        <button type="button" class="btn btn-sm btn-primary" id="ea-hq-open-rec">Inspect Full 12-Dimension Record</button>
      </div>
    `;
    ctx.openDrawer(`Human Review Queue — ${item.record_id}`, html);
    const btn = document.getElementById("ea-hq-open-rec");
    if (btn) {
      btn.addEventListener("click", () => _openRecordDrawer(item.project_id || pid, item.record_id, ctx));
    }
  }

  async function _renderTabBody(tabEl, pid, ctx) {
    _disposeTables();
    tabEl.innerHTML = `<div class="state-box"><p>Loading ${_esc(_activeTab.replace(/_/g, " "))} view...</p></div>`;
    const pqs = pid ? `project_id=${encodeURIComponent(pid)}` : "";

    if (_activeTab === "inventory") {
      const qs = new URLSearchParams();
      if (pid) qs.set("project_id", pid);
      if (_search) qs.set("q", _search);
      if (_reviewFilter) qs.set("review_status", _reviewFilter);
      if (_integrityFilter) qs.set("integrity", _integrityFilter);
      qs.set("page", String(_page));
      qs.set("page_size", String(_pageSize));
      const inv = await ctx.apiGet(`/api/evidence-assurance/p67/inventory?${qs.toString()}`);
      const items = inv.items || [];
      tabEl.innerHTML = `
        <div class="u-flex-wrap u-items-center u-gap-2 u-mb-3">
          <input id="ea-inv-search" type="search" class="form-input" placeholder="Search evidence ID, finding, reviewer..." value="${_esc(_search)}" style="min-width:220px;flex:1;" aria-label="Search evidence inventory" />
          <select id="ea-inv-review" class="form-input" aria-label="Filter by review status">
            <option value="">All Review States</option>
            ${["confirmed","not_verified","awaiting_review","inconclusive","false_positive","interrupted_review","insufficient_evidence","reported"].map((s) => `<option value="${s}" ${_reviewFilter === s ? "selected" : ""}>${s.replace(/_/g, " ")}</option>`).join("")}
          </select>
          <select id="ea-inv-integ" class="form-input" aria-label="Filter by integrity status">
            <option value="">All Integrity</option>
            <option value="verified" ${_integrityFilter === "verified" ? "selected" : ""}>verified</option>
            <option value="unverified" ${_integrityFilter === "unverified" ? "selected" : ""}>unverified</option>
            <option value="failed" ${_integrityFilter === "failed" ? "selected" : ""}>failed</option>
          </select>
          <button type="button" id="ea-inv-apply" class="btn btn-sm btn-primary">Apply Filters</button>
          ${(_search || _reviewFilter || _integrityFilter) ? `<button type="button" id="ea-inv-reset" class="btn btn-sm">Reset</button>` : ""}
          <span class="mono u-text-xs u-muted" aria-live="polite">${inv.total || 0} records · Page ${inv.page || 1}/${inv.total_pages || 1}</span>
        </div>
        <div id="ea-inv-sdt"></div>
        <div class="u-flex u-gap-2" style="justify-content:flex-end;margin-top:10px;">
          <button type="button" id="ea-prev-pg" class="btn btn-sm" ${_page <= 1 ? "disabled" : ""}>Prev Page</button>
          <button type="button" id="ea-next-pg" class="btn btn-sm" ${_page >= (inv.total_pages || 1) ? "disabled" : ""}>Next Page</button>
        </div>
      `;
      const applyFn = () => {
        _search = (document.getElementById("ea-inv-search") || {}).value || "";
        _reviewFilter = (document.getElementById("ea-inv-review") || {}).value || "";
        _integrityFilter = (document.getElementById("ea-inv-integ") || {}).value || "";
        _page = 1;
        _renderTabBody(tabEl, pid, ctx);
      };
      const applyBtn = document.getElementById("ea-inv-apply");
      if (applyBtn) applyBtn.addEventListener("click", applyFn);
      const revSel = document.getElementById("ea-inv-review");
      if (revSel) revSel.addEventListener("change", applyFn);
      const intSel = document.getElementById("ea-inv-integ");
      if (intSel) intSel.addEventListener("change", applyFn);
      const resetBtn = document.getElementById("ea-inv-reset");
      if (resetBtn) resetBtn.addEventListener("click", () => { _search = ""; _reviewFilter = ""; _integrityFilter = ""; _page = 1; _renderTabBody(tabEl, pid, ctx); });
      const sInp = document.getElementById("ea-inv-search");
      if (sInp) sInp.addEventListener("keydown", (ev) => { if (ev.key === "Enter") applyFn(); });
      const prevBtn = document.getElementById("ea-prev-pg");
      if (prevBtn) prevBtn.addEventListener("click", () => { _page = Math.max(1, _page - 1); _renderTabBody(tabEl, pid, ctx); });
      const nextBtn = document.getElementById("ea-next-pg");
      if (nextBtn) nextBtn.addEventListener("click", () => { _page += 1; _renderTabBody(tabEl, pid, ctx); });

      const sdtHost = document.getElementById("ea-inv-sdt");
      if (global.StrixDataTable && sdtHost) {
        const tbl = global.StrixDataTable.render(sdtHost, {
          id: "ea-inv-table",
          ariaLabel: "Evidence assurance inventory",
          searchable: false,
          columnToggle: true,
          pageSize: _pageSize,
          serverTotalCount: Number(inv.total || items.length),
          viewportHeight: 440,
          emptyTitle: "No Matching Evidence Records",
          emptyMessage: "Adjust search or review/integrity filters.",
          columns: [
            { key: "evidence_id", label: "Evidence ID", mono: true, className: "u-nowrap" },
            { key: "finding_id", label: "Finding", mono: true, className: "u-nowrap", render: (r) => _esc(r.finding_id || "—") },
            { key: "presentation_category", label: "Review Status", render: (r) => _statusBadge(r.presentation_category) },
            { key: "integrity_status", label: "Integrity", render: (r) => _statusBadge(r.integrity_status) },
            {
              key: "completeness_ratio",
              label: "Completeness",
              mono: true,
              className: "u-nowrap",
              sortValue: (r) => Number(r.completeness_ratio || 0),
              render: (r) => {
                const den = Number(r.completeness_denominator || 0);
                const ratio = Number(r.completeness_ratio || 0);
                const num = r.completeness_numerator != null ? Number(r.completeness_numerator) : Math.round(ratio * den);
                return `${Math.round(ratio * 100)}% (${num}/${den})`;
              },
            },
            { key: "recorded_reviewer_attribution", label: "Reviewer", mono: true, render: (r) => _esc(r.recorded_reviewer_attribution || "missing") },
            { key: "conflict_count", label: "Conflicts", align: "right", mono: true, render: (r) => r.conflict_count > 0 ? `<span class="badge st-error">${r.conflict_count}</span>` : "0" },
            { key: "original_source_ref", label: "Source Ref", mono: true, render: (r) => `<span class="u-truncate" style="display:inline-block;max-width:210px;">${_esc(_red(r.original_source_ref || "—"))}</span>` },
          ],
          rows: items,
          onRowClick: (r) => _openRecordDrawer(r.project_id || inv.project_id, r.evidence_id, ctx),
        });
        if (tbl) _activeTables.push(tbl);
      }
      return;
    }

    if (_activeTab === "conflicts") {
      const data = await ctx.apiGet(`/api/evidence-assurance/p67/conflicts?${pqs}`);
      const cons = data.consistency || {};
      const dups = data.duplicate_accountability || {};
      const clist = cons.conflicts || [];
      const rlist = dups.relationships || [];
      tabEl.innerHTML = `
        <div class="notice-warn u-mb-3"><strong>Zero Silent Auto-Resolution:</strong> All ${clist.length} surfaced consistency conflicts and ${rlist.length} duplicate relationships remain visible without mutating authoritative states or deleting historical records. Click or press Enter on any row to inspect its full 12-dimension evidence record.</div>
        <h3 class="card-title u-mb-2">Consistency Conflicts (${clist.length})</h3>
        <div id="ea-conflicts-sdt" class="u-mb-4"></div>
        <h3 class="card-title u-mb-2">Duplicate &amp; Relationship Accountability (${rlist.length} · 0 Merged on Title/CWE · 0 Deleted)</h3>
        <div id="ea-dups-sdt"></div>
      `;
      if (global.StrixDataTable) {
        const t1 = global.StrixDataTable.render(document.getElementById("ea-conflicts-sdt"), {
          id: "ea-conf-tbl",
          ariaLabel: "Evidence consistency conflicts",
          searchPlaceholder: "Filter conflicts by evidence ID, class, severity...",
          pageSize: 30,
          viewportHeight: 340,
          emptyTitle: "Zero Conflicts",
          emptyMessage: "No cross-record consistency conflicts detected for this project.",
          columns: [
            { key: "evidence_id", label: "Evidence ID", mono: true },
            { key: "conflict_type", label: "Conflict Class", mono: true },
            { key: "severity", label: "Severity", render: (c) => _statusBadge(c.severity) },
            { key: "detail", label: "Detail", render: (c) => _esc(_red(c.detail)) },
          ],
          rows: clist,
          onRowClick: (c) => _openRecordDrawer(pid, c.evidence_id, ctx),
        });
        const t2 = global.StrixDataTable.render(document.getElementById("ea-dups-sdt"), {
          id: "ea-dup-tbl",
          ariaLabel: "Duplicate and relationship accountability",
          searchPlaceholder: "Filter duplicate relationships...",
          pageSize: 30,
          viewportHeight: 300,
          emptyTitle: "No Duplicate Groups",
          emptyMessage: "No duplicate artifact or multi-observation groups detected.",
          columns: [
            { key: "relationship_type", label: "Relationship Type", mono: true },
            { key: "finding_ids", label: "Findings", mono: true, sortValue: (r) => (r.finding_ids || []).join(","), render: (r) => _esc((r.finding_ids || []).join(", ")) },
            { key: "source_evidence_ids", label: "Evidence IDs", mono: true, sortValue: (r) => (r.source_evidence_ids || []).join(","), render: (r) => _esc((r.source_evidence_ids || []).join(", ")) },
            { key: "rationale", label: "Rationale", render: (r) => _esc(_red(r.rationale)) },
          ],
          rows: rlist,
          onRowClick: (r) => {
            const firstEv = (r.source_evidence_ids || [])[0];
            if (firstEv) _openRecordDrawer(pid, firstEv, ctx);
          },
        });
        if (t1) _activeTables.push(t1);
        if (t2) _activeTables.push(t2);
      }
      return;
    }

    if (_activeTab === "historical") {
      const h = await ctx.apiGet("/api/evidence-assurance/p67/historical-invalid-preview");
      const tot = h.totals || {};
      const prev = h.invalid_reconciliation_preview || [];
      tabEl.innerHTML = `
        <div class="notice u-mb-3">
          <strong>Strictly Read-Only Production Preview (<code>production_mutated = false</code>):</strong>
          Scanned <strong>${tot.project_databases || 0}</strong> project SQLite DBs ·
          <strong>${tot.verification_records || 0}</strong> VRs (<strong>${tot.standalone_valid_vrs || 0}</strong> standalone-valid, <strong>${tot.standalone_invalid_vrs || 0}</strong> standalone-invalid) ·
          <strong>${tot.evidence_records || 0}</strong> evidence records.
        </div>
        <div id="ea-hist-sdt"></div>
      `;
      if (global.StrixDataTable) {
        const t = global.StrixDataTable.render(document.getElementById("ea-hist-sdt"), {
          id: "ea-hist-tbl",
          ariaLabel: "Historical invalid verification records preview",
          searchPlaceholder: "Filter historical invalid VRs by project, verdict, category...",
          pageSize: 40,
          viewportHeight: 420,
          emptyTitle: "No Invalid Historical Records",
          emptyMessage: "Zero standalone-invalid historical verification records in authorized scope.",
          columns: [
            { key: "verification_id", label: "Verification ID", mono: true },
            { key: "project_id", label: "Project", mono: true, render: (x) => _esc(_red(x.project_id)) },
            { key: "target_id", label: "Target", mono: true, render: (x) => _esc(_red(x.target_id || "—")) },
            { key: "verdict", label: "Verdict", render: (x) => _statusBadge(x.verdict) },
            { key: "primary_category", label: "Primary Category", render: (x) => _statusBadge(x.primary_category) },
            { key: "secondary_tags", label: "Secondary Overlap Tags", mono: true, render: (x) => _esc((x.secondary_tags || []).join(", ") || "—") },
          ],
          rows: prev,
        });
        if (t) _activeTables.push(t);
      }
      return;
    }

    if (_activeTab === "advisory") {
      tabEl.innerHTML = `
        <div class="notice-warn u-mb-3">
          <strong>ADVISORY ONLY — READ-ONLY BOUNDED REVIEWER:</strong>
          Zero execution privileges · Cannot promote findings · Cannot change technical severity · Cannot override AG-12 · Full-text redaction &amp; prompt-injection quarantine enforced.
        </div>
        <div class="u-flex-wrap u-items-center u-gap-2 u-mb-3">
          <button type="button" id="ea-run-advisory" class="btn btn-primary btn-sm">Run Bounded Advisory Review (Sanitized Read-Only)</button>
          <span class="u-muted u-text-sm">Project: <code class="mono">${_esc(_red(pid || "auto"))}</code></span>
        </div>
        <div id="ea-advisory-out"><div class="state-box"><p>Click above to run a deterministic read-only advisory analysis over sanitized evidence records.</p></div></div>
      `;
      const btn = document.getElementById("ea-run-advisory");
      if (btn) {
        btn.addEventListener("click", async () => {
          const out = document.getElementById("ea-advisory-out");
          out.innerHTML = `<div class="state-box"><p>Evaluating sanitized evidence records...</p></div>`;
          try {
            const j = (ctx && typeof ctx.apiPost === "function")
              ? await ctx.apiPost("/api/evidence-assurance/p67/advisory-review/evaluate", { project_id: pid || "", use_live_router: false, limit: 15 })
              : await (async () => {
                  const hdrs = (global.StrixAuth && global.StrixAuth.buildHeaders)
                    ? global.StrixAuth.buildHeaders({ "Content-Type": "application/json" }, true)
                    : { "Content-Type": "application/json" };
                  const resp = await fetch("/api/evidence-assurance/p67/advisory-review/evaluate", {
                    method: "POST",
                    headers: hdrs,
                    body: JSON.stringify({ project_id: pid || "", use_live_router: false, limit: 15 }),
                  });
                  return await resp.json();
                })();
            const adv = j.advisory_review || {};
            out.innerHTML = `
              <div class="card">
                <div class="u-flex-wrap u-items-center u-gap-2 u-mb-2">
                  <span class="badge st-info">ADVISORY ONLY</span>
                  ${_statusBadge(adv.advisory_conclusion || "rejected")}
                  <span class="mono u-muted u-text-xs">Review ID: ${_esc(adv.review_id || "—")} · Model: ${_esc(adv.model_id || "—")} · Human Review Required: ${_esc(String(adv.human_review_required))}</span>
                </div>
                <p class="u-text-sm" style="margin:6px 0;">${_esc(_red(adv.evidence_consistency_assessment || JSON.stringify(j.rejection_reasons || [])))}</p>
                <pre class="mono" style="padding:10px;background:var(--surface-input);border:1px solid var(--border-default);border-radius:6px;font-size:11px;max-height:300px;overflow:auto;">${_esc(_red(JSON.stringify(j, null, 2)))}</pre>
              </div>
            `;
          } catch (err) {
            out.innerHTML = `<div class="state-box"><p>${_esc(err.message)}</p></div>`;
          }
        });
      }
      return;
    }

    if (_activeTab === "human_queue") {
      const q = await ctx.apiGet(`/api/evidence-assurance/p67/human-review-queue?${pqs}`);
      const items = q.items || [];
      const tiers = q.authority_tier_counts || {};
      tabEl.innerHTML = `
        <div class="notice u-mb-3">
          <strong>Human Review Accountability Queue (${q.queue_count || 0} items):</strong>
          Separates deterministic integrity, machine advisory, AG-12 independent review, human-approved decisions, and unresolved historical records. Click or press Enter on any item to inspect full authority separation and missing/conflicting references.
        </div>
        ${Object.keys(tiers).length ? `
          <div class="ds-summary-strip u-mb-3">
            ${Object.entries(tiers).map(([k, v]) => `<span class="ds-summary-metric"><span>${_esc(k.replace(/_/g, " "))}:</span> <strong>${Number(v || 0)}</strong></span>`).join("")}
          </div>
        ` : ""}
        <div id="ea-hq-sdt"></div>
      `;
      if (global.StrixDataTable) {
        const t = global.StrixDataTable.render(document.getElementById("ea-hq-sdt"), {
          id: "ea-hq-tbl",
          ariaLabel: "Human review accountability queue",
          searchPlaceholder: "Filter review queue by record ID, status, reason...",
          pageSize: 30,
          viewportHeight: 420,
          emptyTitle: "Queue Empty",
          emptyMessage: "No pending human review items for this project.",
          columns: [
            { key: "record_id", label: "Record ID", mono: true },
            { key: "current_authoritative_status", label: "Authoritative Status", render: (it) => _statusBadge(it.current_authoritative_status) },
            { key: "reason_for_review", label: "Reason for Review", render: (it) => _esc(_red(it.reason_for_review)) },
            { key: "missing_information", label: "Missing Info", mono: true, render: (it) => _esc((it.missing_information || []).join(", ") || "—") },
            { key: "conflicting_information", label: "Conflicts", mono: true, render: (it) => _esc((it.conflicting_information || []).join("; ") || "—") },
            { key: "existing_supporting_references", label: "Refs", align: "right", mono: true, sortValue: (it) => (it.existing_supporting_references || []).length, render: (it) => `${(it.existing_supporting_references || []).length} ref(s)` },
          ],
          rows: items,
          onRowClick: (it) => _openHumanQueueDrawer(it, pid, ctx),
        });
        if (t) _activeTables.push(t);
      }
      return;
    }

    if (_activeTab === "consistency") {
      const [dc, vc] = await Promise.all([
        ctx.apiGet(`/api/evidence-assurance/p67/document-consistency?${pqs}`),
        ctx.apiGet("/api/evidence-assurance/p67/validation-compat"),
      ]);
      const adapters = vc.adapters || {};
      const mismatches = dc.mismatches || [];
      tabEl.innerHTML = `
        <div class="grid-2 u-mb-3">
          <div class="card">
            <h3 class="card-title u-mb-2">Pillar 4 — Document-to-Record Consistency</h3>
            <p class="u-text-sm">Snapshot Present: <strong>${dc.canonical_snapshot_present ? "Yes" : "No"}</strong> · Report Findings: <strong>${dc.report_findings_count || 0}</strong> · Evidence Checked: <strong>${dc.evidence_records_checked || 0}</strong> · Mismatches: <strong>${dc.mismatch_count || 0}</strong></p>
            <p style="margin-top:8px;">${_statusBadge(dc.document_consistent ? "consistent" : "mismatch_detected")}</p>
          </div>
          <div class="card">
            <h3 class="card-title u-mb-2">5 Validation Adapters Contract Status</h3>
            <p class="u-text-sm">Contract Checks: <strong>${vc.checks_passed || 0} / ${vc.checks_total || 0}</strong> · Active Scanning: <strong>false</strong></p>
            <div class="u-flex-wrap u-gap-1" style="margin-top:8px;">
              ${Object.entries(adapters).map(([k, v]) => `<span class="badge ${v.all_passed ? "st-ok" : "st-error"}">${_esc(k)}: ${v.passed}/${v.total}</span>`).join("")}
            </div>
          </div>
        </div>
        <h3 class="card-title u-mb-2">Document-to-Evidence Mismatches (${mismatches.length})</h3>
        <div id="ea-dc-mismatch-sdt" class="u-mb-4"></div>
        <h3 class="card-title u-mb-2">Validation Adapter Contract Check Breakdown</h3>
        <div class="table-wrap">
          <table class="data-table">
            <thead><tr><th>Adapter</th><th>Imported</th><th>Passed / Total</th><th>Checks Verified</th></tr></thead>
            <tbody>
              ${Object.entries(adapters).map(([k, v]) => `
                <tr>
                  <td class="mono"><strong>${_esc(k)}</strong></td>
                  <td class="mono">${Number(v.records_imported || 0)}</td>
                  <td><span class="badge ${v.all_passed ? "st-ok" : "st-error"}">${v.passed}/${v.total}</span></td>
                  <td class="mono u-text-xs">${_esc(Object.entries(v.checks || {}).map(([ck, ok]) => `${ck}:${ok ? "ok" : "fail"}`).join(" · ") || "—")}</td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>
      `;
      if (global.StrixDataTable) {
        const tm = global.StrixDataTable.render(document.getElementById("ea-dc-mismatch-sdt"), {
          id: "ea-dc-mismatch-tbl",
          ariaLabel: "Document-to-record consistency mismatches",
          searchPlaceholder: "Filter mismatches...",
          pageSize: 25,
          viewportHeight: 300,
          emptyTitle: "Document & Evidence Consistent",
          emptyMessage: "Zero report-to-evidence mismatches detected for this project.",
          columns: [
            { key: "evidence_id", label: "Evidence ID", mono: true },
            { key: "conflict_type", label: "Mismatch Type", mono: true },
            { key: "severity", label: "Severity", render: (m) => _statusBadge(m.severity) },
            { key: "detail", label: "Detail", render: (m) => _esc(_red(m.detail)) },
            { key: "auto_resolved", label: "Auto-Resolved", mono: true, render: (m) => _esc(String(Boolean(m.auto_resolved))) },
          ],
          rows: mismatches,
          onRowClick: (m) => { if (m.evidence_id) _openRecordDrawer(pid, m.evidence_id, ctx); },
        });
        if (tm) _activeTables.push(tm);
      }
      return;
    }

    if (_activeTab === "lineage") {
      tabEl.innerHTML = `<div id="ea-lineage-host"></div>`;
      if (global._strixLoadP610) {
        await global._strixLoadP610();
      }
      if (global.StrixP610VisualIntel && global.StrixP610VisualIntel.renderEvidenceLineageP610) {
        await global.StrixP610VisualIntel.renderEvidenceLineageP610(document.getElementById("ea-lineage-host"), pid);
      }
      return;
    }

    if (_activeTab === "traffic") {
      tabEl.innerHTML = `<div id="ea-traffic-host"></div>`;
      if (global._strixLoadP610) {
        await global._strixLoadP610();
      }
      if (global.StrixP610VisualIntel && global.StrixP610VisualIntel.renderTrafficInspectorP610) {
        await global.StrixP610VisualIntel.renderTrafficInspectorP610(document.getElementById("ea-traffic-host"), { projectId: pid, embedded: true });
      }
      return;
    }

    // Legacy raw artifacts explorer (100% preserved, upgraded with StrixDataTable & keyboard drawer)
    const legacy = await ctx.apiGet(`/api/ui/evidence?project_id=${encodeURIComponent(pid || "")}`);
    const items = legacy.items || [];
    tabEl.innerHTML = `<div id="ea-legacy-sdt"></div>`;
    if (global.StrixDataTable) {
      const tl = global.StrixDataTable.render(document.getElementById("ea-legacy-sdt"), {
        id: "ea-legacy-tbl",
        ariaLabel: "Raw recorded evidence artifacts",
        searchPlaceholder: "Filter raw evidence artifacts...",
        pageSize: 30,
        viewportHeight: 420,
        emptyTitle: "No Raw Evidence Artifacts Found",
        emptyMessage: "Redacted request/response proofs will appear here once captured.",
        columns: [
          { key: "id", label: "Evidence ID", mono: true },
          { key: "type", label: "Type", render: (it) => `<span class="badge">${_esc(it.type)}</span>` },
          { key: "title", label: "Title / Path", render: (it) => _esc(_red(it.title)) },
          { key: "hash", label: "Hash / Size", mono: true },
          { key: "source", label: "Source", render: (it) => _esc(_red(it.source)) },
          { key: "created_at", label: "Collected", mono: true, render: (it) => _esc(it.created_at || "—") },
        ],
        rows: items,
        onRowClick: (it) => {
          ctx.openDrawer(`Artifact — ${it.id}`, `<p class="u-muted">Hash: <code class="mono">${_esc(it.hash)}</code></p><pre class="mono" style="padding:12px;background:var(--surface-input);border:1px solid var(--border-default);border-radius:6px;white-space:pre-wrap;font-size:12px;">${_esc(_red(it.preview || "(empty)"))}</pre>`);
        },
      });
      if (tl) _activeTables.push(tl);
    }
  }

  async function render(container, ctx) {
    _disposeCharts();
    const pid = ctx.projectId || "";
    const ov = await ctx.apiGet(`/api/evidence-assurance/p67/overview${pid ? `?project_id=${encodeURIComponent(pid)}` : ""}`);
    if ((location.hash || "").replace(/^#/, "").split("?")[0] !== "evidence") return;
    const ps = ov.project_summary || {};
    const cr = ov.cryptographic_assurance || {};
    const hp = ov.historical_platform_summary || {};
    const canon = ov.canonical_finding_summary || {};
    const cb = canon.buckets || {};
    const cbt = ps.conflict_counts_by_type || {};
    const effPid = ov.project_id || pid || "active";

    const attrGaps = Number(cbt.missing_reviewer_attribution || 0)
      + Number(cbt.project_id_mismatch || 0)
      + Number(cbt.run_id_mismatch || 0);
    const hashFails = Number(cbt.hash_mismatch || 0)
      + Number(cbt.signature_mismatch || 0)
      + Number(cbt.missing_referenced_artifact || 0);

    container.innerHTML = `
      <div class="page-header">
        <div>
          <h1 class="page-title">Evidence Assurance Center</h1>
          <p class="page-subtitle">4-Pillar Evidence Assurance · 12 Separate Dimensions · AG-12 Independent Authority · Project <span class="mono">${_esc(_red(effPid))}</span></p>
        </div>
        <div class="u-flex u-items-center u-gap-2">
          <span class="badge st-ok">${_icon("check-circle", 12)} <span>Freshness: ${_esc(String(ov.freshness_indicator || "live_ro").replace(/^live_ro_computed$/, "Live Read-Only").replace(/^live_ro$/, "Live Read-Only"))}</span></span>
          <span class="badge st-info">${_icon("shield-check", 12)} <span>AG-12 Authoritative</span></span>
        </div>
      </div>

      <!-- Four Distinct Evidence Assurance Pillars (Zero Collapsed Single Score) -->
      <section class="ea-pillars-grid" aria-label="Four Evidence Assurance Pillars">
        <article class="ea-pillar-card" data-pillar="integrity">
          <div class="ea-pillar-hdr"><span>1. Artifact Hash Integrity</span>${_icon("hash", 14)}</div>
          <div class="ea-pillar-val">${cr.all_passed ? "VALID" : "CHECK"} <span class="u-text-xs u-muted mono">${Number(ps.complete_records || 0)}/${Number(ps.records_inspected || 0)} complete</span></div>
          <div class="ea-pillar-meta">
            Ed25519 keys: <strong>${Number(cr.registered_key_count || 0)}</strong> · Hash/artifact gaps: <strong>${hashFails}</strong> · Private key leaked: <code>${_esc(String(Boolean(cr.private_key_exposed)))}</code>.
          </div>
        </article>

        <article class="ea-pillar-card" data-pillar="provenance">
          <div class="ea-pillar-hdr"><span>2. Provenance &amp; Attribution</span>${_icon("users", 14)}</div>
          <div class="ea-pillar-val">${Number(ps.records_inspected || 0)} <span class="u-text-xs u-muted">records</span></div>
          <div class="ea-pillar-meta">
            Attribution gaps: <strong>${attrGaps}</strong> · Historical RO scan: <strong>${hp.restricted_by_project_scope ? "Scoped RBAC" : `${Number(hp.project_databases || 0)} DBs / ${Number(hp.standalone_invalid_vrs || 0)} invalid VRs`}</strong>.
          </div>
        </article>

        <article class="ea-pillar-card" data-pillar="review">
          <div class="ea-pillar-hdr"><span>3. Independent Review State</span>${_icon("shield-check", 14)}</div>
          <div class="ea-pillar-val">${Number(cb.confirmed || 0)} <span class="u-text-xs u-muted">/ ${Number(canon.canonical_unique_total || 0)} canonical</span></div>
          <div class="ea-pillar-meta">
            <strong>${Number(cb.unverified || 0)}</strong> unverified · <strong>${Number(cb.inconclusive || 0)}</strong> inconclusive · <strong>${Number(cb.false_positive || 0)}</strong> FP · <strong>${Number(cb.interrupted_review || 0)}</strong> interrupted${canon.duplicates_suppressed ? ` (${canon.duplicates_suppressed} dupes suppressed)` : ""}.
          </div>
        </article>

        <article class="ea-pillar-card" data-pillar="consistency">
          <div class="ea-pillar-hdr"><span>4. Conclusion Support &amp; Consistency</span>${_icon("scale", 14)}</div>
          <div class="ea-pillar-val">${Number(ps.consistency_conflicts || 0)} <span class="u-text-xs u-muted">conflicts</span></div>
          <div class="ea-pillar-meta">
            Human queue: <strong>${Number(ps.human_review_queue_count || 0)}</strong> (5-tier separated) · Auto-resolved: <strong>0</strong> · Avg completeness: <strong>${Math.round((ps.average_required_completeness || 0) * 100)}%</strong>.
          </div>
        </article>
      </section>

      <div class="notice u-mb-3">
        <strong>Evidence Limitation Disclosure:</strong> Cryptographic signatures attest to artifact integrity only (<code>cryptographic_signature_proves_vulnerability = false</code>). Completeness ratios measure recorded metadata fields — never vulnerability confirmation. AG-12 remains the sole independent verification authority; findings are never auto-promoted.
      </div>

      <div class="grid-2 u-mb-3">
        <div class="card">
          <h2 class="card-title u-mb-2">Record Metadata Completeness (Horizontal Breakdown)</h2>
          <div id="ea-chart-completeness" style="height:175px;" role="img" aria-label="Evidence record completeness breakdown: ${Number(ps.complete_records || 0)} complete, ${Number(ps.valid_incomplete_records || 0)} valid incomplete, ${Number(ps.incomplete_or_unverifiable_records || 0)} incomplete or unverifiable"></div>
        </div>
        <div class="card">
          <h2 class="card-title u-mb-2">Historical Invalid Verification Categories (${hp.restricted_by_project_scope ? "Project-Scoped RBAC" : `${Number(hp.project_databases || 0)} DBs, RO`})</h2>
          <div id="ea-chart-historical" style="height:175px;" role="img" aria-label="Historical invalid verification categories bar chart"></div>
        </div>
      </div>

      <div class="card">
        <div class="ds-underline-tabs" role="tablist" aria-label="Evidence Assurance Views">
          ${[
            ["inventory", "Inventory"],
            ["lineage", "Lineage Graph"],
            ["traffic", "Traffic"],
            ["conflicts", "Conflicts"],
            ["human_queue", `Human Queue (${Number(ps.human_review_queue_count || 0)})`],
            ["consistency", "Consistency"],
            ["historical", "Historical Invalid"],
            ["advisory", "Advisory Review"],
            ["legacy_artifacts", "Raw Artifacts"],
          ].map(([id, lbl]) => `<button type="button" role="tab" id="ea-tab-${id}" aria-controls="ea-tab-panel" tabindex="${_activeTab === id ? 0 : -1}" aria-selected="${_activeTab === id}" class="ds-utab" data-ea-tab="${id}">${_esc(lbl)}</button>`).join("")}
        </div>
        <div id="ea-tab-panel" role="tabpanel" aria-labelledby="ea-tab-${_activeTab}"></div>
      </div>
    `;

    _renderCharts(ov);
    const panel = document.getElementById("ea-tab-panel");
    const safeRenderTab = async () => {
      try {
        await _renderTabBody(panel, effPid, ctx);
      } catch (err) {
        if (err && err.name === "AbortError") return;
        if (panel) {
          panel.innerHTML = `<div class="state-box" role="alert"><h4>Unable to Load Evidence Tab</h4><p>${_esc(err && err.message ? err.message : String(err))}</p><button type="button" class="btn btn-sm" id="ea-tab-retry">Retry</button></div>`;
          const rb = document.getElementById("ea-tab-retry");
          if (rb) rb.addEventListener("click", () => safeRenderTab());
        }
      }
    };
    container.querySelectorAll("[data-ea-tab]").forEach((btn) => {
      btn.addEventListener("click", () => {
        _activeTab = btn.getAttribute("data-ea-tab");
        container.querySelectorAll("[data-ea-tab]").forEach((b) => {
          const isAct = b.getAttribute("data-ea-tab") === _activeTab;
          b.setAttribute("aria-selected", String(isAct));
          b.setAttribute("tabindex", isAct ? "0" : "-1");
        });
        if (panel) panel.setAttribute("aria-labelledby", `ea-tab-${_activeTab}`);
        safeRenderTab();
      });
    });
    await safeRenderTab();
  }

  global.StrixEvidenceAssurance = {
    render,
    dispose: _disposeCharts,
  };
})(window);
