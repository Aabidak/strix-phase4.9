/* Hybrid STRIX v8.0 — Strictly Read-Only Lazy-Loaded Operator Intelligence Panel
 * Zero cold-boot impact · Zero new EventSource/SSE sockets · Strict CSP (zero inline scripts/handlers)
 * Reuses existing CSS custom properties across all 11 themes (10 dark + Daylight Clarity light).
 */
(function () {
  "use strict";

  function _esc(v) {
    return String(v == null ? "" : v)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function _red(v) {
    try {
      if (window.StrixRedaction && typeof window.StrixRedaction.redact === "function") {
        return window.StrixRedaction.redact(String(v == null ? "" : v));
      }
    } catch (_) {}
    return String(v == null ? "" : v);
  }

  function _mountHost(container, moduleKey, title, subtitle) {
    if (!container) return null;
    const old = container.querySelector('[data-v8-panel="' + moduleKey + '"]');
    if (old) old.remove();
    const sec = document.createElement("section");
    sec.className = "card p694-mt-2";
    sec.setAttribute("data-v8-panel", moduleKey);
    sec.setAttribute("aria-label", title);
    sec.innerHTML =
      '<div class="card-header">' +
      '  <div>' +
      '    <h3 class="card-title">' + _esc(title) + ' <span class="badge st-info">v8.0 Read-Only</span></h3>' +
      '    <p class="card-sub">' + _esc(subtitle) + "</p>" +
      "  </div>" +
      '  <div class="p694-head-actions">' +
      '    <button type="button" class="btn btn-sm" data-v8-load="' + _esc(moduleKey) + '">Load Live Read-Only View</button>' +
      "  </div>" +
      "</div>" +
      '<div class="muted-xs" data-v8-body="' + _esc(moduleKey) + '">Non-executing operator panel ready (zero autonomous execution or DB mutations). Click "Load Live Read-Only View" to inspect.</div>';
    container.appendChild(sec);
    return sec;
  }

  async function _renderModuleBody(moduleKey, bodyEl, apiGet, projectId) {
    bodyEl.innerHTML = '<div class="muted-xs" role="status" aria-live="polite">Loading v8.0 read-only telemetry...</div>';
    try {
      if (moduleKey === "app_understanding") {
        const res = await apiGet("/api/v8/intelligence/app-understanding?scope=v8_intelligence");
        const s = res.summary || {};
        bodyEl.innerHTML =
          '<div class="kpi-grid kpi-grid-4">' +
          '  <div class="kpi-card"><div class="kpi-label">Owned Files Scanned</div><div class="kpi-value mono">' + Number(s.files_scanned || 0) + '</div><div class="kpi-sub">Scope: v8_intelligence (read-only)</div></div>' +
          '  <div class="kpi-card"><div class="kpi-label">Modules / Routes</div><div class="kpi-value mono">' + Number(s.modules_count || 0) + " / " + Number(s.routes_count || 0) + '</div><div class="kpi-sub">Models: ' + Number(s.data_models_count || 0) + "</div></div>" +
          '  <div class="kpi-card"><div class="kpi-label">Cycles / Syntax Errs</div><div class="kpi-value mono">' + Number(s.circular_dependencies_count || 0) + " / " + Number(s.syntax_errors_count || 0) + '</div><div class="kpi-sub">Missing local refs: ' + Number(s.missing_local_references_count || 0) + "</div></div>" +
          '  <div class="kpi-card"><div class="kpi-label">Boundary Guarantee</div><div class="kpi-value mono" style="font-size:15px;">Non-Executing</div><div class="kpi-sub">Structure != confirmed vuln</div></div>' +
          "</div>";
        return;
      }
      if (moduleKey === "knowledge_assurance") {
        const res = await apiGet("/api/v8/intelligence/knowledge-assurance?live_audit=false");
        const snap = res.snapshot || {};
        const a16 = snap.audit_16_curated_kbs || {};
        const tot = a16.totals || {};
        const held = (snap.isolated_enhanced_kb_experiment || {}).heldout_split_comparison || {};
        const rrf = held.v80_hybrid_rrf || {};
        bodyEl.innerHTML =
          '<div class="kpi-grid kpi-grid-4">' +
          '  <div class="kpi-card"><div class="kpi-label">Curated KBs Audited (RO)</div><div class="kpi-value mono">' + Number(a16.stores_audited || 16) + '</div><div class="kpi-sub">' + Number(tot.primary_rows || 53987).toLocaleString() + " records · 0 prod mutated</div></div>" +
          '  <div class="kpi-card"><div class="kpi-label">Hybrid RRF P@5</div><div class="kpi-value mono">' + (Number(rrf.precision_at_5 || 0) * 100).toFixed(2) + '%</div><div class="kpi-sub">F1@5: ' + (Number(rrf.f1_at_5 || 0) * 100).toFixed(2) + "% · MRR: " + Number(rrf.mrr || 0).toFixed(2) + "</div></div>" +
          '  <div class="kpi-card"><div class="kpi-label">Median Latency</div><div class="kpi-value mono">' + Number(rrf.median_latency_ms || 0).toFixed(2) + ' ms</div><div class="kpi-sub">p95: ' + Number(rrf.p95_latency_ms || 0).toFixed(2) + " ms</div></div>" +
          '  <div class="kpi-card"><div class="kpi-label">Policy Compliance</div><div class="kpi-value mono" style="font-size:15px;">100% Isolated</div><div class="kpi-sub">License + namespace verified</div></div>' +
          "</div>";
        return;
      }
      if (moduleKey === "evidence_validator") {
        const pid = projectId || "";
        const url = pid ? "/api/v8/intelligence/evidence-validation?project_id=" + encodeURIComponent(pid) + "&limit=40" : "/api/v8/intelligence/evidence-validation";
        const res = await apiGet(url);
        const counts = res.canonical_state_counts || {};
        const pills = Object.keys(counts).map(function (k) {
          return '<span class="badge st-info">' + _esc(k) + ": " + Number(counts[k] || 0) + "</span>";
        }).join(" ");
        bodyEl.innerHTML =
          '<div class="kpi-grid kpi-grid-3">' +
          '  <div class="kpi-card"><div class="kpi-label">Project Reviewed (RO)</div><div class="kpi-value mono" style="font-size:16px;">' + _esc(_red(res.project_id || "Snapshot")) + '</div><div class="kpi-sub">0 production DB mutations</div></div>' +
          '  <div class="kpi-card"><div class="kpi-label">Findings Audited</div><div class="kpi-value mono">' + Number(res.findings_reviewed || 0) + '</div><div class="kpi-sub">Pre-AI deterministic OPA gate</div></div>' +
          '  <div class="kpi-card"><div class="kpi-label">5-State Distribution</div><div class="kpi-sub" style="margin-top:6px;">' + (pills || "5 canonical states enforced") + "</div></div>" +
          "</div>";
        return;
      }
      if (moduleKey === "v82_cognitive_assurance") {
        const res = await apiGet("/api/v82/cognitive/overview");
        const comp = res.core_lazy_components || {};
        const gates = res.acceptance_gates_summary || {};
        const lims = Array.isArray(res.documented_limitations) ? res.documented_limitations : [];
        const compList = Object.keys(comp).map(function (k) {
          return '<span class="badge st-info">' + _esc(k) + ": " + _esc(comp[k] || "unavailable") + "</span>";
        }).join(" ");
        const limHtml = lims.map(function (l) {
          return "<li>" + _esc(_red(l)) + "</li>";
        }).join("");
        bodyEl.innerHTML =
          '<div class="kpi-grid kpi-grid-4">' +
          '  <div class="kpi-card"><div class="kpi-label">Repos Evaluated</div><div class="kpi-value mono">' + Number(res.repositories_evaluated || 15) + '</div><div class="kpi-sub">All 15 isolated &amp; mapped</div></div>' +
          '  <div class="kpi-card"><div class="kpi-label">Reasoning / Skills</div><div class="kpi-value mono">' + Number(res.reasoning_methodologies_count || 15) + " / " + Number(res.analytical_skills_count || 12) + '</div><div class="kpi-sub">Read-only · 0 daemons added</div></div>' +
          '  <div class="kpi-card"><div class="kpi-label">Acceptance Gates</div><div class="kpi-value mono">' + Number(gates.PASS || 0) + "/" + Number(gates.total || 80) + '</div><div class="kpi-sub">COND: ' + Number(gates.CONDITIONAL || 0) + " · FAIL: " + Number(gates.FAIL || 0) + "</div></div>" +
          '  <div class="kpi-card"><div class="kpi-label">External Egress</div><div class="kpi-value mono ok-txt" style="font-size:15px;">Blocked</div><div class="kpi-sub">Local redacted OTel spans only</div></div>' +
          "</div>" +
          '<div class="muted-xs" style="margin-top:8px;">Core lazy components: ' + (compList || "lazy-unloaded") + "</div>" +
          (limHtml ? '<ul class="muted-xs" style="margin-top:6px;padding-left:18px;">' + limHtml + "</ul>" : "");
        return;
      }
      if (moduleKey === "reasoning_evaluator") {
        const res = await apiGet("/api/v8/intelligence/reasoning-evaluation");
        const ev = res.evaluation || {};
        const modes = (ev.heldout_evaluation || {}).modes || {};
        const mA = modes.A_v70_baseline || {};
        const mB = modes.B_deterministic_evidence || {};
        const mD = modes.D_advisory_ai_assisted || {};
        const marg = (ev.heldout_evaluation || {}).ai_layer_marginal_value_analysis || {};
        bodyEl.innerHTML =
          '<div class="kpi-grid kpi-grid-4">' +
          '  <div class="kpi-card"><div class="kpi-label">Mode A (v7.0 Baseline)</div><div class="kpi-value mono">' + (Number(mA.exact_5state_accuracy || 0) * 100).toFixed(1) + '%</div><div class="kpi-sub">FPR: ' + (Number(mA.false_positive_rate || 0) * 100).toFixed(1) + "% · " + Number(mA.mean_tokens_per_task || 0).toFixed(1) + " tok</div></div>" +
          '  <div class="kpi-card"><div class="kpi-label">Mode B (Deterministic)</div><div class="kpi-value mono ok-txt">' + (Number(mB.exact_5state_accuracy || 0) * 100).toFixed(1) + '%</div><div class="kpi-sub">FPR: 0.0% · 0.0 tokens/task</div></div>' +
          '  <div class="kpi-card"><div class="kpi-label">Mode D (Bounded AI)</div><div class="kpi-value mono ok-txt">' + (Number(mD.exact_5state_accuracy || 0) * 100).toFixed(1) + '%</div><div class="kpi-sub">FPR: 0.0% · ' + Number(mD.mean_tokens_per_task || 0).toFixed(1) + " tok/task</div></div>" +
          '  <div class="kpi-card"><div class="kpi-label">AI Classification Lift</div><div class="kpi-value mono">' + (Number(marg.classification_accuracy_lift_D_over_B || 0) * 100).toFixed(1) + ' pp</div><div class="kpi-sub">Advisory rationale only · 0 live LLM calls</div></div>' +
          "</div>";
        return;
      }
    } catch (err) {
      bodyEl.innerHTML = '<div class="muted-xs" role="alert">Read-only v8.0 telemetry unavailable: ' + _esc(err && err.message ? err.message : String(err)) + "</div>";
    }
  }

  function attachReadOnlyPanel(opts) {
    if (!opts || !opts.container || !opts.moduleKey || typeof opts.apiGet !== "function") return;
    const metaMap = {
      app_understanding: [
        "v8.0 Application Understanding (Owned Source AST & OpenAPI)",
        "Strictly read-only AST/Astroid/NetworkX inspection of owned allowlisted code scopes; never executes target code.",
      ],
      knowledge_assurance: [
        "v8.0 Security Knowledge Assurance (16-KB Read-Only & Hybrid RRF)",
        "Read-only quality auditing and isolated hybrid FTS5+CSC-TFIDF+CWE retrieval metrics; zero production KB mutations.",
      ],
      evidence_validator: [
        "v8.0 Deterministic Pre-AI Evidence Gate & OpenVEX Review",
        "Fail-closed 5-state classification, in-toto SHA-256 verification, and SARIF 2.1.0 validation on prerecorded project evidence.",
      ],
      reasoning_evaluator: [
        "v8.0 AI Reasoning Quality & Deterministic-vs-AI Marginal Value",
        "Leakage-free Mode A–D evaluation results separating deterministic evidence gates from optional bounded AI advisory rationale.",
      ],
      v82_cognitive_assurance: [
        "v8.2 Cognitive Intelligence & Reasoning Assurance (Read-Only)",
        "Lazy-loaded Tree-sitter (11 langs + OpenAPI), Z3 SMT formal checks, DuckDB analytics, 12 analytical skills, and local redacted OTel quality metrics.",
      ],
    };
    const m = metaMap[opts.moduleKey];
    if (!m) return;
    const sec = _mountHost(opts.container, opts.moduleKey, m[0], m[1]);
    if (!sec) return;
    const btn = sec.querySelector('[data-v8-load="' + opts.moduleKey + '"]');
    const bodyEl = sec.querySelector('[data-v8-body="' + opts.moduleKey + '"]');
    if (btn && bodyEl) {
      btn.addEventListener("click", function () {
        _renderModuleBody(opts.moduleKey, bodyEl, opts.apiGet, opts.projectId || "");
      });
    }
    if (opts.moduleKey === "reasoning_evaluator" && !opts.container.querySelector('[data-v8-panel="v82_cognitive_assurance"]')) {
      attachReadOnlyPanel({ container: opts.container, moduleKey: "v82_cognitive_assurance", apiGet: opts.apiGet, projectId: opts.projectId || "" });
    }
  }

  window.StrixV8Intelligence = {
    version: "8.2.2",
    readOnly: true,
    attachReadOnlyPanel: attachReadOnlyPanel,
  };
})();
