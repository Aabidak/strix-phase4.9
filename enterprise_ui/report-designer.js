/* ============================================================================
   HYBRID STRIX v8.2.2 — PREMIUM REPORT DESIGNER, LIVE PREVIEW & EXPORT STUDIO
   - 10 genuinely distinct visual templates with lazy inline SVG cover thumbnails
   - Immutable point-in-time snapshot + Active Assessment INTERIM/DRAFT badge + Refresh
   - Multi-finding selection (paginated for 1,000+ findings) + Severity & AG-12 filters
   - Custom palette + HEX inputs, typography, alignment, A4/A3/Letter, portrait/landscape,
     margins/spacing, safe PNG/JPEG/WebP logo upload, branding, section toggles, presets
   - Authentic preview via local PDF.js v5.4.624 (paginated, incremental thumbnails, zoom,
     Fit to Page, Fit to Width, Fullscreen), sandboxed HTML iframe, & parsed OOXML DOCX preview
   - Direct authenticated browser downloads: PDF (exact SHA-256 parity with preview),
     DOCX, HTML, JSON, SARIF 2.1.0, Evidence Pack ZIP, Ed25519 Signed Manifest, Bundle ZIP
   - Strict CSP compliance: zero inline event handlers, zero external CDNs, full redaction
   ============================================================================ */
(function () {
  "use strict";

  const CLIENT_SESSION_ID = "dsgn-" + Math.random().toString(36).slice(2, 10) + "-" + Date.now().toString(36);
  const SEV_ALL = ["critical", "high", "medium", "low", "info"];
  const VER_ALL = ["confirmed", "unverified", "inconclusive", "false_positive", "interrupted_review"];

  const EXPORT_BUTTONS = [
    { fmt: "pdf", label: "PDF", primary: true, title: "Download exact preview-matched PDF" },
    { fmt: "docx", label: "DOCX", primary: false, title: "Download styled OOXML Word document" },
    { fmt: "html", label: "HTML", primary: false, title: "Download self-contained styled HTML" },
    { fmt: "md", label: "Markdown", primary: false, title: "Download fence-safe redacted Markdown" },
    { fmt: "json", label: "JSON", primary: false, title: "Download style-independent canonical JSON" },
    { fmt: "sarif", label: "SARIF 2.1.0", primary: false, title: "Download style-independent OASIS SARIF 2.1.0" },
    { fmt: "evidence_zip", label: "Evidence ZIP", primary: false, title: "Download project-scoped redacted Evidence Pack ZIP" },
    { fmt: "manifest", label: "Signed Manifest", primary: false, title: "Download Ed25519 cryptographically signed manifest" },
    { fmt: "bundle_zip", label: "All Formats ZIP", primary: false, title: "Download Multi-Format Bundle ZIP (all 8 formats)" },
  ];

  let _pdfjsPromise = null;
  let _activePdfLoadingTask = null;
  let _activePdfDoc = null;
  let _activeRenderTask = null;
  let _activePreviewAbort = null;
  let _activeAssetAbort = null;
  let _stageResizeObs = null;
  let _fsEscHandler = null;
  let _debounceTimer = null;
  let _previewGen = 0;
  let _thumbUrls = [];
  let _styleInjected = false;

  function _injectStyles() {
    const oldEl = document.getElementById("strix-report-designer-css");
    if (oldEl) oldEl.remove();
    const style = document.createElement("style");
    style.id = "strix-report-designer-css";
    style.textContent = `
      .rd-studio, .rd-studio *, .rd-lifecycle-banner, .rd-lifecycle-banner * { box-sizing: border-box; }
      .rd-studio { display: grid; grid-template-columns: minmax(280px, 340px) minmax(0, 1fr); gap: 12px; align-items: start; width: 100%; max-width: 100%; min-width: 0; }
      .rd-controls { display: flex; flex-direction: column; gap: 10px; max-height: calc(100vh - 170px); overflow-y: auto; padding-right: 4px; min-width: 0; max-width: 100%; }
      .rd-preview-col { display: flex; flex-direction: column; gap: 10px; min-width: 0; max-width: 100%; position: sticky; top: 8px; }
      .rd-section { background: var(--surface-primary, #121722); border: 1px solid var(--border-default); border-radius: 10px; padding: 10px 12px; min-width: 0; max-width: 100%; }
      .rd-section > summary { cursor: pointer; font-weight: 700; font-size: 12px; letter-spacing: 0.03em; text-transform: uppercase; color: var(--text-primary); list-style: none; display: flex; align-items: center; justify-content: space-between; gap: 6px; }
      .rd-section > summary::-webkit-details-marker { display: none; }
      .rd-sec-body { margin-top: 9px; display: flex; flex-direction: column; gap: 9px; min-width: 0; }
      .rd-tpl-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 7px; }
      .rd-tpl-card { border: 1.5px solid var(--border-default); border-radius: 8px; background: var(--surface-input); padding: 6px; text-align: left; cursor: pointer; display: flex; flex-direction: column; gap: 4px; transition: border-color .15s, box-shadow .15s; min-width: 0; }
      .rd-tpl-card:hover { border-color: var(--accent-primary, #38bdf8); }
      .rd-tpl-card.active { border-color: var(--accent-primary, #38bdf8); box-shadow: 0 0 0 2px rgba(56,189,248,0.22); }
      .rd-tpl-thumb { width: 100%; aspect-ratio: 112 / 150; border-radius: 4px; overflow: hidden; border: 1px solid var(--border-default); background: #0f172a; display: flex; align-items: center; justify-content: center; }
      .rd-tpl-thumb svg { width: 100%; height: 100%; display: block; }
      .rd-tpl-name { font-size: 11px; font-weight: 700; color: var(--text-primary); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
      .rd-tpl-tag { font-size: 9.5px; color: var(--text-muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
      .rd-grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 7px; min-width: 0; }
      .rd-grid-3 { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 7px; min-width: 0; }
      .rd-field { display: flex; flex-direction: column; gap: 3px; min-width: 0; }
      .rd-field label { font-size: 10.5px; font-weight: 600; color: var(--text-secondary); }
      .rd-field .form-input, .rd-field select, .rd-field input[type="text"], .rd-field input[type="file"] { width: 100%; max-width: 100%; min-width: 0; }
      .rd-color-row { display: flex; align-items: center; gap: 5px; min-width: 0; }
      .rd-color-row input[type="color"] { width: 28px; height: 28px; border: 1px solid var(--border-default); border-radius: 5px; padding: 1px; background: transparent; cursor: pointer; flex: 0 0 28px; }
      .rd-color-row input[type="text"] { flex: 1; min-width: 0; font-family: monospace; font-size: 11px; }
      .rd-checks { display: flex; flex-wrap: wrap; gap: 6px 10px; }
      .rd-checks label { display: inline-flex; align-items: center; gap: 4px; font-size: 11px; color: var(--text-secondary); cursor: pointer; }
      .rd-findings-list { max-height: 220px; overflow-y: auto; border: 1px solid var(--border-default); border-radius: 7px; background: var(--surface-input); padding: 4px; display: flex; flex-direction: column; gap: 3px; min-width: 0; }
      .rd-fnd-row { display: flex; align-items: center; gap: 6px; padding: 4px 6px; border-radius: 5px; font-size: 11px; cursor: pointer; min-width: 0; }
      .rd-fnd-row:hover { background: var(--surface-hover, rgba(148,163,184,0.1)); }
      .rd-fnd-title { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: var(--text-primary); }
      .rd-lifecycle-banner { border-radius: 9px; padding: 8px 12px; border: 1px solid var(--border-default); background: var(--surface-primary, #121722); display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; width: 100%; max-width: 100%; min-width: 0; }
      .rd-lifecycle-banner.interim { border-color: #d97706; background: rgba(217,119,6,0.1); }
      .rd-preview-shell { background: var(--surface-primary, #121722); border: 1px solid var(--border-default); border-radius: 10px; overflow: hidden; display: flex; flex-direction: column; width: 100%; max-width: 100%; min-width: 0; }
      .rd-preview-shell.fullscreen { position: fixed; inset: 0; width: 100vw; height: 100vh; border-radius: 0; z-index: 9999; background: var(--surface-primary, #121722); box-shadow: 0 24px 64px rgba(0,0,0,0.75); }
      .rd-preview-toolbar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 6px; padding: 8px 10px; border-bottom: 1px solid var(--border-default); background: var(--surface-input, #0b0f17); max-width: 100%; min-width: 0; }
      .rd-preview-body { display: grid; grid-template-columns: 96px minmax(0, 1fr); min-height: 520px; max-height: calc(100vh - 265px); background: #1e293b; min-width: 0; max-width: 100%; }
      .rd-preview-body.no-rail { grid-template-columns: minmax(0, 1fr); }
      .rd-preview-shell.fullscreen .rd-preview-body { min-height: 0; max-height: none; flex: 1 1 auto; }
      .rd-thumb-rail { background: #0f172a; border-right: 1px solid rgba(148,163,184,0.2); overflow-y: auto; overflow-x: hidden; padding: 6px; display: flex; flex-direction: column; gap: 6px; min-width: 0; }
      .rd-thumb-item { border: 2px solid transparent; border-radius: 5px; padding: 3px; background: #1e293b; cursor: pointer; display: flex; flex-direction: column; align-items: center; gap: 2px; color: #cbd5e1; font-size: 9.5px; }
      .rd-thumb-item.active { border-color: #38bdf8; }
      .rd-thumb-item img { width: 100%; height: auto; display: block; border-radius: 3px; background: #fff; }
      .rd-canvas-stage { overflow-x: auto; overflow-y: auto; display: flex; flex-direction: column; align-items: center; padding: 12px; gap: 10px; min-width: 0; max-width: 100%; overflow-wrap: anywhere; }
      .rd-canvas-stage > * { max-width: 100%; overflow-wrap: anywhere; }
      .rd-canvas-stage canvas { box-shadow: 0 8px 28px rgba(0,0,0,0.45); background: #fff; max-width: 100%; height: auto; }
      .rd-canvas-stage.zoomed-custom canvas { max-width: none; }
      .rd-html-frame { width: 100%; max-width: 100%; height: 600px; border: 0; background: #fff; }
      .rd-docx-stage { width: 100%; max-width: 100%; max-height: 600px; overflow-y: auto; padding: 14px; background: var(--surface-primary, #121722); color: var(--text-primary); }
      .rd-docx-page { max-width: 780px; width: 100%; margin: 0 auto; background: #ffffff; color: #0f172a; padding: 24px 28px; border-radius: 6px; box-shadow: 0 6px 24px rgba(0,0,0,0.22); overflow-wrap: anywhere; }
      .rd-docx-page h1, .rd-docx-page h2, .rd-docx-page h3 { margin: 10px 0 5px; }
      .rd-docx-page p { margin: 4px 0 7px; font-size: 12.5px; line-height: 1.5; }
      .rd-docx-page table { width: 100%; table-layout: fixed; border-collapse: collapse; margin: 10px 0; font-size: 11px; }
      .rd-docx-page th, .rd-docx-page td { border: 1px solid #cbd5e1; padding: 4px 6px; word-break: break-word; overflow-wrap: anywhere; }
      .rd-docx-page tr:first-child td { background: #f1f5f9; font-weight: 700; }
      .rd-docx-codebox { background: #f1f5f9; border: 1px solid #94a3b8; border-radius: 5px; padding: 9px 11px; margin: 8px 0; font-family: "DejaVu Sans Mono", monospace; font-size: 10.5px; line-height: 1.45; white-space: pre-wrap; overflow-wrap: anywhere; color: #0f172a; }
      .rd-export-strip { display: flex; flex-wrap: wrap; align-items: center; gap: 5px; padding: 8px 10px; border-top: 1px solid var(--border-default); background: var(--surface-primary, #121722); max-width: 100%; }
      .rd-parity-bar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 6px; padding: 6px 10px; font-size: 10.5px; color: var(--text-muted); border-top: 1px solid var(--border-default); background: var(--surface-input, #0b0f17); overflow-wrap: anywhere; }
      @media (max-width: 1440px) {
        .rd-studio { grid-template-columns: minmax(260px, 300px) minmax(0, 1fr); gap: 10px; }
        .rd-preview-body { grid-template-columns: 82px minmax(0, 1fr); }
      }
      @media (max-width: 1180px) {
        .rd-studio { grid-template-columns: minmax(0, 1fr); }
        .rd-controls { max-height: none; overflow-y: visible; padding-right: 0; }
        .rd-preview-col { position: static; }
        .rd-preview-body { grid-template-columns: minmax(0, 1fr); max-height: none; }
        .rd-thumb-rail { flex-direction: row; overflow-x: auto; overflow-y: hidden; border-right: 0; border-bottom: 1px solid rgba(148,163,184,0.2); }
        .rd-thumb-item { flex: 0 0 68px; }
      }
      @media (max-width: 640px) {
        .rd-tpl-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
        .rd-grid-2, .rd-grid-3 { grid-template-columns: minmax(0, 1fr); }
        .rd-docx-page { padding: 14px 16px; }
        .rd-preview-toolbar .btn { font-size: 11px; padding: 4px 7px; }
      }
    `;
    document.head.appendChild(style);
    _styleInjected = true;
  }

  function _authHeaders(extra) {
    return (window.StrixAuth && typeof window.StrixAuth.buildHeaders === "function")
      ? window.StrixAuth.buildHeaders(extra || {}, false)
      : Object.assign({}, extra || {});
  }

  function _red(v) {
    return (window.StrixRedaction && typeof window.StrixRedaction.redact === "function")
      ? window.StrixRedaction.redact(v)
      : String(v == null ? "" : v);
  }

  function _fmtBytes(b) {
    const n = Number(b || 0);
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
  }

  async function _loadPdfJs() {
    if (window._strixPdfJs) return window._strixPdfJs;
    if (!_pdfjsPromise) {
      _pdfjsPromise = import("/api/docs/vendor/pdfjs/pdf.min.mjs").then((mod) => {
        const lib = mod.default || mod;
        if (lib.GlobalWorkerOptions) {
          lib.GlobalWorkerOptions.workerSrc = "/api/docs/vendor/pdfjs/pdf.worker.min.mjs";
        }
        window._strixPdfJs = lib;
        return lib;
      });
    }
    return _pdfjsPromise;
  }

  function _clearThumbs() {
    _thumbUrls.forEach((u) => { try { URL.revokeObjectURL(u); } catch (_) {} });
    _thumbUrls = [];
  }

  function _disposePdf() {
    if (_activeRenderTask) { try { _activeRenderTask.cancel(); } catch (_) {} _activeRenderTask = null; }
    if (_activePdfLoadingTask) { try { _activePdfLoadingTask.destroy(); } catch (_) {} _activePdfLoadingTask = null; }
    if (_activePdfDoc) { try { _activePdfDoc.destroy(); } catch (_) {} _activePdfDoc = null; }
    _clearThumbs();
  }

  function disposeDesigner() {
    if (_debounceTimer) { clearTimeout(_debounceTimer); _debounceTimer = null; }
    if (_activePreviewAbort) { try { _activePreviewAbort.abort(); } catch (_) {} _activePreviewAbort = null; }
    if (_activeAssetAbort) { try { _activeAssetAbort.abort(); } catch (_) {} _activeAssetAbort = null; }
    if (_stageResizeObs) { try { _stageResizeObs.disconnect(); } catch (_) {} _stageResizeObs = null; }
    if (_fsEscHandler) {
      document.removeEventListener("keydown", _fsEscHandler);
      _fsEscHandler = null;
    }
    _disposePdf();
  }

  function _defaultConfig() {
    return {
      template_id: "enterprise_executive",
      profile_id: "complete_technical",
      primary_color: "",
      secondary_color: "",
      accent_color: "",
      background_color: "",
      text_color: "",
      font_family: "template_default",
      font_size_pt: 10.0,
      heading_align: "left",
      paragraph_align: "left",
      table_align: "left",
      paper_size: "A4",
      orientation: "portrait",
      margin_mm: 18.0,
      line_spacing: 1.45,
      organization_name: "STRIX Hybrid CTF Security Assurance",
      client_name: "",
      report_title_override: "",
      report_subtitle_override: "",
      header_text: "",
      footer_text: "",
      confidentiality_label: "",
      logo_id: "",
      logo_placement: "cover_and_header",
      chart_style: "horizontal_bar",
      show_cover_page: true,
      show_toc: true,
      show_header: true,
      show_footer: true,
      show_page_numbers: true,
      show_charts: true,
      show_poc_section: true,
      show_evidence_appendix: true,
      show_remediation_section: true,
      severity_filter: [...SEV_ALL],
      verification_filter: [...VER_ALL],
      selected_finding_ids: null,
      max_detailed_findings: 250,
    };
  }

  async function renderReportDesigner(host, ctx) {
    disposeDesigner();
    _injectStyles();

    const { state, apiGet, apiPost, esc, toast, projectId } = ctx;
    const pid = String(projectId || (state && state.projectId) || "").trim();

    if (!pid) {
      host.innerHTML = `<div class="card"><div class="state-box"><h4>No Project Selected</h4><p>Select a scanned project in the top bar to launch the Report Designer &amp; Export Studio.</p></div></div>`;
      return;
    }

    host.innerHTML = `<div class="card"><p class="u-muted">Loading Report Designer templates, presets, and immutable project snapshot for <code>${esc(_red(pid))}</code>...</p></div>`;

    const [tplRes, snapRes, presetsRes] = await Promise.all([
      apiGet("/api/docs/designer/templates?thumbnails=1").catch((e) => ({ templates: [], profiles: [], error: e.message })),
      apiGet(`/api/docs/designer/project/${encodeURIComponent(pid)}/findings`, { force: true }).catch((e) => ({ error: e.message })),
      apiGet("/api/docs/designer/presets", { force: true }).catch(() => ({ presets: [] })),
    ]);

    if (snapRes.error) {
      host.innerHTML = `<div class="card"><div class="state-box"><h4>Unable to Load Project Snapshot</h4><p>${esc(snapRes.error)}</p></div></div>`;
      return;
    }

    const templates = tplRes.templates || [];
    const profiles = tplRes.profiles || [];
    const tplById = Object.fromEntries(templates.map((t) => [t.id, t]));
    let presets = presetsRes.presets || [];
    let snapshotData = snapRes;

    const cfg = _defaultConfig();
    if (state && state.designerPreselectedTemplate && tplById[state.designerPreselectedTemplate]) {
      cfg.template_id = state.designerPreselectedTemplate;
      state.designerPreselectedTemplate = null;
    }
    if (state && Array.isArray(state.designerPreselectedFindings) && state.designerPreselectedFindings.length > 0) {
      const avail = new Set((snapshotData.findings || []).map((f) => f.finding_id));
      const validIds = state.designerPreselectedFindings.filter((id) => avail.has(id));
      if (validIds.length > 0) {
        cfg.selected_finding_ids = validIds;
      }
      state.designerPreselectedFindings = null;
    }

    const ui = {
      previewMode: "pdf", // pdf | html | docx
      previewMeta: null,
      pdfPage: 1,
      pdfZoom: 1.0,
      fitMode: "width", // width | page | custom
      fullscreen: false,
      fndSearch: "",
      fndPage: 1,
      fndPageSize: 50,
      logoDataUri: "",
      isGenerating: false,
      previewReady: false,
      lockCustomPalette: false,
      lastError: "",
      selectedPresetId: "",
      docxCache: null,
      htmlCache: null,
    };

    function _getActiveTemplate() {
      return tplById[cfg.template_id] || templates[0] || { id: "enterprise_executive", name: "Enterprise Executive", palette: { primary: "#0F2942", accent: "#1D63DC", bg: "#FFFFFF", surface: "#F4F7FB", text: "#0F172A" } };
    }

    function _filteredFindings() {
      const q = ui.fndSearch.trim().toLowerCase();
      const sevSet = new Set(cfg.severity_filter);
      const verSet = new Set(cfg.verification_filter);
      return (snapshotData.findings || []).filter((f) => {
        if (!sevSet.has(String(f.severity || "").toLowerCase())) return false;
        if (!verSet.has(String(f.verification_bucket || "").toLowerCase())) return false;
        if (q) {
          const hay = `${f.finding_id} ${f.title} ${f.cwe} ${f.affected_component}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });
    }

    function _selectedCount() {
      const all = snapshotData.findings || [];
      const sevSet = new Set(cfg.severity_filter);
      const verSet = new Set(cfg.verification_filter);
      const idSet = cfg.selected_finding_ids ? new Set(cfg.selected_finding_ids) : null;
      return all.filter((f) => {
        if (idSet && !idSet.has(f.finding_id)) return false;
        if (!sevSet.has(String(f.severity || "").toLowerCase())) return false;
        if (!verSet.has(String(f.verification_bucket || "").toLowerCase())) return false;
        return true;
      }).length;
    }

    function _renderShell() {
      const lc = snapshotData.lifecycle || {};
      const isInterim = Boolean(lc.is_active_assessment || String(lc.short_badge || "").includes("INTERIM"));
      const curTpl = _getActiveTemplate();
      const pal = curTpl.palette || {};

      host.innerHTML = `
        <div class="rd-lifecycle-banner ${isInterim ? "interim" : ""}" id="rd-lifecycle-banner">
          <div>
            <span class="badge ${isInterim ? "st-pending" : "st-verified"}" id="rd-lc-badge">${esc(lc.short_badge || "FINALIZED")}</span>
            <strong style="margin-left:6px;">${esc(lc.document_lifecycle_label || "FINALIZED ASSESSMENT REPORT")}</strong>
            <span class="u-text-xs u-muted" style="margin-left:8px;">
              Snapshot <code id="rd-snap-id">${esc(snapshotData.snapshot_id)}</code> ·
              Captured <code id="rd-snap-ts">${esc(snapshotData.captured_at_utc)}</code> ·
              Assessment: <code>${esc(lc.assessment_status || "completed")}</code> ·
              Verification Completeness: <strong>${esc(lc.verification_completeness_pct ?? 0)}%</strong>
            </span>
          </div>
          <div class="u-flex u-items-center u-gap-2">
            <button type="button" class="btn btn-sm" id="rd-btn-refresh-snap" title="Capture a new immutable point-in-time snapshot of recorded findings">Refresh Snapshot</button>
            <button type="button" class="btn btn-sm" id="rd-btn-publish" title="Publish approved preview as a signed versioned report in Documentation Studio Library">Publish Version</button>
          </div>
        </div>

        <div class="rd-studio" style="margin-top:12px;">
          <!-- LEFT CONTROLS COLUMN -->
          <div class="rd-controls" id="rd-controls">

            <!-- 1. Templates & Profile -->
            <details class="rd-section" open>
              <summary><span>1. Templates (10) &amp; Report Profile</span><span class="u-text-xs u-muted" id="rd-cur-tpl-lbl">${esc(curTpl.name)}</span></summary>
              <div class="rd-sec-body">
                <div class="rd-field">
                  <label for="rd-profile-sel">Report Profile</label>
                  <select id="rd-profile-sel" class="form-input">
                    ${profiles.map((p) => `<option value="${esc(p.id)}" ${p.id === cfg.profile_id ? "selected" : ""}>${esc(p.title)}</option>`).join("")}
                  </select>
                </div>
                <div class="u-flex-wrap u-gap-1" id="rd-tpl-canvas-filter" role="group" aria-label="Filter templates by canvas tone">
                  <button type="button" class="btn btn-sm btn-primary" data-rd-canvas="all">All (${templates.length})</button>
                  <button type="button" class="btn btn-sm" data-rd-canvas="light">Light (${templates.filter((t) => !t.is_dark).length})</button>
                  <button type="button" class="btn btn-sm" data-rd-canvas="dark">Dark (${templates.filter((t) => t.is_dark).length})</button>
                </div>
                <div class="rd-tpl-grid" id="rd-tpl-grid" role="listbox" aria-label="10 Report Templates">
                  ${templates.map((t) => `
                    <button type="button" role="option" aria-selected="${t.id === cfg.template_id}" class="rd-tpl-card ${t.id === cfg.template_id ? "active" : ""}" data-rd-tpl="${esc(t.id)}" data-rd-is-dark="${t.is_dark ? "1" : "0"}">
                      <div class="rd-tpl-thumb">${t.thumbnail_svg || ""}</div>
                      <div class="rd-tpl-name">${esc(t.number)} · ${esc(t.name)}</div>
                      <div class="rd-tpl-tag">${t.is_dark ? "Dark Canvas" : "Light Canvas"} · ${esc(t.cover_layout)}</div>
                    </button>
                  `).join("")}
                </div>
              </div>
            </details>

            <!-- 2. Finding Selection & Filters -->
            <details class="rd-section" open>
              <summary><span>2. Findings Selection &amp; Filters</span><span class="badge st-info mono" id="rd-fnd-count-badge">${_selectedCount()} / ${(snapshotData.findings || []).length}</span></summary>
              <div class="rd-sec-body">
                <div>
                  <div class="u-text-xs u-muted" style="margin-bottom:4px;font-weight:600;">Severity Filter</div>
                  <div class="rd-checks" id="rd-sev-filters">
                    ${SEV_ALL.map((s) => `<label><input type="checkbox" data-rd-sev="${s}" ${cfg.severity_filter.includes(s) ? "checked" : ""} /> ${s.toUpperCase()}</label>`).join("")}
                  </div>
                </div>
                <div>
                  <div class="u-text-xs u-muted" style="margin-bottom:4px;font-weight:600;">AG-12 Verification Filter</div>
                  <div class="rd-checks" id="rd-ver-filters">
                    ${VER_ALL.map((v) => `<label><input type="checkbox" data-rd-ver="${v}" ${cfg.verification_filter.includes(v) ? "checked" : ""} /> ${v.replace(/_/g, " ")}</label>`).join("")}
                  </div>
                </div>
                <div class="u-flex u-gap-1">
                  <input type="text" id="rd-fnd-search" class="form-input" style="flex:1;" placeholder="Search finding ID, title, CWE..." value="${esc(ui.fndSearch)}" />
                </div>
                <div class="rd-field">
                  <label for="rd-max-detailed">Detailed Dossier Cards Depth (Master Register always includes all selected)</label>
                  <select id="rd-max-detailed" class="form-input">
                    <option value="35" ${Number(cfg.max_detailed_findings) === 35 ? "selected" : ""}>Top 35 (Fast Preview)</option>
                    <option value="75" ${Number(cfg.max_detailed_findings) === 75 ? "selected" : ""}>Top 75</option>
                    <option value="150" ${Number(cfg.max_detailed_findings) === 150 ? "selected" : ""}>Top 150</option>
                    <option value="250" ${Number(cfg.max_detailed_findings) === 250 ? "selected" : ""}>Top 250 (Default)</option>
                    <option value="500" ${Number(cfg.max_detailed_findings) === 500 ? "selected" : ""}>Top 500</option>
                    <option value="1000" ${Number(cfg.max_detailed_findings) >= 1000 ? "selected" : ""}>All Findings (up to 1000)</option>
                  </select>
                </div>
                <div class="u-flex-wrap u-gap-1">
                  <button type="button" class="btn btn-sm" id="rd-fnd-sel-all">Select All</button>
                  <button type="button" class="btn btn-sm" id="rd-fnd-sel-none">Clear</button>
                  <button type="button" class="btn btn-sm" id="rd-fnd-sel-conf">Confirmed Only</button>
                  <button type="button" class="btn btn-sm" id="rd-fnd-sel-poc" title="Select only findings with recorded PoC / reproduction steps">With PoC Only (${(snapshotData.findings || []).filter((f) => f.has_poc).length})</button>
                </div>
                <div class="rd-findings-list" id="rd-findings-list"></div>
                <div class="u-flex u-items-center u-justify-between u-text-xs u-muted" id="rd-fnd-pager"></div>
              </div>
            </details>

            <!-- 3. Custom Colours & Typography -->
            <details class="rd-section">
              <summary><span>3. Colours, Typography &amp; Alignment</span><span class="u-text-xs u-muted">HEX + Fonts</span></summary>
              <div class="rd-sec-body">
                <div class="rd-grid-2">
                  <div class="rd-field">
                    <label>Primary HEX</label>
                    <div class="rd-color-row">
                      <input type="color" id="rd-col-primary-pick" value="${esc(cfg.primary_color || pal.primary || "#0F2942")}" />
                      <input type="text" id="rd-col-primary-hex" class="form-input" placeholder="${esc(pal.primary || "#0F2942")}" value="${esc(cfg.primary_color)}" />
                    </div>
                  </div>
                  <div class="rd-field">
                    <label>Secondary / Surface HEX</label>
                    <div class="rd-color-row">
                      <input type="color" id="rd-col-secondary-pick" value="${esc(cfg.secondary_color || pal.surface || "#F3F6FB")}" />
                      <input type="text" id="rd-col-secondary-hex" class="form-input" placeholder="${esc(pal.surface || "#F3F6FB")}" value="${esc(cfg.secondary_color)}" />
                    </div>
                  </div>
                  <div class="rd-field">
                    <label>Accent HEX</label>
                    <div class="rd-color-row">
                      <input type="color" id="rd-col-accent-pick" value="${esc(cfg.accent_color || pal.accent || "#1D63DC")}" />
                      <input type="text" id="rd-col-accent-hex" class="form-input" placeholder="${esc(pal.accent || "#1D63DC")}" value="${esc(cfg.accent_color)}" />
                    </div>
                  </div>
                  <div class="rd-field">
                    <label>Background HEX</label>
                    <div class="rd-color-row">
                      <input type="color" id="rd-col-bg-pick" value="${esc(cfg.background_color || pal.bg || "#FFFFFF")}" />
                      <input type="text" id="rd-col-bg-hex" class="form-input" placeholder="${esc(pal.bg || "#FFFFFF")}" value="${esc(cfg.background_color)}" />
                    </div>
                  </div>
                  <div class="rd-field">
                    <label>Text HEX</label>
                    <div class="rd-color-row">
                      <input type="color" id="rd-col-text-pick" value="${esc(cfg.text_color || pal.text || "#0F172A")}" />
                      <input type="text" id="rd-col-text-hex" class="form-input" placeholder="${esc(pal.text || "#0F172A")}" value="${esc(cfg.text_color)}" />
                    </div>
                  </div>
                </div>
                <div class="u-flex-wrap u-items-center u-justify-between u-gap-2">
                  <label class="u-flex u-items-center u-gap-1 u-text-xs" style="cursor:pointer;">
                    <input type="checkbox" id="rd-lock-palette" ${ui.lockCustomPalette ? "checked" : ""} />
                    <span>Lock custom palette across templates</span>
                  </label>
                  <button type="button" class="btn btn-sm" id="rd-btn-reset-colors">Reset Template Palette</button>
                </div>

                <div class="rd-grid-2">
                  <div class="rd-field">
                    <label for="rd-font-family">Font Family</label>
                    <select id="rd-font-family" class="form-input">
                      <option value="template_default" ${cfg.font_family === "template_default" ? "selected" : ""}>Template Default</option>
                      <option value="sans" ${cfg.font_family === "sans" ? "selected" : ""}>Inter / Clean Sans</option>
                      <option value="serif" ${cfg.font_family === "serif" ? "selected" : ""}>Georgia / Editorial Serif</option>
                      <option value="mono" ${cfg.font_family === "mono" ? "selected" : ""}>IBM Plex / Technical Mono</option>
                      <option value="humanist" ${cfg.font_family === "humanist" ? "selected" : ""}>Liberation / Humanist Sans</option>
                    </select>
                  </div>
                  <div class="rd-field">
                    <label for="rd-font-size">Base Size (<span id="rd-font-size-val">${cfg.font_size_pt}</span>pt)</label>
                    <input type="range" id="rd-font-size" min="8.0" max="14.0" step="0.5" value="${cfg.font_size_pt}" />
                  </div>
                  <div class="rd-field">
                    <label for="rd-h-align">Heading Alignment</label>
                    <select id="rd-h-align" class="form-input">
                      <option value="left" ${cfg.heading_align === "left" ? "selected" : ""}>Left</option>
                      <option value="center" ${cfg.heading_align === "center" ? "selected" : ""}>Center</option>
                      <option value="right" ${cfg.heading_align === "right" ? "selected" : ""}>Right</option>
                    </select>
                  </div>
                  <div class="rd-field">
                    <label for="rd-p-align">Paragraph Alignment</label>
                    <select id="rd-p-align" class="form-input">
                      <option value="left" ${cfg.paragraph_align === "left" ? "selected" : ""}>Left</option>
                      <option value="justify" ${cfg.paragraph_align === "justify" ? "selected" : ""}>Justify</option>
                      <option value="center" ${cfg.paragraph_align === "center" ? "selected" : ""}>Center</option>
                      <option value="right" ${cfg.paragraph_align === "right" ? "selected" : ""}>Right</option>
                    </select>
                  </div>
                  <div class="rd-field">
                    <label for="rd-tbl-align">Table Cell Alignment</label>
                    <select id="rd-tbl-align" class="form-input">
                      <option value="left" ${cfg.table_align === "left" ? "selected" : ""}>Left</option>
                      <option value="center" ${cfg.table_align === "center" ? "selected" : ""}>Center</option>
                      <option value="right" ${cfg.table_align === "right" ? "selected" : ""}>Right</option>
                    </select>
                  </div>
                  <div class="rd-field">
                    <label for="rd-chart-style">Chart Style</label>
                    <select id="rd-chart-style" class="form-input">
                      <option value="horizontal_bar" ${cfg.chart_style === "horizontal_bar" ? "selected" : ""}>Horizontal Bars</option>
                      <option value="stacked_pill" ${cfg.chart_style === "stacked_pill" ? "selected" : ""}>Stacked Distribution Pill</option>
                      <option value="compact_grid" ${cfg.chart_style === "compact_grid" ? "selected" : ""}>Compact Metric Grid</option>
                    </select>
                  </div>
                </div>
              </div>
            </details>

            <!-- 4. Paper Size, Orientation, Margins & Spacing -->
            <details class="rd-section">
              <summary><span>4. Paper Size, Orientation &amp; Margins</span><span class="u-text-xs u-muted" id="rd-page-lbl">${cfg.paper_size} · ${cfg.orientation}</span></summary>
              <div class="rd-sec-body">
                <div class="rd-grid-2">
                  <div class="rd-field">
                    <label for="rd-paper-size">Paper Size</label>
                    <select id="rd-paper-size" class="form-input">
                      <option value="A4" ${cfg.paper_size === "A4" ? "selected" : ""}>A4 (210 × 297 mm)</option>
                      <option value="A3" ${cfg.paper_size === "A3" ? "selected" : ""}>A3 (297 × 420 mm)</option>
                      <option value="Letter" ${cfg.paper_size === "Letter" ? "selected" : ""}>US Letter (8.5 × 11 in)</option>
                    </select>
                  </div>
                  <div class="rd-field">
                    <label for="rd-orientation">Orientation</label>
                    <select id="rd-orientation" class="form-input">
                      <option value="portrait" ${cfg.orientation === "portrait" ? "selected" : ""}>Portrait</option>
                      <option value="landscape" ${cfg.orientation === "landscape" ? "selected" : ""}>Landscape</option>
                    </select>
                  </div>
                  <div class="rd-field">
                    <label for="rd-margin-mm">Page Margins (<span id="rd-margin-val">${cfg.margin_mm}</span>mm)</label>
                    <input type="range" id="rd-margin-mm" min="10" max="32" step="1" value="${cfg.margin_mm}" />
                  </div>
                  <div class="rd-field">
                    <label for="rd-line-spacing">Line Spacing (<span id="rd-spacing-val">${cfg.line_spacing}</span>)</label>
                    <input type="range" id="rd-line-spacing" min="1.2" max="1.85" step="0.05" value="${cfg.line_spacing}" />
                  </div>
                </div>
              </div>
            </details>

            <!-- 5. Branding, Logo, Cover, Headers & Sections -->
            <details class="rd-section">
              <summary><span>5. Branding, Logo &amp; Sections</span><span class="u-text-xs u-muted">Cover / TOC / Charts</span></summary>
              <div class="rd-sec-body">
                <div class="rd-grid-2">
                  <div class="rd-field">
                    <label for="rd-org-name">Organization Name</label>
                    <input type="text" id="rd-org-name" class="form-input" value="${esc(cfg.organization_name)}" />
                  </div>
                  <div class="rd-field">
                    <label for="rd-client-name">Client / Target Org</label>
                    <input type="text" id="rd-client-name" class="form-input" placeholder="Optional client branding" value="${esc(cfg.client_name)}" />
                  </div>
                </div>
                <div class="rd-field">
                  <label for="rd-title-ovr">Custom Report Title</label>
                  <input type="text" id="rd-title-ovr" class="form-input" placeholder="Leave blank for profile default" value="${esc(cfg.report_title_override)}" />
                </div>
                <div class="rd-field">
                  <label for="rd-subtitle-ovr">Custom Report Subtitle</label>
                  <input type="text" id="rd-subtitle-ovr" class="form-input" placeholder="Leave blank for profile subtitle" value="${esc(cfg.report_subtitle_override)}" />
                </div>
                <div class="rd-field">
                  <label for="rd-conf-lbl">Confidentiality Label</label>
                  <input type="text" id="rd-conf-lbl" class="form-input" placeholder="Profile default (e.g. CONFIDENTIAL)" value="${esc(cfg.confidentiality_label)}" />
                </div>
                <div class="rd-grid-2">
                  <div class="rd-field">
                    <label for="rd-hdr-txt">Header Text</label>
                    <input type="text" id="rd-hdr-txt" class="form-input" placeholder="Default: Org · Project" value="${esc(cfg.header_text)}" />
                  </div>
                  <div class="rd-field">
                    <label for="rd-ftr-txt">Footer Text</label>
                    <input type="text" id="rd-ftr-txt" class="form-input" placeholder="Default: Confidentiality · SHA" value="${esc(cfg.footer_text)}" />
                  </div>
                </div>
                <div class="rd-field">
                  <label for="rd-logo-file">Brand Logo (PNG / JPEG / WebP, max 2 MiB — SVG blocked)</label>
                  <div class="u-flex u-items-center u-gap-2">
                    <input type="file" id="rd-logo-file" accept="image/png,image/jpeg,image/webp" class="form-input" style="flex:1;" />
                    <button type="button" class="btn btn-sm" id="rd-logo-clear">Clear</button>
                  </div>
                  <div id="rd-logo-preview-wrap" class="u-text-xs u-muted"></div>
                </div>
                <div class="rd-field">
                  <label for="rd-logo-place">Logo Placement</label>
                  <select id="rd-logo-place" class="form-input">
                    <option value="cover_and_header" ${cfg.logo_placement === "cover_and_header" ? "selected" : ""}>Cover &amp; Running Header</option>
                    <option value="cover_only" ${cfg.logo_placement === "cover_only" ? "selected" : ""}>Cover Page Only</option>
                    <option value="header_only" ${cfg.logo_placement === "header_only" ? "selected" : ""}>Running Header Only</option>
                  </select>
                </div>
                <div class="rd-checks">
                  <label><input type="checkbox" id="rd-tog-cover" ${cfg.show_cover_page ? "checked" : ""} /> Cover Page</label>
                  <label><input type="checkbox" id="rd-tog-toc" ${cfg.show_toc ? "checked" : ""} /> Table of Contents</label>
                  <label><input type="checkbox" id="rd-tog-hdr" ${cfg.show_header ? "checked" : ""} /> Header</label>
                  <label><input type="checkbox" id="rd-tog-ftr" ${cfg.show_footer ? "checked" : ""} /> Footer</label>
                  <label><input type="checkbox" id="rd-tog-pnum" ${cfg.show_page_numbers ? "checked" : ""} /> Page Numbers</label>
                  <label><input type="checkbox" id="rd-tog-charts" ${cfg.show_charts ? "checked" : ""} /> Charts &amp; Graphs</label>
                  <label><input type="checkbox" id="rd-tog-poc" ${cfg.show_poc_section !== false ? "checked" : ""} /> PoC &amp; Reproduction</label>
                  <label><input type="checkbox" id="rd-tog-rem" ${cfg.show_remediation_section ? "checked" : ""} /> Remediation</label>
                  <label><input type="checkbox" id="rd-tog-ev" ${cfg.show_evidence_appendix ? "checked" : ""} /> Evidence Appendix</label>
                </div>
              </div>
            </details>

            <!-- 6. Custom Design Presets -->
            <details class="rd-section">
              <summary><span>6. Custom Design Presets</span><span class="u-text-xs u-muted" id="rd-preset-cnt">${presets.length} saved</span></summary>
              <div class="rd-sec-body">
                <div class="u-flex u-gap-1">
                  <select id="rd-preset-sel" class="form-input" style="flex:1;"></select>
                  <button type="button" class="btn btn-sm" id="rd-preset-apply">Load</button>
                </div>
                <div class="u-flex u-gap-1">
                  <input type="text" id="rd-preset-name" class="form-input" style="flex:1;" placeholder="Preset name..." />
                  <button type="button" class="btn btn-primary btn-sm" id="rd-preset-save">Save</button>
                </div>
                <div class="u-flex-wrap u-gap-1">
                  <button type="button" class="btn btn-sm" id="rd-preset-rename">Rename</button>
                  <button type="button" class="btn btn-sm" id="rd-preset-dup">Duplicate</button>
                  <button type="button" class="btn btn-sm" id="rd-preset-del">Delete</button>
                  <button type="button" class="btn btn-sm" id="rd-preset-reset">Reset All</button>
                </div>
              </div>
            </details>

          </div>

          <!-- RIGHT LIVE PREVIEW & EXPORT COLUMN -->
          <div class="rd-preview-col">
            <div class="rd-preview-shell" id="rd-preview-shell">
              <div class="rd-preview-toolbar">
                <div class="u-flex-wrap u-items-center u-gap-1" role="tablist" aria-label="Preview Format Mode">
                  <button type="button" role="tab" class="btn btn-sm btn-primary" data-rd-mode="pdf">PDF Preview</button>
                  <button type="button" role="tab" class="btn btn-sm" data-rd-mode="html">HTML Preview</button>
                  <button type="button" role="tab" class="btn btn-sm" data-rd-mode="docx">DOCX Preview</button>
                  <button type="button" class="btn btn-sm ${cfg.show_poc_section !== false ? "btn-primary" : ""}" id="rd-btn-quick-poc" aria-pressed="${cfg.show_poc_section !== false ? "true" : "false"}" title="Toggle Proof of Concept reproduction steps &amp; scripts in preview and exports">PoCs: ${cfg.show_poc_section !== false ? "ON" : "OFF"} (${(snapshotData.findings || []).filter((f) => f.has_poc).length})</button>
                  <button type="button" class="btn btn-sm" id="rd-btn-force-refresh">Refresh Preview</button>
                </div>
                <div class="u-flex-wrap u-items-center u-gap-1" id="rd-pdf-controls">
                  <button type="button" class="btn btn-sm" id="rd-pdf-prev">Prev</button>
                  <span class="mono u-text-xs" id="rd-pdf-page-ind">Page 1 / 1</span>
                  <button type="button" class="btn btn-sm" id="rd-pdf-next">Next</button>
                  <button type="button" class="btn btn-sm" id="rd-zoom-out">-</button>
                  <span class="mono u-text-xs" id="rd-zoom-lbl">100%</span>
                  <button type="button" class="btn btn-sm" id="rd-zoom-in">+</button>
                  <button type="button" class="btn btn-sm" id="rd-fit-width">Fit Width</button>
                  <button type="button" class="btn btn-sm" id="rd-fit-page">Fit Page</button>
                  <button type="button" class="btn btn-sm" id="rd-btn-fullscreen">Fullscreen</button>
                </div>
              </div>

              <div id="rd-preview-status" class="u-text-xs" style="padding:6px 12px;border-bottom:1px solid var(--border-default);background:var(--surface-primary, #121722);display:flex;justify-content:space-between;align-items:center;gap:8px;">
                <span id="rd-status-msg">Initializing live canonical preview...</span>
                <span class="mono u-muted" id="rd-status-metrics"></span>
              </div>

              <div class="rd-preview-body" id="rd-preview-body">
                <div class="rd-thumb-rail" id="rd-thumb-rail" aria-label="PDF Page Thumbnails"></div>
                <div class="rd-canvas-stage" id="rd-canvas-stage">
                  <div class="u-muted" style="color:#cbd5e1;">Generating canonical report preview...</div>
                </div>
              </div>

              <div class="rd-export-strip" id="rd-export-strip" aria-label="Multi-format direct downloads">
                <span class="u-text-xs u-muted" style="font-weight:700;text-transform:uppercase;letter-spacing:0.04em;">Export:</span>
                ${EXPORT_BUTTONS.map((b) => `
                  <button type="button" class="btn btn-sm ${b.primary ? "btn-primary" : ""}" data-rd-export="${esc(b.fmt)}" title="${esc(b.title)}" disabled>
                    ${esc(b.label)}
                  </button>
                `).join("")}
              </div>

              <div class="rd-parity-bar">
                <span id="rd-parity-pdf">Preview PDF SHA-256: —</span>
                <span id="rd-parity-content">Canonical Content SHA-256: —</span>
              </div>
            </div>
          </div>
        </div>
      `;

      _renderFindingsList();
      _renderPresetSelect();
      _bindEvents();
    }

    function _renderPresetSelect() {
      const sel = host.querySelector("#rd-preset-sel");
      const cnt = host.querySelector("#rd-preset-cnt");
      if (cnt) cnt.textContent = `${presets.length} saved`;
      if (!sel) return;
      sel.innerHTML = `<option value="">-- Select custom preset (${presets.length}) --</option>` +
        presets.map((p) => `<option value="${esc(p.preset_id)}" ${p.preset_id === ui.selectedPresetId ? "selected" : ""}>${esc(p.name)}</option>`).join("");
      sel.value = ui.selectedPresetId || "";
    }

    function _renderFindingsList() {
      const listEl = host.querySelector("#rd-findings-list");
      const pagerEl = host.querySelector("#rd-fnd-pager");
      const badgeEl = host.querySelector("#rd-fnd-count-badge");
      if (!listEl) return;

      const filtered = _filteredFindings();
      const totalPages = Math.max(1, Math.ceil(filtered.length / ui.fndPageSize));
      if (ui.fndPage > totalPages) ui.fndPage = totalPages;
      const start = (ui.fndPage - 1) * ui.fndPageSize;
      const slice = filtered.slice(start, start + ui.fndPageSize);
      const idSet = cfg.selected_finding_ids ? new Set(cfg.selected_finding_ids) : null;

      if (badgeEl) badgeEl.textContent = `${_selectedCount()} / ${(snapshotData.findings || []).length}`;

      if (!slice.length) {
        listEl.innerHTML = `<div class="u-text-xs u-muted" style="padding:10px;text-align:center;">No findings match current filter.</div>`;
      } else {
        listEl.innerHTML = slice.map((f) => {
          const checked = idSet === null || idSet.has(f.finding_id);
          const sevCls = `sev-${String(f.severity || "info").toLowerCase()}`;
          const pocPill = f.has_poc ? `<span class="badge" style="font-size:8.5px;padding:1px 4px;border:1px solid var(--accent-primary,#38bdf8);color:var(--accent-primary,#38bdf8);background:transparent;">PoC</span>` : "";
          return `
            <label class="rd-fnd-row">
              <input type="checkbox" data-rd-fid="${esc(f.finding_id)}" ${checked ? "checked" : ""} />
              <span class="badge ${sevCls}" style="font-size:9px;padding:1px 5px;">${esc(String(f.severity || "INFO").toUpperCase().slice(0, 4))}</span>
              <span class="mono u-text-xs u-muted">${esc(f.finding_id)}</span>
              ${pocPill}
              <span class="rd-fnd-title" title="${esc(_red(f.title))}">${esc(_red(f.title))}</span>
            </label>
          `;
        }).join("");
      }

      if (pagerEl) {
        pagerEl.innerHTML = `
          <span>Showing ${filtered.length ? start + 1 : 0}–${Math.min(filtered.length, start + ui.fndPageSize)} of ${filtered.length}</span>
          <span class="u-flex u-gap-1">
            <button type="button" class="btn btn-sm" id="rd-fnd-pg-prev" ${ui.fndPage <= 1 ? "disabled" : ""}>Prev</button>
            <button type="button" class="btn btn-sm" id="rd-fnd-pg-next" ${ui.fndPage >= totalPages ? "disabled" : ""}>Next</button>
          </span>
        `;
        const bp = pagerEl.querySelector("#rd-fnd-pg-prev");
        const bn = pagerEl.querySelector("#rd-fnd-pg-next");
        if (bp) bp.addEventListener("click", () => { if (ui.fndPage > 1) { ui.fndPage--; _renderFindingsList(); } });
        if (bn) bn.addEventListener("click", () => { if (ui.fndPage < totalPages) { ui.fndPage++; _renderFindingsList(); } });
      }
    }

    function _syncPaletteInputsToTemplate() {
      const pal = _getActiveTemplate().palette || {};
      const pairs = [
        ["primary", "primary_color", pal.primary || "#0F2942"],
        ["secondary", "secondary_color", pal.surface || "#F3F6FB"],
        ["accent", "accent_color", pal.accent || "#1D63DC"],
        ["bg", "background_color", pal.bg || "#FFFFFF"],
        ["text", "text_color", pal.text || "#0F172A"],
      ];
      pairs.forEach(([slug, key, fallback]) => {
        const pk = host.querySelector(`#rd-col-${slug}-pick`);
        const hx = host.querySelector(`#rd-col-${slug}-hex`);
        if (pk) pk.value = cfg[key] || fallback;
        if (hx) {
          hx.value = cfg[key] || "";
          hx.placeholder = fallback;
        }
      });
    }

    function _schedulePreview(delayMs) {
      if (_debounceTimer) clearTimeout(_debounceTimer);
      ui.previewReady = false;
      _setExportEnabled(false);
      _debounceTimer = setTimeout(() => { _runPreview(); }, typeof delayMs === "number" ? delayMs : 450);
    }

    function _q(sel) {
      return host.querySelector(sel) || document.querySelector(sel);
    }

    function _qAll(sel) {
      const a = Array.from(host.querySelectorAll(sel));
      if (a.length) return a;
      return Array.from(document.querySelectorAll(sel));
    }

    function _setExportEnabled(enabled) {
      _qAll("[data-rd-export]").forEach((b) => { b.disabled = !enabled; });
      const pb = _q("#rd-btn-publish");
      if (pb) pb.disabled = !enabled;
    }

    async function _runPreview(opts) {
      const forceRefresh = Boolean(opts && opts.forceRefresh);
      if (_debounceTimer) { clearTimeout(_debounceTimer); _debounceTimer = null; }
      if (_activePreviewAbort) { try { _activePreviewAbort.abort(); } catch (_) {} }
      if (_activeAssetAbort) { try { _activeAssetAbort.abort(); } catch (_) {} }
      const ctrl = new AbortController();
      _activePreviewAbort = ctrl;
      const myGen = ++_previewGen;
      ui.isGenerating = true;
      ui.previewReady = false;
      ui.lastError = "";
      ui.docxCache = null;
      ui.htmlCache = null;
      _setExportEnabled(false);

      const statusMsg = _q("#rd-status-msg");
      const statusMet = _q("#rd-status-metrics");
      if (statusMsg) statusMsg.textContent = forceRefresh ? "Refreshing snapshot & canonical preview..." : "Rendering canonical report preview...";
      if (statusMet) statusMet.textContent = "";

      try {
        const resp = await fetch("/api/docs/designer/preview", {
          method: "POST",
          headers: _authHeaders({ "Content-Type": "application/json" }),
          body: JSON.stringify({
            project_id: pid,
            snapshot_id: forceRefresh ? "" : snapshotData.snapshot_id,
            client_session_id: CLIENT_SESSION_ID,
            include_docx: ui.previewMode === "docx",
            force_refresh: forceRefresh,
            config: cfg,
          }),
          signal: ctrl.signal,
        });
        if (!resp.ok) {
          const txt = await resp.text().catch(() => "");
          throw new Error(`HTTP ${resp.status}${txt ? `: ${txt.slice(0, 160)}` : ""}`);
        }
        const meta = await resp.json();
        if (ctrl.signal.aborted || myGen !== _previewGen || meta.cancelled) return;

        ui.previewMeta = meta;
        if (meta.snapshot_id) snapshotData.snapshot_id = meta.snapshot_id;
        ui.isGenerating = false;
        ui.previewReady = true;
        _setExportEnabled(true);

        const pdfShaEl = _q("#rd-parity-pdf");
        const contentShaEl = _q("#rd-parity-content");
        if (pdfShaEl) pdfShaEl.textContent = `Preview = Export PDF SHA-256: ${(meta.pdf_sha256 || "").slice(0, 20)}…`;
        if (contentShaEl) contentShaEl.textContent = `Canonical Content SHA-256: ${(meta.canonical_content_sha256 || "").slice(0, 20)}…`;
        if (statusMsg) {
          statusMsg.textContent = `Preview ready · ${meta.selected_findings_count}/${meta.total_snapshot_findings_count} findings · ${meta.page_count} page(s)${meta.cache_hit ? " (cached)" : ""}`;
        }
        if (statusMet) {
          statusMet.textContent = `${meta.engine_used} · ${meta.render_ms} ms · ${_fmtBytes(meta.pdf_size_bytes)}`;
        }

        if (ui.pdfPage > (meta.page_count || 1)) ui.pdfPage = 1;
        await _renderActivePreviewSurface(myGen);
      } catch (err) {
        if ((err && err.name === "AbortError") || myGen !== _previewGen) return;
        ui.isGenerating = false;
        ui.previewReady = false;
        _setExportEnabled(false);
        ui.lastError = String(err && err.message ? err.message : err);
        if (statusMsg) statusMsg.textContent = `Preview error: ${ui.lastError}`;
        const stage = _q("#rd-canvas-stage");
        if (stage) {
          stage.innerHTML = `<div class="state-box" style="color:#f8fafc;"><h4>Preview Generation Failed</h4><p>${esc(ui.lastError)}</p></div>`;
        }
      }
    }

    async function _renderActivePreviewSurface(myGen) {
      const meta = ui.previewMeta;
      if (!meta) return;
      const gen = typeof myGen === "number" ? myGen : _previewGen;
      if (_activeAssetAbort) { try { _activeAssetAbort.abort(); } catch (_) {} }
      const assetCtrl = new AbortController();
      _activeAssetAbort = assetCtrl;
      const bodyEl = _q("#rd-preview-body");
      const railEl = _q("#rd-thumb-rail");
      const stageEl = _q("#rd-canvas-stage");
      const pdfCtrlEl = _q("#rd-pdf-controls");
      if (!bodyEl || !stageEl) return;

      _qAll("[data-rd-mode]").forEach((b) => {
        const isAct = b.getAttribute("data-rd-mode") === ui.previewMode;
        b.classList.toggle("btn-primary", isAct);
        b.setAttribute("aria-selected", String(isAct));
      });

      if (ui.previewMode === "pdf") {
        if (railEl) railEl.style.display = "flex";
        bodyEl.classList.remove("no-rail");
        if (pdfCtrlEl) pdfCtrlEl.style.display = "flex";
        await _renderPdfPreview(meta, railEl, stageEl, gen, assetCtrl.signal);
        return;
      }

      if (railEl) railEl.style.display = "none";
      bodyEl.classList.add("no-rail");
      if (pdfCtrlEl) pdfCtrlEl.style.display = "none";

      if (ui.previewMode === "html") {
        await _renderHtmlPreview(meta, stageEl, gen, assetCtrl.signal);
        return;
      }

      if (ui.previewMode === "docx") {
        await _renderDocxPreview(meta, stageEl, gen, assetCtrl.signal);
      }
    }

    async function _renderPdfPreview(meta, railEl, stageEl, gen, signal) {
      _disposePdf();
      stageEl.innerHTML = `<div style="color:#cbd5e1;font-size:12px;">Loading PDF.js v5.4.624 canvas...</div>`;
      try {
        const pdfjs = await _loadPdfJs();
        if (signal.aborted || gen !== _previewGen) return;
        const resp = await fetch(`/api/docs/designer/preview/${encodeURIComponent(meta.preview_id)}/pdf`, {
          headers: _authHeaders({}),
          signal,
        });
        if (!resp.ok) throw new Error(`HTTP ${resp.status} loading preview PDF`);
        const buf = await resp.arrayBuffer();
        if (signal.aborted || gen !== _previewGen) return;
        _activePdfLoadingTask = pdfjs.getDocument({ data: buf, isEvalSupported: false, enableScripting: false });
        _activePdfDoc = await _activePdfLoadingTask.promise;
        if (signal.aborted || gen !== _previewGen) return;

        const totalPages = _activePdfDoc.numPages || meta.page_count || 1;
        if (ui.pdfPage < 1 || ui.pdfPage > totalPages) ui.pdfPage = 1;

        if (railEl) {
          railEl.innerHTML = "";
          const maxRail = Math.min(totalPages, 60);
          for (let p = 1; p <= maxRail; p++) {
            const btn = document.createElement("button");
            btn.type = "button";
            btn.className = "rd-thumb-item" + (p === ui.pdfPage ? " active" : "");
            btn.setAttribute("data-rd-tpage", String(p));
            btn.innerHTML = `<div style="width:100%;aspect-ratio:210/297;display:flex;align-items:center;justify-content:center;background:#334155;border-radius:3px;font-size:10px;">P${p}</div><span>Page ${p}</span>`;
            btn.addEventListener("click", () => {
              ui.pdfPage = p;
              _drawPdfPage(stageEl, railEl, gen, signal);
            });
            railEl.appendChild(btn);
          }
          if (totalPages > maxRail) {
            const note = document.createElement("div");
            note.className = "u-text-xs";
            note.style.cssText = "color:#94a3b8;text-align:center;padding:4px;";
            note.textContent = `+${totalPages - maxRail} more pages`;
            railEl.appendChild(note);
          }
          _loadWindowThumbnails(meta.preview_id, railEl, 1, Math.min(maxRail, 6), gen, signal);
        }
        await _drawPdfPage(stageEl, railEl, gen, signal);
        if (_stageResizeObs) { try { _stageResizeObs.disconnect(); } catch (_) {} _stageResizeObs = null; }
        if (typeof ResizeObserver !== "undefined") {
          let _lastW = stageEl.clientWidth;
          _stageResizeObs = new ResizeObserver(() => {
            if (ui.previewMode !== "pdf" || !_activePdfDoc || ui.fitMode === "custom") return;
            const nw = stageEl.clientWidth;
            if (Math.abs(nw - _lastW) < 16) return;
            _lastW = nw;
            _drawPdfPage(stageEl, railEl, _previewGen, signal);
          });
          _stageResizeObs.observe(stageEl);
        }
      } catch (err) {
        if ((err && err.name === "AbortError") || signal.aborted || gen !== _previewGen) return;
        stageEl.innerHTML = `<div class="state-box" style="color:#f8fafc;"><h4>PDF.js Preview Error</h4><p>${esc(err.message)}</p></div>`;
      }
    }

    async function _loadWindowThumbnails(previewId, railEl, fromP, toP, gen, signal) {
      for (let p = fromP; p <= toP; p++) {
        if ((signal && signal.aborted) || (gen !== undefined && gen !== _previewGen)) return;
        const item = railEl.querySelector(`[data-rd-tpage="${p}"]`);
        if (!item || item.getAttribute("data-loaded") === "1") continue;
        item.setAttribute("data-loaded", "1");
        try {
          const r = await fetch(`/api/docs/designer/preview/${encodeURIComponent(previewId)}/thumbnail/${p}`, {
            headers: _authHeaders({}),
            signal,
          });
          if (!r.ok || (signal && signal.aborted) || (gen !== undefined && gen !== _previewGen)) continue;
          const blob = await r.blob();
          if ((signal && signal.aborted) || (gen !== undefined && gen !== _previewGen)) continue;
          const url = URL.createObjectURL(blob);
          _thumbUrls.push(url);
          item.innerHTML = `<img src="${url}" alt="Page ${p}" /><span>Page ${p}</span>`;
        } catch (_) {}
      }
    }

    async function _drawPdfPage(stageEl, railEl, gen, signal) {
      if (!_activePdfDoc || (signal && signal.aborted) || (gen !== undefined && gen !== _previewGen)) return;
      if (_activeRenderTask) { try { _activeRenderTask.cancel(); } catch (_) {} _activeRenderTask = null; }
      const total = _activePdfDoc.numPages;
      const page = await _activePdfDoc.getPage(ui.pdfPage);
      if ((signal && signal.aborted) || (gen !== undefined && gen !== _previewGen)) {
        try { page.cleanup(); } catch (_) {}
        return;
      }
      const baseVp = page.getViewport({ scale: 1.0 });

      let scale = ui.pdfZoom;
      const availW = Math.max(180, stageEl.clientWidth - 28);
      const availH = Math.max(300, stageEl.clientHeight - 28);
      if (ui.fitMode === "width") {
        scale = Math.min(1.25, Math.max(0.25, availW / baseVp.width));
        ui.pdfZoom = scale;
      } else if (ui.fitMode === "page") {
        scale = Math.min(1.25, Math.max(0.25, Math.min(availW / baseVp.width, availH / baseVp.height)));
        ui.pdfZoom = scale;
      }
      stageEl.classList.toggle("zoomed-custom", ui.fitMode === "custom");

      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const vp = page.getViewport({ scale: scale * dpr });
      stageEl.innerHTML = "";
      const canvas = document.createElement("canvas");
      canvas.width = Math.floor(vp.width);
      canvas.height = Math.floor(vp.height);
      canvas.style.width = `${Math.floor(vp.width / dpr)}px`;
      canvas.style.height = `${Math.floor(vp.height / dpr)}px`;
      stageEl.appendChild(canvas);

      _activeRenderTask = page.render({ canvasContext: canvas.getContext("2d"), viewport: vp });
      try {
        await _activeRenderTask.promise;
      } catch (e) {
        if (e && e.name === "RenderingCancelledException") return;
        throw e;
      } finally {
        try { page.cleanup(); } catch (_) {}
      }

      const ind = _q("#rd-pdf-page-ind");
      const zlbl = _q("#rd-zoom-lbl");
      if (ind) ind.textContent = `Page ${ui.pdfPage} / ${total}`;
      if (zlbl) zlbl.textContent = `${Math.round(scale * 100)}%`;

      if (railEl) {
        railEl.querySelectorAll(".rd-thumb-item").forEach((el) => {
          el.classList.toggle("active", Number(el.getAttribute("data-rd-tpage")) === ui.pdfPage);
        });
        if (ui.previewMeta) {
          _loadWindowThumbnails(ui.previewMeta.preview_id, railEl, Math.max(1, ui.pdfPage - 1), Math.min(total, ui.pdfPage + 3), gen, signal);
        }
      }
    }

    async function _renderHtmlPreview(meta, stageEl, gen, signal) {
      stageEl.innerHTML = `<div style="color:#cbd5e1;font-size:12px;">Loading self-contained HTML preview...</div>`;
      try {
        if (!ui.htmlCache) {
          const r = await fetch(`/api/docs/designer/preview/${encodeURIComponent(meta.preview_id)}/html`, {
            headers: _authHeaders({}),
            signal,
          });
          if (!r.ok) throw new Error(`HTTP ${r.status}`);
          ui.htmlCache = await r.text();
        }
        if (signal.aborted || gen !== _previewGen) return;
        stageEl.innerHTML = "";
        const iframe = document.createElement("iframe");
        iframe.className = "rd-html-frame";
        iframe.setAttribute("sandbox", "");
        iframe.setAttribute("title", "Canonical HTML Report Preview");
        iframe.srcdoc = ui.htmlCache;
        stageEl.appendChild(iframe);
      } catch (err) {
        if ((err && err.name === "AbortError") || signal.aborted || gen !== _previewGen) return;
        stageEl.innerHTML = `<div class="state-box" style="color:#f8fafc;"><h4>HTML Preview Error</h4><p>${esc(err.message)}</p></div>`;
      }
    }

    async function _renderDocxPreview(meta, stageEl, gen, signal) {
      stageEl.innerHTML = `<div style="color:#cbd5e1;font-size:12px;">Generating &amp; inspecting authentic OOXML (.docx) layout...</div>`;
      try {
        if (!ui.docxCache) {
          const r = await fetch(`/api/docs/designer/preview/${encodeURIComponent(meta.preview_id)}/docx-preview`, {
            headers: _authHeaders({ Accept: "application/json" }),
            signal,
          });
          if (!r.ok) throw new Error(`HTTP ${r.status}`);
          ui.docxCache = await r.json();
        }
        if (signal.aborted || gen !== _previewGen) return;
        const d = ui.docxCache;
        const tk = d.theme_tokens || {};
        const priCol = tk.primary || "#0F2544";
        const secCol = tk.secondary || priCol;
        const accCol = tk.accent || "#1D5FD1";
        const pAlign = tk.paragraph_align || "left";
        const hAlign = tk.heading_align || "left";
        const tAlign = tk.table_align || "left";
        const fontFam = tk.font_family || "'Liberation Sans', Arial, sans-serif";
        const logoUri = tk.logo_data_uri || "";
        const pageStyle = `font-family:${fontFam};font-size:${Math.max(9.5, Number(tk.font_size_pt || 10))}pt;border-top:4px solid ${priCol};`;

        const blocksHtml = (d.blocks || []).map((b) => {
          if (b.kind === "paragraph") {
            const st = String(b.style || "");
            if (st.includes("Title") || st === "Heading 0") return `<h1 style="color:${priCol};text-align:${hAlign};">${esc(b.text)}</h1>`;
            if (st === "Heading 1") return `<h2 style="color:${priCol};text-align:${hAlign};border-bottom:1.5px solid ${accCol};padding-bottom:3px;">${esc(b.text)}</h2>`;
            if (st === "Heading 2") return `<h3 style="color:${secCol};text-align:${hAlign};">${esc(b.text)}</h3>`;
            return `<p style="text-align:${pAlign};color:#1e293b;">${esc(b.text)}</p>`;
          }
          if (b.kind === "table") {
            if (b.is_code_box) {
              const codeTxt = ((b.preview_rows || [])[0] || [""])[0] || "";
              return `<pre class="rd-docx-codebox">${esc(codeTxt)}</pre>`;
            }
            const rows = (b.preview_rows || []).map((r, ri) =>
              `<tr>${r.map((c) => ri === 0
                ? `<th style="background:${priCol};color:#fff;text-align:${tAlign};">${esc(c)}</th>`
                : `<td style="text-align:${tAlign};${ri % 2 === 0 ? "background:#f8fafc;" : ""}">${esc(c)}</td>`).join("")}</tr>`
            ).join("");
            const trunc = b.truncated_rows > 0 ? `<div style="font-size:10.5px;color:#64748b;margin-top:2px;">… +${b.truncated_rows} additional OOXML rows in downloaded .docx</div>` : "";
            return `<table><tbody>${rows}</tbody></table>${trunc}`;
          }
          return "";
        }).join("");

        stageEl.innerHTML = `
          <div class="rd-docx-stage">
            <div class="notice-warn" style="margin-bottom:12px;">
              <strong>Authentic OOXML (.docx) Layout Preview</strong> —
              <code>${esc(d.paper_size)} ${esc(d.orientation)} (${d.page_width_mm} × ${d.page_height_mm} mm)</code> ·
              <strong>${d.paragraphs_count}</strong> paragraphs · <strong>${d.tables_count}</strong> tables ·
              <code>${_fmtBytes(d.size_bytes)}</code> · SHA-256: <code>${esc((d.docx_sha256 || "").slice(0, 16))}…</code>
              <ul style="margin:6px 0 0 18px;font-size:11.5px;">
                ${(d.renderer_limitations || []).map((l) => `<li>${esc(l)}</li>`).join("")}
              </ul>
            </div>
            <div class="rd-docx-page" style="${esc(pageStyle)}">
              ${(d.header_text || logoUri) ? `<div style="display:flex;align-items:center;gap:10px;font-size:10px;color:${accCol};border-bottom:1px solid #e2e8f0;padding-bottom:6px;margin-bottom:12px;">${logoUri ? `<img src="${logoUri}" alt="Logo" style="max-height:24px;max-width:90px;object-fit:contain;" />` : ""}<span>${esc(d.header_text ? `HEADER: ${d.header_text}` : "")}</span></div>` : ""}
              ${blocksHtml}
              ${d.blocks_truncated ? `<p style="color:#64748b;font-style:italic;">Preview truncated to first ${(d.blocks || []).length} OOXML elements for responsiveness; full document is included in the DOCX download.</p>` : ""}
              ${d.footer_text ? `<div style="font-size:10px;color:#64748b;border-top:1px solid #e2e8f0;padding-top:4px;margin-top:14px;">FOOTER: ${esc(d.footer_text)}</div>` : ""}
            </div>
          </div>
        `;
      } catch (err) {
        if ((err && err.name === "AbortError") || signal.aborted || gen !== _previewGen) return;
        stageEl.innerHTML = `<div class="state-box" style="color:#f8fafc;"><h4>DOCX Preview Error</h4><p>${esc(err.message)}</p></div>`;
      }
    }

    async function _downloadExport(fmt) {
      if (!ui.previewMeta || !ui.previewMeta.preview_id) {
        toast("Generate a preview first before downloading.");
        return;
      }
      const btn = host.querySelector(`[data-rd-export="${fmt}"]`);
      if (btn) btn.disabled = true;
      try {
        const url = `/api/docs/designer/export/${encodeURIComponent(ui.previewMeta.preview_id)}?fmt=${encodeURIComponent(fmt)}`;
        const resp = await fetch(url, { headers: _authHeaders({}) });
        if (!resp.ok) {
          const txt = await resp.text().catch(() => "");
          throw new Error(`HTTP ${resp.status}${txt ? `: ${txt.slice(0, 140)}` : ""}`);
        }
        const blob = await resp.blob();
        const cd = resp.headers.get("Content-Disposition") || "";
        const m = /filename="([^"]+)"/i.exec(cd);
        const fname = m ? m[1] : `STRIX_${pid}_${cfg.template_id}.${fmt}`;
        const objUrl = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = objUrl;
        a.download = fname;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(objUrl), 3000);
        toast(`Downloaded ${fname} (${_fmtBytes(blob.size)})`);
      } catch (err) {
        toast(`Download ${fmt.toUpperCase()} failed: ${err.message}`);
      } finally {
        if (btn) btn.disabled = false;
      }
    }

    function _bindEvents() {
      // 1. Template gallery clicks (resets custom colors unless Lock Custom Palette is checked)
      host.querySelectorAll("[data-rd-tpl]").forEach((btn) => {
        btn.addEventListener("click", () => {
          cfg.template_id = btn.getAttribute("data-rd-tpl");
          if (!ui.lockCustomPalette) {
            cfg.primary_color = "";
            cfg.secondary_color = "";
            cfg.accent_color = "";
            cfg.background_color = "";
            cfg.text_color = "";
          }
          host.querySelectorAll("[data-rd-tpl]").forEach((b) => {
            const act = b.getAttribute("data-rd-tpl") === cfg.template_id;
            b.classList.toggle("active", act);
            b.setAttribute("aria-selected", String(act));
          });
          const lbl = host.querySelector("#rd-cur-tpl-lbl");
          if (lbl) lbl.textContent = _getActiveTemplate().name;
          _syncPaletteInputsToTemplate();
          _schedulePreview(220);
        });
      });

      // Profile selector
      const profSel = host.querySelector("#rd-profile-sel");
      if (profSel) profSel.addEventListener("change", () => { cfg.profile_id = profSel.value; _schedulePreview(220); });

      // 2. Severity & verification filters
      host.querySelectorAll("[data-rd-sev]").forEach((cb) => {
        cb.addEventListener("change", () => {
          cfg.severity_filter = Array.from(host.querySelectorAll("[data-rd-sev]:checked")).map((el) => el.getAttribute("data-rd-sev"));
          ui.fndPage = 1;
          _renderFindingsList();
          _schedulePreview(350);
        });
      });
      host.querySelectorAll("[data-rd-ver]").forEach((cb) => {
        cb.addEventListener("change", () => {
          cfg.verification_filter = Array.from(host.querySelectorAll("[data-rd-ver]:checked")).map((el) => el.getAttribute("data-rd-ver"));
          ui.fndPage = 1;
          _renderFindingsList();
          _schedulePreview(350);
        });
      });
      const fSearch = host.querySelector("#rd-fnd-search");
      if (fSearch) fSearch.addEventListener("input", () => { ui.fndSearch = fSearch.value; ui.fndPage = 1; _renderFindingsList(); });
      const maxDetSel = host.querySelector("#rd-max-detailed");
      if (maxDetSel) maxDetSel.addEventListener("change", () => {
        cfg.max_detailed_findings = Math.max(10, Math.min(1000, parseInt(maxDetSel.value, 10) || 35));
        _schedulePreview(250);
      });

      const fList = host.querySelector("#rd-findings-list");
      if (fList) {
        fList.addEventListener("change", (ev) => {
          const cb = ev.target.closest("[data-rd-fid]");
          if (!cb) return;
          const fid = cb.getAttribute("data-rd-fid");
          const allIds = (snapshotData.findings || []).map((x) => x.finding_id);
          const cur = new Set(cfg.selected_finding_ids === null ? allIds : cfg.selected_finding_ids);
          if (cb.checked) cur.add(fid); else cur.delete(fid);
          cfg.selected_finding_ids = cur.size === allIds.length ? null : Array.from(cur);
          const badgeEl = host.querySelector("#rd-fnd-count-badge");
          if (badgeEl) badgeEl.textContent = `${_selectedCount()} / ${allIds.length}`;
          _schedulePreview(400);
        });
      }

      const btnAll = host.querySelector("#rd-fnd-sel-all");
      if (btnAll) btnAll.addEventListener("click", () => { cfg.selected_finding_ids = null; _renderFindingsList(); _schedulePreview(250); });
      const btnNone = host.querySelector("#rd-fnd-sel-none");
      if (btnNone) btnNone.addEventListener("click", () => { cfg.selected_finding_ids = []; _renderFindingsList(); _schedulePreview(250); });
      const btnConf = host.querySelector("#rd-fnd-sel-conf");
      if (btnConf) btnConf.addEventListener("click", () => {
        cfg.selected_finding_ids = (snapshotData.findings || []).filter((f) => f.verification_bucket === "confirmed").map((f) => f.finding_id);
        _renderFindingsList();
        _schedulePreview(250);
      });
      const btnPocOnly = host.querySelector("#rd-fnd-sel-poc");
      if (btnPocOnly) btnPocOnly.addEventListener("click", () => {
        cfg.selected_finding_ids = (snapshotData.findings || []).filter((f) => f.has_poc).map((f) => f.finding_id);
        _renderFindingsList();
        _schedulePreview(250);
      });

      // Template Light/Dark quick filter pills
      host.querySelectorAll("[data-rd-canvas]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const mode = btn.getAttribute("data-rd-canvas") || "all";
          host.querySelectorAll("[data-rd-canvas]").forEach((b) => b.classList.toggle("btn-primary", b === btn));
          host.querySelectorAll("[data-rd-tpl]").forEach((card) => {
            const isDark = card.getAttribute("data-rd-is-dark") === "1";
            const show = mode === "all" || (mode === "dark" && isDark) || (mode === "light" && !isDark);
            card.style.display = show ? "" : "none";
          });
        });
      });

      // Quick PoC toggle pill in preview toolbar (synced with #rd-tog-poc)
      const pocTotal = (snapshotData.findings || []).filter((f) => f.has_poc).length;
      const syncQuickPocBtn = () => {
        const qb = host.querySelector("#rd-btn-quick-poc");
        if (!qb) return;
        const on = cfg.show_poc_section !== false;
        qb.classList.toggle("btn-primary", on);
        qb.setAttribute("aria-pressed", String(on));
        qb.textContent = `PoCs: ${on ? "ON" : "OFF"} (${pocTotal})`;
      };
      const quickPocBtn = host.querySelector("#rd-btn-quick-poc");
      if (quickPocBtn) {
        quickPocBtn.addEventListener("click", () => {
          cfg.show_poc_section = !(cfg.show_poc_section !== false);
          const cb = host.querySelector("#rd-tog-poc");
          if (cb) cb.checked = cfg.show_poc_section;
          syncQuickPocBtn();
          _schedulePreview(250);
        });
      }

      // 3. Colour pickers + HEX text inputs
      const hexRe = /^#[0-9A-Fa-f]{6}$/;
      [
        ["primary", "primary_color"],
        ["secondary", "secondary_color"],
        ["accent", "accent_color"],
        ["bg", "background_color"],
        ["text", "text_color"],
      ].forEach(([slug, key]) => {
        const pk = host.querySelector(`#rd-col-${slug}-pick`);
        const hx = host.querySelector(`#rd-col-${slug}-hex`);
        if (pk) pk.addEventListener("input", () => {
          cfg[key] = pk.value.toUpperCase();
          if (hx) hx.value = cfg[key];
          _schedulePreview(450);
        });
        if (hx) hx.addEventListener("input", () => {
          const val = hx.value.trim();
          if (!val) { cfg[key] = ""; _schedulePreview(450); }
          else if (hexRe.test(val)) { cfg[key] = val.toUpperCase(); if (pk) pk.value = cfg[key]; _schedulePreview(450); }
        });
      });
      const lockPal = host.querySelector("#rd-lock-palette");
      if (lockPal) lockPal.addEventListener("change", () => { ui.lockCustomPalette = Boolean(lockPal.checked); });
      const resetCol = host.querySelector("#rd-btn-reset-colors");
      if (resetCol) resetCol.addEventListener("click", () => {
        cfg.primary_color = ""; cfg.secondary_color = ""; cfg.accent_color = ""; cfg.background_color = ""; cfg.text_color = "";
        _syncPaletteInputsToTemplate();
        _schedulePreview(220);
      });

      // Typography & alignment
      const ff = host.querySelector("#rd-font-family");
      if (ff) ff.addEventListener("change", () => { cfg.font_family = ff.value; _schedulePreview(300); });
      const fs = host.querySelector("#rd-font-size");
      if (fs) fs.addEventListener("input", () => {
        cfg.font_size_pt = parseFloat(fs.value);
        const v = host.querySelector("#rd-font-size-val"); if (v) v.textContent = String(cfg.font_size_pt);
        _schedulePreview(450);
      });
      const ha = host.querySelector("#rd-h-align");
      if (ha) ha.addEventListener("change", () => { cfg.heading_align = ha.value; _schedulePreview(300); });
      const pa = host.querySelector("#rd-p-align");
      if (pa) pa.addEventListener("change", () => { cfg.paragraph_align = pa.value; _schedulePreview(300); });
      const ta = host.querySelector("#rd-tbl-align");
      if (ta) ta.addEventListener("change", () => { cfg.table_align = ta.value; _schedulePreview(300); });
      const cs = host.querySelector("#rd-chart-style");
      if (cs) cs.addEventListener("change", () => { cfg.chart_style = cs.value; _schedulePreview(300); });
      const lp = host.querySelector("#rd-logo-place");
      if (lp) lp.addEventListener("change", () => { cfg.logo_placement = lp.value; _schedulePreview(300); });

      // 4. Paper size, orientation, margins, spacing
      const ps = host.querySelector("#rd-paper-size");
      const ori = host.querySelector("#rd-orientation");
      const updPageLbl = () => { const el = host.querySelector("#rd-page-lbl"); if (el) el.textContent = `${cfg.paper_size} · ${cfg.orientation}`; };
      if (ps) ps.addEventListener("change", () => { cfg.paper_size = ps.value; updPageLbl(); _schedulePreview(300); });
      if (ori) ori.addEventListener("change", () => { cfg.orientation = ori.value; updPageLbl(); _schedulePreview(300); });
      const mg = host.querySelector("#rd-margin-mm");
      if (mg) mg.addEventListener("input", () => {
        cfg.margin_mm = parseFloat(mg.value);
        const v = host.querySelector("#rd-margin-val"); if (v) v.textContent = String(cfg.margin_mm);
        _schedulePreview(450);
      });
      const ls = host.querySelector("#rd-line-spacing");
      if (ls) ls.addEventListener("input", () => {
        cfg.line_spacing = parseFloat(ls.value);
        const v = host.querySelector("#rd-spacing-val"); if (v) v.textContent = String(cfg.line_spacing);
        _schedulePreview(450);
      });

      // 5. Branding inputs & toggles
      [
        ["#rd-org-name", "organization_name"],
        ["#rd-client-name", "client_name"],
        ["#rd-title-ovr", "report_title_override"],
        ["#rd-subtitle-ovr", "report_subtitle_override"],
        ["#rd-conf-lbl", "confidentiality_label"],
        ["#rd-hdr-txt", "header_text"],
        ["#rd-ftr-txt", "footer_text"],
      ].forEach(([sel, key]) => {
        const el = host.querySelector(sel);
        if (el) el.addEventListener("input", () => { cfg[key] = el.value; _schedulePreview(550); });
      });

      [
        ["#rd-tog-cover", "show_cover_page"],
        ["#rd-tog-toc", "show_toc"],
        ["#rd-tog-hdr", "show_header"],
        ["#rd-tog-ftr", "show_footer"],
        ["#rd-tog-pnum", "show_page_numbers"],
        ["#rd-tog-charts", "show_charts"],
        ["#rd-tog-poc", "show_poc_section"],
        ["#rd-tog-rem", "show_remediation_section"],
        ["#rd-tog-ev", "show_evidence_appendix"],
      ].forEach(([sel, key]) => {
        const el = host.querySelector(sel);
        if (el) el.addEventListener("change", () => {
          cfg[key] = Boolean(el.checked);
          if (key === "show_poc_section") syncQuickPocBtn();
          _schedulePreview(300);
        });
      });

      // Safe logo upload
      const logoInput = host.querySelector("#rd-logo-file");
      const logoClear = host.querySelector("#rd-logo-clear");
      const logoWrap = host.querySelector("#rd-logo-preview-wrap");
      if (logoInput) {
        logoInput.addEventListener("change", () => {
          const file = logoInput.files && logoInput.files[0];
          if (!file) return;
          if (file.size > 2 * 1024 * 1024) {
            toast("Logo file exceeds 2 MiB maximum size.");
            logoInput.value = "";
            return;
          }
          const reader = new FileReader();
          reader.onload = async () => {
            try {
              const res = await apiPost("/api/docs/designer/logo", {
                filename: file.name,
                content_base64: String(reader.result || ""),
              });
              cfg.logo_id = res.logo_id;
              ui.logoDataUri = res.data_uri || "";
              if (logoWrap) logoWrap.innerHTML = `<span class="badge st-verified">Logo Ready (${res.width}×${res.height} PNG)</span>`;
              toast("Brand logo sanitized and applied.");
              _schedulePreview(220);
            } catch (e) {
              toast(`Logo rejected: ${e.message}`);
              logoInput.value = "";
            }
          };
          reader.readAsDataURL(file);
        });
      }
      if (logoClear) {
        logoClear.addEventListener("click", () => {
          cfg.logo_id = "";
          ui.logoDataUri = "";
          if (logoInput) logoInput.value = "";
          if (logoWrap) logoWrap.textContent = "Logo cleared.";
          _schedulePreview(220);
        });
      }

      // 6. Preset manager (Save, Load, Rename, Duplicate, Delete, Reset All)
      const pSel = host.querySelector("#rd-preset-sel");
      const pName = host.querySelector("#rd-preset-name");
      if (pSel) pSel.addEventListener("change", () => {
        ui.selectedPresetId = pSel.value;
        const found = presets.find((p) => p.preset_id === ui.selectedPresetId);
        if (found && pName) pName.value = found.name;
      });
      const pApply = host.querySelector("#rd-preset-apply");
      if (pApply) pApply.addEventListener("click", () => {
        const found = presets.find((p) => p.preset_id === (pSel && pSel.value));
        if (!found) { toast("Select a saved preset first."); return; }
        const keepIds = cfg.selected_finding_ids;
        Object.assign(cfg, _defaultConfig(), found.config || {}, { selected_finding_ids: keepIds });
        ui.selectedPresetId = found.preset_id;
        _renderShell();
        _schedulePreview(150);
        toast(`Applied preset "${found.name}"`);
      });
      const pSave = host.querySelector("#rd-preset-save");
      if (pSave) pSave.addEventListener("click", async () => {
        const nm = (pName && pName.value.trim()) || `${_getActiveTemplate().name} Custom`;
        try {
          const saved = await apiPost("/api/docs/designer/presets", { name: nm, config: cfg });
          const lr = await apiGet("/api/docs/designer/presets", { force: true });
          presets = lr.presets || [];
          ui.selectedPresetId = saved.preset_id;
          _renderPresetSelect();
          toast(`Saved preset "${saved.name}"`);
        } catch (e) { toast(`Save preset failed: ${e.message}`); }
      });
      const pRename = host.querySelector("#rd-preset-rename");
      if (pRename) pRename.addEventListener("click", async () => {
        const pidSel = pSel && pSel.value;
        const nm = pName && pName.value.trim();
        if (!pidSel || !nm) { toast("Select a preset and enter a new name."); return; }
        try {
          const resp = await fetch(`/api/docs/designer/presets/${encodeURIComponent(pidSel)}`, {
            method: "PATCH",
            headers: _authHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify({ name: nm }),
          });
          if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
          const lr = await apiGet("/api/docs/designer/presets", { force: true });
          presets = lr.presets || [];
          _renderPresetSelect();
          toast(`Renamed preset to "${nm}"`);
        } catch (e) { toast(`Rename failed: ${e.message}`); }
      });
      const pDup = host.querySelector("#rd-preset-dup");
      if (pDup) pDup.addEventListener("click", async () => {
        const pidSel = (pSel && pSel.value) || ui.selectedPresetId;
        if (!pidSel) { toast("Select a preset to duplicate."); return; }
        try {
          const dup = await apiPost(`/api/docs/designer/presets/${encodeURIComponent(pidSel)}/duplicate`, {});
          const lr = await apiGet("/api/docs/designer/presets", { force: true });
          presets = lr.presets || [];
          ui.selectedPresetId = dup.preset_id;
          _renderPresetSelect();
          toast(`Duplicated preset "${dup.name}"`);
        } catch (e) { toast(`Duplicate failed: ${e.message}`); }
      });
      const pDel = host.querySelector("#rd-preset-del");
      if (pDel) pDel.addEventListener("click", async () => {
        const pidSel = (pSel && pSel.value) || ui.selectedPresetId;
        if (!pidSel) { toast("Select a preset to delete."); return; }
        try {
          const resp = await fetch(`/api/docs/designer/presets/${encodeURIComponent(pidSel)}`, {
            method: "DELETE",
            headers: _authHeaders({}),
          });
          if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
          const lr = await apiGet("/api/docs/designer/presets", { force: true });
          presets = lr.presets || [];
          ui.selectedPresetId = "";
          _renderPresetSelect();
          toast("Deleted custom preset.");
        } catch (e) { toast(`Delete failed: ${e.message}`); }
      });
      const pReset = host.querySelector("#rd-preset-reset");
      if (pReset) pReset.addEventListener("click", () => {
        Object.assign(cfg, _defaultConfig());
        ui.selectedPresetId = "";
        _renderShell();
        _schedulePreview(150);
        toast("Reset Report Designer to default settings.");
      });

      // Snapshot Refresh & Publish Version
      const btnSnapRef = host.querySelector("#rd-btn-refresh-snap");
      if (btnSnapRef) btnSnapRef.addEventListener("click", async () => {
        btnSnapRef.disabled = true;
        try {
          snapshotData = await apiPost(`/api/docs/designer/project/${encodeURIComponent(pid)}/snapshot/refresh`, {});
          _renderShell();
          _schedulePreview(100);
          toast(`Refreshed immutable snapshot (${snapshotData.findings_count} findings).`);
        } catch (e) {
          toast(`Snapshot refresh failed: ${e.message}`);
          btnSnapRef.disabled = false;
        }
      });

      const btnPub = host.querySelector("#rd-btn-publish");
      if (btnPub) btnPub.addEventListener("click", async () => {
        if (!ui.previewMeta || !ui.previewMeta.preview_id) { toast("Wait for preview to finish first."); return; }
        btnPub.disabled = true;
        try {
          const res = await apiPost(`/api/docs/designer/finalize/${encodeURIComponent(ui.previewMeta.preview_id)}`, {});
          toast(`Published versioned report ${res.document_id} (v${res.version}, Ed25519 signed).`);
          if (typeof ctx.onPublished === "function") {
            ctx.onPublished(res);
          }
        } catch (e) {
          toast(`Publish failed: ${e.message}`);
        } finally {
          btnPub.disabled = false;
        }
      });

      // Preview mode switcher & navigation controls
      host.querySelectorAll("[data-rd-mode]").forEach((b) => {
        b.addEventListener("click", () => {
          ui.previewMode = b.getAttribute("data-rd-mode");
          _renderActivePreviewSurface();
        });
      });
      const btnRef = host.querySelector("#rd-btn-force-refresh");
      if (btnRef) btnRef.addEventListener("click", () => _runPreview({ forceRefresh: true }));

      const stageEl = host.querySelector("#rd-canvas-stage");
      const railEl = host.querySelector("#rd-thumb-rail");
      const btnPrev = host.querySelector("#rd-pdf-prev");
      if (btnPrev) btnPrev.addEventListener("click", () => {
        if (_activePdfDoc && ui.pdfPage > 1) { ui.pdfPage--; _drawPdfPage(stageEl, railEl); }
      });
      const btnNext = host.querySelector("#rd-pdf-next");
      if (btnNext) btnNext.addEventListener("click", () => {
        if (_activePdfDoc && ui.pdfPage < _activePdfDoc.numPages) { ui.pdfPage++; _drawPdfPage(stageEl, railEl); }
      });
      const btnZOut = host.querySelector("#rd-zoom-out");
      if (btnZOut) btnZOut.addEventListener("click", () => {
        ui.fitMode = "custom"; ui.pdfZoom = Math.max(0.35, Number((ui.pdfZoom - 0.15).toFixed(2))); _drawPdfPage(stageEl, railEl);
      });
      const btnZIn = host.querySelector("#rd-zoom-in");
      if (btnZIn) btnZIn.addEventListener("click", () => {
        ui.fitMode = "custom"; ui.pdfZoom = Math.min(2.0, Number((ui.pdfZoom + 0.15).toFixed(2))); _drawPdfPage(stageEl, railEl);
      });
      const btnFitW = host.querySelector("#rd-fit-width");
      if (btnFitW) btnFitW.addEventListener("click", () => { ui.fitMode = "width"; _drawPdfPage(stageEl, railEl); });
      const btnFitP = host.querySelector("#rd-fit-page");
      if (btnFitP) btnFitP.addEventListener("click", () => { ui.fitMode = "page"; _drawPdfPage(stageEl, railEl); });
      const btnFs = host.querySelector("#rd-btn-fullscreen");
      const previewShell = host.querySelector("#rd-preview-shell");
      const setFullscreen = (on) => {
        ui.fullscreen = Boolean(on);
        if (previewShell) previewShell.classList.toggle("fullscreen", ui.fullscreen);
        if (btnFs) btnFs.textContent = ui.fullscreen ? "Exit Fullscreen" : "Fullscreen";
        if (ui.previewMode === "pdf" && _activePdfDoc) setTimeout(() => _drawPdfPage(stageEl, railEl), 80);
      };
      if (btnFs) btnFs.addEventListener("click", () => setFullscreen(!ui.fullscreen));
      if (_fsEscHandler) document.removeEventListener("keydown", _fsEscHandler);
      _fsEscHandler = (ev) => {
        if (ev.key === "Escape" && ui.fullscreen) {
          ev.preventDefault();
          setFullscreen(false);
        }
      };
      document.addEventListener("keydown", _fsEscHandler);

      // Direct multi-format export buttons
      host.querySelectorAll("[data-rd-export]").forEach((btn) => {
        btn.addEventListener("click", () => _downloadExport(btn.getAttribute("data-rd-export")));
      });
    }

    _renderShell();
    await _runPreview();
  }

  window.StrixReportDesigner = {
    renderReportDesigner,
    dispose: disposeDesigner,
  };
})();
