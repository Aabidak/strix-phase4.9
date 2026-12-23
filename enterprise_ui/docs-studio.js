/* ============================================================================
   STRIX ENTERPRISE — PHASE 6.9.3 UNIFIED DOCUMENTATION STUDIO
   Single crisp underline tab bar · Slim summary strip · All 7 verified export
   formats (PDF, HTML, SARIF 2.1.0, DOCX, JSON Snapshot, Evidence Pack, Signed
   Manifest) via authenticated Blob fetch · PDF.js v5.4.624 Thumbnail Rail +
   Selectable TextLayer + In-Document Search + Abortable Render + Full Disposal
   ============================================================================ */
(function () {
  "use strict";

  let _echartsPromise = null;
  let _pdfjsPromise = null;
  let _designerScriptPromise = null;
  let _activePdfLoadingTask = null;
  let _activePdfInstance = null;
  let _activeRenderTask = null;
  let _activeTextLayer = null;
  let _activeTables = [];
  let _drawerPdfLoadingTask = null;
  let _drawerPdfInstance = null;
  let _drawerPdfRenderTask = null;
  let _activeStudioSwitchTab = null;
  const _pdfTextCache = new Map();

  function _escMd(v) {
    return String(v == null ? "" : v)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function _inlineMd(escapedLine) {
    return escapedLine
      .replace(/`([^`\n]+)`/g, '<code style="background:var(--surface-input);padding:1px 4px;border-radius:3px;font-size:11.5px;">$1</code>')
      .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
  }

  function renderSafeMarkdownHtml(rawText) {
    const src = String(rawText || "").replace(/\r\n/g, "\n");
    const lines = src.split("\n");
    const out = [];
    let i = 0;
    while (i < lines.length) {
      const ln = lines[i];
      const fm = /^\s*(`{3,})([^\n`]*)$/.exec(ln);
      if (fm) {
        const fence = fm[1];
        const closeRe = new RegExp(`^\\s*` + "`".repeat(fence.length) + `+\\s*$`);
        const codeLines = [];
        i++;
        while (i < lines.length && !closeRe.test(lines[i])) {
          codeLines.push(_escMd(lines[i]));
          i++;
        }
        i++;
        out.push(`<pre class="mono" style="white-space:pre-wrap;overflow-x:auto;font-size:11.5px;background:var(--surface-input);padding:10px 12px;border-radius:6px;border:1px solid var(--border-default);margin:8px 0;">${codeLines.join("\n")}</pre>`);
        continue;
      }
      if (/^\s*\|.+\|\s*$/.test(ln) && i + 1 < lines.length && /^\s*\|[\s:|\-]+\|\s*$/.test(lines[i + 1])) {
        const splitCells = (row) => row.trim().replace(/^\||\|$/g, "").split("|").map((c) => _inlineMd(_escMd(c.trim())));
        const hdr = splitCells(ln);
        i += 2;
        const bodyRows = [];
        while (i < lines.length && /^\s*\|.+\|\s*$/.test(lines[i])) {
          bodyRows.push(splitCells(lines[i]));
          i++;
        }
        out.push(
          `<div style="overflow-x:auto;margin:8px 0;"><table class="data-table" style="font-size:12px;"><thead><tr>${hdr.map((h) => `<th>${h}</th>`).join("")}</tr></thead><tbody>${bodyRows.map((r) => `<tr>${r.map((c) => `<td>${c}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`
        );
        continue;
      }
      const hm = /^(#{1,4})\s+(.*)$/.exec(ln);
      if (hm) {
        const lvl = hm[1].length;
        const sz = lvl === 1 ? "18px" : lvl === 2 ? "15px" : lvl === 3 ? "13.5px" : "12.5px";
        out.push(`<h${lvl} style="font-size:${sz};margin:12px 0 6px;border-bottom:${lvl <= 2 ? "1px solid var(--border-subtle)" : "0"};padding-bottom:${lvl <= 2 ? "4px" : "0"};">${_inlineMd(_escMd(hm[2]))}</h${lvl}>`);
        i++;
        continue;
      }
      if (/^\s*---+\s*$/.test(ln)) {
        out.push(`<hr style="border:0;border-top:1px solid var(--border-default);margin:10px 0;" />`);
        i++;
        continue;
      }
      if (/^\s*>\s?/.test(ln)) {
        const qLines = [];
        while (i < lines.length && /^\s*>\s?/.test(lines[i])) {
          qLines.push(_inlineMd(_escMd(lines[i].replace(/^\s*>\s?/, ""))));
          i++;
        }
        out.push(`<blockquote style="border-left:3px solid var(--accent-primary,#38bdf8);margin:8px 0;padding:4px 10px;color:var(--text-secondary);background:var(--surface-secondary);">${qLines.join("<br />")}</blockquote>`);
        continue;
      }
      if (/^\s*[-*]\s+/.test(ln)) {
        const items = [];
        while (i < lines.length && /^\s*[-*]\s+/.test(lines[i])) {
          items.push(`<li>${_inlineMd(_escMd(lines[i].replace(/^\s*[-*]\s+/, "")))}</li>`);
          i++;
        }
        out.push(`<ul style="margin:6px 0 8px 18px;font-size:12.5px;line-height:1.5;">${items.join("")}</ul>`);
        continue;
      }
      if (/^\s*\d+\.\s+/.test(ln)) {
        const items = [];
        while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
          items.push(`<li>${_inlineMd(_escMd(lines[i].replace(/^\s*\d+\.\s+/, "")))}</li>`);
          i++;
        }
        out.push(`<ol style="margin:6px 0 8px 18px;font-size:12.5px;line-height:1.5;">${items.join("")}</ol>`);
        continue;
      }
      if (!ln.trim()) {
        i++;
        continue;
      }
      out.push(`<p style="margin:4px 0 7px;font-size:12.5px;line-height:1.55;">${_inlineMd(_escMd(ln))}</p>`);
      i++;
    }
    return `<div class="ds-md-rendered" style="word-break:break-word;">${out.join("")}</div>`;
  }

  window.StrixMarkdownPreview = { toHtml: renderSafeMarkdownHtml };

  function _disposeDrawerPdf() {
    if (_drawerPdfRenderTask) {
      try { _drawerPdfRenderTask.cancel(); } catch (_) {}
      _drawerPdfRenderTask = null;
    }
    if (_drawerPdfLoadingTask) {
      try { _drawerPdfLoadingTask.destroy(); } catch (_) {}
      _drawerPdfLoadingTask = null;
    }
    if (_drawerPdfInstance) {
      try { _drawerPdfInstance.destroy(); } catch (_) {}
      _drawerPdfInstance = null;
    }
  }

  const EXPORT_FORMATS_9 = [
    { fmt: "pdf", label: "PDF", ext: "pdf" },
    { fmt: "docx", label: "DOCX", ext: "docx" },
    { fmt: "html", label: "HTML", ext: "html" },
    { fmt: "md", label: "Markdown", ext: "md" },
    { fmt: "json", label: "Canonical JSON", ext: "json" },
    { fmt: "sarif", label: "SARIF 2.1.0", ext: "sarif.json" },
    { fmt: "evidence_zip", label: "Evidence Pack ZIP", ext: "evidence_pack.zip" },
    { fmt: "manifest", label: "Signed Manifest", ext: "manifest.json" },
    { fmt: "bundle_zip", label: "Bundle ZIP", ext: "bundle.zip" },
  ];

  function loadECharts() {
    if (window.echarts) return Promise.resolve(window.echarts);
    if (!_echartsPromise) {
      _echartsPromise = new Promise((resolve, reject) => {
        const s = document.createElement("script");
        s.src = "/api/docs/vendor/echarts/echarts.min.js";
        s.onload = () => (window.echarts ? resolve(window.echarts) : reject(new Error("ECharts unavailable")));
        s.onerror = () => reject(new Error("Failed to load local ECharts"));
        document.head.appendChild(s);
      });
    }
    return _echartsPromise;
  }

  function loadPdfJs() {
    if (window._strixPdfJs) return Promise.resolve(window._strixPdfJs);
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

  function _cssVar(name, fallback) {
    try {
      const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
      return v || fallback;
    } catch (_) {
      return fallback;
    }
  }

  function _icon(name, size) {
    return (window.StrixIcons && typeof window.StrixIcons.svg === "function")
      ? window.StrixIcons.svg(name, size || 13)
      : "";
  }

  function _disposeTables() {
    _activeTables.forEach((t) => { try { t && t.destroy && t.destroy(); } catch (_) {} });
    _activeTables = [];
  }

  function _cancelPdfRender() {
    if (_activeRenderTask) {
      try { _activeRenderTask.cancel(); } catch (_) {}
      _activeRenderTask = null;
    }
    if (_activeTextLayer && typeof _activeTextLayer.cancel === "function") {
      try { _activeTextLayer.cancel(); } catch (_) {}
      _activeTextLayer = null;
    }
  }

  function _disposePdf() {
    _cancelPdfRender();
    if (_activePdfLoadingTask) {
      try { _activePdfLoadingTask.destroy(); } catch (_) {}
      _activePdfLoadingTask = null;
    }
    if (_activePdfInstance) {
      try { _activePdfInstance.destroy(); } catch (_) {}
      _activePdfInstance = null;
    }
  }

  function loadReportDesigner() {
    if (window.StrixReportDesigner) return Promise.resolve(window.StrixReportDesigner);
    if (!_designerScriptPromise) {
      _designerScriptPromise = new Promise((resolve, reject) => {
        const s = document.createElement("script");
        s.src = "/enterprise-ui/report-designer.js?v=1.0.7";
        s.onload = () => (window.StrixReportDesigner ? resolve(window.StrixReportDesigner) : reject(new Error("Report Designer unavailable")));
        s.onerror = () => reject(new Error("Failed to load Report Designer module"));
        document.head.appendChild(s);
      });
    }
    return _designerScriptPromise;
  }

  function _disposeStudio() {
    _disposeDrawerPdf();
    _disposePdf();
    _disposeTables();
    if (window.StrixP610VisualIntel && typeof window.StrixP610VisualIntel.dispose === "function") {
      try { window.StrixP610VisualIntel.dispose(); } catch (_) {}
    }
    if (window.StrixReportDesigner && typeof window.StrixReportDesigner.dispose === "function") {
      try { window.StrixReportDesigner.dispose(); } catch (_) {}
    }
    if (window.StrixCharts && window.StrixCharts.disposeAll) {
      try { window.StrixCharts.disposeAll(); } catch (_) {}
    }
  }

  function _redDoc(v) {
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

  function _sevBadge(sev, esc) {
    const s = String(sev || "info").toLowerCase();
    const cls = ["critical", "high", "medium", "low", "info"].includes(s) ? `sev-${s}` : "sev-info";
    return `<span class="badge ${cls}">${esc(s.toUpperCase())}</span>`;
  }

  function _verBadge(st, esc) {
    const s = String(st || "unverified").toLowerCase();
    const map = {
      confirmed: "st-verified",
      unverified: "st-pending",
      inconclusive: "st-review",
      false_positive: "st-muted",
      interrupted_review: "st-error",
    };
    const cls = map[s] || "st-muted";
    return `<span class="badge ${cls}">${esc(s.replace(/_/g, " "))}</span>`;
  }

  async function _downloadDocFormat(docId, fmt, ext, toast) {
    if (!docId) return;
    const url = `/api/docs/document/${encodeURIComponent(docId)}/file?fmt=${encodeURIComponent(fmt)}&download=1`;
    try {
      const hdrs = (window.StrixAuth && window.StrixAuth.buildHeaders) ? window.StrixAuth.buildHeaders({}, false) : {};
      const resp = await fetch(url, { headers: hdrs });
      if (!resp.ok) {
        const txt = await resp.text().catch(() => "");
        throw new Error(`HTTP ${resp.status}${txt ? `: ${txt.slice(0, 120)}` : ""}`);
      }
      const blob = await resp.blob();
      const cd = resp.headers.get("Content-Disposition") || "";
      const cm = /filename="([^"]+)"/i.exec(cd);
      const fname = cm ? cm[1] : `${docId}.${ext}`;
      const objUrl = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = objUrl;
      a.download = fname;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(objUrl), 2500);
      if (toast) toast(`Downloaded ${fname} (${_fmtBytes(blob.size)})`);
    } catch (e) {
      if (toast) toast(`Export ${fmt.toUpperCase()} unavailable: ${e.message}`);
    }
  }

  async function renderDocumentationCenter(ctx) {
    const { container, state, apiGet, apiPost, invalidateCache, esc, fmtTime, openDrawer, toast } = ctx;
    _disposeStudio();
    container.classList.remove("flush");
    const _cleanSessionId = (v) => {
      const s = String(v || "").trim();
      return (!s || s === "—" || s.toUpperCase() === "UNKNOWN" || s.toUpperCase() === "N/A") ? "" : s;
    };
    let pid = _cleanSessionId(state.projectId || "");
    if (!pid && !state.overview) {
      // Brief wait (<= 1200ms) on cold boot for shell hydration only — never cross-select another project!
      const tWait = Date.now();
      while (!pid && !state.overview && (Date.now() - tWait) < 1200) {
        await new Promise((r) => setTimeout(r, 80));
        if (ctx.renderToken !== undefined && state && ctx.renderToken !== state.renderToken) return;
        pid = _cleanSessionId(state.projectId || "");
      }
    }
    const forceOpt = ctx._forceFresh ? { force: true } : undefined;
    const effPid = pid;
    const encEffPid = encodeURIComponent(effPid);

    // Paint lightweight Studio header immediately so perceived navigation is instant
    container.innerHTML = `
      <div class="page-header ds-studio-header">
        <div>
          <h1 class="page-title">Documentation Studio</h1>
          <p class="page-subtitle">Canonical reports, 9 verified exports, PDF.js viewer, FTS5 search &amp; Ed25519 manifest integrity</p>
        </div>
        <div class="u-text-xs u-muted mono">${effPid ? esc(_redDoc(effPid)) : "Standby"} · Loading…</div>
      </div>
    `;

    const _catchDoc = (fb) => (err) => {
      if (err && (err.name === "AbortError" || err.code === 20 || /aborted/i.test(String(err.message || "")))) throw err;
      return typeof fb === "function" ? fb(err) : fb;
    };
    const [libRes, tmplRes, legacyRes, wsRes] = await Promise.all([
      apiGet(`/api/docs/library?limit=50${effPid ? `&project_id=${encEffPid}` : ""}`, forceOpt).catch(_catchDoc(() => ({ documents: [], recent_jobs: [], failed_jobs: [], storage_stats: {} }))),
      apiGet("/api/docs/templates").catch(_catchDoc(() => ({ profiles: [], appearances: [] }))),
      apiGet(`/api/ui/reports?project_id=${encEffPid}`, forceOpt).catch(_catchDoc(() => ({ reports: [] }))),
      effPid ? apiGet(`/api/docs/project/${encEffPid}/workspace`, forceOpt).catch(_catchDoc(() => null)) : Promise.resolve(null),
    ]);
    if (ctx.renderToken !== undefined && state && ctx.renderToken !== state.renderToken) return;

    const docs = libRes.documents || [];
    const failedJobs = (libRes.failed_jobs || []).filter((j) => !effPid || !j.project_id || j.project_id === effPid);
    const recentJobs = (libRes.recent_jobs || []).filter((j) => !effPid || !j.project_id || j.project_id === effPid);
    const stats = libRes.storage_stats || {};
    const profiles = tmplRes.profiles || [];
    const appearances = tmplRes.appearances || [];
    const legacyReps = legacyRes.reports || [];

    const snap = (wsRes && wsRes.snapshot) || {};
    const findings = snap.finding_records || [];
    const evRefs = snap.evidence_references || [];
    const evStat = snap.evidence_integrity_status || {};
    const comp = snap.applicable_compliance_references || {};
    const rems = snap.remediation_recommendations || [];
    const sevDist = snap.severity_distribution || {};
    const verDist = snap.verification_distribution || {};
    const versions = (wsRes && wsRes.versions) || [];
    const validWsDoc = (wsRes && wsRes.latest_document && wsRes.latest_document.artifact_available !== false)
      ? wsRes.latest_document
      : versions.find((d) => d && d.artifact_available === true) || null;
    // Strict project isolation: NEVER substitute another project's report into Exports (9) or PDF Viewer!
    const primaryDoc = validWsDoc;
    const primaryDocId = (primaryDoc && primaryDoc.document_id) || "";
    const primaryIsPlatformFallback = false;

    const ctfWriteupRows = legacyReps.filter((r) => String((r && r.rel_path) || "").startsWith("ctf_session/"));
    const otherDeliverableRows = legacyReps.filter((r) => !String((r && r.rel_path) || "").startsWith("ctf_session/"));
    const legacyByRelPath = new Map(legacyReps.map((r) => [String((r && r.rel_path) || ""), r]));
    const UNIFIED_TABS = [
      ["overview", "Overview"],
      ["designer", "Report Designer"],
      ...(ctfWriteupRows.length > 0 ? [["ctf_writeups", `CTF Writeups (${ctfWriteupRows.length})`]] : []),
      ["findings", `Findings (${findings.length})`],
      ["evidence", `Evidence (${evRefs.length})`],
      ["compliance", "Compliance"],
      ["remediation", `Remediation (${rems.length})`],
      ["analytics", "Analytics"],
      ["pdf", "PDF Viewer"],
      ["history", `History (${versions.length})`],
      ["archive", "Archive"],
      ["library", `Library (${docs.length})`],
      ...(otherDeliverableRows.length > 0 || ctfWriteupRows.length === 0
        ? [["legacy", otherDeliverableRows.length > 0 ? `Deliverables (${otherDeliverableRows.length})` : "Legacy (0)"]]
        : []),
    ];
    const validTabIds = new Set(UNIFIED_TABS.map(([id]) => id));
    const desiredGlobalTab = window.__strixDesiredStudioTab ? String(window.__strixDesiredStudioTab) : "";
    if (window.__strixDesiredStudioTab) window.__strixDesiredStudioTab = "";
    const requestedTab = desiredGlobalTab || ((state && state.docsInitialTab) ? String(state.docsInitialTab) : "");
    if (state && state.docsInitialTab) state.docsInitialTab = "";
    const requestedPdfDocId = (state && state.docsInitialPdfDocId) ? String(state.docsInitialPdfDocId) : "";
    if (state && state.docsInitialPdfDocId) state.docsInitialPdfDocId = "";
    const initTabCandidate = requestedTab || (wsRes ? "overview" : "library");
    const activeState = {
      tab: validTabIds.has(initTabCandidate) ? initTabCandidate : (wsRes ? "overview" : "library"),
      searchQuery: "",
      profileFilter: "",
      libraryScope: effPid ? "session" : "all",
      pdfDocId: requestedPdfDocId || primaryDocId,
      pdfPage: 1,
      pdfScale: 1.15,
      pdfSearch: "",
      pdfMatchPages: [],
      pdfMatchIdx: 0,
    };

    container.innerHTML = `
      <div class="page-header ds-studio-header${activeState.tab === "designer" ? " ds-compact-designer" : ""}" id="ds-page-header">
        <div>
          <h1 class="page-title">${activeState.tab === "designer" ? "Documentation Studio — Report Designer" : "Documentation Studio"}</h1>
          <p class="page-subtitle ds-sub-hide-designer">Canonical reports, 9 verified exports, PDF.js viewer with thumbnails &amp; selectable text, FTS5 search &amp; Ed25519 manifest integrity</p>
        </div>
        <div class="page-actions ds-hide-on-designer u-flex-wrap u-items-center u-gap-2">
          <select id="doc-profile-sel" class="form-input" aria-label="Document Profile">
            ${profiles.map((p) => `<option value="${esc(p.id)}">${esc(p.title)}</option>`).join("")}
          </select>
          <select id="doc-app-sel" class="form-input" aria-label="PDF Appearance">
            ${appearances.map((a) => `<option value="${esc(a.id)}">${esc(a.name)}</option>`).join("")}
          </select>
          <label class="u-flex u-items-center u-gap-1 u-text-sm" style="cursor:pointer;">
            <input type="checkbox" id="doc-include-docx" checked />
            <span>DOCX</span>
          </label>
          <button type="button" class="btn btn-primary btn-sm" id="btn-doc-generate">${_icon("file-text", 13)} <span>Generate Report</span></button>
        </div>
      </div>

      ${failedJobs.length ? `
        <div class="notice-warn ds-hide-on-designer u-flex-wrap u-items-center u-justify-between u-gap-2">
          <span><strong>${failedJobs.length} Failed / Interrupted Documentation Job(s)</strong> — Prior published documents remain intact.</span>
          <button type="button" class="btn btn-sm" id="btn-doc-recover">Recover Interrupted Jobs</button>
        </div>
      ` : ""}

      <!-- Slim Summary Strip (collapsed on Report Designer tab for maximum canvas space) -->
      <div class="ds-summary-strip ds-hide-on-designer" role="region" aria-label="Documentation summary metrics">
        <span class="ds-summary-metric"><span>Session:</span> <strong class="mono">${esc(effPid ? _redDoc(effPid) : "Standby (No Session Selected)")}</strong></span>
        <span class="ds-summary-metric"><span>Canonical Findings:</span> <strong>${findings.length}</strong> <span class="u-muted">(${verDist.confirmed || 0} verified · ${verDist.unverified || 0} unv · ${verDist.inconclusive || 0} inc · ${verDist.false_positive || 0} FP · ${verDist.interrupted_review || 0} intr)</span></span>
        <span class="ds-summary-metric"><span>Project Docs:</span> <strong>${versions.length}</strong> <span class="u-muted">· Platform Library: <strong>${esc(stats.indexed_documents || 0)}</strong> (${_fmtBytes(stats.total_indexed_bytes || 0)})</span></span>
        <span class="ds-summary-metric"><span>Evidence Completeness:</span> <strong>${evStat.completeness_pct ?? 0}%</strong></span>
      </div>

      <!-- All 9 Verified Export Formats (Authenticated Blob Fetch) -->
      <div class="ds-export-bar ds-hide-on-designer" role="region" aria-label="Report export formats">
        <span class="u-text-xs u-muted" style="font-weight:700;text-transform:uppercase;letter-spacing:0.04em;">${_icon("download", 12)} Exports (9):</span>
        ${primaryDocId ? `<span class="mono u-text-xs u-muted" title="${esc(primaryDocId)}">${esc(primaryDocId.length > 28 ? primaryDocId.slice(0, 28) + "…" : primaryDocId)}${primaryIsPlatformFallback ? " · verified on-disk" : ""}</span>` : ""}
        ${primaryDocId ? EXPORT_FORMATS_9.map((x) => `
          <button type="button" class="btn btn-sm" data-ds-export="${esc(x.fmt)}" data-ds-ext="${esc(x.ext)}" title="Download verified ${esc(x.label)} for ${esc(primaryDocId)}">
            ${esc(x.label)}
          </button>
        `).join("") : (effPid
          ? `<span class="u-text-sm u-muted">No published report yet for <strong class="mono">${esc(_redDoc(effPid))}</strong> — click <strong>Generate Report</strong> above or use <strong>Report Designer</strong> for instant preview &amp; download.</span><button type="button" class="btn btn-sm btn-primary" id="btn-ds-empty-open-designer">Open Report Designer</button>`
          : `<span class="u-text-sm u-muted">Standby — No CTF session selected. Select an active or historical session, or open <strong>Report Designer</strong> for template preview &amp; export.</span><button type="button" class="btn btn-sm btn-primary" id="btn-ds-empty-open-designer">Open Report Designer</button>`)}
        ${primaryDocId ? `<button type="button" class="btn btn-sm" id="btn-verify-primary-doc">${_icon("shield-check", 12)} <span>Verify Ed25519</span></button>` : ""}
      </div>

      <!-- Single Unified Underline Tab Bar -->
      <div class="ds-underline-tabs" id="ds-unified-tabs" role="tablist" aria-label="Documentation Studio Sections">
        ${UNIFIED_TABS.map(([id, lbl]) => `
          <button type="button" role="tab" id="ds-tab-${id}" aria-controls="ds-tab-panel" tabindex="${activeState.tab === id ? 0 : -1}" aria-selected="${activeState.tab === id}" class="ds-utab" data-ds-tab="${id}">${esc(lbl)}</button>
        `).join("")}
      </div>

      <div id="ds-tab-panel" class="ds-tab-panel" role="tabpanel" aria-labelledby="ds-tab-${activeState.tab}"></div>
    `;

    const panel = container.querySelector("#ds-tab-panel");

    async function verifyDocumentManifest(docId) {
      try {
        const v = await apiGet(`/api/docs/document/${encodeURIComponent(docId)}/verify`);
        openDrawer(`Ed25519 Manifest Verification — ${docId}`, `
          <div class="card">
            <p><strong>Status:</strong> <span class="badge ${v.valid ? "st-ok" : "st-error"}">${esc(v.status)}</span></p>
            <p><strong>Valid:</strong> <code>${esc(String(v.valid))}</code> · <strong>Ed25519 Signature Valid:</strong> <code>${esc(String(v.signature_valid))}</code></p>
            <p><strong>Signing Key ID:</strong> <code>${esc(v.key_id || "—")}</code></p>
            <p class="u-text-sm u-muted">Document signatures attest to artifact integrity only (<code>document_signature_proves_vulnerability_truth = false</code>).</p>
            ${(v.errors && v.errors.length) ? `<pre class="mono">${esc(v.errors.join("\n"))}</pre>` : ""}
          </div>
        `);
      } catch (e) {
        toast(`Verification failed: ${e.message}`);
      }
    }

    container.querySelectorAll("[data-ds-export]").forEach((btn) => {
      btn.addEventListener("click", () => {
        _downloadDocFormat(primaryDocId, btn.getAttribute("data-ds-export"), btn.getAttribute("data-ds-ext"), toast);
      });
    });

    const verifyPrimaryBtn = container.querySelector("#btn-verify-primary-doc");
    if (verifyPrimaryBtn) {
      verifyPrimaryBtn.addEventListener("click", () => verifyDocumentManifest(primaryDocId));
    }

    const recoverBtn = container.querySelector("#btn-doc-recover");
    if (recoverBtn) {
      recoverBtn.addEventListener("click", async () => {
        try {
          const r = await apiPost("/api/docs/jobs/recover", {});
          toast(`Recovery finished: ${r.recovered || 0} recovered, ${r.failed || 0} failed.`);
          renderDocumentationCenter(ctx);
        } catch (e) {
          toast(`Recovery error: ${e.message}`);
        }
      });
    }

    container.querySelector("#btn-doc-generate").addEventListener("click", async () => {
      if (!effPid) {
        toast("Select a project first to generate a report.");
        return;
      }
      const btn = container.querySelector("#btn-doc-generate");
      btn.disabled = true;
      btn.textContent = "Generating...";
      try {
        const profId = container.querySelector("#doc-profile-sel").value || "complete_technical";
        const appId = container.querySelector("#doc-app-sel").value || "enterprise_navy";
        const incDocx = Boolean((container.querySelector("#doc-include-docx") || {}).checked);
        const res = await apiPost("/api/docs/generate", {
          project_id: effPid,
          profile_id: profId,
          appearance_id: appId,
          include_docx: incDocx,
          include_sarif: true,
          force: true,
        });
        if (res.ok) {
          toast(`Published ${res.document_id} (v${res.version}, ${res.page_count || "rendered"} pages)`);
          if (typeof invalidateCache === "function") invalidateCache("/api/docs");
          if (state) {
            state.docsInitialTab = "pdf";
            if (res.document_id) state.docsInitialPdfDocId = res.document_id;
          }
          renderDocumentationCenter({ ...ctx, _forceFresh: true });
        } else {
          toast(`Generation failed: ${res.error || "unknown"}`);
        }
      } catch (e) {
        toast(`Generation error: ${e.message}`);
      } finally {
        btn.disabled = false;
        btn.innerHTML = `${_icon("file-text", 13)} <span>Generate Report</span>`;
      }
    });

    function switchTab(nextTab, extraOpts) {
      if (!validTabIds.has(nextTab)) return;
      _disposeStudio();
      if (extraOpts && extraOpts.pdfDocId) {
        activeState.pdfDocId = String(extraOpts.pdfDocId);
        activeState.pdfPage = 1;
      }
      activeState.tab = nextTab;
      container.querySelectorAll("[data-ds-tab]").forEach((b) => {
        const isAct = b.getAttribute("data-ds-tab") === nextTab;
        b.setAttribute("aria-selected", String(isAct));
        b.setAttribute("tabindex", isAct ? "0" : "-1");
      });
      const hdr = container.querySelector("#ds-page-header");
      if (hdr) {
        hdr.classList.toggle("ds-compact-designer", nextTab === "designer");
        const h1 = hdr.querySelector(".page-title");
        if (h1) h1.textContent = nextTab === "designer" ? "Documentation Studio — Report Designer" : "Documentation Studio";
      }
      container.querySelectorAll(".ds-hide-on-designer").forEach((el) => {
        el.style.display = nextTab === "designer" ? "none" : "";
      });
      if (panel) panel.setAttribute("aria-labelledby", `ds-tab-${nextTab}`);
      renderActiveTab();
    }
    _activeStudioSwitchTab = switchTab;
    // Sync initial compact state when opening directly on designer tab
    container.querySelectorAll(".ds-hide-on-designer").forEach((el) => {
      el.style.display = activeState.tab === "designer" ? "none" : "";
    });

    container.querySelectorAll("[data-ds-tab]").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.getAttribute("data-ds-tab")));
    });
    const emptyDesBtn = container.querySelector("#btn-ds-empty-open-designer");
    if (emptyDesBtn) {
      emptyDesBtn.addEventListener("click", () => switchTab("designer"));
    }

    function renderActiveTab() {
      const tab = activeState.tab;
      if (tab === "overview") {
        const pocCount = findings.filter((f) => Boolean(f.poc_description || f.poc_script_code)).length;
        panel.innerHTML = `
          <div class="card u-mb-3">
            <h2 class="card-title u-mb-3">Canonical Report Snapshot — ${esc((() => { const v = String(_redDoc(snap.project_id || effPid || "") || "").trim(); return (!v || v.toUpperCase() === "UNKNOWN") ? "No Active Session" : v; })())}</h2>
            ${snap.synthetic_demonstration ? `<div class="notice-warn u-mb-3"><strong>SYNTHETIC DEMONSTRATION DATA</strong> — Not a live production assessment.</div>` : ""}
            <div class="kpi-grid-4">
              <div class="kpi-card"><div class="kpi-label">Unique Findings</div><div class="kpi-value">${findings.length}</div><div class="kpi-sub">Deduplicated canonical count · <strong>${pocCount}</strong> with PoC</div></div>
              <div class="kpi-card"><div class="kpi-label">AG-12 Verified</div><div class="kpi-value">${verDist.confirmed || 0}</div><div class="kpi-sub">${verDist.unverified || 0} unverified · ${verDist.inconclusive || 0} inc · ${verDist.false_positive || 0} FP${verDist.interrupted_review ? ` · ${verDist.interrupted_review} intr` : ""}</div></div>
              <div class="kpi-card"><div class="kpi-label">Critical + High</div><div class="kpi-value">${(sevDist.critical || 0) + (sevDist.high || 0)}</div><div class="kpi-sub">Medium: ${sevDist.medium || 0} · Low: ${sevDist.low || 0}</div></div>
              <div class="kpi-card"><div class="kpi-label">Evidence Integrity</div><div class="kpi-value">${evStat.completeness_pct ?? 0}%</div><div class="kpi-sub">${evStat.total_evidence_references || 0} ref(s) · ${evStat.missing_count || 0} missing</div></div>
            </div>
            <div class="u-text-sm u-secondary">
              <strong>Report ID:</strong> <code class="mono">${esc(snap.report_id || "—")}</code> ·
              <strong>Snapshot SHA-256:</strong> <code class="mono">${esc(String(snap.snapshot_sha256 || "—").slice(0, 16))}</code> ·
              <strong>Status:</strong> <span class="badge st-ok">${esc(snap.report_generation_status || "READY")}</span> ·
              <strong>PoCs Recorded:</strong> <code class="mono">${pocCount} / ${findings.length}</code> ·
              <strong>Certification Claimed:</strong> <code>false</code>
            </div>
          </div>

          <div class="card">
            <div class="card-header" style="margin-bottom:6px;">
              <div>
                <h2 class="card-title">Report Designer — 10 Professional Templates (with Recorded PoCs)</h2>
                <p class="card-subtitle">Click any template below to launch live PDF/HTML/DOCX preview with custom colours, typography, PoC scripts &amp; Ed25519 manifest integrity</p>
              </div>
              <button type="button" class="btn btn-sm btn-primary" id="ds-ov-launch-designer">Open Report Designer</button>
            </div>
            <div id="ds-ov-tpl-showcase" class="ds-tpl-showcase">
              <div class="u-muted u-text-sm">Loading 10 template previews...</div>
            </div>
          </div>
        `;
        const openBtn = panel.querySelector("#ds-ov-launch-designer");
        if (openBtn) openBtn.addEventListener("click", () => switchTab("designer"));
        const gridEl = panel.querySelector("#ds-ov-tpl-showcase");
        if (gridEl) {
          apiGet("/api/docs/designer/templates?thumbnails=1").then((res) => {
            if (!panel.contains(gridEl)) return;
            const tpls = (res && res.templates) || [];
            if (!tpls.length) {
              gridEl.innerHTML = `<div class="u-muted u-text-sm">Templates ready inside Report Designer tab.</div>`;
              return;
            }
            gridEl.innerHTML = tpls.map((t) => `
              <button type="button" class="ds-tpl-mini" data-ds-launch-tpl="${esc(t.id)}" title="${esc(t.tagline || t.name)}">
                <div class="ds-tpl-mini-thumb">${t.thumbnail_svg || ""}</div>
                <div class="ds-tpl-mini-name">${esc(t.number)} · ${esc(t.name)}</div>
                <div class="ds-tpl-mini-sub">${t.is_dark ? "Dark Canvas" : "Light Canvas"}</div>
              </button>
            `).join("");
            gridEl.querySelectorAll("[data-ds-launch-tpl]").forEach((btn) => {
              btn.addEventListener("click", () => {
                if (state) state.designerPreselectedTemplate = btn.getAttribute("data-ds-launch-tpl");
                switchTab("designer");
              });
            });
          }).catch(() => {
            if (panel.contains(gridEl)) gridEl.innerHTML = `<div class="u-muted u-text-sm">Click "Open Report Designer" to browse all 10 templates.</div>`;
          });
        }
        return;
      }

      if (tab === "findings") {
        panel.innerHTML = `
          <div class="card">
            <div class="u-flex-wrap u-gap-1 u-mb-2" role="group" aria-label="Filter by verification disposition">
              <button type="button" class="btn btn-sm btn-primary" data-ver-pill="">All (${findings.length})</button>
              <button type="button" class="btn btn-sm" data-ver-pill="confirmed">Verified (${verDist.confirmed || 0})</button>
              <button type="button" class="btn btn-sm" data-ver-pill="unverified">Not Verified (${verDist.unverified || 0})</button>
              <button type="button" class="btn btn-sm" data-ver-pill="inconclusive">Inconclusive (${verDist.inconclusive || 0})</button>
              ${(verDist.interrupted_review || 0) ? `<button type="button" class="btn btn-sm" data-ver-pill="interrupted_review">Interrupted (${verDist.interrupted_review})</button>` : ""}
              <button type="button" class="btn btn-sm" data-ver-pill="false_positive">False Positives (${verDist.false_positive || 0})</button>
            </div>
            <div id="ds-findings-sdt"></div>
          </div>
        `;
        const _bkOrder = { confirmed: 0, unverified: 1, inconclusive: 2, interrupted_review: 3, false_positive: 4 };
        const openFinding = (f) => {
          openDrawer(`${f.finding_id} — ${f.title}`, `
            <div class="u-flex-wrap u-gap-2 u-mb-3">${_sevBadge(f.calibrated_severity || f.severity, esc)} ${(f.original_severity && f.calibrated_severity && f.original_severity !== f.calibrated_severity) ? `<span class="badge st-info" title="${esc(f.severity_calibration_reason || "Calibrated severity")}">Orig: ${esc(f.original_severity)} -&gt; ${esc(f.calibrated_severity)}</span>` : ""} ${_verBadge(f.verification_bucket, esc)} <span class="badge">${esc(f.cwe || "Unmapped")}</span></div>
            <p><strong>Component:</strong> <code class="mono">${esc(_redDoc(f.affected_component || "—"))}</code></p>
            <p><strong>Reviewer Attribution:</strong> <code class="mono">${esc(f.independent_reviewer_attribution || "Unassigned")}</code></p>
            <p><strong>Technical Description:</strong><br>${esc(_redDoc(f.technical_description || "Not provided"))}</p>
            <p><strong>Recorded Observations:</strong><br>${esc(_redDoc(f.recorded_observations || "None recorded"))}</p>
            <p><strong>${f.verification_bucket === "false_positive" ? "False Positive Rejection Rationale" : "Reviewer Conclusion"}:</strong><br>${esc(_redDoc(f.reviewer_conclusion || "Pending independent review"))}</p>
            ${f.verification_bucket !== "false_positive" ? `<p><strong>Remediation Guidance:</strong><br>${esc(_redDoc(f.remediation_guidance || "—"))}</p>` : ""}
            <p><strong>Evidence References (${esc(f.evidence_integrity_state)}):</strong><br><code class="mono">${esc(_redDoc((f.evidence_references || []).join(", ") || "None recorded"))}</code></p>
          `);
        };
        const sortedAll = findings.slice().sort((a, b) => ((_bkOrder[a.verification_bucket] ?? 9) - (_bkOrder[b.verification_bucket] ?? 9)));
        let tbl = null;
        if (window.StrixDataTable) {
          tbl = window.StrixDataTable.render(panel.querySelector("#ds-findings-sdt"), {
            id: "ds-fnd-tbl",
            ariaLabel: "Canonical report findings",
            searchPlaceholder: "Filter findings by title, ID, component, CWE, rationale...",
            pageSize: 50,
            viewportHeight: 480,
            columns: [
              { key: "finding_id", label: "ID", mono: true },
              { key: "title", label: "Title & Component", render: (f) => `<strong>${esc(_redDoc(f.title))}</strong><div class="mono u-text-xs u-muted">${esc(_redDoc(f.affected_component || "—"))}</div>` },
              { key: "severity", label: "Severity", render: (f) => `${_sevBadge(f.calibrated_severity || f.severity, esc)}${(f.original_severity && f.calibrated_severity && f.original_severity !== f.calibrated_severity) ? `<div class="u-text-xs u-muted" title="${esc(f.severity_calibration_reason || "")}">raw: ${esc(f.original_severity)}</div>` : ""}` },
              { key: "verification_bucket", label: "Disposition", render: (f) => _verBadge(f.verification_bucket, esc) },
              { key: "cwe", label: "CWE", mono: true, render: (f) => esc(f.cwe || "—") },
              { key: "evidence_references", label: "Evidence", align: "right", mono: true, sortValue: (f) => (f.evidence_references || []).length, render: (f) => `${(f.evidence_references || []).length} ref(s)` },
              { key: "reviewer_conclusion", label: "Conclusion", render: (f) => `<span class="u-text-sm">${esc(_redDoc((f.reviewer_conclusion || f.unverified_claim_notice || "Verified by AG-12").slice(0, 110)))}</span>` },
            ],
            rows: sortedAll,
            onRowClick: openFinding,
          });
          if (tbl) _activeTables.push(tbl);
        }
        panel.querySelectorAll("[data-ver-pill]").forEach((p) => {
          p.addEventListener("click", () => {
            const vr = p.getAttribute("data-ver-pill") || "";
            panel.querySelectorAll("[data-ver-pill]").forEach((x) => x.classList.toggle("btn-primary", (x.getAttribute("data-ver-pill") || "") === vr));
            if (tbl) tbl.setRows(vr ? sortedAll.filter((f) => f.verification_bucket === vr) : sortedAll);
          });
        });
        return;
      }

      if (tab === "evidence") {
        panel.innerHTML = `
          <div class="card">
            <h2 class="card-title u-mb-2">Recorded Evidence Inventory &amp; Custody Integrity (${evRefs.length})</h2>
            <p class="u-text-sm u-secondary u-mb-3">${esc(evStat.integrity_attestation_note || "")}</p>
            <div id="ds-ev-sdt"></div>
          </div>
        `;
        if (window.StrixDataTable) {
          const t = window.StrixDataTable.render(panel.querySelector("#ds-ev-sdt"), {
            id: "ds-ev-tbl",
            ariaLabel: "Snapshot evidence references",
            searchPlaceholder: "Filter evidence by ID, finding, tool, hash...",
            pageSize: 40,
            viewportHeight: 460,
            emptyTitle: "No Evidence References",
            emptyMessage: "No evidence references recorded in this snapshot.",
            columns: [
              { key: "evidence_id", label: "Evidence ID", mono: true },
              { key: "finding_id", label: "Finding", mono: true, render: (e) => esc(e.finding_id || "—") },
              { key: "source_tool", label: "Source Tool", mono: true },
              { key: "original_evidence_ref", label: "Reference", mono: true, render: (e) => esc(_redDoc(e.original_evidence_ref || "—")) },
              { key: "integrity_state", label: "Integrity", render: (e) => `<span class="badge">${esc(e.integrity_state)}</span>` },
              { key: "sha256", label: "SHA-256", mono: true, render: (e) => esc(e.sha256 ? e.sha256.slice(0, 14) : "—") },
              { key: "captured_at_utc", label: "Captured", mono: true, render: (e) => esc(e.captured_at_utc || "—") },
            ],
            rows: evRefs,
          });
          if (t) _activeTables.push(t);
        }
        return;
      }

      if (tab === "compliance") {
        const fws = comp.framework_versions || {};
        const hits = comp.control_hit_counts || {};
        panel.innerHTML = `
          <div class="card">
            <h2 class="card-title u-mb-2">Advisory Compliance Control Mapping <span class="badge st-info">No Certification Claimed</span></h2>
            <p class="u-text-sm u-secondary u-mb-3">${esc(comp.advisory_notice || "")}</p>
            <div class="table-wrap"><table class="data-table">
              <thead><tr><th>Framework</th><th>Pinned Version</th><th>Observed Technical Controls</th></tr></thead>
              <tbody>${Object.entries(fws).map(([k, v]) => {
                const m = hits[k] || {};
                const txt = Object.entries(m).map(([ck, cn]) => `${ck} (${cn})`).join(", ") || "No mapped controls in this snapshot";
                const verLabel = (v && typeof v === "object") ? `${v.name || k} (${v.version || "—"})` : String(v || "—");
                return `<tr><td class="mono"><strong>${esc(k)}</strong></td><td>${esc(verLabel)}</td><td class="mono u-text-xs">${esc(txt)}</td></tr>`;
              }).join("")}</tbody>
            </table></div>
          </div>
        `;
        return;
      }

      if (tab === "remediation") {
        panel.innerHTML = `
          <div class="card">
            <h2 class="card-title u-mb-3">Prioritized Corrective Actions (${rems.length})</h2>
            <div id="ds-rem-sdt"></div>
          </div>
        `;
        if (window.StrixDataTable) {
          const t = window.StrixDataTable.render(panel.querySelector("#ds-rem-sdt"), {
            id: "ds-rem-tbl",
            ariaLabel: "Prioritized remediation recommendations",
            searchPlaceholder: "Filter remediation guidance...",
            pageSize: 40,
            viewportHeight: 460,
            emptyTitle: "No Open Remediation Actions",
            emptyMessage: "No open remediation actions recorded in this snapshot.",
            columns: [
              { key: "finding_id", label: "Finding", mono: true },
              { key: "severity", label: "Severity", render: (r) => _sevBadge(r.severity, esc) },
              { key: "verification_bucket", label: "AG-12 State", render: (r) => _verBadge(r.verification_bucket, esc) },
              { key: "remediation_priority", label: "Priority", mono: true },
              { key: "remediation_status", label: "Status", render: (r) => `<span class="badge">${esc(r.remediation_status)}</span>` },
              { key: "guidance", label: "Guidance", render: (r) => `<span class="u-text-sm">${esc(_redDoc(r.guidance))}</span>` },
            ],
            rows: rems,
          });
          if (t) _activeTables.push(t);
        }
        return;
      }

      if (tab === "analytics") {
        panel.innerHTML = `
          <div class="grid-2">
            <div class="card"><h3 class="card-title u-mb-2">Severity Distribution</h3><div id="echart-sev" style="height:260px;width:100%;" role="img" aria-label="Severity distribution bar chart: Critical ${sevDist.critical || 0}, High ${sevDist.high || 0}, Medium ${sevDist.medium || 0}, Low ${sevDist.low || 0}, Info ${sevDist.info || 0}"></div></div>
            <div class="card"><h3 class="card-title u-mb-2">AG-12 Verification Distribution</h3><div id="echart-ver" style="height:260px;width:100%;" role="img" aria-label="AG-12 verification distribution chart: ${verDist.confirmed || 0} confirmed, ${verDist.unverified || 0} unverified, ${verDist.inconclusive || 0} inconclusive, ${verDist.false_positive || 0} false positive"></div></div>
            <div class="card"><h3 class="card-title u-mb-2">Compliance Control Hits by Framework</h3><div id="echart-comp" style="height:260px;width:100%;" role="img" aria-label="Compliance control hits by framework bar chart"></div></div>
            <div class="card"><h3 class="card-title u-mb-2">Evidence Integrity Completeness</h3><div id="echart-ev" style="height:260px;width:100%;" role="img" aria-label="Evidence integrity completeness chart"></div></div>
          </div>
        `;
        const mountFn = (window.StrixCharts && window.StrixCharts.mountChart)
          ? window.StrixCharts.mountChart
          : async (el, optFn) => { const ec = await loadECharts(); const c = ec.init(el); c.setOption(optFn()); return c; };
        const fwNames = Object.keys(comp.control_hit_counts || {});
        const fwTotals = fwNames.map((k) => Object.values(comp.control_hit_counts[k] || {}).reduce((a, b) => a + b, 0));
        Promise.all([
          mountFn(panel.querySelector("#echart-sev"), () => ({
            tooltip: { trigger: "axis" },
            grid: { left: 48, right: 16, top: 18, bottom: 28 },
            xAxis: { type: "category", data: ["Critical", "High", "Medium", "Low", "Info"], axisLabel: { color: _cssVar("--text-secondary", "#B6C2D4") } },
            yAxis: { type: "value", minInterval: 1, axisLabel: { color: _cssVar("--text-muted", "#8B9BB2") }, splitLine: { lineStyle: { color: _cssVar("--chart-grid", "rgba(148,163,184,0.16)") } } },
            series: [{
              type: "bar",
              barMaxWidth: 34,
              data: [
                { value: sevDist.critical || 0, itemStyle: { color: _cssVar("--sev-critical", "#FCA5A5") } },
                { value: sevDist.high || 0, itemStyle: { color: _cssVar("--sev-high", "#FDBA74") } },
                { value: sevDist.medium || 0, itemStyle: { color: _cssVar("--sev-medium", "#FDE047") } },
                { value: sevDist.low || 0, itemStyle: { color: _cssVar("--sev-low", "#93C5FD") } },
                { value: sevDist.info || 0, itemStyle: { color: _cssVar("--sev-info", "#CBD5E1") } },
              ],
            }],
          })),
          mountFn(panel.querySelector("#echart-ver"), () => ({
            tooltip: { trigger: "item" },
            legend: { bottom: 0, textStyle: { color: _cssVar("--text-secondary", "#B6C2D4"), fontSize: 11 } },
            series: [{
              type: "pie",
              radius: ["42%", "68%"],
              center: ["50%", "42%"],
              label: { show: false },
              emphasis: { label: { show: true, fontSize: 12, fontWeight: "bold", color: _cssVar("--text-primary", "#F1F5F9") } },
              data: [
                { name: "Confirmed", value: verDist.confirmed || 0, itemStyle: { color: _cssVar("--status-success", "#4ADE80") } },
                { name: "Unverified", value: verDist.unverified || 0, itemStyle: { color: _cssVar("--status-warning", "#FBBF24") } },
                { name: "Inconclusive", value: verDist.inconclusive || 0, itemStyle: { color: _cssVar("--status-review", "#C4B5FD") } },
                { name: "False Positive", value: verDist.false_positive || 0, itemStyle: { color: _cssVar("--text-muted", "#8B9BB2") } },
                { name: "Interrupted", value: verDist.interrupted_review || 0, itemStyle: { color: _cssVar("--status-error", "#FCA5A5") } },
              ],
            }],
          })),
          mountFn(panel.querySelector("#echart-comp"), () => ({
            tooltip: { trigger: "axis" },
            grid: { left: 110, right: 20, top: 14, bottom: 26 },
            xAxis: { type: "value", minInterval: 1, axisLabel: { color: _cssVar("--text-muted", "#8B9BB2") }, splitLine: { lineStyle: { color: _cssVar("--chart-grid", "rgba(148,163,184,0.16)") } } },
            yAxis: { type: "category", data: fwNames, axisLabel: { color: _cssVar("--text-secondary", "#B6C2D4"), fontSize: 10.5 } },
            series: [{ type: "bar", barMaxWidth: 22, data: fwTotals, itemStyle: { color: _cssVar("--accent-primary", "#38BDF8") } }],
          })),
          mountFn(panel.querySelector("#echart-ev"), () => ({
            tooltip: { trigger: "item" },
            legend: { bottom: 0, textStyle: { color: _cssVar("--text-secondary", "#B6C2D4"), fontSize: 11 } },
            series: [{
              type: "pie",
              radius: ["42%", "68%"],
              center: ["50%", "42%"],
              label: { show: false },
              emphasis: { label: { show: true, fontSize: 12, fontWeight: "bold", color: _cssVar("--text-primary", "#F1F5F9") } },
              data: [
                { name: "Intact / Recorded", value: evStat.intact_or_recorded_count || 0, itemStyle: { color: _cssVar("--status-success", "#4ADE80") } },
                { name: "Missing", value: evStat.missing_count || 0, itemStyle: { color: _cssVar("--status-warning", "#FBBF24") } },
                { name: "Tampered", value: evStat.tampered_count || 0, itemStyle: { color: _cssVar("--status-error", "#FCA5A5") } },
              ],
            }],
          })),
        ]).catch((err) => {
          panel.innerHTML = `<div class="card"><p>Local ECharts failed to initialize: ${esc(err.message)}</p></div>`;
        });
        return;
      }

      if (tab === "pdf") {
        const docChoices = versions.filter((d) => d && d.artifact_available !== false);
        if (activeState.pdfDocId && !docChoices.some((d) => d.document_id === activeState.pdfDocId)) {
          const extMatch = docs.find((d) => d && d.document_id === activeState.pdfDocId);
          docChoices.unshift(extMatch || { document_id: activeState.pdfDocId, title: activeState.pdfDocId, version: "?" });
        }
        if (!activeState.pdfDocId && docChoices.length) activeState.pdfDocId = docChoices[0].document_id;
        panel.innerHTML = `
          <div class="card">
            <div class="u-flex-wrap u-items-center u-gap-2 u-mb-2">
              <select id="pdf-doc-sel" class="form-input" style="max-width:290px;" aria-label="Select PDF document">
                ${docChoices.map((d) => `<option value="${esc(d.document_id)}" ${d.document_id === activeState.pdfDocId ? "selected" : ""}>${esc(d.title)} (v${esc(d.version)})</option>`).join("")}
              </select>
              <button type="button" class="btn btn-sm" id="pdf-prev" aria-label="Previous PDF page">${_icon("chevron-left", 13)} <span>Prev</span></button>
              <span class="mono u-text-sm" id="pdf-page-ind" aria-live="polite">Page ${activeState.pdfPage} / —</span>
              <button type="button" class="btn btn-sm" id="pdf-next" aria-label="Next PDF page"><span>Next</span> ${_icon("chevron-right", 13)}</button>
              <button type="button" class="btn btn-sm" id="pdf-zout" aria-label="Zoom out">${_icon("zoom-out", 13)}</button>
              <button type="button" class="btn btn-sm" id="pdf-zin" aria-label="Zoom in">${_icon("zoom-in", 13)}</button>
              <input id="pdf-search-in" type="search" class="form-input" style="width:175px;" placeholder="Find text in PDF..." value="${esc(activeState.pdfSearch)}" aria-label="Search text inside PDF" />
              <button type="button" class="btn btn-sm" id="pdf-search-btn">${_icon("search", 13)} <span>Find</span></button>
              <button type="button" class="btn btn-sm" id="pdf-match-prev" disabled aria-label="Previous search match">${_icon("chevron-left", 12)}</button>
              <button type="button" class="btn btn-sm" id="pdf-match-next" disabled aria-label="Next search match">${_icon("chevron-right", 12)}</button>
              ${activeState.pdfDocId ? `
                <button type="button" class="btn btn-sm" id="pdf-download">${_icon("download", 13)} <span>Download PDF</span></button>
                <button type="button" class="btn btn-sm" id="pdf-fs" aria-label="Fullscreen PDF viewer">${_icon("maximize", 13)}</button>
              ` : ""}
            </div>
            <div id="pdf-search-status" class="u-text-sm u-secondary u-mb-2" aria-live="polite"></div>
            <div class="pdf-workspace-grid">
              <aside class="pdf-thumb-rail" id="pdf-thumb-rail" aria-label="PDF page thumbnails">
                <div class="u-text-xs u-muted">Loading pages...</div>
              </aside>
              <div id="pdf-canvas-wrap" style="overflow:auto;max-height:700px;border:1px solid var(--border-default);border-radius:6px;background:var(--surface-secondary);padding:14px;text-align:center;">
                <div class="pdf-page-stage" id="pdf-page-stage">
                  <canvas id="pdf-canvas"></canvas>
                  <div class="pdf-text-layer" id="pdf-text-layer" aria-label="Selectable PDF page text"></div>
                </div>
              </div>
            </div>
          </div>
        `;
        if (!activeState.pdfDocId) {
          panel.querySelector("#pdf-canvas-wrap").innerHTML = `
            <div class="state-box">
              <h4>${effPid ? `No Published PDF for ${esc(_redDoc(effPid))} Yet` : "Standby — No Active CTF Session Selected"}</h4>
              <p>Click <strong>Generate Report</strong> above to publish an Ed25519-signed PDF, or open <strong>Report Designer</strong> for instant 10-template live preview &amp; multi-format download.</p>
              <div style="display:flex;gap:8px;justify-content:center;margin-top:10px;">
                <button type="button" class="btn btn-sm btn-primary" id="btn-pdf-empty-gen">Generate Report Now</button>
                <button type="button" class="btn btn-sm" id="btn-pdf-empty-designer">Open Report Designer</button>
              </div>
            </div>`;
          panel.querySelector("#pdf-thumb-rail").innerHTML = `<div class="u-text-xs u-muted">No pages</div>`;
          const gBtn = panel.querySelector("#btn-pdf-empty-gen");
          if (gBtn) gBtn.addEventListener("click", () => { const topGen = container.querySelector("#btn-doc-generate"); if (topGen) topGen.click(); });
          const dBtn = panel.querySelector("#btn-pdf-empty-designer");
          if (dBtn) dBtn.addEventListener("click", () => switchTab("designer"));
          return;
        }
        const pdfUrl = `/api/docs/document/${encodeURIComponent(activeState.pdfDocId)}/file?fmt=pdf`;
        _disposePdf();
        let pdfInstance = null;
        let pdfLibRef = null;

        async function drawPage(num) {
          if (!pdfInstance) return;
          _cancelPdfRender();
          const p = Math.max(1, Math.min(pdfInstance.numPages, num));
          activeState.pdfPage = p;
          const page = await pdfInstance.getPage(p);
          const vp = page.getViewport({ scale: activeState.pdfScale });
          const cv = panel.querySelector("#pdf-canvas");
          const stage = panel.querySelector("#pdf-page-stage");
          const tlEl = panel.querySelector("#pdf-text-layer");
          if (!cv || !stage) return;
          cv.width = Math.round(vp.width);
          cv.height = Math.round(vp.height);
          stage.style.width = `${Math.round(vp.width)}px`;
          stage.style.height = `${Math.round(vp.height)}px`;
          const ctx2d = cv.getContext("2d");
          _activeRenderTask = page.render({ canvasContext: ctx2d, viewport: vp });
          try {
            await _activeRenderTask.promise;
          } catch (err) {
            if (err && err.name === "RenderingCancelledException") return;
            throw err;
          } finally {
            _activeRenderTask = null;
          }
          // Render selectable PDF.js v5 TextLayer overlay + highlight search term
          if (tlEl && pdfLibRef && typeof pdfLibRef.TextLayer === "function") {
            tlEl.innerHTML = "";
            tlEl.style.setProperty("--scale-factor", String(activeState.pdfScale));
            try {
              const tc = await page.getTextContent();
              _activeTextLayer = new pdfLibRef.TextLayer({
                textContentSource: tc,
                container: tlEl,
                viewport: vp,
              });
              await _activeTextLayer.render();
              const term = (activeState.pdfSearch || "").trim().toLowerCase();
              if (term) {
                tlEl.querySelectorAll("span").forEach((sp) => {
                  if ((sp.textContent || "").toLowerCase().includes(term)) {
                    sp.classList.add("pdf-hl");
                  }
                });
              }
            } catch (_) {}
          }
          try { page.cleanup(); } catch (_) {}
          const ind = panel.querySelector("#pdf-page-ind");
          if (ind) ind.textContent = `Page ${p} / ${pdfInstance.numPages}`;
          panel.querySelectorAll(".pdf-thumb-btn").forEach((tb) => {
            const on = Number(tb.getAttribute("data-pdf-thumb")) === p;
            tb.classList.toggle("active", on);
            tb.setAttribute("aria-current", on ? "page" : "false");
          });
        }

        async function renderThumbnails() {
          const rail = panel.querySelector("#pdf-thumb-rail");
          if (!rail || !pdfInstance) return;
          const cap = Math.min(pdfInstance.numPages, 24);
          rail.innerHTML = "";
          for (let i = 1; i <= cap; i++) {
            if (!pdfInstance || _activePdfInstance !== pdfInstance) return;
            const btn = document.createElement("button");
            btn.type = "button";
            btn.className = `pdf-thumb-btn${i === activeState.pdfPage ? " active" : ""}`;
            btn.setAttribute("data-pdf-thumb", String(i));
            btn.setAttribute("aria-label", `Jump to page ${i}`);
            const tcv = document.createElement("canvas");
            const lbl = document.createElement("span");
            lbl.className = "mono";
            lbl.textContent = `p.${i}`;
            btn.appendChild(tcv);
            btn.appendChild(lbl);
            btn.addEventListener("click", () => drawPage(i));
            rail.appendChild(btn);
            try {
              const pg = await pdfInstance.getPage(i);
              const tvp = pg.getViewport({ scale: 0.22 });
              tcv.width = Math.max(40, Math.round(tvp.width));
              tcv.height = Math.max(52, Math.round(tvp.height));
              await pg.render({ canvasContext: tcv.getContext("2d"), viewport: tvp }).promise;
            } catch (_) {}
          }
          if (pdfInstance.numPages > cap) {
            const more = document.createElement("div");
            more.className = "u-text-xs u-muted mono";
            more.textContent = `+${pdfInstance.numPages - cap} more (use Next/Find)`;
            rail.appendChild(more);
          }
        }

        loadPdfJs().then(async (pdfjsLib) => {
          pdfLibRef = pdfjsLib;
          const authHdrs = (window.StrixAuth && window.StrixAuth.buildHeaders) ? window.StrixAuth.buildHeaders({}, false) : {};
          const loadingTask = pdfjsLib.getDocument({ url: pdfUrl, httpHeaders: authHdrs, isEvalSupported: false, enableScripting: false });
          _activePdfLoadingTask = loadingTask;
          pdfInstance = await loadingTask.promise;
          _activePdfInstance = pdfInstance;
          await drawPage(activeState.pdfPage);
          renderThumbnails();

          panel.querySelector("#pdf-prev").addEventListener("click", () => drawPage(activeState.pdfPage - 1));
          panel.querySelector("#pdf-next").addEventListener("click", () => drawPage(activeState.pdfPage + 1));
          panel.querySelector("#pdf-zin").addEventListener("click", () => { activeState.pdfScale = Math.min(2.4, activeState.pdfScale + 0.2); drawPage(activeState.pdfPage); });
          panel.querySelector("#pdf-zout").addEventListener("click", () => { activeState.pdfScale = Math.max(0.6, activeState.pdfScale - 0.2); drawPage(activeState.pdfPage); });
          panel.querySelector("#pdf-doc-sel").addEventListener("change", (e) => { _disposePdf(); activeState.pdfDocId = e.target.value; activeState.pdfPage = 1; renderActiveTab(); });
          const dlBtn = panel.querySelector("#pdf-download");
          if (dlBtn) dlBtn.addEventListener("click", () => _downloadDocFormat(activeState.pdfDocId, "pdf", "pdf", toast));
          const fsBtn = panel.querySelector("#pdf-fs");
          if (fsBtn) fsBtn.addEventListener("click", () => {
            const w = panel.querySelector("#pdf-canvas-wrap");
            if (w && w.requestFullscreen) w.requestFullscreen().catch(() => {});
          });

          const prevMatch = panel.querySelector("#pdf-match-prev");
          const nextMatch = panel.querySelector("#pdf-match-next");
          const runSearch = async () => {
            const term = (panel.querySelector("#pdf-search-in").value || "").trim().toLowerCase();
            activeState.pdfSearch = term;
            const st = panel.querySelector("#pdf-search-status");
            if (!term || !pdfInstance) {
              activeState.pdfMatchPages = [];
              prevMatch.disabled = true;
              nextMatch.disabled = true;
              st.textContent = "";
              drawPage(activeState.pdfPage);
              return;
            }
            const hits = [];
            let cacheArr = _pdfTextCache.get(activeState.pdfDocId);
            if (!cacheArr || cacheArr.length !== pdfInstance.numPages) {
              cacheArr = [];
              for (let i = 1; i <= pdfInstance.numPages; i++) {
                const pg = await pdfInstance.getPage(i);
                const tc = await pg.getTextContent();
                cacheArr.push(tc.items.map((it) => it.str).join(" ").toLowerCase());
                try { pg.cleanup(); } catch (_) {}
              }
              if (_pdfTextCache.size > 6) _pdfTextCache.delete(_pdfTextCache.keys().next().value);
              _pdfTextCache.set(activeState.pdfDocId, cacheArr);
            }
            for (let i = 0; i < cacheArr.length; i++) {
              if (cacheArr[i].includes(term)) hits.push(i + 1);
            }
            activeState.pdfMatchPages = hits;
            activeState.pdfMatchIdx = 0;
            prevMatch.disabled = hits.length <= 1;
            nextMatch.disabled = hits.length <= 1;
            st.textContent = hits.length
              ? `Match 1/${hits.length} for "${term}" — page(s): ${hits.join(", ")}`
              : `No text matches for "${term}".`;
            if (hits.length) await drawPage(hits[0]);
          };
          panel.querySelector("#pdf-search-btn").addEventListener("click", runSearch);
          panel.querySelector("#pdf-search-in").addEventListener("keydown", (ev) => { if (ev.key === "Enter") runSearch(); });
          prevMatch.addEventListener("click", () => {
            const hits = activeState.pdfMatchPages;
            if (!hits.length) return;
            activeState.pdfMatchIdx = (activeState.pdfMatchIdx - 1 + hits.length) % hits.length;
            panel.querySelector("#pdf-search-status").textContent = `Match ${activeState.pdfMatchIdx + 1}/${hits.length} (page ${hits[activeState.pdfMatchIdx]})`;
            drawPage(hits[activeState.pdfMatchIdx]);
          });
          nextMatch.addEventListener("click", () => {
            const hits = activeState.pdfMatchPages;
            if (!hits.length) return;
            activeState.pdfMatchIdx = (activeState.pdfMatchIdx + 1) % hits.length;
            panel.querySelector("#pdf-search-status").textContent = `Match ${activeState.pdfMatchIdx + 1}/${hits.length} (page ${hits[activeState.pdfMatchIdx]})`;
            drawPage(hits[activeState.pdfMatchIdx]);
          });
        }).catch((err) => {
          panel.querySelector("#pdf-canvas-wrap").innerHTML = `<div class="state-box"><p>PDF preview unavailable (${esc(err.message)}).</p></div>`;
        });
        return;
      }

      if (tab === "history") {
        let defToIdx = 0;
        let defFromIdx = versions.length > 1 ? 1 : 0;
        for (let i = 0; i < versions.length; i++) {
          const olderIdx = versions.findIndex((x, j) => j > i && x.report_type === versions[i].report_type && x.document_id !== versions[i].document_id);
          if (olderIdx !== -1) { defToIdx = i; defFromIdx = olderIdx; break; }
        }
        panel.innerHTML = `
          <div class="card">
            <h2 class="card-title u-mb-3">Version History, Manifest Verification &amp; Snapshot Diff (${versions.length})</h2>
            ${versions.length >= 2 ? `
              <div class="u-flex-wrap u-items-center u-gap-2 u-mb-3">
                <select id="diff-from" class="form-input" aria-label="Compare from version">${versions.map((v, i) => `<option value="${esc(v.document_id)}" ${i === defFromIdx ? "selected" : ""}>v${esc(v.version)} (${esc(v.report_type)})</option>`).join("")}</select>
                <span aria-hidden="true">${_icon("arrow-right", 14)}</span>
                <select id="diff-to" class="form-input" aria-label="Compare to version">${versions.map((v, i) => `<option value="${esc(v.document_id)}" ${i === defToIdx ? "selected" : ""}>v${esc(v.version)} (${esc(v.report_type)})</option>`).join("")}</select>
                <button type="button" class="btn btn-sm btn-primary" id="btn-run-diff">Compare Versions</button>
              </div>
              <div id="diff-out" class="u-mb-3"></div>
            ` : ""}
            <div id="ds-hist-sdt"></div>
          </div>
        `;
        if (window.StrixDataTable) {
          const t = window.StrixDataTable.render(panel.querySelector("#ds-hist-sdt"), {
            id: "ds-hist-tbl",
            ariaLabel: "Document version history",
            searchPlaceholder: "Filter versions by ID, profile, SHA-256...",
            pageSize: 30,
            viewportHeight: 420,
            emptyTitle: "No Versions Generated Yet",
            emptyMessage: "Click Generate Report above to create a signed versioned document.",
            columns: [
              { key: "version", label: "Ver", mono: true, render: (v) => `<strong>v${esc(v.version)}</strong>` },
              { key: "document_id", label: "Document ID", mono: true },
              { key: "report_type", label: "Profile / Style", mono: true, render: (v) => `${esc(v.report_type)} / ${esc(v.appearance_id)}` },
              { key: "reason", label: "Reason", render: (v) => esc(v.reason || "automatic") },
              { key: "snapshot_sha256", label: "Snapshot SHA-256", mono: true, render: (v) => esc(String(v.snapshot_sha256 || "").slice(0, 14)) },
              { key: "integrity_status", label: "Integrity", render: (v) => `<span class="badge st-ok">${esc(v.integrity_status || "SIGNED")}</span>` },
              { key: "created_at_utc", label: "Created", mono: true, render: (v) => esc(fmtTime(v.created_at_utc)) },
              {
                key: "_actions", label: "Actions", sortable: false,
                render: (v) => `<button type="button" class="btn btn-sm" data-hist-verify="${esc(v.document_id)}">Verify</button> <button type="button" class="btn btn-sm" data-hist-pdf="${esc(v.document_id)}">PDF</button>`,
              },
            ],
            rows: versions,
          });
          if (t) _activeTables.push(t);
          panel.querySelector("#ds-hist-sdt").addEventListener("click", (ev) => {
            const vb = ev.target.closest("[data-hist-verify]");
            if (vb) { verifyDocumentManifest(vb.getAttribute("data-hist-verify")); return; }
            const pb = ev.target.closest("[data-hist-pdf]");
            if (pb) { activeState.pdfDocId = pb.getAttribute("data-hist-pdf"); activeState.pdfPage = 1; switchTab("pdf"); }
          });
        }
        const diffBtn = panel.querySelector("#btn-run-diff");
        if (diffBtn) {
          diffBtn.addEventListener("click", async () => {
            const a = panel.querySelector("#diff-from").value;
            const b = panel.querySelector("#diff-to").value;
            try {
              const d = await apiGet(`/api/docs/project/${encEffPid}/versions/diff?from_doc=${encodeURIComponent(a)}&to_doc=${encodeURIComponent(b)}`);
              const chg = d.verification_state_changes || [];
              panel.querySelector("#diff-out").innerHTML = `
                <div class="card" style="background:var(--surface-secondary);">
                  <div class="u-flex-wrap u-gap-3 u-text-sm">
                    <span><strong>Snapshot Changed:</strong> <code>${esc(String(d.snapshot_changed))}</code></span>
                    <span><strong>Template Changed:</strong> <code>${esc(String(d.template_or_appearance_changed))}</code></span>
                    <span><strong>Added Findings:</strong> <code>${(d.findings_added || []).length}</code></span>
                    <span><strong>Removed:</strong> <code>${(d.findings_removed || []).length}</code></span>
                    <span><strong>AG-12 State Changes:</strong> <code>${chg.length}</code></span>
                  </div>
                  ${chg.length ? `<div class="table-wrap" style="margin-top:8px;"><table class="data-table"><thead><tr><th>Finding</th><th>Severity</th><th>Before</th><th>After</th></tr></thead><tbody>${chg.map((c) => `<tr><td class="mono">${esc(c.finding_id)}</td><td>${_sevBadge(c.severity, esc)}</td><td>${_verBadge(c.before, esc)}</td><td>${_verBadge(c.after, esc)}</td></tr>`).join("")}</tbody></table></div>` : ""}
                </div>
              `;
            } catch (e) {
              toast(`Diff error: ${e.message}`);
            }
          });
        }
        return;
      }

      if (tab === "library") {
        let libDocsState = docs.slice();
        panel.innerHTML = `
          <div class="card u-mb-3">
            <div class="u-flex-wrap u-items-center u-gap-2 u-mb-3">
              <input id="doc-fts-input" type="search" class="form-input" style="flex:1;min-width:180px;" placeholder="Search indexed documents via SQLite FTS5 (project, finding, CWE, title)..." value="${esc(activeState.searchQuery)}" aria-label="Full-text search indexed documents" />
              <select id="doc-scope-sel" class="form-input" aria-label="Library session scope">
                ${effPid ? `<option value="session" ${activeState.libraryScope === "session" ? "selected" : ""}>Current Session (${esc(_redDoc(effPid.slice(0, 22)))})</option>` : ""}
                <option value="all" ${(!effPid || activeState.libraryScope === "all") ? "selected" : ""}>All Authorized Sessions</option>
              </select>
              <select id="doc-type-filter" class="form-input" aria-label="Filter library by profile">
                <option value="">All Profiles</option>
                ${profiles.map((p) => `<option value="${esc(p.id)}" ${activeState.profileFilter === p.id ? "selected" : ""}>${esc(p.id)}</option>`).join("")}
              </select>
              <button type="button" class="btn btn-sm btn-primary" id="btn-doc-fts">${_icon("search", 13)} <span>Search</span></button>
              <button type="button" class="btn btn-sm" id="btn-doc-fts-clear">Reset</button>
            </div>
            <div id="doc-lib-table-wrap"></div>
          </div>
          <div class="card">
            <h2 class="card-title u-mb-2">Recent Documentation Generation Jobs (${recentJobs.length})</h2>
            <div id="doc-jobs-sdt"></div>
          </div>
        `;
        const tblWrap = panel.querySelector("#doc-lib-table-wrap");
        function drawDocRows(items, isSearch) {
          _disposeTables();
          if (!items.length) {
            tblWrap.innerHTML = `<div class="state-box"><p>${isSearch ? "No authorized indexed documents matched your search." : "No versioned documents published yet. Click Generate Report above."}</p></div>`;
            return;
          }
          if (window.StrixDataTable) {
            const t = window.StrixDataTable.render(tblWrap, {
              id: "ds-lib-tbl",
              ariaLabel: "Central document library",
              searchable: false,
              pageSize: 25,
              viewportHeight: 420,
              columns: [
                {
                  key: "title", label: "Document",
                  render: (d) => `<div style="font-weight:600;">${esc(_redDoc(d.title))}</div><div class="mono u-text-xs u-muted">${esc(d.document_id)} · ${_fmtBytes(d.file_size)}</div>${d.snippet ? `<div class="u-text-xs u-secondary" style="margin-top:2px;">${esc(_redDoc(d.snippet))}</div>` : ""}`,
                },
                { key: "project_id", label: "Session", mono: true, render: (d) => esc(_cleanSessionId(d.project_id) ? _redDoc(d.project_id) : "Standby") },
                { key: "report_type", label: "Profile", mono: true },
                { key: "version", label: "Ver", mono: true, render: (d) => `v${esc(d.version)}` },
                { key: "review_summary", label: "Review Summary", render: (d) => `<span class="u-text-xs">${esc(d.review_summary)}</span>` },
                { key: "integrity_status", label: "Integrity", render: (d) => `<span class="badge st-ok">${esc(d.integrity_status || "SIGNED")}</span>` },
                {
                  key: "_act", label: "Actions", sortable: false,
                  render: (d) => `<span style="white-space:nowrap;"><button type="button" class="btn btn-sm" data-open-pdf="${esc(d.document_id)}">View</button> <button type="button" class="btn btn-sm" data-dl-pdf="${esc(d.document_id)}">PDF</button> <button type="button" class="btn btn-sm" data-dl-docx="${esc(d.document_id)}">DOCX</button> <button type="button" class="btn btn-sm" data-verify-doc="${esc(d.document_id)}">Verify</button></span>`,
                },
              ],
              rows: items,
            });
            if (t) _activeTables.push(t);
          }
        }
        tblWrap.addEventListener("click", (ev) => {
          const op = ev.target.closest("[data-open-pdf]");
          if (op) { activeState.pdfDocId = op.getAttribute("data-open-pdf"); activeState.pdfPage = 1; switchTab("pdf"); return; }
          const dp = ev.target.closest("[data-dl-pdf]");
          if (dp) { _downloadDocFormat(dp.getAttribute("data-dl-pdf"), "pdf", "pdf", toast); return; }
          const dd = ev.target.closest("[data-dl-docx]");
          if (dd) { _downloadDocFormat(dd.getAttribute("data-dl-docx"), "docx", "docx", toast); return; }
          const vd = ev.target.closest("[data-verify-doc]");
          if (vd) { verifyDocumentManifest(vd.getAttribute("data-verify-doc")); }
        });
        const filteredInit = activeState.profileFilter ? docs.filter((d) => d.report_type === activeState.profileFilter) : docs;
        drawDocRows(filteredInit, false);

        if (window.StrixDataTable) {
          const tj = window.StrixDataTable.render(panel.querySelector("#doc-jobs-sdt"), {
            id: "ds-jobs-tbl",
            ariaLabel: "Recent documentation generation jobs",
            searchable: false,
            columnToggle: false,
            pageSize: 20,
            viewportHeight: 280,
            emptyTitle: "No Jobs Recorded",
            emptyMessage: "No documentation jobs recorded yet.",
            columns: [
              { key: "job_id", label: "Job ID", mono: true },
              { key: "project_id", label: "Session", mono: true, render: (j) => esc(_cleanSessionId(j.project_id) ? _redDoc(j.project_id) : "Standby") },
              { key: "report_type", label: "Profile", mono: true },
              { key: "trigger_source", label: "Trigger" },
              { key: "state", label: "State", render: (j) => `<span class="badge">${esc(j.state)}</span>` },
              { key: "duration_ms", label: "Duration", align: "right", mono: true, render: (j) => `${Number(j.duration_ms || 0).toFixed(0)} ms` },
              { key: "updated_at_utc", label: "Updated", mono: true, render: (j) => esc(fmtTime(j.updated_at_utc)) },
            ],
            rows: recentJobs,
          });
          if (tj) _activeTables.push(tj);
        }

        const runLibSearch = async () => {
          const q = panel.querySelector("#doc-fts-input").value.trim();
          const pf = panel.querySelector("#doc-type-filter").value;
          const scSel = panel.querySelector("#doc-scope-sel");
          const sc = scSel ? scSel.value : activeState.libraryScope;
          activeState.searchQuery = q;
          activeState.profileFilter = pf;
          activeState.libraryScope = sc;
          const pidQ = (sc === "session" && effPid) ? `&project_id=${encEffPid}` : "";
          if (!q) {
            try {
              const lr = await apiGet(`/api/docs/library?limit=50${pidQ}`);
              libDocsState = lr.documents || [];
            } catch (_) {}
            drawDocRows(pf ? libDocsState.filter((d) => d.report_type === pf) : libDocsState, false);
            return;
          }
          try {
            const res = await apiGet(`/api/docs/search?q=${encodeURIComponent(q)}&limit=50${pidQ}`);
            const hits = pf ? (res.items || []).filter((d) => d.report_type === pf) : (res.items || []);
            drawDocRows(hits, true);
          } catch (e) {
            toast(`Search error: ${e.message}`);
          }
        };
        panel.querySelector("#btn-doc-fts").addEventListener("click", runLibSearch);
        const scopeSelEl = panel.querySelector("#doc-scope-sel");
        if (scopeSelEl) scopeSelEl.addEventListener("change", runLibSearch);
        panel.querySelector("#doc-fts-input").addEventListener("keydown", (ev) => { if (ev.key === "Enter") runLibSearch(); });
        panel.querySelector("#btn-doc-fts-clear").addEventListener("click", () => {
          activeState.searchQuery = "";
          activeState.profileFilter = "";
          activeState.libraryScope = effPid ? "session" : "all";
          panel.querySelector("#doc-fts-input").value = "";
          panel.querySelector("#doc-type-filter").value = "";
          if (scopeSelEl) scopeSelEl.value = activeState.libraryScope;
          drawDocRows(docs, false);
        });
        return;
      }

      if (activeState.tab === "designer") {
        panel.innerHTML = `<div id="ds-report-designer-host"><div class="card"><p class="u-muted">Loading Report Designer Studio...</p></div></div>`;
        (async () => {
          try {
            const mod = await loadReportDesigner();
            const hostEl = panel.querySelector("#ds-report-designer-host");
            if (hostEl && mod && typeof mod.renderReportDesigner === "function") {
              await mod.renderReportDesigner(hostEl, {
                ...ctx,
                projectId: effPid,
                onPublished: (pubRes) => {
                  if (typeof invalidateCache === "function") invalidateCache("/api/docs");
                  if (state) {
                    state.docsInitialTab = "pdf";
                    if (pubRes && pubRes.document_id) state.docsInitialPdfDocId = pubRes.document_id;
                  }
                  renderDocumentationCenter({ ...ctx, _forceFresh: true });
                },
              });
            }
          } catch (e) {
            const hostEl = panel.querySelector("#ds-report-designer-host");
            if (hostEl) hostEl.innerHTML = `<div class="card"><div class="state-box"><h4>Report Designer Unavailable</h4><p>${esc(e.message)}</p></div></div>`;
          }
        })();
        return;
      }

      if (activeState.tab === "archive") {
        panel.innerHTML = `<div id="ds-archive-p610-host"></div>`;
        (async () => {
          if (window._strixLoadP610) {
            await window._strixLoadP610();
          }
          if (window.StrixP610VisualIntel && window.StrixP610VisualIntel.renderDocsArchiveP610) {
            await window.StrixP610VisualIntel.renderDocsArchiveP610(panel.querySelector("#ds-archive-p610-host"), effPid);
          }
        })();
        return;
      }

      async function openReportPreviewDrawer(r) {
        if (!r || !r.rel_path) return;
        _disposeDrawerPdf();
        const rp = String(r.rel_path);
        const dlUrl = `/api/ui/reports/download?rel_path=${encodeURIComponent(rp)}`;
        const fmt = String(r.format || "").toUpperCase();
        if (fmt === "PDF") {
          const inlineUrl = `${dlUrl}&inline=1`;
          openDrawer(`PDF Preview — ${r.name}`, `
            <div class="u-flex-wrap u-items-center u-gap-2 u-mb-2">
              <button type="button" class="btn btn-sm" id="dr-pdf-prev">Prev</button>
              <span class="mono u-text-xs" id="dr-pdf-ind">Page 1 / —</span>
              <button type="button" class="btn btn-sm" id="dr-pdf-next">Next</button>
              <button type="button" class="btn btn-sm" id="dr-pdf-zout">-</button>
              <button type="button" class="btn btn-sm" id="dr-pdf-zin">+</button>
              <a class="btn btn-sm btn-primary" style="text-decoration:none;margin-left:auto;" href="${esc(dlUrl)}" download>Download PDF</a>
            </div>
            <div id="dr-pdf-stage" style="overflow:auto;max-height:74vh;background:var(--surface-secondary);border:1px solid var(--border-default);border-radius:6px;padding:12px;text-align:center;">
              <p class="u-text-sm u-muted">Loading PDF via local PDF.js...</p>
            </div>
          `);
          try {
            const pdfjs = await loadPdfJs();
            const hdrs = (window.StrixAuth && window.StrixAuth.buildHeaders) ? window.StrixAuth.buildHeaders({}, false) : {};
            const task = pdfjs.getDocument({ url: inlineUrl, httpHeaders: hdrs, isEvalSupported: false, enableScripting: false });
            _drawerPdfLoadingTask = task;
            const pdfDoc = await task.promise;
            _drawerPdfInstance = pdfDoc;
            let drPage = 1;
            let drScale = 1.15;
            const drBody = document.getElementById("drawer-body");
            const stage = drBody && drBody.querySelector("#dr-pdf-stage");
            const ind = drBody && drBody.querySelector("#dr-pdf-ind");
            const drawDrPage = async (n) => {
              if (!_drawerPdfInstance || !stage) return;
              if (_drawerPdfRenderTask) { try { _drawerPdfRenderTask.cancel(); } catch (_) {} _drawerPdfRenderTask = null; }
              drPage = Math.max(1, Math.min(_drawerPdfInstance.numPages, n));
              const pg = await _drawerPdfInstance.getPage(drPage);
              const vp = pg.getViewport({ scale: drScale });
              stage.innerHTML = "";
              const cv = document.createElement("canvas");
              cv.width = Math.round(vp.width);
              cv.height = Math.round(vp.height);
              cv.style.maxWidth = "100%";
              cv.style.height = "auto";
              cv.style.background = "#fff";
              stage.appendChild(cv);
              _drawerPdfRenderTask = pg.render({ canvasContext: cv.getContext("2d"), viewport: vp });
              try {
                await _drawerPdfRenderTask.promise;
              } catch (err) {
                if (err && err.name === "RenderingCancelledException") return;
                throw err;
              } finally {
                _drawerPdfRenderTask = null;
              }
              if (ind) ind.textContent = `Page ${drPage} / ${_drawerPdfInstance.numPages}`;
            };
            await drawDrPage(1);
            if (drBody) {
              const bPrev = drBody.querySelector("#dr-pdf-prev");
              const bNext = drBody.querySelector("#dr-pdf-next");
              const bZOut = drBody.querySelector("#dr-pdf-zout");
              const bZIn = drBody.querySelector("#dr-pdf-zin");
              if (bPrev) bPrev.addEventListener("click", () => drawDrPage(drPage - 1));
              if (bNext) bNext.addEventListener("click", () => drawDrPage(drPage + 1));
              if (bZOut) bZOut.addEventListener("click", () => { drScale = Math.max(0.6, drScale - 0.2); drawDrPage(drPage); });
              if (bZIn) bZIn.addEventListener("click", () => { drScale = Math.min(2.4, drScale + 0.2); drawDrPage(drPage); });
            }
          } catch (err) {
            const st = document.getElementById("dr-pdf-stage");
            if (st) st.innerHTML = `<div class="state-box"><p>PDF preview unavailable (${esc(err.message)}). Use Download PDF above.</p></div>`;
          }
          return;
        }
        try {
          const p = await apiGet(`/api/ui/reports/preview?rel_path=${encodeURIComponent(rp)}`);
          const truncBanner = p.truncated
            ? `<div class="notice-warn u-mb-2 u-text-xs">Preview truncated at 256 KiB for responsiveness — click <strong>Download</strong> for the complete file (${_fmtBytes(p.size_bytes || r.size_bytes)}).</div>`
            : "";
          if (fmt === "HTML") {
            openDrawer(`HTML Report Preview — ${p.name}`, `
              <div class="u-flex-wrap u-items-center u-gap-2 u-mb-2">
                <button type="button" class="btn btn-sm btn-primary" id="dr-html-mode-ren">Rendered HTML</button>
                <button type="button" class="btn btn-sm" id="dr-html-mode-src">HTML Source</button>
                <a class="btn btn-sm" style="text-decoration:none;margin-left:auto;" href="${esc(dlUrl)}" download>Download HTML</a>
              </div>
              ${truncBanner}
              <div id="dr-html-host"></div>
            `);
            const drBody = document.getElementById("drawer-body");
            const hostEl = drBody && drBody.querySelector("#dr-html-host");
            const btnRen = drBody && drBody.querySelector("#dr-html-mode-ren");
            const btnSrc = drBody && drBody.querySelector("#dr-html-mode-src");
            const showRendered = () => {
              if (!hostEl) return;
              hostEl.innerHTML = "";
              const ifr = document.createElement("iframe");
              ifr.setAttribute("sandbox", "");
              ifr.setAttribute("title", `Preview ${p.name}`);
              ifr.style.cssText = "width:100%;height:70vh;border:1px solid var(--border-default);border-radius:6px;background:#fff;";
              ifr.srcdoc = p.content || "";
              hostEl.appendChild(ifr);
              if (btnRen) btnRen.classList.add("btn-primary");
              if (btnSrc) btnSrc.classList.remove("btn-primary");
            };
            const showSource = () => {
              if (!hostEl) return;
              hostEl.innerHTML = `<pre class="mono" style="white-space:pre-wrap;font-size:11.5px;background:var(--surface-input);padding:12px;border-radius:6px;border:1px solid var(--border-default);max-height:70vh;overflow:auto;">${esc(_redDoc(p.content || ""))}</pre>`;
              if (btnSrc) btnSrc.classList.add("btn-primary");
              if (btnRen) btnRen.classList.remove("btn-primary");
            };
            showRendered();
            if (btnRen) btnRen.addEventListener("click", showRendered);
            if (btnSrc) btnSrc.addEventListener("click", showSource);
            return;
          }
          if (fmt === "MD") {
            openDrawer(`Markdown Preview — ${p.name}`, `
              <div class="u-flex-wrap u-items-center u-gap-2 u-mb-2">
                <button type="button" class="btn btn-sm btn-primary" id="dr-md-mode-fmt">Formatted</button>
                <button type="button" class="btn btn-sm" id="dr-md-mode-raw">Raw Markdown</button>
                <a class="btn btn-sm" style="text-decoration:none;margin-left:auto;" href="${esc(dlUrl)}" download>Download MD</a>
              </div>
              ${truncBanner}
              <div id="dr-md-host"></div>
            `);
            const drBody = document.getElementById("drawer-body");
            const hostEl = drBody && drBody.querySelector("#dr-md-host");
            const btnFmt = drBody && drBody.querySelector("#dr-md-mode-fmt");
            const btnRaw = drBody && drBody.querySelector("#dr-md-mode-raw");
            const safeContent = _redDoc(p.content || "");
            const showFmt = () => {
              if (!hostEl) return;
              hostEl.innerHTML = renderSafeMarkdownHtml(safeContent);
              if (btnFmt) btnFmt.classList.add("btn-primary");
              if (btnRaw) btnRaw.classList.remove("btn-primary");
            };
            const showRaw = () => {
              if (!hostEl) return;
              hostEl.innerHTML = `<pre class="mono" style="white-space:pre-wrap;font-size:12px;background:var(--surface-input);padding:12px;border-radius:6px;border:1px solid var(--border-default);">${esc(safeContent)}</pre>`;
              if (btnRaw) btnRaw.classList.add("btn-primary");
              if (btnFmt) btnFmt.classList.remove("btn-primary");
            };
            showFmt();
            if (btnFmt) btnFmt.addEventListener("click", showFmt);
            if (btnRaw) btnRaw.addEventListener("click", showRaw);
            return;
          }
          openDrawer(`Report Preview — ${p.name}`, `
            <div class="u-flex-wrap u-items-center u-gap-2 u-mb-2">
              <span class="badge">${esc(fmt || "FILE")}</span>
              <a class="btn btn-sm" style="text-decoration:none;margin-left:auto;" href="${esc(dlUrl)}" download>Download ${esc(fmt)}</a>
            </div>
            ${truncBanner}
            <pre class="mono" style="white-space:pre-wrap;font-size:12px;background:var(--surface-input);padding:12px;border-radius:6px;border:1px solid var(--border-default);">${esc(_redDoc(p.content || ""))}</pre>
          `);
        } catch (e) {
          toast(`Preview failed: ${e.message}`);
        }
      }

      const isCtfWriteupsTab = activeState.tab === "ctf_writeups";
      const tableRows = isCtfWriteupsTab ? ctfWriteupRows : otherDeliverableRows;
      panel.innerHTML = `
        <div class="card">
          <div class="u-flex-wrap u-items-center u-justify-between u-gap-2 u-mb-3">
            <h2 class="card-title">${isCtfWriteupsTab ? `Individual CTF Challenge Writeups &amp; Session Reports (${tableRows.length})` : `Project Deliverables &amp; Historical Reports (${tableRows.length})`}</h2>
            <a class="btn btn-sm" style="text-decoration:none;" href="/api/findings/combined-pdf?project_id=${encEffPid}" target="_blank" rel="noopener noreferrer">${_icon("external-link", 12)} <span>Combined PDF</span></a>
          </div>
          <div id="ds-legacy-sdt"></div>
        </div>
      `;
      if (window.StrixDataTable) {
        const tl = window.StrixDataTable.render(panel.querySelector("#ds-legacy-sdt"), {
          id: isCtfWriteupsTab ? "ds-ctf-writeups-tbl" : "ds-legacy-tbl",
          ariaLabel: isCtfWriteupsTab ? "CTF challenge writeups and session reports" : "Project deliverables and historical reports",
          searchPlaceholder: isCtfWriteupsTab ? "Filter challenge writeups (LAB-XXX, agent, format)..." : "Filter deliverables by name, path, format...",
          pageSize: 30,
          viewportHeight: 420,
          emptyTitle: isCtfWriteupsTab ? "No Challenge Writeups" : "No Project Deliverables",
          emptyMessage: "No report files found for this view yet.",
          columns: [
            { key: "name", label: "Report Name", render: (r) => `<strong>${esc(_redDoc(r.name))}</strong>` },
            { key: "format", label: "Format", render: (r) => `<span class="badge">${esc(r.format)}</span>` },
            { key: "rel_path", label: "Location", mono: true, render: (r) => esc(_redDoc(r.rel_path)) },
            { key: "size_bytes", label: "Size", align: "right", mono: true, render: (r) => _fmtBytes(r.size_bytes) },
            { key: "modified_at", label: "Modified", mono: true, render: (r) => esc(fmtTime(r.modified_at)) },
            {
              key: "previewable",
              label: "Action",
              sortable: false,
              render: (r) => {
                const rp = String(r.rel_path || "");
                const dlUrl = `/api/ui/reports/download?rel_path=${encodeURIComponent(rp)}`;
                const prevBtn = r.previewable ? `<button type="button" class="btn btn-sm" data-leg-prev="${esc(rp)}">Preview</button>` : "";
                const dlBtn = `<a class="btn btn-sm" style="text-decoration:none;margin-left:${prevBtn ? "4px" : "0"};" href="${esc(dlUrl)}" download>Download</a>`;
                return `<span style="white-space:nowrap;">${prevBtn}${dlBtn}</span>`;
              },
            },
          ],
          rows: tableRows,
        });
        if (tl) _activeTables.push(tl);
        panel.querySelector("#ds-legacy-sdt").addEventListener("click", async (ev) => {
          const btn = ev.target.closest("[data-leg-prev]");
          if (!btn) return;
          const rp = btn.getAttribute("data-leg-prev") || "";
          const r = legacyByRelPath.get(rp);
          if (!r) return;
          await openReportPreviewDrawer(r);
        });
      }
    }

    renderActiveTab();
  }

  window.StrixDocsStudio = {
    renderDocumentationCenter,
    dispose: _disposeStudio,
    disposeDrawer: _disposeDrawerPdf,
    openTab: (tabId, extraOpts) => {
      if (typeof _activeStudioSwitchTab === "function") _activeStudioSwitchTab(tabId, extraOpts);
    },
    ensureEcharts: loadECharts,
    downloadFormat: _downloadDocFormat,
  };
})();
