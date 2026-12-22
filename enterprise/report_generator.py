#!/usr/bin/env python3
"""
Phase 12 — Enterprise Multi-Format Report Generator (MD, HTML, PDF, CSV, JSON).

Generates ALL 15 formal assessment deliverables strictly from persisted project state:
  01. Executive Summary
  02. Full Technical VAPT Report
  03. Reconnaissance Report
  04. Asset Inventory and Attack Surface
  05. Endpoint Inventory
  06. API Security Report
  07. Infrastructure Report
  08. Vulnerability Register
  09. Attack-Path Analysis
  10. Evidence Appendix
  11. Risk Register
  12. Remediation Roadmap
  13. Retest Report
  14. Application Architecture Map
  15. Business Logic Assessment

Exports every deliverable in Markdown (.md), styled HTML (.html), print-ready PDF
(.pdf via WeasyPrint), structured JSON (.json), and tabular CSV (.csv), plus a
combined executive+technical PDF (`STRIX_ENTERPRISE_VAPT_COMPLETE_REPORT.pdf`).
"""

from __future__ import annotations

import csv
import datetime
import html
import json
import re
from pathlib import Path
from typing import Any

import markdown as md_lib

from .safety import redact_sensitive
from .state import AssessmentStateStore

PRINT_CSS = """
@page { size: A4; margin: 14mm 12mm 15mm 12mm; @bottom-right { content: "Page " counter(page) " of " counter(pages); font-size: 8.5px; color: #64748b; } }
* { box-sizing: border-box; }
body { font-family: system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif; color: #0f172a; line-height: 1.46; font-size: 10.2px; margin: 0; padding: 0; }
h1 { color: #0f172a; border-bottom: 2px solid #0284c7; padding-bottom: 5px; font-size: 17px; margin: 4px 0 8px; page-break-after: avoid; break-after: avoid; }
h2 { color: #1e293b; border-bottom: 1px solid #cbd5e1; padding-bottom: 3px; font-size: 12.5px; margin: 13px 0 6px; page-break-after: avoid; break-after: avoid; }
h3 { color: #334155; font-size: 11px; margin: 10px 0 5px; page-break-after: avoid; break-after: avoid; }
p, li, td, th, blockquote, code, pre { overflow-wrap: anywhere; word-break: break-word; }
table { width: 100%; table-layout: fixed; border-collapse: collapse; margin: 8px 0 12px; font-size: 9px; }
thead { display: table-header-group; }
tr { page-break-inside: avoid; break-inside: avoid; }
th, td { border: 1px solid #cbd5e1; padding: 4.5px 5.5px; text-align: left; vertical-align: top; }
th { background: #1e293b; color: #ffffff; font-weight: 700; font-size: 8.4px; }
tr:nth-child(even) td { background: #f8fafc; }
code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 8.4px; background: #f1f5f9; border-radius: 3px; }
code { padding: 1px 3.5px; }
pre { padding: 7px 9px; border: 1px solid #cbd5e1; border-left: 3px solid #0284c7; background: #f8fafc; white-space: pre-wrap; line-height: 1.36; }
blockquote { border: 1px solid #bae6fd; border-left: 4px solid #0284c7; background: #f0f9ff; border-radius: 4px; margin: 8px 0; padding: 7px 11px; page-break-inside: avoid; break-inside: avoid; }
"""


_UNSAFE_MD_URI_RE = re.compile(
    r"(\]\(\s*)(?:javascript|vbscript|data\s*:\s*text/html)\s*:",
    re.IGNORECASE,
)
_DANGEROUS_HTML_TAG_RE = re.compile(
    r"<\s*/?\s*(?:script|iframe|object|embed|applet|base|form|meta|svg|math|link|style)\b",
    re.IGNORECASE,
)
_DANGEROUS_EVENT_ATTR_RE = re.compile(
    r"(\s+on[a-z]{1,24}\s*=\s*(?:\"[^\"]*\"|'[^']*'|[^\s>]+))",
    re.IGNORECASE,
)
_DANGEROUS_HREF_ATTR_RE = re.compile(
    r"(href|src|action|formaction)(\s*=\s*[\"']?\s*)(?:javascript|vbscript|data\s*:\s*text/html)\s*:",
    re.IGNORECASE,
)


def sanitize_markdown_for_html(md_text: str) -> str:
    """
    Escape untrusted raw HTML outside fenced/inline code spans and block unsafe link schemes
    so report content cannot inject executable scripts or raw HTML5 elements into HTML/PDF deliverables.
    """
    out: list[str] = []
    in_fence = False
    for line in (md_text or "").splitlines():
        s = line.strip()
        if s.startswith("```") or s.startswith("~~~"):
            in_fence = not in_fence
            out.append(line)
            continue
        if in_fence:
            out.append(line)
            continue
        parts = re.split(r"(`[^`]+`)", line)
        rebuilt: list[str] = []
        for idx_p, part in enumerate(parts):
            if idx_p % 2 == 1:
                rebuilt.append(part)
            else:
                escaped = re.sub(r"<(?=[A-Za-z/!?])", "&lt;", part)
                escaped = _UNSAFE_MD_URI_RE.sub(r"\1#blocked-unsafe-uri:", escaped)
                rebuilt.append(escaped)
        out.append("".join(rebuilt))
    return "\n".join(out)


def sanitize_rendered_html_fragment(html_body: str) -> str:
    """Defense-in-depth filter outside <pre>/<code> blocks neutralizing active attributes or schemes."""
    segments = re.split(r"(<pre\b[^>]*>.*?</pre>|<code\b[^>]*>.*?</code>)", html_body or "", flags=re.I | re.S)
    out: list[str] = []
    for idx_s, seg in enumerate(segments):
        if idx_s % 2 == 1:
            out.append(seg)
        else:
            cleaned = _DANGEROUS_HTML_TAG_RE.sub(lambda m: m.group(0).replace("<", "&lt;", 1), seg)
            cleaned = _DANGEROUS_EVENT_ATTR_RE.sub("", cleaned)
            cleaned = _DANGEROUS_HREF_ATTR_RE.sub(r"\1\2#blocked-unsafe-uri:", cleaned)
            out.append(cleaned)
    return "".join(out)


def _md_to_html(title: str, md_text: str) -> str:
    safe_md = sanitize_markdown_for_html(md_text)
    body = sanitize_rendered_html_fragment(md_lib.markdown(safe_md, extensions=["tables", "fenced_code"]))
    return (
        f"<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        f"<title>{html.escape(title)}</title><style>{PRINT_CSS}</style></head>"
        f"<body>{body}</body></html>"
    )


def _offline_weasy_url_fetcher(url: str, *args: Any, **kwargs: Any) -> Any:
    """Block all external/file URL fetching inside WeasyPrint (data: URIs only — SSRF/offline guard)."""
    if str(url or "").lower().startswith("data:"):
        from weasyprint import default_url_fetcher  # type: ignore

        return default_url_fetcher(url, *args, **kwargs)
    raise ValueError(f"Offline PDF renderer blocked non-data URL fetch: {str(url)[:96]}")


def _html_to_pdf(html_str: str, pdf_path: Path) -> bool:
    try:
        from enterprise.pdf_worker import render_pdf_isolated

        return render_pdf_isolated(html_str, pdf_path)
    except Exception:
        return False


def _write_csv(path: Path, headers: list[str], rows: list[list[Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(headers)
        for r in rows:
            safe_r = []
            for v in r:
                s = redact_sensitive(str(v if v is not None else ""))
                s_lstrip = s.lstrip(" ")
                if s and (s[0] in ("=", "+", "-", "@", "\t", "\r") or (s_lstrip and s_lstrip[0] in ("=", "+", "-", "@", "\t", "\r"))):
                    s = "'" + s
                safe_r.append(s)
            w.writerow(safe_r)


def _tbl(headers: list[str], rows: list[list[Any]]) -> str:
    if not rows:
        return "_No records observed for this section._\n"
    out = ["| " + " | ".join(headers) + " |", "| " + " | ".join("---" for _ in headers) + " |"]
    for r in rows:
        cells = [str(v if v is not None else "").replace("\n", " ").replace("|", "\\|")[:220] for v in r]
        out.append("| " + " | ".join(cells) + " |")
    return "\n".join(out) + "\n"


def generate_all_reports(store: AssessmentStateStore, *, run_id: str = "") -> dict[str, Any]:
    """Generate all 15 enterprise deliverables in MD, HTML, PDF, CSV, and JSON (run-scoped)."""
    proj = store.load_project() or {}
    manifest = proj.get("manifest") or {}
    domain = proj.get("primary_domain") or "target"
    pid = proj.get("project_id") or "PRJ"
    eff_run_id = run_id or (store.get_active_run_id() if hasattr(store, "get_active_run_id") else "")
    now_str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    p02 = store.load_dataset("p02_recon", {})
    p03 = store.load_dataset("p03_attack_surface", {})
    p04 = store.load_dataset("p04_endpoints", {})
    p05 = store.load_dataset("p05_tech_infra", {})
    p07 = store.load_dataset("p07_strategy", {})
    p08 = (
        store.load_run_dataset(eff_run_id, "p08_validated_findings", None)
        if (eff_run_id and hasattr(store, "load_run_dataset"))
        else None
    )
    if not p08:
        p08 = store.load_dataset("p08_validated_findings", {})
    p09 = (
        store.load_run_dataset(eff_run_id, "p09_risk_analysis", None)
        if (eff_run_id and hasattr(store, "load_run_dataset"))
        else None
    )
    if not p09:
        p09 = store.load_dataset("p09_risk_analysis", {})
    p11 = store.load_dataset("p11_reassessment", {})
    corr = store.load_dataset("nexus_correlation_and_chains", {})
    app_model = store.load_dataset("nexus_app_architecture", {})
    disc_inv = store.load_dataset("nexus_discovery_inventory", {})
    auth_cov = store.load_dataset("nexus_auth_coverage", {})
    hyps_all = store.load_dataset("nexus_hypotheses", [])
    collab = store.load_dataset("nexus_collaboration", {})
    meth_plan = (
        store.load_run_dataset(eff_run_id, "methodology_plan", {})
        if (eff_run_id and hasattr(store, "load_run_dataset"))
        else {}
    ) or store.load_dataset("methodology_plan", {})
    meth_prog = (
        store.get_run_methodology_states(eff_run_id)
        if (eff_run_id and hasattr(store, "get_run_methodology_states"))
        else store.load_dataset("methodology_progress", {})
    )
    id_audit = store.load_dataset("nexus_identity_audit", {})
    deep_inv = (
        store.load_run_dataset(eff_run_id, "nexus_deep_investigation", None)
        if (eff_run_id and hasattr(store, "load_run_dataset"))
        else None
    ) or store.load_dataset("nexus_deep_investigation", {}) or {}
    intel_prof = store.load_dataset("nexus_intelligence_profile", {}) or {}
    mem_diff = store.load_dataset("nexus_memory_diff", {}) or {}
    kb_attr = store.load_dataset("nexus_knowledge_attribution", {}) or {}
    native_tel = (
        store.load_run_dataset(eff_run_id, "native_run_telemetry", None)
        if (eff_run_id and hasattr(store, "load_run_dataset"))
        else None
    ) or store.load_dataset("native_run_telemetry", {}) or {}
    from nexus.execution_state import compute_counters_14 as _rep_c14
    _c14_pack = _rep_c14(meth_prog or {})
    rep_counters_14 = native_tel.get("counters_14") or _c14_pack["counters_14"]
    rep_comp_gate = native_tel.get("completion_gate") or {}
    rep_overall_status = rep_comp_gate.get("overall_assessment_status") or native_tel.get("overall_assessment_status") or cov_state if "cov_state" in locals() else (rep_comp_gate.get("overall_assessment_status") or native_tel.get("overall_assessment_status") or "RECONCILED")
    agent_matrix = store.load_dataset("nexus_agent_execution_matrix", {})
    kb_cits = store.load_dataset("nexus_kb_citations", [])
    val_qa = store.load_dataset("nexus_validation_review", {})
    evidence = store.get_evidence(run_id=eff_run_id) if eff_run_id else store.get_evidence()
    execs = store.get_phase_executions(run_id=eff_run_id) if eff_run_id else store.get_phase_executions()
    tool_logs = store.get_tool_logs(run_id=eff_run_id) if eff_run_id else store.get_tool_logs()

    raw_confirmed = p08.get("confirmed") or []
    likely = list(p08.get("likely") or [])
    unverified = list(p08.get("unverified") or [])
    not_confirmed = list(p08.get("not_confirmed") or [])
    inconclusive = list(p08.get("inconclusive") or [])
    from .combined_findings_pdf import _humanize_fp_reason as _rep_humanize_fp

    fps = []
    for _fp_raw in (p08.get("false_positives") or []):
        if not isinstance(_fp_raw, dict):
            continue
        _fp_norm = dict(_fp_raw)
        _fp_norm.setdefault("finding_id", str(_fp_norm.get("id") or _fp_norm.get("finding_id") or "FND"))
        _fp_norm.setdefault("original_severity", str(_fp_norm.get("severity") or "INFO").upper())
        _ep_fp_r = str(_fp_norm.get("affected_endpoint") or _fp_norm.get("endpoint") or "").strip()
        _fp_norm["endpoint"] = _ep_fp_r if _ep_fp_r not in ("", "/", "—") else str(_fp_norm.get("target") or "/")
        _fp_norm.setdefault("title", str(_fp_norm.get("finding_id") or _fp_norm.get("id") or "Rejected Candidate"))
        _raw_fp_rsn = str(
            _fp_norm.get("fp_reason")
            or _fp_norm.get("false_positive_reason")
            or _fp_norm.get("rejection_reason")
            or _fp_norm.get("false_positive_comment")
            or _fp_norm.get("reason")
            or ""
        )
        _fp_norm["reason"] = _rep_humanize_fp(_raw_fp_rsn, str(_fp_norm.get("observed_behavior") or ""))
        fps.append(_fp_norm)
    awaiting_verification: list[dict[str, Any]] = list(p08.get("awaiting_verification") or [])
    _seen_av_ids = {str(x.get("id") or x.get("finding_id") or "") for x in awaiting_verification if isinstance(x, dict)}
    for _cand_av in (list(p08.get("all_findings") or []) + likely):
        if isinstance(_cand_av, dict) and str(_cand_av.get("classification") or "") in ("Awaiting_Verification", "Historical_Unsealed_Awaiting_AG12"):
            _cid_av = str(_cand_av.get("id") or _cand_av.get("finding_id") or "")
            if not _cid_av or _cid_av not in _seen_av_ids:
                if _cid_av:
                    _seen_av_ids.add(_cid_av)
                awaiting_verification.append(_cand_av)

    # Phase 4.7 GAP-03: Report integrity enforcement — NEVER present an unsealed finding as Confirmed!
    confirmed: list[dict[str, Any]] = []
    try:
        from nexus.finding_accuracy import enforce_confirmed_promotion_gate as _rep_ag12_gate
        for _cf in raw_confirmed:
            if not isinstance(_cf, dict):
                continue
            _g = _rep_ag12_gate(
                _cf,
                store=store,
                project_id=pid,
                run_id=eff_run_id,
                historical_record=True,
            )
            _cf_copy = dict(_cf)
            _cf_copy["verification_provenance"] = _g["verification_provenance"]
            if _g["allowed_confirmed"]:
                _cf_copy["verification_seal_sha256"] = _g["verification_provenance"].get("seal_sha256", "")
                _cf_copy["verified_by"] = _g["verification_provenance"].get("verified_by", "AG-12")
                _cf_copy["verified_at"] = _g["verification_provenance"].get("verified_at", "")
                confirmed.append(_cf_copy)
            elif _g["authoritative_state"] == "Rejected":
                _cf_copy["classification"] = "Rejected"
                _cf_copy["validation_status"] = "Rejected"
                _cf_copy["fp_reason"] = _g["verification_provenance"].get("limitations", "")
                _cf_copy.setdefault("finding_id", _cf_copy.get("id", "FND"))
                _cf_copy.setdefault("original_severity", str(_cf_copy.get("severity", "info")).upper())
                _cf_copy.setdefault("reason", _cf_copy["fp_reason"] or "Rejected by AG-12 independent verifier")
                fps.append(_cf_copy)
            elif _g["authoritative_state"] == "Inconclusive":
                _cf_copy["classification"] = "Inconclusive"
                _cf_copy["validation_status"] = "Inconclusive"
                _cf_copy["fp_reason"] = _g["verification_provenance"].get("limitations", "")
                inconclusive.append(_cf_copy)
            else:
                _cf_copy["classification"] = _g["authoritative_state"]
                _cf_copy["validation_status"] = _g["authoritative_state"]
                _cf_copy["fp_reason"] = _g["verification_provenance"].get("limitations", "")
                awaiting_verification.append(_cf_copy)
                unverified.append(_cf_copy)
    except Exception:
        confirmed = []
        for _cf in raw_confirmed:
            if isinstance(_cf, dict):
                _c2 = dict(_cf)
                _c2["classification"] = "Awaiting_Verification"
                awaiting_verification.append(_c2)
                unverified.append(_c2)
    risk_rows = p09.get("cvss_risk_rows") or []
    biz_rows = p09.get("business_risk_rows") or []
    remed_rows = p09.get("remediation_roadmap") or []
    deps = p11.get("dependencies") or store.get_dependencies()
    correlations = corr.get("correlations") or []
    attack_paths = corr.get("attack_paths") or []
    sub_assets = store.get_subdomain_assets(project_id=pid) if hasattr(store, "get_subdomain_assets") else []

    # Also read persisted kg_attack_paths from SQLite if present and dataset empty
    if not attack_paths:
        try:
            with store._conn() as conn:
                rows = conn.execute("SELECT * FROM kg_attack_paths ORDER BY attack_path_risk_score DESC").fetchall()
                attack_paths = [dict(r) for r in rows]
        except Exception:
            pass

    sev_counts = {
        k: sum(1 for f in confirmed if str(f.get("severity", "")).lower() == k)
        for k in ("critical", "high", "medium", "low", "info")
    }
    cov = p09.get("assessment_coverage") or {}
    cov_state = str(cov.get("state") or "NOT ASSESSED")
    cov_pct = cov.get("coverage_pct", 0)
    score_disp = str(p09.get("posture_score_display") or (f"{p09.get('posture_score')}/100" if p09.get("grade_valid") else "N/A (incomplete coverage)"))
    zero_interp = str(p09.get("zero_finding_interpretation") or cov.get("zero_finding_interpretation") or "")
    sub_inv = sub_assets or (p02.get("subdomain_inventory") or [])
    try:
        from nexus.config_manager import load_config as _load_cfg_rg
        _ah_cfg = dict((_load_cfg_rg() or {}).get("agent_hierarchy") or {})
    except Exception:
        _ah_cfg = {}
    _ah_nodes = store.get_agent_hierarchy_nodes(project_id=pid) if hasattr(store, "get_agent_hierarchy_nodes") else []

    # Phase 4.8.5: Separate completed discovery/execution from completed independent review,
    # compute 9-field read-only review completeness summary, offline manual reviewer checklist,
    # and unkeyed SHA-256 provenance audit without mutating native execution status.
    try:
        from nexus.finding_accuracy import (
            IndependentVerificationGuard as _RepIVG,
            build_review_completeness_summary as _rep_build_rcs,
            get_manual_reviewer_checklist as _rep_get_mrc,
            get_verification_provenance_audit as _rep_get_vpa,
        )
        _rep_fa_snap = _RepIVG(store, run_id=eff_run_id).get_accuracy_snapshot(findings_limit=0)
        _rep_rcs = dict(_rep_fa_snap.get("review_completeness_summary") or {})
        _rep_srs = dict(_rep_fa_snap.get("session_review_status") or {})
        _rep_vpa = dict(_rep_fa_snap.get("verification_provenance_audit") or _rep_get_vpa())
        _rep_mrc = list(_rep_fa_snap.get("manual_reviewer_checklist") or _rep_get_mrc())
    except Exception:
        from nexus.finding_accuracy import (
            build_review_completeness_summary as _rep_build_rcs,
            get_manual_reviewer_checklist as _rep_get_mrc,
            get_verification_provenance_audit as _rep_get_vpa,
        )
        _u_est = len(confirmed) + len(likely) + len(unverified) + len(not_confirmed) + len(inconclusive) + len(fps)
        _rep_rcs, _rep_srs = _rep_build_rcs(
            unique_findings=_u_est,
            findings_with_independent_review=len(confirmed),
            accepted_verdicts=len(confirmed),
            rejected_verdicts=0,
            inconclusive_verdicts=0,
            invalid_records=0,
            missing_evidence=0,
            is_run_live=False,
            native_execution_status=str(rep_overall_status or "completed"),
        )
        _rep_vpa = _rep_get_vpa()
        _rep_mrc = _rep_get_mrc()

    # Build the 13 deliverable specifications: (slug, title, markdown, csv_headers, csv_rows, json_obj)
    deliverables: list[tuple[str, str, str, list[str], list[list[Any]], Any]] = [
        (
            "01_Executive_Summary",
            f"Executive Summary — {domain}",
            "\n".join([
                f"# 01. Executive Summary — `{domain}`",
                "",
                f"> **Project ID:** `{pid}` | **CURRENT RUN:** `{eff_run_id or 'UNASSIGNED'}` | **Target:** `{manifest.get('seed_url', domain)}` | **Environment:** `{manifest.get('environment', '')}`  ",
                f"> **Discovery / Native Execution Status:** **`{_rep_srs.get('native_execution_status', 'completed')}`** | **Independent Review Status:** **`{str(_rep_srs.get('independent_review_status', 'unknown')).upper()}` ({_rep_rcs.get('review_coverage_pct', 0.0)}% coverage)**  ",
                f"> **Security Posture Grade:** **`{p09.get('posture_grade', 'N/A')}` ({score_disp})** | **Coverage State:** **`{cov_state}` ({cov_pct}%)** | **Generated:** `{now_str}`",
                "",
                *(
                    [f"> **Review Completeness Notice:** {_rep_srs.get('status_banner')} — Native discovery finished normally, but findings without independent AG-12 verification remain unverified and require offline human review.", ""]
                    if _rep_srs.get("is_review_incomplete")
                    else []
                ),
                *(
                    [f"> **Coverage & Zero-Finding Interpretation:** {zero_interp}", ""]
                    if zero_interp
                    else []
                ),
                "## Executive Scorecard",
                _tbl(
                    ["Metric", "Observed Value"],
                    [
                        ["Native Execution / Discovery Status", f"{_rep_srs.get('native_execution_status', 'completed')} (discovery={_rep_srs.get('discovery_status', 'completed')})"],
                        ["Independent Review Status", f"{_rep_srs.get('independent_review_status', 'unknown')} (review_incomplete={_rep_srs.get('is_review_incomplete', False)}, coverage={_rep_rcs.get('review_coverage_pct', 0.0)}%)"],
                        ["Review Completeness (With / Without / Unique)", f"{_rep_rcs.get('findings_with_independent_review', 0)} reviewed / {_rep_rcs.get('findings_without_independent_review', 0)} unreviewed / {_rep_rcs.get('unique_findings', 0)} unique findings"],
                        ["Independent Verdicts (Accepted / Rejected / Inconclusive)", f"{_rep_rcs.get('accepted_verdicts', 0)} accepted / {_rep_rcs.get('rejected_verdicts', 0)} rejected / {_rep_rcs.get('inconclusive_verdicts', 0)} inconclusive (invalid={_rep_rcs.get('invalid_records', 0)}, missing_evidence={_rep_rcs.get('missing_evidence', 0)})"],
                        ["Assessment Coverage State", f"{cov_state} ({cov_pct}% of selected methodologies completed)"],
                        ["Passive Analysis vs Active Testing vs Verified", f"Passive={cov.get('passive_completed_count', 0)} (prep-only={cov.get('passive_prep_only_count', 0)}) | Active={cov.get('active_completed_count', 0)} | Verified={cov.get('verified_count', 0)} | Blocked/Unsupported={cov.get('blocked_count', 0)}"],
                        ["Native strix.real Coverage Reconciled", (
                            f"Run `{cov['native_coverage']['native_run_name']}`: {cov['native_coverage']['surfaces_reviewed']} surfaces, "
                            f"{cov['native_coverage']['native_agents_count']} native agents, {cov['native_coverage']['native_findings_filed']} findings, "
                            f"{cov['native_coverage']['native_gaps_count']} gaps"
                        ) if (cov.get("native_coverage") or {}).get("reconciled") else "Not reconciled (no native strix.real run imported)"],
                        ["Security Posture Grade / Score", f"{p09.get('posture_grade', 'N/A')} ({score_disp})"],
                        ["Confirmed Vulnerabilities", len(confirmed)],
                        ["  Critical / High / Medium / Low / Info", f"{sev_counts['critical']} / {sev_counts['high']} / {sev_counts['medium']} / {sev_counts['low']} / {sev_counts['info']}"],
                        ["Likely Findings (Pending Secondary Proof)", len(likely)],
                        ["Unverified Leads", len(unverified)],
                        ["Not Confirmed / Inconclusive Observations", f"{len(not_confirmed)} / {len(inconclusive)}"],
                        ["Eliminated False Positives", len(fps)],
                        ["Subdomains (Total / In-Scope / Out-of-Scope / Uncertain)", f"{len(sub_inv)} / {sum(1 for s in sub_inv if str(s.get('scope_status','')).lower()=='in_scope')} / {sum(1 for s in sub_inv if str(s.get('scope_status','')).lower()=='out_of_scope')} / {sum(1 for s in sub_inv if str(s.get('scope_status','')).lower()=='scope_uncertain')}"],
                        ["Live Hosts Probed", len(p02.get('active') or [])],
                        ["Endpoints / API Operations Mapped", f"{len(p04.get('endpoints') or [])} / {len(p04.get('apis') or [])}"],
                        ["Redacted Evidence Dossiers Archived", len(evidence)],
                        ["Assessment Mode & Profile", f"{str(meth_plan.get('assessment_mode', 'full')).upper()} ({meth_plan.get('profile_name', meth_plan.get('preset', 'default'))})"],
                        ["Selected Methodologies (+Auto Deps)", f"{meth_plan.get('user_selected_count', meth_plan.get('selected_count', 0))} (+{len(meth_plan.get('auto_dependencies') or [])} deps) / {meth_plan.get('total_methodologies', 40)}"],
                    ],
                ),
                "",
                "## Selected Assessment Methodology Coverage",
                _tbl(
                    ["Category", "Methodology", "Mode", "Availability", "Session Outcome", "Notes"],
                    [
                        [
                            m["category"],
                            f"~~{m['label']}~~" if (meth_prog.get(m["id"], {}).get("status") == "completed") else m["label"],
                            str(m.get("execution_mode", "passive")).upper(),
                            str(m.get("availability_status", "available")),
                            str(meth_prog.get(m["id"], {}).get("status") or ("excluded" if meth_plan.get("selected_ids") and m["id"] not in set(meth_plan.get("selected_ids", [])) else "pending")).upper(),
                            str(meth_prog.get(m["id"], {}).get("note") or ""),
                        ]
                        for m in __import__("nexus.methodology_selector", fromlist=["resolve_methodology_catalog"]).resolve_methodology_catalog(store)
                    ],
                ) if meth_plan.get("selected_ids") else "_Full default assessment methodology scope applied._",
                "## Priority Confirmed Findings",
                _tbl(
                    ["ID", "Severity", "CVSS", "Endpoint", "Title"],
                    [[f["id"], str(f.get("severity", "")).upper(), f.get("cvss", ""), f.get("endpoint", "/"), f["title"]] for f in confirmed],
                ),
                "",
                "## Offline Manual Reviewer Checklist (No Live Network Probes)",
                _tbl(
                    ["Step", "Check", "Offline Action"],
                    [[c["step"], c["title"], c["instruction"]] for c in _rep_mrc],
                ),
                "",
                "## Verification Seal Provenance & Unkeyed SHA-256 Limitations",
                _tbl(
                    ["Property", "Status / Limitation"],
                    [
                        ["Integrity Mechanism", _rep_vpa.get("integrity_mechanism", "unkeyed_sha256_content_digest")],
                        ["Cryptographic Identity Authenticated", str(_rep_vpa.get("cryptographic_identity_authenticated", False))],
                        *[[f"Limitation {idx}", lim] for idx, lim in enumerate(_rep_vpa.get("documented_limitations") or [], 1)],
                    ],
                ),
            ]),
            ["Metric", "Value"],
            [
                ["Project ID", pid], ["Domain", domain],
                ["Native Execution Status", _rep_srs.get("native_execution_status", "completed")],
                ["Independent Review Status", _rep_srs.get("independent_review_status", "unknown")],
                ["Is Review Incomplete", bool(_rep_srs.get("is_review_incomplete", False))],
                ["Review Coverage %", _rep_rcs.get("review_coverage_pct", 0.0)],
                ["Assessment Coverage State", cov_state], ["Coverage %", cov_pct],
                ["Posture Grade", p09.get("posture_grade", "N/A")], ["Posture Score", score_disp],
                ["Grade Valid", bool(p09.get("grade_valid", False))],
                ["Zero-Finding Interpretation", zero_interp],
                ["Confirmed", len(confirmed)], ["Critical", sev_counts["critical"]], ["High", sev_counts["high"]],
                ["Medium", sev_counts["medium"]], ["Low", sev_counts["low"]], ["Likely", len(likely)],
                ["Unverified", len(unverified)], ["False Positives", len(fps)],
            ],
            {
                "project_id": pid,
                "domain": domain,
                "grade": p09.get("posture_grade"),
                "score": p09.get("posture_score"),
                "score_display": score_disp,
                "grade_valid": bool(p09.get("grade_valid", False)),
                "assessment_coverage": cov,
                "session_review_status": _rep_srs,
                "review_completeness_summary": _rep_rcs,
                "verification_provenance_audit": _rep_vpa,
                "manual_reviewer_checklist": _rep_mrc,
                "zero_finding_interpretation": zero_interp,
                "severity_counts": sev_counts,
                "confirmed_count": len(confirmed),
                "likely_count": len(likely),
                "fp_count": len(fps),
            },
        ),
        (
            "02_Full_Technical_VAPT_Report",
            f"Full Technical VAPT Report — {domain}",
            "\n".join([
                f"# 02. Full Technical VAPT Report — `{domain}`",
                "",
                f"- **Authorization Reference:** `{manifest.get('authorization_reference', 'Confirmed')}` (`{manifest.get('authorized_by', '')}`)",
                f"- **Scope Guardrails:** Max `{manifest.get('max_requests_per_sec', 5)}` req/s, `{manifest.get('max_concurrency', 3)}` concurrency, third-party strictly excluded.",
                f"- **Hierarchical Agent Limits (Configurable):** `max_hierarchy_depth={_ah_cfg.get('max_hierarchy_depth', 3)}`, `max_concurrent_agents={_ah_cfg.get('max_concurrent_agents', 6)}`, `max_concurrent_subagents_per_parent={_ah_cfg.get('max_concurrent_subagents_per_parent', 3)}`, `max_total_agent_budget={_ah_cfg.get('max_total_agent_budget', 24)}`, `max_total_task_budget={_ah_cfg.get('max_total_task_budget', 180)}`, `max_investigation_rounds={_ah_cfg.get('max_investigation_rounds', 3)}`, `per_target_request_budget={_ah_cfg.get('per_target_request_budget', 200)}`, `per_target_time_budget_sec={_ah_cfg.get('per_target_time_budget_sec', 300)}`.",
                "",
                "## Phase Execution Audit Trail",
                _tbl(["Phase", "Name", "Status", "Started", "Ended"], [[e["phase_id"], e["phase_name"], e["status"], e["started_at"], e.get("ended_at", "")] for e in execs]),
                *(
                    [
                        "## Hierarchical Multi-Agent Execution Tree",
                        _tbl(
                            ["Depth", "Agent ID", "Agent Name", "Parent", "Status", "Tools Executed", "Methodologies Executed", "Findings", "Source"],
                            [
                                [
                                    str(n.get("depth", 0)),
                                    str(n.get("agent_id", "")),
                                    str(n.get("agent_name", "")),
                                    str(n.get("parent_agent_id") or "ROOT"),
                                    str(n.get("status", "")),
                                    ", ".join((n.get("tools_executed") or [])[:6]) or "—",
                                    str(len(n.get("executed_methodologies") or [])),
                                    str(len(n.get("findings") or [])),
                                    str(n.get("source", "")),
                                ]
                                for n in _ah_nodes[:40]
                            ],
                        ),
                    ]
                    if _ah_nodes
                    else []
                ),
                "## Detailed Confirmed Findings (Full Evidence & Validation Lifecycle)",
                *(
                    [
                        f"### {f['id']} [{str(f.get('severity', '')).upper()}] — {f['title']}\n"
                        f"- **Root Domain / Subdomain:** `{f.get('root_domain') or domain}` / `{f.get('subdomain') or f.get('affected_host') or domain}` | **Affected URL:** `{f.get('affected_url') or f.get('target', domain)}`\n"
                        f"- **Endpoint & Parameter:** `{f.get('method', 'GET')} {f.get('endpoint', '/')}` | **Parameter:** `{f.get('parameter') or 'N/A'}`\n"
                        f"- **Vulnerability Category / CWE / CVE:** `{f.get('vulnerability_category') or f.get('finding_class') or 'Security Control Weakness'}` | `{f.get('cwe') or 'N/A'}`" + (f" | `{f['cve']}`" if f.get("cve") else "") + "\n"
                        f"- **Methodology ID:** `{f.get('methodology_id') or 'unmapped'}` | **Discovery -> Verification Methodology:** `{f.get('discovery_methodology') or f.get('methodology_id') or 'unmapped'}` -> `{f.get('verification_methodology') or f.get('methodology_id') or 'unmapped'}` | **Validation Status:** `{f.get('validation_status') or f.get('classification', 'Confirmed')}` | **Lifecycle State:** `DISCOVERED -> INVESTIGATING -> VALIDATING -> {f.get('lifecycle_state', 'CONFIRMED')}`\n"
                        f"- **Agent & Tool Execution Record:** Run `{((f.get('execution_info') or {}).get('run_id') or f.get('run_id') or eff_run_id or 'Not recorded')}` | Agent `{(f.get('agent_execution_record').get('agent') if isinstance(f.get('agent_execution_record'), dict) else (f.get('agent_execution_record') or 'Not recorded'))}` | Tool `{(f.get('tool_execution_record').get('tool_used') if isinstance(f.get('tool_execution_record'), dict) else (f.get('tool_execution_record') or f.get('tool_used') or 'Not recorded'))}` | Executed `{f.get('executed_at') or ((f.get('execution_info') or {}).get('executed_at') or 'Not recorded')}`\n"
                        f"- **Evidence References:** " + (", ".join(f"`{er}`" for er in (f.get("evidence_refs") or ([f["evidence_id"]] if f.get("evidence_id") else []))) or "_None archived_") + (f" (SHA-256: `{f['evidence_sha256'][:16]}...`)" if f.get("evidence_sha256") else "") + "\n"
                        f"- **AG-12 Independent Verification Provenance:** Status=`Confirmed (AG-12 Sealed)` | Verifier=`{((f.get('verification_provenance') or {}).get('verified_by') or f.get('verified_by') or 'Unattributed')}` (`{((f.get('verification_provenance') or {}).get('verifier_role') or 'AG-12')}`) | Seal SHA-256=`{str((f.get('verification_provenance') or {}).get('seal_sha256') or f.get('verification_seal_sha256') or '—')[:24]}...` | Verified At=`{((f.get('verification_provenance') or {}).get('verified_at') or f.get('verified_at') or 'Not recorded')}` | Limitations: `{((f.get('verification_provenance') or {}).get('limitations') or 'None recorded')}`\n"
                        f"- **Confidence:** `{f.get('confidence', '')}` _(Explainable heuristic only; not standalone proof without reproducible evidence)_\n"
                        f"- **Reproducibility:** `{((f.get('reproducibility') or {}).get('status') or 'recorded')}` — {f.get('reproduction_steps') or f.get('reproduction_conditions') or f.get('poc_description') or '_No step-by-step reproduction text recorded._'}\n"
                        f"- **Technical Explanation:** {f.get('technical_explanation') or f.get('description', '')}\n"
                        f"- **Security Impact:** {f.get('security_impact', '')}\n"
                        f"- **Knowledge Base Citations:** " + (", ".join(f"`{c.get('doc_id')}` ({c.get('source')}): {c.get('title')}" for c in (f.get("kb_citations") or [])) or "_None matched_") + "\n"
                        f"- **Sanitized Evidence:**\n```\n{f.get('sanitized_evidence') or f.get('evidence', '')}\n```\n"
                        f"- **Remediation:** {f.get('remediation') or f.get('remediation_steps', '')}\n"
                        for f in confirmed
                    ]
                    or ["_No confirmed vulnerabilities were identified within the authorized assessment scope._\n"]
                ),
                *(
                    [
                        "## Findings Awaiting AG-12 Independent Verification (Not Yet Confirmed)",
                        *(
                            f"### {f.get('id', 'FND')} [{str(f.get('severity', '')).upper()}] — {f.get('title', '')} _(Awaiting_Verification)_\n"
                            f"- **Root Domain / Subdomain:** `{f.get('root_domain') or domain}` / `{f.get('subdomain') or f.get('affected_host') or domain}` | **Affected URL:** `{f.get('affected_url') or f.get('target', domain)}`\n"
                            f"- **Endpoint & Parameter:** `{f.get('method', 'GET')} {f.get('endpoint', '/')}` | **Parameter:** `{f.get('parameter') or 'N/A'}`\n"
                            f"- **Validation Status:** `{f.get('validation_status') or 'Awaiting_Verification'}` | **AG-12 Gate:** `Not promoted to Confirmed — requires independent AG-12 verification seal`\n"
                            f"- **Evidence References:** " + (", ".join(f"`{er}`" for er in (f.get("evidence_refs") or ([f["evidence_id"]] if f.get("evidence_id") else []))) or "_None archived_") + (f" (SHA-256: `{f['evidence_sha256'][:16]}...`)" if f.get("evidence_sha256") else "") + "\n"
                            for f in awaiting_verification
                        ),
                    ]
                    if awaiting_verification
                    else []
                ),
                "## Candidate / Likely & Unverified Observations (Includes Not Confirmed & Inconclusive — Not Promoted to Confirmed)",
                _tbl(
                    ["ID", "Subdomain", "Methodology", "Severity", "Validation Status", "Confidence", "Endpoint / Param", "CWE/CVE", "Evidence Refs", "Reproducibility", "Reason / Next Verification"],
                    [
                        [
                            f.get("id", ""),
                            f.get("subdomain") or f.get("affected_host") or domain,
                            f.get("discovery_methodology") or f.get("methodology_id") or "unmapped",
                            str(f.get("severity", "")).upper(),
                            f.get("validation_status") or f.get("classification", "Unverified"),
                            f.get("confidence", "Low"),
                            f"{f.get('method', 'GET')} {f.get('endpoint', '/')}" + (f" [{f['parameter']}]" if f.get("parameter") else ""),
                            " / ".join(x for x in (f.get("cwe"), f.get("cve")) if x) or "—",
                            ", ".join((f.get("evidence_refs") or [])[:3]) or "—",
                            (f.get("reproducibility") or {}).get("status", "unverified"),
                            f.get("fp_reason") or "Requires secondary verification before confirming.",
                        ]
                        for f in (list(awaiting_verification) + list(likely) + list(unverified) + list(not_confirmed) + list(inconclusive))
                    ],
                ),
                "## Eliminated / Rejected False Positives (Documented Below Verified Findings)",
                _tbl(
                    ["ID", "Original Severity", "Endpoint", "Title", "Verified By", "Rejection Rationale"],
                    [
                        [
                            fp.get("finding_id") or fp.get("id", ""),
                            str(fp.get("original_severity") or fp.get("severity") or "INFO").upper(),
                            fp.get("endpoint") or "/",
                            fp.get("title") or "",
                            fp.get("verified_by") or ((fp.get("verification_provenance") or {}).get("verified_by")) or "Independent Verifier",
                            fp.get("reason") or fp.get("fp_reason") or "Rejected during independent verification",
                        ]
                        for fp in fps
                    ],
                ),
                "## Knowledge Base Citations & Standards Traceability",
                _tbl(
                    ["Finding ID", "Doc ID", "Source", "Title"],
                    [
                        [f.get("id", ""), c.get("doc_id", ""), c.get("source", ""), c.get("title", "")]
                        for f in (list(confirmed) + list(awaiting_verification) + list(likely) + list(unverified))
                        for c in (f.get("kb_citations") or [])
                    ],
                ),
                "## 16-Agent Execution Summary (Verified Runtime Telemetry)",
                _tbl(
                    ["Agent ID", "Tasks Received", "Skills Selected", "Tools Invoked", "Evidence IDs", "Delegated", "Limitations / Errors"],
                    [
                        [
                            aid,
                            rec.get("tasks_received", 0),
                            len(rec.get("skills_selected") or []),
                            ", ".join(rec.get("tools_invoked") or []) or "none",
                            len(rec.get("evidence_ids") or []),
                            ", ".join(rec.get("delegated_followups") or []) or "—",
                            "; ".join(rec.get("limitations_or_errors") or []) or "None",
                        ]
                        for aid, rec in sorted(agent_matrix.items())
                    ],
                ),
                "## Tool Execution Audit Summary",
                _tbl(
                    ["Phase", "Tool", "Exit Code", "Started", "Summary"],
                    [[tl.get("phase_id"), tl.get("tool_name"), tl.get("exit_code"), tl.get("started_at"), tl.get("summary")] for tl in tool_logs],
                ),
                "## Methodology Execution & Provenance Audit",
                _tbl(
                    ["Run ID", "Methodology", "Agent", "Handler", "Canonical Status", "Detail", "Evidence Refs", "Output Summary"],
                    [
                        [
                            pr.get("run_id", ""),
                            pr.get("methodology_id", ""),
                            pr.get("assigned_agent", ""),
                            pr.get("handler", ""),
                            pr.get("canonical_status", ""),
                            pr.get("status", ""),
                            ", ".join((pr.get("evidence_refs") or [])[:3]) or "—",
                            pr.get("output_summary", ""),
                        ]
                        for pr in (store.load_dataset("nexus_provenance_log", []) or [])[-50:]
                    ],
                ),
                "## Honest Testing Limitations & Coverage Gaps",
                _tbl(["Area", "Surface", "Reason", "Recommended Action"], [[g.get("area"), g.get("target_ref"), g.get("reason"), g.get("recommended_action")] for g in (collab.get("coverage_gaps") or [])]),
                "## Adaptive Reassessment Dependency Graph",
                _tbl(["Source Finding", "Triggered Surface", "Phase", "Rationale"], [[d["source_finding_id"], d["triggered_surface"], d["recommended_phase"], d["rationale"]] for d in deps]),
            ]),
            ["ID", "Severity", "Classification", "Method", "Endpoint", "Title", "Remediation"],
            [[f["id"], str(f.get("severity", "")).upper(), f.get("classification", ""), f.get("method", "GET"), f.get("endpoint", "/"), f["title"], f.get("remediation_steps", "")] for f in (p08.get("all_findings") or [])],
            {"project": proj, "executions": execs, "confirmed": confirmed, "likely": likely, "dependencies": deps},
        ),
        (
            "03_Reconnaissance_Report",
            f"Reconnaissance Report — {domain}",
            "\n".join([
                f"# 03. Reconnaissance Report — `{domain}`",
                "",
                "## Passive Reconnaissance (Source-Attributed)",
                _tbl(["Type", "Value", "Source", "In-Scope", "Notes"], [[r.get("type"), r.get("value"), r.get("source"), r.get("in_scope"), r.get("notes")] for r in (p02.get("passive") or [])]),
                "## Active Probing & SPA Canary Baselines",
                _tbl(["URL", "Status", "Content-Type", "Length", "Server", "SPA Soft-200"], [[r.get("url"), r.get("status"), r.get("content_type"), r.get("length"), r.get("server"), r.get("spa_soft_200")] for r in (p02.get("active") or [])]),
                "## DNS Intelligence",
                _tbl(["Host", "Type", "Value", "Observation", "Tool"], [[r.get("host"), r.get("type"), r.get("value"), r.get("observation"), r.get("tool")] for r in (p02.get("dns_records") or [])]),
            ]),
            ["URL", "Host", "Status", "Content-Type", "Length", "Server", "SPA Soft-200"],
            [[r.get("url"), r.get("host"), r.get("status"), r.get("content_type"), r.get("length"), r.get("server"), r.get("spa_soft_200")] for r in (p02.get("active") or [])],
            p02,
        ),
        (
            "04_Asset_Inventory_and_Attack_Surface",
            f"Asset Inventory & Attack Surface — {domain}",
            "\n".join([
                f"# 04. Asset Inventory & Attack Surface — `{domain}`",
                "",
                "## Per-Subdomain Discovery, Scope & Assessment Matrix",
                _tbl(
                    ["Subdomain", "Scope Status", "DNS / IPs", "Live Status", "Technologies", "Endpoints / APIs / JS", "Methodologies Run", "Assessment Status", "Findings (Conf/Cand/Unv)", "Change", "Last Assessed"],
                    [
                        [
                            s.get("hostname", ""),
                            str(s.get("scope_status", "scope_uncertain")).upper(),
                            ", ".join((s.get("ip_addresses") or s.get("resolved_addresses") or [])[:3]) or "—",
                            str(s.get("live_status") or (f"HTTP {s.get('http_status')}" if s.get("http_status") else "unknown")),
                            ", ".join((s.get("technologies") or ([s["technology"]] if s.get("technology") else []))[:4]) or "—",
                            f"{len(s.get('endpoints') or [])} / {len(s.get('api_routes') or [])} / {len(s.get('js_files') or [])}",
                            ", ".join((s.get("methodologies_executed") or [])[:4]) or "—",
                            str(s.get("assessment_status") or "not_assessed"),
                            (
                                f"{(s.get('findings_summary') or {}).get('confirmed', 0)} / "
                                f"{(s.get('findings_summary') or {}).get('likely', 0)} / "
                                f"{(s.get('findings_summary') or {}).get('unverified', 0) + (s.get('findings_summary') or {}).get('not_confirmed', 0) + (s.get('findings_summary') or {}).get('inconclusive', 0)}"
                            ),
                            str(s.get("change_status") or "new"),
                            str(s.get("last_assessed_at") or s.get("last_seen_at") or "—")[:19],
                        ]
                        for s in sub_inv
                    ],
                ),
                "## Classified Assets & Relationships",
                _tbl(["ID", "URL", "Category", "Auth Required", "Environment", "Relationships", "Priority"], [[a.get("id"), a.get("url"), a.get("category"), a.get("auth_required"), a.get("environment"), a.get("relationships"), a.get("priority")] for a in (p03.get("assets") or [])]),
                "## Unified Application Discovery Inventory (Scope-Verified Assets)",
                _tbl(
                    ["Asset ID", "URL", "Discovery Source", "Scope Status", "Technologies", "Endpoints", "Parameters", "Evidence", "Timestamp", "Confidence"],
                    [
                        [
                            a.get("asset_id"), a.get("url"), a.get("discovery_source"), a.get("scope_status"),
                            ", ".join((a.get("technologies") or [])[:5]), len(a.get("related_endpoints") or []),
                            len(a.get("related_parameters") or []), len(a.get("supporting_evidence") or []),
                            a.get("discovery_timestamp"), a.get("confidence_level"),
                        ]
                        for a in (disc_inv.get("assets") or [])
                    ],
                ),
                "## Adaptive Testing Strategy Activation (Phase 07)",
                _tbl(["OWASP Group", "Domain", "Activated", "Priority", "Rationale"], [[m.get("owasp_group"), m.get("domain"), m.get("activated"), m.get("priority"), m.get("rationale")] for m in (p07.get("modules") or [])]),
            ]),
            ["ID", "URL", "Category", "Auth Required", "Environment", "Priority"],
            [[a.get("id"), a.get("url"), a.get("category"), a.get("auth_required"), a.get("environment"), a.get("priority")] for a in (p03.get("assets") or [])],
            {"attack_surface": p03, "strategy": p07},
        ),
        (
            "05_Endpoint_Inventory",
            f"Endpoint Inventory — {domain}",
            "\n".join([
                f"# 05. Endpoint Inventory & Testing Matrix — `{domain}`",
                "",
                _tbl(["ID", "Method", "Path", "Params", "Auth Boundary", "Status", "Relevant Vuln Classes"], [[e.get("id"), e.get("method"), e.get("path"), ", ".join(e.get("params") or []), e.get("auth_boundary"), e.get("status"), ", ".join(e.get("relevant_vulns") or [])] for e in (p04.get("endpoints") or [])]),
            ]),
            ["ID", "Method", "Path", "Params", "Auth Boundary", "Status", "Relevant Vuln Classes"],
            [[e.get("id"), e.get("method"), e.get("path"), ", ".join(e.get("params") or []), e.get("auth_boundary"), e.get("status"), ", ".join(e.get("relevant_vulns") or [])] for e in (p04.get("endpoints") or [])],
            p04.get("endpoints") or [],
        ),
        (
            "06_API_Security_Report",
            f"API Security Report — {domain}",
            "\n".join([
                f"# 06. API Security Report — `{domain}`",
                "",
                _tbl(["ID", "Protocol", "Method", "Path", "Auth Scheme", "Sensitive DTO Fields", "Notes"], [[a.get("id"), a.get("protocol"), a.get("method"), a.get("path"), a.get("auth_scheme"), ", ".join(a.get("sensitive_fields") or []), a.get("notes")] for a in (p04.get("apis") or [])]),
            ]),
            ["ID", "Protocol", "Method", "Path", "Auth Scheme", "Sensitive DTO Fields", "Notes"],
            [[a.get("id"), a.get("protocol"), a.get("method"), a.get("path"), a.get("auth_scheme"), ", ".join(a.get("sensitive_fields") or []), a.get("notes")] for a in (p04.get("apis") or [])],
            p04.get("apis") or [],
        ),
        (
            "07_Infrastructure_Report",
            f"Infrastructure & TLS Report — {domain}",
            "\n".join([
                f"# 07. Infrastructure, Technology & TLS Report — `{domain}`",
                "",
                "## Technology Fingerprints (Confirmed vs Inferred)",
                _tbl(["URL", "Category", "Technology", "Version", "Confidence", "Evidence"], [[t.get("url"), t.get("category"), t.get("name"), t.get("version"), t.get("confidence"), t.get("evidence")] for t in (p05.get("technologies") or [])]),
                "## Security Headers & Configuration Findings",
                _tbl(["URL", "Category", "Weak/Missing Control", "Observed", "Severity", "Remediation"], [[h.get("url"), h.get("category"), h.get("control"), h.get("observed"), h.get("severity"), h.get("remediation")] for h in (p05.get("headers") or [])]),
                "## TLS Posture",
                _tbl(["Host", "TLS Version", "Cipher", "CN/SAN", "Expired", "HSTS"], [[t.get("host"), t.get("tls_version"), t.get("cipher"), t.get("cn_san"), t.get("expired"), t.get("hsts")] for t in (p05.get("tls") or [])]),
            ]),
            ["URL", "Category", "Control", "Observed", "Severity", "Remediation"],
            [[h.get("url"), h.get("category"), h.get("control"), h.get("observed"), h.get("severity"), h.get("remediation")] for h in (p05.get("headers") or [])],
            p05,
        ),
        (
            "08_Vulnerability_Register",
            f"Vulnerability Register — {domain}",
            "\n".join([
                f"# 08. Confirmed Vulnerability Register — `{domain}`",
                "",
                _tbl(
                    ["ID", "Subdomain", "Discovery -> Verif Methodology", "Validation Status", "Taxonomy Stage", "Severity", "CVSS", "CWE/CVE", "Method", "Endpoint", "Parameter", "Evidence Refs", "Title", "Confidence"],
                    [
                        [
                            f["id"],
                            f.get("subdomain") or f.get("affected_host") or domain,
                            f"{f.get('discovery_methodology') or f.get('methodology_id') or 'unmapped'} -> {f.get('verification_methodology') or f.get('methodology_id') or 'unmapped'}",
                            f.get("validation_status") or f.get("classification", "Confirmed"),
                            f.get("verification_stage", "confirmed"),
                            str(f.get("severity", "")).upper(),
                            f.get("cvss", ""),
                            " / ".join(x for x in (f.get("cwe"), f.get("cve")) if x) or "—",
                            f.get("method", "GET"),
                            f.get("endpoint", "/"),
                            f.get("parameter") or "—",
                            ", ".join((f.get("evidence_refs") or [])[:2]) or "—",
                            f["title"],
                            f.get("confidence", ""),
                        ]
                        for f in confirmed
                    ],
                ),
                "## Candidate / Likely / Unverified Findings (Includes Not Confirmed & Inconclusive — Pending Additional Proof)",
                _tbl(
                    ["ID", "Subdomain", "Validation Status", "Severity", "CWE/CVE", "Endpoint", "Parameter", "Methodology", "Title", "Notes"],
                    [
                        [
                            f.get("id"),
                            f.get("subdomain") or f.get("affected_host") or domain,
                            f.get("validation_status") or f.get("classification", "Unverified"),
                            str(f.get("severity", "")).upper(),
                            " / ".join(x for x in (f.get("cwe"), f.get("cve")) if x) or "—",
                            f.get("endpoint", "/"),
                            f.get("parameter") or "—",
                            f.get("discovery_methodology") or f.get("methodology_id") or "unmapped",
                            f.get("title", ""),
                            f.get("fp_reason") or "Pending secondary verification",
                        ]
                        for f in (list(awaiting_verification) + list(likely) + list(unverified) + list(not_confirmed) + list(inconclusive))
                    ],
                ),
                "## Eliminated / Rejected False Positives",
                _tbl(
                    ["ID", "Lifecycle", "Original Severity", "Endpoint", "Title", "Rejection Rationale"],
                    [
                        [
                            fp.get("finding_id") or fp.get("id") or "FND",
                            "FALSE POSITIVE",
                            str(fp.get("original_severity") or fp.get("severity") or "INFO").upper(),
                            fp.get("endpoint") or fp.get("affected_endpoint") or "/",
                            fp.get("title") or fp.get("finding_id") or fp.get("id") or "Rejected Candidate",
                            fp.get("reason") or fp.get("fp_reason") or fp.get("false_positive_reason") or "Rejected during verification",
                        ]
                        for fp in fps
                        if isinstance(fp, dict)
                    ],
                ),
            ]),
            ["ID", "Lifecycle State", "Verification Status", "Severity", "CVSS", "Affected Asset", "Method", "Endpoint", "Testing Methodology", "Title", "Confidence", "Rationale / Remediation"],
            (
                [[f.get("id") or f.get("finding_id") or "FND", f.get("lifecycle_state", "CONFIRMED"), "Verified (Confirmed)", str(f.get("severity", "")).upper(), f.get("cvss", ""), f.get("affected_asset") or f.get("target", domain), f.get("method", "GET"), f.get("endpoint", "/"), f.get("testing_methodology", ""), f.get("title") or f.get("id") or "", f.get("confidence", ""), f.get("remediation") or f.get("remediation_steps", "")] for f in confirmed]
                + [[f.get("id") or f.get("finding_id") or "FND", f.get("lifecycle_state", "UNVERIFIED"), f.get("validation_status") or f.get("classification", "Not Verified"), str(f.get("severity", "")).upper(), f.get("cvss", ""), f.get("affected_asset") or f.get("target", domain), f.get("method", "GET"), f.get("endpoint", "/"), f.get("testing_methodology") or f.get("methodology_id", ""), f.get("title") or f.get("id") or "", f.get("confidence", ""), f.get("fp_reason") or f.get("remediation") or "Pending independent verification"] for f in (list(awaiting_verification) + list(likely) + list(unverified) + list(not_confirmed))]
                + [[f.get("id") or f.get("finding_id") or "FND", f.get("lifecycle_state", "INCONCLUSIVE"), "Inconclusive", str(f.get("severity", "")).upper(), f.get("cvss", ""), f.get("affected_asset") or f.get("target", domain), f.get("method", "GET"), f.get("endpoint", "/"), f.get("testing_methodology") or f.get("methodology_id", ""), f.get("title") or f.get("id") or "", f.get("confidence", ""), f.get("fp_reason") or f.get("validation_notes") or "Conflicting or insufficient proof"] for f in inconclusive]
                + [[fp.get("finding_id") or fp.get("id") or "FND", "FALSE_POSITIVE", "False Positive (Rejected)", str(fp.get("original_severity") or fp.get("severity") or "INFO").upper(), fp.get("cvss", ""), fp.get("affected_asset") or fp.get("target", domain), fp.get("method", "GET"), fp.get("endpoint") or fp.get("affected_endpoint") or "/", fp.get("testing_methodology") or fp.get("methodology_id", ""), fp.get("title") or fp.get("finding_id") or fp.get("id") or "Rejected Candidate", fp.get("confidence", ""), fp.get("reason") or fp.get("fp_reason") or fp.get("false_positive_reason") or "Eliminated during independent verification"] for fp in fps if isinstance(fp, dict)]
            ),
            {
                "confirmed": confirmed,
                "awaiting_verification": awaiting_verification,
                "likely": likely,
                "unverified": unverified,
                "not_confirmed": not_confirmed,
                "inconclusive": inconclusive,
                "false_positives": fps,
            },
        ),
        (
            "09_Attack_Path_Analysis",
            f"Attack-Path & Systemic Correlation Analysis — {domain}",
            "\n".join([
                f"# 09. Attack-Path & Systemic Correlation Analysis — `{domain}`",
                "",
                "_Distinguishes strictly between validated multi-step paths and theoretical architectural chains._",
                "",
                "## Modeled Attack Paths",
                _tbl(
                    ["Path ID", "Risk Score", "Status", "Title", "Initial Weakness -> Subsequent Weakness", "Business Consequence", "Mitigation"],
                    [
                        [
                            ap.get("path_id", ""),
                            f"{ap.get('attack_path_risk_score', '')}/10",
                            ap.get("validation_status", ""),
                            ap.get("title", ""),
                            f"{ap.get('initial_weakness', '')} -> {ap.get('subsequent_weakness', '')}",
                            ap.get("business_consequence", ""),
                            ap.get("remediation", ""),
                        ]
                        for ap in attack_paths
                    ],
                ),
                "## Systemic Root-Cause Correlations",
                _tbl(
                    ["Root-Cause Category", "Finding Count", "Finding IDs", "Architectural Remediation"],
                    [[c.get("root_cause_category", ""), c.get("finding_count", 0), ", ".join(c.get("finding_ids") or []), c.get("systemic_fix", "")] for c in correlations],
                ),
            ]),
            ["Path ID", "Risk Score", "Validation Status", "Title", "Initial Weakness", "Subsequent Weakness", "Business Consequence", "Remediation"],
            [
                [
                    ap.get("path_id", ""), ap.get("attack_path_risk_score", ""), ap.get("validation_status", ""),
                    ap.get("title", ""), ap.get("initial_weakness", ""), ap.get("subsequent_weakness", ""),
                    ap.get("business_consequence", ""), ap.get("remediation", ""),
                ]
                for ap in attack_paths
            ],
            {"attack_paths": attack_paths, "correlations": correlations},
        ),
        (
            "10_Evidence_Appendix",
            f"Evidence Appendix — {domain}",
            "\n".join([
                f"# 10. Redacted Evidence Appendix — `{domain}`",
                "",
                "_All credentials, JWTs, cookies, API keys, and PII have been automatically redacted._",
                "",
                _tbl(["Evidence ID", "Finding ID", "Endpoint", "Tool", "Validation", "SHA-256", "File", "Timestamp"], [[ev["evidence_id"], ev.get("finding_id"), ev.get("endpoint"), ev.get("tool_used"), ev.get("validation_result"), (ev.get("sha256") or "")[:16], Path(ev["file_path"]).name, ev["timestamp"]] for ev in evidence]),
            ]),
            ["Evidence ID", "Finding ID", "Endpoint", "Method", "Tool", "Validation", "SHA-256", "File", "Timestamp"],
            [[ev["evidence_id"], ev.get("finding_id"), ev.get("endpoint"), ev.get("http_method"), ev.get("tool_used"), ev.get("validation_result"), ev.get("sha256"), ev["file_path"], ev["timestamp"]] for ev in evidence],
            evidence,
        ),
        (
            "11_Risk_Register",
            f"Enterprise Risk Register — {domain}",
            "\n".join([
                f"# 11. Enterprise Risk Register — `{domain}`",
                "",
                f"- **Security Posture Grade:** `{p09.get('posture_grade', 'N/A')}` (`{score_disp}`) | **Coverage:** `{cov_state}` (`{cov_pct}%`)",
                "",
                "## Technical CVSS v3.1 vs Business Risk Matrix",
                _tbl(["ID", "Tech Severity", "CVSS", "CWE", "OWASP Web", "Business Impact", "SOC 2 / ISO / PCI", "SLA"], [[r["finding_id"], r["technical_severity"], r["cvss_score"], r["cwe"], r["owasp_web"], r["business_impact"], f"{r['soc2']} | {r['iso27001']} | {r['pci_dss']}", r["remediation_priority"]] for r in risk_rows]),
            ]),
            ["ID", "Tech Severity", "CVSS", "Vector", "CWE", "OWASP Web", "OWASP API", "Business Impact", "SLA"],
            [[r["finding_id"], r["technical_severity"], r["cvss_score"], r["cvss_vector"], r["cwe"], r["owasp_web"], r["owasp_api"], r["business_impact"], r["remediation_priority"]] for r in risk_rows],
            p09,
        ),
        (
            "12_Remediation_Roadmap",
            f"Remediation Roadmap — {domain}",
            "\n".join([
                f"# 12. Prioritized Remediation Roadmap — `{domain}`",
                "",
                _tbl(["ID", "Priority SLA", "Endpoint", "Title", "Remediation Steps", "Verification Criteria", "Status"], [[r["finding_id"], r["priority"], r["endpoint"], r["title"], r["remediation_steps"], r["verification_criteria"], r["status"]] for r in remed_rows]),
            ]),
            ["ID", "Priority SLA", "Endpoint", "Title", "Remediation Steps", "Verification Criteria", "Status"],
            [[r["finding_id"], r["priority"], r["endpoint"], r["title"], r["remediation_steps"], r["verification_criteria"], r["status"]] for r in remed_rows],
            remed_rows,
        ),
        (
            "13_Retest_Report",
            f"Retest Report — {domain}",
            "\n".join([
                f"# 13. Retest & Verification Report — `{domain}`",
                "",
                "_Baseline confirmed findings registered for post-remediation independent retesting._",
                "",
                _tbl(["Finding ID", "Original Severity", "Endpoint", "Title", "Retest Status", "Notes"], [[f["id"], str(f.get("severity", "")).upper(), f.get("endpoint", "/"), f["title"], f.get("retest_state", "PENDING_REMEDIATION"), "Ready for independent live retest after remediation"] for f in confirmed]),
            ]),
            ["Finding ID", "Original Severity", "Endpoint", "Title", "Retest Status"],
            [[f["id"], str(f.get("severity", "")).upper(), f.get("endpoint", "/"), f["title"], f.get("retest_state", "PENDING_REMEDIATION")] for f in confirmed],
            [{"finding_id": f["id"], "severity": f.get("severity"), "endpoint": f.get("endpoint"), "title": f["title"], "retest_status": f.get("retest_state", "PENDING_REMEDIATION")} for f in confirmed],
        ),
        (
            "14_Application_Architecture_Map",
            f"Application Architecture Map — {domain}",
            "\n".join([
                f"# 14. Living Application Architecture Map — `{domain}`",
                "",
                "## Application Components & Criticality",
                _tbl(["Component", "Criticality", "Endpoint Count", "Sample Endpoints"], [[c.get("component"), c.get("criticality"), len(c.get("endpoints") or []), ", ".join((c.get("endpoints") or [])[:5])] for c in (app_model.get("components") or [])]),
                "## Endpoint Functional Semantics",
                _tbl(["Method", "Path", "Component", "Functional Purpose", "Criticality", "Observed HTTP"], [[es.get("method"), es.get("path"), es.get("component"), es.get("purpose"), es.get("criticality"), es.get("observed_status")] for es in (app_model.get("endpoint_semantics") or [])]),
                "## Trust Boundaries",
                _tbl(["Boundary ID", "Trust Boundary", "Expected Controls"], [[tb.get("boundary_id"), tb.get("name"), tb.get("controls")] for tb in (app_model.get("trust_boundaries") or [])]),
                "## Unified Parameter Inventory (URL / Forms / OpenAPI / JavaScript)",
                _tbl(["Parameter", "Sources", "Endpoints"], [[p.get("name"), ", ".join(p.get("sources") or []), ", ".join((p.get("endpoints") or [])[:5])] for p in (disc_inv.get("parameter_inventory") or [])]),
                "## Authenticated Testing Coverage & Synthetic Identities (Zero Credentials Stored)",
                _tbl(["Identity", "Role", "Auth Type", "Authenticated", "Note"], [[i.get("identity_id"), i.get("role"), i.get("auth_type"), i.get("authenticated"), i.get("auth_note")] for i in (auth_cov.get("identities") or [])]),
                _tbl(["Missing Account Coverage Gap", "Impact", "How to Enable"], [[g.get("gap"), g.get("impact"), g.get("how_to_enable")] for g in (auth_cov.get("missing_account_coverage") or [])]),
                "## Interactive Authentication Flows Detected (OAuth / SSO / MFA / CAPTCHA Operator Guidance)",
                _tbl(["Flow Type", "Required Operator Input & Supported Integration"], [[fl.get("flow"), fl.get("operator_input_required")] for fl in (id_audit.get("interactive_auth_flows_detected") or [])]),
                "## Recorded Uncertainties & Coverage Gaps (Never Fabricated)",
                _tbl(["Area", "Surface", "Reason", "Recommended Action"], [[g.get("area"), g.get("target_ref"), g.get("reason"), g.get("recommended_action")] for g in (collab.get("coverage_gaps") or [])]),
            ]),
            ["Method", "Path", "Component", "Functional Purpose", "Criticality", "Observed HTTP"],
            [[es.get("method"), es.get("path"), es.get("component"), es.get("purpose"), es.get("criticality"), es.get("observed_status")] for es in (app_model.get("endpoint_semantics") or [])],
            {"application_model": app_model, "coverage_gaps": collab.get("coverage_gaps") or []},
        ),
        (
            "15_Business_Logic_Assessment",
            f"Business Logic Assessment — {domain}",
            "\n".join([
                f"# 15. Business Logic & Workflow Security Assessment — `{domain}`",
                "",
                "_All transaction, pricing, entitlement, and account lifecycle assessments require synthetic data and authorized sandbox test accounts._",
                "",
                "## Observed Multi-Step Business Workflows",
                _tbl(["ID", "Workflow", "State Transitions", "Intended Business Rule", "Sandbox Requirement"], [[w.get("workflow_id"), w.get("name"), w.get("state_transitions"), w.get("intended_business_rule"), w.get("test_account_requirement")] for w in (app_model.get("workflows") or [])]),
                "## Auditable Security Hypotheses & Validation Criteria",
                _tbl(["ID", "What Observed", "What Suspected", "Missing Evidence", "Confirm Criteria", "Disprove Criteria", "Status"], [[h.get("hypothesis_id"), h.get("what_observed", ""), h.get("what_suspected", h.get("title", "")), h.get("missing_evidence", ""), h.get("confirm_criteria", ""), h.get("disprove_criteria", h.get("fp_criteria", "")), h.get("status", "")] for h in hyps_all]),
            ]),
            ["Workflow ID", "Workflow", "Endpoints", "State Transitions", "Intended Business Rule", "Sandbox Requirement"],
            [[w.get("workflow_id"), w.get("name"), ", ".join(w.get("endpoints") or []), w.get("state_transitions"), w.get("intended_business_rule"), w.get("test_account_requirement")] for w in (app_model.get("workflows") or [])],
            {"workflows": app_model.get("workflows") or [], "hypotheses": hyps_all},
        ),
    ]

    # Deliverable 16: Deep Recursive Investigation History, Subdomain Summary & Investigation Graph
    di_metrics = deep_inv.get("metrics") or {}
    di_hists = deep_inv.get("finding_histories") or {}
    di_subs = deep_inv.get("subdomain_histories") or {}
    di_chains = deep_inv.get("vulnerability_chains") or []
    di_gaps = deep_inv.get("remaining_gaps") or []
    di_graph = deep_inv.get("investigation_graph") or {}
    di_finding_blocks: list[str] = []
    di_csv_rows: list[list[Any]] = []
    for fid, fh in di_hists.items():
        od = fh.get("original_discovery") or {}
        vf = fh.get("verification_performed") or {}
        fups = fh.get("followups_performed") or []
        rels = fh.get("related_discoveries") or []
        fgaps = fh.get("remaining_investigation_gaps") or []
        di_finding_blocks.extend([
            f"### `{fid}` — {od.get('title', '')}",
            f"- **Original Discovery:** `{od.get('source', '')}` (Depth `{od.get('investigation_depth', 0)}`, Parent `{od.get('parent_finding_id') or 'Initial'}`, Follow-up `{od.get('discovered_by_followup_id') or 'Initial'}`)",
            f"- **Affected Domain / Subdomain:** `{fh.get('domain', domain)}` / `{fh.get('subdomain', domain)}`",
            f"- **Affected Endpoint & Parameter:** `{fh.get('method', 'GET')} {fh.get('endpoint', '/')}` | Parameter: `{fh.get('parameter') or 'N/A'}`",
            f"- **Severity & Confidence:** `{str(fh.get('severity', '')).upper()}` | Classification: `{fh.get('classification', '')}` | Confidence: `{fh.get('confidence', '')}` | CWE: `{fh.get('cwe', '')}`",
            f"- **Evidence:** {fh.get('evidence', '')} (IDs: `{', '.join(fh.get('evidence_ids') or []) or 'None'}`)",
            f"- **Verification Performed:** Live Verified=`{vf.get('live_verified', False)}`, Repro=`{vf.get('repro_runs_passed', 0)}/{vf.get('repro_runs_attempted', 0)}` ({vf.get('validation_method', '')})",
            f"- **Follow-Up Tests Performed ({len(fups)}):** " + ("; ".join(f"{t.get('followup_id')} [{t.get('agent')}/{t.get('task_type')}] -> {t.get('status')}: {t.get('outcome', '')}" for t in fups) if fups else "None"),
            f"- **Related Discoveries ({len(rels)}):** " + (", ".join(f"{r.get('id')} ({r.get('classification')}, D{r.get('depth')})" for r in rels) if rels else "None"),
            f"- **Confirmed Impact:** {fh.get('confirmed_impact', '')}",
            f"- **Reproduction Guidance:** {fh.get('reproduction_guidance', '')}",
            f"- **Remediation:** {fh.get('remediation', '')}",
            f"- **Remaining Investigation Gaps:** " + ("; ".join(f"{g.get('reason')} ({g.get('recommended_action')})" for g in fgaps) if fgaps else "None"),
            "",
        ])
        di_csv_rows.append([
            fid, fh.get("subdomain", domain), fh.get("endpoint", "/"), fh.get("parameter", ""),
            str(fh.get("severity", "")).upper(), fh.get("classification", ""), od.get("investigation_depth", 0),
            len(fups), len(rels), fh.get("confidence", ""), len(fgaps),
        ])

    deliverables.append((
        "16_Deep_Investigation_History",
        f"Deep Recursive Investigation History & Graph — {domain}",
        "\n".join([
            f"# 16. Deep Recursive Investigation History, Subdomain Summary & Graph — `{domain}`",
            "",
            "## Recursive Investigation Summary",
            _tbl(
                ["Metric", "Value"],
                [
                    ["Initial Discoveries", di_metrics.get("initial_discoveries", 0)],
                    ["Findings Under Investigation", di_metrics.get("findings_under_investigation", 0)],
                    ["Follow-Up Tests Completed / Total", f"{di_metrics.get('followups_completed', 0)} / {di_metrics.get('followups_total', 0)}"],
                    ["Follow-Up Verification Tests Queued", di_metrics.get("followups_queued", 0)],
                    ["Newly Discovered Findings (Depth >= 1)", di_metrics.get("newly_discovered_findings", 0)],
                    ["Confirmed / Likely / Unverified / Not Confirmed / Inconclusive", f"{di_metrics.get('confirmed_findings', 0)} / {di_metrics.get('likely_findings', 0)} / {di_metrics.get('unverified_findings', 0)} / {di_metrics.get('not_confirmed_findings', 0)} / {di_metrics.get('inconclusive_findings', 0)}"],
                    ["Investigation Depth Reached / Configured Max", f"{di_metrics.get('investigation_depth_reached', 0)} / {di_metrics.get('max_depth_configured', 3)}"],
                    ["Duplicate Tests Suppressed / Findings Deduplicated", f"{di_metrics.get('suppressed_duplicates', 0)} / {di_metrics.get('deduplicated_findings', 0)}"],
                    ["Investigation Graph Nodes / Edges", f"{di_graph.get('node_count', 0)} / {di_graph.get('edge_count', 0)}"],
                    ["Stopping Reason", di_metrics.get("stopped_reason", "N/A")],
                ],
            ),
            "## Subdomain-by-Subdomain Assessment Summary",
            _tbl(
                ["Subdomain", "Scope Status", "Live Status", "Endpoints", "Methodologies", "Initial", "New", "Confirmed", "Depth", "Remaining Gaps"],
                [
                    [
                        sh.get("subdomain"), sh.get("scope_status"), sh.get("live_status"),
                        len(sh.get("endpoints") or []), len(sh.get("methodologies_run") or []),
                        len(sh.get("initial_findings") or []), len(sh.get("new_findings") or []),
                        len(sh.get("confirmed_findings") or []), sh.get("investigation_depth_reached", 0),
                        "; ".join(sh.get("remaining_gaps") or []) or "None",
                    ]
                    for sh in di_subs.values()
                ],
            ),
            "## Investigation Graph & Correlated Vulnerability Chains",
            "_Correlated findings share investigation lineage or application surface; chains are NEVER automatically marked exploited without independent end-to-end verification._",
            "",
            _tbl(
                ["Chain ID", "Root Finding", "Related Finding", "Depth", "Via Follow-Up", "Validation Status", "Rationale"],
                [
                    [
                        ch.get("chain_id"), f"{ch.get('root_finding_id')} ({ch.get('root_status')})",
                        f"{ch.get('related_finding_id')} ({ch.get('related_status')})",
                        ch.get("depth", 1), ch.get("via_followup_id", ""),
                        ch.get("validation_status", ""), ch.get("rationale", ""),
                    ]
                    for ch in di_chains
                ],
            ),
            "## Per-Finding Complete Investigation History",
            *(di_finding_blocks if di_finding_blocks else ["_No deep investigation finding records in this session._"]),
            "## Remaining Investigation Gaps & Stopping Conditions",
            _tbl(
                ["Finding ID", "Endpoint", "Depth", "Reason", "Recommended Action"],
                [[g.get("finding_id", ""), g.get("endpoint", ""), g.get("depth", ""), g.get("reason", ""), g.get("recommended_action", "")] for g in di_gaps],
            ),
        ]),
        ["Finding ID", "Subdomain", "Endpoint", "Parameter", "Severity", "Classification", "Depth", "Follow-Ups", "Related Discoveries", "Confidence", "Gaps"],
        di_csv_rows,
        deep_inv,
    ))

    # Deliverable 17: Professional Bug Bounty Triage Report (Quality-First, Anti-Inflation, Full Traceability)
    duplicates_f = p08.get("duplicates") or []
    oos_f = p08.get("out_of_scope") or []
    bb_conf_blocks: list[str] = []
    bb_csv_rows: list[list[Any]] = []
    for f in confirmed:
        cal = f.get("severity_calibration") or {}
        v7 = f.get("validation_7dim") or {}
        vrt = f.get("bugcrowd_vrt") or cal.get("vrt_match") or {}
        vrt_str = f"{vrt.get('name', '')} ({vrt.get('priority', '')})" if isinstance(vrt, dict) and vrt.get("name") else "N/A"
        bb_conf_blocks.extend([
            f"### `{f.get('id', '')}` — {f.get('title', '')}",
            f"- **Affected Asset:** `{f.get('affected_asset') or f.get('subdomain') or domain}` | **Exact Endpoint:** `{f.get('endpoint', '/')}` | **HTTP Method:** `{f.get('method', 'GET')}` | **Parameter:** `{f.get('parameter') or 'N/A'}`",
            f"- **Vulnerability Classification:** `{f.get('vulnerability_category') or f.get('finding_class') or 'Security Weakness'}` | **Bugcrowd VRT:** `{vrt_str}`",
            f"- **Severity (Calibrated):** `{str(f.get('severity', 'info')).upper()}` (Original: `{str(f.get('original_severity', f.get('severity', 'info'))).upper()}`) | **CWE:** `{f.get('cwe') or cal.get('cwe') or 'N/A'}` | **CVSS v3.1:** `{f.get('cvss_v31_score') or cal.get('cvss_v31_score') or 'N/A'}` (`{f.get('cvss_v31_vector') or cal.get('cvss_v31_vector') or 'N/A'}`)",
            f"- **Confidence & Verification Status:** `{f.get('lifecycle_state_10') or 'CONFIRMED'}` | Confidence: `{f.get('confidence', 'High')}` | Repro: `{f.get('repro_runs_passed', 0)}/{f.get('repro_runs_attempted', 0)}` | Evidence Quality: `{(v7.get('G_evidence_quality') or {}).get('score', 'N/A')}/100`",
            f"- **Required Privileges:** `{f.get('required_privileges') or cal.get('required_privileges') or 'None'}`",
            f"- **Technical Explanation:** {f.get('technical_explanation') or f.get('description') or f.get('title', '')}",
            f"- **Actual Security Impact:** {f.get('security_impact') or cal.get('calibration_reason') or ''}",
            f"- **Reproducible Steps:** {f.get('reproduction_steps') or f.get('reproduction_conditions') or ''}",
            f"- **Original Evidence:** {f.get('original_discovery_evidence') or f.get('evidence', '')}",
            f"- **Validation Evidence:** {f.get('sanitized_evidence') or f.get('evidence', '')} (IDs: `{', '.join(f.get('evidence_refs') or f.get('evidence_ids') or []) or 'None'}`)",
            f"- **Remediation Guidance:** {f.get('remediation') or ''}",
            "",
        ])
        bb_csv_rows.append([
            f.get("id", ""), f.get("title", ""), f.get("subdomain", domain), f.get("endpoint", "/"),
            f.get("method", "GET"), f.get("parameter", ""), str(f.get("severity", "")).upper(),
            f.get("cwe", ""), f.get("cvss_v31_score", ""), f.get("lifecycle_state_10", "CONFIRMED"),
            f.get("confidence", ""),
        ])

    deliverables.append((
        "17_Bug_Bounty_Triage_Report",
        f"Bug Bounty Triage & Validation Quality Report — {domain}",
        "\n".join([
            f"# 17. Bug Bounty Triage & Master Intelligence Report — `{domain}`",
            "",
            "## Executive Triage Summary",
            _tbl(
                ["Category", "Count", "Policy Guarantee"],
                [
                    ["Confirmed Vulnerabilities", len(confirmed), "Independently reproduced with verified evidence & calibrated severity"],
                    ["Likely Findings (Needs Additional Proof)", len(likely), "Preserved visibly; never inflated or falsely marked Confirmed"],
                    ["Unverified / Candidate Observations", len(unverified), "Scanner/surface indicators retained honestly pending verification"],
                    ["Not Confirmed / False Positives Blocked", len(not_confirmed) + len(fps), "Filtered via 8-rule FP engine & 2x control comparison"],
                    ["Inconclusive", len(inconclusive), "Conflicting/blocked checks recorded transparently"],
                    ["Duplicates Suppressed", len(duplicates_f), "Deduplicated by endpoint/class/CWE fingerprint"],
                    ["Out-of-Scope Blocked", len(oos_f), "Strictly excluded from active reporting per ScopeManifest"],
                ],
            ),
            "## Confirmed Vulnerabilities (Triage-Ready)",
            *(bb_conf_blocks if bb_conf_blocks else ["_No confirmed vulnerabilities in this assessment run._"]),
            "## Separated Likely, Unverified, Inconclusive & Rejected Observations",
            _tbl(
                ["ID", "State (10-State)", "Calibrated Severity", "Endpoint", "Title", "FP / Validation Note"],
                [
                    [
                        f.get("id", ""), f.get("lifecycle_state_10") or f.get("classification", ""),
                        str(f.get("severity", "")).upper(), f.get("endpoint", "/"),
                        f.get("title", ""), f.get("fp_reason") or (f.get("severity_calibration") or {}).get("calibration_reason", ""),
                    ]
                    for f in (likely + unverified + inconclusive + not_confirmed + duplicates_f + oos_f)
                ],
            ),
            "## Cross-Run Intelligence Memory Delta & Knowledge Attribution",
            _tbl(
                ["Signal", "Value"],
                [
                    ["Authoritative Run ID", eff_run_id or "N/A"],
                    ["Overall Assessment Status (7-Gate)", rep_overall_status],
                    ["14-Counter Execution Summary", f"Implemented={rep_counters_14.get('implemented',180)} | Selected={rep_counters_14.get('selected',0)} | Applicable={rep_counters_14.get('applicable',0)} | Ready={rep_counters_14.get('ready',0)} | Queued={rep_counters_14.get('queued',0)} | Dispatched={rep_counters_14.get('dispatched',0)} | Running={rep_counters_14.get('running',0)} | Executed={rep_counters_14.get('executed',0)} | Findings={rep_counters_14.get('findings',0)} | Confirmed={rep_counters_14.get('confirmed',0)} | Not Confirmed={rep_counters_14.get('not_confirmed',0)} | Blocked={rep_counters_14.get('blocked',0)} | Failed={rep_counters_14.get('failed',0)} | Skipped={rep_counters_14.get('skipped',0)}"],
                    ["Prior Runs Compared", mem_diff.get("prior_runs_count", 0)],
                    ["New Findings / Persisting / Resolved Since Prior", f"{mem_diff.get('new_findings_count', 0)} / {mem_diff.get('persisting_findings_count', 0)} / {mem_diff.get('resolved_since_prior_count', 0)}"],
                    ["Historical Findings Counted as Newly Executed", mem_diff.get("historical_counted_as_executed", False)],
                    ["Expired Evidence Reused as Proof", mem_diff.get("expired_evidence_reused_as_proof", False)],
                    ["MCP Knowledge Calls Recorded", kb_attr.get("mcp_total_calls", 0)],
                    ["Bugcrowd VRT Classifications Applied", ", ".join(kb_attr.get("vrt_classifications_applied") or []) or "None"],
                    ["KB-Only Confirmation Blocked", kb_attr.get("kb_only_confirmed_blocked", True)],
                ],
            ),
        ]),
        ["Finding ID", "Title", "Subdomain", "Endpoint", "Method", "Parameter", "Calibrated Severity", "CWE", "CVSS v3.1", "State", "Confidence"],
        bb_csv_rows,
        {
            "confirmed": confirmed,
            "likely": likely,
            "unverified": unverified,
            "not_confirmed": not_confirmed,
            "inconclusive": inconclusive,
            "duplicates": duplicates_f,
            "out_of_scope": oos_f,
            "intelligence_profile": intel_prof,
            "memory_diff": mem_diff,
            "knowledge_attribution": kb_attr,
        },
    ))

    rep_root = store.project_dir / "reports"
    for fmt in ("markdown", "html", "pdf", "csv", "json"):
        (rep_root / fmt).mkdir(parents=True, exist_ok=True)

    generated: dict[str, list[str]] = {"markdown": [], "html": [], "pdf": [], "csv": [], "json": []}
    combined_md_parts: list[str] = [
        f"# VULNERABILITY ASSESSMENT & FINDINGS — COMPLETE REPORT ({domain})\n\n"
        f"- **Project ID:** `{pid}` | **Generated:** `{now_str}`\n"
        f"- **Security Posture Grade:** `{p09.get('posture_grade', 'N/A')}` (`{score_disp}`) | **Coverage State:** `{cov_state}` (`{cov_pct}%`)\n\n---\n"
    ]

    for slug, title, md_raw, csv_hdr, csv_rows, json_obj in deliverables:
        md_clean = redact_sensitive(md_raw)
        combined_md_parts.append(md_clean + "\n\n---\n")

        p_md = rep_root / "markdown" / f"{slug}.md"
        p_md.write_text(md_clean + "\n", encoding="utf-8")
        generated["markdown"].append(str(p_md))

        html_doc = _md_to_html(title, md_clean)
        p_html = rep_root / "html" / f"{slug}.html"
        p_html.write_text(html_doc, encoding="utf-8")
        generated["html"].append(str(p_html))

        p_pdf = rep_root / "pdf" / f"{slug}.pdf"
        if _html_to_pdf(html_doc, p_pdf):
            generated["pdf"].append(str(p_pdf))

        p_csv = rep_root / "csv" / f"{slug}.csv"
        _write_csv(p_csv, csv_hdr, csv_rows)
        generated["csv"].append(str(p_csv))

        p_json = rep_root / "json" / f"{slug}.json"
        p_json.write_text(redact_sensitive(json.dumps(json_obj, indent=2, default=str)) + "\n", encoding="utf-8")
        generated["json"].append(str(p_json))

    # Combined Executive + Technical Master PDF & HTML
    combined_html = _md_to_html(f"Vulnerability Assessment & Findings Report — {domain}", "\n".join(combined_md_parts))
    comb_html_p = rep_root / "STRIX_ENTERPRISE_VAPT_COMPLETE_REPORT.html"
    comb_pdf_p = rep_root / "STRIX_ENTERPRISE_VAPT_COMPLETE_REPORT.pdf"
    comb_html_p.write_text(combined_html, encoding="utf-8")
    _html_to_pdf(combined_html, comb_pdf_p)

    # Combined All-Findings PDF, HTML & Markdown (combines every individual finding file in the exact same format)
    from .combined_findings_pdf import generate_combined_findings_pdf

    all_findings_mirrors = [store.project_dir / "ALL_FINDINGS_COMBINED.pdf"]
    if (store.project_dir / "vulnerabilities").is_dir():
        all_findings_mirrors.append(store.project_dir / "vulnerabilities" / "ALL_FINDINGS_COMBINED.pdf")
    comb_findings_res = generate_combined_findings_pdf(
        store.project_dir,
        output_pdf_path=rep_root / "ALL_FINDINGS_COMBINED.pdf",
        output_html_path=rep_root / "ALL_FINDINGS_COMBINED.html",
        output_md_path=rep_root / "ALL_FINDINGS_COMBINED.md",
        mirror_pdf_paths=all_findings_mirrors,
        false_positives_dir=store.project_dir / "false_positives",
        fallback_false_positives=fps,
        domain=domain,
        project_id=pid,
        run_id=eff_run_id,
        fallback_findings=list(confirmed) + list(awaiting_verification) + list(likely) + list(unverified) + list(inconclusive) + list(not_confirmed),
        skip_if_unchanged=False,
    )
    import shutil as _sh_ent
    for _ent_fn in ("Enterprise_Vulnerability_Findings_Report.pdf", "Enterprise_Vulnerability_Findings_Report.md"):
        _ent_src = rep_root / _ent_fn
        if _ent_src.is_file():
            try:
                _sh_ent.copy2(_ent_src, store.project_dir / _ent_fn)
            except OSError:
                pass

    # Stamp explicit run-scoped report manifest & mirror into runs/<eff_run_id>/reports/
    # so previous-run reports can NEVER be misattributed as current-run results.
    is_partial_cov = str(rep_overall_status).upper() != "COMPLETED_FULL" or int(rep_counters_14.get("skipped") or 0) > 0
    _all_non_fp_findings = list(confirmed) + list(awaiting_verification) + list(likely) + list(unverified) + list(inconclusive) + list(not_confirmed)
    report_manifest = {
        "schema_version": "strix-report-manifest-v1",
        "project_id": pid,
        "run_id": eff_run_id,
        "domain": domain,
        "generated_at": now_str,
        "overall_assessment_status": rep_overall_status,
        "native_execution_status": _rep_srs.get("native_execution_status", "completed"),
        "discovery_status": _rep_srs.get("discovery_status", "completed"),
        "independent_review_status": _rep_srs.get("independent_review_status", "unknown"),
        "is_review_incomplete": bool(_rep_srs.get("is_review_incomplete", False)),
        "review_completeness_summary": _rep_rcs,
        "coverage_state": cov_state,
        "coverage_pct": cov_pct,
        "is_partial_coverage": is_partial_cov,
        "findings_count": len(_all_non_fp_findings),
        "confirmed_count": len(confirmed),
        "unverified_count": len(awaiting_verification) + len(likely) + len(unverified) + len(not_confirmed),
        "inconclusive_count": len(inconclusive),
        "false_positives_count": len(fps),
        "total_documented_including_fp": len(_all_non_fp_findings) + len(fps),
        "executed_methodologies": int(rep_counters_14.get("executed") or 0),
        "skipped_methodologies": int(rep_counters_14.get("skipped") or 0),
        "blocked_methodologies": int(rep_counters_14.get("blocked") or 0),
        "counts": {k: len(v) for k, v in generated.items()},
    }
    manifest_p = rep_root / "report_manifest.json"
    manifest_p.write_text(json.dumps(report_manifest, indent=2) + "\n", encoding="utf-8")

    # Verifiable Evidence & Report Provenance Manifest (SHA-256 chain: findings -> evidence -> seals -> files)
    import hashlib as _hl_prov
    ev_records = (
        store.get_evidence(run_id=eff_run_id)
        if hasattr(store, "get_evidence")
        else (store.get_evidence_records(limit=500) if hasattr(store, "get_evidence_records") else [])
    )
    ev_by_id = {str(e.get("evidence_id") or e.get("id") or ""): e for e in ev_records if isinstance(e, dict)}
    ver_records = (
        store.get_verification_records(project_id=pid, run_id=eff_run_id, limit=500)
        if hasattr(store, "get_verification_records")
        else (store.load_dataset("nexus_independent_verifications", []) or [])
    )
    ver_by_fid = {str(v.get("target_id") or v.get("finding_id") or ""): v for v in ver_records if isinstance(v, dict)}
    all_rep_findings = list(_all_non_fp_findings) + [
        {**fp, "classification": "false_positive"} for fp in fps if isinstance(fp, dict)
    ]
    finding_provenance: list[dict[str, Any]] = []
    for fnd in all_rep_findings:
        fid = str(fnd.get("id") or fnd.get("finding_id") or "")
        ev_refs = list(fnd.get("evidence_refs") or fnd.get("evidence_references") or [])
        linked_ev = []
        for er in ev_refs[:12]:
            rec_e = ev_by_id.get(str(er))
            linked_ev.append({
                "evidence_ref": str(er),
                "sha256": (rec_e or {}).get("sha256") or "",
            })
        vrec = ver_by_fid.get(fid) or {}
        finding_provenance.append({
            "finding_id": fid,
            "title": str(fnd.get("title") or "")[:140],
            "classification": str(fnd.get("classification") or fnd.get("validation_status") or ""),
            "severity": str(fnd.get("severity") or ""),
            "endpoint": str(fnd.get("endpoint") or ""),
            "evidence_links": linked_ev,
            "independent_verification_id": str(vrec.get("verification_id") or ""),
            "independent_verification_state": str(vrec.get("resulting_state") or ""),
            "verification_seal_sha256": str(vrec.get("seal_sha256") or ""),
        })
    deliverable_hashes: dict[str, str] = {}
    for fmt_k, paths_list in generated.items():
        for fp_str in paths_list:
            fp_obj = Path(fp_str)
            if fp_obj.is_file():
                deliverable_hashes[f"{fmt_k}/{fp_obj.name}"] = _hl_prov.sha256(fp_obj.read_bytes()).hexdigest()
    cli_tool_rep = generate_cli_tool_integration_deliverables(store)

    for extra_p in (
        comb_pdf_p,
        Path(comb_findings_res["pdf_path"]) if comb_findings_res.get("pdf_path") else None,
        Path(comb_findings_res["html_path"]) if comb_findings_res.get("html_path") else None,
        Path(comb_findings_res["md_path"]) if comb_findings_res.get("md_path") else None,
        Path(cli_tool_rep["md_path"]) if cli_tool_rep.get("md_path") else None,
        Path(cli_tool_rep["html_path"]) if cli_tool_rep.get("html_path") else None,
        Path(cli_tool_rep["pdf_path"]) if cli_tool_rep.get("pdf_path") else None,
        Path(cli_tool_rep["json_path"]) if cli_tool_rep.get("json_path") else None,
        Path(cli_tool_rep["workbook_path"]) if cli_tool_rep.get("workbook_path") else None,
    ):
        if extra_p is not None and extra_p.is_file():
            deliverable_hashes[extra_p.name] = _hl_prov.sha256(extra_p.read_bytes()).hexdigest()
    _def_rc_schema_check = {"ok": False, "valid": False}
    try:
        from nexus.phase49_defensive_integrations import validate_structured_report_and_provenance

        _def_rc_schema_check = validate_structured_report_and_provenance(
            {
                "session_review_status": _rep_srs,
                "review_completeness_summary": _rep_rcs,
            },
            schema_kind="review_completeness",
        )
    except Exception as _exc_rc:
        _def_rc_schema_check = {"ok": False, "valid": False, "error": str(_exc_rc)}

    provenance_manifest = {
        "schema_version": "strix-report-provenance-v1",
        "project_id": pid,
        "run_id": eff_run_id,
        "generated_at": now_str,
        "scope_manifest_sha256": str((proj.get("manifest") or {}).get("manifest_sha256") or ""),
        "evidence_records_count": len(ev_records),
        "session_review_status": _rep_srs,
        "review_completeness_summary": _rep_rcs,
        "review_completeness_schema_validated": bool(_def_rc_schema_check.get("ok")),
        "verification_provenance_audit": _rep_vpa,
        "manual_reviewer_checklist": _rep_mrc,
        "finding_provenance": finding_provenance,
        "deliverable_sha256": deliverable_hashes,
    }
    prov_p = rep_root / "report_provenance_manifest.json"
    prov_p.write_text(json.dumps(provenance_manifest, indent=2) + "\n", encoding="utf-8")

    run_reports_dir = ""
    if eff_run_id and hasattr(store, "run_dir_path"):
        try:
            import shutil as _sh_rep
            rr = store.run_dir_path(eff_run_id) / "reports"
            for sub in ("markdown", "json"):
                dst_s = rr / sub
                if dst_s.exists():
                    _sh_rep.rmtree(dst_s, ignore_errors=True)
                _sh_rep.copytree(rep_root / sub, dst_s)
            (rr / "report_manifest.json").write_text(json.dumps(report_manifest, indent=2) + "\n", encoding="utf-8")
            (rr / "report_provenance_manifest.json").write_text(json.dumps(provenance_manifest, indent=2) + "\n", encoding="utf-8")
            run_reports_dir = str(rr)
        except Exception:
            run_reports_dir = ""

    return {
        "run_id": eff_run_id,
        "report_manifest": str(manifest_p),
        "report_provenance_manifest": str(prov_p),
        "run_reports_dir": run_reports_dir,
        "is_partial_coverage": is_partial_cov,
        "session_review_status": _rep_srs,
        "review_completeness_summary": _rep_rcs,
        "counts": {k: len(v) for k, v in generated.items()},
        "combined_html": str(comb_html_p),
        "combined_pdf": str(comb_pdf_p) if comb_pdf_p.is_file() else "",
        "all_findings_combined_pdf": str(comb_findings_res.get("pdf_path") or ""),
        "all_findings_combined_html": str(comb_findings_res.get("html_path") or ""),
        "all_findings_combined_md": str(comb_findings_res.get("md_path") or ""),
        "cli_tool_integration_report": cli_tool_rep,
        "files": generated,
    }


def generate_cli_tool_integration_deliverables(
    store: AssessmentStateStore,
    *,
    regression_results: list[dict[str, Any]] | None = None,
) -> dict[str, str]:
    """
    Section 14 Reporting & Excel Integration:
    Generate standalone sanitized CLI Tool Integration reports (MD, HTML, PDF, JSON)
    plus `STRIX_CLI_TOOL_INTEGRATION_WORKBOOK.xlsx` covering all 10 required tables
    without altering the frozen 15-report / 35-sheet enterprise contract.
    """
    from nexus.cli_tool_engine import build_phase49_reporting_tables, get_phase49_cli_tool_dashboard_snapshot
    from .workbook_builder import build_cli_tool_engine_workbook

    rep_root = store.project_dir / "reports"
    rep_root.mkdir(parents=True, exist_ok=True)
    snap = get_phase49_cli_tool_dashboard_snapshot(store)
    tables = build_phase49_reporting_tables(store, regression_results=regression_results)
    cnt = snap.get("counters") or {}

    sections_md: list[str] = [
        f"# STRIX Phase 4.9 — Unified CLI Security Tool Integration Report ({redact_sensitive(str(snap.get('project_id') or ''))})\n",
        "## Executive Counter Summary (DB-Backed)\n",
        _tbl(
            ["Metric", "Count / Value"],
            [[k, v] for k, v in cnt.items()],
        ),
    ]

    table_specs = [
        ("1. Tool Inventory", "tool_inventory", ["tool_id", "display_name", "category", "installed_version", "executable_path", "execution_risk", "output_parser"]),
        ("2. Tool Installation Status", "tool_installation_status", ["tool_id", "primary_status", "all_statuses", "enabled", "install_method", "is_deprecated", "maintained_alternatives"]),
        ("3. Agent-to-Tool Mapping", "agent_to_tool_mapping", ["agent_id", "agent_name", "specialty", "capabilities", "configured_tools", "installed_tools"]),
        ("4. Tool Execution History", "tool_execution_history", ["exec_id", "tool_name", "tool_version", "agent", "execution_mode", "target", "execution_status", "exit_code", "parser_status", "duration_ms", "started_at", "evidence_id"]),
        ("5. Tool Errors", "tool_errors", ["record_id", "exec_id", "tool_id", "agent_id", "error_type", "detail", "timestamp"]),
        ("6. Scope Decisions", "scope_decisions", ["exec_id", "tool_name", "agent", "target", "execution_mode", "scope_verified", "policy_decision", "timestamp"]),
        ("7. Evidence Provenance", "evidence_provenance", ["canonical_id", "entity_type", "canonical_value", "discovered_by_tools", "discovered_by_agents", "execution_ids"]),
        ("8. Verification Status", "verification_status", ["verification_id", "target_id", "original_agent", "verifier_agent", "independent_verified", "resulting_state", "seal_sha256"]),
        ("9. Coverage Gaps", "coverage_gaps", ["gap_type", "area", "status", "missing_primary", "available_fallbacks"]),
        ("10. Regression Test Results", "regression_test_results", ["suite", "status", "passed", "failed", "skipped", "duration_sec"]),
    ]

    for heading, tkey, cols in table_specs:
        rows_list = tables.get(tkey) or []
        sections_md.append(f"## {heading}\n")
        sections_md.append(
            _tbl(
                cols,
                [[redact_sensitive(str(r.get(c, ""))) for c in cols] for r in rows_list[:200]],
            )
        )

    r_snap = snap.get("phase49_1_dynamic_reasoning") or {}
    r_decs = r_snap.get("decisions") or []
    r_hyps = r_snap.get("hypotheses") or []
    r_cov = r_snap.get("standards_coverage") or []
    sections_md.append("## 11. Phase 4.9.1 Reasoning & Decision Telemetry (Auditable Summaries)\n")
    sections_md.append(
        _tbl(
            ["decision_id", "current_assessment_objective", "current_agent", "selected_methodology", "selected_tool", "concise_selection_rationale", "policy_decision", "tool_execution_status", "remaining_execution_budget", "coverage_progress", "verification_progress", "completion_state"],
            [
                [
                    redact_sensitive(str(d.get(c, "")))
                    for c in ("decision_id", "current_assessment_objective", "current_agent", "selected_methodology", "selected_tool", "concise_selection_rationale", "policy_decision", "tool_execution_status", "remaining_execution_budget", "coverage_progress", "verification_progress", "completion_state")
                ]
                for d in r_decs[:100]
            ],
        )
    )
    sections_md.append("## 12. Phase 4.9.1 Structured Hypotheses & 8-State Standards Coverage\n")
    sections_md.append(
        _tbl(
            ["hypothesis_id", "associated_asset", "security_control_under_assessment", "applicable_methodology", "confidence_level", "verification_status", "final_disposition"],
            [
                [redact_sensitive(str(h.get(c, ""))) for c in ("hypothesis_id", "associated_asset", "security_control_under_assessment", "applicable_methodology", "confidence_level", "verification_status", "final_disposition")]
                for h in r_hyps[:100]
            ],
        )
    )
    sections_md.append(
        _tbl(
            ["category_or_methodology", "coverage_state", "reason"],
            [[redact_sensitive(str(c.get(k, ""))) for k in ("category_or_methodology", "coverage_state", "reason")] for c in r_cov[:100]],
        )
    )

    md_text = "\n".join(sections_md)
    md_p = rep_root / "CLI_TOOL_INTEGRATION_REPORT.md"
    html_p = rep_root / "CLI_TOOL_INTEGRATION_REPORT.html"
    pdf_p = rep_root / "CLI_TOOL_INTEGRATION_REPORT.pdf"
    json_p = rep_root / "CLI_TOOL_INTEGRATION_REPORT.json"

    md_p.write_text(md_text, encoding="utf-8")
    html_str = _md_to_html("STRIX Phase 4.9 / 4.9.1 Dynamic Tool & Reasoning Report", md_text)
    html_p.write_text(html_str, encoding="utf-8")
    pdf_ok = _html_to_pdf(html_str, pdf_p)
    json_p.write_text(json.dumps({"counters": cnt, "tables": tables, "dynamic_reasoning": r_snap}, indent=2) + "\n", encoding="utf-8")
    wb_p = build_cli_tool_engine_workbook(store, regression_results=regression_results)

    return {
        "md_path": str(md_p),
        "html_path": str(html_p),
        "pdf_path": str(pdf_p) if pdf_ok and pdf_p.is_file() else "",
        "json_path": str(json_p),
        "workbook_path": str(wb_p),
    }


def run_offline_defensive_report_validations(
    *,
    review_completeness_payload: dict[str, Any] | None = None,
    model_card_payload: dict[str, Any] | None = None,
    sbom_content: str | bytes = "",
    provenance_attestation: str | bytes = "",
    artifact_sha256: str = "",
    public_key_pem: str = "",
    trusted_builder_ids: list[str] | None = None,
    container_config: str = "",
    config_kind: str = "auto",
    invocation_context: str = "",
) -> dict[str, Any]:
    """
    Connected offline defensive validation suite for report appendices, SBOMs,
    SLSA/DSSE provenance attestations, and Dockerfile/Kubernetes configurations (Section 6).
    Strictly local, deterministic, and zero-network.
    """
    from nexus.phase49_defensive_integrations import (
        parse_and_validate_sbom,
        validate_container_and_k8s_config,
        validate_slsa_provenance_attestation,
        validate_structured_report_and_provenance,
    )

    results: dict[str, Any] = {}
    all_ok = True
    if review_completeness_payload is not None:
        r_rc = validate_structured_report_and_provenance(
            review_completeness_payload, schema_kind="review_completeness", invocation_context=invocation_context
        )
        results["review_completeness"] = r_rc
        all_ok = all_ok and bool(r_rc.get("ok"))
    if model_card_payload is not None:
        r_mc = validate_structured_report_and_provenance(
            model_card_payload, schema_kind="ai_model_card", invocation_context=invocation_context
        )
        results["ai_model_card"] = r_mc
        all_ok = all_ok and bool(r_mc.get("ok"))
    if sbom_content:
        r_sb = parse_and_validate_sbom(sbom_content, invocation_context=invocation_context)
        results["sbom"] = r_sb
        all_ok = all_ok and bool(r_sb.get("ok"))
    if provenance_attestation:
        r_pv = validate_slsa_provenance_attestation(
            provenance_attestation,
            artifact_sha256=artifact_sha256,
            public_key_pem=public_key_pem,
            trusted_builder_ids=trusted_builder_ids,
            require_signature_verification=bool(public_key_pem),
            invocation_context=invocation_context,
        )
        results["slsa_provenance"] = r_pv
        all_ok = all_ok and bool(r_pv.get("ok"))
    if container_config:
        r_cf = validate_container_and_k8s_config(
            container_config, config_kind=config_kind, invocation_context=invocation_context
        )
        results["container_or_k8s_config"] = r_cf
        all_ok = all_ok and bool(r_cf.get("ok"))
    return {"ok": all_ok, "validations": results}


def export_validation_bundles(
    store: AssessmentStateStore,
    *,
    records: list[Any] | None = None,
    findings: list[dict[str, Any]] | None = None,
    site_url: str = "https://localhost.local",
) -> dict[str, str]:
    """
    Export redacted, AG-12-preserving validation artifacts (DefectDojo JSON,
    Dradis CE XML v4, and OWASP ZAP passive XML) into `<project_dir>/reports/validation_bundles/`.
    """
    from nexus.evidence_contract import UnifiedEvidenceRecord, build_unified_evidence_record
    from nexus.validation_integrations import (
        DefectDojoIntegrationAdapter,
        DradisCEAdapter,
        OWASPZapEvidenceAdapter,
    )

    proj = store.load_project() or {}
    pid = str(proj.get("project_id") or "PRJ-UNKNOWN")
    rid = str((store.get_active_run_id() if hasattr(store, "get_active_run_id") else "") or "RUN-BUNDLE")
    out_dir = Path(store.project_dir) / "reports" / "validation_bundles"
    out_dir.mkdir(parents=True, exist_ok=True)

    f_rows = findings if findings is not None else (store.get_run_findings(rid) if rid and hasattr(store, "get_run_findings") else [])
    rec_objs: list[UnifiedEvidenceRecord] = []
    for item in (records or []):
        if isinstance(item, UnifiedEvidenceRecord):
            rec_objs.append(item)
        elif isinstance(item, dict):
            rec_objs.append(build_unified_evidence_record(
                finding_id=str(item.get("finding_id") or "STRIX-0001"),
                project_id=str(item.get("project_id") or pid),
                session_id=str(item.get("session_id") or rid),
                source_tool=str(item.get("source_tool") or "strix-enterprise"),
                source_tool_version=str(item.get("source_tool_version") or "1.8.0"),
                original_evidence_ref=str(item.get("original_evidence_ref") or "strix:state.db"),
                authorized_env_ref=str(item.get("authorized_env_ref") or site_url),
                expected_observation=str(item.get("expected_observation") or "Secure control behavior."),
                actual_observation=str(item.get("actual_observation") or "Observed evidence recorded."),
                recorded_procedure_ref=str(item.get("recorded_procedure_ref") or "strix_procedure"),
                independent_reviewer_ref=str(item.get("independent_reviewer_ref") or "unassigned:ag12_review_pending"),
                reproducibility_status=str(item.get("reproducibility_status") or "procedure_recorded_only"),
                verification_status=str(item.get("verification_status") or "pending_review"),
                review_limitations=str(item.get("review_limitations") or "Redacted bundle export."),
                metadata=item.get("metadata") if isinstance(item.get("metadata"), dict) else {},
            ))

    dd_json_p = out_dir / "defectdojo_findings.json"
    dd_payload = DefectDojoIntegrationAdapter().export_findings_for_defectdojo(f_rows, project_id=pid, session_id=rid)
    dd_json_p.write_text(json.dumps(dd_payload, indent=2) + "\n", encoding="utf-8")

    dradis_xml_p = out_dir / "dradis_ce_v4.xml"
    dradis_xml = DradisCEAdapter().export_project_to_ce_xml(rec_objs, project_id=pid, node_label=f"{pid} ({site_url})")
    dradis_xml_p.write_text(dradis_xml, encoding="utf-8")

    zap_xml_p = out_dir / "owasp_zap_passive.xml"
    zap_xml = OWASPZapEvidenceAdapter().export_passive_zap_xml(rec_objs, site_url=site_url)
    zap_xml_p.write_text(zap_xml, encoding="utf-8")

    return {
        "bundle_dir": str(out_dir),
        "defectdojo_json": str(dd_json_p),
        "dradis_ce_xml": str(dradis_xml_p),
        "zap_passive_xml": str(zap_xml_p),
    }


def export_sarif_210_report(store: AssessmentStateStore, *, run_id: str = "", out_path: Path | None = None) -> dict[str, Any]:
    """
    Phase 6.5 Native OASIS SARIF 2.1.0 Exporter honoring AG-12 verification status and 7-framework
    compliance metadata without auto-promoting unverified candidates.
    """
    import sqlite3 as _sq3
    from nexus.enterprise_p65.compliance_and_risk import (
        assemble_enterprise_report,
        export_report_to_sarif_210,
    )

    pid = str(getattr(store, "project_id", "") or Path(store.project_dir).name)
    rows: list[dict[str, Any]] = []
    if run_id and hasattr(store, "get_run_findings"):
        rows = [dict(r) for r in (store.get_run_findings(run_id) or [])]
    else:
        dbp = Path(store.project_dir) / "state.db"
        if dbp.is_file():
            con = _sq3.connect(f"file:{dbp}?mode=ro", uri=True)
            con.row_factory = _sq3.Row
            try:
                rows = [dict(r) for r in con.execute("SELECT * FROM run_findings").fetchall()]
                if not rows:
                    r_p08 = con.execute("SELECT payload_json FROM phase_datasets WHERE dataset_key='p08_validated_findings' ORDER BY rowid DESC LIMIT 1").fetchone()
                    if r_p08 and r_p08["payload_json"]:
                        parsed_p08 = json.loads(r_p08["payload_json"])
                        if isinstance(parsed_p08, list):
                            rows = [x for x in parsed_p08 if isinstance(x, dict)]
            except Exception:
                rows = []
            finally:
                con.close()
    rep = assemble_enterprise_report(
        project_id=pid,
        scope={"project_id": pid, "project_dir": str(store.project_dir)},
        findings=rows,
    )
    sarif = export_report_to_sarif_210(rep)
    target_file = Path(out_path) if out_path else (Path(store.project_dir) / "reports" / "strix_findings.sarif")
    target_file.parent.mkdir(parents=True, exist_ok=True)
    target_file.write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")
    return {
        "sarif_path": str(target_file),
        "results_count": len(sarif["runs"][0]["results"]),
        "rules_count": len(sarif["runs"][0]["tool"]["driver"]["rules"]),
        "executive_summary": rep["executive_summary"],
    }
