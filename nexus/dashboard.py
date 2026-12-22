#!/usr/bin/env python3
"""
STRIX NEXUS — 13-Section Dark Cybersecurity Intelligence Dashboard (STRIX_NEXUS_DASHBOARD.html).

100% real assessment data from SQLite + Knowledge Graph + Phase datasets (ZERO fake metrics).
Includes an interactive SVG Knowledge Graph visualizer and instant sidebar navigation across all 13 sections.
"""

from __future__ import annotations

import datetime
import html
import json
import math
from pathlib import Path
from typing import Any

from enterprise.state import AssessmentStateStore, list_all_projects

from .agents import AGENT_ROSTER, AGENT_SPECS
from .knowledge_graph import KnowledgeGraph
from .memory import ThreeLayerMemory


def _render_svg_graph(graph: dict[str, Any]) -> str:
    """Render a clean, real-data layered SVG Knowledge Graph from SQLite kg_nodes & kg_edges."""
    nodes = graph.get("nodes") or []
    edges = graph.get("edges") or []
    if not nodes:
        return "<p class='muted'>No graph entities populated yet.</p>"

    layer_order = ["Domain", "IP", "Service", "Application", "Technology", "Endpoint", "Parameter", "Identity", "Role", "Hypothesis", "Vulnerability", "AttackPath", "Evidence", "Remediation"]
    colors = {
        "Domain": "#38bdf8", "IP": "#0ea5e9", "Service": "#6366f1", "Application": "#818cf8",
        "Technology": "#2dd4bf", "Endpoint": "#a78bfa", "Parameter": "#60a5fa", "Identity": "#f59e0b",
        "Role": "#fbbf24", "Hypothesis": "#c084fc",
        "Vulnerability": "#ff4d6d", "AttackPath": "#fb7185", "Evidence": "#06d6a0", "Remediation": "#22c55e",
    }
    by_type: dict[str, list[dict]] = {}
    for n in nodes[:60]:
        by_type.setdefault(n["entity_type"], []).append(n)

    present_layers = [t for t in layer_order if t in by_type]
    width = max(920, len(present_layers) * 165)
    max_col = max((len(by_type[t]) for t in present_layers), default=1)
    height = max(360, min(720, max_col * 56 + 70))

    pos: dict[str, tuple[float, float]] = {}
    for ci, etype in enumerate(present_layers):
        col_nodes = by_type[etype][:12]
        x = 90 + ci * ((width - 180) / max(1, len(present_layers) - 1)) if len(present_layers) > 1 else width / 2
        step_y = (height - 80) / max(1, len(col_nodes))
        for ri, n in enumerate(col_nodes):
            y = 55 + ri * step_y + step_y / 2
            pos[n["node_id"]] = (x, y)

    svg_edges = []
    for ed in edges[:120]:
        s = pos.get(ed["source_id"])
        t = pos.get(ed["target_id"])
        if not s or not t:
            continue
        svg_edges.append(
            f"<line x1='{s[0]:.1f}' y1='{s[1]:.1f}' x2='{t[0]:.1f}' y2='{t[1]:.1f}' stroke='#334155' stroke-width='1.3' opacity='0.75'/>"
        )

    svg_nodes = []
    for n in nodes[:60]:
        p = pos.get(n["node_id"])
        if not p:
            continue
        col = colors.get(n["entity_type"], "#94a3b8")
        lbl = html.escape(str(n["label"])[:22])
        et = html.escape(n["entity_type"])
        svg_nodes.append(
            f"<g><circle cx='{p[0]:.1f}' cy='{p[1]:.1f}' r='9' fill='{col}' stroke='#0b1020' stroke-width='2'>"
            f"<title>{et}: {html.escape(str(n['label']))}</title></circle>"
            f"<text x='{p[0]:.1f}' y='{p[1]+21:.1f}' text-anchor='middle' fill='#cbd5e1' font-size='9.5'>{lbl}</text></g>"
        )

    return (
        f"<svg viewBox='0 0 {width} {height}' style='width:100%;height:auto;background:#070b17;border:1px solid #1e293b;border-radius:10px;'>"
        + "".join(svg_edges) + "".join(svg_nodes) + "</svg>"
    )


def _tbl_html(headers: list[str], rows: list[list[str]]) -> str:
    if not rows:
        return "<p class='muted'>No records observed for this section.</p>"
    th = "".join(f"<th>{html.escape(h)}</th>" for h in headers)
    trs = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><thead><tr>{th}</tr></thead><tbody>{trs}</tbody></table>"


def render_nexus_dashboard(
    store: AssessmentStateStore,
    kg: KnowledgeGraph,
    *,
    run_id: str = "",
    memory_path: Path | str | None = None,
    outcomes_path: Path | str | None = None,
    ctf_shared_db_path: Path | str | None = None,
    bounty_db_path: Path | str | None = None,
) -> Path:
    proj = store.load_project() or {}
    manifest = proj.get("manifest") or {}
    domain = proj.get("primary_domain") or "target"
    pid = proj.get("project_id") or "PRJ"
    e = html.escape

    current_run_id = run_id or (store.get_active_run_id() if hasattr(store, "get_active_run_id") else "")
    cur_run_rec = store.get_assessment_run(current_run_id) if (current_run_id and hasattr(store, "get_assessment_run")) else None
    all_runs = store.list_assessment_runs() if hasattr(store, "list_assessment_runs") else []
    previous_runs = [r for r in all_runs if r.get("run_id") != current_run_id]
    historical_findings = store.get_historical_findings(exclude_run_id=current_run_id) if hasattr(store, "get_historical_findings") else []

    p02 = store.load_dataset("p02_recon", {})
    p03 = store.load_dataset("p03_attack_surface", {})
    p04 = store.load_dataset("p04_endpoints", {})
    p05 = store.load_dataset("p05_tech_infra", {})
    # Strictly load current-run findings & risk analysis when run-scoped datasets exist
    p08 = (
        store.load_run_dataset(current_run_id, "p08_validated_findings", None)
        if (current_run_id and hasattr(store, "load_run_dataset"))
        else None
    )
    if p08 is None:
        raw_p08 = store.load_dataset("p08_validated_findings", {})
        p08 = raw_p08 if (not current_run_id or raw_p08.get("run_id") in ("", current_run_id)) else {"confirmed": [], "likely": [], "unverified": [], "false_positives": [], "all_findings": []}
    p09 = (
        store.load_run_dataset(current_run_id, "p09_risk_analysis", None)
        if (current_run_id and hasattr(store, "load_run_dataset"))
        else None
    )
    if p09 is None:
        p09 = store.load_dataset("p09_risk_analysis", {})
    val_qa = store.load_dataset("nexus_live_validation", {})
    corr = store.load_dataset("nexus_correlation_and_chains", {})
    agent_act = store.load_dataset("nexus_agent_activity", [])
    tool_reg = store.load_dataset("nexus_tool_registry", [])
    tool_health = store.load_dataset("nexus_tool_health", {})
    if not tool_health:
        from .tool_registry import load_cached_tool_health
        tool_health = load_cached_tool_health()
    tool_failures = store.load_dataset("nexus_tool_health_failures", [])
    app_model = store.load_dataset("nexus_app_architecture", {})
    collab = store.load_dataset("nexus_collaboration", {})
    agent_matrix = store.load_dataset("nexus_agent_execution_matrix", {})
    tool_logs = store.get_tool_logs(run_id=current_run_id) if current_run_id else store.get_tool_logs()
    meth_plan = (
        store.load_run_dataset(current_run_id, "methodology_plan", {})
        if (current_run_id and hasattr(store, "load_run_dataset"))
        else {}
    ) or store.load_dataset("methodology_plan", {})
    # Strictly read CURRENT RUN methodology states from SQLite — NEVER previous runs!
    meth_prog = (
        store.get_run_methodology_states(current_run_id)
        if (current_run_id and hasattr(store, "get_run_methodology_states"))
        else store.load_dataset("methodology_progress", {})
    )
    native_tel = (
        store.load_run_dataset(current_run_id, "native_run_telemetry", {})
        if (current_run_id and hasattr(store, "load_run_dataset"))
        else {}
    ) or store.load_dataset("native_run_telemetry", {}) or {}
    if not native_tel.get("native_agents"):
        nc = store.load_dataset("nexus_native_coverage", {}) or {}
        if nc.get("reconciled"):
            native_tel = {
                **native_tel,
                "run_status": native_tel.get("run_status") or nc.get("scan_status", ""),
                "native_agents": [{"name": a.get("agent_name", ""), "status": a.get("status", ""), "skills": a.get("skills") or [], "task": a.get("task", "")} for a in (nc.get("agents") or [])],
                "skills_loaded": native_tel.get("skills_loaded") or nc.get("skills_exercised") or [],
                "tools_invoked": native_tel.get("tools_invoked") or [],
                "coverage_entries_count": native_tel.get("coverage_entries_count") or nc.get("entries_count", 0),
                "mcp_calls_count": int(native_tel.get("mcp_calls_count") or 0),
            }

    graph = kg.export_graph()
    decisions = kg.get_decisions()
    hyps = kg.get_hypotheses()
    paths = kg.get_attack_paths()
    ev_rows = store.get_evidence(run_id=current_run_id) if current_run_id else store.get_evidence()
    execs = store.get_phase_executions(run_id=current_run_id) if current_run_id else store.get_phase_executions()
    all_projs = list_all_projects()
    from .observability import _resolve_ro_learning_paths, compute_closed_loop_learning_telemetry

    _ro_lpaths = _resolve_ro_learning_paths(
        memory_path=memory_path,
        outcomes_path=outcomes_path,
        ctf_shared_db_path=ctf_shared_db_path,
        bounty_db_path=bounty_db_path,
    )
    global_km = ThreeLayerMemory.load_global_knowledge_from(_ro_lpaths["memory_path"])
    cl_v54 = compute_closed_loop_learning_telemetry(
        memory_path=_ro_lpaths["memory_path"],
        outcomes_path=_ro_lpaths["outcomes_path"],
        ctf_shared_db_path=_ro_lpaths["ctf_shared_db_path"],
        bounty_db_path=_ro_lpaths["bounty_db_path"],
        store_or_project_path=store,
        run_id=current_run_id,
    )
    lc_v54 = cl_v54["layer_c"]
    ns6_v54 = lc_v54["namespaces_6"]
    te_v54 = lc_v54["technique_effectiveness"]
    neg_v54 = lc_v54["negative_knowledge"]
    hyg_v54 = lc_v54["hygiene"]
    ko_v54 = cl_v54["dual_kb_outcomes"]
    ctf_v54 = cl_v54["ctf_shared_knowledge"]
    bm_v54 = cl_v54["bounty_memory"]
    ckpt_v54 = cl_v54["learning_checkpoint"]

    confirmed = p08.get("confirmed") or []
    fps = p08.get("false_positives") or []
    cov = p09.get("assessment_coverage") or {}
    cov_state = str(cov.get("state") or "NOT ASSESSED")
    cov_pct = cov.get("coverage_pct", 0)
    grade = p09.get("posture_grade", f"N/A ({cov_state})")
    score_disp = str(p09.get("posture_score_display") or (f"{p09.get('posture_score')}/100" if p09.get("grade_valid") else "N/A"))
    zero_interp = str(p09.get("zero_finding_interpretation") or cov.get("zero_finding_interpretation") or "")
    sub_inv = (
        store.get_subdomain_assets(project_id=pid)
        if hasattr(store, "get_subdomain_assets")
        else []
    ) or (p02.get("subdomain_inventory") or [])
    now_str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    # Build 14 real-data panels (strictly scoped to CURRENT RUN)
    meth_rows_html = []
    cur_completed_cnt = 0
    cur_selected_cnt = 0
    if meth_plan.get("selected_ids"):
        from .methodology_selector import METHODOLOGY_CATALOG
        sel_m = set(meth_plan.get("selected_ids") or [])
        cur_selected_cnt = len(sel_m)
        for m in METHODOLOGY_CATALOG:
            prec = meth_prog.get(m["id"]) or {}
            st = str(prec.get("status") or ("excluded" if m["id"] not in sel_m else "selected"))
            t_st = str(prec.get("truth_state") or ("Excluded" if st == "excluded" else "Selected"))
            att_no = int(prec.get("current_attempt") or 1)
            if st == "completed" or t_st in ("Passive analysis completed", "Active assessment completed", "Verification completed"):
                cur_completed_cnt += 1
                lbl_html = f"<span style='opacity:0.48;text-decoration:line-through'>&#10003; {e(m['label'])}</span>"
            elif st == "excluded":
                lbl_html = f"<span class='muted'>{e(m['label'])}</span>"
            else:
                lbl_html = f"<b>{e(m['label'])}</b>"
            ag_lbl = ", ".join(prec.get("native_agents") or m["agents"])
            ev_lbl = str(prec.get("evidence_ref") or "")
            note_lbl = str(prec.get("note") or "")
            if ev_lbl:
                note_lbl = f"{note_lbl} [{ev_lbl}]" if note_lbl else ev_lbl
            meth_rows_html.append([e(m["category"]), lbl_html, f"<span class='tag'>{e(t_st)}</span>", f"#{att_no}", e(ag_lbl), e(note_lbl)])

    native_agents_html = ""
    if native_tel.get("native_agents"):
        native_agents_html = (
            "<h3>Native STRIX Dynamic Agent Execution (Authoritative Engine: strix.real)</h3>"
            + f"<p class='muted'>Native Run Status: <code>{e(str(native_tel.get('run_status','')))}</code> &nbsp;|&nbsp; "
            + f"Skills Loaded by Native Agents: <b>{len(native_tel.get('skills_loaded') or [])}</b> &nbsp;|&nbsp; "
            + f"Native Tools Invoked: <b>{len(native_tel.get('tools_invoked') or [])}</b> &nbsp;|&nbsp; "
            + f"MCP Calls (Run-Scoped): <b>{int(native_tel.get('mcp_calls_count') or 0)}</b> &nbsp;|&nbsp; "
            + f"Coverage Records: <b>{native_tel.get('coverage_entries_count', 0)}</b></p>"
            + _tbl_html(
                ["Native Agent", "Status", "Loaded Skills", "Assigned Task"],
                [
                    [f"<b>{e(a.get('name',''))}</b>", f"<span class='tag'>{e(a.get('status',''))}</span>", e(", ".join(a.get("skills") or []) or "—"), e(str(a.get("task",""))[:120])]
                    for a in (native_tel.get("native_agents") or [])[:25]
                ],
            )
        )

    # Phase 4.7 Final Remediation: 9-State Coverage Ledger, Termination Reason & Discovered Assets
    ledger_9_html = ""
    term_reason_str = "in_progress"
    overall_status_str = str((cur_run_rec or {}).get("status") or "running").upper()
    discovered_assets_html = ""
    try:
        from nexus.config_manager import get_active_assessment_auth_profile, resolve_authorization_mode
        from nexus.coverage_assurance import build_coverage_ledger
        from nexus.execution_state import evaluate_assessment_completion

        comp_eval = evaluate_assessment_completion(
            run_id=current_run_id,
            native_run_status=str(native_tel.get("run_status") or (cur_run_rec or {}).get("status") or "unknown"),
            native_agents=list(native_tel.get("native_agents") or []),
            records=meth_prog,
            coverage_gaps_count=len(native_tel.get("coverage_gaps") or []),
        )
        overall_status_str = str(comp_eval.get("overall_assessment_status") or overall_status_str)
        term_reason_str = str(comp_eval.get("termination_reason") or term_reason_str)
        l9 = build_coverage_ledger(
            meth_prog,
            run_id=current_run_id,
            run_status=overall_status_str,
            termination_reason=term_reason_str,
            coverage_gaps=list(native_tel.get("coverage_gaps") or []),
        )
        c9 = l9["counts_9"]
        auth_m, _ = resolve_authorization_mode()
        active_ap = get_active_assessment_auth_profile() or {}
        ap_lbl = f"{active_ap.get('name')} (expires {str(active_ap.get('expires_at',''))[:19]})" if active_ap.get("profile_id") else "None (strict default)"
        ledger_9_html = (
            "<h3>9-State Assessment Coverage Ledger &amp; Termination Status (Absence of Findings &ne; Evaluated)</h3>"
            + f"<p class='muted'>Overall Status: <span class='tag'>{e(overall_status_str)}</span> &nbsp;|&nbsp; "
            + f"Termination Reason: <code>{e(term_reason_str)}</code> &nbsp;|&nbsp; "
            + f"Authorization Mode: <code>{e(auth_m)}</code> &nbsp;|&nbsp; "
            + f"Auth Profile: <code>{e(ap_lbl)}</code></p>"
            + _tbl_html(
                ["Coverage Category", "Count", "Definition"],
                [[f"<code>{e(k)}</code>", f"<b>{c9.get(k, 0)}</b>", e(l9["definitions"].get(k, ""))] for k in c9],
            )
        )
        # Load discovered_assets if table exists
        with store._conn() as _c_da:
            _has_da = _c_da.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='discovered_assets'").fetchone()
            if _has_da:
                da_rows = [dict(r) for r in _c_da.execute("SELECT * FROM discovered_assets ORDER BY discovery_timestamp DESC LIMIT 60").fetchall()]
                if da_rows:
                    discovered_assets_html = (
                        f"<h3>Discovered Asset Inventory ({len(da_rows)} Tracked — Discovery &ne; Authorization)</h3>"
                        + _tbl_html(
                            ["Type", "Asset", "Parent", "Ownership", "Scope", "Authorization", "Assessment Status", "Review"],
                            [
                                [
                                    f"<code>{e(str(r.get('asset_type','')))}</code>",
                                    f"<code>{e(str(r.get('identifier','')))}</code>",
                                    e(str(r.get("parent_asset", ""))),
                                    e(str(r.get("ownership_status", ""))),
                                    f"<span class='tag'>{e(str(r.get('scope_classification','')))}</span>",
                                    f"<span class='tag'>{e(str(r.get('authorization_status','')))}</span>",
                                    e(str(r.get("assessment_status", ""))),
                                    "REQUIRED" if r.get("operator_review_required") else "—",
                                ]
                                for r in da_rows
                            ],
                        )
                    )
    except Exception:
        pass

    run_banner_html = (
        f"<div style='margin:0 0 14px 0;padding:10px 14px;border-radius:10px;border:1px solid #264075;background:#0e1b36;display:flex;justify-content:space-between;flex-wrap:wrap;gap:10px;align-items:center'>"
        f"<div><span class='tag' style='background:#0369a1;color:#fff'>CURRENT RUN: {e(current_run_id or 'UNASSIGNED')}</span> &nbsp;"
        f"<span class='muted'>Status: <b>{e(overall_status_str)}</b> &nbsp;|&nbsp; Termination: <code>{e(term_reason_str)}</code> &nbsp;|&nbsp; "
        f"Mode: <b>{e(str((cur_run_rec or {}).get('mode') or meth_plan.get('assessment_mode') or 'full').upper())}</b> &nbsp;|&nbsp; "
        f"Current Completed: <b>{cur_completed_cnt}/{cur_selected_cnt}</b> &nbsp;|&nbsp; "
        f"Learning Checkpoint: <code>{e(str(ckpt_v54.get('checkpoint_state', 'not_started')))}</code></span></div>"
        f"<div class='muted'>Prior Runs Archived: <b>{len(previous_runs)}</b> &nbsp;|&nbsp; Historical Findings (Isolated): <b>{len(historical_findings)}</b> &nbsp;|&nbsp; "
        f"Layer C Hygiene: <b>{'OK' if hyg_v54.get('hygiene_ok') else 'ALERT'}</b> (leaks: <b>{int(hyg_v54.get('leak_count') or 0)}</b>)</div>"
        f"</div>"
    )

    s1_cmd = (
        run_banner_html
        + f"<div class='kpis'>"
        f"<div class='kpi'><div class='lbl'>Posture Grade</div><div class='val cyan'>{e(str(grade))}</div><div class='det'>Score: {e(score_disp)} &nbsp;|&nbsp; Coverage: {e(cov_state)} ({cov_pct}%)</div></div>"
        f"<div class='kpi'><div class='lbl'>Current-Run Vulns</div><div class='val red'>{len(confirmed)}</div><div class='det'>False Positives Eliminated: {len(fps)} | Historical: {len(historical_findings)}</div></div>"
        f"<div class='kpi'><div class='lbl'>Knowledge Graph</div><div class='val purple'>{graph['node_count']}</div><div class='det'>{graph['edge_count']} semantic edges</div></div>"
        f"<div class='kpi'><div class='lbl'>Attack Paths</div><div class='val amber'>{len(paths)}</div><div class='det'>Hypotheses tracked: {len(hyps)}</div></div>"
        f"<div class='kpi'><div class='lbl'>Native Agents</div><div class='val green'>{len(native_tel.get('native_agents') or [])}</div><div class='det'>Current-run evidence: {len(ev_rows)}</div></div>"
        f"</div>"
        + (f"<p class='muted' style='margin:8px 0 14px 0;padding:10px;border-left:3px solid #f59e0b;background:rgba(245,158,11,0.08)'><b>Coverage Interpretation:</b> {e(zero_interp)}</p>" if zero_interp else "")
        + ledger_9_html
        + discovered_assets_html
        + native_agents_html
        + (f"<h3>Current Assessment Methodologies — CURRENT RUN: {e(current_run_id or 'N/A')} (Strictly Run-Isolated)</h3>" + _tbl_html(["Category", "Methodology", "Truth State", "Attempt", "Native Agents", "Current-Run Evidence / Notes"], meth_rows_html) if meth_rows_html else "")
        + "<h3>Recent Reasoning Engine Decisions (Steps A-I)</h3>"
        + _tbl_html(["Time", "Phase", "Agent", "Observation", "Decision", "Rationale"], [[e(d["timestamp"][11:19]), e(d["step_phase"]), e(d["agent_name"]), e(d["observation"][:90]), f"<b>{e(d['decision'])}</b>", e(d["rationale"][:110])] for d in decisions[-15:][::-1]])
    )

    s2_active = (
        f"<h3>Current Assessment Run (<code>{e(current_run_id or 'UNASSIGNED')}</code>)</h3>"
        + _tbl_html(
            ["Run ID", "Mode", "Kind", "Status", "Started (UTC)", "Native Run Dir", "Completed / Selected"],
            [
                [
                    f"<code><b>{e(current_run_id)}</b></code>",
                    e(str((cur_run_rec or {}).get("mode") or meth_plan.get("assessment_mode") or "full").upper()),
                    e(str((cur_run_rec or {}).get("run_kind") or "fresh").upper()),
                    f"<span class='tag'>{e(str((cur_run_rec or {}).get('status') or 'running'))}</span>",
                    e(str((cur_run_rec or {}).get("started_at") or now_str)),
                    f"<code>{e(str((cur_run_rec or {}).get('native_run_name') or 'pending'))}</code>",
                    f"<b>{cur_completed_cnt}/{cur_selected_cnt}</b>",
                ]
            ] if current_run_id else [],
        )
        + f"<h3>Previous Assessments (Archived Run History — {len(previous_runs)} Prior Run(s))</h3>"
        + _tbl_html(
            ["Run ID", "Mode", "Kind", "Status", "Started (UTC)", "Ended (UTC)", "Native Run Dir", "Summary"],
            [
                [
                    f"<code>{e(str(r.get('run_id','')))}</code>",
                    e(str(r.get("mode", "")).upper()),
                    e(str(r.get("run_kind", "")).upper()),
                    f"<span class='tag'>{e(str(r.get('status','')))}</span>",
                    e(str(r.get("started_at", ""))[:19]),
                    e(str(r.get("ended_at") or "—")[:19]),
                    f"<code>{e(str(r.get('native_run_name') or '—'))}</code>",
                    e(
                        f"Completed: {(r.get('summary') or {}).get('completed_methodologies', 0)}/{(r.get('summary') or {}).get('selected_methodologies', 0)} | "
                        f"Findings: {(r.get('summary') or {}).get('confirmed_findings', 0)}"
                    ),
                ]
                for r in previous_runs[:30]
            ],
        )
        + "<h3>All Workspace Projects</h3>"
        + _tbl_html(
            ["Project ID", "Domain", "Status", "Completed Phases", "Last Updated"],
            [[f"<code>{e(p['project_id'])}</code>", e(p["primary_domain"]), f"<span class='tag'>{e(p['status'])}</span>", f"{len(p['completed_phases'])}/12", e(p["updated_at"])] for p in all_projs[:20]],
        )
    )

    s3_graph = _render_svg_graph(graph) + "<h3>Entity Distribution</h3>" + _tbl_html(
        ["Node ID", "Entity Type", "Label"],
        [[f"<code>{e(n['node_id'])}</code>", f"<span class='tag'>{e(n['entity_type'])}</span>", e(n["label"])] for n in graph["nodes"][:45]],
    )

    s4_agents = (
        "<h3>Real 16-Agent Execution Matrix (Verified Runtime Telemetry — Zero Fabricated Progress)</h3>"
        + _tbl_html(
            ["Agent ID", "Specialist Agent", "Tasks Recv", "Skills", "Tools Invoked", "Evidence IDs", "Delegated", "Limitations / Errors"],
            [
                [
                    f"<code>{e(a['id'])}</code>",
                    f"<b>{e(a['name'])}</b>",
                    str((agent_matrix.get(a["id"]) or {}).get("tasks_received", 0)),
                    str(len((agent_matrix.get(a["id"]) or {}).get("skills_selected") or [])),
                    f"<code>{e(', '.join((agent_matrix.get(a['id']) or {}).get('tools_invoked') or []) or 'none')}</code>",
                    str(len((agent_matrix.get(a["id"]) or {}).get("evidence_ids") or [])),
                    e(", ".join((agent_matrix.get(a["id"]) or {}).get("delegated_followups") or []) or "—"),
                    e("; ".join((agent_matrix.get(a["id"]) or {}).get("limitations_or_errors") or [])[:100] or "None"),
                ]
                for a in AGENT_SPECS
            ],
        )
        + "<h3>Agent Role &amp; Permission Specifications</h3>"
        + _tbl_html(
            ["Agent ID", "Specialist Agent", "Role", "Permissions", "Inputs -> Outputs"],
            [[f"<code>{e(a['id'])}</code>", f"<b>{e(a['name'])}</b>", e(a["role"]), f"<code>{e(a['permissions'])}</code>", f"<code>{e(a['inputs'])} &rarr; {e(a['outputs'])}</code>"] for a in AGENT_SPECS],
        )
    ) + "<h3>Cross-Agent Collaborative Handoffs &amp; Resource Deduplication</h3>" + (
        f"<p class='muted'>Tasks dispatched: <b>{(collab.get('summary') or {}).get('total_tasks', 0)}</b> / budget {(collab.get('summary') or {}).get('budget_limit', 80)} &nbsp;|&nbsp; "
        f"Duplicate tasks prevented: <b>{(collab.get('summary') or {}).get('duplicates_prevented', 0)}</b> &nbsp;|&nbsp; "
        f"Recorded coverage gaps: <b>{len(collab.get('coverage_gaps') or [])}</b></p>"
    ) + _tbl_html(
        ["Task ID", "From Agent", "To Agent", "Task Type", "Target", "Status", "Summary"],
        [[f"<code>{e(t['task_id'])}</code>", e(t["from_agent"]), e(t["to_agent"]), f"<code>{e(t['task_type'])}</code>", f"<code>{e(t['target_ref'])}</code>", f"<span class='tag'>{e(t['status'])}</span>", e(str(t.get("result_summary",""))[:90])] for t in (collab.get("tasks") or [])[:25]],
    ) + "<h3>Live Agent Execution Activity</h3>" + _tbl_html(
        ["Time", "Agent", "Status", "Activity Summary"],
        [[e(a["timestamp"][11:19]), e(a["agent_name"]), f"<span class='tag'>{e(a['status'])}</span>", e(a["summary"])] for a in agent_act],
    )

    s5_surface = "<h3>Subdomain Discovery, Scope &amp; Per-Subdomain Assessment Matrix</h3>" + _tbl_html(
        ["Subdomain", "Scope Status", "DNS / IPs", "Live Status", "Technologies", "Methodologies Run", "Assessment Status", "Findings (Conf/Cand/Unv)", "Change", "Last Assessed"],
        [
            [
                f"<code>{e(s.get('hostname',''))}</code>",
                f"<span class='tag'>{e(str(s.get('scope_status','scope_uncertain')).upper())}</span>",
                e(", ".join((s.get("ip_addresses") or s.get("resolved_addresses") or [])[:3]) or "—"),
                e(str(s.get("live_status") or (f"HTTP {s.get('http_status')}" if s.get("http_status") else "unknown"))),
                e(", ".join((s.get("technologies") or ([s["technology"]] if s.get("technology") else []))[:4]) or "—"),
                e(", ".join((s.get("methodologies_executed") or [])[:4]) or "—"),
                f"<span class='tag'>{e(str(s.get('assessment_status','not_assessed')))}</span>",
                e(
                    f"{(s.get('findings_summary') or {}).get('confirmed', 0)} / "
                    f"{(s.get('findings_summary') or {}).get('likely', 0)} / "
                    f"{(s.get('findings_summary') or {}).get('unverified', 0) + (s.get('findings_summary') or {}).get('not_confirmed', 0) + (s.get('findings_summary') or {}).get('inconclusive', 0)}"
                ),
                f"<span class='tag'>{e(str(s.get('change_status','new')))}</span>",
                e(str(s.get("last_assessed_at") or s.get("last_seen_at") or "—")[:19]),
            ]
            for s in sub_inv[:60]
        ],
    ) + "<h3>Living Application Architecture &amp; Business Workflows</h3>" + _tbl_html(
        ["Workflow ID", "Workflow", "State Transitions", "Endpoints", "Sandbox Requirement"],
        [[f"<code>{e(w['workflow_id'])}</code>", f"<b>{e(w['name'])}</b>", e(w["state_transitions"]), e(", ".join(w.get("endpoints") or [])[:80]), e(w["test_account_requirement"])] for w in (app_model.get("workflows") or [])],
    ) + "<h3>Classified Assets</h3>" + _tbl_html(
        ["ID", "URL", "Category", "Auth", "Priority"],
        [[e(a["id"]), f"<code>{e(a['url'])}</code>", e(a["category"]), e(a["auth_required"]), e(a["priority"])] for a in (p03.get("assets") or [])],
    ) + "<h3>Mapped Endpoints &amp; Functional Semantics</h3>" + _tbl_html(
        ["ID", "Method", "Path", "Status", "Relevant Vulns"],
        [[e(ep["id"]), f"<code>{e(ep['method'])}</code>", f"<code>{e(ep['path'])}</code>", e(str(ep["status"])), e(", ".join(ep.get("relevant_vulns") or []))] for ep in (p04.get("endpoints") or [])[:40]],
    ) + "<h3>Honest Coverage Gaps &amp; Uncertainties</h3>" + _tbl_html(
        ["Area", "Surface", "Reason", "Recommended Action"],
        [[e(g["area"]), f"<code>{e(g['target_ref'])}</code>", e(g["reason"]), e(g["recommended_action"])] for g in (collab.get("coverage_gaps") or [])],
    )

    s6_vulns = (
        f"<h3>Current Assessment Findings — CURRENT RUN: <code>{e(current_run_id or 'N/A')}</code></h3>"
        + _tbl_html(
            ["ID", "Subdomain", "Severity", "Validation Status", "CWE/CVE", "Endpoint / Param", "Methodology", "Title", "Confidence"],
            [
                [
                    f"<code>{e(f['id'])}</code>",
                    f"<code>{e(str(f.get('subdomain') or f.get('affected_host') or domain))}</code>",
                    f"<b>{e(str(f['severity']).upper())}</b>",
                    f"<span class='tag'>{e(str(f.get('validation_status') or f.get('classification','')))}</span>",
                    f"<code>{e(' / '.join(x for x in (f.get('cwe'), f.get('cve')) if x) or '—')}</code>",
                    f"<code>{e(str(f.get('endpoint','/')) + (' [' + str(f['parameter']) + ']' if f.get('parameter') else ''))}</code>",
                    e(str(f.get("discovery_methodology") or f.get("methodology_id") or f.get("tool_used",""))[:40]),
                    e(f["title"]),
                    e(str(f.get("confidence",""))),
                ]
                for f in (p08.get("all_findings") or [])
            ],
        )
        + f"<h3>Historical Findings (Prior Runs — Reference Only; Never Counted as Current-Run Completed Tests)</h3>"
        + _tbl_html(
            ["Origin Run ID", "Finding ID", "Severity", "Classification", "Endpoint", "Title", "Recorded (UTC)"],
            [
                [
                    f"<code>{e(str(hf.get('run_id','')))}</code>",
                    f"<code>{e(str(hf.get('finding_id','')))}</code>",
                    f"<b>{e(str(hf.get('severity','')).upper())}</b>",
                    f"<span class='tag'>{e(str(hf.get('classification','')))}</span>",
                    f"<code>{e(str(hf.get('endpoint','/')))}</code>",
                    e(str(hf.get("title", ""))),
                    e(str(hf.get("recorded_at", ""))[:19]),
                ]
                for hf in historical_findings[:60]
            ],
        )
        + "<h3>Systemic Root-Cause Correlation</h3>"
        + _tbl_html(
            ["Root-Cause Category", "Findings", "IDs", "Systemic Remediation"],
            [[f"<b>{e(c['root_cause_category'])}</b>", str(c["finding_count"]), e(", ".join(c["finding_ids"])), e(c["systemic_fix"])] for c in (corr.get("correlations") or [])],
        )
    )

    s7_paths = _tbl_html(
        ["Path ID", "Attack-Path Risk", "Status", "Title", "Initial -> Subsequent Weakness", "Business Consequence", "Remediation"],
        [[f"<code>{e(ap['path_id'])}</code>", f"<b class='amber'>{ap['attack_path_risk_score']}/10</b>", f"<span class='tag'>{e(ap['validation_status'])}</span>", f"<b>{e(ap['title'])}</b>", e(f"{ap['initial_weakness']} -> {ap['subsequent_weakness']}"), e(ap["business_consequence"]), e(ap["remediation"])] for ap in paths],
    )

    s8_val = (
        "<h3>Validation &amp; Independent Security Review (8-Level Verification Taxonomy &amp; Explainable Confidence)</h3>"
        + f"<p class='muted'>Conflicting evidence detected: <b>{val_qa.get('conflicting_evidence_count', 0)}</b> &nbsp;|&nbsp; Returned for reinvestigation: <b>{len(val_qa.get('returned_to_investigation') or [])}</b> &nbsp;|&nbsp; <i>Confidence scores are explainable heuristics and are NOT standalone proof.</i></p>"
        + _tbl_html(
            ["Finding ID", "Title", "Verification Stage", "Method", "Confidence", "Conflicts", "Self-Critique", "QA Verdict"],
            [
                [
                    f"<code>{e(r['finding_id'])}</code>",
                    e(r["title"]),
                    f"<span class='tag'>{e(r.get('verification_stage', 'offline_rule_based'))}</span>",
                    f"<code>{e(r.get('validation_method','offline_rule_based_validation'))}</code>",
                    f"{r.get('confidence_score', 0)}/100",
                    e("; ".join(r.get("conflicting_evidence") or [])[:80] or "None"),
                    f"<b>{e(r['self_critique_score'])}</b>",
                    f"<span class='tag'>{e(r['qa_verdict'])}</span>",
                ]
                for r in (val_qa.get("records") or [])
            ],
        )
        + "<h3>Security Hypotheses & Manual Research Tracker</h3>"
        + _tbl_html(
            ["ID", "Hypothesis", "Trust Boundary", "Confidence", "Status", "Safe Validation Method"],
            [[f"<code>{e(h['hypothesis_id'])}</code>", f"<b>{e(h['title'])}</b>", e(h["trust_boundary"]), e(h["confidence"]), f"<span class='tag'>{e(h['status'])}</span>", e(h["safe_validation_method"])] for h in hyps],
        )
    )

    s9_ev = _tbl_html(
        ["Evidence ID", "Finding", "Endpoint", "Tool", "Validation", "SHA-256", "Artifact"],
        [[f"<code>{e(ev['evidence_id'])}</code>", f"<code>{e(ev.get('finding_id',''))}</code>", f"<code>{e(ev.get('endpoint',''))}</code>", e(ev.get("tool_used","")), e(ev.get("validation_result","")), f"<code>{e((ev.get('sha256') or '')[:16])}</code>", f"<a href='evidence/{e(Path(ev['file_path']).name)}'>Open Redacted Evidence</a>"] for ev in ev_rows],
    )

    s10_risk = _tbl_html(
        ["Finding ID", "Tech Severity", "CVSS", "CWE", "OWASP Web", "Business Impact", "SOC2 / ISO / PCI", "SLA"],
        [[f"<code>{e(r['finding_id'])}</code>", f"<b>{e(r['technical_severity'])}</b>", str(r["cvss_score"]), f"<code>{e(r['cwe'])}</code>", e(r["owasp_web"]), e(r["business_impact"]), f"<code>{e(r['soc2'])} | {e(r['iso27001'])} | {e(r['pci_dss'])}</code>", e(r["remediation_priority"])] for r in (p09.get("cvss_risk_rows") or [])],
    )

    s11_wb = (
        f"<p><b>Master 35-Sheet Enterprise Workbook:</b> <a href='STRIX_ENTERPRISE_VAPT_MASTER.xlsx'><code>STRIX_ENTERPRISE_VAPT_MASTER.xlsx</code></a></p>"
        f"<p class='muted'>Contains all 35 required worksheets with 10-field guidance headers, live cross-sheet formulas, Bar &amp; Pie charts, DataValidation dropdowns, conditional formatting, evidence hyperlinks, and CWE-1236 formula-injection protection.</p>"
    )

    s12_rep = (
        "<p><b>Combined Complete Report:</b> <a href='reports/STRIX_ENTERPRISE_VAPT_COMPLETE_REPORT.pdf'>PDF</a> · <a href='reports/STRIX_ENTERPRISE_VAPT_COMPLETE_REPORT.html'>HTML</a></p>"
        "<p><b>All Findings Combined (Same Format):</b> <a href='reports/ALL_FINDINGS_COMBINED.pdf'>PDF</a> · <a href='reports/ALL_FINDINGS_COMBINED.html'>HTML</a> · <a href='reports/ALL_FINDINGS_COMBINED.md'>MD</a></p>"
        + _tbl_html(
            ["Deliverable", "Markdown", "HTML", "PDF", "CSV", "JSON"],
            [
                [
                    slug,
                    f"<a href='reports/markdown/{slug}.md'>MD</a>",
                    f"<a href='reports/html/{slug}.html'>HTML</a>",
                    f"<a href='reports/pdf/{slug}.pdf'>PDF</a>",
                    f"<a href='reports/csv/{slug}.csv'>CSV</a>",
                    f"<a href='reports/json/{slug}.json'>JSON</a>",
                ]
                for slug in (
                    "01_Executive_Summary", "02_Full_Technical_VAPT_Report", "03_Reconnaissance_Report",
                    "04_Asset_Inventory_and_Attack_Surface", "05_Endpoint_Inventory", "06_API_Security_Report",
                    "07_Infrastructure_Report", "08_Vulnerability_Register", "09_Attack_Path_Analysis",
                    "10_Evidence_Appendix", "11_Risk_Register", "12_Remediation_Roadmap", "13_Retest_Report",
                    "14_Application_Architecture_Map", "15_Business_Logic_Assessment",
                )
            ],
        )
    )

    s13_cfg = (
        "<h3>Deterministic Operational Safety Guardrails</h3>"
        + _tbl_html(
            ["Policy Control", "Configured Value"],
            [
                ["Authorization Reference", e(f"{manifest.get('authorization_reference','')} ({manifest.get('authorized_by','')})")],
                ["Rate / Concurrency Limits", f"Max {manifest.get('max_requests_per_sec',5)} req/s | Max {manifest.get('max_concurrency',3)} concurrent"],
                ["Third-Party Infrastructure", "STRICTLY BLOCKED (allow_third_party=False)"],
                ["Testing Window (UTC)", e(manifest.get("testing_window_utc", "00:00-23:59"))],
                ["Global Knowledge Memory Isolation", e(global_km.get("policy", ""))],
                [
                    "Layer C Memory Hygiene (Phase 5.4)",
                    f"<span class='tag'>{'HYGIENE_OK' if hyg_v54.get('hygiene_ok') else 'HYGIENE_ALERT'}</span> &nbsp;"
                    f"Leaks: <b>{int(hyg_v54.get('leak_count') or 0)}</b> | Duplicates: <b>{int(hyg_v54.get('duplicate_lessons_count') or 0)}</b> | "
                    f"Unverified: <b>{int(hyg_v54.get('unverified_lessons_count') or 0)}</b>",
                ],
                [
                    "Current-Run Crash-Resilient Learning Checkpoint",
                    f"State: <code>{e(str(ckpt_v54.get('checkpoint_state','not_started')))}</code> | "
                    f"Checkpoint Saved: <b>{'YES' if ckpt_v54.get('checkpoint_present') else 'NO'}</b> | "
                    f"Final Recorded: <b>{'YES' if ckpt_v54.get('learning_recorded') else 'NO'}</b>",
                ],
            ],
        )
        + "<h3>Verified Tool Knowledge Registry</h3>"
        + _tbl_html(
            ["Tool", "Location", "Version", "Phases", "Question Answered"],
            [[f"<b>{e(t['name'])}</b>", e(t["location"]), f"<code>{e(t.get('version',''))}</code>", e(", ".join(t["phases"])), e(t["question_answered"])] for t in tool_reg],
        )
    )

    th_sum = tool_health.get("summary") or {}
    th_tools = tool_health.get("tools") or []
    s14_health = (
        f"<div class='kpis'>"
        f"<div class='kpi'><div class='lbl'>Working</div><div class='val green'>{th_sum.get('working', 0)}</div><div class='det'>Verified under user kali</div></div>"
        f"<div class='kpi'><div class='lbl'>Broken</div><div class='val red'>{th_sum.get('broken', 0)}</div><div class='det'>Runtime / collision errors</div></div>"
        f"<div class='kpi'><div class='lbl'>Missing</div><div class='val amber'>{th_sum.get('missing', 0)}</div><div class='det'>Not installed on PATH</div></div>"
        f"<div class='kpi'><div class='lbl'>Inaccessible</div><div class='val red'>{th_sum.get('inaccessible', 0)}</div><div class='det'>Root-owned /root symlinks</div></div>"
        f"<div class='kpi'><div class='lbl'>Unverified</div><div class='val purple'>{th_sum.get('unverified', 0)}</div><div class='det'>Sandbox-only / timeout</div></div>"
        f"</div>"
        + f"<p class='muted'>Last full toolchain audit: <code>{e(str(tool_health.get('generated_at', 'N/A')))}</code> | User: <code>{e(str(tool_health.get('user', 'kali')))}</code></p>"
        + "<h3>Toolchain Health Inventory (All Registered Tools &amp; Root Symlink Diagnostics)</h3>"
        + _tbl_html(
            ["Tool", "Status", "Permissions", "Executable", "Version", "Source", "Symlink / Detail", "Safe Alternative"],
            [
                [
                    f"<b>{e(t.get('name',''))}</b>",
                    f"<span class='tag'>{e(t.get('operational_status',''))}</span>",
                    f"<code>{e(t.get('permission_status',''))}</code>",
                    f"<code>{e(t.get('executable',''))}</code>",
                    f"<code>{e(str(t.get('version',''))[:42])}</code>",
                    e(t.get("installation_source", "")),
                    e((t.get("error_detail") or t.get("symlink_destination") or "OK")[:90]),
                    e(t.get("safe_alternative") or "—"),
                ]
                for t in th_tools
            ],
        )
        + "<h3>Executed Security Tools Audit Log (Actual Subprocess Executions in This Run)</h3>"
        + _tbl_html(
            ["Time", "Phase", "Tool", "Exit Code", "Summary", "Sanitized Command"],
            [
                [
                    e(str(tl.get("started_at", ""))[:19]),
                    f"<code>{e(tl.get('phase_id',''))}</code>",
                    f"<b>{e(tl.get('tool_name',''))}</b>",
                    f"<code>{e(str(tl.get('exit_code','')))}</code>",
                    e(str(tl.get("summary", ""))[:80]),
                    f"<code>{e(str(tl.get('command',''))[:90])}</code>",
                ]
                for tl in tool_logs[-40:]
            ],
        )
        + "<h3>Pre-Flight Tool Failures &amp; Blocked Tasks (Zero Silent Skips)</h3>"
        + _tbl_html(
            ["Time", "Task ID", "Agent", "Tool", "Status", "Safe Alternative", "Error Detail"],
            [
                [
                    e(str(f.get("timestamp", ""))[:19]),
                    f"<code>{e(f.get('task_id',''))}</code>",
                    e(f.get("agent", "")),
                    f"<b>{e(f.get('tool',''))}</b>",
                    f"<span class='tag'>{e(f.get('operational_status',''))}</span>",
                    e(f.get("safe_alternative") or "None (Blocked)"),
                    e(str(f.get("error_detail", ""))[:100]),
                ]
                for f in tool_failures
            ],
        )
    )

    ns_counts = ns6_v54.get("counts_by_namespace") or {}
    ns_active = ns6_v54.get("active_counts_by_namespace") or {}
    ns_expired = ns6_v54.get("expired_counts_by_namespace") or {}
    global_ns_set = set(ns6_v54.get("global_reusable_namespaces") or [])
    s15_learning = (
        f"<div class='kpis'>"
        f"<div class='kpi'><div class='lbl'>Layer C Hygiene</div><div class='val {'green' if hyg_v54.get('hygiene_ok') else 'red'}'>{'OK' if hyg_v54.get('hygiene_ok') else 'ALERT'}</div>"
        f"<div class='det'>Client Leaks: {int(hyg_v54.get('leak_count') or 0)} | Runs: {int(lc_v54.get('assessments_completed') or 0)}</div></div>"
        f"<div class='kpi'><div class='lbl'>6-Namespace Lessons</div><div class='val cyan'>{int(ns6_v54.get('global_reusable_total') or 0)}</div>"
        f"<div class='det'>Global Reusable | Isolated Recall: {int(ns6_v54.get('scoped_isolated_recall_total') or 0)}</div></div>"
        f"<div class='kpi'><div class='lbl'>Technique Precision</div><div class='val purple'>{float(te_v54.get('overall_precision') or 0.0):.1%}</div>"
        f"<div class='det'>Tracked: {int(te_v54.get('techniques_tracked') or 0)} | Neg Active/Exp: {int(neg_v54.get('active_count') or 0)}/{int(neg_v54.get('expired_count') or 0)}</div></div>"
        f"<div class='kpi'><div class='lbl'>Dual-KB Outcomes</div><div class='val amber'>{e(str(ko_v54.get('utilization_status', 'initialized')).upper())}</div>"
        f"<div class='det'>Active Events: {int(ko_v54.get('active_outcome_events') or 0)} | +{int(ko_v54.get('positive_adjustments_count') or 0)} / -{int(ko_v54.get('negative_adjustments_count') or 0)}</div></div>"
        f"<div class='kpi'><div class='lbl'>CTF Shared KB</div><div class='val green'>{int(ctf_v54.get('total_lessons') or 0)}</div>"
        f"<div class='det'>Seed: {int(ctf_v54.get('seed_lessons_count') or 0)} | Learned: {int(ctf_v54.get('learned_lessons_count') or 0)} | Runs: {int(ctf_v54.get('ctf_native_ingested_runs') or 0)}</div></div>"
        f"</div>"
        + "<h3>Current-Run Crash-Resilient Incremental Learning Checkpoint</h3>"
        + _tbl_html(
            ["Run ID", "Checkpoint State", "Checkpoint Saved", "Final Recorded", "Assessment Counted", "Flushed Methodologies / Tools / Skills", "Synthesized Findings"],
            [
                [
                    f"<code>{e(str(ckpt_v54.get('run_id') or current_run_id or 'UNASSIGNED'))}</code>",
                    f"<span class='tag'>{e(str(ckpt_v54.get('checkpoint_state', 'not_started')))}</span>",
                    "YES" if ckpt_v54.get("checkpoint_present") else "NO",
                    "YES" if ckpt_v54.get("learning_recorded") else "NO",
                    "YES" if ckpt_v54.get("assessment_counted") else "NO",
                    e(
                        f"{int(ckpt_v54.get('flushed_methodologies_count') or 0)} meths / "
                        f"{int(ckpt_v54.get('flushed_tools_count') or 0)} tools / "
                        f"{int(ckpt_v54.get('flushed_skills_count') or 0)} skills"
                    ),
                    e(
                        f"{int(ckpt_v54.get('synthesized_findings_count') or 0)} "
                        f"(CONF: {int(ckpt_v54.get('synthesized_confirmed_count') or 0)}, REJ: {int(ckpt_v54.get('synthesized_rejected_count') or 0)})"
                    ),
                ]
            ],
        )
        + "<h3>Layer C 6-Namespace Lesson Accounting (Engagement IDs Strictly Redacted)</h3>"
        + _tbl_html(
            ["Namespace", "Isolation Scope", "Total Entries", "Active (Verified)", "Expired", "Cross-Client Policy"],
            [
                [
                    f"<code>{e(ns)}</code>",
                    "<span class='tag'>GLOBAL_REUSABLE</span>" if ns in global_ns_set else "<span class='tag'>ENGAGEMENT_ISOLATED</span>",
                    f"<b>{int(ns_counts.get(ns) or 0)}</b>",
                    str(int(ns_active.get(ns) or 0)),
                    str(int(ns_expired.get(ns) or 0)),
                    "Anonymized canonical playbooks only" if ns in global_ns_set else "Strict same-engagement recall only (engagement_id redacted)",
                ]
                for ns in (
                    "general_security",
                    "technology_specific",
                    "methodology_specific",
                    "engagement_specific",
                    "target_specific",
                    "verified_evidence",
                )
            ],
        )
        + "<h3>Anonymized Global Reusable Playbooks (AG-12 Verified Synthesis)</h3>"
        + _tbl_html(
            ["Namespace", "Vuln Class", "Recommended Technique", "Technologies", "Confidence", "Reuses"],
            [
                [
                    f"<code>{e(str(ls.get('namespace','')))}</code>",
                    f"<b>{e(str(ls.get('vuln_class','')))}</b>",
                    f"<code>{e(str(ls.get('recommended_technique','')))}</code>",
                    e(", ".join(ls.get("technologies") or []) or "http_web"),
                    f"{float(ls.get('confidence') or 0.0):.2f}",
                    str(int(ls.get("reuse_count") or 0)),
                ]
                for ls in (ns6_v54.get("global_lessons_preview") or [])[:12]
            ],
        )
        + "<h3>Technique Effectiveness Precision &amp; Active Negative-Knowledge Guards</h3>"
        + _tbl_html(
            ["Technique", "Runs", "Confirmed TP", "Rejected FP", "Precision", "FP Rate", "Technologies"],
            [
                [
                    f"<code>{e(str(tr.get('technique','')))}</code>",
                    str(int(tr.get("runs") or 0)),
                    str(int(tr.get("confirmed") or 0)),
                    str(int(tr.get("false_positives") or 0)),
                    f"<b>{float(tr.get('precision') or 0.0):.1%}</b>",
                    f"{float(tr.get('fp_rate') or 0.0):.1%}",
                    e(", ".join(tr.get("technologies") or []) or "http_web"),
                ]
                for tr in (te_v54.get("top_techniques") or [])[:12]
            ],
        )
        + "<h3>Cross-Store Closed-Loop Intelligence Ledger (Dual-KB Outcomes, CTF Shared KB &amp; Bug Bounty Memory)</h3>"
        + _tbl_html(
            ["Intelligence Store", "Lifecycle Status", "Key Telemetry Metrics"],
            [
                [
                    "<b>Dual-KB Outcome Feedback</b> (<code>knowledge_outcomes.json</code>)",
                    f"<span class='tag'>{e(str(ko_v54.get('utilization_status','initialized')))}</span>",
                    e(
                        f"Active Events: {int(ko_v54.get('active_outcome_events') or 0)} (Expired: {int(ko_v54.get('expired_outcome_events') or 0)}) | "
                        f"Positive Adjustments: +{int(ko_v54.get('positive_adjustments_count') or 0)} | "
                        f"Negative Adjustments: -{int(ko_v54.get('negative_adjustments_count') or 0)}"
                    ),
                ],
                [
                    "<b>CTF Shared Knowledge</b> (<code>_shared_ctf_knowledge.db</code>)",
                    f"<span class='tag'>{e(str(ctf_v54.get('utilization_status','unavailable')))}</span>",
                    e(
                        f"Total CTF Lessons: {int(ctf_v54.get('total_lessons') or 0)} "
                        f"(Seed: {int(ctf_v54.get('seed_lessons_count') or 0)}, Learned LESSON-*: {int(ctf_v54.get('learned_lessons_count') or 0)}) | "
                        f"Total Success Count: {int(ctf_v54.get('total_success_count') or 0)} | "
                        f"Native Ingested Runs: {int(ctf_v54.get('ctf_native_ingested_runs') or 0)}"
                    ),
                ],
                [
                    "<b>Bug Bounty Research Memory</b> (<code>strix_bounty_memory.db</code>)",
                    f"<span class='tag'>{e(str(bm_v54.get('utilization_status','unavailable')))}</span>",
                    e(
                        f"Bugcrowd VRT Entries: {int(bm_v54.get('vrt_entries_count') or 0)} | "
                        f"Public Patterns: {int(bm_v54.get('public_patterns_count') or 0)} | "
                        f"Isolated Programs: {int(bm_v54.get('isolated_programs_count') or 0)} "
                        f"(Findings Partitioned: {int(bm_v54.get('isolated_program_findings_total') or 0)})"
                    ),
                ],
            ],
        )
    )

    sections = [
        ("sec1", "1. Command Center", s1_cmd),
        ("sec2", "2. Runs & History", s2_active),
        ("sec3", "3. Intelligence Graph", s3_graph),
        ("sec4", "4. Agent Operations", s4_agents),
        ("sec5", "5. Attack Surface", s5_surface),
        ("sec6", "6. Vulnerability Intel", s6_vulns),
        ("sec7", "7. Attack Paths", s7_paths),
        ("sec8", "8. Validation & Review", s8_val),
        ("sec9", "9. Evidence Repository", s9_ev),
        ("sec10", "10. Risk Center", s10_risk),
        ("sec11", "11. Master Workbook", s11_wb),
        ("sec12", "12. Reports (5 Formats)", s12_rep),
        ("sec13", "13. System Config", s13_cfg),
        ("sec14", "14. Tool Health", s14_health),
        ("sec15", "15. Closed-Loop Learning", s15_learning),
    ]

    nav_html = "".join(
        f"<button class='nav-btn {'active' if i==0 else ''}' onclick=\"showSec('{sid}',this)\">{e(title)}</button>"
        for i, (sid, title, _) in enumerate(sections)
    )
    panels_html = "".join(
        f"<section id='{sid}' class='panel {'active' if i==0 else ''}'><h2>{e(title)}</h2>{body}</section>"
        for i, (sid, title, body) in enumerate(sections)
    )

    doc = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>STRIX NEXUS — {e(domain)} ({e(pid)})</title>
<style>
:root {{ --bg:#060a14; --side:#0b1121; --card:#10192e; --bdr:#1e2c4a; --txt:#e2e8f0; --muted:#94a3b8; --cyan:#38bdf8; --green:#06d6a0; --red:#ff4d6d; --amber:#ffd166; --purple:#c084fc; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--txt); display:flex; min-height:100vh; }}
aside {{ width:236px; background:var(--side); border-right:1px solid var(--bdr); padding:18px 12px; flex-shrink:0; }}
.brand {{ font-size:15px; font-weight:800; letter-spacing:1px; color:var(--cyan); margin-bottom:4px; }}
.brand-sub {{ font-size:11px; color:var(--muted); margin-bottom:16px; }}
.nav-btn {{ display:block; width:100%; text-align:left; background:transparent; border:1px solid transparent; color:var(--muted); padding:8px 10px; border-radius:8px; cursor:pointer; font-size:12.5px; margin-bottom:4px; font-weight:600; }}
.nav-btn:hover,.nav-btn.active {{ background:#13203d; border-color:#264075; color:#fff; }}
main {{ flex:1; padding:22px 26px; overflow-x:auto; }}
.top {{ display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; border-bottom:1px solid var(--bdr); padding-bottom:14px; margin-bottom:18px; }}
.top h1 {{ margin:0; font-size:20px; }}
.meta {{ font-size:12px; color:var(--muted); }}
.kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(175px,1fr)); gap:12px; margin-bottom:18px; }}
.kpi {{ background:var(--card); border:1px solid var(--bdr); border-radius:10px; padding:14px; }}
.kpi .lbl {{ font-size:11px; color:var(--muted); text-transform:uppercase; letter-spacing:0.6px; }}
.kpi .val {{ font-size:24px; font-weight:800; margin:5px 0 3px; }}
.kpi .det {{ font-size:11.5px; color:var(--muted); }}
.cyan{{color:var(--cyan)}} .green{{color:var(--green)}} .red{{color:var(--red)}} .amber{{color:var(--amber)}} .purple{{color:var(--purple)}}
.panel {{ display:none; }} .panel.active {{ display:block; }}
h2 {{ margin:0 0 14px; font-size:17px; color:var(--cyan); }}
h3 {{ margin:18px 0 8px; font-size:13.5px; color:#cbd5e1; }}
table {{ width:100%; border-collapse:collapse; font-size:12.5px; background:var(--card); border:1px solid var(--bdr); border-radius:8px; overflow:hidden; margin-bottom:14px; }}
th,td {{ padding:8px 10px; border-bottom:1px solid #1a2642; text-align:left; vertical-align:top; }}
th {{ background:#0d1528; color:var(--muted); font-size:11px; text-transform:uppercase; }}
.tag {{ display:inline-block; padding:2px 8px; border-radius:999px; background:#172554; color:#93c5fd; font-size:11px; font-weight:700; }}
code {{ font-family:ui-monospace,monospace; font-size:11.5px; color:#7dd3fc; }}
a {{ color:#38bdf8; text-decoration:none; }} a:hover {{ text-decoration:underline; }}
.muted {{ color:var(--muted); font-size:12.5px; }}
</style></head><body>
<aside>
  <div class="brand">STRIX NEXUS</div>
  <div class="brand-sub">Enterprise Autonomous Intelligence</div>
  {nav_html}
</aside>
<main>
  <div class="top">
    <div><h1>Target: <code>{e(domain)}</code> &nbsp;<span class="tag">{e(pid)}</span> &nbsp;<span class="tag" style="background:#0369a1;color:#fff">CURRENT RUN: {e(current_run_id or 'UNASSIGNED')}</span></h1>
    <div class="meta">Updated: {e(now_str)} &nbsp;|&nbsp; Status: <b>{e(str(proj.get('status','')))}</b> &nbsp;|&nbsp; Mode: <b>{e(str(meth_plan.get('assessment_mode', 'full')).upper())}</b> &nbsp;|&nbsp; Strictly Run-Isolated Persisted State</div></div>
    <div style="display:flex;gap:8px;align-items:center">
      <a href="http://127.0.0.1:9095/#settings" target="_blank" style="background:linear-gradient(90deg,#ff2a5f,#9333ea);color:#fff;padding:6px 12px;border-radius:8px;font-weight:700;font-size:12px;text-decoration:none">&#9881; SETTINGS (F2 / Console)</a>
      <div class="tag">GRADE: {e(str(grade))} ({e(score_disp)})</div>
    </div>
  </div>
  {panels_html}
</main>
<script>
function showSec(id, btn) {{
  document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.nav-btn').forEach(b => b.classList.remove('active'));
  document.getElementById(id).classList.add('active');
  btn.classList.add('active');
}}
</script></body></html>"""

    out_p = store.project_dir / "STRIX_NEXUS_DASHBOARD.html"
    out_p.write_text(doc, encoding="utf-8")
    return out_p
