#!/usr/bin/env python3
"""
PROJECT STRIX — Local Skill Management & Knowledge Base Dashboard
(~/.strix/skill_dashboard.py | Port 9095, localhost-only)

Allows authorized local administrators to:
  - Inspect all installed skills, source repos, versions, categories, specialist agents
  - View skill markdown source & security audit status
  - Enable / disable skills safely (without ever touching enterprise/safety.py)
  - Check upstream update availability (read-only)
  - Revalidate all integrations via the QA test suite
  - Simulate contextual skill routing & search the 5,500+ doc Security Knowledge Base
  - View skill lifecycle & verification history
"""

from __future__ import annotations

import os

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel

STRIX_DIR = Path(os.environ.get("STRIX_HOME") or (Path(__file__).resolve().parent.parent if Path(__file__).resolve().parent.name in ("ctf","nexus","enterprise","bugbounty","bin","sandbox") else Path(__file__).resolve().parent))
sys.path.insert(0, str(STRIX_DIR))

import knowledge_base as kb  # noqa: E402
import skill_manager as sm  # noqa: E402
import skill_selector as ss  # noqa: E402
from nexus.observability import LoginGuard, collect_service_health, get_observer, verify_admin_token  # noqa: E402

app = FastAPI(title="PROJECT STRIX — Skill Management Dashboard", version="1.0.0")
_ADMIN_LOGIN_GUARD = LoginGuard(limit=10, window_sec=60.0, lockout_sec=300.0)


@app.middleware("http")
async def _strix_admin_auth_middleware(request: Request, call_next):
    """
    Administrative & loopback-CSRF guard middleware:
    - Always rejects cross-origin mutating requests (`POST`/`PUT`/`DELETE`/`PATCH`) whose `Origin`
      header is non-loopback (`CWE-352`), preventing drive-by browser CSRF against localhost `:9095`/`:9096`.
    - When `STRIX_ADMIN_TOKEN` is set: enforces constant-time token check + brute-force `LoginGuard`
      on mutating requests and `/api/admin/*` routes, while keeping `/api/observability/health` open.
    """
    import os as _os
    import urllib.parse as _up_csrf

    if request.method not in ("GET", "HEAD", "OPTIONS"):
        origin_hdr = (request.headers.get("origin") or "").strip()
        if origin_hdr:
            if origin_hdr.lower() == "null":
                return JSONResponse(status_code=403, content={"detail": "Cross-origin mutating request blocked (null Origin)"})
            parsed_o = _up_csrf.urlparse(origin_hdr)
            o_host = (parsed_o.hostname or "").strip().lower()
            if o_host not in ("127.0.0.1", "localhost", "::1", "testserver"):
                return JSONResponse(status_code=403, content={"detail": "Cross-origin mutating request blocked (loopback Origin required)"})

    admin_tok = _os.environ.get("STRIX_ADMIN_TOKEN", "").strip()
    if not admin_tok:
        return await call_next(request)
    path = request.url.path
    if request.method in ("GET", "HEAD", "OPTIONS") and not path.startswith("/api/admin"):
        return await call_next(request)
    client_key = (request.client.host if request.client else "unknown") or "unknown"
    provided = request.headers.get("authorization") or request.headers.get("x-strix-admin-token") or ""
    if verify_admin_token(provided, admin_tok):
        _ADMIN_LOGIN_GUARD.reset(client_key)
        return await call_next(request)
    retry_after, allowed = _ADMIN_LOGIN_GUARD.take(client_key)
    if not allowed:
        return JSONResponse(
            status_code=429,
            content={"detail": "Too many failed admin authentication attempts", "retry_after_sec": retry_after},
            headers={"Retry-After": str(max(1, int(retry_after)))},
        )
    return JSONResponse(status_code=401, content={"detail": "Admin authentication required"})


_BOUND_DASHBOARD_PORTS: list[int] = [9095]


@app.get("/api/observability/health")
def api_observability_health() -> dict[str, Any]:
    h = collect_service_health()
    try:
        from nexus.visual_brain_telemetry import _LIVE_PROJECTS_CACHE, get_active_sse_connection_count
        h["active_sse_connections"] = get_active_sse_connection_count()
        lp_entries = len(_LIVE_PROJECTS_CACHE)
        lp_bytes = sum(len(json.dumps(v[1], default=str)) for v in list(_LIVE_PROJECTS_CACHE.values()))
    except Exception:
        h["active_sse_connections"] = 0
        lp_entries, lp_bytes = 0, 0
    try:
        from nexus.knowledge_brain_graph import _GRAPH_CACHE
        gr_entries = len(_GRAPH_CACHE)
        gr_bytes = sum(len(json.dumps(v[1], default=str)) for v in list(_GRAPH_CACHE.values()))
    except Exception:
        gr_entries, gr_bytes = 0, 0
    try:
        ut_entries = len(_UTIL_ACC_CACHE)
        ut_bytes = sum(len(json.dumps(v[1], default=str)) for v in list(_UTIL_ACC_CACHE.values()))
    except Exception:
        ut_entries, ut_bytes = 0, 0
    h["runtime_caches"] = {
        "live_projects_cache": {"entries": lp_entries, "approx_kb": round(lp_bytes / 1024.0, 2)},
        "knowledge_graph_cache": {"entries": gr_entries, "approx_kb": round(gr_bytes / 1024.0, 2)},
        "utilization_accounting_cache": {"entries": ut_entries, "approx_kb": round(ut_bytes / 1024.0, 2)},
        "total_cache_entries": lp_entries + gr_entries + ut_entries,
        "total_approx_kb": round((lp_bytes + gr_bytes + ut_bytes) / 1024.0, 2),
    }
    h["bound_ports"] = list(_BOUND_DASHBOARD_PORTS)
    h["consolidated_single_process"] = len(_BOUND_DASHBOARD_PORTS) >= 2
    return h


@app.get("/api/observability/status")
def api_observability_status() -> dict[str, Any]:
    st = get_observer("strix-dashboard").status_snapshot()
    try:
        from nexus.visual_brain_telemetry import get_active_sse_connection_count
        st["active_sse_connections"] = get_active_sse_connection_count()
    except Exception:
        st["active_sse_connections"] = 0
    st["bound_ports"] = list(_BOUND_DASHBOARD_PORTS)
    st["consolidated_single_process"] = len(_BOUND_DASHBOARD_PORTS) >= 2
    return st


@app.get("/api/observability/metrics", response_class=PlainTextResponse)
def api_observability_metrics() -> str:
    return get_observer("strix-dashboard").render_prometheus_metrics()


class ToggleReq(BaseModel):
    enabled: bool


class RouteReq(BaseModel):
    target: str = "https://app.example.local"
    instruction: str


@app.get("/api/overview")
def api_overview() -> dict[str, Any]:
    reg = sm.load_registry()
    skills = reg.get("skills", [])
    updates = {}
    if sm.UPDATES_PATH.is_file():
        updates = json.loads(sm.UPDATES_PATH.read_text(encoding="utf-8"))
    return {
        "generated_at": reg.get("generated_at", ""),
        "total_skills": len(skills),
        "external_curated": sum(1 for s in skills if s.get("source_type") == "external_curated"),
        "strix_existing": sum(1 for s in skills if s.get("source_type") == "strix_existing"),
        "enabled_count": sum(1 for s in skills if s.get("enabled", True)),
        "tested_count": sum(1 for s in skills if s.get("test_status") == "Tested"),
        "kb_stats": kb.get_stats(),
        "snapshots": sm.list_snapshots(),
        "updates": updates,
        "source_repositories": reg.get("source_repositories", []),
        "skills": skills,
        "history": sm.get_history(30),
    }


@app.get("/api/skills/{skill_id:path}/source")
def api_skill_source(skill_id: str) -> dict[str, Any]:
    reg = sm.load_registry()
    for s in reg.get("skills", []):
        if s.get("skill_id") == skill_id:
            p = Path(s["installation_path"])
            if not p.is_file():
                raise HTTPException(status_code=404, detail="Skill file missing on disk")
            return {"skill": s, "content": p.read_text(encoding="utf-8", errors="ignore")[:25000]}
    raise HTTPException(status_code=404, detail="Skill not found")


@app.post("/api/skills/{skill_id:path}/toggle")
def api_toggle_skill(skill_id: str, body: ToggleReq) -> dict[str, Any]:
    try:
        updated = sm.set_skill_enabled(skill_id, body.enabled)
        return {"status": "ok", "skill": updated}
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e))


@app.post("/api/check-updates")
def api_check_updates() -> dict[str, Any]:
    return sm.check_updates()


@app.post("/api/revalidate")
def api_revalidate() -> dict[str, Any]:
    proc = subprocess.run(
        [sys.executable, str(STRIX_DIR / "test_skills_integration.py")],
        capture_output=True,
        text=True,
        timeout=90,
    )
    sm._log_event("revalidate", {"returncode": proc.returncode})
    return {"returncode": proc.returncode, "output": (proc.stdout + "\n" + proc.stderr)[-4000:]}


@app.post("/api/route")
def api_route(body: RouteReq) -> dict[str, Any]:
    cat = ss.discover_custom_skills(STRIX_DIR / "skills")
    sigs = ss.analyze_targets([body.target])
    ints = ss.analyze_instruction(body.instruction)
    mode, root_sk, sub_sk, _ = ss.select_skills(cat, sigs, ints, body.instruction)
    amap = ss.build_specialist_agent_map(cat, sigs | ints)
    ext_sk = ss.route_extended_anthropic_skills(body.instruction, limit=6)
    return {
        "mode": mode,
        "root_skills": root_sk,
        "subagent_skills": sub_sk,
        "specialist_agent_map": amap,
        "anthropic_818_matched_skills": ext_sk,
    }


@app.get("/api/kb/search")
def api_kb_search(q: str = "", domain: str = "", limit: int = 8) -> dict[str, Any]:
    q_clean = (q or "").strip()
    lim = max(1, min(limit, 25))
    if not q_clean:
        return {"query": "", "total": 0, "results": []}
    merged: list[dict[str, Any]] = list(kb.search_kb(q_clean, domain=domain, limit=lim))
    if len(merged) < lim:
        try:
            from nexus.anthropic_skills_mapper import search_anthropic_cybersec_skills
            for xr in search_anthropic_cybersec_skills(q_clean, domain=domain, limit=max(2, lim - len(merged))):
                if len(merged) >= lim:
                    break
                merged.append({
                    "doc_key": xr["record_id"],
                    "title": xr["title"],
                    "external_id": (xr.get("attck_techniques") or xr.get("cwe_ids") or [xr["slug"]])[0],
                    "domain": xr["domain"],
                    "kind": "burp_ai_agent" if xr["record_id"].startswith("BURPAI:") else "anthropic_cybersec_skill",
                    "source_repo": xr["source_repo"],
                    "source_license": xr["source_license"],
                    "primary_specialist_id": xr["primary_specialist_id"],
                    "methodology_ids": xr["methodology_ids"],
                    "snippet": xr["summary"][:320],
                })
        except Exception:
            pass
    if len(merged) < lim:
        try:
            from nexus.dual_knowledge_brain import DUAL_KB_DB, query_dual_knowledge
            if DUAL_KB_DB.exists():
                dkb = query_dual_knowledge(q_clean, source="all", domain=domain, limit=lim - len(merged), max_context_chars=2400)
                for r in (dkb.get("results") or []):
                    if len(merged) >= lim:
                        break
                    merged.append({
                        "doc_key": r["knowledge_id"],
                        "title": r["normalized_title"],
                        "external_id": (r.get("related_CWE") or r.get("related_ATTCK") or [""])[0],
                        "domain": r.get("security_domain", ""),
                        "source_repo": r["source_id"],
                        "source_license": r.get("source_license", ""),
                        "snippet": r.get("technical_explanation", "")[:320],
                    })
        except Exception:
            pass
    return {"query": q_clean, "total": len(merged), "results": merged[:lim]}


@app.get("/api/tool-health")
def api_tool_health() -> dict[str, Any]:
    from nexus.tool_registry import load_cached_tool_health
    return load_cached_tool_health()


@app.post("/api/tool-health/refresh")
def api_tool_health_refresh() -> dict[str, Any]:
    from nexus.tool_registry import run_toolchain_health_audit
    return run_toolchain_health_audit(persist=True)


class SettingsSaveReq(BaseModel):
    mode: str = "full"
    preset: str = "custom"
    profile_name: str = "Custom"
    selected_ids: list[str]
    project_id: str = ""


class CustomProfileReq(BaseModel):
    name: str
    mode: str = "full"
    selected_ids: list[str]
    description: str = ""


class RenameProfileReq(BaseModel):
    old_name: str
    new_name: str


class DuplicateProfileReq(BaseModel):
    source_name: str
    new_name: str = ""


class SchedulerConfigReq(BaseModel):
    agents_per_methodology: int = 5
    max_concurrency: int = 4
    per_agent_limit: int = 1
    sequential_only: bool = False


class ApprovalPolicyReq(BaseModel):
    routine_non_destructive: bool | None = None
    intrusive_verification: bool | None = None
    state_changing_disruptive: bool | None = None
    non_destructive_authorized_active: bool | None = None
    destructive_or_state_changing: bool | None = None
    methodology_id: str | None = None
    approved: bool | None = None
    profile_name: str | None = None


class ApprovalProfileSaveReq(BaseModel):
    name: str
    routine_non_destructive: bool = False
    intrusive_verification: bool = False
    state_changing_disruptive: bool = False
    description: str = ""


class ApprovalProfileLoadReq(BaseModel):
    name: str


class ApproveEligibleReq(BaseModel):
    include_intrusive: bool = False


class BulkWorkflowReq(BaseModel):
    select_all: bool = True
    approve_eligible: bool = True
    include_intrusive: bool = False
    fix_config: bool = True
    run_local_tests: bool = False


class AuthProfilePathReq(BaseModel):
    profile_path: str


class AuthProfileRegisterReq(BaseModel):
    name: str
    profile_path: str
    activate: bool = True


class AuthProfileActivateReq(BaseModel):
    name: str


class ConfigProfileReq(BaseModel):
    profile_name: str = "standard_web_api"
    authorized_target: str | None = None
    auth_profile_path: str | None = None
    local_source_dir: str | None = None


class SubdomainScopeReq(BaseModel):
    allow_all_subdomains: bool | None = None
    included_subdomains: list[str] | str | None = None
    excluded_subdomains: list[str] | str | None = None
    include_host: str | None = None
    exclude_host: str | None = None
    remove_host: str | None = None
    project_id: str = ""


def _resolve_active_store(project_id: str = "") -> Any | None:
    from enterprise.state import AssessmentStateStore, list_all_projects
    from nexus.visual_brain_telemetry import _eff_projects_root
    if project_id and "/" not in project_id and ".." not in project_id:
        fast_cand = _eff_projects_root() / project_id.strip()
        if (fast_cand / "state.db").is_file():
            return AssessmentStateStore(fast_cand)
    projs = list_all_projects()
    if project_id:
        for p in projs:
            if p.get("project_id") == project_id and p.get("project_dir"):
                return AssessmentStateStore(Path(p["project_dir"]))
    # Prefer live active STRIX projects or real external targets over local 127.0.0.1 / 172.17.0.1 test fixtures
    try:
        from nexus.visual_brain_telemetry import _eff_projects_root, _list_projects_with_live_status
        eff_root = _eff_projects_root()
        meta = _list_projects_with_live_status(limit=25)
        for item in meta:
            if item.get("is_live") or not item.get("is_local_test"):
                cand = eff_root / str(item["project_id"])
                if (cand / "state.db").is_file():
                    return AssessmentStateStore(cand)
    except Exception:
        pass
    if projs and projs[0].get("project_dir"):
        return AssessmentStateStore(Path(projs[0]["project_dir"]))
    return None


def _build_target_authority_snapshot(store: Any | None) -> dict[str, Any]:
    """
    Build an authoritative separation between:
      1. Current Run Target (Authoritative — CLI `-t` + immutable runs/<run_id>/scope_manifest.json)
      2. Saved Project Target (Historical / Default Metadata Only — from project.json)
      3. Previously Assessed Targets (History Only — from assessment_runs)
      4. Target Scope Mismatches (Fail-Closed TARGET_SCOPE_MISMATCH audit events)
    """
    if store is None:
        return {
            "available": False,
            "project_id": "",
            "current_run_id": "",
            "current_run_target": "",
            "current_run_origin": "",
            "current_run_status": "",
            "run_manifest_locked": False,
            "run_scope_file": "",
            "manifest_sha256": "",
            "saved_project_target": "",
            "saved_project_domain": "",
            "saved_project_metadata_only": True,
            "saved_project_differs_from_run": False,
            "previously_assessed_targets": [],
            "target_mismatches": [],
            "authority_rule": "CLI `-t` target is the sole authoritative target for each run; saved/historical targets never authorize or receive traffic.",
        }

    from enterprise.safety import canonicalize_target_origin, load_run_scoped_manifest

    proj = store.load_project() or {}
    pid = str(proj.get("project_id") or "")
    saved_target = str(proj.get("seed_url") or proj.get("primary_domain") or "")
    saved_domain = str(proj.get("primary_domain") or "")

    # Read assessment_runs history (newest first)
    runs: list[dict[str, Any]] = []
    try:
        with store._conn() as c:
            rows = c.execute(
                "SELECT run_id, target, mode, run_kind, status, started_at, ended_at "
                "FROM assessment_runs ORDER BY started_at DESC LIMIT 25"
            ).fetchall()
            runs = [dict(r) for r in rows]
    except Exception:
        runs = []

    active_rid = ""
    if hasattr(store, "get_active_run_id"):
        try:
            active_rid = str(store.get_active_run_id() or "")
        except Exception:
            active_rid = ""
    if not active_rid and runs:
        active_rid = str(runs[0].get("run_id") or "")

    current_run_row = next((r for r in runs if str(r.get("run_id") or "") == active_rid), runs[0] if runs else None)
    run_manifest = load_run_scoped_manifest(store.project_dir, active_rid) if active_rid else None
    run_scope_file = str(store.project_dir / "runs" / active_rid / "scope_manifest.json") if active_rid else ""
    run_scope_exists = bool(run_scope_file and Path(run_scope_file).is_file())

    # Authoritative current run target: immutable run manifest FIRST, then assessment_runs.target (NEVER project.json!)
    current_run_target = ""
    if run_manifest is not None:
        current_run_target = str(run_manifest.cli_target or run_manifest.seed_url or "")
    elif current_run_row is not None:
        current_run_target = str(current_run_row.get("target") or "")

    cur_origin = canonicalize_target_origin(current_run_target)["origin"] if current_run_target else ""
    sav_origin = canonicalize_target_origin(saved_target)["origin"] if saved_target else ""
    differs = bool(cur_origin and sav_origin and cur_origin != sav_origin)

    # Historical targets (explicitly tagged history_only=True)
    history_items: list[dict[str, Any]] = []
    seen_hist: set[tuple[str, str]] = set()
    for r in runs:
        rid_i = str(r.get("run_id") or "")
        tgt_i = str(r.get("target") or "")
        if not tgt_i:
            continue
        key = (rid_i, tgt_i)
        if key in seen_hist:
            continue
        seen_hist.add(key)
        history_items.append({
            "run_id": rid_i,
            "target": tgt_i,
            "status": str(r.get("status") or ""),
            "started_at": str(r.get("started_at") or ""),
            "is_current_run": rid_i == active_rid,
            "history_only": rid_i != active_rid,
        })

    # Recent TARGET_SCOPE_MISMATCH events
    mismatches: list[dict[str, Any]] = []
    mm_log = store.project_dir / "logs" / "target_scope_mismatches.jsonl"
    if mm_log.is_file():
        try:
            lines = [ln.strip() for ln in mm_log.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip()]
            for ln in lines[-20:]:
                try:
                    mismatches.append(json.loads(ln))
                except Exception:
                    pass
        except Exception:
            pass

    return {
        "available": True,
        "project_id": pid,
        "current_run_id": active_rid,
        "current_run_target": current_run_target,
        "current_run_origin": cur_origin,
        "current_run_status": str((current_run_row or {}).get("status") or ""),
        "run_manifest_locked": bool(run_manifest is not None and run_scope_exists),
        "run_scope_file": run_scope_file if run_scope_exists else "",
        "manifest_sha256": str(getattr(run_manifest, "manifest_sha256", "") or "") if run_manifest else "",
        "saved_project_target": saved_target,
        "saved_project_domain": saved_domain,
        "saved_project_metadata_only": True,
        "saved_project_differs_from_run": differs,
        "previously_assessed_targets": history_items,
        "target_mismatches": mismatches,
        "authority_rule": "CLI `-t` target is the sole authoritative target for each run; saved/historical targets never authorize or receive traffic.",
    }


@app.get("/api/target-authority")
def api_get_target_authority(project_id: str = "") -> dict[str, Any]:
    """Return authoritative current-run target vs historical saved-project metadata & mismatch audit log."""
    store = _resolve_active_store(project_id)
    return _build_target_authority_snapshot(store)


@app.get("/api/settings")
def api_get_settings(project_id: str = "") -> dict[str, Any]:
    from nexus.config_manager import (
        inspect_external_requirements,
        list_approval_profiles,
        list_synthetic_account_profiles,
        load_config,
    )
    from nexus.methodology_selector import (
        ASSESSMENT_MODES,
        CATEGORIES,
        get_live_control_snapshot,
        list_profiles,
        load_scheduler_config,
        resolve_methodology_catalog,
    )
    store = _resolve_active_store(project_id)
    cfg = load_config()
    return {
        "modes": ASSESSMENT_MODES,
        "categories": CATEGORIES,
        "catalog": resolve_methodology_catalog(store),
        "profiles": list_profiles(),
        "scheduler": load_scheduler_config(),
        "live": get_live_control_snapshot(store),
        "target_authority": _build_target_authority_snapshot(store),
        "approval_policy": cfg.get("approval_policy") or {},
        "approval_profiles": list_approval_profiles(),
        "auth_profiles": list_synthetic_account_profiles(),
        "subdomain_scope_policy": cfg.get("subdomain_scope_policy") or {},
        "external_requirements": inspect_external_requirements(cfg),
    }


@app.post("/api/settings/scheduler")
def api_save_scheduler(body: SchedulerConfigReq) -> dict[str, Any]:
    from nexus.methodology_selector import save_scheduler_config
    cfg = save_scheduler_config(
        agents_per_methodology=body.agents_per_methodology,
        max_concurrency=body.max_concurrency,
        per_agent_limit=body.per_agent_limit,
        sequential_only=body.sequential_only,
    )
    return {"ok": True, "scheduler": cfg}


@app.post("/api/settings/save")
def api_save_settings(body: SettingsSaveReq) -> dict[str, Any]:
    from nexus.methodology_selector import save_user_defaults
    saved = save_user_defaults(body.selected_ids, preset=body.preset, mode=body.mode, profile_name=body.profile_name)
    return {"ok": True, "saved": saved}


@app.post("/api/settings/apply")
def api_apply_settings(body: SettingsSaveReq) -> dict[str, Any]:
    from nexus.methodology_selector import apply_settings_to_active_session, save_user_defaults
    store = _resolve_active_store(body.project_id)
    if store is not None:
        proj = store.load_project() or {}
        allow_intr = bool((proj.get("manifest") or {}).get("allow_intrusive_testing", False))
        plan = apply_settings_to_active_session(
            store, body.selected_ids, mode=body.mode, preset=body.preset,
            profile_name=body.profile_name, allow_intrusive_approved=allow_intr,
        )
        return {"ok": True, "applied_to_project": proj.get("project_id", ""), "plan": plan}
    saved = save_user_defaults(body.selected_ids, preset=body.preset, mode=body.mode, profile_name=body.profile_name)
    return {"ok": True, "applied_to_project": "", "saved": saved}


@app.post("/api/settings/reset")
def api_reset_settings() -> dict[str, Any]:
    from nexus.methodology_selector import reset_user_defaults
    return {"ok": True, "defaults": reset_user_defaults()}


@app.post("/api/settings/profiles")
def api_save_profile(body: CustomProfileReq) -> dict[str, Any]:
    from nexus.methodology_selector import save_custom_profile
    try:
        entry = save_custom_profile(body.name, body.selected_ids, mode=body.mode, description=body.description)
        return {"ok": True, "name": body.name, "profile": entry}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.delete("/api/settings/profiles/{name}")
def api_delete_profile(name: str) -> dict[str, Any]:
    from nexus.methodology_selector import delete_custom_profile
    ok = delete_custom_profile(name)
    if not ok:
        raise HTTPException(status_code=404, detail="profile not found")
    return {"ok": True, "deleted": name}


@app.post("/api/settings/profiles/rename")
def api_rename_profile(body: RenameProfileReq) -> dict[str, Any]:
    from nexus.methodology_selector import rename_custom_profile
    try:
        entry = rename_custom_profile(body.old_name, body.new_name)
        return {"ok": True, "old_name": body.old_name, "new_name": body.new_name, "profile": entry}
    except (ValueError, KeyError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/settings/profiles/duplicate")
def api_duplicate_profile(body: DuplicateProfileReq) -> dict[str, Any]:
    from nexus.methodology_selector import duplicate_custom_profile
    try:
        new_name, entry = duplicate_custom_profile(body.source_name, body.new_name)
        return {"ok": True, "source_name": body.source_name, "new_name": new_name, "profile": entry}
    except (ValueError, KeyError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/settings/control/{action}")
def api_live_control(action: str, project_id: str = "") -> dict[str, Any]:
    from nexus.methodology_selector import trigger_live_control_action
    store = _resolve_active_store(project_id)
    return trigger_live_control_action(action, store=store)


@app.get("/api/readiness")
def api_get_readiness(project_id: str = "") -> dict[str, Any]:
    from nexus.readiness_engine import compute_readiness_snapshot
    store = _resolve_active_store(project_id)
    return compute_readiness_snapshot(store=store, run_local_tests=False, force_toolchain_refresh=False)


@app.post("/api/readiness/check-all")
def api_check_all_readiness(project_id: str = "") -> dict[str, Any]:
    from nexus.readiness_engine import run_full_readiness_audit
    store = _resolve_active_store(project_id)
    return run_full_readiness_audit(store=store)


@app.post("/api/readiness/fix-config")
def api_fix_configuration(project_id: str = "") -> dict[str, Any]:
    from nexus.readiness_engine import run_fix_configuration_and_audit
    store = _resolve_active_store(project_id)
    return run_fix_configuration_and_audit(store=store)


@app.post("/api/readiness/approval-policy")
def api_update_approval_policy(body: ApprovalPolicyReq, project_id: str = "") -> dict[str, Any]:
    from nexus.config_manager import list_approval_profiles, update_approval_policy
    from nexus.readiness_engine import compute_readiness_snapshot
    cfg = update_approval_policy(
        routine_non_destructive=body.routine_non_destructive,
        intrusive_verification=body.intrusive_verification,
        state_changing_disruptive=body.state_changing_disruptive,
        non_destructive_authorized_active=body.non_destructive_authorized_active,
        destructive_or_state_changing=body.destructive_or_state_changing,
        methodology_id=body.methodology_id,
        approved=body.approved,
        profile_name=body.profile_name,
    )
    store = _resolve_active_store(project_id)
    return {
        "ok": True,
        "approval_policy": cfg["approval_policy"],
        "approval_profiles": list_approval_profiles(),
        "readiness": compute_readiness_snapshot(store=store, persist_report=True),
    }


@app.post("/api/readiness/approve-eligible")
def api_approve_all_eligible(body: ApproveEligibleReq, project_id: str = "") -> dict[str, Any]:
    from nexus.config_manager import approve_all_eligible, list_approval_profiles
    from nexus.readiness_engine import compute_readiness_snapshot
    res = approve_all_eligible(include_intrusive=body.include_intrusive)
    store = _resolve_active_store(project_id)
    return {
        "ok": True,
        "approval_result": res,
        "approval_profiles": list_approval_profiles(),
        "readiness": compute_readiness_snapshot(store=store, persist_report=True),
    }


@app.post("/api/readiness/bulk-workflow")
def api_bulk_readiness_workflow(body: BulkWorkflowReq, project_id: str = "") -> dict[str, Any]:
    from nexus.readiness_engine import run_bulk_readiness_workflow
    store = _resolve_active_store(project_id)
    res = run_bulk_readiness_workflow(
        store=store,
        select_all=body.select_all,
        approve_eligible=body.approve_eligible,
        include_intrusive=body.include_intrusive,
        fix_config=body.fix_config,
        run_local_tests=body.run_local_tests,
    )
    return {"ok": True, **res}


@app.get("/api/approval-profiles")
def api_list_approval_profiles() -> dict[str, Any]:
    from nexus.config_manager import list_approval_profiles
    return list_approval_profiles()


@app.post("/api/approval-profiles")
def api_save_approval_profile(body: ApprovalProfileSaveReq) -> dict[str, Any]:
    from nexus.config_manager import list_approval_profiles, save_approval_profile
    try:
        entry = save_approval_profile(
            body.name,
            routine_non_destructive=body.routine_non_destructive,
            intrusive_verification=body.intrusive_verification,
            state_changing_disruptive=body.state_changing_disruptive,
            description=body.description,
        )
        return {"ok": True, "profile": entry, "approval_profiles": list_approval_profiles()}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/approval-profiles/load")
def api_load_approval_profile(body: ApprovalProfileLoadReq, project_id: str = "") -> dict[str, Any]:
    from nexus.config_manager import list_approval_profiles, load_approval_profile
    from nexus.readiness_engine import compute_readiness_snapshot
    try:
        cfg = load_approval_profile(body.name)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    store = _resolve_active_store(project_id)
    return {
        "ok": True,
        "approval_policy": cfg["approval_policy"],
        "approval_profiles": list_approval_profiles(),
        "readiness": compute_readiness_snapshot(store=store, persist_report=True),
    }


@app.delete("/api/approval-profiles/{name}")
def api_delete_approval_profile(name: str) -> dict[str, Any]:
    from nexus.config_manager import delete_approval_profile, list_approval_profiles
    ok = delete_approval_profile(name)
    if not ok:
        raise HTTPException(status_code=404, detail="approval profile not found")
    return {"ok": True, "deleted": name, "approval_profiles": list_approval_profiles()}


@app.get("/api/auth-profiles")
def api_list_auth_profiles() -> dict[str, Any]:
    from nexus.config_manager import (
        inspect_external_requirements,
        list_synthetic_account_profiles,
        load_config,
    )
    cfg = load_config()
    return {
        **list_synthetic_account_profiles(),
        "external_requirements": inspect_external_requirements(cfg),
    }


@app.post("/api/auth-profiles/validate")
def api_validate_auth_profile(body: AuthProfilePathReq) -> dict[str, Any]:
    from nexus.config_manager import validate_auth_profile_with_manager
    return validate_auth_profile_with_manager(body.profile_path)


@app.post("/api/auth-profiles/register")
def api_register_auth_profile(body: AuthProfileRegisterReq, project_id: str = "") -> dict[str, Any]:
    from nexus.config_manager import (
        list_synthetic_account_profiles,
        register_synthetic_account_profile,
    )
    from nexus.readiness_engine import compute_readiness_snapshot
    try:
        entry = register_synthetic_account_profile(body.name, body.profile_path, activate=body.activate)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    store = _resolve_active_store(project_id)
    return {
        "ok": True,
        "profile": entry,
        "auth_profiles": list_synthetic_account_profiles(),
        "readiness": compute_readiness_snapshot(store=store, persist_report=True),
    }


@app.post("/api/auth-profiles/activate")
def api_activate_auth_profile(body: AuthProfileActivateReq, project_id: str = "") -> dict[str, Any]:
    from nexus.config_manager import (
        activate_synthetic_account_profile,
        list_synthetic_account_profiles,
    )
    from nexus.readiness_engine import compute_readiness_snapshot
    try:
        res = activate_synthetic_account_profile(body.name)
    except (KeyError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    store = _resolve_active_store(project_id)
    return {
        "ok": True,
        "activated": res,
        "auth_profiles": list_synthetic_account_profiles(),
        "readiness": compute_readiness_snapshot(store=store, persist_report=True),
    }


@app.post("/api/readiness/config-profile")
def api_apply_config_profile(body: ConfigProfileReq, project_id: str = "") -> dict[str, Any]:
    from nexus.config_manager import apply_config_profile
    from nexus.readiness_engine import compute_readiness_snapshot
    cfg = apply_config_profile(
        body.profile_name,
        authorized_target=body.authorized_target,
        auth_profile_path=body.auth_profile_path,
        local_source_dir=body.local_source_dir,
    )
    store = _resolve_active_store(project_id)
    return {"ok": True, "config": cfg, "readiness": compute_readiness_snapshot(store=store, persist_report=True)}


@app.get("/api/scope/active")
def api_get_active_scope(project_id: str = "", run_id: str = "") -> dict[str, Any]:
    from enterprise.safety import load_run_scoped_manifest
    store = _resolve_active_store(project_id)
    if store is None:
        return {"available": False, "error": "no_active_project"}
    rid = str(run_id or (store.get_active_run_id() if hasattr(store, "get_active_run_id") else "") or "").strip()
    m = load_run_scoped_manifest(store.project_dir, rid) if rid else None
    if m is None:
        proj = store.load_project() or {}
        md = proj.get("manifest") or {}
        return {"available": bool(md), "project_id": store.project_dir.name, "run_id": rid, "manifest": md}
    return {
        "available": True,
        "project_id": m.project_id,
        "run_id": rid,
        "scope_version": int(getattr(m, "scope_version", 1)),
        "passive_discovery_allowed": bool(getattr(m, "passive_discovery_allowed", True)),
        "authorized_subdomains": list(m.authorized_subdomains or []),
        "excluded_assets": list(m.excluded_assets or []),
        "scope_update_history": list(getattr(m, "scope_update_history", []) or []),
        "manifest_sha256": m.manifest_sha256,
    }


@app.post("/api/scope/update")
def api_update_active_scope(request: Request, payload: dict[str, Any], project_id: str = "") -> dict[str, Any]:
    from enterprise.safety import apply_authenticated_scope_update
    from nexus.config_manager import get_local_operator_identity
    pid = str(payload.get("project_id") or project_id or "").strip()
    store = _resolve_active_store(pid)
    if store is None:
        raise HTTPException(status_code=404, detail="No active project found for scope update.")
    rid = str(payload.get("run_id") or (store.get_active_run_id() if hasattr(store, "get_active_run_id") else "") or "").strip()
    if not rid:
        raise HTTPException(status_code=400, detail="run_id is required for mid-run scope update.")
    # Distinguish verified admin-token auth (enforced by _strix_admin_auth_middleware when STRIX_ADMIN_TOKEN is set)
    # from unauthenticated local-workstation pass-through and client-supplied actor identity claims.
    import os as _os
    admin_tok_configured = bool(_os.environ.get("STRIX_ADMIN_TOKEN", "").strip())
    claimed_actor = str(payload.get("actor") or "").strip()
    eff_actor = claimed_actor or get_local_operator_identity()
    identity_provenance = (
        "admin_token_authenticated_with_client_actor_claim"
        if (admin_tok_configured and claimed_actor)
        else ("admin_token_authenticated_host_operator" if admin_tok_configured else "local_unauthenticated_workstation_claim")
    )
    eff_channel = "authenticated_dashboard" if admin_tok_configured else "local_dashboard_unauthenticated"
    res = apply_authenticated_scope_update(
        store.project_dir,
        rid,
        actor=eff_actor,
        reason=str(payload.get("reason") or "").strip(),
        add_subdomains=[str(x) for x in (payload.get("add_subdomains") or []) if str(x).strip()],
        remove_subdomains=[str(x) for x in (payload.get("remove_subdomains") or []) if str(x).strip()],
        add_excluded_assets=[str(x) for x in (payload.get("add_excluded_assets") or []) if str(x).strip()],
        set_passive_discovery_allowed=payload.get("passive_discovery_allowed"),
        authenticated_host_channel=True,
        source_channel=eff_channel,
        override_exclusion=bool(payload.get("override_exclusion", False)),
        explicit_override_reason=str(payload.get("explicit_override_reason") or "").strip(),
        allow_third_party_explicit=bool(payload.get("allow_third_party_explicit", False)),
    )
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res)
    res["admin_token_authenticated"] = admin_tok_configured
    res["claimed_actor"] = claimed_actor
    res["actor_identity_provenance"] = identity_provenance
    res["source_channel"] = eff_channel
    return res


@app.get("/api/subdomain-scope")
def api_get_subdomain_scope(project_id: str = "") -> dict[str, Any]:
    from nexus.config_manager import load_config
    cfg = load_config()
    sp = dict(cfg.get("subdomain_scope_policy") or {})
    store = _resolve_active_store(project_id)
    manifest_meta: dict[str, Any] = {}
    if store is not None:
        proj = store.load_project() or {}
        m = proj.get("manifest") or {}
        manifest_meta = {
            "project_id": proj.get("project_id", ""),
            "primary_domain": m.get("primary_domain") or proj.get("primary_domain", ""),
            "authorized_subdomains": list(m.get("authorized_subdomains") or []),
            "excluded_assets": list(m.get("excluded_assets") or []),
        }
    return {"subdomain_scope_policy": sp, "project_scope": manifest_meta}


@app.post("/api/subdomain-scope")
def api_save_subdomain_scope(body: SubdomainScopeReq, project_id: str = "") -> dict[str, Any]:
    from nexus.config_manager import (
        apply_subdomain_scope_policy_to_store,
        update_subdomain_scope_policy,
    )
    cfg = update_subdomain_scope_policy(
        allow_all_subdomains=body.allow_all_subdomains,
        included_subdomains=body.included_subdomains,
        excluded_subdomains=body.excluded_subdomains,
        include_host=body.include_host,
        exclude_host=body.exclude_host,
        remove_host=body.remove_host,
    )
    eff_pid = body.project_id or project_id
    store = _resolve_active_store(eff_pid)
    applied = apply_subdomain_scope_policy_to_store(store, policy=cfg.get("subdomain_scope_policy"))
    return {
        "ok": True,
        "subdomain_scope_policy": cfg.get("subdomain_scope_policy") or {},
        "applied": applied,
        "active_run_manifest_immutable": True,
        "note": "Updated project/default metadata only; active run immutable runs/<run_id>/scope_manifest.json is never modified.",
    }


@app.get("/api/subdomains")
def api_list_subdomains(
    project_id: str = "",
    scope_status: str = "",
    live_status: str = "",
    q: str = "",
) -> dict[str, Any]:
    from enterprise.state import list_all_projects
    from nexus.subdomain_assessment import summarize_subdomain_inventory

    all_projs = [
        {
            "project_id": p.get("project_id", ""),
            "primary_domain": p.get("primary_domain", ""),
            "seed_url": p.get("seed_url", ""),
        }
        for p in list_all_projects()
    ]
    store = _resolve_active_store(project_id)
    if store is None:
        return {
            "project_id": "",
            "root_domain": "",
            "projects": all_projs,
            "summary": summarize_subdomain_inventory([]),
            "subdomains": [],
        }

    proj = store.load_project() or {}
    pid = str(proj.get("project_id") or "")
    root_domain = str(proj.get("primary_domain") or "")
    assets = store.get_subdomain_assets(project_id=pid) if hasattr(store, "get_subdomain_assets") else []
    if not assets:
        sub_ds = store.load_dataset("subdomain_assessment", {}) or {}
        assets = list(sub_ds.get("subdomains") or sub_ds.get("assets") or [])
    if not assets:
        p02 = store.load_dataset("p02_recon", {}) or {}
        assets = [dict(s) for s in (p02.get("subdomain_inventory") or []) if isinstance(s, dict)]

    summary = summarize_subdomain_inventory(assets)
    sc_f = scope_status.strip().lower()
    lv_f = live_status.strip().lower()
    q_f = q.strip().lower()

    filtered: list[dict[str, Any]] = []
    for a in assets:
        if sc_f and str(a.get("scope_status") or "").lower() != sc_f:
            continue
        if lv_f and str(a.get("live_status") or "").lower() != lv_f:
            continue
        if q_f:
            hay = " ".join([
                str(a.get("hostname") or ""),
                str(a.get("scope_status") or ""),
                str(a.get("scope_reason") or ""),
                str(a.get("live_status") or ""),
                str(a.get("assessment_status") or ""),
                " ".join(a.get("technologies") or []),
                " ".join(a.get("ip_addresses") or []),
                " ".join(a.get("methodologies_executed") or []),
                " ".join(a.get("recommended_methodologies") or []),
            ]).lower()
            if q_f not in hay:
                continue
        filtered.append(a)

    from nexus.config_manager import load_config as _load_cfg_sub
    _sp = dict((_load_cfg_sub().get("subdomain_scope_policy") or {}))
    return {
        "project_id": pid,
        "root_domain": root_domain,
        "projects": all_projs,
        "subdomain_scope_policy": _sp,
        "authorized_subdomains": list((proj.get("manifest") or {}).get("authorized_subdomains") or []),
        "excluded_assets": list((proj.get("manifest") or {}).get("excluded_assets") or []),
        "summary": summary,
        "subdomains": filtered,
    }


@app.get("/api/findings")
def api_list_findings(
    project_id: str = "",
    root_domain: str = "",
    subdomain: str = "",
    severity: str = "",
    validation_state: str = "",
    methodology: str = "",
    q: str = "",
    include_false_positives: bool = False,
) -> dict[str, Any]:
    from enterprise.safety import normalize_host

    store = _resolve_active_store(project_id)
    if store is None:
        return {
            "project_id": "",
            "root_domain": "",
            "summary": {"total": 0, "confirmed": 0, "likely": 0, "unverified": 0, "not_confirmed": 0, "inconclusive": 0, "false_positive": 0},
            "facets": {"root_domains": [], "subdomains": [], "severities": [], "validation_states": [], "methodologies": []},
            "findings": [],
            "false_positives": [],
        }

    proj = store.load_project() or {}
    pid = str(proj.get("project_id") or "")
    proj_root = str(proj.get("primary_domain") or "").lower()
    rid_active = store.get_active_run_id() if hasattr(store, "get_active_run_id") else ""
    p08 = store.load_dataset("p08_validated_findings", {}) or {}
    raw_all = list(p08.get("all_findings") or [])
    if not raw_all:
        raw_all = (
            list(p08.get("confirmed") or [])
            + list(p08.get("awaiting_verification") or [])
            + list(p08.get("likely") or [])
            + list(p08.get("unverified") or [])
            + list(p08.get("not_confirmed") or [])
            + list(p08.get("inconclusive") or [])
            + list(p08.get("false_positives") or [])
        )

    # Live merge: include newly discovered findings from any actively running native agent
    # and apply live verification decisions (real findings stay; false positives are removed
    # from active findings and archived with a FALSE POSITIVE comment document).
    live_decisions: dict[str, dict[str, Any]] = {}
    try:
        import importlib as _sd_imlib
        import nexus.finding_accuracy as _sd_fa_mod
        import nexus.live_finding_lifecycle as _sd_lfl_mod
        # Mtime-aware hot-reload so long-running dashboard servers automatically pick up updated AG-12 gate logic without restart
        for _mod_ref in (_sd_fa_mod, _sd_lfl_mod):
            _mfile = getattr(_mod_ref, "__file__", "") or ""
            if _mfile and Path(_mfile).is_file():
                _disk_mt = Path(_mfile).stat().st_mtime
                if getattr(_mod_ref, "_STRIX_LOADED_MTIME", _disk_mt) < _disk_mt:
                    _sd_imlib.reload(_mod_ref)
                setattr(_mod_ref, "_STRIX_LOADED_MTIME", _disk_mt)
        from nexus.live_finding_lifecycle import (
            _match_decision,
            _safe_filename,
            find_active_native_run_dir_for_project,
            load_verification_decisions,
        )
        live_decisions = load_verification_decisions(Path(store.project_dir), rid_active)
        seen_live_ids = {str(x.get("id") or x.get("finding_id") or "").strip() for x in raw_all if isinstance(x, dict)}
        active_rd = find_active_native_run_dir_for_project(Path(store.project_dir), rid_active)
        if active_rd and (active_rd / "vulnerabilities.json").is_file():
            try:
                live_raw = json.loads((active_rd / "vulnerabilities.json").read_text(encoding="utf-8", errors="ignore"))
                if isinstance(live_raw, dict):
                    live_raw = live_raw.get("vulnerabilities") or live_raw.get("findings") or []
                for lv in (live_raw or []):
                    if not isinstance(lv, dict):
                        continue
                    lid = str(lv.get("id") or lv.get("finding_id") or "").strip()
                    if lid and lid not in seen_live_ids:
                        seen_live_ids.add(lid)
                        lv_copy = dict(lv)
                        lv_copy.setdefault("classification", "Unverified")
                        lv_copy["live_from_running_agent"] = True
                        raw_all.append(lv_copy)
            except Exception:
                pass
    except Exception:
        _match_decision = None  # type: ignore
        _safe_filename = None  # type: ignore

    normalized: list[dict[str, Any]] = []
    for item in raw_all:
        if not isinstance(item, dict):
            continue
        f = dict(item)
        tgt = str(f.get("affected_url") or f.get("target") or f.get("affected_asset") or "")
        h_n, r_n, _ = normalize_host(tgt) if tgt else ("", proj_root, "")
        f.setdefault("root_domain", r_n or proj_root)
        f.setdefault("subdomain", f.get("affected_host") or h_n or proj_root)
        f.setdefault("affected_host", f["subdomain"])
        f.setdefault("affected_url", tgt or proj.get("seed_url") or "")
        f.setdefault("validation_status", f.get("classification") or "Unverified")
        # Overlay live AG-12 / validation verdict immediately (NEVER show unsealed rows as Confirmed!)
        if live_decisions and _match_decision is not None:
            dec = _match_decision(f, live_decisions)
            if dec:
                if dec.get("status") == "FALSE_POSITIVE":
                    f["validation_status"] = "False Positive"
                    f["classification"] = "False Positive"
                    f["false_positive_comment"] = dec.get("comment") or ""
                    f["verified_by"] = dec.get("verified_by") or ""
                    if _safe_filename is not None:
                        _fid_s = _safe_filename(str(f.get("id") or f.get("finding_id") or "finding"))
                        _fp_p = Path(store.project_dir) / "false_positives" / f"{_fid_s}.md"
                        if _fp_p.is_file():
                            f["false_positive_doc_path"] = str(_fp_p)
                elif dec.get("status") == "CONFIRMED":
                    f["validation_status"] = "Confirmed"
                    f["classification"] = "Confirmed"
                    if dec.get("verified_by"):
                        f["verified_by"] = dec["verified_by"]
                elif dec.get("status") in ("HISTORICAL_UNSEALED", "AWAITING_VERIFICATION", "PENDING"):
                    f["validation_status"] = "Awaiting_Verification"
                    f["classification"] = str(dec.get("raw_state") or "Awaiting_Verification")
                    f["ag12_gate_note"] = str(dec.get("comment") or "Requires AG-12 independent verification seal before Confirmed.")
        if str(f.get("validation_status") or "").strip().lower() == "confirmed":
            try:
                from nexus.finding_accuracy import enforce_confirmed_promotion_gate as _dash_gate
                _dg = _dash_gate(f, store=store, project_id=pid, run_id=rid_active, historical_record=True)
                if not _dg["allowed_confirmed"]:
                    f["validation_status"] = "Awaiting_Verification"
                    f["classification"] = _dg["authoritative_state"]
                    f["ag12_gate_note"] = _dg["verification_provenance"].get("limitations", "")
            except Exception:
                f["validation_status"] = "Awaiting_Verification"
        f.setdefault("discovery_methodology", f.get("methodology_id") or "unmapped")
        f.setdefault("verification_methodology", f.get("methodology_id") or "unmapped")
        f.setdefault("vulnerability_category", f.get("finding_class") or "Security Control Weakness")
        f.setdefault("parameter", "")
        f.setdefault("cve", "")
        normalized.append(f)

    summary = {
        "total": len(normalized),
        "active_total": sum(1 for f in normalized if str(f.get("validation_status") or "").lower() != "false positive"),
        "confirmed": sum(1 for f in normalized if str(f.get("validation_status") or "").lower() == "confirmed"),
        "awaiting_verification": sum(1 for f in normalized if str(f.get("validation_status") or "").lower() in ("awaiting_verification", "awaiting verification")),
        "likely": sum(1 for f in normalized if str(f.get("validation_status") or "").lower() == "likely"),
        "unverified": sum(1 for f in normalized if str(f.get("validation_status") or "").lower() == "unverified"),
        "not_confirmed": sum(1 for f in normalized if str(f.get("validation_status") or "").lower() == "not confirmed"),
        "inconclusive": sum(1 for f in normalized if str(f.get("validation_status") or "").lower() == "inconclusive"),
        "false_positive": sum(1 for f in normalized if str(f.get("validation_status") or "").lower() == "false positive"),
    }

    facets = {
        "root_domains": sorted({str(f.get("root_domain") or "") for f in normalized if f.get("root_domain")}),
        "subdomains": sorted({str(f.get("subdomain") or "") for f in normalized if f.get("subdomain")}),
        "severities": ["critical", "high", "medium", "low", "info"],
        "validation_states": ["Confirmed", "Awaiting_Verification", "Likely", "Unverified", "Not Confirmed", "Inconclusive", "False Positive", "Not Applicable"],
        "methodologies": sorted({
            m for f in normalized
            for m in (str(f.get("discovery_methodology") or ""), str(f.get("verification_methodology") or ""), str(f.get("methodology_id") or ""))
            if m and m != "unmapped"
        }),
    }

    rd_f = root_domain.strip().lower()
    sub_f = subdomain.strip().lower()
    sev_f = severity.strip().lower()
    vs_f = validation_state.strip().lower()
    meth_f = methodology.strip().lower()
    q_f = q.strip().lower()

    filtered: list[dict[str, Any]] = []
    archived_fps: list[dict[str, Any]] = []
    for f in normalized:
        if rd_f and str(f.get("root_domain") or "").lower() != rd_f:
            continue
        if sub_f and str(f.get("subdomain") or "").lower() != sub_f:
            continue
        if sev_f and str(f.get("severity") or "").lower() != sev_f:
            continue
        _is_fp = str(f.get("validation_status") or f.get("classification") or "").lower() == "false positive"
        if vs_f and str(f.get("validation_status") or f.get("classification") or "").lower() != vs_f:
            continue
        if meth_f:
            mset = {
                str(f.get("methodology_id") or "").lower(),
                str(f.get("discovery_methodology") or "").lower(),
                str(f.get("verification_methodology") or "").lower(),
            }
            if meth_f not in mset:
                continue
        if q_f:
            hay = " ".join([
                str(f.get("id") or ""),
                str(f.get("title") or ""),
                str(f.get("subdomain") or ""),
                str(f.get("root_domain") or ""),
                str(f.get("endpoint") or ""),
                str(f.get("parameter") or ""),
                str(f.get("cwe") or ""),
                str(f.get("cve") or ""),
                str(f.get("vulnerability_category") or ""),
                str(f.get("validation_status") or ""),
                str(f.get("discovery_methodology") or ""),
                str(f.get("verification_methodology") or ""),
            ]).lower()
            if q_f not in hay:
                continue
        if _is_fp:
            archived_fps.append(f)
            if vs_f == "false positive" or include_false_positives:
                filtered.append(f)
        else:
            filtered.append(f)

    return {
        "project_id": pid,
        "root_domain": proj_root,
        "summary": summary,
        "facets": facets,
        "findings": filtered,
        "false_positives": archived_fps,
    }


class DeepInvestigationConfigReq(BaseModel):
    enabled: bool | None = None
    max_depth: int | None = None
    max_followups_per_finding: int | None = None
    max_total_requests: int | None = None
    concurrency: int | None = None
    rate_limit: int | None = None
    per_endpoint_timeout: int | None = None
    duplicate_test_suppression: bool | None = None
    finding_deduplication: bool | None = None
    time_budget_sec: int | None = None


@app.get("/api/investigation")
def api_get_investigation(project_id: str = "") -> dict[str, Any]:
    from nexus.deep_investigation import get_deep_investigation_snapshot
    store = _resolve_active_store(project_id)
    return get_deep_investigation_snapshot(store)


@app.get("/api/investigation/finding/{finding_id}")
def api_get_finding_investigation_history(finding_id: str, project_id: str = "") -> dict[str, Any]:
    from nexus.deep_investigation import get_finding_investigation_history
    store = _resolve_active_store(project_id)
    hist = get_finding_investigation_history(store, finding_id)
    if not hist:
        raise HTTPException(status_code=404, detail=f"Finding history not found: {finding_id}")
    return hist


@app.post("/api/investigation/config")
def api_update_investigation_config(body: DeepInvestigationConfigReq) -> dict[str, Any]:
    from nexus.config_manager import update_deep_investigation_config
    di = update_deep_investigation_config(**body.model_dump(exclude_none=True))
    return {"ok": True, "deep_investigation": di}


@app.get("/api/intelligence")
def api_get_intelligence(project_id: str = "") -> dict[str, Any]:
    from nexus.intelligence_engine import build_intelligence_dashboard_snapshot
    store = _resolve_active_store(project_id)
    return build_intelligence_dashboard_snapshot(store)


@app.get("/api/discovery-intelligence")
def api_get_discovery_intelligence(project_id: str = "") -> dict[str, Any]:
    from nexus.discovery_intelligence import get_discovery_intelligence_snapshot
    store = _resolve_active_store(project_id)
    return get_discovery_intelligence_snapshot(store)


@app.get("/api/execution-state")
def api_get_execution_state(project_id: str = "") -> dict[str, Any]:
    """Single authoritative run-scoped 17-state execution & 14-counter snapshot synchronized across HUD, TUI, Dashboard & Reports."""
    from nexus.execution_state import COUNTER_14_DEFINITIONS, EXECUTION_STATES_17, compute_counters_14, infer_state_17_from_record
    from nexus.methodology_selector import get_live_control_snapshot

    store = _resolve_active_store(project_id)
    if store is None:
        return {
            "available": False,
            "run_id": "",
            "overall_assessment_status": "READY",
            "counters_14": {k: 0 for k in COUNTER_14_DEFINITIONS},
            "counter_definitions": COUNTER_14_DEFINITIONS,
            "state_17_counts": {s: 0 for s in EXECUTION_STATES_17},
            "completion_gate": {},
            "native_agents": [],
            "methodologies": [],
        }
    live = get_live_control_snapshot(store)
    rid = live.get("current_run_id", "")
    prog = (
        store.get_run_methodology_states(rid)
        if (rid and hasattr(store, "get_run_methodology_states"))
        else (store.load_dataset("methodology_progress", {}) or {})
    ) or {}
    c_pack = compute_counters_14(prog)
    c14 = live.get("counters_14") or c_pack["counters_14"]
    s17_counts = live.get("state_17_counts") or c_pack["state_17_counts"]
    meth_rows = [
        {
            "methodology_id": mid,
            "state_17": infer_state_17_from_record(rec),
            "status": rec.get("status", ""),
            "truth_state": rec.get("truth_state", ""),
            "native_agents": rec.get("native_agents") or [],
            "evidence_ref": rec.get("evidence_ref", ""),
            "note": rec.get("note", ""),
        }
        for mid, rec in sorted(prog.items())
    ]
    ta = _build_target_authority_snapshot(store)
    return {
        "available": True,
        "project_id": live.get("project_id", ""),
        "domain": live.get("domain", ""),
        "run_id": rid,
        "current_run_target": ta.get("current_run_target", ""),
        "saved_project_target": ta.get("saved_project_target", ""),
        "target_authority": ta,
        "native_run_status": live.get("native_run_status", ""),
        "overall_assessment_status": live.get("overall_assessment_status", "READY"),
        "counters_14": c14,
        "counter_definitions": COUNTER_14_DEFINITIONS,
        "state_17_counts": s17_counts,
        "completion_gate": live.get("completion_gate") or {},
        "native_agents": live.get("native_agents") or [],
        "findings_confirmed": (live.get("current_assessment") or {}).get("findings_confirmed", 0),
        "methodologies": meth_rows,
    }


@app.get("/api/utilization-audit")
def api_get_utilization_audit(project_id: str = "") -> dict[str, Any]:
    """Complete 180-row methodology utilization audit & 7-gate final completion verdict."""
    from enterprise.safety import ScopeManifest
    from nexus.methodology_utilization_audit import audit_all_180_methodologies

    store = _resolve_active_store(project_id)
    if store is None:
        return {"available": False, "total_methodologies": 180, "methodologies": []}
    proj = store.load_project() or {}
    manifest = ScopeManifest.from_dict(proj.get("manifest") or {}) if proj.get("manifest") else ScopeManifest(
        project_id=proj.get("project_id", "PRJ"), target_id="TGT",
        primary_domain=proj.get("primary_domain", ""), seed_url=proj.get("seed_url", ""),
    )
    doc = audit_all_180_methodologies(store, manifest)
    doc["available"] = True
    return doc


class ToolSelectReq(BaseModel):
    task: str = ""
    methodology_id: str = ""
    technologies: list[str] = []
    endpoint: str = ""
    allow_intrusive: bool = False
    is_local_target: bool = False


@app.get("/api/tool-intelligence")
def api_get_tool_intelligence(
    project_id: str = "",
    category: str = "",
    status: str = "",
    q: str = "",
) -> dict[str, Any]:
    from nexus.kali_tool_intelligence import get_tool_intelligence_dashboard_snapshot
    store = _resolve_active_store(project_id)
    return get_tool_intelligence_dashboard_snapshot(store, category=category, status=status, q=q)


@app.post("/api/tool-intelligence/discover")
def api_refresh_tool_intelligence(project_id: str = "") -> dict[str, Any]:
    from nexus.kali_tool_intelligence import discover_kali_tools, get_tool_intelligence_dashboard_snapshot
    discover_kali_tools(force_refresh=True)
    store = _resolve_active_store(project_id)
    return get_tool_intelligence_dashboard_snapshot(store)


@app.post("/api/tool-intelligence/select")
def api_select_dynamic_tools(body: ToolSelectReq) -> dict[str, Any]:
    from nexus.kali_tool_intelligence import select_tools_for_task
    return select_tools_for_task(
        task=body.task,
        methodology_id=body.methodology_id,
        technologies=body.technologies,
        endpoint=body.endpoint,
        allow_intrusive=body.allow_intrusive,
        is_local_target=body.is_local_target,
    )


@app.get("/api/tool-intelligence/history")
def api_get_tool_intelligence_history(
    project_id: str = "",
    tool: str = "",
    status: str = "",
    finding_id: str = "",
) -> dict[str, Any]:
    store = _resolve_active_store(project_id)
    if store is None:
        return {"project_id": "", "executions": [], "investigation_tasks": []}
    proj = store.load_project() or {}
    pid = str(proj.get("project_id") or "")
    execs = store.get_dynamic_tool_executions(project_id=pid, limit=250) if hasattr(store, "get_dynamic_tool_executions") else []
    tasks = store.get_tool_investigation_tasks(project_id=pid, limit=250) if hasattr(store, "get_tool_investigation_tasks") else []
    if tool:
        execs = [e for e in execs if str(e.get("tool_name") or "").lower() == tool.lower()]
    if status:
        execs = [e for e in execs if str(e.get("execution_status") or "").lower() == status.lower()]
    if finding_id:
        execs = [e for e in execs if str(e.get("parent_finding_id") or "") == finding_id]
        tasks = [t for t in tasks if str(t.get("parent_finding_id") or "") == finding_id]
    return {"project_id": pid, "executions": execs, "investigation_tasks": tasks}


class AgentHierarchyConfigReq(BaseModel):
    max_hierarchy_depth: int | None = None
    max_concurrent_agents: int | None = None
    max_concurrent_subagents_per_parent: int | None = None
    max_total_agent_budget: int | None = None
    max_total_task_budget: int | None = None
    max_investigation_rounds: int | None = None
    per_target_request_budget: int | None = None
    per_target_time_budget_sec: int | None = None
    agent_wait_timeout_sec: int | None = None


@app.get("/api/agent-hierarchy")
def api_get_agent_hierarchy(project_id: str = "") -> dict[str, Any]:
    from nexus.hierarchical_agents import get_agent_hierarchy_dashboard_snapshot
    store = _resolve_active_store(project_id)
    return get_agent_hierarchy_dashboard_snapshot(store)


@app.get("/api/agent-hierarchy/{agent_id}")
def api_get_agent_hierarchy_detail(agent_id: str, project_id: str = "") -> dict[str, Any]:
    from nexus.hierarchical_agents import get_agent_detail_snapshot
    store = _resolve_active_store(project_id)
    detail = get_agent_detail_snapshot(store, agent_id)
    if detail is None:
        raise HTTPException(status_code=404, detail=f"Agent '{agent_id}' not found")
    return detail


@app.post("/api/agent-hierarchy/config")
def api_update_agent_hierarchy_config(body: AgentHierarchyConfigReq) -> dict[str, Any]:
    from nexus.config_manager import update_agent_hierarchy_config
    updates = {k: v for k, v in body.model_dump().items() if v is not None}
    limits = update_agent_hierarchy_config(**updates)
    return {"ok": True, "limits": limits}


@app.get("/api/specialist-dispatch")
def api_get_specialist_dispatch(project_id: str = "") -> dict[str, Any]:
    """Return authoritative unified specialist registry, live task ownership, assignment reasoning, handoffs & finding events."""
    from nexus.specialist_registry import get_authoritative_registry_summary
    from nexus.hierarchical_agents import get_agent_hierarchy_dashboard_snapshot
    store = _resolve_active_store(project_id)
    snap = get_agent_hierarchy_dashboard_snapshot(store)
    dp: dict[str, Any] = {}
    if store is not None:
        rid = snap.get("run_id") or ""
        if rid and hasattr(store, "load_run_dataset"):
            dp = store.load_run_dataset(rid, "specialist_dispatch_plan", {}) or {}
    return {
        "project_id": snap.get("project_id", ""),
        "run_id": snap.get("run_id", ""),
        "registry": get_authoritative_registry_summary(),
        "agent_truth_breakdown": snap.get("agent_truth_breakdown") or {},
        "task_status_counts": snap.get("task_status_counts") or {},
        "tasks": snap.get("tasks") or [],
        "shared_discoveries": snap.get("shared_discoveries") or [],
        "finding_events": snap.get("finding_events") or [],
        "dispatch_plan_summary": {
            "applicable_specialist_count": dp.get("applicable_specialist_count", 0),
            "wave1_primary_specialists": [
                {k: w.get(k) for k in ("specialist_id", "agent_name", "specialty", "priority", "task_ids", "endpoints", "skills")}
                for w in (dp.get("wave1_primary_specialists") or [])
            ],
            "wave2_verification_and_closure": [
                {k: w.get(k) for k in ("specialist_id", "agent_name", "specialty", "priority", "task_ids", "skills")}
                for w in (dp.get("wave2_verification_and_closure") or [])
            ],
            "not_applicable_domains": dp.get("not_applicable_domains") or [],
        },
        "budgets_remaining": snap.get("budgets_remaining") or {},
    }


@app.get("/api/attack-chains")
def api_get_attack_chains(project_id: str = "") -> dict[str, Any]:
    """Phase 3 Attack-Chain Intelligence dashboard endpoint (evidence-backed chain states & AG-12 verification)."""
    from enterprise.safety import ScopeManifest
    from nexus.attack_chain_engine import AttackChainEngine
    store = _resolve_active_store(project_id)
    if store is None:
        return {"available": False, "total_chains": 0, "state_counts": {}, "chains": []}
    proj = store.load_project() or {}
    rid = store.get_active_run_id() if hasattr(store, "get_active_run_id") else ""
    if not proj.get("manifest"):
        return {"available": False, "project_id": proj.get("project_id", ""), "run_id": rid, "total_chains": 0, "state_counts": {}, "chains": []}
    manifest = ScopeManifest.from_dict(proj["manifest"])
    snap = AttackChainEngine(store, manifest, run_id=rid).get_snapshot()
    snap["available"] = True
    return snap


@app.get("/api/finding-accuracy")
def api_get_finding_accuracy(project_id: str = "") -> dict[str, Any]:
    """Phase 3 Finding Accuracy & Independent Verification dashboard endpoint."""
    from nexus.finding_accuracy import IndependentVerificationGuard
    store = _resolve_active_store(project_id)
    if store is None:
        return {"available": False, "total_unique_findings": 0, "confirmed_findings": 0, "rejected_findings": 0, "false_positive_rate": 0.0}
    rid = store.get_active_run_id() if hasattr(store, "get_active_run_id") else ""
    snap = IndependentVerificationGuard(store, run_id=rid).get_accuracy_snapshot()
    snap["available"] = True
    return snap


@app.get("/api/cost-performance")
def api_get_cost_performance(project_id: str = "") -> dict[str, Any]:
    """Phase 3 Cost, Token, Tool Overhead & Budget Intelligence dashboard endpoint."""
    from nexus.execution_trace import CostPerformanceTracker
    store = _resolve_active_store(project_id)
    if store is None:
        return {"available": False, "total_tokens": 0, "estimated_api_cost_usd": 0.0, "cost_per_agent": {}}
    rid = store.get_active_run_id() if hasattr(store, "get_active_run_id") else ""
    snap = CostPerformanceTracker(store, run_id=rid).get_snapshot()
    snap["available"] = True
    return snap


@app.get("/api/endpoint-inventory")
def api_get_endpoint_inventory(project_id: str = "") -> dict[str, Any]:
    """Phase 3 Structured 15-Field Endpoint Inventory & Workflow Relationships endpoint."""
    from enterprise.safety import ScopeManifest
    from nexus.endpoint_intelligence import EndpointIntelligenceManager
    store = _resolve_active_store(project_id)
    if store is None:
        return {"available": False, "total_endpoints": 0, "endpoints": []}
    proj = store.load_project() or {}
    rid = store.get_active_run_id() if hasattr(store, "get_active_run_id") else ""
    if not proj.get("manifest"):
        return {"available": False, "project_id": proj.get("project_id", ""), "run_id": rid, "total_endpoints": 0, "endpoints": []}
    manifest = ScopeManifest.from_dict(proj["manifest"])
    snap = EndpointIntelligenceManager(store, manifest, run_id=rid).get_snapshot()
    snap["available"] = True
    return snap


@app.get("/api/phase3-summary")
def api_get_phase3_summary(project_id: str = "") -> dict[str, Any]:
    """
    Phase 3.1 Unified Truthful Observability Endpoint distinguishing:
      - Chains discovered / under_investigation / partially_validated / confirmed / rejected / inconclusive
      - Findings awaiting verification / independently verified / verification failures
      - Verification budget remaining & phase allocations
      - Actual native executed tasks with evidence vs planned tasks (never conflated)
      - Actual agent execution/completion counts, tool invocations, HTTP requests, runtime, and methodology truth
    """
    ac = api_get_attack_chains(project_id)
    fa = api_get_finding_accuracy(project_id)
    cp = api_get_cost_performance(project_id)
    ei = api_get_endpoint_inventory(project_id)
    store = _resolve_active_store(project_id)
    tasks_completed_with_ev = 0
    tasks_executed = 0
    tasks_planned = 0
    tasks_interrupted = 0
    tasks_unexecuted = 0
    tasks_total = 0
    actual_agents_spawned = 0
    actual_agents_executed = 0
    actual_agents_completed = 0
    actual_tool_invocations = 0
    actual_http_requests = int(cp.get("http_request_count") or 0)
    actual_runtime_sec = float(cp.get("tool_execution_time_sec") or 0.0)
    methodologies_dispatched = 0
    methodologies_executed = 0
    lifecycle_acc: dict[str, Any] = {}
    if store is not None:
        proj = store.load_project() or {}
        pid = str(proj.get("project_id") or "")
        rid = store.get_active_run_id() if hasattr(store, "get_active_run_id") else ""
        try:
            from nexus.observability import compute_lifecycle_accounting_snapshot
            lifecycle_acc = compute_lifecycle_accounting_snapshot(store, run_id=rid)
        except Exception:
            lifecycle_acc = {}
        t9 = lifecycle_acc.get("tasks_9") if isinstance(lifecycle_acc.get("tasks_9"), dict) else {}
        if hasattr(store, "get_tool_investigation_tasks"):
            trows = store.get_tool_investigation_tasks(project_id=pid, run_id=rid, limit=5000) if rid else store.get_tool_investigation_tasks(project_id=pid, limit=5000)
            tasks_total = len(trows)
            for t in trows:
                st = str(t.get("status") or "").lower()
                if st in ("planned", "queued", "assigned", "not_executed", "queued_for_native", "planned_by_native"):
                    tasks_planned += 1
                elif st in ("completed", "verified", "failed", "timed_out", "interrupted"):
                    if st in ("completed", "verified"):
                        tasks_executed += 1
                        if t.get("evidence_references") or t.get("parent_exec_id") or "evidence:" in str(t.get("outcome") or "").lower():
                            tasks_completed_with_ev += 1
        if t9:
            tasks_interrupted = int(t9.get("interrupted") or 0)
            tasks_unexecuted = int(t9.get("not_executed") or 0)
        # Pull genuine native runtime telemetry (never counting planned/spawned as completed!)
        nt = (
            (store.load_run_dataset(rid, "native_run_telemetry", None) if (rid and hasattr(store, "load_run_dataset")) else None)
            or store.load_dataset("native_run_telemetry", {})
            or {}
        )
        if isinstance(nt, dict):
            native_agents = list(nt.get("native_agents") or nt.get("agents") or [])
            actual_agents_spawned = len(native_agents)
            actual_agents_executed = sum(
                1 for a in native_agents
                if isinstance(a, dict) and (bool(a.get("actually_executed")) or int(a.get("tool_calls_count") or 0) > 0)
            )
            actual_agents_completed = sum(
                1 for a in native_agents
                if isinstance(a, dict) and str(a.get("status") or "").lower() == "completed"
            )
            if nt.get("elapsed_sec") is not None:
                try:
                    actual_runtime_sec = max(actual_runtime_sec, float(nt.get("elapsed_sec") or 0.0))
                except Exception:
                    pass
            # Methodologies: dispatched vs actually executed (never conflated!)
            c14 = nt.get("counters_14") or {}
            if isinstance(c14, dict) and c14:
                methodologies_dispatched = int(c14.get("selected") or c14.get("dispatched") or 0)
                methodologies_executed = int(c14.get("executed") or 0)
        if hasattr(store, "get_dynamic_tool_executions"):
            dte = store.get_dynamic_tool_executions(project_id=pid, run_id=rid, limit=500) if rid else store.get_dynamic_tool_executions(project_id=pid, limit=500)
            actual_tool_invocations = len(dte)
            if actual_http_requests == 0 and dte:
                actual_http_requests = len(dte)
        if methodologies_executed == 0 and hasattr(store, "get_methodology_states"):
            try:
                m_states = store.get_methodology_states(rid) if rid else store.get_methodology_states()
                for ms in (m_states or []):
                    st_m = str(ms.get("state") or ms.get("status") or "").upper()
                    if st_m not in ("", "NOT_SELECTED", "EXCLUDED"):
                        methodologies_dispatched += 1
                    if st_m in ("EXECUTED", "COMPLETED", "VERIFIED", "COMPLETED_WITH_EVIDENCE"):
                        methodologies_executed += 1
            except Exception:
                pass
    return {
        "available": bool(ac.get("available") or fa.get("available") or cp.get("available")),
        "project_id": ac.get("project_id") or fa.get("project_id") or cp.get("project_id") or "",
        "run_id": ac.get("run_id") or fa.get("run_id") or cp.get("run_id") or "",
        "attack_chains": {
            "total": ac.get("total_chains", 0),
            "discovered": ac.get("discovered", 0),
            "under_investigation": ac.get("under_investigation", 0),
            "partially_validated": ac.get("partially_validated", 0),
            "confirmed": ac.get("confirmed", 0),
            "rejected": ac.get("rejected", 0),
            "inconclusive": ac.get("inconclusive", 0),
            "candidate_relationships": ac.get("candidate_relationships", 0),
            "unprobed_candidate_chains": ac.get("unprobed_candidate_chains", 0),
            "independently_established_relationships": ac.get("independently_established_relationships", 0),
            "active_investigations": ac.get("active_investigations", 0),
            "closed_inconclusive_investigations": ac.get("closed_inconclusive_investigations", 0),
        },
        "verification": {
            "findings_total": fa.get("total_unique_findings", 0),
            "findings_confirmed": fa.get("confirmed_findings", 0),
            "findings_rejected": fa.get("rejected_findings", 0),
            "findings_inconclusive": fa.get("inconclusive_findings", 0),
            "findings_awaiting_verification": fa.get("findings_awaiting_verification", 0),
            "findings_independently_verified": fa.get("findings_independently_verified", 0),
            "verification_failures": fa.get("verification_failures", 0),
            "integrity_rejected_records": fa.get("integrity_rejected_records", 0),
            "independent_verification_rate": fa.get("independent_verification_rate", 0.0),
        },
        "budget": {
            "input_tokens": cp.get("input_tokens", 0),
            "output_tokens": cp.get("output_tokens", 0),
            "total_tokens": cp.get("total_tokens", 0),
            "cached_tokens": cp.get("cached_tokens", 0),
            "cache_hit_ratio": cp.get("cache_hit_ratio", 0.0),
            "estimated_api_cost_usd": cp.get("estimated_api_cost_usd", 0.0),
            "runtime_sec": round(actual_runtime_sec, 3),
            "http_requests": actual_http_requests,
            "duplicate_investigations": cp.get("duplicate_investigations_count", 0),
            "verification_budget_remaining": cp.get("verification_budget_remaining") or {},
            "phase_allocations": cp.get("phase_allocations") or {},
        },
        "execution_truth": {
            "tasks_total": tasks_total,
            "tasks_planned_not_executed": tasks_planned,
            "tasks_interrupted": tasks_interrupted,
            "tasks_unexecuted_closed": tasks_unexecuted,
            "tasks_executed": tasks_executed,
            "tasks_completed_with_evidence": tasks_completed_with_ev,
            "actual_agents_spawned": actual_agents_spawned,
            "actual_agents_executed": actual_agents_executed,
            "actual_agents_completed": actual_agents_completed,
            "actual_tool_invocations": actual_tool_invocations,
            "actual_http_requests": actual_http_requests,
            "actual_runtime_sec": round(actual_runtime_sec, 3),
            "methodologies_dispatched": methodologies_dispatched,
            "methodologies_executed": methodologies_executed,
            "endpoints_discovered": ei.get("total_endpoints", 0),
            "endpoints_with_relationships": ei.get("endpoints_with_relationships", 0),
        },
        "lifecycle_accounting": lifecycle_acc,
    }


@app.get("/api/phase4-observability")
def api_get_phase4_observability(project_id: str = "") -> dict[str, Any]:
    """
    Phase 4 Unified Real-Data Observability Endpoint (Section 14):
      - Live Agent Activity (11-state contribution lifecycle, tasks, tools, handoffs)
      - Investigation Intelligence (7-class endpoints, chains, root-cause groups, verification)
      - Performance Intelligence (tokens, cache hits/misses/ratio, cost, tool duration, failed/dup tasks)
      - Security & Scope (active persistent engagement, authorized/excluded targets, egress blocks, emergency stop, DB migration status)
      - CTF Isolation boundary status (strictly separated from VAPT)
    Zero simulated metrics — every field is computed strictly from persisted/live runtime state.
    """
    from bugbounty.program_profile import find_matching_engagement, list_persistent_engagements
    from enterprise.safety import check_emergency_stop
    from nexus.finding_accuracy import FindingAccuracyEngine
    from nexus.hierarchical_agents import get_agent_hierarchy_dashboard_snapshot

    store = _resolve_active_store(project_id)
    ah = get_agent_hierarchy_dashboard_snapshot(store)
    ac = api_get_attack_chains(project_id)
    fa = api_get_finding_accuracy(project_id)
    cp = api_get_cost_performance(project_id)
    ei = api_get_endpoint_inventory(project_id)
    ctf_st = api_ctf_status()

    eng_info: dict[str, Any] = {
        "saved_engagements_count": len(list_persistent_engagements()),
        "active_engagement_slug": "",
        "active_engagement_name": "",
        "authorized_targets": [],
        "excluded_assets": [],
        "out_of_scope_blocked_attempts": 0,
        "recent_blocked_targets": [],
        "emergency_stop_active": False,
    }
    schema_status: dict[str, Any] = {}
    if store is not None:
        proj = store.load_project() or {}
        man = proj.get("manifest") or {}
        seed = str(man.get("seed_url") or proj.get("seed_url") or "")
        eng_info["emergency_stop_active"] = bool(check_emergency_stop(store.project_dir))
        eng_info["authorized_targets"] = list(dict.fromkeys(
            ([seed] if seed else [])
            + list(man.get("authorized_subdomains") or [])
        ))
        eng_info["excluded_assets"] = list(man.get("excluded_assets") or [])
        if seed:
            m = find_matching_engagement(seed)
            mp = m.get("program")
            if mp is not None:
                eng_info["active_engagement_slug"] = mp.slug
                eng_info["active_engagement_name"] = mp.program_name
                eng_info["authorized_targets"] = list(mp.authorized_applications or mp.authorized_domains or eng_info["authorized_targets"])
                eng_info["excluded_assets"] = list(mp.excluded_assets or eng_info["excluded_assets"])
        eg_log = store.project_dir / "logs" / "egress_guard.jsonl"
        if eg_log.is_file():
            blocked_tgts: list[str] = []
            blocked_cnt = 0
            try:
                for ln in eg_log.read_text(encoding="utf-8", errors="ignore").splitlines()[-500:]:
                    if not ln.strip():
                        continue
                    row = json.loads(ln)
                    if str(row.get("decision") or "").upper() == "BLOCK":
                        blocked_cnt += 1
                        t_s = str(row.get("target") or "")
                        if t_s and t_s not in blocked_tgts:
                            blocked_tgts.append(t_s)
            except Exception:
                pass
            eng_info["out_of_scope_blocked_attempts"] = blocked_cnt
            eng_info["recent_blocked_targets"] = blocked_tgts[:15]
        if hasattr(store, "get_schema_migration_status"):
            schema_status = store.get_schema_migration_status()

    rc_groups = FindingAccuracyEngine().group_by_root_cause(fa.get("findings") or [])
    lifecycle_acc_p4: dict[str, Any] = {}
    if store is not None:
        try:
            from nexus.observability import compute_lifecycle_accounting_snapshot
            lifecycle_acc_p4 = compute_lifecycle_accounting_snapshot(store, run_id=str(ah.get("run_id") or ""))
        except Exception:
            lifecycle_acc_p4 = {}
    return {
        "schema": "strix-phase4-observability-v1",
        "project_id": ah.get("project_id", ""),
        "run_id": ah.get("run_id", ""),
        "lifecycle_accounting": lifecycle_acc_p4,
        "live_agent_activity": {
            "contribution_lifecycle_11": ah.get("contribution_lifecycle_11") or {},
            "agent_truth_breakdown": ah.get("agent_truth_breakdown") or {},
            "task_status_counts": ah.get("task_status_counts") or {},
            "tool_executions_total": (ah.get("metrics") or {}).get("tool_executions_total", 0),
            "shared_discoveries_total": (ah.get("metrics") or {}).get("shared_discoveries_total", 0),
            "handoffs_consumed_total": (ah.get("metrics") or {}).get("handoffs_consumed_total", 0),
        },
        "investigation_intelligence": {
            "endpoints_total": ei.get("total_endpoints", 0),
            "endpoints_tested": ei.get("tested_endpoints", 0),
            "endpoint_access_classes": ei.get("access_class_counts") or {},
            "attack_chains_total": ac.get("total_chains", 0),
            "attack_chain_states": ac.get("state_counts") or {},
            "findings_confirmed": fa.get("confirmed_findings", 0),
            "findings_awaiting_verification": fa.get("findings_awaiting_verification", 0),
            "findings_independently_verified": fa.get("findings_independently_verified", 0),
            "root_cause_groups": rc_groups[:15],
        },
        "performance_intelligence": {
            "total_tokens": cp.get("total_tokens", 0),
            "input_tokens": cp.get("input_tokens", 0),
            "output_tokens": cp.get("output_tokens", 0),
            "cached_tokens": cp.get("cached_tokens", 0),
            "cache_hits": cp.get("cache_hits", 0),
            "cache_misses": cp.get("cache_misses", 0),
            "cache_hit_ratio": cp.get("cache_hit_ratio", 0.0),
            "estimated_api_cost_usd": cp.get("estimated_api_cost_usd", 0.0),
            "tool_execution_time_sec": cp.get("tool_execution_time_sec", 0.0),
            "http_request_count": cp.get("http_request_count", 0),
            "failed_tasks_count": cp.get("failed_tasks_count", 0),
            "duplicate_investigations_count": cp.get("duplicate_investigations_count", 0),
            "verification_budget_remaining": cp.get("verification_budget_remaining") or {},
        },
        "security_and_scope": eng_info,
        "database_migration_status": schema_status,
        "ctf_isolation": {
            "ctf_mode_enabled": bool(ctf_st.get("ctf_mode_enabled", False)),
            "isolated_storage_root": str(ctf_st.get("isolated_storage_root", "")),
            "vapt_contamination": False,
        },
    }


# ==============================================================================
# STRIX CTF INTELLIGENCE NODE — STRICTLY ISOLATED API ENDPOINTS
# Reads/writes ONLY `$STRIX_HOME/ctf_projects/`. Never modifies VAPT state.
# ==============================================================================

def _mask_ctf_flag_text(val: str) -> str:
    s = str(val or "")
    if not s:
        return s
    if "{" in s and s.endswith("}"):
        prefix, body = s.split("{", 1)
        inner = body[:-1]
        if len(inner) <= 4:
            return f"{prefix}{{***REDACTED***}}"
        return f"{prefix}{{{inner[:2]}***REDACTED***{inner[-2:]}}}"
    if len(s) > 6:
        return f"{s[:2]}***REDACTED***{s[-2:]}"
    return "***REDACTED***"


def _sanitize_ctf_flag_records(items: list[dict[str, Any]] | Any) -> list[dict[str, Any]]:
    if not isinstance(items, list):
        return []
    out: list[dict[str, Any]] = []
    for raw in items:
        if not isinstance(raw, dict):
            continue
        rec = dict(raw)
        for k in ("flag", "value", "candidate", "raw_flag", "flag_value"):
            if k in rec and isinstance(rec[k], str) and rec[k]:
                rec[k] = _mask_ctf_flag_text(rec[k])
        out.append(rec)
    return out


@app.get("/api/ctf/status")
def api_ctf_status() -> dict[str, Any]:
    from ctf import get_ctf_dashboard_snapshot
    snap = dict(get_ctf_dashboard_snapshot())
    if "recent_flags" in snap:
        snap["recent_flags"] = _sanitize_ctf_flag_records(snap.get("recent_flags"))
    return snap


@app.get("/api/ctf/challenges")
def api_ctf_challenges(project_id: str = "") -> dict[str, Any]:
    from ctf import CTF_PROJECTS_ROOT, CTFMemoryStore, get_ctf_dashboard_snapshot
    if project_id:
        if "/" in project_id or ".." in project_id:
            raise HTTPException(status_code=400, detail="Invalid project_id")
        st = CTFMemoryStore(project_id)
        return {
            "project_id": project_id,
            "isolated_storage_root": str(CTF_PROJECTS_ROOT),
            "challenges": st.list_challenges(limit=100),
            "flags": _sanitize_ctf_flag_records(st.list_flag_candidates()),
            "hypotheses": st.list_hypotheses(),
            "tool_executions": st.list_tool_executions(),
        }
    snap = get_ctf_dashboard_snapshot()
    return {
        "isolated_storage_root": snap["isolated_storage_root"],
        "projects": snap["projects"],
        "challenges": snap["challenges"],
        "recent_flags": _sanitize_ctf_flag_records(snap.get("recent_flags")),
    }


@app.get("/api/ctf/challenges/{challenge_id}")
def api_ctf_challenge_detail(challenge_id: str, project_id: str = "") -> dict[str, Any]:
    from ctf import CTF_PROJECTS_ROOT, CTFMemoryStore
    if project_id and ("/" in project_id or ".." in project_id):
        raise HTTPException(status_code=400, detail="Invalid project_id")
    candidate_projects: list[str] = [project_id] if project_id else []
    if not candidate_projects and CTF_PROJECTS_ROOT.is_dir():
        candidate_projects = [
            p.name for p in sorted(CTF_PROJECTS_ROOT.iterdir())
            if p.is_dir() and (p / "ctf_state.db").is_file()
        ]
    for pid in candidate_projects:
        st = CTFMemoryStore(pid)
        ch = st.get_challenge(challenge_id)
        if ch:
            from ctf.memory_store import sanitize_for_shared_knowledge
            kg_fn = getattr(st, "kg_export", None) or getattr(st, "get_knowledge_graph", None)
            ev_list = []
            for ev in (st.list_evidence(challenge_id) if hasattr(st, "list_evidence") else []):
                ev_c = dict(ev)
                if "content_preview" in ev_c:
                    ev_c["content_preview"] = sanitize_for_shared_knowledge(str(ev_c.get("content_preview") or ""))
                ev_list.append(ev_c)
            return {
                "found": True,
                "project_id": pid,
                "challenge": ch,
                "tasks": st.list_tasks(challenge_id),
                "tool_executions": st.list_tool_executions(challenge_id),
                "hypotheses": st.list_hypotheses(challenge_id),
                "flags": _sanitize_ctf_flag_records(st.list_flag_candidates(challenge_id)),
                "evidence": ev_list,
                "knowledge_graph": kg_fn(challenge_id) if callable(kg_fn) else {"nodes": [], "edges": []},
            }
    return {"found": False, "challenge_id": challenge_id}


@app.get("/api/ctf/tools")
def api_ctf_tools() -> dict[str, Any]:
    from ctf import CTFToolSelector
    return CTFToolSelector().discover_tools()


@app.get("/api/ctf/knowledge")
def api_ctf_knowledge(category: str = "", query: str = "", limit: int = 20) -> dict[str, Any]:
    from ctf import CTFKnowledgeEngine
    ke = CTFKnowledgeEngine()
    lessons = ke.retrieve_relevant_knowledge(
        category=category,
        indicators=[query] if query else [],
        limit=max(1, min(limit, 50)),
    )
    return {"count": len(lessons), "sanitized_only": True, "lessons": lessons}


@app.post("/api/ctf/mode")
def api_ctf_set_mode(payload: dict[str, Any]) -> dict[str, Any]:
    from ctf import set_ctf_mode_enabled
    enabled = bool(payload.get("enabled", False))
    cfg = set_ctf_mode_enabled(enabled)
    return {"ok": True, "ctf_mode_enabled": bool(cfg.get("enabled", False)), "config": cfg}


@app.get("/api/strix/system-status")
def api_strix_system_status() -> dict[str, Any]:
    from ctf import CTFWorkspaceEngine, collect_resource_snapshot
    snap = collect_resource_snapshot()
    eng = CTFWorkspaceEngine()
    snap["workspaces"] = eng.list_workspaces(limit=15)
    active = eng.get_active_workspace()
    snap["active_workspace_id"] = active["workspace_id"] if active else ""
    return snap


@app.get("/api/strix/models")
def api_strix_models() -> dict[str, Any]:
    from ctf import load_strix_settings, query_router_status
    cfg = load_strix_settings()
    return {"preferred_model": cfg.get("preferred_model", "auto"), "router": query_router_status(cfg.get("router_port"))}


@app.post("/api/strix/settings")
def api_strix_save_settings(payload: dict[str, Any]) -> dict[str, Any]:
    from ctf import detect_operating_mode, save_strix_settings
    cfg = save_strix_settings(payload or {})
    return {"ok": True, "settings": cfg, "operating_mode": detect_operating_mode(cfg)}


@app.get("/api/ctf/workspaces")
def api_ctf_workspaces(limit: int = 20) -> dict[str, Any]:
    from ctf import CTFWorkspaceEngine, detect_operating_mode
    eng = CTFWorkspaceEngine()
    active = eng.get_active_workspace()
    return {
        "operating_mode": detect_operating_mode(),
        "active_workspace_id": active["workspace_id"] if active else "",
        "workspaces": eng.list_workspaces(limit=max(1, min(limit, 50))),
    }


@app.post("/api/ctf/workspaces/start")
def api_ctf_workspace_start(payload: dict[str, Any]) -> dict[str, Any]:
    from ctf import CTFWorkspaceEngine
    eng = CTFWorkspaceEngine()
    arts_raw = payload.get("artifact_paths") or []
    if isinstance(arts_raw, str):
        arts_raw = [x.strip() for x in arts_raw.split(",") if x.strip()]
    ws = eng.start_workspace(
        title=str(payload.get("title") or "Student CTF Challenge"),
        description=str(payload.get("description") or ""),
        category_hint=str(payload.get("category_hint") or payload.get("category") or ""),
        artifact_paths=[str(a) for a in arts_raw],
        inline_text=str(payload.get("inline_text") or ""),
        inline_filename=str(payload.get("inline_filename") or "challenge_input.txt"),
        target_url=str(payload.get("target_url") or ""),
        flag_prefix=str(payload.get("flag_prefix") or ""),
        expected_flag_sha256=str(payload.get("expected_flag_sha256") or ""),
        authorized=bool(payload.get("authorized", True)),
    )
    return ws


@app.get("/api/ctf/workspaces/{workspace_id}")
def api_ctf_workspace_detail(workspace_id: str) -> dict[str, Any]:
    from ctf import CTFWorkspaceEngine
    ws = CTFWorkspaceEngine().load_workspace(workspace_id)
    if not ws:
        raise HTTPException(status_code=404, detail=f"Workspace '{workspace_id}' not found")
    return ws


@app.get("/api/ctf/workspaces/{workspace_id}/writeup", response_class=HTMLResponse)
def api_ctf_workspace_writeup(workspace_id: str) -> HTMLResponse:
    from ctf import CTFWorkspaceEngine
    ws = CTFWorkspaceEngine().load_workspace(workspace_id)
    if not ws:
        raise HTTPException(status_code=404, detail=f"Workspace '{workspace_id}' not found")
    html_p = Path((ws.get("writeup_files") or {}).get("html", ""))
    if not html_p.is_file():
        raise HTTPException(status_code=404, detail="Writeup HTML not found")
    return HTMLResponse(html_p.read_text(encoding="utf-8"))


@app.post("/api/ctf/workspaces/{workspace_id}/ask")
def api_ctf_workspace_ask(workspace_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    from ctf import CTFWorkspaceEngine
    return CTFWorkspaceEngine().explain_workspace(workspace_id, question=str((payload or {}).get("question") or ""))


DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>PROJECT STRIX — Skill Management Dashboard</title>
<style>
  :root{--bg:#0d1117;--card:#161b22;--border:#30363d;--fg:#e6edf3;--muted:#8b949e;--accent:#58a6ff;--ok:#3fb950;--warn:#d29922;--err:#f85149}
  *{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 -apple-system,BlinkMacSystemFont,Segoe UI,sans-serif}
  .wrap{max-width:1380px;margin:0 auto;padding:20px}
  header{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid var(--border);padding-bottom:14px;margin-bottom:18px;flex-wrap:wrap;gap:12px}
  h1{margin:0;font-size:20px} .sub{color:var(--muted);font-size:12px}
  .kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:18px}
  .kpi{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:12px}
  .kpi .v{font-size:22px;font-weight:700;font-family:monospace} .kpi .l{color:var(--muted);font-size:12px}
  .panel{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:14px;margin-bottom:16px}
  .controls{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:12px;align-items:center}
  input,select,button{background:#0d1117;color:var(--fg);border:1px solid var(--border);border-radius:6px;padding:7px 10px;font-size:13px}
  button{cursor:pointer;background:#21262d} button:hover{border-color:var(--accent)} button.pri{background:#1f6feb;border-color:#1f6feb;color:#fff}
  table{width:100%;border-collapse:collapse;font-size:12.5px} th,td{text-align:left;padding:8px;border-bottom:1px solid var(--border);vertical-align:top}
  th{color:var(--muted);font-weight:600;position:sticky;top:0;background:var(--card)}
  .badge{display:inline-block;padding:2px 7px;border-radius:12px;font-size:11px;font-weight:600}
  .ok{background:rgba(63,185,80,.15);color:var(--ok)} .warn{background:rgba(210,153,34,.15);color:var(--warn)} .err{background:rgba(248,81,73,.15);color:var(--err)}
  .grid2{display:grid;grid-template-columns:1fr 1fr;gap:14px} @media(max-width:960px){.grid2{grid-template-columns:1fr}}
  pre{background:#090c10;border:1px solid var(--border);border-radius:6px;padding:10px;overflow:auto;max-height:360px;font-size:12px;white-space:pre-wrap}
  .modal{position:fixed;inset:0;background:rgba(4,7,14,.84);display:none;align-items:center;justify-content:center;padding:18px;z-index:50;backdrop-filter:blur(4px)}
  .modal.open{display:flex} .modal-box{background:var(--card);border:1px solid var(--border);border-radius:10px;max-width:920px;width:100%;max-height:85vh;overflow:auto;padding:18px}
  button.btn-settings{background:linear-gradient(90deg,#ff2a5f,#9333ea);border:1px solid #ff2a5f;color:#fff;font-weight:700;letter-spacing:.4px;box-shadow:0 0 12px rgba(255,42,95,.35)}
  button.btn-settings:hover{filter:brightness(1.12)}
  .set-box{background:#070a14;border:1px solid #3b2d6b;border-radius:12px;max-width:1180px;width:100%;max-height:92vh;overflow:auto;padding:20px;box-shadow:0 0 32px rgba(0,212,255,.16)}
  .mode-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin:12px 0}
  .mode-card{background:#0e1529;border:1px solid #23335a;border-radius:9px;padding:12px;cursor:pointer;transition:.15s}
  .mode-card.active{border-color:#ff2a5f;background:linear-gradient(135deg,rgba(255,42,95,.18),rgba(147,51,234,.16));box-shadow:0 0 14px rgba(255,42,95,.28)}
  .mode-card .mt{font-weight:800;font-size:13.5px;color:#38bdf8} .mode-card.active .mt{color:#ff4d7d}
  .cat-tabs{display:flex;flex-wrap:wrap;gap:6px;margin:10px 0}
  .cat-tab{padding:5px 10px;border-radius:999px;background:#111a33;border:1px solid #263660;color:#94a3b8;font-size:12px;cursor:pointer;font-weight:600}
  .cat-tab.active{background:#7e22ce;border-color:#c084fc;color:#fff}
  .meth-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(320px,1fr));gap:9px;margin-top:10px}
  .mcard{background:#0d1426;border:1px solid #1f2e54;border-radius:8px;padding:10px;display:flex;gap:10px;align-items:flex-start;transition:.12s}
  .mcard.sel{border-color:#00d4ff;background:#0f1d38} .mcard.unav{opacity:.55;border-color:#7f1d1d}
  .mcard input[type=checkbox]{margin-top:3px;accent-color:#ff2a5f;width:16px;height:16px;cursor:pointer}
  .pill-p{background:rgba(0,212,255,.14);color:#38bdf8} .pill-a{background:rgba(255,42,95,.18);color:#ff5c8a} .pill-c{background:rgba(168,85,247,.18);color:#c084fc}
  .r-badge{display:inline-block;padding:2px 8px;border-radius:10px;font-size:11px;font-weight:700;letter-spacing:.2px;white-space:nowrap}
  .st-READY,.st-COMPLETED{background:rgba(63,185,80,.18);color:#3fb950;border:1px solid rgba(63,185,80,.35)}
  .st-IMPLEMENTED,.st-RUNNING{background:rgba(56,189,248,.16);color:#38bdf8;border:1px solid rgba(56,189,248,.35)}
  .st-APPROVAL_REQUIRED{background:rgba(245,158,11,.18);color:#fbbf24;border:1px solid rgba(245,158,11,.35)}
  .st-CONFIGURATION_REQUIRED,.st-SCOPE_REQUIRED{background:rgba(168,85,247,.18);color:#c084fc;border:1px solid rgba(168,85,247,.35)}
  .st-TOOL_MISSING,.st-FAILED,.st-NOT_IMPLEMENTED,.st-BLOCKED{background:rgba(248,81,73,.18);color:#f85149;border:1px solid rgba(248,81,73,.35)}
  .rcat-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:10px;margin:10px 0 14px}
  .rcat{background:#0b1120;border:1px solid var(--border);border-radius:8px;padding:10px}
  .rbar{height:7px;background:#1e293b;border-radius:4px;overflow:hidden;margin:6px 0}
  .rbar-fill{height:100%;background:linear-gradient(90deg,#10b981,#38bdf8);transition:width .25s}
  .rfilter-btn.active{background:#1f6feb;border-color:#58a6ff;color:#fff}
  .chk-ok{color:#3fb950;font-weight:700;margin-right:6px} .chk-no{color:#f85149;font-weight:700;margin-right:6px}
  .bulk-bar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;padding:10px 12px;background:linear-gradient(90deg,#0b132b,#131936);border:1px solid #2d3e6f;border-radius:8px;margin-bottom:10px}
  .btn-cyber-cyan{background:#0c233a;border-color:#00d4ff;color:#67e8f9;font-weight:700}
  .btn-cyber-amber{background:#2a1d08;border-color:#f59e0b;color:#fcd34d;font-weight:700}
  .btn-cyber-purple{background:#1e1136;border-color:#c084fc;color:#e9d5ff;font-weight:700}
  .btn-cyber-pink{background:linear-gradient(90deg,#be123c,#7e22ce);border-color:#ff2a5f;color:#fff;font-weight:700}
  .summary-strip{font-family:monospace;font-size:12.5px;padding:8px 12px;background:#090d1a;border:1px solid #263660;border-radius:6px;margin-bottom:10px;color:#e2e8f0}
  .pol-panel{display:grid;grid-template-columns:1.25fr 1fr;gap:12px;margin-bottom:12px}
  @media(max-width:960px){.pol-panel{grid-template-columns:1fr}}
  .pol-card{background:#0b1120;border:1px solid #263660;border-radius:8px;padding:12px}
  .pol-row{display:flex;align-items:flex-start;gap:8px;padding:7px 9px;background:#090e1c;border:1px solid #1e2c4e;border-radius:6px;margin-bottom:7px;cursor:pointer}
  .pol-row input{margin-top:3px;accent-color:#00d4ff}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>PROJECT STRIX — Security Operations &amp; Skill Management Console</h1>
      <div class="sub">Localhost-only Administrator Console &middot; Press <code>F2</code> or click <b>SETTINGS</b> for Assessment Control Center</div>
    </div>
    <div style="display:flex;gap:8px;flex-wrap:wrap">
      <button class="btn-settings" onclick="openSettingsModal()">&#9881; SETTINGS (F2)</button>
      <button onclick="checkUpdates()">Check Upstream Updates</button>
      <button class="pri" onclick="revalidateAll()">Revalidate All Integrations</button>
    </div>
  </header>

  <div class="panel" id="target-authority-banner" style="border-color:#10b981;background:linear-gradient(90deg,#081c18,#0d1526);margin-bottom:14px">
    <div style="display:flex;justify-content:space-between;align-items:flex-start;flex-wrap:wrap;gap:12px">
      <div>
        <div style="font-size:11px;letter-spacing:.6px;color:#34d399;font-weight:700;text-transform:uppercase">&#128274; CURRENT RUN TARGET (AUTHORITATIVE &mdash; CLI <code>-t</code> SOLE SOURCE OF AUTHORITY)</div>
        <div style="font-size:18px;font-weight:800;font-family:monospace;color:#f0fdf4;margin-top:3px" id="ta-current-target">Loading authoritative run target...</div>
        <div class="sub" id="ta-run-meta" style="margin-top:2px;color:#93c5fd">Run ID: &mdash; &middot; Manifest Lock: &mdash;</div>
      </div>
      <div style="text-align:right;min-width:260px">
        <div style="font-size:11px;color:#94a3b8;font-weight:600">SAVED PROJECT TARGET (HISTORICAL / DEFAULT METADATA ONLY)</div>
        <div style="font-family:monospace;font-size:13px;color:#cbd5e1;margin-top:2px" id="ta-saved-target">&mdash;</div>
        <div class="sub" id="ta-mismatch-badge" style="margin-top:4px"></div>
      </div>
    </div>
    <div class="sub" id="ta-history-strip" style="margin-top:8px;padding-top:7px;border-top:1px solid #1e293b;color:#94a3b8">
      <b>Previously Assessed Targets (History Only):</b> Loading...
    </div>
  </div>

  <div class="kpis" id="kpis"></div>

  <div class="panel" id="readiness-panel">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:10px">
      <div>
        <h3 style="margin:0;color:#00d4ff">STRIX 180-Methodology Readiness, Approval Policy &amp; Bulk Control Center</h3>
        <div class="sub" id="rd-meta">Loading live 180-methodology readiness matrix...</div>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
        <select id="rd-profile" onchange="applyReadinessProfileUI()" title="Reusable Configuration Profile">
          <option value="standard_web_api">Config Profile: Standard Web &amp; API</option>
          <option value="local_lab">Config Profile: Local Lab</option>
          <option value="passive_recon">Config Profile: Passive Only</option>
          <option value="full_enterprise">Config Profile: Full Enterprise</option>
          <option value="ci_supply_chain">Config Profile: CI / Supply Chain</option>
        </select>
        <button class="pri" onclick="runCheckAllReadinessUI()" id="btn-check-all">&#9989; CHECK ALL READINESS</button>
      </div>
    </div>

    <div class="bulk-bar">
      <b style="color:#00d4ff;font-size:12px;letter-spacing:.4px">BULK READINESS WORKFLOW:</b>
      <button class="btn-cyber-cyan" onclick="runBulkSelectAllUI()" id="btn-bulk-select-all">1. SELECT ALL (180)</button>
      <button class="btn-cyber-amber" onclick="runApproveEligibleUI(false)" id="btn-bulk-approve">2. APPROVE ALL ELIGIBLE</button>
      <button class="btn-cyber-purple" onclick="runFixConfigurationUI()" id="btn-fix-cfg">3. FIX ALL CONFIGURATION</button>
      <button class="btn-cyber-pink" onclick="runFullBulkWorkflowUI()" id="btn-bulk-all">&#9889; RUN FULL BULK WORKFLOW</button>
      <label class="sub" style="display:inline-flex;align-items:center;gap:5px;margin-left:auto" title="Also include Tier-2 intrusive vulnerability verification checks during Approve Eligible / Bulk Workflow (Tier-3 state-changing checks NEVER auto-approved)">
        <input type="checkbox" id="rd-inc-intrusive"> Include Tier-2 Intrusive
      </label>
    </div>

    <div class="summary-strip" id="rd-summary-strip">SELECTED: --/180 | PREREQ READY: -- | APPROVAL: -- | CONFIG: -- | SCOPE: -- | BLOCKED: -- | NOT IMPLEMENTED: -- | FAILED: --</div>
    <div class="summary-strip" id="rd-native-live-strip" style="border-color:#0e7490;color:#67e8f9">NATIVE ENGINE (strix.real): Loading live run state...</div>

    <div class="pol-panel">
      <div class="pol-card">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:6px;margin-bottom:6px">
          <b style="color:#fcd34d;font-size:13px">&#128737; Persistent 3-Tier Approval Policy</b>
          <span class="badge warn" id="rd-active-ap-badge">Profile: strict_manual</span>
        </div>
        <div class="sub" style="margin-bottom:8px;color:#7dd3fc">
          <b>Designated Approver:</b> Authorized Local Operator (you — persisted locally in <code>~/.strix/strix_config.json</code>; no external approver). Enabling a tier approves all eligible checks in that tier with zero repeated prompts.
        </div>
        <label class="pol-row">
          <input type="checkbox" id="rd-pol-routine" onchange="saveThreeTierPolicyUI()">
          <div>
            <b style="color:#38bdf8;font-size:12.5px">Tier 1: Routine Non-Destructive Testing</b>
            <div class="sub">Active DNS/subdomain enum, port &amp; service detection, vhost &amp; network posture (7 checks). Safe on authorized targets.</div>
          </div>
        </label>
        <label class="pol-row">
          <input type="checkbox" id="rd-pol-intrusive" onchange="saveThreeTierPolicyUI()">
          <div>
            <b style="color:#fbbf24;font-size:12.5px">Tier 2: Intrusive Vulnerability Verification</b>
            <div class="sub">SQLi, XSS, SSRF, LFI/RFI, CMDi, SSTI, XXE, smuggling, cache poisoning, GraphQL depth (16 checks). May trigger WAF/IDS alerts.</div>
          </div>
        </label>
        <label class="pol-row" style="border-color:#5c1d2e">
          <input type="checkbox" id="rd-pol-state" onchange="confirmAndSaveStatePolicyUI()">
          <div>
            <b style="color:#fb7185;font-size:12.5px">Tier 3: State-Changing &amp; Disruptive Testing (Explicit Confirmation)</b>
            <div class="sub">Price/quantity/coupon/payment/subscription/approval/state-transition/transaction logic, duplicate transactions, race conditions, file upload, stored XSS (12 checks). Requires isolated/authorized test env.</div>
          </div>
        </label>
        <div class="controls" style="margin:6px 0 0">
          <select id="rd-ap-select" onchange="loadApprovalProfileUI()" style="min-width:190px"><option value="">-- Load Approval Profile --</option></select>
          <input id="rd-ap-name" placeholder="New profile name..." style="flex:1;min-width:130px">
          <button onclick="saveApprovalProfileUI()">Save Profile</button>
          <button onclick="deleteApprovalProfileUI()">Delete</button>
        </div>
      </div>

      <div class="pol-card">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:6px;margin-bottom:8px">
          <b style="color:#c084fc;font-size:13px">&#128272; Synthetic Account Profiles (AuthSessionManager)</b>
          <span class="badge pill-c" id="rd-auth-status-badge">Unconfigured</span>
        </div>
        <div id="rd-ext-bar" class="sub" style="margin-bottom:8px;padding:7px 9px;background:#090e1c;border:1px solid #1e2c4e;border-radius:6px"></div>
        <div class="sub" style="margin-bottom:6px">Register an authorized chmod-600 synthetic account JSON file for horizontal (<code>user_a</code>+<code>user_b</code>) and vertical (<code>user</code>+<code>admin</code>) authorization checks. Never fabricated automatically.</div>
        <div class="controls" style="margin-bottom:6px">
          <input id="rd-auth-name" placeholder="Profile name (e.g. staging_users)" style="width:165px">
          <input id="rd-auth-path" placeholder="/path/to/synthetic_accounts.json" style="flex:1;min-width:180px">
        </div>
        <div class="controls" style="margin-bottom:4px">
          <button onclick="validateAuthProfileUI()">Validate Path</button>
          <button class="btn-cyber-purple" onclick="registerAuthProfileUI()">Register &amp; Activate</button>
          <select id="rd-auth-select" onchange="activateAuthProfileUI()" style="flex:1;min-width:140px"><option value="">-- Saved Auth Profiles --</option></select>
        </div>
        <div id="rd-auth-msg" class="sub" style="color:#38bdf8;margin-top:4px"></div>
      </div>
    </div>

    <div class="kpis" id="rd-kpis" style="margin-bottom:10px"></div>
    <div class="rcat-grid" id="rd-cats"></div>
    <div class="controls" id="rd-filters">
      <button class="rfilter-btn active" data-f="all" onclick="setReadinessFilter('all',this)">Show All</button>
      <button class="rfilter-btn" data-f="READY" onclick="setReadinessFilter('READY',this)">Ready</button>
      <button class="rfilter-btn" data-f="APPROVAL REQUIRED" onclick="setReadinessFilter('APPROVAL REQUIRED',this)">Approval Required</button>
      <button class="rfilter-btn" data-f="CONFIGURATION REQUIRED" onclick="setReadinessFilter('CONFIGURATION REQUIRED',this)">Configuration Required</button>
      <button class="rfilter-btn" data-f="SCOPE REQUIRED" onclick="setReadinessFilter('SCOPE REQUIRED',this)">Scope Required</button>
      <button class="rfilter-btn" data-f="BLOCKED" onclick="setReadinessFilter('BLOCKED',this)">Blocked</button>
      <button class="rfilter-btn" data-f="TOOL MISSING" onclick="setReadinessFilter('TOOL MISSING',this)">Tool Missing</button>
      <button class="rfilter-btn" data-f="NOT IMPLEMENTED" onclick="setReadinessFilter('NOT IMPLEMENTED',this)">Not Implemented</button>
      <button class="rfilter-btn" data-f="FAILED" onclick="setReadinessFilter('FAILED',this)">Failed</button>
      <select id="rd-f-cat" onchange="renderReadinessTable()"><option value="">All Categories</option></select>
      <select id="rd-f-exec" onchange="renderReadinessTable()">
        <option value="">All Execution States</option>
        <option value="READY">READY</option><option value="QUEUED">QUEUED</option><option value="RUNNING">RUNNING</option>
        <option value="EXECUTED">EXECUTED</option><option value="CANDIDATE_FOUND">CANDIDATE_FOUND</option>
        <option value="VALIDATING">VALIDATING</option><option value="CONFIRMED">CONFIRMED</option>
        <option value="NOT_CONFIRMED">NOT_CONFIRMED</option><option value="INCONCLUSIVE">INCONCLUSIVE</option>
        <option value="BLOCKED_APPROVAL">BLOCKED_APPROVAL</option><option value="BLOCKED_CONFIG">BLOCKED_CONFIG</option>
        <option value="BLOCKED_SCOPE">BLOCKED_SCOPE</option><option value="NOT_SELECTED">NOT_SELECTED</option>
        <option value="NOT_APPLICABLE">NOT_APPLICABLE</option><option value="FAILED">FAILED</option>
      </select>
      <select id="rd-f-type" onchange="renderReadinessTable()">
        <option value="">All Test Types</option>
        <option value="ACTIVE_SECURITY_TEST">ACTIVE_SECURITY_TEST</option>
        <option value="CONFIGURATION_AUDIT">CONFIGURATION_AUDIT</option>
        <option value="SURFACE_DISCOVERY">SURFACE_DISCOVERY</option>
        <option value="PASSIVE_ANALYSIS">PASSIVE_ANALYSIS</option>
        <option value="STATIC_ANALYSIS">STATIC_ANALYSIS</option>
        <option value="REPORTING_ONLY">REPORTING_ONLY</option>
      </select>
      <select id="rd-f-val" onchange="renderReadinessTable()">
        <option value="">All Validation States</option>
        <option value="INDEPENDENTLY_VERIFIED">INDEPENDENTLY_VERIFIED</option>
        <option value="TARGET_TESTED">TARGET_TESTED</option>
        <option value="LOCALLY_TESTED">LOCALLY_TESTED</option>
        <option value="IMPLEMENTED">IMPLEMENTED</option>
      </select>
      <input id="rd-q" placeholder="Search 180 methodologies by id, handler, agent, tool, blocker..." oninput="renderReadinessTable()" style="flex:1;min-width:240px">
    </div>
    <pre id="rd-fix-log" style="display:none;margin-bottom:10px;max-height:200px"></pre>
    <div style="max-height:430px;overflow:auto">
      <table>
        <thead><tr><th>Methodology</th><th>Category</th><th>Test Class / Authority</th><th>Handler &amp; Tools</th><th>Execution State</th><th>Validation Status</th><th>Findings &amp; Evidence</th><th>Readiness</th></tr></thead>
        <tbody id="rd-tbody"></tbody>
      </table>
    </div>
  </div>

  <div class="panel" id="subdomain-panel">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:10px">
      <div>
        <h3 style="margin:0;color:#38bdf8">Subdomain Discovery, Scope Enforcement &amp; Per-Subdomain Assessment</h3>
        <div class="sub" id="sub-meta">Loading per-subdomain inventory... (Out-of-scope and scope-uncertain subdomains are inventory-only and NEVER auto-authorized.)</div>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
        <select id="sub-project" onchange="onProjectSwitchUI()" title="Active Assessment Project"></select>
        <button class="pri" onclick="loadSubdomainsAndFindings()">Refresh Subdomains &amp; Findings</button>
      </div>
    </div>
    <div class="kpis" id="sub-kpis" style="margin-bottom:10px"></div>
    <div class="pol-card" style="margin-bottom:12px;border-color:#0e7490">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:8px">
        <b style="color:#38bdf8;font-size:13px">&#127760; Subdomain Scope &amp; Allowlist Settings (Saves Persistently &amp; Reflects Immediately)</b>
        <span class="badge pill-p" id="sub-pol-badge">Mode: Strict Explicit Scope</span>
      </div>
      <label class="pol-row" style="margin-bottom:8px">
        <input type="checkbox" id="sub-allow-all">
        <div>
          <b style="color:#3fb950;font-size:12.5px">Allow All Subdomains of Authorized Target Domain (<code>*.target-domain</code>)</b>
          <div class="sub">When enabled by the authorized operator, all subdomains under the target's root domain are marked <code>IN_SCOPE</code> and assessed individually. Excluded assets and third-party domains ALWAYS remain strictly blocked.</div>
        </div>
      </label>
      <div class="grid2" style="gap:8px;margin-bottom:8px">
        <div>
          <div class="sub" style="margin-bottom:4px"><b>Explicitly Included Subdomains</b> (comma or space separated, e.g. <code>app.example.com, api.example.com, *.staging.example.com</code>)</div>
          <input id="sub-inc-list" placeholder="api.target.com, staging.target.com" style="width:100%">
        </div>
        <div>
          <div class="sub" style="margin-bottom:4px"><b>Excluded Subdomains / Assets</b> (highest priority — overrides Allow All)</div>
          <input id="sub-exc-list" placeholder="payments.target.com, legacy.target.com" style="width:100%">
        </div>
      </div>
      <div class="controls" style="margin:0">
        <button class="btn-cyber-cyan" onclick="saveSubdomainScopeUI('panel')">&#128190; SAVE SUBDOMAIN SCOPE</button>
        <span id="sub-pol-msg" class="sub" style="color:#3fb950"></span>
      </div>
    </div>
    <div class="controls">
      <select id="sub-f-scope" onchange="renderSubdomainTable()">
        <option value="">All Scope States</option>
        <option value="in_scope">IN_SCOPE (Authorized)</option>
        <option value="scope_uncertain">SCOPE_UNCERTAIN (Inventory Only)</option>
        <option value="out_of_scope">OUT_OF_SCOPE (Excluded)</option>
      </select>
      <select id="sub-f-live" onchange="renderSubdomainTable()">
        <option value="">All Live States</option>
        <option value="live">Live HTTP/HTTPS</option>
        <option value="unreachable">Unreachable</option>
        <option value="not_probed_uncertain">Not Probed (Uncertain)</option>
        <option value="not_probed_out_of_scope">Not Probed (Out of Scope)</option>
      </select>
      <input id="sub-q" placeholder="Filter subdomains by host, IP, technology, methodology, status..." oninput="renderSubdomainTable()" style="flex:1;min-width:240px">
    </div>
    <div style="max-height:360px;overflow:auto">
      <table>
        <thead><tr><th>Subdomain</th><th>Scope Status</th><th>DNS / IPs</th><th>Live Status</th><th>Technologies &amp; Surface</th><th>Methodologies Run</th><th>Assessment Status</th><th>Findings (Conf / Cand / Unv)</th><th>Change</th><th>Last Assessed</th><th>Scope Action</th></tr></thead>
        <tbody id="sub-tbody"></tbody>
      </table>
    </div>
  </div>

  <div class="panel" id="findings-panel">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:10px">
      <div>
        <h3 style="margin:0;color:#ff5c8a">Validated Findings Explorer (9-Step Validation &amp; 11-Field Linkage)</h3>
        <div class="sub" id="fnd-meta">Filter findings by root domain, subdomain, severity, validation state, or methodology.</div>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap">
        <button onclick="clearFindingFilters()">Clear Filters</button>
      </div>
    </div>
    <div class="kpis" id="fnd-kpis" style="margin-bottom:10px"></div>
    <div class="controls">
      <select id="fnd-f-root" onchange="renderFindingsTable()"><option value="">All Root Domains</option></select>
      <select id="fnd-f-sub" onchange="renderFindingsTable()"><option value="">All Subdomains</option></select>
      <select id="fnd-f-sev" onchange="renderFindingsTable()">
        <option value="">All Severities</option>
        <option value="critical">Critical</option><option value="high">High</option>
        <option value="medium">Medium</option><option value="low">Low</option><option value="info">Info</option>
      </select>
      <select id="fnd-f-val" onchange="renderFindingsTable()">
        <option value="">All Validation States</option>
        <option value="Confirmed">Confirmed</option><option value="Awaiting_Verification">Awaiting Verification (AG-12)</option>
        <option value="Likely">Likely</option><option value="Unverified">Unverified</option>
        <option value="Not Confirmed">Not Confirmed</option><option value="Inconclusive">Inconclusive</option>
        <option value="False Positive">False Positive</option>
      </select>
      <select id="fnd-f-meth" onchange="renderFindingsTable()"><option value="">All Methodologies</option></select>
      <input id="fnd-q" placeholder="Search findings by ID, title, endpoint, param, CWE/CVE..." oninput="renderFindingsTable()" style="flex:1;min-width:220px">
    </div>
    <div style="max-height:420px;overflow:auto">
      <table>
        <thead><tr><th>ID &amp; Finding</th><th>Root / Subdomain</th><th>Endpoint &amp; Param</th><th>Category / CWE / CVE</th><th>Severity &amp; Confidence</th><th>Validation State</th><th>Methodologies</th><th>Agent / Tool &amp; Evidence</th></tr></thead>
        <tbody id="fnd-tbody"></tbody>
      </table>
    </div>
  </div>

  <div class="panel">
    <div class="controls">
      <input id="q" placeholder="Filter skills by name, repo, trigger..." oninput="renderTable()" style="min-width:260px">
      <select id="f-agent" onchange="renderTable()"><option value="">All Specialist Agents</option></select>
      <select id="f-src" onchange="renderTable()">
        <option value="">All Sources</option>
        <option value="external_curated">Curated Upstream Skills</option>
        <option value="strix_existing">Pre-existing STRIX Skills</option>
      </select>
      <select id="f-status" onchange="renderTable()">
        <option value="">All Statuses</option>
        <option value="enabled">Enabled</option>
        <option value="disabled">Disabled</option>
      </select>
    </div>
    <div style="max-height:440px;overflow:auto">
      <table>
        <thead><tr><th>Skill</th><th>Category</th><th>Specialist Agent</th><th>Source Repo &amp; Version</th><th>Integration</th><th>Test</th><th>Security</th><th>Actions</th></tr></thead>
        <tbody id="tbody"></tbody>
      </table>
    </div>
  </div>

  <div class="grid2">
    <div class="panel">
      <h3 style="margin:0 0 10px">Contextual Skill Routing Simulator</h3>
      <div class="controls">
        <input id="rt-target" value="https://api.example.local/graphql" style="flex:1">
        <input id="rt-instr" value="Discovered login, GraphQL API, and file upload" style="flex:1">
        <button class="pri" onclick="runRoute()">Route</button>
      </div>
      <pre id="rt-out">Click "Route" to verify contextual agent & skill selection...</pre>
    </div>

    <div class="panel">
      <h3 style="margin:0 0 10px">Security Knowledge Base Search (48,471+ Docs · 3 Unified KB Stores)</h3>
      <div class="controls">
        <input id="kb-q" value="GraphQL depth limit BOLA CWE-639" style="flex:1">
        <button class="pri" onclick="runKb()">Search KB</button>
      </div>
      <pre id="kb-out">Search OWASP WSTG/ASVS/API, MITRE ATT&CK, CWE, CAPEC, Semgrep & Nuclei...</pre>
    </div>
  </div>

  <div class="panel">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;flex-wrap:wrap;gap:8px">
      <div>
        <h3 style="margin:0">Kali Linux Toolchain Health &amp; Self-Diagnostics</h3>
        <div class="sub" id="th-meta">Loading live tool health status for user kali...</div>
      </div>
      <div style="display:flex;gap:8px;align-items:center">
        <select id="th-filter" onchange="renderToolHealth()">
          <option value="">All Tool Statuses</option>
          <option value="working">Working</option>
          <option value="broken">Broken</option>
          <option value="missing">Missing</option>
          <option value="inaccessible">Inaccessible (/root)</option>
          <option value="unverified">Unverified (Sandbox)</option>
        </select>
        <button class="pri" onclick="refreshToolHealth()">Run Live Health Audit</button>
      </div>
    </div>
    <div class="kpis" id="th-kpis" style="margin-bottom:10px"></div>
    <div style="max-height:360px;overflow:auto">
      <table>
        <thead><tr><th>Tool</th><th>Status</th><th>Permissions</th><th>Executable</th><th>Version</th><th>Source</th><th>Safe Alternative / Diagnostic</th></tr></thead>
        <tbody id="th-tbody"></tbody>
      </table>
    </div>
  </div>

  <div class="panel" id="disc-intel-panel">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:10px">
      <div>
        <h3 style="margin:0;color:#34d399">&#127760; Domain Intelligence, Out-of-the-Box Hypotheses &amp; 8-State 180-Methodology Coverage</h3>
        <div class="sub">Pre-testing target profile, assumption-driven multi-agent hypotheses, bug bounty program policy exclusions &amp; verified dependency status</div>
      </div>
      <button onclick="loadDiscoveryIntelligence()">Refresh Discovery</button>
    </div>
    <div class="kpis" id="disc-kpis" style="margin-bottom:10px"></div>
    <div class="grid2">
      <div>
        <h4 style="margin:0 0 6px">Out-of-the-Box Security Hypotheses (Multi-Agent Perspectives)</h4>
        <div style="max-height:220px;overflow:auto">
          <table><thead><tr><th>Agent</th><th>Component &amp; Hypothesis</th><th>Assumption Failure / Scanner Blind Spot</th></tr></thead><tbody id="disc-hyps-tbody"></tbody></table>
        </div>
      </div>
      <div>
        <h4 style="margin:0 0 6px">Domain Profile, Program Policy &amp; Remaining Untested Areas</h4>
        <pre id="disc-prof-pre" style="max-height:220px">Loading domain intelligence...</pre>
      </div>
    </div>
  </div>

  <div class="panel" id="intel-vis-panel">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:10px">
      <div>
        <h3 style="margin:0;color:#c084fc">&#129504; Master Intelligence, Reasoning Decisions &amp; 10-State Validation</h3>
        <div class="sub">Evidence-backed testing rationale, 8-rule false-positive reduction, anti-inflation CVSS/VRT, cross-run memory delta &amp; MCP attribution</div>
      </div>
      <button onclick="loadMasterIntelligence()">Refresh Intelligence</button>
    </div>
    <div class="kpis" id="intel-kpis" style="margin-bottom:10px"></div>
    <div class="grid2">
      <div>
        <h4 style="margin:0 0 6px">Agent Reasoning &amp; Testing Decisions (Why Each Test Was Chosen)</h4>
        <div style="max-height:210px;overflow:auto">
          <table><thead><tr><th>Decision</th><th>Evidence Basis</th><th>Rationale</th></tr></thead><tbody id="intel-dec-tbody"></tbody></table>
        </div>
      </div>
      <div>
        <h4 style="margin:0 0 6px">Cross-Run Memory Delta &amp; MCP/VRT Attribution</h4>
        <pre id="intel-mem-pre" style="max-height:210px">Loading intelligence telemetry...</pre>
      </div>
    </div>
  </div>

  <div class="panel" id="deep-inv-panel">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:10px">
      <div>
        <h3 style="margin:0;color:#38bdf8">&#128269; Deep Recursive Investigation, Subdomain History &amp; Finding Correlation</h3>
        <div class="sub">Discovery &rarr; Analysis &rarr; Follow-up Testing &rarr; New Discoveries &rarr; Validation &rarr; Correlation (Native-First STRIX)</div>
      </div>
      <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center">
        <label class="sub">Max Depth <input id="di-max-depth" type="number" min="1" max="8" value="3" style="width:54px"></label>
        <label class="sub">Max Follow-Ups/Finding <input id="di-max-fup" type="number" min="1" max="25" value="6" style="width:58px"></label>
        <label class="sub">Max Requests <input id="di-max-req" type="number" min="10" max="2000" value="120" style="width:70px"></label>
        <label class="sub">Time Budget(s) <input id="di-time-b" type="number" min="15" max="7200" value="300" style="width:72px"></label>
        <button class="btn-cyber-cyan" onclick="saveDeepInvConfig()">Save DEEP Limits</button>
        <button onclick="loadDeepInvestigation()">Refresh</button>
      </div>
    </div>
    <div class="kpis" id="di-kpis" style="margin-bottom:12px"></div>
    <div class="grid2" style="margin-bottom:12px">
      <div>
        <h4 style="margin:0 0 6px">Correlated Vulnerability Chains (Never Auto-Confirmed)</h4>
        <div style="max-height:220px;overflow:auto">
          <table><thead><tr><th>Chain</th><th>Root &rarr; Related</th><th>Depth</th><th>Validation Status</th></tr></thead><tbody id="di-chains-tbody"></tbody></table>
        </div>
      </div>
      <div>
        <h4 style="margin:0 0 6px">Remaining Follow-Up Tasks &amp; Investigation Gaps</h4>
        <div style="max-height:220px;overflow:auto">
          <table><thead><tr><th>Finding / Task</th><th>Endpoint</th><th>Reason / Next Action</th></tr></thead><tbody id="di-gaps-tbody"></tbody></table>
        </div>
      </div>
    </div>
    <div>
      <h4 style="margin:0 0 6px">Subdomain-by-Subdomain Investigation History</h4>
      <div style="max-height:200px;overflow:auto">
        <table><thead><tr><th>Subdomain</th><th>Scope</th><th>Live</th><th>Endpoints</th><th>Initial / New / Confirmed</th><th>Depth</th><th>Remaining Gaps</th></tr></thead><tbody id="di-subs-tbody"></tbody></table>
      </div>
    </div>
  </div>

  <div class="panel" id="hierarchy-panel">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:10px">
      <div>
        <h3 style="margin:0;color:#a78bfa">Live Hierarchical Multi-Agent VAPT Architecture (3-Level Bounded Tree)</h3>
        <div class="sub" id="ah-meta">Parent-child agent hierarchy (Root strix.real / AG-01 &rarr; Specialist Team Leads AG-02..AG-16 &rarr; Specialist Subagents), real execution counts, budgets &amp; blockers.</div>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap">
        <button class="btn-cyber-cyan" onclick="loadAgentHierarchy()">&#8635; Refresh Hierarchy</button>
      </div>
    </div>
    <div class="kpis" id="ah-kpis" style="margin-bottom:10px"></div>

    <div class="pol-card" id="p4-obs-card" style="margin-bottom:12px;border-color:#0ea5e9">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
        <b style="color:#7dd3fc;font-size:12.5px">Live NextGen &amp; Phase 4 Intelligence Observability (<code>/api/phase4-observability</code>)</b>
        <button class="btn-cyber-cyan" onclick="loadPhase4Observability()" style="font-size:11px;padding:3px 8px">&#8635; Refresh Observability</button>
      </div>
      <div class="sub" id="p4-obs-summary" style="margin-top:6px">Loading live investigation lifecycles, AG-12 verification telemetry, endpoint intelligence &amp; historical memory metrics...</div>
    </div>

    <div class="pol-card" style="margin-bottom:12px;border-color:#6d28d9">
      <b style="color:#c4b5fd;font-size:12.5px">Configurable Hierarchy, Concurrency &amp; Budget Limits</b>
      <div class="controls" style="margin:6px 0;flex-wrap:wrap">
        <label class="sub">Max Depth <input id="ah-lim-depth" type="number" min="1" max="5" style="width:62px"></label>
        <label class="sub">Max Agents <input id="ah-lim-conc" type="number" min="1" max="24" style="width:62px"></label>
        <label class="sub">Subs/Parent <input id="ah-lim-subp" type="number" min="1" max="8" style="width:62px"></label>
        <label class="sub">Agent Budget <input id="ah-lim-abud" type="number" min="4" max="100" style="width:68px"></label>
        <label class="sub">Task Budget <input id="ah-lim-tbud" type="number" min="10" max="500" style="width:68px"></label>
        <label class="sub">Inv Rounds <input id="ah-lim-rnd" type="number" min="1" max="6" style="width:62px"></label>
        <label class="sub">Req Budget <input id="ah-lim-req" type="number" min="10" max="2000" style="width:74px"></label>
        <label class="sub">Time(s) <input id="ah-lim-sec" type="number" min="30" max="3600" style="width:74px"></label>
        <button class="pri" onclick="saveAgentHierarchyConfig()">Save Limits</button>
        <span id="ah-save-msg" class="sub" style="color:#3fb950"></span>
      </div>
    </div>

    <div class="grid2">
      <div>
        <h4 style="margin:0 0 6px;color:#93c5fd">Observed Parent-Child Agent Hierarchy (Click Agent to Inspect)</h4>
        <div style="max-height:420px;overflow-y:auto;overflow-x:auto">
          <table>
            <thead><tr><th>Hierarchy Node</th><th>Status</th><th>Methodologies</th><th>Tools &amp; Findings</th></tr></thead>
            <tbody id="ah-tree-tbody"></tbody>
          </table>
        </div>
      </div>
      <div>
        <h4 style="margin:0 0 6px;color:#fcd34d">180-Methodology Team Lead Routing (Click Team to Inspect)</h4>
        <div style="max-height:420px;overflow-y:auto;overflow-x:auto">
          <table>
            <thead><tr><th>Team Lead</th><th>Domain &amp; Subagents</th><th>Executable / Total</th><th>Blocked</th></tr></thead>
            <tbody id="ah-teams-tbody"></tbody>
          </table>
        </div>
      </div>
    </div>

    <div class="pol-card" id="ah-detail-box" style="margin-top:12px;border-color:#3b82f6;display:none">
      <div style="display:flex;justify-content:space-between;align-items:center">
        <b id="ah-detail-title" style="color:#93c5fd;font-size:13px">Agent Detail Inspector</b>
        <button onclick="document.getElementById('ah-detail-box').style.display='none'">Close</button>
      </div>
      <div id="ah-detail-body" class="sub" style="margin-top:8px"></div>
    </div>

    <div style="margin-top:10px" id="ah-extra-summary" class="sub"></div>
  </div>

  <div class="panel" id="tool-intel-panel">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:10px">
      <div>
        <h3 style="margin:0;color:#38bdf8">Dynamic Kali Tool Intelligence &amp; Finding-Driven Investigation</h3>
        <div class="sub" id="ti-meta">Live Kali Linux arsenal discovery, complementary multi-tool selection, execution evidence ledger &amp; finding-driven investigation chains.</div>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap">
        <button class="btn-cyber-cyan" onclick="refreshKaliToolDiscovery()">&#128269; Re-Discover Kali Tools</button>
      </div>
    </div>
    <div class="kpis" id="ti-kpis" style="margin-bottom:10px"></div>

    <div class="pol-card" style="margin-bottom:12px;border-color:#0e7490">
      <b style="color:#67e8f9;font-size:12.5px">Interactive Dynamic Tool Selection Reasoner</b>
      <div class="controls" style="margin:6px 0">
        <input id="ti-sel-task" value="JavaScript SPA with hidden GraphQL API and CORS issues" style="flex:2;min-width:220px">
        <input id="ti-sel-tech" value="React, Express, Nginx" placeholder="Technologies (comma-sep)" style="flex:1;min-width:160px">
        <button class="pri" onclick="runDynamicToolSelectUI()">Select Complementary Tools</button>
      </div>
      <pre id="ti-sel-out" style="max-height:160px;margin:0">Click "Select Complementary Tools" to test dynamic capability-based tool selection...</pre>
    </div>

    <div class="controls">
      <select id="ti-f-cat" onchange="renderToolIntelTable()"><option value="">All 14 Kali Categories</option></select>
      <select id="ti-f-status" onchange="renderToolIntelTable()">
        <option value="">All Tool States</option>
        <option value="functional">Functional</option>
        <option value="missing">Missing</option>
        <option value="broken">Broken</option>
        <option value="inaccessible">Inaccessible</option>
      </select>
      <input id="ti-q" placeholder="Filter Kali tools by name, version, capability, integration..." oninput="renderToolIntelTable()" style="flex:1;min-width:220px">
    </div>
    <div style="max-height:280px;overflow:auto;margin-bottom:12px">
      <table>
        <thead><tr><th>Tool</th><th>Status</th><th>Version</th><th>Integration</th><th>Categories</th><th>Capabilities &amp; I/O</th><th>Policy</th></tr></thead>
        <tbody id="ti-tools-tbody"></tbody>
      </table>
    </div>

    <div class="grid2">
      <div>
        <h4 style="margin:0 0 6px;color:#fbbf24">Tool Executions &amp; Evidence History (12-Field Ledger)</h4>
        <div style="max-height:260px;overflow:auto">
          <table>
            <thead><tr><th>Tool &amp; Agent</th><th>Target / Method</th><th>Status / Exit</th><th>Findings &amp; Evidence</th></tr></thead>
            <tbody id="ti-execs-tbody"></tbody>
          </table>
        </div>
      </div>
      <div>
        <h4 style="margin:0 0 6px;color:#c084fc">Finding-Driven Investigation Tasks &amp; Follow-Up Tools</h4>
        <div style="max-height:260px;overflow:auto">
          <table>
            <thead><tr><th>Depth / Parent</th><th>Investigation Task &amp; Hypothesis</th><th>Follow-Up Tools</th><th>Status &amp; New Finds</th></tr></thead>
            <tbody id="ti-tasks-tbody"></tbody>
          </table>
        </div>
      </div>
    </div>
    <div style="margin-top:10px" id="ti-extra-summary" class="sub"></div>
  </div>

  <div class="grid2">
    <div class="panel">
      <h3 style="margin:0 0 10px">Tracked Upstream Repositories &amp; Updates</h3>
      <div id="repos" style="max-height:260px;overflow:auto"></div>
    </div>
    <div class="panel">
      <h3 style="margin:0 0 10px">Execution &amp; Management History</h3>
      <pre id="hist" style="max-height:260px"></pre>
    </div>
  </div>

  <!-- STRIX CTF INTELLIGENCE NODE — STRICTLY ISOLATED SUBSYSTEM PANEL -->
  <div class="panel" id="ctf-intelligence-panel" style="border-color:#2d4a6e">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:10px">
      <div>
        <h3 style="margin:0">CTF Intelligence Node <span class="sub">(Independent Subsystem · Isolated from Enterprise VAPT)</span></h3>
        <div class="sub" id="ctf-isolation-meta">Storage: $STRIX_HOME/ctf_projects · Dedicated Specialists: CTF-00..CTF-11 (Separate from VAPT AG-01..AG-16)</div>
      </div>
      <div class="controls" style="margin:0">
        <span id="ctf-mode-badge" class="badge warn">CTF MODE: ACTIVE</span>
        <span id="ctf-op-mode-badge" class="badge">MODE: OFFLINE</span>
        <a href="/brain" target="_blank" style="text-decoration:none"><button type="button">Open Visual Brain</button></a>
        <button onclick="toggleCtfMode()" id="ctf-mode-btn">Toggle CTF Mode</button>
        <button onclick="loadCtfIntelligence();loadCtfWorkspacesUi()">Refresh CTF</button>
      </div>
    </div>
    <!-- Phase 4.9.2 Integrated "Start CTF Challenge" Interactive Workspace -->
    <div style="background:#0d1420;border:1px solid #243854;border-radius:8px;padding:12px;margin-bottom:12px">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:8px">
        <strong style="font-size:13px">Start CTF Challenge — Guided Workspace (Offline or Authorized Lab URL)</strong>
        <span class="sub" id="ctf-ws-status-line">Enter challenge details or paste encoded data/files; offline challenges require no URL.</span>
      </div>
      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:8px;margin-bottom:8px">
        <input id="ctf-ws-title" placeholder="Challenge Title (e.g. Layered Cipher)" />
        <select id="ctf-ws-cat">
          <option value="">Category: Auto-Detect</option>
          <option value="cryptography">cryptography</option>
          <option value="steganography">steganography</option>
          <option value="digital_forensics">digital_forensics</option>
          <option value="network_analysis">network_analysis</option>
          <option value="web_exploitation">web_exploitation</option>
          <option value="reverse_engineering">reverse_engineering</option>
          <option value="binary_exploitation">binary_exploitation</option>
          <option value="osint">osint</option>
          <option value="linux_system">linux_system</option>
          <option value="miscellaneous">miscellaneous</option>
        </select>
        <input id="ctf-ws-files" placeholder="File path(s), comma-separated (optional)" />
        <input id="ctf-ws-url" placeholder="Authorized Lab URL (optional for offline)" />
        <input id="ctf-ws-prefix" placeholder="Flag prefix e.g. CTF / picoCTF (optional)" />
      </div>
      <div style="display:grid;grid-template-columns:1fr 1fr auto;gap:8px;align-items:center">
        <input id="ctf-ws-desc" placeholder="Challenge description / clues (optional)" />
        <input id="ctf-ws-inline" placeholder="Paste encoded text / ciphertext / short source code (optional)" />
        <button onclick="startCtfWorkspaceUi()" id="ctf-ws-start-btn" style="background:#1f6feb;color:#fff;border-color:#388bfd">Start CTF Challenge</button>
      </div>
      <div id="ctf-ws-live-result" style="margin-top:10px;font-size:12px"></div>
    </div>
    <script>
      async function loadCtfWorkspacesUi(){
        try{
          const r = await fetch('/api/ctf/workspaces');
          const d = await r.json();
          const mb = document.getElementById('ctf-op-mode-badge');
          if(mb && d.operating_mode){
            mb.textContent = 'PROFILE: ' + d.operating_mode.mode + ' MODE';
            mb.title = d.operating_mode.reason || '';
          }
          if(d.active_workspace_id){
            const dr = await fetch('/api/ctf/workspaces/' + encodeURIComponent(d.active_workspace_id));
            if(dr.ok){ renderCtfWorkspaceBox(await dr.json()); }
          }
        }catch(e){}
      }
      function renderCtfWorkspaceBox(ws){
        const box = document.getElementById('ctf-ws-live-result');
        if(!box || !ws || !ws.workspace_id) return;
        const todos = (ws.todo_list || []).map(t =>
          '<tr><td><code>'+t.task_id+'</code></td><td><code>'+t.specialist_id+'</code></td><td><b>'+t.state+'</b></td><td>'+t.title+'</td><td>'+(t.observations||[]).join('; ')+'</td></tr>'
        ).join('');
        const flags = [].concat(
          (ws.confirmed_flags||[]).map(f => '<span class="badge ok">VERIFIED: '+f.value+'</span>'),
          (ws.candidate_flags||[]).map(f => '<span class="badge warn">CANDIDATE: '+f.value+'</span>')
        ).join(' ') || '<span class="sub">No flag confirmed yet — see progressive hints below.</span>';
        const hints = ((ws.guidance && ws.guidance.progressive_hints) || []).slice(0,3).map(h => '<li>'+h+'</li>').join('');
        box.innerHTML =
          '<div style="display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px;margin-bottom:6px">' +
            '<div><b>Active Workspace:</b> <code>'+ws.workspace_id+'</code> — '+ws.title+' (<code>'+ws.category+'</code> · <b>'+ws.status+'</b> · '+ws.operating_mode+' MODE)</div>' +
            '<div><a href="/api/ctf/workspaces/'+encodeURIComponent(ws.workspace_id)+'/writeup" target="_blank">View Writeup (HTML)</a> &nbsp;|&nbsp; <a href="/brain" target="_blank">Inspect in Visual Brain</a></div>' +
          '</div>' +
          '<div style="margin-bottom:6px"><b>Flags:</b> '+flags+'</div>' +
          '<div style="max-height:190px;overflow:auto"><table><thead><tr><th>Task</th><th>Specialist</th><th>State</th><th>Step</th><th>Observation</th></tr></thead><tbody>'+todos+'</tbody></table></div>' +
          (hints ? '<div style="margin-top:6px"><b>Progressive Hints:</b><ul style="margin:4px 0 0 18px">'+hints+'</ul></div>' : '');
      }
      async function startCtfWorkspaceUi(){
        const btn = document.getElementById('ctf-ws-start-btn');
        const st = document.getElementById('ctf-ws-status-line');
        if(btn) btn.disabled = true;
        if(st) st.textContent = 'Running 10-step CTF Workspace investigation...';
        try{
          const payload = {
            title: (document.getElementById('ctf-ws-title')||{}).value || 'Dashboard CTF Challenge',
            category_hint: (document.getElementById('ctf-ws-cat')||{}).value || '',
            artifact_paths: (document.getElementById('ctf-ws-files')||{}).value || '',
            target_url: (document.getElementById('ctf-ws-url')||{}).value || '',
            flag_prefix: (document.getElementById('ctf-ws-prefix')||{}).value || '',
            description: (document.getElementById('ctf-ws-desc')||{}).value || '',
            inline_text: (document.getElementById('ctf-ws-inline')||{}).value || ''
          };
          const r = await fetch('/api/ctf/workspaces/start', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(payload)});
          const ws = await r.json();
          renderCtfWorkspaceBox(ws);
          if(typeof loadCtfIntelligence === 'function') loadCtfIntelligence();
          if(st) st.textContent = 'Completed ' + ws.workspace_id + ' (' + ws.status + ') in ' + ws.elapsed_sec + 's.';
        }catch(e){
          if(st) st.textContent = 'Workspace error: ' + e;
        }finally{
          if(btn) btn.disabled = false;
        }
      }
      window.addEventListener('DOMContentLoaded', () => { setTimeout(loadCtfWorkspacesUi, 400); });
    </script>
    <div class="kpis" id="ctf-kpis" style="margin-bottom:12px"></div>
    <div class="grid2">
      <div>
        <h4 style="margin:0 0 6px;font-size:13px">Active &amp; Completed CTF Challenges</h4>
        <div style="max-height:260px;overflow:auto">
          <table>
            <thead><tr><th>Challenge</th><th>Category</th><th>Stage / Status</th><th>Specialists &amp; Tools</th><th>Time / Tokens</th></tr></thead>
            <tbody id="ctf-challenges-tbody"><tr><td colspan="5" class="sub">Loading CTF challenges...</td></tr></tbody>
          </table>
        </div>
      </div>
      <div>
        <h4 style="margin:0 0 6px;font-size:13px">Flag Candidates, Validated &amp; Rejected Flags</h4>
        <div style="max-height:260px;overflow:auto">
          <table>
            <thead><tr><th>Flag / Candidate</th><th>Status</th><th>Method &amp; Validation</th></tr></thead>
            <tbody id="ctf-flags-tbody"><tr><td colspan="3" class="sub">No CTF flags recorded yet.</td></tr></tbody>
          </table>
        </div>
      </div>
    </div>
    <div class="grid2" style="margin-top:12px">
      <div>
        <h4 style="margin:0 0 6px;font-size:13px">Verified CTF Tool Inventory &amp; Recent Executions</h4>
        <div id="ctf-tools-summary" class="sub" style="margin-bottom:6px"></div>
        <div id="ctf-execs-list" style="max-height:170px;overflow:auto;font-size:12px"></div>
      </div>
      <div>
        <h4 style="margin:0 0 6px;font-size:13px">Failed Hypotheses &amp; Sanitized Cross-Challenge Lessons</h4>
        <div id="ctf-failed-hyps" style="max-height:85px;overflow:auto;font-size:12px;margin-bottom:6px"></div>
        <div id="ctf-lessons-list" style="max-height:85px;overflow:auto;font-size:12px"></div>
      </div>
    </div>
  </div>
</div>

<div class="modal" id="modal" onclick="if(event.target===this)this.classList.remove('open')">
  <div class="modal-box">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px">
      <strong id="m-title"></strong>
      <button onclick="document.getElementById('modal').classList.remove('open')">Close</button>
    </div>
    <pre id="m-meta"></pre>
    <pre id="m-src"></pre>
  </div>
</div>

<script>
let DATA = null;
function esc(s){return String(s??'').replace(/[&<>"'\\]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;','\\':'&#92;'}[c]))}
(function(){
  const _origFetch = window.fetch.bind(window);
  window.fetch = function(input, init){
    try{
      const method = (init && init.method ? String(init.method) : 'GET').toUpperCase();
      if(method !== 'GET' && method !== 'HEAD'){
        const tok = sessionStorage.getItem('STRIX_ADMIN_TOKEN') || localStorage.getItem('STRIX_ADMIN_TOKEN') || '';
        if(tok){
          init = Object.assign({}, init || {});
          const hdrs = new Headers(init.headers || {});
          if(!hdrs.has('X-Strix-Admin-Token') && !hdrs.has('Authorization')) hdrs.set('X-Strix-Admin-Token', tok);
          init.headers = hdrs;
        }
      }
    }catch(_){}
    return _origFetch(input, init);
  };
})();

async function load(){
  const r = await fetch('/api/overview');
  DATA = await r.json();
  const k = DATA.kb_stats || {};
  document.getElementById('kpis').innerHTML = [
    [DATA.total_skills, 'Total STRIX Skills'],
    [DATA.external_curated, 'Curated Upstream Skills'],
    [DATA.enabled_count, 'Enabled Skills'],
    [DATA.tested_count, 'QA Verified (Tested)'],
    [(k.inserted||0).toLocaleString(), 'Knowledge Base Docs'],
    [(DATA.snapshots||[]).length, 'Rollback Snapshots'],
  ].map(([v,l])=>`<div class="kpi"><div class="v">${esc(v)}</div><div class="l">${esc(l)}</div></div>`).join('');

  const agents = [...new Set(DATA.skills.map(s=>s.associated_agent))].sort();
  const sel = document.getElementById('f-agent');
  const cur = sel.value;
  sel.innerHTML = '<option value="">All Specialist Agents</option>' + agents.map(a=>`<option value="${esc(a)}">${esc(a)}</option>`).join('');
  sel.value = cur;

  renderTable();
  renderRepos();
  document.getElementById('hist').textContent = JSON.stringify(DATA.history || [], null, 2);
}

function renderTable(){
  const q = document.getElementById('q').value.toLowerCase();
  const ag = document.getElementById('f-agent').value;
  const src = document.getElementById('f-src').value;
  const st = document.getElementById('f-status').value;
  const rows = (DATA.skills||[]).filter(s=>{
    if(ag && s.associated_agent !== ag) return false;
    if(src && s.source_type !== src) return false;
    if(st==='enabled' && !s.enabled) return false;
    if(st==='disabled' && s.enabled) return false;
    if(q && !JSON.stringify(s).toLowerCase().includes(q)) return false;
    return true;
  });
  document.getElementById('tbody').innerHTML = rows.map(s=>{
    const intCls = s.integration_status==='Integrated'?'ok':(s.integration_status==='Disabled'?'warn':'err');
    const tstCls = s.test_status==='Tested'?'ok':'warn';
    return `<tr>
      <td><code>${esc(s.skill_id)}</code><div class="sub">${esc((s.description||'').slice(0,95))}</div></td>
      <td>${esc(s.category)}</td>
      <td>${esc(s.associated_agent)}</td>
      <td>${esc(s.repository)}<div class="sub">v:${esc(s.version)} &middot; ${esc(s.license)}</div></td>
      <td><span class="badge ${intCls}">${esc(s.integration_status)}</span></td>
      <td><span class="badge ${tstCls}">${esc(s.test_status)}</span></td>
      <td class="sub">${esc((s.security_review||'').slice(0,45))}</td>
      <td style="white-space:nowrap">
        <button onclick="inspectSkill('${esc(s.skill_id)}')">Inspect</button>
        <button onclick="toggleSkill('${esc(s.skill_id)}',${!s.enabled})">${s.enabled?'Disable':'Enable'}</button>
      </td>
    </tr>`;
  }).join('');
}

function renderRepos(){
  const updMap = {};
  ((DATA.updates||{}).repositories||[]).forEach(u=>{updMap[u.repo_dir]=u});
  document.getElementById('repos').innerHTML = '<table><thead><tr><th>Repo</th><th>Commit</th><th>License</th><th>Update</th></tr></thead><tbody>' +
    (DATA.source_repositories||[]).map(r=>{
      const u = updMap[r.repo_dir];
      const uTxt = u ? (u.update_available ? `<span class="badge warn">Update: ${esc(u.remote_commit)}</span>` : '<span class="badge ok">Up to date</span>') : '<span class="sub">Not checked</span>';
      return `<tr><td>${esc(r.repo_dir)}</td><td><code>${esc(r.commit||'xml')}</code></td><td>${esc(r.license)}</td><td>${uTxt}</td></tr>`;
    }).join('') + '</tbody></table>';
}

async function inspectSkill(id){
  const r = await fetch('/api/skills/' + encodeURIComponent(id) + '/source');
  const d = await r.json();
  document.getElementById('m-title').textContent = id;
  document.getElementById('m-meta').textContent = JSON.stringify(d.skill, null, 2);
  document.getElementById('m-src').textContent = d.content || '';
  document.getElementById('modal').classList.add('open');
}

async function toggleSkill(id, enabled){
  await fetch('/api/skills/' + encodeURIComponent(id) + '/toggle', {
    method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({enabled})
  });
  await load();
}

async function checkUpdates(){
  await fetch('/api/check-updates', {method:'POST'});
  await load();
}

async function revalidateAll(){
  const r = await fetch('/api/revalidate', {method:'POST'});
  const d = await r.json();
  alert('Revalidation exit code: ' + d.returncode + '\\n\\n' + (d.output||'').slice(-800));
  await load();
}

async function runRoute(){
  const r = await fetch('/api/route', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body:JSON.stringify({target:document.getElementById('rt-target').value, instruction:document.getElementById('rt-instr').value})
  });
  document.getElementById('rt-out').textContent = JSON.stringify(await r.json(), null, 2);
}

async function runKb(){
  const q = document.getElementById('kb-q').value;
  const r = await fetch('/api/kb/search?q=' + encodeURIComponent(q) + '&limit=5');
  document.getElementById('kb-out').textContent = JSON.stringify(await r.json(), null, 2);
}

let TOOL_HEALTH = null;
async function loadToolHealth(){
  const r = await fetch('/api/tool-health');
  TOOL_HEALTH = await r.json();
  renderToolHealth();
}
async function refreshToolHealth(){
  document.getElementById('th-meta').textContent = 'Running live toolchain health audit as user kali...';
  const r = await fetch('/api/tool-health/refresh', {method:'POST'});
  TOOL_HEALTH = await r.json();
  renderToolHealth();
}
function renderToolHealth(){
  if(!TOOL_HEALTH) return;
  const s = TOOL_HEALTH.summary || {};
  document.getElementById('th-meta').textContent = `User: ${TOOL_HEALTH.user||'kali'} | Total Audited: ${TOOL_HEALTH.total_tools||0} | Last Checked: ${TOOL_HEALTH.generated_at||'N/A'}`;
  document.getElementById('th-kpis').innerHTML = [
    [s.working||0, 'Working', 'ok'],
    [s.broken||0, 'Broken', 'err'],
    [s.missing||0, 'Missing', 'warn'],
    [s.inaccessible||0, 'Inaccessible (/root)', 'err'],
    [s.unverified||0, 'Unverified (Sandbox)', 'warn'],
  ].map(([v,l,c])=>`<div class="kpi"><div class="v"><span class="badge ${c}" style="font-size:18px">${esc(v)}</span></div><div class="l">${esc(l)}</div></div>`).join('');
  const flt = document.getElementById('th-filter').value;
  const rows = (TOOL_HEALTH.tools||[]).filter(t=>!flt || t.operational_status===flt);
  document.getElementById('th-tbody').innerHTML = rows.map(t=>{
    const cls = t.operational_status==='working'?'ok':((t.operational_status==='broken'||t.operational_status==='inaccessible')?'err':'warn');
    return `<tr>
      <td><b>${esc(t.name)}</b></td>
      <td><span class="badge ${cls}">${esc(t.operational_status)}</span></td>
      <td><code>${esc(t.permission_status)}</code></td>
      <td><code>${esc(t.executable)}</code></td>
      <td><code>${esc((t.version||'').slice(0,45))}</code></td>
      <td class="sub">${esc(t.installation_source)}</td>
      <td class="sub">${esc(t.safe_alternative ? 'Alt: '+t.safe_alternative : (t.error_detail||'OK'))}</td>
    </tr>`;
  }).join('');
}
</script>

<div class="modal" id="settings-modal" onclick="if(event.target===this)closeSettingsModal()">
  <div class="set-box">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;border-bottom:1px solid #263358;padding-bottom:12px">
      <div>
        <h2 style="margin:0;color:#00d4ff;font-size:18px">&#9881; STRIX RED TEAM CONTROL CENTER &amp; SETTINGS</h2>
        <div class="sub" id="set-subtitle">11 Red Team Categories · 180 Methodologies · Global Selection · 3-Tier Approval Policy · Synced with Terminal F2</div>
      </div>
      <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
        <span class="badge warn" id="set-ap-indicator" style="font-size:11.5px;padding:4px 9px">Policy: strict_manual</span>
        <span class="badge pill-c" id="set-count-badge" style="font-size:12.5px;padding:4px 10px">0 / 180 Selected</span>
        <button onclick="closeSettingsModal()">Close (Esc)</button>
      </div>
    </div>

    <div class="summary-strip" id="set-readiness-bar" style="margin:10px 0 8px">SELECTED: 0/180 | READY: 0 | APPROVAL: 0 | CONFIG: 0 | BLOCKED: 0 | NOT IMPLEMENTED: 0</div>

    <div class="mode-grid" id="set-modes"></div>

    <div class="controls" style="margin-top:8px;background:#0a1124;padding:8px 10px;border:1px solid #23335a;border-radius:8px">
      <b style="color:#00d4ff;font-size:11.5px">GLOBAL ACTIONS:</b>
      <button class="btn-cyber-cyan" onclick="setSelectAllGlobal()" title="Select ALL 180 methodologies across all categories (Shortcut: A)">SELECT ALL (A)</button>
      <button onclick="setDeselectAllGlobal()" title="Deselect all methodologies globally (Shortcut: D)">DESELECT ALL (D)</button>
      <button onclick="setSelectAllImplemented()" title="Select all implemented methodologies across all categories">SELECT ALL IMPLEMENTED</button>
      <button onclick="setSelectAllPassive()" title="Select all passive methodologies globally">SELECT ALL PASSIVE</button>
      <button onclick="setSelectAllActive()" title="Select all active methodologies globally">SELECT ALL ACTIVE</button>
      <button onclick="setSelectAllRedTeam()" style="border-color:#c084fc;color:#e9d5ff" title="Select full Red Team suite globally">SELECT ALL RED TEAM</button>
      <button onclick="setSelectCategory()" title="Select all methodologies in the currently active category tab">SELECT CATEGORY</button>
      <button onclick="setInvertSelection()" title="Invert selection in current view (or globally on ALL tab)">INVERT SELECTION</button>
      <button onclick="setPreset('recommended')" title="Load Recommended preset (Shortcut: R)">Recommended (R)</button>
      <button class="btn-cyber-amber" onclick="runApproveEligibleFromSettings()" title="Approve routine non-destructive checks under persistent policy">Approve Eligible</button>
      <button class="btn-cyber-purple" onclick="runFixConfigFromSettings()" title="Auto-repair safe local configuration">Fix Config</button>
      <button onclick="setResetDefaults()">Reset</button>
    </div>

    <div class="controls" style="margin-top:8px">
      <input id="set-search" placeholder="Search name, category, agent, tool, status, blocker..." oninput="renderSettingsBody()" style="min-width:250px;flex:1">
      <select id="set-status-filter" onchange="renderSettingsBody()" style="min-width:170px">
        <option value="all">Filter: All Statuses</option>
        <option value="READY">READY Only</option>
        <option value="APPROVAL REQUIRED">APPROVAL REQUIRED</option>
        <option value="CONFIGURATION REQUIRED">CONFIGURATION REQUIRED</option>
        <option value="BLOCKED">BLOCKED / UNAVAILABLE</option>
        <option value="NOT IMPLEMENTED">NOT IMPLEMENTED</option>
        <option value="SELECTED">SELECTED Only</option>
      </select>
    </div>

    <div class="controls">
      <select id="set-builtin-preset" onchange="loadSelectedBuiltInPreset()" style="min-width:210px"><option value="">-- 10 Professional Presets --</option></select>
      <select id="set-prof-select" onchange="loadSelectedCustomProfile()" style="min-width:190px"><option value="">-- Custom Presets --</option></select>
      <input id="set-prof-name" placeholder="Preset name (save / rename / dup)" style="min-width:185px">
      <button onclick="saveCustomProfileUI()">Save</button>
      <button onclick="renameCustomProfileUI()">Rename</button>
      <button onclick="duplicateCustomProfileUI()">Duplicate</button>
      <button onclick="deleteCustomProfileUI()">Delete</button>
      <span style="flex:1"></span>
      <button onclick="saveSettingsUI(false)">Save Config</button>
      <button class="btn-settings" onclick="saveSettingsUI(true)">Save &amp; Apply (Enter)</button>
    </div>

    <div class="controls" style="background:#0a1628;padding:8px 10px;border-radius:8px;border:1px solid #0e7490;margin-top:6px">
      <b style="color:#38bdf8;font-size:12px">SUBDOMAIN SCOPE:</b>
      <label class="sub" style="display:inline-flex;align-items:center;gap:5px;color:#3fb950;font-weight:700">
        <input id="set-sub-allow-all" type="checkbox"> Allow All Subdomains (<code>*.target</code>)
      </label>
      <input id="set-sub-inc" placeholder="Include subdomains (comma-sep)..." style="min-width:190px;flex:1">
      <input id="set-sub-exc" placeholder="Exclude subdomains (comma-sep)..." style="min-width:170px;flex:1">
      <button class="btn-cyber-cyan" onclick="saveSubdomainScopeUI('modal')">Save Subdomains</button>
    </div>

    <div class="controls" style="background:#0d152a;padding:8px 10px;border-radius:8px;border:1px solid #263358;margin-top:6px">
      <b style="color:#00d4ff;font-size:12px">MULTI-AGENT SCHEDULER:</b>
      <label class="sub">Agents/Check <input id="set-sched-ag" type="number" min="1" max="6" value="5" style="width:52px"></label>
      <label class="sub">Concurrency <input id="set-sched-conc" type="number" min="1" max="8" value="4" style="width:52px"></label>
      <label class="sub">Per-Agent <input id="set-sched-perag" type="number" min="1" max="3" value="1" style="width:48px"></label>
      <label class="sub"><input id="set-sched-seq" type="checkbox"> Sequential Only</label>
      <button onclick="saveSchedulerUI()">Save Scheduler</button>
      <span class="sub" style="margin-left:auto">Shortcuts: <code>A</code> Select All · <code>D</code> Deselect All · <code>R</code> Recommended · <code>Enter</code> Apply · <code>Esc</code> Close</span>
    </div>

    <div class="cat-tabs" id="set-cat-tabs"></div>
    <div id="set-status-msg" class="sub" style="margin:6px 0;padding:6px 10px;background:#0a1326;border:1px solid #1e335c;border-radius:6px;color:#38bdf8;display:none"></div>
    <div id="set-body"></div>
  </div>
</div>

<script>
let SET_DATA = null;
let SET_SELECTED = new Set();
let SET_MODE = 'full';
let SET_PRESET = 'recommended';
let SET_PROFILE = 'Recommended';
let SET_TAB = 'ALL';

function showSettingsMsg(txt){
  const el = document.getElementById('set-status-msg');
  if(!el) return;
  el.textContent = txt;
  el.style.display = txt ? 'block' : 'none';
}

function resolveSelectionDeps(selSet){
  const cat = (SET_DATA && SET_DATA.catalog) || [];
  const byId = {};
  cat.forEach(m => { byId[m.id] = m; });
  const out = new Set(selSet);
  let added = 0;
  let changed = true;
  while(changed){
    changed = false;
    [...out].forEach(id => {
      const m = byId[id];
      if(!m || !Array.isArray(m.dependencies)) return;
      m.dependencies.forEach(dep => {
        if(byId[dep] && !out.has(dep)){ out.add(dep); added++; changed = true; }
      });
    });
  }
  return {selected: out, addedDeps: added};
}

function computeSettingsReadinessCounts(){
  const cat = (SET_DATA && SET_DATA.catalog) || [];
  const counts = {total: cat.length, selected: 0, ready: 0, completed: 0, approval: 0, config: 0, blocked: 0, not_implemented: 0, unavailable: 0};
  cat.forEach(m => {
    if(!SET_SELECTED.has(m.id)) return;
    counts.selected++;
    const st = m.readiness_status || 'READY';
    if(st === 'READY') counts.ready++;
    else if(st === 'COMPLETED') counts.completed++;
    else if(st === 'APPROVAL REQUIRED') counts.approval++;
    else if(st === 'CONFIGURATION REQUIRED') counts.config++;
    else if(st === 'NOT IMPLEMENTED') { counts.not_implemented++; counts.unavailable++; }
    else { counts.blocked++; counts.unavailable++; }
  });
  return counts;
}

function showBulkConfirmation(actionLabel, addedDeps){
  const c = computeSettingsReadinessCounts();
  const depNote = addedDeps > 0 ? ` (+${addedDeps} auto-resolved dependencies)` : '';
  showSettingsMsg(
    `${actionLabel}${depNote} -> SELECTED: ${c.selected}/${c.total} | READY: ${c.ready} | COMPLETED: ${c.completed} | APPROVAL REQUIRED: ${c.approval} | CONFIG REQUIRED: ${c.config} | BLOCKED/UNAVAILABLE: ${c.blocked + c.not_implemented} (Selection is separated from execution readiness)`
  );
}

async function openSettingsModal(preserveSelection){
  document.getElementById('settings-modal').classList.add('open');
  const prevSel = preserveSelection ? new Set(SET_SELECTED) : null;
  const r = await fetch('/api/settings');
  SET_DATA = await r.json();
  const lu = (SET_DATA.profiles && SET_DATA.profiles.last_used) || {};
  if(!preserveSelection){
    SET_MODE = lu.mode || 'full';
    SET_PRESET = lu.preset || 'recommended';
    SET_PROFILE = lu.profile_name || 'Recommended';
    SET_SELECTED = new Set(lu.selected_ids || []);
  } else {
    SET_SELECTED = prevSel;
  }
  const sc = SET_DATA.scheduler || {};
  document.getElementById('set-sched-ag').value = sc.agents_per_methodology || 5;
  document.getElementById('set-sched-conc').value = sc.max_concurrency || 4;
  document.getElementById('set-sched-perag').value = sc.per_agent_limit || 1;
  document.getElementById('set-sched-seq').checked = !!sc.sequential_only;
  syncSubdomainScopeInputs(SET_DATA.subdomain_scope_policy || {});
  populateProfilesDropdown();
  renderSettingsAll();
}
async function saveSchedulerUI(){
  const body = {
    agents_per_methodology: parseInt(document.getElementById('set-sched-ag').value || '5', 10),
    max_concurrency: parseInt(document.getElementById('set-sched-conc').value || '4', 10),
    per_agent_limit: parseInt(document.getElementById('set-sched-perag').value || '1', 10),
    sequential_only: !!document.getElementById('set-sched-seq').checked,
  };
  const r = await fetch('/api/settings/scheduler', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body)});
  const d = await r.json();
  showSettingsMsg(`Scheduler updated: ${d.scheduler.agents_per_methodology} agents/check · ${d.scheduler.sequential_only ? 'SEQUENTIAL' : 'PARALLEL(max='+d.scheduler.max_concurrency+')'}.`);
}
function closeSettingsModal(){ document.getElementById('settings-modal').classList.remove('open'); }
function populateProfilesDropdown(){
  const bsel = document.getElementById('set-builtin-preset');
  const profKeys = (SET_DATA && SET_DATA.profiles && SET_DATA.profiles.professional_presets) || [];
  const bi = (SET_DATA && SET_DATA.profiles && SET_DATA.profiles.built_in) || {};
  bsel.innerHTML = '<option value="">-- 10 Professional Presets --</option>' +
    profKeys.map(k=>{const p=bi[k]||{}; return `<option value="${esc(k)}">${esc(p.label||k)} [${esc((p.mode||'full').toUpperCase())} · ${(p.selected_ids||[]).length}]</option>`;}).join('');
  const sel = document.getElementById('set-prof-select');
  const cp = (SET_DATA && SET_DATA.profiles && SET_DATA.profiles.custom_profiles) || {};
  sel.innerHTML = '<option value="">-- Custom Presets (' + Object.keys(cp).length + ') --</option>' +
    Object.keys(cp).map(k=>`<option value="${esc(k)}">${esc(k)} [${esc((cp[k].mode||'full').toUpperCase())} · ${(cp[k].selected_ids||[]).length}]</option>`).join('');
}
function renderSettingsAll(){
  if(!SET_DATA) return;
  const modes = SET_DATA.modes || {};
  document.getElementById('set-modes').innerHTML = ['passive','active','full'].map(k=>{
    const m = modes[k] || {};
    return `<div class="mode-card ${SET_MODE===k?'active':''}" onclick="setPreset('${k}')">
      <div class="mt">${esc(m.label||k.toUpperCase())} ${SET_MODE===k?'● ACTIVE':''}</div>
      <div class="sub" style="margin-top:4px">${esc(m.summary||'')}</div>
    </div>`;
  }).join('');
  const catAll = SET_DATA.catalog || [];
  const tabs = ['ALL', ...(SET_DATA.categories||[]), 'LIVE CONTROL'];
  document.getElementById('set-cat-tabs').innerHTML = tabs.map(t=>{
    let lbl = t;
    if(t === 'ALL'){
      lbl = `ALL (${SET_SELECTED.size}/${catAll.length})`;
    } else if(t !== 'LIVE CONTROL'){
      const ci = catAll.filter(m=>m.category===t);
      const cs = ci.filter(m=>SET_SELECTED.has(m.id)).length;
      lbl = `${t} (${cs}/${ci.length})`;
    }
    return `<div class="cat-tab ${SET_TAB===t?'active':''}" onclick="SET_TAB='${t.replace(/'/g,"\\'")}';renderSettingsAll()">${esc(lbl)}</div>`;
  }).join('');
  const pol = SET_DATA.approval_policy || {};
  const apBadge = document.getElementById('set-ap-indicator');
  if(apBadge){
    const tiers = [
      pol.routine_non_destructive ? 'T1:ON' : 'T1:OFF',
      pol.intrusive_verification ? 'T2:ON' : 'T2:OFF',
      pol.state_changing_disruptive ? 'T3:ON' : 'T3:OFF',
    ].join(' ');
    apBadge.textContent = `Policy: ${pol.active_approval_profile || 'strict_manual'} (${tiers})`;
  }
  const rc = computeSettingsReadinessCounts();
  document.getElementById('set-count-badge').textContent = `${rc.selected} / ${rc.total} Selected · ${SET_MODE.toUpperCase()}`;
  const rbar = document.getElementById('set-readiness-bar');
  if(rbar){
    rbar.innerHTML =
      `<b style="color:#00d4ff">SELECTED: ${rc.selected}/${rc.total}</b> &nbsp;|&nbsp; ` +
      `<span style="color:#3fb950">READY: ${rc.ready}</span> &nbsp;|&nbsp; ` +
      (rc.completed ? `<span style="color:#3fb950">COMPLETED: ${rc.completed}</span> &nbsp;|&nbsp; ` : '') +
      `<span style="color:#fbbf24">APPROVAL: ${rc.approval}</span> &nbsp;|&nbsp; ` +
      `<span style="color:#c084fc">CONFIG: ${rc.config}</span> &nbsp;|&nbsp; ` +
      `<span style="color:#f85149">BLOCKED: ${rc.blocked}</span> &nbsp;|&nbsp; ` +
      `<span style="color:#f85149">NOT IMPLEMENTED: ${rc.not_implemented}</span>`;
  }
  renderSettingsBody();
}
async function sendLiveControl(act){
  if(act==='stop' && !confirm('Trigger EMERGENCY_STOP on the active STRIX project?')) return;
  const r = await fetch('/api/settings/control/' + encodeURIComponent(act), {method:'POST'});
  const d = await r.json();
  showSettingsMsg(d.message || JSON.stringify(d));
  await openSettingsModal(true);
  SET_TAB = 'LIVE CONTROL';
  renderSettingsAll();
}
function renderSettingsBody(){
  if(!SET_DATA) return;
  const box = document.getElementById('set-body');
  if(SET_TAB === 'LIVE CONTROL'){
    const lv = SET_DATA.live || {};
    const c = lv.counts || {};
    box.innerHTML = `<div class="kpis">
      <div class="kpi"><div class="v">${esc(c.selected||SET_SELECTED.size)}</div><div class="l">Selected</div></div>
      <div class="kpi"><div class="v" style="color:#00d4ff">${esc(c.running||0)}</div><div class="l">Running</div></div>
      <div class="kpi"><div class="v" style="color:#3fb950">${esc(c.completed||0)}</div><div class="l">Completed</div></div>
      <div class="kpi"><div class="v" style="color:#c084fc">${esc(c.waiting||c.pending||0)}</div><div class="l">Waiting</div></div>
      <div class="kpi"><div class="v" style="color:#f59e0b">${esc(c.blocked||0)}</div><div class="l">Blocked</div></div>
      <div class="kpi"><div class="v" style="color:#f85149">${esc(c.failed||0)}</div><div class="l">Failed</div></div>
      <div class="kpi"><div class="v" style="color:#38bdf8">${esc(lv.evidence_count||0)}</div><div class="l">Evidence</div></div>
    </div>
    <div class="controls" style="margin:8px 0">
      <button onclick="sendLiveControl('pause')">&#9208; Pause</button>
      <button onclick="sendLiveControl('resume')">&#9654; Resume</button>
      <button onclick="sendLiveControl('stop')" style="border-color:#f85149;color:#fca5a5">&#9209; Emergency Stop</button>
      <button onclick="sendLiveControl('clear_stop')">Clear Stop</button>
      <span class="sub">Project: <code>${esc(lv.project_id||'None')}</code> (${esc(lv.domain||'—')}) · Run: <code>${esc(lv.current_run_id||'N/A')}</code> · Native Status: <b>${esc(lv.native_run_status||'idle')}</b> · Emergency Stop: <b>${lv.emergency_stopped?'ACTIVE':'OFF'}</b></span>
    </div>
    <div class="summary-strip" style="margin:6px 0;border-color:#0e7490">
      <b>NATIVE ENGINE STATE (strix.real):</b>
      Agents: <b>${(lv.native_agents||[]).length}</b> |
      Skills Loaded: <b>${(lv.native_skills_loaded||[]).length}</b> |
      Tools Invoked: <b>${(lv.native_tools_invoked||[]).length}</b> |
      MCP Calls (Run): <b>${lv.mcp_calls_count||0}</b> |
      Coverage Entries: <b>${lv.native_coverage_entries||0}</b> |
      Confirmed Findings: <b>${lv.findings_confirmed||0}</b> |
      Evidence Records: <b>${lv.evidence_count||0}</b>
    </div>
    <pre>${esc(JSON.stringify({
      native_engine: {run_id: lv.current_run_id||'', status: lv.native_run_status||'idle', run_dir: lv.native_run_dir||'', agents: (lv.native_agents||[]), skills_loaded: (lv.native_skills_loaded||[]), tools_invoked: (lv.native_tools_invoked||[]), mcp_calls_count: lv.mcp_calls_count||0, mcp_tools_used: lv.mcp_tools_used||[]},
      findings: lv.recent_findings||[],
      evidence: lv.recent_evidence||[],
      truth_counts: lv.truth_counts||{},
      failed_tasks: lv.failed_tasks||[],
      blocked: (lv.blocked||[]).slice(0,8),
    }, null, 2))}</pre>`;
    return;
  }
  const q = (document.getElementById('set-search').value||'').toLowerCase().trim();
  const stFlt = (document.getElementById('set-status-filter') && document.getElementById('set-status-filter').value) || 'all';
  const items = (SET_DATA.catalog||[]).filter(m=>{
    if(SET_TAB!=='ALL' && m.category!==SET_TAB) return false;
    const rst = m.readiness_status || 'READY';
    if(stFlt === 'SELECTED' && !SET_SELECTED.has(m.id)) return false;
    else if(stFlt === 'BLOCKED' && !['BLOCKED','TOOL MISSING','SCOPE REQUIRED','FAILED'].includes(rst)) return false;
    else if(stFlt !== 'all' && stFlt !== 'SELECTED' && stFlt !== 'BLOCKED' && rst !== stFlt) return false;
    if(q && !(`${m.id} ${m.label} ${m.category} ${m.description} ${(m.agents||[]).join(' ')} ${(m.required_tools||[]).join(' ')} ${rst} ${m.blocker_reason||''} ${m.approval_tier_label||''} ${m.execution_mode}`.toLowerCase().includes(q))) return false;
    return true;
  });
  const hdr = SET_TAB === 'ALL'
    ? `<div class="sub" style="margin-bottom:8px;color:#c084fc"><b>ALL CATEGORIES</b> — Showing ${items.length} / ${(SET_DATA.catalog||[]).length} checks (${items.filter(x=>SET_SELECTED.has(x.id)).length} selected in view)</div>`
    : `<div class="sub" style="margin-bottom:8px;color:#c084fc"><b>${esc(SET_TAB.toUpperCase())}</b> — ${items.filter(x=>SET_SELECTED.has(x.id)).length}/${items.length} SELECTED</div>`;
  box.innerHTML = hdr + '<div class="meth-grid">' + items.map(m=>{
    const sel = SET_SELECTED.has(m.id);
    const rst = m.readiness_status || 'READY';
    const isGated = rst !== 'READY' && rst !== 'COMPLETED';
    const blockerHtml = (m.blocker_reason && m.blocker_reason !== 'no_approval_required' && isGated) ? `<div class="sub" style="color:${rst==='APPROVAL REQUIRED'?'#fbbf24':(rst==='CONFIGURATION REQUIRED'?'#c084fc':'#f87171')};margin-top:3px">&#9888; ${esc(m.blocker_reason)}</div>` : '';
    const tierBadge = m.approval_required ? `<span class="badge ${m.approval_granted?'ok':'warn'}" title="${esc(m.risk_explanation||m.impact_summary||'')}">${esc(m.approval_tier_number||'')} ${esc(m.approval_tier_label||m.approval_tier||'Approval')}</span>` : '';
    const cardApprBtn = (m.approval_required && rst === 'APPROVAL REQUIRED')
      ? `<button style="padding:1px 6px;font-size:10.5px;border-color:#f59e0b;color:#fcd34d" onclick="event.stopPropagation();toggleSingleMethodologyApprovalUI('${esc(m.id)}',true,'${esc(m.approval_tier||'')}','${esc((m.risk_explanation||'').replace(/'/g,''))}')">Approve</button>`
      : '';
    return `<div class="mcard ${sel?'sel':''} ${isGated && !sel ? 'unav' : ''}" title="${esc(m.risk_explanation || m.blocker_reason || m.scope_requirements || '')}">
      <input type="checkbox" ${sel?'checked':''} onchange="toggleMeth('${m.id}', this.checked)">
      <div style="flex:1">
        <div style="display:flex;justify-content:space-between;gap:6px;align-items:center">
          <b>${esc(m.label)}</b>
          <span class="badge ${m.execution_mode==='passive'?'pill-p':'pill-a'}">${esc(m.execution_mode.toUpperCase())}</span>
        </div>
        <div class="sub" style="margin:3px 0">${esc(m.description)}</div>
        ${blockerHtml}
        <div style="display:flex;flex-wrap:wrap;gap:5px;margin-top:4px;align-items:center">
          <span class="${rdStatusClass(rst)}">${esc(rst)}</span>
          ${cardApprBtn}
          <span class="badge" title="Operational Classification">${esc(m.operational_category_label || m.operational_category || m.execution_mode)}</span>
          ${tierBadge}
          <span class="badge pill-c" title="Specialist Agent Team">Team: ${esc((m.team_agents||m.agents||[]).join(' → ')||'—')}</span>
          <span class="badge">${esc((m.required_tools||[]).join(', ')||'internal')}</span>
        </div>
      </div>
    </div>`;
  }).join('') + '</div>';
}
function toggleMeth(id, checked){
  if(checked){
    SET_SELECTED.add(id);
    const res = resolveSelectionDeps(SET_SELECTED);
    SET_SELECTED = res.selected;
    if(res.addedDeps > 0) showSettingsMsg(`Auto-resolved ${res.addedDeps} required dependency check(s) for ${id}.`);
  } else {
    SET_SELECTED.delete(id);
  }
  SET_PRESET = 'custom'; SET_PROFILE = 'Custom';
  renderSettingsAll();
}
function setSelectAllGlobal(){
  const cat = (SET_DATA && SET_DATA.catalog) || [];
  const res = resolveSelectionDeps(new Set(cat.map(m=>m.id)));
  SET_SELECTED = res.selected;
  SET_MODE = 'full'; SET_PRESET = 'full'; SET_PROFILE = 'All 180 Methodologies (Global)';
  renderSettingsAll();
  showBulkConfirmation('GLOBAL SELECT ALL (All 180 across all 11 categories)', res.addedDeps);
}
function setDeselectAllGlobal(){
  SET_SELECTED = new Set();
  SET_PRESET = 'custom'; SET_PROFILE = 'Custom';
  renderSettingsAll();
  showSettingsMsg('DESELECT ALL -> 0/180 methodologies selected across all categories.');
}
function setSelectAllImplemented(){
  const cat = (SET_DATA && SET_DATA.catalog) || [];
  const base = new Set(cat.filter(m=>m.readiness_status !== 'NOT IMPLEMENTED').map(m=>m.id));
  const res = resolveSelectionDeps(base);
  SET_SELECTED = res.selected;
  SET_MODE = 'full'; SET_PRESET = 'full'; SET_PROFILE = 'All Implemented';
  renderSettingsAll();
  showBulkConfirmation('SELECT ALL IMPLEMENTED', res.addedDeps);
}
function setSelectAllPassive(){
  const cat = (SET_DATA && SET_DATA.catalog) || [];
  const base = new Set(cat.filter(m=>m.execution_mode === 'passive').map(m=>m.id));
  const res = resolveSelectionDeps(base);
  SET_SELECTED = res.selected;
  SET_MODE = 'passive'; SET_PRESET = 'passive'; SET_PROFILE = 'Passive Only';
  renderSettingsAll();
  showBulkConfirmation('SELECT ALL PASSIVE', res.addedDeps);
}
function setSelectAllActive(){
  const cat = (SET_DATA && SET_DATA.catalog) || [];
  const base = new Set(cat.filter(m=>m.execution_mode === 'active').map(m=>m.id));
  const res = resolveSelectionDeps(base);
  SET_SELECTED = res.selected;
  SET_MODE = 'active'; SET_PRESET = 'active'; SET_PROFILE = 'Active Only';
  renderSettingsAll();
  showBulkConfirmation('SELECT ALL ACTIVE', res.addedDeps);
}
function setSelectAllRedTeam(){
  const cat = (SET_DATA && SET_DATA.catalog) || [];
  const bi = (SET_DATA && SET_DATA.profiles && SET_DATA.profiles.built_in && SET_DATA.profiles.built_in.full_red_team) || null;
  const base = new Set(bi && bi.selected_ids ? bi.selected_ids : cat.map(m=>m.id));
  const res = resolveSelectionDeps(base);
  SET_SELECTED = res.selected;
  SET_MODE = 'full'; SET_PRESET = 'full_red_team'; SET_PROFILE = 'Full Red Team Assessment';
  renderSettingsAll();
  showBulkConfirmation('SELECT ALL RED TEAM', res.addedDeps);
}
function setSelectCategory(){
  const cat = (SET_DATA && SET_DATA.catalog) || [];
  if(SET_TAB === 'ALL' || SET_TAB === 'LIVE CONTROL'){ setSelectAllGlobal(); return; }
  const next = new Set(SET_SELECTED);
  cat.filter(m=>m.category===SET_TAB).forEach(m=>next.add(m.id));
  const res = resolveSelectionDeps(next);
  SET_SELECTED = res.selected;
  SET_PRESET = 'custom'; SET_PROFILE = 'Custom';
  renderSettingsAll();
  showBulkConfirmation(`SELECT CATEGORY (${SET_TAB})`, res.addedDeps);
}
function setInvertSelection(){
  const cat = (SET_DATA && SET_DATA.catalog) || [];
  const pool = (SET_TAB==='ALL'||SET_TAB==='LIVE CONTROL') ? cat : cat.filter(m=>m.category===SET_TAB);
  const next = new Set(SET_SELECTED);
  pool.forEach(m=>{ if(next.has(m.id)) next.delete(m.id); else next.add(m.id); });
  const res = resolveSelectionDeps(next);
  SET_SELECTED = res.selected;
  SET_PRESET = 'custom'; SET_PROFILE = 'Custom';
  renderSettingsAll();
  showBulkConfirmation(`INVERT SELECTION (${SET_TAB})`, res.addedDeps);
}
function setSelectAll(){ setSelectAllGlobal(); }
function setDeselectAll(){ setDeselectAllGlobal(); }
function setPreset(p){
  const cat = (SET_DATA && SET_DATA.catalog) || [];
  const bi = (SET_DATA && SET_DATA.profiles && SET_DATA.profiles.built_in) || {};
  if(bi[p]){
    SET_MODE = bi[p].mode || 'full';
    SET_PRESET = p;
    SET_PROFILE = bi[p].label || p;
    const res = resolveSelectionDeps(new Set(bi[p].selected_ids||[]));
    SET_SELECTED = res.selected;
    renderSettingsAll();
    showBulkConfirmation(`PRESET: ${SET_PROFILE}`, res.addedDeps);
    return;
  }
  if(p==='passive'){ setSelectAllPassive(); return; }
  if(p==='active'){ setSelectAllActive(); return; }
  if(p==='full'){ setSelectAllGlobal(); return; }
  SET_MODE='full'; SET_PRESET='recommended'; SET_PROFILE='Recommended';
  const res = resolveSelectionDeps(new Set(cat.filter(m=>m.recommended).map(m=>m.id)));
  SET_SELECTED = res.selected;
  renderSettingsAll();
  showBulkConfirmation('RECOMMENDED PRESET', res.addedDeps);
}
async function runApproveEligibleFromSettings(){
  await runApproveEligibleUI(false);
  await openSettingsModal(true);
  showBulkConfirmation('APPROVE ALL ELIGIBLE (Routine Non-Destructive)', 0);
}
async function runFixConfigFromSettings(){
  await runFixConfigurationUI();
  await openSettingsModal(true);
  showBulkConfirmation('FIX ALL CONFIGURATION', 0);
}
function loadSelectedBuiltInPreset(){
  const k = document.getElementById('set-builtin-preset').value;
  if(k) setPreset(k);
}
async function setResetDefaults(){
  await fetch('/api/settings/reset', {method:'POST'});
  setPreset('recommended');
  showSettingsMsg('Reset to Recommended defaults.');
}
function loadSelectedCustomProfile(){
  const nm = document.getElementById('set-prof-select').value;
  if(!nm || !SET_DATA) return;
  const p = (SET_DATA.profiles.custom_profiles||{})[nm];
  if(!p) return;
  SET_MODE = p.mode || 'full'; SET_PRESET = 'custom'; SET_PROFILE = nm;
  SET_SELECTED = new Set(p.selected_ids || []);
  renderSettingsAll();
  showSettingsMsg(`Loaded custom preset "${nm}".`);
}
async function saveCustomProfileUI(){
  const nm = document.getElementById('set-prof-name').value.trim();
  if(!nm){ alert('Enter a preset name first'); return; }
  await fetch('/api/settings/profiles', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({name:nm, mode:SET_MODE, selected_ids:[...SET_SELECTED]})});
  SET_PROFILE = nm; SET_PRESET = 'custom';
  await openSettingsModal(true);
  showSettingsMsg(`Saved custom preset "${nm}".`);
}
async function renameCustomProfileUI(){
  const oldNm = document.getElementById('set-prof-select').value;
  const newNm = document.getElementById('set-prof-name').value.trim();
  if(!oldNm || !newNm){ alert('Select an existing custom preset and type the new name'); return; }
  const r = await fetch('/api/settings/profiles/rename', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({old_name:oldNm, new_name:newNm})});
  if(!r.ok){ alert('Rename failed'); return; }
  await openSettingsModal(true);
  showSettingsMsg(`Renamed preset "${oldNm}" -> "${newNm}".`);
}
async function duplicateCustomProfileUI(){
  const srcNm = document.getElementById('set-prof-select').value || document.getElementById('set-builtin-preset').value;
  const newNm = document.getElementById('set-prof-name').value.trim();
  if(!srcNm){ alert('Select a preset to duplicate first'); return; }
  const r = await fetch('/api/settings/profiles/duplicate', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({source_name:srcNm, new_name:newNm})});
  if(!r.ok){ alert('Duplicate failed'); return; }
  const d = await r.json();
  await openSettingsModal(true);
  showSettingsMsg(`Duplicated "${srcNm}" -> "${d.new_name}".`);
}
async function deleteCustomProfileUI(){
  const nm = document.getElementById('set-prof-select').value;
  if(!nm) return;
  await fetch('/api/settings/profiles/' + encodeURIComponent(nm), {method:'DELETE'});
  await openSettingsModal(true);
  showSettingsMsg(`Deleted custom preset "${nm}".`);
}
async function saveSettingsUI(applyNow){
  if(SET_SELECTED.size === 0){ alert('Select at least 1 methodology.'); return; }
  const ep = applyNow ? '/api/settings/apply' : '/api/settings/save';
  const r = await fetch(ep, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({mode:SET_MODE, preset:SET_PRESET, profile_name:SET_PROFILE, selected_ids:[...SET_SELECTED]})});
  const d = await r.json();
  const c = computeSettingsReadinessCounts();
  showSettingsMsg(applyNow
    ? `Saved & Applied (${SET_MODE.toUpperCase()} | SELECTED: ${c.selected}/${c.total} | READY: ${c.ready} | APPROVAL: ${c.approval} | CONFIG: ${c.config}` + (d.applied_to_project ? ` -> ${d.applied_to_project}` : '') + ').'
    : `Settings saved persistently (${SET_MODE.toUpperCase()} | SELECTED: ${c.selected}/${c.total} | READY: ${c.ready}).`);
  await loadReadiness();
}
document.addEventListener('keydown', ev => {
  const modal = document.getElementById('settings-modal');
  const isOpen = modal && modal.classList.contains('open');
  if(ev.key === 'F2'){ ev.preventDefault(); if(isOpen) closeSettingsModal(); else openSettingsModal(); return; }
  if(!isOpen) return;
  if(ev.key === 'Escape'){ ev.preventDefault(); closeSettingsModal(); return; }
  const tag = (ev.target && ev.target.tagName || '').toLowerCase();
  if(tag === 'input' || tag === 'textarea' || tag === 'select') return;
  const k = ev.key.toLowerCase();
  if(k === 'a'){ ev.preventDefault(); setSelectAllGlobal(); }
  else if(k === 'd'){ ev.preventDefault(); setDeselectAllGlobal(); }
  else if(k === 'r'){ ev.preventDefault(); setPreset('recommended'); }
  else if(ev.key === 'Enter'){ ev.preventDefault(); saveSettingsUI(true); }
});
if(location.hash === '#settings') openSettingsModal();

let RD_DATA = null;
let RD_FILTER = 'all';
let AP_PROFILES = null;
let AUTH_PROFILES = null;
let LAST_SELECTED_COUNT = 0;
let LIVE_NATIVE_STATE = null;

function rdStatusClass(st){ return 'r-badge st-' + String(st||'').replace(/[^A-Z0-9]+/g,'_'); }

async function loadReadiness(){
  try{
    const [r1, r2, r3, r4] = await Promise.all([
      fetch('/api/readiness'),
      fetch('/api/approval-profiles'),
      fetch('/api/auth-profiles'),
      fetch('/api/settings'),
    ]);
    RD_DATA = await r1.json();
    AP_PROFILES = await r2.json();
    AUTH_PROFILES = await r3.json();
    const sdata = await r4.json();
    LAST_SELECTED_COUNT = (((sdata.profiles||{}).last_used||{}).selected_ids||[]).length;
    LIVE_NATIVE_STATE = sdata.live || null;
    renderReadiness();
  }catch(e){
    const m = document.getElementById('rd-meta');
    if(m) m.textContent = 'Readiness load error: ' + e;
  }
}

async function runCheckAllReadinessUI(){
  const btn = document.getElementById('btn-check-all');
  const meta = document.getElementById('rd-meta');
  btn.disabled = true; btn.textContent = 'Running 180-Methodology Local Audit...';
  meta.textContent = 'Executing all 50 handlers against isolated local 127.0.0.1 fixture & auditing entire toolchain...';
  try{
    const r = await fetch('/api/readiness/check-all', {method:'POST'});
    RD_DATA = await r.json();
    renderReadiness();
  }finally{
    btn.disabled = false; btn.innerHTML = '&#9989; CHECK ALL READINESS';
  }
}

async function runBulkSelectAllUI(){
  const btn = document.getElementById('btn-bulk-select-all');
  btn.disabled = true;
  try{
    const r = await fetch('/api/readiness/bulk-workflow', {
      method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({select_all: true, approve_eligible: false, fix_config: false, run_local_tests: false})
    });
    const d = await r.json();
    if(d.readiness){ RD_DATA = d.readiness; }
    LAST_SELECTED_COUNT = d.selected_count || 180;
    renderReadiness();
    const log = document.getElementById('rd-fix-log');
    log.style.display = 'block';
    log.textContent = 'STEP 1 — GLOBAL SELECT ALL COMPLETE:\\n' + (d.summary_line || '');
  }finally{ btn.disabled = false; }
}

async function runApproveEligibleUI(forceIntrusive){
  const incIntr = forceIntrusive || !!(document.getElementById('rd-inc-intrusive') && document.getElementById('rd-inc-intrusive').checked);
  if(incIntr && !confirm('Approve BOTH Tier-1 Routine Non-Destructive AND Tier-2 Intrusive Vulnerability Verification checks for authorized targets? (Tier-3 State-Changing remains gated)')) return;
  const r = await fetch('/api/readiness/approve-eligible', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({include_intrusive: incIntr})
  });
  const d = await r.json();
  if(d.approval_profiles) AP_PROFILES = d.approval_profiles;
  if(d.readiness){ RD_DATA = d.readiness; renderReadiness(); }
  const ar = d.approval_result || {};
  const log = document.getElementById('rd-fix-log');
  log.style.display = 'block';
  log.textContent =
    `APPROVE ALL ELIGIBLE COMPLETE (Profile: ${ar.approval_profile || ''}):\\n` +
    `  Approved count: ${ar.eligible_approved_count ?? (ar.eligible_approved_ids||[]).length}\\n` +
    `  Still requiring explicit approval: ${ar.still_requires_approval_count ?? (ar.still_requires_approval||[]).length} (State-changing / unapproved tiers remain protected)`;
}

async function runFullBulkWorkflowUI(){
  const incIntr = !!(document.getElementById('rd-inc-intrusive') && document.getElementById('rd-inc-intrusive').checked);
  if(incIntr && !confirm('Run Full Bulk Workflow (SELECT ALL 180 -> APPROVE ELIGIBLE incl. Tier-2 Intrusive -> FIX ALL CONFIGURATION -> READINESS AUDIT)? Tier-3 state-changing checks remain gated.')) return;
  const btn = document.getElementById('btn-bulk-all');
  btn.disabled = true; btn.textContent = 'Running Bulk Readiness Workflow...';
  try{
    const r = await fetch('/api/readiness/bulk-workflow', {
      method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({select_all: true, approve_eligible: true, include_intrusive: incIntr, fix_config: true, run_local_tests: false})
    });
    const d = await r.json();
    if(d.readiness) RD_DATA = d.readiness;
    LAST_SELECTED_COUNT = d.selected_count || 180;
    const apR = await fetch('/api/approval-profiles'); AP_PROFILES = await apR.json();
    renderReadiness();
    const fx = d.fix_result || {};
    const log = document.getElementById('rd-fix-log');
    log.style.display = 'block';
    log.textContent =
      'BULK READINESS WORKFLOW COMPLETE:\\n' + (d.summary_line || '') +
      '\\n\\nAUTO-FIXED (' + (fx.auto_fixed||[]).length + '):\\n  - ' + (fx.auto_fixed||[]).join('\\n  - ') +
      '\\n\\nMANUAL EXTERNAL REQUIREMENTS (' + (fx.manual_action_required||[]).length + '):\\n  - ' +
      (fx.manual_action_required||[]).map(x => x.item + ': ' + x.reason).join('\\n  - ');
  }finally{
    btn.disabled = false; btn.innerHTML = '&#9889; RUN FULL BULK WORKFLOW';
  }
}

async function runFixConfigurationUI(){
  const btn = document.getElementById('btn-fix-cfg');
  const log = document.getElementById('rd-fix-log');
  if(btn){ btn.disabled = true; btn.textContent = 'Fixing Auto-Repairable Config...'; }
  try{
    const r = await fetch('/api/readiness/fix-config', {method:'POST'});
    const d = await r.json();
    if(d.readiness){ RD_DATA = d.readiness; renderReadiness(); }
    const fx = d.fix_result || {};
    log.style.display = 'block';
    log.textContent =
      'AUTO-FIXED (' + (fx.auto_fixed||[]).length + '):\\n  - ' + (fx.auto_fixed||[]).join('\\n  - ') +
      '\\n\\nMANUAL EXTERNAL REQUIREMENTS (' + (fx.manual_action_required||[]).length + '):\\n  - ' +
      (fx.manual_action_required||[]).map(x => x.item + ': ' + x.reason).join('\\n  - ');
  }finally{
    if(btn){ btn.disabled = false; btn.innerHTML = '3. FIX ALL CONFIGURATION'; }
  }
}

async function saveThreeTierPolicyUI(){
  const body = {
    routine_non_destructive: !!document.getElementById('rd-pol-routine').checked,
    intrusive_verification: !!document.getElementById('rd-pol-intrusive').checked,
    state_changing_disruptive: !!document.getElementById('rd-pol-state').checked,
  };
  const r = await fetch('/api/readiness/approval-policy', {
    method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body)
  });
  const d = await r.json();
  if(d.approval_profiles) AP_PROFILES = d.approval_profiles;
  if(d.readiness){ RD_DATA = d.readiness; renderReadiness(); }
}

async function confirmAndSaveStatePolicyUI(){
  const el = document.getElementById('rd-pol-state');
  if(el.checked){
    const ok = confirm('WARNING — TIER 3 STATE-CHANGING & DISRUPTIVE TESTING:\\n\\nEnabling this approves business-logic mutations, race-condition probes, file upload tests, and stored XSS checks on explicitly authorized targets. Only enable on isolated staging/lab targets with explicit written authorization.\\n\\nConfirm enabling Tier-3 State-Changing policy?');
    if(!ok){ el.checked = false; return; }
  }
  await saveThreeTierPolicyUI();
}

async function loadApprovalProfileUI(){
  const nm = document.getElementById('rd-ap-select').value;
  if(!nm) return;
  if(nm === 'isolated_lab_full' && !confirm('Load "isolated_lab_full" approval profile? This enables ALL 3 tiers including State-Changing & Disruptive checks!')) {
    renderReadiness(); return;
  }
  const r = await fetch('/api/approval-profiles/load', {
    method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({name: nm})
  });
  const d = await r.json();
  if(d.approval_profiles) AP_PROFILES = d.approval_profiles;
  if(d.readiness){ RD_DATA = d.readiness; renderReadiness(); }
}

async function saveApprovalProfileUI(){
  const nm = document.getElementById('rd-ap-name').value.trim();
  if(!nm){ alert('Enter an approval profile name first'); return; }
  const r = await fetch('/api/approval-profiles', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({
      name: nm,
      routine_non_destructive: !!document.getElementById('rd-pol-routine').checked,
      intrusive_verification: !!document.getElementById('rd-pol-intrusive').checked,
      state_changing_disruptive: !!document.getElementById('rd-pol-state').checked,
    })
  });
  if(!r.ok){ alert('Failed to save approval profile'); return; }
  const d = await r.json();
  if(d.approval_profiles) AP_PROFILES = d.approval_profiles;
  document.getElementById('rd-ap-name').value = '';
  renderReadiness();
}

async function deleteApprovalProfileUI(){
  const nm = document.getElementById('rd-ap-select').value;
  if(!nm){ alert('Select a custom approval profile to delete'); return; }
  const r = await fetch('/api/approval-profiles/' + encodeURIComponent(nm), {method:'DELETE'});
  if(!r.ok){ alert('Cannot delete built-in or unknown profile'); return; }
  const d = await r.json();
  if(d.approval_profiles) AP_PROFILES = d.approval_profiles;
  renderReadiness();
}

async function validateAuthProfileUI(){
  const p = document.getElementById('rd-auth-path').value.trim();
  if(!p){ alert('Enter path to synthetic account JSON profile'); return; }
  const r = await fetch('/api/auth-profiles/validate', {
    method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({profile_path: p})
  });
  const d = await r.json();
  const msg = document.getElementById('rd-auth-msg');
  msg.style.color = d.ready ? '#3fb950' : '#fbbf24';
  msg.textContent = d.ready
    ? `VALID: ${d.identities_count} identities (roles: ${(d.roles||[]).join(', ')}) | Horizontal: ${d.horizontal_ready} | Vertical: ${d.vertical_ready}`
    : `INCOMPLETE / INVALID: ${(d.missing_details||[d.reason||'Invalid profile']).join(' ; ')}`;
}

async function registerAuthProfileUI(){
  const nm = document.getElementById('rd-auth-name').value.trim();
  const p = document.getElementById('rd-auth-path').value.trim();
  if(!nm || !p){ alert('Enter both profile name and path to chmod-600 synthetic account JSON'); return; }
  const r = await fetch('/api/auth-profiles/register', {
    method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({name: nm, profile_path: p, activate: true})
  });
  const d = await r.json();
  const msg = document.getElementById('rd-auth-msg');
  if(!r.ok){ msg.style.color='#f85149'; msg.textContent = 'Register failed: ' + (d.detail || JSON.stringify(d)); return; }
  if(d.auth_profiles) AUTH_PROFILES = d.auth_profiles;
  if(d.readiness){ RD_DATA = d.readiness; renderReadiness(); }
  msg.style.color = '#3fb950';
  msg.textContent = `Registered & activated synthetic profile "${nm}" via AuthSessionManager.`;
}

async function activateAuthProfileUI(){
  const nm = document.getElementById('rd-auth-select').value;
  if(!nm) return;
  const r = await fetch('/api/auth-profiles/activate', {
    method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({name: nm})
  });
  const d = await r.json();
  if(d.auth_profiles) AUTH_PROFILES = d.auth_profiles;
  if(d.readiness){ RD_DATA = d.readiness; renderReadiness(); }
}

async function applyReadinessProfileUI(){
  const prof = document.getElementById('rd-profile').value;
  const r = await fetch('/api/readiness/config-profile', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({profile_name: prof})
  });
  const d = await r.json();
  if(d.readiness){ RD_DATA = d.readiness; renderReadiness(); }
}

function setReadinessFilter(f, btn){
  RD_FILTER = f;
  document.querySelectorAll('.rfilter-btn').forEach(b=>b.classList.remove('active'));
  if(btn) btn.classList.add('active');
  renderReadinessTable();
}

function renderReadiness(){
  if(!RD_DATA) return;
  const s = RD_DATA.summary || {};
  const tc = RD_DATA.toolchain || {};
  const pol = RD_DATA.approval_policy || {};
  const ext = RD_DATA.external_requirements || {};
  document.getElementById('rd-profile').value = RD_DATA.config_profile || 'standard_web_api';
  document.getElementById('rd-pol-routine').checked = !!pol.routine_non_destructive;
  document.getElementById('rd-pol-intrusive').checked = !!pol.intrusive_verification;
  document.getElementById('rd-pol-state').checked = !!pol.state_changing_disruptive;
  document.getElementById('rd-active-ap-badge').textContent = `Profile: ${pol.active_approval_profile || 'strict_manual'}`;

  if(AP_PROFILES){
    const apSel = document.getElementById('rd-ap-select');
    const built = AP_PROFILES.built_in || {};
    const cust = AP_PROFILES.custom || {};
    const opts = ['<option value="">-- Load Approval Profile --</option>'];
    Object.keys(built).forEach(k => opts.push(`<option value="${esc(k)}" ${pol.active_approval_profile===k?'selected':''}>[Built-in] ${esc(built[k].label||k)}</option>`));
    Object.keys(cust).forEach(k => opts.push(`<option value="${esc(k)}" ${pol.active_approval_profile===k?'selected':''}>[Custom] ${esc(k)}</option>`));
    apSel.innerHTML = opts.join('');
  }
  if(AUTH_PROFILES){
    const auSel = document.getElementById('rd-auth-select');
    const saved = AUTH_PROFILES.profiles || {};
    auSel.innerHTML = '<option value="">-- Saved Auth Profiles (' + Object.keys(saved).length + ') --</option>' +
      Object.keys(saved).map(k => `<option value="${esc(k)}">${esc(k)} (${saved[k].identities_count||0} accts)</option>`).join('');
  }

  const sc = RD_DATA.state_counts || {};
  const blkDirect = (sc['BLOCKED'] || 0) + (s.tool_missing || 0);
  document.getElementById('rd-summary-strip').innerHTML =
    `<b style="color:#00d4ff">SELECTED: ${LAST_SELECTED_COUNT}/${s.total||180}</b> &nbsp;|&nbsp; ` +
    `<span style="color:#3fb950">PREREQ READY: ${s.ready||0}</span> &nbsp;|&nbsp; ` +
    `<span style="color:#38bdf8">EXECUTED (EVIDENCE): ${s.executed||0}</span> &nbsp;|&nbsp; ` +
    `<span style="color:#fbbf24">APPROVAL: ${s.approval_required||0}</span> &nbsp;|&nbsp; ` +
    `<span style="color:#c084fc">CONFIG: ${s.config_required||0}</span> &nbsp;|&nbsp; ` +
    `<span style="color:#c084fc">SCOPE: ${s.scope_required||0}</span> &nbsp;|&nbsp; ` +
    `<span style="color:#f85149">BLOCKED: ${blkDirect}</span> &nbsp;|&nbsp; ` +
    `<span style="color:#f85149">NOT IMPLEMENTED: ${s.not_implemented||0}</span> &nbsp;|&nbsp; ` +
    `<span style="color:#f85149">FAILED: ${s.failed||0}</span>`;

  const nlEl = document.getElementById('rd-native-live-strip');
  if(nlEl){
    const lv = LIVE_NATIVE_STATE || {};
    if(lv.active_session){
      const c14 = lv.counters_14 || {};
      const ov = lv.overall_assessment_status || lv.native_run_status || 'idle';
      nlEl.innerHTML =
        `<b>NATIVE ENGINE (strix.real):</b> Project <code>${esc(lv.project_id||'N/A')}</code> (${esc(lv.domain||'—')}) &nbsp;|&nbsp; ` +
        `Run: <code>${esc(lv.current_run_id||'N/A')}</code> [<b>${esc(ov)}</b>] &nbsp;|&nbsp; ` +
        `Agents: <b>${(lv.native_agents||[]).length}</b> &nbsp;|&nbsp; ` +
        `Findings: <b>${lv.findings_confirmed||0}</b> &nbsp;|&nbsp; ` +
        `<span style="color:#34d399">EXEC:${c14.executed||0}/${c14.selected||0}</span> · ` +
        `<span style="color:#38bdf8">RUN:${c14.running||0}</span> · ` +
        `<span style="color:#a78bfa">DISP:${c14.dispatched||0}</span> · ` +
        `<span style="color:#94a3b8">Q:${c14.queued||0}</span> · ` +
        `<span style="color:#f87171">CONF:${c14.confirmed||0}</span> · ` +
        `<span style="color:#22d3ee">NC:${c14.not_confirmed||0}</span> · ` +
        `<span style="color:#fbbf24">BLK:${c14.blocked||0}</span> · ` +
        `<span style="color:#f85149">FAIL:${c14.failed||0}</span> · ` +
        `<span style="color:#64748b">SKIP:${c14.skipped||0}</span>`;
    } else {
      nlEl.innerHTML = `<b>NATIVE ENGINE (strix.real):</b> Idle — No active project state loaded yet. Run <code>strix -t &lt;authorized-target&gt;</code> to start a fresh isolated run.`;
    }
  }

  document.getElementById('rd-meta').textContent =
    `Audited: ${RD_DATA.audited_at || ''} · Toolchain: ${tc.verified_tools||0}/${tc.total_tools||0} tools, ${tc.verified_adapters||0}/${tc.total_adapters||0} Docker adapters · ${RD_DATA.coverage_disclaimer || 'Readiness != vulnerability coverage.'}`;

  document.getElementById('rd-kpis').innerHTML = [
    [s.implemented||0, 'Implemented ('+(s.total||180)+' total)'],
    [s.ready||0, 'Ready (Prereqs Met)'],
    [s.executed||0, 'Executed (Evidence)'],
    [s.candidate_findings||0, 'Candidate Findings'],
    [s.confirmed_findings||0, 'Confirmed Findings'],
    [s.not_confirmed||0, 'Not Confirmed'],
    [s.inconclusive||0, 'Inconclusive'],
    [s.blocked||0, 'Blocked'],
    [s.failed||0, 'Failed'],
  ].map(([v,l])=>`<div class="kpi"><div class="v">${esc(v)}</div><div class="l">${esc(l)}</div></div>`).join('');

  const catSel = document.getElementById('rd-f-cat');
  if(catSel && catSel.options.length <= 1){
    (RD_DATA.categories || []).forEach(c => {
      const o = document.createElement('option');
      o.value = c.category; o.textContent = c.category;
      catSel.appendChild(o);
    });
  }

  const ap = ext.auth_profile || {};
  const authStBadge = document.getElementById('rd-auth-status-badge');
  if(authStBadge){
    authStBadge.className = 'badge ' + (ap.ready ? 'ok' : (ap.horizontal_ready || ap.vertical_ready ? 'warn' : 'err'));
    authStBadge.textContent = ap.ready ? `Ready (${ap.identities_count||0} accts)` : (ap.horizontal_ready ? 'Horizontal Only' : (ap.vertical_ready ? 'Vertical Only' : 'Unconfigured'));
  }
  const authBadge = ap.ready
    ? `<span class="chk-ok">&#10003; Auth Profile Ready (${ap.identities_count||0} accts: ${(ap.roles||[]).join(', ')})</span>`
    : `<span class="chk-no">&#9888; Auth: ${esc((ap.missing_details && ap.missing_details[0]) || ap.reason || 'Not supplied')}</span>`;
  const dirBadge = ext.local_source_dir && ext.local_source_dir.ready
    ? '<span class="chk-ok">&#10003; Local Source Dir Ready</span>'
    : '<span class="chk-no">&#9888; Local Source Dir Not Supplied (strix -t /path/to/repo)</span>';
  document.getElementById('rd-ext-bar').innerHTML = `${authBadge}<br>${dirBadge}`;

  document.getElementById('rd-cats').innerHTML = (RD_DATA.categories || []).map(c => `
    <div class="rcat">
      <div style="display:flex;justify-content:space-between;font-weight:700;font-size:12px">
        <span>${esc(c.category)}</span>
        <span style="color:#38bdf8">${esc(c.ready)}/${esc(c.total)} Prereqs Met</span>
      </div>
      <div class="rbar"><div class="rbar-fill" style="width:${Math.min(100, c.total ? Math.round(100*c.ready/c.total) : 0)}%"></div></div>
      <div class="sub">Prereq Ready ${c.ready}/${c.total} · Appr ${c.approval_required} · Cfg ${c.config_required} · Blk ${c.blocked||0} · Fail ${c.failed||0}</div>
    </div>`).join('');

  renderReadinessTable();
}

async function toggleSingleMethodologyApprovalUI(mid, grant, tier, riskText){
  if(grant && tier === 'state_changing_disruptive'){
    const ok = confirm(`TIER 3 STATE-CHANGING APPROVAL (${mid}):\\n\\nRisk: ${riskText || 'Modifies target state'}\\n\\nOnly approve on explicitly authorized isolated/staging targets. Approve '${mid}' as Authorized Local Operator?`);
    if(!ok) return;
  }
  const r = await fetch('/api/readiness/approval-policy', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({methodology_id: mid, approved: !!grant})
  });
  const d = await r.json();
  if(d.approval_profiles) AP_PROFILES = d.approval_profiles;
  if(d.readiness){ RD_DATA = d.readiness; renderReadiness(); }
  const smodal = document.getElementById('settings-modal');
  if(smodal && smodal.classList.contains('open')) await openSettingsModal(true);
}

function renderReadinessTable(){
  if(!RD_DATA) return;
  const q = (document.getElementById('rd-q').value || '').toLowerCase();
  const fCat = (document.getElementById('rd-f-cat') && document.getElementById('rd-f-cat').value) || '';
  const fExec = (document.getElementById('rd-f-exec') && document.getElementById('rd-f-exec').value) || '';
  const fType = (document.getElementById('rd-f-type') && document.getElementById('rd-f-type').value) || '';
  const fVal = (document.getElementById('rd-f-val') && document.getElementById('rd-f-val').value) || '';
  const rows = (RD_DATA.methodologies || []).filter(m => {
    if(RD_FILTER !== 'all' && m.readiness_status !== RD_FILTER) return false;
    if(fCat && m.category !== fCat) return false;
    if(fExec && m.execution_state !== fExec) return false;
    if(fType && m.test_classification !== fType) return false;
    if(fVal && m.validation_status !== fVal) return false;
    if(q){
      const hay = [m.methodology_id, m.name, m.category, m.handler, m.test_classification, m.execution_authority, m.execution_state, m.validation_status, (m.agents||[]).join(' '), (m.required_tools||[]).join(' '), m.readiness_status, m.blocker_reason||''].join(' ').toLowerCase();
      if(!hay.includes(q)) return false;
    }
    return true;
  });
  document.getElementById('rd-tbody').innerHTML = rows.map(m => {
    const detail = m.blocker_reason ? `<div class="sub" style="color:${m.readiness_status==='APPROVAL REQUIRED'?'#fbbf24':'#c084fc'}">${esc(m.blocker_reason)}</div>` :
                   (m.test_result && m.test_result.error) ? `<div class="sub" style="color:#f85149">${esc(m.test_result.error)}</div>` : '';
    const prereqHtml = (m.prerequisites && !m.prerequisites.ready && m.prerequisites.how_to_supply)
      ? `<div class="sub" style="color:#7dd3fc">How to supply: ${esc(m.prerequisites.how_to_supply)}</div>` : '';
    const restrHtml = m.restricted_requirements
      ? `<div class="sub" style="color:#f59e0b">Restricted: ${esc(m.restricted_requirements.isolated_env_requirement)} · Data: ${esc(m.restricted_requirements.required_test_data)}</div>` : '';
    const nativeRole = (m.native_execution_spec && m.native_execution_spec.native_agent_role)
      ? `<div class="sub">${esc(m.native_execution_spec.native_agent_role)}</div>` : '';
    const authTag = m.execution_authority === 'native_strix' ? '<span class="badge pill-a">native strix.real</span>' : `<span class="badge pill-p">${esc(m.execution_authority||'defensive_handler')}</span>`;
    const evStr = m.evidence_ref ? `<code>${esc(m.evidence_ref)}</code>` : '<span class="sub">—</span>';
    const tsStr = m.executed_at ? `<div class="sub">${esc(String(m.executed_at).slice(0,19))}</div>` : '';
    const fStr = `Cand: <b>${m.candidate_count||0}</b> · Conf: <b style="color:${(m.confirmed_count||0)>0?'#f85149':'#3fb950'}">${m.confirmed_count||0}</b>`;
    const apprBtn = m.approval_required
      ? (m.readiness_status === 'APPROVAL REQUIRED'
          ? `<div style="margin-top:4px"><button style="padding:2px 7px;font-size:11px;border-color:#f59e0b;color:#fcd34d" onclick="toggleSingleMethodologyApprovalUI('${esc(m.methodology_id)}',true,'${esc(m.approval_tier||'')}','${esc((m.risk_explanation||'').replace(/'/g,''))}')">Approve (Local Op)</button></div>`
          : `<div style="margin-top:4px"><button style="padding:2px 7px;font-size:11px;border-color:#475569;color:#94a3b8" onclick="toggleSingleMethodologyApprovalUI('${esc(m.methodology_id)}',false,'${esc(m.approval_tier||'')}','')">Revoke</button></div>`)
      : '';
    const apprExplain = m.approval_required
      ? `<div class="sub" style="color:#fcd34d"><b>${esc(m.approval_tier_number||'')} (${esc(m.approval_tier_label||'')})</b> · Approver: ${esc(m.approver_role||'Authorized Local Operator')} — ${esc(m.approval_reason_detail||'')} <i>${esc(m.risk_explanation||'')}</i></div>`
      : '';
    return `<tr>
      <td><b>${esc(m.name)}</b><div class="sub"><code>${esc(m.methodology_id)}</code> · ${esc((m.agents||[]).join(', '))}</div>${detail}${apprExplain}${prereqHtml}${restrHtml}</td>
      <td>${esc(m.category)}</td>
      <td><div><code>${esc(m.test_classification||'')}</code></div><div style="margin-top:3px">${authTag}</div>${nativeRole}</td>
      <td><div><code>${esc(m.handler)}</code></div><div class="sub">${esc((m.required_tools||[]).join(', ')||'internal')}</div></td>
      <td><span class="${rdStatusClass(m.execution_state)}">${esc(m.execution_state||'READY')}</span>${tsStr}</td>
      <td><span class="badge pill-c">${esc(m.validation_status||'IMPLEMENTED')}</span></td>
      <td><div style="font-size:11.5px">${fStr}</div><div>${evStr}</div></td>
      <td><span class="${rdStatusClass(m.readiness_status)}">${esc(m.readiness_status)}</span>${apprBtn}</td>
    </tr>`;
  }).join('') || '<tr><td colspan="8" class="sub">No methodologies match the current filter.</td></tr>';
}

let SUB_DATA = null;
let FND_DATA = null;
let ACTIVE_PROJECT_ID = '';

function scopeBadgeClass(sc){
  const s = String(sc || '').toLowerCase();
  if(s === 'in_scope') return 'r-badge st-READY';
  if(s === 'out_of_scope') return 'r-badge st-BLOCKED';
  return 'r-badge st-APPROVAL_REQUIRED';
}

function valStateBadgeClass(vs){
  const s = String(vs || '').toLowerCase().replace(/_/g, ' ').trim();
  if(s === 'confirmed') return 'r-badge st-READY';
  if(s === 'likely') return 'r-badge st-IMPLEMENTED';
  if(s === 'unverified' || s === 'awaiting verification') return 'r-badge st-APPROVAL_REQUIRED';
  if(s === 'inconclusive') return 'r-badge st-CONFIGURATION_REQUIRED';
  return 'r-badge st-BLOCKED';
}

async function onProjectSwitchUI(){
  const sel = document.getElementById('sub-project');
  ACTIVE_PROJECT_ID = sel ? sel.value : '';
  await loadSubdomainsAndFindings();
}

async function loadSubdomainsAndFindings(){
  const qp = ACTIVE_PROJECT_ID ? ('?project_id=' + encodeURIComponent(ACTIVE_PROJECT_ID)) : '';
  const [rs, rf] = await Promise.all([fetch('/api/subdomains' + qp), fetch('/api/findings' + qp)]);
  SUB_DATA = await rs.json();
  FND_DATA = await rf.json();
  if(!ACTIVE_PROJECT_ID && SUB_DATA.project_id) ACTIVE_PROJECT_ID = SUB_DATA.project_id;
  const projSel = document.getElementById('sub-project');
  if(projSel && Array.isArray(SUB_DATA.projects)){
    projSel.innerHTML = SUB_DATA.projects.map(p =>
      `<option value="${esc(p.project_id)}" ${p.project_id===ACTIVE_PROJECT_ID?'selected':''}>${esc(p.primary_domain || p.project_id)} (${esc(p.project_id)})</option>`
    ).join('') || '<option value="">No active projects</option>';
  }
  renderSubdomainSummary();
  renderSubdomainTable();
  renderFindingsMetaAndFacets();
  renderFindingsTable();
}

function syncSubdomainScopeInputs(sp){
  const pol = sp || {};
  const allowAll = !!pol.allow_all_subdomains;
  const incStr = (pol.included_subdomains || []).join(', ');
  const excStr = (pol.excluded_subdomains || []).join(', ');
  const pChk = document.getElementById('sub-allow-all');
  const pInc = document.getElementById('sub-inc-list');
  const pExc = document.getElementById('sub-exc-list');
  const mChk = document.getElementById('set-sub-allow-all');
  const mInc = document.getElementById('set-sub-inc');
  const mExc = document.getElementById('set-sub-exc');
  if(pChk) pChk.checked = allowAll;
  if(pInc) pInc.value = incStr;
  if(pExc) pExc.value = excStr;
  if(mChk) mChk.checked = allowAll;
  if(mInc) mInc.value = incStr;
  if(mExc) mExc.value = excStr;
  const badge = document.getElementById('sub-pol-badge');
  if(badge){
    badge.className = 'badge ' + (allowAll ? 'ok' : 'pill-p');
    badge.textContent = allowAll ? 'Mode: ALLOW ALL (*.target) + Exclusions' : 'Mode: Strict Explicit Scope';
  }
}

async function saveSubdomainScopeUI(origin){
  const fromModal = (origin === 'modal');
  const chk = document.getElementById(fromModal ? 'set-sub-allow-all' : 'sub-allow-all');
  const incEl = document.getElementById(fromModal ? 'set-sub-inc' : 'sub-inc-list');
  const excEl = document.getElementById(fromModal ? 'set-sub-exc' : 'sub-exc-list');
  const allowAll = !!(chk && chk.checked);
  const r = await fetch('/api/subdomain-scope', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({
      allow_all_subdomains: allowAll,
      included_subdomains: incEl ? incEl.value : '',
      excluded_subdomains: excEl ? excEl.value : '',
      project_id: ACTIVE_PROJECT_ID || '',
    }),
  });
  const d = await r.json();
  syncSubdomainScopeInputs(d.subdomain_scope_policy || {});
  const msg = `Saved! Mode=${allowAll ? 'ALLOW ALL (*.target)' : 'STRICT'} · In-Scope=${(d.applied && d.applied.summary) ? d.applied.summary.in_scope : 0}`;
  const msgEl = document.getElementById('sub-pol-msg');
  if(msgEl) msgEl.textContent = msg;
  const smsg = document.getElementById('set-status-msg');
  if(fromModal && smsg){ smsg.style.display = 'block'; smsg.textContent = msg; }
  await loadSubdomainsAndFindings();
}

async function toggleSubdomainHostScopeUI(host, action){
  const payload = {project_id: ACTIVE_PROJECT_ID || ''};
  if(action === 'include') payload.include_host = host;
  else payload.exclude_host = host;
  const r = await fetch('/api/subdomain-scope', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(payload),
  });
  const d = await r.json();
  syncSubdomainScopeInputs(d.subdomain_scope_policy || {});
  const msgEl = document.getElementById('sub-pol-msg');
  if(msgEl) msgEl.textContent = `${action === 'include' ? 'Included' : 'Excluded'} ${host} — saved & reflected immediately.`;
  await loadSubdomainsAndFindings();
}

function renderSubdomainSummary(){
  if(!SUB_DATA) return;
  syncSubdomainScopeInputs(SUB_DATA.subdomain_scope_policy || {});
  const s = SUB_DATA.summary || {};
  document.getElementById('sub-meta').textContent =
    `Project: ${SUB_DATA.project_id || 'None'} · Root Domain: ${SUB_DATA.root_domain || 'N/A'} · Only IN_SCOPE subdomains are probed/assessed; OUT_OF_SCOPE & SCOPE_UNCERTAIN remain inventory-only.`;
  document.getElementById('sub-kpis').innerHTML = [
    [s.total||0, 'Discovered Subdomains'],
    [s.in_scope||0, 'In Scope (Authorized)'],
    [s.live_in_scope||0, 'Live In-Scope'],
    [s.out_of_scope||0, 'Out of Scope (Excluded)'],
    [s.scope_uncertain||0, 'Scope Uncertain (Inventory)'],
    [s.assessed_active||0, 'Assessed Active'],
    [(s.new_this_run||0) + ' / ' + (s.changed_this_run||0), 'New / Changed'],
  ].map(([v,l])=>`<div class="kpi"><div class="v">${esc(v)}</div><div class="l">${esc(l)}</div></div>`).join('');
}

function filterFindingsBySubdomain(host){
  const el = document.getElementById('fnd-f-sub');
  if(el){
    let found = false;
    for(const opt of el.options){ if(opt.value === host) found = true; }
    if(!found && host){
      const o = document.createElement('option');
      o.value = host; o.textContent = host;
      el.appendChild(o);
    }
    el.value = host;
    renderFindingsTable();
    const fp = document.getElementById('findings-panel');
    if(fp) fp.scrollIntoView({behavior:'smooth'});
  }
}

function renderSubdomainTable(){
  if(!SUB_DATA) return;
  const sc = (document.getElementById('sub-f-scope') && document.getElementById('sub-f-scope').value) || '';
  const lv = (document.getElementById('sub-f-live') && document.getElementById('sub-f-live').value) || '';
  const q = (document.getElementById('sub-q') && document.getElementById('sub-q').value || '').toLowerCase();
  const rows = (SUB_DATA.subdomains || []).filter(a => {
    if(sc && String(a.scope_status||'').toLowerCase() !== sc) return false;
    if(lv && String(a.live_status||'').toLowerCase() !== lv) return false;
    if(q){
      const hay = [a.hostname, a.scope_status, a.scope_reason, a.live_status, a.assessment_status, (a.technologies||[]).join(' '), (a.ip_addresses||[]).join(' '), (a.methodologies_executed||[]).join(' ')].join(' ').toLowerCase();
      if(!hay.includes(q)) return false;
    }
    return true;
  });
  document.getElementById('sub-tbody').innerHTML = rows.map(a => {
    const fs = a.findings_summary || {};
    const unvTot = (fs.unverified||0) + (fs.not_confirmed||0) + (fs.inconclusive||0);
    const techs = (a.technologies||[]).slice(0,5).join(', ') || a.web_server || '—';
    const surf = `EPs:${(a.endpoints||[]).length} · APIs:${(a.api_routes||[]).length} · JS:${(a.js_files||[]).length}` + ((a.misconfigurations||[]).length ? ` · MisCfg:${a.misconfigurations.length}` : '');
    const mRun = (a.methodologies_executed||[]).slice(0,5).join(', ') || ((a.recommended_methodologies||[]).length ? `Rec: ${(a.recommended_methodologies||[]).slice(0,3).join(', ')}` : '—');
    const ips = (a.ip_addresses||[]).slice(0,3).join(', ') || '—';
    const scLow = String(a.scope_status||'scope_uncertain').toLowerCase();
    const actBtn = scLow === 'in_scope'
      ? `<button style="padding:2px 7px;font-size:11px;border-color:#f85149;color:#fca5a5" onclick="toggleSubdomainHostScopeUI('${esc(a.hostname)}','exclude')">Exclude</button>`
      : `<button style="padding:2px 7px;font-size:11px;border-color:#3fb950;color:#86efac" onclick="toggleSubdomainHostScopeUI('${esc(a.hostname)}','include')">Include</button>`;
    return `<tr>
      <td><a href="javascript:void(0)" onclick="filterFindingsBySubdomain('${esc(a.hostname)}')" style="color:#38bdf8;font-weight:700"><code>${esc(a.hostname)}</code></a><div class="sub">${esc((a.sources||[]).join(', '))}</div></td>
      <td><span class="${scopeBadgeClass(a.scope_status)}">${esc(String(a.scope_status||'scope_uncertain').toUpperCase())}</span><div class="sub">${esc((a.scope_reason||'').slice(0,48))}</div></td>
      <td class="sub"><code>${esc(ips)}</code></td>
      <td><span class="badge ${a.live_status==='live'?'ok':'warn'}">${esc(a.live_status||'unknown')}</span></td>
      <td><div>${esc(techs)}</div><div class="sub">${esc(surf)}</div></td>
      <td class="sub">${esc(mRun)}</td>
      <td><span class="badge pill-c">${esc(a.assessment_status||'not_assessed')}</span></td>
      <td><b style="color:${(fs.confirmed||0)>0?'#f85149':'#3fb950'}">${fs.confirmed||0}</b> / <b style="color:#38bdf8">${fs.likely||0}</b> / <span class="sub">${unvTot}</span></td>
      <td><span class="badge ${a.change_status==='changed'?'warn':(a.change_status==='new'?'ok':'pill-p')}">${esc(a.change_status||'new')}</span></td>
      <td class="sub">${esc(String(a.last_assessed_at||a.last_seen_at||'—').slice(0,19))}</td>
      <td style="white-space:nowrap">${actBtn}</td>
    </tr>`;
  }).join('') || '<tr><td colspan="11" class="sub">No subdomains recorded for this project yet.</td></tr>';
}

function renderFindingsMetaAndFacets(){
  if(!FND_DATA) return;
  const s = FND_DATA.summary || {};
  const fac = FND_DATA.facets || {};
  document.getElementById('fnd-meta').textContent =
    `Project: ${FND_DATA.project_id || 'None'} · Root: ${FND_DATA.root_domain || 'N/A'} · Every candidate preserves discovery evidence & full 11-field linkage.`;
  document.getElementById('fnd-kpis').innerHTML = [
    [s.total||0, 'Total Findings'],
    [s.confirmed||0, 'Confirmed'],
    [s.likely||0, 'Likely'],
    [s.unverified||0, 'Unverified'],
    [s.not_confirmed||0, 'Not Confirmed'],
    [s.inconclusive||0, 'Inconclusive'],
    [s.false_positive||0, 'False Positives'],
  ].map(([v,l])=>`<div class="kpi"><div class="v">${esc(v)}</div><div class="l">${esc(l)}</div></div>`).join('');

  const fillSel = (id, label, items) => {
    const el = document.getElementById(id);
    if(!el) return;
    const prev = el.value;
    el.innerHTML = `<option value="">${label}</option>` + (items||[]).map(v => `<option value="${esc(v)}">${esc(v)}</option>`).join('');
    if(prev) el.value = prev;
  };
  fillSel('fnd-f-root', 'All Root Domains', fac.root_domains);
  fillSel('fnd-f-sub', 'All Subdomains', fac.subdomains);
  fillSel('fnd-f-meth', 'All Methodologies', fac.methodologies);
}

function clearFindingFilters(){
  ['fnd-f-root','fnd-f-sub','fnd-f-sev','fnd-f-val','fnd-f-meth','fnd-q'].forEach(id => {
    const el = document.getElementById(id);
    if(el) el.value = '';
  });
  renderFindingsTable();
}

function renderFindingsTable(){
  if(!FND_DATA) return;
  const fRoot = (document.getElementById('fnd-f-root') && document.getElementById('fnd-f-root').value) || '';
  const fSub = (document.getElementById('fnd-f-sub') && document.getElementById('fnd-f-sub').value) || '';
  const fSev = (document.getElementById('fnd-f-sev') && document.getElementById('fnd-f-sev').value) || '';
  const fVal = (document.getElementById('fnd-f-val') && document.getElementById('fnd-f-val').value) || '';
  const fMeth = (document.getElementById('fnd-f-meth') && document.getElementById('fnd-f-meth').value) || '';
  const q = (document.getElementById('fnd-q') && document.getElementById('fnd-q').value || '').toLowerCase();

  const fValNorm = fVal.toLowerCase().replace(/_/g, ' ').trim();
  const baseRows = (FND_DATA.findings || []).slice();
  if(fValNorm === 'false positive' || fValNorm === ''){
    const seenIds = new Set(baseRows.map(x => String(x.id || '')));
    (FND_DATA.false_positives || []).forEach(fp => {
      const fpId = String(fp.id || '');
      if(!fpId || !seenIds.has(fpId)){
        seenIds.add(fpId);
        baseRows.push(Object.assign({validation_status: 'False Positive'}, fp));
      }
    });
  }
  const rows = baseRows.filter(f => {
    if(fRoot && String(f.root_domain||'') !== fRoot) return false;
    if(fSub && String(f.subdomain||'') !== fSub) return false;
    if(fSev && String(f.severity||'').toLowerCase() !== fSev.toLowerCase()) return false;
    if(fValNorm && String(f.validation_status||f.classification||'').toLowerCase().replace(/_/g, ' ').trim() !== fValNorm) return false;
    if(fMeth && f.methodology_id !== fMeth && f.discovery_methodology !== fMeth && f.verification_methodology !== fMeth) return false;
    if(q){
      const hay = [f.id, f.title, f.root_domain, f.subdomain, f.endpoint, f.parameter, f.cwe, f.cve, f.vulnerability_category, f.validation_status, f.discovery_methodology, f.verification_methodology].join(' ').toLowerCase();
      if(!hay.includes(q)) return false;
    }
    return true;
  });

  document.getElementById('fnd-tbody').innerHTML = rows.map(f => {
    const sevCls = (f.severity==='critical'||f.severity==='high')?'err':(f.severity==='medium'?'warn':'ok');
    const cweCve = [f.cwe, f.cve].filter(Boolean).join(' / ') || '—';
    const agTxt = (f.agent_execution_record && typeof f.agent_execution_record === 'object') ? (f.agent_execution_record.agent || 'native_strix') : (f.agent_execution_record || 'native_strix');
    const tlTxt = (f.tool_execution_record && typeof f.tool_execution_record === 'object') ? (f.tool_execution_record.tool_used || f.tool_used || '') : (f.tool_execution_record || f.tool_used || '');
    const evs = (f.evidence_refs||[]).slice(0,3).join(', ') || f.evidence_id || '—';
    const sha = f.evidence_sha256 ? ` · sha256:${String(f.evidence_sha256).slice(0,12)}` : '';
    const rep = (f.remediation || f.remediation_steps || '').slice(0,95);
    return `<tr>
      <td><b>${esc(f.title||'Untitled')}</b><div class="sub"><code>${esc(f.id)}</code> · ${esc(f.fp_reason||'')} <button style="padding:2px 6px;font-size:11px;margin-left:4px" onclick="openFindingHistory('${esc(f.id)}')">Investigation History</button></div>${rep?`<div class="sub" style="color:#7dd3fc">Fix: ${esc(rep)}</div>`:''}</td>
      <td><code>${esc(f.subdomain||'')}</code><div class="sub">Root: ${esc(f.root_domain||'')}</div></td>
      <td><code>${esc((f.method||'GET')+' '+(f.endpoint||'/'))}</code>${f.parameter?`<div class="sub">Param: <code>${esc(f.parameter)}</code></div>`:''}</td>
      <td><div>${esc(f.vulnerability_category||'')}</div><div class="sub"><code>${esc(cweCve)}</code></div></td>
      <td><span class="badge ${sevCls}">${esc(String(f.severity||'info').toUpperCase())}</span><div class="sub">Conf: ${esc(f.confidence||'Low')}</div></td>
      <td><span class="${valStateBadgeClass(f.validation_status||f.classification)}">${esc(f.validation_status||f.classification||'Unverified')}</span><div class="sub">${esc((f.reproducibility&&f.reproducibility.status)||'')}</div></td>
      <td class="sub"><code>${esc(f.discovery_methodology||f.methodology_id||'unmapped')}</code> &rarr; <code>${esc(f.verification_methodology||f.methodology_id||'unmapped')}</code></td>
      <td class="sub"><div>${esc(agTxt)} · ${esc(tlTxt)}</div><div><code>${esc(evs)}</code>${esc(sha)}</div></td>
    </tr>`;
  }).join('') || '<tr><td colspan="8" class="sub">No findings match the current filters.</td></tr>';
}

async function loadDeepInvestigation(){
  try{
    const r = await fetch('/api/investigation');
    const d = await r.json();
    const m = d.metrics || {};
    const c = d.config || {};
    if(document.getElementById('di-max-depth')) document.getElementById('di-max-depth').value = c.max_depth || 3;
    if(document.getElementById('di-max-fup')) document.getElementById('di-max-fup').value = c.max_followups_per_finding || 6;
    if(document.getElementById('di-max-req')) document.getElementById('di-max-req').value = c.max_total_requests || 120;
    if(document.getElementById('di-time-b')) document.getElementById('di-time-b').value = c.time_budget_sec || 300;
    const kpiEl = document.getElementById('di-kpis');
    if(kpiEl){
      kpiEl.innerHTML = [
        [m.initial_discoveries||0, 'Initial Discoveries'],
        [m.findings_under_investigation||0, 'Under Investigation'],
        [m.followups_queued||0, 'Follow-Ups Queued'],
        [m.followups_completed||0, 'Follow-Ups Completed'],
        [m.newly_discovered_findings||0, 'Newly Discovered'],
        [m.confirmed_findings||0, 'Confirmed Findings'],
        [m.false_positives||0, 'False Positives'],
        [`${m.investigation_depth_reached||0}/${m.max_depth_configured||3}`, 'Depth Reached / Max'],
        [m.vulnerability_chains_count||0, 'Correlated Chains'],
        [m.remaining_followup_tasks||0, 'Remaining Follow-Ups'],
      ].map(([v,l])=>`<div class="kpi"><div class="v">${esc(v)}</div><div class="l">${esc(l)}</div></div>`).join('');
    }
    const ct = document.getElementById('di-chains-tbody');
    if(ct){
      const chs = d.vulnerability_chains || [];
      ct.innerHTML = chs.map(ch=>`<tr>
        <td><code>${esc(ch.chain_id)}</code></td>
        <td><a href="#" style="color:#58a6ff" onclick="event.preventDefault();openFindingHistory('${esc(ch.root_finding_id)}')"><code>${esc(ch.root_finding_id)}</code></a> &rarr; <a href="#" style="color:#58a6ff" onclick="event.preventDefault();openFindingHistory('${esc(ch.related_finding_id)}')"><code>${esc(ch.related_finding_id)}</code></a><div class="sub">${esc(ch.rationale||'')}</div></td>
        <td>D${esc(ch.depth||1)}</td>
        <td><span class="badge warn">${esc(ch.validation_status||'')}</span></td>
      </tr>`).join('') || '<tr><td colspan="4" class="sub">No correlated vulnerability chains recorded yet.</td></tr>';
    }
    const gt = document.getElementById('di-gaps-tbody');
    if(gt){
      const items = [
        ...(d.native_followup_queue||[]).map(n=>({id:n.followup_id+' ('+n.methodology_id+')', ep:n.endpoint||'/', reason:'Queued for native strix.real: '+(n.directive||'')})),
        ...(d.remaining_gaps||[]).map(g=>({id:g.finding_id||'Gap', ep:g.endpoint||'/', reason:(g.reason||'')+' — '+(g.recommended_action||'')})),
      ];
      gt.innerHTML = items.map(it=>`<tr><td><code>${esc(it.id)}</code></td><td><code>${esc(it.ep)}</code></td><td class="sub">${esc(it.reason)}</td></tr>`).join('') || '<tr><td colspan="3" class="sub">No remaining follow-up tasks or gaps.</td></tr>';
    }
    const st = document.getElementById('di-subs-tbody');
    if(st){
      const subs = Object.values(d.subdomain_histories || {});
      st.innerHTML = subs.map(s=>`<tr>
        <td><code>${esc(s.subdomain)}</code></td>
        <td><span class="badge ${s.scope_status==='IN_SCOPE_AUTHORIZED'?'ok':'err'}">${esc(s.scope_status)}</span></td>
        <td class="sub">${esc(s.live_status)}</td>
        <td>${(s.endpoints||[]).length}</td>
        <td>${(s.initial_findings||[]).length} / ${(s.new_findings||[]).length} / <b>${(s.confirmed_findings||[]).length}</b></td>
        <td>D${esc(s.investigation_depth_reached||0)}</td>
        <td class="sub">${esc((s.remaining_gaps||[]).join('; ')||'None')}</td>
      </tr>`).join('') || '<tr><td colspan="7" class="sub">No subdomain investigation histories recorded yet.</td></tr>';
    }
  }catch(e){}
}

async function saveDeepInvConfig(){
  const payload = {
    max_depth: parseInt(document.getElementById('di-max-depth').value || '3', 10),
    max_followups_per_finding: parseInt(document.getElementById('di-max-fup').value || '6', 10),
    max_total_requests: parseInt(document.getElementById('di-max-req').value || '120', 10),
    time_budget_sec: parseInt(document.getElementById('di-time-b').value || '300', 10),
  };
  await fetch('/api/investigation/config', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(payload)});
  loadDeepInvestigation();
}

async function openFindingHistory(findingId){
  try{
    const r = await fetch('/api/investigation/finding/' + encodeURIComponent(findingId));
    if(!r.ok){ alert('Investigation history not available for ' + findingId); return; }
    const h = await r.json();
    document.getElementById('m-title').textContent = 'Investigation History — ' + h.finding_id + ' (' + (h.classification||'') + ')';
    document.getElementById('m-meta').textContent = JSON.stringify({
      original_discovery: h.original_discovery,
      domain: h.domain,
      subdomain: h.subdomain,
      endpoint: h.endpoint,
      parameter: h.parameter,
      severity: h.severity,
      confidence: h.confidence,
      verification_performed: h.verification_performed,
      confirmed_impact: h.confirmed_impact,
      remediation: h.remediation,
    }, null, 2);
    document.getElementById('m-src').textContent = JSON.stringify({
      evidence: h.evidence,
      evidence_ids: h.evidence_ids,
      followups_performed: h.followups_performed,
      related_discoveries: h.related_discoveries,
      correlated_chains: h.correlated_chains,
      remaining_investigation_gaps: h.remaining_investigation_gaps,
    }, null, 2);
    document.getElementById('modal').classList.add('open');
  }catch(e){}
}

async function loadMasterIntelligence(){
  try{
    const r = await fetch('/api/intelligence');
    const d = await r.json();
    const s10 = d.lifecycle_states_10 || {};
    const kEl = document.getElementById('intel-kpis');
    if(kEl){
      kEl.innerHTML = [
        [s10.CONFIRMED||0, 'CONFIRMED'],
        [s10.LIKELY||0, 'LIKELY'],
        [(s10.CANDIDATE||0)+(s10.UNVERIFIED||0), 'CANDIDATE / UNVERIFIED'],
        [s10.NOT_CONFIRMED||0, 'NOT CONFIRMED / FP'],
        [s10.INCONCLUSIVE||0, 'INCONCLUSIVE'],
        [s10.DUPLICATE||0, 'DUPLICATE'],
        [s10.OUT_OF_SCOPE||0, 'OUT OF SCOPE'],
        [`${d.evidence_quality_avg||0}/100`, 'Avg Evidence Quality'],
        [d.fp_triggers_total||0, 'FP Rules Triggered'],
        [d.tool_invocations_count||0, 'Tool Invocations'],
      ].map(([v,l])=>`<div class="kpi"><div class="v">${esc(v)}</div><div class="l">${esc(l)}</div></div>`).join('');
    }
    const dt = document.getElementById('intel-dec-tbody');
    if(dt){
      const decs = d.reasoning_decisions || [];
      dt.innerHTML = decs.map(x=>`<tr><td><b>${esc(x.decision)}</b></td><td class="sub"><code>${esc(x.evidence_basis||'')}</code></td><td class="sub">${esc(x.rationale||'')}</td></tr>`).join('') || '<tr><td colspan="3" class="sub">No reasoning decisions recorded yet.</td></tr>';
    }
    const mp = document.getElementById('intel-mem-pre');
    if(mp){
      mp.textContent = JSON.stringify({
        memory_diff: d.memory_diff || {},
        knowledge_attribution: d.knowledge_attribution || {},
      }, null, 2);
    }
  }catch(e){}
}

async function loadDiscoveryIntelligence(){
  try{
    const r = await fetch('/api/discovery-intelligence');
    const d = await r.json();
    const c8 = (d.coverage_8state && d.coverage_8state.counts_8state) || {};
    const dep = d.dependency_summary || {};
    const di = d.domain_intelligence || {};
    const kEl = document.getElementById('disc-kpis');
    if(kEl){
      kEl.innerHTML = [
        [c8['Executed']||0, 'Executed (Real)'],
        [c8['Not yet executed']||0, 'Not Yet Executed'],
        [c8['Approval required']||0, 'Approval Required'],
        [c8['Missing prerequisite']||0, 'Missing Prereq'],
        [c8['Missing dependency']||0, 'Missing Dependency'],
        [c8['Not applicable']||0, 'Not Applicable'],
        [c8['Out of scope']||0, 'Out of Scope (Policy)'],
        [`${dep.verified_tools||0}/${dep.total_tools||0}`, 'Verified Tools'],
        [(d.hypotheses||[]).length, 'OOB Hypotheses'],
        [(di.technologies||[]).length, 'Tech Fingerprints'],
      ].map(([v,l])=>`<div class="kpi"><div class="v">${esc(v)}</div><div class="l">${esc(l)}</div></div>`).join('');
    }
    const ht = document.getElementById('disc-hyps-tbody');
    if(ht){
      const hs = d.hypotheses || [];
      ht.innerHTML = hs.map(h=>`<tr>
        <td><code>${esc(h.perspective_agent)}</code></td>
        <td><b>${esc(h.title)}</b><div class="sub">${esc(h.component)} · Methodologies: <code>${esc((h.recommended_methodologies||[]).slice(0,4).join(', '))}</code></div></td>
        <td class="sub"><div>${esc(h.assumption_failure_modes||'')}</div><div style="color:#fbbf24">Blind spot: ${esc(h.scanner_blind_spots||'')}</div></td>
      </tr>`).join('') || '<tr><td colspan="3" class="sub">No out-of-the-box hypotheses generated yet.</td></tr>';
    }
    const pp = document.getElementById('disc-prof-pre');
    if(pp){
      pp.textContent = JSON.stringify({
        technologies: di.technologies || [],
        cdn_waf_proxy: di.cdn_waf_proxy || [],
        functionality_detected: di.functionality_detected || [],
        program_policy_exclusions: (di.program_policy && di.program_policy.excluded_methodology_ids) || [],
        remaining_executable_sample: ((d.coverage_8state && d.coverage_8state.remaining_executable_ids) || []).slice(0, 15),
        iterative_discovery: d.iterative_discovery || {},
      }, null, 2);
    }
  }catch(e){}
}

let TI_DATA = null;

async function loadToolIntelligence(){
  try{
    const qp = ACTIVE_PROJECT_ID ? ('?project_id=' + encodeURIComponent(ACTIVE_PROJECT_ID)) : '';
    const r = await fetch('/api/tool-intelligence' + qp);
    TI_DATA = await r.json();
    renderToolIntelligence();
  }catch(e){}
}

async function refreshKaliToolDiscovery(){
  const mEl = document.getElementById('ti-meta');
  if(mEl) mEl.textContent = 'Re-scanning installed Kali Linux binaries, versions, packages & capabilities...';
  const qp = ACTIVE_PROJECT_ID ? ('?project_id=' + encodeURIComponent(ACTIVE_PROJECT_ID)) : '';
  const r = await fetch('/api/tool-intelligence/discover' + qp, {method:'POST'});
  TI_DATA = await r.json();
  renderToolIntelligence();
}

async function runDynamicToolSelectUI(){
  const task = (document.getElementById('ti-sel-task') && document.getElementById('ti-sel-task').value) || '';
  const techs = ((document.getElementById('ti-sel-tech') && document.getElementById('ti-sel-tech').value) || '').split(',').map(s=>s.trim()).filter(Boolean);
  const r = await fetch('/api/tool-intelligence/select', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({task, technologies: techs})
  });
  const d = await r.json();
  const el = document.getElementById('ti-sel-out');
  if(el) el.textContent = JSON.stringify({
    reasoning: d.reasoning_summary,
    complementary_chain: d.complementary_chain,
    proposed_methodologies: d.proposed_methodologies,
    selected_tools: (d.selected_tools||[]).map(t=>({name:t.name, version:t.version, why:t.why_selected})),
    skipped_sample: (d.skipped_tools||[]).slice(0,5),
  }, null, 2);
}

function renderToolIntelligence(){
  if(!TI_DATA) return;
  const m = TI_DATA.metrics || {};
  const s = TI_DATA.summary || {};
  const metaEl = document.getElementById('ti-meta');
  if(metaEl) metaEl.textContent = `Discovered: ${TI_DATA.discovered_at||''} · ${s.functional||0}/${s.total_cataloged||0} Functional Kali Tools across ${s.categories_covered||0} categories · Project: ${TI_DATA.project_id||'None'}`;
  const kEl = document.getElementById('ti-kpis');
  if(kEl){
    kEl.innerHTML = [
      [m.installed_tools||0, 'Installed Kali Tools'],
      [m.functional_tools||0, 'Functional Tools'],
      [m.integrated_tools||0, 'STRIX Integrated'],
      [m.selected_tools_count||0, 'Selected Tools'],
      [m.running_executions||0, 'Running Now'],
      [m.completed_executions||0, 'Completed Runs'],
      [m.failed_executions||0, 'Failed / Empty'],
      [m.findings_discovered||0, 'Tool Findings'],
      [m.investigation_tasks||0, 'Investigation Tasks'],
      [m.followup_tools_count||0, 'Follow-Up Tools'],
      [m.remaining_opportunities||0, 'Remaining Opps'],
    ].map(([v,l])=>`<div class="kpi"><div class="v">${esc(v)}</div><div class="l">${esc(l)}</div></div>`).join('');
  }
  const catSel = document.getElementById('ti-f-cat');
  if(catSel && catSel.options.length <= 1){
    (TI_DATA.categories || []).forEach(c => {
      const o = document.createElement('option');
      o.value = c; o.textContent = c;
      catSel.appendChild(o);
    });
  }
  renderToolIntelTable();

  const exBody = document.getElementById('ti-execs-tbody');
  if(exBody){
    exBody.innerHTML = (TI_DATA.executions || []).slice(0,50).map(e => {
      const stCls = e.execution_status==='success' ? 'ok' : (String(e.execution_status||'').startsWith('blocked_') ? 'warn' : 'err');
      return `<tr>
        <td><b>${esc(e.tool_name)}</b><div class="sub">${esc(e.agent||'native_strix')} · d=${e.depth||0}</div></td>
        <td class="sub"><code>${esc((e.target||'').slice(0,48))}</code><div>${esc(e.methodology_id||'—')}</div></td>
        <td><span class="badge ${stCls}">${esc(e.execution_status)}</span><div class="sub">rc=${e.exit_code} · ${Math.round(e.duration_ms||0)}ms</div></td>
        <td class="sub">Finds: <b>${(e.findings_produced||[]).length}</b><div><code>${esc(e.evidence_id||'—')}</code></div></td>
      </tr>`;
    }).join('') || '<tr><td colspan="4" class="sub">No dynamic tool executions recorded for this project yet.</td></tr>';
  }

  const tkBody = document.getElementById('ti-tasks-tbody');
  if(tkBody){
    tkBody.innerHTML = (TI_DATA.investigation_tasks || []).slice(0,50).map(t => {
      const stCls = t.status==='completed' ? 'ok' : 'warn';
      return `<tr>
        <td><b>D${t.depth||1}</b><div class="sub"><code>${esc(t.parent_finding_id||'root')}</code></div></td>
        <td><b>${esc(t.title)}</b><div class="sub">${esc((t.hypothesis||'').slice(0,110))}</div></td>
        <td class="sub"><code>${esc((t.selected_tools||[]).join(', ')||'—')}</code></td>
        <td><span class="badge ${stCls}">${esc(t.status)}</span><div class="sub">New: <b>${(t.findings_discovered||[]).length}</b></div></td>
      </tr>`;
    }).join('') || '<tr><td colspan="4" class="sub">No finding-driven investigation tasks recorded yet.</td></tr>';
  }

  const exSum = document.getElementById('ti-extra-summary');
  if(exSum){
    const miss = (TI_DATA.missing_dependencies || []).map(x => `${x.tool}${x.safe_alternative ? ' (alt: '+x.safe_alternative+')' : ''}`);
    const ags = (TI_DATA.agent_tool_assignments || []).map(a => `${a.agent}: [${a.tools.join(', ')}] (${a.completed} ok/${a.failed} fail)`);
    exSum.innerHTML = `<b>Missing Tools (${miss.length}):</b> ${esc(miss.join(', ') || 'None')} &nbsp;|&nbsp; <b>Agent-to-Tool Assignments:</b> ${esc(ags.slice(0,5).join(' · ') || 'None yet')}`;
  }
}

function renderToolIntelTable(){
  if(!TI_DATA) return;
  const fCat = (document.getElementById('ti-f-cat') && document.getElementById('ti-f-cat').value) || '';
  const fSt = (document.getElementById('ti-f-status') && document.getElementById('ti-f-status').value) || '';
  const q = ((document.getElementById('ti-q') && document.getElementById('ti-q').value) || '').toLowerCase();
  const rows = (TI_DATA.tools || []).filter(t => {
    if(fCat && !(t.categories||[]).includes(fCat)) return false;
    if(fSt && t.status !== fSt) return false;
    if(q){
      const hay = [t.name, t.version, t.package, t.strix_integration, (t.categories||[]).join(' '), (t.capabilities||[]).join(' ')].join(' ').toLowerCase();
      if(!hay.includes(q)) return false;
    }
    return true;
  });
  const tb = document.getElementById('ti-tools-tbody');
  if(tb){
    tb.innerHTML = rows.map(t => {
      const cls = t.status==='functional' ? 'ok' : (t.status==='missing' ? 'warn' : 'err');
      return `<tr>
        <td><b>${esc(t.name)}</b><div class="sub"><code>${esc(t.executable||'not found')}</code></div></td>
        <td><span class="badge ${cls}">${esc(t.status)}</span></td>
        <td class="sub"><code>${esc((t.version||'—').slice(0,42))}</code></td>
        <td><span class="badge pill-p">${esc(t.strix_integration||'')}</span></td>
        <td class="sub">${esc((t.categories||[]).join(', '))}</td>
        <td class="sub">${esc((t.capabilities||[]).slice(0,4).join(', '))} · I/O: ${esc((t.output_formats||[]).join('/'))}</td>
        <td><span class="badge ${t.approval_level==='intrusive'?'err':'pill-c'}">${esc(t.approval_level||'read_only')}</span></td>
      </tr>`;
    }).join('') || '<tr><td colspan="7" class="sub">No Kali tools match the current filter.</td></tr>';
  }
}

let AH_DATA = null;

async function loadAgentHierarchy(){
  try{
    const qp = ACTIVE_PROJECT_ID ? ('?project_id=' + encodeURIComponent(ACTIVE_PROJECT_ID)) : '';
    const r = await fetch('/api/agent-hierarchy' + qp);
    AH_DATA = await r.json();
    renderAgentHierarchy();
  }catch(e){}
}

async function saveAgentHierarchyConfig(){
  const body = {
    max_hierarchy_depth: Number(document.getElementById('ah-lim-depth').value || 3),
    max_concurrent_agents: Number(document.getElementById('ah-lim-conc').value || 6),
    max_concurrent_subagents_per_parent: Number(document.getElementById('ah-lim-subp').value || 3),
    max_total_agent_budget: Number(document.getElementById('ah-lim-abud').value || 24),
    max_total_task_budget: Number(document.getElementById('ah-lim-tbud').value || 180),
    max_investigation_rounds: Number(document.getElementById('ah-lim-rnd').value || 3),
    per_target_request_budget: Number(document.getElementById('ah-lim-req').value || 200),
    per_target_time_budget_sec: Number(document.getElementById('ah-lim-sec').value || 300),
  };
  const r = await fetch('/api/agent-hierarchy/config', {
    method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body)
  });
  const d = await r.json();
  const msg = document.getElementById('ah-save-msg');
  if(msg) msg.textContent = d.ok ? 'Saved to config!' : 'Save failed';
  loadAgentHierarchy();
  loadPhase4Observability();
}

function renderAgentHierarchy(){
  if(!AH_DATA) return;
  const m = AH_DATA.metrics || {};
  const sc = AH_DATA.status_counts || {};
  const lim = AH_DATA.limits || {};
  const rem = AH_DATA.budgets_remaining || {};
  const r180 = (AH_DATA.routing_180 || {}).status_counts || {};

  const setVal = (id, v) => { const el = document.getElementById(id); if(el && v !== undefined) el.value = v; };
  setVal('ah-lim-depth', lim.max_hierarchy_depth ?? 3);
  setVal('ah-lim-conc', lim.max_concurrent_agents ?? 6);
  setVal('ah-lim-subp', lim.max_concurrent_subagents_per_parent ?? 3);
  setVal('ah-lim-abud', lim.max_total_agent_budget ?? 24);
  setVal('ah-lim-tbud', lim.max_total_task_budget ?? 180);
  setVal('ah-lim-rnd', lim.max_investigation_rounds ?? 3);
  setVal('ah-lim-req', lim.per_target_request_budget ?? 200);
  setVal('ah-lim-sec', lim.per_target_time_budget_sec ?? 300);

  const metaEl = document.getElementById('ah-meta');
  if(metaEl){
    metaEl.textContent = `Project: ${AH_DATA.project_id||'None'} · Run: ${AH_DATA.run_id||'—'} · 180-Methodology Routing: ${r180.EXECUTABLE||0} Executable / ${r180.APPROVAL_REQUIRED||0} Approval / ${r180.MISSING_PREREQUISITE||0} Config-Prereq · Remaining Budgets: Agents=${rem.agents_remaining??'—'}, Reqs=${rem.requests_remaining??'—'}`;
  }
  const kEl = document.getElementById('ah-kpis');
  if(kEl){
    const tb = AH_DATA.agent_truth_breakdown || {};
    kEl.innerHTML = [
      [tb.configured_total||m.configured_agents_total||62, 'Configured (Registry)'],
      [tb.spawned_native??m.total_agents_observed??0, 'Spawned Native'],
      [tb.assigned_specialists||0, 'Assigned Specialists'],
      [tb.running??sc.active??0, 'Running'],
      [tb.completed??sc.completed??0, 'Completed'],
      [tb.failed??sc.failed??0, 'Failed/Stopped'],
      [tb.executing_real_tools??m.agents_executing_real_tools??0, 'Executing Real Tools'],
      [tb.contributing_evidence??m.agents_contributing_evidence??0, 'With Evidence'],
      [m.shared_discoveries_total||0, 'Shared Discoveries'],
      [m.handoffs_consumed_total||0, 'Handoffs Consumed'],
      [m.finding_events_total||0, 'Finding Events'],
      [m.actual_methodologies_executed||0, 'Meths Executed'],
    ].map(([v,l])=>`<div class="kpi"><div class="v">${esc(v)}</div><div class="l">${esc(l)}</div></div>`).join('');
  }

  const treeTb = document.getElementById('ah-tree-tbody');
  if(treeTb){
    const nodes = AH_DATA.nodes || [];
    treeTb.innerHTML = nodes.map(n => {
      const d = Number(n.depth || 0);
      const pad = d * 18;
      const prefix = d === 0 ? '&#9679; ' : (d === 1 ? '&#9500;&#9472; ' : '&#9474; &#9492;&#9472; ');
      const st = String(n.status || 'completed').toLowerCase();
      const cls = st==='completed' ? 'ok' : (st==='active'||st==='running' ? 'pill-c' : (st==='blocked'||st==='queued' ? 'warn' : 'err'));
      const execM = (n.executed_methodologies || []).length;
      const asgnM = (n.assigned_methodologies || []).length;
      const tools = (n.tools_executed || []).slice(0,5).join(', ') || '—';
      const finds = (n.findings || []).length;
      const blks = (n.blockers || []).length;
      return `<tr style="cursor:pointer" onclick="inspectAgentDetail('${esc(n.agent_id||n.node_id)}')">
        <td style="padding-left:${pad+6}px">${prefix}<b>${esc(n.agent_name||n.agent_id)}</b> <span class="sub">(<code>${esc(n.agent_id)}</code> · D${d})</span><div class="sub">${esc((n.role||n.summary||'').slice(0,95))}</div></td>
        <td><span class="badge ${cls}">${esc(st)}</span><div class="sub">${esc(n.source||'')}</div></td>
        <td class="sub"><b>${execM}</b> exec / ${asgnM} asgn</td>
        <td class="sub"><code>${esc(tools)}</code><div>Finds: <b>${finds}</b>${blks ? ' · <span style="color:#d29922">Blk: '+blks+'</span>' : ''}</div></td>
      </tr>`;
    }).join('') || '<tr><td colspan="4" class="sub">No runtime agent hierarchy nodes recorded for this project yet. Click any Team Lead on the right to inspect its 180-methodology &amp; subagent roster.</td></tr>';
  }

  const tmTb = document.getElementById('ah-teams-tbody');
  if(tmTb){
    const tcounts = (AH_DATA.routing_180 || {}).team_counts || {};
    const teams = AH_DATA.specialist_teams || [];
    tmTb.innerHTML = teams.map(t => {
      const tc = tcounts[t.agent_id] || {total:0, executable:0, blocked:0};
      const subs = (t.subagents || []).map(s => s.id).join(', ') || 'Root Orchestrator';
      return `<tr style="cursor:pointer" onclick="inspectAgentDetail('${esc(t.agent_id)}')">
        <td><b>${esc(t.agent_id)}</b><div class="sub">${esc(t.team_name)}</div></td>
        <td class="sub">${esc((t.domains||[]).slice(0,3).join(', '))}<div><code>${esc(subs)}</code></div></td>
        <td><span class="badge ok">${tc.executable} / ${tc.total}</span></td>
        <td>${tc.blocked ? '<span class="badge warn">'+tc.blocked+'</span>' : '<span class="sub">0</span>'}</td>
      </tr>`;
    }).join('');
  }

  const exEl = document.getElementById('ah-extra-summary');
  if(exEl){
    const tasks = AH_DATA.tasks || [];
    const tsc = AH_DATA.task_status_counts || {};
    const tBrief = tasks.slice(0, 6).map(t => `${t.task_id}[${t.assigned_specialist_id||t.agent} P=${t.priority||50} ${t.status}]: ${String(t.assignment_reason||t.title||'').slice(0,65)}`);
    const discs = (AH_DATA.shared_discoveries || []).slice(-4).map(d => `${d.discovery_id}(${d.published_by}->${d.intended_recipient_specialty||'?'} consumed=${(d.consumed_by||[]).length})`);
    const fevs = (AH_DATA.finding_events || []).slice(0, 4).map(e => `${e.event_type}:${e.finding_id}->${(e.followup_task_ids||[]).length} task(s)`);
    const blks = (AH_DATA.blockers || []).map(b => `${b.agent_id}: ${(b.blockers||[]).length} blocker(s)`).slice(0,5);
    exEl.innerHTML = `<div><b>Task States:</b> ${esc(JSON.stringify(tsc))} &nbsp;|&nbsp; <b>Shared Discoveries/Handoffs:</b> ${esc(discs.join(' · ') || 'None')} &nbsp;|&nbsp; <b>Finding Events:</b> ${esc(fevs.join(' · ') || 'None')} &nbsp;|&nbsp; <b>Blockers:</b> ${esc(blks.join(' · ') || 'None')}</div><div class="sub" style="margin-top:4px"><b>Recent Task Assignments:</b> ${esc(tBrief.join(' | ') || 'None')}</div>`;
  }
}

async function inspectAgentDetail(agentId){
  const box = document.getElementById('ah-detail-box');
  const ttl = document.getElementById('ah-detail-title');
  const body = document.getElementById('ah-detail-body');
  if(!box || !body) return;
  box.style.display = 'block';
  if(ttl) ttl.textContent = 'Inspecting Agent: ' + agentId + '...';
  body.innerHTML = 'Loading assigned methodologies, subagents, tool executions &amp; evidence...';
  try{
    const qp = ACTIVE_PROJECT_ID ? ('?project_id=' + encodeURIComponent(ACTIVE_PROJECT_ID)) : '';
    const r = await fetch('/api/agent-hierarchy/' + encodeURIComponent(agentId) + qp);
    const d = await r.json();
    if(ttl) ttl.textContent = `Agent Detail: ${d.agent_id} ${d.team_spec ? '— ' + d.team_spec.team_name : ''}`;
    const subs = (d.subagents || []).map(s => `<code>${esc(s.agent_id)}</code> (${esc(s.status)}, tools=${(s.tools_executed||[]).length})`).join(', ') || ((d.team_spec && d.team_spec.subagents) ? d.team_spec.subagents.map(s => `<code>${esc(s.id)}</code> ${esc(s.role)}`).join(' · ') : 'None');
    const meths = (d.assigned_methodologies_180 || []).slice(0,18).map(a => `<span class="badge ${a.eligibility==='EXECUTABLE'?'ok':'warn'}">${esc(a.methodology_id)} [${esc(a.subagent_id)}]</span>`).join(' ');
    const execs = (d.tool_executions || []).slice(0,10).map(e => `<li><code>${esc(e.tool_name)}</code> on <code>${esc(e.target)}</code> &rarr; <b>${esc(e.execution_status)}</b> (ev: <code>${esc(e.evidence_id||'—')}</code>)</li>`).join('') || '<li>No direct tool executions recorded for this agent yet.</li>';
    const evs = (d.evidence_refs || []).slice(0,12).map(x => `<code>${esc(x)}</code>`).join(', ') || 'None';
    const fnds = (d.findings || []).slice(0,12).map(x => `<code>${esc(x)}</code>`).join(', ') || 'None';
    body.innerHTML = `
      <div><b>Subagents:</b> ${subs}</div>
      <div style="margin-top:6px"><b>Assigned 180-Methodologies (${(d.assigned_methodologies_180||[]).length}):</b><div style="margin-top:4px;display:flex;flex-wrap:wrap;gap:4px">${meths || 'None'}</div></div>
      <div style="margin-top:6px"><b>Findings:</b> ${fnds} &nbsp;|&nbsp; <b>Evidence Refs:</b> ${evs}</div>
      <div style="margin-top:6px"><b>Recent Tool Executions (${(d.tool_executions||[]).length}):</b><ul style="margin:4px 0 0 18px">${execs}</ul></div>
    `;
  }catch(e){
    body.textContent = 'Failed to load agent detail: ' + e;
  }
}

async function loadTargetAuthority(){
  try{
    const qp = (typeof ACTIVE_PROJECT_ID !== 'undefined' && ACTIVE_PROJECT_ID) ? ('?project_id=' + encodeURIComponent(ACTIVE_PROJECT_ID)) : '';
    const r = await fetch('/api/target-authority' + qp);
    const d = await r.json();
    const curEl = document.getElementById('ta-current-target');
    const metaEl = document.getElementById('ta-run-meta');
    const savEl = document.getElementById('ta-saved-target');
    const mmEl = document.getElementById('ta-mismatch-badge');
    const histEl = document.getElementById('ta-history-strip');
    if(curEl){
      curEl.textContent = d.current_run_target || '(No active run — launch via `strix -t <target>`)';
    }
    if(metaEl){
      const lockTxt = d.run_manifest_locked ? ('IMMUTABLE LOCKED (' + (d.manifest_sha256||'').slice(0,12) + ')') : 'Legacy/Unlocked';
      metaEl.textContent = `Project: ${d.project_id||'—'} · Run ID: ${d.current_run_id||'—'} · Status: ${d.current_run_status||'—'} · Scope Lock: ${lockTxt}`;
    }
    if(savEl){
      const diffNote = d.saved_project_differs_from_run ? ' [NON-AUTHORITATIVE — OVERRIDDEN BY CLI -t]' : ' [metadata only]';
      savEl.textContent = (d.saved_project_target || '—') + diffNote;
    }
    if(mmEl){
      const mms = d.target_mismatches || [];
      mmEl.innerHTML = mms.length
        ? `<span class="badge err">TARGET_SCOPE_MISMATCH blocked: ${mms.length}</span>`
        : `<span class="badge ok">0 target scope mismatches</span>`;
    }
    if(histEl){
      const hist = (d.previously_assessed_targets || []).filter(x => x.history_only).slice(0, 6);
      histEl.innerHTML = '<b>Previously Assessed Targets (History Only):</b> ' + (
        hist.length
          ? hist.map(h => `<code>${esc(h.target)}</code> <span class="sub">(${esc(h.run_id)}, ${esc(h.status)})</span>`).join(' &middot; ')
          : 'None'
      );
    }
  }catch(e){}
}

let CTF_MODE_ENABLED = false;

async function toggleCtfMode(){
  try{
    const r = await fetch('/api/ctf/mode', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({enabled: !CTF_MODE_ENABLED})
    });
    if(r.ok){
      await loadCtfIntelligence();
    }
  }catch(e){}
}

async function loadCtfIntelligence(){
  try{
    const r = await fetch('/api/ctf/status');
    const d = await r.json();
    CTF_MODE_ENABLED = !!d.ctf_mode_enabled;
    const badge = document.getElementById('ctf-mode-badge');
    const btn = document.getElementById('ctf-mode-btn');
    if(badge){
      badge.className = 'badge ' + (CTF_MODE_ENABLED ? 'ok' : 'warn');
      badge.textContent = CTF_MODE_ENABLED ? 'CTF MODE: ENABLED (ISOLATED)' : 'CTF MODE: DISABLED (DEFAULT)';
    }
    if(btn){
      btn.textContent = CTF_MODE_ENABLED ? 'Disable CTF Mode' : 'Enable CTF Mode';
    }
    const s = d.summary || {};
    const ti = d.tool_inventory || {};
    const kpis = document.getElementById('ctf-kpis');
    if(kpis){
      kpis.innerHTML = [
        ['CTF Challenges', s.total_challenges || 0],
        ['Active / Solved', `${s.active_challenges||0} / ${s.solved_validated||0}`],
        ['Validated Flags', s.valid_flags || 0],
        ['Candidate Flags', s.candidate_flags || 0],
        ['Rejected / Invalid', s.invalid_rejected_flags || 0],
        ['Failed Hypotheses', s.failed_hypotheses || 0],
        ['CTF Specialists Run', (s.specialists_genuinely_executed || []).length],
        ['Tools Run / Installed', `${s.tools_executed_total||0} / ${(ti.installed_names||[]).length}`],
      ].map(([l,v]) => `<div class="kpi"><div class="v">${esc(v)}</div><div class="l">${esc(l)}</div></div>`).join('');
    }
    const ct = document.getElementById('ctf-challenges-tbody');
    if(ct){
      const chs = d.challenges || [];
      ct.innerHTML = chs.length ? chs.map(c => {
        const stCls = c.status === 'solved_validated' ? 'ok' : (c.status === 'candidate_found_unvalidated' ? 'warn' : 'err');
        return `<tr>
          <td><b>${esc(c.title)}</b><br><span class="sub">${esc(c.project_id)} · ${esc(c.challenge_id)}</span></td>
          <td><code>${esc(c.category||'unclassified')}</code></td>
          <td><span class="badge ${stCls}">${esc(c.status)}</span><br><span class="sub">${esc(c.stage||'')}</span></td>
          <td><span class="sub">${esc((c.specialists_executed||[]).join(', ') || '—')}</span></td>
          <td>${esc(c.elapsed_sec||0)}s / ${esc(c.token_usage||0)} tok</td>
        </tr>`;
      }).join('') : '<tr><td colspan="5" class="sub">No CTF challenges executed yet. Enterprise VAPT runs remain completely unaffected.</td></tr>';
    }
    const ft = document.getElementById('ctf-flags-tbody');
    if(ft){
      const fls = d.recent_flags || [];
      ft.innerHTML = fls.length ? fls.map(f => {
        const cls = f.validation_status === 'VALID' ? 'ok' : (f.validation_status === 'CANDIDATE' ? 'warn' : 'err');
        return `<tr>
          <td><code>${esc(f.value||f.candidate_value)}</code><br><span class="sub">${esc(f.source_location||'')}</span></td>
          <td><span class="badge ${cls}">${esc(f.validation_status)}</span></td>
          <td>${esc(f.discovery_method||f.extraction_method||'')} · <span class="sub">${esc(f.validation_reason||'')}</span></td>
        </tr>`;
      }).join('') : '<tr><td colspan="3" class="sub">No flag candidates recorded yet.</td></tr>';
    }
    const tsEl = document.getElementById('ctf-tools-summary');
    if(tsEl){
      tsEl.innerHTML = `<b>Installed (${(ti.installed_names||[]).length}/${ti.total_cataloged||0}):</b> ${(ti.installed_names||[]).map(x=>`<code>${esc(x)}</code>`).join(' ')} &nbsp;|&nbsp; <b>Missing:</b> ${(ti.missing_names||[]).map(x=>`<span class="badge err">${esc(x)}</span>`).join(' ') || 'None'}`;
    }
    const exEl = document.getElementById('ctf-execs-list');
    if(exEl){
      const exs = d.recent_tool_executions || [];
      exEl.innerHTML = exs.length ? exs.slice(0, 12).map(e => `<div><code>${esc(e.tool_name)}</code> (${esc(e.specialist_id||'CTF')}) &rarr; rc=${esc(e.exit_code)} (${esc(e.duration_ms||0)}ms)</div>`).join('') : '<span class="sub">No CTF tool executions yet.</span>';
    }
    const fhEl = document.getElementById('ctf-failed-hyps');
    if(fhEl){
      const fhs = d.failed_hypotheses || [];
      fhEl.innerHTML = '<b>Failed Hypotheses:</b> ' + (fhs.length ? fhs.slice(0, 8).map(h => `<div>&bull; <code>${esc(h.strategy_name)}</code>: ${esc(h.failure_reason||'no_match')}</div>`).join('') : '<span class="sub">None recorded.</span>');
    }
    const lsEl = document.getElementById('ctf-lessons-list');
    if(lsEl){
      const lss = d.shared_lessons || [];
      lsEl.innerHTML = '<b>Sanitized Shared Lessons (' + lss.length + '):</b> ' + (lss.length ? lss.slice(0, 6).map(l => `<div>&bull; [${esc(l.category)}] <code>${esc(l.strategy_name)}</code> (${esc(l.outcome)}, hits=${esc(l.success_count||0)})</div>`).join('') : '<span class="sub">None</span>');
    }
  }catch(e){}
}

load();
loadTargetAuthority();
loadToolHealth();
loadReadiness();
loadSubdomainsAndFindings();
loadDeepInvestigation();
loadMasterIntelligence();
loadDiscoveryIntelligence();
loadToolIntelligence();
async function loadPhase4Observability(){
  const el = document.getElementById('p4-obs-summary');
  if(!el) return;
  try{
    const r = await fetch('/api/phase4-observability');
    const d = await r.json();
    const lc = (d.lifecycle_accounting && d.lifecycle_accounting.counters_11) ? d.lifecycle_accounting.counters_11 : {};
    const cva = (d.lifecycle_accounting && d.lifecycle_accounting.candidate_vs_active) ? d.lifecycle_accounting.candidate_vs_active : {};
    const rctx = (d.lifecycle_accounting && d.lifecycle_accounting.run_context) ? d.lifecycle_accounting.run_context : {};
    const vd11 = (d.lifecycle_accounting && d.lifecycle_accounting.verification_diagnostics_11) ? d.lifecycle_accounting.verification_diagnostics_11 : {};
    const rcs = (d.lifecycle_accounting && d.lifecycle_accounting.review_completeness_summary) ? d.lifecycle_accounting.review_completeness_summary : {};
    const srs = (d.lifecycle_accounting && d.lifecycle_accounting.session_review_status) ? d.lifecycle_accounting.session_review_status : {};
    const rs10 = (d.lifecycle_accounting && d.lifecycle_accounting.review_states_10) ? d.lifecycle_accounting.review_states_10 : {};
    const urs = (d.lifecycle_accounting && d.lifecycle_accounting.unverified_reasons_summary) ? d.lifecycle_accounting.unverified_reasons_summary : {};
    const cost = d.performance_intelligence || d.cost_performance || {};
    const stBadge = rctx.is_live ? '<span style="color:#34d399;font-weight:700">LIVE</span>' : `<span style="color:#94a3b8;font-weight:700">DISCOVERY: ${esc(rctx.status||'closed')}</span>`;
    const revBadge = srs.is_review_incomplete
      ? `<span style="color:#fbbf24;font-weight:700">REVIEW-INCOMPLETE (${esc(rcs.review_coverage_pct ?? 0)}%)</span>`
      : `<span style="color:#34d399;font-weight:700">${esc((srs.independent_review_status||'review_status').toUpperCase())} (${esc(rcs.review_coverage_pct ?? 0)}%)</span>`;
    const reasonChips = Object.entries(urs).map(([rk, rv]) => `<code>${esc(rk)}=${esc(rv)}</code>`).join(' ');
    el.innerHTML =
      `<div style="margin-bottom:4px">Project/Run: <b>${esc(d.project_id||'—')} / ${esc(d.run_id||'—')}</b> [${stBadge} | ${revBadge}] &nbsp;|&nbsp; ` +
      `Tokens/Cost: <b>${esc(cost.total_tokens||0)}</b> / $${esc((cost.estimated_api_cost_usd||0).toFixed ? (cost.estimated_api_cost_usd||0).toFixed(4) : (cost.estimated_api_cost_usd||0))}</div>` +
      `<div style="display:flex;flex-wrap:wrap;gap:6px 12px;font-size:11.5px;color:#cbd5e1">` +
      `<span>Total Unique Findings: <b>${esc(vd11.total_unique_findings ?? lc.total_findings ?? 0)}</b></span>` +
      `<span>With Review Recs: <b style="color:#38bdf8">${esc(vd11.findings_with_independent_review_records ?? 0)}</b></span>` +
      `<span>Without Review Recs: <b>${esc(vd11.findings_without_independent_review_records ?? 0)}</b></span>` +
      `<span>Accepted Verdicts: <b style="color:#34d399">${esc(vd11.accepted_independent_verdicts ?? lc.independently_verified_findings ?? 0)}</b></span>` +
      `<span>Rejected Verdicts: <b style="color:#fb7185">${esc(vd11.rejected_independent_verdicts ?? lc.rejected_findings ?? 0)}</b></span>` +
      `<span>Inconclusive Verdicts: <b>${esc(vd11.inconclusive_verdicts ?? 0)}</b></span>` +
      `<span>Invalid Verif. Recs: <b style="color:#fb7185">${esc(vd11.invalid_verification_records ?? 0)}</b></span>` +
      `<span>Missing Evidence Refs: <b style="color:#fbbf24">${esc(vd11.missing_evidence_references ?? 0)}</b></span>` +
      `<span>Orphaned Verdicts: <b>${esc(vd11.orphaned_verdicts ?? 0)}</b></span>` +
      `<span>Recorded Active Reviews: <b style="color:#38bdf8">${esc(vd11.recorded_active_reviews ?? lc.verification_currently_active ?? 0)}</b></span>` +
      `<span>Closed Unverified: <b>${esc(vd11.closed_unverified_findings ?? lc.unverified_closed_findings ?? 0)}</b></span>` +
      `<span>Awaiting Review: <b style="color:#fbbf24">${esc(rs10.awaiting_review ?? lc.awaiting_verification ?? 0)}</b></span>` +
      `<span>Not Indep. Reviewed (Live): <b>${esc(rs10.not_independently_reviewed ?? 0)}</b></span>` +
      `<span>Inconclusive Findings: <b>${esc(lc.inconclusive_findings??0)}</b></span>` +
      `<span>Candidate Relationships: <b style="color:#fbbf24">${esc(cva.candidate_relationships??0)}</b></span>` +
      `<span>Established Chains: <b style="color:#34d399">${esc(cva.independently_established_relationships??0)}</b></span>` +
      `<span>Active Investigations (Exec-Backed): <b style="color:#38bdf8">${esc(lc.active_investigations??0)}</b></span>` +
      `<span>Closed Inconclusive Inv.: <b>${esc(lc.closed_inconclusive_investigations??0)}</b></span>` +
      `<span>Interrupted Tasks: <b>${esc(lc.interrupted_tasks??0)}</b></span>` +
      `<span>Unexecuted Tasks: <b>${esc(lc.unexecuted_tasks??0)}</b></span>` +
      `</div>` +
      (reasonChips ? `<div style="margin-top:4px;font-size:11px;color:#94a3b8">Unverified Reasons: ${reasonChips}</div>` : '');
  }catch(e){
    el.textContent = 'Observability endpoint unavailable: ' + e;
  }
}

loadAgentHierarchy();
loadPhase4Observability();
loadCtfIntelligence();
</script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return DASHBOARD_HTML


import asyncio as _asyncio
import os as _os_dash
import socket as _socket
import threading as _threading
import time as _time_dash

_UTIL_ACC_CACHE_LOCK = _threading.Lock()
_UTIL_ACC_CACHE: dict[tuple[str, bool], tuple[float, dict[str, Any]]] = {}


@app.get("/api/utilization-accounting")
def api_get_utilization_accounting(project_id: str = "", include_historical: int = 1) -> dict[str, Any]:
    """Phase 4.8.2 truthful 12-state component utilization accounting endpoint (5s TTL cached)."""
    from nexus.observability import compute_utilization_accounting_snapshot

    inc_hist = bool(include_historical)
    cache_key = (str(project_id or ""), inc_hist)
    now_m = _time_dash.monotonic()
    with _UTIL_ACC_CACHE_LOCK:
        hit = _UTIL_ACC_CACHE.get(cache_key)
        if hit is not None and (now_m - hit[0]) < 5.0:
            return hit[1]

    store = _resolve_active_store(project_id)
    db_p = str(store.db_path) if store is not None and hasattr(store, "db_path") else ""
    native_dir = ""
    if store is not None:
        rid = store.get_active_run_id() if hasattr(store, "get_active_run_id") else ""
        nt = (
            (store.load_run_dataset(rid, "native_run_telemetry", None) if (rid and hasattr(store, "load_run_dataset")) else None)
            or store.load_dataset("native_run_telemetry", {})
            or {}
        )
        if isinstance(nt, dict):
            native_dir = str(nt.get("native_run_dir") or nt.get("run_dir") or "")
    snap = compute_utilization_accounting_snapshot(
        native_run_dir=native_dir or None,
        project_db_path=db_p or None,
        include_historical_summary=inc_hist,
    )
    with _UTIL_ACC_CACHE_LOCK:
        _UTIL_ACC_CACHE[cache_key] = (_time_dash.monotonic(), snap)
    return snap


@app.get("/api/lifecycle-accounting")
def api_get_lifecycle_accounting(project_id: str = "", run_id: str = "") -> dict[str, Any]:
    """
    Phase 4.8.3 Truthful Lifecycle Accounting Endpoint (`:9095/api/lifecycle-accounting` and `:9096/api/lifecycle-accounting`).
    Exposes the 11 separate dashboard lifecycle counters, 8-state verification counts, deduplicated chain states,
    7-state hypothesis counts, and 9-state investigation task counts.
    """
    from enterprise.state import AssessmentStateStore
    from nexus.observability import compute_lifecycle_accounting_snapshot

    store = _resolve_active_store(project_id)
    if store is None or not hasattr(store, "project_dir") or not (Path(store.project_dir) / "state.db").is_file():
        empty_11 = {
            "total_findings": 0,
            "independently_verified_findings": 0,
            "rejected_findings": 0,
            "awaiting_verification": 0,
            "verification_currently_active": 0,
            "unverified_closed_findings": 0,
            "inconclusive_findings": 0,
            "active_investigations": 0,
            "closed_inconclusive_investigations": 0,
            "interrupted_tasks": 0,
            "unexecuted_tasks": 0,
        }
        return {
            "available": False,
            "schema_version": "4.8.4",
            "project_id": project_id or "UNKNOWN",
            "run_id": run_id or "UNKNOWN",
            "counters_11": empty_11,
        }
    ro_store = AssessmentStateStore(Path(store.project_dir), read_only=True)
    snap = compute_lifecycle_accounting_snapshot(ro_store, run_id=run_id)
    snap["available"] = True
    return snap


@app.get("/api/verification-diagnostics")
def api_get_verification_diagnostics(project_id: str = "", run_id: str = "") -> dict[str, Any]:
    """
    Phase 4.8.4 Read-Only Verification Accounting Diagnostics Endpoint
    (`:9095/api/verification-diagnostics` and `:9096/api/verification-diagnostics`).
    Exposes the 11 verification accounting diagnostic counters, 10 review/waiting states,
    aggregated unverified reason counts, and per-finding unverified reason codes & explanations.
    """
    from enterprise.state import AssessmentStateStore
    from nexus.finding_accuracy import IndependentVerificationGuard
    from nexus.visual_brain_telemetry import redact_deep

    empty_diag_11 = {
        "total_unique_findings": 0,
        "findings_with_independent_review_records": 0,
        "findings_without_independent_review_records": 0,
        "accepted_independent_verdicts": 0,
        "rejected_independent_verdicts": 0,
        "inconclusive_verdicts": 0,
        "invalid_verification_records": 0,
        "missing_evidence_references": 0,
        "orphaned_verdicts": 0,
        "recorded_active_reviews": 0,
        "closed_unverified_findings": 0,
    }
    empty_states_10 = {
        "not_independently_reviewed": 0,
        "awaiting_review": 0,
        "review_currently_active": 0,
        "independently_verified": 0,
        "independently_rejected": 0,
        "inconclusive": 0,
        "not_verified": 0,
        "interrupted": 0,
        "blocked": 0,
        "unknown_or_missing_review_info": 0,
    }
    store = _resolve_active_store(project_id)
    if store is None or not hasattr(store, "project_dir") or not (Path(store.project_dir) / "state.db").is_file():
        from nexus.finding_accuracy import (
            build_review_completeness_summary,
            get_manual_reviewer_checklist,
            get_verification_provenance_audit,
        )
        empty_rcs, empty_srs = build_review_completeness_summary(
            unique_findings=0,
            findings_with_independent_review=0,
            accepted_verdicts=0,
            rejected_verdicts=0,
            inconclusive_verdicts=0,
            invalid_records=0,
            missing_evidence=0,
            is_run_live=False,
            native_execution_status="UNKNOWN",
        )
        return {
            "available": False,
            "schema_version": "4.8.5",
            "project_id": project_id or "UNKNOWN",
            "run_id": run_id or "UNKNOWN",
            "run_status": "UNKNOWN",
            "is_live_running": False,
            "verification_diagnostics_11": empty_diag_11,
            "review_completeness_summary": empty_rcs,
            "session_review_status": empty_srs,
            "orphaned_records_audit": [],
            "verification_provenance_audit": get_verification_provenance_audit(),
            "manual_reviewer_checklist": get_manual_reviewer_checklist(),
            "review_states_10": empty_states_10,
            "unverified_reasons_summary": {},
            "findings": [],
        }

    ro_store = AssessmentStateStore(Path(store.project_dir), read_only=True)
    fa_snap = IndependentVerificationGuard(ro_store, run_id=run_id).get_accuracy_snapshot()
    findings_reasons = [
        {
            "finding_id": str(f.get("finding_id") or ""),
            "merged_finding_ids": list(f.get("merged_finding_ids") or [str(f.get("finding_id") or "")]),
            "title": str(f.get("title") or ""),
            "endpoint": str(f.get("endpoint") or "/"),
            "severity": str(f.get("severity") or "MEDIUM").upper(),
            "review_state_10": str(f.get("review_state_10") or "not_verified"),
            "verification_lifecycle_status": str(f.get("verification_lifecycle_status") or "not_verified"),
            "independent_verified": bool(f.get("independent_verified")),
            "verified_by": str(f.get("verified_by") or ""),
            "seal_sha256": str(f.get("seal_sha256") or ""),
            "seal_valid": f.get("seal_valid"),
            "unverified_reason_code": str(f.get("unverified_reason_code") or ""),
            "unverified_reason_detail": str(f.get("unverified_reason_detail") or ""),
        }
        for f in (fa_snap.get("findings") or [])
    ]
    return redact_deep({
        "available": True,
        "schema_version": "4.8.5",
        "project_id": str(fa_snap.get("project_id") or project_id or "UNKNOWN"),
        "run_id": str(fa_snap.get("run_id") or run_id or "UNKNOWN"),
        "run_status": str(fa_snap.get("run_status") or "unknown"),
        "is_live_running": bool(fa_snap.get("is_run_live")),
        "raw_findings_count": int(fa_snap.get("raw_findings_count") or 0),
        "duplicate_findings_suppressed": int(fa_snap.get("duplicate_findings") or 0),
        "verification_diagnostics_11": dict(fa_snap.get("verification_diagnostics_11") or empty_diag_11),
        "review_completeness_summary": dict(fa_snap.get("review_completeness_summary") or {}),
        "session_review_status": dict(fa_snap.get("session_review_status") or {}),
        "orphaned_records_audit": list(fa_snap.get("orphaned_records_audit") or []),
        "verification_provenance_audit": dict(fa_snap.get("verification_provenance_audit") or {}),
        "manual_reviewer_checklist": list(fa_snap.get("manual_reviewer_checklist") or []),
        "review_states_10": dict(fa_snap.get("review_states_10") or empty_states_10),
        "unverified_reasons_summary": dict(fa_snap.get("unverified_reasons_summary") or {}),
        "findings": findings_reasons,
    })


@app.get("/api/review-completeness")
def api_get_review_completeness(project_id: str = "", run_id: str = "") -> dict[str, Any]:
    """
    Phase 4.8.5 Read-Only Review Completeness & Provenance Assurance Endpoint
    (`:9095/api/review-completeness` and `:9096/api/review-completeness`).
    Separates completed discovery/execution from completed independent review without
    altering native execution status, and exposes the 9-field review completeness summary,
    orphaned record audit, unkeyed SHA-256 provenance limitations, and offline manual reviewer checklist.
    """
    diag = api_get_verification_diagnostics(project_id=project_id, run_id=run_id)
    return {
        "available": bool(diag.get("available")),
        "schema_version": "4.8.5",
        "project_id": diag.get("project_id", "UNKNOWN"),
        "run_id": diag.get("run_id", "UNKNOWN"),
        "native_execution_status": diag.get("run_status", "UNKNOWN"),
        "is_live_running": bool(diag.get("is_live_running")),
        "session_review_status": diag.get("session_review_status") or {},
        "review_completeness_summary": diag.get("review_completeness_summary") or {},
        "orphaned_records_audit": diag.get("orphaned_records_audit") or [],
        "verification_provenance_audit": diag.get("verification_provenance_audit") or {},
        "manual_reviewer_checklist": diag.get("manual_reviewer_checklist") or [],
    }


@app.get("/api/phase49-research")
def api_get_phase49_research(project_id: str = "", run_id: str = "", include_repos: bool = False) -> dict[str, Any]:
    """
    Phase 4.9 Read-Only Research, Knowledge Quality, Reasoning Evaluation & 17-State Utilization Endpoint
    (served with 100% parity on `:9095/api/phase49-research` and `:9096/api/phase49-research`).
    Preserves Phase 4.8.5 discovery-vs-independent-review completeness accounting.
    """
    from nexus.phase49_utilization_tracker import compute_phase49_utilization_and_observability

    snap = compute_phase49_utilization_and_observability()
    rev_comp = api_get_review_completeness(project_id=project_id, run_id=run_id)
    out = dict(snap)
    if not include_repos:
        out["repositories_count"] = len(snap.get("repositories") or [])
        out["selected_repositories"] = [
            r for r in (snap.get("repositories") or []) if (r.get("states") or {}).get("selected")
        ]
        out.pop("repositories", None)
    out["review_completeness"] = {
        "project_id": rev_comp.get("project_id", "UNKNOWN"),
        "run_id": rev_comp.get("run_id", "UNKNOWN"),
        "native_execution_status": rev_comp.get("native_execution_status", "UNKNOWN"),
        "session_review_status": rev_comp.get("session_review_status") or {},
        "review_completeness_summary": rev_comp.get("review_completeness_summary") or {},
        "orphaned_records_count": len(rev_comp.get("orphaned_records_audit") or []),
    }
    try:
        from nexus.visual_brain_telemetry import redact_deep as _rd

        return _rd(out)
    except Exception:
        return out


@app.get("/api/external-integrations")
def api_get_external_integrations(query: str = "", limit: int = 5) -> dict[str, Any]:
    """
    Read-only status & search endpoint for `six2dez/burp-ai-agent` defensive passive HTTP
    intelligence (`nexus/burp_ai_passive_intel.py`) and `mukul975/Anthropic-Cybersecurity-Skills`
    818-skill zero-gap mapping (`nexus/anthropic_skills_mapper.py`).
    Served with 100% parity on `:9095/api/external-integrations` and `:9096/api/brain/external-integrations`.
    """
    from nexus.anthropic_skills_mapper import MAP_MANIFEST_JSON, search_anthropic_cybersec_skills
    from nexus.burp_ai_passive_intel import (
        BURP_AI_COMMIT_SHA,
        BURP_AI_LICENSE,
        BURP_AI_SOURCE_REPO,
        GLOBAL_SCAN_KB,
        LOCAL_FINDING_SKIP_CONFIDENCE,
        SECRET_SHAPES,
        McpToolSecTierGate,
    )

    manifest_summary: dict[str, Any] = {}
    if MAP_MANIFEST_JSON.is_file():
        raw_m = json.loads(MAP_MANIFEST_JSON.read_text(encoding="utf-8"))
        manifest_summary = {
            "schema_version": raw_m.get("schema_version"),
            "generated_at_utc": raw_m.get("generated_at_utc"),
            "repositories": raw_m.get("repositories"),
            "database_integrity": raw_m.get("database_integrity"),
        }

    q_clean = (query or "").strip()
    lim_clamped = max(1, min(20, int(limit or 5)))
    sample_matches = search_anthropic_cybersec_skills(q_clean, limit=lim_clamped) if q_clean else []

    out = {
        "ok": True,
        "manifest": manifest_summary,
        "burp_ai_passive_intel": {
            "source_repo": BURP_AI_SOURCE_REPO,
            "commit_sha": BURP_AI_COMMIT_SHA,
            "license": BURP_AI_LICENSE,
            "secret_shapes_count": len(SECRET_SHAPES),
            "local_finding_skip_confidence": LOCAL_FINDING_SKIP_CONFIDENCE,
            "active_offensive_scanners_excluded": True,
            "mcp_sec_tier_samples": {
                "strix_kb_search": McpToolSecTierGate.classify_tool("strix_kb_search").value,
                "strix_route_skills": McpToolSecTierGate.classify_tool("strix_route_skills").value,
                "unknown_external_tool": McpToolSecTierGate.classify_tool("unknown_external_tool").value,
            },
            "shared_scan_kb": GLOBAL_SCAN_KB.snapshot(),
        },
        "query": q_clean,
        "query_matches": sample_matches,
    }
    try:
        from nexus.visual_brain_telemetry import redact_deep as _rd

        return _rd(out)
    except Exception:
        return out


# Phase 3.2 — Read-Only STRIX Visual Brain Telemetry & Observatory (`/brain`, `/api/brain/*`)
try:
    from nexus.visual_brain_telemetry import (
        create_visual_brain_router,
        reset_visual_brain_shutdown,
        set_store_resolver,
        signal_visual_brain_shutdown,
    )
    set_store_resolver(_resolve_active_store)
    app.include_router(create_visual_brain_router())
except Exception:
    def signal_visual_brain_shutdown() -> int:  # type: ignore[misc]
        return 0

    def reset_visual_brain_shutdown() -> None:  # type: ignore[misc]
        pass


class StrixMultiSocketServer(uvicorn.Server):
    """
    Unified multi-socket Uvicorn server with immediate SSE wakeup on SIGINT/SIGTERM
    and bounded `timeout_graceful_shutdown=2` so systemd restarts complete in <250ms
    with clean exit code 0, zero forced SIGKILL, and zero stale sockets.
    """

    def handle_exit(self, sig: int, frame: Any) -> None:
        try:
            signal_visual_brain_shutdown()
        except Exception:
            pass
        super().handle_exit(sig, frame)
        # Prevent post-drain SIGTERM self-raise (-15) after clean graceful shutdown
        import signal as _sig_mod
        if hasattr(self, "_captured_signals") and sig == _sig_mod.SIGTERM:
            try:
                self._captured_signals = [s for s in self._captured_signals if s != _sig_mod.SIGTERM]
            except Exception:
                pass


def serve_dashboard(
    *,
    ports: list[int] | None = None,
    host: str = "127.0.0.1",
    graceful_timeout: int = 2,
    log_level: str = "warning",
) -> None:
    global _BOUND_DASHBOARD_PORTS
    if not ports:
        raw_p = _os_dash.environ.get("STRIX_DASHBOARD_PORTS", "9095,9096").strip()
        ports = [int(x.strip()) for x in raw_p.split(",") if x.strip().isdigit()]
    if not ports:
        ports = [9095, 9096]
    # Deduplicate preserving order
    ports = list(dict.fromkeys(ports))
    _BOUND_DASHBOARD_PORTS = list(ports)

    reset_visual_brain_shutdown()
    bound_sockets: list[_socket.socket] = []
    try:
        for p in ports:
            sock = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
            sock.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
            sock.bind((host, int(p)))
            sock.setblocking(False)
            bound_sockets.append(sock)

        cfg = uvicorn.Config(
            app,
            host=host,
            port=int(ports[0]),
            log_level=log_level,
            timeout_graceful_shutdown=max(1, int(graceful_timeout)),
        )
        server = StrixMultiSocketServer(cfg)
        _asyncio.run(server.serve(sockets=bound_sockets))
    finally:
        try:
            signal_visual_brain_shutdown()
        except Exception:
            pass
        for s in bound_sockets:
            try:
                s.close()
            except OSError:
                pass


if __name__ == "__main__":
    import argparse as _ap

    _parser = _ap.ArgumentParser(description="STRIX Unified Skill & Visual Brain Dashboard")
    _parser.add_argument("--host", default="127.0.0.1")
    _parser.add_argument("--port", type=int, default=0, help="Single port override")
    _parser.add_argument("--ports", default="", help="Comma-separated ports (default: STRIX_DASHBOARD_PORTS or 9095,9096)")
    _parser.add_argument("--timeout-graceful-shutdown", type=int, default=2)
    _parser.add_argument("--log-level", default="warning")
    _args = _parser.parse_args()
    if _args.port > 0:
        _ports_list = [_args.port]
    elif _args.ports.strip():
        _ports_list = [int(x.strip()) for x in _args.ports.split(",") if x.strip().isdigit()]
    else:
        _ports_list = None
    serve_dashboard(
        ports=_ports_list,
        host=_args.host,
        graceful_timeout=_args.timeout_graceful_shutdown,
        log_level=_args.log_level,
    )
