"""
Hybrid STRIX v8.0 — Strictly Read-Only Operator API Router for the 4 Intelligence Modules.

Exposes non-executing, RBAC-protected, project-scoped, redacted GET-only endpoints under
`/api/v8/intelligence/*`:
  1. GET /api/v8/intelligence/overview
  2. GET /api/v8/intelligence/app-understanding
  3. GET /api/v8/intelligence/knowledge-assurance
  4. GET /api/v8/intelligence/evidence-validation
  5. GET /api/v8/intelligence/reasoning-evaluation

Strict Safety & Boundary Guarantees:
  - ZERO POST/PUT/DELETE/PATCH routes; ZERO filesystem or production SQLite writes.
  - ZERO autonomous targeting, agent dispatch, attack planning, exploitation, or tool execution.
  - ZERO arbitrary user filesystem paths (allowlisted owned-code scopes only; CWE-22 immune).
  - ZERO live LLM calls triggered from dashboard GET endpoints.
  - Fail-closed RBAC (`enforce_rbac`) + project scope (`check_project_scope`) + sensitive redaction.
  - Bounded TTL caches (`BoundedTTLCache`) registered in `V8_INTELLIGENCE_CACHES`.
"""
from __future__ import annotations

import datetime
import json
import re
import sqlite3
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, Header, HTTPException, Query

from nexus.artex_p610.defensive_guards import redact_sensitive_payload
from nexus.cache_utils import BoundedTTLCache
from nexus.enterprise_p65.auth_guard import check_project_scope, enforce_rbac

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent.parent)))
DATA_DIR = STRIX_HOME / "reports" / "phase8_0" / "data"
_PROJECT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{2,80}$")

# Allowlisted owned local code scopes (prevents CWE-22 arbitrary path traversal)
_OWNED_APP_SCOPES: dict[str, Path] = {
    "v8_intelligence": STRIX_HOME / "nexus" / "v8_intelligence",
    "artex_p610": STRIX_HOME / "nexus" / "artex_p610",
    "observability_p69": STRIX_HOME / "nexus" / "observability_p69",
    "doc_platform": STRIX_HOME / "nexus" / "doc_platform",
    "strix_nexus": STRIX_HOME / "nexus",
}

_V8_OVERVIEW_CACHE = BoundedTTLCache(maxsize=4, ttl_sec=60.0, swr_sec=30.0, name="v8_overview")
_V8_APP_CACHE = BoundedTTLCache(maxsize=6, ttl_sec=300.0, swr_sec=60.0, name="v8_app_understanding")
_V8_KB_CACHE = BoundedTTLCache(maxsize=4, ttl_sec=300.0, swr_sec=60.0, name="v8_kb_audit")
_V8_EVIDENCE_CACHE = BoundedTTLCache(maxsize=16, ttl_sec=60.0, swr_sec=20.0, name="v8_evidence_gate")
_V8_REASONING_CACHE = BoundedTTLCache(maxsize=4, ttl_sec=120.0, swr_sec=30.0, name="v8_reasoning_eval")

V8_INTELLIGENCE_CACHES = (
    ("_V8_OVERVIEW_CACHE", _V8_OVERVIEW_CACHE),
    ("_V8_APP_CACHE", _V8_APP_CACHE),
    ("_V8_KB_CACHE", _V8_KB_CACHE),
    ("_V8_EVIDENCE_CACHE", _V8_EVIDENCE_CACHE),
    ("_V8_REASONING_CACHE", _V8_REASONING_CACHE),
)


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _redact_obj(obj: Any) -> Any:
    """Recursively redact sensitive strings inside nested JSON-serializable structures."""
    if isinstance(obj, str):
        return redact_sensitive_payload(obj)
    if isinstance(obj, list):
        return [_redact_obj(x) for x in obj]
    if isinstance(obj, dict):
        return {k: _redact_obj(v) for k, v in obj.items()}
    return obj


def _safe_load_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def _resolve_project_db_ro(project_id: str) -> Path:
    pid = str(project_id or "").strip()
    if not _PROJECT_ID_RE.fullmatch(pid):
        raise HTTPException(status_code=400, detail="invalid_project_id")
    proot = (STRIX_HOME / "ctf_projects").resolve()
    pdir = (proot / pid).resolve()
    try:
        pdir.relative_to(proot)
    except ValueError:
        raise HTTPException(status_code=400, detail="invalid_project_scope_path")
    db_path = pdir / "state.db"
    if not db_path.is_file():
        raise HTTPException(status_code=404, detail=f"project_db_not_found:{pid}")
    return db_path


def _review_project_findings_ro(project_id: str, limit: int = 50) -> dict[str, Any]:
    from nexus.v8_intelligence.evidence_validator import (
        DeterministicEvidenceGate,
        select_authoritative_verification_record,
    )

    db_path = _resolve_project_db_ro(project_id)
    gate = DeterministicEvidenceGate()
    try:
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=3.0)
        con.row_factory = sqlite3.Row
    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=503,
            detail={"error": "project_database_unavailable", "reason": type(exc).__name__},
            headers={"Retry-After": "5"},
        )
    try:
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        if "run_findings" not in tables:
            return {
                "project_id": project_id,
                "measured_at_utc": _utc_now(),
                "read_only_guarantee": True,
                "production_db_mutated": False,
                "findings_reviewed": 0,
                "canonical_state_counts": {},
                "items": [],
            }
        vrs_by_target: dict[str, list[dict[str, Any]]] = {}
        if "verification_records" in tables:
            vr_cols = {r[1] for r in con.execute("PRAGMA table_info(verification_records)").fetchall()}
            sel_cols = [
                c for c in (
                    "target_id", "project_id", "run_id", "verifier_agent", "original_agent",
                    "verdict", "independent_verified", "reproduced", "preconditions_met",
                    "observed_behavior", "independent_evidence_refs_json",
                    "false_positive_reason", "seal_sha256", "notes", "created_at",
                )
                if c in vr_cols
            ]
            order_col = "created_at DESC" if "created_at" in vr_cols else "rowid DESC"
            for r in con.execute(
                f"SELECT {', '.join(sel_cols)} FROM verification_records WHERE target_type='finding' ORDER BY {order_col}"
            ).fetchall():
                tid = str(r["target_id"] or "")
                if tid:
                    vrs_by_target.setdefault(tid, []).append(dict(r))

        ev_by_id: dict[str, dict[str, Any]] = {}
        if "evidence_records" in tables:
            ev_cols = {r[1] for r in con.execute("PRAGMA table_info(evidence_records)").fetchall()}
            ev_sel = [c for c in ("evidence_id", "project_id", "run_id", "file_path", "sha256") if c in ev_cols]
            for r in con.execute(f"SELECT {', '.join(ev_sel)} FROM evidence_records").fetchall():
                ev_by_id[str(r["evidence_id"] or "")] = dict(r)

        rf_cols = {r[1] for r in con.execute("PRAGMA table_info(run_findings)").fetchall()}
        rf_sel = [c for c in ("finding_id", "project_id", "run_id", "severity", "title", "endpoint", "classification", "raw_json") if c in rf_cols]
        rows = con.execute(
            f"SELECT {', '.join(rf_sel)} FROM run_findings ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=503,
            detail={"error": "project_database_query_failed", "reason": type(exc).__name__},
            headers={"Retry-After": "5"},
        )
    finally:
        con.close()

    state_counts: dict[str, int] = {}
    seen_fps: set[str] = set()
    items: list[dict[str, Any]] = []
    for row in rows:
        row_d = dict(row)
        fid = str(row_d.get("finding_id") or "")
        raw_j: dict[str, Any] = {}
        try:
            raw_j = json.loads(row_d.get("raw_json") or "{}")
            if not isinstance(raw_j, dict):
                raw_j = {}
        except Exception:
            raw_j = {}
        vlist = vrs_by_target.get(fid, [])
        auth_vr = select_authoritative_verification_record(vlist)
        ev_artifacts: list[dict[str, Any]] = []
        try:
            ref_ids = json.loads(auth_vr.get("independent_evidence_refs_json") or "[]")
            if isinstance(ref_ids, list):
                for rid in ref_ids[:8]:
                    er = ev_by_id.get(str(rid))
                    if er:
                        ev_artifacts.append({
                            "id": str(rid),
                            "project_id": str(er.get("project_id") or ""),
                            "run_id": str(er.get("run_id") or ""),
                            "path": er.get("file_path") or "",
                            "sha256": er.get("sha256") or "",
                        })
        except Exception:
            pass
        actual_pid = str(row_d.get("project_id") or raw_j.get("project_id") or project_id).strip()
        actual_rid = str(row_d.get("run_id") or raw_j.get("run_id") or "").strip()
        f_obj = {
            "finding_id": fid,
            "project_id": actual_pid,
            "run_id": actual_rid,
            "title": redact_sensitive_payload(row_d.get("title") or ""),
            "severity": str(row_d.get("severity") or ""),
            "endpoint": redact_sensitive_payload(row_d.get("endpoint") or ""),
            "cwe": str(raw_j.get("cwe") or raw_j.get("cwe_id") or ""),
            "observed_behavior": redact_sensitive_payload(auth_vr.get("observed_behavior") or raw_j.get("evidence_summary") or ""),
            "original_agent": str(auth_vr.get("original_agent") or ""),
            "verifier_agent": str(auth_vr.get("verifier_agent") or ""),
            "reproduced": bool(auth_vr.get("reproduced")),
            "preconditions_met": bool(auth_vr.get("preconditions_met", True)),
            "review_status": str(row_d.get("classification") or "").lower().replace(" ", "_"),
            "false_positive_reason": redact_sensitive_payload(auth_vr.get("false_positive_reason") or ""),
            "verification_verdicts": [str(v.get("verdict") or "") for v in vlist],
            "verification_records": [{"project_id": str(v.get("project_id") or ""), "run_id": str(v.get("run_id") or "")} for v in vlist],
            "evidence_artifacts": ev_artifacts,
        }
        res = gate.validate_finding(
            f_obj,
            seen_fingerprints=seen_fps,
            expected_project_id=project_id,
            allowed_artifact_root=db_path.parent,
        )
        st = res["canonical_state"]
        state_counts[st] = state_counts.get(st, 0) + 1
        items.append({
            "finding_id": fid,
            "title": f_obj["title"][:160],
            "recorded_classification": str(row["classification"] or ""),
            "canonical_state": st,
            "verifier_authorized": res["verifier_authorized"],
            "evidence_completeness_score": res["evidence_completeness_score"],
            "is_duplicate": res["is_duplicate"],
            "sarif_210_valid": res["sarif_210_valid"],
            "vex_justification": res["vex_justification"],
            "policy_failures": res["policy_failures"][:8],
        })

    return {
        "schema_version": "8.0-evidence-review-ro",
        "project_id": project_id,
        "measured_at_utc": _utc_now(),
        "read_only_guarantee": True,
        "execution_permitted": False,
        "production_db_mutated": False,
        "findings_reviewed": len(items),
        "canonical_state_counts": state_counts,
        "items": items,
    }


def create_v8_intelligence_router() -> APIRouter:
    """Create the strictly read-only `/api/v8/intelligence/*` FastAPI router."""
    router = APIRouter(prefix="/api/v8/intelligence", tags=["v8-intelligence-readonly"])

    @router.get("/overview")
    def api_v8_overview(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        enforce_rbac(authorization, "monitoring:read")

        def _build() -> dict[str, Any]:
            p71 = _safe_load_json(DATA_DIR / "phase71_app_understanding.json")
            p72 = _safe_load_json(DATA_DIR / "phase72_knowledge_assurance.json")
            p73 = _safe_load_json(DATA_DIR / "phase73_evidence_validation.json")
            p74 = _safe_load_json(DATA_DIR / "phase74_ai_reasoning_eval.json")
            return {
                "schema_version": "8.0-intelligence-overview",
                "measured_at_utc": _utc_now(),
                "read_only_guarantee": True,
                "execution_permitted": False,
                "autonomous_dispatch_connected": False,
                "modules": [
                    {
                        "id": "app_understanding",
                        "module": "nexus.v8_intelligence.app_understanding",
                        "endpoint": "/api/v8/intelligence/app-understanding",
                        "status": "operator_readonly_available",
                        "owned_scopes": sorted(_OWNED_APP_SCOPES.keys()),
                        "snapshot_present": bool(p71),
                    },
                    {
                        "id": "knowledge_assurance",
                        "module": "nexus.v8_intelligence.knowledge_assurance",
                        "endpoint": "/api/v8/intelligence/knowledge-assurance",
                        "status": "operator_readonly_available",
                        "curated_kbs": 16,
                        "snapshot_present": bool(p72),
                    },
                    {
                        "id": "evidence_validator",
                        "module": "nexus.v8_intelligence.evidence_validator",
                        "endpoint": "/api/v8/intelligence/evidence-validation",
                        "status": "operator_readonly_available",
                        "canonical_states": 5,
                        "snapshot_present": bool(p73),
                    },
                    {
                        "id": "reasoning_evaluator",
                        "module": "nexus.v8_intelligence.reasoning_evaluator",
                        "endpoint": "/api/v8/intelligence/reasoning-evaluation",
                        "status": "operator_readonly_available",
                        "modes": ["A_v70_baseline", "B_deterministic_evidence", "C_knowledge_grounded", "D_advisory_ai_assisted"],
                        "snapshot_present": bool(p74),
                    },
                ],
                "caches": [c.stats() for _, c in V8_INTELLIGENCE_CACHES],
            }

        return _V8_OVERVIEW_CACHE.get_or_compute("overview", _build)

    @router.get("/app-understanding")
    def api_v8_app_understanding(
        scope: Literal["phase71_snapshot", "v8_intelligence", "artex_p610", "observability_p69", "doc_platform", "strix_nexus"] = Query("phase71_snapshot"),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        enforce_rbac(authorization, "projects:read")

        def _build() -> dict[str, Any]:
            if scope == "phase71_snapshot":
                snap = _safe_load_json(DATA_DIR / "phase71_app_understanding.json")
                return {
                    "schema_version": "8.0-app-understanding-ro",
                    "scope": scope,
                    "read_only_guarantee": True,
                    "structural_observations_are_not_confirmed_vulnerabilities": True,
                    "execution_permitted": False,
                    "measured_at_utc": _utc_now(),
                    "snapshot": _redact_obj(snap),
                }
            target_dir = _OWNED_APP_SCOPES[scope]
            if not target_dir.is_dir():
                raise HTTPException(status_code=404, detail=f"owned_scope_missing:{scope}")
            from nexus.v8_intelligence.app_understanding import analyze_owned_repository

            rep = _redact_obj(analyze_owned_repository(target_dir, max_files=250).to_dict())
            return {
                "schema_version": "8.0-app-understanding-ro",
                "scope": scope,
                "read_only_guarantee": True,
                "structural_observations_are_not_confirmed_vulnerabilities": True,
                "execution_permitted": False,
                "measured_at_utc": _utc_now(),
                "summary": {
                    "files_scanned": rep["files_scanned"],
                    "total_files_discovered": rep.get("total_files_discovered", rep["files_scanned"]),
                    "files_truncated": bool(rep.get("files_truncated", False)),
                    "languages": rep["languages"],
                    "frameworks_count": len(rep["frameworks"]),
                    "modules_count": len(rep["modules"]),
                    "routes_count": len(rep["routes"]),
                    "data_models_count": len(rep["data_models"]),
                    "circular_dependencies_count": rep["module_dependency_graph"]["circular_dependencies_count"],
                    "relationship_provenance_summary": rep.get("relationship_provenance_summary", {}),
                    "syntax_errors_count": len(rep.get("syntax_errors", [])),
                    "duplicate_definitions_count": len(rep.get("duplicate_definitions", [])),
                    "missing_local_references_count": len(rep.get("missing_local_references", [])),
                    "unsupported_languages_count": len(rep.get("unsupported_languages", [])),
                },
                "architecture": rep,
            }

        return _V8_APP_CACHE.get_or_compute(scope, _build)

    @router.get("/knowledge-assurance")
    def api_v8_knowledge_assurance(
        live_audit: bool = Query(False),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        enforce_rbac(authorization, "reports:read")
        ck = f"kb_live_{int(bool(live_audit))}"

        def _build() -> dict[str, Any]:
            if live_audit:
                from nexus.v8_intelligence.knowledge_assurance import audit_all_16_knowledge_bases_ro
                try:
                    audit = audit_all_16_knowledge_bases_ro(STRIX_HOME)
                except sqlite3.Error as exc:
                    raise HTTPException(
                        status_code=503,
                        detail={"error": "knowledge_base_unavailable", "reason": type(exc).__name__},
                        headers={"Retry-After": "5"},
                    )
                return {
                    "schema_version": "8.0-knowledge-assurance-ro",
                    "source": "live_readonly_16kb_audit",
                    "read_only_guarantee": True,
                    "production_dbs_mutated": 0,
                    "execution_permitted": False,
                    "measured_at_utc": _utc_now(),
                    "audit": audit,
                }
            snap = _safe_load_json(DATA_DIR / "phase72_knowledge_assurance.json")
            return {
                "schema_version": "8.0-knowledge-assurance-ro",
                "source": "phase72_snapshot",
                "read_only_guarantee": True,
                "production_dbs_mutated": 0,
                "execution_permitted": False,
                "measured_at_utc": _utc_now(),
                "snapshot": snap,
            }

        return _V8_KB_CACHE.get_or_compute(ck, _build)

    @router.get("/evidence-validation")
    def api_v8_evidence_validation(
        project_id: str = Query("", max_length=80),
        limit: int = Query(50, ge=1, le=200),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        pid = project_id.strip()
        if pid:
            sess = enforce_rbac(authorization, "evidence:read", target_project=pid)
            check_project_scope(sess, pid)
            return _V8_EVIDENCE_CACHE.get_or_compute(f"proj:{pid}:{limit}", lambda: _review_project_findings_ro(pid, limit=limit))
        enforce_rbac(authorization, "evidence:read")
        return _V8_EVIDENCE_CACHE.get_or_compute(
            "snapshot",
            lambda: {
                "schema_version": "8.0-evidence-review-ro",
                "project_id": "",
                "read_only_guarantee": True,
                "execution_permitted": False,
                "production_db_mutated": False,
                "measured_at_utc": _utc_now(),
                "snapshot": _safe_load_json(DATA_DIR / "phase73_evidence_validation.json"),
            },
        )

    @router.get("/reasoning-evaluation")
    def api_v8_reasoning_evaluation(
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        enforce_rbac(authorization, "reports:read")
        return _V8_REASONING_CACHE.get_or_compute(
            "reasoning_eval",
            lambda: {
                "schema_version": "8.0-reasoning-eval-ro",
                "read_only_guarantee": True,
                "execution_permitted": False,
                "live_llm_triggered": False,
                "measured_at_utc": _utc_now(),
                "evaluation": _safe_load_json(DATA_DIR / "phase74_ai_reasoning_eval.json"),
            },
        )

    return router
