"""
Hybrid STRIX v8.2 — Strictly Read-Only FastAPI Router (`/api/v82/cognitive/*`).

Provides non-executing, RBAC-protected, redacted GET-only operator access to v8.2 cognitive
intelligence assurance data, component availability, semantic inspection of allowlisted owned
scopes, 12 analytical skill contracts, local quality telemetry, and comparative benchmarks.

Hard safety guarantees:
  - ZERO POST/PUT/DELETE/PATCH endpoints.
  - ZERO live LLM calls, ZERO target interaction, ZERO shell execution.
  - ZERO external telemetry egress, ZERO production DB mutations.
  - Allowlisted owned source scopes only (CWE-22 immune).
  - Bounded TTL caches registered in `V82_COGNITIVE_CACHES`.
"""
from __future__ import annotations

import datetime
import json
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, Header, HTTPException, Query

from nexus.artex_p610.defensive_guards import redact_sensitive_payload
from nexus.cache_utils import BoundedTTLCache
from nexus.enterprise_p65.auth_guard import enforce_rbac
from nexus.v82_cognitive._lazy_deps import V82_CANDIDATE_ROOT, package_version, proc_memory_mib

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent.parent)))
REPORT_DATA_DIR = STRIX_HOME / "reports" / "phase8_2" / "data"

_OWNED_V82_SCOPES: dict[str, Path] = {
    "v82_cognitive": V82_CANDIDATE_ROOT / "nexus" / "v82_cognitive",
    "v8_intelligence": STRIX_HOME / "nexus" / "v8_intelligence",
    "artex_p610": STRIX_HOME / "nexus" / "artex_p610",
    "observability_p69": STRIX_HOME / "nexus" / "observability_p69",
    "doc_platform": STRIX_HOME / "nexus" / "doc_platform",
}

_V82_OVERVIEW_CACHE = BoundedTTLCache(maxsize=4, ttl_sec=60.0, swr_sec=30.0, name="v82_overview")
_V82_REPOS_CACHE = BoundedTTLCache(maxsize=4, ttl_sec=300.0, swr_sec=60.0, name="v82_repos")
_V82_SEMANTIC_CACHE = BoundedTTLCache(maxsize=6, ttl_sec=300.0, swr_sec=60.0, name="v82_semantic")
_V82_SKILLS_CACHE = BoundedTTLCache(maxsize=4, ttl_sec=300.0, swr_sec=60.0, name="v82_skills")
_V82_QUALITY_CACHE = BoundedTTLCache(maxsize=4, ttl_sec=120.0, swr_sec=30.0, name="v82_quality")

V82_COGNITIVE_CACHES = (
    ("_V82_OVERVIEW_CACHE", _V82_OVERVIEW_CACHE),
    ("_V82_REPOS_CACHE", _V82_REPOS_CACHE),
    ("_V82_SEMANTIC_CACHE", _V82_SEMANTIC_CACHE),
    ("_V82_SKILLS_CACHE", _V82_SKILLS_CACHE),
    ("_V82_QUALITY_CACHE", _V82_QUALITY_CACHE),
)


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _redact_obj(obj: Any) -> Any:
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
        d = json.loads(path.read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def create_v82_cognitive_router() -> APIRouter:
    """Create the strictly read-only `/api/v82/cognitive/*` FastAPI router."""
    router = APIRouter(prefix="/api/v82/cognitive", tags=["v82-cognitive-readonly"])

    @router.get("/overview")
    def api_v82_overview(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        enforce_rbac(authorization, "monitoring:read")

        def _build() -> dict[str, Any]:
            repos = _safe_load_json(REPORT_DATA_DIR / "phase821_repository_accountability.json")
            bench = _safe_load_json(REPORT_DATA_DIR / "phase828_comparative_benchmark.json")
            gates = _safe_load_json(STRIX_HOME / "reports" / "phase8_2_1" / "data" / "phase821_acceptance_80gates.json") or _safe_load_json(REPORT_DATA_DIR / "phase82_acceptance_80gates.json")
            return _redact_obj({
                "schema_version": "8.2.1-cognitive-overview-ro",
                "release_candidate": "v8.2.1-rc1",
                "measured_at_utc": _utc_now(),
                "read_only_guarantee": True,
                "execution_permitted": False,
                "autonomous_dispatch_connected": False,
                "external_telemetry_transmitted": False,
                "additional_permanent_daemons": 0,
                "core_lazy_components": {
                    "tree_sitter": package_version("tree-sitter"),
                    "z3_solver": package_version("z3-solver"),
                    "duckdb": package_version("duckdb"),
                    "opentelemetry_sdk": package_version("opentelemetry-sdk"),
                    "pydantic": package_version("pydantic"),
                },
                "repositories_evaluated": repos.get("total_repos", 15),
                "reasoning_methodologies_count": 15,
                "analytical_skills_count": 12,
                "acceptance_gates_summary": gates.get("summary", {}),
                "benchmark_targets_summary": bench.get("engineering_targets_evaluation", {}),
                "documented_limitations": [
                    "Read-only analytical capabilities operate exclusively on owned source code, benign fixtures, or prerecorded observations.",
                    "Synthetic analytical benchmarks do not claim increased zero-day discovery or offensive effectiveness.",
                    "Heavy multi-service frameworks (GraphRAG, Cognee, Phoenix, Mem0, Promptfoo) remain isolated in .eval_sandbox with zero production daemons.",
                    "Live Hybrid STRIX v8.0 and frozen v8.1 RC2 remain preserved pending explicit operator authorization.",
                ],
                "caches": [c.stats() for _, c in V82_COGNITIVE_CACHES],
                "process_memory": proc_memory_mib(),
            })

        return _V82_OVERVIEW_CACHE.get_or_compute("overview", _build)

    @router.get("/repositories")
    def api_v82_repositories(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        enforce_rbac(authorization, "reports:read")
        return _V82_REPOS_CACHE.get_or_compute(
            "repos",
            lambda: _redact_obj({
                "schema_version": "8.2-repositories-ro",
                "measured_at_utc": _utc_now(),
                "read_only_guarantee": True,
                "data": _safe_load_json(REPORT_DATA_DIR / "phase821_repository_accountability.json"),
            }),
        )

    @router.get("/semantic")
    def api_v82_semantic(
        scope: Literal["v82_cognitive", "v8_intelligence", "artex_p610", "observability_p69", "doc_platform"] = Query("v82_cognitive"),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        enforce_rbac(authorization, "projects:read")

        def _build() -> dict[str, Any]:
            target = _OWNED_V82_SCOPES[scope]
            if not target.is_dir():
                raise HTTPException(status_code=404, detail=f"owned_scope_missing:{scope}")
            from nexus.v82_cognitive.semantic_understanding import analyze_multilang_source

            res = analyze_multilang_source(target, max_files=150)
            return _redact_obj({
                "schema_version": "8.2-semantic-ro",
                "scope": scope,
                "measured_at_utc": _utc_now(),
                "read_only_guarantee": True,
                "execution_permitted": False,
                "analysis": res,
            })

        return _V82_SEMANTIC_CACHE.get_or_compute(scope, _build)

    @router.get("/skills")
    def api_v82_skills(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        enforce_rbac(authorization, "monitoring:read")

        def _build() -> dict[str, Any]:
            from nexus.v82_cognitive.analytical_skills import ANALYTICAL_SKILL_CONTRACTS
            from nexus.v82_cognitive.logical_reasoning import REASONING_METHODOLOGIES

            return _redact_obj({
                "schema_version": "8.2-skills-and-reasoning-ro",
                "measured_at_utc": _utc_now(),
                "read_only_guarantee": True,
                "skills_count": len(ANALYTICAL_SKILL_CONTRACTS),
                "skills": list(ANALYTICAL_SKILL_CONTRACTS),
                "reasoning_methodologies_count": len(REASONING_METHODOLOGIES),
                "reasoning_methodologies": list(REASONING_METHODOLOGIES),
            })

        return _V82_SKILLS_CACHE.get_or_compute("skills", _build)

    @router.get("/quality")
    def api_v82_quality(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        enforce_rbac(authorization, "reports:read")
        return _V82_QUALITY_CACHE.get_or_compute(
            "quality",
            lambda: _redact_obj({
                "schema_version": "8.2-quality-observability-ro",
                "measured_at_utc": _utc_now(),
                "read_only_guarantee": True,
                "external_telemetry_transmitted": False,
                "quality_evaluation": _safe_load_json(REPORT_DATA_DIR / "phase826_quality_observability.json"),
                "comparative_benchmark": _safe_load_json(REPORT_DATA_DIR / "phase828_comparative_benchmark.json"),
                "caches": [c.stats() for _, c in V82_COGNITIVE_CACHES],
            }),
        )

    return router
