#!/usr/bin/env python3
"""
Hybrid STRIX Phase 6.9 — Strictly Read-Only Backend Observability FastAPI Router (`/api/observability/p69/*`).

Security & Privacy Invariants:
- GET endpoints ONLY (zero assessment execution, zero DB writes, zero state mutations).
- Enforces Phase 6.5 Bearer RBAC + allowed_projects isolation on all project-scoped views & exports.
- Every payload passes through full-text-before-truncation sanitization; hidden reasoning, raw prompts,
  private keys, and credentials are never returned.
- Local offline Cytoscape + Dagre vendor assets served strictly via allowlist + safe_resolve_under().
"""
from __future__ import annotations

import csv
import datetime
import io
import json
import os
import sqlite3
import threading
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Header, HTTPException, Query
from fastapi.responses import FileResponse, Response

from nexus.doc_platform.storage_and_index import safe_resolve_under
from nexus.enterprise_p65.evidence_assurance import Ed25519KeyManager
from nexus.enterprise_p65.rbac_and_audit import EnterpriseAuditLedger, EnterpriseRBACManager
from nexus.observability_p69 import (
    FRONTEND_TECH_EVALUATIONS,
    OBSERVABILITY_CONTRACT_SCHEMA,
    OBSERVABILITY_P69_VERSION,
)
from nexus.observability_p69.architecture_graph import (
    build_visual_brain_graph,
    collect_sanitized_events,
    probe_knowledge_inventory,
    probe_resources_live_and_benchmarks,
    probe_router_readonly,
)
from nexus.observability_p69.sanitizer import redact_full_then_truncate

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent.parent)))


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _p65_root() -> Path:
    env_p = os.environ.get("STRIX_P65_ENTERPRISE_ROOT", "").strip()
    if env_p:
        return Path(env_p)
    proj_env = os.environ.get("STRIX_PROJECTS_ROOT", "").strip()
    if proj_env:
        cand = Path(proj_env) / "_enterprise_p65"
        if cand.is_dir():
            return cand
    return STRIX_HOME / "enterprise_p65_state"


def _doc_root() -> Path:
    env_p = os.environ.get("STRIX_P66_DOC_STATE_ROOT", "").strip()
    return Path(env_p) if env_p else (_p65_root() / "doc_platform")


def _projects_root() -> Path:
    env_p = os.environ.get("STRIX_PROJECTS_ROOT", "").strip()
    return Path(env_p) if env_p else (STRIX_HOME / "ctf_projects")


def _read_project_evidence_and_review(project_id: str) -> dict[str, Any]:
    """Strictly read-only (?mode=ro) evidence, AG-12 review, and document summary for one project."""
    empty = {
        "project_id": project_id,
        "available": False,
        "findings_total": 0,
        "review_distribution": {"confirmed": 0, "unverified": 0, "inconclusive": 0, "false_positive": 0, "interrupted_review": 0},
        "severity_distribution": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
        "evidence_summary": {"intact_or_recorded": 0, "missing": 0, "rejected_out_of_scope": 0},
        "reviewer_attributions": {},
        "signature_status": "NOT_GENERATED",
        "document_manifest_valid": None,
        "documents_count": 0,
        "latest_pdf_document_id": "",
        "ag12_authority_notice": "Read-only observability view: AG-12 IndependentVerificationGuard remains the sole authoritative review mechanism; this view never promotes findings or modifies verdicts.",
        "data_source": "none",
    }
    if not project_id or "/" in project_id or "\\" in project_id or ".." in project_id:
        return empty

    pdir = _projects_root() / project_id
    if not pdir.is_dir():
        return empty

    # Prefer Phase 6.6 canonical report_data.json if present, falling back to state.db (?mode=ro)
    rep_json = pdir / "reports" / "report_data.json"
    doc_mf = pdir / "reports" / "document_manifest.json"
    out = dict(empty)
    out["available"] = True

    if rep_json.is_file():
        try:
            snap = json.loads(rep_json.read_text(encoding="utf-8"))
            out["data_source"] = f"{project_id}/reports/report_data.json"
            recs = snap.get("finding_records") or []
            out["findings_total"] = len(recs)
            vd = snap.get("verification_distribution") or {}
            out["review_distribution"] = {
                "confirmed": int(vd.get("confirmed", 0)),
                "unverified": int(vd.get("unverified", 0)),
                "inconclusive": int(vd.get("inconclusive", 0)),
                "false_positive": int(vd.get("false_positive", 0)),
                "interrupted_review": int(vd.get("interrupted_review", 0)),
            }
            sd = snap.get("severity_distribution") or {}
            out["severity_distribution"] = {k: int(sd.get(k, 0)) for k in ("critical", "high", "medium", "low", "info")}
            es = snap.get("evidence_integrity_status") or {}
            out["evidence_summary"] = {
                "intact_or_recorded": int(es.get("intact_or_recorded_count", 0)),
                "missing": int(es.get("missing_count", 0)),
                "rejected_out_of_scope": int(es.get("rejected_out_of_scope_count", 0)),
            }
            rev_attr: dict[str, int] = {}
            for f in recs:
                who = str(f.get("independent_reviewer_attribution") or "unassigned")
                rev_attr[who] = rev_attr.get(who, 0) + 1
            out["reviewer_attributions"] = rev_attr
            out["synthetic_demonstration"] = bool(snap.get("synthetic_demonstration", False))
        except Exception:
            pass
    elif (pdir / "state.db").is_file():
        con = None
        try:
            from nexus.canonical_counts import get_canonical_project_findings
            canon = get_canonical_project_findings(pdir, project_id)
            if canon.get("available"):
                out["data_source"] = f"{project_id}/state.db ({canon.get('source')})"
                out["findings_total"] = int(canon.get("canonical_unique_total") or 0)
                out["raw_findings_count"] = int(canon.get("raw_db_rows") or out["findings_total"])
                out["duplicates_suppressed"] = int(canon.get("duplicates_suppressed") or 0)
                b = canon.get("buckets") or {}
                out["review_distribution"] = {
                    "confirmed": int(b.get("confirmed", 0)),
                    "unverified": int(b.get("unverified", 0)),
                    "inconclusive": int(b.get("inconclusive", 0)),
                    "false_positive": int(b.get("false_positive", 0)),
                    "interrupted_review": int(b.get("interrupted_review", 0)),
                }
                for cf in (canon.get("canonical_findings") or []):
                    sev = str(cf.get("severity") or "info").lower()
                    if sev in out["severity_distribution"]:
                        out["severity_distribution"][sev] += 1
                    who_f = str(cf.get("verified_by") or "")
                    if who_f:
                        out["reviewer_attributions"][who_f] = out["reviewer_attributions"].get(who_f, 0) + 1
            con = sqlite3.connect(f"file:{(pdir / 'state.db').resolve()}?mode=ro", uri=True, timeout=2.0)
            con.row_factory = sqlite3.Row
            tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "evidence_records" in tables:
                # Phase 6.8: Batch directory listing via os.scandir() (O(1) set lookup vs up to 42k Path.is_file() syscalls)
                ev_dir = pdir / "evidence"
                known_ev_files: set[str] = set()
                if ev_dir.is_dir():
                    try:
                        with os.scandir(ev_dir) as it_ev:
                            for de in it_ev:
                                if de.is_file():
                                    known_ev_files.add(de.path)
                                    known_ev_files.add(de.name)
                    except OSError:
                        pass
                ev_rows = con.execute("SELECT file_path FROM evidence_records WHERE file_path IS NOT NULL AND file_path != ''").fetchall()
                ev_dir_prefix = str(ev_dir) + os.sep
                for er in ev_rows:
                    fp = str(er["file_path"] or "")
                    if not fp:
                        continue
                    if fp in known_ev_files:
                        out["evidence_summary"]["intact_or_recorded"] += 1
                    elif fp.startswith(ev_dir_prefix):
                        if os.path.basename(fp) in known_ev_files:
                            out["evidence_summary"]["intact_or_recorded"] += 1
                        else:
                            out["evidence_summary"]["missing"] += 1
                    elif os.path.isfile(fp):
                        out["evidence_summary"]["intact_or_recorded"] += 1
                    else:
                        out["evidence_summary"]["missing"] += 1
            if "verification_records" in tables:
                for vr in con.execute("SELECT verifier_agent FROM verification_records").fetchall():
                    who = str(vr["verifier_agent"] or "pending_ag12")
                    out["reviewer_attributions"][who] = out["reviewer_attributions"].get(who, 0) + 1
        except Exception:
            pass
        finally:
            if con:
                con.close()

    if doc_mf.is_file():
        try:
            mf = json.loads(doc_mf.read_text(encoding="utf-8"))
            out["signature_status"] = str(mf.get("signature_status") or "UNSIGNED")
            out["latest_pdf_document_id"] = str(mf.get("document_id") or "")
            out["document_signature_proves_vulnerability_truth"] = bool(mf.get("document_signature_proves_vulnerability_truth", False))
            out["document_manifest_valid"] = str(mf.get("signature_status", "")).startswith("ED25519_SIGNED")
        except Exception:
            pass

    # Count indexed docs for project AND platform-wide read-only (DISC-04 explicit scope separation)
    out["platform_documents_count"] = 0
    idx_db = _doc_root() / "doc_index.db"
    if idx_db.is_file():
        con = None
        try:
            con = sqlite3.connect(f"file:{idx_db.resolve()}?mode=ro", uri=True, timeout=2.0)
            row = con.execute("SELECT COUNT(*) FROM documents WHERE project_id=?", (project_id,)).fetchone()
            out["documents_count"] = int(row[0] or 0) if row else 0
            row_all = con.execute("SELECT COUNT(*) FROM documents").fetchone()
            out["platform_documents_count"] = int(row_all[0] or 0) if row_all else 0
        except Exception:
            pass
        finally:
            if con:
                con.close()

    return out


def create_p69_observability_router() -> APIRouter:
    from nexus.cache_utils import BoundedTTLCache
    from nexus.canonical_counts import resolve_canonical_default_project
    from nexus.enterprise_p65.auth_guard import enforce_rbac
    from nexus.observability_p69.architecture_graph import check_pending_source_reload

    router = APIRouter(prefix="/api/observability/p69", tags=["Phase 6.9 Read-Only Observability & Visual Brain"])
    _overview_cache = BoundedTTLCache(maxsize=16, ttl_sec=25.0, swr_sec=35.0, name="p69_overview")

    def _resolve_allowed(authorization: str | None, permission: str = "reports:read", target_project: str = "") -> list[str] | None:
        sess = enforce_rbac(
            authorization,
            permission,
            target_project=target_project,
            p65_root=_p65_root(),
            invalid_token_status=403,
        )
        return list(sess["allowed_projects"]) if sess is not None else None

    def _check_project_scope(allowed: list[str] | None, project_id: str) -> None:
        if project_id and allowed is not None and "*" not in allowed and project_id not in allowed:
            raise HTTPException(status_code=403, detail="Project access forbidden by RBAC scope")

    @router.get("/overview")
    def p69_overview(
        project_id: str = Query(default=""),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        """Section 7 Intelligent Overview directly answering all 8 operator questions with explicit source & freshness."""
        allowed = _resolve_allowed(authorization, "reports:read", target_project=project_id)
        _check_project_scope(allowed, project_id)

        # Project counts scoped by allowed_projects
        proj_root = _projects_root()
        proj_ids = sorted(p.name for p in proj_root.iterdir() if p.is_dir() and p.name.startswith("PRJ-")) if proj_root.is_dir() else []
        if allowed is not None and "*" not in allowed:
            proj_ids = [p for p in proj_ids if p in allowed]

        eff_project_id = project_id
        if not eff_project_id and proj_ids:
            eff_project_id = resolve_canonical_default_project(projects_root=proj_root, allowed_projects=allowed) or proj_ids[0]

        cache_key = (str(proj_root.resolve()), eff_project_id, tuple(sorted(allowed)) if allowed is not None else None)

        def _compute_overview() -> dict[str, Any]:
            now_iso = _utc_now()
            vb = build_visual_brain_graph(mode="health", project_id=eff_project_id, allowed_projects=allowed)
            kb = probe_knowledge_inventory()
            rtr = probe_router_readonly()
            res = probe_resources_live_and_benchmarks()
            ev_rev = _read_project_evidence_and_review(eff_project_id)
            events = collect_sanitized_events(project_id=eff_project_id, allowed_projects=allowed, limit=18)

            # DISC-05: Read BOTH Ed25519 hash-chained audit ledgers separately (doc_audit.db vs enterprise_audit.db)
            doc_audit_cnt = 0
            gov_audit_cnt = 0
            doc_audit_ok = False
            gov_audit_ok = False
            for kind, adb in (("doc", _doc_root() / "doc_audit.db"), ("gov", _p65_root() / "enterprise_audit.db")):
                if adb.is_file():
                    con = None
                    try:
                        con = sqlite3.connect(f"file:{adb.resolve()}?mode=ro", uri=True, timeout=2.0)
                        cnt = con.execute("SELECT COUNT(*) FROM enterprise_audit_events").fetchone()
                        val = int(cnt[0] or 0)
                        if kind == "doc":
                            doc_audit_cnt = val
                            doc_audit_ok = True
                        else:
                            gov_audit_cnt = val
                            gov_audit_ok = True
                    except Exception:
                        pass
                    finally:
                        if con:
                            con.close()
            audit_status: dict[str, Any] = {
                "available": doc_audit_ok or gov_audit_ok,
                "readable": doc_audit_ok or gov_audit_ok,
                "chain_signature_verified": False,
                "events_checked": doc_audit_cnt if doc_audit_ok else gov_audit_cnt,
                "source": "doc_audit.db" if doc_audit_ok else ("enterprise_audit.db" if gov_audit_ok else "none"),
                "doc_lifecycle_audit_events": doc_audit_cnt,
                "doc_lifecycle_audit_source": "doc_audit.db",
                "governance_audit_events": gov_audit_cnt,
                "governance_audit_source": "enterprise_audit.db",
                "dual_ledger_note": "DISC-05: Governance RBAC/policy events (enterprise_audit.db) and Documentation lifecycle events (doc_audit.db) are distinct Ed25519 hash-chained ledgers.",
            }
            def _bg_trim() -> None:
                try:
                    from nexus.artex_p610.defensive_guards import trim_process_heap_bounded
                    trim_process_heap_bounded()
                except Exception:
                    pass
            try:
                import threading as _th_trim
                _th_trim.Thread(target=_bg_trim, daemon=True, name="strix-p69-trim").start()
            except Exception:
                pass

            hc = vb["summary"]["health_counts"]
            failed_n = int(hc.get("failed", 0))
            degraded_n = int(hc.get("degraded", 0))
            system_health_state = "failed" if failed_n > 0 else ("degraded" if degraded_n > 0 else "healthy")
            host = res["live_measurements"]["host"]

            attention_items: list[dict[str, str]] = []
            if not rtr["online"]:
                attention_items.append({"severity": "warning", "area": "Model Router", "message": "Router :9092 unreachable; offline state fallback active."})
            if ev_rev["available"] and ev_rev["review_distribution"]["unverified"] > 0:
                attention_items.append({"severity": "warning", "area": "AG-12 Review Queue", "message": f"{ev_rev['review_distribution']['unverified']} finding(s) await independent AG-12 review."})
            if host["mem_used_pct"] >= 85.0:
                attention_items.append({"severity": "warning", "area": "Host Memory", "message": f"Host memory utilization at {host['mem_used_pct']}% ({host['mem_available_mib']} MiB available)."})
            reload_chk = check_pending_source_reload()
            if reload_chk.get("reload_pending"):
                attention_items.append({
                    "severity": "info",
                    "area": "Deployment Window",
                    "message": f"Source updated on disk ({reload_chk.get('newest_source_file')}); reload strix-skill-dashboard.service when active sessions finish.",
                })

            return {
                "schema_version": OBSERVABILITY_CONTRACT_SCHEMA,
                "measured_at_utc": now_iso,
                "freshness": {"status": "fresh", "stale_after_seconds": 60, "data_source": "live_readonly_probes"},
                "project_id": eff_project_id,
                "deployment_sync": reload_chk,
                "operator_answers": {
                    "is_system_healthy": {"state": system_health_state, "summary": f"{hc.get('healthy', 0)}/{vb['summary']['nodes_count']} components healthy, {degraded_n} degraded, {failed_n} failed", "source": "architecture_graph"},
                    "services_available": {"router_online": rtr["online"], "services_running": len(res["live_measurements"]["services"]), "source": "ps + /proc + CTF router /status"},
                    "is_information_current": {"measured_at_utc": now_iso, "cache_ttl_sec": 25, "stale": False},
                    "completed_work": {"authorized_projects": len(proj_ids), "confirmed_findings": ev_rev["review_distribution"]["confirmed"], "indexed_documents": ev_rev["documents_count"], "project_indexed_docs": ev_rev["documents_count"], "platform_indexed_docs": ev_rev.get("platform_documents_count", 0)},
                    "requires_attention": attention_items,
                    "reports_available": {"documents_count": ev_rev["documents_count"], "project_indexed_docs": ev_rev["documents_count"], "platform_indexed_docs": ev_rev.get("platform_documents_count", 0), "signature_status": ev_rev["signature_status"], "latest_pdf_document_id": ev_rev["latest_pdf_document_id"]},
                    "evidence_intact": ev_rev["evidence_summary"],
                    "resource_headroom": {"mem_used_pct": host["mem_used_pct"], "disk_used_pct": host["disk_used_pct"], "load_avg_1m": host["load_avg_1m"], "approaching_limits": host["mem_used_pct"] >= 85.0 or host["disk_used_pct"] >= 90.0},
                },
                "component_readiness": vb["summary"]["availability_counts"],
                "database_integrity": {
                    "healthy": kb["databases_healthy"],
                    "total": kb["databases_total"],
                    "curated_documents": kb.get("curated_documents", 0),
                    "production_kb_records": kb.get("production_kb_records", 0),
                    "shared_ctf_records": kb.get("shared_ctf_records", 0),
                    "graph_relationships": kb.get("graph_relationships", 0),
                    "total_records": kb["total_records"],
                    "size_mib": kb["total_size_mib"],
                },
                "evidence_and_review": ev_rev,
                "enterprise_audit": audit_status,
                "resources_summary": res["live_measurements"],
                "recent_events": events["events"][:12],
                "known_limitations": [
                    "No arbitrary overall readiness percentages are synthesized; all counts reflect observed local telemetry.",
                    "Record counts in Knowledge DBs reflect catalog size, not vulnerability-detection accuracy.",
                    "Isolated STRIX Hybrid CTF V1 (V1.0.0) [Strix_Hybrid-CTF_V1] workspace; non-CTF Enterprise modules intentionally excluded.",
                ],
            }

        return _overview_cache.get_or_compute(cache_key, _compute_overview)

    @router.get("/visual-brain")
    def p69_visual_brain(
        mode: str = Query(default="architecture"),
        project_id: str = Query(default=""),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        allowed = _resolve_allowed(authorization, "reports:read", target_project=project_id)
        _check_project_scope(allowed, project_id)
        return build_visual_brain_graph(mode=mode, project_id=project_id, allowed_projects=allowed)

    @router.get("/component/{component_id:path}")
    def p69_component_inspector(
        component_id: str,
        project_id: str = Query(default=""),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        allowed = _resolve_allowed(authorization, "reports:read", target_project=project_id)
        _check_project_scope(allowed, project_id)
        g = build_visual_brain_graph(mode="architecture", project_id=project_id, allowed_projects=allowed)
        node = next((n for n in g["nodes"] if n["component_id"] == component_id), None)
        if node is None:
            raise HTTPException(status_code=404, detail=f"Component not found: {component_id}")
        in_edges = [e for e in g["edges"] if e["target"] == component_id]
        out_edges = [e for e in g["edges"] if e["source"] == component_id]
        ev = collect_sanitized_events(project_id=project_id, allowed_projects=allowed, component=component_id, limit=20)
        return {
            "schema_version": OBSERVABILITY_CONTRACT_SCHEMA,
            "component": node,
            "incoming_relationships": in_edges,
            "outgoing_relationships": out_edges,
            "recent_events": ev["events"],
        }

    @router.get("/events")
    def p69_events(
        project_id: str = Query(default=""),
        component: str = Query(default=""),
        category: str = Query(default=""),
        health: str = Query(default=""),
        q: str = Query(default=""),
        limit: int = Query(default=100, ge=1, le=250),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        allowed = _resolve_allowed(authorization, "reports:read", target_project=project_id)
        _check_project_scope(allowed, project_id)
        return collect_sanitized_events(
            project_id=project_id,
            allowed_projects=allowed,
            component=component,
            category=category,
            health=health,
            q=q,
            limit=limit,
        )

    @router.get("/events/export")
    def p69_events_export(
        format: str = Query(default="json"),
        project_id: str = Query(default=""),
        component: str = Query(default=""),
        category: str = Query(default=""),
        health: str = Query(default=""),
        q: str = Query(default=""),
        authorization: str | None = Header(default=None),
    ) -> Response:
        allowed = _resolve_allowed(authorization, "reports:export", target_project=project_id)
        _check_project_scope(allowed, project_id)
        pack = collect_sanitized_events(
            project_id=project_id,
            allowed_projects=allowed,
            component=component,
            category=category,
            health=health,
            q=q,
            limit=250,
        )
        headers = {"X-Content-Type-Options": "nosniff"}
        if format.lower() == "csv":
            buf = io.StringIO()
            cols = ["timestamp", "event_id", "component_id", "event_category", "event_type", "health_state", "provenance", "data_source", "project_context", "summary"]
            w = csv.DictWriter(buf, fieldnames=cols)
            w.writeheader()
            for ev in pack["events"]:
                w.writerow({c: redact_full_then_truncate(ev.get(c, ""), 200) for c in cols})
            headers["Content-Disposition"] = 'attachment; filename="strix_sanitized_events.csv"'
            return Response(content=buf.getvalue(), media_type="text/csv; charset=utf-8", headers=headers)
        headers["Content-Disposition"] = 'attachment; filename="strix_sanitized_events.json"'
        return Response(content=json.dumps(pack, indent=2), media_type="application/json; charset=utf-8", headers=headers)

    @router.get("/resources")
    def p69_resources(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        _resolve_allowed(authorization, "reports:read")
        return probe_resources_live_and_benchmarks()

    @router.get("/router")
    def p69_router(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        _resolve_allowed(authorization, "reports:read")
        return probe_router_readonly()

    @router.get("/knowledge")
    def p69_knowledge(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        _resolve_allowed(authorization, "reports:read")
        return probe_knowledge_inventory()

    @router.get("/evidence-review")
    def p69_evidence_review(
        project_id: str = Query(default=""),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        allowed = _resolve_allowed(authorization, "reports:read", target_project=project_id)
        _check_project_scope(allowed, project_id)
        return _read_project_evidence_and_review(project_id)

    @router.get("/technologies")
    def p69_technologies() -> dict[str, Any]:
        return {
            "schema_version": OBSERVABILITY_P69_VERSION,
            "total_evaluated": len(FRONTEND_TECH_EVALUATIONS),
            "technologies": FRONTEND_TECH_EVALUATIONS,
        }

    @router.get("/vendor/cytoscape/{filename}")
    def p69_vendor_cytoscape(filename: str) -> FileResponse:
        allowed_files = {
            "cytoscape.min.js": "application/javascript; charset=utf-8",
            "dagre.min.js": "application/javascript; charset=utf-8",
            "cytoscape-dagre.min.js": "application/javascript; charset=utf-8",
        }
        mime = allowed_files.get(filename)
        if not mime:
            raise HTTPException(status_code=404, detail="Vendor asset not found")
        base = STRIX_HOME / "enterprise_ui" / "vendor" / "cytoscape"
        try:
            target = safe_resolve_under(base, filename)
        except ValueError:
            raise HTTPException(status_code=404, detail="Invalid asset path")
        if not target.is_file():
            raise HTTPException(status_code=404, detail="Vendor file missing on disk")
        return FileResponse(
            str(target),
            media_type=mime,
            headers={"Cache-Control": "public, max-age=86400", "X-Content-Type-Options": "nosniff"},
        )

    return router
