#!/usr/bin/env python3
"""
Hybrid STRIX Phase 6.5 — Lazy-Loaded FastAPI Router for Enterprise Governance Views (`/api/enterprise/p65/*`).

Preserves all existing Hybrid STRIX APIs, all 10 dashboard themes, pagination, loopback CSRF/admin
protections, and single-challenge CTF mode. Never exposes signing private keys, password hashes,
session tokens, or unredacted credentials.
"""
from __future__ import annotations

import os
import threading
import time
from pathlib import Path
from typing import Any, Callable

from fastapi import APIRouter, Header, HTTPException, Query

from nexus.canonical_counts import get_canonical_project_findings, resolve_canonical_default_project
from nexus.enterprise_p65 import ZEN_UPSTREAM_PROVENANCE
from nexus.enterprise_p65.auth_guard import check_project_scope, enforce_rbac, verify_audit_chain_strict
from nexus.enterprise_p65.compliance_and_risk import (
    FRAMEWORK_VERSIONS,
    assemble_enterprise_report,
    export_report_to_sarif_210,
)
from nexus.enterprise_p65.evidence_assurance import Ed25519KeyManager, EnterpriseEvidenceStore
from nexus.enterprise_p65.monitoring_and_db import EnterpriseLocalMonitor
from nexus.enterprise_p65.rbac_and_audit import ROLE_PERMISSIONS, EnterpriseAuditLedger, EnterpriseRBACManager

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent.parent)))


def _enterprise_state_root() -> Path:
    env_p = os.environ.get("STRIX_P65_ENTERPRISE_ROOT", "").strip()
    if env_p:
        return Path(env_p)
    proj_root = os.environ.get("STRIX_PROJECTS_ROOT", "").strip()
    if proj_root:
        return Path(proj_root) / "_enterprise_p65"
    return STRIX_HOME / "enterprise_p65_state"


def create_p65_enterprise_router(resolve_store_fn: Callable[..., Any] | None = None) -> APIRouter:
    router = APIRouter(prefix="/api/enterprise/p65", tags=["Phase 6.5 Enterprise Governance"])
    _state_cache: dict[str, Any] = {}
    _state_lock = threading.Lock()

    def _get_runtime() -> dict[str, Any]:
        root = _enterprise_state_root()
        rkey = str(root.resolve())
        with _state_lock:
            if _state_cache.get("root") != rkey:
                root.mkdir(parents=True, exist_ok=True)
                km = Ed25519KeyManager(root / "keys")
                ev = EnterpriseEvidenceStore(root / "enterprise_evidence.db", km)
                aud = EnterpriseAuditLedger(root / "enterprise_audit.db", km)
                rbac = EnterpriseRBACManager(root / "enterprise_rbac.db", aud)
                mon = EnterpriseLocalMonitor()
                _state_cache.clear()
                _state_cache.update({"root": rkey, "km": km, "ev": ev, "aud": aud, "rbac": rbac, "mon": mon})
            return dict(_state_cache)

    def _load_project_findings(
        project_id: str,
        *,
        allowed_projects: list[str] | None = None,
    ) -> tuple[str, list[dict[str, Any]], dict[str, Any] | None]:
        eff_req_pid = (project_id or "").strip()
        if not eff_req_pid and allowed_projects is not None:
            eff_req_pid = resolve_canonical_default_project(allowed_projects=allowed_projects)
            if not eff_req_pid:
                return "none", [], None

        if eff_req_pid.startswith("CTF:"):
            cid = eff_req_pid.split("CTF:", 1)[1].strip()
            if cid and "/" not in cid and "\\" not in cid and ".." not in cid:
                proj_root_ctf = Path(os.environ.get("STRIX_PROJECTS_ROOT", "").strip() or (STRIX_HOME / "ctf_projects"))
                pdir_ctf = proj_root_ctf / cid
                if pdir_ctf.is_dir() and ((pdir_ctf / "state.db").is_file() or (pdir_ctf / "ctf_state.db").is_file()):
                    canon_ctf = get_canonical_project_findings(pdir_ctf, eff_req_pid)
                    return eff_req_pid, list(canon_ctf.get("canonical_findings") or []), canon_ctf
            return eff_req_pid, [], None

        if resolve_store_fn is None:
            if not eff_req_pid:
                eff_req_pid = resolve_canonical_default_project(allowed_projects=allowed_projects)
            if not eff_req_pid:
                return "none", [], None
            proj_root = Path(os.environ.get("STRIX_PROJECTS_ROOT", "").strip() or (STRIX_HOME / "ctf_projects"))
            pdir = proj_root / eff_req_pid
            if not pdir.is_dir():
                return eff_req_pid, [], None
            canon = get_canonical_project_findings(pdir, eff_req_pid)
            return eff_req_pid, list(canon.get("canonical_findings") or []), canon

        try:
            try:
                st = resolve_store_fn(eff_req_pid, read_only=True)
            except TypeError:
                st = resolve_store_fn(eff_req_pid)
            if st is None:
                return eff_req_pid or "none", [], None
            pdir = Path(getattr(st, "project_dir", ""))
            pid = str(getattr(st, "project_id", "") or pdir.name or eff_req_pid)
            if allowed_projects is not None and "*" not in allowed_projects and pid not in allowed_projects:
                raise HTTPException(status_code=403, detail="Project access forbidden by RBAC scope")
            if not (pdir / "state.db").is_file():
                return pid, [], None
            canon = get_canonical_project_findings(pdir, pid)
            return pid, list(canon.get("canonical_findings") or []), canon
        except HTTPException:
            raise
        except Exception:
            return eff_req_pid or "none", [], None

    @router.get("/overview")
    def p65_overview(
        project_id: str = Query(default=""),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        rt = _get_runtime()
        sess = enforce_rbac(authorization, "reports:read", target_project=project_id, rbac_manager=rt["rbac"])
        allowed = sess["allowed_projects"] if sess else None
        pid, findings, canon = _load_project_findings(project_id, allowed_projects=allowed)
        chain_strict = verify_audit_chain_strict(rt["aud"])
        # DISC-05: surface companion Documentation Lifecycle Audit ledger count separately
        doc_audit_events_cnt = 0
        try:
            import sqlite3 as _sq3
            from nexus.enterprise_p65.auth_guard import default_p65_root as _def_p65
            doc_adb = _def_p65() / "doc_platform" / "doc_audit.db"
            if doc_adb.is_file():
                dcon = _sq3.connect(f"file:{doc_adb.resolve()}?mode=ro", uri=True, timeout=2.0)
                try:
                    r_cnt = dcon.execute("SELECT COUNT(*) FROM enterprise_audit_events").fetchone()
                    doc_audit_events_cnt = int(r_cnt[0] or 0) if r_cnt else 0
                finally:
                    dcon.close()
        except Exception:
            pass
        rep = assemble_enterprise_report(
            project_id=pid,
            scope={"project_id": pid, "source": "enterprise_projects_sqlite"},
            findings=findings,
            audit_events_summary=chain_strict,
        )
        mon_snap = rt["mon"].collect_snapshot()
        rt["mon"].record_api_call("/api/enterprise/p65/overview", (time.perf_counter() - t0) * 1000.0, 200)
        return {
            "schema_version": "6.5.0",
            "project_id": pid,
            "data_source": "nexus.enterprise_p65 (SQLite WAL + Ed25519)",
            "executive_summary": rep["executive_summary"],
            "canonical_counts": (
                {
                    "canonical_unique_total": canon["canonical_unique_total"],
                    "raw_db_rows": canon["raw_db_rows"],
                    "duplicates_suppressed": canon["duplicates_suppressed"],
                    "buckets": canon["buckets"],
                    "source": canon["source"],
                }
                if canon
                else None
            ),
            "signing_keys_public": rt["km"].list_public_keys(),
            "audit_chain": chain_strict,
            "dual_audit_ledgers": {
                "governance_audit": {
                    "ledger": "enterprise_audit.db",
                    "events_count": int(chain_strict.get("events_checked") or chain_strict.get("total_events") or 0),
                    "valid": bool(chain_strict.get("valid", True)),
                    "scope": "RBAC, enterprise policy, approval & custody events",
                },
                "documentation_lifecycle_audit": {
                    "ledger": "doc_audit.db",
                    "events_count": doc_audit_events_cnt,
                    "scope": "Phase 6.6 report generation, signing & verification events",
                },
            },
            "compliance_certification_disclaimer": "Framework mappings align technical findings with control references for engineering review only; mappings do NOT constitute formal compliance certification or legal attestation.",
            "frameworks_supported": list(FRAMEWORK_VERSIONS.keys()),
            "rbac_roles_count": len(ROLE_PERMISSIONS),
            "monitoring_summary": {
                "services": mon_snap["services"],
                "disk": mon_snap["disk"],
                "external_telemetry_enabled": False,
            },
            "zen_provenance": {
                "repository_url": ZEN_UPSTREAM_PROVENANCE["repository_url"],
                "pinned_commit_sha": ZEN_UPSTREAM_PROVENANCE["pinned_commit_sha"],
                "upstream_license": ZEN_UPSTREAM_PROVENANCE["upstream_license"],
                "adapted_patterns_count": len(ZEN_UPSTREAM_PROVENANCE["adapted_patterns"]),
            },
        }

    @router.get("/compliance-risk")
    def p65_compliance_risk(
        project_id: str = Query(default=""),
        limit: int = Query(default=25, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        rt = _get_runtime()
        sess = enforce_rbac(authorization, "compliance:read", target_project=project_id, rbac_manager=rt["rbac"])
        allowed = sess["allowed_projects"] if sess else None
        pid, findings, canon = _load_project_findings(project_id, allowed_projects=allowed)
        rep = assemble_enterprise_report(
            project_id=pid,
            scope={"project_id": pid},
            findings=findings,
        )
        items = rep["technical_findings"]
        page = items[offset : offset + limit]
        rt["mon"].record_api_call("/api/enterprise/p65/compliance-risk", (time.perf_counter() - t0) * 1000.0, 200)
        return {
            "schema_version": "6.5.0",
            "project_id": pid,
            "data_source": "nexus.enterprise_p65.compliance_and_risk",
            "framework_versions": FRAMEWORK_VERSIONS,
            "certification_claimed": False,
            "executive_summary": rep["executive_summary"],
            "canonical_counts": (
                {
                    "canonical_unique_total": canon["canonical_unique_total"],
                    "raw_db_rows": canon["raw_db_rows"],
                    "duplicates_suppressed": canon["duplicates_suppressed"],
                    "buckets": canon["buckets"],
                }
                if canon
                else None
            ),
            "pagination": {"total": len(items), "limit": limit, "offset": offset, "returned": len(page)},
            "items": page,
        }

    @router.get("/sarif")
    def p65_sarif(
        project_id: str = Query(default=""),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        rt = _get_runtime()
        sess = enforce_rbac(authorization, "reports:read", target_project=project_id, rbac_manager=rt["rbac"])
        allowed = sess["allowed_projects"] if sess else None
        pid, findings, _canon = _load_project_findings(project_id, allowed_projects=allowed)
        rep = assemble_enterprise_report(project_id=pid, scope={"project_id": pid}, findings=findings)
        sarif = export_report_to_sarif_210(rep)
        rt["mon"].record_api_call("/api/enterprise/p65/sarif", (time.perf_counter() - t0) * 1000.0, 200)
        return sarif

    @router.get("/audit-events")
    def p65_audit_events(
        project_id: str = Query(default=""),
        limit: int = Query(default=25, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        rt = _get_runtime()
        sess = enforce_rbac(authorization, "audit:read", target_project=project_id, rbac_manager=rt["rbac"])
        allowed = sess["allowed_projects"] if sess else None
        check_project_scope(sess, project_id)
        if allowed is not None and "*" not in allowed:
            # Scope audit events strictly to the caller's authorized projects
            raw_res = rt["aud"].list_events(project_id=project_id, limit=max(limit + offset, 200), offset=0)
            filtered = [ev for ev in (raw_res.get("items") or []) if str(ev.get("project_id") or "") in allowed]
            page_items = filtered[offset : offset + limit]
            res = {"total": len(filtered), "limit": limit, "offset": offset, "items": page_items}
        else:
            res = rt["aud"].list_events(project_id=project_id, limit=limit, offset=offset)
        chain = verify_audit_chain_strict(rt["aud"])
        rt["mon"].record_api_call("/api/enterprise/p65/audit-events", (time.perf_counter() - t0) * 1000.0, 200)
        return {
            "schema_version": "6.5.0",
            "data_source": "nexus.enterprise_p65.rbac_and_audit",
            "chain_integrity": chain,
            "pagination": {"total": res["total"], "limit": res["limit"], "offset": res["offset"], "returned": len(res["items"])},
            "items": res["items"],
        }

    @router.get("/rbac")
    def p65_rbac(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        t0 = time.perf_counter()
        rt = _get_runtime()
        enforce_rbac(authorization, "audit:read", rbac_manager=rt["rbac"])
        rt["mon"].record_api_call("/api/enterprise/p65/rbac", (time.perf_counter() - t0) * 1000.0, 200)
        return {
            "schema_version": "6.5.0",
            "data_source": "nexus.enterprise_p65.rbac_and_audit",
            "password_hashing": "scrypt (Python 3.14 stdlib, zero passlib)",
            "session_storage": "SHA-256 token digests only (revocable + TTL)",
            "roles": {r: sorted(perms) for r, perms in ROLE_PERMISSIONS.items()},
        }

    @router.get("/monitoring")
    def p65_monitoring(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        t0 = time.perf_counter()
        rt = _get_runtime()
        enforce_rbac(authorization, "monitoring:read", rbac_manager=rt["rbac"])
        snap = rt["mon"].collect_snapshot()
        rt["mon"].record_api_call("/api/enterprise/p65/monitoring", (time.perf_counter() - t0) * 1000.0, 200)
        return {"data_source": "nexus.enterprise_p65.monitoring_and_db", **snap}

    @router.get("/provenance")
    def p65_provenance(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        rt = _get_runtime()
        enforce_rbac(authorization, "reports:read", rbac_manager=rt["rbac"])
        return {"schema_version": "6.5.0", "data_source": "nexus.enterprise_p65", **ZEN_UPSTREAM_PROVENANCE}

    return router
