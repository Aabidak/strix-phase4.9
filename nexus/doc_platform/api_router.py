#!/usr/bin/env python3
"""
Hybrid STRIX Phase 6.6 — Lazy-Loaded FastAPI Router for the Unified Automatic Documentation
Center, 8-Tab Interactive Report Workspace, FTS5 Search, Local PDF.js & Apache ECharts Vendor
Assets, and Versioned Document Streaming (`/api/docs/*`).

Security & privacy invariants:
- Enforces optional Phase 6.5 RBAC Bearer token (`Authorization: Bearer ...`) with project-level
  isolation (`allowed_projects`) BEFORE returning documents, search snippets, or files.
- Never allows arbitrary filesystem paths — documents resolve ONLY by collision-resistant `document_id`.
- Streams PDF/HTML/DOCX with `X-Content-Type-Options: nosniff` and strict sandboxed CSP headers.
- Serves local vendored Apache ECharts & Mozilla PDF.js assets offline with zero external CDN.
- Preserves all 10 dashboard themes, existing `/api/ui/*`, `/api/enterprise/p65/*`, and single-challenge CTF.
"""
from __future__ import annotations

import base64
import io
import json
import os
import shutil
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable

from fastapi import APIRouter, Header, HTTPException, Query
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel, Field

from nexus.cache_utils import BoundedTTLCache
from nexus.doc_platform import DOC_PLATFORM_VERSION, REPORTING_TECH_EVALUATIONS
from nexus.doc_platform.canonical_snapshot import CanonicalReportSnapshot, build_canonical_snapshot
from nexus.doc_platform.lifecycle_engine import DocumentationLifecycleEngine, _default_doc_state_root
from nexus.doc_platform.pdf_renderer import DOCUMENT_APPEARANCES, DOCUMENT_PROFILES, render_docx_from_snapshot
from nexus.doc_platform.report_designer import (
    REPORT_DESIGNER_VERSION,
    ReportDesignConfig,
    ReportDesignerService,
    list_designer_templates,
    save_validated_logo,
)
from nexus.doc_platform.storage_and_index import (
    build_and_sign_document_manifest,
    safe_resolve_under,
    verify_document_manifest,
)
from nexus.enterprise_p65.auth_guard import enforce_rbac
from nexus.enterprise_p65.rbac_and_audit import EnterpriseRBACManager

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent.parent)))
_CODE_UI_VENDOR = Path(__file__).resolve().parent.parent.parent / "enterprise_ui" / "vendor"
_ENV_UI_DIR = os.environ.get("STRIX_UI_DIR", "").strip()
VENDOR_ROOT = (
    (Path(_ENV_UI_DIR) / "vendor")
    if (_ENV_UI_DIR and (Path(_ENV_UI_DIR) / "vendor").is_dir())
    else (_CODE_UI_VENDOR if _CODE_UI_VENDOR.is_dir() else (STRIX_HOME / "enterprise_ui" / "vendor"))
)


class GenerateDocRequest(BaseModel):
    project_id: str
    run_id: str = ""
    profile_id: str = "complete_technical"
    appearance_id: str = "enterprise_navy"
    include_docx: bool = False
    include_sarif: bool = True
    force: bool = False


class DesignerPreviewRequest(BaseModel):
    project_id: str
    snapshot_id: str = ""
    client_session_id: str = ""
    include_docx: bool = False
    force_refresh: bool = False
    config: ReportDesignConfig = Field(default_factory=ReportDesignConfig)


class DesignerPresetSaveRequest(BaseModel):
    name: str
    preset_id: str = ""
    config: ReportDesignConfig = Field(default_factory=ReportDesignConfig)


class DesignerPresetRenameRequest(BaseModel):
    name: str


class DesignerPresetDuplicateRequest(BaseModel):
    name: str = ""


class DesignerLogoUploadRequest(BaseModel):
    filename: str = "logo.png"
    content_base64: str


def create_p66_documentation_router(resolve_store_fn: Callable[..., Any] | None = None) -> APIRouter:
    router = APIRouter(prefix="/api/docs", tags=["Phase 6.6 Automatic Documentation Center"])
    _rt_lock = threading.Lock()
    _rt_cache: dict[str, Any] = {}
    _workspace_snap_cache = BoundedTTLCache(maxsize=16, ttl_sec=20.0, swr_sec=20.0, name="p66_workspace_snap")

    def _get_engine() -> DocumentationLifecycleEngine:
        root = _default_doc_state_root()
        rkey = str(root.resolve())
        with _rt_lock:
            if _rt_cache.get("root") != rkey:
                prev_des = _rt_cache.get("designer")
                if prev_des is not None:
                    try:
                        prev_des.cleanup_all_temp()
                    except Exception:
                        pass
                eng = DocumentationLifecycleEngine(state_root=root)
                rbac = EnterpriseRBACManager(root.parent / "enterprise_rbac.db" if root.name == "doc_platform" else root / "doc_rbac.db", eng.audit_ledger)
                des = ReportDesignerService(state_root=root)
                _rt_cache.clear()
                _rt_cache.update({"root": rkey, "engine": eng, "rbac": rbac, "designer": des})
            return _rt_cache["engine"]

    def _get_rbac() -> EnterpriseRBACManager:
        _get_engine()
        with _rt_lock:
            return _rt_cache["rbac"]

    def _get_designer() -> ReportDesignerService:
        _get_engine()
        with _rt_lock:
            return _rt_cache["designer"]

    def _resolve_allowed_projects(authorization: str | None, permission: str, target_project: str = "") -> list[str] | None:
        """
        Enforce unified RBAC (`STRIX_REQUIRE_RBAC=1`, Bearer validation, non-Bearer rejection,
        role permissions & project scope) while preserving localhost single-operator compatibility.
        """
        sess = enforce_rbac(
            authorization,
            permission,
            target_project=target_project,
            rbac_manager=_get_rbac(),
            invalid_token_status=403,
        )
        return list(sess["allowed_projects"]) if sess is not None else None

    def _projects_root() -> Path:
        env_p = os.environ.get("STRIX_PROJECTS_ROOT", "").strip()
        return Path(env_p) if env_p else (STRIX_HOME / "ctf_projects")

    def _resolve_project_dir(project_id: str) -> Path | None:
        if not project_id or "/" in project_id or "\\" in project_id or ".." in project_id:
            return None
        if project_id.startswith("CTF:"):
            cid = project_id.split("CTF:", 1)[1].strip()
            if not cid or "/" in cid or "\\" in cid or ".." in cid:
                return None
            cand_ctf = _projects_root() / cid
            return cand_ctf if cand_ctf.is_dir() else None
        if project_id.startswith("NATIVE:"):
            try:
                from nexus.visual_brain_telemetry import _resolve_standalone_native_run_dir
                nrd = _resolve_standalone_native_run_dir(project_id)
                if nrd is not None and nrd.is_dir():
                    return nrd
            except Exception:
                pass
            slug = project_id.split("NATIVE:", 1)[1].strip()
            if slug and "/" not in slug and "\\" not in slug and ".." not in slug:
                cand_nat = (__import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent.parent))) / "strix_runs") / slug
                if cand_nat.is_dir() and (cand_nat / "run.json").is_file():
                    return cand_nat
            return None
        if resolve_store_fn is not None:
            try:
                try:
                    st = resolve_store_fn(project_id, read_only=True)
                except TypeError:
                    st = resolve_store_fn(project_id)
                if st is not None:
                    pd = Path(getattr(st, "project_dir", ""))
                    if pd.is_dir():
                        return pd
            except Exception:
                pass
        cand = _projects_root() / project_id
        return cand if cand.is_dir() else None

    def _safe_project_slug(project_id: str) -> str:
        import re as _re_slug
        return _re_slug.sub(r"[^A-Za-z0-9._-]+", "_", str(project_id or "project")).strip("_")[:80] or "project"

    def _resolve_reports_output_root(project_id: str, pdir: Path) -> Path:
        """Keep ~/strix_runs/ and ctf_projects/CTF-* clean by storing generated reports under doc_platform state."""
        if str(project_id or "").startswith(("NATIVE:", "CTF:")):
            out = _default_doc_state_root() / "native_reports" / _safe_project_slug(project_id)
            out.mkdir(parents=True, exist_ok=True)
            return out
        return pdir

    @router.get("/templates")
    def docs_templates(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        _resolve_allowed_projects(authorization, "reports:read")
        return {
            "schema_version": DOC_PLATFORM_VERSION,
            "report_designer_version": REPORT_DESIGNER_VERSION,
            "profiles": list(DOCUMENT_PROFILES.values()),
            "appearances": list(DOCUMENT_APPEARANCES.values()),
            "designer_templates": list_designer_templates(include_thumbnails=False),
            "technologies_evaluated": REPORTING_TECH_EVALUATIONS,
        }

    def _annotate_doc_availability(doc: dict[str, Any]) -> dict[str, Any]:
        """Purely read-only on-disk availability check (never mutates doc_index.db)."""
        out = dict(doc)
        mp_raw = str(out.get("manifest_path") or "").strip()
        mf_ok = bool(mp_raw and Path(mp_raw).is_file())
        out["manifest_available"] = mf_ok
        out["artifact_available"] = mf_ok
        return out

    @router.get("/library")
    def docs_library(
        project_id: str = Query(default=""),
        report_type: str = Query(default=""),
        status: str = Query(default=""),
        latest_only: bool = Query(default=False),
        only_available: bool = Query(default=False),
        limit: int = Query(default=25, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        allowed = _resolve_allowed_projects(authorization, "reports:read", target_project=project_id)
        eng = _get_engine()
        if only_available:
            # Read-only scan of authorized records to find valid on-disk manifests without mutating historical DB rows
            all_docs = eng.index_store.list_documents(
                project_id=project_id,
                report_type=report_type,
                status=status,
                allowed_projects=allowed,
                latest_only=latest_only,
                limit=500,
                offset=0,
            )
            avail_items = [_annotate_doc_availability(d) for d in all_docs["items"]]
            avail_items = [d for d in avail_items if d.get("artifact_available")]
            sliced = avail_items[offset : offset + limit]
            docs = {"total": len(avail_items), "limit": limit, "offset": offset, "items": sliced}
        else:
            raw_docs = eng.index_store.list_documents(
                project_id=project_id,
                report_type=report_type,
                status=status,
                allowed_projects=allowed,
                latest_only=latest_only,
                limit=limit,
                offset=offset,
            )
            docs = {**raw_docs, "items": [_annotate_doc_availability(d) for d in raw_docs["items"]]}
        jobs = eng.list_jobs(project_id=project_id, limit=25)
        if allowed is not None and "*" not in allowed:
            jobs = [j for j in jobs if j.get("project_id") in allowed]
        failed_jobs = [j for j in jobs if j.get("state") in ("FAILED", "INTERRUPTED")]
        stats = eng.index_store.storage_statistics(allowed_projects=allowed)
        return {
            "schema_version": DOC_PLATFORM_VERSION,
            "pagination": {"total": docs["total"], "limit": docs["limit"], "offset": docs["offset"], "returned": len(docs["items"])},
            "documents": docs["items"],
            "recent_jobs": jobs[:12],
            "failed_jobs": failed_jobs,
            "storage_stats": stats,
            "profiles": list(DOCUMENT_PROFILES.keys()),
            "appearances": list(DOCUMENT_APPEARANCES.keys()),
        }

    @router.get("/search")
    def docs_search(
        q: str = Query(default=""),
        project_id: str = Query(default=""),
        limit: int = Query(default=25, ge=1, le=100),
        offset: int = Query(default=0, ge=0),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        allowed = _resolve_allowed_projects(authorization, "reports:read", target_project=project_id)
        eng = _get_engine()
        res = eng.index_store.search_documents(q, project_id=project_id, allowed_projects=allowed, limit=limit, offset=offset)
        return {"schema_version": DOC_PLATFORM_VERSION, **res}

    @router.get("/project/{project_id}/workspace")
    def docs_project_workspace(
        project_id: str,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        """Full structured payload powering all 8 Interactive Report Workspace tabs."""
        allowed = _resolve_allowed_projects(authorization, "reports:read", target_project=project_id)
        if allowed is not None and "*" not in allowed and project_id not in allowed:
            raise HTTPException(status_code=403, detail="Project access forbidden")
        eng = _get_engine()
        pdir = _resolve_project_dir(project_id)
        raw_ws_docs = eng.index_store.list_documents(project_id=project_id, allowed_projects=allowed, limit=100, offset=0)["items"]
        docs = [_annotate_doc_availability(d) for d in raw_ws_docs]
        jobs = eng.list_jobs(project_id=project_id, limit=20)

        # Prefer the newest available published document of ANY profile so newly generated
        # executive/designer reports immediately appear in PDF Viewer and Exports (7).
        snap_dict: dict[str, Any] = {}
        latest_pdf_doc: dict[str, Any] | None = next((d for d in docs if d.get("artifact_available")), None)

        def _sig(path: Path) -> tuple[int, int]:
            try:
                if path.is_file():
                    st_p = path.stat()
                    return (st_p.st_mtime_ns, st_p.st_size)
            except OSError:
                pass
            return (0, 0)

        if pdir is not None:
            bind_p = STRIX_HOME / "run" / "ctf_session_bindings.json"
            sess_sum_sig = (0, 0)
            if os.environ.get("STRIX_TEST_MODE") != "1" or os.environ.get("STRIX_CTF_DESKTOP_DIR"):
                try:
                    if bind_p.is_file() and not bind_p.is_symlink():
                        bmap = json.loads(bind_p.read_text(encoding="utf-8", errors="ignore"))
                        if isinstance(bmap, dict) and bmap:
                            from ctf.session_documentation import CTFSessionDocumentationManager
                            mgr = CTFSessionDocumentationManager()
                            bound_sn = ""
                            if pdir.name in bmap:
                                bound_sn = str(bmap[pdir.name]).strip()
                            elif (pdir / "state.db").is_file():
                                import sqlite3 as _sq_fp
                                _con_fp = _sq_fp.connect(f"file:{(pdir / 'state.db').resolve()}?mode=ro", uri=True, timeout=1.5)
                                try:
                                    for (_nrn, _nrd) in _con_fp.execute("SELECT native_run_name, native_run_dir FROM assessment_runs ORDER BY rowid DESC LIMIT 5"):
                                        _rn = str(_nrn or "").strip() or (Path(str(_nrd)).name if _nrd else "")
                                        if _rn and _rn in bmap:
                                            bound_sn = str(bmap[_rn]).strip()
                                            break
                                finally:
                                    _con_fp.close()
                            if bound_sn:
                                sess_sum_sig = _sig(mgr.phase_root / bound_sn / "01_Summary_Reports" / "Session_Summary.md")
                                if sess_sum_sig == (0, 0):
                                    sess_sum_sig = _sig(mgr.phase_root / bound_sn / "Session_Summary.md")
                except Exception:
                    pass
            snap_key = (
                project_id,
                str(pdir.resolve()),
                _sig(pdir / "state.db"),
                _sig(pdir / "ctf_state.db"),
                _sig(pdir / "vulnerabilities.json"),
                _sig(pdir / "findings.sarif"),
                _sig(bind_p),
                sess_sum_sig,
            )
            snap_dict = _workspace_snap_cache.get_or_compute(
                snap_key,
                lambda: build_canonical_snapshot(project_id=project_id, project_dir=pdir).model_dump(),
            )
        elif latest_pdf_doc and Path(latest_pdf_doc["manifest_path"]).is_file():
            try:
                mf = json.loads(Path(latest_pdf_doc["manifest_path"]).read_text(encoding="utf-8"))
                rdp = Path(mf.get("report_data_path") or "")
                if rdp.is_file():
                    snap_dict = json.loads(rdp.read_text(encoding="utf-8"))
            except Exception:
                snap_dict = {}

        # Discover legacy historical PDFs/reports read-only without modifying them
        legacy_files: list[dict[str, Any]] = []
        if pdir is not None and (pdir / "reports").is_dir():
            for fp in sorted((pdir / "reports").glob("*.pdf")):
                legacy_files.append({"name": fp.name, "size_bytes": fp.stat().st_size, "format": "pdf"})
            for fp in sorted(pdir.glob("*.xlsx")):
                legacy_files.append({"name": fp.name, "size_bytes": fp.stat().st_size, "format": "xlsx"})

        return {
            "schema_version": DOC_PLATFORM_VERSION,
            "project_id": project_id,
            "latest_document": latest_pdf_doc,
            "snapshot": snap_dict,
            "versions": docs,
            "jobs": jobs,
            "legacy_reports": legacy_files[:30],
            "tabs": ["overview", "findings", "evidence", "compliance", "remediation", "analytics", "pdf", "history"],
        }

    @router.get("/project/{project_id}/versions/diff")
    def docs_version_diff(
        project_id: str,
        from_doc: str = Query(...),
        to_doc: str = Query(...),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        allowed = _resolve_allowed_projects(authorization, "reports:read", target_project=project_id)
        eng = _get_engine()
        d1 = eng.index_store.get_document(from_doc)
        d2 = eng.index_store.get_document(to_doc)
        if not d1 or not d2:
            raise HTTPException(status_code=404, detail="One or both documents not found")
        if d1.get("project_id") != project_id or d2.get("project_id") != project_id:
            raise HTTPException(status_code=403, detail="Cross-project document diff forbidden")
        res = eng.index_store.compare_versions(from_doc, to_doc, allowed_projects=allowed)
        if not res.get("ok"):
            raise HTTPException(status_code=404, detail=res.get("error", "diff_unavailable"))
        return res

    @router.get("/document/{doc_id}/file")
    def docs_stream_file(
        doc_id: str,
        fmt: str = Query(default="pdf"),
        download: bool = Query(default=False),
        authorization: str | None = Header(default=None),
    ) -> Response:
        """Safe ID-only document streaming (ZERO arbitrary filesystem paths, active PDF scripts disabled)."""
        if not doc_id or "/" in doc_id or "\\" in doc_id or ".." in doc_id:
            raise HTTPException(status_code=400, detail="Invalid document identifier")
        allowed = _resolve_allowed_projects(authorization, "reports:read")
        eng = _get_engine()
        raw_doc = eng.index_store.get_document(doc_id)
        if not raw_doc:
            raise HTTPException(status_code=404, detail="Document not found")
        allowed = _resolve_allowed_projects(authorization, "reports:read", target_project=raw_doc["project_id"])
        if allowed is not None and "*" not in allowed and raw_doc["project_id"] not in allowed:
            raise HTTPException(status_code=403, detail="Project document access forbidden")

        mf_p = Path(raw_doc["manifest_path"])
        if mf_p.is_symlink() or not mf_p.is_file():
            raise HTTPException(status_code=404, detail="Document manifest missing")
        doc_dir_res = mf_p.parent.resolve()
        mf = json.loads(mf_p.read_text(encoding="utf-8"))
        fmt_map = {
            "pdf": ("pdf_path", "application/pdf"),
            "html": ("html_path", "text/html; charset=utf-8"),
            "md": ("md_path", "text/markdown; charset=utf-8"),
            "markdown": ("md_path", "text/markdown; charset=utf-8"),
            "json": ("report_data_path", "application/json"),
            "evidence": ("evidence_manifest_path", "application/json"),
            "evidence_pack": ("evidence_manifest_path", "application/json"),
            "evidence_zip": ("evidence_zip_path", "application/zip"),
            "bundle_zip": ("bundle_zip_path", "application/zip"),
            "manifest": ("__manifest__", "application/json"),
            "docx": ("docx_path", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
            "sarif": ("sarif_path", "application/sarif+json"),
        }
        if fmt not in fmt_map:
            raise HTTPException(status_code=400, detail=f"Unsupported format: {fmt}")
        key, mime = fmt_map[fmt]
        raw_target_str = "" if key == "__manifest__" else str(mf.get(key) or "").strip()
        target: Path | None = mf_p if key == "__manifest__" else (Path(raw_target_str) if raw_target_str else None)
        if target is not None and key != "__manifest__":
            if target.is_symlink():
                raise HTTPException(status_code=403, detail="Symlink document target rejected")
            try:
                t_res = target.resolve()
                t_res.relative_to(doc_dir_res)
                target = t_res
            except Exception:
                raise HTTPException(status_code=403, detail="Document target outside signed package directory")
        disp = "attachment" if download else "inline"
        if target is not None and target.is_file():
            from nexus.artex_p610.defensive_guards import sanitize_export_filename
            safe_name = sanitize_export_filename(target.name)
            headers = {
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'",
                "Content-Disposition": f'{disp}; filename="{safe_name}"',
            }
            return FileResponse(str(target), media_type=mime, headers=headers)

        # Fallback: also allow sibling finalized files (.md / evidence_pack.zip) stored next to manifest
        snap_raw = str(mf.get("report_data_path") or "").strip()
        snap_p = Path(snap_raw) if snap_raw else Path("__missing__")
        if snap_p.is_file() and not snap_p.is_symlink():
            try:
                snap_p.resolve().relative_to(doc_dir_res)
            except Exception:
                raise HTTPException(status_code=403, detail="Snapshot path outside signed package directory")
        if fmt in ("md", "markdown") and snap_p.is_file():
            sib_md = doc_dir_res / f"{doc_id}.md"
            if sib_md.is_file() and not sib_md.is_symlink():
                from nexus.artex_p610.defensive_guards import sanitize_export_filename
                return FileResponse(str(sib_md), media_type=mime, headers={
                    "X-Content-Type-Options": "nosniff",
                    "Content-Disposition": f'{disp}; filename="{sanitize_export_filename(sib_md.name)}"',
                })
            from nexus.artex_p610.defensive_guards import sanitize_export_filename
            from nexus.doc_platform.report_designer import ReportDesignConfig, render_designer_markdown
            snap_obj = CanonicalReportSnapshot.model_validate(json.loads(snap_p.read_text(encoding="utf-8")))
            cfg = ReportDesignConfig(profile_id=str(raw_doc.get("report_type") or "complete_technical"))
            md_res = render_designer_markdown(snap_obj, cfg)
            safe_md = sanitize_export_filename(f"{doc_id}.md")
            return Response(content=md_res["markdown"].encode("utf-8"), media_type=mime, headers={
                "X-Content-Type-Options": "nosniff",
                "Content-Disposition": f'{disp}; filename="{safe_md}"',
            })
        if fmt == "evidence_zip" and snap_p.is_file():
            from nexus.artex_p610.defensive_guards import sanitize_export_filename
            from nexus.doc_platform.report_designer import build_evidence_pack_zip
            snap_obj = CanonicalReportSnapshot.model_validate(json.loads(snap_p.read_text(encoding="utf-8")))
            pdir = _resolve_project_dir(str(raw_doc["project_id"]))
            with tempfile.TemporaryDirectory(prefix="strix_evz_stream_") as td:
                zp = Path(td) / "evidence_pack.zip"
                build_evidence_pack_zip(snap_obj, zp, project_dir=pdir, state_root=eng.state_root)
                payload = zp.read_bytes()
            safe_z = sanitize_export_filename(f"{doc_id}_evidence_pack.zip")
            return Response(content=payload, media_type="application/zip", headers={
                "X-Content-Type-Options": "nosniff",
                "Content-Disposition": f'attachment; filename="{safe_z}"',
            })
        if fmt == "bundle_zip" and snap_p.is_file():
            import hashlib as _hl
            import zipfile as _zf
            from nexus.artex_p610.defensive_guards import sanitize_export_filename
            from nexus.doc_platform.report_designer import ReportDesignConfig, build_evidence_pack_zip, render_designer_markdown
            snap_obj = CanonicalReportSnapshot.model_validate(json.loads(snap_p.read_text(encoding="utf-8")))
            pdir = _resolve_project_dir(str(raw_doc["project_id"]))
            with tempfile.TemporaryDirectory(prefix="strix_bnd_stream_") as td:
                tdir = Path(td)
                buf = io.BytesIO()
                files_map: dict[str, dict[str, Any]] = {}
                with _zf.ZipFile(buf, "w", compression=_zf.ZIP_DEFLATED) as zf:
                    def _add_bytes(arcname: str, data: bytes) -> None:
                        zf.writestr(arcname, data)
                        files_map[arcname] = {
                            "sha256": _hl.sha256(data).hexdigest(),
                            "size_bytes": len(data),
                        }

                    for key_n, arc_suf in (
                        ("pdf_path", f"{doc_id}.pdf"),
                        ("html_path", f"{doc_id}.html"),
                        ("docx_path", f"{doc_id}.docx"),
                        ("report_data_path", f"{doc_id}_report_data.json"),
                        ("sarif_path", f"{doc_id}.sarif.json"),
                        ("evidence_manifest_path", f"{doc_id}_evidence_index.json"),
                    ):
                        kp = Path(str(mf.get(key_n) or ""))
                        if kp.is_file() and not kp.is_symlink():
                            try:
                                kp.resolve().relative_to(doc_dir_res)
                                _add_bytes(arc_suf, kp.read_bytes())
                            except Exception:
                                pass
                    md_res = render_designer_markdown(
                        snap_obj,
                        ReportDesignConfig(profile_id=str(raw_doc.get("report_type") or "complete_technical")),
                    )
                    _add_bytes(f"{doc_id}.md", md_res["markdown"].encode("utf-8"))
                    evzp = tdir / "ev.zip"
                    build_evidence_pack_zip(snap_obj, evzp, project_dir=pdir, state_root=eng.state_root)
                    _add_bytes(f"{doc_id}_evidence_pack.zip", evzp.read_bytes())
                    _add_bytes(f"{doc_id}_document_record.json", mf_p.read_bytes())
                    # Exactly ONE *manifest.json entry keyed by archive member path for verify_bundle_manifest_ro()
                    bmf_body = {
                        "manifest_schema_version": DOC_PLATFORM_VERSION,
                        "bundle_kind": "finalized_document_bundle",
                        "document_id": doc_id,
                        "project_id": str(raw_doc["project_id"]),
                        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        "files": files_map,
                    }
                    bmf_canon = json.dumps(bmf_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
                    sig_info = eng.key_manager.sign_bytes(bmf_canon)
                    signed_bmf = {
                        **bmf_body,
                        "manifest_sha256": _hl.sha256(bmf_canon).hexdigest(),
                        "signature_algorithm": sig_info.get("algorithm", "Ed25519"),
                        "signing_key_id": sig_info.get("key_id", ""),
                        "signature_b64": sig_info.get("signature_b64", ""),
                        "signature": sig_info,
                    }
                    zf.writestr("bundle_manifest.json", json.dumps(signed_bmf, indent=2, sort_keys=True).encode("utf-8"))
                payload = buf.getvalue()
            safe_b = sanitize_export_filename(f"{doc_id}_bundle.zip")
            return Response(content=payload, media_type="application/zip", headers={
                "X-Content-Type-Options": "nosniff",
                "Content-Disposition": f'attachment; filename="{safe_b}"',
            })
        if fmt == "docx" and snap_p.is_file():
            try:
                from nexus.artex_p610.defensive_guards import sanitize_export_filename
                snap_obj = CanonicalReportSnapshot.model_validate(json.loads(snap_p.read_text(encoding="utf-8")))
                prof = str(raw_doc.get("report_type") or "complete_technical")
                safe_docx = sanitize_export_filename(f"{doc_id}.docx")
                with tempfile.TemporaryDirectory(prefix="strix_docx_stream_") as td:
                    out_docx = Path(td) / safe_docx
                    render_docx_from_snapshot(snap_obj, out_docx, profile_id=prof)
                    payload = out_docx.read_bytes()
                headers = {
                    "X-Content-Type-Options": "nosniff",
                    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'self'",
                    "Content-Disposition": f'{disp}; filename="{safe_docx}"',
                }
                return Response(content=payload, media_type=mime, headers=headers)
            except Exception as exc:
                raise HTTPException(status_code=500, detail=f"On-demand DOCX synthesis failed: {exc}")

        if fmt == "sarif" and snap_p.is_file():
            try:
                from nexus.artex_p610.defensive_guards import sanitize_export_filename
                from nexus.enterprise_p65.compliance_and_risk import assemble_enterprise_report, export_report_to_sarif_210
                snap_raw = json.loads(snap_p.read_text(encoding="utf-8"))
                ent_rep = snap_raw.get("enterprise_report_payload")
                if not isinstance(ent_rep, dict):
                    ent_rep = assemble_enterprise_report(
                        project_id=str(raw_doc.get("project_id") or ""),
                        scope=snap_raw.get("assessment_scope") or {},
                        findings=list(snap_raw.get("finding_records") or []),
                    )
                sarif_bytes = json.dumps(export_report_to_sarif_210(ent_rep), indent=2, default=str).encode("utf-8")
                safe_sarif = sanitize_export_filename(f"{doc_id}.sarif.json")
                headers = {
                    "X-Content-Type-Options": "nosniff",
                    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'self'",
                    "Content-Disposition": f'{disp}; filename="{safe_sarif}"',
                }
                return Response(content=sarif_bytes, media_type=mime, headers=headers)
            except Exception as exc:
                raise HTTPException(status_code=500, detail=f"On-demand SARIF synthesis failed: {exc}")

        raise HTTPException(status_code=404, detail=f"Format '{fmt}' not present for {doc_id}")

    @router.get("/project/{project_id}/safe-findings-export")
    def docs_safe_findings_export(
        project_id: str,
        fmt: str = "csv",
        authorization: str | None = Header(default=None),
    ) -> Response:
        """Read-only neutralized CSV / Markdown finding export enforcing CAP-05 & CAP-08 defensive guards."""
        allowed = _resolve_allowed_projects(authorization, "reports:read", target_project=project_id)
        if allowed is not None and "*" not in allowed and project_id not in allowed:
            raise HTTPException(status_code=403, detail="Project access forbidden")
        from nexus.artex_p610.defensive_guards import (
            neutralize_csv_cell,
            safe_markdown_fence,
            sanitize_export_filename,
            strip_external_markdown_images,
        )
        import csv as _csv, io as _io
        pdir = _resolve_project_dir(project_id)
        snap = build_canonical_snapshot(project_id=project_id, project_dir=pdir)
        f_fmt = (fmt or "csv").strip().lower()
        if f_fmt == "csv":
            buf = _io.StringIO()
            w = _csv.writer(buf)
            w.writerow(["finding_id", "title", "original_severity", "calibrated_severity", "calibration_reason", "verification_bucket", "cwe", "affected_component"])
            for r in snap.finding_records:
                w.writerow([
                    neutralize_csv_cell(r.finding_id),
                    neutralize_csv_cell(r.title),
                    neutralize_csv_cell(r.original_severity or r.severity),
                    neutralize_csv_cell(r.calibrated_severity or r.severity),
                    neutralize_csv_cell(r.severity_calibration_reason),
                    neutralize_csv_cell(r.verification_bucket),
                    neutralize_csv_cell(r.cwe),
                    neutralize_csv_cell(r.affected_component),
                ])
            fname = sanitize_export_filename(f"strix-findings-{project_id}.csv")
            return Response(
                content=buf.getvalue().encode("utf-8"),
                media_type="text/csv; charset=utf-8",
                headers={
                    "X-Content-Type-Options": "nosniff",
                    "Content-Disposition": f'attachment; filename="{fname}"',
                },
            )
        if f_fmt == "md":
            lines = [f"# Hybrid STRIX Sanitized Findings Summary — {project_id}", ""]
            for r in snap.finding_records:
                desc = strip_external_markdown_images(r.technical_description or "")
                obs = safe_markdown_fence(r.recorded_observations or "", lang="text") if r.recorded_observations else ""
                lines.append(f"## {r.finding_id} — {r.title}")
                lines.append(f"- **Severity:** {r.calibrated_severity or r.severity} (original: {r.original_severity or r.severity}; {r.severity_calibration_reason})")
                lines.append(f"- **Review Bucket:** `{r.verification_bucket}` · **CWE:** `{r.cwe or '—'}`")
                if desc:
                    lines.append("")
                    lines.append(desc)
                if obs:
                    lines.append("")
                    lines.append(obs)
                lines.append("")
            fname = sanitize_export_filename(f"strix-findings-{project_id}.md")
            return Response(
                content="\n".join(lines).encode("utf-8"),
                media_type="text/markdown; charset=utf-8",
                headers={
                    "X-Content-Type-Options": "nosniff",
                    "Content-Disposition": f'attachment; filename="{fname}"',
                },
            )
        raise HTTPException(status_code=400, detail=f"Unsupported safe export format: {fmt}")

    @router.get("/document/{doc_id}/thumbnail/{page}")
    def docs_thumbnail(
        doc_id: str,
        page: int = 1,
        authorization: str | None = Header(default=None),
    ) -> FileResponse:
        _resolve_allowed_projects(authorization, "reports:read")
        eng = _get_engine()
        raw_doc = eng.index_store.get_document(doc_id)
        if not raw_doc:
            raise HTTPException(status_code=404, detail="Document not found")
        allowed = _resolve_allowed_projects(authorization, "reports:read", target_project=raw_doc["project_id"])
        if allowed is not None and "*" not in allowed and raw_doc["project_id"] not in allowed:
            raise HTTPException(status_code=403, detail="Forbidden")
        mf_p = Path(raw_doc["manifest_path"])
        if mf_p.is_symlink() or not mf_p.is_file():
            raise HTTPException(status_code=404, detail="Document manifest missing")
        doc_dir_res = mf_p.parent.resolve()
        mf = json.loads(mf_p.read_text(encoding="utf-8"))
        thumbs = list(mf.get("thumbnails") or [])
        idx = max(0, int(page) - 1)
        if idx >= len(thumbs):
            raise HTTPException(status_code=404, detail="Thumbnail page not found")
        tp = Path(str(thumbs[idx]))
        if tp.is_symlink() or not tp.is_file():
            raise HTTPException(status_code=404, detail="Thumbnail page not found")
        try:
            tp_res = tp.resolve()
            tp_res.relative_to(doc_dir_res)
        except Exception:
            raise HTTPException(status_code=403, detail="Thumbnail path outside signed package directory")
        return FileResponse(str(tp_res), media_type="image/png", headers={"X-Content-Type-Options": "nosniff"})

    @router.get("/document/{doc_id}/verify")
    def docs_verify(
        doc_id: str,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _resolve_allowed_projects(authorization, "reports:read")
        eng = _get_engine()
        raw_doc = eng.index_store.get_document(doc_id)
        if not raw_doc:
            raise HTTPException(status_code=404, detail="Document not found")
        allowed = _resolve_allowed_projects(authorization, "reports:read", target_project=raw_doc["project_id"])
        if allowed is not None and "*" not in allowed and raw_doc["project_id"] not in allowed:
            raise HTTPException(status_code=403, detail="Forbidden")
        mf_p = Path(raw_doc["manifest_path"])
        if not mf_p.is_file():
            raise HTTPException(status_code=404, detail="Document manifest missing")
        return verify_document_manifest(mf_p, eng.key_manager)

    @router.post("/generate")
    def docs_generate(
        req: GenerateDocRequest,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        allowed = _resolve_allowed_projects(authorization, "reports:export", target_project=req.project_id)
        if allowed is not None and "*" not in allowed and req.project_id not in allowed:
            raise HTTPException(status_code=403, detail="Project export forbidden")
        pdir = _resolve_project_dir(req.project_id)
        if pdir is None:
            raise HTTPException(status_code=404, detail=f"Project not found: {req.project_id}")
        eng = _get_engine()
        rep_override = (_resolve_reports_output_root(req.project_id, pdir) / "reports") if str(req.project_id).startswith(("NATIVE:", "CTF:")) else None
        return eng.generate_project_document(
            project_id=req.project_id,
            project_dir=pdir,
            run_id=req.run_id,
            profile_id=req.profile_id,
            appearance_id=req.appearance_id,
            trigger_source="explicit_operator_regeneration",
            include_docx=req.include_docx,
            force=req.force,
            reports_dir_override=rep_override,
        )

    @router.get("/jobs")
    def docs_jobs(
        project_id: str = Query(default=""),
        state: str = Query(default=""),
        limit: int = Query(default=50, ge=1, le=200),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        allowed = _resolve_allowed_projects(authorization, "reports:read", target_project=project_id)
        eng = _get_engine()
        jobs = eng.list_jobs(project_id=project_id, state=state, limit=limit)
        if allowed is not None and "*" not in allowed:
            jobs = [j for j in jobs if j.get("project_id") in allowed]
        return {"schema_version": DOC_PLATFORM_VERSION, "count": len(jobs), "jobs": jobs}

    @router.post("/jobs/recover")
    def docs_recover_jobs(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        allowed = _resolve_allowed_projects(authorization, "reports:export")
        eng = _get_engine()
        return eng.recover_interrupted_jobs(project_resolver=_resolve_project_dir, allowed_projects=allowed)

    @router.get("/vendor/{pkg}/{filename}")
    def docs_vendor_asset(pkg: str, filename: str) -> FileResponse:
        """Serve locally vendored offline JS assets (Apache ECharts & Mozilla PDF.js) with zero external CDN."""
        allowed_files = {
            ("echarts", "echarts.min.js"): "application/javascript; charset=utf-8",
            ("pdfjs", "pdf.min.mjs"): "application/javascript; charset=utf-8",
            ("pdfjs", "pdf.worker.min.mjs"): "application/javascript; charset=utf-8",
        }
        mime = allowed_files.get((pkg, filename))
        if not mime:
            raise HTTPException(status_code=404, detail="Vendor asset not allowed")
        fp = safe_resolve_under(VENDOR_ROOT, f"{pkg}/{filename}")
        if not fp.is_file():
            raise HTTPException(status_code=404, detail="Vendor asset missing on disk")
        return FileResponse(str(fp), media_type=mime, headers={"Cache-Control": "public, max-age=86400", "X-Content-Type-Options": "nosniff"})

    # ------------------------------------------------------------------
    # Hybrid STRIX v8.2.2 — Report Designer, Live Preview & Export Studio
    # ------------------------------------------------------------------
    def _assert_project_scope(authorization: str | None, permission: str, project_id: str) -> list[str] | None:
        if not project_id or "/" in project_id or "\\" in project_id or ".." in project_id:
            raise HTTPException(status_code=400, detail="Invalid project identifier")
        allowed = _resolve_allowed_projects(authorization, permission, target_project=project_id)
        if allowed is not None and "*" not in allowed and project_id not in allowed:
            raise HTTPException(status_code=403, detail="Project access forbidden")
        return allowed

    def _serialize_designer_snapshot(snap_ent: dict[str, Any]) -> dict[str, Any]:
        from nexus.doc_platform.report_designer import _effective_severity, _red
        snap: CanonicalReportSnapshot = snap_ent["snapshot"]
        return {
            "schema_version": DOC_PLATFORM_VERSION,
            "report_designer_version": REPORT_DESIGNER_VERSION,
            "snapshot_id": snap_ent["snapshot_id"],
            "project_id": snap_ent["project_id"],
            "assessment_run_id": snap.assessment_run_id,
            "captured_at_utc": snap_ent["captured_at_utc"],
            "snapshot_sha256": snap.snapshot_sha256,
            "canonical_content_sha256": snap_ent["canonical_content_sha256"],
            "lifecycle": snap_ent["lifecycle"],
            "severity_distribution": snap.severity_distribution,
            "verification_distribution": snap.verification_distribution,
            "evidence_count": len(snap.evidence_references),
            "findings_count": len(snap.finding_records),
            "findings": [
                {
                    "finding_id": f.finding_id,
                    "title": _red(f.title, 180),
                    "severity": _effective_severity(f),
                    "original_severity": str(f.original_severity or f.severity or "info").lower(),
                    "verification_bucket": f.verification_bucket,
                    "review_status": f.review_status,
                    "cwe": f.cwe,
                    "cvss_score": f.cvss_score,
                    "has_poc": bool(f.poc_description or f.poc_script_code),
                    "affected_component": _red(f.affected_component, 140),
                    "evidence_count": len(f.evidence_references),
                    "ag12_seal_present": bool(f.ag12_seal_present),
                }
                for f in snap.finding_records
            ],
        }

    def _require_authorized_preview(preview_id: str, authorization: str | None, permission: str) -> dict[str, Any]:
        # Enforce RBAC token validity BEFORE checking preview existence (prevents enumeration)
        _resolve_allowed_projects(authorization, permission)
        if not preview_id or "/" in preview_id or "\\" in preview_id or ".." in preview_id:
            raise HTTPException(status_code=400, detail="Invalid preview identifier")
        svc = _get_designer()
        ent = svc.get_preview(preview_id)
        if ent is None:
            raise HTTPException(status_code=404, detail="Preview not found or expired")
        _assert_project_scope(authorization, permission, str(ent["project_id"]))
        return ent

    @router.get("/designer/templates")
    def designer_templates(
        thumbnails: bool = Query(default=True),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _resolve_allowed_projects(authorization, "reports:read")
        svc = _get_designer()
        return {
            "schema_version": DOC_PLATFORM_VERSION,
            "report_designer_version": REPORT_DESIGNER_VERSION,
            "templates": list_designer_templates(include_thumbnails=thumbnails),
            "profiles": list(DOCUMENT_PROFILES.values()),
            "cache_stats": svc.cache_stats(),
        }

    @router.get("/designer/stats")
    def designer_stats(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        _resolve_allowed_projects(authorization, "reports:read")
        return {"report_designer_version": REPORT_DESIGNER_VERSION, **_get_designer().cache_stats()}

    @router.get("/designer/project/{project_id}/findings")
    def designer_project_findings(
        project_id: str,
        snapshot_id: str = Query(default=""),
        refresh: bool = Query(default=False),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _assert_project_scope(authorization, "reports:read", project_id)
        pdir = _resolve_project_dir(project_id)
        if pdir is None:
            raise HTTPException(status_code=404, detail=f"Project not found: {project_id}")
        svc = _get_designer()
        if snapshot_id:
            existing = svc.get_snapshot_entry(snapshot_id)
            if existing is not None and existing["project_id"] != project_id:
                raise HTTPException(status_code=403, detail="Snapshot does not belong to requested project")
        snap_ent = svc.mint_or_get_snapshot(project_id, pdir, snapshot_id=snapshot_id, force_refresh=refresh)
        return _serialize_designer_snapshot(snap_ent)

    @router.post("/designer/project/{project_id}/snapshot/refresh")
    def designer_refresh_snapshot(
        project_id: str,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _assert_project_scope(authorization, "reports:export", project_id)
        pdir = _resolve_project_dir(project_id)
        if pdir is None:
            raise HTTPException(status_code=404, detail=f"Project not found: {project_id}")
        snap_ent = _get_designer().mint_or_get_snapshot(project_id, pdir, force_refresh=True)
        return _serialize_designer_snapshot(snap_ent)

    @router.post("/designer/preview")
    def designer_generate_preview(
        req: DesignerPreviewRequest,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _assert_project_scope(authorization, "reports:read", req.project_id)
        pdir = _resolve_project_dir(req.project_id)
        if pdir is None:
            raise HTTPException(status_code=404, detail=f"Project not found: {req.project_id}")
        svc = _get_designer()
        if req.snapshot_id:
            existing = svc.get_snapshot_entry(req.snapshot_id)
            if existing is not None and existing["project_id"] != req.project_id:
                raise HTTPException(status_code=403, detail="Snapshot does not belong to requested project")
        return svc.generate_preview(
            project_id=req.project_id,
            project_dir=pdir,
            config=req.config,
            snapshot_id=req.snapshot_id,
            client_session_id=req.client_session_id,
            include_docx=req.include_docx,
            force_refresh=req.force_refresh,
        )

    @router.get("/designer/preview/{preview_id}/pdf")
    def designer_preview_pdf(
        preview_id: str,
        authorization: str | None = Header(default=None),
    ) -> FileResponse:
        ent = _require_authorized_preview(preview_id, authorization, "reports:read")
        pdf_p = Path(ent["pdf_path"])
        if not pdf_p.is_file():
            raise HTTPException(status_code=404, detail="Preview PDF missing")
        pub = ent["public_meta"]
        return FileResponse(
            str(pdf_p),
            media_type="application/pdf",
            headers={
                "X-Content-Type-Options": "nosniff",
                "Content-Disposition": f'inline; filename="{preview_id}.pdf"',
                "X-STRIX-PDF-SHA256": str(pub.get("pdf_sha256", "")),
                "X-STRIX-Content-SHA256": str(pub.get("canonical_content_sha256", "")),
                "Cache-Control": "private, max-age=300",
            },
        )

    @router.get("/designer/preview/{preview_id}/html")
    def designer_preview_html(
        preview_id: str,
        authorization: str | None = Header(default=None),
    ) -> FileResponse:
        ent = _require_authorized_preview(preview_id, authorization, "reports:read")
        html_p = Path(ent["html_path"])
        if not html_p.is_file():
            raise HTTPException(status_code=404, detail="Preview HTML missing")
        pub = ent["public_meta"]
        return FileResponse(
            str(html_p),
            media_type="text/html; charset=utf-8",
            headers={
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'",
                "Content-Disposition": f'inline; filename="{preview_id}.html"',
                "X-STRIX-Content-SHA256": str(pub.get("canonical_content_sha256", "")),
            },
        )

    @router.get("/designer/preview/{preview_id}/docx-preview")
    def designer_preview_docx(
        preview_id: str,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _require_authorized_preview(preview_id, authorization, "reports:read")
        try:
            return _get_designer().get_docx_preview(preview_id)
        except KeyError:
            raise HTTPException(status_code=404, detail="Preview not found or expired")
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"DOCX preview failed: {exc}")

    @router.get("/designer/preview/{preview_id}/thumbnail/{page}")
    def designer_preview_thumbnail(
        preview_id: str,
        page: int = 1,
        authorization: str | None = Header(default=None),
    ) -> FileResponse:
        _require_authorized_preview(preview_id, authorization, "reports:read")
        tp = _get_designer().get_preview_thumbnail(preview_id, page)
        if tp is None or not tp.is_file():
            raise HTTPException(status_code=404, detail="Preview thumbnail page unavailable")
        return FileResponse(
            str(tp),
            media_type="image/png",
            headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "private, max-age=300"},
        )

    @router.get("/designer/export/{preview_id}")
    def designer_export_artifact(
        preview_id: str,
        fmt: str = Query(default="pdf"),
        authorization: str | None = Header(default=None),
    ) -> FileResponse:
        ent = _require_authorized_preview(preview_id, authorization, "reports:export")
        from nexus.artex_p610.defensive_guards import sanitize_export_filename
        try:
            fp, mime, raw_name, meta = _get_designer().export_artifact(preview_id, fmt)
        except KeyError:
            raise HTTPException(status_code=404, detail="Preview not found or expired")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        safe_name = sanitize_export_filename(raw_name)
        headers = {
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'",
            "Content-Disposition": f'attachment; filename="{safe_name}"',
            "X-STRIX-Artifact-SHA256": str(meta.get("sha256") or meta.get("docx_sha256") or ""),
            "X-STRIX-Content-SHA256": str(ent["public_meta"].get("canonical_content_sha256", "")),
        }
        return FileResponse(str(fp), media_type=mime, headers=headers)

    @router.post("/designer/finalize/{preview_id}")
    def designer_finalize_report(
        preview_id: str,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        """Persist an approved Designer preview as a signed, versioned report inside Documentation Studio's index."""
        ent = _require_authorized_preview(preview_id, authorization, "reports:export")
        svc = _get_designer()
        eng = _get_engine()
        filtered: CanonicalReportSnapshot = ent["filtered_snapshot"]
        config: ReportDesignConfig = ent["config"]
        lc = ent["lifecycle"]
        pid = str(ent["project_id"])
        pdir = Path(ent["project_dir"]) if ent.get("project_dir") else _resolve_project_dir(pid)
        if pdir is None or not pdir.is_dir():
            raise HTTPException(status_code=404, detail="Project directory unavailable for finalization")

        # Export all core artifacts from the exact approved preview (preserving PDF SHA-256 parity!)
        p_pdf, _, _, _ = svc.export_artifact(preview_id, "pdf")
        p_html, _, _, _ = svc.export_artifact(preview_id, "html")
        p_md, _, _, _ = svc.export_artifact(preview_id, "md")
        p_docx, _, _, _ = svc.export_artifact(preview_id, "docx")
        p_json, _, _, _ = svc.export_artifact(preview_id, "json")
        p_sarif, _, _, _ = svc.export_artifact(preview_id, "sarif")
        p_evz, _, _, _ = svc.export_artifact(preview_id, "evidence_zip")

        latest = eng.index_store.get_latest_version_info(pid, config.profile_id)
        ver = int(latest["version"]) + 1 if latest else 1
        snap_for_pub = filtered.model_copy(update={"document_version": ver})
        safe_pid_slug = _safe_project_slug(pid)
        doc_slug = f"DOC-{safe_pid_slug}-{config.profile_id}-v{ver}-{ent['public_meta']['pdf_sha256'][:8].upper()}"
        out_base = _resolve_reports_output_root(pid, pdir)
        out_dir = out_base / "documentation" / doc_slug
        out_dir.mkdir(parents=True, exist_ok=True)

        dst_pdf = out_dir / f"{doc_slug}.pdf"
        dst_html = out_dir / f"{doc_slug}.html"
        dst_md = out_dir / f"{doc_slug}.md"
        dst_docx = out_dir / f"{doc_slug}.docx"
        dst_json = out_dir / f"{doc_slug}_report_data.json"
        dst_sarif = out_dir / f"{doc_slug}.sarif.json"
        dst_evz = out_dir / f"{doc_slug}_evidence_pack.zip"
        dst_ev = out_dir / f"{doc_slug}_evidence_manifest.json"
        for src, dst in ((p_pdf, dst_pdf), (p_html, dst_html), (p_md, dst_md), (p_docx, dst_docx), (p_json, dst_json), (p_sarif, dst_sarif), (p_evz, dst_evz)):
            shutil.copy2(src, dst)
        from nexus.doc_platform.report_designer import _redact_json_obj
        dst_ev.write_text(
            json.dumps({
                "project_id": pid,
                "canonical_content_sha256": ent["public_meta"]["canonical_content_sha256"],
                "evidence_count": len(filtered.evidence_references),
                "evidence_references": [_redact_json_obj(e.model_dump()) for e in filtered.evidence_references],
            }, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

        # Thumbnail page 1 for Library compatibility
        thumbs: list[str] = []
        tp1 = svc.get_preview_thumbnail(preview_id, 1)
        if tp1 and tp1.is_file():
            dst_t1 = out_dir / "thumb_p001.png"
            shutil.copy2(tp1, dst_t1)
            thumbs.append(str(dst_t1))

        searchable = f"{pid} {config.template_id} {config.profile_id} {lc['short_badge']} " + " ".join(
            f"{f.finding_id} {f.title} {f.cwe}" for f in filtered.finding_records[:1000]
        )
        prof_title = config.report_title_override or DOCUMENT_PROFILES.get(config.profile_id, {}).get("title") or "Security Report"
        gen_status = "INTERIM_DRAFT" if lc.get("is_active_assessment") else ("PARTIAL" if filtered.is_partial_or_interrupted else "PUBLISHED")
        mf = build_and_sign_document_manifest(
            key_manager=eng.key_manager,
            snapshot=snap_for_pub,
            profile_id=config.profile_id,
            title=prof_title,
            appearance_id=config.template_id,
            pdf_path=dst_pdf,
            html_path=dst_html,
            report_data_path=dst_json,
            evidence_manifest_path=dst_ev,
            docx_path=dst_docx,
            sarif_path=dst_sarif,
            thumbnails=thumbs,
            renderer_version=str(ent["public_meta"]["engine_used"]),
            generation_status=gen_status,
            generation_reason="report_designer_finalize",
            operator="report_designer",
            searchable_summary_text=searchable,
        )
        mf["md_path"] = str(dst_md)
        mf["evidence_zip_path"] = str(dst_evz)
        doc_id = str(mf["document_id"])
        mf_path = out_dir / f"{doc_id}.manifest.json"
        mf_path.write_text(json.dumps(mf, indent=2), encoding="utf-8")
        eng.index_store.index_document_manifest(mf, manifest_path=mf_path, searchable_text=searchable)
        return {
            "ok": True,
            "document_id": doc_id,
            "version": ver,
            "lifecycle": lc,
            "pdf_sha256": ent["public_meta"]["pdf_sha256"],
            "canonical_content_sha256": ent["public_meta"]["canonical_content_sha256"],
            "manifest_path": str(mf_path),
        }

    @router.post("/designer/logo")
    def designer_upload_logo(
        req: DesignerLogoUploadRequest,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _resolve_allowed_projects(authorization, "reports:export")
        raw_b64 = str(req.content_base64 or "").strip()
        if "," in raw_b64 and raw_b64.lower().startswith("data:"):
            raw_b64 = raw_b64.split(",", 1)[1]
        if len(raw_b64) > 3 * 1024 * 1024:
            raise HTTPException(status_code=400, detail="Logo payload exceeds 2 MiB decoded limit")
        try:
            raw_bytes = base64.b64decode(raw_b64, validate=True)
        except Exception:
            raise HTTPException(status_code=400, detail="Invalid base64 image encoding")
        try:
            return save_validated_logo(req.filename, raw_bytes)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @router.get("/designer/presets")
    def designer_list_presets(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        _resolve_allowed_projects(authorization, "reports:read")
        items = _get_designer().presets.list_presets()
        return {"count": len(items), "presets": items}

    @router.post("/designer/presets")
    def designer_save_preset(
        req: DesignerPresetSaveRequest,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _resolve_allowed_projects(authorization, "reports:export")
        try:
            return _get_designer().presets.save_preset(req.name, req.config, preset_id=req.preset_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @router.patch("/designer/presets/{preset_id}")
    def designer_rename_preset(
        preset_id: str,
        req: DesignerPresetRenameRequest,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _resolve_allowed_projects(authorization, "reports:export")
        try:
            return _get_designer().presets.rename_preset(preset_id, req.name)
        except KeyError:
            raise HTTPException(status_code=404, detail="Preset not found")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @router.post("/designer/presets/{preset_id}/duplicate")
    def designer_duplicate_preset(
        preset_id: str,
        req: DesignerPresetDuplicateRequest | None = None,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _resolve_allowed_projects(authorization, "reports:export")
        try:
            return _get_designer().presets.duplicate_preset(preset_id, new_name=req.name if req else "")
        except KeyError:
            raise HTTPException(status_code=404, detail="Preset not found")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @router.delete("/designer/presets/{preset_id}")
    def designer_delete_preset(
        preset_id: str,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _resolve_allowed_projects(authorization, "reports:export")
        ok = _get_designer().presets.delete_preset(preset_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Preset not found")
        return {"ok": True, "deleted": preset_id}

    return router
