#!/usr/bin/env python3
"""
Hybrid STRIX Phase 6.6 — Additive Local Document Storage, Ed25519 Integrity Manifests,
Automatic Content-Hash Versioning & Rebuildable SQLite FTS5 Searchable Document Index
(`nexus.doc_platform.storage_and_index`).

Guarantees:
- Preserves ALL historical reports & legacy filenames untouched (strictly additive).
- Atomic writes via staging temp file + fsync + os.replace (0o640 permissions).
- Collision-resistant document IDs & safe path-traversal resolution (CWE-22).
- Ed25519-signed document integrity manifests (`document_signature_proves_vulnerability_truth=False`).
- Content-hash versioning: no-op when snapshot + profile + appearance + template unchanged;
  never overwrites or deletes historical or legal-hold versions; supports version diffs.
- Rebuildable SQLite FTS5 index (`doc_index.db`) enforcing project-level authorization BEFORE
  returning any document record or search snippet (zero cross-project search leakage).
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import sqlite3
import tempfile
from pathlib import Path
from typing import Any

from nexus.doc_platform import CANONICAL_SCHEMA_VERSION, DOC_PLATFORM_VERSION, TEMPLATE_BUNDLE_VERSION
from nexus.doc_platform.canonical_snapshot import CanonicalReportSnapshot
from nexus.enterprise_p65.evidence_assurance import Ed25519KeyManager
from nexus.enterprise_p65.rbac_and_audit import sanitize_log_value

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent.parent)))


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _atomic_write_text(path: Path, text: str, mode: int = 0o640) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.tmp.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def safe_resolve_under(base_dir: Path, rel_path: str) -> Path:
    """Strict CWE-22 path traversal guard ensuring resolved path stays strictly inside base_dir."""
    if not rel_path or "\x00" in rel_path or rel_path.startswith(("/", "\\")):
        raise ValueError("Invalid relative storage path")
    base = base_dir.resolve()
    cand = (base / rel_path).resolve()
    if cand != base and base not in cand.parents:
        raise ValueError("Path traversal attempt rejected")
    return cand


def _sanitize_fts_query(query: str) -> str:
    tokens = re.findall(r"[A-Za-z0-9_.-]{2,48}", query or "")
    if not tokens:
        return ""
    return " AND ".join(f'"{t}"' for t in tokens[:10])


class DocumentIndexStore:
    """
    Rebuildable SQLite FTS5 searchable document index & version registry.
    Never acts as an authoritative store of findings or AG-12 verdicts — strictly indexes
    published document manifests and can be rebuilt from manifests on disk at any time.
    """

    def __init__(self, db_path: Path, key_manager: Ed25519KeyManager) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.key_manager = key_manager
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(str(self.db_path), timeout=15.0)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA synchronous=NORMAL")
        con.execute("PRAGMA busy_timeout=15000")
        return con

    def _init_schema(self) -> None:
        con = self._connect()
        try:
            con.executescript(
                """
                CREATE TABLE IF NOT EXISTS documents (
                    document_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    report_type TEXT NOT NULL,
                    title TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    file_format TEXT NOT NULL,
                    file_size INTEGER NOT NULL,
                    review_summary TEXT NOT NULL,
                    integrity_status TEXT NOT NULL,
                    template_id TEXT NOT NULL,
                    appearance_id TEXT NOT NULL,
                    template_version TEXT NOT NULL,
                    generation_status TEXT NOT NULL,
                    storage_ref TEXT NOT NULL,
                    manifest_path TEXT NOT NULL,
                    snapshot_sha256 TEXT NOT NULL,
                    pdf_sha256 TEXT NOT NULL DEFAULT '',
                    html_sha256 TEXT NOT NULL DEFAULT '',
                    renderer_version TEXT NOT NULL DEFAULT '',
                    reason TEXT NOT NULL DEFAULT '',
                    legal_hold INTEGER NOT NULL DEFAULT 0,
                    is_latest INTEGER NOT NULL DEFAULT 1,
                    searchable_text TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_docs_proj ON documents(project_id, report_type, version DESC);
                CREATE INDEX IF NOT EXISTS idx_docs_snap ON documents(project_id, report_type, snapshot_sha256);
                CREATE VIRTUAL TABLE IF NOT EXISTS documents_fts USING fts5(
                    document_id UNINDEXED,
                    project_id UNINDEXED,
                    title,
                    report_type,
                    review_summary,
                    searchable_text,
                    tokenize='unicode61'
                );
                """
            )
            con.commit()
        finally:
            con.close()

    def get_latest_version_info(self, project_id: str, report_type: str) -> dict[str, Any] | None:
        con = self._connect()
        try:
            row = con.execute(
                """SELECT * FROM documents
                   WHERE project_id=? AND report_type=?
                   ORDER BY version DESC LIMIT 1""",
                (project_id, report_type),
            ).fetchone()
            return dict(row) if row else None
        finally:
            con.close()

    def find_unchanged_document(
        self,
        *,
        project_id: str,
        report_type: str,
        snapshot_sha256: str,
        appearance_id: str,
        template_version: str = TEMPLATE_BUNDLE_VERSION,
    ) -> dict[str, Any] | None:
        """Return existing published document if snapshot + profile + appearance + template are identical."""
        con = self._connect()
        try:
            row = con.execute(
                """SELECT * FROM documents
                   WHERE project_id=? AND report_type=? AND snapshot_sha256=?
                     AND appearance_id=? AND template_version=?
                     AND generation_status IN ('PUBLISHED', 'FALLBACK_GENERATED')
                   ORDER BY version DESC LIMIT 1""",
                (project_id, report_type, snapshot_sha256, appearance_id, template_version),
            ).fetchone()
            if not row:
                return None
            rec = dict(row)
            if Path(rec["storage_ref"]).is_file() and Path(rec["manifest_path"]).is_file():
                return rec
            return None
        finally:
            con.close()

    def index_document_manifest(self, manifest: dict[str, Any], *, manifest_path: Path, searchable_text: str = "") -> None:
        doc_id = str(manifest["document_id"])
        proj_id = str(manifest["project_id"])
        run_id = str(manifest.get("run_id") or "")
        rtype = str(manifest.get("report_type") or "complete_technical")
        title = str(manifest.get("title") or f"{proj_id} {rtype}")
        created = str(manifest.get("created_at_utc") or _utc_now())
        version = int(manifest.get("document_version") or 1)
        primary_pdf = str(manifest.get("pdf_path") or "")
        primary_html = str(manifest.get("html_path") or "")
        storage_ref = primary_pdf or primary_html or str(manifest_path)
        file_fmt = "pdf" if primary_pdf else ("html" if primary_html else "json")
        fsize = Path(storage_ref).stat().st_size if Path(storage_ref).is_file() else 0
        rev_sum = str(manifest.get("review_summary") or "")
        int_stat = str(manifest.get("signature_status") or "SIGNED_INTACT")
        tmpl_id = str(manifest.get("template_id") or rtype)
        app_id = str(manifest.get("appearance_id") or "enterprise_navy")
        tmpl_ver = str(manifest.get("template_version") or TEMPLATE_BUNDLE_VERSION)
        gen_stat = str(manifest.get("generation_status") or "PUBLISHED")
        snap_sha = str(manifest.get("snapshot_sha256") or "")
        pdf_sha = str(manifest.get("pdf_sha256") or "")
        html_sha = str(manifest.get("html_sha256") or "")
        rend_ver = str(manifest.get("renderer_version") or "")
        reason = str(manifest.get("generation_reason") or "automatic")
        lhold = 1 if manifest.get("legal_hold") else 0
        # Cap indexed searchable text cleanly (never index raw secrets)
        safe_text = sanitize_log_value(searchable_text or "", max_len=24000)

        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            con.execute(
                "UPDATE documents SET is_latest=0 WHERE project_id=? AND report_type=? AND document_id!=?",
                (proj_id, rtype, doc_id),
            )
            con.execute(
                """INSERT OR REPLACE INTO documents
                   (document_id, project_id, run_id, report_type, title, created_at_utc, version,
                    file_format, file_size, review_summary, integrity_status, template_id,
                    appearance_id, template_version, generation_status, storage_ref, manifest_path,
                    snapshot_sha256, pdf_sha256, html_sha256, renderer_version, reason, legal_hold,
                    is_latest, searchable_text)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)""",
                (
                    doc_id, proj_id, run_id, rtype, title, created, version,
                    file_fmt, fsize, rev_sum, int_stat, tmpl_id,
                    app_id, tmpl_ver, gen_stat, storage_ref, str(manifest_path),
                    snap_sha, pdf_sha, html_sha, rend_ver, reason, lhold, safe_text,
                ),
            )
            con.execute("DELETE FROM documents_fts WHERE document_id=?", (doc_id,))
            con.execute(
                "INSERT INTO documents_fts (document_id, project_id, title, report_type, review_summary, searchable_text) VALUES (?, ?, ?, ?, ?, ?)",
                (doc_id, proj_id, title, rtype, rev_sum, safe_text),
            )
            con.commit()
        except Exception:
            con.rollback()
            raise
        finally:
            con.close()

    def rebuild_index_from_manifests(self, search_roots: list[Path]) -> dict[str, Any]:
        """Rebuild the entire SQLite FTS5 index deterministically from document_manifest.json files on disk."""
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            con.execute("DELETE FROM documents")
            con.execute("DELETE FROM documents_fts")
            con.commit()
        finally:
            con.close()

        rebuilt = 0
        errors = 0
        # Deduplicate preferring immutable versions/ manifests over mutable top-level aliases,
        # then index strictly ascending by (project_id, report_type, version, created_at_utc)
        # so the latest version always holds is_latest=1 and points to its immutable version dir.
        by_doc_id: dict[str, tuple[bool, Path, dict[str, Any]]] = {}
        for root in search_roots:
            if not root.is_dir():
                continue
            for mf in sorted(root.rglob("document_manifest.json")):
                try:
                    data = json.loads(mf.read_text(encoding="utf-8"))
                    did = str(data.get("document_id") or "")
                    if not did:
                        continue
                    is_versioned = "versions" in mf.parts
                    prev = by_doc_id.get(did)
                    if prev is None or (is_versioned and not prev[0]):
                        by_doc_id[did] = (is_versioned, mf, data)
                except Exception:
                    errors += 1

        ordered = sorted(
            by_doc_id.values(),
            key=lambda item: (
                str(item[2].get("project_id") or ""),
                str(item[2].get("report_type") or ""),
                int(item[2].get("document_version") or 1),
                str(item[2].get("created_at_utc") or ""),
            ),
        )
        for _, mf, data in ordered:
            try:
                stext = str(data.get("searchable_summary_text") or "")
                self.index_document_manifest(data, manifest_path=mf, searchable_text=stext)
                rebuilt += 1
            except Exception:
                errors += 1
        return {"ok": True, "rebuilt_documents": rebuilt, "errors": errors}

    def list_documents(
        self,
        *,
        project_id: str = "",
        report_type: str = "",
        status: str = "",
        allowed_projects: list[str] | None = None,
        latest_only: bool = False,
        limit: int = 25,
        offset: int = 0,
    ) -> dict[str, Any]:
        lim = max(1, min(200, int(limit)))
        off = max(0, int(offset))
        where: list[str] = []
        params: list[Any] = []
        if project_id:
            where.append("project_id=?")
            params.append(project_id)
        if report_type:
            where.append("report_type=?")
            params.append(report_type)
        if status:
            where.append("generation_status=?")
            params.append(status)
        if latest_only:
            where.append("is_latest=1")
        if allowed_projects is not None and "*" not in allowed_projects:
            if not allowed_projects:
                return {"total": 0, "limit": lim, "offset": off, "items": []}
            ph = ",".join("?" for _ in allowed_projects)
            where.append(f"project_id IN ({ph})")
            params.extend(allowed_projects)
        wsql = ("WHERE " + " AND ".join(where)) if where else ""
        con = self._connect()
        try:
            total = con.execute(f"SELECT COUNT(*) FROM documents {wsql}", params).fetchone()[0]
            rows = con.execute(
                f"""SELECT document_id, project_id, run_id, report_type, title, created_at_utc, version,
                           file_format, file_size, review_summary, integrity_status, template_id,
                           appearance_id, template_version, generation_status, storage_ref, manifest_path,
                           snapshot_sha256, pdf_sha256, html_sha256, renderer_version, reason, legal_hold, is_latest
                    FROM documents {wsql}
                    ORDER BY created_at_utc DESC, version DESC
                    LIMIT ? OFFSET ?""",
                [*params, lim, off],
            ).fetchall()
            return {"total": int(total), "limit": lim, "offset": off, "items": [dict(r) for r in rows]}
        finally:
            con.close()

    def search_documents(
        self,
        query: str,
        *,
        project_id: str = "",
        allowed_projects: list[str] | None = None,
        limit: int = 25,
        offset: int = 0,
    ) -> dict[str, Any]:
        """
        Paginated SQLite FTS5 search strictly enforcing project-level authorization
        BEFORE returning any matching document or text snippet.
        """
        lim = max(1, min(100, int(limit)))
        off = max(0, int(offset))
        fts_q = _sanitize_fts_query(query)
        if not fts_q:
            return {"query": query, "total": 0, "limit": lim, "offset": off, "items": []}
        if allowed_projects is not None and "*" not in allowed_projects and not allowed_projects:
            return {"query": query, "total": 0, "limit": lim, "offset": off, "items": []}

        where = ["documents_fts MATCH ?"]
        params: list[Any] = [fts_q]
        if project_id:
            where.append("d.project_id=?")
            params.append(project_id)
        if allowed_projects is not None and "*" not in allowed_projects:
            ph = ",".join("?" for _ in allowed_projects)
            where.append(f"d.project_id IN ({ph})")
            params.extend(allowed_projects)

        wsql = " AND ".join(where)
        con = self._connect()
        try:
            total = con.execute(
                f"SELECT COUNT(*) FROM documents_fts JOIN documents d ON d.document_id = documents_fts.document_id WHERE {wsql}",
                params,
            ).fetchone()[0]
            rows = con.execute(
                f"""SELECT d.document_id, d.project_id, d.run_id, d.report_type, d.title,
                           d.created_at_utc, d.version, d.file_format, d.file_size,
                           d.review_summary, d.integrity_status, d.template_id, d.appearance_id,
                           d.generation_status, d.snapshot_sha256, d.is_latest,
                           snippet(documents_fts, 5, '[', ']', '...', 18) AS snippet
                    FROM documents_fts
                    JOIN documents d ON d.document_id = documents_fts.document_id
                    WHERE {wsql}
                    ORDER BY bm25(documents_fts), d.created_at_utc DESC
                    LIMIT ? OFFSET ?""",
                [*params, lim, off],
            ).fetchall()
            return {"query": query, "total": int(total), "limit": lim, "offset": off, "items": [dict(r) for r in rows]}
        finally:
            con.close()

    def get_document(self, document_id: str, *, allowed_projects: list[str] | None = None) -> dict[str, Any] | None:
        con = self._connect()
        try:
            row = con.execute("SELECT * FROM documents WHERE document_id=?", (document_id,)).fetchone()
            if not row:
                return None
            rec = dict(row)
            if allowed_projects is not None and "*" not in allowed_projects:
                if rec["project_id"] not in allowed_projects:
                    return None
            return rec
        finally:
            con.close()

    def set_legal_hold(self, document_id: str, *, hold: bool = True) -> dict[str, Any]:
        con = self._connect()
        try:
            row = con.execute("SELECT manifest_path FROM documents WHERE document_id=?", (document_id,)).fetchone()
            if not row:
                return {"ok": False, "error": "document_not_found"}
            con.execute("UPDATE documents SET legal_hold=? WHERE document_id=?", (1 if hold else 0, document_id))
            con.commit()
            mp = Path(row["manifest_path"])
            if mp.is_file():
                mf = json.loads(mp.read_text(encoding="utf-8"))
                mf["legal_hold"] = bool(hold)
                _atomic_write_text(mp, json.dumps(mf, indent=2))
            return {"ok": True, "document_id": document_id, "legal_hold": bool(hold)}
        finally:
            con.close()

    def delete_document(self, document_id: str, *, remove_files: bool = False) -> dict[str, Any]:
        """Remove a document index entry (and optional versioned files) unless legal_hold is active."""
        con = self._connect()
        try:
            row = con.execute(
                "SELECT document_id, legal_hold, manifest_path FROM documents WHERE document_id=?",
                (document_id,),
            ).fetchone()
            if not row:
                return {"ok": False, "deleted": False, "reason": "document_not_found"}
            if int(row["legal_hold"] or 0) != 0:
                return {"ok": False, "deleted": False, "document_id": document_id, "reason": "legal_hold_active"}
            mf_p = Path(str(row["manifest_path"] or ""))
            extra_paths: list[Path] = []
            if remove_files and mf_p.is_file():
                try:
                    mf_obj = json.loads(mf_p.read_text(encoding="utf-8"))
                    for col in ("pdf_path", "html_path", "report_data_path"):
                        val = str(mf_obj.get(col) or "")
                        if val:
                            extra_paths.append(Path(val))
                except Exception:
                    pass
                extra_paths.append(mf_p)
            con.execute("BEGIN IMMEDIATE")
            con.execute("DELETE FROM documents WHERE document_id=?", (document_id,))
            con.execute("DELETE FROM documents_fts WHERE document_id=?", (document_id,))
            con.commit()
            if remove_files:
                for p in extra_paths:
                    if p.is_file() and "versions" in p.parts:
                        try:
                            p.unlink()
                        except OSError:
                            pass
            return {"ok": True, "deleted": True, "document_id": document_id}
        finally:
            con.close()

    def storage_statistics(self, *, allowed_projects: list[str] | None = None) -> dict[str, Any]:
        where = []
        params: list[Any] = []
        if allowed_projects is not None and "*" not in allowed_projects:
            if not allowed_projects:
                return {
                    "indexed_documents": 0,
                    "projects_with_documents": 0,
                    "total_indexed_bytes": 0,
                    "total_indexed_mib": 0.0,
                    "by_report_type": {},
                    "index_db_size_bytes": self.db_path.stat().st_size if self.db_path.is_file() else 0,
                }
            placeholders = ",".join("?" for _ in allowed_projects)
            where.append(f"project_id IN ({placeholders})")
            params.extend(allowed_projects)
        wsql = (" WHERE " + " AND ".join(where)) if where else ""
        con = self._connect()
        try:
            agg = con.execute(
                f"SELECT COUNT(*) AS cnt, COUNT(DISTINCT project_id) AS prj_cnt, COALESCE(SUM(file_size), 0) AS total_bytes FROM documents{wsql}",
                params,
            ).fetchone()
            type_rows = con.execute(
                f"SELECT report_type, COUNT(*) AS cnt FROM documents{wsql} GROUP BY report_type",
                params,
            ).fetchall()
            total_bytes = int(agg["total_bytes"] or 0) if agg else 0
            return {
                "indexed_documents": int(agg["cnt"] or 0) if agg else 0,
                "projects_with_documents": int(agg["prj_cnt"] or 0) if agg else 0,
                "total_indexed_bytes": total_bytes,
                "total_indexed_mib": round(total_bytes / (1024 * 1024), 3),
                "by_report_type": {str(r["report_type"]): int(r["cnt"]) for r in type_rows},
                "index_db_size_bytes": self.db_path.stat().st_size if self.db_path.is_file() else 0,
            }
        finally:
            con.close()

    def compare_versions(self, doc_id_a: str, doc_id_b: str, *, allowed_projects: list[str] | None = None) -> dict[str, Any]:
        """Read-only comparison of two document versions (snapshot & finding/verification diffs)."""
        a = self.get_document(doc_id_a, allowed_projects=allowed_projects)
        b = self.get_document(doc_id_b, allowed_projects=allowed_projects)
        if not a or not b:
            return {"ok": False, "error": "one_or_both_documents_not_found_or_unauthorized"}
        if a["project_id"] != b["project_id"]:
            return {"ok": False, "error": "cross_project_comparison_forbidden"}

        def _load_snap(doc: dict[str, Any]) -> dict[str, Any]:
            mp = Path(doc["manifest_path"])
            if not mp.is_file():
                return {}
            mf = json.loads(mp.read_text(encoding="utf-8"))
            rd = Path(mf.get("report_data_path") or "")
            return json.loads(rd.read_text(encoding="utf-8")) if rd.is_file() else {}

        sa = _load_snap(a)
        sb = _load_snap(b)
        fa = {f["finding_id"]: f for f in (sa.get("finding_records") or [])}
        fb = {f["finding_id"]: f for f in (sb.get("finding_records") or [])}
        added = sorted(set(fb) - set(fa))
        removed = sorted(set(fa) - set(fb))
        status_changed = [
            {
                "finding_id": fid,
                "before": fa[fid].get("verification_bucket"),
                "after": fb[fid].get("verification_bucket"),
                "severity": fb[fid].get("severity"),
            }
            for fid in sorted(set(fa) & set(fb))
            if fa[fid].get("verification_bucket") != fb[fid].get("verification_bucket")
        ]
        return {
            "ok": True,
            "project_id": a["project_id"],
            "from_document": {"document_id": a["document_id"], "version": a["version"], "snapshot_sha256": a["snapshot_sha256"], "template_id": a["template_id"], "appearance_id": a["appearance_id"], "created_at_utc": a["created_at_utc"]},
            "to_document": {"document_id": b["document_id"], "version": b["version"], "snapshot_sha256": b["snapshot_sha256"], "template_id": b["template_id"], "appearance_id": b["appearance_id"], "created_at_utc": b["created_at_utc"]},
            "snapshot_changed": a["snapshot_sha256"] != b["snapshot_sha256"],
            "template_or_appearance_changed": (a["template_id"] != b["template_id"]) or (a["appearance_id"] != b["appearance_id"]) or (a["template_version"] != b["template_version"]),
            "findings_added": added,
            "findings_removed": removed,
            "verification_state_changes": status_changed,
            "severity_before": sa.get("severity_distribution") or {},
            "severity_after": sb.get("severity_distribution") or {},
            "verification_before": sa.get("verification_distribution") or {},
            "verification_after": sb.get("verification_distribution") or {},
        }


def build_and_sign_document_manifest(
    *,
    key_manager: Ed25519KeyManager,
    snapshot: CanonicalReportSnapshot,
    profile_id: str,
    title: str,
    appearance_id: str,
    pdf_path: Path | None,
    html_path: Path | None,
    report_data_path: Path,
    evidence_manifest_path: Path,
    docx_path: Path | None = None,
    sarif_path: Path | None = None,
    thumbnails: list[str] | None = None,
    renderer_version: str = "weasyprint-70.0",
    generation_status: str = "PUBLISHED",
    generation_reason: str = "automatic_completion",
    operator: str = "strix_autodoc",
    searchable_summary_text: str = "",
) -> dict[str, Any]:
    """Build and Ed25519-sign a document-level integrity manifest (never claiming vulnerability truth)."""
    pdf_sha = _sha256_file(pdf_path) if (pdf_path and pdf_path.is_file()) else ""
    html_sha = _sha256_file(html_path) if (html_path and html_path.is_file()) else ""
    data_sha = _sha256_file(report_data_path) if report_data_path.is_file() else ""
    ev_sha = _sha256_file(evidence_manifest_path) if evidence_manifest_path.is_file() else ""
    docx_sha = _sha256_file(docx_path) if (docx_path and docx_path.is_file()) else ""
    sarif_sha = _sha256_file(sarif_path) if (sarif_path and sarif_path.is_file()) else ""

    doc_id = f"DOC-{snapshot.project_id[:14]}-{profile_id[:10].upper()}-V{snapshot.document_version:03d}-{snapshot.snapshot_sha256[:8].upper()}"
    rev_sum = (
        f"total={len(snapshot.finding_records)}, "
        f"confirmed={snapshot.verification_distribution.get('confirmed', 0)}, "
        f"unverified={snapshot.verification_distribution.get('unverified', 0)}, "
        f"inconclusive={snapshot.verification_distribution.get('inconclusive', 0)}, "
        f"false_positive={snapshot.verification_distribution.get('false_positive', 0)}"
    )

    core_payload = {
        "schema_version": CANONICAL_SCHEMA_VERSION,
        "document_id": doc_id,
        "project_id": snapshot.project_id,
        "run_id": snapshot.assessment_run_id,
        "report_id": snapshot.report_id,
        "report_type": profile_id,
        "title": title,
        "document_version": snapshot.document_version,
        "snapshot_sha256": snapshot.snapshot_sha256,
        "pdf_sha256": pdf_sha,
        "html_sha256": html_sha,
        "report_data_sha256": data_sha,
        "evidence_manifest_sha256": ev_sha,
        "docx_sha256": docx_sha,
        "sarif_sha256": sarif_sha,
        "template_id": profile_id,
        "appearance_id": appearance_id,
        "template_version": snapshot.template_version,
        "created_at_utc": _utc_now(),
        "renderer_version": renderer_version,
        "generation_status": generation_status,
        "generation_reason": generation_reason,
        "source_record_identifiers": snapshot.source_record_identifiers,
        "review_summary": rev_sum,
        "evidence_integrity_summary": snapshot.evidence_integrity_status,
        "document_signature_proves_vulnerability_truth": False,
        "certification_claimed": False,
        "ag12_authority_preserved": True,
    }
    sig = key_manager.sign_bytes(_canonical_json_bytes(core_payload), operator=operator)
    return {
        **core_payload,
        "pdf_path": str(pdf_path) if pdf_path else "",
        "html_path": str(html_path) if html_path else "",
        "report_data_path": str(report_data_path),
        "evidence_manifest_path": str(evidence_manifest_path),
        "docx_path": str(docx_path) if docx_path else "",
        "sarif_path": str(sarif_path) if sarif_path else "",
        "thumbnails": list(thumbnails or []),
        "legal_hold": False,
        "signature_status": "ED25519_SIGNED_INTACT",
        "signature": sig,
        "searchable_summary_text": searchable_summary_text[:16000],
    }


def verify_document_manifest(manifest_path: Path, key_manager: Ed25519KeyManager) -> dict[str, Any]:
    """Verify both Ed25519 signature and on-disk SHA-256 hashes of a stored document manifest."""
    if not manifest_path.is_file():
        return {"valid": False, "status": "MANIFEST_MISSING", "errors": ["manifest_file_missing"]}
    try:
        mf = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return {"valid": False, "status": "MANIFEST_CORRUPTED", "errors": [str(exc)]}

    errors: list[str] = []
    # Reconstruct signed core payload
    core_keys = (
        "schema_version", "document_id", "project_id", "run_id", "report_id", "report_type",
        "title", "document_version", "snapshot_sha256", "pdf_sha256", "html_sha256",
        "report_data_sha256", "evidence_manifest_sha256", "docx_sha256", "sarif_sha256",
        "template_id", "appearance_id", "template_version", "created_at_utc", "renderer_version",
        "generation_status", "generation_reason", "source_record_identifiers", "review_summary",
        "evidence_integrity_summary", "document_signature_proves_vulnerability_truth",
        "certification_claimed", "ag12_authority_preserved",
    )
    core_payload = {k: mf.get(k) for k in core_keys}
    sig = mf.get("signature") or {}
    sig_v = key_manager.verify_bytes(_canonical_json_bytes(core_payload), sig)
    if not sig_v.get("signature_valid"):
        errors.append("ed25519_signature_invalid:" + ",".join(sig_v.get("failure_reasons") or []))

    # Verify artifact hashes on disk
    for pkey, skey in (
        ("pdf_path", "pdf_sha256"),
        ("html_path", "html_sha256"),
        ("report_data_path", "report_data_sha256"),
        ("evidence_manifest_path", "evidence_manifest_sha256"),
        ("docx_path", "docx_sha256"),
        ("sarif_path", "sarif_sha256"),
    ):
        expected = str(mf.get(skey) or "")
        path_s = str(mf.get(pkey) or "")
        if not expected:
            continue
        p = Path(path_s)
        if not p.is_file():
            errors.append(f"missing_artifact:{pkey}")
        elif _sha256_file(p) != expected:
            errors.append(f"hash_mismatch:{pkey}")

    return {
        "valid": len(errors) == 0,
        "status": "ED25519_SIGNED_INTACT" if not errors else "TAMPERED_OR_INCOMPLETE",
        "document_id": mf.get("document_id"),
        "project_id": mf.get("project_id"),
        "signature_valid": bool(sig_v.get("signature_valid")),
        "key_id": sig.get("key_id"),
        "document_signature_proves_vulnerability_truth": False,
        "errors": errors,
    }
