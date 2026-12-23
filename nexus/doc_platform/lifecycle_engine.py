#!/usr/bin/env python3
"""
Hybrid STRIX Phase 6.6 — Bounded, Idempotent, Recoverable Automatic Documentation
Lifecycle Engine (`nexus.doc_platform.lifecycle_engine`).

Implements:
- Full Section 7 state machine:
  PENDING -> ASSEMBLING -> VALIDATING -> RENDERING -> VERIFYING -> PUBLISHED
  plus FAILED, RETRY_PENDING, INTERRUPTED, CANCELLED, FALLBACK_GENERATED.
- Deterministic idempotent job IDs derived from (project_id, run_id, profile, appearance, snapshot_sha256).
- Debounced review-update consolidation (prevents duplicate floods).
- Bounded on-demand ThreadPoolExecutor(max_workers=2) — ZERO permanent background daemons!
- Non-blocking assessment exit integration (`blocking=False`) that never fails CLI/executor shutdown.
- Automatic preservation of existing legacy reports & automatic SARIF 2.1.0 + validation bundle sync.
- Clean interrupted-job recovery (`recover_interrupted_jobs()`) and signed audit logging.
"""
from __future__ import annotations

import atexit
import concurrent.futures
import datetime
import fcntl
import hashlib
import json
import os
import shutil
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from nexus.doc_platform import DOC_PLATFORM_VERSION, TEMPLATE_BUNDLE_VERSION
from nexus.doc_platform.canonical_snapshot import CanonicalReportSnapshot, build_canonical_snapshot
from nexus.doc_platform.pdf_renderer import (
    DOCUMENT_APPEARANCES,
    DOCUMENT_PROFILES,
    render_docx_from_snapshot,
    render_pdf_from_snapshot,
    render_pdf_thumbnails,
)
from nexus.doc_platform.storage_and_index import (
    DocumentIndexStore,
    _atomic_write_text,
    build_and_sign_document_manifest,
    verify_document_manifest,
)
from nexus.enterprise_p65.compliance_and_risk import export_report_to_sarif_210
from nexus.enterprise_p65.evidence_assurance import Ed25519KeyManager
from nexus.enterprise_p65.rbac_and_audit import EnterpriseAuditLedger

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent.parent)))

VALID_JOB_STATES = frozenset({
    "PENDING",
    "ASSEMBLING",
    "VALIDATING",
    "RENDERING",
    "VERIFYING",
    "PUBLISHED",
    "FAILED",
    "RETRY_PENDING",
    "INTERRUPTED",
    "CANCELLED",
    "FALLBACK_GENERATED",
})

_WORKER_LOCK = threading.Lock()
_WORKER_POOL: concurrent.futures.ThreadPoolExecutor | None = None


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _get_bounded_pool() -> concurrent.futures.ThreadPoolExecutor:
    global _WORKER_POOL
    with _WORKER_LOCK:
        if _WORKER_POOL is None:
            _WORKER_POOL = concurrent.futures.ThreadPoolExecutor(
                max_workers=2,
                thread_name_prefix="strix-doc-worker",
            )
        return _WORKER_POOL


def shutdown_doc_workers(*, wait: bool = False) -> None:
    global _WORKER_POOL
    with _WORKER_LOCK:
        if _WORKER_POOL is not None:
            try:
                _WORKER_POOL.shutdown(wait=wait, cancel_futures=not wait)
            except Exception:
                pass
            _WORKER_POOL = None


atexit.register(shutdown_doc_workers, wait=False)


def _default_doc_state_root() -> Path:
    env_p = os.environ.get("STRIX_P66_DOC_STATE_ROOT", "").strip()
    if env_p:
        return Path(env_p)
    p65 = os.environ.get("STRIX_P65_ENTERPRISE_ROOT", "").strip()
    if p65:
        return Path(p65) / "doc_platform"
    proj_root = os.environ.get("STRIX_PROJECTS_ROOT", "").strip()
    if proj_root:
        return Path(proj_root) / "_doc_platform_state"
    return STRIX_HOME / "enterprise_p65_state" / "doc_platform"


def _default_key_dir(state_root: Path) -> Path:
    # Resolve deterministically relative to state_root so multi-process callers
    # sharing the same doc_platform state_root always use the identical Ed25519 key directory,
    # independent of whether STRIX_P65_ENTERPRISE_ROOT is set in the caller's environment.
    if state_root.name == "doc_platform":
        return state_root.parent / "keys"
    return state_root / "keys"


class DocumentationLifecycleEngine:
    """Bounded, idempotent, recoverable documentation generation & publication engine."""

    def __init__(
        self,
        *,
        state_root: Path | None = None,
        key_manager: Ed25519KeyManager | None = None,
        audit_ledger: EnterpriseAuditLedger | None = None,
        max_retries: int = 2,
        debounce_seconds: float = 2.0,
    ) -> None:
        self.state_root = Path(state_root) if state_root else _default_doc_state_root()
        self.state_root.mkdir(parents=True, exist_ok=True)
        self.key_manager = key_manager or Ed25519KeyManager(_default_key_dir(self.state_root))
        self.audit_ledger = audit_ledger or EnterpriseAuditLedger(self.state_root / "doc_audit.db", self.key_manager)
        self.index_store = DocumentIndexStore(self.state_root / "doc_index.db", self.key_manager)
        self.jobs_db = self.state_root / "doc_jobs.db"
        self.max_retries = max(0, min(3, int(max_retries)))
        self.debounce_seconds = max(0.0, float(debounce_seconds))
        self._debounce_map: dict[str, float] = {}
        self._debounce_lock = threading.Lock()
        self._active_jobs_lock = threading.Lock()
        self._active_job_ids: set[str] = set()
        self._init_jobs_db()

    def _connect_jobs(self) -> sqlite3.Connection:
        con = sqlite3.connect(str(self.jobs_db), timeout=15.0)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA synchronous=NORMAL")
        con.execute("PRAGMA busy_timeout=15000")
        return con

    def _init_jobs_db(self) -> None:
        con = self._connect_jobs()
        try:
            con.executescript(
                """
                CREATE TABLE IF NOT EXISTS doc_jobs (
                    job_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    report_type TEXT NOT NULL,
                    appearance_id TEXT NOT NULL,
                    trigger_source TEXT NOT NULL,
                    snapshot_sha256 TEXT NOT NULL DEFAULT '',
                    document_id TEXT NOT NULL DEFAULT '',
                    state TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    max_retries INTEGER NOT NULL DEFAULT 2,
                    error_message TEXT NOT NULL DEFAULT '',
                    fallback_used INTEGER NOT NULL DEFAULT 0,
                    created_at_utc TEXT NOT NULL,
                    updated_at_utc TEXT NOT NULL,
                    duration_ms REAL NOT NULL DEFAULT 0.0,
                    state_history_json TEXT NOT NULL DEFAULT '[]'
                );
                CREATE INDEX IF NOT EXISTS idx_jobs_proj ON doc_jobs(project_id, updated_at_utc DESC);
                CREATE INDEX IF NOT EXISTS idx_jobs_state ON doc_jobs(state, updated_at_utc DESC);
                """
            )
            con.commit()
        finally:
            con.close()

    def _transition_job(
        self,
        job_id: str,
        new_state: str,
        *,
        error_message: str = "",
        document_id: str = "",
        snapshot_sha256: str = "",
        fallback_used: bool | None = None,
        duration_ms: float | None = None,
        inc_attempts: bool = False,
    ) -> None:
        if new_state not in VALID_JOB_STATES:
            raise ValueError(f"Invalid job state: {new_state}")
        now = _utc_now()
        con = self._connect_jobs()
        try:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute("SELECT state_history_json, attempts, fallback_used, duration_ms, document_id, snapshot_sha256 FROM doc_jobs WHERE job_id=?", (job_id,)).fetchone()
            if not row:
                con.rollback()
                return
            hist = json.loads(row["state_history_json"] or "[]")
            hist.append({"state": new_state, "at_utc": now})
            attempts = int(row["attempts"]) + (1 if inc_attempts else 0)
            fb = int(row["fallback_used"]) if fallback_used is None else (1 if fallback_used else 0)
            dur = float(row["duration_ms"]) if duration_ms is None else round(float(duration_ms), 2)
            did = document_id or str(row["document_id"] or "")
            ssha = snapshot_sha256 or str(row["snapshot_sha256"] or "")
            con.execute(
                """UPDATE doc_jobs
                   SET state=?, attempts=?, error_message=?, document_id=?, snapshot_sha256=?,
                       fallback_used=?, duration_ms=?, updated_at_utc=?, state_history_json=?
                   WHERE job_id=?""",
                (new_state, attempts, error_message[:1000], did, ssha, fb, dur, now, json.dumps(hist), job_id),
            )
            con.commit()
        finally:
            con.close()

    def create_or_get_job(
        self,
        *,
        project_id: str,
        run_id: str,
        profile_id: str,
        appearance_id: str,
        trigger_source: str,
        snapshot_sha256: str,
        document_version: int,
    ) -> tuple[str, bool, dict[str, Any]]:
        """Deterministic idempotent job ID derived from (project, run, profile, appearance, version, snapshot)."""
        raw = f"{project_id}|{run_id}|{profile_id}|{appearance_id}|{document_version}|{snapshot_sha256}|{TEMPLATE_BUNDLE_VERSION}"
        job_id = f"DJOB-{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:14].upper()}"
        now = _utc_now()
        con = self._connect_jobs()
        try:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute("SELECT * FROM doc_jobs WHERE job_id=?", (job_id,)).fetchone()
            if row:
                existing = dict(row)
                con.rollback()
                return job_id, True, existing
            hist = json.dumps([{"state": "PENDING", "at_utc": now}])
            con.execute(
                """INSERT INTO doc_jobs
                   (job_id, project_id, run_id, report_type, appearance_id, trigger_source,
                    snapshot_sha256, state, attempts, max_retries, created_at_utc, updated_at_utc, state_history_json)
                   VALUES (?, ?, ?, ?, ?, ?, ?, 'PENDING', 0, ?, ?, ?, ?)""",
                (job_id, project_id, run_id, profile_id, appearance_id, trigger_source, snapshot_sha256, self.max_retries, now, now, hist),
            )
            con.commit()
            row2 = con.execute("SELECT * FROM doc_jobs WHERE job_id=?", (job_id,)).fetchone()
            return job_id, False, dict(row2)
        finally:
            con.close()

    def reconcile_stale_inflight_jobs(self, *, stale_after_sec: float = 300.0) -> int:
        """Mark orphaned in-flight jobs older than stale_after_sec (and not active in-process) as INTERRUPTED."""
        now_dt = datetime.datetime.now(datetime.timezone.utc)
        con = self._connect_jobs()
        try:
            rows = con.execute(
                "SELECT job_id, updated_at_utc FROM doc_jobs WHERE state IN ('PENDING','ASSEMBLING','VALIDATING','RENDERING','VERIFYING')"
            ).fetchall()
        finally:
            con.close()
        with self._active_jobs_lock:
            active_copy = set(self._active_job_ids)
        count = 0
        for r in rows:
            jid = str(r["job_id"])
            if jid in active_copy:
                continue
            raw_ts = str(r["updated_at_utc"] or "").strip()
            try:
                upd_dt = datetime.datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
                if upd_dt.tzinfo is None:
                    upd_dt = upd_dt.replace(tzinfo=datetime.timezone.utc)
                age_sec = (now_dt - upd_dt).total_seconds()
            except Exception:
                age_sec = float(stale_after_sec) + 1.0
            if age_sec >= float(stale_after_sec):
                self._transition_job(jid, "INTERRUPTED", error_message="stale_inflight_job_interrupted")
                count += 1
        return count

    def list_jobs(self, *, project_id: str = "", state: str = "", limit: int = 50) -> list[dict[str, Any]]:
        try:
            self.reconcile_stale_inflight_jobs(stale_after_sec=300.0)
        except Exception:
            pass
        lim = max(1, min(200, int(limit)))
        where: list[str] = []
        params: list[Any] = []
        if project_id:
            where.append("project_id=?")
            params.append(project_id)
        if state:
            where.append("state=?")
            params.append(state)
        wsql = ("WHERE " + " AND ".join(where)) if where else ""
        con = self._connect_jobs()
        try:
            rows = con.execute(
                f"SELECT * FROM doc_jobs {wsql} ORDER BY updated_at_utc DESC LIMIT ?",
                [*params, lim],
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                try:
                    d["state_history"] = json.loads(d.pop("state_history_json") or "[]")
                except Exception:
                    d["state_history"] = []
                out.append(d)
            return out
        finally:
            con.close()

    def mark_interrupted_jobs(self) -> int:
        """Detect any in-flight jobs left behind by a worker crash or restart and mark them INTERRUPTED."""
        in_flight = ("PENDING", "ASSEMBLING", "VALIDATING", "RENDERING", "VERIFYING")
        con = self._connect_jobs()
        try:
            rows = con.execute(
                "SELECT job_id FROM doc_jobs WHERE state IN ('PENDING','ASSEMBLING','VALIDATING','RENDERING','VERIFYING')"
            ).fetchall()
        finally:
            con.close()
        count = 0
        for r in rows:
            self._transition_job(str(r["job_id"]), "INTERRUPTED", error_message="worker_interrupted_before_publish")
            count += 1
        return count

    def cancel_job(self, job_id: str) -> dict[str, Any]:
        con = self._connect_jobs()
        try:
            row = con.execute("SELECT state FROM doc_jobs WHERE job_id=?", (job_id,)).fetchone()
            if not row:
                return {"ok": False, "error": "job_not_found"}
            if row["state"] in ("PUBLISHED", "FALLBACK_GENERATED"):
                return {"ok": False, "error": "cannot_cancel_published_job"}
        finally:
            con.close()
        self._transition_job(job_id, "CANCELLED", error_message="cancelled_by_operator")
        return {"ok": True, "job_id": job_id, "state": "CANCELLED"}

    def recover_interrupted_jobs(
        self,
        project_resolver: Any | None = None,
        *,
        allowed_projects: list[str] | None = None,
    ) -> dict[str, Any]:
        """Recover INTERRUPTED or RETRY_PENDING jobs within bounded max_retries and optional RBAC project scope."""
        try:
            self.reconcile_stale_inflight_jobs(stale_after_sec=300.0)
        except Exception:
            pass
        if allowed_projects is not None and "*" not in allowed_projects and not allowed_projects:
            return {"ok": True, "candidates": 0, "recovered": 0, "failed": 0}
        con = self._connect_jobs()
        try:
            if allowed_projects is not None and "*" not in allowed_projects:
                placeholders = ",".join("?" for _ in allowed_projects)
                rows = con.execute(
                    f"SELECT * FROM doc_jobs WHERE state IN ('INTERRUPTED', 'RETRY_PENDING') AND attempts < max_retries AND project_id IN ({placeholders}) ORDER BY updated_at_utc ASC LIMIT 20",
                    list(allowed_projects),
                ).fetchall()
            else:
                rows = con.execute(
                    "SELECT * FROM doc_jobs WHERE state IN ('INTERRUPTED', 'RETRY_PENDING') AND attempts < max_retries ORDER BY updated_at_utc ASC LIMIT 20"
                ).fetchall()
        finally:
            con.close()
        recovered = 0
        failed = 0
        for r in rows:
            d = dict(r)
            pdir = project_resolver(d["project_id"]) if callable(project_resolver) else None
            if pdir is None:
                self._transition_job(d["job_id"], "FAILED", error_message="project_dir_unavailable_for_recovery", inc_attempts=True)
                failed += 1
                continue
            res = self.generate_project_document(
                project_id=d["project_id"],
                project_dir=pdir,
                run_id=d["run_id"],
                profile_id=d["report_type"],
                appearance_id=d["appearance_id"],
                trigger_source="recovery",
                force=True,
                existing_job_id=d["job_id"],
            )
            if res.get("ok"):
                recovered += 1
            else:
                failed += 1
        return {"ok": True, "candidates": len(rows), "recovered": recovered, "failed": failed}

    def generate_project_document(
        self,
        *,
        project_id: str,
        project_dir: Path | str,
        run_id: str = "",
        profile_id: str = "complete_technical",
        appearance_id: str = "enterprise_navy",
        trigger_source: str = "automatic_completion",
        findings_override: list[dict[str, Any]] | None = None,
        scope_override: dict[str, Any] | None = None,
        limitations_override: list[str] | None = None,
        business_contexts: dict[str, dict[str, Any]] | None = None,
        include_docx: bool = False,
        include_sarif: bool = True,
        include_thumbnails: bool = True,
        force: bool = False,
        force_fallback: bool = False,
        synthetic_demonstration: bool = False,
        actor_id: str = "strix_autodoc",
        actor_role: str = "administrator",
        existing_job_id: str = "",
        max_detailed_cards: int = 250,
        reports_dir_override: Path | str | None = None,
    ) -> dict[str, Any]:
        """
        End-to-end idempotent, atomic, fallback-resilient document generation pipeline:
        PENDING -> ASSEMBLING -> VALIDATING -> RENDERING -> VERIFYING -> PUBLISHED / FALLBACK_GENERATED.
        """
        t0 = time.perf_counter()
        pdir = Path(project_dir)
        reports_dir = Path(reports_dir_override) if reports_dir_override is not None else (pdir / "reports")
        reports_dir.mkdir(parents=True, exist_ok=True)
        prof = DOCUMENT_PROFILES.get(profile_id, DOCUMENT_PROFILES["complete_technical"])
        app = DOCUMENT_APPEARANCES.get(appearance_id, DOCUMENT_APPEARANCES["enterprise_navy"])
        eff_profile = prof["id"]
        eff_app = app["id"]

        # Debounce rapid duplicate review-update events for same project+profile
        if trigger_source == "review_update" and not force and self.debounce_seconds > 0:
            dkey = f"{project_id}|{eff_profile}"
            now_m = time.monotonic()
            with self._debounce_lock:
                prev_m = self._debounce_map.get(dkey, 0.0)
                if (now_m - prev_m) < self.debounce_seconds:
                    latest = self.index_store.get_latest_version_info(project_id, eff_profile)
                    return {
                        "ok": True,
                        "debounced": True,
                        "document_id": latest["document_id"] if latest else "",
                        "project_id": project_id,
                    }
                self._debounce_map[dkey] = now_m

        # Per-project advisory lock preventing concurrent report-write races
        lock_file = reports_dir / ".autodoc_p66.lock"
        with open(lock_file, "a+", encoding="utf-8") as lfh:
            fcntl.flock(lfh.fileno(), fcntl.LOCK_EX)
            try:
                return self._run_locked(
                    t0=t0,
                    project_id=project_id,
                    pdir=pdir,
                    reports_dir=reports_dir,
                    run_id=run_id,
                    prof=prof,
                    app=app,
                    trigger_source=trigger_source,
                    findings_override=findings_override,
                    scope_override=scope_override,
                    limitations_override=limitations_override,
                    business_contexts=business_contexts,
                    include_docx=include_docx,
                    include_sarif=include_sarif,
                    include_thumbnails=include_thumbnails,
                    force=force,
                    force_fallback=force_fallback,
                    synthetic_demonstration=synthetic_demonstration,
                    actor_id=actor_id,
                    actor_role=actor_role,
                    existing_job_id=existing_job_id,
                    max_detailed_cards=max_detailed_cards,
                )
            finally:
                fcntl.flock(lfh.fileno(), fcntl.LOCK_UN)

    def _run_locked(
        self,
        *,
        t0: float,
        project_id: str,
        pdir: Path,
        reports_dir: Path,
        run_id: str,
        prof: dict[str, Any],
        app: dict[str, Any],
        trigger_source: str,
        findings_override: list[dict[str, Any]] | None,
        scope_override: dict[str, Any] | None,
        limitations_override: list[str] | None,
        business_contexts: dict[str, dict[str, Any]] | None,
        include_docx: bool,
        include_sarif: bool,
        include_thumbnails: bool,
        force: bool,
        force_fallback: bool,
        synthetic_demonstration: bool,
        actor_id: str,
        actor_role: str,
        existing_job_id: str,
        max_detailed_cards: int,
    ) -> dict[str, Any]:
        eff_profile = prof["id"]
        eff_app = app["id"]

        # 1. Determine next version & assemble + validate CanonicalReportSnapshot
        prev_doc = self.index_store.get_latest_version_info(project_id, eff_profile)
        next_ver = (int(prev_doc["version"]) + 1) if prev_doc else 1

        probe_snap = build_canonical_snapshot(
            project_id=project_id,
            run_id=run_id,
            project_dir=pdir,
            findings_override=findings_override,
            scope_override=scope_override,
            limitations_override=limitations_override,
            business_contexts=business_contexts,
            document_version=next_ver,
            synthetic_demonstration=synthetic_demonstration,
        )

        # 2. Content-hash idempotency: DO NOT regenerate if snapshot + profile + appearance + template unchanged!
        if not force:
            existing = self.index_store.find_unchanged_document(
                project_id=project_id,
                report_type=eff_profile,
                snapshot_sha256=probe_snap.snapshot_sha256,
                appearance_id=eff_app,
                template_version=probe_snap.template_version,
            )
            if existing is not None:
                return {
                    "ok": True,
                    "unchanged_noop": True,
                    "document_id": existing["document_id"],
                    "version": existing["version"],
                    "snapshot_sha256": existing["snapshot_sha256"],
                    "pdf_path": existing["storage_ref"],
                    "manifest_path": existing["manifest_path"],
                    "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                }

        # 3. Create or reuse deterministic idempotent job
        if existing_job_id:
            job_id = existing_job_id
            existed = False
        else:
            job_id, existed, jrec = self.create_or_get_job(
                project_id=project_id,
                run_id=probe_snap.assessment_run_id,
                profile_id=eff_profile,
                appearance_id=eff_app,
                trigger_source=trigger_source,
                snapshot_sha256=probe_snap.snapshot_sha256,
                document_version=next_ver,
            )
            if existed and not force and jrec.get("state") in ("PUBLISHED", "FALLBACK_GENERATED") and jrec.get("document_id"):
                doc_rec = self.index_store.get_document(str(jrec["document_id"]))
                if doc_rec and Path(doc_rec["storage_ref"]).is_file():
                    return {
                        "ok": True,
                        "duplicate_job_suppressed": True,
                        "job_id": job_id,
                        "document_id": doc_rec["document_id"],
                        "version": doc_rec["version"],
                        "pdf_path": doc_rec["storage_ref"],
                        "manifest_path": doc_rec["manifest_path"],
                        "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                    }

        with self._active_jobs_lock:
            self._active_job_ids.add(job_id)
        try:
            self._transition_job(job_id, "ASSEMBLING", snapshot_sha256=probe_snap.snapshot_sha256, inc_attempts=True)
            snapshot: CanonicalReportSnapshot = probe_snap
            self._transition_job(job_id, "VALIDATING")
            # Re-validate via Pydantic round-trip to guarantee schema contract
            CanonicalReportSnapshot.model_validate(snapshot.model_dump())

            self._transition_job(job_id, "RENDERING")
            ver_dir = reports_dir / "versions" / f"v{next_ver:03d}_{eff_profile}_{snapshot.snapshot_sha256[:8]}"
            ver_dir.mkdir(parents=True, exist_ok=True)
            charts_dir = reports_dir / "charts"
            thumbs_dir = reports_dir / "thumbnails" / f"v{next_ver:03d}_{eff_profile}"
            charts_dir.mkdir(parents=True, exist_ok=True)

            # Render into versioned immutable directory FIRST (never clobber prior versions!)
            ver_pdf = ver_dir / prof["default_filename"]
            ver_html = ver_dir / prof["html_filename"]
            ver_data = ver_dir / "report_data.json"
            ver_ev_mf = ver_dir / "evidence_manifest.json"
            ver_doc_mf = ver_dir / "document_manifest.json"

            pdf_res = render_pdf_from_snapshot(
                snapshot,
                ver_pdf,
                profile_id=eff_profile,
                appearance_id=eff_app,
                force_fallback=force_fallback,
                max_detailed_cards=max_detailed_cards,
            )
            _atomic_write_text(ver_html, pdf_res["html"])
            _atomic_write_text(ver_data, json.dumps(snapshot.model_dump(), indent=2, default=str))
            _atomic_write_text(
                ver_ev_mf,
                json.dumps(
                    {
                        "project_id": snapshot.project_id,
                        "run_id": snapshot.assessment_run_id,
                        "snapshot_sha256": snapshot.snapshot_sha256,
                        "evidence_integrity_status": snapshot.evidence_integrity_status,
                        "evidence_references": [e.model_dump() for e in snapshot.evidence_references],
                    },
                    indent=2,
                    default=str,
                ),
            )

            # Save vector charts cleanly under reports/charts/
            for ck, svg_s in (pdf_res.get("charts") or {}).items():
                if svg_s:
                    _atomic_write_text(charts_dir / f"{eff_profile}_{ck}.svg", svg_s)

            # Optional editable DOCX & OASIS SARIF 2.1.0 from exact same canonical snapshot
            ver_docx: Path | None = None
            if include_docx:
                ver_docx = ver_dir / f"{eff_profile}.docx"
                render_docx_from_snapshot(snapshot, ver_docx, profile_id=eff_profile)

            ver_sarif: Path | None = None
            if include_sarif:
                sarif_obj = export_report_to_sarif_210(snapshot.enterprise_report_payload)
                ver_sarif = ver_dir / "strix_findings.sarif"
                sarif_txt = json.dumps(sarif_obj, indent=2)
                _atomic_write_text(ver_sarif, sarif_txt)
                _atomic_write_text(reports_dir / "strix_findings.sarif", sarif_txt)

            # On-demand PNG thumbnails
            thumbs: list[str] = []
            if include_thumbnails:
                thumbs = render_pdf_thumbnails(ver_pdf, thumbs_dir, max_pages=3, dpi=110, prefix=eff_profile)

            # Update latest top-level additive files atomically (NEVER touching legacy 17x5 or ALL_FINDINGS_COMBINED!)
            latest_pdf = reports_dir / prof["default_filename"]
            latest_html = reports_dir / prof["html_filename"]
            _atomic_copy_file(ver_pdf, latest_pdf)
            _atomic_copy_file(ver_html, latest_html)
            if eff_profile == "complete_technical":
                _atomic_copy_file(ver_data, reports_dir / "report_data.json")
                _atomic_copy_file(ver_ev_mf, reports_dir / "evidence_manifest.json")

            self._transition_job(job_id, "VERIFYING")
            gen_status = "FALLBACK_GENERATED" if pdf_res.get("fallback_used") else "PUBLISHED"
            searchable_blob = " ".join(
                [
                    snapshot.project_id,
                    snapshot.assessment_run_id,
                    prof["title"],
                    str(snapshot.assessment_scope.get("target") or ""),
                ]
                + [f"{f.finding_id} {f.title} {f.cwe} {f.severity} {f.verification_bucket} {f.affected_component}" for f in snapshot.finding_records[:250]]
            )
            doc_mf = build_and_sign_document_manifest(
                key_manager=self.key_manager,
                snapshot=snapshot,
                profile_id=eff_profile,
                title=f"{prof['title']} — {snapshot.project_id}",
                appearance_id=eff_app,
                pdf_path=ver_pdf,
                html_path=ver_html,
                report_data_path=ver_data,
                evidence_manifest_path=ver_ev_mf,
                docx_path=ver_docx,
                sarif_path=ver_sarif,
                thumbnails=thumbs,
                renderer_version=f"{pdf_res['renderer_used']} (doc_platform {DOC_PLATFORM_VERSION})",
                generation_status=gen_status,
                generation_reason=trigger_source,
                operator=actor_id,
                searchable_summary_text=searchable_blob,
            )
            _atomic_write_text(ver_doc_mf, json.dumps(doc_mf, indent=2))
            if eff_profile == "complete_technical":
                _atomic_write_text(reports_dir / "document_manifest.json", json.dumps(doc_mf, indent=2))

            # Independent post-write manifest verification
            verif_res = verify_document_manifest(ver_doc_mf, self.key_manager)
            if not verif_res.get("valid"):
                raise RuntimeError(f"Post-write manifest integrity check failed: {verif_res.get('errors')}")

            # Index in SQLite FTS5
            self.index_store.index_document_manifest(doc_mf, manifest_path=ver_doc_mf, searchable_text=searchable_blob)

            dur_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            self._transition_job(
                job_id,
                gen_status,
                document_id=doc_mf["document_id"],
                fallback_used=bool(pdf_res.get("fallback_used")),
                duration_ms=dur_ms,
            )
            self.audit_ledger.record_event(
                event_type="documentation.published",
                actor_id=actor_id,
                actor_role=actor_role,
                project_id=project_id,
                resource=doc_mf["document_id"],
                outcome=gen_status,
                detail={
                    "job_id": job_id,
                    "profile_id": eff_profile,
                    "appearance_id": eff_app,
                    "version": next_ver,
                    "pages": pdf_res["page_count"],
                    "renderer": pdf_res["renderer_used"],
                    "trigger_source": trigger_source,
                    "duration_ms": dur_ms,
                },
            )
            return {
                "ok": True,
                "job_id": job_id,
                "state": gen_status,
                "document_id": doc_mf["document_id"],
                "report_id": snapshot.report_id,
                "version": next_ver,
                "snapshot_sha256": snapshot.snapshot_sha256,
                "pdf_path": str(ver_pdf),
                "latest_pdf_path": str(latest_pdf),
                "html_path": str(ver_html),
                "report_data_path": str(ver_data),
                "evidence_manifest_path": str(ver_ev_mf),
                "manifest_path": str(ver_doc_mf),
                "docx_path": str(ver_docx) if ver_docx else "",
                "sarif_path": str(ver_sarif) if ver_sarif else "",
                "thumbnails": thumbs,
                "page_count": pdf_res["page_count"],
                "bookmarks_count": pdf_res["bookmarks_count"],
                "searchable_text_verified": pdf_res["searchable_text_verified"],
                "renderer_used": pdf_res["renderer_used"],
                "fallback_used": bool(pdf_res.get("fallback_used")),
                "integrity_verified": True,
                "duration_ms": dur_ms,
            }
        except Exception as exc:
            dur_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            self._transition_job(job_id, "FAILED", error_message=str(exc), duration_ms=dur_ms)
            try:
                self.audit_ledger.record_event(
                    event_type="documentation.failed",
                    actor_id=actor_id,
                    actor_role=actor_role,
                    project_id=project_id,
                    resource=job_id,
                    outcome="FAILED",
                    detail={"profile_id": eff_profile, "trigger_source": trigger_source, "error": str(exc)[:300]},
                )
            except Exception:
                pass
            return {
                "ok": False,
                "job_id": job_id,
                "state": "FAILED",
                "error": str(exc),
                "duration_ms": dur_ms,
            }
        finally:
            with self._active_jobs_lock:
                self._active_job_ids.discard(job_id)

    def generate_completion_package(
        self,
        *,
        project_id: str,
        project_dir: Path | str,
        run_id: str = "",
        trigger_source: str = "assessment_completion",
        appearance_id: str = "enterprise_navy",
        blocking: bool = True,
        force: bool = False,
    ) -> dict[str, Any]:
        """
        Automatic completion trigger producing Complete Technical PDF + HTML + Executive Summary PDF
        + Canonical JSON + Signed Integrity Manifest + SARIF 2.1.0 without blocking assessment shutdown.
        """
        def _do_pkg() -> dict[str, Any]:
            r_tech = self.generate_project_document(
                project_id=project_id,
                project_dir=project_dir,
                run_id=run_id,
                profile_id="complete_technical",
                appearance_id=appearance_id,
                trigger_source=trigger_source,
                include_sarif=True,
                include_thumbnails=True,
                force=force,
            )
            r_exec = self.generate_project_document(
                project_id=project_id,
                project_dir=project_dir,
                run_id=run_id,
                profile_id="executive_summary",
                appearance_id=appearance_id,
                trigger_source=trigger_source,
                include_sarif=False,
                include_thumbnails=False,
                force=force,
            )
            return {"ok": bool(r_tech.get("ok") and r_exec.get("ok")), "technical": r_tech, "executive": r_exec}

        if blocking:
            return _do_pkg()
        pool = _get_bounded_pool()
        fut = pool.submit(_do_pkg)
        return {"ok": True, "dispatched_async": True, "project_id": project_id, "trigger_source": trigger_source, "future": fut}


def _atomic_copy_file(src: Path, dst: Path, mode: int = 0o640) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    import tempfile as _tf
    fd2, tmp2 = _tf.mkstemp(prefix=f".{dst.name}.tmp.", dir=str(dst.parent))
    try:
        with os.fdopen(fd2, "wb") as out_f, src.open("rb") as in_f:
            shutil.copyfileobj(in_f, out_f)
            out_f.flush()
            os.fsync(out_f.fileno())
        os.chmod(tmp2, mode)
        os.replace(tmp2, dst)
    except BaseException:
        try:
            os.unlink(tmp2)
        except OSError:
            pass
        raise


def trigger_automatic_documentation(
    store_or_project_dir: Any,
    *,
    project_id: str = "",
    run_id: str = "",
    trigger_source: str = "assessment_completion",
    blocking: bool = False,
    force: bool = False,
) -> dict[str, Any]:
    """
    Safe, fail-closed, non-blocking automatic documentation hook for existing completion seams
    (native_bridge.py, executor.py, exhaustive_verifier.py).
    - Respects STRIX_DISABLE_AUTODOC=1 and STRIX_TEST_ISOLATION=1 (zero production pollution).
    - Never raises exceptions to assessment/CLI/executor callers.
    - Never modifies historical findings, severity, or AG-12 verdicts.
    """
    if os.environ.get("STRIX_DISABLE_AUTODOC", "").strip() == "1":
        return {"ok": True, "skipped": "STRIX_DISABLE_AUTODOC"}
    # DEF-611-01: Honor BOTH STRIX_TEST_ISOLATION=1 and STRIX_TEST_MODE=1 unless an explicit isolated doc root is set
    if (
        (os.environ.get("STRIX_TEST_ISOLATION", "").strip() == "1" or os.environ.get("STRIX_TEST_MODE", "").strip() == "1")
        and not os.environ.get("STRIX_P66_DOC_STATE_ROOT", "").strip()
    ):
        return {"ok": True, "skipped": "STRIX_TEST_ISOLATION"}
    try:
        if isinstance(store_or_project_dir, (str, Path)):
            pdir = Path(store_or_project_dir)
            pid = project_id or pdir.name
        else:
            pdir = Path(getattr(store_or_project_dir, "project_dir", ""))
            pid = project_id or str(getattr(store_or_project_dir, "project_id", "") or pdir.name)
        if not pdir.is_dir():
            return {"ok": False, "skipped": "project_dir_missing"}
        # Honor emergency stop cleanly
        if (pdir / "EMERGENCY_STOP").is_file() or (STRIX_HOME / "EMERGENCY_STOP").is_file():
            return {"ok": True, "skipped": "emergency_stop_active"}
        eng = DocumentationLifecycleEngine()
        res = eng.generate_completion_package(
            project_id=pid,
            project_dir=pdir,
            run_id=run_id,
            trigger_source=trigger_source,
            blocking=blocking,
            force=force,
        )
        return {k: v for k, v in res.items() if k != "future"}
    except Exception as exc:
        return {"ok": False, "error": str(exc)[:300]}
