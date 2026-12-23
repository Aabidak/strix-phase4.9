#!/usr/bin/env python3
"""
Hybrid STRIX Phase 6.7 — Evidence Assurance & Review Intelligence FastAPI Router
(`/api/evidence-assurance/p67/*`).

Security, Scope & Privacy Guarantees:
- Strictly read-only inspection over authoritative project `state.db` (`?mode=ro`) and manifests.
- Optional Phase 6.5 Bearer RBAC + `allowed_projects` isolation (zero cross-project disclosure).
- `POST /advisory-review/evaluate` is strictly advisory & bounded — NEVER mutates authoritative
  finding status, verification verdicts, severity, or historical evidence.
- Never exposes private signing keys or unredacted sensitive evidence.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Header, HTTPException, Query
from pydantic import BaseModel, Field

from nexus.doc_platform.storage_and_index import safe_resolve_under
from nexus.enterprise_p65.evidence_assurance import Ed25519KeyManager
from nexus.enterprise_p65.rbac_and_audit import EnterpriseAuditLedger, EnterpriseRBACManager
from nexus.evidence_assurance_p67 import PHASE67_VERSION, ZEN_SECTION20_DECISIONS, ZEN_UPSTREAM_REF
from nexus.evidence_assurance_p67.ai_advisory_reviewer import (
    build_human_review_queue,
    evaluate_evidence_advisory,
)
from nexus.evidence_assurance_p67.analyzer import (
    _resolve_artifact_path,
    analyze_duplicate_accountability,
    assess_evidence_completeness,
    assess_evidence_consistency,
    scan_historical_evidence_baseline_ro,
    verify_cryptographic_assurance,
)
from nexus.evidence_assurance_p67.contract import (
    CanonicalEvidenceAssuranceRecord,
    build_recorded_procedure_traceability,
    evaluate_12_assurance_dimensions,
    load_legacy_evidence_record,
    map_finding_lifecycle_presentation,
    utc_now_iso,
)
from nexus.evidence_assurance_p67.validation_compat import run_section19_validation_compat_suite

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent.parent)))


def _projects_root() -> Path:
    env_p = os.environ.get("STRIX_PROJECTS_ROOT", "").strip()
    return Path(env_p) if env_p else (STRIX_HOME / "ctf_projects")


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


def _load_project_canonical_records_ro(
    project_id: str,
    *,
    limit: int = 200,
) -> tuple[list[CanonicalEvidenceAssuranceRecord], dict[str, Any]]:
    """Load bounded, sanitized canonical evidence records for a single project read-only."""
    root = _projects_root()
    _dir_id = project_id.split("CTF:", 1)[1].strip() if str(project_id or "").startswith("CTF:") else project_id
    pdir = safe_resolve_under(root, _dir_id)
    if pdir is None or not pdir.is_dir():
        return [], {"available": False, "project_id": project_id}

    records: list[CanonicalEvidenceAssuranceRecord] = []
    known_fids: set[str] = set()
    report_map: dict[str, dict[str, Any]] = {}
    snap_dict: dict[str, Any] | None = None

    # Load canonical snapshot if present
    rep_json = pdir / "reports" / "report_data.json"
    if rep_json.is_file():
        try:
            snap_dict = json.loads(rep_json.read_text(encoding="utf-8"))
            for f in (snap_dict.get("finding_records") or []):
                if isinstance(f, dict) and f.get("finding_id"):
                    report_map[str(f["finding_id"])] = f
        except Exception:
            snap_dict = None

    db_path = pdir / "state.db"
    if db_path.is_file():
        con = sqlite3.connect(f"file:{db_path.resolve()}?mode=ro", uri=True, timeout=3.0)
        con.row_factory = sqlite3.Row
        try:
            tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            rf_by_fid: dict[str, dict[str, Any]] = {}
            if "run_findings" in tables:
                for r in con.execute("SELECT * FROM run_findings ORDER BY rowid DESC LIMIT ?", (limit,)).fetchall():
                    rd = dict(r)
                    fid = str(rd.get("finding_id") or "")
                    if fid:
                        known_fids.add(fid)
                        rf_by_fid[fid] = rd

            if "verification_records" in tables:
                for vr in con.execute("SELECT * FROM verification_records ORDER BY rowid DESC LIMIT ?", (limit,)).fetchall():
                    vd = dict(vr)
                    tid = str(vd.get("target_id") or "")
                    rf = rf_by_fid.get(tid, {})
                    vd.setdefault("project_id", project_id)
                    if rf and not vd.get("resulting_state"):
                        vd["resulting_state"] = rf.get("classification")
                    records.append(load_legacy_evidence_record(vd, source_schema_hint="state.db:verification_records"))

            if "evidence_records" in tables and len(records) < limit:
                rem = max(0, limit - len(records))
                for er in con.execute("SELECT * FROM evidence_records ORDER BY rowid DESC LIMIT ?", (rem,)).fetchall():
                    ed = dict(er)
                    ed.setdefault("project_id", project_id)
                    records.append(load_legacy_evidence_record(ed, source_schema_hint="state.db:evidence_records"))
        finally:
            con.close()

    # Read-only ctf_state.db fallback for CTF:* workspaces when state.db is absent
    ctf_db_path = pdir / "ctf_state.db"
    if not db_path.is_file() and ctf_db_path.is_file():
        con_ctf = sqlite3.connect(f"file:{ctf_db_path.resolve()}?mode=ro", uri=True, timeout=3.0)
        con_ctf.row_factory = sqlite3.Row
        try:
            tables_c = {r[0] for r in con_ctf.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "ctf_challenges" in tables_c:
                for ch_r in con_ctf.execute("SELECT challenge_id FROM ctf_challenges LIMIT ?", (limit,)).fetchall():
                    if ch_r["challenge_id"]:
                        known_fids.add(str(ch_r["challenge_id"]))
            if "ctf_flag_candidates" in tables_c:
                for fc_r in con_ctf.execute("SELECT * FROM ctf_flag_candidates ORDER BY rowid DESC LIMIT ?", (limit,)).fetchall():
                    fcd = dict(fc_r)
                    _is_val = str(fcd.get("validation_status") or "").upper() in ("VALID", "SOLVED_VERIFIED", "CONFIRMED")
                    _rec_d = {
                        "evidence_id": str(fcd.get("candidate_id") or ""),
                        "project_id": project_id,
                        "finding_id": str(fcd.get("challenge_id") or ""),
                        "verdict": "ACCEPTED" if _is_val else "INCONCLUSIVE",
                        "resulting_state": "CONFIRMED" if _is_val else "NOT_VERIFIED",
                        "verifier_agent": "AG-12 (CTF Blind Flag Oracle)" if _is_val else "",
                        "notes": str(fcd.get("validation_reason") or ""),
                    }
                    records.append(load_legacy_evidence_record(_rec_d, source_schema_hint="ctf_state.db:ctf_flag_candidates"))
            if "ctf_evidence" in tables_c and len(records) < limit:
                rem = max(0, limit - len(records))
                for er in con_ctf.execute("SELECT * FROM ctf_evidence ORDER BY rowid DESC LIMIT ?", (rem,)).fetchall():
                    ed = dict(er)
                    ed.setdefault("project_id", project_id)
                    ed.setdefault("finding_id", str(ed.get("challenge_id") or ""))
                    records.append(load_legacy_evidence_record(ed, source_schema_hint="ctf_state.db:ctf_evidence"))
        finally:
            con_ctf.close()

    # Also read any unified contract JSON files under evidence/unified_contracts/
    uc_dir = pdir / "evidence" / "unified_contracts"
    if uc_dir.is_dir() and len(records) < limit:
        for jf in sorted(uc_dir.glob("*.json"))[: max(0, limit - len(records))]:
            try:
                raw = json.loads(jf.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    records.append(load_legacy_evidence_record(raw, source_schema_hint="unified_contracts"))
            except Exception:
                continue

    return records, {
        "available": True,
        "project_id": project_id,
        "project_dir": str(pdir),
        "known_finding_ids": known_fids,
        "canonical_snapshot": snap_dict,
        "report_records": report_map,
    }


def build_evidence_assurance_visual_brain_graph(
    project_id: str | None = None,
    *,
    allowed_projects: list[str] | None = None,
) -> dict[str, Any]:
    """
    Section 24 — Read-Only Evidence Assurance Visual Brain Graph.
    Enforces `allowed_projects` scope strictly when supplied (REV67-01 fix).
    Displays documented relationships between:
      Finding -> Evidence Artifact -> Integrity Check -> Advisory Review ->
      AG-12 Independent Review -> Canonical Snapshot -> Published Document
    Exposes the 10 observable status values and explicitly distinguishes
    `static_architecture` edges from `recorded_event` edges.
    """
    root = _projects_root()
    allowed_set = set(allowed_projects) if allowed_projects is not None else None
    eff_pid = project_id
    if eff_pid and allowed_set is not None and "*" not in allowed_set and eff_pid not in allowed_set:
        eff_pid = None
    elif not eff_pid and root.is_dir():
        cands = sorted(
            (p for p in root.iterdir() if p.is_dir() and p.name.startswith("PRJ-") and (p / "state.db").is_file()),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        for c in cands:
            if allowed_set is None or "*" in allowed_set or c.name in allowed_set:
                eff_pid = c.name
                break

    recs, meta = _load_project_canonical_records_ro(eff_pid, limit=30) if eff_pid else ([], {"available": False})
    pdir = Path(meta["project_dir"]) if meta.get("project_dir") else None
    cons = assess_evidence_consistency(
        recs,
        expected_project_id=eff_pid,
        artifact_base_dir=pdir,
        canonical_snapshot=meta.get("canonical_snapshot"),
        report_records=meta.get("report_records"),
    ) if recs else {"conflict_count": 0, "per_record_conflicts": {}, "conflicts": []}

    has_snap = bool(meta.get("canonical_snapshot"))
    doc_mf = (pdir / "reports" / "document_manifest.json") if pdir else None
    has_doc = bool(doc_mf and doc_mf.is_file())
    intact_cnt = sum(
        1
        for r in recs
        if r.original_artifact_ref and bool(_resolve_artifact_path(r.original_artifact_ref, pdir) and _resolve_artifact_path(r.original_artifact_ref, pdir).is_file())  # type: ignore[union-attr]
    )
    missing_attr_cnt = sum(1 for r in recs if not r.recorded_reviewer_attribution or str(r.recorded_reviewer_attribution).upper() == "MISSING_VERIFIER_IDENTITY")
    reviewed_cnt = sum(1 for r in recs if (r.verdict or "").upper() in ("ACCEPTED", "REJECTED", "INCONCLUSIVE"))

    def _status_integrity() -> str:
        if not recs:
            return "unknown"
        if any(c["conflict_type"] in ("hash_mismatch", "signature_mismatch") for c in cons.get("conflicts", [])):
            return "integrity_failed"
        return "integrity_established" if intact_cnt > 0 else "record_available"

    def _status_review() -> str:
        if not recs:
            return "unknown"
        if any(c["conflict_type"] == "contradictory_review_states" for c in cons.get("conflicts", [])):
            return "conflicting_information"
        if missing_attr_cnt > 0 and reviewed_cnt == 0:
            return "attribution_missing"
        return "review_completed" if reviewed_cnt > 0 else "review_pending"

    nodes = [
        {
            "id": "ea:finding_records",
            "label": "Finding Records",
            "group": "evidence_assurance",
            "observable_status": "record_available" if meta.get("available") else "unknown",
            "metrics": {"project_id": eff_pid or "none", "known_findings": len(meta.get("known_finding_ids") or [])},
            "node_kind": "authoritative_store",
        },
        {
            "id": "ea:evidence_artifacts",
            "label": "Evidence Artifacts",
            "group": "evidence_assurance",
            "observable_status": "record_available" if recs else "unknown",
            "metrics": {"records_inspected": len(recs), "artifacts_on_disk": intact_cnt},
            "node_kind": "evidence_store",
        },
        {
            "id": "ea:integrity_checks",
            "label": "Deterministic Integrity Checks",
            "group": "evidence_assurance",
            "observable_status": _status_integrity(),
            "metrics": {"conflicts": cons.get("conflict_count", 0), "missing_attribution": missing_attr_cnt},
            "node_kind": "deterministic_validator",
        },
        {
            "id": "ea:advisory_review",
            "label": "AI Advisory Review (Read-Only)",
            "group": "evidence_assurance",
            "observable_status": "record_available" if recs else "unknown",
            "metrics": {"advisory_only": True, "can_promote_finding": False, "can_override_ag12": False},
            "node_kind": "advisory_layer",
        },
        {
            "id": "ea:ag12_review",
            "label": "AG-12 Independent Review",
            "group": "evidence_assurance",
            "observable_status": _status_review(),
            "metrics": {"reviewed_records": reviewed_cnt, "missing_attribution": missing_attr_cnt, "authoritative": True},
            "node_kind": "independent_authority",
        },
        {
            "id": "ea:canonical_snapshot",
            "label": "Canonical Report Snapshot",
            "group": "evidence_assurance",
            "observable_status": "record_available" if has_snap else "data_stale",
            "metrics": {"snapshot_present": has_snap},
            "node_kind": "canonical_model",
        },
        {
            "id": "ea:published_documents",
            "label": "Published Documents & Manifests",
            "group": "evidence_assurance",
            "observable_status": "documentation_published" if has_doc else "review_pending",
            "metrics": {"manifest_present": has_doc},
            "node_kind": "publication_store",
        },
    ]

    edges = [
        {"id": "eae:1", "source": "ea:finding_records", "target": "ea:evidence_artifacts", "label": "links_evidence", "edge_kind": "recorded_event" if recs else "static_architecture"},
        {"id": "eae:2", "source": "ea:evidence_artifacts", "target": "ea:integrity_checks", "label": "sha256_and_ed25519", "edge_kind": "recorded_event" if recs else "static_architecture"},
        {"id": "eae:3", "source": "ea:integrity_checks", "target": "ea:advisory_review", "label": "sanitized_advisory_input", "edge_kind": "static_architecture"},
        {"id": "eae:4", "source": "ea:integrity_checks", "target": "ea:ag12_review", "label": "verified_evidence_package", "edge_kind": "recorded_event" if reviewed_cnt > 0 else "static_architecture"},
        {"id": "eae:5", "source": "ea:advisory_review", "target": "ea:ag12_review", "label": "advisory_only_no_override", "edge_kind": "static_architecture"},
        {"id": "eae:6", "source": "ea:ag12_review", "target": "ea:canonical_snapshot", "label": "authoritative_verdict", "edge_kind": "recorded_event" if has_snap else "static_architecture"},
        {"id": "eae:7", "source": "ea:canonical_snapshot", "target": "ea:published_documents", "label": "signed_pdf_html_json", "edge_kind": "recorded_event" if has_doc else "static_architecture"},
    ]

    return {
        "mode": "evidence_assurance",
        "generated_at_utc": utc_now_iso(),
        "project_id": eff_pid,
        "read_only": True,
        "hidden_ai_reasoning_exposed": False,
        "invented_animations": False,
        "observable_status_vocabulary": [
            "record_available",
            "integrity_established",
            "integrity_failed",
            "attribution_missing",
            "review_pending",
            "review_completed",
            "conflicting_information",
            "documentation_published",
            "data_stale",
            "unknown",
        ],
        "edge_kind_legend": {
            "static_architecture": "Declared component boundary or read-only dataflow contract.",
            "recorded_event": "Supported by recorded project SQLite/manifest artifacts on disk.",
        },
        "nodes": nodes,
        "edges": edges,
    }


class AdvisoryEvaluateRequest(BaseModel):
    project_id: str = Field(..., min_length=1, max_length=128)
    evidence_ids: list[str] | None = None
    use_live_router: bool = False
    limit: int = Field(default=15, ge=1, le=25)


def create_p67_evidence_assurance_router() -> APIRouter:
    from nexus.cache_utils import BoundedTTLCache
    from nexus.canonical_counts import get_canonical_project_findings, resolve_canonical_default_project
    from nexus.enterprise_p65.auth_guard import enforce_rbac

    router = APIRouter(prefix="/api/evidence-assurance/p67", tags=["Phase 6.7 Unified Evidence Assurance"])
    hist_cache = BoundedTTLCache(maxsize=2, ttl_sec=300.0, swr_sec=120.0, name="p67_hist")
    s19_cache = BoundedTTLCache(maxsize=2, ttl_sec=300.0, swr_sec=60.0, name="p67_s19")

    def _check_access(authorization: str | None, project_id: str | None, perm: str = "evidence:read") -> dict[str, Any] | None:
        return enforce_rbac(
            authorization,
            perm,
            target_project=project_id or "",
            p65_root=_p65_root(),
            invalid_token_status=401,
        )

    def _get_hist_cached(force_refresh: bool = False) -> dict[str, Any]:
        root = _projects_root()
        return hist_cache.get_or_compute(
            str(root.resolve()),
            lambda: scan_historical_evidence_baseline_ro(root, verify_evidence_hashes=False, max_preview_records=150),
            force_refresh=force_refresh,
        )

    def _pick_project(project_id: str | None, sess: dict[str, Any] | None) -> str | None:
        if project_id:
            return project_id
        allowed = list(sess.get("allowed_projects") or []) if sess else None
        pid = resolve_canonical_default_project(projects_root=_projects_root(), allowed_projects=allowed)
        return pid or None

    @router.get("/overview")
    def p67_overview(
        project_id: str | None = Query(default=None),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        sess = _check_access(authorization, project_id, "evidence:read")
        eff_pid = _pick_project(project_id, sess)
        recs, meta = _load_project_canonical_records_ro(eff_pid, limit=100) if eff_pid else ([], {"available": False})
        pdir = Path(meta["project_dir"]) if meta.get("project_dir") else None
        canon_f = get_canonical_project_findings(pdir, eff_pid or "") if pdir else None
        comp_list = [assess_evidence_completeness(r, artifact_base_dir=pdir) for r in recs]
        cons = assess_evidence_consistency(
            recs,
            expected_project_id=eff_pid,
            known_finding_ids=meta.get("known_finding_ids"),
            artifact_base_dir=pdir,
            canonical_snapshot=meta.get("canonical_snapshot"),
            report_records=meta.get("report_records"),
        ) if recs else {"consistent": True, "conflict_count": 0, "conflict_counts_by_type": {}, "per_record_conflicts": {}, "conflicts": []}
        dups = analyze_duplicate_accountability(recs)
        q = build_human_review_queue(
            recs,
            completeness_by_id={c["evidence_id"]: c for c in comp_list},
            consistency_result=cons,
        )
        hist = _get_hist_cached() if (sess is None or "*" in (sess.get("allowed_projects") or [])) else {"restricted_by_project_scope": True}
        km_dir = _p65_root() / "keys"
        crypto = verify_cryptographic_assurance(key_dir=km_dir, read_only=True) if km_dir.is_dir() else {"all_passed": False, "note": "key_dir_not_initialized"}

        avg_comp = round(sum(c["required_completeness_ratio"] for c in comp_list) / len(comp_list), 4) if comp_list else 0.0
        return {
            "schema_version": PHASE67_VERSION,
            "generated_at_utc": utc_now_iso(),
            "freshness_indicator": "live_ro_computed",
            "project_id": eff_pid,
            "project_summary": {
                "records_inspected": len(recs),
                "known_finding_ids_count": len(meta.get("known_finding_ids") or []),
                "average_required_completeness": avg_comp,
                "complete_records": sum(1 for c in comp_list if c["classification"] == "complete"),
                "valid_incomplete_records": sum(1 for c in comp_list if c["classification"] == "valid_incomplete"),
                "incomplete_or_unverifiable_records": sum(1 for c in comp_list if c["classification"] == "incomplete_or_unverifiable"),
                "consistency_conflicts": cons.get("conflict_count", 0),
                "conflict_counts_by_type": cons.get("conflict_counts_by_type", {}),
                "duplicate_relationships": dups.get("counts_by_type", {}),
                "human_review_queue_count": q.get("queue_count", 0),
            },
            "canonical_finding_summary": (
                {
                    "canonical_unique_total": canon_f["canonical_unique_total"],
                    "raw_db_rows": canon_f["raw_db_rows"],
                    "duplicates_suppressed": canon_f["duplicates_suppressed"],
                    "buckets": canon_f["buckets"],
                    "source": canon_f["source"],
                }
                if canon_f and canon_f.get("available")
                else None
            ),
            "cryptographic_assurance": {
                "all_passed": crypto.get("all_passed"),
                "registered_key_count": (crypto.get("checks") or {}).get("registered_key_count", 0),
                "private_key_exposed": (crypto.get("checks") or {}).get("private_key_exposed_in_list", False),
                "cryptographic_signature_proves_vulnerability": False,
            },
            "historical_platform_summary": hist.get("totals") if isinstance(hist, dict) and "totals" in hist else hist,
            "historical_invalid_primary_categories": hist.get("invalid_vr_primary_categories", {}) if isinstance(hist, dict) else {},
            "zen_section20_provenance": ZEN_UPSTREAM_REF,
            "invariants": {
                "ag12_remains_authoritative": True,
                "ai_review_advisory_only": True,
                "production_mutated": False,
                "single_collapsed_confidence_score": False,
            },
        }

    @router.get("/inventory")
    def p67_inventory(
        project_id: str | None = Query(default=None),
        review_status: str | None = Query(default=None),
        integrity: str | None = Query(default=None),
        q: str | None = Query(default=None),
        page: int = Query(default=1, ge=1),
        page_size: int = Query(default=25, ge=1, le=100),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        sess = _check_access(authorization, project_id, "evidence:read")
        eff_pid = _pick_project(project_id, sess)
        if not eff_pid:
            return {"project_id": None, "total": 0, "page": page, "page_size": page_size, "items": []}
        recs, meta = _load_project_canonical_records_ro(eff_pid, limit=300)
        pdir = Path(meta["project_dir"]) if meta.get("project_dir") else None
        cons = assess_evidence_consistency(recs, expected_project_id=eff_pid, artifact_base_dir=pdir)
        per_conf = cons.get("per_record_conflicts") or {}

        rows: list[dict[str, Any]] = []
        q_low = (q or "").strip().lower()
        for r in recs:
            comp = assess_evidence_completeness(r, artifact_base_dir=pdir)
            pres = map_finding_lifecycle_presentation(
                classification=r.authoritative_finding_state,
                verdict=r.verdict,
                reviewer=r.recorded_reviewer_attribution,
                proposer=r.recorded_collector_attribution,
                has_evidence=bool(r.original_artifact_ref or r.observation_summary or r.related_evidence_ids),
            )
            r_confs = per_conf.get(r.evidence_id) or []
            integ_state = "failed" if any(c["conflict_type"] in ("hash_mismatch", "signature_mismatch", "missing_referenced_artifact") for c in r_confs) else ("verified" if comp["hashes_verifiable"] is True else "unverified")

            if review_status and pres["presentation_category"] != review_status.strip().lower():
                continue
            if integrity and integ_state != integrity.strip().lower():
                continue
            if q_low and q_low not in f"{r.evidence_id} {r.finding_id or ''} {r.recorded_reviewer_attribution or ''} {r.observation_summary or ''}".lower():
                continue

            rows.append({
                "evidence_id": r.evidence_id,
                "project_id": r.project_id,
                "assessment_run_id": r.assessment_run_id,
                "finding_id": r.finding_id,
                "presentation_category": pres["presentation_category"],
                "ag12_independently_verified": pres["ag12_independently_verified"],
                "integrity_status": integ_state,
                "signature_status": r.signature_status,
                "completeness_classification": comp["classification"],
                "completeness_ratio": comp["required_completeness_ratio"],
                "completeness_denominator": comp["applicable_required_total"],
                "recorded_reviewer_attribution": r.recorded_reviewer_attribution,
                "original_source_ref": r.original_source_ref,
                "conflict_count": len(r_confs),
                "schema_version": r.schema_version,
                "observation_timestamp_utc": r.observation_timestamp_utc,
            })

        total = len(rows)
        start = (page - 1) * page_size
        return {
            "generated_at_utc": utc_now_iso(),
            "project_id": eff_pid,
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": max(1, (total + page_size - 1) // page_size),
            "items": rows[start : start + page_size],
        }

    @router.get("/record/{project_id}/{evidence_id}")
    def p67_record_detail(
        project_id: str,
        evidence_id: str,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _check_access(authorization, project_id, "evidence:read")
        recs, meta = _load_project_canonical_records_ro(project_id, limit=500)
        pdir = Path(meta["project_dir"]) if meta.get("project_dir") else None
        match = next((r for r in recs if r.evidence_id == evidence_id), None)
        if match is None:
            raise HTTPException(status_code=404, detail=f"Evidence record '{evidence_id}' not found in '{project_id}'")
        comp = assess_evidence_completeness(match, artifact_base_dir=pdir)
        km_dir = _p65_root() / "keys"
        km_ro = Ed25519KeyManager(km_dir) if (km_dir / "key_registry.json").is_file() else None
        cons_full = assess_evidence_consistency(
            recs,
            expected_project_id=project_id,
            known_finding_ids=meta.get("known_finding_ids"),
            artifact_base_dir=pdir,
            key_manager=km_ro,
            canonical_snapshot=meta.get("canonical_snapshot"),
            report_records=meta.get("report_records"),
        )
        rec_confs = (cons_full.get("per_record_conflicts") or {}).get(match.evidence_id) or []
        cons = {
            "records_evaluated": len(recs),
            "consistent": len(rec_confs) == 0,
            "conflict_count": len(rec_confs),
            "conflict_types": sorted({c["conflict_type"] for c in rec_confs}),
            "conflicts": rec_confs,
            "auto_resolved_count": 0,
            "authoritative_states_mutated": False,
        }
        rep_ok = None
        if meta.get("report_records") is not None and match.finding_id and match.finding_id in (meta.get("report_records") or {}):
            rep_ok = not any(c["conflict_type"] == "report_to_record_mismatch" for c in rec_confs)
        dims = evaluate_12_assurance_dimensions(
            match,
            artifact_on_disk=comp["artifact_refs_resolvable"],
            hash_verified=comp["hashes_verifiable"],
            completeness_result=comp,
            consistency_result=cons,
            report_consistent=rep_ok,
        )
        proc = build_recorded_procedure_traceability(match)
        return {
            "generated_at_utc": utc_now_iso(),
            "record": match.model_dump(mode="json", exclude={"signature_metadata"}),
            "assurance_dimensions_12": dims,
            "completeness": comp,
            "consistency": cons,
            "procedure_traceability": proc,
        }

    @router.get("/conflicts")
    def p67_conflicts(
        project_id: str | None = Query(default=None),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        sess = _check_access(authorization, project_id, "evidence:read")
        eff_pid = _pick_project(project_id, sess)
        recs, meta = _load_project_canonical_records_ro(eff_pid, limit=250) if eff_pid else ([], {"available": False})
        pdir = Path(meta["project_dir"]) if meta.get("project_dir") else None
        cons = assess_evidence_consistency(
            recs,
            expected_project_id=eff_pid,
            known_finding_ids=meta.get("known_finding_ids"),
            artifact_base_dir=pdir,
            canonical_snapshot=meta.get("canonical_snapshot"),
            report_records=meta.get("report_records"),
        )
        dups = analyze_duplicate_accountability(recs)
        return {
            "generated_at_utc": utc_now_iso(),
            "project_id": eff_pid,
            "consistency": cons,
            "duplicate_accountability": dups,
        }

    @router.get("/historical-invalid-preview")
    def p67_historical_invalid_preview(
        refresh: bool = Query(default=False),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        sess = _check_access(authorization, None, "evidence:read")
        if sess and "*" not in (sess.get("allowed_projects") or []):
            raise HTTPException(status_code=403, detail="Platform-wide historical scan requires wildcard project scope")
        return _get_hist_cached(force_refresh=refresh)

    @router.get("/human-review-queue")
    def p67_human_review_queue(
        project_id: str | None = Query(default=None),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        sess = _check_access(authorization, project_id, "evidence:read")
        eff_pid = _pick_project(project_id, sess)
        recs, meta = _load_project_canonical_records_ro(eff_pid, limit=200) if eff_pid else ([], {"available": False})
        pdir = Path(meta["project_dir"]) if meta.get("project_dir") else None
        comp_by_id = {r.evidence_id: assess_evidence_completeness(r, artifact_base_dir=pdir) for r in recs}
        cons = assess_evidence_consistency(recs, expected_project_id=eff_pid, artifact_base_dir=pdir)
        return build_human_review_queue(recs, completeness_by_id=comp_by_id, consistency_result=cons)

    @router.post("/advisory-review/evaluate")
    def p67_evaluate_advisory(
        req: AdvisoryEvaluateRequest,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _check_access(authorization, req.project_id, "evidence:read")
        recs, meta = _load_project_canonical_records_ro(req.project_id, limit=250)
        if not recs:
            raise HTTPException(status_code=404, detail=f"No evidence records available for '{req.project_id}'")
        if req.evidence_ids:
            want = set(req.evidence_ids)
            recs = [r for r in recs if r.evidence_id in want]
        recs = recs[: req.limit]
        pdir = Path(meta["project_dir"]) if meta.get("project_dir") else None
        return evaluate_evidence_advisory(
            recs,
            expected_project_id=req.project_id,
            artifact_base_dir=pdir,
            canonical_snapshot=meta.get("canonical_snapshot"),
            report_records=meta.get("report_records"),
            use_live_router=req.use_live_router,
        )

    @router.get("/visual-brain-overlay")
    def p67_visual_brain_overlay(
        project_id: str | None = Query(default=None),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        sess = _check_access(authorization, project_id, "evidence:read")
        allowed = list(sess.get("allowed_projects") or []) if sess else None
        eff_pid = _pick_project(project_id, sess)
        return build_evidence_assurance_visual_brain_graph(eff_pid, allowed_projects=allowed)

    @router.get("/validation-compat")
    def p67_validation_compat(
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _check_access(authorization, None, "evidence:read")
        return s19_cache.get_or_compute("s19_compat", run_section19_validation_compat_suite)

    @router.get("/document-consistency")
    def p67_document_consistency(
        project_id: str | None = Query(default=None),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        sess = _check_access(authorization, project_id, "evidence:read")
        eff_pid = _pick_project(project_id, sess)
        recs, meta = _load_project_canonical_records_ro(eff_pid, limit=250) if eff_pid else ([], {"available": False})
        snap = meta.get("canonical_snapshot")
        rep_recs = meta.get("report_records") or {}
        pdir = Path(meta["project_dir"]) if meta.get("project_dir") else None
        cons = assess_evidence_consistency(
            recs,
            expected_project_id=eff_pid,
            artifact_base_dir=pdir,
            canonical_snapshot=snap,
            report_records=rep_recs,
        )
        doc_mismatches = [c for c in cons.get("conflicts", []) if c["conflict_type"] in ("report_to_record_mismatch", "snapshot_mismatch")]
        return {
            "generated_at_utc": utc_now_iso(),
            "project_id": eff_pid,
            "canonical_snapshot_present": bool(snap),
            "report_findings_count": len(rep_recs),
            "evidence_records_checked": len(recs),
            "document_consistent": len(doc_mismatches) == 0,
            "mismatch_count": len(doc_mismatches),
            "mismatches": doc_mismatches,
            "zen_section20_decisions": ZEN_SECTION20_DECISIONS,
        }

    return router
