#!/usr/bin/env python3
"""
Hybrid STRIX Phase 6.6 — Unified Canonical Report Snapshot Architecture.

Extends Phase 6.5 `assemble_enterprise_report()` with a strict Pydantic v2 immutable
`CanonicalReportSnapshot` containing all 22 required Section 6 fields.

Key guarantees:
- Strictly READ-ONLY over historical assessment, finding, evidence, and AG-12 records
  (opens SQLite in `?mode=ro` URI mode; never mutates severity, status, or evidence).
- Unifies `run_findings` AND `p08_validated_findings` / `finding_lifecycle` (closing the
  legacy 0-finding blind spot on enterprise executor-only projects).
- Single authoritative snapshot shared across PDF, HTML, DOCX, SARIF 2.1.0, Excel summaries,
  and Dashboard Interactive Workspace so totals ALWAYS agree 100%.
- Never fabricates observations, procedures, screenshots, commands, impact, or compliance
  certifications (`unobserved_procedures_fabricated=False`, `certification_claimed=False`).
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import sqlite3
import threading
from collections import Counter
from pathlib import Path
from typing import Any

_FLAG_TOKEN_RE = re.compile(r"\b((?:(?i:ctf|flag|htb|thm|picoctf|strix|fl4g)|[A-Z][A-Z0-9_-]{1,15}))\{([^\s{};\"']{3,180})\}")


def _mask_flag_tokens(text: Any) -> str:
    s = str(text or "")
    if "{" not in s:
        return s

    def _repl(m: re.Match[str]) -> str:
        prefix = m.group(1)
        body = m.group(2)
        if body.startswith("[REDACTED") or "***" in body or prefix.lower() in ("http", "https"):
            return m.group(0)
        digest = hashlib.sha256(body.encode("utf-8", errors="ignore")).hexdigest()[:8]
        return f"CTF{{[REDACTED:{digest}]}}"

    return _FLAG_TOKEN_RE.sub(_repl, s)

from pydantic import BaseModel, ConfigDict, Field

from nexus.doc_platform import CANONICAL_SCHEMA_VERSION, TEMPLATE_BUNDLE_VERSION
from nexus.enterprise_p65.compliance_and_risk import (
    FRAMEWORK_VERSIONS,
    assemble_enterprise_report,
    canonicalize_verification_bucket,
)
from nexus.enterprise_p65.rbac_and_audit import redact_text_with_hash_tag


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _strip_volatile_ts(obj: Any) -> Any:
    """Strip volatile generation timestamps so identical source records yield identical snapshot_sha256."""
    _keep = frozenset({"captured_at_utc", "evidence_capture_timestamps"})
    if isinstance(obj, dict):
        return {
            k: _strip_volatile_ts(v)
            for k, v in obj.items()
            if k in _keep or not (k.endswith("_at_utc") or k in ("timestamp_utc", "generated_at", "assessed_at"))
        }
    if isinstance(obj, list):
        return [_strip_volatile_ts(x) for x in obj]
    return obj


def _canonical_sha256(obj: Any) -> str:
    raw = json.dumps(_strip_volatile_ts(obj), sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _safe_redact(text: Any, max_len: int = 8000) -> str:
    if text is None:
        return ""
    s = str(text)
    if len(s) > max_len:
        s = s[:max_len] + " …[truncated]"
    try:
        red, _ = redact_text_with_hash_tag(s)
        return _mask_flag_tokens(red)
    except Exception:
        return "[REDACTED_DUE_TO_SANITIZER_ERROR]"


def _normalize_severity(raw: Any) -> str:
    s = str(raw or "info").strip().lower()
    if s in ("critical", "crit", "p1"):
        return "critical"
    if s in ("high", "p2"):
        return "high"
    if s in ("medium", "med", "moderate", "p3"):
        return "medium"
    if s in ("low", "p4"):
        return "low"
    return "info"


class CanonicalEvidenceRef(BaseModel):
    model_config = ConfigDict(frozen=True)

    evidence_id: str
    finding_id: str = ""
    source_tool: str = "strix"
    original_evidence_ref: str = ""
    file_path: str = ""
    sha256: str = ""
    captured_at_utc: str = ""
    integrity_state: str = "UNVERIFIED_OR_NOT_INDEXED"
    reviewer_attribution: str = ""
    custody_entries: int = 0
    legal_hold: bool = False
    redaction_status: str = "verified_redacted"
    is_image: bool = False


class CanonicalFindingRecord(BaseModel):
    model_config = ConfigDict(frozen=True)

    finding_id: str
    title: str
    severity: str
    original_severity: str = ""
    calibrated_severity: str = ""
    severity_calibration_reason: str = ""
    confidence: str = "unrated"
    review_status: str
    verification_bucket: str
    affected_component: str = ""
    http_method: str = ""
    cwe: str = ""
    cvss_score: str = ""
    cvss_vector: str = ""
    technical_description: str = ""
    technical_analysis: str = ""
    supported_impact: str = ""
    recorded_observations: str = ""
    poc_description: str = ""
    poc_script_code: str = ""
    counterevidence: str = ""
    confidence_rationale: str = ""
    assumptions: str = ""
    reviewer_conclusion: str = ""
    unverified_claim_notice: str = ""
    missing_evidence_notice: str = ""
    proposed_future_review: str = ""
    confirmed_remediation: str = ""
    evidence_references: list[str] = Field(default_factory=list)
    evidence_capture_timestamps: list[str] = Field(default_factory=list)
    evidence_integrity_state: str = "NO_RECORDED_ARTIFACT"
    independent_reviewer_attribution: str = ""
    recorded_procedure_ref: str = ""
    reproducibility_limitations: str = ""
    remediation_guidance: str = ""
    compliance_references: dict[str, Any] = Field(default_factory=dict)
    business_risk: dict[str, Any] = Field(default_factory=dict)
    review_history: list[dict[str, Any]] = Field(default_factory=list)
    ag12_seal_present: bool = False
    source_table: str = "run_findings"


class CanonicalReportSnapshot(BaseModel):
    """Authoritative, immutable, Pydantic-validated Phase 6.6 canonical report snapshot."""

    model_config = ConfigDict(frozen=True)

    # All 22 mandatory Section 6 fields
    report_id: str
    project_id: str
    assessment_run_id: str
    report_schema_version: str = CANONICAL_SCHEMA_VERSION
    document_version: int = 1
    created_at_utc: str
    assessment_scope: dict[str, Any] = Field(default_factory=dict)
    assessment_limitations: list[str] = Field(default_factory=list)
    finding_records: list[CanonicalFindingRecord] = Field(default_factory=list)
    severity_distribution: dict[str, int] = Field(default_factory=dict)
    verification_distribution: dict[str, int] = Field(default_factory=dict)
    evidence_references: list[CanonicalEvidenceRef] = Field(default_factory=list)
    evidence_integrity_status: dict[str, Any] = Field(default_factory=dict)
    recorded_reviewer_attribution: dict[str, Any] = Field(default_factory=dict)
    remediation_recommendations: list[dict[str, Any]] = Field(default_factory=list)
    applicable_compliance_references: dict[str, Any] = Field(default_factory=dict)
    supported_business_impact: dict[str, Any] = Field(default_factory=dict)
    available_runtime_statistics: dict[str, Any] = Field(default_factory=dict)
    coverage_limitations: list[str] = Field(default_factory=list)
    source_record_identifiers: dict[str, Any] = Field(default_factory=dict)
    template_version: str = TEMPLATE_BUNDLE_VERSION
    report_generation_status: str = "VALIDATED"

    # Integrity & honesty invariants
    snapshot_sha256: str = ""
    is_partial_or_interrupted: bool = False
    synthetic_demonstration: bool = False
    unobserved_procedures_fabricated: bool = False
    certification_claimed: bool = False
    ag12_authority_preserved: bool = True
    enterprise_report_payload: dict[str, Any] = Field(default_factory=dict)
    # Phase 6.7 additive unified evidence assurance summary (strictly backward-compatible default)
    evidence_assurance_summary: dict[str, Any] = Field(default_factory=dict)


def _read_sqlite_ro(db_path: Path) -> dict[str, Any]:
    """Strictly read-only loader extracting findings, runs, datasets, and verifications."""
    out: dict[str, Any] = {
        "project_meta": {},
        "runs": [],
        "run_findings": [],
        "verification_records": [],
        "p08_findings": [],
        "coverage_summary": {},
        "methodology_progress": {},
        "runtime_stats": {},
    }
    if not db_path.is_file():
        return out
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10.0)
    con.row_factory = sqlite3.Row
    try:
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        if "projects" in tables:
            row = con.execute("SELECT * FROM projects LIMIT 1").fetchone()
            if row:
                out["project_meta"] = dict(row)
        if "assessment_runs" in tables:
            out["runs"] = [dict(r) for r in con.execute("SELECT * FROM assessment_runs ORDER BY rowid DESC LIMIT 20").fetchall()]
        if "run_findings" in tables:
            out["run_findings"] = [dict(r) for r in con.execute("SELECT * FROM run_findings ORDER BY rowid ASC").fetchall()]
        if "verification_records" in tables:
            out["verification_records"] = [dict(r) for r in con.execute("SELECT * FROM verification_records ORDER BY rowid ASC").fetchall()]
        if "phase_datasets" in tables:
            for key in ("p08_validated_findings", "methodology_progress", "native_run_telemetry", "scope_manifest"):
                row = con.execute(
                    "SELECT payload_json FROM phase_datasets WHERE dataset_key=? ORDER BY rowid DESC LIMIT 1",
                    (key,),
                ).fetchone()
                if row and row["payload_json"]:
                    try:
                        parsed = json.loads(row["payload_json"])
                    except Exception:
                        parsed = None
                    if key == "p08_validated_findings":
                        if isinstance(parsed, list):
                            out["p08_findings"] = [x for x in parsed if isinstance(x, dict)]
                        elif isinstance(parsed, dict):
                            merged_p08: list[dict[str, Any]] = []
                            seen_p08: set[str] = set()
                            bucket_keys = (
                                ("confirmed", "confirmed"),
                                ("awaiting_verification", "unverified"),
                                ("likely", "unverified"),
                                ("unverified", "unverified"),
                                ("not_confirmed", "unverified"),
                                ("inconclusive", "inconclusive"),
                                ("interrupted_review", "interrupted_review"),
                                ("false_positives", "false_positive"),
                                ("all_findings", ""),
                            )
                            for bkey, default_st in bucket_keys:
                                arr = parsed.get(bkey)
                                if not isinstance(arr, list):
                                    continue
                                for idx_b, item in enumerate(arr):
                                    if not isinstance(item, dict):
                                        continue
                                    rec = dict(item)
                                    if default_st and not rec.get("verification_status"):
                                        rec["verification_status"] = default_st
                                    if bkey == "false_positives":
                                        rec["verification_status"] = "false_positive"
                                    dk = f"{rec.get('finding_id') or rec.get('id') or f'{bkey}-{idx_b}'}|{rec.get('title','')}"
                                    if dk in seen_p08:
                                        continue
                                    seen_p08.add(dk)
                                    merged_p08.append(rec)
                            out["p08_findings"] = merged_p08
                    elif key == "methodology_progress" and isinstance(parsed, dict):
                        out["methodology_progress"] = parsed
                    elif key == "native_run_telemetry" and isinstance(parsed, dict):
                        out["runtime_stats"] = parsed
                    elif key == "scope_manifest" and isinstance(parsed, dict):
                        out["project_meta"].setdefault("scope_manifest", parsed)
    except Exception:
        pass
    finally:
        con.close()
    return out


_EV_SHA_CACHE_LOCK = threading.Lock()
_EV_SHA_CACHE: dict[tuple[str, int, int], str] = {}


def _sha256_file_cached(fp: Path, st: os.stat_result) -> str:
    key = (str(fp), st.st_mtime_ns, st.st_size)
    with _EV_SHA_CACHE_LOCK:
        hit = _EV_SHA_CACHE.get(key)
        if hit is not None:
            return hit
    h = hashlib.sha256()
    with fp.open("rb") as fh:
        for chunk in iter(lambda: fh.read(131072), b""):
            h.update(chunk)
    dig = h.hexdigest()
    with _EV_SHA_CACHE_LOCK:
        if len(_EV_SHA_CACHE) >= 1024:
            for dk in list(_EV_SHA_CACHE.keys())[:256]:
                _EV_SHA_CACHE.pop(dk, None)
        _EV_SHA_CACHE[key] = dig
    return dig


def _collect_evidence_refs(project_dir: Path | None, findings: list[dict[str, Any]], project_id: str) -> tuple[list[CanonicalEvidenceRef], dict[str, Any]]:
    refs: list[CanonicalEvidenceRef] = []
    seen_ids: set[str] = set()
    img_exts = {".png", ".jpg", ".jpeg", ".webp", ".gif"}
    ev_cap = 1500

    # 1. Inspect project evidence directory using bounded os.scandir/walk (never materializes 25k+ paths in RAM)
    if project_dir is not None and (project_dir / "evidence").is_dir():
        ev_root = project_dir / "evidence"
        collected_files = 0
        for dirpath, dirnames, filenames in os.walk(ev_root):
            dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
            for fn in sorted(filenames):
                if fn.startswith("."):
                    continue
                fp = Path(dirpath) / fn
                if fp.is_symlink():
                    continue
                rel = str(fp.relative_to(project_dir))
                eid = f"FILE-{hashlib.sha256(rel.encode('utf-8')).hexdigest()[:10].upper()}"
                if eid in seen_ids:
                    continue
                seen_ids.add(eid)
                try:
                    st = fp.stat()
                    sha = _sha256_file_cached(fp, st) if st.st_size <= 25 * 1024 * 1024 else ""
                    ts = datetime.datetime.fromtimestamp(st.st_mtime, tz=datetime.timezone.utc).isoformat()
                    istate = "PRESENT_INTACT" if sha else "PRESENT_LARGE_UNHASHED"
                except OSError:
                    sha, ts, istate = "", "", "UNREADABLE"
                refs.append(
                    CanonicalEvidenceRef(
                        evidence_id=eid,
                        source_tool="project_evidence_dir",
                        original_evidence_ref=rel,
                        file_path=rel,
                        sha256=sha,
                        captured_at_utc=ts,
                        integrity_state=istate,
                        is_image=fp.suffix.lower() in img_exts,
                    )
                )
                collected_files += 1
                if collected_files >= 500 or len(refs) >= ev_cap:
                    break
            if collected_files >= 500 or len(refs) >= ev_cap:
                break

    # 1b. Read-only state.db evidence_records ingestion (was previously skipped!)
    if project_dir is not None and (project_dir / "state.db").is_file() and len(refs) < ev_cap:
        con_er = None
        try:
            con_er = sqlite3.connect(f"file:{(project_dir / 'state.db').resolve()}?mode=ro", uri=True, timeout=3.0)
            con_er.row_factory = sqlite3.Row
            tables_er = {r[0] for r in con_er.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "evidence_records" in tables_er:
                for row in con_er.execute("SELECT * FROM evidence_records ORDER BY rowid ASC LIMIT 1200"):
                    rd = dict(row)
                    eid = str(rd.get("evidence_id") or "").strip()
                    if not eid or eid in seen_ids:
                        continue
                    seen_ids.add(eid)
                    fp_rel = _safe_redact(rd.get("file_path") or rd.get("artifact_path") or "", 512).strip()
                    f_sha = str(rd.get("sha256") or "")
                    istate = "RECORDED_REFERENCE"
                    if fp_rel and not Path(fp_rel).is_absolute() and ".." not in Path(fp_rel).parts:
                        cand_er = (project_dir.resolve() / fp_rel).resolve()
                        if project_dir.resolve() in cand_er.parents and cand_er.is_file():
                            istate = "PRESENT_INTACT"
                            if not f_sha:
                                try:
                                    f_sha = _sha256_file_cached(cand_er, cand_er.stat())
                                except OSError:
                                    pass
                        else:
                            istate = "MISSING_HISTORICAL"
                    refs.append(
                        CanonicalEvidenceRef(
                            evidence_id=eid,
                            finding_id=str(rd.get("finding_id") or ""),
                            source_tool=str(rd.get("source_tool") or "state_db"),
                            original_evidence_ref=fp_rel or eid,
                            file_path=fp_rel,
                            sha256=f_sha,
                            captured_at_utc=str(rd.get("timestamp") or rd.get("created_at") or ""),
                            integrity_state=istate,
                            is_image=Path(fp_rel).suffix.lower() in img_exts,
                        )
                    )
                    if len(refs) >= ev_cap:
                        break
        except Exception:
            pass
        finally:
            if con_er is not None:
                try:
                    con_er.close()
                except Exception:
                    pass

    # 2. Extract evidence references embedded in findings (without fabricating missing files)
    for f in findings:
        fid = str(f.get("finding_id") or f.get("id") or "")
        ev_raw = f.get("evidence_ref") or f.get("original_evidence_ref") or f.get("evidence_path") or ""
        ev_list = f.get("evidence_references") or ([ev_raw] if ev_raw else [])
        if isinstance(ev_list, str):
            ev_list = [ev_list]
        for idx, item in enumerate(ev_list):
            s_item = _safe_redact(item, 512).strip()
            if not s_item:
                continue
            eid = f"EV-{hashlib.sha256(f'{fid}|{s_item}|{idx}'.encode('utf-8')).hexdigest()[:10].upper()}"
            if eid in seen_ids:
                continue
            seen_ids.add(eid)
            istate = str(f.get("evidence_integrity_state") or "RECORDED_REFERENCE")
            f_sha = str(f.get("evidence_hash_sha256") or f.get("sha256") or "")
            if project_dir is not None and not s_item.startswith(("http://", "https://")):
                base_resolved = project_dir.resolve()
                is_abs_or_escape = Path(s_item).is_absolute() or ".." in Path(s_item).parts
                cand: Path | None = None
                if not is_abs_or_escape:
                    try:
                        resolved_cand = (base_resolved / s_item).resolve()
                        if resolved_cand == base_resolved or base_resolved in resolved_cand.parents:
                            cand = resolved_cand
                        else:
                            is_abs_or_escape = True
                    except OSError:
                        is_abs_or_escape = True
                if is_abs_or_escape or cand is None:
                    istate = "REJECTED_OUT_OF_SCOPE"
                    f_sha = ""
                elif cand.is_file():
                    try:
                        st = cand.stat()
                        istate = "PRESENT_INTACT"
                        if not f_sha and st.st_size <= 25 * 1024 * 1024:
                            f_sha = _sha256_file_cached(cand, st)
                    except OSError:
                        pass
                elif s_item.startswith("evidence/") or s_item.endswith((".png", ".txt", ".json", ".xml", ".har")):
                    istate = "MISSING_HISTORICAL"
            refs.append(
                CanonicalEvidenceRef(
                    evidence_id=eid,
                    finding_id=fid,
                    source_tool=str(f.get("source_tool") or f.get("discovered_by") or "strix"),
                    original_evidence_ref=s_item,
                    file_path=s_item if not s_item.startswith(("http://", "https://")) else "",
                    sha256=f_sha,
                    captured_at_utc=str(f.get("evidence_captured_at") or f.get("created_at") or f.get("timestamp_utc") or ""),
                    integrity_state=istate,
                    reviewer_attribution=str(f.get("verified_by") or f.get("independent_reviewer_ref") or ""),
                    legal_hold=bool(f.get("legal_hold", False)),
                    is_image=Path(s_item).suffix.lower() in img_exts,
                )
            )
            if len(refs) >= 1200:
                break

    # 3. Read-only ctf_state.db ctf_evidence ingestion when present
    if project_dir is not None and (project_dir / "ctf_state.db").is_file() and len(refs) < 1200:
        con_ce = None
        try:
            con_ce = sqlite3.connect(f"file:{(project_dir / 'ctf_state.db').resolve()}?mode=ro", uri=True, timeout=3.0)
            con_ce.row_factory = sqlite3.Row
            tables_ce = {r[0] for r in con_ce.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "ctf_evidence" in tables_ce:
                for row in con_ce.execute("SELECT * FROM ctf_evidence ORDER BY rowid ASC LIMIT 1200"):
                    rd = dict(row)
                    eid = str(rd.get("evidence_id") or f"CTF-EV-{len(refs) + 1}").strip()
                    if eid in seen_ids:
                        continue
                    seen_ids.add(eid)
                    fp_raw = str(rd.get("file_path") or "").strip()
                    istate = "RECORDED_REFERENCE"
                    sha_v = str(rd.get("sha256") or "")
                    if fp_raw:
                        try:
                            p_res = project_dir.resolve()
                            cp = Path(fp_raw)
                            fp_res = (cp if cp.is_absolute() else (p_res / cp)).resolve()
                            if p_res in fp_res.parents and fp_res.is_file():
                                istate = "PRESENT_INTACT"
                            else:
                                istate = "MISSING_HISTORICAL" if not cp.is_absolute() else "REJECTED_OUT_OF_SCOPE"
                        except OSError:
                            istate = "RECORDED_REFERENCE"
                    refs.append(
                        CanonicalEvidenceRef(
                            evidence_id=eid,
                            finding_id=str(rd.get("challenge_id") or ""),
                            source_tool=str(rd.get("source") or "ctf_engine"),
                            original_evidence_ref=_safe_redact(_mask_flag_tokens(fp_raw or rd.get("content_preview") or rd.get("kind") or eid), 512),
                            file_path=fp_raw if (fp_raw and not Path(fp_raw).is_absolute() and ".." not in Path(fp_raw).parts) else "",
                            sha256=sha_v,
                            captured_at_utc=str(rd.get("created_at") or ""),
                            integrity_state=istate,
                            is_image=bool(fp_raw and Path(fp_raw).suffix.lower() in img_exts),
                        )
                    )
                    if len(refs) >= 1200:
                        break
        except Exception:
            pass
        finally:
            if con_ce is not None:
                try:
                    con_ce.close()
                except Exception:
                    pass

    state_counts = Counter(r.integrity_state for r in refs)
    intact_n = state_counts.get("PRESENT_INTACT", 0) + state_counts.get("RECORDED_REFERENCE", 0)
    missing_n = state_counts.get("MISSING_HISTORICAL", 0) + state_counts.get("MISSING_SINCE_CAPTURE", 0)
    tampered_n = state_counts.get("TAMPERED_HASH_MISMATCH", 0)
    summary = {
        "total_evidence_references": len(refs),
        "intact_or_recorded_count": intact_n,
        "missing_count": missing_n,
        "tampered_count": tampered_n,
        "by_state": dict(state_counts),
        "completeness_pct": round((intact_n / len(refs)) * 100.0, 2) if refs else (100.0 if not findings else 0.0),
        "ed25519_signing_supported": True,
        "integrity_attestation_note": "Evidence hashes and document signatures attest to artifact integrity only, never vulnerability verification truth.",
    }
    return refs, summary


def build_canonical_snapshot(
    *,
    project_id: str,
    run_id: str = "",
    project_dir: Path | str | None = None,
    findings_override: list[dict[str, Any]] | None = None,
    scope_override: dict[str, Any] | None = None,
    limitations_override: list[str] | None = None,
    runtime_stats_override: dict[str, Any] | None = None,
    business_contexts: dict[str, dict[str, Any]] | None = None,
    document_version: int = 1,
    synthetic_demonstration: bool = False,
) -> CanonicalReportSnapshot:
    """
    Build ONE authoritative, Pydantic-validated immutable CanonicalReportSnapshot from
    existing Hybrid STRIX SQLite records (read-only) or benign synthetic fixtures.
    """
    pdir = Path(project_dir) if project_dir else None
    raw_db: dict[str, Any] = _read_sqlite_ro(pdir / "state.db") if (pdir and (pdir / "state.db").is_file()) else {}

    # Merge findings from run_findings AND p08_validated_findings when no override is supplied
    source_tables_used: list[str] = []
    canonical_ag12_summary: dict[str, Any] | None = None
    ag12_verdict_by_fid: dict[str, str] = {}
    calibrated_sev_by_fid: dict[str, tuple[str, str]] = {}
    if findings_override is not None:
        raw_findings = [dict(f) for f in findings_override if isinstance(f, dict)]
        source_tables_used.append("explicit_fixture" if synthetic_demonstration else "caller_records")
    else:
        raw_findings = []
        seen_keys: set[str] = set()
        seen_finding_ids: set[str] = set()
        merged_alias_ids: set[str] = set()
        ag12_verdict_by_fid: dict[str, str] = {}

        # Phase 6.9.2: Consult canonical AG-12 accuracy snapshot (read-only) so Docs Studio,
        # Overview, Findings, Governance, and P6.9 agree on deduplicated finding totals & verdicts.
        canonical_ag12_summary = None
        merged_alias_ids: set[str] = set()
        ag12_verdict_by_fid: dict[str, str] = {}
        calibrated_sev_by_fid: dict[str, tuple[str, str]] = {}
        if pdir is not None and (pdir / "state.db").is_file():
            try:
                from nexus.canonical_counts import get_canonical_project_findings
                canon = get_canonical_project_findings(pdir, project_id)
                if canon.get("available") and canon.get("source") == "IndependentVerificationGuard.get_accuracy_snapshot":
                    canonical_ag12_summary = canon
                    merged_alias_ids = set(canon.get("merged_finding_ids") or [])
                    ag12_verdict_by_fid = dict(canon.get("verdict_by_finding_id") or {})
                    for cf in (canon.get("canonical_findings") or []):
                        cfid = str(cf.get("finding_id") or cf.get("id") or "").strip()
                        if cfid:
                            csev = _normalize_severity(cf.get("calibrated_severity") or cf.get("severity") or "")
                            creason = str(cf.get("calibration_reason") or cf.get("severity_calibration_reason") or "")
                            calibrated_sev_by_fid[cfid] = (csev, creason)
            except Exception:
                canonical_ag12_summary = None

        def _norm_ep(val: Any) -> str:
            return str(val or "").strip().lstrip("/").lower()

        def _norm_title(val: Any) -> str:
            return " ".join(str(val or "").strip().lower().split())

        for src_name, rows in (
            ("run_findings", raw_db.get("run_findings") or []),
            ("p08_validated_findings", raw_db.get("p08_findings") or []),
        ):
            if rows:
                source_tables_used.append(src_name)
            for idx, r in enumerate(rows):
                item = dict(r)
                # Phase 6.7 fix: unpack run_findings.raw_json without overwriting explicit SQL columns
                raw_j = item.get("raw_json")
                if isinstance(raw_j, str) and raw_j.strip().startswith("{"):
                    try:
                        parsed_raw = json.loads(raw_j)
                        if isinstance(parsed_raw, dict):
                            for rk, rv in parsed_raw.items():
                                if rk not in item or item.get(rk) in (None, "", []):
                                    item[rk] = rv
                    except Exception:
                        pass
                fid_s = str(item.get("finding_id") or item.get("id") or "").strip()
                if fid_s and fid_s in merged_alias_ids:
                    continue
                if fid_s and fid_s in ag12_verdict_by_fid:
                    item["verification_status"] = ag12_verdict_by_fid[fid_s]
                elif not item.get("verification_status") and item.get("classification"):
                    item["verification_status"] = item["classification"]
                item.setdefault("_source_table", src_name)
                if run_id and item.get("run_id") and str(item["run_id"]) != run_id:
                    continue
                if fid_s and fid_s in seen_finding_ids:
                    continue
                k = f"{fid_s or idx}|{_norm_title(item.get('title',''))}|{_norm_ep(item.get('endpoint',''))}"
                if k in seen_keys:
                    continue
                seen_keys.add(k)
                if fid_s:
                    seen_finding_ids.add(fid_s)
                raw_findings.append(item)

        # Phase 6.7/6.9.2: only ingest phases/p08_validated_findings.json when state.db had NO run_findings
        # (prevents stale/divergent p08 JSON files from inflating canonical DB finding totals).
        if pdir is not None and not raw_db.get("p08_findings") and not raw_db.get("run_findings"):
            p08_file = pdir / "phases" / "p08_validated_findings.json"
            if p08_file.is_file():
                try:
                    parsed_p08 = json.loads(p08_file.read_text(encoding="utf-8", errors="ignore"))
                    p08_items: list[dict[str, Any]] = []
                    if isinstance(parsed_p08, list):
                        p08_items = [x for x in parsed_p08 if isinstance(x, dict)]
                    elif isinstance(parsed_p08, dict):
                        for bkey, def_st in (("confirmed", "confirmed"), ("unverified", "unverified"), ("inconclusive", "inconclusive"), ("interrupted_review", "interrupted_review"), ("false_positives", "false_positive")):
                            for x in (parsed_p08.get(bkey) or []):
                                if isinstance(x, dict):
                                    xc = dict(x)
                                    xc.setdefault("verification_status", def_st)
                                    p08_items.append(xc)
                    added_p08 = 0
                    for idx_p, item in enumerate(p08_items):
                        item.setdefault("_source_table", "phases/p08_validated_findings.json")
                        fid_p = str(item.get("finding_id") or item.get("id") or "").strip()
                        if fid_p and (fid_p in seen_finding_ids or fid_p in merged_alias_ids):
                            continue
                        k = f"{fid_p or idx_p}|{_norm_title(item.get('title',''))}|{_norm_ep(item.get('endpoint',''))}"
                        if k not in seen_keys:
                            seen_keys.add(k)
                            if fid_p:
                                seen_finding_ids.add(fid_p)
                            raw_findings.append(item)
                            added_p08 += 1
                    if added_p08 > 0 and "phases/p08_validated_findings.json" not in source_tables_used:
                        source_tables_used.append("phases/p08_validated_findings.json")
                except Exception:
                    pass

        # Native STRIX run ingestion (read-only): support NATIVE:* runs and any project directory
        # whose findings live in vulnerabilities.json / vulnerabilities/*.md when state.db has no run_findings!
        native_run_meta: dict[str, Any] = {}
        if pdir is not None and (pdir / "run.json").is_file():
            try:
                native_run_meta = json.loads((pdir / "run.json").read_text(encoding="utf-8", errors="ignore"))
                if not isinstance(native_run_meta, dict):
                    native_run_meta = {}
            except Exception:
                native_run_meta = {}

        if pdir is not None and not raw_findings:
            pdir_res = pdir.resolve()
            vj_path = pdir / "vulnerabilities.json"
            native_items: list[dict[str, Any]] = []
            if vj_path.is_file():
                try:
                    raw_vj = json.loads(vj_path.read_text(encoding="utf-8", errors="ignore"))
                    if isinstance(raw_vj, list):
                        native_items = [x for x in raw_vj if isinstance(x, dict)]
                    elif isinstance(raw_vj, dict):
                        native_items = [x for x in (raw_vj.get("vulnerabilities") or raw_vj.get("findings") or []) if isinstance(x, dict)]
                except Exception:
                    native_items = []
            # Fallback to parsing vulnerabilities/*.md if vulnerabilities.json is absent or empty
            vdir = pdir / "vulnerabilities"
            if not native_items and vdir.is_dir():
                for md_p in sorted(vdir.glob("*.md")):
                    if not md_p.is_file() or md_p.name.lower() in ("readme.md", "index.md", "all_findings_combined.md"):
                        continue
                    try:
                        md_p.resolve().relative_to(pdir_res)
                        md_txt = md_p.read_text(encoding="utf-8", errors="ignore")
                    except Exception:
                        continue
                    rec_md: dict[str, Any] = {"id": md_p.stem, "finding_id": md_p.stem, "_source_table": "native_vulnerabilities_md"}
                    for ln in md_txt.splitlines()[:30]:
                        s_ln = ln.strip()
                        if s_ln.startswith("# ") and "title" not in rec_md:
                            rec_md["title"] = s_ln[2:].strip()
                        elif s_ln.lower().startswith("**severity:**"):
                            rec_md["severity"] = s_ln.split(":**", 1)[1].strip().lower()
                        elif s_ln.lower().startswith("**endpoint:**"):
                            rec_md["endpoint"] = s_ln.split(":**", 1)[1].strip()
                        elif s_ln.lower().startswith("**method:**"):
                            rec_md["method"] = s_ln.split(":**", 1)[1].strip().upper()
                        elif s_ln.lower().startswith("**cwe:**"):
                            rec_md["cwe"] = s_ln.split(":**", 1)[1].strip()
                        elif s_ln.lower().startswith("**cvss:**"):
                            rec_md["cvss"] = s_ln.split(":**", 1)[1].strip()
                        elif s_ln.lower().startswith("**target:**"):
                            rec_md["target"] = s_ln.split(":**", 1)[1].strip()
                        elif s_ln.lower().startswith("**found:**"):
                            rec_md["timestamp"] = s_ln.split(":**", 1)[1].strip()
                    sec_map = {
                        "description": "description",
                        "technical analysis": "technical_analysis",
                        "impact": "impact",
                        "evidence": "evidence",
                        "proof of concept": "poc_description",
                        "remediation": "remediation_steps",
                        "counterevidence": "counterevidence",
                        "assumptions": "assumptions",
                    }
                    cur_sec = ""
                    buf_lines: list[str] = []
                    for ln in md_txt.splitlines():
                        if ln.startswith("## "):
                            if cur_sec and buf_lines:
                                rec_md[cur_sec] = "\n".join(buf_lines).strip()
                            hdr_low = ln[3:].strip().lower()
                            cur_sec = next((v for k, v in sec_map.items() if hdr_low.startswith(k)), "")
                            buf_lines = []
                        elif cur_sec:
                            buf_lines.append(ln)
                    if cur_sec and buf_lines:
                        rec_md[cur_sec] = "\n".join(buf_lines).strip()
                    rec_md.setdefault("title", md_p.stem)
                    rec_md["evidence_references"] = [f"vulnerabilities/{md_p.name}"]
                    native_items.append(rec_md)

            if native_items:
                added_nat = 0
                for idx_n, item in enumerate(native_items):
                    rec_n = dict(item)
                    fid_n = str(rec_n.get("finding_id") or rec_n.get("id") or f"vuln-{idx_n + 1:04d}").strip()
                    rec_n["finding_id"] = fid_n
                    rec_n.setdefault("_source_table", "native_vulnerabilities_json")
                    # Preserve honest verification state: native STRIX findings without separate AG-12 record remain unverified unless explicitly sealed
                    if not rec_n.get("verification_status"):
                        rec_n["verification_status"] = "unverified"
                    md_cand = vdir / f"{fid_n}.md"
                    if md_cand.is_file() and not rec_n.get("evidence_references"):
                        rec_n["evidence_references"] = [f"vulnerabilities/{md_cand.name}"]
                    if fid_n in seen_finding_ids or fid_n in merged_alias_ids:
                        continue
                    seen_finding_ids.add(fid_n)
                    raw_findings.append(rec_n)
                    added_nat += 1
                if added_nat > 0:
                    src_lbl = str(native_items[0].get("_source_table") or "native_vulnerabilities_json")
                    if src_lbl not in source_tables_used:
                        source_tables_used.append(src_lbl)

        # Read archived false_positives/*.json & *.md (read-only) ONLY when not superseded by canonical AG-12 snapshot
        # and ALWAYS skip documentation files like README.md / INDEX.md!
        if pdir is not None and (pdir / "false_positives").is_dir() and canonical_ag12_summary is None:
            fp_added = 0
            seen_fids = {str(x.get("finding_id") or x.get("id") or "").strip() for x in raw_findings}
            for fp_file in sorted((pdir / "false_positives").iterdir()):
                if not fp_file.is_file() or fp_file.name.startswith("."):
                    continue
                if fp_file.name.lower() in ("readme.md", "index.md", "summary.md", "notes.md"):
                    continue
                if fp_file.suffix.lower() == ".json":
                    try:
                        obj = json.loads(fp_file.read_text(encoding="utf-8", errors="ignore"))
                    except Exception:
                        continue
                    items_fp = obj if isinstance(obj, list) else ([obj] if isinstance(obj, dict) else [])
                    for idx_fp, fp_rec in enumerate(items_fp):
                        if not isinstance(fp_rec, dict):
                            continue
                        fid_fp = str(fp_rec.get("finding_id") or fp_rec.get("id") or f"{fp_file.stem}-{idx_fp}").strip()
                        if fid_fp in seen_fids:
                            continue
                        seen_fids.add(fid_fp)
                        rec = dict(fp_rec)
                        rec["finding_id"] = fid_fp
                        rec["verification_status"] = "false_positive"
                        rec.setdefault("title", fid_fp)
                        rec.setdefault("_source_table", "false_positives_dir")
                        raw_findings.append(rec)
                        fp_added += 1
                elif fp_file.suffix.lower() == ".md":
                    fid_fp = fp_file.stem.strip()
                    if fid_fp in seen_fids:
                        continue
                    try:
                        txt_fp = fp_file.read_text(encoding="utf-8", errors="ignore")
                    except OSError:
                        continue
                    title_fp = fid_fp
                    rsn_fp = ""
                    sev_fp = "info"
                    for ln in txt_fp.splitlines()[:40]:
                        s_ln = ln.strip()
                        if s_ln.startswith("# ") and title_fp == fid_fp:
                            title_fp = s_ln[2:].strip()
                        elif "false positive comment" in s_ln.lower() or "rejection rationale" in s_ln.lower() or "reason:" in s_ln.lower():
                            parts = s_ln.split(":", 1)
                            if len(parts) == 2 and parts[1].strip():
                                rsn_fp = parts[1].strip()
                        elif s_ln.lower().startswith(("- **severity", "severity:")):
                            for sv in ("critical", "high", "medium", "low", "info"):
                                if sv in s_ln.lower():
                                    sev_fp = sv
                                    break
                    seen_fids.add(fid_fp)
                    raw_findings.append({
                        "finding_id": fid_fp,
                        "title": title_fp,
                        "severity": sev_fp,
                        "verification_status": "false_positive",
                        "validation_notes": rsn_fp or "Eliminated as false positive during independent verification.",
                        "evidence_ref": f"false_positives/{fp_file.name}",
                        "_source_table": "false_positives_dir",
                    })
                    fp_added += 1
            if fp_added > 0 and "false_positives_dir" not in source_tables_used:
                source_tables_used.append("false_positives_dir")

        # Read-only ctf_state.db ingestion for CTF:* workspaces when no enterprise findings exist
        if pdir is not None and not raw_findings and (pdir / "ctf_state.db").is_file():
            con_ctf = None
            try:
                con_ctf = sqlite3.connect(f"file:{(pdir / 'ctf_state.db').resolve()}?mode=ro", uri=True, timeout=5.0)
                con_ctf.row_factory = sqlite3.Row
                tbls_ctf = {r[0] for r in con_ctf.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if "ctf_challenges" in tbls_ctf:
                    cands_by_cid: dict[str, list[dict[str, Any]]] = {}
                    if "ctf_flag_candidates" in tbls_ctf:
                        for row in con_ctf.execute("SELECT * FROM ctf_flag_candidates ORDER BY rowid ASC"):
                            rd = dict(row)
                            cands_by_cid.setdefault(str(rd.get("challenge_id") or ""), []).append(rd)
                    execs_by_cid: dict[str, list[dict[str, Any]]] = {}
                    if "ctf_tool_executions" in tbls_ctf:
                        for row in con_ctf.execute("SELECT * FROM ctf_tool_executions ORDER BY rowid ASC"):
                            rd = dict(row)
                            execs_by_cid.setdefault(str(rd.get("challenge_id") or ""), []).append(rd)
                    added_ctf = 0
                    for row in con_ctf.execute("SELECT * FROM ctf_challenges ORDER BY rowid ASC"):
                        ch = dict(row)
                        cid = str(ch.get("challenge_id") or "").strip()
                        if not cid or cid in seen_finding_ids:
                            continue
                        cands = cands_by_cid.get(cid) or []
                        execs = execs_by_cid.get(cid) or []
                        statuses = [str(c.get("validation_status") or "").strip().upper() for c in cands]
                        if any(s in ("VALID", "SOLVED_VERIFIED", "CONFIRMED") for s in statuses):
                            ver_st = "confirmed"
                        elif cands and all(s in ("INVALID", "REJECTED") for s in statuses):
                            ver_st = "false_positive"
                        else:
                            ver_st = "unverified"
                        ev_lines: list[str] = []
                        ev_refs_ctf: list[str] = []
                        for c in cands[:5]:
                            ev_lines.append(
                                f"Candidate {c.get('candidate_id')}: {_mask_flag_tokens(c.get('value') or '')} "
                                f"[status={c.get('validation_status') or 'UNVERIFIED'}]"
                            )
                            if c.get("supporting_evidence"):
                                ev_lines.append(_mask_flag_tokens(c.get("supporting_evidence")))
                        poc_lines: list[str] = []
                        for ex in execs[:5]:
                            if ex.get("evidence_id"):
                                ev_refs_ctf.append(str(ex["evidence_id"]))
                            if ex.get("command_preview"):
                                poc_lines.append(f"$ {_mask_flag_tokens(ex.get('command_preview'))}")
                            if ex.get("stdout_preview"):
                                poc_lines.append(_mask_flag_tokens(str(ex.get("stdout_preview"))[:400]))
                        seen_finding_ids.add(cid)
                        raw_findings.append({
                            "finding_id": cid,
                            "title": _mask_flag_tokens(ch.get("title") or cid),
                            "severity": "high" if ver_st == "confirmed" else "medium",
                            "endpoint": str(ch.get("target_url") or "/"),
                            "description": _mask_flag_tokens(ch.get("summary") or ch.get("description") or ""),
                            "evidence": "\n".join(ev_lines),
                            "poc_script_code": "\n".join(poc_lines),
                            "evidence_references": ev_refs_ctf,
                            "verification_status": ver_st,
                            "category": str(ch.get("category") or "ctf"),
                            "created_at": str(ch.get("started_at") or ""),
                            "_source_table": "ctf_state_db",
                        })
                        added_ctf += 1
                    if added_ctf > 0 and "ctf_state_db" not in source_tables_used:
                        source_tables_used.append("ctf_state_db")
            except Exception:
                pass
            finally:
                if con_ctf is not None:
                    try:
                        con_ctf.close()
                    except Exception:
                        pass

        # Read-only findings.sarif fallback when no SQLite/JSON/Markdown findings exist
        if pdir is not None and not raw_findings and (pdir / "findings.sarif").is_file():
            try:
                sarif_obj = json.loads((pdir / "findings.sarif").read_text(encoding="utf-8", errors="ignore"))
                added_sarif = 0
                for s_run in (sarif_obj.get("runs") or []):
                    for idx_sr, sr in enumerate((s_run.get("results") or [])):
                        if not isinstance(sr, dict):
                            continue
                        rid_s = str(sr.get("ruleId") or f"SARIF-{idx_sr + 1:04d}").strip()
                        if rid_s in seen_finding_ids:
                            continue
                        lvl = str(sr.get("level") or "warning").lower()
                        sev_s = "high" if lvl == "error" else ("medium" if lvl == "warning" else "low")
                        msg_t = str((sr.get("message") or {}).get("text") or rid_s)
                        locs = sr.get("locations") or []
                        ep_s = "/"
                        if locs and isinstance(locs[0], dict):
                            ep_s = str(((locs[0].get("physicalLocation") or {}).get("artifactLocation") or {}).get("uri") or "/")
                        seen_finding_ids.add(rid_s)
                        raw_findings.append({
                            "finding_id": rid_s,
                            "title": _mask_flag_tokens(msg_t[:200]),
                            "severity": sev_s,
                            "endpoint": ep_s,
                            "description": _mask_flag_tokens(msg_t),
                            "verification_status": "unverified",
                            "_source_table": "findings.sarif",
                        })
                        added_sarif += 1
                if added_sarif > 0 and "findings.sarif" not in source_tables_used:
                    source_tables_used.append("findings.sarif")
            except Exception:
                pass

        # Reconcile canonical Desktop CTF session challenges & verdicts so Report Designer,
        # Docs Studio, and POST /api/docs/generate match Overview/Findings (including NATIVE:* & 0-row state.db).
        if (
            pdir is not None
            and not synthetic_demonstration
            and (os.environ.get("STRIX_TEST_MODE") != "1" or os.environ.get("STRIX_CTF_DESKTOP_DIR"))
        ):
            ctf_ch_by_lab: dict[str, dict[str, Any]] = {}
            try:
                from ctf.session_documentation import CTFSessionDocumentationManager

                strix_ctf_home = Path(
                    os.path.expanduser(
                        os.environ.get("STRIX_CTF_HOME")
                        or (
                            ""
                            if "/.strix" in (os.environ.get("STRIX_HOME") or "")
                            or (os.environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix")
                            else (os.environ.get("STRIX_HOME") or "")
                        )
                        or str(Path(__file__).resolve().parent.parent.parent)
                    )
                )
                bpath = strix_ctf_home / "run" / "ctf_session_bindings.json"
                bound_sn = ""
                if bpath.is_file() and not bpath.is_symlink():
                    bdata = json.loads(bpath.read_text(encoding="utf-8", errors="ignore"))
                    if isinstance(bdata, dict) and bdata:
                        if pdir.name in bdata:
                            bound_sn = str(bdata[pdir.name]).strip()
                        else:
                            for r_meta in (raw_db.get("runs") or []):
                                nrn = str(r_meta.get("native_run_name") or "").strip()
                                nrd = str(r_meta.get("native_run_dir") or "").strip()
                                cand_rn = nrn or (Path(nrd).name if nrd else "")
                                if cand_rn and cand_rn in bdata:
                                    bound_sn = str(bdata[cand_rn]).strip()
                                    break
                if bound_sn:
                    ctf_manifest = CTFSessionDocumentationManager().get_session(bound_sn)
                    for ch_m in (ctf_manifest.get("challenges") or []):
                        if isinstance(ch_m, dict):
                            cid_m = str(ch_m.get("challenge_id") or "").strip().upper()
                            if cid_m.startswith("LAB-"):
                                ctf_ch_by_lab[cid_m] = ch_m
            except Exception:
                ctf_ch_by_lab = {}

            lab_rx_snap = re.compile(r"\b(LAB-\d{3,4})\b", re.IGNORECASE)
            for rf_item in raw_findings:
                rf_id = str(rf_item.get("finding_id") or rf_item.get("id") or "").strip()
                if rf_id and rf_id in ag12_verdict_by_fid:
                    rf_item["verification_status"] = ag12_verdict_by_fid[rf_id]
                blob_rf = f"{rf_id} {rf_item.get('title','')} {rf_item.get('endpoint','')}"
                lm_rf = lab_rx_snap.search(blob_rf)
                if lm_rf and lm_rf.group(1).upper() in ctf_ch_by_lab:
                    cm = ctf_ch_by_lab[lm_rf.group(1).upper()]
                    if cm.get("contributor_id") and not rf_item.get("verified_by"):
                        rf_item["verified_by"] = str(cm["contributor_id"])

            added_canon_ctf = 0
            canon_cf_list = list((canonical_ag12_summary or {}).get("canonical_findings") or [])
            if not canon_cf_list and ctf_ch_by_lab:
                for cid_m, cm in sorted(ctf_ch_by_lab.items()):
                    canon_cf_list.append({
                        "finding_id": cid_m,
                        "title": cm.get("title") or cid_m,
                        "verification_status": "confirmed" if str(cm.get("verification_status") or "").upper() in ("SOLVED_VERIFIED", "FLAG_FOUND_UNSUBMITTED") else "unverified",
                        "category": cm.get("category") or "",
                        "agent_name": cm.get("contributor_id") or "",
                    })
            for cf in canon_cf_list:
                if not isinstance(cf, dict):
                    continue
                cfid = str(cf.get("finding_id") or cf.get("id") or "").strip()
                if not cfid or cfid in seen_finding_ids or cfid in merged_alias_ids:
                    continue
                seen_finding_ids.add(cfid)
                cm = ctf_ch_by_lab.get(cfid.upper()) or {}
                ver_st_cf = str(ag12_verdict_by_fid.get(cfid) or cf.get("verification_status") or "unverified")
                cat_cf = str(cm.get("category") or cf.get("category") or "")
                contrib_cf = str(cm.get("contributor_id") or cf.get("agent_name") or "")
                ep_cf = str(cm.get("target_url") or cf.get("endpoint") or f"/c/{cfid}/")
                title_cf = _mask_flag_tokens(cm.get("title") or cf.get("title") or cfid)
                obs_parts = []
                if cm.get("verification_status"):
                    obs_parts.append(f"CTF session status: {cm['verification_status']}")
                if cat_cf:
                    obs_parts.append(f"Category: {cat_cf}")
                if contrib_cf:
                    obs_parts.append(f"Contributor: {contrib_cf}")
                if cm.get("flag_masked"):
                    obs_parts.append(f"Flag: {_mask_flag_tokens(cm['flag_masked'])}")
                raw_findings.append({
                    "finding_id": cfid,
                    "title": title_cf,
                    "severity": str(cf.get("severity") or ("high" if ver_st_cf == "confirmed" else "medium")).lower(),
                    "endpoint": ep_cf,
                    "cwe": str(cm.get("cwe") or cf.get("cwe") or ""),
                    "description": f"Reconciled challenge finding {cfid}" + (f" ({cat_cf})" if cat_cf else "") + " from bound Desktop CTF session.",
                    "evidence": " | ".join(obs_parts),
                    "verification_status": ver_st_cf,
                    "verified_by": contrib_cf,
                    "_source_table": "ctf_session_reconciled",
                })
                added_canon_ctf += 1
            if added_canon_ctf > 0 and "ctf_session_reconciled" not in source_tables_used:
                source_tables_used.append("ctf_session_reconciled")

    # Index independent verification records by finding_id/target_id (Phase 6.7 schema fix: state.db uses target_id & verifier_agent)
    verif_by_fid: dict[str, list[dict[str, Any]]] = {}
    for vr in (raw_db.get("verification_records") or []):
        fid = str(vr.get("target_id") or vr.get("finding_id") or "").strip()
        if fid:
            verif_by_fid.setdefault(fid, []).append(
                {
                    "verification_id": str(vr.get("verification_id") or ""),
                    "verdict": str(vr.get("verdict") or vr.get("status") or ""),
                    "reviewer": str(vr.get("verifier_agent") or vr.get("reviewer_agent") or vr.get("verified_by") or "AG-12"),
                    "timestamp_utc": str(vr.get("created_at") or vr.get("verified_at") or ""),
                    "seal_present": bool(vr.get("seal_sha256") or vr.get("verification_seal")),
                    "notes": _safe_redact(vr.get("notes") or vr.get("false_positive_reason") or "", 400),
                }
            )

    # Detect active / partial / interrupted run status honestly
    runs = raw_db.get("runs") or []
    _nat_meta = native_run_meta if "native_run_meta" in locals() and isinstance(native_run_meta, dict) else {}
    eff_run_id = run_id or (str(runs[0].get("run_id") or "") if runs else str(_nat_meta.get("run_id") or _nat_meta.get("run_name") or "RUN-UNSPECIFIED"))
    run_status = ""
    matched_run_row: dict[str, Any] = {}
    for r in runs:
        if str(r.get("run_id") or "") == eff_run_id:
            matched_run_row = r
            run_status = str(r.get("status") or "").lower()
            break
    if not run_status and _nat_meta:
        run_status = str(_nat_meta.get("status") or "").lower()
    # Reconcile stale "running" DB row against its linked native run.json (read-only, never mutates DB!)
    if run_status == "running" and matched_run_row:
        nrd_str = str(matched_run_row.get("native_run_dir") or "").strip()
        if nrd_str:
            try:
                rj_p = Path(nrd_str) / "run.json"
                if rj_p.is_file():
                    rj_obj = json.loads(rj_p.read_text(encoding="utf-8", errors="ignore"))
                    rj_st = str(rj_obj.get("status") or "").strip().lower()
                    if rj_st in ("completed", "finished", "done", "stopped", "interrupted", "failed"):
                        run_status = rj_st
            except Exception:
                pass
    is_partial = run_status in ("running", "interrupted", "partial", "paused", "failed", "aborted")

    # Assemble scope & limitations honestly (recursively redacting any accidental credentials/tokens)
    pmeta = raw_db.get("project_meta") or {}
    scope: dict[str, Any] = {
        str(k): (_safe_redact(v, 512) if isinstance(v, str) else v)
        for k, v in (scope_override or {}).items()
    }
    if not scope:
        # Resolve actual target URL / domain from projects table, assessment_runs, native run.json, or scope_manifest.json
        resolved_target = (
            pmeta.get("seed_url")
            or pmeta.get("primary_domain")
            or pmeta.get("target")
            or pmeta.get("primary_target")
            or matched_run_row.get("target")
            or (runs[0].get("target") if runs else "")
            or ""
        )
        if not resolved_target and _nat_meta:
            for ti in (_nat_meta.get("targets_info") or []):
                if isinstance(ti, dict):
                    resolved_target = (ti.get("details") or {}).get("target_url") or ti.get("original") or ""
                    if resolved_target:
                        break
        if not resolved_target and pdir is not None and (pdir / "scope_manifest.json").is_file():
            try:
                sm = json.loads((pdir / "scope_manifest.json").read_text(encoding="utf-8", errors="ignore"))
                resolved_target = sm.get("seed_url") or sm.get("primary_domain") or sm.get("target") or ""
            except Exception:
                pass
        if not resolved_target and raw_findings:
            resolved_target = str(raw_findings[0].get("target") or raw_findings[0].get("root_domain") or "")
        clean_target = _safe_redact(resolved_target or "recorded_project_scope", 256)
        scope = {
            "project_id": project_id,
            "target": clean_target,
            "target_url": clean_target,
            "primary_domain": _safe_redact(pmeta.get("primary_domain") or clean_target, 256),
            "assessment_type": str(pmeta.get("assessment_type") or pmeta.get("workflow_name") or "vapt"),
            "run_status": run_status or "completed",
            "source_mode": "synthetic_demonstration" if synthetic_demonstration else ("native_strix_run_ro" if _nat_meta and not raw_db.get("run_findings") else "enterprise_sqlite_ro"),
        }
    if synthetic_demonstration:
        scope["synthetic_demonstration_label"] = "SYNTHETIC DEMONSTRATION DATA — NOT A LIVE ASSESSMENT"

    limitations: list[str] = [_safe_redact(x, 1024) for x in (limitations_override or [])]
    if is_partial:
        limitations.append(f"Assessment run {eff_run_id} has status '{run_status}' — report represents a partial/interrupted snapshot.")
    if synthetic_demonstration:
        limitations.append("Synthetic demonstration dataset created solely for Phase 6.6 documentation quality verification.")
    if not limitations:
        limitations.append("Report reflects strictly recorded local observations, evidence references, and independent AG-12 verdicts.")

    # Delegate core canonical reconciliation, compliance & business risk to Phase 6.5 assembler!
    ent_report = assemble_enterprise_report(
        project_id=project_id,
        scope=scope,
        findings=raw_findings,
        limitations=limitations,
        business_contexts=business_contexts,
    )

    # Index raw findings by normalized finding_id for rich field mapping without fabrication
    raw_by_fid: dict[str, dict[str, Any]] = {}
    for idx, rf in enumerate(raw_findings):
        fid = str(rf.get("finding_id") or rf.get("id") or f"F-{idx + 1:03d}")
        raw_by_fid.setdefault(fid, rf)

    canonical_findings: list[CanonicalFindingRecord] = []
    sev_counter: Counter[str] = Counter({"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0})
    ver_counter: Counter[str] = Counter({
        "confirmed": 0,
        "unverified": 0,
        "inconclusive": 0,
        "false_positive": 0,
        "interrupted_review": 0,
    })
    remediations: list[dict[str, Any]] = []
    reviewers_seen: Counter[str] = Counter()

    for tf in ent_report.get("technical_findings", []):
        fid = str(tf["finding_id"])
        src = raw_by_fid.get(fid, {})
        sev = _normalize_severity(tf.get("technical_severity"))
        cal_pair = calibrated_sev_by_fid.get(fid) if "calibrated_sev_by_fid" in locals() else None
        cal_sev = (cal_pair[0] if cal_pair and cal_pair[0] else sev)
        bucket = (
            ag12_verdict_by_fid[fid]
            if fid in ag12_verdict_by_fid
            else str(tf.get("verification_bucket") or canonicalize_verification_bucket(src.get("verification_status")))
        )
        sev_counter[cal_sev] += 1
        ver_counter[bucket] = ver_counter.get(bucket, 0) + 1

        v_hist = verif_by_fid.get(fid) or []
        latest_vr = v_hist[-1] if v_hist else {}
        reviewer_attr = _safe_redact(
            src.get("verified_by")
            or src.get("independent_reviewer_ref")
            or latest_vr.get("reviewer")
            or "",
            128,
        )
        if reviewer_attr:
            reviewers_seen[reviewer_attr] += 1
        seal_ok = bool(
            src.get("verification_seal")
            or src.get("ag12_seal")
            or src.get("seal_sha256")
            or latest_vr.get("seal_present")
        )

        ev_refs_raw = src.get("evidence_references") or ([src.get("evidence_ref")] if src.get("evidence_ref") else [])
        if isinstance(ev_refs_raw, str):
            ev_refs_raw = [ev_refs_raw]
        ev_refs_clean = [_safe_redact(x, 256) for x in ev_refs_raw if str(x or "").strip()]
        ev_ts_raw = src.get("evidence_capture_timestamps") or ([src.get("evidence_captured_at") or src.get("created_at")] if (src.get("evidence_captured_at") or src.get("created_at")) else [])
        if isinstance(ev_ts_raw, str):
            ev_ts_raw = [ev_ts_raw]
        ev_ts_clean = [str(x) for x in ev_ts_raw if str(x or "").strip()]

        recorded_obs = _safe_redact(
            src.get("actual_observation")
            or src.get("evidence")
            or src.get("reproduction_evidence")
            or src.get("sanitized_evidence")
            or src.get("evidence_summary")
            or "",
            3500,
        )
        poc_desc = _safe_redact(
            src.get("poc_description")
            or src.get("reproduction_steps")
            or src.get("proof_of_concept")
            or "",
            3500,
        )
        poc_code = _safe_redact(
            src.get("poc_script_code")
            or src.get("poc_code")
            or src.get("poc")
            or "",
            4500,
        )
        tech_analysis = _safe_redact(
            src.get("technical_analysis")
            or src.get("technical_explanation")
            or "",
            3500,
        )
        counterev = _safe_redact(
            src.get("counterevidence")
            or src.get("contradictory_evidence")
            or "",
            1800,
        )
        conf_rat = _safe_redact(src.get("confidence_rationale") or "", 1200)
        assump_raw = src.get("assumptions")
        if isinstance(assump_raw, list):
            assump_s = "; ".join(str(x) for x in assump_raw if str(x or "").strip())
        else:
            assump_s = str(assump_raw or "")
        assumptions_txt = _safe_redact(assump_s, 1200)
        http_meth = _safe_redact(src.get("method") or src.get("http_method") or "", 24).upper()
        cvss_raw = src.get("cvss") if src.get("cvss") not in (None, "") else src.get("cvss_v31_score")
        cvss_score_s = _safe_redact(cvss_raw or "", 32)
        cvss_vec_s = _safe_redact(src.get("cvss_v31_vector") or src.get("cvss_vector") or "", 128)

        # Fallback: if raw_json lacked poc_description/poc_script_code, safely read linked native markdown inside pdir
        if pdir is not None and not poc_desc and not poc_code:
            try:
                pdir_res = pdir.resolve()
                ev_dir = pdir_res / "evidence"
                if ev_dir.is_dir():
                    safe_fid_prefix = re.sub(r"[^A-Za-z0-9._-]+", "", fid)
                    if safe_fid_prefix:
                        md_matches = sorted(ev_dir.glob(f"{safe_fid_prefix}_EV-*.md"))
                        if md_matches:
                            md_fp = md_matches[0].resolve()
                            md_fp.relative_to(pdir_res)
                            md_txt = md_fp.read_text(encoding="utf-8", errors="ignore")
                            m_poc = re.search(r"(?ms)^##\s+Proof of Concept\s*\n(.*?)(?=^##\s+|\Z)", md_txt)
                            if m_poc:
                                poc_body = m_poc.group(1).strip()
                                m_code = re.search(r"```[a-zA-Z0-9_-]*\n(.*?)```", poc_body, re.S)
                                if m_code:
                                    poc_code = _safe_redact(m_code.group(1).strip(), 4500)
                                    poc_body_no_code = re.sub(r"```[a-zA-Z0-9_-]*\n.*?```", "", poc_body, flags=re.S).strip()
                                    if poc_body_no_code:
                                        poc_desc = _safe_redact(poc_body_no_code, 3500)
                                elif poc_body:
                                    poc_desc = _safe_redact(poc_body, 3500)
            except Exception:
                pass
        reviewer_conc = _safe_redact(
            src.get("false_positive_comment")
            or src.get("fp_reason")
            or src.get("reason")
            or src.get("validation_notes")
            or src.get("review_conclusion")
            or src.get("reviewer_notes")
            or "",
            2000,
        )
        if bucket == "confirmed":
            unverified_notice = ""
        elif bucket == "false_positive":
            unverified_notice = (
                "Disposition is 'false_positive' (Eliminated / Rejected). Documented below all verified and active findings "
                "for full audit transparency; excluded from active remediation risk score."
            )
        elif bucket == "inconclusive":
            unverified_notice = (
                "Disposition is 'inconclusive' (Conflicting or insufficient proof). Finding has NOT been promoted to "
                "independently verified by AG-12 and requires targeted follow-up verification."
            )
        elif bucket == "interrupted_review":
            unverified_notice = (
                "Disposition is 'interrupted_review' (Independent review interrupted before verdict). Finding has NOT been "
                "promoted to verified and requires re-queued AG-12 review."
            )
        else:
            unverified_notice = (
                f"Disposition is '{bucket}' (Not Verified). Finding has NOT been promoted to independently verified by AG-12."
            )
        missing_ev_notice = "" if (ev_refs_clean or recorded_obs) else "No recorded evidence artifact path or observation attached in source record."
        proposed_review = _safe_redact(src.get("proposed_future_review") or ("Schedule independent AG-12 verification with authorized evidence capture." if bucket in ("unverified", "inconclusive", "interrupted_review") else ""), 1000)
        confirmed_rem = _safe_redact(src.get("confirmed_remediation") or "", 1000)
        rem_guidance = _safe_redact(
            src.get("remediation_steps")
            or src.get("remediation")
            or src.get("remediation_guidance")
            or src.get("fix")
            or "Review affected component and apply defense-in-depth remediation matching the CWE class.",
            2500,
        )

        history = list(verif_by_fid.get(fid, []))
        if isinstance(src.get("review_history"), list):
            for h in src["review_history"]:
                if isinstance(h, dict):
                    history.append({k: _safe_redact(v, 256) for k, v in h.items()})

        cal_pair = calibrated_sev_by_fid.get(fid) if "calibrated_sev_by_fid" in locals() else None
        cal_sev = (cal_pair[0] if cal_pair and cal_pair[0] else sev)
        cal_reason = (cal_pair[1] if cal_pair and cal_pair[1] else ("Calibrated by decision_engine.py (raw preserved)" if cal_sev != sev else "Unchanged from raw SQLite severity"))

        rec = CanonicalFindingRecord(
            finding_id=fid,
            title=_safe_redact(tf.get("title") or src.get("title") or "Untitled Finding", 300),
            severity=sev,
            original_severity=sev,
            calibrated_severity=cal_sev,
            severity_calibration_reason=cal_reason,
            confidence=_safe_redact(src.get("confidence") or ("high" if bucket == "confirmed" and seal_ok else "unrated"), 64),
            review_status=_safe_redact(src.get("verification_status") or src.get("classification") or src.get("status") or bucket, 64),
            verification_bucket=bucket,
            affected_component=_safe_redact(tf.get("endpoint") or src.get("endpoint") or src.get("affected_component") or src.get("url") or "", 512),
            http_method=http_meth,
            cwe=_safe_redact(tf.get("cwe") or src.get("cwe") or "", 64),
            cvss_score=cvss_score_s,
            cvss_vector=cvss_vec_s,
            technical_description=_safe_redact(src.get("description") or src.get("technical_description") or "", 4000),
            technical_analysis=tech_analysis,
            supported_impact=_safe_redact(src.get("impact") or src.get("security_impact") or src.get("supported_impact") or "", 2000),
            recorded_observations=recorded_obs,
            poc_description=poc_desc,
            poc_script_code=poc_code,
            counterevidence=counterev,
            confidence_rationale=conf_rat,
            assumptions=assumptions_txt,
            reviewer_conclusion=reviewer_conc,
            unverified_claim_notice=unverified_notice,
            missing_evidence_notice=missing_ev_notice,
            proposed_future_review=proposed_review,
            confirmed_remediation=confirmed_rem,
            evidence_references=ev_refs_clean,
            evidence_capture_timestamps=ev_ts_clean,
            evidence_integrity_state=str(src.get("evidence_integrity_state") or ("PRESENT_INTACT" if ev_refs_clean else "NO_RECORDED_ARTIFACT")),
            independent_reviewer_attribution=reviewer_attr or ("AG-12" if seal_ok else "Unassigned"),
            recorded_procedure_ref=_safe_redact(src.get("recorded_procedure_ref") or src.get("procedure_ref") or "", 512),
            reproducibility_limitations=_safe_redact(src.get("reproducibility_limitations") or src.get("review_limitations") or ("Reproducibility unconfirmed pending AG-12 verification." if bucket != "confirmed" else ""), 1000),
            remediation_guidance=rem_guidance,
            compliance_references=tf.get("compliance") or {},
            business_risk=tf.get("business_risk") or {},
            review_history=history,
            ag12_seal_present=seal_ok,
            source_table=str(src.get("_source_table") or "run_findings"),
        )
        canonical_findings.append(rec)

        if bucket != "false_positive":
            remediations.append(
                {
                    "finding_id": fid,
                    "title": rec.title,
                    "severity": sev,
                    "verification_bucket": bucket,
                    "remediation_priority": (rec.business_risk or {}).get("remediation_priority", "verify_first_before_sla"),
                    "remediation_status": (rec.business_risk or {}).get("remediation_status", "open"),
                    "guidance": rem_guidance,
                    "affected_component": rec.affected_component,
                }
            )

    # Prioritize confirmed critical/high first, unverified clearly marked verify_first_before_sla
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    remediations.sort(key=lambda r: (0 if r["verification_bucket"] == "confirmed" else 1, sev_rank.get(r["severity"], 9), r["finding_id"]))

    ev_refs, ev_summary = _collect_evidence_refs(pdir, raw_findings, project_id)

    # Compliance aggregation across all 7 pinned frameworks (never claiming certification)
    fw_hits: dict[str, Counter[str]] = {k: Counter() for k in FRAMEWORK_VERSIONS}
    for rec in canonical_findings:
        if rec.verification_bucket == "false_positive":
            continue
        pcr = (rec.compliance_references or {}).get("potential_control_relevance") or {}
        key_map = {
            "owasp_top_10": "owasp_top_10_2021",
            "owasp_api_top_10": "owasp_api_top_10_2023",
            "cwe": "cwe_v4_14",
            "nist_800_53": "nist_sp_800_53_rev5",
            "iso_27001": "iso_27001_2022",
            "pci_dss": "pci_dss_4_0",
            "soc2": "soc2_tsc",
        }
        for fw_k, pcr_k in key_map.items():
            vals = pcr.get(pcr_k) or []
            if isinstance(vals, str):
                vals = [vals]
            for v in vals:
                if v and "Unmapped" not in str(v):
                    fw_hits[fw_k][str(v)] += 1

    compliance_summary = {
        "framework_versions": FRAMEWORK_VERSIONS,
        "certification_claimed": False,
        "advisory_notice": "Control references indicate potential technical relevance only and do not constitute formal audit attestation or compliance certification.",
        "control_hit_counts": {k: dict(v.most_common(15)) for k, v in fw_hits.items()},
        "total_mapped_controls": sum(len(v) for v in fw_hits.values()),
    }

    # Business impact summary (strictly non-fabricated; unknown remains unknown)
    biz_impact_counts = Counter(
        str((r.business_risk or {}).get("business_impact") or "unknown")
        for r in canonical_findings
        if r.verification_bucket != "false_positive"
    )
    supported_business = {
        "fabricated_business_impact": False,
        "technical_severity_immutable": True,
        "business_impact_distribution": dict(biz_impact_counts),
        "unknown_context_findings": biz_impact_counts.get("unknown", 0),
    }

    # Sort canonical findings in authoritative reporting order:
    # Verified (confirmed) -> Not Verified (unverified) -> Inconclusive -> Interrupted Review -> False Positives (bottom)
    _bucket_order = {
        "confirmed": 0,
        "unverified": 1,
        "inconclusive": 2,
        "interrupted_review": 3,
        "false_positive": 4,
    }
    _sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    canonical_findings.sort(
        key=lambda r: (
            _bucket_order.get(r.verification_bucket, 5),
            _sev_order.get(r.severity, 9),
            r.finding_id,
        )
    )

    # Runtime & coverage statistics (recorded only, never fabricated)
    rt_raw = dict(runtime_stats_override or raw_db.get("runtime_stats") or {})
    meth_prog = raw_db.get("methodology_progress") or {}
    cov_lims: list[str] = []
    if not meth_prog and not rt_raw.get("methodologies_executed"):
        cov_lims.append("No methodology execution telemetry recorded for this snapshot; coverage percentage is not fabricated.")
    if ver_counter.get("unverified", 0) > 0:
        cov_lims.append(f"{ver_counter['unverified']} finding(s) are classified as Not Verified (unverified) pending independent AG-12 review.")
    if ver_counter.get("inconclusive", 0) > 0:
        cov_lims.append(f"{ver_counter['inconclusive']} finding(s) are classified as Inconclusive due to conflicting or insufficient proof and require follow-up.")
    if ver_counter.get("interrupted_review", 0) > 0:
        cov_lims.append(f"{ver_counter['interrupted_review']} finding(s) had Interrupted/Error independent review and require re-queued verification.")
    if ver_counter.get("false_positive", 0) > 0:
        cov_lims.append(f"{ver_counter['false_positive']} finding(s) were eliminated as False Positives and are documented transparently below all verified and active findings.")
    if ev_summary["missing_count"] > 0:
        cov_lims.append(f"{ev_summary['missing_count']} evidence reference(s) are missing on disk and classified honestly.")

    runtime_stats = {
        "recorded_telemetry_present": bool(rt_raw or meth_prog),
        "tools_invoked_count": len(rt_raw.get("tools_invoked") or []) if isinstance(rt_raw.get("tools_invoked"), list) else int(rt_raw.get("tools_invoked_count") or 0),
        "methodologies_tracked": len(meth_prog) if isinstance(meth_prog, dict) else int(rt_raw.get("methodologies_tracked") or 0),
        "run_status": run_status or ("synthetic" if synthetic_demonstration else "completed"),
        "raw_findings_ingested": len(raw_findings),
        "deduplicated_findings": len(canonical_findings),
        "duplicates_suppressed": int((ent_report.get("executive_summary") or {}).get("duplicates_suppressed") or 0),
    }

    reviewer_attr_summary = {
        "ag12_authoritative": True,
        "sealed_confirmed_count": sum(1 for r in canonical_findings if r.verification_bucket == "confirmed" and r.ag12_seal_present),
        "reviewed_count": sum(1 for r in canonical_findings if r.verification_bucket in ("confirmed", "false_positive", "inconclusive")),
        "unreviewed_count": sum(1 for r in canonical_findings if r.verification_bucket in ("unverified", "interrupted_review")),
        "reviewers": dict(reviewers_seen),
    }

    source_ids = {
        "project_id": project_id,
        "assessment_run_id": eff_run_id,
        "source_tables": source_tables_used,
        "finding_ids": [r.finding_id for r in canonical_findings],
        "evidence_ids": [e.evidence_id for e in ev_refs],
    }

    # Deterministic content hash (excludes volatile timestamp & report_id so identical data produces identical hash!)
    core_for_hash = {
        "project_id": project_id,
        "assessment_run_id": eff_run_id,
        "report_schema_version": CANONICAL_SCHEMA_VERSION,
        "assessment_scope": scope,
        "assessment_limitations": limitations,
        "findings": [r.model_dump() for r in canonical_findings],
        "severity_distribution": dict(sev_counter),
        "verification_distribution": dict(ver_counter),
        "evidence_references": [e.model_dump() for e in ev_refs],
        "template_version": TEMPLATE_BUNDLE_VERSION,
    }
    snap_sha = _canonical_sha256(core_for_hash)
    report_id = f"RPT-{project_id[:16]}-V{document_version:03d}-{snap_sha[:10].upper()}"

    # Phase 6.7 Section 21 — Additive Unified Evidence Assurance Summary (10 required facets)
    unsupported_claims = [
        f"{r.finding_id}: missing recorded observation/evidence reference"
        for r in canonical_findings
        if (not r.evidence_references and not r.recorded_observations)
    ]
    conflicting_vrs = [
        f"{fid}: conflicting verdicts ({sorted({str(x.get('verdict') or '').upper() for x in hist if x.get('verdict')})})"
        for fid, hist in verif_by_fid.items()
        if len({str(x.get("verdict") or "").upper() for x in hist if x.get("verdict")}) > 1
    ]
    obs_refs = [
        {"finding_id": r.finding_id, "refs": list(r.evidence_references), "procedure_ref": r.recorded_procedure_ref}
        for r in canonical_findings
        if r.evidence_references or r.recorded_procedure_ref
    ]
    all_rev_hist = [
        {"finding_id": r.finding_id, "events": list(r.review_history)}
        for r in canonical_findings
        if r.review_history
    ]
    attributed_cnt = sum(1 for r in canonical_findings if r.independent_reviewer_attribution and r.independent_reviewer_attribution.lower() not in ("unassigned", "pending_ag12", ""))
    total_f = len(canonical_findings)
    comp_ratio = round(sum(1 for r in canonical_findings if (r.evidence_references or r.recorded_observations)) / total_f, 4) if total_f > 0 else 1.0
    ea_summary = {
        "schema_version": "6.7.0",
        "evidence_completeness": {
            "findings_with_evidence_or_observation": sum(1 for r in canonical_findings if (r.evidence_references or r.recorded_observations)),
            "denominator_total_findings": total_f,
            "completeness_ratio": comp_ratio,
            "is_vulnerability_accuracy": False,
        },
        "evidence_integrity": {
            "intact_or_recorded": int(ev_summary.get("intact_or_recorded_count", 0)),
            "missing": int(ev_summary.get("missing_count", 0)),
            "rejected_out_of_scope": int(ev_summary.get("rejected_out_of_scope_count", 0)),
            "hash_proves_integrity_only": True,
        },
        "review_attribution": {
            "attributed_findings": attributed_cnt,
            "missing_attribution_findings": total_f - attributed_cnt,
            "reviewers": dict(reviewers_seen),
        },
        "independent_review_status": {
            "ag12_authoritative": True,
            "distribution": dict(ver_counter),
            "sealed_confirmed_count": reviewer_attr_summary["sealed_confirmed_count"],
        },
        "unsupported_statements": {
            "count": len(unsupported_claims),
            "items": unsupported_claims[:30],
        },
        "conflicting_evidence": {
            "count": len(conflicting_vrs),
            "auto_resolved": False,
            "items": conflicting_vrs[:30],
        },
        "recorded_observation_references": {
            "count": len(obs_refs),
            "reconstructed_procedures_generated": False,
            "items": obs_refs[:50],
        },
        "historical_limitations": list(limitations) + [
            "Missing historical procedures are preserved as missing; commands are never fabricated from finding titles or CWE IDs."
        ],
        "advisory_ai_review_status": {
            "advisory_only": True,
            "ag12_overridden": False,
            "authoritative_state_mutated": False,
            "status": "available_readonly_advisory_layer",
        },
        "review_history": {
            "findings_with_review_history": len(all_rev_hist),
            "total_verification_records": sum(len(v) for v in verif_by_fid.values()),
        },
    }

    return CanonicalReportSnapshot(
        report_id=report_id,
        project_id=project_id,
        assessment_run_id=eff_run_id,
        report_schema_version=CANONICAL_SCHEMA_VERSION,
        document_version=document_version,
        created_at_utc=_utc_now(),
        assessment_scope=scope,
        assessment_limitations=limitations,
        finding_records=canonical_findings,
        severity_distribution=dict(sev_counter),
        verification_distribution=dict(ver_counter),
        evidence_references=ev_refs,
        evidence_integrity_status=ev_summary,
        recorded_reviewer_attribution=reviewer_attr_summary,
        remediation_recommendations=remediations,
        applicable_compliance_references=compliance_summary,
        supported_business_impact=supported_business,
        available_runtime_statistics=runtime_stats,
        coverage_limitations=cov_lims,
        source_record_identifiers=source_ids,
        template_version=TEMPLATE_BUNDLE_VERSION,
        report_generation_status="PARTIAL_VALIDATED" if is_partial else "VALIDATED",
        snapshot_sha256=snap_sha,
        is_partial_or_interrupted=is_partial,
        synthetic_demonstration=synthetic_demonstration,
        unobserved_procedures_fabricated=False,
        certification_claimed=False,
        ag12_authority_preserved=True,
        enterprise_report_payload=ent_report,
        evidence_assurance_summary=ea_summary,
    )
