#!/usr/bin/env python3
"""
Hybrid STRIX Phase 6.7 — Deterministic Evidence Assurance Analyzers (Sections 6, 13, 14, 15, 16, 18).

- Section 13: Deterministic, explainable completeness assessment with explicit denominators
  (never penalizes legitimately non-applicable fields; never conflated with detection accuracy).
- Section 14: Deterministic cross-record consistency assessment covering all 13 conflict classes
  (surfaces conflicts without silent auto-resolution).
- Section 15: Duplicate record accountability across 6 explicit relationship classes
  (never merges solely by title/category/CWE; never deletes historical records).
- Section 16: Strictly read-only (`?mode=ro`) historical invalid verification record classifier
  with mutually exclusive primary categories + overlapping secondary tags + non-mutating reconciliation preview.
- Section 18: Cryptographic & cross-process Ed25519 signing assurance verifier.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import sqlite3
from collections import Counter
from pathlib import Path
from typing import Any

from nexus.enterprise_p65.evidence_assurance import Ed25519KeyManager, EnterpriseEvidenceStore
from nexus.enterprise_p65.rbac_and_audit import EnterpriseAuditLedger
from nexus.evidence_assurance_p67 import CANONICAL_EVIDENCE_SCHEMA_VERSION
from nexus.evidence_assurance_p67.contract import (
    CanonicalEvidenceAssuranceRecord,
    is_authorized_ag12_reviewer,
    is_valid_iso8601,
    is_valid_sha256_hex,
    load_legacy_evidence_record,
    utc_now_iso,
)
from nexus.finding_accuracy import (
    enforce_confirmed_promotion_gate,
    select_authoritative_verification_record,
    validate_verification_record_integrity,
)

# Section 13 required vs optional canonical fields
REQUIRED_COMPLETENESS_FIELDS: tuple[str, ...] = (
    "evidence_id",
    "project_id",
    "assessment_run_id",
    "finding_id",
    "original_source_ref",
    "evidence_category",
    "observation_timestamp_utc",
    "recorded_collector_attribution",
    "original_artifact_ref",
    "sha256_digest",
    "redaction_status",
    "observation_summary",
    "schema_version",
    "authorization_context",
)

OPTIONAL_COMPLETENESS_FIELDS: tuple[str, ...] = (
    "collection_timestamp_utc",
    "recorded_reviewer_attribution",
    "supported_conclusion",
    "recorded_procedure_ref",
    "original_event_id",
    "recorded_tool_attribution",
    "documented_expected_result",
    "documented_observed_result",
    "reviewer_conclusion",
    "ag12_seal_sha256",
)

# Section 16 — 13 mutually exclusive primary categories (strict priority order)
SECTION16_CATEGORIES_13: tuple[str, ...] = (
    "missing_reviewer",
    "missing_evidence",
    "invalid_schema",
    "legacy_record",
    "unsupported_conclusion",
    "conflicting_verdict",
    "missing_project_context",
    "missing_run_context",
    "duplicate_record",
    "interrupted_review",
    "invalid_signature",
    "unavailable_artifact",
    "unknown_reason",
)

_SUPPORTED_SCHEMA_RE = re.compile(r"^(1\.0|4\.\d+|5\.\d+|6\.[0-7](?:\.\d+)?(?:-v)?|legacy_[a-z0-9_\.]+)$", re.IGNORECASE)
_PLACEHOLDER_VALUES = frozenset({"tbd", "todo", "n/a", "none", "null", "placeholder", "unknown", ""})
_CONTRADICTION_PAIRS: tuple[tuple[tuple[str, ...], tuple[str, ...], str], ...] = (
    (
        ("no vulnerability", "not vulnerable", "properly blocked", "rejected as false positive", "cannot reproduce", "mitigated", "returns 401", "returns 403"),
        ("confirmed vulnerable", "exploitable", "bypass succeeded", "unauthenticated access granted", "full compromise", "returns 200 with secret"),
        "observation_contradicts_conclusion",
    ),
    (
        ("http 404", "endpoint does not exist", "connection refused"),
        ("confirmed active exposure", "returned sensitive payload", "reproduced successfully"),
        "unreachable_observation_contradicts_confirmed_claim",
    ),
)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _field_present(record: CanonicalEvidenceAssuranceRecord, field_name: str) -> bool:
    val = getattr(record, field_name, None)
    if val is None:
        return False
    if isinstance(val, str):
        s = val.strip()
        if field_name in ("redaction_status", "provenance_status", "evidence_availability", "evidence_integrity"):
            return bool(s) and s.lower() not in ("unknown", "none", "")
        return bool(s) and s.lower() not in _PLACEHOLDER_VALUES
    if isinstance(val, (list, dict)):
        return len(val) > 0
    return True


def _resolve_artifact_path(artifact_ref: str | None, base_dir: Path | None = None) -> Path | None:
    """Resolve an evidence artifact path with strict base_dir containment (CWE-22 guard for both relative & absolute paths)."""
    if not artifact_ref:
        return None
    p = Path(artifact_ref)
    if base_dir is not None:
        base_res = base_dir.resolve()
        cand = (p if p.is_absolute() else (base_res / p)).resolve()
        try:
            cand.relative_to(base_res)
            return cand
        except ValueError:
            return None
    return p


def assess_evidence_completeness(
    record: CanonicalEvidenceAssuranceRecord,
    *,
    artifact_base_dir: Path | None = None,
) -> dict[str, Any]:
    """
    Section 13 — Deterministic, explainable completeness assessment.
    - Explicit denominators (`applicable_required_total`, `applicable_optional_total`).
    - Legitimately non-applicable fields (`record.non_applicable_fields`) are excluded from the denominator.
    - Never treats evidence completeness as vulnerability-detection accuracy (`is_vulnerability_accuracy=False`).
    """
    non_app = {f.strip() for f in record.non_applicable_fields if str(f).strip()}

    req_present: list[str] = []
    req_missing: list[str] = []
    req_na: list[str] = []
    for f in REQUIRED_COMPLETENESS_FIELDS:
        if f in non_app:
            req_na.append(f)
        elif _field_present(record, f):
            req_present.append(f)
        else:
            req_missing.append(f)

    opt_present: list[str] = []
    opt_unavail: list[str] = []
    opt_na: list[str] = []
    for f in OPTIONAL_COMPLETENESS_FIELDS:
        if f in non_app:
            opt_na.append(f)
        elif _field_present(record, f):
            opt_present.append(f)
        else:
            opt_unavail.append(f)

    # Check artifact resolvability & digest verifiability
    artifact_resolvable: bool | None = None
    hash_verifiable: bool | None = None
    if "original_artifact_ref" in non_app:
        artifact_resolvable = None
    elif record.original_artifact_ref:
        resolved = _resolve_artifact_path(record.original_artifact_ref, artifact_base_dir)
        artifact_resolvable = bool(resolved and resolved.is_file())
        if artifact_resolvable and is_valid_sha256_hex(record.sha256_digest):
            try:
                actual = _sha256_file(resolved)  # type: ignore[arg-type]
                hash_verifiable = (actual.lower() == str(record.sha256_digest).lower())
            except OSError:
                hash_verifiable = False
        elif record.sha256_digest:
            hash_verifiable = False
    else:
        artifact_resolvable = False
        hash_verifiable = False if "sha256_digest" not in non_app else None

    attribution_available = bool(record.recorded_collector_attribution or record.recorded_reviewer_attribution)
    context_available = bool(record.project_id and record.assessment_run_id and record.finding_id)
    limitations_documented = len(record.known_limitations) > 0

    req_denom = len(req_present) + len(req_missing)
    opt_denom = len(opt_present) + len(opt_unavail)
    req_ratio = round(len(req_present) / req_denom, 4) if req_denom > 0 else 1.0
    opt_ratio = round(len(opt_present) / opt_denom, 4) if opt_denom > 0 else 1.0

    if len(req_missing) == 0 and (artifact_resolvable in (True, None)) and (hash_verifiable in (True, None)):
        classification = "complete"
    elif req_ratio >= 0.75 and (hash_verifiable is not False):
        classification = "valid_incomplete"
    else:
        classification = "incomplete_or_unverifiable"

    reasons: list[str] = [
        f"{len(req_present)}/{req_denom} applicable required fields present ({len(req_na)} legitimately non-applicable excluded from denominator)."
    ]
    if req_missing:
        reasons.append(f"Missing required fields: {', '.join(req_missing)}.")
    if artifact_resolvable is False:
        reasons.append("Referenced artifact is missing or unresolvable on disk.")
    if hash_verifiable is False:
        reasons.append("SHA-256 digest is missing, malformed, or does not match artifact bytes.")
    if not attribution_available:
        reasons.append("Collector and reviewer attribution are both absent.")
    if not context_available:
        reasons.append("Project, assessment run, or finding context identifier is incomplete.")

    return {
        "evidence_id": record.evidence_id,
        "classification": classification,
        "required_present": req_present,
        "required_missing": req_missing,
        "required_non_applicable": req_na,
        "required_present_count": len(req_present),
        "applicable_required_total": req_denom,
        "required_completeness_ratio": req_ratio,
        "optional_present": opt_present,
        "optional_unavailable": opt_unavail,
        "optional_non_applicable": opt_na,
        "optional_present_count": len(opt_present),
        "applicable_optional_total": opt_denom,
        "optional_completeness_ratio": opt_ratio,
        "artifact_refs_resolvable": artifact_resolvable,
        "hashes_verifiable": hash_verifiable,
        "attribution_available": attribution_available,
        "context_available": context_available,
        "limitations_documented": limitations_documented,
        "rationale": " ".join(reasons),
        "is_vulnerability_accuracy": False,
    }


def assess_evidence_consistency(
    records: list[CanonicalEvidenceAssuranceRecord],
    *,
    expected_project_id: str | None = None,
    expected_run_id: str | None = None,
    known_finding_ids: set[str] | None = None,
    artifact_base_dir: Path | None = None,
    key_manager: Ed25519KeyManager | None = None,
    canonical_snapshot: dict[str, Any] | None = None,
    report_records: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """
    Section 14 — Deterministic cross-record consistency assessment across all 13 check classes.
    Surfaces conflicts explicitly (`auto_resolved=False`) and never mutates authoritative states.
    """
    conflicts: list[dict[str, Any]] = []
    per_record: dict[str, list[dict[str, Any]]] = {}

    def _add(ev_id: str, ctype: str, severity: str, detail: str) -> None:
        item = {
            "evidence_id": ev_id,
            "conflict_type": ctype,
            "severity": severity,
            "detail": detail,
            "auto_resolved": False,
        }
        conflicts.append(item)
        per_record.setdefault(ev_id, []).append(item)

    seen_ev_ids: dict[str, int] = {}
    verdicts_by_finding: dict[str, set[str]] = {}
    ev_by_finding: dict[str, list[str]] = {}

    for rec in records:
        eid = rec.evidence_id
        non_app = set(rec.non_applicable_fields)

        # 8. Duplicate evidence identifiers
        seen_ev_ids[eid] = seen_ev_ids.get(eid, 0) + 1
        if seen_ev_ids[eid] > 1:
            _add(eid, "duplicate_evidence_id", "high", f"Duplicate evidence_id '{eid}' observed ({seen_ev_ids[eid]} occurrences).")

        # 1. Project identifier mismatch / cross-project reference
        if expected_project_id and rec.project_id and rec.project_id != expected_project_id:
            _add(eid, "project_id_mismatch", "high", f"Record project_id '{rec.project_id}' mismatches expected project '{expected_project_id}'.")
        elif not rec.project_id and "project_id" not in non_app:
            _add(eid, "project_id_mismatch", "medium", "Missing project_id context on evidence record.")

        # 2. Run identifier mismatch
        if expected_run_id and rec.assessment_run_id and rec.assessment_run_id != expected_run_id:
            _add(eid, "run_id_mismatch", "medium", f"Record run_id '{rec.assessment_run_id}' mismatches expected run '{expected_run_id}'.")

        # 3. Finding identifier mismatch
        if known_finding_ids is not None and rec.finding_id and rec.finding_id not in known_finding_ids:
            _add(eid, "finding_id_mismatch", "high", f"Finding identifier '{rec.finding_id}' not found in authoritative project finding register.")

        # 4. Missing referenced artifact + SHA-256 hash integrity
        if "original_artifact_ref" not in non_app:
            if not rec.original_artifact_ref:
                _add(eid, "missing_referenced_artifact", "high", "No original_artifact_ref attached to evidence record.")
            else:
                rp = _resolve_artifact_path(rec.original_artifact_ref, artifact_base_dir)
                if not (rp and rp.is_file()):
                    _add(eid, "missing_referenced_artifact", "high", f"Referenced artifact not found on disk: '{rec.original_artifact_ref}'.")
                elif "sha256_digest" not in non_app:
                    if not is_valid_sha256_hex(rec.sha256_digest):
                        _add(eid, "hash_mismatch", "high", "Recorded SHA-256 digest is missing or malformed for existing artifact.")
                    else:
                        actual_sha = _sha256_file(rp)
                        if actual_sha.lower() != str(rec.sha256_digest).lower():
                            _add(eid, "hash_mismatch", "critical", f"Artifact SHA-256 mismatch: recorded={rec.sha256_digest[:16]}... actual={actual_sha[:16]}...")

        # 5. Invalid timestamp format
        if rec.observation_timestamp_utc and not is_valid_iso8601(rec.observation_timestamp_utc):
            _add(eid, "invalid_timestamp_format", "medium", f"Invalid ISO-8601 observation_timestamp_utc: '{rec.observation_timestamp_utc}'.")
        if rec.collection_timestamp_utc and not is_valid_iso8601(rec.collection_timestamp_utc):
            _add(eid, "invalid_timestamp_format", "medium", f"Invalid ISO-8601 collection_timestamp_utc: '{rec.collection_timestamp_utc}'.")
        if (
            rec.observation_timestamp_utc
            and rec.collection_timestamp_utc
            and is_valid_iso8601(rec.observation_timestamp_utc)
            and is_valid_iso8601(rec.collection_timestamp_utc)
        ):
            t_obs = datetime.datetime.fromisoformat(rec.observation_timestamp_utc.replace("Z", "+00:00"))
            t_col = datetime.datetime.fromisoformat(rec.collection_timestamp_utc.replace("Z", "+00:00"))
            if t_obs.tzinfo is None:
                t_obs = t_obs.replace(tzinfo=datetime.timezone.utc)
            if t_col.tzinfo is None:
                t_col = t_col.replace(tzinfo=datetime.timezone.utc)
            if t_col + datetime.timedelta(seconds=5) < t_obs:
                _add(eid, "invalid_timestamp_format", "medium", "Inconsistent timestamps: collection_timestamp_utc precedes observation_timestamp_utc.")

        # 6. Collect verdicts per finding for contradictory review states
        if rec.finding_id:
            ev_by_finding.setdefault(rec.finding_id, []).append(eid)
            v_norm = str(rec.verdict or rec.authoritative_finding_state or "").strip().upper()
            if v_norm in ("ACCEPTED", "CONFIRMED", "VERIFIED"):
                verdicts_by_finding.setdefault(rec.finding_id, set()).add("CONFIRMED")
            elif v_norm in ("REJECTED", "FALSE_POSITIVE"):
                verdicts_by_finding.setdefault(rec.finding_id, set()).add("FALSE_POSITIVE")
            elif v_norm == "INCONCLUSIVE":
                verdicts_by_finding.setdefault(rec.finding_id, set()).add("INCONCLUSIVE")

        # 7. Missing reviewer attribution / unauthorized reviewer / self-verification
        v_upper = str(rec.verdict or rec.authoritative_finding_state or "").strip().upper()
        claims_reviewed = v_upper in ("ACCEPTED", "CONFIRMED", "VERIFIED", "REJECTED", "FALSE_POSITIVE")
        if claims_reviewed:
            if not rec.recorded_reviewer_attribution or rec.recorded_reviewer_attribution.upper() == "MISSING_VERIFIER_IDENTITY":
                _add(eid, "missing_reviewer_attribution", "high", "Review verdict recorded without an attributed independent reviewer.")
            elif not is_authorized_ag12_reviewer(rec.recorded_reviewer_attribution):
                _add(eid, "missing_reviewer_attribution", "high", f"Reviewer '{rec.recorded_reviewer_attribution}' is not an authorized AG-12 verifier.")
            elif rec.recorded_collector_attribution and rec.recorded_collector_attribution.lower() == rec.recorded_reviewer_attribution.lower():
                _add(eid, "contradictory_review_states", "high", f"Self-verification conflict: collector and reviewer are identical ('{rec.recorded_reviewer_attribution}').")

        # 9. Signature mismatch
        if rec.signature_metadata is not None:
            if key_manager is not None:
                sig_payload = json.dumps(
                    {"evidence_id": rec.evidence_id, "sha256_digest": rec.sha256_digest, "project_id": rec.project_id},
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
                vres = key_manager.verify_bytes(sig_payload, rec.signature_metadata)
                if not vres.get("signature_valid"):
                    _add(eid, "signature_mismatch", "critical", f"Ed25519 signature verification failed: {','.join(vres.get('failure_reasons') or [])}.")
            elif rec.signature_status in ("invalid", "invalid_signature", "revoked", "tampered"):
                _add(eid, "signature_mismatch", "critical", f"Recorded signature status indicates failure: '{rec.signature_status}'.")
        elif rec.signature_status in ("invalid", "invalid_signature", "revoked", "tampered"):
            _add(eid, "signature_mismatch", "critical", f"Recorded signature status indicates failure: '{rec.signature_status}'.")

        # 12. Unsupported conclusion references & contradictory observation-vs-conclusion text
        obs_low = f"{rec.observation_summary or ''} {rec.documented_observed_result or ''}".lower()
        conc_low = f"{rec.supported_conclusion or ''} {rec.reviewer_conclusion or ''}".lower()
        if rec.supported_conclusion and not obs_low.strip() and not rec.original_artifact_ref:
            _add(eid, "unsupported_conclusion_reference", "high", "Supported conclusion stated without any recorded observation or artifact reference.")
        if obs_low.strip() and conc_low.strip():
            for neg_pats, pos_pats, ccode in _CONTRADICTION_PAIRS:
                if any(p in obs_low for p in neg_pats) and any(p in conc_low for p in pos_pats):
                    _add(eid, "contradictory_descriptions", "high", f"Contradictory evidence text ({ccode}): observation contradicts stated conclusion.")
                    break
        if v_upper in ("ACCEPTED", "CONFIRMED", "VERIFIED") and any(
            p in obs_low for p in ("not vulnerable", "rejected as false positive", "cannot reproduce", "no vulnerability")
        ):
            _add(eid, "unsupported_conclusion_reference", "high", "Confirmed/accepted verdict directly contradicts negative observation text.")

        # 13. Invalid schema versions
        if not rec.schema_version or not _SUPPORTED_SCHEMA_RE.match(rec.schema_version.strip()):
            _add(eid, "invalid_schema_version", "medium", f"Unsupported or malformed schema_version: '{rec.schema_version}'.")

        # 10. Snapshot mismatch
        if canonical_snapshot is not None:
            snap_proj = str(canonical_snapshot.get("project_id") or "")
            if snap_proj and rec.project_id and snap_proj != rec.project_id:
                _add(eid, "snapshot_mismatch", "high", f"Record project_id '{rec.project_id}' mismatches canonical snapshot project '{snap_proj}'.")
            snap_fids = {str(f.get("finding_id") or "") for f in (canonical_snapshot.get("finding_records") or []) if isinstance(f, dict)}
            if snap_fids and rec.finding_id and rec.finding_id not in snap_fids:
                _add(eid, "snapshot_mismatch", "medium", f"Finding '{rec.finding_id}' present in evidence record but absent from canonical snapshot.")

        # 11. Report-to-record mismatch
        if report_records is not None and rec.finding_id and rec.finding_id in report_records:
            rep = report_records[rec.finding_id]
            rep_status = str(rep.get("verification_bucket") or rep.get("verification_status") or "").strip().lower()
            rec_v = str(rec.verdict or rec.authoritative_finding_state or "").strip().lower()
            if rep_status == "confirmed" and rec_v in ("rejected", "false_positive", "inconclusive", "unverified", "not_verified", "pending_review", "interrupted_review"):
                _add(eid, "report_to_record_mismatch", "critical", f"Report displays finding '{rec.finding_id}' as confirmed, contradicting record status '{rec_v}'.")
            elif rep_status == "false_positive" and rec_v in ("accepted", "confirmed", "verified"):
                _add(eid, "report_to_record_mismatch", "high", f"Report displays finding '{rec.finding_id}' as false_positive, contradicting record status '{rec_v}'.")
            rep_sha = str(rep.get("sha256_digest") or "").strip()
            if rep_sha and rec.sha256_digest and rep_sha.lower() != rec.sha256_digest.lower():
                _add(eid, "report_to_record_mismatch", "high", f"Report artifact hash disagrees with authoritative evidence record '{eid}'.")

    # 6 (post-pass): Cross-record contradictory review states for same finding
    for fid, vset in verdicts_by_finding.items():
        if len(vset) > 1 and ("CONFIRMED" in vset and ("FALSE_POSITIVE" in vset or "INCONCLUSIVE" in vset)):
            for eid in ev_by_finding.get(fid, []):
                _add(
                    eid,
                    "contradictory_review_states",
                    "critical",
                    f"Finding '{fid}' has conflicting authoritative verdicts across records: {sorted(vset)} (preserved without silent resolution).",
                )

    type_counts = Counter(c["conflict_type"] for c in conflicts)
    return {
        "records_evaluated": len(records),
        "consistent": len(conflicts) == 0,
        "conflict_count": len(conflicts),
        "conflict_types": sorted(type_counts.keys()),
        "conflict_counts_by_type": dict(type_counts),
        "conflicts": conflicts,
        "per_record_conflicts": per_record,
        "auto_resolved_count": 0,
        "authoritative_states_mutated": False,
    }


def analyze_duplicate_accountability(
    records: list[CanonicalEvidenceAssuranceRecord],
    *,
    report_finding_entries: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """
    Section 15 — Duplicate Record Accountability across all 6 relationship classes:
      1. exact_duplicate_artifact
      2. repeated_observation
      3. duplicate_report_entry
      4. multiple_independent_observations
      5. related_but_distinct_findings
      6. conflicting_historical_records
    NEVER merges records merely on shared title/category/CWE; NEVER deletes historical records.
    """
    relationships: list[dict[str, Any]] = []

    # 1. Exact duplicate artifacts (same valid SHA-256 digest across distinct evidence IDs)
    by_digest: dict[str, list[CanonicalEvidenceAssuranceRecord]] = {}
    for r in records:
        if is_valid_sha256_hex(r.sha256_digest):
            by_digest.setdefault(str(r.sha256_digest).lower(), []).append(r)
    for dig, grp in by_digest.items():
        if len(grp) > 1:
            relationships.append({
                "relationship_type": "exact_duplicate_artifact",
                "source_evidence_ids": [g.evidence_id for g in grp],
                "finding_ids": sorted({g.finding_id or "" for g in grp if g.finding_id}),
                "digest_sha256": dig,
                "merged_automatically": False,
                "deleted_records": 0,
                "rationale": f"{len(grp)} records share identical artifact SHA-256 ({dig[:16]}...).",
            })

    # 2, 4, 6. Per-finding multi-record analysis
    by_fid: dict[str, list[CanonicalEvidenceAssuranceRecord]] = {}
    for r in records:
        if r.finding_id:
            by_fid.setdefault(r.finding_id, []).append(r)
    for fid, grp in by_fid.items():
        if len(grp) < 2:
            continue
        verdicts = {str(g.verdict or g.authoritative_finding_state or "").strip().upper() for g in grp if (g.verdict or g.authoritative_finding_state)}
        collectors = {str(g.recorded_collector_attribution or g.recorded_reviewer_attribution or "").strip().lower() for g in grp if (g.recorded_collector_attribution or g.recorded_reviewer_attribution)}
        summaries = {str(g.observation_summary or "").strip().lower() for g in grp if g.observation_summary}
        if ("ACCEPTED" in verdicts or "CONFIRMED" in verdicts) and ("REJECTED" in verdicts or "FALSE_POSITIVE" in verdicts or "INCONCLUSIVE" in verdicts):
            relationships.append({
                "relationship_type": "conflicting_historical_records",
                "source_evidence_ids": [g.evidence_id for g in grp],
                "finding_ids": [fid],
                "merged_automatically": False,
                "deleted_records": 0,
                "rationale": f"Finding '{fid}' has conflicting verdicts ({sorted(verdicts)}) across historical records.",
            })
        elif len(collectors) > 1:
            relationships.append({
                "relationship_type": "multiple_independent_observations",
                "source_evidence_ids": [g.evidence_id for g in grp],
                "finding_ids": [fid],
                "merged_automatically": False,
                "deleted_records": 0,
                "rationale": f"Finding '{fid}' supported by {len(collectors)} distinct collector/reviewer sources.",
            })
        elif len(summaries) == 1 and len(grp) > 1:
            relationships.append({
                "relationship_type": "repeated_observation",
                "source_evidence_ids": [g.evidence_id for g in grp],
                "finding_ids": [fid],
                "merged_automatically": False,
                "deleted_records": 0,
                "rationale": f"Finding '{fid}' has {len(grp)} repeated observations with identical summary text.",
            })

    # 5. Related but distinct findings (shared CWE/category across DIFFERENT finding_ids — explicitly NOT merged!)
    by_cat: dict[str, list[CanonicalEvidenceAssuranceRecord]] = {}
    for r in records:
        cwe = str(r.metadata.get("cwe") or r.evidence_category or "").strip().upper()
        if cwe and r.finding_id:
            by_cat.setdefault(cwe, []).append(r)
    for cwe, grp in by_cat.items():
        distinct_fids = sorted({g.finding_id for g in grp if g.finding_id})
        if len(distinct_fids) > 1:
            relationships.append({
                "relationship_type": "related_but_distinct_findings",
                "source_evidence_ids": [g.evidence_id for g in grp],
                "finding_ids": distinct_fids,
                "shared_category": cwe,
                "merged_automatically": False,
                "deleted_records": 0,
                "rationale": f"Findings {distinct_fids} share category/CWE '{cwe}' — kept strictly distinct (never merged on title/category/CWE).",
            })

    # 3. Duplicate report entries
    if report_finding_entries:
        rep_counts = Counter(str(x.get("finding_id") or "") for x in report_finding_entries if str(x.get("finding_id") or ""))
        for fid, cnt in rep_counts.items():
            if cnt > 1:
                relationships.append({
                    "relationship_type": "duplicate_report_entry",
                    "source_evidence_ids": [r.evidence_id for r in by_fid.get(fid, [])],
                    "finding_ids": [fid],
                    "occurrences": cnt,
                    "merged_automatically": False,
                    "deleted_records": 0,
                    "rationale": f"Finding '{fid}' appears {cnt} times in rendered report entries.",
                })

    counts = Counter(r["relationship_type"] for r in relationships)
    return {
        "records_inspected": len(records),
        "relationship_count": len(relationships),
        "counts_by_type": {
            k: int(counts.get(k, 0))
            for k in (
                "exact_duplicate_artifact",
                "repeated_observation",
                "duplicate_report_entry",
                "multiple_independent_observations",
                "related_but_distinct_findings",
                "conflicting_historical_records",
            )
        },
        "relationships": relationships,
        "merged_solely_on_title_cwe_count": 0,
        "historical_records_deleted": 0,
    }


def classify_historical_invalid_verification(
    vr: dict[str, Any],
    *,
    standalone_reasons: list[str],
    run_status: str = "",
    has_sibling_conflict: bool = False,
    is_duplicate_target: bool = False,
    artifact_unavailable: bool = False,
) -> dict[str, Any]:
    """
    Section 16 — Deterministic read-only classifier assigning:
      - 1 mutually exclusive `primary_category` from SECTION16_CATEGORIES_13
      - 0..N overlapping `secondary_tags`
    """
    reasons = [str(x) for x in standalone_reasons]
    notes = str(vr.get("notes") or "")
    ver = str(vr.get("verifier_agent") or "")
    seal = str(vr.get("seal_sha256") or "")
    tid = str(vr.get("target_id") or "")
    ttype = str(vr.get("target_type") or "")
    ev_raw = vr.get("independent_evidence_refs_json") or "[]"
    try:
        ev_list = json.loads(ev_raw) if isinstance(ev_raw, str) else list(ev_raw)
    except Exception:
        ev_list = []

    tags: set[str] = set()
    # Detect overlapping conditions
    is_missing_ver_guard = (ver.strip().upper() == "MISSING_VERIFIER_IDENTITY") or ("missing_verifier_identity" in notes.lower())
    is_d1_blank_ver_bug = (
        "verification_record_payload_tampered" in reasons
        and "sha256_seal_mismatch" in reasons
        and "[seal_meta:" in notes
        and "sv=2" in notes
        and len(notes) < 3950
    )
    is_d2_trunc = (len(notes) >= 3990 and "[seal_meta:" in notes and "rec_sha=" not in notes)
    is_d2_semicolon = (
        "verification_record_payload_tampered" in reasons
        and "; " in notes
        and "ep=" in notes
        and "sha256_seal_mismatch" not in reasons
    )
    is_legacy = (
        ("sv=1" in notes)
        or (bool(seal) and "sv=2" not in notes and len(ev_list) > 0 and "sha256_seal_mismatch" in reasons and "verification_record_payload_tampered" not in reasons)
        or (ttype == "attack_chain" and not notes.strip())
        or ("sha256_seal_mismatch" in reasons and "sv=2" in notes and "oev=" not in notes and len(ev_list) > 0 and "verification_record_payload_tampered" not in reasons)
    )
    is_policy_unsup = any(
        r.startswith("self_verification")
        or r.startswith("unrelated_endpoint")
        or r.startswith("unauthorized_verifier_role")
        for r in reasons
    )

    if is_missing_ver_guard or is_d1_blank_ver_bug or not ver.strip():
        tags.add("missing_reviewer")
    if "missing_independent_evidence_refs" in reasons or len(ev_list) == 0:
        tags.add("missing_evidence")
    if is_d2_trunc or is_d2_semicolon or not tid.strip():
        tags.add("invalid_schema")
    if is_legacy:
        tags.add("legacy_record")
    if is_policy_unsup:
        tags.add("unsupported_conclusion")
    if has_sibling_conflict:
        tags.add("conflicting_verdict")
    if not str(vr.get("project_id") or "").strip():
        tags.add("missing_project_context")
    if not str(vr.get("run_id") or "").strip():
        tags.add("missing_run_context")
    if is_duplicate_target:
        tags.add("duplicate_record")
    if run_status.lower() in ("interrupted", "interrupted_stale_reconciled", "timed_out"):
        tags.add("interrupted_review")
    if any(r in ("sha256_seal_mismatch", "missing_or_malformed_sha256_seal", "verification_record_payload_tampered") for r in reasons):
        tags.add("invalid_signature")
    if artifact_unavailable:
        tags.add("unavailable_artifact")

    # Mutually exclusive primary category (deterministic priority matching forensic root cause)
    if is_d2_trunc or is_d2_semicolon:
        primary = "invalid_schema"
    elif is_missing_ver_guard or is_d1_blank_ver_bug or not ver.strip():
        primary = "missing_reviewer"
    elif is_legacy:
        primary = "legacy_record"
    elif is_policy_unsup:
        primary = "unsupported_conclusion"
    elif "missing_independent_evidence_refs" in reasons or len(ev_list) == 0:
        primary = "missing_evidence"
    elif not str(vr.get("project_id") or "").strip():
        primary = "missing_project_context"
    elif not str(vr.get("run_id") or "").strip():
        primary = "missing_run_context"
    elif has_sibling_conflict:
        primary = "conflicting_verdict"
    elif artifact_unavailable:
        primary = "unavailable_artifact"
    elif run_status.lower() in ("interrupted", "interrupted_stale_reconciled", "timed_out"):
        primary = "interrupted_review"
    elif any(r in ("sha256_seal_mismatch", "missing_or_malformed_sha256_seal", "verification_record_payload_tampered") for r in reasons):
        primary = "invalid_signature"
    elif is_duplicate_target:
        primary = "duplicate_record"
    else:
        primary = "unknown_reason"
        tags.add("unknown_reason")

    return {
        "verification_id": str(vr.get("verification_id") or ""),
        "project_id": str(vr.get("project_id") or ""),
        "run_id": str(vr.get("run_id") or ""),
        "target_id": tid,
        "verdict": str(vr.get("verdict") or ""),
        "verifier_agent": ver,
        "primary_category": primary,
        "secondary_tags": sorted(tags),
        "raw_validator_reasons": reasons,
        "recommended_remediation": (
            "Preserve historical record read-only; do not auto-mutate or auto-promote. "
            "Surface in Human Review Queue until resolved via authorized AG-12 workflow."
        ),
    }


def scan_historical_evidence_baseline_ro(
    projects_root: Path | None = None,
    *,
    verify_evidence_hashes: bool = False,
    max_preview_records: int = 200,
) -> dict[str, Any]:
    """
    Sections 6 & 16 — Strictly read-only (`?mode=ro`) scan of enterprise project SQLite stores.
    Computes exact current counts across all projects, classifies all standalone-invalid historical
    verification records with mutually exclusive primary categories + overlapping secondary tags,
    and produces a non-mutating reconciliation preview (`production_mutated=False`).
    """
    root = projects_root or Path(os.environ.get("STRIX_PROJECTS_ROOT") or __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "ctf_projects"))
    if not root.is_dir():
        return {"available": False, "projects_root": str(root), "production_mutated": False}

    project_dbs = sorted(p / "state.db" for p in root.iterdir() if p.is_dir() and p.name.startswith("PRJ-") and (p / "state.db").is_file())
    total_runs = 0
    stale_runs = 0
    projects_with_stale_runs = 0
    total_findings = 0
    confirmed_findings = 0
    total_vrs = 0
    standalone_valid = 0
    standalone_invalid = 0
    context_valid = 0
    context_invalid = 0
    confirmed_sealed_strict_ro = 0
    confirmed_unsealed_strict_ro = 0
    total_evidence_rows = 0
    evidence_hashes_checked = 0
    evidence_hashes_valid = 0
    evidence_hashes_missing = 0
    evidence_hashes_mismatch = 0
    interrupted_vrs = 0
    legacy_vrs = 0
    duplicate_vrs = 0
    conflicting_vrs = 0

    primary_counts: Counter[str] = Counter({k: 0 for k in SECTION16_CATEGORIES_13})
    secondary_counts: Counter[str] = Counter({k: 0 for k in SECTION16_CATEGORIES_13})
    invalid_preview: list[dict[str, Any]] = []
    hist_50_project: dict[str, Any] = {}

    for db_path in project_dbs:
        pid = db_path.parent.name
        pdir = db_path.parent
        con = sqlite3.connect(f"file:{db_path.resolve()}?mode=ro", uri=True, timeout=5.0)
        con.row_factory = sqlite3.Row
        try:
            tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            run_status_map: dict[str, str] = {}
            if "assessment_runs" in tables:
                runs = [dict(r) for r in con.execute("SELECT run_id, status FROM assessment_runs").fetchall()]
                total_runs += len(runs)
                p_stale = sum(1 for r in runs if str(r.get("status") or "").lower() == "running")
                stale_runs += p_stale
                if p_stale > 0:
                    projects_with_stale_runs += 1
                for r in runs:
                    run_status_map[str(r.get("run_id") or "")] = str(r.get("status") or "")

            rf_rows: list[dict[str, Any]] = []
            rf_by_key: dict[tuple[str, str], dict[str, Any]] = {}
            rf_by_fid: dict[str, dict[str, Any]] = {}
            if "run_findings" in tables:
                rf_rows = [dict(r) for r in con.execute("SELECT * FROM run_findings").fetchall()]
                total_findings += len(rf_rows)
                for rf in rf_rows:
                    fid = str(rf.get("finding_id") or "")
                    rid = str(rf.get("run_id") or "")
                    rf_by_key[(rid, fid)] = rf
                    rf_by_fid.setdefault(fid, rf)

            ev_rows: list[dict[str, Any]] = []
            if "evidence_records" in tables:
                if verify_evidence_hashes:
                    ev_rows = [dict(r) for r in con.execute("SELECT evidence_id, finding_id, file_path, sha256, run_id FROM evidence_records").fetchall()]
                    total_evidence_rows += len(ev_rows)
                    for er in ev_rows:
                        fp = str(er.get("file_path") or "")
                        rec_sha = str(er.get("sha256") or "")
                        if fp:
                            evidence_hashes_checked += 1
                            p = Path(fp)
                            if not p.is_file():
                                evidence_hashes_missing += 1
                            else:
                                actual = _sha256_file(p)
                                if actual.lower() == rec_sha.lower():
                                    evidence_hashes_valid += 1
                                else:
                                    evidence_hashes_mismatch += 1
                else:
                    cnt_row = con.execute("SELECT COUNT(*) FROM evidence_records").fetchone()
                    total_evidence_rows += int(cnt_row[0] or 0) if cnt_row else 0

            vr_rows: list[dict[str, Any]] = []
            if "verification_records" in tables:
                vr_rows = [dict(r) for r in con.execute("SELECT * FROM verification_records ORDER BY rowid ASC").fetchall()]
                total_vrs += len(vr_rows)

            # Group VRs by (run_id, target_id) for duplicate & conflict checks
            vrs_by_target: dict[tuple[str, str], list[dict[str, Any]]] = {}
            for vr in vr_rows:
                k = (str(vr.get("run_id") or ""), str(vr.get("target_id") or ""))
                vrs_by_target.setdefault(k, []).append(vr)

            for vr in vr_rows:
                rid = str(vr.get("run_id") or "")
                tid = str(vr.get("target_id") or "")
                siblings = vrs_by_target.get((rid, tid), [])
                sib_verdicts = {str(s.get("verdict") or "").upper() for s in siblings}
                has_conflict = len(sib_verdicts) > 1 and ("ACCEPTED" in sib_verdicts and ("REJECTED" in sib_verdicts or "INCONCLUSIVE" in sib_verdicts))
                is_dup = len(siblings) > 1

                st_res = validate_verification_record_integrity(vr)
                st_ok = bool(st_res.get("valid"))
                finding_match = rf_by_key.get((rid, tid)) or rf_by_fid.get(tid)
                ctx_res = validate_verification_record_integrity(vr, finding=finding_match) if finding_match else st_res
                ctx_ok = bool(ctx_res.get("valid"))
                if ctx_ok:
                    context_valid += 1
                else:
                    context_invalid += 1

                if st_ok:
                    standalone_valid += 1
                else:
                    standalone_invalid += 1
                    # Check if any local path ref is missing on disk
                    art_unavail = False
                    try:
                        refs = json.loads(vr.get("independent_evidence_refs_json") or "[]")
                        for ref in refs:
                            rs = str(ref or "")
                            if rs.startswith("/") and not Path(rs).is_file():
                                art_unavail = True
                    except Exception:
                        pass
                    cls_item = classify_historical_invalid_verification(
                        vr,
                        standalone_reasons=list(st_res.get("reasons") or []),
                        run_status=run_status_map.get(rid, ""),
                        has_sibling_conflict=has_conflict,
                        is_duplicate_target=is_dup,
                        artifact_unavailable=art_unavail,
                    )
                    primary_counts[cls_item["primary_category"]] += 1
                    for t in cls_item["secondary_tags"]:
                        secondary_counts[t] += 1
                    if "interrupted_review" in cls_item["secondary_tags"]:
                        interrupted_vrs += 1
                    if "legacy_record" in cls_item["secondary_tags"]:
                        legacy_vrs += 1
                    if "duplicate_record" in cls_item["secondary_tags"]:
                        duplicate_vrs += 1
                    if "conflicting_verdict" in cls_item["secondary_tags"]:
                        conflicting_vrs += 1
                    if len(invalid_preview) < max_preview_records:
                        invalid_preview.append(cls_item)

            # Evaluate confirmed findings with full read-only store shim
            class _RoStoreShim:
                project_dir = pdir

                @staticmethod
                def get_evidence(finding_id: str | None = None) -> list[dict[str, Any]]:
                    if not finding_id:
                        return ev_rows
                    return [e for e in ev_rows if str(e.get("finding_id") or "") == finding_id]

                @staticmethod
                def get_verification_records(**_kw: Any) -> list[dict[str, Any]]:
                    return vr_rows

            for rf in rf_rows:
                if str(rf.get("classification") or "").upper() == "CONFIRMED":
                    confirmed_findings += 1
                    fid = str(rf.get("finding_id") or "")
                    rid = str(rf.get("run_id") or "")
                    cands = [v for v in vr_rows if str(v.get("target_id") or "") == fid and (not rid or str(v.get("run_id") or "") == rid)]
                    if not cands:
                        cands = [v for v in vr_rows if str(v.get("target_id") or "") == fid]
                    best_vr = select_authoritative_verification_record(cands, finding=rf) if cands else None
                    gate = enforce_confirmed_promotion_gate(
                        rf,
                        store=_RoStoreShim(),
                        verification_record=best_vr,
                        project_id=pid,
                        run_id=rid,
                        historical_record=False,
                    )
                    if gate.get("allowed_confirmed"):
                        confirmed_sealed_strict_ro += 1
                    else:
                        confirmed_unsealed_strict_ro += 1

            # Track historical 50-finding benchmark project PRJ-39DE8D5B / RUN-A74638FC
            if pid == "PRJ-39DE8D5B":
                r_f = [x for x in rf_rows if str(x.get("run_id") or "") == "RUN-A74638FC"]
                r_v = [x for x in vr_rows if str(x.get("run_id") or "") == "RUN-A74638FC"]
                reviewed_targets = {str(x.get("target_id") or "") for x in r_v if str(x.get("target_id") or "")}
                hist_50_project = {
                    "project_id": pid,
                    "run_id": "RUN-A74638FC",
                    "raw_run_findings": len(r_f),
                    "verification_records": len(r_v),
                    "reviewed_target_ids": len(reviewed_targets),
                    "historical_unique_findings_ref": 50,
                    "historical_reviewed_ref": 16,
                }
        finally:
            con.close()

    return {
        "available": True,
        "scanned_at_utc": utc_now_iso(),
        "projects_root": str(root),
        "production_mutated": False,
        "approval_required_for_any_mutation": True,
        "totals": {
            "project_databases": len(project_dbs),
            "assessment_runs": total_runs,
            "stale_running_runs": stale_runs,
            "projects_with_stale_runs": projects_with_stale_runs,
            "run_findings": total_findings,
            "confirmed_findings": confirmed_findings,
            "confirmed_sealed_strict_ro_store": confirmed_sealed_strict_ro,
            "confirmed_unsealed_strict_ro_store": confirmed_unsealed_strict_ro,
            "verification_records": total_vrs,
            "standalone_valid_vrs": standalone_valid,
            "standalone_invalid_vrs": standalone_invalid,
            "context_valid_vrs": context_valid,
            "context_invalid_vrs": context_invalid,
            "evidence_records": total_evidence_rows,
            "evidence_hashes_checked": evidence_hashes_checked,
            "evidence_hashes_valid": evidence_hashes_valid,
            "evidence_hashes_missing": evidence_hashes_missing,
            "evidence_hashes_mismatch": evidence_hashes_mismatch,
            "invalid_vr_interrupted_overlap": interrupted_vrs,
            "invalid_vr_legacy_overlap": legacy_vrs,
            "invalid_vr_duplicate_overlap": duplicate_vrs,
            "invalid_vr_conflicting_overlap": conflicting_vrs,
        },
        "invalid_vr_primary_categories": dict(primary_counts),
        "invalid_vr_secondary_tag_overlaps": dict(secondary_counts),
        "invalid_reconciliation_preview_count": len(invalid_preview),
        "invalid_reconciliation_preview": invalid_preview,
        "historical_50_finding_project": hist_50_project,
    }


def verify_cryptographic_assurance(
    *,
    key_dir: Path,
    audit_db_path: Path | None = None,
    evidence_db_path: Path | None = None,
    document_manifest_paths: list[Path] | None = None,
    read_only: bool = False,
) -> dict[str, Any]:
    """
    Section 18 — Comprehensive cryptographic & cross-process signing assurance check.
    Verifies key permissions (`0o700` dir, `0o600` private keys), registry integrity,
    no private key leakage, Ed25519 sign/verify roundtrip (skipped when `read_only=True`),
    audit chain, and document manifests.
    """
    checks: dict[str, Any] = {}
    errors: list[str] = []

    if read_only and not (key_dir / "key_registry.json").is_file():
        return {
            "verified_at_utc": utc_now_iso(),
            "key_dir": str(key_dir),
            "read_only": True,
            "all_passed": False,
            "errors": ["key_registry_not_initialized"],
            "checks": {"registered_key_count": 0, "private_key_exposed_in_list": False},
            "cryptographic_signature_proves_vulnerability": False,
        }

    km = Ed25519KeyManager(key_dir)
    dir_mode = oct(key_dir.stat().st_mode & 0o777) if key_dir.is_dir() else "missing"
    checks["key_dir_mode"] = dir_mode
    if dir_mode != "0o700":
        errors.append(f"key_dir_permissions_not_0700:{dir_mode}")

    priv_files = sorted(key_dir.glob("*.priv.pem"))
    priv_modes = {p.name: oct(p.stat().st_mode & 0o777) for p in priv_files}
    checks["private_key_modes"] = priv_modes
    for fname, mode in priv_modes.items():
        if mode != "0o600":
            errors.append(f"private_key_permissions_not_0600:{fname}:{mode}")

    pub_keys = km.list_public_keys()
    checks["registered_key_count"] = len(pub_keys)
    checks["private_key_exposed_in_list"] = any("BEGIN PRIVATE KEY" in json.dumps(k) or k.get("private_key_exported") for k in pub_keys)
    if checks["private_key_exposed_in_list"]:
        errors.append("private_key_exposed_in_public_key_list")

    if read_only:
        checks["cross_instance_ed25519_verify"] = "skipped_readonly_mode"
        checks["active_key_present"] = any(k.get("status") == "active" for k in pub_keys)
    else:
        # Cross-instance reload verification (simulates cross-process verifier reading key created by signer)
        probe_payload = b"strix-p67-crypto-assurance-probe"
        sig = km.sign_bytes(probe_payload, operator="p67_crypto_verifier")
        km_second = Ed25519KeyManager(key_dir)
        vres = km_second.verify_bytes(probe_payload, sig)
        checks["cross_instance_ed25519_verify"] = bool(vres.get("signature_valid"))
        if not vres.get("signature_valid"):
            errors.append(f"cross_instance_verify_failed:{vres.get('failure_reasons')}")

    # Verify audit chain if provided
    if audit_db_path and audit_db_path.is_file():
        ledger = EnterpriseAuditLedger(audit_db_path, km)
        achain = ledger.verify_chain()
        checks["audit_chain"] = achain
        if not achain.get("valid"):
            errors.append(f"audit_chain_invalid:{achain.get('errors')}")

    # Verify evidence DB custody & legal hold awareness if provided
    if evidence_db_path and evidence_db_path.is_file():
        estore = EnterpriseEvidenceStore(evidence_db_path, km)
        checks["evidence_store_available"] = True
        con = sqlite3.connect(f"file:{evidence_db_path.resolve()}?mode=ro", uri=True, timeout=3.0)
        try:
            cnt = con.execute("SELECT COUNT(*), SUM(CASE WHEN legal_hold=1 THEN 1 ELSE 0 END) FROM enterprise_evidence").fetchone()
            checks["enterprise_evidence_rows"] = int(cnt[0] or 0) if cnt else 0
            checks["legal_hold_rows"] = int(cnt[1] or 0) if cnt else 0
        finally:
            con.close()

    # Verify document manifests if provided
    mf_results: list[dict[str, Any]] = []
    if document_manifest_paths:
        from nexus.doc_platform.storage_and_index import verify_document_manifest

        for mp in document_manifest_paths:
            if mp.is_file():
                res = verify_document_manifest(mp, km)
                mf_results.append({"manifest": str(mp), "valid": bool(res.get("valid")), "errors": res.get("errors", [])})
                if not res.get("valid"):
                    errors.append(f"document_manifest_invalid:{mp.name}")
    checks["document_manifests"] = mf_results

    return {
        "verified_at_utc": utc_now_iso(),
        "key_dir": str(key_dir),
        "all_passed": len(errors) == 0,
        "errors": errors,
        "checks": checks,
        "cryptographic_signature_proves_vulnerability": False,
    }
