#!/usr/bin/env python3
"""
Hybrid STRIX Phase 6.7 — Unified Canonical Evidence Assurance Contract (Sections 7, 8, 11, 12, 17).

- 30-field CanonicalEvidenceAssuranceRecord (Pydantic v2) with optional fields strictly optional
  (zero fabricated defaults) and backward-compatible legacy readers for Phases 4.x–6.6.
- 12 separate assurance dimensions (NEVER collapsed into a single confidence score).
- Truthful recorded-procedure traceability (6 classifications, zero command reconstruction).
- Normalized read-only 9-category finding lifecycle presentation mapping preserving authoritative DB fields.
- 6-role AG-12 authority separation auditor.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import re
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from nexus.evidence_assurance_p67 import CANONICAL_EVIDENCE_SCHEMA_VERSION
from nexus.observability_p69.sanitizer import redact_full_then_truncate, sanitize_observability_payload

# Section 8 — 12 mandatory separate assurance dimensions (never collapsed to one score)
ASSURANCE_DIMENSIONS_12: tuple[str, ...] = (
    "artifact_availability",
    "artifact_integrity",
    "signature_validity",
    "provenance",
    "attribution",
    "evidence_completeness",
    "context_consistency",
    "independent_review_status",
    "conclusion_support",
    "recorded_procedure_availability",
    "historical_reproducibility_limitations",
    "report_consistency",
)

# Section 11 — 6 mandatory separated actor/authority roles
AUTHORITY_ROLES_6: tuple[str, ...] = (
    "original_finding_proposer",
    "independent_reviewer",
    "ai_advisory_reviewer",
    "human_operator",
    "report_generator",
    "evidence_custodian",
)

# Section 12 — 6 mandatory recorded-procedure traceability classifications
PROCEDURE_CLASSIFICATIONS_6: tuple[str, ...] = (
    "recorded_historical_procedure",
    "recorded_historical_observation",
    "reviewer_interpretation",
    "proposed_documentation_correction",
    "missing_procedure_record",
    "unestablished_reproducibility",
)

# Section 17 — 9 normalized read-only presentation lifecycle categories
PRESENTATION_LIFECYCLE_CATEGORIES_9: tuple[str, ...] = (
    "reported",
    "awaiting_review",
    "independently_reviewed",
    "confirmed",
    "not_verified",
    "inconclusive",
    "false_positive",
    "interrupted_review",
    "insufficient_evidence",
)

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_AG12_ROLE_MARKERS = (
    "ag-12",
    "ag12",
    "verification-team-lead",
    "repro-diff",
    "antifp-canary",
    "remediation-retest",
    "independent_reviewer",
)
_SUPPORTED_SCHEMA_PREFIXES = ("1.", "4.", "5.", "6.0", "6.1", "6.2", "6.3", "6.4", "6.5", "6.6", "6.7", "legacy")


def utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def is_valid_iso8601(ts: str | None) -> bool:
    if not ts or not isinstance(ts, str):
        return False
    s = ts.strip()
    if not s:
        return False
    try:
        datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
        return True
    except ValueError:
        return False


def is_valid_sha256_hex(digest: str | None) -> bool:
    return bool(digest and isinstance(digest, str) and _HEX64_RE.match(digest.strip()))


def is_authorized_ag12_reviewer(reviewer: str | None) -> bool:
    r = str(reviewer or "").strip()
    if not r:
        return False
    r_low = r.lower()
    # Strictly reject Wave peer discovery wrappers & non-AG-12 delegates in P6.7 evidence contract
    if re.search(r"\bwave-\d+-agent-\d+\b", r_low):
        return False
    for m_wrap in re.finditer(r"[\(\[]([^\(\)\[\]]+)[\)\]]", r_low):
        inner = m_wrap.group(1).split(":", 1)[0].strip()
        if inner and not re.match(r"^(?:ag-?12|verification[-_\s]?team|independent[-_\s]?verifier|exhaustive[-_\s]?verifier)\b", inner):
            return False
    try:
        from nexus.finding_accuracy import _canonical_specialist_identity
        _, _, auth = _canonical_specialist_identity(r)
        return bool(auth)
    except Exception:
        if any(
            bad in r_low
            for bad in ("missing_verifier", "unassigned", "unverified", "not_verified", "none", "unknown", "ai_advisory", "fake", "wave-")
        ):
            return False
        return bool(re.match(r"^(?:ag-?12|verification[-_\s]?team|independent[-_\s]?verifier|exhaustive[-_\s]?verifier)\b", r_low))


class CanonicalEvidenceAssuranceRecord(BaseModel):
    """
    Phase 6.7 Section 7 Canonical Evidence Record supporting all 30 specified fields.
    Optional fields stay explicitly `None` or empty lists — never populated with invented defaults.
    """

    model_config = ConfigDict(extra="allow", validate_assignment=True)

    # 1–6: Identity & classification
    evidence_id: str = Field(..., min_length=1)
    project_id: str | None = None
    assessment_run_id: str | None = None
    finding_id: str | None = None
    original_source_ref: str | None = None
    evidence_category: str | None = None

    # 7–10: Timestamps & attribution
    observation_timestamp_utc: str | None = None
    collection_timestamp_utc: str | None = None
    recorded_collector_attribution: str | None = None
    recorded_reviewer_attribution: str | None = None

    # 11–17: Artifact, cryptographic integrity, custody & redaction
    original_artifact_ref: str | None = None
    sha256_digest: str | None = None
    signature_status: str = "unsigned"
    chain_of_custody_status: str = "untracked"
    redaction_status: str = "unknown"
    evidence_availability: str = "unknown"
    evidence_integrity: str = "unverified"

    # 18–24: Completeness, observations, conclusions, conflicts, schema
    evidence_completeness: dict[str, Any] | None = None
    observation_summary: str | None = None
    supported_conclusion: str | None = None
    known_limitations: list[str] = Field(default_factory=list)
    related_evidence_ids: list[str] = Field(default_factory=list)
    conflict_indicators: list[str] = Field(default_factory=list)
    schema_version: str = CANONICAL_EVIDENCE_SCHEMA_VERSION

    # 25–30: Review history, provenance, authorization, procedure, retention, legal hold
    review_history: list[dict[str, Any]] = Field(default_factory=list)
    provenance_status: str = "unknown"
    authorization_context: str | None = None
    recorded_procedure_ref: str | None = None
    retention_status: str = "standard"
    legal_hold_status: bool = False

    # Additive truthful traceability & compatibility metadata (optional, never invented)
    original_event_id: str | None = None
    recorded_tool_attribution: str | None = None
    documented_expected_result: str | None = None
    documented_observed_result: str | None = None
    reviewer_conclusion: str | None = None
    verdict: str | None = None
    authoritative_finding_state: str | None = None
    ag12_seal_sha256: str | None = None
    signature_metadata: dict[str, Any] | None = None
    non_applicable_fields: list[str] = Field(default_factory=list)
    legacy_source_schema: str | None = None
    synthetic_demonstration: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)

    def canonical_content_hash(self) -> str:
        """Deterministic SHA-256 over immutable core record fields (excludes derived completeness)."""
        payload = self.model_dump(
            exclude={"evidence_completeness", "signature_metadata"},
            mode="json",
        )
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()


def _opt_str(val: Any) -> str | None:
    if val is None:
        return None
    s = str(val).strip()
    return s if s else None


def load_legacy_evidence_record(
    raw: dict[str, Any],
    *,
    source_schema_hint: str | None = None,
    redact: bool = True,
) -> CanonicalEvidenceAssuranceRecord:
    """
    Backward-compatible read-only adapter normalizing historical STRIX records
    (`evidence_records`, `UnifiedEvidenceRecord`, `EnterpriseEvidenceStore`, `verification_records`)
    into `CanonicalEvidenceAssuranceRecord` WITHOUT inventing missing values.
    """
    if not isinstance(raw, dict):
        raise ValueError("Evidence record payload must be a JSON object/dict")

    meta = raw.get("metadata") if isinstance(raw.get("metadata"), dict) else {}
    if not meta and isinstance(raw.get("metadata_json"), str):
        try:
            parsed = json.loads(raw["metadata_json"])
            if isinstance(parsed, dict):
                meta = parsed
        except Exception:
            meta = {}

    ev_id = _opt_str(
        raw.get("evidence_id")
        or raw.get("verification_id")
        or raw.get("id")
        or meta.get("evidence_id")
    ) or "EV-UNSPECIFIED"

    def _clean(v: Any, max_len: int = 4000) -> str | None:
        s = _opt_str(v)
        if s is None:
            return None
        return redact_full_then_truncate(s, max_len) if redact else s

    proj_id = _opt_str(raw.get("project_id") or meta.get("project_id"))
    run_id = _opt_str(raw.get("assessment_run_id") or raw.get("run_id") or raw.get("session_id") or meta.get("run_id"))
    finding_id = _opt_str(raw.get("finding_id") or raw.get("target_id") or meta.get("finding_id"))

    artifact_ref = _opt_str(
        raw.get("original_artifact_ref")
        or raw.get("file_path")
        or raw.get("evidence_file_path")
        or meta.get("file_path")
    )
    orig_src_ref = _opt_str(
        raw.get("original_source_ref")
        or raw.get("original_evidence_ref")
        or raw.get("evidence_ref")
        or artifact_ref
    )
    digest = _opt_str(
        raw.get("sha256_digest")
        or raw.get("sha256")
        or raw.get("file_sha256")
        or raw.get("evidence_hash_sha256")
        or raw.get("evidence_hash")
        or raw.get("content_sha256")
    )
    obs_ts = _opt_str(
        raw.get("observation_timestamp_utc")
        or raw.get("timestamp_utc")
        or raw.get("timestamp")
        or raw.get("collected_at")
        or raw.get("created_at")
        or raw.get("created_at_utc")
    )
    coll_ts = _opt_str(raw.get("collection_timestamp_utc") or raw.get("collected_at") or raw.get("created_at_utc"))

    collector = _opt_str(
        raw.get("recorded_collector_attribution")
        or raw.get("original_agent")
        or raw.get("collector_agent")
        or raw.get("tool_used")
        or raw.get("source_tool")
    )
    reviewer = _opt_str(
        raw.get("recorded_reviewer_attribution")
        or raw.get("independent_reviewer_ref")
        or raw.get("verifier_agent")
        or raw.get("verified_by")
        or raw.get("reviewer_agent")
    )
    tool_attr = _opt_str(
        raw.get("recorded_tool_attribution")
        or raw.get("tool_used")
        or raw.get("source_tool")
        or meta.get("source_tool")
    )

    # Detect schema version honestly without masking legacy origin
    explicit_schema = _opt_str(raw.get("schema_version"))
    if explicit_schema:
        schema_ver = explicit_schema
        legacy_origin = source_schema_hint or (explicit_schema if not explicit_schema.startswith("6.7") else None)
    elif source_schema_hint:
        schema_ver = "legacy_1.0"
        legacy_origin = source_schema_hint
    elif "verification_id" in raw and "target_id" in raw:
        schema_ver = "legacy_state_db_verification_v1"
        legacy_origin = "state.db:verification_records"
    elif "file_path" in raw and "sha256" in raw and "phase_id" in raw:
        schema_ver = "legacy_state_db_evidence_v1"
        legacy_origin = "state.db:evidence_records"
    elif "evidence_hash" in raw and "collected_at" in raw:
        schema_ver = "6.4.1-v"
        legacy_origin = "nexus.evidence_contract:UnifiedEvidenceRecord"
    else:
        schema_ver = "legacy_unknown"
        legacy_origin = "unversioned_legacy_record"

    # Extract limitations without inventing any
    lims: list[str] = []
    raw_lims = raw.get("known_limitations")
    if isinstance(raw_lims, list):
        lims.extend([_clean(x, 600) for x in raw_lims if _opt_str(x)])  # type: ignore[misc]
    elif isinstance(raw_lims, str) and raw_lims.strip():
        lims.append(_clean(raw_lims, 600) or "")
    rev_lim = _clean(raw.get("review_limitations"), 600)
    if rev_lim and rev_lim not in lims:
        lims.append(rev_lim)

    # Related evidence IDs
    rel_ids: list[str] = []
    for k in ("related_evidence_ids", "independent_evidence_refs"):
        val = raw.get(k)
        if isinstance(val, list):
            for item in val:
                s = _opt_str(item)
                if s and s not in rel_ids:
                    rel_ids.append(s)
    if isinstance(raw.get("independent_evidence_refs_json"), str):
        try:
            arr = json.loads(raw["independent_evidence_refs_json"])
            if isinstance(arr, list):
                for item in arr:
                    s = _opt_str(item)
                    if s and s not in rel_ids:
                        rel_ids.append(s)
        except Exception:
            pass

    conflicts: list[str] = []
    if isinstance(raw.get("conflict_indicators"), list):
        conflicts = [str(c) for c in raw["conflict_indicators"] if str(c).strip()]

    rev_hist = raw.get("review_history") if isinstance(raw.get("review_history"), list) else []
    ag12_seal = _opt_str(
        raw.get("ag12_seal_sha256")
        or raw.get("seal_sha256")
        or raw.get("ag12_seal")
        or raw.get("ag12_verification_seal")
        or meta.get("ag12_verification_seal")
        or meta.get("ag12_seal")
    )

    non_app = raw.get("non_applicable_fields") if isinstance(raw.get("non_applicable_fields"), list) else []
    sig_meta = raw.get("signature_metadata") if isinstance(raw.get("signature_metadata"), dict) else None

    return CanonicalEvidenceAssuranceRecord(
        evidence_id=ev_id,
        project_id=proj_id,
        assessment_run_id=run_id,
        finding_id=finding_id,
        original_source_ref=orig_src_ref,
        evidence_category=_opt_str(raw.get("evidence_category") or raw.get("target_type") or raw.get("phase_id") or meta.get("category")),
        observation_timestamp_utc=obs_ts,
        collection_timestamp_utc=coll_ts,
        recorded_collector_attribution=collector,
        recorded_reviewer_attribution=reviewer,
        original_artifact_ref=artifact_ref,
        sha256_digest=digest,
        signature_status=_opt_str(raw.get("signature_status")) or ("signed_unverified" if sig_meta else "unsigned"),
        chain_of_custody_status=_opt_str(raw.get("chain_of_custody_status")) or "untracked",
        redaction_status=_opt_str(raw.get("redaction_status")) or "unknown",
        evidence_availability=_opt_str(raw.get("evidence_availability") or raw.get("missing_classification")) or "unknown",
        evidence_integrity=_opt_str(raw.get("evidence_integrity")) or "unverified",
        observation_summary=_clean(raw.get("observation_summary") or raw.get("actual_observation") or raw.get("observed_behavior") or raw.get("evidence_summary")),
        supported_conclusion=_clean(raw.get("supported_conclusion") or raw.get("validation_result")),
        known_limitations=[x for x in lims if x],
        related_evidence_ids=rel_ids,
        conflict_indicators=conflicts,
        schema_version=schema_ver,
        review_history=rev_hist,
        provenance_status=_opt_str(raw.get("provenance_status")) or ("recorded" if (orig_src_ref or collector) else "unknown"),
        authorization_context=_clean(raw.get("authorization_context") or raw.get("authorized_env_ref") or meta.get("authorized_env_ref"), 512),
        recorded_procedure_ref=_opt_str(raw.get("recorded_procedure_ref") or meta.get("recorded_procedure_ref")),
        retention_status=_opt_str(raw.get("retention_status")) or "standard",
        legal_hold_status=bool(raw.get("legal_hold_status") or raw.get("legal_hold") or False),
        original_event_id=_opt_str(raw.get("original_event_id") or raw.get("event_id") or meta.get("event_id")),
        recorded_tool_attribution=tool_attr,
        documented_expected_result=_clean(raw.get("documented_expected_result") or raw.get("expected_observation") or raw.get("expected_secure_behavior"), 2000),
        documented_observed_result=_clean(raw.get("documented_observed_result") or raw.get("actual_observation") or raw.get("observed_behavior"), 2000),
        reviewer_conclusion=_clean(raw.get("reviewer_conclusion") or raw.get("notes") or raw.get("false_positive_reason"), 2000),
        verdict=_opt_str(raw.get("verdict") or raw.get("verification_status")),
        authoritative_finding_state=_opt_str(raw.get("authoritative_finding_state") or raw.get("resulting_state") or raw.get("classification")),
        ag12_seal_sha256=ag12_seal,
        signature_metadata=sig_meta,
        non_applicable_fields=[str(x) for x in non_app if str(x).strip()],
        legacy_source_schema=legacy_origin,
        synthetic_demonstration=bool(raw.get("synthetic_demonstration") or meta.get("synthetic_demonstration") or False),
        metadata=sanitize_observability_payload(meta) if (redact and isinstance(meta, dict)) else meta,
    )


def evaluate_12_assurance_dimensions(
    record: CanonicalEvidenceAssuranceRecord,
    *,
    artifact_on_disk: bool | None = None,
    hash_verified: bool | None = None,
    signature_verified: bool | None = None,
    completeness_result: dict[str, Any] | None = None,
    consistency_result: dict[str, Any] | None = None,
    report_consistent: bool | None = None,
) -> dict[str, Any]:
    """
    Section 8 — Evaluate all 12 assurance dimensions independently.
    NEVER collapses dimensions into one composite confidence score.
    """
    # 1. artifact_availability
    if "original_artifact_ref" in record.non_applicable_fields:
        d_avail = {"status": "not_applicable", "detail": "Artifact file legitimately not applicable for this record type."}
    elif artifact_on_disk is True:
        d_avail = {"status": "available", "detail": f"Artifact verified present: {record.original_artifact_ref}"}
    elif artifact_on_disk is False:
        d_avail = {"status": "missing", "detail": f"Referenced artifact unavailable: {record.original_artifact_ref or 'none'}"}
    elif record.original_artifact_ref:
        d_avail = {"status": "referenced_unchecked", "detail": f"Artifact path recorded ({record.original_artifact_ref}); disk check not supplied."}
    else:
        d_avail = {"status": "missing_reference", "detail": "No original_artifact_ref recorded."}

    # 2. artifact_integrity
    if "sha256_digest" in record.non_applicable_fields:
        d_integ = {"status": "not_applicable", "detail": "File digest legitimately not applicable."}
    elif hash_verified is True:
        d_integ = {"status": "verified", "detail": "SHA-256 digest matches artifact bytes (proves artifact integrity only, not vulnerability truth)."}
    elif hash_verified is False:
        d_integ = {"status": "failed_mismatch", "detail": "SHA-256 digest mismatch or unverifiable corrupted artifact."}
    elif is_valid_sha256_hex(record.sha256_digest):
        d_integ = {"status": "digest_recorded_unverified", "detail": "Valid 64-hex SHA-256 recorded; live byte verification not run."}
    elif record.sha256_digest:
        d_integ = {"status": "malformed_digest", "detail": "Recorded SHA-256 digest is not valid 64-character hex."}
    else:
        d_integ = {"status": "missing_digest", "detail": "No SHA-256 digest recorded."}

    # 3. signature_validity
    if signature_verified is True:
        d_sig = {"status": "valid_ed25519", "detail": "Ed25519 signature verified (proves authenticated signing only, NOT vulnerability confirmation)."}
    elif signature_verified is False:
        d_sig = {"status": "invalid_signature", "detail": "Ed25519 signature verification failed or signing key revoked/unknown."}
    elif record.signature_status in ("unsigned", "none", ""):
        d_sig = {"status": "unsigned", "detail": "Record is not cryptographically signed with Ed25519."}
    else:
        d_sig = {"status": record.signature_status, "detail": f"Recorded signature status: {record.signature_status}."}

    # 4. provenance
    has_src = bool(record.original_source_ref or record.original_artifact_ref)
    has_ctx = bool(record.project_id and record.assessment_run_id)
    if has_src and has_ctx and record.recorded_collector_attribution:
        d_prov = {"status": "established", "detail": f"Source, project/run context, and collector ({record.recorded_collector_attribution}) recorded."}
    elif has_src or has_ctx:
        d_prov = {"status": "partial", "detail": "Partial provenance metadata present; one or more source/context/collector fields missing."}
    else:
        d_prov = {"status": "missing", "detail": "Insufficient provenance metadata to trace record origin."}

    # 5. attribution
    has_coll = bool(record.recorded_collector_attribution)
    has_rev = bool(record.recorded_reviewer_attribution and record.recorded_reviewer_attribution.upper() != "MISSING_VERIFIER_IDENTITY")
    ag12_ok = is_authorized_ag12_reviewer(record.recorded_reviewer_attribution)
    if has_coll and has_rev and ag12_ok and record.recorded_collector_attribution != record.recorded_reviewer_attribution:
        d_attr = {"status": "complete_separated", "detail": f"Collector ({record.recorded_collector_attribution}) and independent AG-12 reviewer ({record.recorded_reviewer_attribution}) cleanly separated."}
    elif has_coll and has_rev and record.recorded_collector_attribution == record.recorded_reviewer_attribution:
        d_attr = {"status": "conflict_self_attribution", "detail": "Collector and reviewer identities match; independent verification separation violated."}
    elif has_coll and not has_rev:
        d_attr = {"status": "proposer_only_no_reviewer", "detail": f"Collector ({record.recorded_collector_attribution}) present; independent reviewer attribution missing."}
    elif has_rev and not ag12_ok:
        d_attr = {"status": "unauthorized_reviewer_role", "detail": f"Reviewer '{record.recorded_reviewer_attribution}' is not an authorized AG-12 verifier."}
    else:
        d_attr = {"status": "missing", "detail": "Both collector and independent reviewer attributions are missing."}

    # 6. evidence_completeness
    if isinstance(completeness_result, dict):
        d_comp = {
            "status": completeness_result.get("classification", "unknown"),
            "ratio": completeness_result.get("required_completeness_ratio"),
            "denominator": completeness_result.get("applicable_required_total"),
            "detail": completeness_result.get("rationale", ""),
        }
    else:
        d_comp = {"status": "not_evaluated", "detail": "Run assess_evidence_completeness() for explicit denominator metrics."}

    # 7. context_consistency
    if isinstance(consistency_result, dict):
        cc = int(consistency_result.get("conflict_count", 0))
        d_cons = {
            "status": "consistent" if cc == 0 else "conflicts_detected",
            "conflict_count": cc,
            "conflict_types": list(consistency_result.get("conflict_types", [])),
            "detail": "No cross-record inconsistencies detected." if cc == 0 else f"{cc} consistency conflict(s) surfaced without auto-resolution.",
        }
    else:
        d_cons = {"status": "not_evaluated", "detail": "Run assess_evidence_consistency() to evaluate cross-record context."}

    # 8. independent_review_status
    pres = map_finding_lifecycle_presentation(
        classification=record.authoritative_finding_state,
        verdict=record.verdict,
        reviewer=record.recorded_reviewer_attribution,
        proposer=record.recorded_collector_attribution,
        has_evidence=bool(record.original_artifact_ref or record.observation_summary or record.related_evidence_ids),
    )
    d_rev = {
        "status": pres["presentation_category"],
        "ag12_authoritative": pres["ag12_independently_verified"],
        "detail": pres["explanation"],
    }

    # 9. conclusion_support
    has_claim = bool(record.supported_conclusion)
    has_obs = bool(record.observation_summary or record.documented_observed_result)
    integrity_bad = (hash_verified is False) or (artifact_on_disk is False)
    if not has_claim:
        d_conc = {"status": "no_conclusion_stated", "detail": "Record contains observation metadata without a claimed conclusion."}
    elif integrity_bad:
        d_conc = {"status": "unsupported_integrity_failure", "detail": "Conclusion cannot be supported while referenced evidence is missing or fails integrity."}
    elif has_obs and (artifact_on_disk is not False) and d_attr["status"] == "complete_separated":
        d_conc = {"status": "supported_by_recorded_evidence", "detail": "Conclusion aligns with recorded observation and separated AG-12 review attribution."}
    elif has_obs:
        d_conc = {"status": "partially_supported_awaiting_ag12", "detail": "Observation exists, but independent AG-12 verification support is incomplete."}
    else:
        d_conc = {"status": "unsupported_claim", "detail": "Stated conclusion lacks recorded observation or traceable artifact."}

    # 10. recorded_procedure_availability
    proc_trace = build_recorded_procedure_traceability(record)
    d_proc = {
        "status": proc_trace["procedure_classification"],
        "procedure_ref": record.recorded_procedure_ref,
        "detail": proc_trace["traceability_note"],
    }

    # 11. historical_reproducibility_limitations
    if record.known_limitations:
        d_hist = {
            "status": "limitations_documented",
            "limitation_count": len(record.known_limitations),
            "limitations": list(record.known_limitations),
        }
    elif record.legacy_source_schema:
        d_hist = {
            "status": "legacy_record_unestablished_reproducibility",
            "limitation_count": 1,
            "limitations": [f"Imported from legacy schema ({record.legacy_source_schema}); historical reproducibility is not established."],
        }
    else:
        d_hist = {
            "status": "no_limitations_recorded",
            "limitation_count": 0,
            "limitations": [],
        }

    # 12. report_consistency
    if report_consistent is True:
        d_rep = {"status": "consistent", "detail": "Canonical snapshot, PDF/HTML report, and authoritative record agree."}
    elif report_consistent is False:
        d_rep = {"status": "mismatch_detected", "detail": "Discrepancy detected between published report and authoritative evidence record."}
    else:
        d_rep = {"status": "unchecked", "detail": "Report cross-check not supplied for this record."}

    return {
        "schema_version": CANONICAL_EVIDENCE_SCHEMA_VERSION,
        "collapsed_single_score": False,
        "dimensions": {
            "artifact_availability": d_avail,
            "artifact_integrity": d_integ,
            "signature_validity": d_sig,
            "provenance": d_prov,
            "attribution": d_attr,
            "evidence_completeness": d_comp,
            "context_consistency": d_cons,
            "independent_review_status": d_rev,
            "conclusion_support": d_conc,
            "recorded_procedure_availability": d_proc,
            "historical_reproducibility_limitations": d_hist,
            "report_consistency": d_rep,
        },
        "invariants": {
            "valid_hash_proves_integrity_only": True,
            "valid_signature_proves_authenticated_signing_only": True,
            "high_ai_confidence_establishes_independent_verification": False,
            "ag12_remains_independent_review_authority": True,
        },
    }


def build_recorded_procedure_traceability(record: CanonicalEvidenceAssuranceRecord) -> dict[str, Any]:
    """
    Section 12 — Truthful Recorded-Procedure Traceability.
    Preserves all 10 authorized traceability fields, distinguishes the 6 classifications,
    and strictly refuses to reconstruct missing commands or synthesize executable scripts.
    """
    refs: list[str] = []
    if record.original_artifact_ref:
        refs.append(record.original_artifact_ref)
    for r in record.related_evidence_ids:
        if r not in refs:
            refs.append(r)

    # Determine classification strictly from what actually exists in the record
    meta_proc_type = str(record.metadata.get("procedure_classification") or "").strip().lower()
    if meta_proc_type in PROCEDURE_CLASSIFICATIONS_6:
        proc_cls = meta_proc_type
    elif record.recorded_procedure_ref:
        proc_cls = "recorded_historical_procedure"
    elif record.documented_observed_result or record.observation_summary:
        if record.legacy_source_schema or any("reproduc" in x.lower() for x in record.known_limitations):
            proc_cls = "unestablished_reproducibility"
        else:
            proc_cls = "recorded_historical_observation"
    elif record.reviewer_conclusion:
        proc_cls = "reviewer_interpretation"
    else:
        proc_cls = "missing_procedure_record"

    note_map = {
        "recorded_historical_procedure": f"Historical procedure reference recorded at '{record.recorded_procedure_ref}' (read-only traceability reference; never auto-replayed).",
        "recorded_historical_observation": "Historical observation recorded without a separate procedure script; no missing commands were reconstructed.",
        "reviewer_interpretation": "Reviewer interpretation recorded; no standalone historical command transcript attached.",
        "proposed_documentation_correction": "Proposed documentation clarification only — not an executed historical procedure.",
        "missing_procedure_record": "Missing procedure record — intentionally preserved as missing; commands are never fabricated from titles or CWE IDs.",
        "unestablished_reproducibility": "Historical observation exists, but reproducibility is unestablished and no repeated run is claimed.",
    }

    return {
        "procedure_classification": proc_cls,
        "original_observation_ref": record.original_source_ref,
        "original_event_id": record.original_event_id,
        "recorded_timestamp_utc": record.observation_timestamp_utc,
        "recorded_tool_attribution": record.recorded_tool_attribution,
        "existing_artifact_refs": refs,
        "original_observation_summary": record.observation_summary,
        "documented_expected_result": record.documented_expected_result,
        "documented_observed_result": record.documented_observed_result,
        "reviewer_conclusion": record.reviewer_conclusion,
        "known_limitations": list(record.known_limitations),
        "traceability_note": note_map[proc_cls],
        "reconstructed_commands_generated": False,
        "executable_reproduction_script_generated": False,
        "repeated_observation_claimed_without_record": False,
    }


def map_finding_lifecycle_presentation(
    *,
    classification: str | None = None,
    verdict: str | None = None,
    reviewer: str | None = None,
    proposer: str | None = None,
    has_evidence: bool = True,
    lifecycle_state: str | None = None,
    interrupted: bool = False,
) -> dict[str, Any]:
    """
    Section 17 — Read-only normalized presentation mapping across the 9 presentation categories.
    Preserves original authoritative DB fields untouched (`authoritative_state_mutated=False`).
    Enforces Section 11: a proposer-only record is NEVER presented as `confirmed` or `independently_reviewed`.
    """
    raw_cls = str(classification or "").strip().lower()
    raw_vd = str(verdict or "").strip().upper()
    raw_lc = str(lifecycle_state or "").strip().lower()
    rev_clean = str(reviewer or "").strip()
    prop_clean = str(proposer or "").strip()

    ag12_ok = is_authorized_ag12_reviewer(rev_clean)
    self_review = bool(rev_clean and prop_clean and rev_clean.lower() == prop_clean.lower())
    independent_ok = ag12_ok and not self_review

    if interrupted or raw_cls in ("interrupted", "interrupted_review", "review_interrupted", "review_error") or raw_lc in ("interrupted", "review_interrupted"):
        cat = "interrupted_review"
        expl = "Independent review was interrupted before a final verdict was recorded."
    elif raw_vd == "REJECTED" or raw_cls in ("false_positive", "rejected", "fp", "eliminated"):
        cat = "false_positive"
        expl = "Eliminated as false positive / rejected during review."
    elif raw_cls in ("insufficient_evidence", "missing_evidence") or (not has_evidence and raw_vd in ("", "INCONCLUSIVE")):
        cat = "insufficient_evidence"
        expl = "Insufficient supporting evidence attached to substantiate a verification conclusion."
    elif raw_vd == "INCONCLUSIVE" or raw_cls == "inconclusive":
        cat = "inconclusive"
        expl = "Verification result is inconclusive due to conflicting, blocked, or incomplete proof."
    elif (raw_vd == "ACCEPTED" or raw_cls in ("confirmed", "verified")) and independent_ok and has_evidence:
        cat = "confirmed"
        expl = f"Independently confirmed by authorized AG-12 reviewer ({rev_clean}) with recorded evidence."
    elif (raw_vd == "ACCEPTED" or raw_cls in ("confirmed", "verified")) and not independent_ok:
        # Section 11 invariant: proposer-only or non-AG-12 record is NEVER displayed as confirmed!
        cat = "not_verified"
        expl = "Proposer-only or unauthorized reviewer claim — NOT displayed as independently confirmed."
    elif raw_cls in ("not_verified", "unverified", "not_confirmed"):
        cat = "not_verified"
        expl = "Finding has not been independently confirmed by AG-12."
    elif raw_cls in ("awaiting_verification", "pending_review", "candidate", "likely", "review_in_progress"):
        cat = "awaiting_review"
        expl = "Candidate finding awaiting independent AG-12 review."
    elif independent_ok and raw_vd:
        cat = "independently_reviewed"
        expl = f"Independently reviewed by {rev_clean} (verdict={raw_vd})."
    elif raw_cls or raw_lc:
        cat = "reported"
        expl = "Finding reported in assessment ledger; independent review status unestablished."
    else:
        cat = "reported"
        expl = "Recorded finding without explicit classification."

    return {
        "presentation_category": cat,
        "ag12_independently_verified": cat == "confirmed",
        "explanation": expl,
        "authoritative_state_mutated": False,
        "original_authoritative_fields": {
            "classification": classification,
            "verdict": verdict,
            "lifecycle_state": lifecycle_state,
            "reviewer": reviewer,
            "proposer": proposer,
        },
    }


def audit_ag12_authority_separation(
    *,
    original_proposer: str | None,
    independent_reviewer: str | None,
    ai_advisory_reviewer: str | None = None,
    human_operator: str | None = None,
    report_generator: str | None = "nexus.doc_platform",
    evidence_custodian: str | None = "nexus.enterprise_p65",
    claimed_verified: bool = False,
) -> dict[str, Any]:
    """
    Section 11 — Audit separation of all 6 authority roles and ensure AG-12 authority cannot be bypassed.
    """
    violations: list[str] = []
    prop = str(original_proposer or "").strip()
    rev = str(independent_reviewer or "").strip()
    ai_rev = str(ai_advisory_reviewer or "").strip()

    if claimed_verified:
        if not rev:
            violations.append("proposer_only_cannot_claim_verified")
        elif not is_authorized_ag12_reviewer(rev):
            violations.append(f"unauthorized_independent_reviewer_role:{rev}")
        if prop and rev and prop.lower() == rev.lower():
            violations.append("proposer_equals_independent_reviewer")
        if ai_rev and rev and ai_rev.lower() == rev.lower():
            violations.append("ai_advisory_masquerading_as_ag12")

    return {
        "ag12_authority_preserved": len(violations) == 0,
        "violations": violations,
        "roles": {
            "original_finding_proposer": prop or None,
            "independent_reviewer": rev or None,
            "ai_advisory_reviewer": ai_rev or None,
            "human_operator": str(human_operator or "").strip() or None,
            "report_generator": report_generator,
            "evidence_custodian": evidence_custodian,
        },
        "ai_can_override_ag12": False,
        "documentation_can_bypass_ag12": False,
    }
