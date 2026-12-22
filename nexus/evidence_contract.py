#!/usr/bin/env python3
"""
Hybrid STRIX Phase 6.4.1-V — Unified Evidence Data Contract (`nexus/evidence_contract.py`).

Establishes a single authoritative 18-field evidence schema, fail-closed AG-12
non-promotion guards, XXE-safe XML parsing helpers, automatic secret redaction,
SHA-256 integrity sealing, and direct persistence into `AssessmentStateStore` without
creating duplicate databases.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import re
import uuid
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from enterprise.safety import redact_sensitive
from enterprise.state import AssessmentStateStore

REQUIRED_EVIDENCE_CONTRACT_FIELDS: tuple[str, ...] = (
    "evidence_id",
    "finding_id",
    "project_id",
    "session_id",
    "source_tool",
    "source_tool_version",
    "original_evidence_ref",
    "collected_at",
    "authorized_env_ref",
    "expected_observation",
    "actual_observation",
    "recorded_procedure_ref",
    "evidence_hash",
    "independent_reviewer_ref",
    "reproducibility_status",
    "verification_status",
    "redaction_status",
    "review_limitations",
)

EXTERNAL_VALIDATION_TOOLS: frozenset[str] = frozenset({
    "owasp-zap",
    "mitmproxy",
    "defectdojo",
    "owasp-benchmark",
    "dradis-ce",
})

REPRODUCIBILITY_STATUSES: frozenset[str] = frozenset({
    "reproduced_independently",
    "reproduced_with_preconditions",
    "not_reproduced",
    "procedure_recorded_only",
    "missing_evidence",
    "environmental_mismatch",
    "incomplete_capture",
})

VERIFICATION_STATUSES: frozenset[str] = frozenset({
    "pending_review",
    "review_in_progress",
    "verified",
    "not_verified",
    "inconclusive",
    "false_positive",
    "review_interrupted",
    "review_error",
})

REDACTION_STATUSES: frozenset[str] = frozenset({
    "redacted_verified",
    "redacted_partial",
    "unredacted_quarantined",
    "not_required",
})

_XML_UNSAFE_DECL_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_ISO_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_PLACEHOLDER_VALUES: frozenset[str] = frozenset({"", "tbd", "todo", "n/a", "none", "placeholder", "unknown", "..."})
_EXTRA_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(x-zap-api-key\s*[:=]\s*)[^\s\r\n'\"]+"), r"\1<REDACTED_ZAP_KEY>"),
    (re.compile(r"(?i)(authorization\s*[:=]\s*token\s+)[A-Za-z0-9._-]{8,}"), r"\1<REDACTED_DRF_TOKEN>"),
    (re.compile(r"(?i)(basic\s+)[A-Za-z0-9+/=]{12,}"), r"\1<REDACTED_BASIC_AUTH>"),
    (re.compile(r"(?i)(cookie\s*[:=]\s*)[^\r\n\"']+"), r"\1<REDACTED_COOKIES>"),
    (re.compile(r"(?i)(set-cookie\s*[:=]\s*[^=;\s]+=)[^;\r\n\"']+"), r"\1<REDACTED_COOKIE_VAL>"),
    (re.compile(r"(?i)(\"(?:token|api_key|apikey|password|passwd|secret|client_secret|shared_password|private_key)\"\s*:\s*\")[^\"]+(\")"), r"\1<REDACTED_SECRET>\2"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b"), "<REDACTED_JWT>"),
)


def utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def parse_xml_safely(xml_text: str | bytes, *, max_bytes: int = 16 * 1024 * 1024) -> ET.Element:
    """
    Parse XML strictly without resolving external entities or DTD declarations (CWE-611).
    Uses defusedxml when installed plus explicit DOCTYPE/ENTITY pre-rejection.
    """
    if isinstance(xml_text, bytes):
        if len(xml_text) > max_bytes:
            raise ValueError(f"XML payload exceeds max_bytes limit ({len(xml_text)} > {max_bytes})")
        raw_str = xml_text.decode("utf-8", errors="strict")
    else:
        raw_str = str(xml_text or "")
        if len(raw_str.encode("utf-8", errors="replace")) > max_bytes:
            raise ValueError(f"XML payload exceeds max_bytes limit ({max_bytes})")
    if not raw_str.strip():
        raise ValueError("Empty XML payload")
    if _XML_UNSAFE_DECL_RE.search(raw_str):
        raise ValueError("Refused XML containing DOCTYPE or ENTITY declaration (XXE guard)")
    try:
        import defusedxml.ElementTree as DefusedET  # type: ignore

        return DefusedET.fromstring(raw_str)
    except ImportError:
        return ET.fromstring(raw_str)


def scrub_sensitive_text(text: Any) -> tuple[str, str]:
    """
    Apply enterprise redaction + validation-tool header/token scrubbing.
    Returns `(redacted_text, redaction_status)`.
    """
    orig = str(text or "")
    cleaned = redact_sensitive(orig)
    for rx, repl in _EXTRA_SECRET_PATTERNS:
        cleaned = rx.sub(repl, cleaned)
    try:
        from nexus.phase49_defensive_integrations import scan_and_redact_sensitive_data

        res = scan_and_redact_sensitive_data(cleaned)
        if res.get("ok") and res.get("redacted_text"):
            cleaned = str(res["redacted_text"])
    except Exception:
        pass
    try:
        from nexus.burp_ai_passive_intel import SECRET_SHAPES, SecretTripwire

        tw = SecretTripwire.scan(cleaned)
        if tw.matched:
            for _lbl, _rx in SECRET_SHAPES:
                cleaned = _rx.sub("[TRIPWIRE_QUARANTINED_SECRET]", cleaned)
            tw_after = SecretTripwire.scan(cleaned)
            if tw_after.matched:
                return cleaned, "unredacted_quarantined"
    except Exception:
        pass
    if cleaned != orig:
        return cleaned, "redacted_verified"
    return cleaned, "not_required"


def compute_canonical_evidence_hash(payload: dict[str, Any]) -> str:
    """Compute deterministic SHA-256 over canonical JSON without volatile hash/seal fields."""
    filtered = {
        k: v
        for k, v in sorted(payload.items())
        if k not in ("evidence_hash", "contract_warnings")
    }
    blob = json.dumps(filtered, sort_keys=True, ensure_ascii=True, default=str).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def normalize_reproducibility_status(raw: str) -> str:
    val = str(raw or "").strip().lower().replace(" ", "_")
    if val in REPRODUCIBILITY_STATUSES:
        return val
    if val in ("reproduced", "verified_repro", "independent_repro"):
        return "reproduced_independently"
    if val in ("recorded", "procedure_only", "steps_recorded"):
        return "procedure_recorded_only"
    if val in ("incomplete", "truncated", "partial_capture"):
        return "incomplete_capture"
    return "missing_evidence"


def normalize_verification_status(
    raw: str,
    *,
    source_tool: str = "",
    independent_reviewer_ref: str = "",
    reproducibility_status: str = "missing_evidence",
    ag12_seal: str = "",
) -> tuple[str, list[str]]:
    """
    Fail-closed verification mapper preserving AG-12 independence.
    External validation tools NEVER auto-promote a finding to `verified`.
    """
    warnings: list[str] = []
    val = str(raw or "").strip().lower().replace(" ", "_")
    alias = {
        "confirmed": "verified",
        "independently_accepted": "verified",
        "accepted": "verified",
        "awaiting_verification": "pending_review",
        "unverified": "pending_review",
        "new": "pending_review",
        "open": "pending_review",
        "rejected": "false_positive",
        "false_positives": "false_positive",
        "interrupted": "review_interrupted",
        "error": "review_error",
    }
    mapped = alias.get(val, val)
    if mapped not in VERIFICATION_STATUSES:
        mapped = "pending_review"

    src_low = str(source_tool or "").strip().lower()
    rev_low = str(independent_reviewer_ref or "").strip().lower()
    seal_str = str(ag12_seal or "").strip()
    seal_valid_fmt = bool(re.fullmatch(r"[0-9a-fA-F]{64}", seal_str))
    is_ag12_authorized = ("ag-12" in rev_low or "verification-team-lead" in rev_low) and seal_valid_fmt

    if mapped == "verified":
        if src_low in EXTERNAL_VALIDATION_TOOLS and not is_ag12_authorized:
            warnings.append("external_tool_cannot_self_promote_verified")
            mapped = "pending_review"
        elif not rev_low or rev_low in _PLACEHOLDER_VALUES or rev_low.startswith("none") or rev_low.startswith("unassigned"):
            warnings.append("verified_requires_independent_reviewer_ref")
            mapped = "pending_review"
        elif reproducibility_status not in ("reproduced_independently", "reproduced_with_preconditions"):
            warnings.append("verified_requires_reproduced_evidence")
            mapped = "not_verified"
    return mapped, warnings


@dataclass
class UnifiedEvidenceRecord:
    evidence_id: str
    finding_id: str
    project_id: str
    session_id: str
    source_tool: str
    source_tool_version: str
    original_evidence_ref: str
    collected_at: str
    authorized_env_ref: str
    expected_observation: str
    actual_observation: str
    recorded_procedure_ref: str
    evidence_hash: str
    independent_reviewer_ref: str
    reproducibility_status: str
    verification_status: str
    redaction_status: str
    review_limitations: str
    metadata: dict[str, Any] = field(default_factory=dict)
    contract_warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def build_unified_evidence_record(
    *,
    finding_id: str,
    project_id: str,
    session_id: str,
    source_tool: str,
    source_tool_version: str,
    original_evidence_ref: str,
    authorized_env_ref: str,
    expected_observation: str,
    actual_observation: str,
    recorded_procedure_ref: str,
    independent_reviewer_ref: str = "unassigned:ag12_review_pending",
    reproducibility_status: str = "procedure_recorded_only",
    verification_status: str = "pending_review",
    review_limitations: str = "",
    collected_at: str = "",
    evidence_id: str = "",
    ag12_seal: str = "",
    metadata: dict[str, Any] | None = None,
) -> UnifiedEvidenceRecord:
    """Construct, sanitize, enforce AG-12 non-promotion, and SHA-256 seal an 18-field record."""
    eid = str(evidence_id or f"UEV-{uuid.uuid4().hex[:12].upper()}")
    ts = str(collected_at or utc_now_iso())

    exp_clean, rs_exp = scrub_sensitive_text(expected_observation)
    act_clean, rs_act = scrub_sensitive_text(actual_observation)
    orig_ref_clean, rs_orig = scrub_sensitive_text(original_evidence_ref)
    proc_clean, rs_proc = scrub_sensitive_text(recorded_procedure_ref)
    lim_clean, rs_lim = scrub_sensitive_text(review_limitations or "External evidence imported; requires AG-12 independent review.")

    statuses = {rs_exp, rs_act, rs_orig, rs_proc, rs_lim}

    repro_norm = normalize_reproducibility_status(reproducibility_status)
    verif_norm, warnings = normalize_verification_status(
        verification_status,
        source_tool=source_tool,
        independent_reviewer_ref=independent_reviewer_ref,
        reproducibility_status=repro_norm,
        ag12_seal=ag12_seal,
    )

    safe_meta: dict[str, Any] = {}
    for k, v in (metadata or {}).items():
        if isinstance(v, (dict, list)):
            cleaned_json, rs_m = scrub_sensitive_text(json.dumps(v, sort_keys=True, default=str))
            statuses.add(rs_m)
            try:
                safe_meta[k] = json.loads(cleaned_json)
            except Exception:
                safe_meta[k] = cleaned_json
        elif isinstance(v, (int, float, bool)) or v is None:
            safe_meta[k] = v
        else:
            safe_meta[k], rs_m = scrub_sensitive_text(str(v))
            statuses.add(rs_m)

    if str(ag12_seal or "").strip() and "ag12_verification_seal" not in safe_meta:
        safe_meta["ag12_verification_seal"] = str(ag12_seal).strip()

    if "unredacted_quarantined" in statuses:
        redaction_status = "unredacted_quarantined"
    elif "redacted_verified" in statuses:
        redaction_status = "redacted_verified"
    else:
        redaction_status = "not_required"

    core_payload = {
        "evidence_id": eid,
        "finding_id": str(finding_id or "").strip(),
        "project_id": str(project_id or "").strip(),
        "session_id": str(session_id or "").strip(),
        "source_tool": str(source_tool or "").strip().lower(),
        "source_tool_version": str(source_tool_version or "").strip(),
        "original_evidence_ref": orig_ref_clean,
        "collected_at": ts,
        "authorized_env_ref": str(authorized_env_ref or "").strip(),
        "expected_observation": exp_clean,
        "actual_observation": act_clean,
        "recorded_procedure_ref": proc_clean,
        "independent_reviewer_ref": str(independent_reviewer_ref or "").strip(),
        "reproducibility_status": repro_norm,
        "verification_status": verif_norm,
        "redaction_status": redaction_status,
        "review_limitations": lim_clean,
        "metadata": safe_meta,
    }
    digest = compute_canonical_evidence_hash(core_payload)

    return UnifiedEvidenceRecord(
        **core_payload,
        evidence_hash=digest,
        contract_warnings=warnings,
    )


def validate_evidence_contract(record: UnifiedEvidenceRecord | dict[str, Any]) -> dict[str, Any]:
    """Validate all 18 required contract fields, digest integrity, and AG-12 non-promotion invariants."""
    data = record.to_dict() if isinstance(record, UnifiedEvidenceRecord) else dict(record or {})
    errors: list[str] = []

    for fld in REQUIRED_EVIDENCE_CONTRACT_FIELDS:
        if fld not in data or str(data.get(fld) or "").strip() == "":
            errors.append(f"missing_required_field:{fld}")

    for fld in ("expected_observation", "actual_observation", "source_tool", "authorized_env_ref"):
        val = str(data.get(fld) or "").strip().lower()
        if val in _PLACEHOLDER_VALUES:
            errors.append(f"placeholder_not_allowed:{fld}")

    if not _ISO_TS_RE.match(str(data.get("collected_at") or "").strip()):
        errors.append("invalid_collected_at_iso8601")

    ev_hash = str(data.get("evidence_hash") or "").strip().lower()
    if not _SHA256_HEX_RE.match(ev_hash):
        errors.append("invalid_evidence_hash_sha256")
    else:
        expected_digest = compute_canonical_evidence_hash(data)
        if ev_hash != expected_digest:
            errors.append("evidence_hash_mismatch")

    if str(data.get("reproducibility_status") or "") not in REPRODUCIBILITY_STATUSES:
        errors.append("invalid_reproducibility_status")
    if str(data.get("verification_status") or "") not in VERIFICATION_STATUSES:
        errors.append("invalid_verification_status")
    if str(data.get("redaction_status") or "") not in REDACTION_STATUSES:
        errors.append("invalid_redaction_status")
    if str(data.get("redaction_status") or "") == "unredacted_quarantined":
        errors.append("unredacted_secret_detected")

    src = str(data.get("source_tool") or "").strip().lower()
    verif = str(data.get("verification_status") or "").strip().lower()
    repro = str(data.get("reproducibility_status") or "").strip().lower()
    rev_ref = str(data.get("independent_reviewer_ref") or "").strip().lower()
    meta = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
    ag12_seal = str(meta.get("ag12_verification_seal") or "").strip()
    seal_valid_fmt = bool(re.fullmatch(r"[0-9a-fA-F]{64}", ag12_seal))
    has_ag12_rev = ("ag-12" in rev_ref or "verification-team-lead" in rev_ref)
    if verif == "verified":
        if src in EXTERNAL_VALIDATION_TOOLS and not (has_ag12_rev and seal_valid_fmt):
            errors.append("ag12_policy_violation:external_tool_cannot_promote_verified")
        elif not rev_ref or rev_ref in _PLACEHOLDER_VALUES or rev_ref.startswith("none") or rev_ref.startswith("unassigned"):
            errors.append("ag12_policy_violation:verified_requires_independent_reviewer_ref")
        elif repro not in ("reproduced_independently", "reproduced_with_preconditions"):
            errors.append("ag12_policy_violation:verified_requires_reproduced_evidence")
        elif not (has_ag12_rev and seal_valid_fmt):
            errors.append("ag12_policy_violation:verified_requires_ag12_seal")

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "field_count": sum(1 for k in REQUIRED_EVIDENCE_CONTRACT_FIELDS if str(data.get(k) or "").strip() != ""),
        "required_fields": len(REQUIRED_EVIDENCE_CONTRACT_FIELDS),
        "evidence_id": str(data.get("evidence_id") or ""),
        "evidence_hash": ev_hash,
    }


def persist_unified_evidence_to_store(
    store: AssessmentStateStore,
    record: UnifiedEvidenceRecord | dict[str, Any],
    *,
    phase_id: str = "validation_evidence",
    target: str = "",
    endpoint: str = "/",
    http_method: str = "",
) -> dict[str, Any]:
    """
    Persist a validated UnifiedEvidenceRecord into an existing AssessmentStateStore
    without creating any duplicate SQLite database or altering existing findings' AG-12 verdicts.
    """
    validation = validate_evidence_contract(record)
    if not validation["valid"]:
        raise ValueError(f"Invalid UnifiedEvidenceRecord: {', '.join(validation['errors'])}")

    d = record.to_dict() if isinstance(record, UnifiedEvidenceRecord) else dict(record)
    ev_dir = Path(store.project_dir) / "evidence" / "unified_contracts"
    ev_dir.mkdir(parents=True, exist_ok=True)
    out_file = ev_dir / f"{d['evidence_id']}.json"
    out_file.write_text(json.dumps(d, indent=2, default=str) + "\n", encoding="utf-8")
    file_sha = hashlib.sha256(out_file.read_bytes()).hexdigest()

    store.record_evidence({
        "evidence_id": d["evidence_id"],
        "project_id": d["project_id"],
        "finding_id": d["finding_id"],
        "phase_id": phase_id,
        "target": target or d["authorized_env_ref"],
        "endpoint": endpoint,
        "http_method": http_method,
        "tool_used": f"{d['source_tool']}@{d['source_tool_version']}",
        "validation_result": d["verification_status"],
        "file_path": str(out_file),
        "sha256": file_sha,
        "timestamp": d["collected_at"],
        "run_id": d["session_id"],
        "metadata": {
            "unified_evidence_contract": d,
            "reproducibility_status": d["reproducibility_status"],
            "redaction_status": d["redaction_status"],
            "evidence_hash": d["evidence_hash"],
            "ag12_non_promoting": True,
        },
    })
    return {
        "ok": True,
        "evidence_id": d["evidence_id"],
        "file_path": str(out_file),
        "file_sha256": file_sha,
        "evidence_hash": d["evidence_hash"],
    }
