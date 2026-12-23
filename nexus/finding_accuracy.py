#!/usr/bin/env python3
"""
STRIX Phase 3 — Evidence-Driven Finding Accuracy & Independent Verification Guard
(`nexus/finding_accuracy.py`).

Implements:
  - Canonical 6-state finding lifecycle:
      HYPOTHESIS -> UNDER_INVESTIGATION -> VALIDATED -> CONFIRMED | REJECTED | INCONCLUSIVE
  - 15-field structured finding normalization
  - False-positive controls:
      * Duplicate finding detection
      * Public endpoint BOLA misclassification guard
      * Missing security header severity-inflation guard
      * Evidence consistency & expected-vs-observed checks
      * Confidence calibration & FP reason tracking
  - IndependentVerificationGuard (AG-12):
      * Verifies verifier != original discoverer
      * Requires independent evidence (cannot blindly copy discoverer's verdict)
      * Automatically downgrades CONFIRMED if reproduction fails
      * Tamper-evident SHA-256 verification seal (`verification_seal_sha256`)
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import threading
import time
import urllib.parse

_ACCURACY_SNAP_CACHE: dict[tuple[Any, ...], tuple[float, dict[str, Any], list[dict[str, Any]]]] = {}
_ACCURACY_SNAP_LOCK = threading.Lock()
_ACCURACY_SNAP_TTL_SEC = 6.0
_ACCURACY_SNAP_MAX = 12
from pathlib import Path
from typing import Any

from enterprise.state import AssessmentStateStore
from nexus.endpoint_intelligence import is_likely_public_endpoint

FINDING_STATES = (
    "HYPOTHESIS",
    "UNDER_INVESTIGATION",
    "AWAITING_VERIFICATION",
    "VERIFICATION_IN_PROGRESS",
    "VALIDATED",
    "CONFIRMED",
    "STRONG_EVIDENCE",
    "POTENTIAL",
    "REJECTED",
    "INCONCLUSIVE",
    "NOT_TESTED",
    "NOT_VERIFIED",
    "INTERRUPTED",
    "BLOCKED",
)

VERIFICATION_LIFECYCLE_STATES = (
    "awaiting_verification",
    "verification_in_progress",
    "independently_accepted",
    "independently_rejected",
    "inconclusive",
    "not_verified",
    "interrupted",
    "blocked",
)

# Phase 6.1 Canonical 8-State Verification Lifecycle Contract (backward-compatible extension)
CANONICAL_VERIFICATION_STATES_8 = (
    "pending_review",
    "review_in_progress",
    "verified",
    "not_verified",
    "inconclusive",
    "false_positive",
    "review_interrupted",
    "review_error",
)

CANONICAL_VERIFICATION_STATE_LABELS_8: dict[str, str] = {
    "pending_review": "Pending Review",
    "review_in_progress": "Review In Progress",
    "verified": "Verified",
    "not_verified": "Not Verified",
    "inconclusive": "Inconclusive",
    "false_positive": "False Positive",
    "review_interrupted": "Review Interrupted",
    "review_error": "Review Error",
}

_ERROR_REASON_PREFIXES = (
    "verification_record_failed",
    "verification_record_missing",
    "cross_run_or_project",
    "proposer_or_unauthorized",
    "review_error",
    "review_execution_error",
)


def map_to_canonical_verification_state_8(
    lifecycle_state: str = "",
    *,
    reason_code: str = "",
    verdict: str = "",
    resulting_state: str = "",
    seal_valid: bool | None = None,
    review_error: str = "",
) -> str:
    """Map legacy/Phase-4.8 verification states into the canonical Phase 6.1 8-state contract."""
    v_up = str(verdict or "").strip().upper()
    rs_up = str(resulting_state or "").strip().upper()
    rc_low = str(reason_code or "").strip().lower()
    st_low = str(lifecycle_state or "").strip().lower()
    if (
        review_error
        or v_up in ("ERROR", "REVIEW_ERROR")
        or rs_up in ("REVIEW_ERROR", "ERROR")
        or seal_valid is False
        or any(rc_low.startswith(pref) for pref in _ERROR_REASON_PREFIXES)
        or st_low == "review_error"
    ):
        return "review_error"
    if st_low in ("independently_accepted", "verified", "confirmed"):
        return "verified"
    if st_low in ("independently_rejected", "false_positive", "rejected"):
        return "false_positive"
    if st_low == "inconclusive":
        return "inconclusive"
    if st_low in ("verification_in_progress", "review_in_progress"):
        return "review_in_progress"
    if st_low in ("awaiting_verification", "pending_review"):
        return "pending_review"
    if st_low in ("interrupted", "review_interrupted", "blocked"):
        return "review_interrupted"
    return "not_verified"

PHASE47_VERIFICATION_VERDICTS = (
    "CONFIRMED",
    "STRONG_EVIDENCE",
    "POTENTIAL",
    "INCONCLUSIVE",
    "REJECTED",
    "NOT_TESTED",
)

LEGACY_TO_PHASE3_STATE: dict[str, str] = {
    "confirmed": "CONFIRMED",
    "verified": "CONFIRMED",
    "strong_evidence": "STRONG_EVIDENCE",
    "strong evidence": "STRONG_EVIDENCE",
    "potential": "POTENTIAL",
    "validated": "VALIDATED",
    "awaiting_verification": "AWAITING_VERIFICATION",
    "pending_verification": "AWAITING_VERIFICATION",
    "likely": "UNDER_INVESTIGATION",
    "candidate": "HYPOTHESIS",
    "hypothesis": "HYPOTHESIS",
    "unverified": "AWAITING_VERIFICATION",
    "under_investigation": "UNDER_INVESTIGATION",
    "inconclusive": "INCONCLUSIVE",
    "not_tested": "NOT_TESTED",
    "not tested": "NOT_TESTED",
    "not confirmed": "REJECTED",
    "not_confirmed": "REJECTED",
    "false positive": "REJECTED",
    "false_positive": "REJECTED",
    "rejected": "REJECTED",
}

HEADER_ONLY_KEYWORDS = (
    "missing security header",
    "missing x-frame-options",
    "missing content-security-policy",
    "missing strict-transport-security",
    "missing hsts",
    "missing csp",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
)


def map_to_phase3_state(raw_status: str) -> str:
    k = str(raw_status or "").strip().lower()
    return LEGACY_TO_PHASE3_STATE.get(k, "HYPOTHESIS")


def compute_finding_seal(finding: dict[str, Any]) -> str:
    sv = int(finding.get("seal_version") or 1)
    payload: dict[str, Any] = {
        "finding_id": str(finding.get("finding_id") or finding.get("id") or ""),
        "endpoint": str(finding.get("endpoint") or ""),
        "cwe": str(finding.get("cwe") or ""),
        "severity": str(finding.get("severity") or "").lower(),
        "verification_state": str(finding.get("verification_state") or ""),
        "evidence_references": sorted(str(x) for x in (finding.get("evidence_references") or [])),
        "verified_by": str(finding.get("verified_by") or ""),
    }
    if sv >= 2:
        payload["seal_version"] = 2
        payload["project_id"] = str(finding.get("project_id") or "")
        payload["run_id"] = str(finding.get("run_id") or "")
        payload["evidence_content_hashes"] = sorted(
            str(x).strip().lower()
            for x in (finding.get("evidence_content_hashes") or [])
            if str(x).strip()
        )
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()


def verify_finding_seal(finding: dict[str, Any], *, require_seal: bool = False) -> bool:
    seal = str(finding.get("verification_seal_sha256") or "").strip()
    if not seal:
        if require_seal or str(finding.get("verification_state") or "").upper() == "CONFIRMED":
            return False
        return True
    if len(seal) != 64 or not re.fullmatch(r"[0-9a-f]{64}", seal.lower()):
        return False
    return seal.lower() == compute_finding_seal(finding).lower()


def _norm_endpoint_path(ep: str) -> str:
    s = str(ep or "").strip().split("?", 1)[0].rstrip("/").lower()
    return s or "/"


def _canon_compat_ep(ep: str) -> str:
    s = re.sub(r"^/*(?:get|post|put|patch|delete|head|options|trace)\s+", "", str(ep or "").strip(), flags=re.I)
    s = _norm_endpoint_path(s)
    s = re.sub(r"/(?:\./)+", "/", s)
    while s.endswith("/.") and len(s) > 2:
        s = s[:-2]
    if s == "/.":
        s = "/"
    s = s.rstrip("/") or "/"
    # Normalize bare host:port vs /host:port (e.g. TLS target 'pentest-ground.com:4280' vs '/pentest-ground.com:4280')
    bare = s.lstrip("/")
    if re.fullmatch(r"[a-z0-9.-]+:\d+", bare):
        return "/" + bare
    return s


def _endpoints_compatible(ep_a: str, ep_b: str) -> bool:
    """Template-aware endpoint comparison: `/api/v1/account/{id}` matches `/api/v1/account/102`, unrelated paths fail closed."""
    a = _canon_compat_ep(ep_a)
    b = _canon_compat_ep(ep_b)
    if a == b:
        return True
    if a == "/" or b == "/":
        return False
    # Handle comma-separated multi-endpoint strings
    a_parts = [_canon_compat_ep(p) for p in str(ep_a or "").split(",") if p.strip()]
    b_parts = [_canon_compat_ep(p) for p in str(ep_b or "").split(",") if p.strip()]
    for pa in a_parts:
        for pb in b_parts:
            if pa == pb:
                return True
            for tmpl, concrete in ((pa, pb), (pb, pa)):
                if ("{" in tmpl and "}" in tmpl) or (":" in tmpl and not re.search(r":\d+$", tmpl)):
                    norm_t = re.sub(r":([a-z0-9_]+)", r"{\1}", tmpl)
                    pat = "^" + re.sub(r"\\\{[^}]+\\\}", r"[^/]+", re.escape(norm_t)) + "$"
                    if re.match(pat, concrete):
                        return True
    return False


def _parse_iso_ts(raw: Any) -> float | None:
    s = str(raw or "").strip()
    if not s:
        return None
    try:
        from datetime import datetime
        return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except Exception:
        return None


def _parse_seal_meta(notes: str) -> dict[str, str]:
    m = re.search(r"\[seal_meta:([^\]]+)\]", str(notes or ""))
    if not m:
        return {}
    out: dict[str, str] = {}
    for pair in m.group(1).split(";"):
        if "=" in pair:
            k, v = pair.split("=", 1)
            k_s = k.strip()
            v_s = v.strip()
            if k_s == "ep" and "%3B" in v_s.upper():
                v_s = urllib.parse.unquote(v_s)
            out[k_s] = v_s
    return out


def compute_verification_record_integrity_hash(
    rec: dict[str, Any],
    *,
    endpoint: str = "",
    finding_version: str = "",
) -> str:
    ind_ev = rec.get("independent_evidence_refs")
    if isinstance(ind_ev, str):
        try:
            ind_ev = json.loads(ind_ev)
        except Exception:
            ind_ev = []
    payload = {
        "target_type": str(rec.get("target_type") or "finding"),
        "target_id": str(rec.get("target_id") or ""),
        "original_agent": str(rec.get("original_agent") or ""),
        "verifier_agent": str(rec.get("verifier_agent") or ""),
        "verdict": str(rec.get("verdict") or "").upper(),
        "resulting_state": str(rec.get("resulting_state") or "").upper(),
        "reproduced": bool(rec.get("reproduced")),
        "preconditions_met": bool(rec.get("preconditions_met")),
        "independent_evidence_refs": sorted(str(x) for x in (ind_ev or [])),
        "endpoint": _norm_endpoint_path(endpoint or str(rec.get("endpoint") or "/")),
        "finding_version": str(finding_version or rec.get("finding_version") or ""),
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()[:24]


_SPECIALIST_LOOKUP_CACHE: dict[str, tuple[str, str]] | None = None


def _canonical_specialist_identity(agent_name: str) -> tuple[str, str, bool]:
    """
    Resolve an agent string (ID, role name, team lead name, or subagent ID) to
    `(canonical_id, team_lead_id, is_authorized_ag12_verifier)`.
    Prevents alias self-verification (e.g. `AG-08` vs `AuthZ-IDOR-Team-Lead`)
    and blocks non-AG-12 proposer specialists from acting as independent verifiers.
    """
    global _SPECIALIST_LOOKUP_CACHE
    s = str(agent_name or "").strip()
    if not s:
        return "", "", False
    s_low = s.lower()
    if _SPECIALIST_LOOKUP_CACHE is None:
        cache: dict[str, tuple[str, str]] = {}
        try:
            from nexus.specialist_registry import SPECIALIST_REGISTRY_BY_ID
            for sid, spec in (SPECIALIST_REGISTRY_BY_ID or {}).items():
                cid = str(sid).strip().upper()
                lead = str(spec.get("team_id") or cid).strip().upper()
                if re.match(r"^AG-\d{2}-[A-Z0-9]+$", cid):
                    lead = cid[:5]
                keys_to_register = [
                    cid,
                    spec.get("agent_name"),
                    spec.get("native_agent_name"),
                    spec.get("team_name"),
                    spec.get("name"),
                    spec.get("role_name"),
                    spec.get("title"),
                ] + list(spec.get("aliases") or [])
                for key_raw in keys_to_register:
                    if key_raw:
                        cache[str(key_raw).strip().lower()] = (cid, lead)
        except Exception:
            cache = {}
        _SPECIALIST_LOOKUP_CACHE = cache

    if s_low in _SPECIALIST_LOOKUP_CACHE:
        cid, lead = _SPECIALIST_LOOKUP_CACHE[s_low]
        return cid, lead, (lead == "AG-12")

    if any(
        bad in s_low
        for bad in (
            "missing_verifier", "missing-verifier", "missing verifier", "unverified", "not_verified",
            "ai_advisory", "ai-advisory", "unknown", "placeholder", "proposer", "fake", "self_verif",
            "auto_llm", "llm_verif",
        )
    ) or s_low in ("none", "null", "n/a", ""):
        return s_low, "", False

    m_ag = re.match(r"^(ag-\d{2})(?:-([a-z0-9]+))?(?:\b|[_:])", s_low)
    if m_ag:
        lead = m_ag.group(1).upper()
        sub = m_ag.group(2).upper() if m_ag.group(2) else ""
        cid = f"{lead}-{sub}" if (sub and len(sub) <= 3) else lead
        return cid, lead, (lead == "AG-12")

    is_ver = bool(
        re.match(
            r"^(?:ag-?12|verification[-_\s]?team(?:[-_\s]?lead)?|independent[-_\s]?verifier|exhaustive[-_\s]?verifier)(?:$|\b|[-_:\s])",
            s_low,
        )
    )
    if is_ver:
        return "AG-12", "AG-12", True
    return s_low, "", False


def _agents_conflict_or_unauthorized_verifier(original_agent: str, verifier_agent: str) -> tuple[bool, bool, list[str]]:
    """Return `(same_identity_or_team, verifier_authorized, reasons)`."""
    reasons: list[str] = []
    o_raw = str(original_agent or "").strip()
    v_raw = str(verifier_agent or "").strip()
    if not v_raw:
        return False, False, ["missing_verifier_identity"]
    o_cid, o_lead, _ = _canonical_specialist_identity(o_raw)
    v_cid, v_lead, v_auth = _canonical_specialist_identity(v_raw)
    same = False
    if o_raw and o_raw.lower() == v_raw.lower():
        same = True
        reasons.append("self_verification_detected")
    elif o_cid and v_cid and o_cid == v_cid:
        same = True
        reasons.append(f"self_verification_alias_detected:{o_raw}=={v_raw}({v_cid})")
    elif o_lead and v_lead and o_lead == v_lead:
        same = True
        reasons.append(f"same_specialist_team_verification_blocked:{o_raw}/{v_raw}({v_lead})")

    # Inspect ALL parenthetical/bracketed/slash delegate segments (blocks wrapped peer agents even if proposer differs)
    delegate_tokens: list[str] = []
    for m_wrap in re.finditer(r"[\(\[]([^\(\)\[\]]+)[\)\]]", v_raw):
        delegate_tokens.append(m_wrap.group(1).split(":", 1)[0].strip())
    if "/" in v_raw:
        for seg in v_raw.split("/")[1:]:
            seg_c = seg.split(":", 1)[0].strip()
            if seg_c:
                delegate_tokens.append(seg_c)
    for inner_raw in delegate_tokens:
        if not inner_raw:
            continue
        in_cid, in_lead, in_auth = _canonical_specialist_identity(inner_raw)
        if (
            (o_raw and o_raw.lower() == inner_raw.lower())
            or (o_cid and in_cid and o_cid == in_cid)
            or (o_lead and in_lead and o_lead == in_lead)
        ):
            same = True
            v_auth = False
            reasons.append(f"wrapped_peer_self_verification_blocked:{o_raw}=={inner_raw}")
        elif any(
            bad in inner_raw.lower()
            for bad in ("missing_verifier", "unverified", "ai_advisory", "fake", "proposer")
        ):
            v_auth = False
            reasons.append(f"wrapped_non_ag12_delegate_blocked:{inner_raw}")
    if not v_auth:
        reasons.append(f"unauthorized_verifier_role:{v_raw}")
    return same, v_auth, reasons


def deserialize_verification_record_row(raw_rec: dict[str, Any]) -> dict[str, Any]:
    """Canonical deserialization for `verification_records` rows from SQLite or in-memory dicts."""
    if not isinstance(raw_rec, dict):
        return {}
    d = dict(raw_rec)
    for bkey in ("independent_verified", "reproduced", "preconditions_met"):
        val = d.get(bkey)
        if isinstance(val, str):
            d[bkey] = val.strip().lower() in ("1", "true", "yes")
        else:
            d[bkey] = bool(val)
    ind_ev = d.get("independent_evidence_refs")
    if ind_ev is None and "independent_evidence_refs_json" in d:
        ind_ev = d.get("independent_evidence_refs_json")
    if isinstance(ind_ev, str):
        raw_ev_s = ind_ev.strip()
        try:
            parsed = json.loads(ind_ev)
            ind_ev = parsed if isinstance(parsed, list) else ([str(parsed)] if str(parsed).strip() else [])
        except Exception:
            if raw_ev_s.startswith(("[", "{")):
                d["_malformed_evidence_refs_json"] = True
                ind_ev = []
            else:
                ind_ev = [s.strip() for s in ind_ev.split(",") if s.strip()] if raw_ev_s else []
    elif not isinstance(ind_ev, list):
        ind_ev = list(ind_ev) if isinstance(ind_ev, (tuple, set)) else []
    d["independent_evidence_refs"] = [str(x).strip() for x in ind_ev if str(x).strip()]
    return d


def validate_verification_record_integrity(
    rec: dict[str, Any],
    *,
    finding: dict[str, Any] | None = None,
    expected_endpoint: str = "",
    historical_evidence_ids: list[str] | None = None,
    known_evidence_ids: set[str] | None = None,
) -> dict[str, Any]:
    """
    Fail-closed evidence integrity validator for AG-12 verification_records.
    Rejects:
      - self-verification (exact, specialist alias, or same specialist team)
      - non-AG-12 proposer roles acting as independent verifier
      - missing / malformed / tampered SHA-256 seal
      - target finding ID mismatch (supports explicit merged_finding_ids from deduplication)
      - cross-run or cross-project identifier mismatch
      - unrelated endpoint mismatch
      - stale verification record for a newer finding version / updated_at timestamp
      - ACCEPTED or REJECTED verdict without independent evidence refs (or missing EV-* evidence record)
    """
    import urllib.parse

    reasons: list[str] = []
    if not isinstance(rec, dict):
        return {"valid": False, "reasons": ["invalid_record_type"]}

    rec = deserialize_verification_record_row(rec)
    orig_raw = str(rec.get("original_agent") or "").strip()
    ver_raw = str(rec.get("verifier_agent") or "").strip()
    _same_id, _v_auth, _id_reasons = _agents_conflict_or_unauthorized_verifier(orig_raw, ver_raw)
    for _ir in _id_reasons:
        if _ir not in reasons:
            reasons.append(_ir)

    verdict = str(rec.get("verdict") or "").strip().upper()
    res_state_chk = str(rec.get("resulting_state") or "").strip().upper()
    _valid_verdicts = {"ACCEPTED", "STRONG_EVIDENCE", "POTENTIAL", "INCONCLUSIVE", "REJECTED", "NOT_TESTED", "ERROR", "REVIEW_ERROR"}
    _compat_states: dict[str, set[str]] = {
        "ACCEPTED": {"", "CONFIRMED", "STRONG_EVIDENCE", "INCONCLUSIVE"},
        "STRONG_EVIDENCE": {"", "STRONG_EVIDENCE", "CONFIRMED"},
        "POTENTIAL": {"", "POTENTIAL", "INCONCLUSIVE"},
        "INCONCLUSIVE": {"", "INCONCLUSIVE"},
        "REJECTED": {"", "REJECTED"},
        "NOT_TESTED": {"", "NOT_TESTED"},
        "ERROR": {"", "ERROR", "REVIEW_ERROR"},
        "REVIEW_ERROR": {"", "ERROR", "REVIEW_ERROR"},
    }
    if not verdict or verdict not in _valid_verdicts:
        reasons.append(f"malformed_or_invalid_verdict_enum:{verdict or 'EMPTY'}")
    elif res_state_chk and res_state_chk not in _compat_states.get(verdict, set()):
        reasons.append(f"contradictory_verdict_state_pair:{verdict}/{res_state_chk}")
    if rec.get("_malformed_evidence_refs_json"):
        reasons.append("malformed_independent_evidence_refs_json")
    ind_ev_list = list(rec.get("independent_evidence_refs") or [])
    notes_str = str(rec.get("notes") or "")
    if verdict in ("ACCEPTED", "STRONG_EVIDENCE", "REJECTED") and not ind_ev_list:
        reasons.append("missing_independent_evidence_refs")
    if not bool(rec.get("independent_verified")) and (
        "missing_independent_evidence:" in notes_str
        or "duplicate_evidence_copied_from_proposer:" in notes_str
        or (verdict == "INCONCLUSIVE" and not ind_ev_list)
    ):
        if "missing_independent_evidence_refs" not in reasons:
            reasons.append("missing_independent_evidence_refs")
    if not bool(rec.get("independent_verified")) and "unrelated_endpoint_blocked:" in notes_str:
        reasons.append("unrelated_endpoint_blocked")
    if known_evidence_ids is not None and ind_ev_list:
        for ev_item in ind_ev_list:
            if re.fullmatch(r"EV-(?!P47-)[A-F0-9]{8}", ev_item) and ev_item not in known_evidence_ids:
                reasons.append(f"missing_referenced_evidence_record:{ev_item}")

    seal = str(rec.get("seal_sha256") or "").strip().lower()
    if len(seal) != 64 or not re.fullmatch(r"[0-9a-f]{64}", seal):
        reasons.append("missing_or_malformed_sha256_seal")

    meta = _parse_seal_meta(str(rec.get("notes") or ""))
    rec_ep = str(rec.get("endpoint") or meta.get("ep") or "").strip()
    sep_meta = urllib.parse.unquote(meta["sep"]) if meta.get("sep") else ""
    oev_meta: list[str] = []
    if meta.get("oev"):
        try:
            oev_parsed = json.loads(urllib.parse.unquote(meta["oev"]))
            if isinstance(oev_parsed, list):
                oev_meta = [str(x).strip() for x in oev_parsed if str(x).strip()]
        except Exception:
            oev_meta = [urllib.parse.unquote(x).strip() for x in meta["oev"].split("|") if x.strip()]
    rec_ver = str(rec.get("finding_version") or meta.get("ver") or "").strip()
    tid = str(rec.get("target_id") or "").strip()

    # Verify target_id, project_id, and run_id match finding when finding is provided
    if finding is not None:
        fid = str(finding.get("finding_id") or finding.get("id") or "").strip()
        merged_fids = {str(x).strip() for x in (finding.get("merged_finding_ids") or []) if str(x).strip()}
        if fid:
            merged_fids.add(fid)
        if merged_fids and tid and tid not in merged_fids:
            reasons.append(f"finding_id_mismatch:{tid}!={fid}")
        f_pid = str(finding.get("project_id") or "").strip()
        r_pid = str(rec.get("project_id") or meta.get("pid") or "").strip()
        if f_pid and r_pid and f_pid != r_pid:
            reasons.append(f"project_identifier_mismatch:{r_pid}!={f_pid}")
        f_rid = str(finding.get("run_id") or "").strip()
        r_rid = str(rec.get("run_id") or meta.get("rid") or "").strip()
        if f_rid and r_rid and f_rid != r_rid:
            reasons.append(f"cross_run_identifier_mismatch:{r_rid}!={f_rid}")

    # Verify endpoint compatibility when both sides specify a concrete endpoint
    eff_exp_ep = str(expected_endpoint or (finding.get("endpoint") or finding.get("affected_endpoint") if finding else "") or "").strip()
    if rec_ep and rec_ep != "/" and eff_exp_ep and eff_exp_ep != "/":
        if not _endpoints_compatible(rec_ep, eff_exp_ep):
            reasons.append(f"unrelated_endpoint:{rec_ep}!={eff_exp_ep}")

    # Verify explicit embedded finding-ID / vulnerability-class tags in verifier_agent match the finding
    if finding is not None and str(rec.get("target_type") or "finding") == "finding":
        _ver_ag_raw = str(rec.get("verifier_agent") or "").strip()
        _fid_norm = str(finding.get("finding_id") or finding.get("id") or "").strip()
        _merged_norm = {str(x).strip().lower() for x in (finding.get("merged_finding_ids") or []) if str(x).strip()}
        if _fid_norm:
            _merged_norm.add(_fid_norm.lower())
        _emb_vids = {
            f"vuln-{int(m.group(1)):04d}"
            for m in re.finditer(r"(?:verify[_-]?|_)vuln[_-]?(\d{1,5})\b", _ver_ag_raw.lower())
        }
        if _emb_vids and _fid_norm.lower().startswith("vuln-") and not (_emb_vids & _merged_norm):
            reasons.append(f"cross_finding_verifier_mismatch:{','.join(sorted(_emb_vids))}!={_fid_norm}")
        _v_cls_map: dict[str, re.Pattern[str]] = {
            "cors": re.compile(r"\bcors\b|cwe-942|access-control-allow-origin", re.I),
            "tls_cipher": re.compile(r"\bcipher|\brc4\b|\b3des\b|cwe-327|deprecated[-_ ]?tls|tls[-_ ]?1\.[01]|tls[-_ ]?protocol", re.I),
            "trust_all_tls": re.compile(r"trust[-_ ]?all[-_ ]?tls|trustmanager|pinning|cwe-295", re.I),
            "cookie_flag": re.compile(r"httponly|samesite|secure[-_ ]?flag|missing[-_ ]?(?:secure|httponly)|cookie[-_ ]?(?:flag|flags|attribute|attributes|security|missing)|cwe-614|cwe-1004", re.I),
            "clickjacking": re.compile(r"clickjack|x-frame|frame-ancestors|cwe-1021", re.I),
            "brute_force": re.compile(r"brute[-_ ]?force|rate[-_ ]?limit|cwe-307", re.I),
            "jwt": re.compile(r"\bjwt\b|jwks|cwe-347", re.I),
            "idor": re.compile(r"\bidor\b|\bbola\b|cwe-639", re.I),
            "sqli": re.compile(r"\bsqli\b|sql[-_ ]?inj|cwe-89", re.I),
            "xss": re.compile(r"\bxss\b|cwe-79", re.I),
            "ssrf": re.compile(r"\bssrf\b|cwe-918", re.I),
            "smb": re.compile(r"\bsmb|smbv1", re.I),
            "stack_trace": re.compile(r"stack[-_ ]?trace|verbose[-_ ]?error|cwe-209", re.I),
            "hardcoded_secret": re.compile(r"\bhardcoded\b|google_api_key|api[-_ ]?key[-_ ]?(?:leak|disclos|exposed|hardcoded)|cwe-798", re.I),
            "info_disclosure": re.compile(r"info[-_ ]?disclos|information[-_ ]?disclos|directory[-_ ]?listing|backup[-_ ]?file|sensitive[-_ ]?file", re.I),
            "security_header": re.compile(r"security[-_ ]?header|cwe-693|hsts|strict-transport-security|referrer-policy|permissions-policy", re.I),
        }
        _v_cls_tags = {k for k, rx in _v_cls_map.items() if rx.search(_ver_ag_raw)}
        _f_hay = f"{finding.get('title') or ''} {finding.get('cwe') or ''} {finding.get('endpoint') or ''}"
        _f_cls_tags = {k for k, rx in _v_cls_map.items() if rx.search(_f_hay)}
        if _v_cls_tags and _f_cls_tags and not (_v_cls_tags & _f_cls_tags):
            reasons.append(f"cross_class_verifier_mismatch:{','.join(sorted(_v_cls_tags))}!={','.join(sorted(_f_cls_tags))}")

    # Verify record is not stale relative to finding version or finding updated_at
    if finding is not None:
        f_ver = str(finding.get("finding_version") or finding.get("version") or "").strip()
        if f_ver and rec_ver and f_ver != rec_ver:
            reasons.append(f"stale_verification_version:{rec_ver}!={f_ver}")
        f_upd = _parse_iso_ts(finding.get("updated_at") or finding.get("modified_at"))
        r_crt = _parse_iso_ts(rec.get("created_at"))
        if f_upd is not None and r_crt is not None and f_upd > (r_crt + 1.0):
            reasons.append("stale_verification_older_than_finding_update")

    # Tamper-evident unkeyed SHA-256 content-integrity validation of record + seal_sha256
    # (Content integrity digest only; does NOT constitute keyed cryptographic identity authentication.)
    if "missing_or_malformed_sha256_seal" not in reasons:
        obs_m = re.search(r"probe on (\S+)", str(rec.get("observed_behavior") or ""))
        obs_ep = obs_m.group(1).strip() if obs_m else ""
        hist_eids = [str(x).strip() for x in (historical_evidence_ids or []) if str(x).strip()]

        if meta.get("rec_sha"):
            expected_rsha = compute_verification_record_integrity_hash(
                rec,
                endpoint=rec_ep or "/",
                finding_version=rec_ver,
            )
            if meta["rec_sha"] != expected_rsha:
                reasons.append("verification_record_payload_tampered")
            if str(rec.get("target_type") or "finding") == "finding":
                orig_ev_list: list[str] = []
                explicit_refs_only: list[str] = []
                if finding is not None:
                    raw_sub = finding.get("raw") if isinstance(finding.get("raw"), dict) else {}
                    orig_ev_list = [
                        str(x).strip()
                        for x in (
                            list(finding.get("evidence_refs") or [])
                            + list(raw_sub.get("evidence_refs") or [])
                            + list(finding.get("evidence_references") or [])
                            + list(finding.get("evidence_ids") or [])
                            + list(raw_sub.get("evidence_ids") or [])
                            + ([finding["evidence_id"]] if finding.get("evidence_id") else [])
                            + ([finding["evidence_ref"]] if finding.get("evidence_ref") else [])
                            + ([finding["evidence_file"]] if finding.get("evidence_file") else [])
                        )
                        if str(x).strip() and str(x).strip() not in ind_ev_list
                    ]
                    explicit_refs_only = [
                        str(x).strip()
                        for x in (
                            list(finding.get("evidence_refs") or [])
                            + list(raw_sub.get("evidence_refs") or [])
                            + list(finding.get("evidence_references") or [])
                            + list(finding.get("evidence_ids") or [])
                            + list(raw_sub.get("evidence_ids") or [])
                        )
                        if str(x).strip() and str(x).strip() not in ind_ev_list
                    ]
                cand_ev_sets: list[list[str]] = []
                if oev_meta:
                    cand_ev_sets.append(list(dict.fromkeys(oev_meta + ind_ev_list)))
                cand_ev_sets.extend([
                    list(dict.fromkeys(orig_ev_list + ind_ev_list)),
                    list(dict.fromkeys(explicit_refs_only + ind_ev_list)),
                    list(dict.fromkeys(ind_ev_list)),
                ])
                for heid in hist_eids:
                    cand_ev_sets.append(list(dict.fromkeys([heid] + ind_ev_list)))
                if tid:
                    cand_ev_sets.append(list(dict.fromkeys([f"{tid} evidence"] + ind_ev_list)))
                    cand_ev_sets.append(list(dict.fromkeys([f"{tid} report evidence"] + ind_ev_list)))

                raw_sub_ep = str((finding.get("raw") or {}).get("endpoint") or "") if (finding and isinstance(finding.get("raw"), dict)) else ""
                ep_cands = list(dict.fromkeys([
                    x for x in [
                        sep_meta,
                        rec_ep,
                        eff_exp_ep,
                        raw_sub_ep,
                        obs_ep,
                        (rec_ep.rstrip("/") + "/") if (rec_ep and rec_ep != "/") else "",
                        rec_ep.lstrip("/") if rec_ep else "",
                        ("/" + rec_ep.lstrip("/")) if rec_ep else "",
                        "/",
                    ] if x
                ])) or ["/"]

                cwe_for_seal = meta.get("cwe", "") if "cwe" in meta else str((finding or {}).get("cwe") or "")
                sev_for_seal = meta.get("sev", "") if "sev" in meta else str((finding or {}).get("severity") or "medium").lower()
                sv_meta = int(meta.get("sv") or 1) if str(meta.get("sv") or "").isdigit() else 1
                pid_meta = meta.get("pid") or str(rec.get("project_id") or (finding or {}).get("project_id") or "")
                rid_meta = meta.get("rid") or str(rec.get("run_id") or (finding or {}).get("run_id") or "")
                evh_meta = [h.strip().lower() for h in str(meta.get("evh") or "").split(",") if h.strip()]
                if sv_meta >= 2 and finding is not None:
                    f_pid = str(finding.get("project_id") or "").strip()
                    f_rid = str(finding.get("run_id") or "").strip()
                    if f_pid and meta.get("pid") and f_pid != meta["pid"]:
                        if f"project_identifier_mismatch:{meta['pid']}!={f_pid}" not in reasons:
                            reasons.append(f"seal_project_mismatch:{meta['pid']}!={f_pid}")
                    if f_rid and meta.get("rid") and f_rid != meta["rid"]:
                        if f"cross_run_identifier_mismatch:{meta['rid']}!={f_rid}" not in reasons:
                            reasons.append(f"seal_run_mismatch:{meta['rid']}!={f_rid}")

                sv_cands = [sv_meta, 1] if sv_meta >= 2 else [1, 2]
                matched_seal = False
                for sv_c in sv_cands:
                    for ep_c in ep_cands:
                        for evs in cand_ev_sets:
                            seal_input: dict[str, Any] = {
                                "finding_id": tid,
                                "endpoint": ep_c,
                                "cwe": cwe_for_seal,
                                "severity": sev_for_seal,
                                "verification_state": str(rec.get("resulting_state") or ""),
                                "evidence_references": evs,
                                "verified_by": str(rec.get("verifier_agent") or ""),
                            }
                            if sv_c >= 2:
                                seal_input["seal_version"] = 2
                                seal_input["project_id"] = pid_meta
                                seal_input["run_id"] = rid_meta
                                seal_input["evidence_content_hashes"] = evh_meta
                            if compute_finding_seal(seal_input) == seal:
                                matched_seal = True
                                break
                        if matched_seal:
                            break
                    if matched_seal:
                        break
                if not matched_seal:
                    reasons.append("sha256_seal_mismatch")
        elif finding is not None and str(rec.get("target_type") or "finding") == "finding":
            # Legacy record without seal_meta: validate compute_finding_seal against finding + rec
            raw_sub = finding.get("raw") if isinstance(finding.get("raw"), dict) else {}
            orig_ev_list = [
                str(x).strip()
                for x in (
                    list(finding.get("evidence_refs") or [])
                    + list(raw_sub.get("evidence_refs") or [])
                    + list(finding.get("evidence_references") or [])
                    + list(finding.get("evidence_ids") or [])
                    + list(raw_sub.get("evidence_ids") or [])
                )
                if str(x).strip() and str(x).strip() not in ind_ev_list
            ]
            cand_ev_sets = [
                list(dict.fromkeys(orig_ev_list + ind_ev_list)),
                list(dict.fromkeys(ind_ev_list)),
            ]
            for heid in hist_eids:
                cand_ev_sets.append(list(dict.fromkeys([heid] + ind_ev_list)))
            if tid:
                cand_ev_sets.append(list(dict.fromkeys([f"{tid} evidence"] + ind_ev_list)))
                cand_ev_sets.append(list(dict.fromkeys([f"{tid} report evidence"] + ind_ev_list)))
            matched_legacy = False
            ep_legacy_cands = list(dict.fromkeys([
                x for x in [eff_exp_ep or "/", str(finding.get("endpoint") or "/"), str(raw_sub.get("endpoint") or ""), obs_ep, "/"] if x
            ]))
            cwe_legacy_cands = list(dict.fromkeys([str(finding.get("cwe") or ""), str(raw_sub.get("cwe") or ""), ""]))
            sev_legacy_cands = list(dict.fromkeys([str(finding.get("severity") or "medium").lower(), str(raw_sub.get("severity") or "medium").lower(), "medium"]))
            for ep_c in ep_legacy_cands:
                for sev_c in sev_legacy_cands:
                    for cwe_c in cwe_legacy_cands:
                        for evs in cand_ev_sets:
                            calc = compute_finding_seal({
                                "finding_id": tid,
                                "endpoint": ep_c,
                                "cwe": cwe_c,
                                "severity": sev_c,
                                "verification_state": str(rec.get("resulting_state") or ""),
                                "evidence_references": evs,
                                "verified_by": str(rec.get("verifier_agent") or ""),
                            })
                            if calc == seal:
                                matched_legacy = True
                                break
                        if matched_legacy:
                            break
                    if matched_legacy:
                        break
                if matched_legacy:
                    break
            if not matched_legacy:
                reasons.append("sha256_seal_mismatch")

    return {"valid": len(reasons) == 0, "reasons": reasons}


def select_authoritative_verification_record(
    records: list[dict[str, Any]],
    *,
    finding: dict[str, Any] | None = None,
    historical_evidence_ids: list[str] | None = None,
    known_evidence_ids: set[str] | None = None,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """
    Deterministically resolve multiple `verification_records` for the same target finding/cluster:
      - Valid (`chk['valid'] == True`) records ALWAYS take precedence over invalid / empty-evidence guard-failure records.
      - Strictly newer (`ts_new > ts_old`) valid `REJECTED` from a superseding re-probe overrides earlier `ACCEPTED`.
      - Conflicting valid verdicts (`ACCEPTED`/`STRONG_EVIDENCE` vs `REJECTED`, or positive vs `INCONCLUSIVE`
        without a clean strictly newer resolution — e.g. equal/missing timestamps, differing verifier identities,
        or split verdicts across merged duplicate aliases) are flagged via `chk['conflicting_verdicts'] = True`
        so callers fail closed to `INCONCLUSIVE` rather than silently promoting contradictory evidence to `verified`.
      - If ALL candidate records are invalid, returns the newest invalid record and its integrity result.
    """
    if not records:
        return None, None
    valid_pairs: list[tuple[str, int, dict[str, Any], dict[str, Any]]] = []
    invalid_pairs: list[tuple[str, int, dict[str, Any], dict[str, Any]]] = []
    for idx, raw_r in enumerate(records):
        r = deserialize_verification_record_row(raw_r)
        chk = validate_verification_record_integrity(
            r,
            finding=finding,
            historical_evidence_ids=historical_evidence_ids,
            known_evidence_ids=known_evidence_ids,
        )
        ts = str(r.get("created_at") or "").strip()
        if chk["valid"]:
            valid_pairs.append((ts, idx, r, chk))
        else:
            invalid_pairs.append((ts, idx, r, chk))
    if valid_pairs:
        valid_pairs.sort(key=lambda x: (x[0], x[1]))
        _, _, best_r, best_chk = valid_pairs[-1]
        pos_items = [(ts, r) for ts, _, r, _ in valid_pairs if str(r.get("verdict") or "").upper() in ("ACCEPTED", "STRONG_EVIDENCE")]
        rej_items = [(ts, r) for ts, _, r, _ in valid_pairs if str(r.get("verdict") or "").upper() == "REJECTED"]
        inc_items = [(ts, r) for ts, _, r, _ in valid_pairs if str(r.get("verdict") or "").upper() in ("INCONCLUSIVE", "POTENTIAL")]

        conflicting = False
        conflict_detail = ""
        if pos_items and rej_items:
            max_pos_ts = max(ts for ts, _ in pos_items)
            max_rej_ts = max(ts for ts, _ in rej_items)
            pos_vers = {str(r.get("verifier_agent") or "").strip().lower() for _, r in pos_items}
            rej_vers = {str(r.get("verifier_agent") or "").strip().lower() for _, r in rej_items}
            pos_tids = {str(r.get("target_id") or "").strip() for _, r in pos_items}
            rej_tids = {str(r.get("target_id") or "").strip() for _, r in rej_items}
            # Allow strictly newer same-verifier superseding REJECTED (Phase 4.8.4 test_09 Subcase B);
            # fail closed on equal/missing timestamps, differing verifiers, cross-alias split, or ACCEPTED-after-REJECTED.
            clean_superseding_rej = (
                bool(max_pos_ts and max_rej_ts and max_rej_ts > max_pos_ts)
                and pos_vers == rej_vers
                and (pos_tids == rej_tids or len(pos_tids | rej_tids) <= 1)
            )
            if not clean_superseding_rej:
                conflicting = True
                conflict_detail = "Contradictory valid ACCEPTED and REJECTED independent verification verdicts exist."
        elif pos_items and inc_items:
            max_pos_ts = max(ts for ts, _ in pos_items)
            max_inc_ts = max(ts for ts, _ in inc_items)
            if not max_pos_ts or not max_inc_ts or max_inc_ts >= max_pos_ts:
                conflicting = True
                conflict_detail = "Positive verification verdict conflicts with equal-or-newer INCONCLUSIVE review."

        if conflicting:
            best_chk = {
                **best_chk,
                "conflicting_verdicts": True,
                "conflict_verdicts": sorted({str(r.get("verdict") or "").upper() for _, _, r, _ in valid_pairs}),
                "conflict_detail": conflict_detail,
            }
        return best_r, best_chk
    invalid_pairs.sort(key=lambda x: (x[0], x[1]))
    _, _, best_inv_r, best_inv_chk = invalid_pairs[-1]
    return best_inv_r, best_inv_chk


UNKEYED_SHA256_PROVENANCE_LIMITATIONS: tuple[str, ...] = (
    "no_keyed_identity_authentication: seal_sha256 and rec_sha are unkeyed SHA-256 content digests (not HMAC or Ed25519 signatures); a local actor with direct SQLite write access could recompute a matching digest.",
    "caller_asserted_local_agent_identity: original_agent and verifier_agent are string identifiers passed across the local stdio MCP boundary rather than per-agent cryptographic keypairs isolated across separate OS principals.",
    "reference_string_vs_payload_binding: when independent_evidence_refs contains probe descriptors rather than on-disk EV-* artifacts with evidence_content_hashes (evh), seal_sha256 binds the reference descriptor string rather than raw HTTP wire bytes.",
    "legacy_sv1_row_scoping: pre-Phase-4.7 sv=1 seals did not bind project_id, run_id, or evidence_content_hashes inside the SHA-256 preimage and rely on SQLite row scoping.",
    "no_external_rfc3161_notarization: timestamps and captured target responses reflect local host clock snapshots without external RFC 3161 or TLSNotary third-party cryptographic notarization.",
)


MANUAL_OFFLINE_REVIEWER_CHECKLIST: tuple[dict[str, Any], ...] = (
    {
        "step": 1,
        "code": "verify_scope_and_authorization_offline",
        "title": "Confirm Scope & Authorization Manifest Offline",
        "instruction": "Inspect <project_dir>/scope_manifest.json and report_provenance_manifest.json (scope_manifest_sha256) to confirm the finding's host, scheme, port, and endpoint path were authorized and not listed in excluded_assets.",
        "network_probes_allowed": False,
    },
    {
        "step": 2,
        "code": "check_discovery_vs_independent_review_completeness",
        "title": "Distinguish Completed Discovery from Completed Independent Review",
        "instruction": "Check session_review_status (discovery_status vs independent_review_status) and review_completeness_summary (review_coverage_pct). Treat any session marked review_incomplete as single-proposer discovery output requiring manual validation.",
        "network_probes_allowed": False,
    },
    {
        "step": 3,
        "code": "inspect_review_state_and_unverified_reason_code",
        "title": "Inspect 10-State Review Classification & Reason Code",
        "instruction": "Review review_state_10, unverified_reason_code, and merged_finding_ids to separate proposer-backed PoCs (no_independent_review_proposer_only) from weak coverage candidates (coverage_candidate_insufficient_evidence) or failed-integrity records.",
        "network_probes_allowed": False,
    },
    {
        "step": 4,
        "code": "examine_archived_primary_evidence",
        "title": "Examine Stored Evidence Files & PoC Artifacts Offline",
        "instruction": "Read <project_dir>/evidence/*, state.db:evidence_records (sha256, file_path, http_method, endpoint), and <native_run_dir>/vulnerabilities.json without sending any live network requests.",
        "network_probes_allowed": False,
    },
    {
        "step": 5,
        "code": "verify_differential_control_response_in_agent_logs",
        "title": "Verify Differential Control vs Exploit Response in Archived Logs",
        "instruction": "Open <native_run_dir>/.state/agents.db in read-only mode (?mode=ro) and confirm exec_command history contains both an exploit probe and a benign control probe proving genuine server-side differential behavior (not a static HTTP 200 SPA shell or soft error page).",
        "network_probes_allowed": False,
    },
    {
        "step": 6,
        "code": "audit_verification_record_and_sha256_provenance",
        "title": "Audit Independent Verifier Separation & Unkeyed SHA-256 Digest Provenance",
        "instruction": "Where a verification_records row exists, confirm verifier_agent != original_agent (distinct specialist team), non-empty independent_evidence_refs, seal_valid == True, and cross-check referenced msg-* / EV-* artifacts in .state/agents.db to account for unkeyed SHA-256 limitations.",
        "network_probes_allowed": False,
    },
    {
        "step": 7,
        "code": "check_orphaned_verdict_ledger",
        "title": "Check Orphaned Verification Records Without Guessing",
        "instruction": "Inspect orphaned_records_audit for any historical INV-*, COV-CAND-*, or slug-keyed AG-12 verdicts targeting the same endpoint (especially REJECTED disproofs) without fabricating automatic ID promotions.",
        "network_probes_allowed": False,
    },
    {
        "step": 8,
        "code": "record_manual_offline_triage_decision",
        "title": "Record Manual Offline Reviewer Determination",
        "instruction": "Document the human offline determination (Manually_Validated_Offline, Requires_Authorized_Live_Retest, or False_Positive_Insufficient_Proof) citing exact finding_id, evidence_id, and .state/agents.db message identifiers.",
        "network_probes_allowed": False,
    },
)


def get_verification_provenance_audit() -> dict[str, Any]:
    """Return explicit audit metadata and limitations for STRIX unkeyed SHA-256 verification seals."""
    return {
        "integrity_mechanism": "unkeyed_sha256_content_digest",
        "seal_schema_versions_supported": [1, 2],
        "cryptographic_identity_authenticated": False,
        "asymmetric_or_hsm_signature": False,
        "external_rfc3161_timestamped": False,
        "guaranteed_properties": [
            "Tamper-evident content binding across finding_id, endpoint, cwe, severity, verification_state, evidence_references, verified_by, project_id (sv=2), and run_id (sv=2).",
            "Fail-closed rejection of proposer self-verification, same-team verification, unauthorized verifier roles, empty independent_evidence_refs, and cross-run/project seal replay.",
            "Authoritative duplicate resolution preventing empty-evidence guard failures from clobbering valid sealed verdicts.",
        ],
        "documented_limitations": list(UNKEYED_SHA256_PROVENANCE_LIMITATIONS),
    }


def get_manual_reviewer_checklist() -> list[dict[str, Any]]:
    """Return the read-only 8-step offline manual reviewer checklist."""
    return [dict(item) for item in MANUAL_OFFLINE_REVIEWER_CHECKLIST]


def build_review_completeness_summary(
    *,
    unique_findings: int,
    findings_with_independent_review: int,
    accepted_verdicts: int,
    rejected_verdicts: int,
    inconclusive_verdicts: int,
    invalid_records: int,
    missing_evidence: int,
    is_run_live: bool,
    native_execution_status: str,
    recorded_active_reviews: int = 0,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """
    Build the Phase 4.8.5 read-only 9-field review completeness summary AND separate
    session discovery/execution status from independent review completeness status
    without altering native execution status.
    """
    u_tot = max(0, int(unique_findings))
    w_rev = max(0, min(u_tot, int(findings_with_independent_review)))
    wo_rev = max(0, u_tot - w_rev)
    cov_pct = round((100.0 * w_rev) / u_tot, 2) if u_tot > 0 else 0.0

    summary_9 = {
        "unique_findings": u_tot,
        "findings_with_independent_review": w_rev,
        "findings_without_independent_review": wo_rev,
        "accepted_verdicts": max(0, int(accepted_verdicts)),
        "rejected_verdicts": max(0, int(rejected_verdicts)),
        "inconclusive_verdicts": max(0, int(inconclusive_verdicts)),
        "invalid_records": max(0, int(invalid_records)),
        "missing_evidence": max(0, int(missing_evidence)),
        "review_coverage_pct": cov_pct,
    }

    nat_st = str(native_execution_status or ("running" if is_run_live else "completed")).strip() or "unknown"
    nat_low = nat_st.lower()
    if is_run_live:
        disc_status = "in_progress"
        if recorded_active_reviews > 0:
            rev_status = "review_in_progress"
        elif w_rev > 0:
            rev_status = "partially_reviewed_live"
        else:
            rev_status = "awaiting_independent_review"
        is_rev_incomplete = False
        inc_reason = ""
        banner = f"Discovery In Progress ({nat_st}) — Independent Review {w_rev}/{u_tot} ({cov_pct}%)"
    else:
        disc_status = "completed" if nat_low in ("completed", "completed_full", "succeeded", "done", "reconciled") else nat_low
        if u_tot == 0:
            rev_status = "no_findings_to_review"
            is_rev_incomplete = False
            inc_reason = ""
            banner = f"Discovery {disc_status.upper()} — No Unique Findings Requiring Independent Review"
        elif w_rev == 0:
            rev_status = "review_incomplete"
            is_rev_incomplete = True
            inc_reason = "completed_session_without_independent_reviews"
            banner = f"Discovery {disc_status.upper()} — REVIEW-INCOMPLETE (0/{u_tot} findings independently reviewed, 0.0%)"
        elif w_rev < u_tot:
            rev_status = "review_incomplete"
            is_rev_incomplete = True
            inc_reason = f"partial_independent_review_{w_rev}_of_{u_tot}"
            banner = f"Discovery {disc_status.upper()} — REVIEW-INCOMPLETE ({w_rev}/{u_tot} findings independently reviewed, {cov_pct}%)"
        else:
            rev_status = "review_complete"
            is_rev_incomplete = False
            inc_reason = ""
            banner = f"Discovery {disc_status.upper()} — Independent Review Complete ({w_rev}/{u_tot} findings reviewed, 100.0%)"

    session_review_status = {
        "native_execution_status": nat_st,
        "discovery_status": disc_status,
        "independent_review_status": rev_status,
        "is_review_incomplete": is_rev_incomplete,
        "review_incomplete_reason": inc_reason,
        "review_coverage_pct": cov_pct,
        "status_banner": banner,
    }
    return summary_9, session_review_status


def classify_orphaned_verification_record(
    rec: dict[str, Any],
    *,
    in_run_finding_ids: set[str],
    other_run_finding_ids: set[str] | None = None,
    in_run_verified_endpoints: set[str] | None = None,
) -> dict[str, Any]:
    """Classify an unresolved orphaned verification record without guessing a target finding."""
    tid = str(rec.get("target_id") or "").strip()
    meta = _parse_seal_meta(str(rec.get("notes") or ""))
    ep = str(rec.get("endpoint") or meta.get("ep") or "").strip()
    obs_low = str(rec.get("observed_behavior") or "").lower()
    ep_matched_already_verified = bool(
        in_run_verified_endpoints
        and (
            (ep and _norm_endpoint_path(ep) in in_run_verified_endpoints)
            or any(vep in obs_low for vep in in_run_verified_endpoints if len(vep) > 2)
        )
    )
    if tid.startswith("INV-"):
        cat = "investigation_task_id_target_mismatch"
        canon9 = "Invalid reference"
        why = f"target_id '{tid}' is a tool_investigation_tasks identifier rather than a run_findings identifier, and seal_sha256 is bound to '{tid}'."
    elif other_run_finding_ids and tid in other_run_finding_ids and tid not in in_run_finding_ids:
        cat = "cross_run_or_transient_id_mismatch"
        canon9 = "Cross-run mismatch"
        why = f"target_id '{tid}' does not exist in run '{rec.get('run_id')}' (exists only in a different run or pre-deduplication transient state)."
    elif tid.startswith("COV-CAND-"):
        cat = "suppressed_coverage_candidate_seal_bound"
        if ep_matched_already_verified:
            canon9 = "Duplicate record"
        elif str(rec.get("verdict") or "").upper() == "INCONCLUSIVE":
            canon9 = "Historical identifier migration"
        else:
            canon9 = "Deleted source record"
        why = f"Coverage candidate '{tid}' (ep='{ep or '/'}') is absent from run_findings (suppressed or re-numbered during vuln-* deduplication) and seal_sha256 is bound to '{tid}'."
    else:
        cat = "slug_or_unmatched_identifier_seal_bound"
        canon9 = "Invalid reference"
        why = f"Non-canonical identifier '{tid}' (ep='{ep or '/'}') has no immutable 1-to-1 match in run_findings and seal_sha256 is bound to '{tid}'."
    seal_s = str(rec.get("seal_sha256") or "")
    return {
        "verification_id": str(rec.get("verification_id") or ""),
        "project_id": str(rec.get("project_id") or ""),
        "run_id": str(rec.get("run_id") or ""),
        "target_id": tid,
        "verdict": str(rec.get("verdict") or ""),
        "endpoint": ep,
        "seal_sha256": seal_s,
        "seal_provenance_class": "digest_only_unauthenticated" if len(seal_s) == 64 else "unsealed",
        "recoverable_via_immutable_evidence": False,
        "orphan_category": cat,
        "canonical_orphan_class_9": canon9,
        "preservation_action": "preserved_unresolved_without_guessing",
        "reason": why,
    }


CANONICAL_FINDING_LIFECYCLE_STATES: tuple[str, ...] = (
    "Hypothesis",
    "Planned",
    "Executed",
    "Observed",
    "Evidence_Captured",
    "Awaiting_Verification",
    "Verified",
    "Confirmed",
    "Rejected",
    "Inconclusive",
)


def _sha256_file_if_exists(path_str: str) -> str:
    p_s = str(path_str or "").strip()
    if not p_s:
        return ""
    try:
        p = Path(p_s)
        if not p.is_file():
            return ""
        h = hashlib.sha256()
        with p.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ""


def enforce_confirmed_promotion_gate(
    finding: dict[str, Any],
    *,
    store: Any | None = None,
    verification_record: dict[str, Any] | None = None,
    project_id: str = "",
    run_id: str = "",
    manifest: Any | None = None,
    historical_record: bool = False,
    historical_evidence_ids: list[str] | None = None,
    prefetched_evidence_rows: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """
    Phase 4.7 GAP-03 — Single Authoritative Centralized AG-12 Finding Promotion Gate.
    Every path attempting to promote or render a finding as Confirmed MUST pass this gate.
    Enforces all 10 mandatory tamper-evident content-integrity & provenance conditions:
      1. Valid finding identity exists
      2. Traceable evidence exists
      3. Verifier is independent of proposer (proposer != verifier)
      4. Verification record & unkeyed SHA-256 content-integrity digest exist
      5. Tamper-evident SHA-256 content digest validated (content integrity only; not keyed MAC identity proof)
      6. Digest bound to exact finding identity
      7. Digest bound to reviewed evidence (and file hash unchanged on disk if file present)
      8. Verification verdict is ACCEPTED with reproduced=True & preconditions_met=True
      9. Engagement & scope context consistent
     10. Evidence unchanged since verification (no tampering / staleness)
    """
    reasons: list[str] = []
    if not isinstance(finding, dict):
        return {
            "allowed_confirmed": False,
            "authoritative_state": "Inconclusive",
            "lifecycle_state": "INCONCLUSIVE",
            "rejection_reasons": ["invalid_finding_payload"],
            "verification_provenance": {"independent_verified": False, "historical_unsealed": historical_record},
        }

    fid = str(finding.get("finding_id") or finding.get("id") or "").strip()
    if not fid:
        reasons.append("missing_finding_identity")

    ev_refs = list(dict.fromkeys([
        str(x).strip()
        for x in (
            list(finding.get("evidence_refs") or [])
            + list(finding.get("evidence_references") or [])
            + list(finding.get("evidence_ids") or [])
            + ([finding["evidence_id"]] if finding.get("evidence_id") else [])
            + ([finding["evidence_ref"]] if finding.get("evidence_ref") else [])
        )
        if str(x).strip()
    ]))

    # Resolve authoritative verification record & historical evidence IDs from store if not passed directly
    vrec = verification_record if isinstance(verification_record, dict) else None
    eff_pid = str(project_id or finding.get("project_id") or (getattr(manifest, "project_id", "") if manifest else "") or "").strip()
    eff_rid = str(run_id or finding.get("run_id") or "").strip()
    hist_ev_ids: list[str] = list(historical_evidence_ids or [])
    if prefetched_evidence_rows is not None and not hist_ev_ids:
        hist_ev_ids = [
            str(r.get("evidence_id") or "").strip()
            for r in prefetched_evidence_rows
            if isinstance(r, dict) and str(r.get("evidence_id") or "").strip() and (not fid or str(r.get("finding_id") or "").strip() == fid)
        ]
    elif store is not None and fid and not hist_ev_ids and hasattr(store, "db_path") and Path(store.db_path).is_file():
        try:
            _econ = sqlite3.connect(f"file:{store.db_path}?mode=ro", uri=True, timeout=1.5)
            try:
                if eff_rid:
                    _erows = _econ.execute(
                        "SELECT evidence_id FROM evidence_records WHERE run_id=? AND finding_id=?",
                        (eff_rid, fid),
                    ).fetchall()
                else:
                    _erows = _econ.execute(
                        "SELECT evidence_id FROM evidence_records WHERE finding_id=?",
                        (fid,),
                    ).fetchall()
                hist_ev_ids = [str(r[0]) for r in _erows if r and r[0]]
            finally:
                _econ.close()
        except Exception:
            pass
    if vrec is None and store is not None and fid and hasattr(store, "get_verification_records"):
        try:
            if eff_rid:
                recs = store.get_verification_records(project_id=eff_pid, run_id=eff_rid, limit=300)
            else:
                recs = store.get_verification_records(project_id=eff_pid, limit=300)
            cand_recs = [
                cand for cand in (recs or [])
                if str(cand.get("target_type") or "finding") == "finding" and str(cand.get("target_id") or "").strip() == fid
            ]
            vrec, sel_chk = select_authoritative_verification_record(
                cand_recs,
                finding=finding,
                historical_evidence_ids=hist_ev_ids or None,
            )
            if sel_chk and sel_chk.get("conflicting_verdicts"):
                reasons.append("conflicting_verification_verdicts")
        except Exception:
            vrec = None

    # Condition 4: Verification record must exist
    if vrec is None:
        reasons.append("missing_ag12_verification_record")
        st_out = "Historical_Unsealed_Awaiting_AG12" if historical_record else "Awaiting_Verification"
        return {
            "allowed_confirmed": False,
            "authoritative_state": st_out,
            "lifecycle_state": "AWAITING_VERIFICATION",
            "rejection_reasons": reasons,
            "verification_provenance": {
                "independent_verified": False,
                "verified_by": "",
                "verifier_role": "",
                "verification_id": "",
                "seal_sha256": "",
                "verified_at": "",
                "evidence_sha256": str(finding.get("evidence_sha256") or ""),
                "historical_unsealed": bool(historical_record),
                "integrity_mechanism": "unkeyed_sha256_content_digest",
                "cryptographic_identity_authenticated": False,
                "store_backed_verification": bool(store is not None),
                "stateless_in_memory_only": bool(store is None),
                "limitations": "Unsealed finding: requires AG-12 independent verification before promotion to Confirmed.",
            },
        }

    # Condition 2: Traceable evidence (deserialize SQLite independent_evidence_refs_json if present)
    vrec = dict(vrec)
    ind_ev = vrec.get("independent_evidence_refs")
    if ind_ev is None and vrec.get("independent_evidence_refs_json") is not None:
        ind_ev = vrec.get("independent_evidence_refs_json")
    if isinstance(ind_ev, str):
        try:
            ind_ev = json.loads(ind_ev)
        except Exception:
            ind_ev = []
    ind_ev_list = [str(x).strip() for x in (ind_ev or []) if str(x).strip()]
    vrec["independent_evidence_refs"] = ind_ev_list
    if not ev_refs and not ind_ev_list:
        reasons.append("missing_traceable_evidence")

    # Condition 3: Verifier independent of proposer (including canonical specialist role aliases & AG-12 authority)
    orig_ag = str(vrec.get("original_agent") or finding.get("original_agent") or finding.get("agent") or "").strip()
    ver_ag = str(vrec.get("verifier_agent") or "").strip()
    _same_ag, _ver_ok, _ag_reasons = _agents_conflict_or_unauthorized_verifier(orig_ag, ver_ag)
    if _same_ag and "proposer_equals_verifier" not in reasons:
        reasons.append("proposer_equals_verifier")
    for _ar in _ag_reasons:
        if _ar not in reasons:
            reasons.append(_ar)

    # Condition 5, 6, 7, 10a: Full cryptographic seal & metadata integrity check
    integrity = validate_verification_record_integrity(
        vrec,
        finding=finding,
        expected_endpoint=str(finding.get("endpoint") or finding.get("affected_endpoint") or ""),
        historical_evidence_ids=hist_ev_ids or None,
    )
    if not integrity.get("valid"):
        for r in (integrity.get("reasons") or ["verification_integrity_failed"]):
            if r not in reasons:
                reasons.append(r)

    # Condition 8: Verdict & reproduction checks
    verdict = str(vrec.get("verdict") or "").upper()
    res_state = str(vrec.get("resulting_state") or "").upper()
    if verdict != "ACCEPTED" or res_state != "CONFIRMED":
        reasons.append(f"non_confirmed_verdict:{verdict or 'NONE'}/{res_state or 'NONE'}")
    if not bool(vrec.get("reproduced")):
        reasons.append("not_independently_reproduced")
    if not bool(vrec.get("preconditions_met")):
        reasons.append("preconditions_not_met")
    if not bool(vrec.get("independent_verified")):
        reasons.append("independent_verified_flag_false")

    # Condition 9: Engagement, run & scope consistency (blocks cross-project & cross-run seal reuse)
    v_pid = str(vrec.get("project_id") or "").strip()
    if eff_pid and v_pid and eff_pid != v_pid:
        reasons.append(f"project_context_mismatch:{v_pid}!={eff_pid}")
    v_rid = str(vrec.get("run_id") or "").strip()
    if eff_rid and v_rid and eff_rid != v_rid:
        reasons.append(f"cross_run_verification_mismatch:{v_rid}!={eff_rid}")
    if manifest is not None:
        tgt_url = str(finding.get("affected_url") or finding.get("target") or "").strip()
        if tgt_url.startswith(("http://", "https://")):
            try:
                from enterprise.safety import is_in_scope
                ok_sc, sc_why = is_in_scope(tgt_url, manifest)
                if not ok_sc:
                    reasons.append(f"out_of_scope_finding:{sc_why}")
            except Exception:
                pass

    # Condition 10b: Re-hash evidence file(s) on disk against expected SHA-256, store.get_evidence(), and seal_v2 evh
    ev_sha_expected = str(finding.get("evidence_sha256") or "").strip().lower()
    ev_file = str(finding.get("evidence_file") or finding.get("evidence_path") or "").strip()
    checked_paths: set[str] = set()
    observed_disk_hashes: set[str] = set()
    if ev_sha_expected and ev_file:
        ev_candidate = Path(ev_file)
        if not ev_candidate.is_absolute() and store is not None and hasattr(store, "project_dir"):
            ev_candidate = Path(store.project_dir) / ev_file
        checked_paths.add(str(ev_candidate))
        actual_sha = _sha256_file_if_exists(str(ev_candidate))
        if not actual_sha:
            reasons.append("evidence_file_missing_since_verification")
        elif actual_sha != ev_sha_expected:
            reasons.append("evidence_file_tampered_since_verification")
        else:
            observed_disk_hashes.add(actual_sha)

    # Query authoritative AssessmentStateStore.get_evidence() (using prefetched/indexed SQL lookup on real stores; preserves mocks)
    if store is not None and fid:
        try:
            ref_ids = set(ev_refs) | set(ind_ev_list)
            ev_rows: list[dict[str, Any]] = []
            if prefetched_evidence_rows is not None:
                ev_rows = list(prefetched_evidence_rows)
            else:
                _use_indexed_sql = False
                if hasattr(store, "get_evidence_for_refs"):
                    try:
                        from enterprise.state import AssessmentStateStore as _RealStateStore
                        if type(store).get_evidence is _RealStateStore.get_evidence:
                            _use_indexed_sql = True
                    except Exception:
                        _use_indexed_sql = False
                if _use_indexed_sql:
                    ev_rows = list(store.get_evidence_for_refs(finding_id=fid, ref_ids=ref_ids, run_id=eff_rid) or [])
                elif hasattr(store, "get_evidence"):
                    ev_rows = list(store.get_evidence(run_id=eff_rid) or [])
                elif hasattr(store, "get_evidence_records"):
                    ev_rows = list(store.get_evidence_records(project_id=eff_pid, run_id=eff_rid) or [])
            for er in ev_rows:
                if not isinstance(er, dict):
                    continue
                er_id = str(er.get("evidence_id") or "").strip()
                er_fid = str(er.get("finding_id") or "").strip()
                er_fp = str(er.get("file_path") or "").strip()
                er_sha = str(er.get("sha256") or "").strip().lower()
                if not er_fp or not er_sha:
                    continue
                if er_fid != fid and er_id not in ref_ids and er_fp not in ref_ids:
                    continue
                cand = Path(er_fp)
                if not cand.is_absolute() and hasattr(store, "project_dir"):
                    cand = Path(store.project_dir) / er_fp
                if str(cand) in checked_paths:
                    continue
                checked_paths.add(str(cand))
                if not ev_sha_expected:
                    ev_sha_expected = er_sha
                disk_sha = _sha256_file_if_exists(str(cand))
                if not disk_sha:
                    if "evidence_file_missing_since_verification" not in reasons:
                        reasons.append("evidence_file_missing_since_verification")
                elif disk_sha != er_sha:
                    if "evidence_file_tampered_since_verification" not in reasons:
                        reasons.append("evidence_file_tampered_since_verification")
                else:
                    observed_disk_hashes.add(disk_sha)
        except Exception:
            pass

    # Verify seal_v2 content-hash binding directly against referenced file paths even if finding["evidence_sha256"] was omitted.
    # For non-historical (live/new) promotions, strictly require sv=2 seal_meta (blocks sv=1 downgrade attacks).
    _vmeta = _parse_seal_meta(str(vrec.get("notes") or ""))
    _sv_num = int(_vmeta.get("sv") or 1) if str(_vmeta.get("sv") or "").isdigit() else 1
    _sealed_evh = [h.strip().lower() for h in str(_vmeta.get("evh") or "").split(",") if h.strip()]

    def _is_local_evidence_filepath(ref: str) -> bool:
        s = str(ref or "").strip()
        if not s or "\n" in s or "\r" in s or " " in s or "\t" in s:
            return False
        if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", s):
            return False
        if s.startswith(("/", "./", "../", "evidence/", "phases/", "runs/", "reports/", "artifacts/")):
            # Reject bare URL paths like "/rest/user/login" unless they have a real file extension or exist under project_dir
            if s.startswith("/") and not s.startswith(("/home/", "/tmp/", "/var/", "/opt/", "/etc/", "/usr/")) and not s.endswith((".txt", ".json", ".log", ".md", ".html", ".xml", ".raw", ".png", ".pdf", ".har", ".mitm")):
                return False
            return True
        return s.endswith((".txt", ".json", ".log", ".md", ".html", ".xml", ".raw", ".png", ".pdf", ".har", ".mitm"))

    _file_like_refs = [
        _r for _r in list(dict.fromkeys(list(ind_ev_list) + list(ev_refs)))
        if _is_local_evidence_filepath(_r)
    ]
    if not historical_record:
        if _sv_num < 2 or not _vmeta.get("rec_sha"):
            reasons.append("legacy_sv1_seal_not_allowed_for_live_run")
        elif _file_like_refs and not _sealed_evh:
            reasons.append("missing_seal_v2_evidence_content_hash")
    if _sealed_evh:
        for _ref in _file_like_refs:
            _rcand = Path(_ref)
            if not _rcand.is_absolute() and store is not None and hasattr(store, "project_dir"):
                _rcand = Path(store.project_dir) / _ref
            if str(_rcand) not in checked_paths:
                checked_paths.add(str(_rcand))
                _rsha = _sha256_file_if_exists(str(_rcand))
                if not _rsha:
                    if "evidence_file_missing_since_verification" not in reasons:
                        reasons.append("evidence_file_missing_since_verification")
                else:
                    observed_disk_hashes.add(_rsha)
            else:
                _rsha = _sha256_file_if_exists(str(_rcand))
                if _rsha:
                    observed_disk_hashes.add(_rsha)
        if "evidence_file_missing_since_verification" not in reasons and "evidence_file_tampered_since_verification" not in reasons:
            if observed_disk_hashes and not set(_sealed_evh).issubset(observed_disk_hashes):
                reasons.append("evidence_file_tampered_since_verification")
            elif not observed_disk_hashes:
                reasons.append("evidence_file_missing_since_verification")

    allowed = len(reasons) == 0
    if allowed:
        auth_state = "Confirmed"
        life_state = "CONFIRMED"
        lim = (
            "Independently reproduced by AG-12 with tamper-evident unkeyed SHA-256 content digest "
            "(content integrity verified; unkeyed digest does not prove cryptographic identity authentication)."
        )
    elif verdict == "REJECTED" or res_state == "REJECTED":
        auth_state = "Rejected"
        life_state = "REJECTED"
        lim = str(vrec.get("false_positive_reason") or "Rejected by AG-12 independent verifier.")
    elif verdict == "INCONCLUSIVE" or res_state == "INCONCLUSIVE":
        auth_state = "Inconclusive"
        life_state = "INCONCLUSIVE"
        lim = "AG-12 verification was inconclusive; additional evidence required."
    else:
        auth_state = "Historical_Unsealed_Awaiting_AG12" if historical_record else "Awaiting_Verification"
        life_state = "AWAITING_VERIFICATION"
        lim = f"Promotion to Confirmed blocked by AG-12 gate: {', '.join(reasons[:4])}."

    return {
        "allowed_confirmed": allowed,
        "authoritative_state": auth_state,
        "lifecycle_state": life_state,
        "rejection_reasons": reasons,
        "verification_provenance": {
            "independent_verified": allowed,
            "verified_by": ver_ag,
            "verifier_role": str(vrec.get("verifier_specialist_id") or "AG-12"),
            "verification_id": str(vrec.get("verification_id") or ""),
            "seal_sha256": str(vrec.get("seal_sha256") or ""),
            "integrity_mechanism": "unkeyed_sha256_content_digest",
            "cryptographic_identity_authenticated": False,
            "store_backed_verification": bool(store is not None),
            "stateless_in_memory_only": bool(store is None),
            "verified_at": str(vrec.get("created_at") or vrec.get("timestamp") or ""),
            "evidence_sha256": ev_sha_expected,
            "independent_evidence_refs": ind_ev_list,
            "historical_unsealed": bool(historical_record and not allowed),
            "limitations": lim,
        },
    }


def audit_historical_unsealed_findings(projects_root: Path) -> dict[str, Any]:
    """
    Phase 4.7 GAP-03 Section 2.3: Read-only forensic integrity audit of all historical
    project databases. Preserves original records untouched and reports every unsealed
    historical Confirmed finding cleanly.
    """
    import sqlite3

    root = Path(projects_root)
    summary: dict[str, Any] = {
        "projects_scanned": 0,
        "projects_with_confirmed_rows": 0,
        "affected_projects_count": 0,
        "total_confirmed_rows": 0,
        "sealed_confirmed_rows": 0,
        "unsealed_historical_rows": 0,
        "affected_projects": [],
    }
    if not root.is_dir():
        return summary

    for db in sorted(root.glob("*/state.db")):
        summary["projects_scanned"] += 1
        con = None
        try:
            # Open strictly immutable when no live WAL sidecar exists so SQLite never creates
            # temporary -shm/-wal files or updates historical project directory mtimes.
            if (db.parent / "state.db-wal").exists():
                con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
            else:
                con = sqlite3.connect(f"file:{db}?mode=ro&immutable=1", uri=True)
            con.row_factory = sqlite3.Row
            tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "run_findings" not in tables:
                continue
            rows = [
                dict(r)
                for r in con.execute(
                    "SELECT * FROM run_findings WHERE lower(classification) IN ('confirmed','verified','confirmed_true_positive','real')"
                ).fetchall()
            ]
            if not rows:
                continue
            summary["projects_with_confirmed_rows"] += 1
            ver_by_run_tid: dict[tuple[str, str], list[dict[str, Any]]] = {}
            ver_by_empty_run_tid: dict[str, list[dict[str, Any]]] = {}
            for _vtn in ("verification_records", "independent_verifications"):
                if _vtn in tables:
                    for vr in con.execute(f"SELECT * FROM {_vtn} ORDER BY rowid ASC").fetchall():
                        vd = dict(vr)
                        if str(vd.get("target_type") or "finding") != "finding":
                            continue
                        if "independent_evidence_refs" not in vd and vd.get("independent_evidence_refs_json") is not None:
                            try:
                                vd["independent_evidence_refs"] = json.loads(vd["independent_evidence_refs_json"])
                            except Exception:
                                vd["independent_evidence_refs"] = []
                        tid = str(vd.get("target_id") or "")
                        v_rid = str(vd.get("run_id") or "")
                        if tid:
                            if v_rid:
                                ver_by_run_tid.setdefault((v_rid, tid), []).append(vd)
                            else:
                                ver_by_empty_run_tid.setdefault(tid, []).append(vd)
            con.close()
            con = None

            class _ReadOnlyProjectDirRef:
                def __init__(self, pdir: Path) -> None:
                    self.project_dir = pdir

            _ro_store_ref = _ReadOnlyProjectDirRef(db.parent)
            unsealed_items = []
            sealed_cnt = 0
            for rf in rows:
                fid = str(rf.get("finding_id") or "")
                rf_rid = str(rf.get("run_id") or "")
                vr_cands = list(ver_by_run_tid.get((rf_rid, fid), [])) if rf_rid else []
                if not vr_cands:
                    vr_cands = list(ver_by_empty_run_tid.get(fid, []))
                matched_vr = None
                _conflict_flag = False
                if vr_cands:
                    matched_vr, _auth_chk = select_authoritative_verification_record(
                        vr_cands,
                        finding={**rf, "project_id": db.parent.name, "run_id": rf_rid},
                    )
                    _conflict_flag = bool(_auth_chk.get("conflicting_verdicts"))
                    if not _conflict_flag and len(vr_cands) > 1:
                        _raw_verdicts = {
                            str(v.get("verdict") or "").strip().upper()
                            for v in vr_cands
                            if str(v.get("verdict") or "").strip()
                        }
                        if "ACCEPTED" in _raw_verdicts and "REJECTED" in _raw_verdicts:
                            _conflict_flag = True
                gate = enforce_confirmed_promotion_gate(
                    rf,
                    verification_record=matched_vr,
                    store=_ro_store_ref,
                    project_id=db.parent.name,
                    run_id=rf_rid,
                    historical_record=True,
                )
                if _conflict_flag:
                    gate["allowed_confirmed"] = False
                    gate["authoritative_state"] = "Inconclusive"
                    if "conflicting_ag12_verdicts" not in gate["rejection_reasons"]:
                        gate["rejection_reasons"].append("conflicting_ag12_verdicts")
                if gate["allowed_confirmed"]:
                    sealed_cnt += 1
                else:
                    unsealed_items.append({
                        "run_id": str(rf.get("run_id") or ""),
                        "finding_id": fid,
                        "title": str(rf.get("title") or "")[:120],
                        "endpoint": str(rf.get("endpoint") or "/"),
                        "validation_method": str(rf.get("validation_method") or ""),
                        "authoritative_audit_state": gate["authoritative_state"],
                        "rejection_reasons": gate["rejection_reasons"],
                    })
            summary["total_confirmed_rows"] += len(rows)
            summary["sealed_confirmed_rows"] += sealed_cnt
            summary["unsealed_historical_rows"] += len(unsealed_items)
            if unsealed_items:
                summary["affected_projects_count"] += 1
                summary["affected_projects"].append({
                    "project_id": db.parent.name,
                    "confirmed_rows": len(rows),
                    "sealed_rows": sealed_cnt,
                    "unsealed_rows": len(unsealed_items),
                    "records": unsealed_items,
                })
        except Exception:
            continue
    return summary


def _parse_confidence(val: Any, default_state: str = "HYPOTHESIS") -> float:
    if isinstance(val, (int, float)):
        return max(0.0, min(1.0, float(val)))
    s = str(val or "").strip().lower()
    if s in ("very high", "confirmed", "certain"):
        return 0.95
    if s == "high":
        return 0.85
    if s == "medium":
        return 0.65
    if s == "low":
        return 0.35
    try:
        return max(0.0, min(1.0, float(s)))
    except Exception:
        return 0.85 if default_state == "CONFIRMED" else 0.45


def normalize_finding_15(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize any finding dict into the complete Phase 3 15-field schema while preserving legacy keys."""
    inner = raw.get("raw") if isinstance(raw.get("raw"), dict) else {}
    merged = {**inner, **raw}
    fid = str(merged.get("finding_id") or merged.get("id") or "")
    single_ev = [str(merged.get(k) or "").strip() for k in ("evidence_ref", "evidence_id", "proof", "poc") if str(merged.get(k) or "").strip()]
    ev_refs = list(dict.fromkeys([
        str(x).strip()
        for x in (list(merged.get("evidence_references") or []) + list(merged.get("evidence_ids") or []) + single_ev)
        if str(x).strip()
    ]))
    state_p3 = map_to_phase3_state(str(merged.get("verification_state") or merged.get("classification") or merged.get("status") or "HYPOTHESIS"))
    ep = str(merged.get("endpoint") or merged.get("affected_endpoint") or "/").strip()
    ep = re.sub(r"\s+endpoints?$", "", ep, flags=re.IGNORECASE).strip() or "/"
    title = str(merged.get("title") or fid)
    if ep in ("", "/"):
        _ep_m = re.search(
            r"(?:^|[\s(`'\"])(/(?:api|rest|graphql|v\d+|auth|admin|user|users|basket|orders|products|profile|ftp|file-upload|track-order|redirect|b2b|address|wallet|cards|payment|complaints|feedback|metrics)[A-Za-z0-9_./:?=&{}-]*)",
            title,
            re.IGNORECASE,
        )
        if _ep_m:
            ep = _ep_m.group(1).rstrip(".,);'\"`") or "/"
    desc = str(merged.get("description") or merged.get("summary") or title)
    param = str(merged.get("parameter") or merged.get("param") or "").strip()
    if not param and "?" in ep:
        pm = re.search(r"[?&]([A-Za-z_][A-Za-z0-9_.-]{0,40})=", ep)
        if pm:
            param = pm.group(1)
    affected_asset = str(merged.get("affected_asset") or merged.get("target") or merged.get("target_origin") or merged.get("affected_host") or "")
    cwe_str = str(merged.get("cwe") or "")
    vcls = str(merged.get("vulnerability_classification") or merged.get("category") or merged.get("vuln_class") or "Security Weakness")
    root_cause_grp = str(merged.get("root_cause_group") or "").strip()
    if not root_cause_grp:
        low_b = f"{cwe_str} {vcls} {title}".lower()
        if any(k in low_b for k in ("cwe-862", "cwe-863", "cwe-639", "cwe-284", "cwe-285", "bola", "bfla", "idor", "access control", "authorization")):
            root_cause_grp = "missing_server_side_authorization"
        elif any(k in low_b for k in ("cwe-287", "cwe-306", "cwe-384", "jwt", "auth", "session")):
            root_cause_grp = "authentication_session_weakness"
        elif any(k in low_b for k in ("cwe-89", "cwe-943", "cwe-79", "cwe-94", "sqli", "xss", "injection")):
            root_cause_grp = "insufficient_input_validation_or_encoding"
        elif any(k in low_b for k in ("cwe-942", "cors", "cwe-693", "header", "csp")):
            root_cause_grp = "security_header_or_cors_misconfiguration"
        elif any(k in low_b for k in ("cwe-200", "cwe-209", "cwe-548", "cwe-538", "disclosure", "metrics", "debug", "stack trace")):
            root_cause_grp = "sensitive_information_or_debug_exposure"
        elif any(k in low_b for k in ("cwe-918", "ssrf", "cwe-22", "traversal", "upload")):
            root_cause_grp = "unsafe_resource_or_file_handling"
        else:
            root_cause_grp = re.sub(r"[^a-z0-9]+", "_", vcls.lower()).strip("_") or "general_security_weakness"

    exploitability = str(merged.get("exploitability_assessment") or "").strip()
    if not exploitability:
        if state_p3 == "CONFIRMED":
            exploitability = "confirmed_reproducible_within_scope"
        elif state_p3 in ("VALIDATED", "AWAITING_VERIFICATION"):
            exploitability = "observed_pending_independent_reproduction"
        elif state_p3 == "REJECTED":
            exploitability = "not_exploitable_or_false_positive"
        else:
            exploitability = "unverified_hypothesis"

    out = dict(merged)
    out.update({
        "finding_id": fid,
        "id": fid,
        "title": title,
        "affected_asset": affected_asset,
        "vulnerability_classification": vcls,
        "cwe": cwe_str,
        "affected_endpoint": ep,
        "endpoint": ep,
        "parameter": param,
        "affected_component": str(merged.get("affected_component") or merged.get("component") or "Web/API Application"),
        "description": desc,
        "preconditions": list(merged.get("preconditions") or []),
        "reproduction_procedure": str(merged.get("reproduction_procedure") or merged.get("reproduction_guidance") or f"Send authorized probe to {ep} and compare observed vs expected behavior."),
        "evidence_references": ev_refs,
        "expected_secure_behavior": str(merged.get("expected_secure_behavior") or "Application enforces strict authentication, authorization, input validation, and secure configuration."),
        "observed_behavior": str(merged.get("observed_behavior") or merged.get("evidence_summary") or merged.get("evidence_ref") or desc[:240]),
        "impact_assessment": str(merged.get("impact_assessment") or merged.get("impact") or ""),
        "exploitability_assessment": exploitability,
        "root_cause_group": root_cause_grp,
        "associated_investigation_id": str(merged.get("associated_investigation_id") or merged.get("investigation_id") or merged.get("session_id") or ""),
        "associated_chain_id": str(merged.get("associated_chain_id") or merged.get("chain_id") or ""),
        "confidence": _parse_confidence(merged.get("confidence"), state_p3),
        "verification_state": state_p3,
        "remediation_guidance": str(merged.get("remediation_guidance") or merged.get("remediation") or "Implement defense-in-depth controls and re-verify."),
    })
    return out


def calibrate_finding_triage_and_remediation(finding: dict[str, Any]) -> dict[str, Any]:
    """
    Deterministic Defensive Triage, CWE/CVSS v3.1 Calibration & Remediation Validator.

    Prevents real-world scanner over-inflation and defective client-side remediation advice while
    non-destructively preserving `original_severity`, `original_cvss`, `original_cwe`, and
    `original_remediation`:
      1. Loopback / default-port disclosure (`127.0.0.1:5432`, etc.) on admin panels with login
         hard-disabled and allowlisted `server` parameter -> `info` (CVSS 0.0, CWE-497).
      2. Empty `/.well-known/` or `acme-challenge/` directory autoindex with protected dotfiles ->
         `info` (CVSS 0.0, CWE-548).
      3. Outdated/EOL third-party component disclosures (e.g., RainLoop <= 1.16.0 / CVE-2022-29360)
         separated from generic HTTP banners -> `low` (CVSS 3.7, CWE-1104, follow-up patch check),
         while pure version/header fingerprints (`rcversion`, `Server: LiteSpeed`) without stack
         traces or debug dumps -> `info` (CVSS 0.0, CWE-200) + accurate Roundcube `rcversion` decode.
      4. Standalone missing `HttpOnly` cookie without demonstrated live XSS execution -> `low`
         (CVSS 3.7, CWE-1004 instead of CWE-306), and repairs impossible RFC 6265 JS remediations
         (`cookieService.set(..., HttpOnly)` / `document.cookie`) into backend `Set-Cookie` + XSRF.
      5. Static-only custom request header (`X-Authenticity-Token` / `X-CSRF-Token`) double-submit
         with `SameSite=Strict` and no proven CORS/cookie-tossing bypass -> `info` (CVSS 0.0, CWE-352).
      6. Application login rate-limit gap (`CWE-307`) where upstream firewall/CAPTCHA (`CSF/LFD`,
         Cloudflare, WAF) throttles single-IP floods and no account compromise occurred -> `medium`
         (CVSS 5.3), explicitly scoped to per-account (username-keyed) distributed stuffing protection.
    """
    out = dict(finding)
    title = str(out.get("title") or "")
    desc = str(out.get("description") or out.get("summary") or "")
    tech = str(out.get("technical_analysis") or "")
    ev = str(out.get("evidence") or out.get("observed_behavior") or "")
    counter = str(out.get("counterevidence") or "")
    assump = str(out.get("assumptions") or "")
    ep = str(out.get("endpoint") or out.get("affected_endpoint") or "/")
    remed = str(out.get("remediation_steps") or out.get("remediation") or out.get("remediation_guidance") or "")
    sev = str(out.get("severity") or "medium").lower().strip()
    cwe = str(out.get("cwe") or "").upper().strip()

    full_blob = f"{title} {desc} {tech} {ev} {counter} {assump} {ep}".lower()
    reasons: list[str] = list(out.get("triage_calibration_applied") or [])

    def _cur_cvss() -> float | None:
        for k in ("cvss", "cvss_score", "cvss_v31_score"):
            v = out.get(k)
            if v is not None and str(v).strip() != "":
                try:
                    return float(v)
                except (TypeError, ValueError):
                    pass
        return None

    def _set_sev_cvss(new_sev: str, new_cvss: float, vector: str, reason: str, tier: str, advice: str) -> None:
        cur_s = str(out.get("severity") or "").lower().strip()
        cur_c = _cur_cvss()
        if cur_s and cur_s != new_sev:
            out.setdefault("original_severity", cur_s)
        if cur_c is not None and cur_c != new_cvss:
            out.setdefault("original_cvss", cur_c)
        out["severity"] = new_sev
        for ck in ("cvss", "cvss_score", "cvss_v31_score"):
            if ck in out or ck == "cvss":
                out[ck] = new_cvss
        out["cvss_breakdown"] = vector
        out["cvss_vector"] = vector
        out["triage_tier"] = tier
        out["bounty_submission_recommendation"] = advice
        out["severity_calibration_reason"] = reason

    def _set_cwe(new_cwe: str) -> None:
        if cwe and cwe != new_cwe:
            out.setdefault("original_cwe", cwe)
        out["cwe"] = new_cwe

    def _set_remediation(new_remed: str) -> None:
        if remed and remed != new_remed:
            out.setdefault("original_remediation", remed)
        for rk in ("remediation_steps", "remediation", "remediation_guidance"):
            if rk in out or rk == "remediation_guidance":
                out[rk] = new_remed

    # Repair Roundcube integer rcversion misdecoding (e.g. rcversion:10622 == 1.6.22, NOT "version 3")
    rc_m = re.search(r"rcversion[\"'=:\s]+(\d{5})\b", full_blob)
    if rc_m:
        rc_num = int(rc_m.group(1))
        rc_ver = f"{rc_num // 10000}.{(rc_num % 10000) // 100}.{rc_num % 100}"
        for fk in ("description", "impact", "counterevidence", "technical_analysis", "poc_description"):
            if isinstance(out.get(fk), str) and "version 3" in out[fk].lower() and "roundcube" in out[fk].lower():
                out[fk] = re.sub(r"Roundcube(?:\s+Webmail)?\s+version\s+3\b", f"Roundcube Webmail {rc_ver}", out[fk], flags=re.I)

    # Universal Remediation Gate: repair impossible RFC 6265 client-side JS HttpOnly cookie advice
    remed_low = remed.lower()
    if "httponly" in remed_low and any(js_k in remed_low for js_k in ("cookieservice.set", "ngx-cookie-service", "setcookieexpiration", "pass httponly")):
        valid_httponly_fix = (
            "Do NOT attempt to set HttpOnly via Angular's cookieService.set() or document.cookie — "
            "per RFC 6265, browser JavaScript cannot write HttpOnly cookies, and setting HttpOnly "
            "server-side prevents JavaScript tokenGetter functions from reading the cookie into custom headers. "
            "Instead: (1) issue the session cookie exclusively from the backend `/api/login` HTTP response "
            "using `__Host-session` with attributes `HttpOnly; Secure; SameSite=Strict; Path=/api`; "
            "(2) authenticate `/api/*` endpoints server-side from that HttpOnly cookie rather than reading "
            "`document.cookie` in JS; (3) issue a separate, non-sensitive cryptographic CSRF cookie "
            "(`XSRF-TOKEN` with `Secure; SameSite=Strict; Path=/` paired with an `X-XSRF-TOKEN` header "
            "bound to the server session); and (4) remove `localStorage.setItem('user', ...)` auth state."
        )
        _set_remediation(valid_httponly_fix)
        reasons.append("repaired_invalid_client_js_httponly_remediation")

    # Rule A: Loopback / default-port admin panel disclosure with login hard-disabled & server allowlisted
    has_loopback_db = any(lb in full_blob for lb in ("127.0.0.1:5432", "127.0.0.1%3a5432", "127.0.0.1:3306", "localhost:5432", "localhost:3306"))
    login_hard_disabled = any(ld in full_blob for ld in ("login disallowed", "login is hard-disabled", "login disabled", "authentication is turned off"))
    no_db_or_ssrf = any(nb in full_blob for nb in ("allowlist", "no credential access", "no actual database", "no further database access", "invalid server parameter"))
    if has_loopback_db and login_hard_disabled and no_db_or_ssrf:
        _set_cwe("CWE-497")
        _set_sev_cvss(
            "info",
            0.0,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
            "Disclosing loopback 127.0.0.1 and standard DB port 5432 while login is hard-disabled server-side and the server parameter is strictly allowlisted exposes zero routable internal topology or database content.",
            "Informational / Hardening",
            "DO_NOT_SUBMIT_STANDALONE_BOUNTY (Informational infrastructure hardening item)",
        )
        reasons.append("loopback_admin_login_disabled_calibrated_to_info")

    # Rule B: Empty /.well-known/ or acme-challenge/ directory autoindex
    elif (
        (".well-known" in full_blob or "acme-challenge" in full_blob)
        and ("autoindex" in full_blob or "directory listing" in full_blob or cwe == "CWE-548")
        and any(emp in full_blob for emp in ("appears empty", "only parent directory", "(empty)", "no sensitive files were directly exposed"))
    ):
        _set_cwe("CWE-548")
        _set_sev_cvss(
            "info",
            0.0,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
            "Empty /.well-known/acme-challenge/ directory index with 403-protected hidden dotfiles (.env/.git/.htaccess) leaks zero sensitive files; ACME HTTP-01 challenge paths are ephemeral public tokens by RFC 8555.",
            "Informational / Hardening",
            "DO_NOT_SUBMIT_STANDALONE_BOUNTY (Disable LiteSpeed autoindex as defense-in-depth)",
        )
        reasons.append("empty_well_known_autoindex_calibrated_to_info")

    # Rule C: Standalone missing HttpOnly cookie without demonstrated live XSS execution
    # Exclude primary Session Fixation (CWE-384) findings that merely mention HttpOnly as defense-in-depth counterevidence/remediation.
    elif (
        cwe != "CWE-384"
        and not any(
            sfk in f"{title}\n{desc}".lower()
            for sfk in ("session fixation", "session_regenerate_id", "not regenerated", "identical before and after", "session id reused")
        )
        and "httponly" in full_blob
        and any(hk in full_blob for hk in ("lacks httponly", "without httponly", "missing httponly", "no httponly"))
        and (any(xk in full_blob for xk in ("assumes an xss", "achieves xss", "who achieves xss", "if an attacker achieves xss")) or "alert(" not in ev.lower())
    ):
        _set_cwe("CWE-1004")
        if sev in ("critical", "high", "medium"):
            _set_sev_cvss(
                "low",
                3.7,
                "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
                "Missing HttpOnly on session cookie (plus localStorage user metadata) is a valid CWE-1004 defense-in-depth weakness, but requires a separate unverified same-origin XSS primitive to achieve token theft.",
                "Defense-in-Depth Hardening (Requires Chained XSS)",
                "HOLD_FOR_XSS_CHAIN_OR_REPORT_AS_LOW_HARDENING",
            )
            reasons.append("standalone_missing_httponly_calibrated_to_low_cwe1004")

    # Rule D: Static-only custom X-* header double-submit CSRF with SameSite=Strict
    elif (
        ("double-submit" in full_blob or "double submit" in full_blob)
        and any(xh in full_blob for xh in ("x-authenticity-token", "x-csrf-token", "x-xsrf-token"))
        and ("samesite=strict" in full_blob or 'samesite="strict"' in full_blob or '"strict"' in full_blob)
        and any(sk in full_blob for sk in ("static-only", "live host unreachable", "could not be dynamically confirmed", "could not be confirmed"))
    ):
        _set_cwe("CWE-352")
        _set_sev_cvss(
            "info",
            0.0,
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:N",
            "Custom request header (X-Authenticity-Token) triggers browser Same-Origin Policy / CORS preflight protection and is paired with SameSite=Strict; cross-origin CSRF is blocked unless permissive CORS or subdomain cookie-tossing + unsigned-token acceptance is proven.",
            "Informational / Compensated by SOP + CORS Preflight + SameSite=Strict",
            "DO_NOT_SUBMIT_WITHOUT_LIVE_CORS_OR_COOKIE_TOSS_POC",
        )
        reasons.append("static_custom_header_samesite_strict_calibrated_to_info")

    # Rule E: Login missing rate-limit compensated at single-IP layer by upstream firewall/CAPTCHA
    elif (
        (cwe == "CWE-307" or any(rk in title.lower() for rk in ("rate limit", "brute-force", "brute force", "lockout")))
        and ("login" in full_blob or "webmail" in full_blob)
        and any(fw in full_blob for fw in ("csf", "lfd", "recaptcha observed", "firewall may block", "captcha page", "waf"))
        and ("valid credential compromise" in full_blob or "all returned http 401" in full_blob or "no valid credentials" in full_blob)
        and sev in ("critical", "high")
    ):
        _set_cwe("CWE-307")
        _set_sev_cvss(
            "medium",
            5.3,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            "Upstream firewall/CAPTCHA (CSF/LFD) throttles sustained single-IP floods, mitigating naive single-host brute force; however, missing per-account (username-keyed) application rate limiting remains vulnerable to distributed multi-IP credential stuffing.",
            "Confirmed Control Gap (Per-Account Distributed Credential Stuffing)",
            "READY_FOR_HUMAN_REVIEW (Scope report explicitly to per-username distributed credential stuffing)",
        )
        if "username" not in remed_low or "csf" not in remed_low:
            _set_remediation(
                "Enforce application-level, username-scoped failed-login throttling and temporary account lockout "
                "(e.g., Roundcube `$config['login_rate_limit'] = 3;` or `fail2ban` / Redis sliding-window keyed on "
                "normalized target email address across all source IPs) alongside existing CSF/LFD per-IP controls "
                "to defend against distributed multi-IP credential stuffing."
            )
        reasons.append("login_rate_limit_with_upstream_fw_calibrated_to_medium_per_account")

    # Rule F: Outdated EOL component (RainLoop <= 1.16.0) vs pure version/banner fingerprint disclosure
    elif "rainloop" in full_blob and re.search(r"(?:v/|version\s+|v)1\.(?:1[0-5]|0?\d)\.\d+", full_blob):
        _set_cwe("CWE-1104")
        _set_sev_cvss(
            "low",
            3.7,
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
            "Generic HTTP server banners (LiteSpeed/Apache) are informational, but static asset references to unmaintained RainLoop v1.13.0 warrant CWE-1104 patch/decommission verification due to upstream stored-XSS CVE-2022-29360 (<= 1.16.0; live exploitability unverified due to unreachable host).",
            "Needs Follow-Up Patch Verification (EOL Component — Upstream CVE-2022-29360)",
            "VERIFY_PATCH_OR_LIVE_REACHABILITY_BEFORE_SUBMISSION",
        )
        reasons.append("eol_rainloop_separated_from_banners_as_cwe1104_low")

    elif (
        any(vk in title.lower() for vk in ("version disclosure", "technology stack disclosure", "banner disclosure", "server header"))
        and not any(real_k in full_blob for real_k in ("stack trace", "sql syntax", "phpinfo()", "env_key", "private_key", "cve-20"))
        and ("no stack traces" in full_blob or "rcversion" in full_blob or "limited to client-side js only" in full_blob)
    ):
        _set_cwe("CWE-200")
        _set_sev_cvss(
            "info",
            0.0,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
            "Client-visible application/server version identifiers without an unpatched exploitable CVE or debug/config leak represent passive reconnaissance fingerprints rather than standalone exploitable vulnerabilities.",
            "Informational / Reconnaissance Fingerprint",
            "DO_NOT_SUBMIT_STANDALONE_BOUNTY",
        )
        reasons.append("pure_version_fingerprint_calibrated_to_info")

    if reasons:
        out["triage_calibration_applied"] = list(dict.fromkeys(reasons))
    return out


class FindingAccuracyEngine:
    """Evaluates finding quality, detects duplicates, prevents common false positives, and tracks accuracy metrics."""

    def evaluate_finding(self, raw_finding: dict[str, Any]) -> dict[str, Any]:
        f = normalize_finding_15(raw_finding)
        f = calibrate_finding_triage_and_remediation(f)
        for _cal_r in (f.get("triage_calibration_applied") or []):
            f.setdefault("false_positive_reasons", [])
            if _cal_r not in f["false_positive_reasons"]:
                f["false_positive_reasons"].append(_cal_r)
        blob = f"{f.get('title', '')} {f.get('description', '')} {f.get('vulnerability_classification', '')}".lower()
        ep = str(f.get("affected_endpoint") or "/")
        sev = str(f.get("severity") or "medium").lower()
        fp_reasons: list[str] = []

        # Rule 1 (Phase 1.7 Auth-Context Model): Public endpoints returning HTTP 200 must NOT be classified
        # as BOLA/BFLA/auth-bypass merely because they return 200 or accept an arbitrary Bearer header.
        try:
            from enterprise.decision_engine import evaluate_auth_context_model
            acm = evaluate_auth_context_model(raw_finding, ep_path=ep)
            f["auth_classification"] = acm.get("classification", "AUTH_CONTEXT_UNKNOWN")
            f["auth_context_model"] = acm
            if acm.get("should_reject_fp"):
                fp_reasons.append(f"public_endpoint_auth_fp:{ep}:{acm.get('classification')}")
                f["verification_state"] = "REJECTED"
                f["classification"] = "False Positive"
                f["confidence"] = 0.10
            elif acm.get("should_mark_inconclusive") and f["verification_state"] == "CONFIRMED":
                fp_reasons.append(f"auth_context_inconclusive:{ep}:{acm.get('classification')}")
                f["verification_state"] = "INCONCLUSIVE"
                f["classification"] = "Inconclusive"
                f["confidence"] = min(float(f.get("confidence") or 0.45), 0.45)
        except Exception:
            if any(k in blob for k in ("bola", "idor", "bfla", "broken object level", "auth bypass")) and is_likely_public_endpoint(ep):
                if not any(k in blob for k in ("private", "other user", "cross-account", "admin-only", "pii", "password")):
                    fp_reasons.append(f"public_endpoint_misclassified_as_bola:{ep}")
                    f["verification_state"] = "REJECTED"
                    f["classification"] = "False Positive"
                    f["confidence"] = 0.10

        # Rule 2: Missing security headers alone must NOT be inflated to High/Critical exploitable vulnerabilities
        if any(k in blob for k in HEADER_ONLY_KEYWORDS) and not any(k in blob for k in ("xss executed", "clickjacking proven", "mitm", "credential theft", "cors")):
            if sev in ("critical", "high"):
                fp_reasons.append(f"header_severity_inflated:{sev}->low")
                f["severity"] = "low"
                f["impact_assessment"] = (
                    f.get("impact_assessment")
                    or "Defense-in-depth hardening gap: missing HTTP security header alone is not a standalone exploitable vulnerability."
                )

        # Rule 3: Never allow CONFIRMED without concrete evidence references or observed reproduction evidence
        has_concrete_ev = bool(f.get("evidence_references")) or bool(raw_finding.get("reproduced")) or len(str(raw_finding.get("evidence") or raw_finding.get("proof") or "")) >= 20
        if f["verification_state"] == "CONFIRMED" and not has_concrete_ev:
            fp_reasons.append("insufficient_evidence_for_confirmed")
            f["verification_state"] = "INCONCLUSIVE"
            f["classification"] = "Inconclusive"
            f["confidence"] = min(f["confidence"], 0.45)

        f["false_positive_reasons"] = list(dict.fromkeys(list(f.get("false_positive_reasons") or []) + fp_reasons))
        f["evidence_complete"] = bool(
            f.get("evidence_references")
            and f.get("affected_endpoint")
            and f.get("expected_secure_behavior")
            and f.get("observed_behavior")
            and f.get("reproduction_procedure")
        )
        return f

    def deduplicate_findings(self, findings: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
        from nexus.attack_chain_engine import normalize_endpoint_identity

        sev_rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        seen: dict[str, dict[str, Any]] = {}
        # Auxiliary indices to catch HTTP-verb omissions (`POST /x` vs `/x`), implicit query params on bare paths,
        # and duplicate reports where one omits CWE while sharing endpoint + parameter + normalized title.
        by_path_cwe: dict[tuple[str, str, str], str] = {}
        by_path_param_title: dict[tuple[str, str, str], str] = {}
        by_basepath_cwe: dict[tuple[str, str], list[tuple[str, str, str]]] = {}
        dup_count = 0

        def _title_tokens(t: str) -> set[str]:
            return {w for w in re.findall(r"[a-z0-9]{3,}", t.lower()) if w not in ("dup", "duplicate", "candidate", "finding", "the", "and", "via", "for")}

        for raw in findings:
            f = self.evaluate_finding(raw)
            raw_ep = re.sub(r"\s+endpoints?$", "", str(f.get("affected_endpoint") or "/"), flags=re.IGNORECASE).strip() or "/"
            raw_ep = re.sub(r"^/+((?:get|post|put|patch|delete|head|options|trace)\s+)", r"\1", raw_ep, flags=re.IGNORECASE)
            ep_id = normalize_endpoint_identity(raw_ep)
            if ep_id.startswith("GET "):
                ep_id = ep_id[4:]
            ep_norm = ep_id.lower() or "/"
            has_explicit_verb = bool(re.match(r"^(?:post|put|delete|patch|options|head)\s+", ep_norm))
            ep_no_verb = re.sub(r"^(?:post|put|delete|patch|options|head)\s+", "", ep_norm).strip() or "/"
            ep_base_no_q = ep_no_verb.split("?", 1)[0] or "/"
            param_norm = str(f.get("parameter") or "").strip().lower()
            cwe_raw = str(f.get("cwe") or "").upper().strip()
            cwe_norm = re.sub(r"\s+", "", cwe_raw)
            if cwe_norm and cwe_norm != cwe_raw:
                f["cwe"] = cwe_norm
            title_norm = re.sub(r"[^a-z0-9]+", " ", str(f.get("title") or "").lower()).strip()[:60]
            t_toks = _title_tokens(title_norm)
            if ep_norm == "/" and not param_norm:
                sig = f"{ep_norm}::{param_norm}::{cwe_norm}::{title_norm}"
            else:
                sig = f"{ep_norm}::{param_norm}::{cwe_norm or title_norm}"

            cur_fid = str(f.get("finding_id") or "").strip()
            match_sig: str | None = sig if sig in seen else None
            if match_sig is None and not (ep_base_no_q == "/" and not param_norm):
                # 1. Same path + parameter + matching title when one record omitted CWE (`cwe=""`)
                cand_t = by_path_param_title.get((ep_no_verb, param_norm, title_norm))
                if cand_t and cand_t in seen:
                    ex_ep_l = str(seen[cand_t].get("ep_norm_key") or "")
                    ex_has_verb = bool(re.match(r"^(?:post|put|delete|patch|options|head)\s+", ex_ep_l))
                    same_verb_family = (not has_explicit_verb and not ex_has_verb) or (has_explicit_verb and ex_has_verb and ex_ep_l.split()[0] == ep_norm.split()[0])
                    ex_cwe = str(seen[cand_t].get("cwe") or "").strip().upper()
                    if same_verb_family and (not cwe_norm or not ex_cwe or cwe_norm == ex_cwe):
                        match_sig = cand_t
                # 2. Same base path + CWE where one side left parameter blank (`""` vs extracted param / `?k=v`)
                # Preserves explicit non-GET verb boundaries (`POST /x` vs `/x`) and never collapses distinct non-empty params (`?id=` vs `?role=`).
                if match_sig is None and cwe_norm:
                    for b_sig, b_param, b_title in by_basepath_cwe.get((ep_base_no_q, cwe_norm), []):
                        if b_sig not in seen:
                            continue
                        ex_ep_l = str(seen[b_sig].get("ep_norm_key") or "")
                        ex_no_verb = str(seen[b_sig].get("ep_no_verb_key") or "")
                        ex_has_verb_b = bool(re.match(r"^(?:post|put|delete|patch|options|head)\s+", ex_ep_l))
                        if has_explicit_verb != ex_has_verb_b:
                            continue
                        if has_explicit_verb and ex_ep_l.split()[0] != ep_norm.split()[0]:
                            continue
                        same_exact_path = (ep_no_verb == ex_no_verb)
                        empty_vs_query = ("?" in ep_no_verb) != ("?" in ex_no_verb)
                        if (bool(param_norm) != bool(b_param)) and (same_exact_path or empty_vs_query):
                            bt_toks = _title_tokens(b_title)
                            is_cov_pair = cur_fid.startswith("COV-CAND-") or str(seen[b_sig].get("finding_id") or "").startswith("COV-CAND-")
                            cur_w2 = title_norm.split()[:2]
                            b_w2 = b_title.split()[:2]
                            same_lead_prefix = bool(len(cur_w2) >= 2 and cur_w2 == b_w2)
                            title_match = (
                                title_norm == b_title
                                or title_norm in b_title
                                or b_title in title_norm
                                or (t_toks and bt_toks and (t_toks <= bt_toks or bt_toks <= t_toks))
                                or (same_lead_prefix and len(t_toks & bt_toks) >= 2)
                            )
                            if is_cov_pair or not t_toks or not bt_toks or title_match:
                                match_sig = b_sig
                                break

            raw_sub_d = raw.get("raw") if isinstance(raw.get("raw"), dict) else (raw if isinstance(raw, dict) else {})
            imm_aliases = [
                str(a).strip()
                for a in (
                    raw.get("original_finding_id"),
                    raw.get("legacy_finding_id"),
                    raw_sub_d.get("original_finding_id"),
                    raw_sub_d.get("legacy_finding_id"),
                )
                if str(a or "").strip() and str(a or "").strip() != cur_fid
            ]
            cur_ids_list = list(dict.fromkeys(([cur_fid] if cur_fid else []) + imm_aliases))
            f["ep_norm_key"] = ep_norm
            f["ep_no_verb_key"] = ep_no_verb
            if match_sig is not None:
                dup_count += 1
                existing = seen[match_sig]
                ex_merged = list(existing.get("merged_finding_ids") or ([str(existing.get("finding_id"))] if existing.get("finding_id") else []))
                for _cid_a in cur_ids_list:
                    if _cid_a and _cid_a not in ex_merged:
                        ex_merged.append(_cid_a)
                # Preserve highest severity & non-empty CWE when duplicates merge
                ex_sev = str(existing.get("severity") or "medium").lower()
                cur_sev = str(f.get("severity") or "medium").lower()
                best_sev = cur_sev if sev_rank.get(cur_sev, 2) > sev_rank.get(ex_sev, 2) else ex_sev
                best_cwe = str(existing.get("cwe") or "") or cwe_norm
                # Keep concrete `vuln-*` / non-COV-CAND finding primary over `COV-CAND-*` when `COV-CAND-*` arrived first
                ex_fid_s = str(existing.get("finding_id") or "")
                prefer_incoming = (
                    (ex_fid_s.startswith("COV-CAND-") and not cur_fid.startswith("COV-CAND-"))
                    or (not str(existing.get("cwe") or "").strip() and bool(cwe_norm) and not cur_fid.startswith("COV-CAND-"))
                )
                if prefer_incoming:
                    f["evidence_references"] = list(dict.fromkeys(
                        list(f.get("evidence_references") or []) + list(existing.get("evidence_references") or [])
                    ))
                    f["duplicate_count"] = int(existing.get("duplicate_count") or 0) + 1
                    f["merged_finding_ids"] = list(dict.fromkeys(cur_ids_list + ex_merged))
                    f["severity"] = best_sev
                    if best_cwe and not f.get("cwe"):
                        f["cwe"] = best_cwe
                    seen[match_sig] = f
                else:
                    existing["evidence_references"] = list(dict.fromkeys(
                        list(existing.get("evidence_references") or []) + list(f.get("evidence_references") or [])
                    ))
                    existing["duplicate_count"] = int(existing.get("duplicate_count") or 0) + 1
                    existing["merged_finding_ids"] = ex_merged
                    existing["severity"] = best_sev
                    if best_cwe and not existing.get("cwe"):
                        existing["cwe"] = best_cwe
            else:
                f["duplicate_count"] = 0
                f["merged_finding_ids"] = cur_ids_list
                seen[sig] = f
                if not (ep_base_no_q == "/" and not param_norm):
                    if cwe_norm:
                        by_path_cwe.setdefault((ep_no_verb, param_norm, cwe_norm), sig)
                        by_basepath_cwe.setdefault((ep_base_no_q, cwe_norm), []).append((sig, param_norm, title_norm))
                    by_path_param_title.setdefault((ep_no_verb, param_norm, title_norm), sig)

        res_list = list(seen.values())
        for item in res_list:
            item.pop("ep_norm_key", None)
            item.pop("ep_no_verb_key", None)
        return res_list, dup_count

    def group_by_root_cause(self, findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Group normalized findings by systemic root cause for remediation and deduplicated analysis."""
        sev_ord = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        groups: dict[str, dict[str, Any]] = {}
        for raw in findings:
            f = normalize_finding_15(raw)
            rc = str(f.get("root_cause_group") or "general_security_weakness")
            g = groups.setdefault(rc, {
                "root_cause_group": rc,
                "finding_ids": [],
                "endpoints": [],
                "parameters": [],
                "cwes": [],
                "max_severity": "info",
                "count": 0,
            })
            g["count"] += 1
            if f["finding_id"] and f["finding_id"] not in g["finding_ids"]:
                g["finding_ids"].append(f["finding_id"])
            if f["affected_endpoint"] and f["affected_endpoint"] not in g["endpoints"]:
                g["endpoints"].append(f["affected_endpoint"])
            if f["parameter"] and f["parameter"] not in g["parameters"]:
                g["parameters"].append(f["parameter"])
            if f["cwe"] and f["cwe"] not in g["cwes"]:
                g["cwes"].append(f["cwe"])
            s = str(f.get("severity") or "info").lower()
            if sev_ord.get(s, 0) > sev_ord.get(g["max_severity"], 0):
                g["max_severity"] = s
        return sorted(groups.values(), key=lambda x: (-sev_ord.get(x["max_severity"], 0), -x["count"], x["root_cause_group"]))


class IndependentVerificationGuard:
    """
    Strengthens AG-12 independent verification:
      - Ensures verifier != original specialist
      - Requires independent evidence (cannot just copy discoverer's claim)
      - Automatically downgrades CONFIRMED if reproduction fails
      - Seals verified findings with SHA-256 to prevent silent post-verification modification
    """

    def __init__(self, store: AssessmentStateStore, *, run_id: str = ""):
        self.store = store
        self.proj = store.load_project() or {}
        self.project_id = str(self.proj.get("project_id") or "PRJ-UNKNOWN")
        self.run_id = run_id or (store.get_active_run_id() if hasattr(store, "get_active_run_id") else "")
        self.accuracy = FindingAccuracyEngine()

    def verify_finding(
        self,
        *,
        finding_id: str,
        original_agent: str,
        verifier_agent: str = "Verification-Team-Lead",
        reproduced: bool,
        preconditions_met: bool,
        expected_secure_behavior: str,
        observed_behavior: str,
        independent_evidence_refs: list[str],
        original_evidence_refs: list[str] | None = None,
        previous_state: str = "UNDER_INVESTIGATION",
        false_positive_reason: str = "",
        notes: str = "",
        endpoint: str = "/",
        cwe: str = "",
        severity: str = "medium",
        finding_version: str = "",
        expected_endpoint: str = "",
        tested: bool = True,
        evidence_strength: str = "",
        test_procedure: str = "",
        execution_metadata: dict[str, Any] | None = None,
        request_response_evidence: dict[str, Any] | None = None,
        reproduction_instructions: str = "",
        security_impact: str = "",
        evidence_provenance: dict[str, Any] | None = None,
        confidence: float | None = None,
        limitations: list[str] | None = None,
    ) -> dict[str, Any]:
        orig_norm = str(original_agent or "").strip().lower()
        raw_verifier_str = str(verifier_agent or "").strip()
        eff_verifier_agent = raw_verifier_str if raw_verifier_str else "MISSING_VERIFIER_IDENTITY"
        ver_norm = eff_verifier_agent.lower()
        orig_ev = {str(x).strip() for x in (original_evidence_refs or []) if str(x).strip()}
        ind_ev = [str(x).strip() for x in (independent_evidence_refs or []) if str(x).strip()]
        distinct_ind_ev = [e for e in ind_ev if e not in orig_ev] if orig_ev else ind_ev
        strength_norm = str(evidence_strength or "").strip().lower()

        independence_ok = True
        guard_notes: list[str] = []

        if not raw_verifier_str:
            independence_ok = False
            guard_notes.append("missing_verifier_identity")

        _same_id, _ver_auth, _id_reasons = _agents_conflict_or_unauthorized_verifier(
            original_agent,
            eff_verifier_agent,
        )
        if _same_id:
            independence_ok = False
            guard_notes.append("self_verification_blocked:verifier_matches_original_agent")
        if not _ver_auth:
            independence_ok = False
        for _ir in _id_reasons:
            if _ir not in guard_notes:
                guard_notes.append(_ir)
        if tested and strength_norm != "not_tested" and not distinct_ind_ev:
            independence_ok = False
            guard_notes.append("missing_independent_evidence:cannot_copy_original_conclusion")

        # Fail-closed check: if expected_endpoint (or persisted finding endpoint) conflicts with claimed verified endpoint
        eff_expected_ep = str(expected_endpoint or "").strip()
        if not eff_expected_ep and self.run_id and hasattr(self.store, "get_run_findings"):
            try:
                for _rf in (self.store.get_run_findings(self.run_id) or []):
                    _raw_rf = _rf.get("raw") if isinstance(_rf.get("raw"), dict) else {}
                    _rf_fid = str(_rf.get("finding_id") or _raw_rf.get("finding_id") or _raw_rf.get("id") or _rf.get("id") or "")
                    if _rf_fid == str(finding_id):
                        eff_expected_ep = str(
                            _rf.get("endpoint")
                            or _rf.get("affected_endpoint")
                            or _raw_rf.get("endpoint")
                            or _raw_rf.get("affected_endpoint")
                            or ""
                        ).strip()
                        if not finding_version:
                            finding_version = str(
                                _rf.get("finding_version")
                                or _rf.get("version")
                                or _raw_rf.get("finding_version")
                                or _raw_rf.get("version")
                                or ""
                            ).strip()
                        break
            except Exception:
                pass
        if (
            eff_expected_ep
            and eff_expected_ep != "/"
            and str(endpoint or "").strip()
            and str(endpoint or "").strip() != "/"
            and not _endpoints_compatible(endpoint, eff_expected_ep)
        ):
            independence_ok = False
            guard_notes.append(f"unrelated_endpoint_blocked:{endpoint}!={eff_expected_ep}")

        # Phase 4.7 6-verdict decision matrix (100% backward compatible when evidence_strength == "" and tested == True)
        if (not tested) or strength_norm == "not_tested":
            verdict = "NOT_TESTED"
            resulting_state = "NOT_TESTED"
        elif strength_norm == "strong_evidence":
            if independence_ok and reproduced:
                verdict = "STRONG_EVIDENCE"
                resulting_state = "STRONG_EVIDENCE"
            elif not reproduced:
                verdict = "REJECTED"
                resulting_state = "REJECTED"
            else:
                verdict = "INCONCLUSIVE"
                resulting_state = "INCONCLUSIVE"
        elif strength_norm == "potential":
            if independence_ok:
                verdict = "POTENTIAL"
                resulting_state = "POTENTIAL"
            else:
                verdict = "INCONCLUSIVE"
                resulting_state = "INCONCLUSIVE"
        elif strength_norm == "inconclusive":
            verdict = "INCONCLUSIVE"
            resulting_state = "INCONCLUSIVE"
        elif reproduced and preconditions_met and independence_ok and strength_norm in ("", "confirmed"):
            verdict = "ACCEPTED"
            resulting_state = "CONFIRMED"
        elif not reproduced or strength_norm == "rejected":
            verdict = "REJECTED"
            resulting_state = "REJECTED"
            if not false_positive_reason:
                false_positive_reason = "not_reproducible_by_independent_verifier"
        else:
            verdict = "INCONCLUSIVE"
            resulting_state = "INCONCLUSIVE"

        # Never silently preserve CONFIRMED if verifier could not independently reproduce
        if map_to_phase3_state(previous_state) == "CONFIRMED" and verdict != "ACCEPTED":
            guard_notes.append(f"downgraded_from_CONFIRMED_to_{resulting_state}")

        all_ev_refs = list(dict.fromkeys(list(orig_ev) + ind_ev))
        pid_seal = ""
        try:
            if hasattr(self.store, "load_project"):
                pid_seal = str((self.store.load_project() or {}).get("project_id") or "").strip()
        except Exception:
            pid_seal = ""
        rid_seal = str(self.run_id or "").strip()
        ev_content_hashes: set[str] = set()
        for _eref in all_ev_refs:
            if "/" in _eref or _eref.endswith((".txt", ".json", ".log", ".md", ".html", ".xml", ".raw")):
                _ecand = Path(_eref)
                if not _ecand.is_absolute() and hasattr(self.store, "project_dir"):
                    _ecand = Path(self.store.project_dir) / _eref
                _esha = _sha256_file_if_exists(str(_ecand))
                if _esha:
                    ev_content_hashes.add(_esha.lower())
        try:
            if hasattr(self.store, "get_evidence"):
                _ref_set = set(all_ev_refs)
                for _er in (self.store.get_evidence(run_id=rid_seal) or []):
                    if not isinstance(_er, dict):
                        continue
                    if (
                        (bool(finding_id) and str(_er.get("finding_id") or "").strip() == finding_id)
                        or str(_er.get("evidence_id") or "").strip() in _ref_set
                        or str(_er.get("file_path") or "").strip() in _ref_set
                    ):
                        _fp = str(_er.get("file_path") or "").strip()
                        if _fp:
                            _fcand = Path(_fp)
                            if not _fcand.is_absolute() and hasattr(self.store, "project_dir"):
                                _fcand = Path(self.store.project_dir) / _fp
                            _fsha = _sha256_file_if_exists(str(_fcand)) or str(_er.get("sha256") or "").strip().lower()
                        else:
                            _fsha = str(_er.get("sha256") or "").strip().lower()
                        if _fsha:
                            ev_content_hashes.add(_fsha.lower())
        except Exception:
            pass

        sorted_evh = sorted(ev_content_hashes)
        finding_obj = {
            "seal_version": 2,
            "finding_id": finding_id,
            "project_id": pid_seal,
            "run_id": rid_seal,
            "endpoint": endpoint,
            "cwe": cwe,
            "severity": severity,
            "verification_state": resulting_state,
            "evidence_references": all_ev_refs,
            "evidence_content_hashes": sorted_evh,
            "verified_by": eff_verifier_agent,
        }
        seal = compute_finding_seal(finding_obj)
        rec_payload_for_hash = {
            "target_type": "finding",
            "target_id": finding_id,
            "original_agent": original_agent,
            "verifier_agent": eff_verifier_agent,
            "verdict": verdict,
            "resulting_state": resulting_state,
            "reproduced": bool(reproduced),
            "preconditions_met": bool(preconditions_met),
            "independent_evidence_refs": distinct_ind_ev or ind_ev,
        }
        rec_sha = compute_verification_record_integrity_hash(
            rec_payload_for_hash,
            endpoint=endpoint,
            finding_version=finding_version,
        )
        ep_clean = _norm_endpoint_path(endpoint)
        ep_meta_safe = ep_clean.replace(";", "%3B")
        sep_enc = urllib.parse.quote(str(endpoint or ""), safe="/:{}-_.")
        oev_enc = urllib.parse.quote(json.dumps(sorted(orig_ev)), safe="") if orig_ev else ""
        meta_tag = (
            f"[seal_meta:sv=2;pid={pid_seal};rid={rid_seal};"
            f"ep={ep_meta_safe};sep={sep_enc};oev={oev_enc};cwe={str(cwe or '').strip()};sev={str(severity or 'medium').lower()};"
            f"ver={str(finding_version or '').strip()};evh={','.join(sorted_evh)};rec_sha={rec_sha}]"
        )
        base_notes = " | ".join(x for x in [notes.strip(), "; ".join(guard_notes)] if x)
        max_base_len = max(0, 4000 - len(meta_tag) - 1)
        if len(base_notes) > max_base_len:
            base_notes = base_notes[:max_base_len].rstrip()
        full_notes = f"{base_notes} {meta_tag}".strip() if base_notes else meta_tag

        # Phase 4.7 structured 9-field evidence dossier (never fabricate unobserved reproduction steps)
        default_conf_map = {
            "CONFIRMED": 0.95,
            "STRONG_EVIDENCE": 0.80,
            "POTENTIAL": 0.55,
            "INCONCLUSIVE": 0.40,
            "REJECTED": 0.10,
            "NOT_TESTED": 0.0,
        }
        eff_conf = float(confidence) if confidence is not None else default_conf_map.get(resulting_state, 0.5)
        recorded_proc = str(test_procedure or "").strip()
        recorded_repro = str(reproduction_instructions or "").strip()
        evidence_dossier = {
            "finding_id": finding_id,
            "verdict": resulting_state,
            "test_procedure": recorded_proc,
            "recorded_executed_procedure": recorded_proc,
            "proposed_retest_guidance": (
                "" if recorded_repro else f"Pending human/AG-12 bounded test design for {endpoint} (NOT YET EXECUTED)."
            ),
            "execution_metadata": dict(execution_metadata or {
                "original_agent": original_agent,
                "verifier_agent": eff_verifier_agent,
                "endpoint": endpoint,
                "tested": bool(tested),
                "reproduced": bool(reproduced),
                "preconditions_met": bool(preconditions_met),
            }),
            "request_response_evidence": dict(request_response_evidence or {}),
            "observed_behavior": str(observed_behavior or ""),
            "expected_behavior": str(expected_secure_behavior or ""),
            "reproduction_instructions": recorded_repro,
            "security_impact": str(security_impact or f"Evaluated security impact for {cwe or 'finding'} at {endpoint} (severity={severity})."),
            "evidence_provenance": dict(evidence_provenance or {
                "original_agent": original_agent,
                "verifier_agent": eff_verifier_agent,
                "original_evidence_refs": sorted(orig_ev),
                "independent_evidence_refs": distinct_ind_ev or ind_ev,
                "verification_seal_sha256": seal,
            }),
            "confidence_and_limitations": {
                "confidence": round(max(0.0, min(1.0, eff_conf)), 4),
                "limitations": list(limitations or ([] if resulting_state == "CONFIRMED" else ["Requires additional verification or prerequisite satisfaction."])),
                "guard_notes": list(guard_notes),
            },
        }

        rec = self.store.record_verification_result({
            "project_id": self.project_id,
            "run_id": self.run_id,
            "target_type": "finding",
            "target_id": finding_id,
            "original_agent": original_agent,
            "verifier_agent": eff_verifier_agent,
            "verifier_specialist_id": "AG-12",
            "independent_verified": independence_ok,
            "reproduced": bool(reproduced),
            "preconditions_met": bool(preconditions_met),
            "expected_secure_behavior": expected_secure_behavior,
            "observed_behavior": observed_behavior,
            "verdict": verdict,
            "previous_state": map_to_phase3_state(previous_state),
            "resulting_state": resulting_state,
            "independent_evidence_refs": distinct_ind_ev or ind_ev,
            "false_positive_reason": false_positive_reason,
            "notes": full_notes,
            "seal_sha256": seal,
        })

        # Persist 9-field evidence dossier alongside run state without altering SQLite schema
        try:
            if hasattr(self.store, "load_run_dataset") and hasattr(self.store, "save_run_dataset") and self.run_id:
                dossiers = self.store.load_run_dataset(self.run_id, "phase47_verification_dossiers", {}) or {}
                dossiers[str(finding_id)] = evidence_dossier
                self.store.save_run_dataset(self.run_id, "phase47_verification_dossiers", dossiers)
        except Exception:
            pass

        return {
            "verification_id": rec["verification_id"],
            "finding_id": finding_id,
            "independent_verified": independence_ok,
            "reproduced": bool(reproduced),
            "preconditions_met": bool(preconditions_met),
            "verdict": verdict,
            "phase47_verdict": resulting_state,
            "previous_state": map_to_phase3_state(previous_state),
            "resulting_state": resulting_state,
            "false_positive_reason": false_positive_reason,
            "verification_seal_sha256": seal,
            "seal_version": 2,
            "project_id": pid_seal,
            "run_id": rid_seal,
            "evidence_content_hashes": sorted_evh,
            "notes": full_notes,
            "evidence_dossier": evidence_dossier,
        }

    def _detect_verification_activity(self, is_run_live: bool) -> tuple[bool, set[str], set[str]]:
        """
        Detect recorded active vs queued AG-12 verification activity on a live run.
        Returns `(unscoped_ag12_agent_running, active_ver_fids, queued_ver_fids)`.
        Completed/closed runs ALWAYS return `(False, set(), set())`.
        """
        if not is_run_live:
            return False, set(), set()
        active_fids: set[str] = set()
        queued_fids: set[str] = set()
        unscoped_ag12_running = False
        try:
            if hasattr(self.store, "get_tool_investigation_tasks"):
                trows = (
                    self.store.get_tool_investigation_tasks(project_id=self.project_id, run_id=self.run_id, limit=500)
                    if self.run_id
                    else self.store.get_tool_investigation_tasks(project_id=self.project_id, limit=500)
                )
                for t in (trows or []):
                    st_t = str(t.get("status") or "").strip().lower()
                    is_ver_t = (
                        str(t.get("task_type") or "").strip().lower() == "verification"
                        or str(t.get("assigned_specialist_id") or "").strip().upper().startswith("AG-12")
                        or "verification" in str(t.get("agent") or "").lower()
                    )
                    if not is_ver_t:
                        continue
                    t_fids: list[str] = []
                    pfid = str(t.get("parent_finding_id") or "").strip()
                    if pfid:
                        t_fids.append(pfid)
                    for rfid in (t.get("related_finding_ids") or []):
                        if rfid:
                            t_fids.append(str(rfid).strip())
                    if st_t in ("running", "executing", "in_progress"):
                        if t_fids:
                            active_fids.update(t_fids)
                        else:
                            unscoped_ag12_running = True
                    elif st_t in ("planned", "assigned", "queued", "pending"):
                        queued_fids.update(t_fids)
        except Exception:
            pass
        try:
            from nexus.live_finding_lifecycle import find_active_native_run_dir_for_project
            nrd = find_active_native_run_dir_for_project(Path(self.store.project_dir), run_id=self.run_id)
            if nrd and (nrd / ".state" / "agents.json").is_file():
                aj = json.loads((nrd / ".state" / "agents.json").read_text(encoding="utf-8", errors="ignore"))
                names = aj.get("names") or {}
                statuses = aj.get("statuses") or {}
                meta_ag = aj.get("metadata") or {}
                for sid, nm in names.items():
                    nml = str(nm or "").lower()
                    if ("verification" in nml or "verifier" in nml or "ag-12" in nml) and str(statuses.get(sid) or "").lower() in ("running", "executing"):
                        task_txt = str((meta_ag.get(sid) or {}).get("task") or "")
                        mentioned_fids = re.findall(r"\b(?:vuln-\d+|COV-CAND-\d+|F-[A-Za-z0-9_-]+)\b", task_txt)
                        if mentioned_fids:
                            active_fids.update(mentioned_fids)
                        else:
                            unscoped_ag12_running = True
        except Exception:
            pass
        return unscoped_ag12_running, active_fids, queued_fids

    def _detect_verification_in_progress(self, is_run_live: bool) -> tuple[bool, set[str]]:
        unscoped, active_fids, _ = self._detect_verification_activity(is_run_live)
        return (unscoped or bool(active_fids)), active_fids

    def get_accuracy_snapshot(
        self,
        *,
        findings_offset: int = 0,
        findings_limit: int | None = 200,
    ) -> dict[str, Any]:
        eff_off = max(0, int(findings_offset or 0))
        _cache_key: tuple[Any, ...] | None = None
        if os.environ.get("STRIX_TEST_MODE") != "1":
            try:
                _pdir_ck = Path(getattr(self.store, "project_dir", "") or "")
                if _pdir_ck.is_dir():
                    _db_ck = _pdir_ck / "state.db"
                    _wal_ck = _pdir_ck / "state.db-wal"
                    try:
                        from strix_paths import get_strix_home as _gsh_ck
                        _sroot_ck = _gsh_ck()
                    except Exception:
                        _sroot_ck = Path(__file__).resolve().parent.parent
                    _bind_ck = _sroot_ck / "run" / "ctf_session_bindings.json"
                    _db_st = _db_ck.stat() if _db_ck.is_file() else None
                    _wal_st = _wal_ck.stat() if _wal_ck.is_file() else None
                    _bind_st = _bind_ck.stat() if _bind_ck.is_file() else None
                    _cache_key = (
                        str(_pdir_ck.resolve()),
                        _db_st.st_mtime_ns if _db_st else 0,
                        _db_st.st_size if _db_st else 0,
                        _wal_st.st_mtime_ns if _wal_st else 0,
                        _wal_st.st_size if _wal_st else 0,
                        _bind_st.st_mtime_ns if _bind_st else 0,
                        str(self.project_id or ""),
                        str(self.run_id or ""),
                    )
                    _now_ck = time.monotonic()
                    with _ACCURACY_SNAP_LOCK:
                        _hit = _ACCURACY_SNAP_CACHE.get(_cache_key)
                        if _hit is not None and (_now_ck - _hit[0]) < _ACCURACY_SNAP_TTL_SEC:
                            _cached_body, _cached_deduped = _hit[1], _hit[2]
                            _sliced = (
                                _cached_deduped[eff_off:]
                                if findings_limit is None
                                else _cached_deduped[eff_off : eff_off + max(0, int(findings_limit))]
                            )
                            return {**_cached_body, "findings": _sliced}
            except Exception:
                _cache_key = None

        run_ctx = (
            self.store.get_run_lifecycle_context(self.run_id)
            if hasattr(self.store, "get_run_lifecycle_context")
            else {"is_live": True, "is_closed": False, "terminal_kind": "active", "status": "running"}
        )
        is_run_live = bool(run_ctx.get("is_live", True))
        is_run_closed = not is_run_live
        term_kind = str(run_ctx.get("terminal_kind") or ("completed" if is_run_closed else "active"))

        run_findings: list[dict[str, Any]] = []
        if hasattr(self.store, "iter_run_findings_batches") and self.run_id:
            for fbatch in self.store.iter_run_findings_batches(run_id=self.run_id, batch_size=500):
                run_findings.extend(fbatch)
        elif hasattr(self.store, "get_run_findings"):
            run_findings = self.store.get_run_findings(self.run_id) if self.run_id else []
        if not run_findings:
            p08 = self.store.load_run_dataset(self.run_id, "p08_validated_findings", {}) if self.run_id else {}
            if not p08 and not self.run_id:
                p08 = self.store.load_dataset("p08_validated_findings", {}) or {}
            run_findings = list((p08 or {}).get("all_findings") or [])

        # Load run-scoped historical evidence_records IDs for lossless seal preimage & missing-evidence checks
        known_ev_ids: set[str] | None = None
        hist_ev_by_fid: dict[str, list[str]] = {}
        known_chain_ids: set[str] = set()
        hist_events_by_fid: dict[str, list[dict[str, Any]]] = {}
        hist_tasks_by_fid: dict[str, list[dict[str, Any]]] = {}
        run_ended_at_db = ""
        if hasattr(self.store, "_conn"):
            try:
                with self.store._conn() as _ec:
                    _tabs = {r[0] for r in _ec.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                    if "evidence_records" in _tabs:
                        try:
                            _er_rows = _ec.execute("SELECT evidence_id, run_id, finding_id FROM evidence_records").fetchall()
                            if _er_rows:
                                known_ev_ids = set()
                                for _eid, _erid, _efid in _er_rows:
                                    _eid_s = str(_eid or "").strip()
                                    if _eid_s:
                                        known_ev_ids.add(_eid_s)
                                    if _eid_s and _efid and (not self.run_id or not _erid or str(_erid) == str(self.run_id)):
                                        hist_ev_by_fid.setdefault(str(_efid), []).append(_eid_s)
                        except Exception:
                            known_ev_ids = None
                    if "attack_chains" in _tabs:
                        try:
                            if self.run_id:
                                known_chain_ids = {str(r[0]) for r in _ec.execute("SELECT chain_id FROM attack_chains WHERE run_id=?", (self.run_id,)).fetchall() if r[0]}
                            else:
                                known_chain_ids = {str(r[0]) for r in _ec.execute("SELECT chain_id FROM attack_chains").fetchall() if r[0]}
                        except Exception:
                            known_chain_ids = set()
                    if "finding_events" in _tabs:
                        try:
                            _fe_q = "SELECT finding_id, event_type, source_agent, created_at FROM finding_events" + (" WHERE run_id=?" if self.run_id else "")
                            _fe_args = (self.run_id,) if self.run_id else ()
                            for _fe_fid, _fe_et, _fe_sa, _fe_ts in _ec.execute(_fe_q, _fe_args).fetchall():
                                if _fe_fid:
                                    hist_events_by_fid.setdefault(str(_fe_fid), []).append({
                                        "kind": "finding_event",
                                        "event_type": str(_fe_et or ""),
                                        "actor": str(_fe_sa or ""),
                                        "timestamp": str(_fe_ts or ""),
                                    })
                        except Exception:
                            pass
                    if "tool_investigation_tasks" in _tabs:
                        try:
                            _tt_q = "SELECT parent_finding_id, task_id, task_type, status, agent, assigned_specialist_id, outcome, created_at, completed_at FROM tool_investigation_tasks" + (" WHERE run_id=?" if self.run_id else "")
                            _tt_args = (self.run_id,) if self.run_id else ()
                            for _tt_pf, _tt_id, _tt_tp, _tt_st, _tt_ag, _tt_sp, _tt_out, _tt_cr, _tt_co in _ec.execute(_tt_q, _tt_args).fetchall():
                                if _tt_pf:
                                    hist_tasks_by_fid.setdefault(str(_tt_pf), []).append({
                                        "kind": "investigation_task",
                                        "task_id": str(_tt_id or ""),
                                        "task_type": str(_tt_tp or ""),
                                        "status": str(_tt_st or ""),
                                        "actor": str(_tt_ag or ""),
                                        "assigned_specialist_id": str(_tt_sp or ""),
                                        "summary": str(_tt_out or "")[:180],
                                        "timestamp": str(_tt_co or _tt_cr or ""),
                                    })
                        except Exception:
                            pass
                    if "assessment_runs" in _tabs and self.run_id:
                        try:
                            _ar_r = _ec.execute("SELECT ended_at FROM assessment_runs WHERE run_id=? LIMIT 1", (self.run_id,)).fetchone()
                            if _ar_r and _ar_r[0]:
                                run_ended_at_db = str(_ar_r[0])
                        except Exception:
                            pass
            except Exception:
                pass

        # Stream verification_records in bounded 500-row batches, collecting all records per target_id for duplicate-safe resolution
        ver_lists_by_target: dict[str, list[dict[str, Any]]] = {}
        chain_ver_recs: list[dict[str, Any]] = []
        ver_recs_total = 0
        ver_failures_streamed = 0
        ver_recs_preview: list[dict[str, Any]] = []
        cross_run_rejected_count = 0

        def _ingest_ver_batch(vlist: list[dict[str, Any]], *, only_unscoped: bool = False) -> None:
            nonlocal ver_recs_total, ver_failures_streamed, cross_run_rejected_count
            for raw_v in vlist:
                v = deserialize_verification_record_row(raw_v)
                v_rid = str(v.get("run_id") or "").strip()
                v_meta = _parse_seal_meta(str(v.get("notes") or ""))
                meta_rid = str(v_meta.get("rid") or "").strip()
                if only_unscoped and (v_rid or (self.run_id and meta_rid and meta_rid != self.run_id)):
                    continue
                if self.run_id and v_rid and v_rid != self.run_id:
                    continue
                ver_recs_total += 1
                if len(ver_recs_preview) < 50:
                    ver_recs_preview.append(v)
                tt = str(v.get("target_type") or "finding")
                if tt == "finding":
                    if not v.get("reproduced") or not v.get("independent_verified") or str(v.get("verdict") or "").upper() == "REJECTED":
                        ver_failures_streamed += 1
                    tid = str(v.get("target_id") or "").strip()
                    if not tid:
                        continue
                    ver_lists_by_target.setdefault(tid, []).append(v)
                else:
                    chain_ver_recs.append(v)

        if hasattr(self.store, "iter_verification_records_batches"):
            for vbatch in self.store.iter_verification_records_batches(
                project_id=self.project_id, run_id=self.run_id, batch_size=500
            ):
                _ingest_ver_batch(vbatch)
            if ver_recs_total == 0 and self.run_id:
                for vbatch in self.store.iter_verification_records_batches(project_id=self.project_id, batch_size=500):
                    _ingest_ver_batch(vbatch, only_unscoped=True)
        else:
            ver_recs = self.store.get_verification_records(project_id=self.project_id, run_id=self.run_id, limit=5000)
            if not ver_recs and self.run_id:
                ver_recs = [
                    v for v in self.store.get_verification_records(project_id=self.project_id, limit=5000)
                    if not str(v.get("run_id") or "").strip()
                ]
            _ingest_ver_batch(ver_recs)

        unscoped_ag12_running, active_ver_fids, queued_ver_fids = self._detect_verification_activity(is_run_live)

        deduped, dup_count = self.accuracy.deduplicate_findings(run_findings)

        # Build set of all valid finding identifiers (including non-colliding immutable aliases) in this run to detect orphaned verdicts
        primary_fids: set[str] = set()
        for rf_raw in run_findings:
            rf_id = str(rf_raw.get("finding_id") or rf_raw.get("id") or "").strip()
            if rf_id:
                primary_fids.add(rf_id)
        alias_owner_counts: dict[str, int] = {}
        for df in deduped:
            for m_id in (df.get("merged_finding_ids") or [df.get("finding_id")]):
                if m_id:
                    alias_owner_counts[str(m_id)] = alias_owner_counts.get(str(m_id), 0) + 1
        # Ambiguous aliases claimed by >1 unique finding are stripped so associations are NEVER guessed
        all_run_finding_ids: set[str] = set(primary_fids)
        for df in deduped:
            p_fid = str(df.get("finding_id") or "")
            clean_merged = [
                str(m_id)
                for m_id in (df.get("merged_finding_ids") or ([p_fid] if p_fid else []))
                if m_id and (str(m_id) == p_fid or alias_owner_counts.get(str(m_id), 0) == 1)
            ]
            df["merged_finding_ids"] = clean_merged
            all_run_finding_ids.update(clean_merged)

        other_run_finding_ids: set[str] = set()
        if hasattr(self.store, "_conn") and self.run_id:
            try:
                with self.store._conn() as _oc:
                    _otabs = {r[0] for r in _oc.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                    if "run_findings" in _otabs:
                        other_run_finding_ids = {
                            str(r[0])
                            for r in _oc.execute("SELECT DISTINCT finding_id FROM run_findings WHERE run_id != ?", (self.run_id,)).fetchall()
                            if r and r[0]
                        }
            except Exception:
                other_run_finding_ids = set()

        orphaned_verdicts_count = 0
        orphaned_records_audit: list[dict[str, Any]] = []
        missing_evidence_refs_count = 0
        invalid_records_count = cross_run_rejected_count
        duplicate_ver_records_count = 0

        in_run_verified_eps: set[str] = set()
        for _df in deduped:
            _df_id = str(_df.get("finding_id") or "")
            if _df_id in ver_lists_by_target:
                _df_ep = _norm_endpoint_path(str(_df.get("endpoint") or ""))
                if _df_ep and _df_ep != "/":
                    in_run_verified_eps.add(_df_ep)

        for tid_k, v_group in ver_lists_by_target.items():
            if len(v_group) > 1:
                duplicate_ver_records_count += (len(v_group) - 1)
            is_orphan_tid = tid_k not in all_run_finding_ids
            if is_orphan_tid:
                orphaned_verdicts_count += len(v_group)
            for vg_item in v_group:
                ev_l = vg_item.get("independent_evidence_refs") or []
                verd_k = str(vg_item.get("verdict") or "").upper()
                if (not ev_l and (verd_k in ("ACCEPTED", "STRONG_EVIDENCE", "REJECTED") or (verd_k == "INCONCLUSIVE" and not vg_item.get("independent_verified")))) or (
                    known_ev_ids is not None and any(re.fullmatch(r"EV-(?!P47-)[A-F0-9]{8}", e) and e not in known_ev_ids for e in ev_l)
                ):
                    missing_evidence_refs_count += 1
                if is_orphan_tid:
                    orphaned_records_audit.append(
                        classify_orphaned_verification_record(
                            vg_item,
                            in_run_finding_ids=all_run_finding_ids,
                            other_run_finding_ids=other_run_finding_ids,
                            in_run_verified_endpoints=in_run_verified_eps,
                        )
                    )
                    o_chk = validate_verification_record_integrity(vg_item, finding=None, known_evidence_ids=known_ev_ids)
                    if not o_chk["valid"]:
                        invalid_records_count += 1

        for cv in chain_ver_recs:
            ctid = str(cv.get("target_id") or "").strip()
            if known_chain_ids and ctid not in known_chain_ids:
                orphaned_verdicts_count += 1
            cev_l = cv.get("independent_evidence_refs") or []
            cverd = str(cv.get("verdict") or "").upper()
            if cverd in ("ACCEPTED", "REJECTED") and not cev_l:
                missing_evidence_refs_count += 1
                invalid_records_count += 1
            elif not cv.get("seal_sha256") or str(cv.get("verifier_agent") or "").strip().lower() == str(cv.get("original_agent") or "").strip().lower():
                invalid_records_count += 1

        integrity_rejected_count = 0
        lifecycle_counts = {s: 0 for s in VERIFICATION_LIFECYCLE_STATES}
        verification_states_8_counts = {s: 0 for s in CANONICAL_VERIFICATION_STATES_8}
        review_error_count = 0
        latest_review_at = ""
        from datetime import datetime as _dt_cls, timezone as _tz_mod
        snapshot_generated_at = _dt_cls.now(_tz_mod.utc).isoformat()
        review_states_10 = {
            "not_independently_reviewed": 0,
            "awaiting_review": 0,
            "review_currently_active": 0,
            "independently_verified": 0,
            "independently_rejected": 0,
            "inconclusive": 0,
            "not_verified": 0,
            "interrupted": 0,
            "blocked": 0,
            "unknown_or_missing_review_info": 0,
        }
        unverified_reasons_summary: dict[str, int] = {}
        findings_with_review_records = 0
        inconclusive_verdicts_cnt = 0

        for f in deduped:
            fid = str(f.get("finding_id") or "")
            if self.project_id and not f.get("project_id"):
                f["project_id"] = self.project_id
            if self.run_id and not f.get("run_id"):
                f["run_id"] = self.run_id
            merged_ids = [str(x).strip() for x in (f.get("merged_finding_ids") or ([fid] if fid else [])) if str(x).strip()]
            raw_cls_up = str(f.get("classification") or (f.get("raw", {}).get("classification") if isinstance(f.get("raw"), dict) else "") or "").strip().upper()
            raw_vst_up = str(f.get("verification_state") or "").strip().upper()

            # Gather all candidate verification_records across primary finding_id and any merged duplicate aliases
            cand_vrecs: list[dict[str, Any]] = []
            hist_eids_for_f: list[str] = []
            for m_id in merged_ids:
                cand_vrecs.extend(ver_lists_by_target.get(m_id) or [])
                hist_eids_for_f.extend(hist_ev_by_fid.get(m_id) or [])
            hist_eids_for_f = list(dict.fromkeys(hist_eids_for_f))

            for cv_cand in cand_vrecs:
                c_chk = validate_verification_record_integrity(
                    cv_cand,
                    finding=f,
                    historical_evidence_ids=hist_eids_for_f,
                    known_evidence_ids=known_ev_ids,
                )
                if not c_chk["valid"]:
                    invalid_records_count += 1

            v, chk = select_authoritative_verification_record(
                cand_vrecs,
                finding=f,
                historical_evidence_ids=hist_eids_for_f,
                known_evidence_ids=known_ev_ids,
            )

            f["authoritative_verification_record"] = v
            f["candidate_verification_records"] = cand_vrecs[:5]
            f["seal_valid"] = bool(chk["valid"]) if (v is not None and chk is not None) else None
            f["seal_sha256"] = str(v.get("seal_sha256") or "") if v is not None else ""
            f["seal_integrity_reasons"] = list(chk["reasons"]) if (v is not None and chk is not None) else []
            f["independent_verified"] = False
            v_lifecycle = "not_verified" if is_run_closed else "awaiting_verification"
            r_state_10 = "not_verified" if is_run_closed else "not_independently_reviewed"
            reason_code = ""
            reason_detail = ""
            review_err_msg = ""

            if v is not None and chk is not None:
                verdict_up = str(v.get("verdict") or "").strip().upper()
                res_st_up = str(v.get("resulting_state") or "").strip().upper()
                if chk["valid"]:
                    findings_with_review_records += 1
                    f["verification_state"] = v["resulting_state"]
                    f["verification_seal_sha256"] = v["seal_sha256"]
                    f["verified_by"] = v["verifier_agent"]
                    if v.get("false_positive_reason"):
                        f.setdefault("false_positive_reasons", []).append(v["false_positive_reason"])
                    if chk.get("conflicting_verdicts"):
                        f["independent_verified"] = False
                        f["conflicting_verdicts"] = True
                        inconclusive_verdicts_cnt += 1
                        f["verification_state"] = "INCONCLUSIVE"
                        v_lifecycle = "inconclusive"
                        r_state_10 = "inconclusive"
                        reason_code = "conflicting_verification_verdicts"
                        reason_detail = str(chk.get("conflict_detail") or "Contradictory independent verification verdicts exist; fail-closed to inconclusive.")
                    elif verdict_up in ("ERROR", "REVIEW_ERROR") or res_st_up in ("REVIEW_ERROR", "ERROR"):
                        f["independent_verified"] = False
                        f["verification_state"] = "NOT_VERIFIED" if is_run_closed else "AWAITING_VERIFICATION"
                        v_lifecycle = "not_verified" if is_run_closed else "awaiting_verification"
                        r_state_10 = "unknown_or_missing_review_info"
                        reason_code = "review_execution_error"
                        review_err_msg = str(v.get("observed_behavior") or v.get("notes") or "Independent review reported execution error.")[:400]
                        reason_detail = review_err_msg
                    elif verdict_up == "ACCEPTED" and bool(v.get("independent_verified")) and res_st_up == "CONFIRMED":
                        f["independent_verified"] = True
                        v_lifecycle = "independently_accepted"
                        r_state_10 = "independently_verified"
                        reason_code = "independently_verified"
                        reason_detail = f"Independently reproduced and sealed by {v.get('verifier_agent')} ({v.get('verification_id')})."
                    elif verdict_up == "REJECTED" or res_st_up == "REJECTED":
                        f["independent_verified"] = False
                        f["verification_state"] = "REJECTED"
                        v_lifecycle = "independently_rejected"
                        r_state_10 = "independently_rejected"
                        reason_code = "independently_rejected_false_positive"
                        reason_detail = f"Independently rejected by {v.get('verifier_agent')} ({v.get('verification_id')})."
                    elif verdict_up in ("INCONCLUSIVE", "POTENTIAL", "NOT_TESTED"):
                        f["independent_verified"] = False
                        inconclusive_verdicts_cnt += 1
                        f["verification_state"] = "INCONCLUSIVE"
                        v_lifecycle = "inconclusive"
                        r_state_10 = "inconclusive"
                        reason_code = "independent_review_inconclusive"
                        reason_detail = f"Independent review ({v.get('verification_id')}) returned {verdict_up} verdict."
                    else:
                        f["independent_verified"] = False
                        f["verification_state"] = "NOT_VERIFIED" if is_run_closed else "AWAITING_VERIFICATION"
                        v_lifecycle = "not_verified" if is_run_closed else "awaiting_verification"
                        r_state_10 = "unknown_or_missing_review_info"
                        reason_code = "review_error_unknown_verdict"
                        review_err_msg = f"Unrecognized verification verdict '{verdict_up or 'EMPTY'}' on record {v.get('verification_id')}."
                        reason_detail = review_err_msg
                else:
                    # Fail closed: invalid/tampered/self-verified/empty-evidence/mismatched verification record NEVER establishes a valid verdict!
                    integrity_rejected_count += 1
                    f["independent_verified"] = False
                    f["integrity_rejections"] = chk["reasons"]
                    rsn_joined = ", ".join(chk["reasons"])
                    if any("missing_" in r for r in chk["reasons"]):
                        reason_code = "verification_record_missing_evidence"
                    elif any("cross_run" in r or "seal_run" in r or "project_identifier" in r for r in chk["reasons"]):
                        reason_code = "cross_run_or_project_identifier_mismatch"
                    elif any("self_verification" in r or "same_specialist_team" in r or "unauthorized_verifier" in r for r in chk["reasons"]):
                        reason_code = "proposer_or_unauthorized_verifier_blocked"
                    else:
                        reason_code = "verification_record_failed_integrity"
                    reason_detail = f"Verification record {v.get('verification_id')} rejected by integrity gate: {rsn_joined}."
                    review_err_msg = reason_detail
                    if is_run_closed:
                        if term_kind == "blocked":
                            f["verification_state"] = "BLOCKED"
                            v_lifecycle = "blocked"
                            r_state_10 = "blocked"
                        elif term_kind == "interrupted":
                            f["verification_state"] = "INTERRUPTED"
                            v_lifecycle = "interrupted"
                            r_state_10 = "interrupted"
                        else:
                            f["verification_state"] = "NOT_VERIFIED"
                            v_lifecycle = "not_verified"
                            r_state_10 = "unknown_or_missing_review_info"
                    else:
                        f["verification_state"] = "AWAITING_VERIFICATION"
                        v_lifecycle = "awaiting_verification"
                        r_state_10 = "unknown_or_missing_review_info"
            else:
                # Zero independent verification record exists for this finding -> NEVER allow CONFIRMED!
                orig_ag_str = str((f.get("raw") or {}).get("agent_name") or f.get("agent_execution_record") or "").strip()
                if raw_cls_up in ("BLOCKED",) or raw_vst_up == "BLOCKED" or term_kind == "blocked":
                    f["verification_state"] = "BLOCKED"
                    v_lifecycle = "blocked"
                    r_state_10 = "blocked"
                    reason_code = "verification_blocked_by_policy_or_stop"
                    reason_detail = "Run or finding blocked by emergency stop or containment policy before independent review."
                elif raw_cls_up in ("FALSE POSITIVE", "FALSE_POSITIVE", "REJECTED") or raw_vst_up == "REJECTED":
                    if is_run_closed:
                        f["verification_state"] = "INCONCLUSIVE"
                        v_lifecycle = "inconclusive"
                        r_state_10 = "inconclusive"
                    else:
                        f["verification_state"] = "AWAITING_VERIFICATION"
                        v_lifecycle = "awaiting_verification"
                        r_state_10 = "not_independently_reviewed"
                    reason_code = "unverified_rejection_heuristic_without_review_record"
                    reason_detail = "Marked rejected/FP by proposer heuristic without an independent AG-12 verification record."
                elif raw_cls_up == "INCONCLUSIVE" or raw_vst_up == "INCONCLUSIVE":
                    f["verification_state"] = "INCONCLUSIVE"
                    v_lifecycle = "inconclusive"
                    r_state_10 = "inconclusive"
                    reason_code = (
                        "coverage_candidate_insufficient_evidence"
                        if fid.startswith("COV-CAND-")
                        else "proposer_inconclusive_no_independent_review"
                    )
                    reason_detail = "Recorded as Inconclusive due to partial/insufficient evidence without independent AG-12 reproduction."
                elif is_run_closed:
                    has_interrupted_ver_task = any(
                        str(ht.get("status") or "").strip().lower() in ("interrupted", "timed_out", "timeout", "aborted", "cancelled", "failed")
                        and (
                            str(ht.get("task_type") or "").strip().lower() == "verification"
                            or str(ht.get("assigned_specialist_id") or "").strip().upper().startswith("AG-12")
                            or _canonical_specialist_identity(str(ht.get("actor") or ""))[2]
                        )
                        for m_id_t in merged_ids
                        for ht in (hist_tasks_by_fid.get(m_id_t) or [])
                    )
                    if term_kind == "interrupted" or raw_cls_up == "INTERRUPTED" or raw_vst_up == "INTERRUPTED":
                        f["verification_state"] = "INTERRUPTED"
                        v_lifecycle = "interrupted"
                        r_state_10 = "interrupted"
                        reason_code = "run_interrupted_before_independent_review"
                        reason_detail = "Run terminated/interrupted before any independent AG-12 verification occurred."
                    elif has_interrupted_ver_task:
                        f["verification_state"] = "INTERRUPTED"
                        v_lifecycle = "interrupted"
                        r_state_10 = "interrupted"
                        reason_code = "verification_task_interrupted"
                        reason_detail = "Per-finding AG-12 verification task was interrupted/timed out before producing a verdict."
                    else:
                        f["verification_state"] = "NOT_VERIFIED"
                        v_lifecycle = "not_verified"
                        r_state_10 = "not_verified"
                        if orig_ag_str and orig_ag_str != "unknown":
                            reason_code = "no_independent_review_proposer_only"
                            reason_detail = f"Filed only by proposer '{orig_ag_str}'; zero separate AG-12 verifier sessions or verification records exist."
                        else:
                            reason_code = "no_independent_review_record"
                            reason_detail = "Completed run closed with zero independent AG-12 verification records for this finding."
                else:
                    is_actively_reviewed = any(m_id in active_ver_fids for m_id in merged_ids) or (unscoped_ag12_running and not active_ver_fids)
                    is_queued_for_review = any(m_id in queued_ver_fids for m_id in merged_ids)
                    if is_actively_reviewed:
                        f["verification_state"] = "VERIFICATION_IN_PROGRESS"
                        v_lifecycle = "verification_in_progress"
                        r_state_10 = "review_currently_active"
                        reason_code = "active_independent_review_in_progress"
                        reason_detail = "Independent AG-12 verifier session or verification task is currently executing."
                    elif is_queued_for_review:
                        if str(f.get("verification_state") or "").upper() == "CONFIRMED":
                            f["verification_state"] = "AWAITING_VERIFICATION"
                        v_lifecycle = "awaiting_verification"
                        r_state_10 = "awaiting_review"
                        reason_code = "queued_awaiting_independent_review"
                        reason_detail = "Queued in verification task ledger awaiting AG-12 verifier execution."
                    else:
                        if str(f.get("verification_state") or "").upper() == "CONFIRMED":
                            f["verification_state"] = "AWAITING_VERIFICATION"
                        v_lifecycle = "awaiting_verification"
                        r_state_10 = "not_independently_reviewed"
                        reason_code = "not_yet_independently_reviewed_live"
                        reason_detail = "Live finding has not yet been assigned to or reviewed by an independent AG-12 verifier."

            f["verification_lifecycle_status"] = v_lifecycle
            f["review_state_10"] = r_state_10
            f["unverified_reason_code"] = reason_code
            f["unverified_reason_detail"] = reason_detail
            canon_8 = map_to_canonical_verification_state_8(
                v_lifecycle,
                reason_code=reason_code,
                verdict=str(v.get("verdict") or "") if v is not None else "",
                resulting_state=str(v.get("resulting_state") or "") if v is not None else "",
                seal_valid=f.get("seal_valid"),
                review_error=review_err_msg,
            )
            f["verification_state_8"] = canon_8
            f["verification_state_label"] = CANONICAL_VERIFICATION_STATE_LABELS_8.get(canon_8, canon_8)
            rev_ts = str(v.get("created_at") or "") if v is not None else ""
            if rev_ts and rev_ts > latest_review_at:
                latest_review_at = rev_ts
            f["review_timestamp"] = rev_ts
            f["reviewer_attribution"] = str(v.get("verifier_agent") or "") if (v is not None and (chk["valid"] if chk else False)) else (str(v.get("verifier_agent") or "") if v is not None else "")
            raw_sub_f = f.get("raw") if isinstance(f.get("raw"), dict) else {}
            if v is not None and chk is not None and not chk["valid"]:
                ev_avail = "integrity_error"
            elif v is not None and chk is not None and chk["valid"] and bool(v.get("independent_evidence_refs")):
                ev_avail = "sealed"
            elif bool(f.get("evidence_references")) or bool(raw_sub_f.get("evidence")) or bool(raw_sub_f.get("proof")):
                ev_avail = "proposer_only"
            else:
                ev_avail = "none"
            f["evidence_availability"] = ev_avail
            f["review_error"] = review_err_msg

            # Chronological traceable review history (verification records + investigation tasks + events)
            rev_hist: list[dict[str, Any]] = []
            for _cv_h in cand_vrecs:
                rev_hist.append({
                    "kind": "verification_record",
                    "verification_id": str(_cv_h.get("verification_id") or ""),
                    "target_id": str(_cv_h.get("target_id") or ""),
                    "verdict": str(_cv_h.get("verdict") or ""),
                    "resulting_state": str(_cv_h.get("resulting_state") or ""),
                    "actor": str(_cv_h.get("verifier_agent") or ""),
                    "original_agent": str(_cv_h.get("original_agent") or ""),
                    "timestamp": str(_cv_h.get("created_at") or ""),
                    "seal_sha256": str(_cv_h.get("seal_sha256") or "")[:24],
                    "summary": str(_cv_h.get("observed_behavior") or _cv_h.get("notes") or "")[:200],
                })
            for m_id_h in merged_ids:
                rev_hist.extend(hist_tasks_by_fid.get(m_id_h) or [])
                rev_hist.extend(hist_events_by_fid.get(m_id_h) or [])
            rev_hist.sort(key=lambda x: str(x.get("timestamp") or ""))
            f["review_history"] = rev_hist[-12:]

            verification_states_8_counts[canon_8] = verification_states_8_counts.get(canon_8, 0) + 1
            if canon_8 == "review_error":
                review_error_count += 1
            lifecycle_counts[v_lifecycle] = lifecycle_counts.get(v_lifecycle, 0) + 1
            review_states_10[r_state_10] = review_states_10.get(r_state_10, 0) + 1
            if v_lifecycle not in ("independently_accepted", "independently_rejected"):
                unverified_reasons_summary[reason_code] = unverified_reasons_summary.get(reason_code, 0) + 1

        # Non-destructive duplicate/related-cluster analysis (never merges or inflates production records)
        _cluster_members: dict[str, list[dict[str, Any]]] = {}
        for f in deduped:
            _cwe_f = str(f.get("cwe") or "").upper().strip()
            _t_low_f = str(f.get("title") or "").lower()
            _fam = ""
            if _cwe_f == "CWE-384" or "session fixation" in _t_low_f or "phpsessid" in _t_low_f:
                _fam = "CWE-384:session_fixation"
            elif _cwe_f and _cwe_f != "UNSPECIFIED":
                _fam = _cwe_f
            f["_tmp_cluster_key"] = _fam
            if _fam:
                _cluster_members.setdefault(_fam, []).append(f)

        freshness_meta = {
            "snapshot_generated_at": snapshot_generated_at,
            "run_ended_at": run_ended_at_db,
            "latest_review_at": latest_review_at,
            "is_run_live": is_run_live,
            "run_status": str(run_ctx.get("status", "unknown")),
        }
        for f in deduped:
            _fam_k = str(f.pop("_tmp_cluster_key", "") or "")
            _fid_c = str(f.get("finding_id") or "")
            _merged_c = list(f.get("merged_finding_ids") or ([_fid_c] if _fid_c else []))
            _peers = [p for p in (_cluster_members.get(_fam_k) or []) if str(p.get("finding_id") or "") != _fid_c]
            _peer_ids = [str(p.get("finding_id") or "") for p in _peers if p.get("finding_id")]
            _sevs = {str(f.get("severity") or "").upper()} | {str(p.get("severity") or "").upper() for p in _peers}
            _sev_div = len({s for s in _sevs if s}) > 1 and bool(_peer_ids)
            f["duplicate_indicator"] = {
                "is_merged_duplicate": len(_merged_c) > 1,
                "merged_count": max(0, len(_merged_c) - 1),
                "merged_finding_ids": _merged_c,
                "related_cluster_key": _fam_k,
                "potential_related_ids": _peer_ids[:8],
                "severity_divergence_detected": _sev_div,
                "note": (
                    f"Merged {len(_merged_c) - 1} duplicate(s)"
                    + (f"; {len(_peer_ids)} related unmerged record(s) in {_fam_k}" if _peer_ids else "")
                    if len(_merged_c) > 1
                    else (f"Related unmerged {_fam_k} record(s): {', '.join(_peer_ids[:4])}" if _peer_ids else "")
                ),
            }
            f["data_freshness"] = freshness_meta

        # Reconcile canonical findings against bound Desktop CTF session Evidence_Manifest.json when present
        _appended_ctf_cnt = 0
        if os.environ.get("STRIX_TEST_MODE") != "1" or os.environ.get("STRIX_CTF_DESKTOP_DIR"):
            try:
                from ctf.session_documentation import CTFSessionDocumentationManager
                try:
                    from strix_paths import get_strix_home as _get_strix_home_fa
                    _strix_root_fa = _get_strix_home_fa()
                except Exception:
                    _strix_root_fa = Path(__file__).resolve().parent.parent
                _bpath_fa = _strix_root_fa / "run" / "ctf_session_bindings.json"
                _bound_sn_fa = ""
                if _bpath_fa.is_file() and not _bpath_fa.is_symlink():
                    _bdata_fa = json.loads(_bpath_fa.read_text(encoding="utf-8", errors="ignore"))
                    if isinstance(_bdata_fa, dict) and _bdata_fa and hasattr(self.store, "_conn"):
                        with self.store._conn() as _c_fa:
                            _t_fa = {r[0] for r in _c_fa.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                            if "assessment_runs" in _t_fa:
                                _rows_fa = (
                                    _c_fa.execute(
                                        "SELECT native_run_name, native_run_dir FROM assessment_runs WHERE run_id=? ORDER BY rowid DESC",
                                        (self.run_id,),
                                    ).fetchall()
                                    if self.run_id
                                    else []
                                )
                                if not _rows_fa:
                                    _rows_fa = _c_fa.execute(
                                        "SELECT native_run_name, native_run_dir FROM assessment_runs ORDER BY rowid DESC"
                                    ).fetchall()
                                for _nrn, _nrd in _rows_fa:
                                    _cand_rn = str(_nrn or "").strip() or (Path(str(_nrd)).name if _nrd else "")
                                    if _cand_rn and _cand_rn in _bdata_fa:
                                        _bound_sn_fa = str(_bdata_fa[_cand_rn]).strip()
                                        break
                if _bound_sn_fa:
                    _ctf_m_fa = CTFSessionDocumentationManager().get_session(_bound_sn_fa)
                    _lab_rx_fa = re.compile(r"\b(LAB-\d{3,4})\b", re.IGNORECASE)
                    _ctf_tok_rx_fa = re.compile(r"CTF\{[^}\r\n]{1,160}\}")
                    _idx_fa: dict[str, list[dict[str, Any]]] = {}
                    for _it in deduped:
                        _raw_it = _it.get("raw") if isinstance(_it.get("raw"), dict) else {}
                        _blob_it = f"{_it.get('finding_id','')} {_it.get('title','')} {_it.get('endpoint','')} {_raw_it.get('endpoint','')}"
                        _lm_it = _lab_rx_fa.search(_blob_it)
                        if _lm_it:
                            _idx_fa.setdefault(_lm_it.group(1).upper(), []).append(_it)
                    _reconciled_fa = False
                    for _ch in (_ctf_m_fa.get("challenges") or []):
                        if not isinstance(_ch, dict):
                            continue
                        _cid = str(_ch.get("challenge_id") or "").upper().strip()
                        if not _cid.startswith("LAB-"):
                            continue
                        _vst = str(_ch.get("verification_status") or "").upper().strip()
                        _contrib = str(_ch.get("contributor_id") or "CTF-Solver").strip() or "CTF-Solver"
                        _ver_obj = _ch.get("verification") if isinstance(_ch.get("verification"), dict) else {}
                        _ver_id = str(_ch.get("verifier_id") or _ver_obj.get("verifier_id") or "AG-12-Verifier").strip() or "AG-12-Verifier"
                        _ver_at = str(_ver_obj.get("verified_at_utc") or _ch.get("recorded_at_utc") or "")
                        _ledger_hash = str(_ver_obj.get("ledger_entry_hash") or _ch.get("report_sha256") or "")
                        _reasons = _ctf_tok_rx_fa.sub("[REDACTED_FLAG]", "; ".join(str(x) for x in (_ver_obj.get("reasons") or []) if x))
                        _rep_file = str(_ch.get("report_file") or "")
                        _cat_folder = str(_ch.get("category_folder") or _ch.get("category") or "Web_Security")
                        _tools_str = ", ".join(str(t) for t in (_ch.get("tools_used") or []) if t)
                        _fmask = str(_ver_obj.get("flag_masked") or "")
                        _title_ch = _ctf_tok_rx_fa.sub("[REDACTED_FLAG]", str(_ch.get("title") or _cid))
                        _cwe_hit = re.search(r"\b(CWE-\d+)\b", _title_ch, re.IGNORECASE)
                        _cwe_val = _cwe_hit.group(1).upper() if _cwe_hit else ""
                        _matches = _idx_fa.get(_cid) or []
                        if _matches:
                            if _vst == "SOLVED_VERIFIED":
                                for _mf in _matches:
                                    _mf["independent_verified"] = True
                                    _mf["verification_state"] = "CONFIRMED"
                                    _mf["verification_lifecycle_status"] = "independently_accepted"
                                    _mf["review_state_10"] = "independently_verified"
                                    _mf["verification_state_8"] = "verified"
                                    _mf["verification_state_label"] = CANONICAL_VERIFICATION_STATE_LABELS_8.get("verified", "Verified")
                                    _mf["verified_by"] = _mf.get("verified_by") or _ver_id
                                    _mf["reviewer_attribution"] = _mf.get("reviewer_attribution") or _ver_id
                                    _mf["review_timestamp"] = _mf.get("review_timestamp") or _ver_at
                                    _mf["seal_valid"] = True
                                    _mf["seal_sha256"] = _mf.get("seal_sha256") or _ledger_hash
                                    _mf["evidence_availability"] = "sealed"
                                    _mf["review_error"] = ""
                                    _mf["unverified_reason_code"] = "independently_verified"
                                    _mf["unverified_reason_detail"] = _reasons or f"Platform acceptance receipt verified by {_ver_id} (session {_bound_sn_fa})."
                                    if not _mf.get("agent_name") or str(_mf.get("agent_name")).upper() == "UNKNOWN":
                                        _mf["agent_name"] = _contrib
                                    if isinstance(_mf.get("raw"), dict) and (not _mf["raw"].get("agent_name") or str(_mf["raw"].get("agent_name")).upper() == "UNKNOWN"):
                                        _mf["raw"]["agent_name"] = _contrib
                                    if _rep_file and not _mf.get("evidence_ref"):
                                        _mf["evidence_ref"] = _rep_file
                                    _mf["evidence_complete"] = True
                                    if _ver_at and _ver_at > latest_review_at:
                                        latest_review_at = _ver_at
                                    _reconciled_fa = True
                            elif _vst == "FLAG_UNVERIFIED":
                                for _mf in _matches:
                                    if _mf.get("verification_state_8") in ("inconclusive", "review_interrupted") or _mf.get("verification_lifecycle_status") in ("inconclusive", "interrupted"):
                                        _mf["independent_verified"] = False
                                        _mf["verification_state"] = "NOT_VERIFIED"
                                        _mf["verification_lifecycle_status"] = "not_verified"
                                        _mf["review_state_10"] = "not_verified"
                                        _mf["verification_state_8"] = "not_verified"
                                        _mf["verification_state_label"] = CANONICAL_VERIFICATION_STATE_LABELS_8.get("not_verified", "Not Verified")
                                        _mf["unverified_reason_code"] = "ctf_flag_candidate_unverified"
                                        _mf["unverified_reason_detail"] = _reasons or f"Candidate flag captured in session {_bound_sn_fa}; awaiting independent validator receipt."
                                        _reconciled_fa = True
                        elif _vst in ("SOLVED_VERIFIED", "FLAG_UNVERIFIED"):
                            _is_ver = (_vst == "SOLVED_VERIFIED")
                            _desc = f"{_title_ch} — Documented in CTF session '{_bound_sn_fa}' ({_cat_folder.replace('_', ' ')})."
                            _repro = f"Writeup: {_rep_file}" + (f" | Tools executed: {_tools_str}" if _tools_str else "")
                            _ev_txt = (f"Masked Flag: {_fmask} | " if _fmask else "") + (_reasons or ("Verified via platform flag validator." if _is_ver else "Candidate flag pending independent validator confirmation."))
                            _new_f = {
                                "finding_id": _cid,
                                "merged_finding_ids": [_cid],
                                "project_id": self.project_id,
                                "run_id": self.run_id,
                                "title": _title_ch,
                                "severity": "high" if _is_ver else "medium",
                                "cwe": _cwe_val,
                                "endpoint": f"/c/{_cid}/",
                                "methodology_id": _cat_folder,
                                "agent_name": _contrib,
                                "validation_method": "LIVE_TARGET_FLAG_VALIDATOR" if _is_ver else "CTF_CANDIDATE_CAPTURE",
                                "description": _desc,
                                "evidence_ref": _rep_file,
                                "recorded_at": str(_ch.get("recorded_at_utc") or _ver_at),
                                "independent_verified": _is_ver,
                                "verification_state": "CONFIRMED" if _is_ver else "NOT_VERIFIED",
                                "verification_lifecycle_status": "independently_accepted" if _is_ver else "not_verified",
                                "review_state_10": "independently_verified" if _is_ver else "not_verified",
                                "verification_state_8": "verified" if _is_ver else "not_verified",
                                "verification_state_label": CANONICAL_VERIFICATION_STATE_LABELS_8.get("verified" if _is_ver else "not_verified", ""),
                                "review_timestamp": _ver_at if _is_ver else "",
                                "verified_by": _ver_id if _is_ver else "",
                                "reviewer_attribution": _ver_id if _is_ver else "",
                                "seal_valid": True if _is_ver else None,
                                "seal_sha256": _ledger_hash if _is_ver else "",
                                "seal_integrity_reasons": [],
                                "evidence_availability": "sealed" if _is_ver else "proposer_only",
                                "review_error": "",
                                "unverified_reason_code": "independently_verified" if _is_ver else "ctf_flag_candidate_unverified",
                                "unverified_reason_detail": _ev_txt,
                                "duplicate_indicator": {
                                    "is_merged_duplicate": False,
                                    "merged_count": 0,
                                    "merged_finding_ids": [_cid],
                                    "related_cluster_key": _cwe_val,
                                    "potential_related_ids": [],
                                    "severity_divergence_detected": False,
                                    "note": "",
                                },
                                "review_history": [
                                    {
                                        "kind": "ctf_validator_receipt",
                                        "verdict": "ACCEPTED" if _is_ver else "CANDIDATE",
                                        "resulting_state": "CONFIRMED" if _is_ver else "NOT_VERIFIED",
                                        "actor": _ver_id,
                                        "original_agent": _contrib,
                                        "timestamp": _ver_at,
                                        "seal_sha256": _ledger_hash[:24],
                                        "summary": _ev_txt[:200],
                                    }
                                ] if _ver_at else [],
                                "data_freshness": freshness_meta,
                                "evidence_complete": _is_ver,
                                "raw": {
                                    "id": _cid,
                                    "finding_id": _cid,
                                    "title": _title_ch,
                                    "severity": "high" if _is_ver else "medium",
                                    "cwe": _cwe_val,
                                    "endpoint": f"/c/{_cid}/",
                                    "methodology_id": _cat_folder,
                                    "agent_name": _contrib,
                                    "description": _desc,
                                    "poc_description": _repro,
                                    "reproduction_steps": _repro,
                                    "evidence": _ev_txt,
                                    "evidence_ref": _rep_file,
                                },
                            }
                            deduped.append(_new_f)
                            _idx_fa.setdefault(_cid, []).append(_new_f)
                            _appended_ctf_cnt += 1
                            if _is_ver and _ver_at and _ver_at > latest_review_at:
                                latest_review_at = _ver_at
                            _reconciled_fa = True
                    if _reconciled_fa:
                        freshness_meta["latest_review_at"] = latest_review_at
                        lifecycle_counts = {s: 0 for s in VERIFICATION_LIFECYCLE_STATES}
                        verification_states_8_counts = {s: 0 for s in CANONICAL_VERIFICATION_STATES_8}
                        review_states_10 = {k: 0 for k in review_states_10}
                        unverified_reasons_summary = {}
                        review_error_count = 0
                        inconclusive_verdicts_cnt = 0
                        findings_with_review_records = 0
                        for _it in deduped:
                            _vl = str(_it.get("verification_lifecycle_status") or "not_verified")
                            _c8 = str(_it.get("verification_state_8") or "not_verified")
                            _r10 = str(_it.get("review_state_10") or "not_verified")
                            _rc = str(_it.get("unverified_reason_code") or "")
                            lifecycle_counts[_vl] = lifecycle_counts.get(_vl, 0) + 1
                            verification_states_8_counts[_c8] = verification_states_8_counts.get(_c8, 0) + 1
                            review_states_10[_r10] = review_states_10.get(_r10, 0) + 1
                            if _c8 == "review_error":
                                review_error_count += 1
                            if _vl == "inconclusive":
                                inconclusive_verdicts_cnt += 1
                            if (_it.get("authoritative_verification_record") is not None and _it.get("seal_valid") is True) or _it.get("independent_verified") is True:
                                findings_with_review_records += 1
                            if _vl not in ("independently_accepted", "independently_rejected") and _rc:
                                unverified_reasons_summary[_rc] = unverified_reasons_summary.get(_rc, 0) + 1
            except Exception:
                pass

        state_counts = {s: 0 for s in FINDING_STATES}
        for f in deduped:
            st = str(f.get("verification_state") or "HYPOTHESIS")
            state_counts[st] = state_counts.get(st, 0) + 1

        total = len(deduped)
        confirmed = lifecycle_counts["independently_accepted"]
        indep_rejected_cnt = lifecycle_counts["independently_rejected"]
        rejected = state_counts["REJECTED"]
        indep_verified = sum(1 for f in deduped if f.get("independent_verified"))
        awaiting_ver = lifecycle_counts["awaiting_verification"]
        ver_in_prog = lifecycle_counts["verification_in_progress"]
        not_verified_closed = lifecycle_counts["not_verified"]
        interrupted_cnt = lifecycle_counts["interrupted"]
        blocked_cnt = lifecycle_counts["blocked"]
        inconclusive_cnt = lifecycle_counts["inconclusive"]
        closed_unver_total = not_verified_closed + interrupted_cnt + blocked_cnt

        verification_diagnostics_11 = {
            "total_unique_findings": total,
            "findings_with_independent_review_records": findings_with_review_records,
            "findings_without_independent_review_records": max(0, total - findings_with_review_records),
            "accepted_independent_verdicts": confirmed,
            "rejected_independent_verdicts": indep_rejected_cnt,
            "inconclusive_verdicts": inconclusive_verdicts_cnt,
            "invalid_verification_records": invalid_records_count,
            "missing_evidence_references": missing_evidence_refs_count,
            "orphaned_verdicts": orphaned_verdicts_count,
            "recorded_active_reviews": ver_in_prog if is_run_live else 0,
            "closed_unverified_findings": closed_unver_total if is_run_closed else 0,
        }

        review_completeness_summary, session_review_status = build_review_completeness_summary(
            unique_findings=total,
            findings_with_independent_review=findings_with_review_records,
            accepted_verdicts=confirmed,
            rejected_verdicts=indep_rejected_cnt,
            inconclusive_verdicts=inconclusive_verdicts_cnt,
            invalid_records=invalid_records_count,
            missing_evidence=missing_evidence_refs_count,
            is_run_live=is_run_live,
            native_execution_status=str(run_ctx.get("status", "unknown")),
            recorded_active_reviews=ver_in_prog if is_run_live else 0,
        )

        ver_failures = ver_failures_streamed + integrity_rejected_count
        ev_complete = sum(1 for f in deduped if f.get("evidence_complete"))
        fp_rate = round(rejected / max(1, confirmed + rejected), 4) if (confirmed + rejected) > 0 else 0.0
        ver_rate = round(indep_verified / max(1, total), 4) if total > 0 else 0.0
        ev_rate = round(ev_complete / max(1, total), 4) if total > 0 else 0.0

        eff_off = max(0, int(findings_offset or 0))
        sliced_findings = (
            deduped[eff_off:]
            if findings_limit is None
            else deduped[eff_off : eff_off + max(0, int(findings_limit))]
        )

        result_body = {
            "project_id": self.project_id,
            "run_id": self.run_id,
            "run_status": run_ctx.get("status", "unknown"),
            "is_run_live": is_run_live,
            "raw_findings_count": len(run_findings) + _appended_ctf_cnt,
            "total_unique_findings": total,
            "total_findings": total,
            "duplicate_findings": dup_count,
            "duplicate_verification_records": duplicate_ver_records_count,
            "state_counts": state_counts,
            "verification_lifecycle_counts": lifecycle_counts,
            "verification_states_8_counts": verification_states_8_counts,
            "review_error_count": review_error_count,
            "data_freshness": freshness_meta,
            "review_states_10": review_states_10,
            "verification_diagnostics_11": verification_diagnostics_11,
            "review_completeness_summary": review_completeness_summary,
            "session_review_status": session_review_status,
            "orphaned_records_audit": orphaned_records_audit,
            "verification_provenance_audit": get_verification_provenance_audit(),
            "manual_reviewer_checklist": get_manual_reviewer_checklist(),
            "unverified_reasons_summary": unverified_reasons_summary,
            "confirmed_findings": confirmed,
            "independently_accepted_findings": confirmed,
            "independently_rejected_findings": indep_rejected_cnt,
            "rejected_findings": rejected,
            "inconclusive_findings": inconclusive_cnt,
            "findings_awaiting_verification": awaiting_ver,
            "findings_verification_in_progress": ver_in_prog,
            "findings_not_verified": not_verified_closed,
            "unverified_closed_findings": closed_unver_total,
            "findings_interrupted": interrupted_cnt,
            "findings_blocked": blocked_cnt,
            "findings_independently_verified": indep_verified,
            "verification_failures": ver_failures,
            "integrity_rejected_records": integrity_rejected_count,
            "false_positive_rate": fp_rate,
            "independent_verification_count": indep_verified,
            "independent_verification_rate": ver_rate,
            "evidence_complete_count": ev_complete,
            "evidence_completeness_rate": ev_rate,
            "verification_records_total": ver_recs_total,
            "verification_records": ver_recs_preview[:50],
            "findings": sliced_findings,
        }
        if _cache_key is not None:
            with _ACCURACY_SNAP_LOCK:
                if len(_ACCURACY_SNAP_CACHE) >= _ACCURACY_SNAP_MAX and _cache_key not in _ACCURACY_SNAP_CACHE:
                    _oldest_k = min(_ACCURACY_SNAP_CACHE, key=lambda k: _ACCURACY_SNAP_CACHE[k][0])
                    _ACCURACY_SNAP_CACHE.pop(_oldest_k, None)
                _ACCURACY_SNAP_CACHE[_cache_key] = (time.monotonic(), dict(result_body), list(deduped))
        return result_body


def reconcile_native_ag12_verifications(
    store: AssessmentStateStore,
    native_run_dir: Any,
    *,
    run_id: str,
    findings: list[dict[str, Any]],
    attack_chain_engine: Any = None,
) -> dict[str, Any]:
    """
    Phase 3.1 Honest Post-Run Native AG-12 Reconciliation:
    Inspects `.state/agents.json` and `.state/agents.db` for genuinely separate, COMPLETED
    native `Verification-Team-Lead` (AG-12) sessions that executed real `exec_command` probes
    (`curl`/`python3`/`httpx`) against finding/chain endpoints.

    STRICT FAIL-CLOSED HONESTY INVARIANTS:
      - Requires status == "completed" ONLY (incomplete/running/stopped/failed sessions fail closed).
      - NEVER fabricates verification if no separate completed AG-12 agent ran or executed real probes.
      - NEVER overrides an existing valid live MCP `verification_records` row (idempotent & preserves newer evidence).
      - Requires `verifier_agent != original_agent` AND real `exec_command` whose COMMAND targets
        the affected endpoint (NEVER loosely matching paths mentioned inside an unrelated JSON body!).
      - Isolates CORS probes from non-CORS access probes so a CORS check can NEVER overwrite a non-CORS verification.
      - HTTP 503/502/504/timeout/connection failures -> INCONCLUSIVE (NEVER CONFIRMED).
      - HTTP 401/403 (controls enforced) -> REJECTED.
    """
    import sqlite3
    from pathlib import Path

    rdir = Path(native_run_dir) if native_run_dir else None
    if not rdir or not (rdir / ".state" / "agents.json").is_file() or not (rdir / ".state" / "agents.db").is_file():
        return {"reconciled_findings": 0, "reconciled_chains": 0, "ag12_sessions_found": 0, "incomplete_ag12_sessions_skipped": 0}

    try:
        aj = json.loads((rdir / ".state" / "agents.json").read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return {"reconciled_findings": 0, "reconciled_chains": 0, "ag12_sessions_found": 0, "incomplete_ag12_sessions_skipped": 0}

    names = aj.get("names") or {}
    statuses = aj.get("statuses") or {}
    all_ag12_candidates = [
        sid for sid, nm in names.items()
        if ("verification" in str(nm).lower() or "verifier" in str(nm).lower() or "ag-12" in str(nm).lower())
    ]
    ag12_sids = [
        sid for sid in all_ag12_candidates
        if str(statuses.get(sid) or "").lower() == "completed"
    ]
    incomplete_skipped = len(all_ag12_candidates) - len(ag12_sids)
    if not ag12_sids:
        return {
            "reconciled_findings": 0,
            "reconciled_chains": 0,
            "ag12_sessions_found": 0,
            "incomplete_ag12_sessions_skipped": incomplete_skipped,
        }

    # Read actual exec_command calls & outputs executed by completed AG-12 sessions from .state/agents.db
    ag12_probes: list[dict[str, Any]] = []
    con = None
    try:
        con = sqlite3.connect(f"file:{rdir / '.state' / 'agents.db'}?mode=ro", uri=True, timeout=1.5)
        call_cmd_by_id: dict[str, dict[str, Any]] = {}
        for mid, sid, raw in con.execute(
            "SELECT id, session_id, message_data FROM agent_messages ORDER BY id ASC"
        ).fetchall():
            if sid not in ag12_sids:
                continue
            try:
                m = json.loads(raw)
            except Exception:
                continue
            if m.get("type") == "function_call" and m.get("name") == "exec_command":
                cid = str(m.get("call_id") or f"msg-{mid}")
                try:
                    cmd_s = str(json.loads(m.get("arguments") or "{}").get("cmd") or "")
                except Exception:
                    cmd_s = str(m.get("arguments") or "")
                if any(b in cmd_s.lower() for b in ("curl", "python", "httpx", "urllib", "requests")):
                    rec_c = {"msg_id": mid, "session_id": sid, "agent_name": str(names.get(sid) or "Verification-Team-Lead"), "cmd": cmd_s, "output": ""}
                    call_cmd_by_id[cid] = rec_c
                    ag12_probes.append(rec_c)
            elif m.get("type") == "function_call_output":
                cid = str(m.get("call_id") or "")
                if cid in call_cmd_by_id:
                    call_cmd_by_id[cid]["output"] = str(m.get("output") or "")[:4000]
    except Exception:
        pass
    finally:
        if con is not None:
            try:
                con.close()
            except Exception:
                pass

    if not ag12_probes:
        return {
            "reconciled_findings": 0,
            "reconciled_chains": 0,
            "ag12_sessions_found": len(ag12_sids),
            "incomplete_ag12_sessions_skipped": incomplete_skipped,
        }

    proj = store.load_project() or {}
    pid = str(proj.get("project_id") or "")
    existing_vers = store.get_verification_records(project_id=pid, run_id=run_id, limit=300) if hasattr(store, "get_verification_records") else []
    already_f = {str(v.get("target_id") or "") for v in existing_vers if v.get("target_type") == "finding"}
    already_c = {str(v.get("target_id") or "") for v in existing_vers if v.get("target_type") == "attack_chain"}

    guard = IndependentVerificationGuard(store, run_id=run_id)
    # Keyed by (endpoint_token, probe_class ["access"|"cors"]) so CORS probes NEVER overwrite non-CORS results!
    verified_endpoints: dict[tuple[str, str], dict[str, Any]] = {}
    rec_f = 0

    def _ep_tokens(raw_ep: str) -> list[str]:
        toks: list[str] = []
        for part in str(raw_ep or "").split(","):
            s = part.strip().split("?", 1)[0].lower()
            if not s or s == "/":
                continue
            s_clean = re.sub(r"\{[^}]+\}.*$", "", s)
            if len(s_clean) >= 4:
                toks.append(s_clean)
        return toks

    def _cmd_targets_endpoint(cmd_low: str, tok: str) -> bool:
        # Strict match: tok must appear inside the actual executed command (URL/path), NEVER only in JSON response output!
        if tok not in cmd_low:
            return False
        # Avoid accidental prefix collision like /api/v1/account matching /api/v1/account_settings
        idx = cmd_low.find(tok)
        while idx != -1:
            end_i = idx + len(tok)
            if end_i >= len(cmd_low) or cmd_low[end_i] in ("/", "?", " ", "'", '"', "&", "\n", "\r", ";", ")", "}"):
                return True
            if tok.endswith("/"):
                return True
            idx = cmd_low.find(tok, idx + 1)
        return False

    _rec_cls_map: dict[str, re.Pattern[str]] = {
        "cors": re.compile(r"\bcors\b|cross[-_ ]origin|cwe-942|access-control-allow-origin", re.I),
        "tls_cipher": re.compile(r"\bcipher|\brc4\b|\b3des\b|cwe-327|deprecated[-_ ]?tls|tls[-_ ]?1\.[01]|tls[-_ ]?protocol|sweet32", re.I),
        "trust_all_tls": re.compile(r"trust[-_ ]?all[-_ ]?tls|trustmanager|pinning|ssl.*bypass|cwe-295", re.I),
        "cookie_flag": re.compile(r"httponly|samesite|secure[-_ ]?flag|missing[-_ ]?(?:secure|httponly)|cookie[-_ ]?(?:flag|flags|attribute|attributes|security|missing)|cwe-614|cwe-1004", re.I),
        "clickjacking": re.compile(r"clickjack|x-frame|frame-ancestors|cwe-1021", re.I),
        "brute_force": re.compile(r"brute[-_ ]?force|rate[-_ ]?limit|lockout|cwe-307", re.I),
        "jwt": re.compile(r"\bjwt\b|json[-_ ]web[-_ ]token|jwks|alg=none|cwe-347", re.I),
        "idor": re.compile(r"\bidor\b|\bbola\b|broken[-_ ]object|cwe-639", re.I),
        "sqli": re.compile(r"\bsqli\b|sql[-_ ]?inj|cwe-89", re.I),
        "xss": re.compile(r"\bxss\b|cwe-79", re.I),
        "ssrf": re.compile(r"\bssrf\b|cwe-918", re.I),
        "stack_trace": re.compile(r"stack[-_ ]?trace|verbose[-_ ]?error|cwe-209", re.I),
        "hardcoded_secret": re.compile(r"\bhardcoded\b|google_api_key|api[-_ ]?key[-_ ]?(?:leak|disclos|exposed|hardcoded)|cwe-798", re.I),
        "info_disclosure": re.compile(r"info[-_ ]?disclos|information[-_ ]?disclos|directory[-_ ]?listing|backup[-_ ]?file|sensitive[-_ ]?file", re.I),
        "security_header": re.compile(r"security[-_ ]?header|cwe-693|hsts|strict-transport-security|referrer-policy|permissions-policy", re.I),
    }

    def _probe_matches_finding(f_item: dict[str, Any], p_item: dict[str, Any]) -> bool:
        fid_l = str(f_item.get("id") or f_item.get("finding_id") or "").strip().lower()
        cand = f"{p_item.get('agent_name') or ''}\n{p_item.get('cmd') or ''}"
        emb = {
            f"vuln-{int(m.group(1)):04d}"
            for m in re.finditer(r"(?:verify[_-]?|ag12[-_]verify[-_]?|_)v(?:uln)?[_-]?(\d{2,5})\b", cand.lower())
        }
        if emb and fid_l.startswith("vuln-") and fid_l not in emb:
            return False
        f_txt = f"{f_item.get('title') or ''} {f_item.get('cwe') or ''} {f_item.get('endpoint') or ''}"
        f_cls = {k for k, rx in _rec_cls_map.items() if rx.search(f_txt)}
        c_cls = {k for k, rx in _rec_cls_map.items() if rx.search(cand)}
        if f_cls and c_cls and not (f_cls & c_cls):
            return False
        return True

    def _is_cli_help_or_failed(cmd_s: str, out_l: str) -> bool:
        if any(m in out_l for m in ("traceback (most recent call last)", "syntaxerror:", "command not found", "no such file or directory", "unrecognized option", "unrecognized arguments:", "unknown option", "invalid option")):
            return True
        has_help = any(
            hm in out_l
            for hm in ("options requiring a value", "tuning / connect options", "<uri> always needs to be the last parameter", "where <option> is mostly standalone", "--show-each", "optional arguments:")
        ) or ("usage:" in out_l and sum(1 for ln in out_l.splitlines()[:40] if ln.lstrip().startswith("-")) >= 3)
        if has_help and not any(rm in out_l for rm in ("http/1.1 ", "http/2 ", "offered (not ok)", "access-control-allow-origin:", "confirmed:")):
            return True
        return False

    for f in (findings or []):
        fid = str(f.get("id") or f.get("finding_id") or "")
        ep = str(f.get("endpoint") or f.get("affected_endpoint") or "").strip()
        orig_ag = str(f.get("agent_name") or f.get("agent_execution_record") or "Wave1-Specialist")
        if not fid or fid in already_f or not ep or ep == "/":
            continue
        ep_toks = _ep_tokens(ep)
        if not ep_toks:
            continue
        matched_p = [
            p for p in ag12_probes
            if any(_cmd_targets_endpoint(p["cmd"].lower(), tok) for tok in ep_toks)
            and (p.get("output") or "").strip()
            and _probe_matches_finding(f, p)
            and not _is_cli_help_or_failed(p["cmd"], (p.get("output") or "").lower())
        ]
        if not matched_p:
            continue
        title_low = str(f.get("title") or "").lower()
        cwe_low = str(f.get("cwe") or "").lower()
        f_cls_tags = {k for k, rx in _rec_cls_map.items() if rx.search(f"{title_low} {cwe_low}")}
        is_cors = "cors" in f_cls_tags
        probe_class = "cors" if is_cors else "access"
        if is_cors:
            cors_probes = [p for p in matched_p if "origin" in p["cmd"].lower()]
            if not cors_probes:
                cors_probes = matched_p
            p0 = cors_probes[0]
        else:
            # Prefer non-CORS, non-OPTIONS probes so a CORS preflight never contaminates access verification
            non_cors_probes = [
                p for p in matched_p
                if "-x options" not in p["cmd"].lower()
                and "origin:" not in p["cmd"].lower()
            ]
            if not non_cors_probes:
                continue
            p0 = non_cors_probes[0]
        if p0["agent_name"].strip().lower() == orig_ag.strip().lower():
            continue
        out_low = (p0.get("output") or "").lower()
        if not out_low:
            continue

        is_negative_disproof = bool(
            re.search(
                r"(?<!not\s)(?<!not a\s)\b(not reproducible|could not reproduce|unable to reproduce|cannot reproduce|"
                r"is a false positive|marked as false positive|false positive|not vulnerable|is not vulnerable|"
                r"cannot confirm|unable to confirm|remediated|properly enforced|0 vulnerable)\b",
                out_low,
            )
        )
        is_unreachable = bool(
            re.search(r"(http/[12](?:\.\d)?\s+50[234]|status[\s:=]+50[234]|\b503\s+service\b|connection refused|timed out|could not connect)", out_low)
        )
        ev_strength = ""
        if is_negative_disproof:
            repro = True
            precond_ok = False
            ev_strength = "inconclusive"
        elif is_cors:
            cmd_low = str(p0.get("cmd") or "").lower()
            sent_origin_probe = ("origin:" in cmd_low) or ("access-control-request" in cmd_low)
            has_cors_allow = bool(
                "access-control-allow-origin" in out_low
                and ("access-control-allow-credentials: true" in out_low or "evil" in out_low or "*" in out_low)
            )
            has_live_http = bool(
                re.search(r"(?:http/[12](?:\.\d)?\s+[1-5]\d\d\b|status[\s:=]+[1-5]\d\d\b|\b200\s+ok\b)", out_low)
            )
            if has_cors_allow:
                repro = True
                precond_ok = True
            elif sent_origin_probe and has_live_http and not is_unreachable:
                repro = False
                precond_ok = False
                ev_strength = "rejected"
            else:
                repro = True
                precond_ok = False
                ev_strength = "inconclusive"
        elif is_unreachable and not re.search(r"(http/[12](?:\.\d)?\s+200|status[\s:=]+200|\b200\s+ok\b)", out_low):
            # Unreachable endpoint MUST become INCONCLUSIVE, NEVER CONFIRMED!
            repro = True
            precond_ok = False
            ev_strength = "inconclusive"
        elif "brute_force" in f_cls_tags:
            has_429 = bool(re.search(r"http/[12](?:\.\d)?\s+429|rate limit enforced|too many requests|lockout", out_low))
            has_multi = bool(len(re.findall(r"(?:http/[12](?:\.\d)?\s+200|status[\s:=]+200)", out_low)) >= 3 and not has_429)
            repro = has_multi
            precond_ok = has_multi
            if not has_multi:
                ev_strength = "inconclusive"
        elif "tls_cipher" in f_cls_tags:
            has_tls = any(m in out_low for m in ("tlsv1.0", "tlsv1.1", "rc4", "3des", "offered (not ok)", "weak cipher", "sweet32"))
            repro = True
            precond_ok = has_tls
            if not has_tls:
                ev_strength = "inconclusive"
        elif "cookie_flag" in f_cls_tags:
            has_ck = "set-cookie" in out_low
            repro = True
            precond_ok = has_ck
            if not has_ck:
                ev_strength = "inconclusive"
        else:
            has_200 = bool(
                re.search(r"(http/[12](?:\.\d)?\s+200|status[\s:=]+200|\b200\s+ok\b|->\s*200)", out_low)
                or any(m in out_low for m in ("admin_panel", "internal_host", "account_id", "qa-node-01", "user102@", "bypass_rbac_debug"))
            )
            has_block = bool(re.search(r"(http/[12](?:\.\d)?\s+40[13]|status[\s:=]+40[13]|\b403\s+forbidden\b|\b401\s+unauthorized\b)", out_low))
            has_diff_marker = any(m in out_low for m in ("admin_panel", "internal_host", "account_id", "qa-node-01", "user102@", "bypass_rbac_debug"))
            repro = bool(has_200 and (has_diff_marker or (not has_block and "auth_enforced" not in out_low)))
            precond_ok = repro

        ev_ref = f"AG12-native-exec:{p0['session_id']}:msg-{p0['msg_id']}"
        guard.verify_finding(
            finding_id=fid,
            original_agent=orig_ag,
            verifier_agent=p0["agent_name"],
            reproduced=repro,
            preconditions_met=precond_ok,
            evidence_strength=ev_strength,
            expected_secure_behavior="Endpoint enforces authentication, ownership authorization, and strict CORS policy (HTTP 401/403).",
            observed_behavior=(
                f"Independent AG-12 native probe on {ep} observed unreachable/unavailable endpoint ({ev_ref})."
                if (repro and not precond_ok)
                else f"Independent AG-12 native probe on {ep} observed {'reproduced weakness' if repro else 'controls enforced'} ({ev_ref})."
            ),
            independent_evidence_refs=[ev_ref],
            original_evidence_refs=list(f.get("evidence_refs") or f.get("evidence_ids") or []),
            previous_state=str(f.get("classification") or "UNDER_INVESTIGATION"),
            endpoint=ep,
            cwe=str(f.get("cwe") or ""),
            severity=str(f.get("severity") or "medium"),
            finding_version=str(f.get("finding_version") or f.get("version") or ""),
            notes=f"Reconciled from completed native AG-12 session {p0['session_id']} exec_command msg-{p0['msg_id']}.",
        )
        # Store separately per (tok, probe_class) and never overwrite a confirmed entry with an unrelated negative probe
        for tok in ep_toks + [_norm_endpoint_path(ep)]:
            key = (tok, probe_class)
            prev_v = verified_endpoints.get(key)
            if prev_v is None or (repro and precond_ok and not (prev_v.get("reproduced") and prev_v.get("preconditions_met"))):
                verified_endpoints[key] = {
                    "reproduced": bool(repro),
                    "preconditions_met": bool(precond_ok),
                    "unreachable": bool(repro and not precond_ok),
                    "ev_ref": ev_ref,
                    "agent": p0["agent_name"],
                    "endpoint": ep,
                }
        rec_f += 1

    rec_c = 0
    if attack_chain_engine is not None and verified_endpoints:
        for ch in attack_chain_engine.get_snapshot().get("chains", []):
            cid = str(ch.get("chain_id") or "")
            if not cid or cid in already_c:
                continue
            # Never revive an already REJECTED chain during reconciliation!
            if str(ch.get("validation_state") or "").upper() in ("CONFIRMED", "REJECTED"):
                continue
            eps = [str(e) for e in (ch.get("endpoints") or []) if str(e) and str(e) != "/"]
            if len(eps) < 2:
                continue
            pat_id = str(ch.get("pattern_id") or "").lower()
            is_cors_chain = "cors" in pat_id or "cors" in str(ch.get("title") or "").lower()
            req_class = "cors" if is_cors_chain else "access"
            matched_v: list[dict[str, Any]] = []
            matched_eps: list[str] = []
            for e in eps[:2]:
                e_norm = _norm_endpoint_path(e)
                v_hit = verified_endpoints.get((e_norm, req_class))
                if v_hit is None:
                    for tok in _ep_tokens(e):
                        if (tok, req_class) in verified_endpoints:
                            v_hit = verified_endpoints[(tok, req_class)]
                            break
                if v_hit is not None:
                    matched_v.append(v_hit)
                    matched_eps.append(e)
            if len(matched_v) >= 2:
                any_unreach = any(v.get("unreachable") for v in matched_v)
                all_repro = all(v["reproduced"] and v.get("preconditions_met", True) for v in matched_v) and not any_unreach
                any_rej = any(not v["reproduced"] for v in matched_v)
                ev_refs = list(dict.fromkeys(v["ev_ref"] for v in matched_v))
                verdict_c = "INCONCLUSIVE" if any_unreach else ("ACCEPTED" if all_repro else ("REJECTED" if any_rej else "INCONCLUSIVE"))
                res_ch = attack_chain_engine.apply_independent_verification(
                    cid,
                    verifier_agent=matched_v[0]["agent"],
                    reproduced=all_repro if not any_unreach else False,
                    preconditions_met=all_repro,
                    independent_evidence_refs=ev_refs,
                    verified_endpoints=matched_eps,
                    verdict=verdict_c,
                    notes=f"Reconciled from completed AG-12 native probes across {', '.join(eps[:2])}.",
                )
                if res_ch.get("updated"):
                    rec_c += 1

    return {
        "reconciled_findings": rec_f,
        "reconciled_chains": rec_c,
        "ag12_sessions_found": len(ag12_sids),
        "incomplete_ag12_sessions_skipped": incomplete_skipped,
    }
