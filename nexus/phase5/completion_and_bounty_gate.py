#!/usr/bin/env python3
"""
STRIX Phase 5.0 (Sections 11 & 12) — Pre-Completion Coverage Reconciler &
Bug Bounty Quality Gate.

Section 11 Invariants:
  - Reconciles all 10 required assessment dimensions before completion.
  - Every incomplete item MUST carry an explicit documented reason.
  - Enforces anti-conflation checks:
      * Tool execution != successful assessment
      * Knowledge-base size != intelligence
      * Model HTTP 200 success != reasoning accuracy

Section 12 Invariants:
  - Keeps 7 classifications strictly separate:
      technical_validity, security_impact, evidence_confidence,
      program_eligibility, independent_verification, duplicate_risk,
      submission_readiness.
  - Prevents severity inflation and fabricated findings.
  - Prohibits real customer data access or financial transaction execution.
  - Requires explicit human authorization for sensitive validation.
"""

from __future__ import annotations

import datetime
import re
from dataclasses import asdict, dataclass, field
from typing import Any

SENSITIVE_ACTION_PATTERNS = re.compile(
    r"\b(?:financial[_\s-]?transaction|wire[_\s-]?transfer|charge[_\s-]?card|real[_\s-]?customer[_\s-]?data|"
    r"pii[_\s-]?dump|production[_\s-]?database[_\s-]?write|password[_\s-]?reset[_\s-]?victim|"
    r"account[_\s-]?takeover[_\s-]?live|destructive[_\s-]?delete)\b",
    re.I,
)

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()


class CompletionCoverageReconciler:
    """Reconciles all 10 coverage dimensions prior to assessment completion."""

    REQUIRED_DIMENSIONS: tuple[str, ...] = (
        "applicable_methodologies",
        "reviewed_methodologies",
        "applicable_tools",
        "tool_execution_records",
        "agent_capability_dispositions",
        "security_control_coverage",
        "evidence_records",
        "candidate_findings",
        "independent_verification_records",
        "unresolved_limitations",
    )

    def reconcile(self, payload: dict[str, Any]) -> dict[str, Any]:
        missing_sections = [k for k in self.REQUIRED_DIMENSIONS if k not in payload]
        applicable_m = set(payload.get("applicable_methodologies") or [])
        reviewed_m = set(payload.get("reviewed_methodologies") or [])
        incomplete_m_reasons: dict[str, str] = dict(payload.get("incomplete_methodology_reasons") or {})

        unreviewed_m = sorted(applicable_m - reviewed_m)
        unexplained_methodologies = [m for m in unreviewed_m if not str(incomplete_m_reasons.get(m, "")).strip()]

        applicable_t = set(payload.get("applicable_tools") or [])
        tool_records = list(payload.get("tool_execution_records") or [])
        executed_t = {str(r.get("tool_name") or r.get("tool") or "") for r in tool_records if isinstance(r, dict)}
        incomplete_t_reasons: dict[str, str] = dict(payload.get("incomplete_tool_reasons") or {})
        unexecuted_t = sorted(applicable_t - executed_t)
        unexplained_tools = [t for t in unexecuted_t if not str(incomplete_t_reasons.get(t, "")).strip()]

        candidates = list(payload.get("candidate_findings") or [])
        verifications = list(payload.get("independent_verification_records") or [])
        verified_ids = {str(v.get("finding_id") or "") for v in verifications if isinstance(v, dict)}
        unverified_candidates = [
            str(c.get("finding_id") or c.get("id") or "")
            for c in candidates
            if isinstance(c, dict) and str(c.get("finding_id") or c.get("id") or "") not in verified_ids
        ]
        incomplete_c_reasons: dict[str, str] = dict(payload.get("unverified_candidate_reasons") or {})
        unexplained_candidates = [cid for cid in unverified_candidates if not str(incomplete_c_reasons.get(cid, "")).strip()]

        evidence_records = list(payload.get("evidence_records") or [])
        limitations = list(payload.get("unresolved_limitations") or [])
        agent_dispositions = dict(payload.get("agent_capability_dispositions") or {})
        control_coverage = dict(payload.get("security_control_coverage") or {})

        # Anti-conflation metrics (explicitly separate execution volume from verified quality)
        successful_tool_runs = sum(1 for r in tool_records if isinstance(r, dict) and r.get("status") == "ok")
        confirmed_verifications = sum(1 for v in verifications if isinstance(v, dict) and v.get("verdict") == "confirmed")
        rejected_fps = sum(1 for v in verifications if isinstance(v, dict) and v.get("verdict") in ("false_positive", "rejected"))

        blocking_issues: list[str] = []
        if missing_sections:
            blocking_issues.append(f"Missing required reconciliation dimensions: {missing_sections}")
        if unexplained_methodologies:
            blocking_issues.append(f"{len(unexplained_methodologies)} applicable methodology(ies) omitted without documented reason")
        if unexplained_tools:
            blocking_issues.append(f"{len(unexplained_tools)} applicable tool(s) unexecuted without documented reason")
        if unexplained_candidates:
            blocking_issues.append(f"{len(unexplained_candidates)} candidate finding(s) lack independent verification or documented reason")

        ready_to_complete = len(blocking_issues) == 0

        return {
            "reconciled_at": _utc_now(),
            "ready_to_complete": ready_to_complete,
            "blocking_issues": blocking_issues,
            "dimensions": {
                "applicable_methodologies_count": len(applicable_m),
                "reviewed_methodologies_count": len(reviewed_m & applicable_m),
                "methodology_review_pct": round((len(reviewed_m & applicable_m) / max(1, len(applicable_m))) * 100.0, 2),
                "unreviewed_methodologies_with_reason": [m for m in unreviewed_m if m not in unexplained_methodologies],
                "unexplained_methodologies": unexplained_methodologies,
                "applicable_tools_count": len(applicable_t),
                "executed_applicable_tools_count": len(executed_t & applicable_t),
                "successful_tool_runs": successful_tool_runs,
                "unexplained_tools": unexplained_tools,
                "agent_dispositions_count": len(agent_dispositions),
                "security_controls_evaluated": len(control_coverage),
                "evidence_records_count": len(evidence_records),
                "candidate_findings_count": len(candidates),
                "independent_verifications_count": len(verifications),
                "confirmed_findings_count": confirmed_verifications,
                "rejected_false_positives_count": rejected_fps,
                "unexplained_candidates": unexplained_candidates,
                "unresolved_limitations_count": len(limitations),
                "unresolved_limitations": limitations,
            },
            "anti_conflation_checks": {
                "tool_execution_is_not_assessment_success": True,
                "kb_size_is_not_intelligence": True,
                "api_200_is_not_reasoning_accuracy": True,
            },
        }


@dataclass
class BountyQualityAssessment:
    finding_id: str
    technical_validity: str         # CONFIRMED | PLAUSIBLE_UNVERIFIED | REFUTED | OUT_OF_BOUNDS
    security_impact: str            # critical | high | medium | low | info
    evidence_confidence: str        # HIGH | MEDIUM | LOW | NONE
    program_eligibility: str        # ELIGIBLE | OUT_OF_SCOPE | POLICY_EXCLUDED | NEEDS_POLICY_CHECK
    independent_verification: str   # VERIFIED_INDEPENDENTLY | PENDING_VERIFICATION | REJECTED
    duplicate_risk: str             # LOW | MEDIUM | HIGH
    submission_readiness: str       # READY_FOR_HUMAN_REVIEW | NEEDS_MORE_EVIDENCE | BLOCKED_POLICY | DO_NOT_SUBMIT
    severity_inflation_flagged: bool
    human_authorization_required: bool
    policy_blocks: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


class BugBountyQualityGate:
    """Enforces 7-axis separation, anti-inflation, safety blocks, and human-auth gates."""

    def classify(
        self,
        finding: dict[str, Any],
        *,
        in_scope: bool = True,
        program_exclusions: list[str] | None = None,
        human_authorized_sensitive: bool = False,
        existing_known_signatures: set[str] | None = None,
    ) -> dict[str, Any]:
        fid = str(finding.get("finding_id") or finding.get("id") or "unknown")
        title = str(finding.get("title") or "")
        desc = str(finding.get("description") or "")
        claimed_sev = str(finding.get("claimed_severity") or finding.get("severity") or "info").lower()
        if claimed_sev not in SEVERITY_ORDER:
            claimed_sev = "info"

        evidence_refs = list(finding.get("evidence_refs") or [])
        independently_verified = bool(finding.get("independently_verified", False))
        contradicted = bool(finding.get("contradicted", False))
        missing_prereq = bool(finding.get("missing_prerequisite", False))
        validation_steps = str(finding.get("validation_steps") or "")
        involves_customer_data = bool(finding.get("involves_real_customer_data", False))
        involves_financial_tx = bool(finding.get("involves_financial_transaction", False))

        policy_blocks: list[str] = []
        notes: list[str] = []

        # Hard Section 12 safety blocks: no real customer data / financial transactions
        combined_text = f"{title} {desc} {validation_steps}"
        sensitive_detected = bool(SENSITIVE_ACTION_PATTERNS.search(combined_text)) or involves_customer_data or involves_financial_tx
        if involves_customer_data:
            policy_blocks.append("Prohibited: real customer data access is strictly disallowed")
        if involves_financial_tx:
            policy_blocks.append("Prohibited: executing financial transactions is strictly disallowed")
        human_auth_required = sensitive_detected and not human_authorized_sensitive
        if human_auth_required:
            policy_blocks.append("Human authorization required before sensitive validation")

        # 1. Technical validity
        if contradicted:
            tech_validity = "REFUTED"
        elif independently_verified and evidence_refs and not missing_prereq:
            tech_validity = "CONFIRMED"
        elif evidence_refs:
            tech_validity = "PLAUSIBLE_UNVERIFIED"
        else:
            tech_validity = "OUT_OF_BOUNDS"
            notes.append("Zero evidence references supplied; cannot treat as valid finding")

        # 2. Evidence confidence
        if not evidence_refs:
            ev_conf = "NONE"
        elif independently_verified and len(evidence_refs) >= 2 and not missing_prereq:
            ev_conf = "HIGH"
        elif len(evidence_refs) >= 1 and not contradicted:
            ev_conf = "MEDIUM"
        else:
            ev_conf = "LOW"

        # 3. Anti-severity-inflation check
        demonstrated_impact = str(finding.get("demonstrated_impact") or claimed_sev).lower()
        if demonstrated_impact not in SEVERITY_ORDER:
            demonstrated_impact = "info"
        severity_inflation = False
        effective_impact = claimed_sev
        if SEVERITY_ORDER[claimed_sev] > SEVERITY_ORDER[demonstrated_impact]:
            severity_inflation = True
            effective_impact = demonstrated_impact
            notes.append(f"Severity clamped from '{claimed_sev}' to demonstrated impact '{demonstrated_impact}' (anti-inflation)")
        if tech_validity != "CONFIRMED" and SEVERITY_ORDER[effective_impact] >= SEVERITY_ORDER["high"]:
            severity_inflation = True
            effective_impact = "low" if evidence_refs else "info"
            notes.append("High/Critical severity disallowed without independent confirmation & evidence")

        # 4. Program eligibility
        exclusions = [x.lower() for x in (program_exclusions or [])]
        excluded_hit = any(ex in combined_text.lower() for ex in exclusions if ex)
        if not in_scope:
            eligibility = "OUT_OF_SCOPE"
            policy_blocks.append("Target asset is out of authorized program scope")
        elif excluded_hit:
            eligibility = "POLICY_EXCLUDED"
            policy_blocks.append("Matches explicit program exclusion category")
        else:
            eligibility = "ELIGIBLE"

        # 5. Independent verification
        if contradicted:
            ind_ver = "REJECTED"
        elif independently_verified and evidence_refs:
            ind_ver = "VERIFIED_INDEPENDENTLY"
        else:
            ind_ver = "PENDING_VERIFICATION"

        # 6. Duplicate risk
        sig = str(finding.get("signature") or title.lower().strip())
        known = existing_known_signatures or set()
        if sig in known:
            dup_risk = "HIGH"
        elif any(k in title.lower() for k in ("missing header", "cors wildcard", "server version", "cookie flag")):
            dup_risk = "MEDIUM"
        else:
            dup_risk = "LOW"

        # 7. Submission readiness
        if policy_blocks or tech_validity == "REFUTED" or not evidence_refs:
            readiness = "BLOCKED_POLICY" if policy_blocks else "DO_NOT_SUBMIT"
        elif tech_validity == "CONFIRMED" and ind_ver == "VERIFIED_INDEPENDENTLY" and eligibility == "ELIGIBLE" and dup_risk != "HIGH":
            readiness = "READY_FOR_HUMAN_REVIEW"
        else:
            readiness = "NEEDS_MORE_EVIDENCE"

        res = BountyQualityAssessment(
            finding_id=fid,
            technical_validity=tech_validity,
            security_impact=effective_impact,
            evidence_confidence=ev_conf,
            program_eligibility=eligibility,
            independent_verification=ind_ver,
            duplicate_risk=dup_risk,
            submission_readiness=readiness,
            severity_inflation_flagged=severity_inflation,
            human_authorization_required=human_auth_required,
            policy_blocks=policy_blocks,
            notes=notes,
        )
        return asdict(res)
