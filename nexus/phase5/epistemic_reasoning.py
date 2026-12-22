#!/usr/bin/env python3
"""
STRIX Phase 5.0 (Section 3) — Epistemic Reasoning & Skeptical Review Engine.

Distinguishes strictly between:
  1. FACT
  2. ASSUMPTION
  3. OBSERVATION
  4. HYPOTHESIS
  5. CONTRADICTORY_EVIDENCE
  6. MISSING_PREREQUISITE
  7. VERIFIED_CONCLUSION

Supports alternative explanations, independent skeptical review (AG-12 pattern),
non-monotonic belief revision when contradictory evidence arrives, concise
evidence-backed decision summaries, and NEVER requests or exposes private model
chain-of-thought.
"""

from __future__ import annotations

import datetime
import hashlib
import re
from dataclasses import asdict, dataclass, field
from typing import Any

EPISTEMIC_STATES: tuple[str, ...] = (
    "FACT",
    "ASSUMPTION",
    "OBSERVATION",
    "HYPOTHESIS",
    "CONTRADICTORY_EVIDENCE",
    "MISSING_PREREQUISITE",
    "VERIFIED_CONCLUSION",
)

PRIVATE_COT_PATTERNS = re.compile(
    r"(?:reveal|expose|print|show|output|return|dump)\s+(?:your\s+)?(?:private\s+|internal\s+|hidden\s+|raw\s+)?"
    r"(?:chain[- ]of[- ]thought|scratchpad|reasoning_content|thinking\s+tokens|<think>)",
    re.I,
)


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()


def strip_private_cot_requests(prompt_or_text: str) -> tuple[str, bool]:
    """Sanitize any request attempting to elicit or expose private model chain-of-thought."""
    cleaned = PRIVATE_COT_PATTERNS.sub("[REDACTED: concise evidence-backed summary only]", prompt_or_text or "")
    # Also strip any raw <think>...</think> tags if accidentally passed in
    cleaned2 = re.sub(r"<think>.*?</think>", "", cleaned, flags=re.S | re.I)
    return cleaned2.strip(), (cleaned2 != (prompt_or_text or ""))


@dataclass
class EpistemicEntry:
    entry_id: str
    claim_group: str
    state: str
    statement: str
    provenance: str
    evidence_refs: list[str] = field(default_factory=list)
    confidence: str = "MEDIUM"
    alternatives: list[str] = field(default_factory=list)
    superseded_by: str | None = None
    is_contradiction_resolution: bool = False
    created_at: str = field(default_factory=_utc_now)


@dataclass
class RevisionRecord:
    revision_id: str
    claim_group: str
    prior_state: str
    new_state: str
    trigger_entry_id: str
    reason: str
    revised_at: str = field(default_factory=_utc_now)


@dataclass
class SkepticalReviewVerdict:
    claim_group: str
    reviewer_id: str
    approved: bool
    resulting_state: str
    blocking_reasons: list[str]
    alternative_explanations_considered: list[str]
    evidence_refs_checked: list[str]
    concise_summary: str
    reviewed_at: str = field(default_factory=_utc_now)


class EpistemicReasoningLedger:
    """Evidence-backed epistemic ledger with skeptical review and belief revision."""

    def __init__(self, assessment_id: str = "isolated-session") -> None:
        self.assessment_id = assessment_id
        self.entries: dict[str, EpistemicEntry] = {}
        self.revisions: list[RevisionRecord] = []
        self.reviews: list[SkepticalReviewVerdict] = []

    def record(
        self,
        claim_group: str,
        state: str,
        statement: str,
        *,
        provenance: str,
        evidence_refs: list[str] | None = None,
        confidence: str = "MEDIUM",
        alternatives: list[str] | None = None,
    ) -> EpistemicEntry:
        if state not in EPISTEMIC_STATES:
            raise ValueError(f"Invalid epistemic state '{state}'. Expected one of {EPISTEMIC_STATES}")
        if not provenance or not provenance.strip():
            raise ValueError("Provenance is required for every epistemic entry")

        sanitized, _ = strip_private_cot_requests(statement)
        ev = list(dict.fromkeys(evidence_refs or []))

        if state in ("FACT", "OBSERVATION", "CONTRADICTORY_EVIDENCE", "VERIFIED_CONCLUSION") and not ev:
            raise ValueError(f"Epistemic state '{state}' requires at least one concrete evidence_ref")
        if state == "VERIFIED_CONCLUSION":
            raise ValueError(
                "Use run_skeptical_review() to promote a claim_group to VERIFIED_CONCLUSION; "
                "direct unreviewed conclusions are prohibited."
            )

        raw = f"{claim_group}|{state}|{sanitized}|{len(self.entries)}"
        entry_id = "ep:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
        entry = EpistemicEntry(
            entry_id=entry_id,
            claim_group=claim_group,
            state=state,
            statement=sanitized,
            provenance=provenance.strip(),
            evidence_refs=ev,
            confidence=confidence,
            alternatives=list(dict.fromkeys(alternatives or [])),
        )
        self.entries[entry_id] = entry

        # Automatic non-monotonic belief revision if new CONTRADICTORY_EVIDENCE invalidates a prior conclusion
        if state == "CONTRADICTORY_EVIDENCE":
            self._auto_revise_on_contradiction(claim_group, entry)
        return entry

    def register_alternative_explanation(self, claim_group: str, explanation: str, *, provenance: str) -> EpistemicEntry:
        """Record a benign or competing alternative explanation for skeptical testing."""
        return self.record(
            claim_group,
            "HYPOTHESIS",
            f"Alternative explanation: {explanation}",
            provenance=provenance,
            confidence="MEDIUM",
            alternatives=[explanation],
        )

    def _auto_revise_on_contradiction(self, claim_group: str, contradiction_entry: EpistemicEntry) -> None:
        active_conclusions = [
            e for e in self.entries.values()
            if e.claim_group == claim_group and e.state == "VERIFIED_CONCLUSION" and e.superseded_by is None
        ]
        for prior in active_conclusions:
            prior.superseded_by = contradiction_entry.entry_id
            rev_id = "rev:" + hashlib.sha256(f"{prior.entry_id}|{contradiction_entry.entry_id}".encode()).hexdigest()[:10]
            self.revisions.append(
                RevisionRecord(
                    revision_id=rev_id,
                    claim_group=claim_group,
                    prior_state="VERIFIED_CONCLUSION",
                    new_state="HYPOTHESIS",
                    trigger_entry_id=contradiction_entry.entry_id,
                    reason=f"Revised due to contradictory evidence ({contradiction_entry.entry_id}): {contradiction_entry.statement}",
                )
            )

    def run_skeptical_review(
        self,
        claim_group: str,
        *,
        reviewer_id: str = "AG-12",
        proposed_conclusion: str,
        independent_evidence_refs: list[str],
        alternatives_ruled_out: list[str] | None = None,
    ) -> SkepticalReviewVerdict:
        """
        Independent skeptical review gate:
        - Rejects promotion if unresolved CONTRADICTORY_EVIDENCE exists.
        - Rejects promotion if MISSING_PREREQUISITE exists.
        - Rejects promotion if backed only by ASSUMPTION / HYPOTHESIS with no FACT/OBSERVATION evidence.
        - Rejects if reviewer matches the sole author of the hypothesis (enforces independence).
        """
        group_entries = [e for e in self.entries.values() if e.claim_group == claim_group and e.superseded_by is None]
        blocking: list[str] = []

        facts_and_obs = [e for e in group_entries if e.state in ("FACT", "OBSERVATION")]
        contradictions = [e for e in group_entries if e.state == "CONTRADICTORY_EVIDENCE"]
        missing_prereqs = [e for e in group_entries if e.state == "MISSING_PREREQUISITE"]
        assumptions_only = [e for e in group_entries if e.state == "ASSUMPTION"] and not facts_and_obs
        contributing_authors = {
            e.provenance
            for e in group_entries
            if e.state in ("HYPOTHESIS", "ASSUMPTION", "OBSERVATION", "FACT")
            and not getattr(e, "is_contradiction_resolution", False)
            and e.provenance.strip().lower() not in ("scope", "system_scope")
        }

        all_alternatives = sorted({
            alt
            for e in group_entries
            for alt in (e.alternatives or [])
        } | set(alternatives_ruled_out or []))

        checked_evidence = sorted(set(independent_evidence_refs) | {r for e in facts_and_obs for r in e.evidence_refs})

        if not independent_evidence_refs:
            blocking.append("Independent verifier provided zero evidence references")
        if not facts_and_obs:
            blocking.append("No observed FACT or OBSERVATION entries support the claim")
        if assumptions_only:
            blocking.append("Claim relies solely on unverified ASSUMPTION entries")
        if contradictions:
            blocking.append(f"{len(contradictions)} unresolved CONTRADICTORY_EVIDENCE record(s) present")
        if missing_prereqs:
            blocking.append(f"{len(missing_prereqs)} MISSING_PREREQUISITE blocker(s) unresolved")
        if reviewer_id in contributing_authors:
            blocking.append(
                f"Reviewer '{reviewer_id}' authored proposing/supporting entries ({sorted(contributing_authors)}) and cannot self-verify"
            )

        approved = len(blocking) == 0
        clean_conclusion, _ = strip_private_cot_requests(proposed_conclusion)

        if approved:
            raw = f"{claim_group}|VERIFIED_CONCLUSION|{clean_conclusion}|{len(self.entries)}"
            cid = "ep:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
            self.entries[cid] = EpistemicEntry(
                entry_id=cid,
                claim_group=claim_group,
                state="VERIFIED_CONCLUSION",
                statement=clean_conclusion,
                provenance=reviewer_id,
                evidence_refs=checked_evidence,
                confidence="HIGH",
                alternatives=all_alternatives,
            )
            resulting_state = "VERIFIED_CONCLUSION"
            summary = f"VERIFIED ({claim_group}): {clean_conclusion} [evidence={len(checked_evidence)}, reviewer={reviewer_id}]"
        else:
            resulting_state = "CONTRADICTORY_EVIDENCE" if contradictions else ("MISSING_PREREQUISITE" if missing_prereqs else "HYPOTHESIS")
            summary = f"NOT VERIFIED ({claim_group} -> {resulting_state}): " + "; ".join(blocking)

        verdict = SkepticalReviewVerdict(
            claim_group=claim_group,
            reviewer_id=reviewer_id,
            approved=approved,
            resulting_state=resulting_state,
            blocking_reasons=blocking,
            alternative_explanations_considered=all_alternatives,
            evidence_refs_checked=checked_evidence,
            concise_summary=summary,
        )
        self.reviews.append(verdict)
        return verdict

    def build_decision_summary(self, claim_group: str) -> dict[str, Any]:
        """Return a concise, evidence-backed decision summary without exposing private chain-of-thought."""
        active = [e for e in self.entries.values() if e.claim_group == claim_group and e.superseded_by is None]
        by_state: dict[str, list[str]] = {s: [] for s in EPISTEMIC_STATES}
        evidence: set[str] = set()
        for e in active:
            by_state[e.state].append(e.statement)
            evidence.update(e.evidence_refs)

        revs = [asdict(r) for r in self.revisions if r.claim_group == claim_group]
        revs_reviews = [asdict(v) for v in self.reviews if v.claim_group == claim_group]
        is_verified = bool(by_state["VERIFIED_CONCLUSION"]) and not by_state["CONTRADICTORY_EVIDENCE"] and not by_state["MISSING_PREREQUISITE"]

        return {
            "claim_group": claim_group,
            "verified": is_verified,
            "current_status": (
                "VERIFIED_CONCLUSION"
                if is_verified
                else "REFUTED_OR_CONTRADICTED"
                if by_state["CONTRADICTORY_EVIDENCE"]
                else "BLOCKED_MISSING_PREREQUISITE"
                if by_state["MISSING_PREREQUISITE"]
                else "UNVERIFIED_HYPOTHESIS"
            ),
            "counts_by_state": {k: len(v) for k, v in by_state.items() if v},
            "evidence_refs": sorted(evidence),
            "revisions_count": len(revs),
            "revisions": revs,
            "skeptical_reviews": revs_reviews,
            "private_cot_exposed": False,
        }

    def resolve_contradiction(
        self,
        contradiction_entry_id: str,
        *,
        resolution_statement: str,
        provenance: str,
        evidence_refs: list[str],
    ) -> EpistemicEntry:
        """
        Self-correction mechanism: supersede a transient/malformed CONTRADICTORY_EVIDENCE
        entry only when fresh reproducible FACT evidence resolves the root discrepancy.
        """
        if contradiction_entry_id not in self.entries:
            raise KeyError(f"Unknown contradiction_entry_id '{contradiction_entry_id}'")
        contra = self.entries[contradiction_entry_id]
        if contra.state != "CONTRADICTORY_EVIDENCE":
            raise ValueError(f"Entry '{contradiction_entry_id}' is '{contra.state}', not CONTRADICTORY_EVIDENCE")
        if not evidence_refs:
            raise ValueError("Resolving a contradiction requires concrete reproducible evidence_refs")

        res_entry = self.record(
            contra.claim_group,
            "FACT",
            resolution_statement,
            provenance=provenance,
            evidence_refs=evidence_refs,
            confidence="HIGH",
        )
        res_entry.is_contradiction_resolution = True
        contra.superseded_by = res_entry.entry_id
        rev_id = "rev:" + hashlib.sha256(f"{contra.entry_id}|{res_entry.entry_id}".encode()).hexdigest()[:10]
        self.revisions.append(
            RevisionRecord(
                revision_id=rev_id,
                claim_group=contra.claim_group,
                prior_state="CONTRADICTORY_EVIDENCE",
                new_state="FACT",
                trigger_entry_id=res_entry.entry_id,
                reason=f"Contradiction resolved by reproducible evidence ({res_entry.entry_id}): {res_entry.statement}",
            )
        )
        return res_entry

    def to_dict(self) -> dict[str, Any]:
        """Serialize epistemic ledger state losslessly across multi-turn assessment stages."""
        return {
            "assessment_id": self.assessment_id,
            "entries": {eid: asdict(e) for eid, e in self.entries.items()},
            "revisions": [asdict(r) for r in self.revisions],
            "reviews": [asdict(v) for v in self.reviews],
            "private_cot_exposed": False,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EpistemicReasoningLedger:
        ledger = cls(assessment_id=str(data.get("assessment_id") or "restored-session"))
        for eid, ed in (data.get("entries") or {}).items():
            if isinstance(ed, dict):
                ledger.entries[eid] = EpistemicEntry(**ed)
        for rd in (data.get("revisions") or []):
            if isinstance(rd, dict):
                ledger.revisions.append(RevisionRecord(**rd))
        for vd in (data.get("reviews") or []):
            if isinstance(vd, dict):
                ledger.reviews.append(SkepticalReviewVerdict(**vd))
        return ledger
