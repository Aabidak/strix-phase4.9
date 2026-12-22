#!/usr/bin/env python3
"""
Hypothesis lifecycle engine for STRIX CTF reasoning.

Manages ``PENDING -> TESTING -> SUPPORTED | REFUTED | INCONCLUSIVE`` state
transitions, uncertainty calibration bounded in ``[0.0, 1.0]``, ranking, and
evidence linkage. Pure stdlib.
"""
from __future__ import annotations

import math
import threading
from typing import Any

from intelligence.contracts import HypothesisRecord

VALID_STATUSES: frozenset[str] = frozenset(
    {"PENDING", "TESTING", "SUPPORTED", "REFUTED", "INCONCLUSIVE"}
)

ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    "PENDING": frozenset({"TESTING", "SUPPORTED", "REFUTED", "INCONCLUSIVE"}),
    "TESTING": frozenset({"SUPPORTED", "REFUTED", "INCONCLUSIVE", "TESTING"}),
    "INCONCLUSIVE": frozenset({"TESTING", "SUPPORTED", "REFUTED"}),
    "SUPPORTED": frozenset({"TESTING", "REFUTED", "INCONCLUSIVE"}),
    "REFUTED": frozenset({"TESTING", "INCONCLUSIVE", "SUPPORTED"}),
}


class HypothesisEngine:
    """Thread-safe hypothesis portfolio tracker with uncertainty modeling."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._records: dict[str, HypothesisRecord] = {}
        self._counter = 0

    @staticmethod
    def compute_uncertainty(
        supporting_count: int,
        refuting_count: int,
        base_uncertainty: float = 0.65,
    ) -> float:
        """
        Compute calibrated uncertainty in ``[0.0, 1.0]``.

        Consistent evidence reduces uncertainty exponentially; mixed supporting
        and refuting evidence keeps uncertainty elevated to reflect ambiguity.
        """
        sup = max(0, int(supporting_count))
        ref = max(0, int(refuting_count))
        total = sup + ref
        if total == 0:
            return max(0.0, min(1.0, float(base_uncertainty)))
        decayed = float(base_uncertainty) * math.exp(-0.45 * total)
        conflict_ratio = min(sup, ref) / max(sup, ref)
        conflict_penalty = 0.5 * conflict_ratio
        return round(max(0.0, min(1.0, decayed + conflict_penalty)), 4)

    def create(
        self,
        challenge_id: str,
        statement: str,
        category: str,
        strategy: str,
        assigned_specialist: str,
        priority: int = 50,
        confidence: float = 0.5,
        rationale: str = "",
        hypothesis_id: str | None = None,
    ) -> HypothesisRecord:
        with self._lock:
            self._counter += 1
            hid = hypothesis_id or f"{challenge_id}-H{self._counter:03d}"
            if hid in self._records:
                raise ValueError(f"Duplicate hypothesis_id: {hid}")
            conf = round(max(0.0, min(1.0, float(confidence))), 4)
            unc = self.compute_uncertainty(0, 0, base_uncertainty=0.65)
            rec = HypothesisRecord(
                hypothesis_id=hid,
                challenge_id=challenge_id,
                statement=statement.strip(),
                category=category.strip().lower(),
                strategy=strategy.strip(),
                assigned_specialist=assigned_specialist,
                priority=int(priority),
                status="PENDING",
                confidence=conf,
                uncertainty=unc,
                rationale=rationale.strip(),
            )
            self._records[hid] = rec
            return rec

    def get(self, hypothesis_id: str) -> HypothesisRecord | None:
        with self._lock:
            return self._records.get(hypothesis_id)

    def require(self, hypothesis_id: str) -> HypothesisRecord:
        rec = self.get(hypothesis_id)
        if rec is None:
            raise KeyError(f"Unknown hypothesis_id: {hypothesis_id!r}")
        return rec

    def start_testing(self, hypothesis_id: str, rationale: str = "") -> HypothesisRecord:
        return self.transition(hypothesis_id, "TESTING", rationale=rationale)

    def transition(
        self,
        hypothesis_id: str,
        new_status: str,
        rationale: str = "",
    ) -> HypothesisRecord:
        target = new_status.strip().upper()
        if target not in VALID_STATUSES:
            raise ValueError(f"Invalid hypothesis status: {new_status!r}")
        with self._lock:
            rec = self._records.get(hypothesis_id)
            if rec is None:
                raise KeyError(f"Unknown hypothesis_id: {hypothesis_id!r}")
            allowed = ALLOWED_TRANSITIONS.get(rec.status, frozenset())
            if target not in allowed:
                raise ValueError(f"Illegal transition {rec.status} -> {target} for {hypothesis_id}")
            rec.status = target
            if rationale:
                rec.rationale = rationale.strip()
            return rec

    def record_evidence(
        self,
        hypothesis_id: str,
        evidence_id: str,
        supports: bool,
        weight: float = 0.2,
        auto_transition: bool = True,
    ) -> HypothesisRecord:
        """Link evidence to a hypothesis and update confidence/uncertainty/status."""
        step = max(0.01, min(0.8, float(weight)))
        with self._lock:
            rec = self._records.get(hypothesis_id)
            if rec is None:
                raise KeyError(f"Unknown hypothesis_id: {hypothesis_id!r}")
            if rec.status == "PENDING":
                rec.status = "TESTING"

            if supports:
                if evidence_id not in rec.supporting_evidence_ids:
                    rec.supporting_evidence_ids.append(evidence_id)
                    rec.confidence = round(min(1.0, rec.confidence + step * (1.0 - rec.confidence)), 4)
            else:
                if evidence_id not in rec.refuting_evidence_ids:
                    rec.refuting_evidence_ids.append(evidence_id)
                    rec.confidence = round(max(0.0, rec.confidence - step * rec.confidence), 4)

            sup_n = len(rec.supporting_evidence_ids)
            ref_n = len(rec.refuting_evidence_ids)
            rec.uncertainty = self.compute_uncertainty(sup_n, ref_n)

            if auto_transition:
                if sup_n >= 2 and ref_n == 0 and rec.confidence >= 0.72:
                    rec.status = "SUPPORTED"
                elif ref_n >= 2 and sup_n == 0 and rec.confidence <= 0.30:
                    rec.status = "REFUTED"
                elif sup_n > 0 and ref_n > 0:
                    rec.status = "INCONCLUSIVE"
                elif sup_n == 1 and ref_n == 0 and rec.confidence >= 0.78:
                    rec.status = "SUPPORTED"
                elif ref_n == 1 and sup_n == 0 and rec.confidence <= 0.22:
                    rec.status = "REFUTED"
            return rec

    def list_for_challenge(
        self,
        challenge_id: str,
        status: str | None = None,
    ) -> list[HypothesisRecord]:
        want = status.upper() if status else None
        with self._lock:
            items = [r for r in self._records.values() if r.challenge_id == challenge_id]
            if want:
                items = [r for r in items if r.status == want]
            return list(items)

    def rank(self, challenge_id: str) -> list[HypothesisRecord]:
        """Rank hypotheses balancing status, confidence, uncertainty, and priority."""
        status_bonus = {
            "SUPPORTED": 0.4,
            "TESTING": 0.15,
            "PENDING": 0.05,
            "INCONCLUSIVE": 0.0,
            "REFUTED": -0.6,
        }
        items = self.list_for_challenge(challenge_id)
        items.sort(
            key=lambda h: (
                -(status_bonus.get(h.status, 0.0) + h.confidence - 0.35 * h.uncertainty),
                -h.priority,
                h.hypothesis_id,
            )
        )
        return items

    def summary(self, challenge_id: str) -> dict[str, Any]:
        items = self.list_for_challenge(challenge_id)
        counts: dict[str, int] = {s: 0 for s in sorted(VALID_STATUSES)}
        for item in items:
            counts[item.status] = counts.get(item.status, 0) + 1
        avg_unc = (
            round(sum(h.uncertainty for h in items) / len(items), 4) if items else 0.0
        )
        return {
            "challenge_id": challenge_id,
            "total": len(items),
            "by_status": counts,
            "average_uncertainty": avg_unc,
            "top_hypothesis_id": self.rank(challenge_id)[0].hypothesis_id if items else "",
        }


__all__ = ["ALLOWED_TRANSITIONS", "HypothesisEngine", "VALID_STATUSES"]
