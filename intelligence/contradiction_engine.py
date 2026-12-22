#!/usr/bin/env python3
"""
Contradiction detection and arbitration engine for STRIX CTF.

Detects conflicting category classifications, contradictory specialist verdicts,
competing flag candidates, and multi-model disagreements. Pure stdlib.
"""
from __future__ import annotations

import hashlib
import threading
from typing import Any

from intelligence.contracts import ContradictionRecord


def _mask_and_hash(value: str) -> tuple[str, str]:
    clean = value.strip()
    digest = hashlib.sha256(clean.encode("utf-8")).hexdigest()
    if len(clean) <= 6:
        masked = "*" * len(clean)
    else:
        masked = f"{clean[:4]}...{clean[-2:]}"
    return masked, digest


class ContradictionEngine:
    """Thread-safe detector and tracker for cross-agent/model contradictions."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._records: dict[str, ContradictionRecord] = {}
        self._counter = 0

    def _create_or_get(
        self,
        challenge_id: str,
        topic: str,
        claim_a: dict[str, Any],
        claim_b: dict[str, Any],
        severity: str,
        dedup_key: str,
    ) -> ContradictionRecord:
        with self._lock:
            for existing in self._records.values():
                if (
                    existing.challenge_id == challenge_id
                    and existing.topic == topic
                    and existing.claim_a.get("_key") == dedup_key
                    and existing.resolution_status != "RESOLVED"
                ):
                    return existing
            self._counter += 1
            cid = f"{challenge_id}-C{self._counter:03d}"
            a_copy = dict(claim_a)
            b_copy = dict(claim_b)
            a_copy["_key"] = dedup_key
            rec = ContradictionRecord(
                contradiction_id=cid,
                challenge_id=challenge_id,
                topic=topic,
                claim_a=a_copy,
                claim_b=b_copy,
                severity=severity,
                resolution_status="OPEN",
            )
            self._records[cid] = rec
            return rec

    def detect_category_conflict(
        self,
        challenge_id: str,
        source_a: str,
        category_a: str,
        confidence_a: float,
        source_b: str,
        category_b: str,
        confidence_b: float,
    ) -> ContradictionRecord | None:
        cat_a = category_a.strip().lower()
        cat_b = category_b.strip().lower()
        if not cat_a or not cat_b or cat_a == cat_b:
            return None
        pair = sorted([(cat_a, source_a), (cat_b, source_b)])
        key = f"cat:{pair[0][0]}:{pair[1][0]}"
        sev = "high" if min(confidence_a, confidence_b) >= 0.65 else "medium"
        return self._create_or_get(
            challenge_id=challenge_id,
            topic="category_classification",
            claim_a={"source": source_a, "category": cat_a, "confidence": round(confidence_a, 4)},
            claim_b={"source": source_b, "category": cat_b, "confidence": round(confidence_b, 4)},
            severity=sev,
            dedup_key=key,
        )

    def detect_verdict_conflict(
        self,
        challenge_id: str,
        subject: str,
        specialist_a: str,
        verdict_a: str,
        specialist_b: str,
        verdict_b: str,
        evidence_a: list[str] | None = None,
        evidence_b: list[str] | None = None,
    ) -> ContradictionRecord | None:
        va = verdict_a.strip().upper()
        vb = verdict_b.strip().upper()
        if not va or not vb or va == vb:
            return None
        pair = sorted([va, vb])
        key = f"verdict:{subject}:{pair[0]}:{pair[1]}"
        sev = "high" if {"VERIFIED", "INVALID"} == {va, vb} or {"SUPPORTED", "REFUTED"} == {va, vb} else "medium"
        return self._create_or_get(
            challenge_id=challenge_id,
            topic=f"specialist_verdict:{subject}",
            claim_a={
                "specialist_id": specialist_a,
                "verdict": va,
                "evidence_ids": list(evidence_a or []),
            },
            claim_b={
                "specialist_id": specialist_b,
                "verdict": vb,
                "evidence_ids": list(evidence_b or []),
            },
            severity=sev,
            dedup_key=key,
        )

    def detect_flag_conflict(
        self,
        challenge_id: str,
        proposer_a: str,
        candidate_a: str,
        proposer_b: str,
        candidate_b: str,
        evidence_a: list[str] | None = None,
        evidence_b: list[str] | None = None,
    ) -> ContradictionRecord | None:
        masked_a, hash_a = _mask_and_hash(candidate_a)
        masked_b, hash_b = _mask_and_hash(candidate_b)
        if hash_a == hash_b:
            return None
        ordered_hashes = sorted([hash_a[:12], hash_b[:12]])
        key = f"flag:{ordered_hashes[0]}:{ordered_hashes[1]}"
        return self._create_or_get(
            challenge_id=challenge_id,
            topic="competing_flag_candidates",
            claim_a={
                "proposer": proposer_a,
                "candidate_masked": masked_a,
                "candidate_sha256": hash_a,
                "evidence_ids": list(evidence_a or []),
            },
            claim_b={
                "proposer": proposer_b,
                "candidate_masked": masked_b,
                "candidate_sha256": hash_b,
                "evidence_ids": list(evidence_b or []),
            },
            severity="high",
            dedup_key=key,
        )

    def detect_model_disagreement(
        self,
        challenge_id: str,
        topic: str,
        model_a: str,
        conclusion_a: str,
        model_b: str,
        conclusion_b: str,
        confidence_a: float = 0.5,
        confidence_b: float = 0.5,
    ) -> ContradictionRecord | None:
        norm_a = conclusion_a.strip().lower()
        norm_b = conclusion_b.strip().lower()
        if not norm_a or not norm_b or norm_a == norm_b:
            return None
        ha = hashlib.sha256(norm_a.encode("utf-8")).hexdigest()[:10]
        hb = hashlib.sha256(norm_b.encode("utf-8")).hexdigest()[:10]
        ordered = sorted([ha, hb])
        key = f"model:{topic}:{ordered[0]}:{ordered[1]}"
        sev = "high" if abs(confidence_a - confidence_b) <= 0.15 and min(confidence_a, confidence_b) >= 0.6 else "medium"
        return self._create_or_get(
            challenge_id=challenge_id,
            topic=f"model_disagreement:{topic}",
            claim_a={"model": model_a, "conclusion": conclusion_a.strip(), "confidence": round(confidence_a, 4)},
            claim_b={"model": model_b, "conclusion": conclusion_b.strip(), "confidence": round(confidence_b, 4)},
            severity=sev,
            dedup_key=key,
        )

    def resolve(
        self,
        contradiction_id: str,
        resolution_note: str,
        escalate: bool = False,
    ) -> ContradictionRecord:
        with self._lock:
            rec = self._records.get(contradiction_id)
            if rec is None:
                raise KeyError(f"Unknown contradiction_id: {contradiction_id!r}")
            rec.resolution_status = "ESCALATED" if escalate else "RESOLVED"
            rec.resolution_note = resolution_note.strip()
            return rec

    def escalate(self, contradiction_id: str, reason: str) -> ContradictionRecord:
        return self.resolve(contradiction_id, resolution_note=reason, escalate=True)

    def list_for_challenge(self, challenge_id: str) -> list[ContradictionRecord]:
        with self._lock:
            return [r for r in self._records.values() if r.challenge_id == challenge_id]

    def open_for_challenge(self, challenge_id: str) -> list[ContradictionRecord]:
        return [
            r
            for r in self.list_for_challenge(challenge_id)
            if r.resolution_status in {"OPEN", "ESCALATED"}
        ]

    def has_blocking_high_severity(self, challenge_id: str) -> bool:
        return any(
            r.severity == "high" and r.resolution_status in {"OPEN", "ESCALATED"}
            for r in self.list_for_challenge(challenge_id)
        )

    def summary(self, challenge_id: str) -> dict[str, Any]:
        items = self.list_for_challenge(challenge_id)
        return {
            "challenge_id": challenge_id,
            "total": len(items),
            "open": sum(1 for r in items if r.resolution_status == "OPEN"),
            "escalated": sum(1 for r in items if r.resolution_status == "ESCALATED"),
            "resolved": sum(1 for r in items if r.resolution_status == "RESOLVED"),
            "blocking_high_severity": self.has_blocking_high_severity(challenge_id),
        }


__all__ = ["ContradictionEngine"]
