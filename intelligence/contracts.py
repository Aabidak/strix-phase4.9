#!/usr/bin/env python3
"""
Shared canonical data contracts for all STRIX CTF intelligence subsystems.
Keeping these types dependency-free (stdlib only) enables clean modular wiring
across routing, orchestration, catalogs, verification, memory, and dashboard layers.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class VerificationVerdict(str, Enum):
    """Canonical independent flag/objective verification states."""

    VERIFIED = "VERIFIED"
    CANDIDATE = "CANDIDATE"
    UNRESOLVED = "UNRESOLVED"
    INVALID = "INVALID"
    NOT_TESTED = "NOT_TESTED"


class OperatingProfile(str, Enum):
    """Multi-model reasoning & competition operating profiles."""

    FAST = "FAST"
    BALANCED = "BALANCED"
    DEEP = "DEEP"
    COMPETITION = "COMPETITION"
    LEARNING = "LEARNING"


@dataclass
class SpecialistProfile:
    """Complete 13-field+ specification for a STRIX CTF specialist agent profile."""

    specialist_id: str
    division: str
    name: str
    specialization: str
    responsibilities: list[str] = field(default_factory=list)
    required_knowledge: list[str] = field(default_factory=list)
    supported_formats: list[str] = field(default_factory=list)
    applicable_tools: list[str] = field(default_factory=list)
    model_requirements: dict[str, Any] = field(default_factory=dict)
    input_schema: dict[str, Any] = field(default_factory=dict)
    output_schema: dict[str, Any] = field(default_factory=dict)
    evidence_requirements: list[str] = field(default_factory=list)
    verification_criteria: list[str] = field(default_factory=list)
    resource_budget: dict[str, Any] = field(default_factory=dict)
    execution_boundaries: list[str] = field(default_factory=list)
    communication_interfaces: list[str] = field(default_factory=list)
    aliases: list[str] = field(default_factory=list)
    can_verify_flags: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class EvidenceRecord:
    """Immutable, provenance-tagged observation exchanged between specialists."""

    evidence_id: str
    challenge_id: str
    source: str
    artifact_or_url: str
    kind: str
    summary: str
    content_hash: str
    produced_by: str
    confidence: float = 0.5
    metadata: dict[str, Any] = field(default_factory=dict)
    reproducible_cmd: str = ""
    created_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class HypothesisRecord:
    """Testable technical hypothesis managed by HypothesisEngine."""

    hypothesis_id: str
    challenge_id: str
    statement: str
    category: str
    strategy: str
    assigned_specialist: str
    priority: int = 50
    status: str = "PENDING"  # PENDING | TESTING | SUPPORTED | REFUTED | INCONCLUSIVE
    confidence: float = 0.5
    uncertainty: float = 0.5
    supporting_evidence_ids: list[str] = field(default_factory=list)
    refuting_evidence_ids: list[str] = field(default_factory=list)
    rationale: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ContradictionRecord:
    """Detected disagreement between specialist conclusions, models, or observations."""

    contradiction_id: str
    challenge_id: str
    topic: str
    claim_a: dict[str, Any]
    claim_b: dict[str, Any]
    severity: str = "medium"  # low | medium | high
    resolution_status: str = "OPEN"  # OPEN | RESOLVED | ESCALATED
    resolution_note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TaskNode:
    """Dependency-aware task node in the challenge execution DAG."""

    task_id: str
    challenge_id: str
    title: str
    strategy: str
    specialist_id: str
    depends_on: list[str] = field(default_factory=list)
    status: str = "PENDING"  # PENDING | RUNNING | COMPLETED | BLOCKED | FAILED | VERIFIED | CANCELLED
    priority: int = 50
    depth: int = 0
    fingerprint: str = ""
    input_evidence_ids: list[str] = field(default_factory=list)
    output_evidence_ids: list[str] = field(default_factory=list)
    error: str = ""
    elapsed_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FlagCandidateAssessment:
    """Output of the Independent Verification Authority (never self-approved)."""

    candidate_value_masked: str
    candidate_sha256: str
    challenge_id: str
    proposer_specialist_id: str
    verifier_specialist_id: str
    verdict: VerificationVerdict
    confidence: float
    checks_passed: list[str] = field(default_factory=list)
    checks_failed: list[str] = field(default_factory=list)
    verification_strategy: str = ""
    reason: str = ""
    evidence_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["verdict"] = self.verdict.value
        return d


@dataclass
class ModelDecision:
    """Auditable model routing decision emitted by ModelRouter."""

    provider: str
    model: str
    tier: str
    profile: str
    reason: str
    estimated_cost_usd: float = 0.0
    context_window: int = 0
    fallback_chain: list[dict[str, str]] = field(default_factory=list)
    empirical_score: float = 0.0
    offline_fallback: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
