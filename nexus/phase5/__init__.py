"""
STRIX Phase 5.0 — Advanced Security Reasoning and Intelligence Optimization.

Additive, native-first package preserving strix.real v1.8.0, safety/egress/scope
controls, existing databases, model routing, and all Phase 4.x guarantees.
"""

from __future__ import annotations

__version__ = "5.0.0"

from .security_relationship_graph import (
    NODE_TYPES as SRG_NODE_TYPES,
    SecurityRelationshipGraph,
)
from .epistemic_reasoning import (
    EPISTEMIC_STATES,
    EpistemicReasoningLedger,
    strip_private_cot_requests,
)
from .completion_and_bounty_gate import (
    BugBountyQualityGate,
    CompletionCoverageReconciler,
)

__all__ = [
    "__version__",
    "SRG_NODE_TYPES",
    "SecurityRelationshipGraph",
    "EPISTEMIC_STATES",
    "EpistemicReasoningLedger",
    "strip_private_cot_requests",
    "BugBountyQualityGate",
    "CompletionCoverageReconciler",
]
