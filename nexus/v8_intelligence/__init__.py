"""
Hybrid STRIX v8.0 — Application Intelligence, Security Knowledge, Evidence Validation & AI Reasoning Assurance.

Uses PEP 562 lazy module attribute exports so importing lightweight sub-modules (e.g., `api_router`
or `evidence_validator`) inside the live dashboard process does NOT eagerly load heavy scientific/AST
packages (`numpy`, `scipy`, `scikit-learn`, `astroid`, `networkx`) into dashboard RSS at boot.
"""
from __future__ import annotations

import importlib
from typing import Any

__version__ = "8.0.0"

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "V8_INTELLIGENCE_CACHES": ("nexus.v8_intelligence.api_router", "V8_INTELLIGENCE_CACHES"),
    "create_v8_intelligence_router": ("nexus.v8_intelligence.api_router", "create_v8_intelligence_router"),
    "ApplicationArchitectureReport": ("nexus.v8_intelligence.app_understanding", "ApplicationArchitectureReport"),
    "analyze_owned_repository": ("nexus.v8_intelligence.app_understanding", "analyze_owned_repository"),
    "parse_openapi_document": ("nexus.v8_intelligence.app_understanding", "parse_openapi_document"),
    "lint_openapi_spec_defensively": ("nexus.v8_intelligence.app_understanding", "lint_openapi_spec_defensively"),
    "audit_all_16_knowledge_bases_ro": ("nexus.v8_intelligence.knowledge_assurance", "audit_all_16_knowledge_bases_ro"),
    "validate_cve_v5_record": ("nexus.v8_intelligence.knowledge_assurance", "validate_cve_v5_record"),
    "validate_osv_advisory": ("nexus.v8_intelligence.knowledge_assurance", "validate_osv_advisory"),
    "build_isolated_enhanced_kb_copy": ("nexus.v8_intelligence.knowledge_assurance", "build_isolated_enhanced_kb_copy"),
    "GroundedKBRetriever": ("nexus.v8_intelligence.knowledge_assurance", "GroundedKBRetriever"),
    "CANONICAL_FIVE_STATES": ("nexus.v8_intelligence.evidence_validator", "CANONICAL_FIVE_STATES"),
    "OPENVEX_JUSTIFICATIONS": ("nexus.v8_intelligence.evidence_validator", "OPENVEX_JUSTIFICATIONS"),
    "DeterministicEvidenceGate": ("nexus.v8_intelligence.evidence_validator", "DeterministicEvidenceGate"),
    "compute_canonical_fingerprint": ("nexus.v8_intelligence.evidence_validator", "compute_canonical_fingerprint"),
    "validate_sarif_210_fragment": ("nexus.v8_intelligence.evidence_validator", "validate_sarif_210_fragment"),
    "AdvisoryReasoningPipeline": ("nexus.v8_intelligence.reasoning_evaluator", "AdvisoryReasoningPipeline"),
    "ReasoningEvaluationHarness": ("nexus.v8_intelligence.reasoning_evaluator", "ReasoningEvaluationHarness"),
    "wilson_ci": ("nexus.v8_intelligence.reasoning_evaluator", "wilson_ci"),
}

__all__ = ["__version__", *_LAZY_EXPORTS.keys()]


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod_name, attr_name = target
    mod = importlib.import_module(mod_name)
    val = getattr(mod, attr_name)
    globals()[name] = val
    return val
