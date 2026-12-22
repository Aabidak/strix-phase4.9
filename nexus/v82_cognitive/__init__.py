"""
Hybrid STRIX v8.2 — Advanced Cognitive Intelligence and Reasoning Assurance Package.

All submodules are lazily exported via PEP 562 `__getattr__` so importing `nexus.v82_cognitive`
incurs zero heavy dependency overhead (Tree-sitter, Z3, DuckDB, OpenTelemetry remain unloaded
until explicitly invoked). All capabilities are strictly read-only and non-executing.
"""
from __future__ import annotations

import importlib
from typing import Any

__version__ = "8.2.1-rc1"

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "analyze_multilang_source": ("nexus.v82_cognitive.semantic_understanding", "analyze_multilang_source"),
    "SUPPORTED_LANGUAGES": ("nexus.v82_cognitive.semantic_understanding", "SUPPORTED_LANGUAGES"),
    "CognitiveReasoningEngine": ("nexus.v82_cognitive.logical_reasoning", "CognitiveReasoningEngine"),
    "REASONING_METHODOLOGIES": ("nexus.v82_cognitive.logical_reasoning", "REASONING_METHODOLOGIES"),
    "KnowledgeContextEngine": ("nexus.v82_cognitive.knowledge_context", "KnowledgeContextEngine"),
    "BoundedProjectMemory": ("nexus.v82_cognitive.knowledge_context", "BoundedProjectMemory"),
    "AnalyticalSkillRegistry": ("nexus.v82_cognitive.analytical_skills", "AnalyticalSkillRegistry"),
    "ANALYTICAL_SKILL_CONTRACTS": ("nexus.v82_cognitive.analytical_skills", "ANALYTICAL_SKILL_CONTRACTS"),
    "LocalQualityObserver": ("nexus.v82_cognitive.quality_observability", "LocalQualityObserver"),
    "run_comparative_benchmark": ("nexus.v82_cognitive.comparative_benchmark", "run_comparative_benchmark"),
    "create_v82_cognitive_router": ("nexus.v82_cognitive.api_router", "create_v82_cognitive_router"),
    "V82_COGNITIVE_CACHES": ("nexus.v82_cognitive.api_router", "V82_COGNITIVE_CACHES"),
}


def __getattr__(name: str) -> Any:
    if name in _LAZY_EXPORTS:
        mod_name, attr_name = _LAZY_EXPORTS[name]
        mod = importlib.import_module(mod_name)
        return getattr(mod, attr_name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = sorted(_LAZY_EXPORTS.keys())
