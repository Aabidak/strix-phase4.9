"""STRIX Phase 5.4 — CTF Knowledge Mapping and Laboratory Reasoning Library.

Provides namespace-isolated, untrusted-data-hardened educational concept
ingestion, capability mapping, gated retrieval, and controlled reasoning
evaluation without mutating production STRIX knowledge bases or enabling
autonomous exploitation workflows.
"""

from __future__ import annotations

PHASE5_4_VERSION = "5.4.0"

from .ctf_edu_library import (
    APPROVED_REPOSITORIES,
    CANONICAL_CATEGORIES_18,
    ISOLATION_NAMESPACES_5,
    SECTION4_REQUIRED_FIELDS,
    SECTION6_QC_CATEGORIES_10,
    build_ctf_educational_library,
    neutralize_injection,
    neutralize_prompt_injection,
    sanitize_markdown,
    sanitize_untrusted_markdown,
    sanitize_untrusted_text,
    strip_prompt_injection,
)

__all__ = [
    "PHASE5_4_VERSION",
    "APPROVED_REPOSITORIES",
    "CANONICAL_CATEGORIES_18",
    "ISOLATION_NAMESPACES_5",
    "SECTION4_REQUIRED_FIELDS",
    "SECTION6_QC_CATEGORIES_10",
    "build_ctf_educational_library",
    "neutralize_prompt_injection",
    "strip_prompt_injection",
    "sanitize_untrusted_markdown",
    "sanitize_untrusted_text",
    "neutralize_injection",
    "sanitize_markdown",
]
