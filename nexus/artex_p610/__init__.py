"""
Hybrid STRIX Phase 6.10 — Clean-Room ARTEX-Inspired Visual Intelligence & Defensive Assurance.

All modules in this package are independently designed and implemented from scratch for
Hybrid STRIX (Python / SQLite read-only / FastAPI). Zero AGPL-3.0 source code, SQL DDL,
templates, prompts, or offensive execution subsystems from upstream ARTEX are copied or linked.
"""
from .defensive_guards import (
    redact_sensitive_payload,
    neutralize_csv_cell,
    safe_markdown_fence,
    sanitize_export_filename,
    strip_external_markdown_images,
    verify_bundle_manifest_ro,
    trim_process_heap_bounded,
)

__all__ = [
    "redact_sensitive_payload",
    "neutralize_csv_cell",
    "safe_markdown_fence",
    "sanitize_export_filename",
    "strip_external_markdown_images",
    "verify_bundle_manifest_ro",
    "trim_process_heap_bounded",
]
