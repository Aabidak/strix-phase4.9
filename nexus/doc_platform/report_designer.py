#!/usr/bin/env python3
"""
Hybrid STRIX v8.2.2 — Premium Report Designer, Live Preview & Multi-Format Export Engine
========================================================================================
Integrates cleanly alongside Phase 6.6 `nexus/doc_platform/` without duplicating or
breaking existing `DOCUMENT_PROFILES` (10), `DOCUMENT_APPEARANCES` (5), `CanonicalReportSnapshot`,
`DocumentationLifecycleEngine`, or Ed25519 manifest signing.

Key Invariants:
  1. Strict Content-Presentation Separation: presentation settings (templates, colors, fonts,
     paper size, orientation, alignment, margins) NEVER mutate canonical finding IDs, severities,
     AG-12 verification statuses, evidence refs, timestamps, descriptions, or remediations.
  2. Genuine Preview-to-Export Parity: PDF preview renders the exact WeasyPrint PDF artifact
     streamed on final PDF download (`preview_pdf_sha256 == export_pdf_sha256`).
  3. Zero External Network / CDN Calls: offline WeasyPrint fetcher, inline SVG charts & thumbnails,
     sanitized Pillow-reencoded PNG logos only (SVG upload forbidden).
  4. Active Assessment Integrity: active/interrupted runs are explicitly stamped INTERIM / DRAFT
     and unverified findings are never promoted to confirmed.
  5. Bounded Resources: LRU preview cache (`maxsize=10`) with automatic temp-dir cleanup,
     obsolete-preview cancellation tokens, incremental single-page thumbnail rasterization,
     and zero extra permanent daemons.
"""
from __future__ import annotations

import atexit
import base64
import datetime as _dt
import hashlib
import html as _html
import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import zipfile
from collections import Counter, OrderedDict
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from nexus.doc_platform import CANONICAL_SCHEMA_VERSION, DOC_PLATFORM_VERSION, TEMPLATE_BUNDLE_VERSION
from nexus.doc_platform.canonical_snapshot import (
    CanonicalEvidenceRef,
    CanonicalFindingRecord,
    CanonicalReportSnapshot,
    build_canonical_snapshot,
)
from nexus.doc_platform.pdf_renderer import (
    DOCUMENT_PROFILES,
    _atomic_write_bytes,
    _offline_url_fetcher,
    _render_reportlab_fallback_pdf,
    build_horizontal_bar_svg,
    sanitize_svg_fragment,
    stamp_and_verify_pdf,
)
from nexus.doc_platform.storage_and_index import (
    _atomic_write_text,
    build_and_sign_document_manifest,
    safe_resolve_under,
)
from nexus.enterprise_p65.compliance_and_risk import export_report_to_sarif_210
from nexus.enterprise_p65.evidence_assurance import Ed25519KeyManager
from nexus.enterprise_p65.rbac_and_audit import redact_text_with_hash_tag

from nexus.doc_platform.lifecycle_engine import _default_doc_state_root, _default_key_dir

REPORT_DESIGNER_VERSION = "8.2.2"
STRIX_HOME = Path(
    os.path.expanduser(
        os.environ.get("STRIX_CTF_HOME")
        or (
            ""
            if "/.strix" in (os.environ.get("STRIX_HOME") or "")
            or (os.environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix")
            else (os.environ.get("STRIX_HOME") or "")
        )
        or str(Path(__file__).resolve().parent.parent.parent)
    )
)
_HEX_COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")
_SAFE_SLUG_RE = re.compile(r"^[A-Za-z0-9._-]{1,80}$")

# ---------------------------------------------------------------------------
# 10 Genuinely Distinct Production-Quality Report Templates (Section 2)
# ---------------------------------------------------------------------------
REPORT_DESIGNER_TEMPLATES: dict[str, dict[str, Any]] = {
    "enterprise_executive": {
        "id": "enterprise_executive",
        "number": "01",
        "name": "Enterprise Executive",
        "tagline": "Boardroom corporate clarity — navy vertical band, crisp white paper, corporate blue hierarchy.",
        "is_dark": False,
        "cover_layout": "left_band",
        "table_style": "corporate_band",
        "header_style": "top_rule",
        "primary": "#0F2544",
        "accent": "#1D5FD1",
        "bg": "#FFFFFF",
        "surface": "#F3F6FB",
        "border": "#CBD5E1",
        "text": "#132033",
        "muted": "#4B5D76",
        "font_heading": "'Liberation Sans', 'DejaVu Sans', Arial, sans-serif",
        "font_body": "'Liberation Sans', 'DejaVu Sans', Arial, sans-serif",
        "font_mono": "'DejaVu Sans Mono', 'Liberation Mono', monospace",
        "docx_font": "Calibri",
        "base_size_pt": 10.0,
        "line_height": 1.45,
        "section_gap_mm": 6,
    },
    "obsidian_security": {
        "id": "obsidian_security",
        "number": "02",
        "name": "Obsidian Security",
        "tagline": "Dark-canvas security engineering brief — charcoal surfaces, deep black paper, electric cyan accents.",
        "is_dark": True,
        "cover_layout": "dark_telemetry",
        "table_style": "dark_hairline",
        "header_style": "cyan_bar",
        "primary": "#0C111A",
        "accent": "#22D3EE",
        "bg": "#0F1623",
        "surface": "#162032",
        "border": "#26364F",
        "text": "#E6EEF8",
        "muted": "#94A7C2",
        "font_heading": "'DejaVu Sans', 'Liberation Sans', sans-serif",
        "font_body": "'DejaVu Sans', 'Liberation Sans', sans-serif",
        "font_mono": "'DejaVu Sans Mono', monospace",
        "docx_font": "Consolas",
        "base_size_pt": 9.8,
        "line_height": 1.44,
        "section_gap_mm": 6,
    },
    "crimson_red_team": {
        "id": "crimson_red_team",
        "number": "03",
        "name": "Crimson Red Team",
        "tagline": "Adversarial operations dossier — white paper, deep crimson top banner, sharp red severity rail.",
        "is_dark": False,
        "cover_layout": "crimson_banner",
        "table_style": "bordered_compact",
        "header_style": "crimson_stripe",
        "primary": "#7F1D1D",
        "accent": "#DC2626",
        "bg": "#FFFFFF",
        "surface": "#FDF2F2",
        "border": "#E5C6C6",
        "text": "#1C1414",
        "muted": "#614A4A",
        "font_heading": "'Liberation Sans', 'DejaVu Sans', sans-serif",
        "font_body": "'Liberation Sans', 'DejaVu Sans', sans-serif",
        "font_mono": "'DejaVu Sans Mono', monospace",
        "docx_font": "Arial",
        "base_size_pt": 9.8,
        "line_height": 1.40,
        "section_gap_mm": 5,
    },
    "emerald_assurance": {
        "id": "emerald_assurance",
        "number": "04",
        "name": "Emerald Assurance",
        "tagline": "Audit & compliance attestation — forest green seal frame, emerald accents, calm serif headings.",
        "is_dark": False,
        "cover_layout": "assurance_seal",
        "table_style": "mint_zebra",
        "header_style": "double_rule",
        "primary": "#0B3B2E",
        "accent": "#059669",
        "bg": "#FFFFFF",
        "surface": "#F0F9F5",
        "border": "#BFDCD1",
        "text": "#11241E",
        "muted": "#45645A",
        "font_heading": "'Liberation Serif', 'DejaVu Serif', Georgia, serif",
        "font_body": "'Liberation Sans', 'DejaVu Sans', sans-serif",
        "font_mono": "'DejaVu Sans Mono', monospace",
        "docx_font": "Georgia",
        "base_size_pt": 10.0,
        "line_height": 1.48,
        "section_gap_mm": 6,
    },
    "platinum_consulting": {
        "id": "platinum_consulting",
        "number": "05",
        "name": "Platinum Consulting",
        "tagline": "Advisory broadsheet aesthetic — generous whitespace, graphite typography, silver editorial rules.",
        "is_dark": False,
        "cover_layout": "editorial_broadsheet",
        "table_style": "minimal_rules",
        "header_style": "thin_silver",
        "primary": "#272B33",
        "accent": "#64748B",
        "bg": "#FFFFFF",
        "surface": "#F6F7F9",
        "border": "#D6DAE2",
        "text": "#1E222A",
        "muted": "#5E6675",
        "font_heading": "'Liberation Sans', 'DejaVu Sans', sans-serif",
        "font_body": "'Liberation Sans', 'DejaVu Sans', sans-serif",
        "font_mono": "'DejaVu Sans Mono', monospace",
        "docx_font": "Calibri",
        "base_size_pt": 10.2,
        "line_height": 1.52,
        "section_gap_mm": 7,
    },
    "royal_intelligence": {
        "id": "royal_intelligence",
        "number": "06",
        "name": "Royal Intelligence",
        "tagline": "Threat & security intelligence brief — split indigo sidebar cover, violet structural markers, crisp white.",
        "is_dark": False,
        "cover_layout": "split_dossier",
        "table_style": "indigo_header",
        "header_style": "indigo_tag",
        "primary": "#1E1B4B",
        "accent": "#6D28D9",
        "bg": "#FFFFFF",
        "surface": "#F5F3FF",
        "border": "#D4CCEE",
        "text": "#191636",
        "muted": "#544F7A",
        "font_heading": "'Liberation Sans', 'DejaVu Sans', sans-serif",
        "font_body": "'Liberation Sans', 'DejaVu Sans', sans-serif",
        "font_mono": "'DejaVu Sans Mono', monospace",
        "docx_font": "Calibri",
        "base_size_pt": 10.0,
        "line_height": 1.46,
        "section_gap_mm": 6,
    },
    "midnight_gold": {
        "id": "midnight_gold",
        "number": "07",
        "name": "Midnight Gold",
        "tagline": "Private executive monograph — deep black charcoal canvas, restrained metallic gold rules, classic serif titles.",
        "is_dark": True,
        "cover_layout": "midnight_monograph",
        "table_style": "dark_gold_rules",
        "header_style": "gold_hairline",
        "primary": "#0E1014",
        "accent": "#C5A059",
        "bg": "#111318",
        "surface": "#181C24",
        "border": "#332E24",
        "text": "#EDEAE2",
        "muted": "#A39D8E",
        "font_heading": "'Liberation Serif', 'DejaVu Serif', Georgia, serif",
        "font_body": "'Liberation Sans', 'DejaVu Sans', sans-serif",
        "font_mono": "'DejaVu Sans Mono', monospace",
        "docx_font": "Georgia",
        "base_size_pt": 10.2,
        "line_height": 1.50,
        "section_gap_mm": 7,
    },
    "azure_technical": {
        "id": "azure_technical",
        "number": "08",
        "name": "Azure Technical",
        "tagline": "Engineering specification format — navy document-control grid, azure blue accents, dense key/value dossiers.",
        "is_dark": False,
        "cover_layout": "engineering_spec",
        "table_style": "spec_grid",
        "header_style": "azure_spec",
        "primary": "#0C2340",
        "accent": "#0284C7",
        "bg": "#FFFFFF",
        "surface": "#F0F7FC",
        "border": "#BDD6EA",
        "text": "#0F1E30",
        "muted": "#455E78",
        "font_heading": "'DejaVu Sans', 'Liberation Sans', sans-serif",
        "font_body": "'DejaVu Sans', 'Liberation Sans', sans-serif",
        "font_mono": "'DejaVu Sans Mono', monospace",
        "docx_font": "Segoe UI",
        "base_size_pt": 9.5,
        "line_height": 1.38,
        "section_gap_mm": 5,
    },
    "forensic_evidence": {
        "id": "forensic_evidence",
        "number": "09",
        "name": "Forensic Evidence",
        "tagline": "Chain-of-custody legal ledger — warm archival paper, graphite ink, amber custody stamps & hash tables.",
        "is_dark": False,
        "cover_layout": "forensic_ledger",
        "table_style": "archival_boxed",
        "header_style": "amber_ledger",
        "primary": "#1F2328",
        "accent": "#B45309",
        "bg": "#FAF8F3",
        "surface": "#F2EDE1",
        "border": "#D4C9B4",
        "text": "#1C1A16",
        "muted": "#5C5446",
        "font_heading": "'DejaVu Sans Mono', 'Liberation Mono', monospace",
        "font_body": "'Liberation Sans', 'DejaVu Sans', sans-serif",
        "font_mono": "'DejaVu Sans Mono', monospace",
        "docx_font": "Courier New",
        "base_size_pt": 9.6,
        "line_height": 1.42,
        "section_gap_mm": 5,
    },
    "minimal_academic": {
        "id": "minimal_academic",
        "number": "10",
        "name": "Minimal Academic",
        "tagline": "Monochrome LaTeX-inspired print monograph — pure black on white, classic serif, booktabs tables.",
        "is_dark": False,
        "cover_layout": "academic_monochrome",
        "table_style": "booktabs",
        "header_style": "academic_minimal",
        "primary": "#111111",
        "accent": "#333333",
        "bg": "#FFFFFF",
        "surface": "#F9F9F9",
        "border": "#CCCCCC",
        "text": "#111111",
        "muted": "#555555",
        "font_heading": "'Liberation Serif', 'DejaVu Serif', 'Times New Roman', serif",
        "font_body": "'Liberation Serif', 'DejaVu Serif', 'Times New Roman', serif",
        "font_mono": "'DejaVu Sans Mono', monospace",
        "docx_font": "Times New Roman",
        "base_size_pt": 10.5,
        "line_height": 1.50,
        "section_gap_mm": 6,
    },
}

FONT_FAMILY_STACKS: dict[str, tuple[str, str, str]] = {
    "template_default": ("", "", ""),
    "sans": (
        "'Liberation Sans', 'DejaVu Sans', Arial, sans-serif",
        "'Liberation Sans', 'DejaVu Sans', Arial, sans-serif",
        "Calibri",
    ),
    "serif": (
        "'Liberation Serif', 'DejaVu Serif', Georgia, serif",
        "'Liberation Serif', 'DejaVu Serif', Georgia, serif",
        "Georgia",
    ),
    "mono": (
        "'DejaVu Sans Mono', 'Liberation Mono', monospace",
        "'DejaVu Sans Mono', 'Liberation Mono', monospace",
        "Consolas",
    ),
    "humanist": (
        "'DejaVu Sans', 'Liberation Sans', sans-serif",
        "'Liberation Serif', 'DejaVu Serif', Georgia, serif",
        "Segoe UI",
    ),
}

PAPER_DIMENSIONS_MM: dict[str, tuple[float, float]] = {
    "A4": (210.0, 297.0),
    "A3": (297.0, 420.0),
    "Letter": (215.9, 279.4),
}

SEV_ORDER = ("critical", "high", "medium", "low", "info")
VER_ORDER = ("confirmed", "unverified", "inconclusive", "false_positive", "interrupted_review")
SEV_PALETTE_LIGHT = {"critical": "#B91C1C", "high": "#C2410C", "medium": "#B45309", "low": "#1D4ED8", "info": "#475569"}
SEV_PALETTE_DARK = {"critical": "#F87171", "high": "#FB923C", "medium": "#FBBF24", "low": "#60A5FA", "info": "#94A3B8"}


# ---------------------------------------------------------------------------
# Pydantic Configuration & Request Models
# ---------------------------------------------------------------------------
class ReportDesignConfig(BaseModel):
    """Strictly presentation & selection configuration — NEVER alters canonical finding truth."""

    model_config = ConfigDict(extra="ignore")

    template_id: str = "enterprise_executive"
    profile_id: str = "complete_technical"
    selected_finding_ids: list[str] | None = None
    severity_filter: list[str] = Field(default_factory=lambda: list(SEV_ORDER))
    verification_filter: list[str] = Field(default_factory=lambda: list(VER_ORDER))

    # Visual styling overrides (empty = template default)
    primary_color: str = ""
    secondary_color: str = ""
    accent_color: str = ""
    background_color: str = ""
    text_color: str = ""
    font_family: str = "template_default"
    font_size_pt: float = Field(default=10.0, ge=8.0, le=14.0)
    heading_align: str = "left"
    paragraph_align: str = "left"
    table_align: str = "left"
    chart_style: str = "horizontal_bar"

    # Page geometry
    paper_size: str = "A4"
    orientation: str = "portrait"
    margin_mm: float = Field(default=18.0, ge=10.0, le=35.0)
    line_spacing: float = Field(default=1.45, ge=1.15, le=1.9)

    # Branding & cover
    organization_name: str = Field(default="Hybrid STRIX Security Assurance", max_length=240)
    client_name: str = Field(default="", max_length=240)
    report_title_override: str = Field(default="", max_length=240)
    report_subtitle_override: str = Field(default="", max_length=320)
    confidentiality_label: str = Field(default="", max_length=160)
    logo_id: str = Field(default="", max_length=80)
    logo_placement: str = "cover_left"

    # Section toggles
    show_cover_page: bool = True
    show_toc: bool = True
    show_charts: bool = True
    show_poc_section: bool = True
    show_evidence_appendix: bool = True
    show_remediation_section: bool = True
    show_page_numbers: bool = True
    show_header: bool = True
    show_footer: bool = True
    header_text: str = Field(default="", max_length=240)
    footer_text: str = Field(default="", max_length=240)

    # Scalability control (all findings ALWAYS stay in Master Register; caps full dossier cards for huge 500–1000 runs)
    max_detailed_findings: int = Field(default=250, ge=10, le=1000)

    @field_validator("template_id")
    @classmethod
    def _val_template(cls, v: str) -> str:
        return v if v in REPORT_DESIGNER_TEMPLATES else "enterprise_executive"

    @field_validator("profile_id")
    @classmethod
    def _val_profile(cls, v: str) -> str:
        return v if v in DOCUMENT_PROFILES else "complete_technical"

    @field_validator("primary_color", "secondary_color", "accent_color", "background_color", "text_color")
    @classmethod
    def _val_hex(cls, v: str) -> str:
        s = str(v or "").strip()
        if not s:
            return ""
        if not _HEX_COLOR_RE.match(s):
            raise ValueError(f"Invalid HEX color: {s!r} (expected #RRGGBB)")
        return s.upper()

    @field_validator("font_family")
    @classmethod
    def _val_font(cls, v: str) -> str:
        return v if v in FONT_FAMILY_STACKS else "template_default"

    @field_validator("heading_align", "table_align")
    @classmethod
    def _val_halign(cls, v: str) -> str:
        return v if v in ("left", "center", "right") else "left"

    @field_validator("paragraph_align")
    @classmethod
    def _val_palign(cls, v: str) -> str:
        return v if v in ("left", "justify", "center", "right") else "left"

    @field_validator("logo_placement")
    @classmethod
    def _val_logo_place(cls, v: str) -> str:
        return v if v in ("cover_left", "cover_center", "cover_right", "cover_and_header", "header_only") else "cover_left"

    @field_validator("chart_style")
    @classmethod
    def _val_chart_style(cls, v: str) -> str:
        return v if v in ("horizontal_bar", "stacked_pill", "compact_grid") else "horizontal_bar"

    @field_validator("selected_finding_ids")
    @classmethod
    def _val_sel_ids(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return None
        return [str(x)[:120] for x in v[:5000]]

    @field_validator("paper_size")
    @classmethod
    def _val_paper(cls, v: str) -> str:
        return v if v in PAPER_DIMENSIONS_MM else "A4"

    @field_validator("orientation")
    @classmethod
    def _val_orient(cls, v: str) -> str:
        return v if v in ("portrait", "landscape") else "portrait"

    @field_validator("logo_id")
    @classmethod
    def _val_logo_id(cls, v: str) -> str:
        s = str(v or "").strip()
        if not s:
            return ""
        if not _SAFE_SLUG_RE.match(s):
            raise ValueError("Invalid logo_id")
        return s


def _utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat()


_MD_FENCE_LINE_RE = re.compile(r"(?m)^[ \t]*```[A-Za-z0-9_.+-]*[ \t]*\r?\n?")
_INLINE_CODE_RE = re.compile(r"`([^`\n]{1,240})`")
_INLINE_BOLD_RE = re.compile(r"\*\*([^*\n]{1,180})\*\*")


def _esc(v: Any) -> str:
    return _html.escape(str(v if v is not None else ""))


def _strip_md_fences(v: Any) -> str:
    """Strip Markdown triple-backtick fence markers for clean presentation inside code/evidence blocks."""
    txt = str(v or "")
    if "```" not in txt:
        return txt.strip()
    cleaned = _MD_FENCE_LINE_RE.sub("", txt)
    return cleaned.strip()


def _prose_html(v: Any) -> str:
    """Escape HTML first (strict XSS safety), then format inline `code` and **bold** spans cleanly."""
    s = _esc(v)
    if "`" in s:
        s = _INLINE_CODE_RE.sub(r'<code class="inline-code">\1</code>', s)
    if "**" in s:
        s = _INLINE_BOLD_RE.sub(r"<strong>\1</strong>", s)
    return s


_RD_FLAG_RE = re.compile(r"\b((?:(?i:ctf|flag|htb|thm|picoctf|strix|fl4g)|[A-Z][A-Z0-9_-]{1,15}))\{([^\s{};\"']{3,180})\}")


def _mask_rd_flags(text: str) -> str:
    if "{" not in text:
        return text
    def _repl(m: re.Match[str]) -> str:
        prefix, body = m.group(1), m.group(2)
        if body.startswith("[REDACTED") or "***" in body or prefix.lower() in ("http", "https"):
            return m.group(0)
        return f"CTF{{[REDACTED:{hashlib.sha256(body.encode('utf-8', errors='ignore')).hexdigest()[:8]}]}}"
    return _RD_FLAG_RE.sub(_repl, text)


def _red(v: Any, max_len: int = 4000) -> str:
    txt = str(v or "")
    if not txt:
        return ""
    try:
        res = redact_text_with_hash_tag(txt)
        txt = res[0] if isinstance(res, tuple) else str(res)
        txt = _mask_rd_flags(txt)
    except Exception:
        return "[REDACTED_SANITIZER_ERROR]"
    if max_len > 0 and len(txt) > max_len:
        return txt[:max_len] + "…"
    return txt


def _redact_json_obj(obj: Any) -> Any:
    """Recursively redact secret strings inside a JSON-serializable structure without breaking JSON syntax."""
    if isinstance(obj, str):
        return _red(obj, max_len=0)
    if isinstance(obj, list):
        return [_redact_json_obj(x) for x in obj]
    if isinstance(obj, dict):
        return {str(k): _redact_json_obj(v) for k, v in obj.items()}
    return obj


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for ch in iter(lambda: fh.read(65536), b""):
            h.update(ch)
    return h.hexdigest()


def _doc_state_root() -> Path:
    return _default_doc_state_root()


# ---------------------------------------------------------------------------
# Template Cover Thumbnails (Inline SVG — Lazy-Loaded, Zero External Assets)
# ---------------------------------------------------------------------------
def build_template_thumbnail_svg(template_id: str) -> str:
    t = REPORT_DESIGNER_TEMPLATES.get(template_id, REPORT_DESIGNER_TEMPLATES["enterprise_executive"])
    bg = t["bg"]
    pri = t["primary"]
    acc = t["accent"]
    surf = t["surface"]
    brd = t["border"]
    txt = t["text"]
    mut = t["muted"]
    cl = t["cover_layout"]

    inner = ""
    if cl == "left_band":
        inner = (
            f'<rect x="0" y="0" width="28" height="196" fill="{pri}"/>'
            f'<rect x="28" y="0" width="3" height="196" fill="{acc}"/>'
            f'<rect x="42" y="34" width="76" height="8" rx="2" fill="{pri}"/>'
            f'<rect x="42" y="48" width="54" height="5" rx="1.5" fill="{acc}"/>'
            f'<rect x="42" y="68" width="84" height="28" rx="3" fill="{surf}" stroke="{brd}"/>'
            f'<rect x="42" y="110" width="84" height="6" rx="1" fill="{pri}" opacity="0.8"/>'
            f'<rect x="42" y="122" width="84" height="4" rx="1" fill="{mut}" opacity="0.45"/>'
            f'<rect x="42" y="131" width="70" height="4" rx="1" fill="{mut}" opacity="0.45"/>'
        )
    elif cl == "dark_telemetry":
        inner = (
            f'<rect x="0" y="0" width="140" height="36" fill="{surf}"/>'
            f'<line x1="0" y1="36" x2="140" y2="36" stroke="{acc}" stroke-width="2"/>'
            f'<rect x="14" y="12" width="58" height="6" rx="1.5" fill="{acc}"/>'
            f'<rect x="14" y="50" width="96" height="9" rx="2" fill="{txt}"/>'
            f'<rect x="14" y="66" width="32" height="22" rx="3" fill="{surf}" stroke="{acc}"/>'
            f'<rect x="54" y="66" width="32" height="22" rx="3" fill="{surf}" stroke="{brd}"/>'
            f'<rect x="94" y="66" width="32" height="22" rx="3" fill="{surf}" stroke="{brd}"/>'
            f'<rect x="14" y="102" width="112" height="60" rx="3" fill="{surf}" stroke="{brd}"/>'
        )
    elif cl == "crimson_banner":
        inner = (
            f'<rect x="0" y="0" width="140" height="58" fill="{pri}"/>'
            f'<rect x="0" y="58" width="140" height="4" fill="{acc}"/>'
            f'<rect x="14" y="16" width="76" height="8" rx="1.5" fill="#FFFFFF"/>'
            f'<rect x="14" y="30" width="52" height="4" rx="1" fill="#FCA5A5"/>'
            f'<rect x="14" y="76" width="4" height="38" fill="{acc}"/>'
            f'<rect x="24" y="78" width="92" height="6" rx="1" fill="{txt}"/>'
            f'<rect x="24" y="90" width="82" height="4" rx="1" fill="{mut}" opacity="0.5"/>'
            f'<rect x="14" y="128" width="112" height="44" rx="2" fill="{surf}" stroke="{brd}"/>'
        )
    elif cl == "assurance_seal":
        inner = (
            f'<rect x="8" y="8" width="124" height="180" rx="4" fill="none" stroke="{pri}" stroke-width="1.5"/>'
            f'<circle cx="70" cy="40" r="14" fill="{surf}" stroke="{acc}" stroke-width="2"/>'
            f'<rect x="30" y="66" width="80" height="7" rx="1.5" fill="{pri}"/>'
            f'<rect x="40" y="78" width="60" height="4" rx="1" fill="{acc}"/>'
            f'<rect x="20" y="96" width="100" height="14" fill="{pri}"/>'
            f'<rect x="20" y="114" width="100" height="12" fill="{surf}"/>'
            f'<rect x="20" y="130" width="100" height="12" fill="{bg}" stroke="{brd}"/>'
            f'<rect x="20" y="146" width="100" height="12" fill="{surf}"/>'
        )
    elif cl == "editorial_broadsheet":
        inner = (
            f'<line x1="16" y1="22" x2="124" y2="22" stroke="{pri}" stroke-width="2"/>'
            f'<rect x="16" y="34" width="88" height="10" rx="1" fill="{pri}"/>'
            f'<rect x="16" y="50" width="62" height="5" rx="1" fill="{acc}"/>'
            f'<line x1="16" y1="68" x2="124" y2="68" stroke="{brd}" stroke-width="1"/>'
            f'<rect x="16" y="80" width="48" height="32" fill="{surf}"/>'
            f'<rect x="74" y="80" width="50" height="32" fill="{surf}"/>'
            f'<line x1="16" y1="126" x2="124" y2="126" stroke="{pri}" stroke-width="1"/>'
            f'<rect x="16" y="134" width="108" height="4" fill="{mut}" opacity="0.45"/>'
            f'<rect x="16" y="144" width="96" height="4" fill="{mut}" opacity="0.45"/>'
        )
    elif cl == "split_dossier":
        inner = (
            f'<rect x="0" y="0" width="46" height="196" fill="{pri}"/>'
            f'<rect x="10" y="24" width="26" height="6" rx="1" fill="{acc}"/>'
            f'<rect x="10" y="38" width="24" height="3" rx="1" fill="#C4B5FD"/>'
            f'<rect x="10" y="146" width="26" height="24" rx="2" fill="{acc}" opacity="0.35"/>'
            f'<rect x="56" y="28" width="70" height="9" rx="1.5" fill="{pri}"/>'
            f'<rect x="56" y="44" width="52" height="5" rx="1" fill="{acc}"/>'
            f'<rect x="56" y="64" width="72" height="28" rx="3" fill="{surf}" stroke="{brd}"/>'
            f'<rect x="56" y="106" width="72" height="54" rx="3" fill="{bg}" stroke="{brd}"/>'
        )
    elif cl == "midnight_monograph":
        inner = (
            f'<rect x="10" y="10" width="120" height="176" fill="none" stroke="{acc}" stroke-width="1"/>'
            f'<rect x="14" y="14" width="112" height="168" fill="none" stroke="{acc}" stroke-width="0.4" opacity="0.6"/>'
            f'<line x1="42" y1="42" x2="98" y2="42" stroke="{acc}" stroke-width="1.2"/>'
            f'<rect x="26" y="54" width="88" height="8" rx="1" fill="{txt}"/>'
            f'<rect x="38" y="68" width="64" height="4" rx="1" fill="{acc}"/>'
            f'<rect x="24" y="92" width="92" height="64" rx="2" fill="{surf}" stroke="{brd}"/>'
        )
    elif cl == "engineering_spec":
        inner = (
            f'<rect x="12" y="14" width="116" height="24" fill="{pri}"/>'
            f'<rect x="18" y="22" width="64" height="6" fill="#FFFFFF"/>'
            f'<rect x="12" y="42" width="116" height="28" fill="{surf}" stroke="{brd}"/>'
            f'<line x1="68" y1="42" x2="68" y2="70" stroke="{brd}"/>'
            f'<rect x="12" y="80" width="116" height="10" fill="{acc}" opacity="0.18" stroke="{acc}"/>'
            f'<rect x="12" y="96" width="116" height="72" fill="{bg}" stroke="{brd}"/>'
            f'<line x1="12" y1="114" x2="128" y2="114" stroke="{brd}"/>'
            f'<line x1="12" y1="132" x2="128" y2="132" stroke="{brd}"/>'
            f'<line x1="12" y1="150" x2="128" y2="150" stroke="{brd}"/>'
        )
    elif cl == "forensic_ledger":
        inner = (
            f'<rect x="10" y="12" width="120" height="172" fill="none" stroke="{pri}" stroke-width="1.2"/>'
            f'<rect x="10" y="12" width="120" height="22" fill="{surf}" stroke="{pri}"/>'
            f'<rect x="18" y="20" width="54" height="5" fill="{acc}"/>'
            f'<rect x="18" y="46" width="96" height="7" fill="{pri}"/>'
            f'<rect x="18" y="62" width="104" height="32" fill="{surf}" stroke="{acc}" stroke-dasharray="3,2"/>'
            f'<rect x="18" y="106" width="104" height="62" fill="{bg}" stroke="{brd}"/>'
            f'<line x1="18" y1="122" x2="122" y2="122" stroke="{brd}"/>'
            f'<line x1="18" y1="138" x2="122" y2="138" stroke="{brd}"/>'
        )
    else:  # academic_monochrome
        inner = (
            f'<line x1="18" y1="26" x2="122" y2="26" stroke="{pri}" stroke-width="1.8"/>'
            f'<rect x="26" y="38" width="88" height="7" fill="{pri}"/>'
            f'<rect x="40" y="50" width="60" height="4" fill="{mut}"/>'
            f'<line x1="18" y1="64" x2="122" y2="64" stroke="{pri}" stroke-width="0.8"/>'
            f'<rect x="22" y="76" width="96" height="4" fill="{mut}" opacity="0.55"/>'
            f'<rect x="22" y="85" width="90" height="4" fill="{mut}" opacity="0.55"/>'
            f'<line x1="18" y1="106" x2="122" y2="106" stroke="{pri}" stroke-width="1.5"/>'
            f'<line x1="18" y1="120" x2="122" y2="120" stroke="{pri}" stroke-width="0.6"/>'
            f'<line x1="18" y1="158" x2="122" y2="158" stroke="{pri}" stroke-width="1.5"/>'
        )

    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 140 196" width="140" height="196" '
        f'role="img" aria-label="{_esc(t["name"])} report template preview">'
        f'<rect width="140" height="196" rx="4" fill="{bg}" stroke="{brd}"/>'
        f'{inner}'
        f'<text x="128" y="186" text-anchor="end" fill="{mut}" font-size="8" font-family="monospace">{_esc(t["number"])}</text>'
        f'</svg>'
    )


def list_designer_templates(*, include_thumbnails: bool = True) -> list[dict[str, Any]]:
    out = []
    for tid, t in REPORT_DESIGNER_TEMPLATES.items():
        row = {
            "id": tid,
            "number": t["number"],
            "name": t["name"],
            "tagline": t["tagline"],
            "is_dark": bool(t["is_dark"]),
            "cover_layout": t["cover_layout"],
            "table_style": t["table_style"],
            "palette": {
                "primary": t["primary"],
                "accent": t["accent"],
                "bg": t["bg"],
                "surface": t["surface"],
                "border": t["border"],
                "text": t["text"],
                "muted": t["muted"],
            },
            "base_size_pt": t["base_size_pt"],
            "line_height": t["line_height"],
        }
        if include_thumbnails:
            row["thumbnail_svg"] = build_template_thumbnail_svg(tid)
        out.append(row)
    return out


# ---------------------------------------------------------------------------
# Safe Logo Upload & Sanitization (PNG/JPEG/WebP only — Zero SVG/XSS/SSRF!)
# ---------------------------------------------------------------------------
def _logos_dir() -> Path:
    d = _doc_state_root() / "designer_logos"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except Exception:
        pass
    return d


def save_validated_logo(filename: str, raw_bytes: bytes) -> dict[str, Any]:
    """Validate and re-encode an uploaded branding logo as a clean PNG (strips EXIF, blocks SVG/polyglots)."""
    from PIL import Image

    if not raw_bytes or len(raw_bytes) > 2 * 1024 * 1024:
        raise ValueError("Logo file must be non-empty and <= 2 MiB.")
    ext = Path(str(filename or "")).suffix.lower()
    if ext in (".svg", ".svgz", ".html", ".htm", ".xml", ".js"):
        raise ValueError("SVG/scripted logo formats are prohibited; upload PNG, JPEG, or WebP.")
    head = raw_bytes[:64].lstrip().lower()
    if head.startswith((b"<svg", b"<?xml", b"<!doctype", b"<html", b"<script")):
        raise ValueError("XML/SVG/HTML payloads are prohibited for logo uploads.")

    try:
        img = Image.open(io.BytesIO(raw_bytes))
        fmt = (img.format or "").upper()
        if fmt not in ("PNG", "JPEG", "WEBP"):
            raise ValueError(f"Unsupported image format: {fmt!r}. Only PNG, JPEG, and WebP are permitted.")
        img.verify()
        # Re-open cleanly to re-encode pixels (strips EXIF, comments, polyglot tails)
        img2 = Image.open(io.BytesIO(raw_bytes))
        if img2.width > 4096 or img2.height > 4096:
            raise ValueError("Logo image dimensions exceed maximum 4096x4096.")
        img2 = img2.convert("RGBA")
        img2.thumbnail((480, 160))
        out_buf = io.BytesIO()
        img2.save(out_buf, format="PNG", optimize=True)
        clean_png = out_buf.getvalue()
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError(f"Invalid or corrupted image file: {exc}") from exc

    digest = _sha256_bytes(clean_png)[:16]
    logo_id = f"logo_{digest}"
    out_path = safe_resolve_under(_logos_dir(), f"{logo_id}.png")
    _atomic_write_bytes(out_path, clean_png, mode=0o600)
    # Cap designer_logos/ directory to 32 most recent PNGs to prevent unbounded disk growth
    try:
        ldir = _logos_dir()
        existing_logos = sorted(ldir.glob("logo_*.png"), key=lambda p: p.stat().st_mtime, reverse=True)
        for old_p in existing_logos[32:]:
            if old_p != out_path:
                old_p.unlink(missing_ok=True)
    except OSError:
        pass
    return {
        "logo_id": logo_id,
        "format": "PNG",
        "width": img2.width,
        "height": img2.height,
        "size_bytes": len(clean_png),
        "sha256": _sha256_bytes(clean_png),
        "data_uri": "data:image/png;base64," + base64.b64encode(clean_png).decode("ascii"),
    }


def load_logo_info(logo_id: str) -> dict[str, Any] | None:
    lid = str(logo_id or "").strip()
    if not lid or not _SAFE_SLUG_RE.match(lid):
        return None
    try:
        fp = safe_resolve_under(_logos_dir(), f"{lid}.png")
    except Exception:
        return None
    if not fp.is_file():
        return None
    raw = fp.read_bytes()
    return {
        "logo_id": lid,
        "path": fp,
        "sha256": _sha256_bytes(raw),
        "data_uri": "data:image/png;base64," + base64.b64encode(raw).decode("ascii"),
    }


# ---------------------------------------------------------------------------
# Custom Design Presets Store (Save, Rename, Duplicate, Delete / Reset)
# ---------------------------------------------------------------------------
class DesignPresetStore:
    def __init__(self, state_root: Path | None = None) -> None:
        self._root = state_root or _doc_state_root()
        self._path = self._root / "designer_presets.json"
        self._lock = threading.Lock()

    def _load_unlocked(self) -> list[dict[str, Any]]:
        if not self._path.is_file():
            return []
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
            return list(data) if isinstance(data, list) else []
        except Exception:
            return []

    def _save_unlocked(self, items: list[dict[str, Any]]) -> None:
        self._root.mkdir(parents=True, exist_ok=True)
        _atomic_write_text(self._path, json.dumps(items[:64], indent=2), mode=0o600)

    def list_presets(self) -> list[dict[str, Any]]:
        with self._lock:
            return self._load_unlocked()

    def save_preset(self, name: str, config: ReportDesignConfig, *, preset_id: str = "") -> dict[str, Any]:
        clean_name = _red(name, max_len=80).strip() or "Custom Report Preset"
        now = _utc_now()
        with self._lock:
            items = self._load_unlocked()
            pid = preset_id.strip() if (preset_id and _SAFE_SLUG_RE.match(preset_id.strip())) else f"preset_{uuid.uuid4().hex[:10]}"
            cfg_dict = config.model_dump()
            # Never persist project-specific finding IDs inside reusable style presets
            cfg_dict["selected_finding_ids"] = None
            existing = next((x for x in items if x.get("preset_id") == pid), None)
            if existing is not None:
                existing["name"] = clean_name
                existing["config"] = cfg_dict
                existing["updated_at_utc"] = now
                rec = existing
            else:
                if len(items) >= 64:
                    raise ValueError("Maximum 64 custom presets reached; delete an unused preset first.")
                rec = {
                    "preset_id": pid,
                    "name": clean_name,
                    "config": cfg_dict,
                    "created_at_utc": now,
                    "updated_at_utc": now,
                }
                items.insert(0, rec)
            self._save_unlocked(items)
            return dict(rec)

    def rename_preset(self, preset_id: str, new_name: str) -> dict[str, Any]:
        clean_name = _red(new_name, max_len=80).strip()
        if not clean_name:
            raise ValueError("Preset name must not be empty.")
        with self._lock:
            items = self._load_unlocked()
            target = next((x for x in items if x.get("preset_id") == preset_id), None)
            if target is None:
                raise KeyError(f"Preset not found: {preset_id}")
            target["name"] = clean_name
            target["updated_at_utc"] = _utc_now()
            self._save_unlocked(items)
            return dict(target)

    def duplicate_preset(self, preset_id: str, new_name: str = "") -> dict[str, Any]:
        with self._lock:
            items = self._load_unlocked()
            src = next((x for x in items if x.get("preset_id") == preset_id), None)
            if src is None:
                raise KeyError(f"Preset not found: {preset_id}")
            if len(items) >= 64:
                raise ValueError("Maximum 64 custom presets reached.")
            now = _utc_now()
            dup = {
                "preset_id": f"preset_{uuid.uuid4().hex[:10]}",
                "name": _red(new_name or f"{src['name']} (Copy)", max_len=80).strip(),
                "config": json.loads(json.dumps(src.get("config") or {})),
                "created_at_utc": now,
                "updated_at_utc": now,
            }
            items.insert(0, dup)
            self._save_unlocked(items)
            return dict(dup)

    def delete_preset(self, preset_id: str) -> bool:
        with self._lock:
            items = self._load_unlocked()
            nxt = [x for x in items if x.get("preset_id") != preset_id]
            if len(nxt) == len(items):
                return False
            self._save_unlocked(nxt)
            return True


# ---------------------------------------------------------------------------
# Immutable Snapshot Management, Active Assessment Detection & Content Parity
# ---------------------------------------------------------------------------
def detect_assessment_lifecycle_status(project_dir: Path | None, snapshot: CanonicalReportSnapshot) -> dict[str, Any]:
    """Read-only inspection of assessment_runs.status / native run.json to classify INTERIM/DRAFT vs FINALIZED honestly."""
    raw_status = ""
    if project_dir is not None and (project_dir / "state.db").is_file():
        con = None
        try:
            con = sqlite3.connect(f"file:{(project_dir / 'state.db').resolve()}?mode=ro", uri=True, timeout=2.0)
            con.execute("PRAGMA query_only = ON")
            tbls = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "assessment_runs" in tbls:
                cols = {r[1] for r in con.execute("PRAGMA table_info(assessment_runs)").fetchall()}
                if "native_run_dir" in cols:
                    row = con.execute("SELECT status, native_run_dir FROM assessment_runs ORDER BY rowid DESC LIMIT 1").fetchone()
                else:
                    row = con.execute("SELECT status, '' FROM assessment_runs ORDER BY rowid DESC LIMIT 1").fetchone()
                if row and row[0]:
                    raw_status = str(row[0]).strip().lower()
                    if raw_status == "running" and row[1]:
                        from strix_paths import get_strix_home as _get_sh
                        nrd_cand = Path(str(row[1]).strip())
                        allowed_runs_root = (_get_sh() / "strix_runs").resolve()
                        try:
                            nrd_res = nrd_cand.resolve()
                            if allowed_runs_root in nrd_res.parents and not nrd_cand.is_symlink():
                                rj = nrd_res / "run.json"
                                if rj.is_file() and not rj.is_symlink():
                                    rj_st = str(json.loads(rj.read_text(encoding="utf-8", errors="ignore")).get("status") or "").strip().lower()
                                    if rj_st in ("completed", "finished", "done", "stopped", "interrupted", "failed"):
                                        raw_status = rj_st
                        except Exception:
                            pass
        except Exception:
            pass
        finally:
            if con is not None:
                con.close()
    elif project_dir is not None and (project_dir / "run.json").is_file():
        try:
            rj_obj = json.loads((project_dir / "run.json").read_text(encoding="utf-8", errors="ignore"))
            raw_status = str(rj_obj.get("status") or "").strip().lower()
        except Exception:
            pass

    total_f = len(snapshot.finding_records)
    ver_d = snapshot.verification_distribution or {}
    reviewed_f = int(ver_d.get("confirmed", 0)) + int(ver_d.get("false_positive", 0)) + int(ver_d.get("inconclusive", 0))
    ver_pct = round((reviewed_f / total_f) * 100.0, 1) if total_f > 0 else 100.0

    if raw_status in ("running", "active", "executing", "in_progress", "started"):
        return {
            "assessment_status": raw_status,
            "is_active_assessment": True,
            "document_lifecycle_label": "INTERIM — ACTIVE ASSESSMENT",
            "short_badge": "INTERIM / DRAFT",
            "verification_completeness_pct": ver_pct,
            "disclaimer": (
                "INTERIM DRAFT generated from an immutable point-in-time snapshot during an active assessment. "
                "Recorded findings remain in their observed verification states; unverified records are never promoted to confirmed."
            ),
        }
    if snapshot.is_partial_or_interrupted or raw_status in ("interrupted", "interrupted_stale_reconciled", "cancelled", "canceled", "stale", "timed_out", "failed", "stopped"):
        return {
            "assessment_status": raw_status or "interrupted",
            "is_active_assessment": False,
            "document_lifecycle_label": "INTERIM — PARTIAL / INTERRUPTED ASSESSMENT",
            "short_badge": "INTERIM / PARTIAL",
            "verification_completeness_pct": ver_pct,
            "disclaimer": (
                "Assessment terminated partially or was interrupted prior to full completion. "
                "All recorded findings and AG-12 review states are preserved without fabrication."
            ),
        }
    return {
        "assessment_status": raw_status or "completed",
        "is_active_assessment": False,
        "document_lifecycle_label": "FINALIZED ASSESSMENT REPORT",
        "short_badge": "FINALIZED",
        "verification_completeness_pct": ver_pct,
        "disclaimer": (
            "Finalized versioned report generated from an immutable canonical snapshot. "
            "Independent AG-12 verification classifications and evidence hashes are preserved unchanged."
        ),
    }


def _effective_severity(f: CanonicalFindingRecord) -> str:
    """Canonical calibrated severity matching CanonicalReportSnapshot.severity_distribution."""
    return str(f.calibrated_severity or f.severity or "info").strip().lower()


def compute_canonical_content_sha256(snapshot: CanonicalReportSnapshot) -> str:
    """
    Cryptographic content hash across canonical finding records, distributions, evidence refs,
    and scope — strictly independent of template, colors, fonts, margins, orientation, or paper size.
    """
    payload = {
        "project_id": snapshot.project_id,
        "assessment_run_id": snapshot.assessment_run_id,
        "severity_distribution": dict(sorted((snapshot.severity_distribution or {}).items())),
        "verification_distribution": dict(sorted((snapshot.verification_distribution or {}).items())),
        "finding_records": [
            {
                "finding_id": f.finding_id,
                "title": f.title,
                "severity": _effective_severity(f),
                "original_severity": str(f.original_severity or f.severity or "info").strip().lower(),
                "review_status": f.review_status,
                "verification_bucket": f.verification_bucket,
                "affected_component": f.affected_component,
                "http_method": f.http_method,
                "cwe": f.cwe,
                "cvss_score": f.cvss_score,
                "technical_description": f.technical_description,
                "technical_analysis": f.technical_analysis,
                "supported_impact": f.supported_impact,
                "recorded_observations": f.recorded_observations,
                "poc_description": f.poc_description,
                "poc_script_code": f.poc_script_code,
                "remediation_guidance": f.remediation_guidance,
                "evidence_references": list(f.evidence_references),
                "evidence_capture_timestamps": list(f.evidence_capture_timestamps),
                "ag12_seal_present": bool(f.ag12_seal_present),
                "independent_reviewer_attribution": f.independent_reviewer_attribution,
            }
            for f in snapshot.finding_records
        ],
        "evidence_hashes": [
            {"evidence_id": e.evidence_id, "sha256": e.sha256, "integrity_state": e.integrity_state}
            for e in snapshot.evidence_references
        ],
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return _sha256_bytes(raw)


def filter_snapshot_for_design(
    snapshot: CanonicalReportSnapshot,
    config: ReportDesignConfig,
) -> CanonicalReportSnapshot:
    """
    Produce an immutable filtered CanonicalReportSnapshot matching operator finding/severity/verification
    selection WITHOUT modifying a single field of any selected CanonicalFindingRecord!
    Uses canonical calibrated severity (_effective_severity) matching CanonicalReportSnapshot.severity_distribution.
    """
    # Preserve explicit empty filters [] -> 0 findings (fixing falsy [] or SEV_ORDER bug!)
    sev_allow = {s.lower() for s in config.severity_filter} if config.severity_filter is not None else set(SEV_ORDER)
    ver_allow = {v.lower() for v in config.verification_filter} if config.verification_filter is not None else set(VER_ORDER)
    id_allow = set(config.selected_finding_ids) if config.selected_finding_ids is not None else None

    kept: list[CanonicalFindingRecord] = []
    for f in snapshot.finding_records:
        if id_allow is not None and f.finding_id not in id_allow:
            continue
        if _effective_severity(f) not in sev_allow:
            continue
        if f.verification_bucket.lower() not in ver_allow:
            continue
        kept.append(f)

    # Unfiltered snapshot: preserve the canonical snapshot verbatim (exact distribution & hash invariance!)
    if id_allow is None and len(kept) == len(snapshot.finding_records):
        return snapshot

    sev_dist = {k: 0 for k in SEV_ORDER}
    ver_dist = {k: 0 for k in VER_ORDER}
    kept_ev_ids: set[str] = set()
    kept_fids: set[str] = set()
    for f in kept:
        sk = _effective_severity(f)
        sev_dist[sk] = sev_dist.get(sk, 0) + 1
        vk = f.verification_bucket.lower()
        ver_dist[vk] = ver_dist.get(vk, 0) + 1
        kept_fids.add(f.finding_id)
        kept_ev_ids.update(f.evidence_references)

    kept_evs = [
        e for e in snapshot.evidence_references
        if (e.evidence_id in kept_ev_ids) or (e.finding_id and e.finding_id in kept_fids)
    ]
    kept_rems = [
        r for r in snapshot.remediation_recommendations
        if (not r.get("finding_id")) or (str(r.get("finding_id")) in kept_fids)
    ]

    return snapshot.model_copy(
        update={
            "finding_records": kept,
            "severity_distribution": sev_dist,
            "verification_distribution": ver_dist,
            "evidence_references": kept_evs,
            "remediation_recommendations": kept_rems,
        }
    )


# ---------------------------------------------------------------------------
# Styled HTML + CSS Paged Media Renderer (10 Distinct Templates)
# ---------------------------------------------------------------------------
def _wcag_luminance(hex_color: str) -> float:
    """Compute WCAG 2.1 relative luminance (0.0 dark .. 1.0 light) for #RRGGBB."""
    h = str(hex_color or "").lstrip("#")
    if len(h) != 6:
        return 0.5
    def _ch(x: int) -> float:
        c = x / 255.0
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
    try:
        return 0.2126 * _ch(int(h[0:2], 16)) + 0.7152 * _ch(int(h[2:4], 16)) + 0.0722 * _ch(int(h[4:6], 16))
    except ValueError:
        return 0.5


def _contrast_fg(bg_hex: str) -> str:
    """Return high-contrast text color (#0B0F17 or #FFFFFF) guaranteeing WCAG AA readability."""
    return "#0B0F17" if _wcag_luminance(bg_hex) > 0.26 else "#FFFFFF"


def _resolve_theme_tokens(config: ReportDesignConfig) -> dict[str, Any]:
    t = dict(REPORT_DESIGNER_TEMPLATES.get(config.template_id, REPORT_DESIGNER_TEMPLATES["enterprise_executive"]))
    if config.primary_color:
        t["primary"] = config.primary_color
    if config.accent_color:
        t["accent"] = config.accent_color
    if config.background_color:
        t["bg"] = config.background_color
        lum = _wcag_luminance(config.background_color)
        t["is_dark"] = lum < 0.25
        # Always recompute surface/muted/border whenever custom background_color is chosen
        if t["is_dark"]:
            t["surface"] = "#172030"
            t["border"] = "#2B3B54"
            t["muted"] = "#99AAC2"
            if not config.text_color:
                t["text"] = "#E8EEF7"
        else:
            t["surface"] = "#F4F6FA"
            t["border"] = "#CBD5E1"
            t["muted"] = "#526075"
            if not config.text_color:
                t["text"] = "#16202E"
    if config.secondary_color:
        t["surface"] = config.secondary_color
    if config.text_color:
        t["text"] = config.text_color
    if config.font_family != "template_default":
        fh, fb, fdocx = FONT_FAMILY_STACKS[config.font_family]
        t["font_heading"] = fh
        t["font_body"] = fb
        t["docx_font"] = fdocx
    t["font_size_pt"] = float(config.font_size_pt)
    t["line_height"] = float(config.line_spacing)
    t["heading_align"] = config.heading_align
    t["paragraph_align"] = config.paragraph_align
    t["table_align"] = config.table_align
    t["logo_placement"] = config.logo_placement
    t["chart_style"] = config.chart_style
    t["paper_size"] = config.paper_size
    t["orientation"] = config.orientation
    t["margin_mm"] = float(config.margin_mm)
    return t


def _css_string_escape(val: str) -> str:
    """Escape a string safely for CSS quoted content inside HTML <style> blocks (prevents CWE-79/CWE-116 breakout)."""
    cleaned = re.sub(r"[\r\n\x00-\x1f\x7f]+", " ", str(val or ""))
    out = (
        cleaned
        .replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("<", "\\3c ")
        .replace(">", "\\3e ")
        .replace("/", "\\2f ")
    )
    return out


def _build_template_css(t: dict[str, Any], config: ReportDesignConfig, lifecycle: dict[str, Any], header_lbl: str, footer_lbl: str) -> str:
    page_size_css = f"{t['paper_size']} {t['orientation']}"
    w_mm, h_mm = PAPER_DIMENSIONS_MM.get(t["paper_size"], (210.0, 297.0))
    page_w_mm = h_mm if t["orientation"] == "landscape" else w_mm
    page_h_mm = w_mm if t["orientation"] == "landscape" else h_mm
    m_mm = float(t["margin_mm"])
    m_top_mm = max(m_mm, 14.0) if config.show_header else m_mm
    m_bot_mm = max(m_mm + 2.0, 14.0) if (config.show_footer or config.show_page_numbers) else m_mm
    first_m_mm = max(8.0, min(m_mm - 2.0, 16.0 if t["orientation"] == "landscape" else m_mm - 2.0))
    cover_max_h_mm = max(110.0, page_h_mm - (2.0 * first_m_mm) - 6.0)
    is_landscape = t["orientation"] == "landscape"
    bg = t["bg"]
    pri = t["primary"]
    acc = t["accent"]
    surf = t["surface"]
    brd = t["border"]
    txt = t["text"]
    mut = t["muted"]
    is_dark = bool(t["is_dark"])
    tbl_style = t["table_style"]
    tbl_align = t.get("table_align", "left")
    hdr_style = t.get("header_style", "top_rule")
    pri_fg = _contrast_fg(pri)
    surf_fg = _contrast_fg(surf)
    base_pt = float(t["font_size_pt"])
    hdr_txt = _css_string_escape(header_lbl[:88])
    ftr_txt = _css_string_escape(footer_lbl[:88])
    lc_badge = _css_string_escape(lifecycle["short_badge"])
    top_left = f'"{hdr_txt}"' if config.show_header else '""'
    top_right = f'"{lc_badge}"' if config.show_header else '""'
    bot_left = f'"{ftr_txt}"' if config.show_footer else '""'
    bot_right = '"Page " counter(page) " of " counter(pages)' if config.show_page_numbers else '""'
    bot_border = '0.6pt solid ' + brd if (config.show_footer or config.show_page_numbers) else 'none'

    # Template-specific section heading accent matching all 10 header_style definitions
    sec_title_map = {
        "cyan_bar": f"border-left: 4pt solid {acc}; padding: 3px 0 4px 8px; border-bottom: 1pt solid {brd};",
        "crimson_stripe": f"border-bottom: 2.2pt solid {acc}; padding-bottom: 4px;",
        "double_rule": f"border-bottom: 2.6pt double {acc}; padding-bottom: 4px;",
        "thin_silver": f"border-bottom: 0.9pt solid {brd}; padding-bottom: 4px;",
        "indigo_tag": f"border-left: 4pt solid {pri}; padding: 3px 0 4px 8px; border-bottom: 0.9pt solid {acc};",
        "gold_hairline": f"border-bottom: 1pt solid {acc}; padding-bottom: 5px; letter-spacing: 0.02em;",
        "azure_spec": f"border-top: 1.6pt solid {pri}; border-bottom: 0.8pt solid {brd}; padding: 5px 0 4px;",
        "amber_ledger": f"border-bottom: 1.4pt dashed {acc}; padding-bottom: 4px;",
        "academic_minimal": f"border-bottom: 1pt solid {pri}; padding-bottom: 3px;",
    }
    sec_title_css = sec_title_map.get(hdr_style, f"border-bottom: 1.4pt solid {acc}; padding-bottom: 4px;")

    # Table grammar tailored per template (with fixed layout + safe wrapping + custom table_align)
    if tbl_style == "booktabs":
        tbl_css = f"""
        table.rep-table {{ width: 100%; table-layout: fixed; border-collapse: collapse; margin: 10px 0 14px; border-top: 1.6pt solid {pri}; border-bottom: 1.6pt solid {pri}; }}
        table.rep-table th {{ text-align: {tbl_align}; padding: 6px 7px; font-weight: 700; border-bottom: 0.9pt solid {pri}; color: {txt if is_dark else pri}; background: transparent; font-size: {round(base_pt * 0.86, 1)}pt; overflow-wrap: anywhere; }}
        table.rep-table td {{ text-align: {tbl_align}; padding: 5.5px 7px; border-bottom: 0.4pt solid {brd}; vertical-align: top; overflow-wrap: anywhere; word-break: break-word; }}
        """
    elif tbl_style == "minimal_rules":
        tbl_css = f"""
        table.rep-table {{ width: 100%; table-layout: fixed; border-collapse: collapse; margin: 10px 0 16px; }}
        table.rep-table th {{ text-align: {tbl_align}; padding: 6px 7px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; font-size: {round(base_pt * 0.78, 1)}pt; color: {mut}; border-bottom: 1.4pt solid {pri}; background: transparent; overflow-wrap: anywhere; }}
        table.rep-table td {{ text-align: {tbl_align}; padding: 6px 7px; border-bottom: 0.6pt solid {brd}; vertical-align: top; overflow-wrap: anywhere; word-break: break-word; }}
        """
    elif tbl_style in ("bordered_compact", "archival_boxed", "spec_grid"):
        hdr_bg = surf if tbl_style == "archival_boxed" else pri
        hdr_fg = surf_fg if tbl_style == "archival_boxed" else pri_fg
        tbl_css = f"""
        table.rep-table {{ width: 100%; table-layout: fixed; border-collapse: collapse; margin: 8px 0 14px; border: 0.8pt solid {brd}; }}
        table.rep-table th {{ text-align: {tbl_align}; padding: 5.5px 6px; font-weight: 700; font-size: {round(base_pt * 0.82, 1)}pt; background: {hdr_bg}; color: {hdr_fg}; border: 0.6pt solid {brd}; overflow-wrap: anywhere; }}
        table.rep-table td {{ text-align: {tbl_align}; padding: 5px 6px; border: 0.5pt solid {brd}; vertical-align: top; overflow-wrap: anywhere; word-break: break-word; }}
        """
    elif tbl_style in ("dark_hairline", "dark_gold_rules"):
        tbl_css = f"""
        table.rep-table {{ width: 100%; table-layout: fixed; border-collapse: collapse; margin: 10px 0 14px; border: 0.7pt solid {brd}; }}
        table.rep-table th {{ text-align: {tbl_align}; padding: 6px 6px; font-weight: 700; font-size: {round(base_pt * 0.78, 1)}pt; text-transform: uppercase; letter-spacing: 0.03em; background: {surf}; color: {acc}; border-bottom: 1.2pt solid {acc}; overflow-wrap: anywhere; }}
        table.rep-table td {{ text-align: {tbl_align}; padding: 5.5px 6px; border-bottom: 0.5pt solid {brd}; vertical-align: top; background: {bg}; color: {txt}; overflow-wrap: anywhere; word-break: break-word; }}
        """
    elif tbl_style == "mint_zebra":
        tbl_css = f"""
        table.rep-table {{ width: 100%; table-layout: fixed; border-collapse: collapse; margin: 10px 0 14px; }}
        table.rep-table th {{ text-align: {tbl_align}; padding: 6px 7px; font-weight: 700; font-size: {round(base_pt * 0.83, 1)}pt; background: {pri}; color: {pri_fg}; overflow-wrap: anywhere; }}
        table.rep-table td {{ text-align: {tbl_align}; padding: 5.5px 7px; border-bottom: 0.5pt solid {brd}; vertical-align: top; overflow-wrap: anywhere; word-break: break-word; }}
        table.rep-table tbody tr:nth-child(even) td {{ background: {surf}; color: {surf_fg}; }}
        """
    else:  # corporate_band, indigo_header
        tbl_css = f"""
        table.rep-table {{ width: 100%; table-layout: fixed; border-collapse: collapse; margin: 10px 0 14px; }}
        table.rep-table th {{ text-align: {tbl_align}; padding: 6.5px 7px; font-weight: 700; font-size: {round(base_pt * 0.83, 1)}pt; background: {pri}; color: {pri_fg}; overflow-wrap: anywhere; }}
        table.rep-table td {{ text-align: {tbl_align}; padding: 5.5px 7px; border-bottom: 0.6pt solid {brd}; vertical-align: top; overflow-wrap: anywhere; word-break: break-word; }}
        table.rep-table tbody tr:nth-child(even) td {{ background: {surf}; color: {surf_fg}; }}
        """

    # Cover logo alignment
    lp = t.get("logo_placement", "cover_left")
    if lp == "cover_center" or (t.get("cover_layout") == "academic_monochrome" and lp == "cover_left"):
        logo_margin_css = "margin: 0 auto 12px;"
    elif lp == "cover_right":
        logo_margin_css = "margin: 0 0 12px auto;"
    else:
        logo_margin_css = "margin: 0 0 12px 0;"

    cover_pad = "8mm 10mm" if is_landscape else "14mm 12mm"

    return f"""
@page {{
  size: {page_size_css};
  margin: {m_top_mm}mm {m_mm}mm {m_bot_mm}mm {m_mm}mm;
  background-color: {bg};
  @top-left {{
    content: {top_left};
    font-family: {t['font_body']};
    font-size: 7.4pt;
    color: {mut};
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    border-bottom: {'0.6pt solid ' + brd if config.show_header else 'none'};
    padding-bottom: 2px;
    margin-bottom: 5px;
    vertical-align: bottom;
  }}
  @top-right {{
    content: {top_right};
    font-family: {t['font_mono']};
    font-size: 7.2pt;
    font-weight: 700;
    color: {acc};
    white-space: nowrap;
    border-bottom: {'0.6pt solid ' + brd if config.show_header else 'none'};
    padding-bottom: 2px;
    margin-bottom: 5px;
    vertical-align: bottom;
  }}
  @bottom-left {{
    content: {bot_left};
    font-family: {t['font_body']};
    font-size: 7.3pt;
    color: {mut};
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    border-top: {bot_border};
    padding-top: 3px;
    vertical-align: top;
  }}
  @bottom-right {{
    content: {bot_right};
    font-family: {t['font_mono']};
    font-size: 7.3pt;
    color: {mut};
    white-space: nowrap;
    border-top: {bot_border};
    padding-top: 3px;
    vertical-align: top;
  }}
}}
@page :first {{
  margin: {first_m_mm}mm;
  @top-left {{ content: ""; border: none; }}
  @top-right {{ content: ""; border: none; }}
  @bottom-left {{ content: ""; border: none; }}
  @bottom-right {{ content: ""; border: none; }}
}}
* {{ box-sizing: border-box; }}
html, body {{
  margin: 0; padding: 0;
  background: {bg}; color: {txt};
  font-family: {t['font_body']};
  font-size: {base_pt}pt;
  line-height: {t['line_height']};
}}
.screen-hdr, .screen-ftr {{ display: none; }}
@media screen {{
  html, body {{ background: {'#070A10' if is_dark else '#E2E8F0'}; padding: 14px; }}
  .report-sheet {{
    width: min(100%, {page_w_mm:.1f}mm);
    margin: 0 auto;
    padding: {m_mm}mm;
    background: {bg};
    color: {txt};
    box-shadow: 0 4px 24px rgba(0, 0, 0, 0.28);
    border-radius: 3px;
    overflow: hidden;
  }}
  .screen-hdr {{
    display: flex; justify-content: space-between; align-items: center; gap: 10px;
    font-size: 7.6pt; color: {mut}; border-bottom: 0.6pt solid {brd};
    padding-bottom: 5px; margin-bottom: 12px;
  }}
  .screen-ftr {{
    display: flex; justify-content: space-between; align-items: center; gap: 10px;
    font-size: 7.6pt; color: {mut}; border-top: 0.6pt solid {brd};
    padding-top: 6px; margin-top: 18px;
  }}
}}
@media print {{
  .report-sheet {{ width: auto; margin: 0; padding: 0; box-shadow: none; background: transparent; }}
  .toc-link::after {{
    content: leader('.') ' ' target-counter(attr(href), page);
    font-family: {t['font_mono']};
    font-size: {round(base_pt * 0.85, 1)}pt;
    color: {mut};
    float: right;
  }}
}}
.hdr-logo-bar {{ display: flex; align-items: center; justify-content: space-between; margin-bottom: 10px; padding-bottom: 6px; border-bottom: 0.6pt solid {brd}; }}
.hdr-logo-img {{ max-height: 28px; max-width: 140px; display: block; }}
p {{ margin: 0 0 7px; text-align: {t['paragraph_align']}; overflow-wrap: anywhere; word-break: break-word; }}
h1, h2, h3, h4 {{
  font-family: {t['font_heading']};
  text-align: {t['heading_align']};
  color: {txt if is_dark else pri};
  page-break-after: avoid; break-after: avoid;
}}
h2.sec-title {{
  font-size: {round(base_pt * 1.42, 1)}pt;
  margin: {max(4.0, t['section_gap_mm'] * (0.75 if is_landscape else 1.0)):.1f}mm 0 3.5mm;
  {sec_title_css}
}}
h3.sub-title {{
  font-size: {round(base_pt * 1.12, 1)}pt;
  margin: 10px 0 4px;
  color: {acc if is_dark else pri};
}}
.mono {{ font-family: {t['font_mono']}; font-size: {round(base_pt * 0.82, 1)}pt; overflow-wrap: anywhere; word-break: break-word; }}
.nowrap {{ white-space: nowrap; overflow-wrap: normal; }}
.cell-id {{ font-family: {t['font_mono']}; font-size: {round(base_pt * 0.72, 1)}pt; overflow-wrap: anywhere; word-break: break-word; }}
.cell-state {{ font-family: {t['font_mono']}; font-size: {round(base_pt * 0.70, 1)}pt; overflow-wrap: anywhere; word-break: break-word; }}
.cell-num {{ font-family: {t['font_mono']}; font-size: {round(base_pt * 0.76, 1)}pt; white-space: nowrap; text-align: right; }}
.cell-wrap {{ overflow-wrap: anywhere; word-break: break-word; }}
.evidence-img {{ max-width: 100%; max-height: 105mm; width: auto; height: auto; object-fit: contain; display: block; margin: 6px auto; border: 0.6pt solid {brd}; border-radius: 3px; page-break-inside: avoid; break-inside: avoid; }}
.muted {{ color: {mut}; }}
.page-break {{ page-break-before: always; break-before: page; }}
thead {{ display: table-header-group; }}
tr {{ page-break-inside: avoid; break-inside: avoid; }}
{tbl_css}
.kpi-row {{ display: table; width: 100%; table-layout: fixed; border-spacing: 4px 0; margin: 10px 0 14px; }}
.kpi-cell {{ display: table-cell; background: {surf}; color: {surf_fg}; border: 0.7pt solid {brd}; border-top: 2.2pt solid {acc}; padding: 8px 9px; vertical-align: top; }}
.kpi-lbl {{ font-size: {round(base_pt * 0.72, 1)}pt; text-transform: uppercase; letter-spacing: 0.05em; color: {mut}; }}
.kpi-num {{ font-size: {round(base_pt * 1.55, 1)}pt; font-weight: 700; color: {surf_fg if not is_dark else txt}; margin-top: 2px; }}
.badge {{
  display: inline-block; padding: 1.5px 5px; border-radius: 3px;
  font-family: {t['font_mono']}; font-size: {round(base_pt * 0.72, 1)}pt; font-weight: 700;
  text-transform: uppercase; letter-spacing: 0.02em;
}}
.notice-banner {{
  background: {surf}; color: {surf_fg}; border: 0.8pt solid {brd}; border-left: 3.5pt solid {acc};
  padding: 8px 11px; margin: 10px 0 14px; font-size: {round(base_pt * 0.86, 1)}pt;
  text-align: {t['paragraph_align']}; overflow-wrap: anywhere;
}}
.notice-interim {{
  border-left-color: #D97706; background: {'#2A1F0D' if is_dark else '#FFFBEB'}; color: {'#FDE68A' if is_dark else '#78350F'};
}}
.finding-card {{
  border: 0.7pt solid {brd}; border-left: 3.2pt solid {acc};
  background: {surf if is_dark else bg}; color: {surf_fg if is_dark else txt};
  padding: 9px 11px; margin: 0 0 13px; overflow-wrap: anywhere;
}}
.finding-head {{
  display: table; width: 100%; table-layout: fixed; margin-bottom: 6px; padding-bottom: 5px;
  border-bottom: 0.5pt solid {brd};
  page-break-inside: avoid; break-inside: avoid;
  page-break-after: avoid; break-after: avoid;
}}
.finding-title-cell {{ display: table-cell; width: 70%; font-weight: 700; font-family: {t['font_heading']}; text-align: {t['heading_align']}; font-size: {round(base_pt * 1.05, 1)}pt; color: {txt if is_dark else pri}; overflow-wrap: anywhere; }}
.finding-meta-cell {{ display: table-cell; width: 30%; text-align: right; vertical-align: top; overflow-wrap: anywhere; }}
.kv-grid {{ width: 100%; table-layout: fixed; border-collapse: collapse; margin: 4px 0 8px; font-size: {round(base_pt * 0.82, 1)}pt; page-break-inside: avoid; break-inside: avoid; }}
.kv-grid td {{ padding: 3px 6px; border-bottom: 0.4pt solid {brd}; vertical-align: top; overflow-wrap: anywhere; word-break: break-word; }}
.kv-grid td.k {{ width: 22%; font-weight: 700; color: {mut}; }}
.f-subhdr {{
  font-family: {t['font_heading']}; font-size: {round(base_pt * 0.84, 1)}pt; font-weight: 700;
  text-transform: uppercase; letter-spacing: 0.04em;
  text-align: {t['heading_align']};
  color: {acc if is_dark else pri};
  margin: 8px 0 3px;
  page-break-after: avoid; break-after: avoid;
}}
.poc-steps {{
  background: {'#0C1320' if is_dark else surf};
  color: {txt if is_dark else surf_fg};
  border: 0.6pt solid {brd}; border-left: 2.5pt solid {acc};
  padding: 6px 9px; margin: 3px 0 7px;
  text-align: {t['paragraph_align']};
  white-space: pre-line; overflow-wrap: anywhere;
  font-size: {round(base_pt * 0.85, 1)}pt; line-height: 1.44;
}}
.obs-box {{
  background: {'#0A101B' if is_dark else surf};
  color: {txt if is_dark else surf_fg};
  border: 0.6pt solid {brd};
  padding: 6px 8px; margin: 3px 0 7px;
  font-family: {t['font_mono']}; font-size: {round(base_pt * 0.76, 1)}pt; line-height: 1.38;
  white-space: pre-wrap; overflow-wrap: anywhere;
}}
.code-box {{
  background: {'#070B12' if is_dark else '#F1F5F9'};
  color: {'#E2E8F0' if is_dark else '#0F172A'};
  border: 0.6pt solid {brd}; border-left: 2.5pt solid {pri if not is_dark else acc};
  padding: 7px 9px; margin: 3px 0 8px; font-family: {t['font_mono']};
  font-size: {round(base_pt * 0.75, 1)}pt; line-height: 1.38; white-space: pre-wrap; overflow-wrap: anywhere;
}}
.inline-code {{
  font-family: {t['font_mono']}; font-size: {round(base_pt * 0.80, 1)}pt;
  background: {'#162235' if is_dark else '#EBF0F7'};
  color: {'#7DD3FC' if is_dark else '#0F2544'};
  padding: 0.5px 3.5px; border-radius: 2.5px;
}}
.toc-list {{ list-style: none; padding: 0; margin: 8px 0 14px; }}
.toc-list li {{ padding: 4px 0; border-bottom: 0.5pt dotted {brd}; font-size: {round(base_pt * 0.94, 1)}pt; }}
.toc-link {{ color: inherit; text-decoration: none; display: block; }}
.toc-num {{ display: inline-block; width: 26px; font-family: {t['font_mono']}; font-weight: 700; color: {acc}; }}
.chart-wrap {{ margin: 10px 0 14px; text-align: center; page-break-inside: avoid; break-inside: avoid; }}
.chart-wrap svg {{ max-width: 100%; height: auto; margin: 0 auto; display: block; }}
/* Cover Layouts (10 distinct geometries, dynamically bounded to Page 1 in Portrait & Landscape) */
.cover-page {{ max-height: {cover_max_h_mm:.1f}mm; overflow: hidden; position: relative; page-break-after: always; break-after: page; }}
.cover-logo {{ max-height: {'32px' if is_landscape else '44px'}; max-width: 180px; {logo_margin_css} display: block; }}
.cover-left-band {{ padding: {'6mm 6mm 6mm 14mm' if is_landscape else '10mm 8mm 10mm 20mm'}; border-left: {'10mm' if is_landscape else '14mm'} solid {pri}; }}
.cover-crimson-banner .c-top {{ background: {pri}; color: {pri_fg}; padding: {'8mm 10mm' if is_landscape else '14mm 12mm 10mm'}; border-bottom: 4pt solid {acc}; margin: 0 0 8mm; }}
.cover-assurance-seal {{ border: 1.5pt solid {pri}; padding: {cover_pad}; }}
.cover-editorial {{ border-top: 2.5pt solid {pri}; padding-top: {'8mm' if is_landscape else '12mm'}; }}
.cover-split {{ display: table; width: 100%; table-layout: fixed; }}
.cover-split-left {{ display: table-cell; width: 34%; background: {pri}; color: {pri_fg}; padding: {'8mm 6mm' if is_landscape else '12mm 8mm'}; vertical-align: top; overflow-wrap: anywhere; }}
.cover-split-right {{ display: table-cell; width: 66%; padding: {'8mm 8mm' if is_landscape else '12mm 10mm'}; vertical-align: top; overflow-wrap: anywhere; }}
.cover-monograph {{ border: 1.2pt solid {acc}; padding: {cover_pad}; }}
.cover-spec .c-bar {{ background: {pri}; color: {pri_fg}; padding: {'6mm 8mm' if is_landscape else '8mm 10mm'}; margin-bottom: 6mm; }}
.cover-forensic {{ border: 1.2pt solid {pri}; padding: {'7mm' if is_landscape else '10mm'}; }}
.cover-academic {{ text-align: center; padding: {'8mm 6mm' if is_landscape else '14mm 6mm'}; border-top: 2pt solid {pri}; border-bottom: 2pt solid {pri}; }}
.cover-page h1 {{ font-size: {'17pt' if is_landscape else '21pt'} !important; margin: {'4px 0' if is_landscape else '8px 0'} !important; }}
.cover-page table.rep-table {{ margin-top: {'6px' if is_landscape else '12px'} !important; font-size: {round(base_pt * (0.78 if is_landscape else 0.88), 1)}pt; }}
.cover-page table.rep-table td {{ padding: {'3px 6px' if is_landscape else '4.5px 7px'} !important; }}
"""


def _render_cover_html(
    t: dict[str, Any],
    config: ReportDesignConfig,
    snapshot: CanonicalReportSnapshot,
    lifecycle: dict[str, Any],
    content_sha: str,
    logo_data_uri: str,
) -> str:
    prof = DOCUMENT_PROFILES.get(config.profile_id, DOCUMENT_PROFILES["complete_technical"])
    title = _red(config.report_title_override or prof["title"], 180)
    subtitle = _red(config.report_subtitle_override or prof["subtitle"], 240)
    org = _red(config.organization_name or "Hybrid STRIX Security Assurance", 120)
    client = _red(config.client_name or snapshot.assessment_scope.get("target_url") or snapshot.project_id, 140)
    conf = _red(config.confidentiality_label or prof.get("confidentiality") or "CONFIDENTIAL", 120)
    logo_html = f'<img class="cover-logo" src="{logo_data_uri}" alt="Organization Logo"/>' if (logo_data_uri and config.logo_placement != "header_only") else ""
    cl = t["cover_layout"]
    acc = t["accent"]
    pri = t["primary"]
    surf = t["surface"]
    brd = t["border"]
    mut = t["muted"]

    meta_tbl = f"""
    <table class="rep-table" style="margin-top:16px;">
      <tbody>
        <tr><td style="width:32%;font-weight:700;">Project / Engagement</td><td class="mono">{_esc(snapshot.project_id)}</td></tr>
        <tr><td style="font-weight:700;">Client / Target Scope</td><td>{_esc(client)}</td></tr>
        <tr><td style="font-weight:700;">Prepared By</td><td>{_esc(org)}</td></tr>
        <tr><td style="font-weight:700;">Assessment Run ID</td><td class="mono">{_esc(snapshot.assessment_run_id)}</td></tr>
        <tr><td style="font-weight:700;">Document Lifecycle State</td><td><strong>{_esc(lifecycle['document_lifecycle_label'])}</strong> ({lifecycle['verification_completeness_pct']}% AG-12 reviewed)</td></tr>
        <tr><td style="font-weight:700;">Immutable Snapshot UTC</td><td class="mono">{_esc(snapshot.created_at_utc)}</td></tr>
        <tr><td style="font-weight:700;">Canonical Content SHA-256</td><td class="mono">{_esc(content_sha[:32])}…</td></tr>
        <tr><td style="font-weight:700;">Classification</td><td><strong>{_esc(conf)}</strong></td></tr>
      </tbody>
    </table>
    """

    interim_box = (
        f'<div class="notice-banner notice-interim"><strong>{_esc(lifecycle["short_badge"])}:</strong> {_esc(lifecycle["disclaimer"])}</div>'
        if lifecycle["is_active_assessment"] or snapshot.is_partial_or_interrupted
        else ""
    )

    if cl == "crimson_banner":
        return f"""<div class="cover-page cover-crimson-banner">
          <div class="c-top">
            {logo_html}
            <div class="mono" style="font-size:8.5pt;letter-spacing:0.12em;text-transform:uppercase;color:#FECACA;">{_esc(org)} · RED TEAM &amp; SECURITY DOSSIER</div>
            <h1 style="color:#FFFFFF;font-size:23pt;margin:8px 0 6px;text-align:{t['heading_align']};">{_esc(title)}</h1>
            <div style="color:#FEE2E2;font-size:10.5pt;">{_esc(subtitle)}</div>
          </div>
          {interim_box}
          {meta_tbl}
        </div>"""

    if cl == "split_dossier":
        return f"""<div class="cover-page">
          <div class="cover-split">
            <div class="cover-split-left">
              {logo_html}
              <div class="mono" style="font-size:8pt;letter-spacing:0.1em;color:#C4B5FD;text-transform:uppercase;">INTELLIGENCE BRIEF</div>
              <div style="font-size:13pt;font-weight:700;margin:8px 0 18px;color:#FFFFFF;">{_esc(org)}</div>
              <div style="font-size:8.5pt;color:#DDD6FE;margin-bottom:10px;"><strong>TEMPLATE</strong><br/>{_esc(t['number'])} · {_esc(t['name'])}</div>
              <div style="font-size:8.5pt;color:#DDD6FE;margin-bottom:10px;"><strong>CLASSIFICATION</strong><br/>{_esc(conf)}</div>
              <div style="font-size:8.5pt;color:#DDD6FE;"><strong>FINDINGS IN SNAPSHOT</strong><br/>{len(snapshot.finding_records)} Recorded</div>
            </div>
            <div class="cover-split-right">
              <div class="mono" style="font-size:8.5pt;color:{acc};font-weight:700;">{_esc(lifecycle['short_badge'])}</div>
              <h1 style="font-size:21pt;margin:6px 0 8px;">{_esc(title)}</h1>
              <p class="muted" style="font-size:10.5pt;">{_esc(subtitle)}</p>
              {interim_box}
              {meta_tbl}
            </div>
          </div>
        </div>"""

    if cl == "dark_telemetry":
        return f"""<div class="cover-page">
          <div style="background:{surf};border-bottom:2pt solid {acc};padding:10mm 10mm 8mm;margin-bottom:10mm;">
            {logo_html}
            <div class="mono" style="color:{acc};font-size:8.5pt;letter-spacing:0.12em;">STRIX // {_esc(org.upper())} // {_esc(lifecycle['short_badge'])}</div>
            <h1 style="font-size:22pt;margin:8px 0 6px;color:{t['text']};">{_esc(title)}</h1>
            <div class="muted" style="font-size:10pt;">{_esc(subtitle)}</div>
          </div>
          {interim_box}
          {meta_tbl}
        </div>"""

    if cl == "midnight_monograph":
        return f"""<div class="cover-page cover-monograph">
          {logo_html}
          <div class="mono" style="color:{acc};font-size:8pt;letter-spacing:0.18em;text-transform:uppercase;">{_esc(org)}</div>
          <div style="width:68px;height:1.5pt;background:{acc};margin:12px 0 14px;"></div>
          <h1 style="font-size:23pt;margin:0 0 8px;color:{t['text']};">{_esc(title)}</h1>
          <p class="muted" style="font-size:10.5pt;margin-bottom:18px;">{_esc(subtitle)}</p>
          {interim_box}
          {meta_tbl}
        </div>"""

    if cl == "academic_monochrome":
        return f"""<div class="cover-page cover-academic">
          {logo_html}
          <div style="font-size:9pt;text-transform:uppercase;letter-spacing:0.12em;color:{mut};">{_esc(org)} · Technical Assurance Monograph</div>
          <h1 style="font-size:21pt;margin:14px 0 8px;text-align:center;">{_esc(title)}</h1>
          <p style="font-style:italic;text-align:center;color:{mut};margin-bottom:16px;">{_esc(subtitle)}</p>
          <div class="mono" style="font-size:8.5pt;margin-bottom:16px;">Project {_esc(snapshot.project_id)} · Run {_esc(snapshot.assessment_run_id)} · {_esc(snapshot.created_at_utc[:10])}</div>
          {interim_box}
          <div style="text-align:left;">{meta_tbl}</div>
        </div>"""

    if cl == "forensic_ledger":
        return f"""<div class="cover-page cover-forensic">
          <div style="background:{surf};border-bottom:1.2pt solid {pri};padding:8mm;margin:-10mm -10mm 10mm;">
            {logo_html}
            <div class="mono" style="color:{acc};font-weight:700;font-size:9pt;">CHAIN-OF-CUSTODY FORENSIC RECORD · {_esc(lifecycle['short_badge'])}</div>
            <h1 style="font-size:19pt;margin:6px 0 4px;">{_esc(title)}</h1>
            <div class="muted">{_esc(subtitle)}</div>
          </div>
          {interim_box}
          <div class="notice-banner" style="border-style:dashed;">
            <strong class="mono">CRYPTOGRAPHIC SNAPSHOT ATTESTATION:</strong>
            <span class="mono">Snapshot={_esc(snapshot.snapshot_sha256[:24])}… · Content={_esc(content_sha[:24])}… · Findings={len(snapshot.finding_records)} · AG-12 Authority Preserved</span>
          </div>
          {meta_tbl}
        </div>"""

    if cl == "engineering_spec":
        return f"""<div class="cover-page cover-spec">
          <div class="c-bar">
            {logo_html}
            <div class="mono" style="font-size:8pt;color:#BAE6FD;">SPECIFICATION DOCUMENT · REV v{snapshot.document_version} · {_esc(lifecycle['short_badge'])}</div>
            <h1 style="color:#FFFFFF;font-size:20pt;margin:6px 0 4px;">{_esc(title)}</h1>
            <div style="color:#E0F2FE;font-size:9.8pt;">{_esc(subtitle)}</div>
          </div>
          {interim_box}
          {meta_tbl}
        </div>"""

    if cl == "assurance_seal":
        return f"""<div class="cover-page cover-assurance-seal">
          {logo_html}
          <div class="mono" style="color:{acc};font-size:8.5pt;font-weight:700;letter-spacing:0.1em;text-transform:uppercase;">{_esc(org)} · INDEPENDENT ASSURANCE</div>
          <h1 style="font-size:22pt;margin:10px 0 6px;">{_esc(title)}</h1>
          <p class="muted" style="font-size:10.5pt;">{_esc(subtitle)}</p>
          {interim_box}
          {meta_tbl}
        </div>"""

    if cl == "editorial_broadsheet":
        return f"""<div class="cover-page cover-editorial">
          {logo_html}
          <div style="font-size:8.5pt;letter-spacing:0.14em;text-transform:uppercase;color:{mut};margin-bottom:10px;">{_esc(org)} — Advisory Security Practice</div>
          <h1 style="font-size:24pt;margin:0 0 10px;font-weight:700;">{_esc(title)}</h1>
          <p class="muted" style="font-size:11pt;margin-bottom:18px;border-bottom:0.8pt solid {brd};padding-bottom:14px;">{_esc(subtitle)}</p>
          {interim_box}
          {meta_tbl}
        </div>"""

    # Default: left_band (Enterprise Executive)
    return f"""<div class="cover-page cover-left-band">
      {logo_html}
      <div class="mono" style="color:{acc};font-size:8.5pt;font-weight:700;letter-spacing:0.1em;text-transform:uppercase;">{_esc(org)}</div>
      <h1 style="font-size:23pt;margin:10px 0 8px;">{_esc(title)}</h1>
      <p class="muted" style="font-size:10.8pt;margin-bottom:18px;">{_esc(subtitle)}</p>
      {interim_box}
      {meta_tbl}
    </div>"""


def _build_themed_bar_svg(
    items: list[tuple[str, int, str]],
    title: str,
    *,
    is_dark: bool,
    text_color: str,
    muted_color: str,
    track_color: str,
    font_family: str = "Liberation Sans, DejaVu Sans, sans-serif",
    chart_style: str = "horizontal_bar",
) -> str:
    """Theme-aware offline SVG chart supporting horizontal_bar, stacked_pill, and compact_grid styles."""
    w = 640
    mx = max((int(v) for _, v, _ in items), default=1) or 1
    tot = sum(max(0, int(v)) for _, v, _ in items) or 1
    ff_esc = _esc(font_family.replace('"', "'"))
    if chart_style == "stacked_pill":
        h = 92
        bar_w = 608
        x_cur = 16.0
        segs = []
        leg = []
        for idx, (lbl, val, col) in enumerate(items):
            v = max(0, int(val))
            sw = (v / float(tot)) * bar_w if v > 0 else 0.0
            if sw > 0:
                segs.append(f'<rect x="{x_cur:.1f}" y="30" width="{sw:.1f}" height="20" fill="{col}" />')
                x_cur += sw
            lx = 16 + idx * 120
            leg.append(
                f'<rect x="{lx}" y="62" width="10" height="10" rx="2" fill="{col}" />'
                f'<text x="{lx + 14}" y="71" fill="{text_color}" font-size="8.6" font-weight="600" font-family="{ff_esc}">{_esc(lbl[:11])}: {v}</text>'
            )
        return (
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="100%" style="max-width:{w}px;display:block;margin:6px auto 10px;">'
            f'<text x="16" y="18" fill="{text_color}" font-size="11.5" font-weight="700" font-family="{ff_esc}">{_esc(title)}</text>'
            f'<rect x="16" y="30" width="{bar_w}" height="20" rx="4" fill="{track_color}" />'
            + "".join(segs)
            + "".join(leg)
            + "</svg>"
        )
    if chart_style == "compact_grid":
        cols = max(1, len(items))
        cw = 608.0 / cols
        h = 98
        cards = []
        for idx, (lbl, val, col) in enumerate(items):
            x = 16 + idx * cw
            v = max(0, int(val))
            pct = int(round((v / float(tot)) * 100)) if tot else 0
            cards.append(
                f'<rect x="{x + 3:.1f}" y="28" width="{cw - 6:.1f}" height="58" rx="4" fill="{track_color}" />'
                f'<rect x="{x + 3:.1f}" y="28" width="{cw - 6:.1f}" height="5" rx="2" fill="{col}" />'
                f'<text x="{x + cw / 2:.1f}" y="54" text-anchor="middle" fill="{text_color}" font-size="15" font-weight="700" font-family="DejaVu Sans Mono, monospace">{v}</text>'
                f'<text x="{x + cw / 2:.1f}" y="69" text-anchor="middle" fill="{muted_color}" font-size="7.6" font-weight="600" font-family="{ff_esc}">{_esc(lbl[:12])}</text>'
                f'<text x="{x + cw / 2:.1f}" y="80" text-anchor="middle" fill="{muted_color}" font-size="7.1" font-family="DejaVu Sans Mono, monospace">{pct}%</text>'
            )
        return (
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="100%" style="max-width:{w}px;display:block;margin:6px auto 10px;">'
            f'<text x="16" y="18" fill="{text_color}" font-size="11.5" font-weight="700" font-family="{ff_esc}">{_esc(title)}</text>'
            + "".join(cards)
            + "</svg>"
        )
    # Default: horizontal_bar
    row_h = 24
    h = 34 + len(items) * row_h
    bar_x = 136
    bar_max_w = 442
    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="100%" style="max-width:{w}px;display:block;margin:6px auto 10px;">',
        f'<text x="2" y="16" fill="{text_color}" font-size="11.5" font-weight="700" font-family="{ff_esc}">{_esc(title)}</text>',
    ]
    for i, (lbl, val, col) in enumerate(items):
        y = 28 + i * row_h
        bw = (float(val) / float(mx)) * bar_max_w if val > 0 else 0.0
        lines.append(
            f'<text x="{bar_x - 8}" y="{y + 12}" text-anchor="end" fill="{muted_color}" font-size="9.5" font-weight="600" font-family="{ff_esc}">{_esc(lbl)}</text>'
        )
        lines.append(
            f'<rect x="{bar_x}" y="{y + 2}" width="{bar_max_w}" height="13" rx="3" fill="{track_color}" />'
        )
        if bw > 0:
            lines.append(
                f'<rect x="{bar_x}" y="{y + 2}" width="{max(4.0, bw):.1f}" height="13" rx="3" fill="{col}" />'
            )
        lines.append(
            f'<text x="{bar_x + bar_max_w + 10}" y="{y + 12}" fill="{text_color}" font-size="10" font-weight="700" font-family="DejaVu Sans Mono, monospace">{int(val)}</text>'
        )
    lines.append("</svg>")
    return "".join(lines)


def _render_badge_span(label: str, bg_hex: str) -> str:
    fg = _contrast_fg(bg_hex)
    return f'<span class="badge" style="color:{fg};background:{bg_hex};">{_esc(label)}</span>'


def render_designer_html(
    snapshot: CanonicalReportSnapshot,
    config: ReportDesignConfig,
    *,
    lifecycle: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Render self-contained offline HTML using the exact selected template, profile, config, and filtered immutable snapshot."""
    filtered = filter_snapshot_for_design(snapshot, config)
    content_sha = compute_canonical_content_sha256(filtered)
    t = _resolve_theme_tokens(config)
    lc = lifecycle or detect_assessment_lifecycle_status(None, filtered)
    prof = DOCUMENT_PROFILES.get(config.profile_id, DOCUMENT_PROFILES["complete_technical"])
    sections_enabled = set(prof.get("sections") or ["exec", "findings", "evidence", "remediation", "integrity"])
    include_detailed = ("findings" in sections_enabled) or (config.profile_id in ("complete_technical", "detailed_findings", "evidence_assurance", "project_closure"))

    logo_info = load_logo_info(config.logo_id) if config.logo_id else None
    logo_uri = logo_info["data_uri"] if logo_info else ""

    title = _red(config.report_title_override or prof["title"], 160)
    conf = _red(config.confidentiality_label or prof.get("confidentiality") or "CONFIDENTIAL", 100)
    hdr_lbl = _red(config.header_text or f"{config.organization_name} · {filtered.project_id}", 88)
    ftr_lbl = _red(config.footer_text or f"{conf} · Content SHA-256: {content_sha[:12]}", 88)
    css = _build_template_css(t, config, lc, hdr_lbl, ftr_lbl)

    sev_pal = SEV_PALETTE_DARK if t["is_dark"] else SEV_PALETTE_LIGHT
    sev_d = filtered.severity_distribution or {}
    ver_d = filtered.verification_distribution or {}
    findings = filtered.finding_records
    ev_refs = filtered.evidence_references

    # Build ordered dynamic sections ONCE so TOC links, numbers, and body headings ALWAYS match
    sections: list[tuple[str, str, str, str]] = []  # (anchor_id, toc_num, title_text, body_html)
    sec_num = 1

    # Section 1: Executive Summary
    exec_parts: list[str] = []
    if lc["is_active_assessment"] or filtered.is_partial_or_interrupted:
        exec_parts.append(f'<div class="notice-banner notice-interim"><strong>{_esc(lc["document_lifecycle_label"])}:</strong> {_esc(lc["disclaimer"])}</div>')
    if filtered.synthetic_demonstration:
        exec_parts.append('<div class="notice-banner"><strong>SYNTHETIC FIXTURE NOTICE:</strong> Generated from an isolated benign synthetic verification dataset.</div>')
    conf_kpi_col = "#34D399" if t["is_dark"] else "#047857"
    unv_kpi_col = "#FBBF24" if t["is_dark"] else "#B45309"
    exec_parts.append(f"""
    <div class="kpi-row">
      <div class="kpi-cell"><div class="kpi-lbl">Selected Findings</div><div class="kpi-num">{len(findings)}</div></div>
      <div class="kpi-cell"><div class="kpi-lbl">AG-12 Confirmed</div><div class="kpi-num" style="color:{conf_kpi_col};">{ver_d.get('confirmed', 0)}</div></div>
      <div class="kpi-cell"><div class="kpi-lbl">Unverified / Pending</div><div class="kpi-num" style="color:{unv_kpi_col};">{ver_d.get('unverified', 0)}</div></div>
      <div class="kpi-cell"><div class="kpi-lbl">Critical / High</div><div class="kpi-num" style="color:{sev_pal['critical']};">{sev_d.get('critical', 0)} / {sev_d.get('high', 0)}</div></div>
      <div class="kpi-cell"><div class="kpi-lbl">Evidence Artifacts</div><div class="kpi-num">{len(ev_refs)}</div></div>
    </div>
    <p>This report presents the canonical security findings recorded for engagement <span class="mono">{_esc(filtered.project_id)}</span>
    (profile <span class="mono">{_esc(config.profile_id)}</span>, run <span class="mono">{_esc(filtered.assessment_run_id)}</span>, snapshot timestamp <span class="mono">{_esc(filtered.created_at_utc)}</span>).
    Independent AG-12 verification completeness for this snapshot is <strong>{lc['verification_completeness_pct']}%</strong>.
    All findings strictly retain their recorded severity, verification classification, and provenance without promotion or fabrication.</p>
    """)
    sections.append(("sec-exec", f"{sec_num:02d}", "Executive Summary & Assessment Posture", "".join(exec_parts)))
    sec_num += 1

    # Charts Section
    if config.show_charts:
        chart_track = "#1E293B" if t["is_dark"] else "#E2E8F0"
        chart_lbl = "#CBD5E1" if t["is_dark"] else "#475569"
        chart_txt = t["text"]
        chart_ff = t["font_body"]
        chart_st = t.get("chart_style", "horizontal_bar")
        sev_svg = sanitize_svg_fragment(_build_themed_bar_svg(
            [(s.upper(), int(sev_d.get(s, 0)), sev_pal[s]) for s in SEV_ORDER],
            "Finding Distribution by Severity",
            is_dark=t["is_dark"], text_color=chart_txt, muted_color=chart_lbl,
            track_color=chart_track, font_family=chart_ff, chart_style=chart_st,
        ))
        ver_svg = sanitize_svg_fragment(_build_themed_bar_svg(
            [
                ("CONFIRMED", int(ver_d.get("confirmed", 0)), "#10B981" if t["is_dark"] else "#059669"),
                ("UNVERIFIED", int(ver_d.get("unverified", 0)), "#F59E0B" if t["is_dark"] else "#D97706"),
                ("INCONCLUSIVE", int(ver_d.get("inconclusive", 0)), "#A78BFA" if t["is_dark"] else "#7C3AED"),
                ("FALSE POSITIVE", int(ver_d.get("false_positive", 0)), "#94A3B8" if t["is_dark"] else "#64748B"),
                ("INTERRUPTED", int(ver_d.get("interrupted_review", 0)), "#F87171" if t["is_dark"] else "#DC2626"),
            ],
            "AG-12 Independent Verification Breakdown",
            is_dark=t["is_dark"], text_color=chart_txt, muted_color=chart_lbl,
            track_color=chart_track, font_family=chart_ff, chart_style=chart_st,
        ))
        sections.append(("sec-analytics", f"{sec_num:02d}", "Severity & AG-12 Verification Analytics", f'<div class="chart-wrap">{sev_svg}</div><div class="chart-wrap">{ver_svg}</div>'))
        sec_num += 1

    # Profile-specific advisory compliance section
    if "compliance" in sections_enabled:
        comp = filtered.applicable_compliance_references or {}
        fws = comp.get("framework_versions") or {}
        hits = comp.get("control_hit_counts") or {}
        c_rows = []
        for k, v in fws.items():
            hm = hits.get(k) or {}
            htxt = ", ".join(f"{ck} ({cn})" for ck, cn in hm.items()) or "No mapped controls in this snapshot"
            vlbl = f"{v.get('name', k)} ({v.get('version', '—')})" if isinstance(v, dict) else str(v)
            c_rows.append(f'<tr><td class="mono"><strong>{_esc(k)}</strong></td><td>{_esc(vlbl)}</td><td class="mono">{_esc(htxt)}</td></tr>')
        comp_html = (
            f'<div class="notice-banner"><strong>Advisory Notice:</strong> {_esc(comp.get("advisory_notice") or "Control mappings indicate technical relevance only — no compliance certification is claimed.")}</div>'
            + ('<table class="rep-table" style="table-layout:fixed;"><thead><tr><th style="width:20%;">Framework</th><th style="width:30%;">Pinned Version</th><th style="width:50%;">Observed Controls</th></tr></thead><tbody>' + "".join(c_rows) + '</tbody></table>' if c_rows else '<p class="muted">No compliance framework mappings recorded for this snapshot.</p>')
        )
        sections.append(("sec-compliance", f"{sec_num:02d}", "Advisory Compliance Control Mapping", comp_html))
        sec_num += 1

    # Profile-specific business risk summary
    if "business_risk" in sections_enabled:
        br_rows = [
            f'<tr><td>{_render_badge_span(s.upper(), sev_pal[s])}</td><td class="cell-num">{int(sev_d.get(s, 0))}</td><td>{"Immediate executive escalation" if s == "critical" else ("High-priority remediation sprint" if s == "high" else ("Planned engineering cycle" if s == "medium" else "Backlog / hardening"))}</td></tr>'
            for s in SEV_ORDER
        ]
        br_html = '<table class="rep-table" style="table-layout:fixed;"><thead><tr><th style="width:20%;">Severity Tier</th><th style="width:15%;text-align:right;">Findings</th><th style="width:65%;">Risk Handling Posture</th></tr></thead><tbody>' + "".join(br_rows) + '</tbody></table>'
        sections.append(("sec-risk", f"{sec_num:02d}", "Business Risk Posture Summary", br_html))
        sec_num += 1

    # Master Findings Summary Register (ALWAYS includes 100% of selected findings — 0 to 1,000+!)
    if not findings:
        reg_html = '<div class="notice-banner">No findings matched the active selection or no findings were recorded in this snapshot. Zero findings were fabricated.</div>'
    else:
        reg_rows = []
        state_short = {
            "confirmed": "confirmed",
            "unverified": "unverified",
            "inconclusive": "inconclusive",
            "false_positive": "false_positive",
            "interrupted_review": "interrupted",
        }
        for idx, f in enumerate(findings, 1):
            f_sev = _effective_severity(f)
            scol = sev_pal.get(f_sev, "#64748B")
            st_lbl = state_short.get(f.verification_bucket, f.verification_bucket)
            reg_rows.append(
                f'<tr>'
                f'<td class="cell-num">{idx}</td>'
                f'<td class="cell-id"><strong>{_esc(f.finding_id)}</strong></td>'
                f'<td class="cell-wrap">{_esc(_red(f.title, 140))}</td>'
                f'<td>{_render_badge_span(f_sev.upper(), scol)}</td>'
                f'<td class="cell-state">{_esc(st_lbl)}</td>'
                f'<td class="cell-id">{_esc(f.cwe or "—")}</td>'
                f'<td class="mono">{_esc(_red(f.affected_component or "—", 80))}</td>'
                f'<td class="cell-num">{len(f.evidence_references)}</td>'
                f'</tr>'
            )
        reg_html = (
            '<table class="rep-table" style="table-layout:fixed;">'
            '<thead><tr>'
            '<th style="width:4.5%;text-align:right;">#</th>'
            '<th style="width:15%;">Finding ID</th>'
            '<th style="width:26.5%;">Title</th>'
            '<th style="width:10%;">Severity</th>'
            '<th style="width:13%;">AG-12 State</th>'
            '<th style="width:9.5%;">CWE</th>'
            '<th style="width:17%;">Component</th>'
            '<th style="width:4.5%;text-align:right;">Ev</th>'
            '</tr></thead>'
            f'<tbody>{"".join(reg_rows)}</tbody></table>'
        )
    sections.append(("sec-register", f"{sec_num:02d}", f"Findings Summary Register ({len(findings)} Findings)", reg_html))
    sec_num += 1

    # Detailed Technical Findings (profile-aware: executive_summary omits verbose dossier cards)
    if include_detailed:
        det_parts: list[str] = []
        if not findings:
            det_parts.append('<p class="muted">No technical findings to display in this snapshot.</p>')
        else:
            max_cards = min(len(findings), int(config.max_detailed_findings))
            unv_color = "#FBBF24" if t["is_dark"] else "#B45309"
            for f in findings[:max_cards]:
                f_sev = _effective_severity(f)
                raw_sev = str(f.original_severity or f.severity or f_sev).strip().lower()
                cal_note = f" (Raw: {raw_sev.upper()})" if raw_sev != f_sev else ""
                scol = sev_pal.get(f_sev, "#64748B")
                ev_txt = ", ".join(f.evidence_references[:8]) if f.evidence_references else "No recorded evidence artifact"
                ts_txt = ", ".join(f.evidence_capture_timestamps[:3]) if f.evidence_capture_timestamps else "Not recorded"
                comp_disp = f"{f.http_method} {f.affected_component}".strip() if f.http_method else (f.affected_component or "—")
                cvss_badge = (
                    f' <span class="badge" style="color:{t["text"]};border:0.6pt solid {t["border"]};background:{t["surface"]};">CVSS {_esc(f.cvss_score)}</span>'
                    if f.cvss_score
                    else ""
                )
                desc = _red(f.technical_description or f.recorded_observations or "No technical description recorded in source database.", 2600)
                t_an = _red(f.technical_analysis, 2600) if (f.technical_analysis and f.technical_analysis.strip() != (f.technical_description or "").strip()) else ""
                imp = _red(f.supported_impact, 1800) if f.supported_impact else ""
                obs = _red(f.recorded_observations, 2600) if f.recorded_observations else ""
                poc_d = _red(f.poc_description, 2600) if (config.show_poc_section and f.poc_description) else ""
                poc_c = _red(f.poc_script_code, 3600) if (config.show_poc_section and f.poc_script_code) else ""
                ctr_ev = _red(f.counterevidence, 1400) if f.counterevidence else ""
                rem = _red(f.remediation_guidance or f.confirmed_remediation or "Review recorded observations and apply least-privilege / input-validation controls.", 2200)
                unv_note = (
                    f'<p style="font-size:8.4pt;color:{unv_color};"><strong>Verification Notice:</strong> {_esc(_red(f.unverified_claim_notice or "Finding has not been independently confirmed by AG-12.", 260))}</p>'
                    if f.verification_bucket != "confirmed"
                    else ""
                )
                extra_blocks: list[str] = []
                if t_an:
                    extra_blocks.append(f'<div class="f-subhdr">Technical Analysis</div><p>{_prose_html(t_an)}</p>')
                if imp:
                    imp_lbl = "Original Claimed Impact (Rejected / False Positive)" if f.verification_bucket == "false_positive" else "Security Impact"
                    extra_blocks.append(f'<div class="f-subhdr">{imp_lbl}</div><p>{_prose_html(imp)}</p>')
                if obs:
                    extra_blocks.append(f'<div class="f-subhdr">Recorded Evidence &amp; Observations</div><div class="obs-box">{_esc(_strip_md_fences(obs))}</div>')
                if poc_d or poc_c:
                    poc_attr = "AG-12 Verified Reproduction" if f.verification_bucket == "confirmed" else f"Recorded Proposer PoC — {f.verification_bucket}"
                    poc_inner = ""
                    if poc_d:
                        poc_inner += f'<div class="poc-steps">{_prose_html(_strip_md_fences(poc_d))}</div>'
                    if poc_c:
                        poc_inner += f'<pre class="code-box">{_esc(_strip_md_fences(poc_c))}</pre>'
                    extra_blocks.append(f'<div class="f-subhdr">Proof of Concept ({_esc(poc_attr)})</div>{poc_inner}')
                if ctr_ev:
                    extra_blocks.append(f'<div class="f-subhdr">Counterevidence &amp; Verification Notes</div><p>{_prose_html(ctr_ev)}</p>')
                rem_block = (
                    f'<div class="f-subhdr">Remediation Guidance</div><p>{_prose_html(rem)}</p>'
                    if config.show_remediation_section
                    else ""
                )

                det_parts.append(f"""
                <div class="finding-card" style="border-left-color:{scol};">
                  <div class="finding-head">
                    <div class="finding-title-cell">{_esc(f.finding_id)} — {_esc(_red(f.title, 180))}</div>
                    <div class="finding-meta-cell">
                      {_render_badge_span(f_sev.upper() + cal_note, scol)}
                      <span class="badge" style="color:{t['text']};border:0.6pt solid {t['border']};background:{t['surface']};">{_esc(f.verification_bucket)}</span>{cvss_badge}
                    </div>
                  </div>
                  <table class="kv-grid">
                    <tr><td class="k">Affected Component</td><td class="mono">{_esc(_red(comp_disp, 200))}</td><td class="k">CWE</td><td class="mono">{_esc(f.cwe or 'Unmapped')}</td></tr>
                    <tr><td class="k">Reviewer Attribution</td><td class="mono">{_esc(_red(f.independent_reviewer_attribution or 'Recorded', 80))}</td><td class="k">Evidence State</td><td class="mono">{_esc(f.evidence_integrity_state)} (AG-12 Seal: {'Yes' if f.ag12_seal_present else 'No'})</td></tr>
                    <tr><td class="k">Evidence References</td><td class="mono" colspan="3">{_esc(ev_txt)}</td></tr>
                    <tr><td class="k">Recorded Timestamps</td><td class="mono" colspan="3">{_esc(ts_txt)}</td></tr>
                  </table>
                  {unv_note}
                  <div class="f-subhdr">Description</div>
                  <p>{_prose_html(desc)}</p>
                  {"".join(extra_blocks)}
                  {rem_block}
                </div>
                """)
            if len(findings) > max_cards:
                det_parts.append(
                    f'<div class="notice-banner"><strong>High-Volume Condensed Mode:</strong> Detailed cards rendered for top {max_cards} of {len(findings)} findings; '
                    f'all {len(findings)} findings remain completely enumerated in the Master Findings Register and exported JSON/SARIF/MD artifacts.</div>'
                )
        sections.append(("sec-findings", f"{sec_num:02d}", "Technical Findings, Proof of Concept & Evidence", "".join(det_parts)))
        sec_num += 1

    # Prioritized Remediation Roadmap
    if config.show_remediation_section:
        rems = filtered.remediation_recommendations
        eff_sev_lookup = {f.finding_id: _effective_severity(f) for f in findings}
        rem_src = rems if rems else [
            {"finding_id": f.finding_id, "severity": _effective_severity(f), "verification_bucket": f.verification_bucket, "guidance": f.remediation_guidance or f.title}
            for f in findings
        ]
        rem_cap = 200
        rem_rows = "".join(
            f'<tr><td class="cell-id">{_esc(r.get("finding_id", "—"))}</td><td>{_esc(eff_sev_lookup.get(str(r.get("finding_id", "")), str(r.get("severity", "")).lower()).upper())}</td><td class="cell-state">{_esc(r.get("verification_bucket", "—"))}</td><td class="cell-wrap">{_esc(_red(r.get("guidance", ""), 260))}</td></tr>'
            for r in rem_src[:rem_cap]
        )
        if rem_rows:
            r_html = (
                '<table class="rep-table" style="table-layout:fixed;"><thead><tr><th style="width:16%;">Finding ID</th><th style="width:11%;">Severity</th><th style="width:15%;">AG-12 State</th><th style="width:58%;">Corrective Action</th></tr></thead>'
                f'<tbody>{rem_rows}</tbody></table>'
            )
            if len(rem_src) > rem_cap:
                r_html += f'<p class="muted" style="font-size:8pt;">Showing top {rem_cap} of {len(rem_src)} remediation actions; complete list is preserved in JSON/Markdown exports.</p>'
        else:
            r_html = '<p class="muted">No open remediation items recorded in this snapshot.</p>'
        sections.append(("sec-remediation", f"{sec_num:02d}", "Prioritized Remediation Roadmap", r_html))
        sec_num += 1

    # Appendices (dynamically labeled A, B so skipping Evidence never jumps straight to Appendix B!)
    app_letters = iter(("A", "B", "C"))
    if config.show_evidence_appendix:
        al = next(app_letters)
        if not ev_refs:
            ev_html = '<p class="muted">No external evidence files recorded in this snapshot.</p>'
        else:
            ev_cap = 120
            ev_rows = "".join(
                f'<tr><td class="cell-id">{_esc(e.evidence_id)}</td><td class="cell-id">{_esc(e.finding_id or "—")}</td><td class="cell-state">{_esc(e.integrity_state)}</td><td class="cell-id">{_esc((e.sha256 or "—")[:24])}</td><td class="cell-id">{_esc(e.captured_at_utc or "—")}</td></tr>'
                for e in ev_refs[:ev_cap]
            )
            ev_html = (
                '<table class="rep-table" style="table-layout:fixed;"><thead><tr><th style="width:22%;">Evidence ID</th><th style="width:16%;">Finding ID</th><th style="width:18%;">Integrity</th><th style="width:22%;">SHA-256 Prefix</th><th style="width:22%;">Captured UTC</th></tr></thead>'
                f'<tbody>{ev_rows}</tbody></table>'
            )
            if len(ev_refs) > ev_cap:
                ev_html += f'<p class="muted" style="font-size:8pt;">Showing first {ev_cap} of {len(ev_refs)} recorded evidence custody artifacts in PDF layout; complete {len(ev_refs)}-artifact ledger is preserved in exported JSON and Evidence Pack ZIP.</p>'
        sections.append(("sec-evidence", f"App {al}", f"Appendix {al} — Recorded Evidence Custody ({len(ev_refs)} Artifacts)", ev_html))

    al_b = next(app_letters)
    prov_html = f"""
    <table class="rep-table" style="table-layout:fixed;">
      <tbody>
        <tr><td style="width:32%;font-weight:700;">Report Designer Version</td><td class="mono">Hybrid STRIX v{REPORT_DESIGNER_VERSION} (Canonical Schema v{filtered.report_schema_version})</td></tr>
        <tr><td style="font-weight:700;">Visual Template Applied</td><td class="mono">{_esc(t['number'])} · {_esc(t['name'])} ({_esc(t['id'])}) · {_esc(t['paper_size'])} {_esc(t['orientation'])}</td></tr>
        <tr><td style="font-weight:700;">Report Profile</td><td class="mono">{_esc(config.profile_id)}</td></tr>
        <tr><td style="font-weight:700;">Canonical Snapshot SHA-256</td><td class="mono">{_esc(filtered.snapshot_sha256)}</td></tr>
        <tr><td style="font-weight:700;">Canonical Content SHA-256</td><td class="mono">{_esc(content_sha)}</td></tr>
        <tr><td style="font-weight:700;">Content-Presentation Separation</td><td>Verified — presentation styling does not modify canonical finding IDs, severities, AG-12 statuses, or evidence records.</td></tr>
        <tr><td style="font-weight:700;">Certification Claimed</td><td class="mono">False (Technical assurance report only; no compliance certification claimed)</td></tr>
      </tbody>
    </table>
    """
    sections.append(("sec-provenance", f"App {al_b}", f"Appendix {al_b} — Content Integrity & Provenance Statement", prov_html))

    parts: list[str] = ['<div class="report-sheet">']
    show_hdr_logo = bool(logo_uri and (config.logo_placement in ("cover_and_header", "header_only") or not config.show_cover_page))
    if show_hdr_logo:
        parts.append(f'<div class="hdr-logo-bar"><img class="hdr-logo-img" src="{logo_uri}" alt="Organization Logo"/><span class="mono muted">{_esc(hdr_lbl)}</span></div>')
    elif config.show_header:
        parts.append(f'<div class="screen-hdr"><span>{_esc(hdr_lbl)}</span><span class="mono" style="color:{t["accent"]};font-weight:700;">{_esc(lc["short_badge"])}</span></div>')

    if config.show_cover_page:
        parts.append(_render_cover_html(t, config, filtered, lc, content_sha, logo_uri))

    if config.show_toc:
        toc_li = "".join(
            f'<li><a class="toc-link" href="#{aid}"><span class="toc-num">{num}</span>{_esc(lbl)}</a></li>'
            for aid, num, lbl, _ in sections
        )
        parts.append(f'<h2 class="sec-title">Table of Contents</h2><ul class="toc-list">{toc_li}</ul>')

    for aid, num, lbl, body in sections:
        heading = lbl if num.startswith("App ") else f"{int(num)}. {lbl}"
        parts.append(f'<h2 id="{aid}" class="sec-title">{_esc(heading)}</h2>{body}')

    if config.show_footer or config.show_page_numbers:
        f_left = _esc(ftr_lbl) if config.show_footer else ""
        f_right = "Page 1 (Screen Preview)" if config.show_page_numbers else ""
        parts.append(f'<div class="screen-ftr"><span>{f_left}</span><span class="mono">{f_right}</span></div>')
    parts.append("</div>")

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{_esc(title)} — {_esc(filtered.project_id)}</title>
<style>{css}</style>
</head>
<body>
{''.join(parts)}
</body>
</html>"""

    try:
        from nexus.enterprise_p65.rbac_and_audit import audit_secrets_hygiene
        hyg = audit_secrets_hygiene(html_doc)
        if not hyg.get("clean"):
            html_doc = _red(html_doc, max_len=0)
    except Exception:
        pass

    return {
        "html": html_doc,
        "filtered_snapshot": filtered,
        "canonical_content_sha256": content_sha,
        "lifecycle": lc,
        "theme_tokens": t,
    }


# ---------------------------------------------------------------------------
# PDF Rendering (WeasyPrint 70.0 + ReportLab Fallback + Exact Page Count)
# ---------------------------------------------------------------------------
def _designer_offline_url_fetcher(url: str, timeout: int = 10, ssl_context: Any = None) -> Any:
    """Strict allowlist offline url_fetcher compatible with WeasyPrint 70.0+: ONLY inline data: URIs allowed."""
    low = (url or "").strip().lower()
    if not low.startswith("data:"):
        raise ValueError(f"Non-data URI fetching is disabled in offline STRIX Report Designer: {url[:80]}")
    import weasyprint
    urls_mod = getattr(weasyprint, "urls", None)
    if urls_mod is not None and hasattr(urls_mod, "URLFetcher"):
        return urls_mod.URLFetcher(allowed_protocols=("data",))(url)
    return weasyprint.default_url_fetcher(url, timeout=timeout, ssl_context=ssl_context)


_WEASYPRINT_SUBPROC_CODE = """
import sys, pathlib, weasyprint
html_p = pathlib.Path(sys.argv[1])
pdf_p = pathlib.Path(sys.argv[2])
urls_mod = getattr(weasyprint, "urls", None)
if urls_mod is not None and hasattr(urls_mod, "URLFetcher"):
    _base_fetcher = urls_mod.URLFetcher(allowed_protocols=("data",))
    def _offline_fetch(url, timeout=10, ssl_context=None):
        if not (url or "").strip().lower().startswith("data:"):
            raise ValueError("Non-data URI blocked")
        return _base_fetcher(url)
else:
    def _offline_fetch(url, timeout=10, ssl_context=None):
        if not (url or "").strip().lower().startswith("data:"):
            raise ValueError("Non-data URI blocked")
        return weasyprint.default_url_fetcher(url, timeout=timeout, ssl_context=ssl_context)
raw = weasyprint.HTML(string=html_p.read_text(encoding="utf-8"), url_fetcher=_offline_fetch).write_pdf()
pdf_p.write_bytes(raw)
""".strip()


_WEASYPRINT_SEMAPHORE = threading.BoundedSemaphore(2)


def _render_weasyprint_isolated(html_text: str, pdf_path: Path, *, timeout_s: float = 120.0) -> None:
    """
    Execute WeasyPrint inside a short-lived isolated subprocess so Pango/Cairo/Fontconfig
    arenas are 100% reclaimed by the OS on worker exit (zero permanent dashboard RSS bloat).
    Bounded to 2 concurrent workers via module semaphore to prevent CPU/RAM spikes.
    """
    with _WEASYPRINT_SEMAPHORE:
        with tempfile.TemporaryDirectory(prefix="strix_wp_worker_") as td:
            in_html = Path(td) / "in.html"
            out_pdf = Path(td) / "out.pdf"
            in_html.write_text(html_text, encoding="utf-8")
            env = os.environ.copy()
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            env["MALLOC_ARENA_MAX"] = "2"
            cp = subprocess.run(
                [sys.executable, "-c", _WEASYPRINT_SUBPROC_CODE, str(in_html), str(out_pdf)],
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout_s,
            )
            if cp.returncode != 0 or not out_pdf.is_file() or out_pdf.stat().st_size < 100:
                raise RuntimeError(f"Isolated WeasyPrint worker failed (rc={cp.returncode}): {(cp.stderr or '')[-240:]}")
            _atomic_write_bytes(pdf_path, out_pdf.read_bytes(), mode=0o640)


def render_designer_pdf(
    snapshot: CanonicalReportSnapshot,
    config: ReportDesignConfig,
    pdf_path: Path,
    *,
    lifecycle: dict[str, Any] | None = None,
    html_bundle: dict[str, Any] | None = None,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    bundle = html_bundle or render_designer_html(snapshot, config, lifecycle=lifecycle)
    html_text = bundle["html"]
    filtered = bundle["filtered_snapshot"]
    engine_used = "weasyprint"
    fallback_reason = ""
    prof = DOCUMENT_PROFILES.get(config.profile_id, DOCUMENT_PROFILES["complete_technical"])
    title = _red(config.report_title_override or prof["title"], 160)
    org = _red(config.organization_name or "STRIX Hybrid CTF Security Assurance", 120)

    use_isolated = os.environ.get("STRIX_DESIGNER_INPROCESS_PDF", "").strip() != "1"
    try:
        if use_isolated:
            _render_weasyprint_isolated(html_text, pdf_path)
            engine_used = "weasyprint_isolated_worker"
        else:
            import weasyprint
            with _WEASYPRINT_SEMAPHORE:
                pdf_bytes = weasyprint.HTML(string=html_text, url_fetcher=_designer_offline_url_fetcher).write_pdf()
            _atomic_write_bytes(pdf_path, pdf_bytes, mode=0o640)
    except Exception as exc:
        engine_used = "reportlab_fallback"
        fallback_reason = str(exc)[:240]
        t_cfg = bundle.get("theme_tokens") or _resolve_theme_tokens(config)
        _render_reportlab_fallback_pdf(
            filtered,
            pdf_path,
            profile_id=config.profile_id,
            appearance_id="enterprise_navy",
            fallback_reason=fallback_reason,
            design_config={
                "primary": t_cfg.get("primary"),
                "secondary": t_cfg.get("secondary"),
                "accent": t_cfg.get("accent"),
                "title": title,
                "subtitle": _red(config.report_subtitle_override or prof["subtitle"], 240),
                "org": org,
                "confidentiality": _red(config.confidentiality_label or prof.get("confidentiality") or "CONFIDENTIAL", 100),
                "paper_size": config.paper_size,
                "orientation": config.orientation,
                "margin_mm": float(config.margin_mm),
                "font_size_pt": float(config.font_size_pt),
                "show_header": bool(config.show_header),
                "show_footer": bool(config.show_footer),
                "show_page_numbers": bool(config.show_page_numbers),
                "header_text": _red(config.header_text or f"{org} · {filtered.project_id}", 90),
                "footer_text": _red(config.footer_text or f"{filtered.project_id} · {bundle['canonical_content_sha256'][:12]}", 90),
                "show_remediation_section": bool(config.show_remediation_section),
                "show_poc_section": bool(config.show_poc_section),
                "show_evidence_appendix": bool(config.show_evidence_appendix),
                "max_detailed_findings": int(config.max_detailed_findings),
            },
        )

    stamp = stamp_and_verify_pdf(
        pdf_path,
        filtered,
        profile_id=config.profile_id,
        renderer_used=engine_used,
        title_override=title,
        author_override=org,
    )
    pdf_sha = _sha256_file(pdf_path)
    return {
        "pdf_path": str(pdf_path),
        "pdf_sha256": pdf_sha,
        "size_bytes": pdf_path.stat().st_size,
        "page_count": int(stamp.get("page_count") or 1),
        "valid_pdf": bool(stamp.get("valid_pdf", True)),
        "engine_used": engine_used,
        "fallback_reason": fallback_reason,
        "render_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "canonical_content_sha256": bundle["canonical_content_sha256"],
        "lifecycle": bundle["lifecycle"],
    }


def _safe_md_fence(text: str, lang: str = "") -> str:
    """Wrap arbitrary text in a Markdown backtick fence longer than any internal backtick run."""
    body = str(text or "")
    longest = 2
    for m in re.finditer(r"`+", body):
        ln = len(m.group(0))
        if ln > longest:
            longest = ln
    fence = "`" * (longest + 1)
    return f"{fence}{lang}\n{body}\n{fence}"


def _md_cell(val: Any, max_len: int = 160) -> str:
    return _red(val, max_len).replace("\r", " ").replace("\n", " ").replace("|", "\\|").strip() or "—"


def render_designer_markdown(
    snapshot: CanonicalReportSnapshot,
    config: ReportDesignConfig,
    *,
    lifecycle: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Generate a profile-aware, redacted, fence-safe Markdown report aligned with HTML/PDF/DOCX."""
    t0 = time.perf_counter()
    filtered = filter_snapshot_for_design(snapshot, config)
    content_sha = compute_canonical_content_sha256(filtered)
    t = _resolve_theme_tokens(config)
    lc = lifecycle or detect_assessment_lifecycle_status(None, filtered)
    prof = DOCUMENT_PROFILES.get(config.profile_id, DOCUMENT_PROFILES["complete_technical"])
    sections_enabled = set(prof.get("sections") or ["exec", "findings", "evidence", "remediation", "integrity"])
    include_detailed = ("findings" in sections_enabled) or (
        config.profile_id in ("complete_technical", "detailed_findings", "evidence_assurance", "project_closure")
    )

    title = _red(config.report_title_override or prof["title"], 180)
    subtitle = _red(config.report_subtitle_override or prof["subtitle"], 240)
    org = _red(config.organization_name or "STRIX Hybrid CTF Security Assurance", 120)
    conf = _red(config.confidentiality_label or prof.get("confidentiality") or "CONFIDENTIAL", 100)
    findings = filtered.finding_records
    ev_refs = filtered.evidence_references
    sev_d = filtered.severity_distribution or {}
    ver_d = filtered.verification_distribution or {}

    toc_entries: list[tuple[str, str, str]] = []
    body_blocks: list[str] = []
    sec_num = 1

    # Section 1: Executive Summary
    sec_lbl = "Executive Summary & Assessment Posture"
    toc_entries.append((f"{sec_num:02d}", sec_lbl, "executive-summary"))
    exec_lines = [f"## {sec_num}. {sec_lbl}", ""]
    if lc["is_active_assessment"] or filtered.is_partial_or_interrupted:
        exec_lines.append(f"> **{lc['document_lifecycle_label']}:** {lc['disclaimer']}\n")
    if filtered.synthetic_demonstration:
        exec_lines.append("> **SYNTHETIC FIXTURE NOTICE:** Generated from an isolated benign synthetic verification dataset.\n")
    exec_lines.extend([
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| Selected Findings | {len(findings)} |",
        f"| AG-12 Confirmed | {ver_d.get('confirmed', 0)} |",
        f"| Unverified / Pending | {ver_d.get('unverified', 0)} |",
        f"| Inconclusive | {ver_d.get('inconclusive', 0)} |",
        f"| False Positives | {ver_d.get('false_positive', 0)} |",
        f"| Interrupted Review | {ver_d.get('interrupted_review', 0)} |",
        f"| Severity (C / H / M / L / I) | {sev_d.get('critical',0)} / {sev_d.get('high',0)} / {sev_d.get('medium',0)} / {sev_d.get('low',0)} / {sev_d.get('info',0)} |",
        f"| Evidence Artifacts Linked | {len(ev_refs)} |",
        f"| Verification Completeness | {lc['verification_completeness_pct']}% |",
        "",
    ])
    body_blocks.append("\n".join(exec_lines))
    sec_num += 1

    if config.show_charts:
        sec_lbl = "Severity & AG-12 Verification Breakdown"
        toc_entries.append((f"{sec_num:02d}", sec_lbl, "analytics"))
        mx_s = max((int(sev_d.get(s, 0)) for s in SEV_ORDER), default=1) or 1
        ch_lines = [f"## {sec_num}. {sec_lbl}", "", "| Severity | Count | Bar |", "| :--- | ---: | :--- |"]
        for s in SEV_ORDER:
            v = int(sev_d.get(s, 0))
            bars = "█" * int(round((v / mx_s) * 20)) if v > 0 else "·"
            ch_lines.append(f"| {s.upper()} | {v} | `{bars}` |")
        ch_lines.extend(["", "| AG-12 State | Count |", "| :--- | ---: |"])
        for bk in ("confirmed", "unverified", "inconclusive", "false_positive", "interrupted_review"):
            ch_lines.append(f"| {bk} | {int(ver_d.get(bk, 0))} |")
        ch_lines.append("")
        body_blocks.append("\n".join(ch_lines))
        sec_num += 1

    if "compliance" in sections_enabled:
        sec_lbl = "Advisory Compliance Control Mapping"
        toc_entries.append((f"{sec_num:02d}", sec_lbl, "compliance"))
        comp = filtered.applicable_compliance_references or {}
        fws = comp.get("framework_versions") or {}
        hits = comp.get("control_hit_counts") or {}
        cl = [
            f"## {sec_num}. {sec_lbl}", "",
            f"> **Advisory Notice:** {comp.get('advisory_notice') or 'Control mappings indicate technical relevance only — no compliance certification is claimed.'}", "",
        ]
        if fws:
            cl.extend(["| Framework | Pinned Version | Observed Controls |", "| :--- | :--- | :--- |"])
            for k, v in fws.items():
                hm = hits.get(k) or {}
                htxt = ", ".join(f"{ck} ({cn})" for ck, cn in hm.items()) or "None"
                vlbl = f"{v.get('name', k)} ({v.get('version', '—')})" if isinstance(v, dict) else str(v)
                cl.append(f"| {_md_cell(k, 40)} | {_md_cell(vlbl, 80)} | {_md_cell(htxt, 160)} |")
        else:
            cl.append("No compliance framework mappings recorded for this snapshot.")
        cl.append("")
        body_blocks.append("\n".join(cl))
        sec_num += 1

    if "business_risk" in sections_enabled:
        sec_lbl = "Business Risk Posture Summary"
        toc_entries.append((f"{sec_num:02d}", sec_lbl, "business-risk"))
        bl = [f"## {sec_num}. {sec_lbl}", "", "| Severity Tier | Findings | Risk Handling Posture |", "| :--- | ---: | :--- |"]
        for s in SEV_ORDER:
            posture = (
                "Immediate executive escalation" if s == "critical"
                else ("High-priority remediation sprint" if s == "high"
                      else ("Planned engineering cycle" if s == "medium" else "Backlog / hardening"))
            )
            bl.append(f"| {s.upper()} | {int(sev_d.get(s, 0))} | {posture} |")
        bl.append("")
        body_blocks.append("\n".join(bl))
        sec_num += 1

    # Complete Findings Register (100% of selected findings — 0 to 1,000+)
    sec_lbl = f"Findings Summary Register ({len(findings)} Findings)"
    toc_entries.append((f"{sec_num:02d}", sec_lbl, "findings-register"))
    rl = [f"## {sec_num}. {sec_lbl}", ""]
    if not findings:
        rl.append("No findings matched the active selection or no findings were recorded in this snapshot.")
    else:
        rl.extend(["| # | Finding ID | Title | Severity | AG-12 State | CWE | Component | Ev |", "| ---: | :--- | :--- | :--- | :--- | :--- | :--- | ---: |"])
        for idx, f in enumerate(findings, 1):
            rl.append(
                f"| {idx} | {_md_cell(f.finding_id, 40)} | {_md_cell(f.title, 120)} | "
                f"{_effective_severity(f).upper()} | {_md_cell(f.verification_bucket, 30)} | "
                f"{_md_cell(f.cwe or '—', 24)} | {_md_cell(f.affected_component or '—', 80)} | {len(f.evidence_references)} |"
            )
    rl.append("")
    body_blocks.append("\n".join(rl))
    sec_num += 1

    if include_detailed:
        sec_lbl = "Technical Findings, Proof of Concept & Evidence"
        toc_entries.append((f"{sec_num:02d}", sec_lbl, "technical-findings"))
        dl = [f"## {sec_num}. {sec_lbl}", ""]
        if not findings:
            dl.append("No technical findings to display in this snapshot.\n")
        else:
            max_cards = min(len(findings), int(config.max_detailed_findings))
            for f in findings[:max_cards]:
                f_sev = _effective_severity(f)
                raw_sev = str(f.original_severity or f.severity or f_sev).strip().lower()
                sev_disp = f"{f_sev.upper()} (Raw: {raw_sev.upper()})" if raw_sev != f_sev else f_sev.upper()
                comp_disp = f"{f.http_method} {f.affected_component}".strip() if f.http_method else (f.affected_component or "—")
                dl.append(f"### {f.finding_id} — {_red(f.title, 160)}")
                dl.append("")
                dl.append(
                    f"- **Severity:** {sev_disp}\n"
                    f"- **AG-12 State:** `{f.verification_bucket}` (Seal: {'Yes' if f.ag12_seal_present else 'No'})\n"
                    f"- **CWE:** {f.cwe or 'Unmapped'}{' | **CVSS:** ' + str(f.cvss_score) if f.cvss_score else ''}\n"
                    f"- **Component:** `{_md_cell(comp_disp, 160)}`\n"
                    f"- **Reviewer:** {_red(f.independent_reviewer_attribution or 'Recorded', 80)}\n"
                    f"- **Evidence Refs:** {', '.join(f.evidence_references[:12]) or 'None'}"
                )
                if f.verification_bucket != "confirmed":
                    dl.append(f"\n> **Verification Notice:** {_red(f.unverified_claim_notice or 'Finding has not been independently confirmed by AG-12.', 260)}")
                dl.append(f"\n**Description**\n\n{_red(f.technical_description or f.recorded_observations or 'Not recorded.', 3000)}")
                if f.technical_analysis and f.technical_analysis.strip() != (f.technical_description or "").strip():
                    dl.append(f"\n**Technical Analysis**\n\n{_red(f.technical_analysis, 3000)}")
                if f.supported_impact:
                    lbl = "Original Claimed Impact (Rejected / False Positive)" if f.verification_bucket == "false_positive" else "Security Impact"
                    dl.append(f"\n**{lbl}**\n\n{_red(f.supported_impact, 2000)}")
                if f.recorded_observations:
                    dl.append(f"\n**Recorded Evidence & Observations**\n\n{_safe_md_fence(_red(f.recorded_observations, 3000), 'text')}")
                if config.show_poc_section and (f.poc_description or f.poc_script_code):
                    poc_attr = "AG-12 Verified Reproduction" if f.verification_bucket == "confirmed" else f"Recorded Proposer PoC — {f.verification_bucket}"
                    dl.append(f"\n**Proof of Concept ({poc_attr})**")
                    if f.poc_description:
                        dl.append(f"\n{_red(f.poc_description, 3000)}")
                    if f.poc_script_code:
                        dl.append(f"\n{_safe_md_fence(_red(f.poc_script_code, 4000), 'text')}")
                if f.counterevidence:
                    dl.append(f"\n**Counterevidence & Verification Notes**\n\n{_red(f.counterevidence, 1500)}")
                if config.show_remediation_section:
                    dl.append(f"\n**Remediation Guidance**\n\n{_red(f.remediation_guidance or f.confirmed_remediation or 'Apply least-privilege and input-validation controls.', 2200)}")
                dl.append("")
            if len(findings) > max_cards:
                dl.append(
                    f"> **High-Volume Condensed Mode:** Detailed sections rendered for top {max_cards} of {len(findings)} findings; "
                    f"all {len(findings)} findings remain completely enumerated in the Findings Summary Register above.\n"
                )
        body_blocks.append("\n".join(dl))
        sec_num += 1

    if config.show_remediation_section:
        sec_lbl = "Prioritized Remediation Roadmap"
        toc_entries.append((f"{sec_num:02d}", sec_lbl, "remediation"))
        rems = filtered.remediation_recommendations
        eff_sev_lookup = {f.finding_id: _effective_severity(f) for f in findings}
        rem_src = rems if rems else [
            {"finding_id": f.finding_id, "severity": _effective_severity(f), "verification_bucket": f.verification_bucket, "guidance": f.remediation_guidance or f.confirmed_remediation or f.title}
            for f in findings
        ]
        rml = [f"## {sec_num}. {sec_lbl}", ""]
        if rem_src:
            rml.extend(["| Finding ID | Severity | AG-12 State | Corrective Action |", "| :--- | :--- | :--- | :--- |"])
            for r in rem_src:
                rfid = str(r.get("finding_id") or "—")
                rml.append(f"| {_md_cell(rfid, 40)} | {eff_sev_lookup.get(rfid, str(r.get('severity') or '')).upper()} | {_md_cell(r.get('verification_bucket') or '—', 30)} | {_md_cell(r.get('guidance') or '', 240)} |")
        else:
            rml.append("No open remediation items recorded in this snapshot.")
        rml.append("")
        body_blocks.append("\n".join(rml))
        sec_num += 1

    app_letters = iter(("A", "B", "C"))
    if config.show_evidence_appendix:
        al = next(app_letters)
        sec_lbl = f"Appendix {al} — Recorded Evidence Custody ({len(ev_refs)} Artifacts)"
        toc_entries.append((f"App {al}", sec_lbl, f"appendix-{al.lower()}"))
        evl = [f"## {sec_lbl}", ""]
        if ev_refs:
            evl.extend(["| Evidence ID | Finding ID | Integrity | SHA-256 Prefix | Captured UTC |", "| :--- | :--- | :--- | :--- | :--- |"])
            for e in ev_refs:
                evl.append(f"| {_md_cell(e.evidence_id, 48)} | {_md_cell(e.finding_id or '—', 40)} | {_md_cell(e.integrity_state, 32)} | `{(e.sha256 or '—')[:24]}` | {_md_cell(e.captured_at_utc or '—', 32)} |")
        else:
            evl.append("No external evidence files recorded in this snapshot.")
        evl.append("")
        body_blocks.append("\n".join(evl))

    al_b = next(app_letters)
    sec_lbl = f"Appendix {al_b} — Content Integrity & Provenance Statement"
    toc_entries.append((f"App {al_b}", sec_lbl, f"appendix-{al_b.lower()}"))
    body_blocks.append("\n".join([
        f"## {sec_lbl}", "",
        "| Field | Value |",
        "| :--- | :--- |",
        f"| Report Designer Version | Hybrid STRIX v{REPORT_DESIGNER_VERSION} (Canonical Schema v{filtered.report_schema_version}) |",
        f"| Visual Template Applied | {t['number']} · {t['name']} (`{t['id']}`) · {t['paper_size']} {t['orientation']} |",
        f"| Report Profile | `{config.profile_id}` |",
        f"| Canonical Snapshot SHA-256 | `{filtered.snapshot_sha256}` |",
        f"| Canonical Content SHA-256 | `{content_sha}` |",
        "| Certification Claimed | `False` (Technical assurance report only) |",
        "",
    ]))

    header_lines = [
        f"# {title}",
        "",
        f"*{subtitle}*",
        "",
        f"- **Organization:** {org}",
        f"- **Project ID:** `{filtered.project_id}`",
        f"- **Client / Target:** {_red(config.client_name or filtered.assessment_scope.get('target_url') or filtered.project_id, 120)}",
        f"- **Assessment Run ID:** `{filtered.assessment_run_id}`",
        f"- **Lifecycle Status:** {lc['document_lifecycle_label']} ({lc['verification_completeness_pct']}% reviewed)",
        f"- **Snapshot Timestamp (UTC):** `{filtered.created_at_utc}`",
        f"- **Classification:** {conf}",
        f"- **Canonical Content SHA-256:** `{content_sha}`",
        "",
    ]
    if config.show_toc:
        header_lines.append("## Table of Contents\n")
        for num, lbl, slug in toc_entries:
            header_lines.append(f"- **{num}** — [{lbl}](#{slug})")
        header_lines.append("")

    md_text = "\n".join(header_lines + body_blocks).strip() + "\n"
    try:
        from nexus.enterprise_p65.rbac_and_audit import audit_secrets_hygiene
        hyg = audit_secrets_hygiene(md_text)
        if not hyg.get("clean"):
            md_text = _red(md_text, max_len=0)
    except Exception:
        pass
    return {
        "markdown": md_text,
        "sha256": _sha256_bytes(md_text.encode("utf-8")),
        "size_bytes": len(md_text.encode("utf-8")),
        "canonical_content_sha256": content_sha,
        "render_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "lifecycle": lc,
    }


def render_single_page_thumbnail(pdf_path: Path, out_dir: Path, page_num: int, *, dpi: int = 96) -> Path | None:
    """Incremental on-demand single-page PNG thumbnail rasterization via pdftoppm."""
    pdftoppm = shutil.which("pdftoppm")
    if not pdftoppm or not pdf_path.is_file():
        return None
    p = max(1, int(page_num))
    out_dir.mkdir(parents=True, exist_ok=True)
    cached = out_dir / f"thumb_p{p}.png"
    if cached.is_file() and cached.stat().st_size > 100:
        return cached
    stem = out_dir / f"raw_p{p}"
    try:
        subprocess.run(
            [pdftoppm, "-png", "-r", str(dpi), "-f", str(p), "-l", str(p), str(pdf_path), str(stem)],
            capture_output=True,
            timeout=20,
            check=True,
        )
        matches = sorted(out_dir.glob(f"raw_p{p}-*.png"))
        if matches:
            shutil.move(str(matches[0]), str(cached))
            return cached
    except Exception:
        pass
    return None


# ---------------------------------------------------------------------------
# Styled Native DOCX Exporter (python-docx 1.2.0 — Applies Template Styling!)
# ---------------------------------------------------------------------------
def _hex_to_rgb_tuple(hex_color: str) -> tuple[int, int, int]:
    h = hex_color.lstrip("#")
    if len(h) != 6:
        return (15, 37, 68)
    return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16))


def _set_cell_shading(cell: Any, hex_color: str) -> None:
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn

    tcPr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_color.lstrip("#").upper())
    tcPr.append(shd)


def render_designer_docx(
    snapshot: CanonicalReportSnapshot,
    config: ReportDesignConfig,
    docx_path: Path,
    *,
    lifecycle: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Generate a styled, macro-free OOXML (.docx) applying the selected template's colors, typography & page geometry."""
    import docx
    from docx.enum.section import WD_ORIENT
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.shared import Mm, Pt, RGBColor

    t0 = time.perf_counter()
    filtered = filter_snapshot_for_design(snapshot, config)
    content_sha = compute_canonical_content_sha256(filtered)
    t = _resolve_theme_tokens(config)
    lc = lifecycle or detect_assessment_lifecycle_status(None, filtered)
    prof = DOCUMENT_PROFILES.get(config.profile_id, DOCUMENT_PROFILES["complete_technical"])

    doc = docx.Document()
    # Apply exact paper size (A4 / A3 / Letter), orientation (portrait / landscape), and margins!
    w_mm, h_mm = PAPER_DIMENSIONS_MM.get(config.paper_size, (210.0, 297.0))
    sec = doc.sections[0]
    if config.orientation == "landscape":
        sec.orientation = WD_ORIENT.LANDSCAPE
        sec.page_width = Mm(h_mm)
        sec.page_height = Mm(w_mm)
    else:
        sec.orientation = WD_ORIENT.PORTRAIT
        sec.page_width = Mm(w_mm)
        sec.page_height = Mm(h_mm)
    m = Mm(config.margin_mm)
    sec.top_margin = m
    sec.bottom_margin = m
    sec.left_margin = m
    sec.right_margin = m

    # Typography & colors (for dark PDF templates, DOCX uses crisp print-compatible light paper with dark primary headers)
    pri_rgb = RGBColor(*_hex_to_rgb_tuple(t["primary"]))
    sec_hex = t.get("secondary") or t["primary"]
    sec_rgb = RGBColor(*_hex_to_rgb_tuple(sec_hex))
    acc_rgb = RGBColor(*_hex_to_rgb_tuple(t["accent"]))
    txt_hex = "#16202E" if t["is_dark"] else t["text"]
    txt_rgb = RGBColor(*_hex_to_rgb_tuple(txt_hex))
    hdr_fill = (t["accent"] if t["is_dark"] else t["primary"]).lstrip("#").upper()
    hdr_fg_hex = _contrast_fg(f"#{hdr_fill}")
    hdr_text_rgb = RGBColor(*_hex_to_rgb_tuple(hdr_fg_hex))
    zebra_fill = ("F3F6FA" if t["is_dark"] else t["surface"]).lstrip("#").upper()
    border_col = ("CBD5E1" if t["is_dark"] else t["border"]).lstrip("#").upper()

    normal_st = doc.styles["Normal"]
    normal_st.font.name = t["docx_font"]
    normal_st.font.size = Pt(float(config.font_size_pt))
    normal_st.font.color.rgb = txt_rgb
    normal_st.paragraph_format.line_spacing = float(config.line_spacing)

    align_map = {"left": WD_ALIGN_PARAGRAPH.LEFT, "center": WD_ALIGN_PARAGRAPH.CENTER, "right": WD_ALIGN_PARAGRAPH.RIGHT, "justify": WD_ALIGN_PARAGRAPH.JUSTIFY}
    h_align = align_map.get(config.heading_align, WD_ALIGN_PARAGRAPH.LEFT)
    p_align = align_map.get(config.paragraph_align, WD_ALIGN_PARAGRAPH.LEFT)
    t_align = align_map.get(config.table_align, WD_ALIGN_PARAGRAPH.LEFT)

    sections_enabled = set(prof.get("sections") or ["exec", "findings", "evidence", "remediation", "integrity"])
    include_detailed = ("findings" in sections_enabled) or (
        config.profile_id in ("complete_technical", "detailed_findings", "evidence_assurance", "project_closure")
    )

    title = _red(config.report_title_override or prof["title"], 180)
    subtitle = _red(config.report_subtitle_override or prof["subtitle"], 240)
    org = _red(config.organization_name or "STRIX Hybrid CTF Security Assurance", 120)
    conf = _red(config.confidentiality_label or prof.get("confidentiality") or "CONFIDENTIAL", 120)

    doc.core_properties.title = f"{title} — {filtered.project_id}"
    doc.core_properties.author = org
    doc.core_properties.comments = f"Template={t['id']}; Profile={config.profile_id}; ContentSHA256={content_sha}; Lifecycle={lc['short_badge']}"

    # Header & Footer (with genuine OOXML PAGE / NUMPAGES fields when enabled)
    from docx.oxml import OxmlElement as _OxmlEl
    from docx.oxml.ns import qn as _qn

    def _append_docx_field(par: Any, field_name: str, font_pt: float = 8.0) -> None:
        r_beg = par.add_run()
        r_beg.font.size = Pt(font_pt)
        fc_beg = _OxmlEl("w:fldChar")
        fc_beg.set(_qn("w:fldCharType"), "begin")
        r_beg._r.append(fc_beg)
        r_ins = par.add_run()
        r_ins.font.size = Pt(font_pt)
        ins = _OxmlEl("w:instrText")
        ins.set(_qn("xml:space"), "preserve")
        ins.text = f" {field_name} "
        r_ins._r.append(ins)
        r_sep = par.add_run()
        r_sep.font.size = Pt(font_pt)
        fc_sep = _OxmlEl("w:fldChar")
        fc_sep.set(_qn("w:fldCharType"), "separate")
        r_sep._r.append(fc_sep)
        r_end = par.add_run()
        r_end.font.size = Pt(font_pt)
        fc_end = _OxmlEl("w:fldChar")
        fc_end.set(_qn("w:fldCharType"), "end")
        r_end._r.append(fc_end)

    def _style_docx_table(tbl: Any, col_pcts: list[float], usable_mm: float, border_hex: str | None = None, *, apply_table_align: bool = True) -> None:
        b_hex = (border_hex or border_col).lstrip("#").upper()
        tbl.autofit = False
        tbl_el = tbl._tbl
        tblPr = tbl_el.tblPr
        total_dxa = max(1000, int(round(usable_mm * 56.6929)))
        col_dxa = [max(300, int(round(total_dxa * pct))) for pct in col_pcts]

        # Fixed table layout & explicit width + tblGrid (fast O(N) for 1,000-row registers)
        for tag in ("w:tblW", "w:tblLayout", "w:tblBorders", "w:tblCellMar"):
            old = tblPr.find(_qn(tag))
            if old is not None:
                tblPr.remove(old)
        tblW = _OxmlEl("w:tblW")
        tblW.set(_qn("w:w"), str(sum(col_dxa)))
        tblW.set(_qn("w:type"), "dxa")
        tblPr.append(tblW)
        tblLayout = _OxmlEl("w:tblLayout")
        tblLayout.set(_qn("w:type"), "fixed")
        tblPr.append(tblLayout)

        borders = _OxmlEl("w:tblBorders")
        for edge in ("top", "bottom", "insideH"):
            b = _OxmlEl(f"w:{edge}")
            b.set(_qn("w:val"), "single")
            b.set(_qn("w:sz"), "4")
            b.set(_qn("w:space"), "0")
            b.set(_qn("w:color"), b_hex)
            borders.append(b)
        for edge in ("left", "right", "insideV"):
            b = _OxmlEl(f"w:{edge}")
            b.set(_qn("w:val"), "none")
            borders.append(b)
        tblPr.append(borders)

        tblCellMar = _OxmlEl("w:tblCellMar")
        for side, val in (("top", "65"), ("bottom", "65"), ("left", "90"), ("right", "90")):
            cm = _OxmlEl(f"w:{side}")
            cm.set(_qn("w:w"), val)
            cm.set(_qn("w:type"), "dxa")
            tblCellMar.append(cm)
        tblPr.append(tblCellMar)

        old_grid = tbl_el.find(_qn("w:tblGrid"))
        if old_grid is not None:
            tbl_el.remove(old_grid)
        grid = _OxmlEl("w:tblGrid")
        for w_dxa in col_dxa:
            gc = _OxmlEl("w:gridCol")
            gc.set(_qn("w:w"), str(w_dxa))
            grid.append(gc)
        tblPr.addnext(grid)

        cell_pt = max(7.2, float(config.font_size_pt) - 1.3)
        jc_map = {"left": "left", "center": "center", "right": "right"}
        jc_val = jc_map.get(config.table_align, "left") if apply_table_align else None
        rows_xml = tbl_el.findall(_qn("w:tr"))
        for r_idx, tr in enumerate(rows_xml):
            trPr = tr.find(_qn("w:trPr"))
            if trPr is None:
                trPr = _OxmlEl("w:trPr")
                tr.insert(0, trPr)
            trPr.append(_OxmlEl("w:cantSplit"))
            if r_idx == 0:
                trPr.append(_OxmlEl("w:tblHeader"))
            for c_idx, tc in enumerate(tr.findall(_qn("w:tc"))):
                tcPr = tc.find(_qn("w:tcPr"))
                if tcPr is None:
                    tcPr = _OxmlEl("w:tcPr")
                    tc.insert(0, tcPr)
                old_w = tcPr.find(_qn("w:tcW"))
                if old_w is not None:
                    tcPr.remove(old_w)
                if c_idx < len(col_dxa):
                    tcW = _OxmlEl("w:tcW")
                    tcW.set(_qn("w:w"), str(col_dxa[c_idx]))
                    tcW.set(_qn("w:type"), "dxa")
                    tcPr.append(tcW)
                for p_el in tc.findall(_qn("w:p")):
                    pPr = p_el.find(_qn("w:pPr"))
                    if pPr is None:
                        pPr = _OxmlEl("w:pPr")
                        p_el.insert(0, pPr)
                    if jc_val and pPr.find(_qn("w:jc")) is None:
                        jc = _OxmlEl("w:jc")
                        jc.set(_qn("w:val"), jc_val)
                        pPr.append(jc)
                    sp = pPr.find(_qn("w:spacing"))
                    if sp is None:
                        sp = _OxmlEl("w:spacing")
                        pPr.append(sp)
                    sp.set(_qn("w:before"), "20")
                    sp.set(_qn("w:after"), "20")
                    for r_el in p_el.findall(_qn("w:r")):
                        rPr = r_el.find(_qn("w:rPr"))
                        if rPr is None:
                            rPr = _OxmlEl("w:rPr")
                            r_el.insert(0, rPr)
                        if rPr.find(_qn("w:sz")) is None:
                            sz_el = _OxmlEl("w:sz")
                            sz_el.set(_qn("w:val"), str(int(round(cell_pt * 2))))
                            rPr.append(sz_el)
                        if rPr.find(_qn("w:rFonts")) is None:
                            rf = _OxmlEl("w:rFonts")
                            rf.set(_qn("w:ascii"), t["docx_font"])
                            rf.set(_qn("w:hAnsi"), t["docx_font"])
                            rPr.append(rf)

    usable_w_mm = (h_mm if config.orientation == "landscape" else w_mm) - (2.0 * float(config.margin_mm))
    sec.different_first_page_header_footer = bool(config.show_cover_page)
    logo_info = load_logo_info(config.logo_id) if config.logo_id else None
    has_logo = bool(logo_info and logo_info["path"].is_file())
    show_cover_logo = has_logo and config.logo_placement in ("cover_only", "cover_and_header")
    show_header_logo = has_logo and (config.logo_placement in ("cover_and_header", "header_only") or not config.show_cover_page)

    if config.show_header or show_header_logo:
        hp = sec.header.paragraphs[0]
        if show_header_logo:
            try:
                hp.add_run().add_picture(str(logo_info["path"]), width=Mm(24))
                hp.add_run("   ")
            except Exception:
                pass
        if config.show_header:
            hr = hp.add_run(_red(config.header_text or f"{org} · {filtered.project_id} · {lc['short_badge']}", 120))
            hr.font.size = Pt(8)
            hr.font.color.rgb = acc_rgb

    if config.show_footer or config.show_page_numbers:
        fp = sec.footer.paragraphs[0]
        if config.show_footer:
            fr = fp.add_run(_red(config.footer_text or f"{conf} · Content SHA-256: {content_sha[:16]}", 110))
            fr.font.size = Pt(8)
            fr.font.color.rgb = sec_rgb
        if config.show_page_numbers:
            if config.show_footer:
                r_sp = fp.add_run("    |    Page ")
                r_sp.font.size = Pt(8)
            else:
                r_sp = fp.add_run("Page ")
                r_sp.font.size = Pt(8)
            _append_docx_field(fp, "PAGE", 8.0)
            r_of = fp.add_run(" of ")
            r_of.font.size = Pt(8)
            _append_docx_field(fp, "NUMPAGES", 8.0)

    def _add_h(text: str, level: int = 1) -> None:
        p = doc.add_heading(text, level=level)
        p.alignment = h_align
        p.paragraph_format.keep_with_next = True
        for run in p.runs:
            run.font.name = t["docx_font"]
            run.font.color.rgb = sec_rgb if (level == 2 and not t["is_dark"]) else (pri_rgb if not t["is_dark"] else acc_rgb)

    # Dynamic TOC entries built to match actual emitted sections
    toc_lines: list[str] = []
    sec_num = 1
    toc_lines.append(f"{sec_num:02d}.  Executive Summary & Assessment Posture")
    sec_num += 1
    if config.show_charts:
        toc_lines.append(f"{sec_num:02d}.  Severity & AG-12 Verification Distribution Charts")
        sec_num += 1
    if "compliance" in sections_enabled:
        toc_lines.append(f"{sec_num:02d}.  Advisory Compliance Control Mapping")
        sec_num += 1
    if "business_risk" in sections_enabled:
        toc_lines.append(f"{sec_num:02d}.  Business Risk Posture Summary")
        sec_num += 1
    toc_lines.append(f"{sec_num:02d}.  Findings Summary Register ({len(filtered.finding_records)} Recorded)")
    sec_num += 1
    if include_detailed:
        toc_lines.append(f"{sec_num:02d}.  Technical Findings, Proof of Concept & Verification Attribution")
        sec_num += 1
    if config.show_remediation_section:
        toc_lines.append(f"{sec_num:02d}.  Prioritized Remediation Roadmap")
        sec_num += 1
    _app_it = iter(("A", "B", "C"))
    if config.show_evidence_appendix:
        toc_lines.append(f"App {next(_app_it)}.  Recorded Evidence Custody ({len(filtered.evidence_references)} Artifacts)")
    toc_lines.append(f"App {next(_app_it)}.  Content Integrity & Provenance Statement")

    # Cover Page
    if config.show_cover_page:
        if show_cover_logo:
            try:
                doc.add_picture(str(logo_info["path"]), width=Mm(46))
            except Exception:
                pass
        p_org = doc.add_paragraph(f"{org.upper()}  |  TEMPLATE {t['number']}: {t['name'].upper()}")
        p_org.runs[0].font.bold = True
        p_org.runs[0].font.color.rgb = acc_rgb
        p_org.runs[0].font.size = Pt(9)

        _add_h(title, level=0)
        p_sub = doc.add_paragraph(subtitle)
        p_sub.alignment = p_align

        if lc["is_active_assessment"] or filtered.is_partial_or_interrupted:
            p_int = doc.add_paragraph(f"[{lc['document_lifecycle_label']}] {lc['disclaimer']}")
            p_int.runs[0].font.bold = True
            p_int.runs[0].font.color.rgb = RGBColor(0xB4, 0x53, 0x09)

        mt = doc.add_table(rows=1, cols=2)
        mt.rows[0].cells[0].text = "Document Control Field"
        mt.rows[0].cells[1].text = "Recorded Value"
        for cell in mt.rows[0].cells:
            _set_cell_shading(cell, hdr_fill)
            for run in cell.paragraphs[0].runs:
                run.font.bold = True
                run.font.color.rgb = hdr_text_rgb
        for idx_r, (k, v) in enumerate((
            ("Project ID", filtered.project_id),
            ("Client / Target", _red(config.client_name or filtered.assessment_scope.get("target_url") or filtered.project_id, 120)),
            ("Assessment Run ID", filtered.assessment_run_id),
            ("Lifecycle Status", f"{lc['document_lifecycle_label']} ({lc['verification_completeness_pct']}% reviewed)"),
            ("Snapshot Timestamp (UTC)", filtered.created_at_utc),
            ("Canonical Content SHA-256", content_sha),
            ("Classification", conf),
            ("Page Layout", f"{config.paper_size} {config.orientation} ({config.margin_mm}mm margins)"),
        )):
            r = mt.add_row().cells
            r[0].text = str(k)
            r[1].text = str(v)
            if idx_r % 2 == 1:
                _set_cell_shading(r[0], zebra_fill)
                _set_cell_shading(r[1], zebra_fill)
        _style_docx_table(mt, [0.34, 0.66], usable_w_mm, apply_table_align=False)
        doc.add_page_break()

    if config.show_toc:
        _add_h("Table of Contents", level=1)
        for toc_line in toc_lines:
            pt = doc.add_paragraph(toc_line)
            pt.paragraph_format.space_before = Pt(1.5)
            pt.paragraph_format.space_after = Pt(2.5)
            pt.alignment = p_align

    sec_i = 1
    # Executive Summary
    _add_h(f"{sec_i}. Executive Summary & Assessment Posture", level=1)
    sec_i += 1
    sev_d = filtered.severity_distribution or {}
    ver_d = filtered.verification_distribution or {}
    et = doc.add_table(rows=1, cols=2)
    et.rows[0].cells[0].text = "Canonical Metric"
    et.rows[0].cells[1].text = "Value"
    for cell in et.rows[0].cells:
        _set_cell_shading(cell, hdr_fill)
        for run in cell.paragraphs[0].runs:
            run.font.bold = True
            run.font.color.rgb = hdr_text_rgb
    for idx_m, (k, v) in enumerate((
        ("Selected Findings", len(filtered.finding_records)),
        ("AG-12 Confirmed", ver_d.get("confirmed", 0)),
        ("Unverified / Pending", ver_d.get("unverified", 0)),
        ("Inconclusive", ver_d.get("inconclusive", 0)),
        ("False Positives", ver_d.get("false_positive", 0)),
        ("Interrupted Review", ver_d.get("interrupted_review", 0)),
        ("Critical / High / Medium / Low / Info", f"{sev_d.get('critical',0)} / {sev_d.get('high',0)} / {sev_d.get('medium',0)} / {sev_d.get('low',0)} / {sev_d.get('info',0)}"),
        ("Evidence Artifacts Linked", len(filtered.evidence_references)),
    )):
        r = et.add_row().cells
        r[0].text = str(k)
        r[1].text = str(v)
        if idx_m % 2 == 1:
            _set_cell_shading(r[0], zebra_fill)
            _set_cell_shading(r[1], zebra_fill)
    _style_docx_table(et, [0.46, 0.54], usable_w_mm)

    # Styled OOXML distribution bar charts (native Word table bars, macro-free)
    if config.show_charts:
        _add_h(f"{sec_i}. Severity & AG-12 Verification Distribution", level=1)
        sec_i += 1
        sev_pal_l = SEV_PALETTE_LIGHT
        ct = doc.add_table(rows=1, cols=3)
        for ci, clbl in enumerate(("Severity", "Count", "Relative Distribution")):
            ct.rows[0].cells[ci].text = clbl
            _set_cell_shading(ct.rows[0].cells[ci], hdr_fill)
            for run in ct.rows[0].cells[ci].paragraphs[0].runs:
                run.font.bold = True
                run.font.color.rgb = hdr_text_rgb
        mx_s = max((int(sev_d.get(s, 0)) for s in SEV_ORDER), default=1) or 1
        for s_i, s in enumerate(SEV_ORDER):
            val = int(sev_d.get(s, 0))
            bar_n = int(round((val / mx_s) * 26)) if val > 0 else 0
            rc = ct.add_row().cells
            rc[0].text = s.upper()
            rc[1].text = str(val)
            br_p = rc[2].paragraphs[0]
            br_run = br_p.add_run(("█" * bar_n) if bar_n else "—")
            br_run.font.color.rgb = RGBColor(*_hex_to_rgb_tuple(sev_pal_l.get(s, "#64748B")))
            if s_i % 2 == 1:
                for c in rc:
                    _set_cell_shading(c, zebra_fill)
        _style_docx_table(ct, [0.22, 0.14, 0.64], usable_w_mm)

    if "compliance" in sections_enabled:
        _add_h(f"{sec_i}. Advisory Compliance Control Mapping", level=1)
        sec_i += 1
        comp = filtered.applicable_compliance_references or {}
        doc.add_paragraph(str(comp.get("advisory_notice") or "Control mappings indicate technical relevance only — no compliance certification is claimed."))
        fws = comp.get("framework_versions") or {}
        hits = comp.get("control_hit_counts") or {}
        if fws:
            cmt = doc.add_table(rows=1, cols=3)
            for ci, clbl in enumerate(("Framework", "Pinned Version", "Observed Controls")):
                cmt.rows[0].cells[ci].text = clbl
                _set_cell_shading(cmt.rows[0].cells[ci], hdr_fill)
                for run in cmt.rows[0].cells[ci].paragraphs[0].runs:
                    run.font.bold = True
                    run.font.color.rgb = hdr_text_rgb
            for ri, (k, v) in enumerate(fws.items()):
                hm = hits.get(k) or {}
                htxt = ", ".join(f"{ck} ({cn})" for ck, cn in hm.items()) or "None"
                vlbl = f"{v.get('name', k)} ({v.get('version', '—')})" if isinstance(v, dict) else str(v)
                rc = cmt.add_row().cells
                rc[0].text = _red(k, 40)
                rc[1].text = _red(vlbl, 80)
                rc[2].text = _red(htxt, 160)
                if ri % 2 == 1:
                    for c in rc:
                        _set_cell_shading(c, zebra_fill)
            _style_docx_table(cmt, [0.22, 0.30, 0.48], usable_w_mm)

    if "business_risk" in sections_enabled:
        _add_h(f"{sec_i}. Business Risk Posture Summary", level=1)
        sec_i += 1
        brt = doc.add_table(rows=1, cols=3)
        for ci, clbl in enumerate(("Severity Tier", "Findings", "Risk Handling Posture")):
            brt.rows[0].cells[ci].text = clbl
            _set_cell_shading(brt.rows[0].cells[ci], hdr_fill)
            for run in brt.rows[0].cells[ci].paragraphs[0].runs:
                run.font.bold = True
                run.font.color.rgb = hdr_text_rgb
        for ri, s in enumerate(SEV_ORDER):
            rc = brt.add_row().cells
            rc[0].text = s.upper()
            rc[1].text = str(int(sev_d.get(s, 0)))
            rc[2].text = (
                "Immediate executive escalation" if s == "critical"
                else ("High-priority remediation sprint" if s == "high"
                      else ("Planned engineering cycle" if s == "medium" else "Backlog / hardening"))
            )
            if ri % 2 == 1:
                for c in rc:
                    _set_cell_shading(c, zebra_fill)
        _style_docx_table(brt, [0.20, 0.16, 0.64], usable_w_mm)

    # Findings Summary Register (ALL findings — fast O(N) table styling!)
    _add_h(f"{sec_i}. Findings Summary Register ({len(filtered.finding_records)})", level=1)
    sec_i += 1
    if not filtered.finding_records:
        doc.add_paragraph("No findings recorded or selected in this snapshot.")
    else:
        ft = doc.add_table(rows=1, cols=5)
        for ci, col_lbl in enumerate(("Finding ID", "Title", "Severity", "AG-12 State", "CWE")):
            ft.rows[0].cells[ci].text = col_lbl
            _set_cell_shading(ft.rows[0].cells[ci], hdr_fill)
            for run in ft.rows[0].cells[ci].paragraphs[0].runs:
                run.font.bold = True
                run.font.color.rgb = hdr_text_rgb
        for fi, f in enumerate(filtered.finding_records):
            rc = ft.add_row().cells
            rc[0].text = f.finding_id
            rc[1].text = _red(f.title, 120)
            rc[2].text = _effective_severity(f).upper()
            rc[3].text = f.verification_bucket
            rc[4].text = f.cwe or "—"
            if fi % 2 == 1:
                for c in rc:
                    _set_cell_shading(c, zebra_fill)
        _style_docx_table(ft, [0.16, 0.42, 0.12, 0.17, 0.13], usable_w_mm)

    # Technical Findings & Proof of Concept (profile-aware)
    if include_detailed:
        _add_h(f"{sec_i}. Technical Findings, Proof of Concept & Verification Attribution", level=1)
        sec_i += 1
        max_cards = min(len(filtered.finding_records), int(config.max_detailed_findings))
        for f in filtered.finding_records[:max_cards]:
            f_sev = _effective_severity(f)
            raw_sev = str(f.original_severity or f.severity or f_sev).strip().lower()
            sev_disp = f"{f_sev.upper()} (Raw: {raw_sev.upper()})" if raw_sev != f_sev else f_sev.upper()
            comp_disp = f"{f.http_method} {f.affected_component}".strip() if f.http_method else (f.affected_component or "—")
            cvss_bit = f" | CVSS: {f.cvss_score}" if f.cvss_score else ""
            _add_h(f"{f.finding_id} — {_red(f.title, 140)}", level=2)
            p_meta = doc.add_paragraph(
                f"Severity: {sev_disp} | AG-12 State: {f.verification_bucket}{cvss_bit} | "
                f"CWE: {f.cwe or 'Unmapped'} | Component: {_red(comp_disp, 100)} | "
                f"Evidence Refs: {', '.join(f.evidence_references[:6]) or 'None'}"
            )
            p_meta.runs[0].font.bold = True
            p_meta.paragraph_format.keep_with_next = True
            p_desc = doc.add_paragraph(f"Description: {_red(f.technical_description or f.recorded_observations or 'Not recorded.', 2400)}")
            p_desc.alignment = p_align
            if f.technical_analysis and f.technical_analysis.strip() != (f.technical_description or "").strip():
                p_ta = doc.add_paragraph(f"Technical Analysis: {_red(f.technical_analysis, 2400)}")
                p_ta.alignment = p_align
            if f.supported_impact:
                p_imp = doc.add_paragraph(f"Security Impact: {_red(f.supported_impact, 1600)}")
                p_imp.alignment = p_align
            if f.recorded_observations:
                p_obs = doc.add_paragraph(f"Recorded Evidence & Observations: {_strip_md_fences(_red(f.recorded_observations, 2400))}")
                p_obs.alignment = p_align
            if config.show_poc_section and (f.poc_description or f.poc_script_code):
                poc_attr = "AG-12 Verified Reproduction" if f.verification_bucket == "confirmed" else f"Recorded Proposer PoC — {f.verification_bucket}"
                p_ph = doc.add_paragraph(f"Proof of Concept ({poc_attr}):")
                p_ph.runs[0].font.bold = True
                p_ph.runs[0].font.color.rgb = acc_rgb if t["is_dark"] else pri_rgb
                p_ph.paragraph_format.keep_with_next = True
                if f.poc_description:
                    p_pd = doc.add_paragraph(_strip_md_fences(_red(f.poc_description, 2600)))
                    p_pd.alignment = p_align
                if f.poc_script_code:
                    ctbl = doc.add_table(rows=1, cols=1)
                    cc = ctbl.rows[0].cells[0]
                    _set_cell_shading(cc, "F1F5F9")
                    cp = cc.paragraphs[0]
                    cr = cp.add_run(_strip_md_fences(_red(f.poc_script_code, 3400)))
                    cr.font.name = "DejaVu Sans Mono"
                    cr.font.size = Pt(max(7.5, float(config.font_size_pt) - 1.5))
                    cr.font.color.rgb = RGBColor(0x0F, 0x17, 0x2A)
                    _style_docx_table(ctbl, [1.0], usable_w_mm, border_hex="94A3B8", apply_table_align=False)
            if f.counterevidence:
                p_ce = doc.add_paragraph(f"Counterevidence & Verification Notes: {_red(f.counterevidence, 1200)}")
                p_ce.alignment = p_align
            if config.show_remediation_section:
                p_rem = doc.add_paragraph(f"Remediation Guidance: {_red(f.remediation_guidance or f.confirmed_remediation or 'Apply least-privilege and input-validation controls.', 2000)}")
                p_rem.alignment = p_align
        if len(filtered.finding_records) > max_cards:
            p_cn = doc.add_paragraph(
                f"High-Volume Condensed Mode: Detailed sections rendered for top {max_cards} of {len(filtered.finding_records)} findings; "
                f"all {len(filtered.finding_records)} findings remain completely enumerated in the Findings Summary Register above and in JSON/SARIF/MD exports."
            )
            p_cn.runs[0].font.italic = True

    # Prioritized Remediation Roadmap
    if config.show_remediation_section:
        _add_h(f"{sec_i}. Prioritized Remediation Roadmap", level=1)
        sec_i += 1
        rems = filtered.remediation_recommendations
        eff_sev_docx = {f.finding_id: _effective_severity(f) for f in filtered.finding_records}
        if not rems and not filtered.finding_records:
            doc.add_paragraph("No open remediation items recorded in this snapshot.")
        else:
            rt = doc.add_table(rows=1, cols=4)
            for ci, col_lbl in enumerate(("Finding ID", "Severity", "AG-12 State", "Corrective Action")):
                rt.rows[0].cells[ci].text = col_lbl
                _set_cell_shading(rt.rows[0].cells[ci], hdr_fill)
                for run in rt.rows[0].cells[ci].paragraphs[0].runs:
                    run.font.bold = True
                    run.font.color.rgb = hdr_text_rgb
            rem_cap = 200
            rem_src = rems[:rem_cap] if rems else [
                {"finding_id": f.finding_id, "severity": _effective_severity(f), "verification_bucket": f.verification_bucket, "guidance": f.remediation_guidance or f.confirmed_remediation or f.title}
                for f in filtered.finding_records[:rem_cap]
            ]
            for ri, r_item in enumerate(rem_src):
                rc = rt.add_row().cells
                rfid = str(r_item.get("finding_id") or "—")
                rc[0].text = rfid
                rc[1].text = eff_sev_docx.get(rfid, str(r_item.get("severity") or "").lower()).upper()
                rc[2].text = str(r_item.get("verification_bucket") or "—")
                rc[3].text = _red(r_item.get("guidance") or "", 240)
                if ri % 2 == 1:
                    for c in rc:
                        _set_cell_shading(c, zebra_fill)
            _style_docx_table(rt, [0.16, 0.12, 0.17, 0.55], usable_w_mm)
            tot_rem = len(rems) if rems else len(filtered.finding_records)
            if tot_rem > rem_cap:
                doc.add_paragraph(f"Showing top {rem_cap} of {tot_rem} remediation items; full dataset preserved in JSON/Markdown exports.")

    # Appendices A & B (matching HTML/MD)
    app_it = iter(("A", "B", "C"))
    if config.show_evidence_appendix:
        al = next(app_it)
        _add_h(f"Appendix {al} — Recorded Evidence Custody ({len(filtered.evidence_references)} Artifacts)", level=1)
        if not filtered.evidence_references:
            doc.add_paragraph("No external evidence files recorded.")
        else:
            ev_cap = 120
            evt = doc.add_table(rows=1, cols=5)
            for ci, col_lbl in enumerate(("Evidence ID", "Finding ID", "Integrity", "SHA-256 Prefix", "Captured UTC")):
                evt.rows[0].cells[ci].text = col_lbl
                _set_cell_shading(evt.rows[0].cells[ci], hdr_fill)
                for run in evt.rows[0].cells[ci].paragraphs[0].runs:
                    run.font.bold = True
                    run.font.color.rgb = hdr_text_rgb
            for ei, e in enumerate(filtered.evidence_references[:ev_cap]):
                rc = evt.add_row().cells
                rc[0].text = e.evidence_id
                rc[1].text = e.finding_id or "—"
                rc[2].text = e.integrity_state
                rc[3].text = (e.sha256 or "—")[:20]
                rc[4].text = (e.captured_at_utc or "—")[:20]
                if ei % 2 == 1:
                    for c in rc:
                        _set_cell_shading(c, zebra_fill)
            _style_docx_table(evt, [0.22, 0.16, 0.16, 0.24, 0.22], usable_w_mm)
            if len(filtered.evidence_references) > ev_cap:
                doc.add_paragraph(f"Showing first {ev_cap} of {len(filtered.evidence_references)} evidence artifacts; complete ledger preserved in JSON & Evidence Pack ZIP.")

    al_b = next(app_it)
    _add_h(f"Appendix {al_b} — Content Integrity & Provenance Statement", level=1)
    ptbl = doc.add_table(rows=1, cols=2)
    ptbl.rows[0].cells[0].text = "Field"
    ptbl.rows[0].cells[1].text = "Value"
    for cell in ptbl.rows[0].cells:
        _set_cell_shading(cell, hdr_fill)
        for run in cell.paragraphs[0].runs:
            run.font.bold = True
            run.font.color.rgb = hdr_text_rgb
    for ri, (k, v) in enumerate((
        ("Report Designer Version", f"Hybrid STRIX v{REPORT_DESIGNER_VERSION} (Schema v{filtered.report_schema_version})"),
        ("Template Applied", f"{t['number']} · {t['name']} ({t['id']}) · {config.paper_size} {config.orientation}"),
        ("Report Profile", config.profile_id),
        ("Canonical Snapshot SHA-256", filtered.snapshot_sha256),
        ("Canonical Content SHA-256", content_sha),
        ("Certification Claimed", "False (Technical assurance report only)"),
    )):
        rc = ptbl.add_row().cells
        rc[0].text = k
        rc[1].text = str(v)
        if ri % 2 == 1:
            for c in rc:
                _set_cell_shading(c, zebra_fill)
    _style_docx_table(ptbl, [0.34, 0.66], usable_w_mm, apply_table_align=False)

    # Secrets hygiene check across extracted DOCX text
    try:
        from nexus.enterprise_p65.rbac_and_audit import audit_secrets_hygiene
        joined_txt = "\n".join(p.text for p in doc.paragraphs)
        hyg = audit_secrets_hygiene(joined_txt)
        hygiene_clean = bool(hyg.get("clean", True))
    except Exception:
        hygiene_clean = True

    buf = io.BytesIO()
    doc.save(buf)
    data = buf.getvalue()
    _atomic_write_bytes(docx_path, data, mode=0o640)
    return {
        "valid_docx": True,
        "docx_path": str(docx_path),
        "docx_sha256": _sha256_bytes(data),
        "size_bytes": len(data),
        "paragraphs_count": len(doc.paragraphs),
        "tables_count": len(doc.tables),
        "paper_size": config.paper_size,
        "orientation": config.orientation,
        "secrets_hygiene_clean": hygiene_clean,
        "render_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "canonical_content_sha256": content_sha,
        "theme_tokens": {
            "primary": t["primary"],
            "secondary": sec_hex,
            "accent": t["accent"],
            "bg": t["bg"],
            "surface": t["surface"],
            "text": t["text"],
            "is_dark": bool(t["is_dark"]),
            "font_family": t["font_body"],
            "font_size_pt": float(config.font_size_pt),
            "heading_align": config.heading_align,
            "paragraph_align": config.paragraph_align,
            "table_align": config.table_align,
            "margin_mm": float(config.margin_mm),
            "logo_data_uri": (logo_info["data_uri"] if (show_header_logo or show_cover_logo) and logo_info else ""),
        },
        "renderer_limitations": [
            "OOXML (.docx) pagination is reflowed dynamically by Microsoft Word or LibreOffice Writer depending on installed desktop font metrics; exact page breaks may differ slightly from the fixed CSS Paged Media PDF.",
            "Dark-canvas templates (Obsidian Security, Midnight Gold) automatically use high-contrast print-safe white body paper with dark/accent table headers in DOCX for reliable Word editing and printing.",
            "Distribution charts in macro-free DOCX use native styled OOXML table bars rather than embedded inline SVGs.",
        ],
    }


# ---------------------------------------------------------------------------
# Evidence Pack ZIP, SARIF 2.1.0, Signed Manifest & Multi-Format Bundle ZIP
# ---------------------------------------------------------------------------
def build_sarif_bytes(snapshot: CanonicalReportSnapshot) -> bytes:
    """Standards-compliant OASIS SARIF 2.1.0 strictly independent of visual styling and fully redacted."""
    tech_findings: list[dict[str, Any]] = []
    for f in snapshot.finding_records:
        tech_findings.append({
            "finding_id": f.finding_id,
            "title": _red(f.title, 300),
            "technical_severity": _effective_severity(f),
            "cwe": f.cwe or "UNSPECIFIED",
            "endpoint": _red(f.affected_component or "/", 300),
            "description": _red(f.technical_description or f.recorded_observations or "", 4000),
            "remediation": _red(f.remediation_guidance or f.confirmed_remediation or "", 2000),
            "verification_bucket": f.verification_bucket,
            "ag12_seal": bool(f.ag12_seal_present),
            "compliance": {},
            "business_risk": {},
        })
    payload = {
        "project_id": snapshot.project_id,
        "generated_at_utc": snapshot.created_at_utc,
        "executive_summary": {
            "total_findings": len(snapshot.finding_records),
            "severity_distribution": snapshot.severity_distribution,
            "verification_distribution": snapshot.verification_distribution,
        },
        "technical_findings": tech_findings,
    }
    sarif_obj = export_report_to_sarif_210(payload)
    return json.dumps(_redact_json_obj(sarif_obj), indent=2, ensure_ascii=False).encode("utf-8")


def extract_docx_preview_structure(docx_path: Path, docx_meta: dict[str, Any]) -> dict[str, Any]:
    """Inspect the real generated OOXML (.docx) document to build an authentic layout preview."""
    from docx import Document as _DocxReader

    doc = _DocxReader(str(docx_path))
    sec = doc.sections[0] if doc.sections else None
    width_mm = round(sec.page_width.mm, 1) if sec and sec.page_width else 210.0
    height_mm = round(sec.page_height.mm, 1) if sec and sec.page_height else 297.0
    header_txt = ""
    footer_txt = ""
    if sec is not None:
        try:
            header_txt = " ".join(p.text.strip() for p in sec.header.paragraphs if p.text.strip())
            footer_txt = " ".join(p.text.strip() for p in sec.footer.paragraphs if p.text.strip())
        except Exception:
            pass

    blocks: list[dict[str, Any]] = []
    # Walk OOXML body elements in exact document order (paragraphs + tables)
    from docx.oxml.table import CT_Tbl
    from docx.oxml.text.paragraph import CT_P
    from docx.table import Table
    from docx.text.paragraph import Paragraph

    for child in doc.element.body.iterchildren():
        if len(blocks) >= 180:
            break
        if isinstance(child, CT_P):
            p = Paragraph(child, doc)
            txt = p.text.strip()
            if not txt:
                continue
            sname = (p.style.name if p.style else "Normal") or "Normal"
            blocks.append({"kind": "paragraph", "style": sname, "text": txt[:600]})
        elif isinstance(child, CT_Tbl):
            tbl = Table(child, doc)
            rows_data: list[list[str]] = []
            for ri, row in enumerate(tbl.rows[:25]):
                rows_data.append([c.text.strip()[:160] for c in row.cells[:8]])
            is_code_box = (len(tbl.rows) == 1 and len(tbl.columns) == 1)
            blocks.append({
                "kind": "table",
                "is_code_box": is_code_box,
                "total_rows": len(tbl.rows),
                "total_cols": len(tbl.columns),
                "preview_rows": rows_data,
                "truncated_rows": max(0, len(tbl.rows) - len(rows_data)),
            })

    return {
        "valid_docx": True,
        "docx_sha256": docx_meta.get("docx_sha256", ""),
        "size_bytes": docx_meta.get("size_bytes", 0),
        "paragraphs_count": len(doc.paragraphs),
        "tables_count": len(doc.tables),
        "paper_size": docx_meta.get("paper_size", "A4"),
        "orientation": docx_meta.get("orientation", "portrait"),
        "page_width_mm": width_mm,
        "page_height_mm": height_mm,
        "header_text": header_txt,
        "footer_text": footer_txt,
        "theme_tokens": docx_meta.get("theme_tokens") or {},
        "render_ms": docx_meta.get("render_ms", 0.0),
        "canonical_content_sha256": docx_meta.get("canonical_content_sha256", ""),
        "renderer_limitations": docx_meta.get("renderer_limitations") or [],
        "blocks": blocks,
        "blocks_truncated": len(doc.paragraphs) + len(doc.tables) > len(blocks),
    }


_BLOCKED_EVIDENCE_EXTS = frozenset({
    ".db", ".sqlite", ".sqlite3", ".db-wal", ".db-shm",
    ".env", ".pem", ".key", ".pfx", ".p12", ".jks", ".keystore",
})
_TEXT_REDACT_EXTS = frozenset({
    ".txt", ".log", ".md", ".http", ".csv", ".xml", ".html",
    ".har", ".yaml", ".yml", ".py", ".sh", ".js", ".req", ".resp", ".sarif", ".cfg", ".ini", ".conf",
})


def build_evidence_pack_zip(
    snapshot: CanonicalReportSnapshot,
    zip_path: Path,
    *,
    project_dir: Path | None = None,
    state_root: Path | None = None,
    key_manager: Ed25519KeyManager | None = None,
) -> dict[str, Any]:
    """Create a safe, project-contained Evidence Pack ZIP with signed archive manifest."""
    content_sha = compute_canonical_content_sha256(snapshot)
    buf = io.BytesIO()
    packaged_files: list[dict[str, Any]] = []
    manifest_files_map: dict[str, dict[str, Any]] = {}
    blocked_files: list[str] = []
    max_total_bytes = 20 * 1024 * 1024  # 20 MiB safety bound
    running_bytes = 0

    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        snap_bytes = json.dumps(_redact_json_obj(snapshot.model_dump()), indent=2, ensure_ascii=False).encode("utf-8")
        zf.writestr("canonical_snapshot.json", snap_bytes)
        snap_sha = _sha256_bytes(snap_bytes)
        packaged_files.append({"archive_path": "canonical_snapshot.json", "sha256": snap_sha, "size_bytes": len(snap_bytes)})
        manifest_files_map["canonical_snapshot.json"] = {"sha256": snap_sha, "size_bytes": len(snap_bytes)}

        ev_index = [_redact_json_obj(e.model_dump()) for e in snapshot.evidence_references]
        ev_idx_bytes = json.dumps({
            "project_id": snapshot.project_id,
            "run_id": snapshot.assessment_run_id,
            "canonical_content_sha256": content_sha,
            "evidence_count": len(ev_index),
            "evidence_references": ev_index,
        }, indent=2, ensure_ascii=False).encode("utf-8")
        zf.writestr("evidence_index.json", ev_idx_bytes)
        evi_sha = _sha256_bytes(ev_idx_bytes)
        packaged_files.append({"archive_path": "evidence_index.json", "sha256": evi_sha, "size_bytes": len(ev_idx_bytes)})
        manifest_files_map["evidence_index.json"] = {"sha256": evi_sha, "size_bytes": len(ev_idx_bytes)}

        if project_dir is not None and project_dir.is_dir():
            pdir_res = project_dir.resolve()
            for idx, e in enumerate(snapshot.evidence_references[:100]):
                if running_bytes >= max_total_bytes:
                    break
                rp = str(e.file_path or "").strip()
                if not rp:
                    continue
                try:
                    cand_p = Path(rp)
                    raw_target = cand_p if cand_p.is_absolute() else (pdir_res / cand_p)
                    if raw_target.is_symlink():
                        blocked_files.append(f"symlink:{raw_target.name}")
                        continue
                    fp = raw_target.resolve()
                    fp.relative_to(pdir_res)
                except Exception:
                    continue
                if not fp.is_file() or fp.stat().st_size > 2 * 1024 * 1024:
                    continue
                fname_low = fp.name.lower()
                suf_low = fp.suffix.lower()
                if suf_low in _BLOCKED_EVIDENCE_EXTS or fname_low.startswith(".env") or fname_low.endswith((".db-wal", ".db-shm")):
                    blocked_files.append(fp.name)
                    continue
                raw = fp.read_bytes()
                if suf_low == ".json" or suf_low == ".sarif":
                    try:
                        parsed = json.loads(raw.decode("utf-8", errors="replace"))
                        raw = json.dumps(_redact_json_obj(parsed), indent=2, ensure_ascii=False).encode("utf-8")
                    except Exception:
                        raw = _red(raw.decode("utf-8", errors="ignore"), max_len=250_000).encode("utf-8")
                elif suf_low in _TEXT_REDACT_EXTS:
                    raw = _red(raw.decode("utf-8", errors="ignore"), max_len=250_000).encode("utf-8")
                arc_name = f"artifacts/{idx+1:03d}_{re.sub(r'[^A-Za-z0-9._-]+', '_', fp.name)[:64]}"
                zf.writestr(arc_name, raw)
                running_bytes += len(raw)
                f_sha = _sha256_bytes(raw)
                packaged_files.append({"archive_path": arc_name, "evidence_id": e.evidence_id, "sha256": f_sha, "size_bytes": len(raw)})
                manifest_files_map[arc_name] = {"sha256": f_sha, "size_bytes": len(raw)}

        ledger_bytes = json.dumps({"packaged_files": packaged_files, "blocked_sensitive_files": blocked_files, "generated_at_utc": _utc_now()}, indent=2).encode("utf-8")
        zf.writestr("SHA256_LEDGER.json", ledger_bytes)
        l_sha = _sha256_bytes(ledger_bytes)
        manifest_files_map["SHA256_LEDGER.json"] = {"sha256": l_sha, "size_bytes": len(ledger_bytes)}

        # Single manifest.json-suffixed entry keyed by archive member path for verify_bundle_manifest_ro()
        eff_root = state_root or _doc_state_root()
        km = key_manager or Ed25519KeyManager(_default_key_dir(eff_root))
        mf_body = {
            "manifest_schema_version": DOC_PLATFORM_VERSION,
            "bundle_kind": "evidence_pack",
            "project_id": snapshot.project_id,
            "assessment_run_id": snapshot.assessment_run_id,
            "canonical_content_sha256": content_sha,
            "generated_at_utc": _utc_now(),
            "files": manifest_files_map,
            "blocked_sensitive_files_count": len(blocked_files),
        }
        canon_bytes = json.dumps(mf_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sig_info = km.sign_bytes(canon_bytes)
        signed_mf = {
            **mf_body,
            "manifest_sha256": _sha256_bytes(canon_bytes),
            "signature_algorithm": sig_info.get("algorithm", "Ed25519"),
            "signing_key_id": sig_info.get("key_id", ""),
            "signature_b64": sig_info.get("signature_b64", ""),
            "signature": sig_info,
        }
        zf.writestr("evidence_pack_manifest.json", json.dumps(signed_mf, indent=2, sort_keys=True).encode("utf-8"))

    raw_zip = buf.getvalue()
    _atomic_write_bytes(zip_path, raw_zip, mode=0o640)
    return {
        "zip_path": str(zip_path),
        "zip_sha256": _sha256_bytes(raw_zip),
        "size_bytes": len(raw_zip),
        "files_included": len(packaged_files) + 2,
        "blocked_sensitive_files": blocked_files,
    }


def build_signed_designer_manifest(
    snapshot: CanonicalReportSnapshot,
    config: ReportDesignConfig,
    artifacts: dict[str, Path],
    manifest_path: Path,
    *,
    key_manager: Ed25519KeyManager | None = None,
    archive_names: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Build an Ed25519 cryptographically signed manifest reusing existing Phase 6.6 key infrastructure."""
    km = key_manager or Ed25519KeyManager(_default_key_dir(_doc_state_root()))
    content_sha = compute_canonical_content_sha256(snapshot)
    artifact_entries: dict[str, dict[str, Any]] = {}
    files_map: dict[str, dict[str, Any]] = {}
    for fmt, p in sorted(artifacts.items()):
        if p and p.is_file():
            sha = _sha256_file(p)
            sz = p.stat().st_size
            arc_name = (archive_names or {}).get(fmt) or p.name
            artifact_entries[fmt] = {
                "filename": arc_name,
                "sha256": sha,
                "size_bytes": sz,
            }
            files_map[arc_name] = {
                "format": fmt,
                "sha256": sha,
                "size_bytes": sz,
            }
    body = {
        "manifest_schema_version": DOC_PLATFORM_VERSION,
        "report_designer_version": REPORT_DESIGNER_VERSION,
        "signed_at_utc": _utc_now(),
        "project_id": snapshot.project_id,
        "assessment_run_id": snapshot.assessment_run_id,
        "report_id": snapshot.report_id,
        "snapshot_sha256": snapshot.snapshot_sha256,
        "canonical_content_sha256": content_sha,
        "finding_count": len(snapshot.finding_records),
        "severity_distribution": snapshot.severity_distribution,
        "verification_distribution": snapshot.verification_distribution,
        "template_id": config.template_id,
        "profile_id": config.profile_id,
        "document_signature_proves_vulnerability_truth": False,
        "artifacts": artifact_entries,
        "files": files_map,
    }
    canon_bytes = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig_info = km.sign_bytes(canon_bytes)
    signed = {
        **body,
        "manifest_sha256": _sha256_bytes(canon_bytes),
        "signature_algorithm": sig_info.get("algorithm", "Ed25519"),
        "signing_key_id": sig_info.get("key_id", ""),
        "signature_b64": sig_info.get("signature_b64", ""),
        "signature": sig_info,
    }
    _atomic_write_text(manifest_path, json.dumps(signed, indent=2, sort_keys=True), mode=0o640)
    return signed


def verify_signed_designer_manifest(
    manifest_path: Path,
    *,
    key_manager: Ed25519KeyManager | None = None,
) -> dict[str, Any]:
    """Cryptographically verify a Designer signed manifest using Ed25519KeyManager."""
    km = key_manager or Ed25519KeyManager(_default_key_dir(_doc_state_root()))
    raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    sig = raw.get("signature") or {
        "algorithm": raw.get("signature_algorithm", "Ed25519"),
        "key_id": raw.get("signing_key_id", ""),
        "signature_b64": raw.get("signature_b64", ""),
    }
    body = {k: v for k, v in raw.items() if k not in ("manifest_sha256", "signature_algorithm", "signing_key_id", "signature_b64", "signature")}
    canon_bytes = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest_ok = (_sha256_bytes(canon_bytes) == raw.get("manifest_sha256"))
    ver = km.verify_bytes(canon_bytes, sig)
    sig_ok = bool(ver.get("signature_valid"))
    return {
        "valid": bool(digest_ok and sig_ok),
        "digest_ok": digest_ok,
        "signature_valid": sig_ok,
        "key_id": raw.get("signing_key_id", ""),
        "key_status": ver.get("key_status", "unknown"),
        "status": "VALID" if (digest_ok and sig_ok) else "INVALID",
        "failure_reasons": ver.get("failure_reasons", []),
        "document_signature_proves_vulnerability_truth": False,
    }


# ---------------------------------------------------------------------------
# Bounded Preview Cache, Cancellation Tokens & Snapshot Registry
# ---------------------------------------------------------------------------
class ReportDesignerService:
    """
    Bounded, cancelable preview & multi-format export coordinator.
    - Immutable snapshot cache (maxsize=16) with explicit refresh support
    - Bounded preview cache (maxsize=10, TTL=1800s) with automatic temp-dir cleanup
    - Per-(project, client_session) generation counter cancelling obsolete preview jobs
    - Reuses existing `Ed25519KeyManager` & `DesignPresetStore`
    """

    def __init__(self, state_root: Path | None = None, *, max_previews: int = 10, max_snapshots: int = 16) -> None:
        self._state_root = state_root or _doc_state_root()
        self._presets = DesignPresetStore(self._state_root)
        self._max_previews = max(2, int(max_previews))
        self._max_snapshots = max(2, int(max_snapshots))
        self._lock = threading.Lock()
        self._snapshots: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._previews: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._preview_by_key: dict[str, str] = {}
        self._client_generations: dict[str, int] = {}
        self._temp_root = Path(tempfile.mkdtemp(prefix="strix_designer_prev_"))
        atexit.register(self.cleanup_all_temp)

    @property
    def presets(self) -> DesignPresetStore:
        return self._presets

    def cleanup_all_temp(self) -> None:
        try:
            if self._temp_root.exists():
                shutil.rmtree(self._temp_root, ignore_errors=True)
        except Exception:
            pass

    def _evict_preview_dir(self, entry: dict[str, Any]) -> None:
        pdir = entry.get("work_dir")
        if pdir:
            shutil.rmtree(pdir, ignore_errors=True)

    @staticmethod
    def _project_source_signature(project_dir: Path | None) -> tuple[tuple[str, int, int], ...]:
        if project_dir is None or not project_dir.is_dir():
            return ()
        sig: list[tuple[str, int, int]] = []
        for rel in (
            "state.db", "state.db-wal", "ctf_state.db", "ctf_state.db-wal",
            "vulnerabilities.json", "Evidence_Manifest.json", "session_manifest.json",
        ):
            p = project_dir / rel
            try:
                if p.is_file():
                    st = p.stat()
                    sig.append((rel, int(st.st_mtime_ns), int(st.st_size)))
            except OSError:
                continue
        return tuple(sig)

    def _evict_expired_previews_locked(self, ttl_s: float = 1800.0) -> None:
        now = time.monotonic()
        expired = [pid for pid, ent in self._previews.items() if (now - float(ent.get("created_mono", now))) > ttl_s]
        for pid in expired:
            ent = self._previews.pop(pid, None)
            if ent is not None:
                if self._preview_by_key.get(ent.get("cache_key", "")) == pid:
                    self._preview_by_key.pop(ent["cache_key"], None)
                self._evict_preview_dir(ent)

    def mint_or_get_snapshot(
        self,
        project_id: str,
        project_dir: Path | None,
        *,
        run_id: str = "",
        force_refresh: bool = False,
        snapshot_id: str = "",
        findings_override: list[dict[str, Any]] | None = None,
        synthetic_demonstration: bool = False,
    ) -> dict[str, Any]:
        src_sig = self._project_source_signature(project_dir)
        with self._lock:
            if snapshot_id and snapshot_id in self._snapshots and not force_refresh:
                ent = self._snapshots[snapshot_id]
                if ent["project_id"] != project_id:
                    raise PermissionError(f"Snapshot {snapshot_id} does not belong to project {project_id}")
                if ent.get("source_sig", ()) == src_sig:
                    self._snapshots.move_to_end(snapshot_id)
                    return ent
            if not force_refresh and not findings_override:
                for sid, ent in reversed(self._snapshots.items()):
                    if (
                        ent["project_id"] == project_id
                        and (not run_id or ent["snapshot"].assessment_run_id == run_id)
                        and ent.get("source_sig", ()) == src_sig
                    ):
                        self._snapshots.move_to_end(sid)
                        return ent

        snap = build_canonical_snapshot(
            project_id=project_id,
            project_dir=project_dir,
            run_id=run_id,
            findings_override=findings_override,
            synthetic_demonstration=synthetic_demonstration,
        )
        lc = detect_assessment_lifecycle_status(project_dir, snap)
        content_sha = compute_canonical_content_sha256(snap)
        sid = f"SNAP-{snap.snapshot_sha256[:12].upper()}-{uuid.uuid4().hex[:6].upper()}"
        entry = {
            "snapshot_id": sid,
            "project_id": project_id,
            "project_dir": str(project_dir) if project_dir else "",
            "source_sig": src_sig,
            "snapshot": snap,
            "lifecycle": lc,
            "canonical_content_sha256": content_sha,
            "captured_at_utc": _utc_now(),
        }
        with self._lock:
            self._snapshots[sid] = entry
            self._snapshots.move_to_end(sid)
            while len(self._snapshots) > self._max_snapshots:
                self._snapshots.popitem(last=False)
        return entry

    def get_snapshot_entry(self, snapshot_id: str) -> dict[str, Any] | None:
        with self._lock:
            ent = self._snapshots.get(snapshot_id)
            if ent is not None:
                self._snapshots.move_to_end(snapshot_id)
            return ent

    def generate_preview(
        self,
        *,
        project_id: str,
        project_dir: Path | None,
        config: ReportDesignConfig,
        snapshot_id: str = "",
        client_session_id: str = "",
        include_docx: bool = False,
        force_refresh: bool = False,
        findings_override: list[dict[str, Any]] | None = None,
        synthetic_demonstration: bool = False,
    ) -> dict[str, Any]:
        # Advance per-client generation counter so any obsolete in-flight preview aborts cleanly
        sess_key = f"{project_id}:{client_session_id or 'default'}"
        with self._lock:
            self._evict_expired_previews_locked()
            gen = self._client_generations.get(sess_key, 0) + 1
            self._client_generations[sess_key] = gen
            if len(self._client_generations) > 64:
                self._client_generations.pop(next(iter(self._client_generations)), None)

        snap_ent = self.mint_or_get_snapshot(
            project_id,
            project_dir,
            snapshot_id=snapshot_id,
            force_refresh=force_refresh,
            findings_override=findings_override,
            synthetic_demonstration=synthetic_demonstration,
        )
        snap: CanonicalReportSnapshot = snap_ent["snapshot"]
        lc = snap_ent["lifecycle"]

        cfg_json = json.dumps(config.model_dump(), sort_keys=True)
        cfg_sha = _sha256_bytes(cfg_json.encode("utf-8"))
        cache_key = f"{snap_ent['snapshot_id']}|{cfg_sha}"

        # Fast bounded cache hit (if exact snapshot + config already rendered and not force_refresh)
        cached_hit: dict[str, Any] | None = None
        need_docx_for_hit: tuple[Path, dict[str, Any]] | None = None
        if not force_refresh:
            with self._lock:
                hit_pid = self._preview_by_key.get(cache_key)
                if hit_pid and hit_pid in self._previews:
                    ent = self._previews[hit_pid]
                    if Path(ent["pdf_path"]).is_file():
                        self._previews.move_to_end(hit_pid)
                        cached_hit = {**ent["public_meta"], "cache_hit": True}
                        if include_docx and not ent.get("docx_meta"):
                            need_docx_for_hit = (Path(ent["work_dir"]) / "preview.docx", ent)
        if cached_hit is not None:
            if need_docx_for_hit is not None:
                docx_p, ent_ref = need_docx_for_hit
                dmeta = render_designer_docx(snap, config, docx_p, lifecycle=lc)
                with self._lock:
                    ent_ref["docx_meta"] = dmeta
            return cached_hit

        # Check cancellation before expensive PDF render
        with self._lock:
            if client_session_id and self._client_generations.get(sess_key, gen) != gen:
                return {"cancelled": True, "reason": "superseded_by_newer_preview"}

        preview_id = f"PREV-{uuid.uuid4().hex[:12].upper()}"
        work_dir = self._temp_root / preview_id
        work_dir.mkdir(parents=True, exist_ok=True)

        html_bundle = render_designer_html(snap, config, lifecycle=lc)
        html_path = work_dir / "preview.html"
        _atomic_write_text(html_path, html_bundle["html"], mode=0o640)

        # Check cancellation again right before WeasyPrint PDF invocation
        with self._lock:
            if client_session_id and self._client_generations.get(sess_key, gen) != gen:
                shutil.rmtree(work_dir, ignore_errors=True)
                return {"cancelled": True, "reason": "superseded_by_newer_preview"}

        pdf_path = work_dir / "preview.pdf"
        pdf_meta = render_designer_pdf(snap, config, pdf_path, lifecycle=lc, html_bundle=html_bundle)

        # Re-check cancellation post-PDF-render so stale results never pollute LRU cache
        with self._lock:
            if client_session_id and self._client_generations.get(sess_key, gen) != gen:
                shutil.rmtree(work_dir, ignore_errors=True)
                return {"cancelled": True, "reason": "superseded_by_newer_preview"}

        docx_meta = None
        if include_docx:
            docx_path = work_dir / "preview.docx"
            docx_meta = render_designer_docx(snap, config, docx_path, lifecycle=lc)

        filtered: CanonicalReportSnapshot = html_bundle["filtered_snapshot"]
        public_meta = {
            "preview_id": preview_id,
            "snapshot_id": snap_ent["snapshot_id"],
            "project_id": project_id,
            "template_id": config.template_id,
            "profile_id": config.profile_id,
            "config_sha256": cfg_sha,
            "snapshot_sha256": snap.snapshot_sha256,
            "canonical_content_sha256": pdf_meta["canonical_content_sha256"],
            "pdf_sha256": pdf_meta["pdf_sha256"],
            "html_sha256": _sha256_file(html_path),
            "page_count": pdf_meta["page_count"],
            "pdf_size_bytes": pdf_meta["size_bytes"],
            "engine_used": pdf_meta["engine_used"],
            "render_ms": pdf_meta["render_ms"],
            "selected_findings_count": len(filtered.finding_records),
            "total_snapshot_findings_count": len(snap.finding_records),
            "severity_distribution": filtered.severity_distribution,
            "verification_distribution": filtered.verification_distribution,
            "lifecycle": lc,
            "paper_size": config.paper_size,
            "orientation": config.orientation,
            "created_at_utc": _utc_now(),
            "cache_hit": False,
        }
        entry = {
            "preview_id": preview_id,
            "cache_key": cache_key,
            "project_id": project_id,
            "project_dir": snap_ent["project_dir"],
            "work_dir": str(work_dir),
            "pdf_path": str(pdf_path),
            "html_path": str(html_path),
            "thumbs_dir": str(work_dir / "thumbs"),
            "snapshot": snap,
            "filtered_snapshot": filtered,
            "config": config,
            "lifecycle": lc,
            "docx_meta": docx_meta,
            "public_meta": public_meta,
            "created_mono": time.monotonic(),
        }
        with self._lock:
            self._evict_expired_previews_locked()
            self._previews[preview_id] = entry
            self._preview_by_key[cache_key] = preview_id
            self._previews.move_to_end(preview_id)
            while len(self._previews) > self._max_previews:
                ev_id, ev_ent = self._previews.popitem(last=False)
                if self._preview_by_key.get(ev_ent["cache_key"]) == ev_id:
                    self._preview_by_key.pop(ev_ent["cache_key"], None)
                self._evict_preview_dir(ev_ent)
        return dict(public_meta)

    def get_preview(self, preview_id: str) -> dict[str, Any] | None:
        with self._lock:
            self._evict_expired_previews_locked()
            ent = self._previews.get(preview_id)
            if ent is not None:
                self._previews.move_to_end(preview_id)
            return ent

    def get_preview_thumbnail(self, preview_id: str, page_num: int) -> Path | None:
        ent = self.get_preview(preview_id)
        if ent is None:
            return None
        max_p = int(ent["public_meta"]["page_count"])
        if page_num < 1 or page_num > max_p:
            return None
        return render_single_page_thumbnail(Path(ent["pdf_path"]), Path(ent["thumbs_dir"]), page_num)

    def get_docx_preview(self, preview_id: str) -> dict[str, Any]:
        ent = self.get_preview(preview_id)
        if ent is None:
            raise KeyError(f"Preview not found or expired: {preview_id}")
        p, _, _, dmeta = self.export_artifact(preview_id, "docx")
        return extract_docx_preview_structure(p, dmeta)

    def export_artifact(self, preview_id: str, fmt: str) -> tuple[Path, str, str, dict[str, Any]]:
        """
        Export any supported format directly from an approved preview_id:
          pdf | docx | html | md | json | sarif | evidence_zip | manifest | bundle_zip
        Returns `(file_path, media_type, safe_download_filename, metadata)`.
        """
        ent = self.get_preview(preview_id)
        if ent is None:
            raise KeyError(f"Preview not found or expired: {preview_id}")

        f_low = str(fmt or "pdf").strip().lower()
        work_dir = Path(ent["work_dir"])
        filtered: CanonicalReportSnapshot = ent["filtered_snapshot"]
        config: ReportDesignConfig = ent["config"]
        lc = ent["lifecycle"]
        pdir = Path(ent["project_dir"]) if ent.get("project_dir") else None
        safe_base = re.sub(r"[^A-Za-z0-9._-]+", "_", f"STRIX_{filtered.project_id}_{config.template_id}_{config.profile_id}").strip("_")[:96]
        arc_names = {
            "pdf": f"{safe_base}.pdf",
            "docx": f"{safe_base}.docx",
            "html": f"{safe_base}.html",
            "md": f"{safe_base}.md",
            "json": f"{safe_base}.canonical.json",
            "sarif": f"{safe_base}.sarif.json",
            "evidence_zip": f"{safe_base}_evidence_pack.zip",
            "manifest": f"{safe_base}.manifest.json",
        }

        if f_low == "pdf":
            p = Path(ent["pdf_path"])
            return p, "application/pdf", arc_names["pdf"], {"sha256": _sha256_file(p), "parity_with_preview": True}

        if f_low == "html":
            p = Path(ent["html_path"])
            return p, "text/html; charset=utf-8", arc_names["html"], {"sha256": _sha256_file(p)}

        if f_low in ("md", "markdown"):
            p = work_dir / "report.md"
            if not p.is_file():
                md_res = render_designer_markdown(ent["snapshot"], config, lifecycle=lc)
                _atomic_write_text(p, md_res["markdown"], mode=0o640)
            return p, "text/markdown; charset=utf-8", arc_names["md"], {"sha256": _sha256_file(p)}

        if f_low == "docx":
            p = work_dir / "preview.docx"
            if not p.is_file() or not ent.get("docx_meta"):
                dmeta = render_designer_docx(ent["snapshot"], config, p, lifecycle=lc)
                with self._lock:
                    ent["docx_meta"] = dmeta
            return p, "application/vnd.openxmlformats-officedocument.wordprocessingml.document", arc_names["docx"], ent["docx_meta"]

        if f_low == "json":
            p = work_dir / "canonical_snapshot.json"
            if not p.is_file():
                _atomic_write_text(p, json.dumps(_redact_json_obj(filtered.model_dump()), indent=2, ensure_ascii=False), mode=0o640)
            return p, "application/json", arc_names["json"], {"sha256": _sha256_file(p), "style_independent": True}

        if f_low == "sarif":
            p = work_dir / "report.sarif.json"
            if not p.is_file():
                _atomic_write_bytes(p, build_sarif_bytes(filtered), mode=0o640)
            return p, "application/sarif+json", arc_names["sarif"], {"sha256": _sha256_file(p), "style_independent": True}

        if f_low in ("evidence_zip", "evidence_pack"):
            p = work_dir / "evidence_pack.zip"
            if not p.is_file():
                build_evidence_pack_zip(filtered, p, project_dir=pdir, state_root=self._state_root)
            return p, "application/zip", arc_names["evidence_zip"], {"sha256": _sha256_file(p)}

        if f_low == "manifest":
            p_pdf, _, _, _ = self.export_artifact(preview_id, "pdf")
            p_docx, _, _, _ = self.export_artifact(preview_id, "docx")
            p_html, _, _, _ = self.export_artifact(preview_id, "html")
            p_md, _, _, _ = self.export_artifact(preview_id, "md")
            p_json, _, _, _ = self.export_artifact(preview_id, "json")
            p_sarif, _, _, _ = self.export_artifact(preview_id, "sarif")
            p_evz, _, _, _ = self.export_artifact(preview_id, "evidence_zip")
            arts = {
                "pdf": p_pdf, "docx": p_docx, "html": p_html, "md": p_md,
                "json": p_json, "sarif": p_sarif, "evidence_zip": p_evz,
            }
            mf_p = work_dir / "signed_manifest.json"
            km = Ed25519KeyManager(_default_key_dir(self._state_root))
            signed = build_signed_designer_manifest(filtered, config, arts, mf_p, key_manager=km, archive_names=arc_names)
            return mf_p, "application/json", arc_names["manifest"], {"sha256": _sha256_file(mf_p), "signing_key_id": signed.get("signing_key_id")}

        if f_low == "bundle_zip":
            p_pdf, _, n_pdf, _ = self.export_artifact(preview_id, "pdf")
            p_docx, _, n_docx, _ = self.export_artifact(preview_id, "docx")
            p_html, _, n_html, _ = self.export_artifact(preview_id, "html")
            p_md, _, n_md, _ = self.export_artifact(preview_id, "md")
            p_json, _, n_json, _ = self.export_artifact(preview_id, "json")
            p_sarif, _, n_sarif, _ = self.export_artifact(preview_id, "sarif")
            p_evz, _, n_evz, _ = self.export_artifact(preview_id, "evidence_zip")
            p_mf, _, n_mf, _ = self.export_artifact(preview_id, "manifest")
            bundle_p = work_dir / "multi_format_bundle.zip"
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for fp, arc in (
                    (p_pdf, n_pdf), (p_docx, n_docx), (p_html, n_html), (p_md, n_md),
                    (p_json, n_json), (p_sarif, n_sarif), (p_evz, n_evz), (p_mf, n_mf),
                ):
                    zf.write(fp, arcname=arc)
            _atomic_write_bytes(bundle_p, buf.getvalue(), mode=0o640)
            return bundle_p, "application/zip", f"{safe_base}_bundle.zip", {"sha256": _sha256_file(bundle_p), "formats": 8}

        raise ValueError(f"Unsupported export format: {fmt!r}")

    def cache_stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "snapshots_cached": len(self._snapshots),
                "snapshots_maxsize": self._max_snapshots,
                "previews_cached": len(self._previews),
                "previews_maxsize": self._max_previews,
                "presets_count": len(self._presets.list_presets()),
            }


_DESIGNER_SVC_LOCK = threading.Lock()
_DESIGNER_SVC: ReportDesignerService | None = None


def get_report_designer_service() -> ReportDesignerService:
    global _DESIGNER_SVC
    with _DESIGNER_SVC_LOCK:
        if _DESIGNER_SVC is None:
            _DESIGNER_SVC = ReportDesignerService()
        return _DESIGNER_SVC
