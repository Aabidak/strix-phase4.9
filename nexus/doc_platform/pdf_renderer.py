#!/usr/bin/env python3
"""
Hybrid STRIX Phase 6.6 — Premium PDF, Interactive HTML, Vector Chart, Graphviz Diagram,
Thumbnail, and Editable DOCX Rendering Engine (`nexus.doc_platform.pdf_renderer`).

- Uses Jinja2 3.1.6 SandboxedEnvironment(autoescape=True) blocking SSTI & XSS.
- Primary PDF renderer: WeasyPrint 70.0 with offline-only url_fetcher (blocks SSRF/CDN).
- Tested fallback PDF renderer: ReportLab 5.1.0 preserving availability if WeasyPrint fails.
- 10 reusable document profiles sharing modular partials + 5 print-friendly appearances.
- Post-render verification & metadata stamping via pypdf 7.2.0 + on-demand pdftoppm thumbnails.
- Optional editable DOCX export via python-docx 1.2.0 directly from CanonicalReportSnapshot.
- Passes every text/HTML payload through audit_secrets_hygiene() before writing to disk.
"""
from __future__ import annotations

import datetime
import html as _html
import io
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from jinja2.sandbox import SandboxedEnvironment

from nexus.doc_platform import DOC_PLATFORM_VERSION, TEMPLATE_BUNDLE_VERSION
from nexus.doc_platform.canonical_snapshot import CanonicalReportSnapshot
from nexus.enterprise_p65.rbac_and_audit import audit_secrets_hygiene, redact_text_with_hash_tag

# 10 mandatory Section 9 reusable document profiles
DOCUMENT_PROFILES: dict[str, dict[str, Any]] = {
    "complete_technical": {
        "id": "complete_technical",
        "title": "Complete Technical Security Assessment Report",
        "subtitle": "Comprehensive Technical Findings, Recorded Evidence, Compliance Mapping & Remediation Roadmap",
        "default_filename": "assessment_report.pdf",
        "html_filename": "assessment_report.html",
        "sections": ["exec", "scope", "analytics", "diagram", "findings", "evidence", "compliance", "business_risk", "remediation", "integrity"],
        "confidentiality": "CONFIDENTIAL — AUTHORIZED RECIPIENTS ONLY",
    },
    "executive_summary": {
        "id": "executive_summary",
        "title": "Executive Security Assessment Summary",
        "subtitle": "Board-Level Posture Overview, Verified Risk Distribution & Priority Remediation Actions",
        "default_filename": "executive_summary.pdf",
        "html_filename": "executive_summary.html",
        "sections": ["exec", "scope", "analytics", "business_risk", "remediation", "integrity"],
        "confidentiality": "CONFIDENTIAL — EXECUTIVE DISTRIBUTION",
    },
    "detailed_findings": {
        "id": "detailed_findings",
        "title": "Detailed Security Finding Dossier",
        "subtitle": "Structured Finding Records, Observations, AG-12 Review Attribution & Reproducibility Notes",
        "default_filename": "detailed_findings_report.pdf",
        "html_filename": "detailed_findings_report.html",
        "sections": ["exec", "findings", "remediation", "integrity"],
        "confidentiality": "CONFIDENTIAL — SECURITY ENGINEERING",
    },
    "evidence_assurance": {
        "id": "evidence_assurance",
        "title": "Evidence Assurance & Cryptographic Custody Report",
        "subtitle": "Recorded Evidence Inventory, SHA-256 Hashes, Ed25519 Manifests & AG-12 Verification Boundaries",
        "default_filename": "evidence_assurance_report.pdf",
        "html_filename": "evidence_assurance_report.html",
        "sections": ["exec", "evidence", "integrity"],
        "confidentiality": "CONFIDENTIAL — ASSURANCE & AUDIT",
    },
    "remediation_plan": {
        "id": "remediation_plan",
        "title": "Prioritized Security Remediation Plan",
        "subtitle": "Actionable Corrective Guidance Separated by AG-12 Verification State & Severity",
        "default_filename": "remediation_report.pdf",
        "html_filename": "remediation_report.html",
        "sections": ["exec", "remediation", "findings", "integrity"],
        "confidentiality": "CONFIDENTIAL — REMEDIATION TRACKING",
    },
    "compliance_mapping": {
        "id": "compliance_mapping",
        "title": "Advisory Compliance Control Mapping Report",
        "subtitle": "7-Framework Technical Control Relevance (OWASP, CWE, NIST 800-53, ISO 27001, PCI DSS, SOC 2)",
        "default_filename": "compliance_mapping_report.pdf",
        "html_filename": "compliance_mapping_report.html",
        "sections": ["exec", "compliance", "remediation", "integrity"],
        "confidentiality": "CONFIDENTIAL — GOVERNANCE & RISK (NO CERTIFICATION CLAIMED)",
    },
    "business_risk": {
        "id": "business_risk",
        "title": "Business Risk & Technical Severity Separation Report",
        "subtitle": "Immutable Technical Severity Alongside Explicit Non-Fabricated Business Context",
        "default_filename": "business_risk_report.pdf",
        "html_filename": "business_risk_report.html",
        "sections": ["exec", "analytics", "business_risk", "remediation", "integrity"],
        "confidentiality": "CONFIDENTIAL — RISK MANAGEMENT",
    },
    "project_closure": {
        "id": "project_closure",
        "title": "Security Assessment Project Closure Report",
        "subtitle": "Scope Closure, Final Verification State, Coverage Limitations & Deliverable Inventory",
        "default_filename": "project_closure_report.pdf",
        "html_filename": "project_closure_report.html",
        "sections": ["exec", "scope", "analytics", "evidence", "remediation", "integrity"],
        "confidentiality": "CONFIDENTIAL — ENGAGEMENT CLOSURE",
    },
    "system_assurance": {
        "id": "system_assurance",
        "title": "Platform System Assurance & Verification Report",
        "subtitle": "Architecture Verification, Control Preservation & Document Integrity Attestation",
        "default_filename": "system_assurance_report.pdf",
        "html_filename": "system_assurance_report.html",
        "sections": ["exec", "scope", "diagram", "evidence", "integrity"],
        "confidentiality": "INTERNAL — SYSTEM ASSURANCE",
    },
    "regression_stability": {
        "id": "regression_stability",
        "title": "Regression, Performance & Stability Assurance Report",
        "subtitle": "Recorded Telemetry, Verification Completeness & Non-Regression Evidence Summary",
        "default_filename": "regression_stability_report.pdf",
        "html_filename": "regression_stability_report.html",
        "sections": ["exec", "scope", "analytics", "integrity"],
        "confidentiality": "INTERNAL — QUALITY ASSURANCE",
    },
}

# 5 mandatory Section 9 print-friendly document appearances (independent of dashboard theme)
DOCUMENT_APPEARANCES: dict[str, dict[str, str]] = {
    "enterprise_navy": {
        "id": "enterprise_navy",
        "name": "Enterprise Navy",
        "primary": "#14294b",
        "accent": "#2563eb",
        "muted_bg": "#f4f6fa",
        "border": "#d0d7e3",
        "text": "#1b2432",
        "subtext": "#4a5568",
    },
    "strix_cyan": {
        "id": "strix_cyan",
        "name": "STRIX Cyan",
        "primary": "#0f2d3a",
        "accent": "#0891b2",
        "muted_bg": "#f2f8fa",
        "border": "#c9dfe6",
        "text": "#16262e",
        "subtext": "#47606b",
    },
    "executive_charcoal": {
        "id": "executive_charcoal",
        "name": "Executive Charcoal",
        "primary": "#1f242c",
        "accent": "#4b5563",
        "muted_bg": "#f5f6f8",
        "border": "#d4d8df",
        "text": "#181c22",
        "subtext": "#525a66",
    },
    "minimal_white": {
        "id": "minimal_white",
        "name": "Minimal White",
        "primary": "#111827",
        "accent": "#374151",
        "muted_bg": "#fafafa",
        "border": "#e5e7eb",
        "text": "#111827",
        "subtext": "#6b7280",
    },
    "premium_emerald": {
        "id": "premium_emerald",
        "name": "Premium Emerald",
        "primary": "#0f362c",
        "accent": "#059669",
        "muted_bg": "#f2f9f6",
        "border": "#c8e3d9",
        "text": "#142923",
        "subtext": "#46635a",
    },
}

_SEV_COLORS = {
    "critical": "#b91c1c",
    "high": "#c2410c",
    "medium": "#b45309",
    "low": "#1d4ed8",
    "info": "#475569",
}

_VER_COLORS = {
    "confirmed": "#047857",
    "unverified": "#b45309",
    "inconclusive": "#6d28d9",
    "false_positive": "#64748b",
    "interrupted_review": "#b91c1c",
}


_SVG_ALLOWED_TAGS = frozenset({
    "svg", "g", "path", "rect", "circle", "ellipse", "line", "polyline",
    "polygon", "text", "tspan", "title", "desc", "defs", "lineargradient",
    "radialgradient", "stop", "clippath", "pattern", "marker",
})
_SVG_ALLOWED_ATTRS = frozenset({
    "xmlns", "xmlns:xlink", "viewbox", "width", "height", "x", "y", "x1", "y1",
    "x2", "y2", "cx", "cy", "r", "rx", "ry", "dx", "dy", "d", "points", "fill",
    "fill-opacity", "fill-rule", "stroke", "stroke-width", "stroke-opacity",
    "stroke-dasharray", "stroke-linecap", "stroke-linejoin", "opacity", "transform",
    "font-family", "font-size", "font-weight", "font-style", "text-anchor",
    "dominant-baseline", "alignment-baseline", "letter-spacing", "role",
    "aria-label", "style", "id", "class", "offset", "stop-color", "stop-opacity",
    "gradientunits", "clip-path", "preserveaspectratio", "marker-end", "marker-start",
})


def sanitize_svg_fragment(svg_text: str) -> str:
    """Strict ElementTree allowlist sanitizer removing unsafe tags, handlers, external URIs, and DTDs."""
    if not svg_text:
        return ""
    import xml.etree.ElementTree as ET

    raw = str(svg_text).strip()
    # Reject entity/DOCTYPE declarations up front
    if re.search(r"(?i)<!\s*(DOCTYPE|ENTITY)", raw):
        return ""
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        # Fallback: strip dangerous tags and attributes if fragment is non-strict XML
        s = re.sub(r"(?is)<(script|foreignObject|iframe|object|embed|style|animate|set)\b.*?</\1>", "", raw)
        s = re.sub(r"(?is)<(script|foreignObject|iframe|object|embed)\b[^>]*/?>", "", s)
        s = re.sub(r"(?i)\s+on[a-z0-9_-]+\s*=\s*(?:\"[^\"]*\"|'[^']*'|[^\s>]+)", "", s)
        s = re.sub(r"(?i)(?:xlink:)?href\s*=\s*[\"']\s*(?:javascript:|data:|https?:|ftp:|file:)", 'href="#blocked-', s)
        return s

    def _local_tag(tag: str) -> str:
        return tag.split("}", 1)[-1].lower() if "}" in tag else tag.lower()

    def _clean_style(val: str) -> str:
        v = re.sub(r"(?i)url\s*\([^)]*\)", "", val)
        v = re.sub(r"(?i)expression\s*\([^)]*\)", "", v)
        v = re.sub(r"(?i)@import\b[^;]*;?", "", v)
        return v

    def _clean_node(el: Any) -> bool:
        if _local_tag(str(el.tag)) not in _SVG_ALLOWED_TAGS:
            return False
        for k in list(el.attrib.keys()):
            kl = _local_tag(str(k))
            val = str(el.attrib[k] or "")
            if kl.startswith("on") or kl not in _SVG_ALLOWED_ATTRS:
                del el.attrib[k]
                continue
            if kl == "style":
                el.attrib[k] = _clean_style(val)
            elif "url(" in val.lower() and not re.fullmatch(r"\s*url\(#[-A-Za-z0-9_]+\)\s*", val):
                del el.attrib[k]
            elif kl in ("href", "xlink:href") and not val.strip().startswith("#"):
                del el.attrib[k]
        for child in list(el):
            if not _clean_node(child):
                el.remove(child)
        return True

    if not _clean_node(root):
        return ""
    ET.register_namespace("", "http://www.w3.org/2000/svg")
    return ET.tostring(root, encoding="unicode")


def build_horizontal_bar_svg(items: list[tuple[str, int, str]], title: str, unit: str = "") -> str:
    """Generate clean, accessible, print-grade inline vector SVG bar chart."""
    if not items:
        return f'<div class="empty-box">No recorded data for {_html.escape(title)}.</div>'
    mv = max((int(v) for _, v, _ in items), default=1) or 1
    w = 640
    h = max(130, 30 * len(items) + 42)
    left, right, top = 160, 68, 26
    bw = w - left - right
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="100%" role="img" aria-label="{_html.escape(title)}">',
        f'<text x="4" y="16" font-family="Inter, DejaVu Sans, sans-serif" font-size="11" font-weight="700" fill="#1e293b">{_html.escape(title)}</text>',
    ]
    for i, (lbl, val, col) in enumerate(items):
        y = top + i * 30
        rw = max(2.0, (val / mv) * bw) if val > 0 else 0.0
        parts.append(
            f'<text x="{left - 8}" y="{y + 15}" text-anchor="end" font-family="Inter, DejaVu Sans, sans-serif" font-size="10" fill="#334155">{_html.escape(lbl)}</text>'
            f'<rect x="{left}" y="{y + 4}" width="{bw}" height="15" rx="3" fill="#e2e8f0"/>'
            f'<rect x="{left}" y="{y + 4}" width="{rw:.1f}" height="15" rx="3" fill="{col}"/>'
            f'<text x="{left + bw + 8}" y="{y + 15}" font-family="JetBrains Mono, DejaVu Sans Mono, monospace" font-size="10" font-weight="600" fill="#0f172a">{val}{_html.escape(unit)}</text>'
        )
    parts.append("</svg>")
    return sanitize_svg_fragment("".join(parts))


def build_graphviz_relationship_svg(snapshot: CanonicalReportSnapshot) -> tuple[str, bool]:
    """
    Generate recorded component-to-finding relationship SVG via installed Graphviz `dot 14.1.2`.
    Strictly escapes all DOT identifiers, never uses shell=True, caps nodes for readability,
    and sanitizes resulting SVG. Returns (svg_markup, used_graphviz_bool).
    """
    dot_bin = shutil.which("dot")
    if not dot_bin or not snapshot.finding_records:
        return "", False

    def _dot_esc(s: str, max_len: int = 34) -> str:
        clean = re.sub(r"[^A-Za-z0-9 _./:-]+", " ", s or "").strip()
        if len(clean) > max_len:
            clean = clean[: max_len - 1] + "…"
        return clean.replace('"', "'")

    lines = [
        'digraph STRIX_Recorded_Relationships {',
        '  rankdir=LR;',
        '  bgcolor="transparent";',
        '  node [shape=box, style="rounded,filled", fontname="DejaVu Sans", fontsize=9, margin="0.12,0.06"];',
        '  edge [color="#64748b", arrowsize=0.7];',
        f'  proj [label="Project\\n{_dot_esc(snapshot.project_id, 24)}", fillcolor="#e0f2fe", color="#0284c7", penwidth=1.4];',
    ]
    comp_map: dict[str, str] = {}
    for idx, f in enumerate(snapshot.finding_records[:16]):
        comp = _dot_esc(f.affected_component or "Recorded Scope", 28)
        cid = comp_map.get(comp)
        if not cid:
            cid = f"c_{len(comp_map)}"
            comp_map[comp] = cid
            lines.append(f'  {cid} [label="{comp}", fillcolor="#f1f5f9", color="#475569"];')
            lines.append(f"  proj -> {cid};")
        fid_n = f"f_{idx}"
        scol = _SEV_COLORS.get(f.severity, "#475569")
        lines.append(
            f'  {fid_n} [label="{_dot_esc(f.finding_id, 16)}\\n{_dot_esc(f.title, 26)}\\n[{f.severity.upper()} | {f.verification_bucket}]", '
            f'fillcolor="#ffffff", color="{scol}", penwidth=1.4];'
        )
        lines.append(f"  {cid} -> {fid_n};")
    lines.append("}")
    dot_src = "\n".join(lines)
    try:
        proc = subprocess.run(
            [dot_bin, "-Tsvg"],
            input=dot_src,
            capture_output=True,
            text=True,
            timeout=5,
            check=True,
        )
        raw_svg = proc.stdout
        m = re.search(r"(?is)<svg\b.*?</svg>", raw_svg)
        if m:
            svg_out = sanitize_svg_fragment(m.group(0))
            svg_out = re.sub(r'<svg\b([^>]*)>', lambda mm: '<svg style="max-width:100%;height:auto;" ' + mm.group(1) + '>', svg_out, count=1)
            return svg_out, True
    except Exception:
        pass
    return "", False


_MD_FENCE_RE = re.compile(r"(?m)^[ \t]*```[A-Za-z0-9_.+-]*[ \t]*\r?\n?")


def _strip_md_fences(value: Any) -> str:
    txt = str(value or "")
    if "```" not in txt:
        return txt.strip()
    return _MD_FENCE_RE.sub("", txt).strip()


def _css_escape_str(value: Any) -> str:
    return (
        str(value or "")
        .replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\r", " ")
        .replace("\n", " ")
        .replace("\x00", "")
    )


def _make_jinja_env() -> SandboxedEnvironment:
    """Strictly sandboxed Jinja2 environment with autoescape=True (blocks SSTI & XSS)."""
    env = SandboxedEnvironment(autoescape=True, trim_blocks=True, lstrip_blocks=True)
    env.filters["strip_fences"] = _strip_md_fences
    env.filters["css_str"] = _css_escape_str
    return env


_MASTER_REPORT_TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{{ profile.title }} — {{ snap.project_id }}</title>
<style>
@page {
  size: A4 portrait;
  margin: 18mm 15mm 18mm 15mm;
  @top-left {
    content: "STRIX · {{ snap.project_id | css_str }} · v{{ snap.document_version | css_str }}";
    font-family: Inter, "DejaVu Sans", sans-serif;
    font-size: 7.5pt;
    color: {{ app.subtext }};
    border-bottom: 0.5pt solid {{ app.border }};
    padding-bottom: 3pt;
    margin-bottom: 6pt;
  }
  @top-right {
    content: "{{ profile.confidentiality | css_str }}";
    font-family: Inter, "DejaVu Sans", sans-serif;
    font-size: 7pt;
    font-weight: 600;
    color: {{ app.primary }};
    border-bottom: 0.5pt solid {{ app.border }};
    padding-bottom: 3pt;
    margin-bottom: 6pt;
  }
  @bottom-left {
    content: "Report ID: {{ snap.report_id | css_str }} · Snapshot: {{ snap.snapshot_sha256[:12] | css_str }}";
    font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 7pt;
    color: {{ app.subtext }};
    border-top: 0.5pt solid {{ app.border }};
    padding-top: 3pt;
  }
  @bottom-right {
    content: "Page " counter(page) " of " counter(pages);
    font-family: Inter, "DejaVu Sans", sans-serif;
    font-size: 7.5pt;
    font-weight: 600;
    color: {{ app.primary }};
    border-top: 0.5pt solid {{ app.border }};
    padding-top: 3pt;
  }
}
@page :first {
  @top-left { content: none; }
  @top-right { content: none; }
  @bottom-left { content: none; }
  @bottom-right { content: none; }
}
* { box-sizing: border-box; }
body {
  font-family: Inter, "DejaVu Sans", "Liberation Sans", sans-serif;
  font-size: 9.5pt;
  line-height: 1.5;
  color: {{ app.text }};
  margin: 0;
  background: #ffffff;
}
.cover {
  page-break-after: always;
  padding: 20mm 6mm 10mm 6mm;
  border-top: 5pt solid {{ app.primary }};
}
.brand-kicker {
  font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
  font-size: 8.5pt;
  letter-spacing: 0.14em;
  text-transform: uppercase;
  color: {{ app.accent }};
  font-weight: 700;
  margin-bottom: 6mm;
}
.cover h1 {
  font-size: 22pt;
  line-height: 1.2;
  color: {{ app.primary }};
  margin: 0 0 4mm 0;
  bookmark-level: none;
}
.cover-sub {
  font-size: 11pt;
  color: {{ app.subtext }};
  margin: 0 0 8mm 0;
}
.banner-synth {
  background: #fef3c7;
  border: 1pt solid #d97706;
  color: #92400e;
  padding: 6pt 9pt;
  font-weight: 700;
  font-size: 8.5pt;
  border-radius: 3pt;
  margin-bottom: 6mm;
}
.banner-partial {
  background: #fee2e2;
  border: 1pt solid #dc2626;
  color: #991b1b;
  padding: 6pt 9pt;
  font-weight: 700;
  font-size: 8.5pt;
  border-radius: 3pt;
  margin-bottom: 6mm;
}
.meta-grid {
  width: 100%;
  border-collapse: collapse;
  margin: 6mm 0;
}
.meta-grid td {
  border: 0.5pt solid {{ app.border }};
  padding: 5pt 8pt;
  font-size: 8.5pt;
  vertical-align: top;
}
.meta-grid td.k {
  width: 30%;
  background: {{ app.muted_bg }};
  font-weight: 600;
  color: {{ app.primary }};
}
.conf-box {
  margin-top: 12mm;
  border-left: 3pt solid {{ app.primary }};
  background: {{ app.muted_bg }};
  padding: 7pt 10pt;
  font-size: 8pt;
  color: {{ app.subtext }};
}
.toc {
  page-break-after: always;
}
.toc h2 {
  bookmark-level: 1;
  bookmark-label: "Table of Contents";
}
.toc ul {
  list-style: none;
  padding: 0;
  margin: 0;
}
.toc li {
  border-bottom: 0.5pt dotted {{ app.border }};
  padding: 4pt 0;
  font-size: 9.5pt;
}
.toc a {
  color: {{ app.primary }};
  text-decoration: none;
  display: block;
}
.toc a::after {
  content: target-counter(attr(href url), page);
  float: right;
  font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
  font-weight: 600;
  color: {{ app.accent }};
}
h2.sec-h {
  font-size: 13pt;
  color: {{ app.primary }};
  border-bottom: 1.5pt solid {{ app.primary }};
  padding-bottom: 3pt;
  margin: 14pt 0 8pt 0;
  page-break-after: avoid;
  bookmark-level: 1;
}
h3.sub-h {
  font-size: 10.5pt;
  color: {{ app.primary }};
  margin: 10pt 0 4pt 0;
  page-break-after: avoid;
  bookmark-level: 2;
}
.kpi-row {
  display: table;
  width: 100%;
  table-layout: fixed;
  margin: 6pt 0 10pt 0;
  border-spacing: 5pt 0;
  margin-left: -5pt;
}
.kpi {
  display: table-cell;
  border: 0.6pt solid {{ app.border }};
  border-top: 2.5pt solid {{ app.accent }};
  background: {{ app.muted_bg }};
  padding: 6pt 7pt;
  text-align: center;
}
.kpi .kv {
  font-size: 14pt;
  font-weight: 700;
  color: {{ app.primary }};
  font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
}
.kpi .kl {
  font-size: 7.5pt;
  color: {{ app.subtext }};
  text-transform: uppercase;
  margin-top: 2pt;
}
table.tbl {
  width: 100%;
  border-collapse: collapse;
  margin: 6pt 0 10pt 0;
  font-size: 8.2pt;
  table-layout: fixed;
}
table.tbl thead {
  display: table-header-group;
}
table.tbl tr {
  page-break-inside: avoid;
}
table.tbl th {
  background: {{ app.primary }};
  color: #ffffff;
  text-align: left;
  padding: 4.5pt 5pt;
  font-weight: 600;
  border: 0.5pt solid {{ app.primary }};
}
table.tbl td {
  border: 0.5pt solid {{ app.border }};
  padding: 4pt 5pt;
  vertical-align: top;
  overflow-wrap: anywhere;
}
table.tbl tbody tr:nth-child(even) {
  background: {{ app.muted_bg }};
}
.badge {
  display: inline-block;
  padding: 1pt 5pt;
  border-radius: 2.5pt;
  font-size: 7.2pt;
  font-weight: 700;
  text-transform: uppercase;
  font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
  color: #ffffff;
}
.sev-critical { background: #b91c1c; }
.sev-high { background: #c2410c; }
.sev-medium { background: #b45309; }
.sev-low { background: #1d4ed8; }
.sev-info { background: #475569; }
.ver-confirmed { background: #047857; }
.ver-unverified { background: #b45309; }
.ver-inconclusive { background: #6d28d9; }
.ver-false_positive { background: #64748b; }
.ver-interrupted_review { background: #b91c1c; }
.finding-card {
  border: 0.7pt solid {{ app.border }};
  border-left: 3pt solid {{ app.primary }};
  margin: 8pt 0 10pt 0;
  padding: 7pt 9pt;
  background: #ffffff;
  overflow-wrap: anywhere;
  word-break: break-word;
}
.finding-card div, .finding-card p, .finding-card td, .finding-card li {
  overflow-wrap: anywhere;
  word-break: break-word;
}
.finding-hdr {
  page-break-after: avoid;
  border-bottom: 0.5pt solid {{ app.border }};
  padding-bottom: 4pt;
  margin-bottom: 5pt;
}
.finding-title {
  font-size: 10pt;
  font-weight: 700;
  color: {{ app.primary }};
  overflow-wrap: anywhere;
}
.field-lbl {
  font-weight: 700;
  color: {{ app.primary }};
  font-size: 8.2pt;
  margin-top: 4pt;
}
.mono {
  font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
  font-size: 7.8pt;
  overflow-wrap: anywhere;
}
.notice {
  background: {{ app.muted_bg }};
  border-left: 2.5pt solid {{ app.accent }};
  padding: 5pt 8pt;
  margin: 5pt 0;
  font-size: 8.3pt;
}
.notice-warn {
  background: #fffbeb;
  border-left: 2.5pt solid #d97706;
  padding: 5pt 8pt;
  margin: 5pt 0;
  font-size: 8.2pt;
  color: #78350f;
}
.chart-box {
  border: 0.6pt solid {{ app.border }};
  padding: 6pt;
  margin: 6pt 0 10pt 0;
  page-break-inside: avoid;
  background: #ffffff;
}
.caption {
  font-size: 7.8pt;
  color: {{ app.subtext }};
  margin-top: 3pt;
  font-style: italic;
}
.empty-box {
  border: 0.6pt dashed {{ app.border }};
  padding: 8pt;
  color: {{ app.subtext }};
  font-size: 8.5pt;
  background: {{ app.muted_bg }};
}
@media screen {
  body { max-width: 980px; margin: 0 auto; padding: 20px; background: #f8fafc; }
  .doc-shell { background: #ffffff; padding: 24px 32px; border: 1px solid {{ app.border }}; border-radius: 8px; }
}
</style>
</head>
<body>
<div class="doc-shell">

<div class="cover">
  <div class="brand-kicker">HYBRID STRIX · ENTERPRISE SECURITY DOCUMENTATION PLATFORM · v{{ platform_version }}</div>
  <h1>{{ profile.title }}</h1>
  <p class="cover-sub">{{ profile.subtitle }}</p>
  {% if snap.synthetic_demonstration %}
  <div class="banner-synth">SYNTHETIC DEMONSTRATION DATA — Generated strictly for Phase 6.6 documentation validation (not a live assessment).</div>
  {% endif %}
  {% if snap.is_partial_or_interrupted %}
  <div class="banner-partial">PARTIAL / INTERRUPTED ASSESSMENT SNAPSHOT — Run status: {{ snap.available_runtime_statistics.run_status }}. Results reflect recorded state at generation time.</div>
  {% endif %}
  <table class="meta-grid">
    <tr><td class="k">Project Identifier</td><td class="mono">{{ snap.project_id }}</td></tr>
    <tr><td class="k">Assessment Run Identifier</td><td class="mono">{{ snap.assessment_run_id }}</td></tr>
    <tr><td class="k">Report Identifier &amp; Version</td><td class="mono">{{ snap.report_id }} (Document v{{ snap.document_version }})</td></tr>
    <tr><td class="k">Document Profile &amp; Appearance</td><td>{{ profile.id }} · {{ app.name }} (Template v{{ snap.template_version }})</td></tr>
    <tr><td class="k">Target / Scope Reference</td><td class="mono">{{ snap.assessment_scope.get("target", "recorded_project_scope") }}</td></tr>
    <tr><td class="k">Canonical Snapshot SHA-256</td><td class="mono">{{ snap.snapshot_sha256 }}</td></tr>
    <tr><td class="k">Generated Timestamp (UTC)</td><td class="mono">{{ snap.created_at_utc }}</td></tr>
    <tr><td class="k">Findings Summary</td><td>{{ snap.finding_records | length }} unique findings ({{ snap.verification_distribution.get("confirmed", 0) }} Verified / AG-12 Confirmed, {{ snap.verification_distribution.get("unverified", 0) }} Not Verified, {{ snap.verification_distribution.get("inconclusive", 0) }} Inconclusive, {{ snap.verification_distribution.get("interrupted_review", 0) }} Interrupted Review, {{ snap.verification_distribution.get("false_positive", 0) }} False Positives documented below)</td></tr>
    <tr><td class="k">Evidence Integrity Status</td><td>{{ snap.evidence_integrity_status.total_evidence_references }} recorded reference(s) · {{ snap.evidence_integrity_status.completeness_pct }}% intact/recorded · {{ snap.evidence_integrity_status.missing_count }} missing</td></tr>
  </table>
  <div class="conf-box">
    <strong>{{ profile.confidentiality }}</strong><br>
    This document is generated strictly as a read-only rendering of recorded Hybrid STRIX project data and independent AG-12 verification records. Document hashes and Ed25519 signatures attest to artifact integrity only and do not independently promote unverified findings or claim compliance certification.
  </div>
</div>

<div class="toc">
  <h2 class="sec-h">Table of Contents</h2>
  <ul>
    {% for item in toc_entries %}
    <li><a href="#{{ item.id }}"><span>{{ item.num }}. {{ item.title }}</span></a></li>
    {% endfor %}
  </ul>
</div>

{% if "exec" in profile.sections %}
<section id="sec-exec">
  <h2 class="sec-h">{{ sec_nums["exec"] }}. Executive Summary</h2>
  <div class="kpi-row">
    <div class="kpi"><div class="kv">{{ snap.finding_records | length }}</div><div class="kl">Total Findings</div></div>
    <div class="kpi"><div class="kv">{{ snap.verification_distribution.get("confirmed", 0) }}</div><div class="kl">Verified (AG-12)</div></div>
    <div class="kpi"><div class="kv">{{ snap.verification_distribution.get("unverified", 0) }}</div><div class="kl">Not Verified</div></div>
    <div class="kpi"><div class="kv">{{ snap.verification_distribution.get("inconclusive", 0) }}</div><div class="kl">Inconclusive</div></div>
    <div class="kpi"><div class="kv">{{ snap.verification_distribution.get("false_positive", 0) }}</div><div class="kl">False Positives</div></div>
    <div class="kpi"><div class="kv">{{ snap.evidence_integrity_status.completeness_pct }}%</div><div class="kl">Evidence Recorded</div></div>
  </div>
  {% if snap.verification_distribution.get("interrupted_review", 0) > 0 %}
  <div class="notice-warn"><strong>Interrupted Review Notice:</strong> {{ snap.verification_distribution.get("interrupted_review", 0) }} finding(s) have status <code>interrupted_review</code> and are documented in their own dedicated subsection below pending re-queued AG-12 verification.</div>
  {% endif %}
  <div class="notice">
    <strong>Verification Authority &amp; Honesty Statement:</strong> Independent AG-12 review authority is preserved ({{ snap.recorded_reviewer_attribution.sealed_confirmed_count }} sealed confirmed finding(s), {{ snap.recorded_reviewer_attribution.unreviewed_count }} awaiting review). Unobserved procedures are never fabricated (<code>unobserved_procedures_fabricated=False</code>), and no compliance certification is claimed (<code>certification_claimed=False</code>).
  </div>
  {% if snap.assessment_limitations %}
  <h3 class="sub-h">Assessment &amp; Coverage Limitations</h3>
  <ul>
    {% for lim in snap.assessment_limitations %}<li>{{ lim }}</li>{% endfor %}
    {% for clim in snap.coverage_limitations %}<li>{{ clim }}</li>{% endfor %}
  </ul>
  {% endif %}
</section>
{% endif %}

{% if "scope" in profile.sections %}
<section id="sec-scope">
  <h2 class="sec-h">{{ sec_nums["scope"] }}. Assessment Scope &amp; Recorded Runtime Metadata</h2>
  <table class="tbl">
    <thead><tr><th style="width:32%">Attribute</th><th>Recorded Value</th></tr></thead>
    <tbody>
      {% for k, v in snap.assessment_scope.items() %}
      <tr><td class="mono">{{ k }}</td><td class="mono">{{ v }}</td></tr>
      {% endfor %}
      <tr><td class="mono">source_tables</td><td class="mono">{{ snap.source_record_identifiers.source_tables | join(", ") }}</td></tr>
      <tr><td class="mono">raw_findings_ingested</td><td class="mono">{{ snap.available_runtime_statistics.raw_findings_ingested }} (deduplicated: {{ snap.available_runtime_statistics.deduplicated_findings }}, suppressed: {{ snap.available_runtime_statistics.duplicates_suppressed }})</td></tr>
      <tr><td class="mono">tools_invoked_recorded</td><td class="mono">{{ snap.available_runtime_statistics.tools_invoked_count }} · methodologies_tracked: {{ snap.available_runtime_statistics.methodologies_tracked }}</td></tr>
    </tbody>
  </table>
</section>
{% endif %}

{% if "analytics" in profile.sections %}
<section id="sec-analytics">
  <h2 class="sec-h">{{ sec_nums["analytics"] }}. Visual Analytics &amp; Posture Distributions</h2>
  <div class="chart-box">{{ sev_svg | safe }}<div class="caption">Figure 1: Recorded Finding Severity Distribution across {{ snap.finding_records | length }} unique findings (immutable technical severity).</div></div>
  <div class="chart-box">{{ ver_svg | safe }}<div class="caption">Figure 2: Canonical 5-State AG-12 Verification Distribution (Confirmed vs Unverified vs Inconclusive vs False Positive vs Interrupted Review).</div></div>
</section>
{% endif %}

{% if "diagram" in profile.sections and graphviz_svg %}
<section id="sec-diagram">
  <h2 class="sec-h">{{ sec_nums["diagram"] }}. Recorded Asset-to-Finding Relationship Diagram</h2>
  <div class="chart-box">
    {{ graphviz_svg | safe }}
    <div class="caption">Figure 3: Deterministic relationship diagram rendered offline via Graphviz dot 14.1.2 from recorded project scope and finding components (capped at 16 findings for print legibility).</div>
  </div>
</section>
{% endif %}

{% if "findings" in profile.sections %}
<section id="sec-findings">
  <h2 class="sec-h">{{ sec_nums["findings"] }}. Structured Finding Documentation (All Verification States)</h2>
  {% if not snap.finding_records %}
  <div class="empty-box">No vulnerability findings were recorded in this snapshot. This represents an empty recorded finding set and is not a guarantee of absence of security defects.</div>
  {% else %}
  <h3 class="sub-h">Complete Verification Disposition Summary</h3>
  <table class="tbl">
    <thead><tr><th style="width:28%">Verification Disposition</th><th style="width:12%">Count</th><th style="width:60%">Documentation &amp; Risk Accounting Policy</th></tr></thead>
    <tbody>
      <tr><td><span class="badge ver-confirmed">Verified (AG-12 Confirmed)</span></td><td class="mono"><strong>{{ snap.verification_distribution.get("confirmed", 0) }}</strong></td><td>Independently reproduced and verified by AG-12; documented first with full evidence and remediation priority.</td></tr>
      <tr><td><span class="badge ver-unverified">Not Verified (Unverified)</span></td><td class="mono"><strong>{{ snap.verification_distribution.get("unverified", 0) }}</strong></td><td>Recorded candidate observations awaiting independent AG-12 verification; preserved transparently without promotion.</td></tr>
      <tr><td><span class="badge ver-inconclusive">Inconclusive</span></td><td class="mono"><strong>{{ snap.verification_distribution.get("inconclusive", 0) }}</strong></td><td>Conflicting, partial, or blocked verification checks; documented separately with follow-up review actions.</td></tr>
      <tr><td><span class="badge ver-interrupted_review">Interrupted Review</span></td><td class="mono"><strong>{{ snap.verification_distribution.get("interrupted_review", 0) }}</strong></td><td>Independent review interrupted or errored before verdict; documented separately for re-queued AG-12 review.</td></tr>
      <tr><td><span class="badge ver-false_positive">False Positive (Rejected)</span></td><td class="mono"><strong>{{ snap.verification_distribution.get("false_positive", 0) }}</strong></td><td>Eliminated during independent verification; documented in full below all verified and active findings with rejection rationale.</td></tr>
    </tbody>
  </table>

  <h3 class="sub-h">Complete All-Findings Summary Register ({{ snap.finding_records | length }} Total)</h3>
  <table class="tbl">
    <thead><tr><th style="width:14%">ID</th><th style="width:28%">Title</th><th style="width:11%">Severity</th><th style="width:17%">Disposition</th><th style="width:10%">CWE</th><th style="width:20%">Component</th></tr></thead>
    <tbody>
      {% for f in snap.finding_records %}
      <tr>
        <td class="mono">{{ f.finding_id }}</td>
        <td>{{ f.title }}</td>
        <td><span class="badge sev-{{ f.severity }}">{{ f.severity }}</span></td>
        <td><span class="badge ver-{{ f.verification_bucket }}">{{ bucket_labels.get(f.verification_bucket, f.verification_bucket) }}</span></td>
        <td class="mono">{{ f.cwe or "—" }}</td>
        <td class="mono">{{ f.affected_component or "—" }}</td>
      </tr>
      {% endfor %}
    </tbody>
  </table>

  <div class="{{ 'notice-warn' if detail_capped else 'notice' }}">
    <strong>Report Coverage &amp; Pagination Transparency (Phase 6.7):</strong>
    Total Findings: <strong>{{ pagination_coverage.total_finding_count }}</strong> ·
    Expanded Detailed Sections: <strong>{{ pagination_coverage.expanded_finding_sections }}</strong> ·
    Summarized in Register: <strong>{{ pagination_coverage.summarized_findings }}</strong> ·
    Omitted Detailed Sections: <strong>{{ pagination_coverage.omitted_detailed_sections }}</strong>
    (Configured Cap: <code>{{ pagination_coverage.max_detailed_cards_configured }}</code>{% if pagination_coverage.total_volumes > 1 %}, Volume <strong>{{ pagination_coverage.volume_index }}</strong> of <strong>{{ pagination_coverage.total_volumes }}</strong>{% endif %}).
    Complete canonical dataset preserved with zero silent omission in: <code>{{ pagination_coverage.available_complete_exports | join(", ") }}</code>.
    {{ pagination_coverage.report_size_limitations }}
  </div>

  {% for grp in categorized_detail_groups %}
  <h3 class="sub-h">{{ grp.title }} ({{ grp.total_count }})</h3>
  <div class="{{ 'notice-warn' if grp.bucket in ('unverified', 'inconclusive', 'interrupted_review') else 'notice' }}">{{ grp.description }}</div>
  {% if not grp.records %}
  <div class="empty-box">{{ grp.empty_message }}</div>
  {% else %}
  {% if grp.bucket == "false_positive" %}
  <table class="tbl">
    <thead><tr><th style="width:14%">ID</th><th style="width:12%">Orig. Severity</th><th style="width:24%">Title &amp; Component</th><th style="width:16%">Reviewer</th><th style="width:34%">Rejection Rationale</th></tr></thead>
    <tbody>
      {% for f in grp.all_records %}
      <tr>
        <td class="mono">{{ f.finding_id }}</td>
        <td><span class="badge sev-{{ f.severity }}">{{ f.severity }}</span></td>
        <td><strong>{{ f.title }}</strong><div class="mono">{{ f.affected_component or "—" }}</div></td>
        <td class="mono">{{ f.independent_reviewer_attribution }}</td>
        <td>{{ f.reviewer_conclusion or f.recorded_observations or "Eliminated as false positive during independent verification." }}</td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
  {% endif %}
  {% for f in grp.records %}
  <div class="finding-card" style="{{ 'border-left-color:#64748b;background:#f8fafc;' if grp.bucket == 'false_positive' else ('border-left-color:#047857;' if grp.bucket == 'confirmed' else ('border-left-color:#6d28d9;' if grp.bucket == 'inconclusive' else 'border-left-color:#b45309;')) }}">
    <div class="finding-hdr">
      <div class="finding-title">{{ f.finding_id }} — {{ f.title }}</div>
      <div style="margin-top:3pt;">
        <span class="badge sev-{{ f.severity }}">{{ f.severity }}</span>
        <span class="badge ver-{{ f.verification_bucket }}">{{ bucket_labels.get(f.verification_bucket, f.verification_bucket) }}</span>
        <span class="mono" style="margin-left:6pt;">CWE: {{ f.cwe or "Unmapped" }} · Confidence: {{ f.confidence }} · Reviewer: {{ f.independent_reviewer_attribution }}</span>
      </div>
    </div>
    {% if f.unverified_claim_notice %}<div class="notice-warn">{{ f.unverified_claim_notice }}</div>{% endif %}
    {% if f.missing_evidence_notice %}<div class="notice-warn">{{ f.missing_evidence_notice }}</div>{% endif %}
    <div class="field-lbl">Affected Component:</div><div class="mono">{% if f.http_method %}{{ f.http_method }} {% endif %}{{ f.affected_component or "Not specified in source record" }}{% if f.cvss_score %} · CVSS: {{ f.cvss_score }}{% endif %}</div>
    {% if f.technical_description %}<div class="field-lbl">Description:</div><div>{{ f.technical_description }}</div>{% endif %}
    {% if f.technical_analysis and f.technical_analysis != f.technical_description %}<div class="field-lbl">Technical Analysis:</div><div>{{ f.technical_analysis }}</div>{% endif %}
    {% if f.supported_impact %}<div class="field-lbl">{{ 'Original Claimed Impact (Eliminated)' if grp.bucket == 'false_positive' else 'Supported Impact' }}:</div><div>{{ f.supported_impact }}</div>{% endif %}
    {% if f.recorded_observations %}<div class="field-lbl">Recorded Evidence &amp; Observations:</div><pre class="mono" style="white-space:pre-wrap;background:#f8fafc;border:0.5pt solid #cbd5e1;padding:5pt 7pt;margin:3pt 0;">{{ f.recorded_observations | strip_fences }}</pre>{% endif %}
    {% if f.poc_description or f.poc_script_code %}
    <div class="field-lbl">Proof of Concept (Recorded Reproduction{% if grp.bucket != 'confirmed' %} — {{ bucket_labels.get(grp.bucket, grp.bucket) }}{% endif %}):</div>
    {% if f.poc_description %}<div style="white-space:pre-line;margin:2pt 0 4pt 0;">{{ f.poc_description | strip_fences }}</div>{% endif %}
    {% if f.poc_script_code %}<pre class="mono" style="white-space:pre-wrap;background:#0f172a;color:#e2e8f0;border:0.5pt solid #334155;padding:6pt 8pt;margin:3pt 0;border-radius:3pt;">{{ f.poc_script_code | strip_fences }}</pre>{% endif %}
    {% endif %}
    {% if f.counterevidence %}<div class="field-lbl">Counterevidence &amp; Limitations:</div><div>{{ f.counterevidence }}</div>{% endif %}
    {% if f.reviewer_conclusion %}<div class="field-lbl">{{ 'False Positive Rejection Rationale' if grp.bucket == 'false_positive' else 'Independent Reviewer Conclusion' }}:</div><div>{{ f.reviewer_conclusion }}</div>{% endif %}
    {% if f.recorded_procedure_ref %}<div class="field-lbl">Recorded Procedure Reference:</div><div class="mono">{{ f.recorded_procedure_ref }}</div>{% endif %}
    {% if f.reproducibility_limitations %}<div class="field-lbl">Reproducibility Limitations:</div><div>{{ f.reproducibility_limitations }}</div>{% endif %}
    <div class="field-lbl">Evidence References ({{ f.evidence_integrity_state }}):</div>
    <div class="mono">{% if f.evidence_references %}{{ f.evidence_references | join(", ") }}{% else %}None recorded{% endif %}{% if f.evidence_capture_timestamps %} · Captured: {{ f.evidence_capture_timestamps | join(", ") }}{% endif %}</div>
    {% if grp.bucket != "false_positive" %}
    <div class="field-lbl">Remediation Guidance:</div><div>{{ f.remediation_guidance }}</div>
    {% if f.proposed_future_review %}<div class="field-lbl">Proposed Future Review:</div><div>{{ f.proposed_future_review }}</div>{% endif %}
    {% if f.confirmed_remediation %}<div class="field-lbl">Confirmed Remediation:</div><div>{{ f.confirmed_remediation }}</div>{% endif %}
    {% endif %}
  </div>
  {% endfor %}
  {% endif %}
  {% endfor %}
  {% endif %}
</section>
{% endif %}

{% if "evidence" in profile.sections %}
<section id="sec-evidence">
  <h2 class="sec-h">{{ sec_nums["evidence"] }}. Evidence Inventory &amp; Cryptographic Integrity</h2>
  <div class="notice">{{ snap.evidence_integrity_status.integrity_attestation_note }}</div>
  {% if snap.evidence_assurance_summary %}
  <h3 class="sub-h">Unified Evidence Assurance &amp; Review Integrity Summary (Phase 6.7)</h3>
  <table class="tbl">
    <thead><tr><th style="width:28%">Assurance Dimension</th><th style="width:24%">Recorded Measurement</th><th style="width:48%">Truthful Governance &amp; Limitation Note</th></tr></thead>
    <tbody>
      <tr><td><strong>Evidence Completeness</strong></td><td class="mono">{{ snap.evidence_assurance_summary.evidence_completeness.findings_with_evidence_or_observation }} / {{ snap.evidence_assurance_summary.evidence_completeness.denominator_total_findings }} ({{ (snap.evidence_assurance_summary.evidence_completeness.completeness_ratio * 100) | round(1) }}%)</td><td>Explicit denominator; completeness is NOT vulnerability-detection accuracy.</td></tr>
      <tr><td><strong>Evidence Integrity</strong></td><td class="mono">Intact: {{ snap.evidence_assurance_summary.evidence_integrity.intact_or_recorded }} · Missing: {{ snap.evidence_assurance_summary.evidence_integrity.missing }} · OOS: {{ snap.evidence_assurance_summary.evidence_integrity.rejected_out_of_scope }}</td><td>Valid SHA-256 / Ed25519 proves artifact integrity &amp; signing authenticity only, not vulnerability truth.</td></tr>
      <tr><td><strong>Review Attribution</strong></td><td class="mono">Attributed: {{ snap.evidence_assurance_summary.review_attribution.attributed_findings }} · Missing: {{ snap.evidence_assurance_summary.review_attribution.missing_attribution_findings }}</td><td>Proposer-only records are never promoted to independently verified.</td></tr>
      <tr><td><strong>Independent Review Authority</strong></td><td class="mono">AG-12 Authoritative · Sealed: {{ snap.evidence_assurance_summary.independent_review_status.sealed_confirmed_count }}</td><td>AG-12 remains sole independent verification authority; advisory outputs cannot override verdicts.</td></tr>
      <tr><td><strong>Unsupported Statements</strong></td><td class="mono">{{ snap.evidence_assurance_summary.unsupported_statements.count }} flagged</td><td>{% if snap.evidence_assurance_summary.unsupported_statements['items'] %}{{ snap.evidence_assurance_summary.unsupported_statements['items'][:3] | join("; ") }}{% else %}None detected in canonical snapshot.{% endif %}</td></tr>
      <tr><td><strong>Conflicting Evidence</strong></td><td class="mono">{{ snap.evidence_assurance_summary.conflicting_evidence.count }} surfaced (auto_resolved=False)</td><td>{% if snap.evidence_assurance_summary.conflicting_evidence['items'] %}{{ snap.evidence_assurance_summary.conflicting_evidence['items'][:3] | join("; ") }}{% else %}No conflicting verdicts surfaced.{% endif %}</td></tr>
      <tr><td><strong>Recorded Observation Refs</strong></td><td class="mono">{{ snap.evidence_assurance_summary.recorded_observation_references.count }} traceable records</td><td>Missing historical procedures preserved as missing; zero commands reconstructed or fabricated.</td></tr>
      <tr><td><strong>Advisory AI Review Status</strong></td><td class="mono">ADVISORY ONLY ({{ snap.evidence_assurance_summary.advisory_ai_review_status.status }})</td><td>Strictly read-only, bounded, schema-validated; authoritative_state_mutated=False.</td></tr>
      <tr><td><strong>Review History</strong></td><td class="mono">{{ snap.evidence_assurance_summary.review_history.total_verification_records }} verification records across {{ snap.evidence_assurance_summary.review_history.findings_with_review_history }} findings</td><td>Original historical review records preserved unmodified.</td></tr>
    </tbody>
  </table>
  {% endif %}
  {% if not snap.evidence_references %}
  <div class="empty-box">No external evidence artifact references were attached to this snapshot.</div>
  {% else %}
  <table class="tbl">
    <thead><tr><th style="width:15%">Evidence ID</th><th style="width:13%">Finding</th><th style="width:15%">Source Tool</th><th style="width:27%">Reference / Path</th><th style="width:16%">Integrity State</th><th style="width:14%">SHA-256</th></tr></thead>
    <tbody>
      {% for ev in snap.evidence_references[:120] %}
      <tr>
        <td class="mono">{{ ev.evidence_id }}</td>
        <td class="mono">{{ ev.finding_id or "—" }}</td>
        <td class="mono">{{ ev.source_tool }}</td>
        <td class="mono">{{ ev.original_evidence_ref }}</td>
        <td class="mono">{{ ev.integrity_state }}</td>
        <td class="mono">{{ ev.sha256[:12] if ev.sha256 else "—" }}</td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
  {% if snap.evidence_references|length > 120 %}
  <div class="notice"><strong>Truncation Notice:</strong> Showing first 120 of {{ snap.evidence_references|length }} evidence references in print layout; complete ledger is preserved in exported JSON and Evidence Pack ZIP.</div>
  {% endif %}
  {% endif %}
</section>
{% endif %}

{% if "compliance" in profile.sections %}
<section id="sec-compliance">
  <h2 class="sec-h">{{ sec_nums["compliance"] }}. Advisory Compliance Control Mapping (7 Pinned Frameworks)</h2>
  <div class="notice-warn"><strong>Advisory Only (certification_claimed = False):</strong> {{ snap.applicable_compliance_references.advisory_notice }}</div>
  <table class="tbl">
    <thead><tr><th style="width:26%">Framework</th><th style="width:20%">Pinned Version</th><th>Mapped Technical Controls Observed</th></tr></thead>
    <tbody>
      {% for fw, ver in snap.applicable_compliance_references.framework_versions.items() %}
      <tr>
        <td class="mono">{{ fw }}</td>
        <td>{{ ver.name ~ " (" ~ ver.version ~ ")" if ver is mapping else ver }}</td>
        <td class="mono">
          {% set hits = snap.applicable_compliance_references.control_hit_counts.get(fw, {}) %}
          {% if hits %}{% for ck, cn in hits.items() %}{{ ck }} ({{ cn }}){% if not loop.last %}, {% endif %}{% endfor %}{% else %}No mapped controls in this snapshot{% endif %}
        </td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
</section>
{% endif %}

{% if "business_risk" in profile.sections %}
<section id="sec-business">
  <h2 class="sec-h">{{ sec_nums["business_risk"] }}. Separated Business Risk &amp; Technical Severity</h2>
  <div class="notice">Technical severity remains strictly immutable (<code>technical_severity_immutable=True</code>). Missing business context fields remain explicitly <code>unknown</code> (<code>fabricated_business_impact=False</code>; {{ snap.supported_business_impact.unknown_context_findings }} finding(s) with unprovided business context).</div>
  {% if snap.finding_records %}
  <table class="tbl">
    <thead><tr><th style="width:15%">Finding</th><th style="width:13%">Tech Severity</th><th style="width:15%">AG-12 State</th><th style="width:16%">Business Impact</th><th style="width:15%">Criticality</th><th style="width:26%">Remediation Priority</th></tr></thead>
    <tbody>
      {% for f in snap.finding_records[:100] %}
      <tr>
        <td class="mono">{{ f.finding_id }}</td>
        <td><span class="badge sev-{{ f.severity }}">{{ f.severity }}</span></td>
        <td><span class="badge ver-{{ f.verification_bucket }}">{{ f.verification_bucket }}</span></td>
        <td class="mono">{{ f.business_risk.get("business_impact", "unknown") }}</td>
        <td class="mono">{{ f.business_risk.get("asset_criticality", "unknown") }}</td>
        <td class="mono">{{ f.business_risk.get("remediation_priority", "verify_first_before_sla") }}</td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
  {% if snap.finding_records|length > 100 %}
  <div class="notice"><strong>Truncation Notice:</strong> Showing first 100 of {{ snap.finding_records|length }} business-risk rows; complete dataset is preserved in exported JSON/SARIF artifacts.</div>
  {% endif %}
  {% endif %}
</section>
{% endif %}

{% if "remediation" in profile.sections %}
<section id="sec-remediation">
  <h2 class="sec-h">{{ sec_nums["remediation"] }}. Prioritized Remediation Recommendations</h2>
  {% if not snap.remediation_recommendations %}
  <div class="empty-box">No open non-false-positive remediation actions in this snapshot.</div>
  {% else %}
  <table class="tbl">
    <thead><tr><th style="width:13%">Finding</th><th style="width:11%">Severity</th><th style="width:14%">AG-12 State</th><th style="width:18%">Priority</th><th style="width:44%">Recommended Corrective Action</th></tr></thead>
    <tbody>
      {% for r in snap.remediation_recommendations[:120] %}
      <tr>
        <td class="mono">{{ r.finding_id }}</td>
        <td><span class="badge sev-{{ r.severity }}">{{ r.severity }}</span></td>
        <td><span class="badge ver-{{ r.verification_bucket }}">{{ r.verification_bucket }}</span></td>
        <td class="mono">{{ r.remediation_priority }}</td>
        <td>{{ r.guidance }}</td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
  {% if snap.remediation_recommendations|length > 120 %}
  <div class="notice"><strong>Truncation Notice:</strong> Showing first 120 of {{ snap.remediation_recommendations|length }} remediation actions; complete list is preserved in exported JSON/Markdown artifacts.</div>
  {% endif %}
  {% endif %}
</section>
{% endif %}

{% if "integrity" in profile.sections %}
<section id="sec-integrity">
  <h2 class="sec-h">{{ sec_nums["integrity"] }}. Document Integrity, Provenance &amp; Governance Attestation</h2>
  <table class="tbl">
    <thead><tr><th style="width:32%">Control / Property</th><th>Verified Value</th></tr></thead>
    <tbody>
      <tr><td class="mono">report_id</td><td class="mono">{{ snap.report_id }}</td></tr>
      <tr><td class="mono">snapshot_sha256</td><td class="mono">{{ snap.snapshot_sha256 }}</td></tr>
      <tr><td class="mono">report_schema_version / template_version</td><td class="mono">{{ snap.report_schema_version }} / {{ snap.template_version }}</td></tr>
      <tr><td class="mono">document_version</td><td class="mono">v{{ snap.document_version }}</td></tr>
      <tr><td class="mono">ag12_authority_preserved</td><td class="mono">{{ snap.ag12_authority_preserved }}</td></tr>
      <tr><td class="mono">unobserved_procedures_fabricated</td><td class="mono">{{ snap.unobserved_procedures_fabricated }}</td></tr>
      <tr><td class="mono">certification_claimed</td><td class="mono">{{ snap.certification_claimed }}</td></tr>
      <tr><td class="mono">offline_rendering_enforcement</td><td class="mono">True (zero external CDN or remote URL fetching)</td></tr>
    </tbody>
  </table>
</section>
{% endif %}

</div>
</body>
</html>
"""


def render_html_from_snapshot(
    snapshot: CanonicalReportSnapshot,
    *,
    profile_id: str = "complete_technical",
    appearance_id: str = "enterprise_navy",
    max_detailed_cards: int = 250,
    volume_index: int = 1,
    volume_size: int | None = None,
) -> dict[str, Any]:
    """Render sanitized, self-contained HTML from CanonicalReportSnapshot via sandboxed Jinja2."""
    profile = DOCUMENT_PROFILES.get(profile_id, DOCUMENT_PROFILES["complete_technical"])
    app = DOCUMENT_APPEARANCES.get(appearance_id, DOCUMENT_APPEARANCES["enterprise_navy"])
    bounded_cap = max(1, min(250, int(max_detailed_cards)))

    sev_items = [
        ("Critical", int(snapshot.severity_distribution.get("critical", 0)), _SEV_COLORS["critical"]),
        ("High", int(snapshot.severity_distribution.get("high", 0)), _SEV_COLORS["high"]),
        ("Medium", int(snapshot.severity_distribution.get("medium", 0)), _SEV_COLORS["medium"]),
        ("Low", int(snapshot.severity_distribution.get("low", 0)), _SEV_COLORS["low"]),
        ("Info", int(snapshot.severity_distribution.get("info", 0)), _SEV_COLORS["info"]),
    ]
    ver_items = [
        ("Confirmed (AG-12)", int(snapshot.verification_distribution.get("confirmed", 0)), _VER_COLORS["confirmed"]),
        ("Unverified", int(snapshot.verification_distribution.get("unverified", 0)), _VER_COLORS["unverified"]),
        ("Inconclusive", int(snapshot.verification_distribution.get("inconclusive", 0)), _VER_COLORS["inconclusive"]),
        ("False Positive", int(snapshot.verification_distribution.get("false_positive", 0)), _VER_COLORS["false_positive"]),
        ("Interrupted Review", int(snapshot.verification_distribution.get("interrupted_review", 0)), _VER_COLORS["interrupted_review"]),
    ]
    sev_svg = build_horizontal_bar_svg(sev_items, "Finding Severity Distribution")
    ver_svg = build_horizontal_bar_svg(ver_items, "AG-12 Independent Verification Distribution")

    graphviz_svg, used_dot = ("", False)
    if "diagram" in profile["sections"]:
        graphviz_svg, used_dot = build_graphviz_relationship_svg(snapshot)

    sec_meta = [
        ("exec", "sec-exec", "Executive Summary"),
        ("scope", "sec-scope", "Assessment Scope & Recorded Runtime Metadata"),
        ("analytics", "sec-analytics", "Visual Analytics & Posture Distributions"),
        ("diagram", "sec-diagram", "Recorded Asset-to-Finding Relationship Diagram"),
        ("findings", "sec-findings", "Structured Finding Documentation"),
        ("evidence", "sec-evidence", "Evidence Inventory & Cryptographic Integrity"),
        ("compliance", "sec-compliance", "Advisory Compliance Control Mapping"),
        ("business_risk", "sec-business", "Separated Business Risk & Technical Severity"),
        ("remediation", "sec-remediation", "Prioritized Remediation Recommendations"),
        ("integrity", "sec-integrity", "Document Integrity & Governance Attestation"),
    ]
    toc_entries = []
    sec_nums: dict[str, int] = {}
    n = 0
    for key, dom_id, title in sec_meta:
        if key not in profile["sections"]:
            continue
        if key == "diagram" and not graphviz_svg:
            continue
        n += 1
        sec_nums[key] = n
        toc_entries.append({"num": n, "id": dom_id, "title": title})

    bucket_labels = {
        "confirmed": "Verified (AG-12)",
        "unverified": "Not Verified",
        "inconclusive": "Inconclusive",
        "interrupted_review": "Interrupted Review",
        "false_positive": "False Positive",
    }
    bucket_specs = [
        (
            "confirmed",
            "Verified / Independently Confirmed Findings (AG-12 Confirmed)",
            "Findings independently reproduced and verified by AG-12 with supporting recorded evidence.",
            "No findings were independently confirmed by AG-12 in this snapshot.",
            True,
        ),
        (
            "unverified",
            "Not Verified / Unverified Findings (Pending Independent Review)",
            "Candidate findings recorded during discovery that have NOT been promoted to independently verified.",
            "No unverified findings remain in this snapshot.",
            True,
        ),
        (
            "inconclusive",
            "Inconclusive Findings (Conflicting or Insufficient Proof)",
            "Findings whose verification produced conflicting, blocked, or insufficient evidence and require targeted follow-up.",
            "No inconclusive findings were recorded in this snapshot.",
            True,
        ),
        (
            "interrupted_review",
            "Interrupted / Error Review Findings",
            "Findings whose independent AG-12 review was interrupted or errored prior to a final verdict.",
            "No interrupted review findings were recorded in this snapshot.",
            False,
        ),
        (
            "false_positive",
            "False Positives / Rejected Findings (Documented Below Verified & Active Findings)",
            "Candidate observations eliminated as false positives during independent verification. Documented in full below all verified, not verified, and inconclusive findings for audit transparency.",
            "No false positives were recorded in this snapshot.",
            True,
        ),
    ]

    by_bucket: dict[str, list[Any]] = {b: [] for b, *_ in bucket_specs}
    for rec in snapshot.finding_records:
        bk = rec.verification_bucket if rec.verification_bucket in by_bucket else "unverified"
        by_bucket[bk].append(rec)

    # Section 22: Configurable bounded pagination & optional multi-volume slicing with 100% transparency
    total_findings_count = len(snapshot.finding_records)
    if volume_size is not None and volume_size > 0:
        eff_vol_size = max(1, min(250, int(volume_size)))
        total_volumes = max(1, (total_findings_count + eff_vol_size - 1) // eff_vol_size)
        eff_vol_index = max(1, min(total_volumes, int(volume_index)))
        start_i = (eff_vol_index - 1) * eff_vol_size
        vol_slice = list(snapshot.finding_records[start_i : start_i + eff_vol_size])
        vol_ids = {r.finding_id for r in vol_slice}
        detail_capped = total_volumes > 1
        categorized_detail_groups = []
        detail_findings = []
        for bk, title, desc, empty_msg, always_show in bucket_specs:
            all_recs = by_bucket[bk]
            if not all_recs and not always_show:
                continue
            chosen = [r for r in all_recs if r.finding_id in vol_ids]
            detail_findings.extend(chosen)
            categorized_detail_groups.append({
                "bucket": bk,
                "title": title,
                "description": desc,
                "empty_message": empty_msg,
                "total_count": len(all_recs),
                "records": chosen,
                "all_records": all_recs,
            })
        eff_cap_used = eff_vol_size
    else:
        total_volumes = 1
        eff_vol_index = 1
        eff_cap_used = bounded_cap
        detail_capped = total_findings_count > bounded_cap
        rem_budget = bounded_cap
        categorized_detail_groups = []
        detail_findings = []
        for idx_b, (bk, title, desc, empty_msg, always_show) in enumerate(bucket_specs):
            all_recs = by_bucket[bk]
            if not all_recs and not always_show:
                continue
            if not detail_capped:
                chosen = list(all_recs)
            else:
                rem_non_empty = sum(1 for ob, *_ in bucket_specs[idx_b + 1:] if by_bucket[ob])
                min_reserve_others = rem_non_empty * 6
                alloc = min(len(all_recs), max(6 if all_recs else 0, rem_budget - min_reserve_others))
                chosen = list(all_recs[:alloc])
                rem_budget = max(0, rem_budget - len(chosen))
            detail_findings.extend(chosen)
            categorized_detail_groups.append({
                "bucket": bk,
                "title": title,
                "description": desc,
                "empty_message": empty_msg,
                "total_count": len(all_recs),
                "records": chosen,
                "all_records": all_recs,
            })

    pagination_coverage = {
        "total_finding_count": total_findings_count,
        "expanded_finding_sections": len(detail_findings),
        "summarized_findings": total_findings_count,
        "omitted_detailed_sections": max(0, total_findings_count - len(detail_findings)),
        "max_detailed_cards_configured": eff_cap_used,
        "volume_index": eff_vol_index,
        "total_volumes": total_volumes,
        "detail_capped": detail_capped,
        "silent_omission": False,
        "available_complete_exports": [
            "report_data.json",
            "complete_technical.html",
            "sarif_2.1.0.json",
            "excel_35_sheet_workbook.xlsx",
            "multi_volume_pdf",
        ],
        "report_size_limitations": (
            f"Detailed narrative cards bounded to {eff_cap_used} per PDF volume (hard ceiling 250) to keep memory/rendering predictable."
            if detail_capped
            else "All findings expanded in full; no detailed narrative sections omitted."
        ),
    }

    env = _make_jinja_env()
    tmpl = env.from_string(_MASTER_REPORT_TEMPLATE)
    html_out = tmpl.render(
        snap=snapshot,
        profile=profile,
        app=app,
        platform_version=DOC_PLATFORM_VERSION,
        sev_svg=sev_svg,
        ver_svg=ver_svg,
        graphviz_svg=graphviz_svg,
        toc_entries=toc_entries,
        sec_nums=sec_nums,
        detail_findings=detail_findings,
        detail_capped=detail_capped,
        detail_total_rendered=len(detail_findings),
        pagination_coverage=pagination_coverage,
        bucket_labels=bucket_labels,
        categorized_detail_groups=categorized_detail_groups,
    )

    # Secrets hygiene check before any write or PDF render
    hyg = audit_secrets_hygiene({"rendered_html": html_out})
    if not hyg.get("all_clean", True):
        html_out, _ = redact_text_with_hash_tag(html_out)
        hyg = audit_secrets_hygiene({"rendered_html": html_out})

    return {
        "html": html_out,
        "profile_id": profile["id"],
        "appearance_id": app["id"],
        "used_graphviz": used_dot,
        "charts": {"severity_svg": sev_svg, "verification_svg": ver_svg, "relationship_svg": graphviz_svg},
        "secrets_hygiene": hyg,
        "pagination_coverage": pagination_coverage,
    }


def _offline_url_fetcher(url: str, timeout: int = 10, ssl_context: Any = None) -> dict[str, Any]:
    """Strict allowlist offline url_fetcher for WeasyPrint 70+: only inline data: URIs permitted."""
    low = (url or "").strip().lower()
    if not low.startswith("data:"):
        raise ValueError(f"Non-data URI fetching is disabled in offline STRIX PDF renderer: {url[:80]}")
    import weasyprint
    urls_mod = getattr(weasyprint, "urls", None)
    if urls_mod is not None and hasattr(urls_mod, "URLFetcher"):
        return urls_mod.URLFetcher(allowed_protocols=("data",))(url)
    return weasyprint.default_url_fetcher(url, timeout=timeout, ssl_context=ssl_context)


def _render_reportlab_fallback_pdf(
    snapshot: CanonicalReportSnapshot,
    pdf_path: Path,
    *,
    profile_id: str,
    appearance_id: str,
    fallback_reason: str,
    pagination_coverage: dict[str, Any] | None = None,
    design_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Tested ReportLab fallback PDF renderer honoring optional ReportDesigner colors/geometry/toggles."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A3, A4, LETTER, landscape
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    profile = DOCUMENT_PROFILES.get(profile_id, DOCUMENT_PROFILES["complete_technical"])
    app = DOCUMENT_APPEARANCES.get(appearance_id, DOCUMENT_APPEARANCES["enterprise_navy"])
    dc = design_config or {}
    pri_hex = str(dc.get("primary") or app["primary"])
    acc_hex = str(dc.get("accent") or app["accent"])
    doc_title = str(dc.get("title") or profile["title"])
    doc_sub = str(dc.get("subtitle") or "")
    doc_org = str(dc.get("org") or "Hybrid STRIX Automatic Documentation Platform")
    m_mm = max(8.0, min(32.0, float(dc.get("margin_mm") or 16.0)))
    f_pt = max(7.5, min(13.0, float(dc.get("font_size_pt") or 9.0)))
    p_map = {"A3": A3, "A4": A4, "LETTER": LETTER, "Letter": LETTER}
    psize = p_map.get(str(dc.get("paper_size") or "A4"), A4)
    if str(dc.get("orientation") or "portrait").lower() == "landscape":
        psize = landscape(psize)

    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("StrixH1", parent=styles["Heading1"], textColor=colors.HexColor(pri_hex))
    h2 = ParagraphStyle("StrixH2", parent=styles["Heading2"], textColor=colors.HexColor(acc_hex if dc.get("accent") else pri_hex))
    body = ParagraphStyle("StrixBody", parent=styles["Normal"], fontSize=f_pt, leading=f_pt + 4.0)

    def _draw_chrome(canvas_obj: Any, doc_obj: Any) -> None:
        canvas_obj.saveState()
        pw, ph = psize
        canvas_obj.setFont("Helvetica", 7.5)
        canvas_obj.setFillColor(colors.HexColor("#475569"))
        if dc.get("show_header", True):
            hdr_t = str(dc.get("header_text") or f"{doc_org} · {snapshot.project_id}")[:100]
            canvas_obj.drawString(m_mm * mm, ph - (max(6.0, m_mm * 0.55) * mm), hdr_t)
        if dc.get("show_footer", True):
            ftr_t = str(dc.get("footer_text") or f"{snapshot.project_id} · {snapshot.snapshot_sha256[:12]}")[:100]
            canvas_obj.drawString(m_mm * mm, max(5.0, m_mm * 0.45) * mm, ftr_t)
        if dc.get("show_page_numbers", True):
            canvas_obj.drawRightString(pw - (m_mm * mm), max(5.0, m_mm * 0.45) * mm, f"Page {doc_obj.page}")
        canvas_obj.restoreState()

    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=psize,
        leftMargin=m_mm * mm, rightMargin=m_mm * mm,
        topMargin=max(m_mm, 14.0) * mm, bottomMargin=max(m_mm, 14.0) * mm,
    )
    usable_w = psize[0] - (2.0 * m_mm * mm)
    story = [
        Paragraph(_html.escape(doc_title), h1),
    ]
    if doc_sub:
        story.append(Paragraph(_html.escape(doc_sub), body))
    story.extend([
        Paragraph(_html.escape(f"Organization: {doc_org} | Project: {snapshot.project_id} | Run: {snapshot.assessment_run_id} | Report: {snapshot.report_id} | v{snapshot.document_version}"), body),
        Paragraph(_html.escape(f"Snapshot SHA-256: {snapshot.snapshot_sha256}"), body),
        Paragraph(_html.escape(f"Renderer Note: Fallback ReportLab renderer invoked ({fallback_reason[:160]})."), body),
        Spacer(1, 8),
        Paragraph("Executive Summary & Canonical Counts", h2),
    ])
    rows = [
        ["Metric", "Value"],
        ["Unique Findings (All States)", str(len(snapshot.finding_records))],
        ["Verified (AG-12 Confirmed)", str(snapshot.verification_distribution.get("confirmed", 0))],
        ["Not Verified (Unverified)", str(snapshot.verification_distribution.get("unverified", 0))],
        ["Inconclusive", str(snapshot.verification_distribution.get("inconclusive", 0))],
        ["Interrupted Review", str(snapshot.verification_distribution.get("interrupted_review", 0))],
        ["False Positives (Documented Below)", str(snapshot.verification_distribution.get("false_positive", 0))],
        ["Evidence References", str(snapshot.evidence_integrity_status.get("total_evidence_references", 0))],
    ]
    t = Table(rows, colWidths=[usable_w * 0.42, usable_w * 0.58])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(pri_hex)),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("FONTSIZE", (0, 0), (-1, -1), max(7.5, f_pt - 0.5)),
    ]))
    story.append(t)
    story.append(Spacer(1, 8))

    # Phase 6.7 Section 21 parity: render Unified Evidence Assurance Summary in ReportLab fallback PDF too
    ea = snapshot.evidence_assurance_summary or {}
    if ea:
        story.append(Paragraph("Unified Evidence Assurance & Review Integrity Summary (Phase 6.7)", h2))
        ec = ea.get("evidence_completeness") or {}
        ei = ea.get("evidence_integrity") or {}
        ra = ea.get("review_attribution") or {}
        ir = ea.get("independent_review_status") or {}
        us = ea.get("unsupported_statements") or {}
        ce = ea.get("conflicting_evidence") or {}
        adv = ea.get("advisory_ai_review_status") or {}
        ea_rows = [
            ["Assurance Dimension", "Recorded Value"],
            ["Evidence Completeness (Not Detection Acc)", f"{ec.get('findings_with_evidence_or_observation', 0)}/{ec.get('denominator_total_findings', 0)} ({round(float(ec.get('completeness_ratio', 0))*100, 1)}%)"],
            ["Evidence Integrity (Hash Proves Integrity Only)", f"Intact: {ei.get('intact_or_recorded', 0)} | Missing: {ei.get('missing', 0)} | OOS: {ei.get('rejected_out_of_scope', 0)}"],
            ["Review Attribution", f"Attributed: {ra.get('attributed_findings', 0)} | Missing: {ra.get('missing_attribution_findings', 0)}"],
            ["AG-12 Independent Authority", f"Authoritative: {ir.get('ag12_authoritative', True)} | Sealed Confirmed: {ir.get('sealed_confirmed_count', 0)}"],
            ["Unsupported Statements / Conflicts", f"Unsupported: {us.get('count', 0)} | Conflicts: {ce.get('count', 0)} (auto_resolved=False)"],
            ["Advisory AI Status", f"ADVISORY ONLY ({adv.get('status', 'readonly')}) | ag12_overridden=False"],
        ]
        t_ea = Table(ea_rows, colWidths=[usable_w * 0.44, usable_w * 0.56])
        t_ea.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(pri_hex)),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("FONTSIZE", (0, 0), (-1, -1), max(7.0, f_pt - 1.0)),
        ]))
        story.append(t_ea)
        story.append(Spacer(1, 8))

    # Phase 6.7 Section 22 parity: explicit pagination & export coverage transparency notice
    pc = pagination_coverage or {}
    tot_f = int(pc.get("total_finding_count", len(snapshot.finding_records)))
    cap_f = int(dc.get("max_detailed_findings") or pc.get("max_detailed_cards_configured", 80))
    exp_f = min(tot_f, cap_f)
    omit_f = max(0, tot_f - exp_f)
    show_rem = bool(dc.get("show_remediation_section", True))
    story.append(
        Paragraph(
            _html.escape(
                f"Report Coverage & Pagination Transparency: Total Findings={tot_f}, "
                f"Fallback Cap Per Category={cap_f}, Expanded={exp_f}, Omitted Detailed={omit_f} (zero silent omission — "
                f"complete dataset preserved in canonical JSON, HTML, Markdown, SARIF 2.1.0, and multi-volume exports)."
            ),
            body,
        )
    )
    story.append(Spacer(1, 8))

    story.append(Paragraph("Recorded Findings by Verification Disposition", h2))
    if not snapshot.finding_records:
        story.append(Paragraph("No findings recorded in this snapshot.", body))
    else:
        for bk, label in (
            ("confirmed", "1. Verified / Independently Confirmed Findings"),
            ("unverified", "2. Not Verified / Unverified Findings"),
            ("inconclusive", "3. Inconclusive Findings"),
            ("interrupted_review", "4. Interrupted / Error Review Findings"),
            ("false_positive", "5. False Positives / Rejected Findings (Documented Below)"),
        ):
            grp_recs = [f for f in snapshot.finding_records if f.verification_bucket == bk]
            if not grp_recs and bk == "interrupted_review":
                continue
            story.append(Paragraph(_html.escape(f"{label} ({len(grp_recs)})"), h2))
            if not grp_recs:
                story.append(Paragraph("None recorded in this category.", body))
            for f in grp_recs[:cap_f]:
                note = f.reviewer_conclusion or f.recorded_observations or ""
                line = f"{f.finding_id} [{f.severity.upper()} | {bk}] — {f.title}"
                if note:
                    line += f" | Rationale: {note[:220]}"
                story.append(Paragraph(_html.escape(line), body))
                if show_rem and f.remediation_guidance and bk != "false_positive":
                    story.append(Paragraph(_html.escape(f"Remediation: {f.remediation_guidance[:400]}"), body))
            story.append(Spacer(1, 4))
    doc.build(story, onFirstPage=_draw_chrome, onLaterPages=_draw_chrome)
    _atomic_write_bytes(pdf_path, buf.getvalue())
    return {"renderer_used": "reportlab_fallback", "fallback_reason": fallback_reason}


def _atomic_write_bytes(path: Path, data: bytes, mode: int = 0o640) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.tmp.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def stamp_and_verify_pdf(
    pdf_path: Path,
    snapshot: CanonicalReportSnapshot,
    *,
    profile_id: str,
    renderer_used: str,
    title_override: str = "",
    author_override: str = "",
    document_version_override: str = "",
) -> dict[str, Any]:
    """Use pypdf 7.2.0 to stamp clean metadata and verify page count & extractable searchable text."""
    import pypdf

    profile = DOCUMENT_PROFILES.get(profile_id, DOCUMENT_PROFILES["complete_technical"])
    reader = pypdf.PdfReader(str(pdf_path))
    page_count = len(reader.pages)
    if page_count < 1:
        raise ValueError("Generated PDF has 0 pages")
    first_txt = (reader.pages[0].extract_text() or "").strip()
    writer = pypdf.PdfWriter()
    writer.append(reader)
    writer.add_metadata({
        "/Title": f"{title_override or profile['title']} — {snapshot.project_id}",
        "/Author": author_override or "Hybrid STRIX Automatic Documentation Platform",
        "/Subject": f"Security Assessment Documentation ({snapshot.assessment_run_id})",
        "/Creator": f"Hybrid STRIX doc_platform v{DOC_PLATFORM_VERSION} ({renderer_used})",
        "/Producer": f"Hybrid STRIX / {renderer_used}",
        "/STRIXReportID": snapshot.report_id,
        "/STRIXProjectID": snapshot.project_id,
        "/STRIXSnapshotSHA256": snapshot.snapshot_sha256,
        "/STRIXDocumentVersion": str(document_version_override or snapshot.document_version),
    })
    buf = io.BytesIO()
    writer.write(buf)
    _atomic_write_bytes(pdf_path, buf.getvalue())

    # Re-read final bytes to confirm zero corruption
    v_reader = pypdf.PdfReader(str(pdf_path))
    outlines_n = len(v_reader.outline) if getattr(v_reader, "outline", None) else 0
    return {
        "valid_pdf": True,
        "page_count": len(v_reader.pages),
        "searchable_text_verified": len(first_txt) > 10,
        "bookmarks_count": outlines_n,
        "size_bytes": pdf_path.stat().st_size,
        "renderer_used": renderer_used,
    }


def render_pdf_from_snapshot(
    snapshot: CanonicalReportSnapshot,
    pdf_path: Path,
    *,
    profile_id: str = "complete_technical",
    appearance_id: str = "enterprise_navy",
    force_fallback: bool = False,
    max_detailed_cards: int = 250,
    volume_index: int = 1,
    volume_size: int | None = None,
) -> dict[str, Any]:
    """
    Render a print-grade PDF atomically with WeasyPrint 70.0 (primary) and automatic
    ReportLab 5.1.0 fallback, followed by pypdf metadata stamping & structural validation.
    """
    html_bundle = render_html_from_snapshot(
        snapshot,
        profile_id=profile_id,
        appearance_id=appearance_id,
        max_detailed_cards=max_detailed_cards,
        volume_index=volume_index,
        volume_size=volume_size,
    )
    renderer_used = "weasyprint"
    fallback_reason = ""
    if force_fallback:
        fb = _render_reportlab_fallback_pdf(
            snapshot,
            pdf_path,
            profile_id=profile_id,
            appearance_id=appearance_id,
            fallback_reason="forced_fallback_test",
            pagination_coverage=html_bundle["pagination_coverage"],
        )
        renderer_used = fb["renderer_used"]
        fallback_reason = fb["fallback_reason"]
    else:
        try:
            from enterprise.pdf_worker import render_pdf_isolated

            ok_pdf = render_pdf_isolated(html_bundle["html"], pdf_path, timeout_sec=90)
            if not ok_pdf or not pdf_path.is_file() or not pdf_path.read_bytes()[:5] == b"%PDF-":
                raise RuntimeError("Isolated WeasyPrint worker failed or produced non-PDF output")
        except Exception as exc:
            fb = _render_reportlab_fallback_pdf(
                snapshot,
                pdf_path,
                profile_id=profile_id,
                appearance_id=appearance_id,
                fallback_reason=f"weasyprint_error: {exc}",
                pagination_coverage=html_bundle["pagination_coverage"],
            )
            renderer_used = fb["renderer_used"]
            fallback_reason = fb["fallback_reason"]

    verify = stamp_and_verify_pdf(pdf_path, snapshot, profile_id=profile_id, renderer_used=renderer_used)
    return {
        **verify,
        "fallback_used": renderer_used != "weasyprint",
        "fallback_reason": fallback_reason,
        "profile_id": html_bundle["profile_id"],
        "appearance_id": html_bundle["appearance_id"],
        "used_graphviz": html_bundle["used_graphviz"],
        "html": html_bundle["html"],
        "charts": html_bundle["charts"],
        "secrets_hygiene": html_bundle["secrets_hygiene"],
        "pagination_coverage": html_bundle["pagination_coverage"],
    }


def render_multivolume_pdf_from_snapshot(
    snapshot: CanonicalReportSnapshot,
    out_dir: Path,
    *,
    profile_id: str = "complete_technical",
    appearance_id: str = "enterprise_navy",
    volume_size: int = 80,
    force_fallback: bool = False,
) -> dict[str, Any]:
    """
    Section 22 — Bounded multi-volume PDF export so large finding sets have 100% of
    detailed finding cards rendered across numbered volumes with zero silent omission.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    eff_size = max(1, min(250, int(volume_size)))
    total_f = len(snapshot.finding_records)
    total_vols = max(1, (total_f + eff_size - 1) // eff_size)
    volumes: list[dict[str, Any]] = []
    expanded_sum = 0
    for vol_idx in range(1, total_vols + 1):
        v_path = out_dir / f"{snapshot.project_id}_{profile_id}_vol{vol_idx}_of_{total_vols}.pdf"
        res = render_pdf_from_snapshot(
            snapshot,
            v_path,
            profile_id=profile_id,
            appearance_id=appearance_id,
            force_fallback=force_fallback,
            volume_index=vol_idx,
            volume_size=eff_size,
        )
        cov = res["pagination_coverage"]
        expanded_sum += int(cov["expanded_finding_sections"])
        volumes.append({
            "volume_index": vol_idx,
            "total_volumes": total_vols,
            "path": str(v_path),
            "page_count": res["page_count"],
            "size_bytes": res["size_bytes"],
            "expanded_finding_sections": cov["expanded_finding_sections"],
            "valid_pdf": res["valid_pdf"],
        })
    return {
        "project_id": snapshot.project_id,
        "total_finding_count": total_f,
        "total_expanded_across_volumes": expanded_sum,
        "omitted_across_all_volumes": max(0, total_f - expanded_sum),
        "volume_size": eff_size,
        "total_volumes": total_vols,
        "volumes": volumes,
    }


def render_pdf_thumbnails(
    pdf_path: Path,
    out_dir: Path,
    *,
    max_pages: int = 4,
    dpi: int = 120,
    prefix: str = "page",
) -> list[str]:
    """Generate on-demand PNG thumbnails of rendered PDF pages via poppler-utils `pdftoppm`."""
    pdftoppm = shutil.which("pdftoppm")
    if not pdftoppm or not pdf_path.is_file():
        return []
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = out_dir / prefix
    try:
        subprocess.run(
            [pdftoppm, "-png", "-r", str(dpi), "-f", "1", "-l", str(max(1, int(max_pages))), str(pdf_path), str(stem)],
            capture_output=True,
            timeout=25,
            check=True,
        )
        return sorted(str(p) for p in out_dir.glob(f"{prefix}-*.png"))
    except Exception:
        return []


def render_docx_from_snapshot(
    snapshot: CanonicalReportSnapshot,
    docx_path: Path,
    *,
    profile_id: str = "complete_technical",
) -> dict[str, Any]:
    """Optional editable OOXML (.docx, macro-free) export using pre-installed python-docx 1.2.0."""
    import docx

    profile = DOCUMENT_PROFILES.get(profile_id, DOCUMENT_PROFILES["complete_technical"])
    d = docx.Document()
    d.core_properties.title = f"{profile['title']} — {snapshot.project_id}"
    d.core_properties.author = "Hybrid STRIX Automatic Documentation Platform"
    d.core_properties.comments = f"ReportID={snapshot.report_id}; SnapshotSHA256={snapshot.snapshot_sha256}"

    d.add_heading(profile["title"], level=0)
    if snapshot.synthetic_demonstration:
        d.add_paragraph("SYNTHETIC DEMONSTRATION DATA — NOT A LIVE ASSESSMENT")
    d.add_paragraph(
        f"Project: {snapshot.project_id} | Run: {snapshot.assessment_run_id} | "
        f"Report ID: {snapshot.report_id} | Document v{snapshot.document_version} | "
        f"Snapshot SHA-256: {snapshot.snapshot_sha256}"
    )

    d.add_heading("1. Executive Summary", level=1)
    t = d.add_table(rows=1, cols=2)
    t.rows[0].cells[0].text = "Metric"
    t.rows[0].cells[1].text = "Recorded Value"
    for k, v in (
        ("Unique Findings", len(snapshot.finding_records)),
        ("AG-12 Confirmed", snapshot.verification_distribution.get("confirmed", 0)),
        ("Unverified", snapshot.verification_distribution.get("unverified", 0)),
        ("Inconclusive", snapshot.verification_distribution.get("inconclusive", 0)),
        ("False Positives", snapshot.verification_distribution.get("false_positive", 0)),
        ("Evidence References", snapshot.evidence_integrity_status.get("total_evidence_references", 0)),
        ("Certification Claimed", False),
    ):
        row = t.add_row().cells
        row[0].text = str(k)
        row[1].text = str(v)

    d.add_heading(f"2. Master Findings Register ({len(snapshot.finding_records)})", level=1)
    if not snapshot.finding_records:
        d.add_paragraph("No findings recorded in this snapshot.")
    else:
        rt = d.add_table(rows=1, cols=5)
        for ci, lbl in enumerate(("Finding ID", "Title", "Severity", "AG-12 State", "CWE")):
            rt.rows[0].cells[ci].text = lbl
        for f in snapshot.finding_records:
            row_c = rt.add_row().cells
            row_c[0].text = f.finding_id
            row_c[1].text = f.title[:140]
            row_c[2].text = f.severity.upper()
            row_c[3].text = f.verification_bucket
            row_c[4].text = f.cwe or "—"

    d.add_heading("3. Detailed Finding Documentation", level=1)
    if not snapshot.finding_records:
        d.add_paragraph("No findings recorded in this snapshot.")
    else:
        for f in snapshot.finding_records[:120]:
            d.add_heading(f"{f.finding_id} — {f.title}", level=2)
            d.add_paragraph(
                f"Severity: {f.severity.upper()} | AG-12 State: {f.verification_bucket} | "
                f"CWE: {f.cwe or 'Unmapped'} | Component: {f.affected_component or '—'} | "
                f"Reviewer: {f.independent_reviewer_attribution}"
            )
            if f.technical_description:
                d.add_paragraph(f"Description: {f.technical_description[:2000]}")
            if f.technical_analysis and f.technical_analysis != f.technical_description:
                d.add_paragraph(f"Technical Analysis: {f.technical_analysis[:2000]}")
            if f.supported_impact:
                d.add_paragraph(f"Security Impact: {f.supported_impact[:1500]}")
            if f.recorded_observations:
                d.add_paragraph(f"Recorded Evidence & Observations: {_strip_md_fences(f.recorded_observations[:2000])}")
            if f.poc_description:
                d.add_paragraph(f"Proof of Concept (Reproduction Steps): {_strip_md_fences(f.poc_description[:2500])}")
            if f.poc_script_code:
                d.add_paragraph(f"Recorded PoC Code / Verification Command:\n{_strip_md_fences(f.poc_script_code[:3000])}")
            if f.counterevidence:
                d.add_paragraph(f"Counterevidence: {f.counterevidence[:1200]}")
            d.add_paragraph(f"Remediation Guidance: {f.remediation_guidance[:1500]}")
        if len(snapshot.finding_records) > 120:
            d.add_paragraph(
                f"Truncation Notice: Detailed cards rendered for first 120 of {len(snapshot.finding_records)} findings; "
                f"all {len(snapshot.finding_records)} findings are enumerated in Section 2 Master Findings Register above."
            )

    buf = io.BytesIO()
    d.save(buf)
    _atomic_write_bytes(docx_path, buf.getvalue())
    return {"valid_docx": True, "size_bytes": docx_path.stat().st_size, "path": str(docx_path)}
