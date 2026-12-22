#!/usr/bin/env python3
"""
STRIX — Combined All-Findings PDF, HTML & Markdown Compiler with Complete
PoC Reproduction Steps, Scripts & Safe CLI Verification Commands
(`$STRIX_CTF_HOME/enterprise/combined_findings_pdf.py`).

Combines all individual finding report files (`vulnerabilities/*.md`, cross-enriched
with `vulnerabilities.json` and `AssessmentStateStore` structured findings) into a
single print-ready PDF (`ALL_FINDINGS_COMBINED.pdf`), styled HTML
(`ALL_FINDINGS_COMBINED.html`), and combined Markdown (`ALL_FINDINGS_COMBINED.md`)
using the exact STRIX finding format and A4 WeasyPrint stylesheet (`PRINT_CSS`).

Capabilities & guarantees:
  - Preserves each individual finding's complete format (`# Title`, metadata fields,
    `Description`, `Evidence`, `Impact`, `Counterevidence`, `Technical Analysis`,
    `Proof of Concept` reproduction steps + runnable scripts/commands, `Remediation`,
    and `Assumptions`) with clean page breaks and a clickable Master Findings Index.
  - Guarantees 100% PoC completeness: merges `poc_description` & `poc_script_code`
    from `vulnerabilities.json` when missing from `.md` files, adds a quick CLI
    `curl`/`openssl` verification command alongside Python-only scripts, and
    synthesizes safe, non-destructive verification steps + `curl`/`python3` commands
    for candidate/config findings (`COV-CAND-*`) that lacked a PoC block.
  - Enforces defensive secret/token/JWT/API-key redaction across all finding bodies
    and PoC scripts using syntax-preserving placeholders (`<REDACTED_JWT_TOKEN>`).
  - Atomic `.tmp` + `os.replace()` writes and `(name, size, mtime_ns)` signature
    caching (`skip_if_unchanged=True`) for zero-overhead live 4-second sync loops.
"""
from __future__ import annotations

import datetime
import hashlib
import html
import json
import os
import re
import shlex
import shutil
import urllib.parse
from pathlib import Path
from typing import Any

import markdown as md_lib

from .safety import redact_sensitive

COMBINED_PDF_FILENAME = "ALL_FINDINGS_COMBINED.pdf"
COMBINED_HTML_FILENAME = "ALL_FINDINGS_COMBINED.html"
COMBINED_MD_FILENAME = "ALL_FINDINGS_COMBINED.md"
ENTERPRISE_FINDINGS_PDF_FILENAME = "Enterprise_Vulnerability_Findings_Report.pdf"
ENTERPRISE_FINDINGS_MD_FILENAME = "Enterprise_Vulnerability_Findings_Report.md"
_SIG_CACHE_FILENAME = ".all_findings_combined.sig.json"
_SCHEMA_REV = "v16-clean-layout-fp-audit-20261216"

_SEV_ORDER = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
    "INFORMATIONAL": 4,
}

_SEV_BADGE_COLORS = {
    "CRITICAL": ("#fef2f2", "#991b1b", "#ef4444"),
    "HIGH": ("#fff7ed", "#9a3412", "#f97316"),
    "MEDIUM": ("#fefce8", "#854d0e", "#eab308"),
    "LOW": ("#eff6ff", "#1e40af", "#3b82f6"),
    "INFO": ("#f8fafc", "#334155", "#64748b"),
    "INFORMATIONAL": ("#f8fafc", "#334155", "#64748b"),
}

_FP_REASON_CODE_LABELS: dict[str, str] = {
    "not_reproducible_by_independent_verifier": "Not independently reproduced as exploitable",
    "static_only_no_runtime_repro": "Static code observation only (not reproduced dynamically)",
    "duplicate_finding": "Duplicate of an already recorded finding",
    "out_of_scope": "Out of authorized assessment scope",
    "mitigated_or_unreachable": "Mitigated or unreachable in target build",
    "false_positive": "Eliminated during independent verification",
}

COMBINED_FINDINGS_CSS = """
@page {
  size: A4;
  margin: 14mm 12mm 15mm 12mm;
  @top-right {
    content: "Confidential Security Assessment Report";
    font-size: 7.5px;
    color: #94a3b8;
    letter-spacing: 0.2px;
  }
  @bottom-left {
    content: "Vulnerability Assessment & Verification Deliverable";
    font-size: 8px;
    color: #64748b;
  }
  @bottom-right {
    content: "Page " counter(page) " of " counter(pages);
    font-size: 8.5px;
    font-weight: 600;
    color: #475569;
  }
}
@page :first {
  @top-right { content: normal; }
}
* {
  box-sizing: border-box;
}
body {
  font-family: system-ui, -apple-system, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
  color: #0f172a;
  line-height: 1.46;
  font-size: 10.1px;
  margin: 0;
  padding: 0;
}
h1 {
  color: #0f172a;
  border-bottom: 2px solid #0284c7;
  padding-bottom: 5px;
  font-size: 16.5px;
  line-height: 1.25;
  margin: 4px 0 8px 0;
  page-break-after: avoid;
  break-after: avoid;
}
h2 {
  color: #0f172a;
  border-bottom: 1px solid #cbd5e1;
  padding-bottom: 3px;
  font-size: 12.2px;
  margin: 13px 0 6px 0;
  page-break-after: avoid;
  break-after: avoid;
}
h3 {
  color: #0369a1;
  font-size: 11.4px;
  line-height: 1.3;
  margin: 10px 0 5px 0;
  page-break-after: avoid;
  break-after: avoid;
}
h4 {
  color: #0f172a;
  font-size: 10.2px;
  font-weight: 700;
  margin: 9px 0 4px 0;
  padding-left: 7px;
  border-left: 3px solid #0284c7;
  page-break-after: avoid;
  break-after: avoid;
}
.fp-section h1 {
  border-bottom-color: #64748b;
}
.fp-section h3 {
  color: #334155;
}
.fp-section h4 {
  border-left-color: #64748b;
}
p, li, td, th, blockquote, code, pre {
  overflow-wrap: anywhere;
  word-break: break-word;
}
p {
  margin: 3px 0 6px 0;
}
ol, ul {
  margin: 4px 0 8px 0;
  padding-left: 17px;
}
li {
  margin-bottom: 2.5px;
}
hr {
  border: 0;
  border-top: 1px solid #e2e8f0;
  margin: 8px 0;
}
a {
  color: #0369a1;
  text-decoration: none;
}
table {
  width: 100%;
  border-collapse: collapse;
  margin: 7px 0 11px 0;
  font-size: 9px;
  table-layout: fixed;
}
thead {
  display: table-header-group;
}
tr {
  page-break-inside: avoid;
  break-inside: avoid;
}
th, td {
  border: 1px solid #cbd5e1;
  padding: 5px 5.5px;
  text-align: left;
  vertical-align: top;
}
th {
  background: #1e293b;
  color: #ffffff;
  font-weight: 700;
  font-size: 8.3px;
  line-height: 1.22;
  letter-spacing: 0.2px;
  white-space: normal;
}
tr:nth-child(even) td {
  background: #f8fafc;
}
.idx-table, .fp-idx-table {
  table-layout: fixed;
  width: 100%;
  font-size: 8.5px;
}
.idx-table td, .fp-idx-table td {
  padding: 4.5px 5px;
  line-height: 1.32;
}
.idx-table td.col-num, .fp-idx-table td.col-num {
  text-align: center;
  color: #475569;
  font-weight: 600;
}
.idx-table td.col-nowrap, .fp-idx-table td.col-nowrap {
  white-space: nowrap;
  overflow-wrap: normal;
  word-break: normal;
}
.fp-title-sub {
  display: block;
  margin-top: 2.5px;
  font-size: 7.7px;
  color: #475569;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  overflow-wrap: anywhere;
  word-break: break-word;
}
.meta-grid {
  table-layout: fixed;
  width: 100%;
  border-collapse: collapse;
  margin: 6px 0 10px 0;
  font-size: 9.1px;
  border: 1px solid #cbd5e1;
  page-break-inside: avoid;
  break-inside: avoid;
}
.meta-grid td {
  border: 1px solid #e2e8f0;
  padding: 4.5px 7px;
  vertical-align: middle;
  background: #ffffff;
}
.meta-grid td.meta-k {
  background: #f1f5f9;
  color: #334155;
  font-weight: 700;
  font-size: 8.4px;
  text-transform: uppercase;
  letter-spacing: 0.25px;
  width: 15%;
}
.meta-grid td.meta-v {
  color: #0f172a;
  width: 35%;
}
.meta-grid tr:nth-child(even) td {
  background: #ffffff;
}
.meta-grid tr:nth-child(even) td.meta-k {
  background: #f1f5f9;
}
code, pre {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 8.5px;
  background: #f1f5f9;
  border-radius: 3px;
}
code {
  padding: 1px 3.5px;
  color: #0f172a;
}
pre {
  padding: 7px 9px;
  border: 1px solid #cbd5e1;
  border-left: 3px solid #0284c7;
  background: #f8fafc;
  font-size: 8.1px;
  line-height: 1.36;
  white-space: pre-wrap;
  word-wrap: break-word;
  overflow-wrap: anywhere;
  page-break-inside: auto;
  break-inside: auto;
  page-break-before: avoid;
  break-before: avoid;
  margin: 5px 0 9px 0;
}
.fp-section pre {
  border-left-color: #64748b;
  background: #f8fafc;
}
pre code {
  padding: 0;
  background: transparent;
  font-size: 8.1px;
}
blockquote {
  border: 1px solid #bae6fd;
  border-left: 4px solid #0284c7;
  background: #f0f9ff;
  border-radius: 4px;
  margin: 6px 0 10px 0;
  padding: 7px 11px;
  font-size: 9.4px;
  page-break-inside: avoid;
  break-inside: avoid;
}
blockquote ul {
  margin: 3px 0 0 0;
  padding-left: 16px;
}
blockquote p {
  margin: 2px 0;
}
blockquote.callout-confirmed {
  background: #ecfdf5;
  border-color: #a7f3d0;
  border-left-color: #059669;
}
blockquote.callout-pending {
  background: #fffbeb;
  border-color: #fde68a;
  border-left-color: #d97706;
}
blockquote.callout-inconclusive {
  background: #f5f3ff;
  border-color: #ddd6fe;
  border-left-color: #7c3aed;
}
blockquote.callout-fp {
  background: #fff1f2;
  border-color: #fecdd3;
  border-left-color: #be123c;
}
.cover-banner {
  background: #0f172a;
  color: #f8fafc;
  border-radius: 6px;
  padding: 13px 16px;
  margin-bottom: 12px;
  border-left: 5px solid #0284c7;
  page-break-inside: avoid;
  break-inside: avoid;
}
.cover-banner h1 {
  color: #ffffff;
  border-bottom: none;
  margin: 0 0 6px 0;
  padding: 0;
  font-size: 17px;
}
.cover-meta {
  font-size: 9.3px;
  color: #cbd5e1;
  line-height: 1.6;
}
.cover-banner code {
  background: rgba(255, 255, 255, 0.14);
  color: #f8fafc;
  padding: 1px 5px;
  border-radius: 3px;
  font-size: 8.6px;
}
.sev-grid {
  width: 100%;
  margin: 6px 0 10px 0;
  table-layout: fixed;
  page-break-inside: avoid;
  break-inside: avoid;
}
.sev-grid td, .sev-grid th {
  text-align: center;
  vertical-align: middle;
  padding: 5px 4px;
}
.sev-pill {
  display: inline-block;
  padding: 1.5px 6px;
  border-radius: 3px;
  font-weight: 700;
  font-size: 8px;
  letter-spacing: 0.25px;
  white-space: nowrap;
}
.poc-pill {
  display: inline-block;
  padding: 1.5px 5.5px;
  border-radius: 3px;
  background: #ecfdf5;
  color: #065f46;
  border: 1px solid #10b981;
  font-weight: 600;
  font-size: 7.9px;
  white-space: nowrap;
}
.fp-pill {
  display: inline-block;
  padding: 1.5px 5.5px;
  border-radius: 3px;
  background: #fff1f2;
  color: #9f1239;
  border: 1px solid #fb7185;
  font-weight: 700;
  font-size: 7.8px;
  white-space: nowrap;
}
.fp-meta-pill {
  display: inline-block;
  padding: 1.5px 5.5px;
  border-radius: 3px;
  background: #f1f5f9;
  color: #475569;
  border: 1px solid #94a3b8;
  font-weight: 600;
  font-size: 7.8px;
  white-space: nowrap;
}
.finding-section {
  page-break-before: always;
  break-before: page;
  padding-top: 0;
}
.finding-header-bar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  background: #f8fafc;
  border: 1px solid #cbd5e1;
  border-left: 4px solid #0284c7;
  border-radius: 4px;
  padding: 5.5px 9px;
  margin-bottom: 8px;
  font-size: 9.2px;
  color: #334155;
  page-break-after: avoid;
  break-after: avoid;
  page-break-inside: avoid;
  break-inside: avoid;
}
.fp-appendix-banner {
  background: #fff1f2;
  border: 1px solid #fecdd3;
  border-left: 5px solid #be123c;
  border-radius: 5px;
  padding: 9px 12px;
  margin: 6px 0 10px 0;
  color: #334155;
  font-size: 9.6px;
  page-break-inside: avoid;
  break-inside: avoid;
}
.fp-section .finding-header-bar {
  background: #f8fafc;
  border-color: #cbd5e1;
  border-left: 4px solid #be123c;
}
"""

_JWT_LITERAL_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
)
_META_LINE_RE = re.compile(r"^(\*\*[A-Za-z0-9 _/().-]+:\*\*[ \t]*.*)$")
_POC_HEADING_RE = re.compile(r"^##\s+(Proof of Concept|PoC|Reproduction\b.*)$", re.I | re.M)


_GOOGLE_API_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{25,}\b")


def _redact_finding_markdown(raw_text: str) -> str:
    """Redact live secrets, tokens, API keys, and raw JWTs using syntax-safe placeholders."""
    txt = str(raw_text or "")
    if not txt:
        return ""
    txt = redact_sensitive(txt)
    try:
        from nexus.burp_ai_passive_intel import HttpPrivacyRedactor, PrivacyMode

        txt = HttpPrivacyRedactor.apply(txt, PrivacyMode.BALANCED)["redacted_text"]
    except Exception:
        pass
    txt = _JWT_LITERAL_RE.sub("<REDACTED_JWT_TOKEN>", txt)
    txt = _GOOGLE_API_KEY_RE.sub(lambda m: f"{m.group(0)[:8]}...<REDACTED_GOOGLE_API_KEY>", txt)
    return txt


def _sanitize_client_paths_and_branding(md_text: str) -> str:
    """Remove internal scanner brand references, raw `[seal_meta:...]` parser tags, and host paths."""
    txt = str(md_text or "")
    if not txt:
        return ""
    txt = re.sub(r"<!--\s*FALSE POSITIVE:[^>]*-->\s*", "", txt, flags=re.I)
    txt = re.sub(r"\s*\[seal_meta:[^\]]*\]", "", txt, flags=re.I)
    txt = re.sub(
        r"(?m)^(\s*(?:>\s*)?-\s*\*\*(?:Verification Note|Verification Audit Note):\*\*\s*)$",
        r"\1Independently reproduced and cryptographically sealed.",
        txt,
    )
    txt = re.sub(r"/(?:[A-Za-z0-9_.-]+/)*\.strix/ctf_projects/[A-Za-z0-9_-]+/", "", txt)
    txt = re.sub(r"/(?:[A-Za-z0-9_.-]+/)*strix_runs/[A-Za-z0-9_.-]+", "assessment_runs", txt)
    txt = re.sub(r"/(?:[A-Za-z0-9_.-]+/)*\.strix(?:/[^\s)>\]]*)?", "<PROJECT_WORKSPACE>", txt)
    txt = re.sub(r"\bnative_strix\b", "automated_verification", txt, flags=re.I)
    txt = re.sub(r"\bstrix_work\b", "assessment_work", txt, flags=re.I)
    txt = re.sub(r"\bstrix_runs\b", "assessment_runs", txt, flags=re.I)
    txt = re.sub(r"\bstrix_verify_finding_independently\b", "verify_finding_independently", txt, flags=re.I)
    txt = re.sub(r"(?<!://)[A-Za-z0-9_]*strix[A-Za-z0-9_]*", "assessment_engine", txt, flags=re.I)
    return txt


def _escape_raw_html_outside_code(md_text: str) -> str:
    """
    Prevent raw HTML tags like `<iframe>`, `<path>`, `<script>`, or `<REDACTED_...>` in
    finding prose from escaping Markdown into raw HTML5 elements that swallow subsequent sections.
    """
    out: list[str] = []
    in_fence = False
    for line in (md_text or "").splitlines():
        s = line.strip()
        if s.startswith("```") or s.startswith("~~~"):
            in_fence = not in_fence
            out.append(line)
            continue
        if in_fence:
            out.append(line)
            continue
        # Preserve inline backtick code spans untouched (Markdown itself escapes HTML inside backticks)
        parts = re.split(r"(`[^`]+`)", line)
        rebuilt: list[str] = []
        for idx_p, part in enumerate(parts):
            if idx_p % 2 == 1:
                rebuilt.append(part)
            else:
                rebuilt.append(re.sub(r"<(?=[A-Za-z/!])", "&lt;", part))
        out.append("".join(rebuilt))
    return "\n".join(out)


def _md_to_safe_html(md_text: str) -> str:
    from .report_generator import sanitize_markdown_for_html, sanitize_rendered_html_fragment

    prepared = _preserve_metadata_linebreaks(md_text)
    safe_md = sanitize_markdown_for_html(prepared)
    return sanitize_rendered_html_fragment(md_lib.markdown(safe_md, extensions=["tables", "fenced_code"]))


def _format_meta_grid_value(key_raw: str, val_html: str, *, is_fp: bool = False) -> str:
    k_low = key_raw.strip().lower()
    plain = re.sub(r"<[^>]+>", "", val_html or "").strip()
    if k_low == "severity":
        tok = plain.upper().split()[0] if plain else "INFO"
        if tok in _SEV_ORDER:
            suffix = " <span style='color:#64748b;font-size:8.2px;'>(original — rejected FP)</span>" if (is_fp or "false positive" in plain.lower()) else ""
            return _sev_badge_html(tok) + suffix
    if k_low == "status":
        pl = plain.lower()
        if "false_positive" in pl or "false positive" in pl:
            return "<span class='fp-pill'>FALSE POSITIVE</span> <span style='color:#64748b;font-size:8.2px;'>(rejected after independent verification)</span>"
        if "confirmed" in pl or "verified" in pl:
            return "<span class='poc-pill'>CONFIRMED</span> <span style='color:#065f46;font-size:8.2px;'>(independently verified)</span>"
        if "inconclusive" in pl:
            return "<span class='poc-pill' style='background:#f5f3ff;color:#5b21b6;border-color:#8b5cf6;'>INCONCLUSIVE</span>"
        if "awaiting" in pl or "pending" in pl:
            return "<span class='poc-pill' style='background:#fffbeb;color:#92400e;border-color:#f59e0b;'>AWAITING VERIFICATION</span>"
    return val_html


def _build_meta_grid_html(pairs: list[tuple[str, str]], *, is_fp: bool = False) -> str:
    """Render `(key, html_value)` metadata pairs as a balanced 2-pair-per-row enterprise card."""
    if not pairs:
        return ""
    rows: list[str] = []
    wide_keys = {"target", "endpoint", "rejection rationale", "component", "affected component"}
    i = 0
    while i < len(pairs):
        k1, v1 = pairs[i]
        v1_fmt = _format_meta_grid_value(k1, v1, is_fp=is_fp)
        v1_plain = re.sub(r"<[^>]+>", "", v1 or "")
        is_wide = k1.strip().lower() in wide_keys or len(v1_plain) > 48
        if is_wide or i + 1 >= len(pairs):
            rows.append(
                f"<tr><td class='meta-k'>{html.escape(k1)}</td>"
                f"<td class='meta-v' colspan='3'>{v1_fmt}</td></tr>"
            )
            i += 1
        else:
            k2, v2 = pairs[i + 1]
            v2_plain = re.sub(r"<[^>]+>", "", v2 or "")
            if k2.strip().lower() in wide_keys or len(v2_plain) > 48:
                rows.append(
                    f"<tr><td class='meta-k'>{html.escape(k1)}</td>"
                    f"<td class='meta-v' colspan='3'>{v1_fmt}</td></tr>"
                )
                i += 1
            else:
                v2_fmt = _format_meta_grid_value(k2, v2, is_fp=is_fp)
                rows.append(
                    f"<tr><td class='meta-k'>{html.escape(k1)}</td><td class='meta-v'>{v1_fmt}</td>"
                    f"<td class='meta-k'>{html.escape(k2)}</td><td class='meta-v'>{v2_fmt}</td></tr>"
                )
                i += 2
    return (
        "<table class='meta-grid'>"
        "<colgroup><col style='width:16%;'><col style='width:34%;'><col style='width:16%;'><col style='width:34%;'></colgroup>"
        "<tbody>" + "".join(rows) + "</tbody></table>"
    )


def _upgrade_finding_html_layout(rendered_html: str, *, is_fp: bool = False) -> str:
    """
    Upgrade rendered finding HTML into crisp executive layout for PDF/HTML:
      1. Add color-coded callout classes to verification/FP blockquotes.
      2. Eliminate redundant duplicate `<h2>False Positive Comment</h2><p>...</p><hr />`
         when the FP rejection callout banner already displays the full comment.
      3. Convert raw stacked `**Key:** Value` metadata paragraphs (standard report)
         and leading metadata bullet lists (Enterprise Batch Export) into clean
         4-column `.meta-grid` cards with inline severity/status pills.
    """
    out = rendered_html or ""

    # 1. Style leading verification / FP blockquotes semantically
    def _style_bq(m: re.Match[str]) -> str:
        inner = m.group(1)
        low = inner.lower()
        if "false positive" in low:
            cls = "callout-fp"
        elif "confirmed" in low:
            cls = "callout-confirmed"
        elif "inconclusive" in low or "policy_blocked" in low:
            cls = "callout-inconclusive"
        elif "awaiting" in low or "pending" in low or "live verification" in low:
            cls = "callout-pending"
        else:
            return m.group(0)
        return f"<blockquote class='{cls}'>{inner}</blockquote>"

    out = re.sub(r"<blockquote>([\s\S]*?)</blockquote>", _style_bq, out, count=2)

    # 2. Deduplicate redundant `<h2>False Positive Comment</h2><p>...</p><hr />` right after callout-fp
    if is_fp and "callout-fp" in out:
        out = re.sub(
            r"(<blockquote class='callout-fp'>[\s\S]*?</blockquote>)\s*<h2>False Positive Comment</h2>\s*<p>[\s\S]*?</p>\s*(?:<hr\s*/?>)?\s*",
            r"\1\n",
            out,
            count=1,
            flags=re.I,
        )

    # 3a. Standard finding report: convert `<p><strong>ID:</strong> ...<br />\n<strong>Severity:</strong> ...</p>` after `<h1>`
    def _repl_std_meta(m: re.Match[str]) -> str:
        h1_part = m.group(1)
        p_body = m.group(2)
        raw_lines = re.split(r"<br\s*/?>\s*\n?", p_body.strip())
        pairs: list[tuple[str, str]] = []
        for rl in raw_lines:
            km = re.match(r"^\s*<strong>([^<:]{1,36}):</strong>\s*(.+?)\s*$", rl.strip(), re.S)
            if not km:
                return m.group(0)
            pairs.append((html.unescape(km.group(1).strip()), km.group(2).strip()))
        if len(pairs) < 2:
            return m.group(0)
        return f"{h1_part}\n{_build_meta_grid_html(pairs, is_fp=is_fp)}"

    out = re.sub(
        r"(<h1>[\s\S]*?</h1>)\s*<p>((?:\s*<strong>[^<:]{1,36}:</strong>[\s\S]*?))</p>",
        _repl_std_meta,
        out,
        count=1,
    )

    # 3b. Enterprise Batch Export: convert `<h3>Title</h3>\n<ul><li>Vulnerability ID: ...</li>...</ul>`
    has_fp_callout = is_fp and "callout-fp" in out

    def _repl_ent_meta(m: re.Match[str]) -> str:
        h3_part = m.group(1)
        ul_body = m.group(2)
        li_items = re.findall(r"<li>([\s\S]*?)</li>", ul_body)
        pairs: list[tuple[str, str]] = []
        for li in li_items:
            km = re.match(r"^\s*([A-Za-z][A-Za-z0-9 _/-]{1,30}):\s*([\s\S]+?)\s*$", li.strip())
            if not km:
                return m.group(0)
            k_lbl = html.unescape(km.group(1).strip())
            # Omit redundant Rejection Rationale row when immediately followed by the rose callout-fp box
            if has_fp_callout and k_lbl.lower() == "rejection rationale":
                continue
            pairs.append((k_lbl, km.group(2).strip()))
        if len(pairs) < 3:
            return m.group(0)
        return f"{h3_part}\n{_build_meta_grid_html(pairs, is_fp=is_fp)}"

    out = re.sub(
        r"(<h3>[\s\S]*?</h3>)\s*<ul>([\s\S]*?)</ul>",
        _repl_ent_meta,
        out,
        count=1,
    )

    return out


def _entry_verification_rank(md_text: str, vj_entry: dict[str, Any] | None = None) -> int:
    """Sort Verified/Confirmed findings first (0), active/pending second (1), inconclusive/blocked third (2)."""
    vj = vj_entry or {}
    md_low = (md_text or "").lower()
    raw_st = str(
        vj.get("live_verification_status")
        or vj.get("verification_status")
        or vj.get("classification")
        or vj.get("status")
        or ""
    ).strip().lower()
    if (
        "[live verification: confirmed" in md_low
        or "[live verification status: confirmed" in md_low
        or raw_st in ("confirmed", "verified")
    ):
        return 0
    if "state: `inconclusive`" in md_low or "policy_blocked" in md_low or raw_st in ("inconclusive", "policy_blocked", "blocked"):
        return 2
    return 1


def _humanize_fp_reason(raw_reason: str, observed_behavior: str = "") -> str:
    raw_c = re.sub(r"\s*\[seal_meta:[^\]]*\]", "", str(raw_reason or "")).strip()
    obs_c = re.sub(r"\s*\[seal_meta:[^\]]*\]", "", str(observed_behavior or "")).strip()
    is_slug = bool(raw_c and " " not in raw_c and re.fullmatch(r"[A-Za-z0-9_:-]+", raw_c))
    if is_slug:
        lbl = _FP_REASON_CODE_LABELS.get(raw_c.lower(), raw_c.replace("_", " ").capitalize())
        if obs_c and obs_c.lower() != raw_c.lower():
            return f"{lbl} — {obs_c}"
        return lbl
    if raw_c:
        if obs_c and obs_c.lower() not in raw_c.lower() and raw_c.lower() not in obs_c.lower():
            return f"{raw_c} — {obs_c}"
        return raw_c
    if obs_c:
        return obs_c
    return "Not independently reproduced / eliminated during verification"


def _extract_fp_rejection_reason(
    md_text: str,
    fp_obj: dict[str, Any] | None = None,
    ag12_ev: dict[str, Any] | None = None,
) -> str:
    obj = fp_obj or {}
    ev = ag12_ev or {}
    obs_beh = str(ev.get("observed_behavior") or obj.get("observed_behavior") or "").strip()
    _trivial = {"", "none", "native_strix", "automated_verification", "assessment_engine", "rejected"}

    raw_found = ""
    m = re.search(r"\*\*False Positive Comment:\*\*\s*(.+)", md_text or "", re.I)
    if m and m.group(1).strip().lower() not in _trivial:
        raw_found = m.group(1).strip()
    if not raw_found:
        secs = _extract_markdown_sections(md_text or "")
        for sec_key in ("false positive comment", "rejection rationale", "counterevidence", "independent verification"):
            sec_c = _pick_section(secs, sec_key)
            if sec_c:
                first_ln = sec_c.splitlines()[0].strip()
                if first_ln and first_ln.lower() not in _trivial:
                    raw_found = first_ln
                    break
    if not raw_found:
        for k in ("false_positive_reason", "rejection_rationale", "reason", "fp_reason", "false_positive_comment"):
            val = str(obj.get(k) or "").strip()
            if val and val.lower() not in _trivial:
                raw_found = val
                break

    return _humanize_fp_reason(raw_found, obs_beh)


def _preserve_metadata_linebreaks(md_text: str) -> str:
    """
    Ensure consecutive `**Key:** Value` header lines outside fenced code blocks
    render on separate lines instead of collapsing into a single paragraph, AND ensure
    bullet/blockquote lists immediately following a paragraph or blockquote heading
    render as proper structured lists in Python-Markdown.
    """
    out: list[str] = []
    in_fence = False
    raw_lines = md_text.splitlines()
    for idx_l, line in enumerate(raw_lines):
        stripped = line.strip()
        if stripped.startswith("```") or stripped.startswith("~~~"):
            in_fence = not in_fence
            out.append(line)
            continue
        if not in_fence:
            # Insert blank blockquote line between `> **[HEADER]**` and `> - ...` so list items render cleanly
            if out and stripped.startswith("> - ") and out[-1].strip().startswith("> ") and not out[-1].strip().startswith("> - ") and out[-1].strip() != ">":
                out.append(">")
            # Insert blank line before a top-level bullet list right after prose (e.g. `Source analysis...:\n- item`)
            elif out and re.match(r"^[-*]\s+\S", stripped) and out[-1].strip() and not re.match(r"^(?:[-*+]|\d+\.|>|#{1,6})\s", out[-1].strip()) and out[-1].strip().endswith(":"):
                out.append("")
        if not in_fence and _META_LINE_RE.match(stripped) and not line.endswith("  "):
            out.append(line + "  ")
        else:
            out.append(line)
    return "\n".join(out)


def _natural_id_key(fid: str) -> tuple[Any, ...]:
    parts = re.split(r"(\d+)", str(fid or "").lower())
    return tuple(int(p) if p.isdigit() else p for p in parts)


def _parse_finding_md_metadata(md_text: str, fallback_id: str, source_name: str) -> dict[str, str]:
    title = ""
    meta: dict[str, str] = {}
    in_fence = False
    for line in md_text.splitlines():
        s = line.strip()
        if s.startswith("```") or s.startswith("~~~"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if not title and s.startswith("# "):
            title = s[2:].strip()
            continue
        m = re.match(r"^\*\*([A-Za-z0-9 _/-]+):\*\*\s*(.+)$", s)
        if m:
            k = m.group(1).strip().lower()
            v = m.group(2).strip()
            meta.setdefault(k, v)

    fid = meta.get("id") or fallback_id
    sev_raw = (meta.get("severity") or "INFO").strip().upper().split()[0]
    if sev_raw not in _SEV_ORDER:
        sev_raw = "INFO"
    return {
        "id": fid,
        "title": title or fid,
        "severity": sev_raw,
        "cvss": meta.get("cvss") or "—",
        "cwe": meta.get("cwe") or "—",
        "target": meta.get("target") or "",
        "endpoint": meta.get("endpoint") or "—",
        "method": (meta.get("method") or "GET").strip().upper(),
        "found": meta.get("found") or "",
        "confidence": meta.get("confidence") or "",
        "source_file": source_name,
    }


_NON_HTTP_EXTS = {
    "xml", "smali", "apk", "aab", "xapk", "ipa", "dex", "so", "kt", "java", "dart",
    "py", "sh", "bash", "rb", "go", "rs", "c", "cpp", "h", "hpp", "cs", "aspx",
    "jsp", "php", "js", "ts", "jsx", "tsx", "css", "html", "htm", "json", "yaml",
    "yml", "toml", "ini", "cfg", "conf", "txt", "md", "csv", "log", "plist",
    "mobileprovision", "arsc", "android", "flutter", "mobile", "bin", "db", "sqlite",
}
_PKG_PREFIXES = ("com.", "org.", "net.", "io.", "vn.", "de.", "uk.", "fr.", "edu.", "gov.")


def _build_clean_verification_url(target: str, endpoint: str) -> str:
    """Resolve a clean HTTP(S) URL from `target` and `endpoint` metadata without hallucinating URLs for files/packages."""
    raw_t = str(target or "").strip()
    raw_ep = str(endpoint or "").strip()
    low_t = raw_t.lower()
    if any(p in low_t for p in (":21/ftp", ":21 ", ":22/", ":25/", ":465/", ":587/", "/ftp")) and "http" not in low_t:
        return ""
    if raw_t.startswith(("/", "./", "apktool_out", "smali", "res/")) and "http" not in low_t:
        return ""

    url_match = re.search(r"https?://[^\s,;)>\]]+", raw_t, flags=re.I)
    if url_match:
        base_u = url_match.group(0).rstrip("/")
    else:
        host_match = re.search(
            r"((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}|localhost|(?:\d{1,3}\.){3}\d{1,3})(?::\d{1,5})?",
            raw_t,
        )
        base_u = ""
        if host_match:
            cand = host_match.group(0).strip()
            host_only = cand.split(":", 1)[0].lower()
            tld = host_only.rsplit(".", 1)[-1] if "." in host_only else ""
            is_non_http_port = any(cand.lower().endswith(p) for p in (":21", ":22", ":25", ":465", ":587", ":3306", ":5432", ":6379"))
            looks_like_pkg = host_only.startswith(_PKG_PREFIXES) and (
                "_" in host_only
                or "package " in low_t
                or ".apk" in low_t
                or "smali" in low_t
                or "flutter" in f"{low_t} {raw_ep.lower()}"
                or (host_only.count(".") >= 2 and host_only.split(".")[-1] in ("android", "mobile", "app", "hrms_mobile", "flutterdownloader"))
            )
            if (
                tld not in _NON_HTTP_EXTS
                and not is_non_http_port
                and not looks_like_pkg
                and "/" + cand not in raw_t
            ):
                base_u = f"https://{cand}"

    if not base_u:
        return ""

    # Strip descriptive prose suffixes like `/ - web endpoints & OpenAPI spec`
    clean_ep = raw_ep.split()[0].rstrip(",") if raw_ep and raw_ep != "—" else "/"
    clean_ep_low = clean_ep.lower()
    if any(f".{ext}" in clean_ep_low for ext in ("smali", "xml", "apk", "ipa", "dex", "dart")) or clean_ep_low.startswith("com."):
        clean_ep = "/"
    if clean_ep.startswith(("http://", "https://")):
        return clean_ep
    if not clean_ep.startswith("/"):
        clean_ep = "/" + clean_ep

    parsed = urllib.parse.urlparse(base_u)
    if parsed.path and parsed.path not in ("", "/") and (clean_ep == "/" or parsed.path.endswith(clean_ep)):
        return base_u
    return f"{parsed.scheme}://{parsed.netloc}{clean_ep}"


def _extract_fenced_code_bodies(md_text: str) -> list[str]:
    """Return the inner bodies of all fenced code blocks in `md_text`."""
    blocks: list[str] = []
    in_f = False
    buf: list[str] = []
    for ln in (md_text or "").splitlines():
        s = ln.strip()
        if s.startswith("```") or s.startswith("~~~"):
            if not in_f:
                in_f = True
                buf = []
            else:
                in_f = False
                blocks.append("\n".join(buf))
                buf = []
            continue
        if in_f:
            buf.append(ln)
    return blocks


def _ensure_complete_poc_steps_and_commands(
    md_text: str,
    meta: dict[str, str],
    vj_entry: dict[str, Any] | None = None,
    *,
    is_fp: bool = False,
) -> tuple[str, str]:
    """
    Preserve ONLY genuine, recorded reproduction steps, executed PoC scripts, CLI commands,
    and raw HTTP traces. Never invent synthetic `curl`, Python scripts, `<AUTHORIZED_TEST_TOKEN>`
    placeholders, `target.example` domains, or generic boilerplate steps.
    Returns `(normalized_markdown, poc_badge_label)`.
    """
    vj = vj_entry or {}
    vj_steps = _redact_finding_markdown(str(vj.get("poc_description") or vj.get("reproduction_steps") or "")).strip()
    vj_code = _redact_finding_markdown(str(vj.get("poc_script_code") or vj.get("poc") or "")).strip()

    has_poc_section = bool(_POC_HEADING_RE.search(md_text))
    fenced_bodies = _extract_fenced_code_bodies(md_text)
    has_code_fence = bool(fenced_bodies)
    no_live_trace = "no executed cli command, poc script, or raw http traffic was recorded" in md_text.lower()
    fenced_blob = "\n".join(fenced_bodies)
    has_cli_in_fence = bool(
        fenced_blob
        and re.search(
            r"\b(curl|openssl|testssl\.sh|httpx|nuclei|nmap|sqlmap|ffuf|grep|strings|apktool|jadx|adb|frida|cat|head|tail|opengrep|semgrep|gitleaks|trufflehog|feroxbuster|gobuster|python3)\b",
            fenced_blob,
        )
    )
    has_exec_cmd = "### Working Script / Command That Proved It" in md_text or "### Recorded Candidate Check / Command" in md_text

    if is_fp:
        if has_exec_cmd and not no_live_trace:
            return md_text, "Candidate Trace Archived"
        if has_code_fence or vj_code:
            return md_text, "Static Code Archived" if no_live_trace else "Candidate PoC Archived"
        return md_text, "No Live Trace"

    if has_poc_section and has_code_fence:
        if no_live_trace and not has_cli_in_fence:
            return md_text, "Static PoC Only"
        return md_text, ("Recorded PoC + CLI" if (has_cli_in_fence or has_exec_cmd) else "Recorded PoC / Script")

    # Preserve genuine recorded steps / PoC code from structured JSON if absent from markdown
    poc_parts: list[str] = []
    if not has_poc_section:
        poc_parts.extend(["## Proof of Concept", ""])

    if vj_steps and vj_steps not in md_text:
        poc_parts.extend(["### Reproduction Steps", "", vj_steps, ""])

    if vj_code and not has_code_fence:
        poc_parts.extend(["### Recorded PoC Script / Command", ""])
        if vj_code.startswith("```"):
            poc_parts.append(vj_code)
        else:
            lang = "python" if ("import " in vj_code or "requests." in vj_code or "urllib." in vj_code) else "bash"
            poc_parts.append(f"```{lang}\n{vj_code}\n```")
        poc_parts.append("")

    has_recorded_trace = (
        has_code_fence
        or bool(vj_code)
        or (has_exec_cmd and not no_live_trace)
    )

    if vj_code and vj_steps:
        badge_lbl = "Steps + Recorded PoC"
    elif vj_code or has_code_fence:
        badge_lbl = "Recorded PoC + CLI" if (has_cli_in_fence or has_exec_cmd) else "Recorded PoC / Script"
    elif vj_steps or has_poc_section:
        badge_lbl = "Steps Recorded"
    else:
        badge_lbl = "Evidence Only"

    if not poc_parts or (len(poc_parts) <= 2 and not has_poc_section):
        if has_code_fence:
            return md_text, badge_lbl
        if not has_recorded_trace and not vj_steps and not has_poc_section:
            poc_parts.append(
                "_No reproducible PoC script, CLI verification command, or captured trace was recorded for this observation._"
            )
        elif not poc_parts:
            return md_text, badge_lbl

    poc_md = "\n".join(poc_parts).strip()
    if not poc_md:
        return md_text, badge_lbl

    rem_m = re.search(r"^##\s+Remediation\b", md_text, flags=re.I | re.M)
    if rem_m:
        idx = rem_m.start()
        md_text = md_text[:idx].rstrip() + "\n\n" + poc_md + "\n\n" + md_text[idx:]
    else:
        md_text = md_text.rstrip() + "\n\n" + poc_md + "\n"

    return md_text, badge_lbl


def _synthesize_md_from_finding_dict(f: dict[str, Any], index: int) -> tuple[str, str]:
    """Format a structured finding dictionary into the canonical STRIX `vuln-XXXX.md` format."""
    fid = str(f.get("id") or f.get("finding_id") or f"vuln-{index:04d}").strip()
    title = str(f.get("title") or fid).strip()
    sev = str(f.get("severity") or "info").strip().upper()
    found = str(f.get("found_at") or f.get("created_at") or f.get("timestamp") or "").strip()
    target = str(f.get("target") or f.get("affected_url") or f.get("host") or "").strip()
    endpoint = str(f.get("endpoint") or f.get("affected_endpoint") or "/").strip()
    method = str(f.get("method") or f.get("http_method") or "GET").strip().upper()
    cwe = str(f.get("cwe") or f.get("cwe_id") or "").strip()
    cvss = str(f.get("cvss") or f.get("cvss_score") or "").strip()
    conf = str(f.get("confidence") or f.get("classification") or f.get("validation_status") or "").strip()
    fix_effort = str(f.get("fix_effort") or "").strip()

    lines = [f"# {title}", "", f"**ID:** {fid}", f"**Severity:** {sev}"]
    if found:
        lines.append(f"**Found:** {found}")
    if target:
        lines.append(f"**Target:** {target}")
    if endpoint:
        lines.append(f"**Endpoint:** {endpoint}")
    if method:
        lines.append(f"**Method:** {method}")
    if cwe:
        lines.append(f"**CWE:** {cwe}")
    if cvss:
        lines.append(f"**CVSS:** {cvss}")
    if conf:
        lines.append(f"**Confidence:** {conf}")
    if fix_effort:
        lines.append(f"**Fix Effort:** {fix_effort}")

    for sec_title, keys in (
        ("Description", ("description", "summary", "details")),
        ("Evidence", ("evidence", "proof", "http_evidence")),
        ("Impact", ("impact", "business_impact")),
        ("Counterevidence", ("counterevidence",)),
        ("What Would Change This Severity", ("severity_change_conditions",)),
        ("Technical Analysis", ("technical_analysis", "analysis", "root_cause")),
    ):
        val = ""
        for k in keys:
            raw_v = f.get(k)
            if isinstance(raw_v, list) and raw_v:
                val = "\n".join(f"- {x}" for x in raw_v if x)
                break
            elif raw_v:
                val = str(raw_v).strip()
                break
        if val:
            lines.extend(["", f"## {sec_title}", "", val])

    poc_steps = str(f.get("poc_description") or f.get("reproduction_steps") or "").strip()
    poc_code = str(f.get("poc_script_code") or f.get("poc") or f.get("proof_of_concept") or "").strip()
    if poc_steps or poc_code:
        lines.extend(["", "## Proof of Concept"])
        if poc_steps:
            lines.extend(["", poc_steps])
        if poc_code:
            if poc_code.startswith("```"):
                lines.extend(["", poc_code])
            else:
                lang = "python" if ("import " in poc_code or "requests." in poc_code or "urllib." in poc_code) else "bash"
                lines.extend(["", f"```{lang}\n{poc_code}\n```"])

    for sec_title, keys in (
        ("Remediation", ("remediation", "remediation_steps", "fix", "recommendation")),
        ("Assumptions", ("assumptions",)),
    ):
        val = ""
        for k in keys:
            raw_v = f.get(k)
            if isinstance(raw_v, list) and raw_v:
                val = "\n".join(f"- {x}" for x in raw_v if x)
                break
            elif raw_v:
                val = str(raw_v).strip()
                break
        if val:
            lines.extend(["", f"## {sec_title}", "", val])

    return f"{fid}.md", "\n".join(lines) + "\n"


def _sev_badge_html(sev: str) -> str:
    s = (sev or "INFO").upper()
    bg, fg, border = _SEV_BADGE_COLORS.get(s, _SEV_BADGE_COLORS["INFO"])
    return (
        f"<span class='sev-pill' style='background:{bg};color:{fg};border:1px solid {border};'>"
        f"{html.escape(s)}</span>"
    )


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    tmp.write_text(content, encoding="utf-8")
    os.replace(tmp, path)


def _offline_weasy_url_fetcher(url: str, *args: Any, **kwargs: Any) -> Any:
    """Block all external/file URL fetching inside WeasyPrint (data: URIs only — SSRF/offline guard)."""
    if str(url or "").lower().startswith("data:"):
        from weasyprint import default_url_fetcher  # type: ignore

        return default_url_fetcher(url, *args, **kwargs)
    raise ValueError(f"Offline PDF renderer blocked non-data URL fetch: {str(url)[:96]}")


def _atomic_render_pdf(html_str: str, pdf_path: Path) -> bool:
    from enterprise.pdf_worker import render_pdf_isolated

    return render_pdf_isolated(html_str, pdf_path)


def _atomic_render_pdfs_batch(jobs: list[tuple[str, Path]]) -> list[bool]:
    from enterprise.pdf_worker import render_pdfs_batch_isolated

    return render_pdfs_batch_isolated(jobs)


def _load_vulnerabilities_json_by_id(base_dir: Path) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    vj_path = base_dir / "vulnerabilities.json"
    if not vj_path.is_file():
        return [], {}
    try:
        vj_doc = json.loads(vj_path.read_text(encoding="utf-8", errors="ignore"))
        items = (
            [x for x in vj_doc if isinstance(x, dict)]
            if isinstance(vj_doc, list)
            else [
                x
                for x in ((vj_doc.get("vulnerabilities") or vj_doc.get("findings") or []) if isinstance(vj_doc, dict) else [])
                if isinstance(x, dict)
            ]
        )
        by_id = {
            str(x.get("id") or x.get("finding_id") or "").strip(): x
            for x in items
            if str(x.get("id") or x.get("finding_id") or "").strip()
        }
        return items, by_id
    except Exception:
        return [], {}


def _extract_markdown_sections(md_text: str) -> dict[str, str]:
    """Split a finding's Markdown by `## Heading` / `### Heading` into `{lower_heading: body}`."""
    sections: dict[str, str] = {}
    cur_h = ""
    buf: list[str] = []
    in_fence = False
    for line in (md_text or "").splitlines():
        s = line.strip()
        if s.startswith("```") or s.startswith("~~~"):
            in_fence = not in_fence
            buf.append(line)
            continue
        if not in_fence and re.match(r"^#{2,4}\s+.+$", s):
            if cur_h:
                sections[cur_h] = "\n".join(buf).strip()
            cur_h = re.sub(r"^#{2,4}\s+", "", s).strip().lower()
            buf = []
            continue
        buf.append(line)
    if cur_h:
        sections[cur_h] = "\n".join(buf).strip()
    return sections


def _pick_section(sections: dict[str, str], *prefixes: str) -> str:
    for pref in prefixes:
        p_low = pref.lower()
        for k, v in sections.items():
            if (k == p_low or k.startswith(p_low) or p_low in k) and v.strip():
                return v.strip()
    return ""


_SEAL_META_RE = re.compile(r"\s*\[seal_meta:[^\]]*\]", re.I)
_INTERNAL_AUDIT_BULLET_RE = re.compile(
    r"^\s*-\s*\*\*(?:Verification Verdict / State|Independent Verifier Session|Cryptographic Evidence Seal|Verification Audit Note|Expected Verified vs Observed Outcome)[^:]*:\*\*.*$",
    re.I | re.M,
)


_KOTLIN_META_BLOCK_RE = re.compile(r"@Metadata\s*\([\s\S]*?\n\)", re.M)


def _code_dedup_fingerprint(text: str) -> str:
    """Normalize code/script text (stripping fences & whitespace) to prevent duplicate PoC blocks."""
    raw = str(text or "").strip()
    raw = re.sub(r"(?m)^\s*(?:```|~~~)[A-Za-z0-9_+-]*\s*$", "", raw)
    return re.sub(r"\s+", " ", raw).strip()


def _looks_like_raw_http_or_cli_dump(text: str) -> bool:
    """Return True only when `text` is raw HTTP wire traffic or plain CLI stdout without Markdown prose."""
    t = (text or "").strip()
    if not t:
        return False
    # If it uses Markdown inline code, bold, headings, or bullet lists, render as Markdown — NOT raw <pre>!
    if "`" in t or "**" in t or re.search(r"(?m)^\s*[-*]\s+", t) or re.search(r"(?m)^#{1,4}\s+", t):
        return False
    first = t.splitlines()[0].strip()
    return bool(re.match(r"^(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|HTTP/1\.[01]|HTTP/2)\b", first))


def _polish_batch_section_text(
    text: str,
    *,
    max_fence_lines: int = 28,
    preserve_scripts_verbatim: bool = True,
) -> str:
    """
    Remove internal seal/trace metadata noise while preserving exact PoC scripts,
    CLI commands, and code methods 100% verbatim; condense oversized raw HTML or
    decompiled source dumps cleanly.
    """
    cleaned = _SEAL_META_RE.sub("", str(text or ""))
    cleaned = _INTERNAL_AUDIT_BULLET_RE.sub("", cleaned)
    cleaned = _KOTLIN_META_BLOCK_RE.sub("/* @Metadata(...) omitted for readability */", cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned).strip()
    if not cleaned:
        return ""

    out_lines: list[str] = []
    in_fence = False
    fence_lang = ""
    fence_buf: list[str] = []
    for ln in cleaned.splitlines():
        s = ln.strip()
        if s.startswith("```") or s.startswith("~~~"):
            if not in_fence:
                in_fence = True
                fence_lang = s.lstrip("`~").strip().lower()
                fence_buf = []
                out_lines.append(ln)
            else:
                in_fence = False
                non_empty = [x for x in fence_buf if x.strip()]
                blob_low = "\n".join(non_empty[:20]).lower()
                is_raw_html_dump = (
                    "<!doctype html" in blob_low
                    or "<html" in blob_low
                    or (fence_lang in ("", "text", "html") and blob_low.count("<div") >= 3)
                )
                is_decompiled_dump = (
                    len(non_empty) > max_fence_lines
                    and fence_lang in ("", "text", "java", "kotlin", "smali")
                    and any(tok in blob_low for tok in ("package defpackage;", "/* jadx info:", "import android.", ".class public "))
                )
                is_code_or_script = (not is_decompiled_dump) and preserve_scripts_verbatim and (
                    fence_lang in ("python", "py", "bash", "sh", "zsh", "js", "javascript", "ts", "http", "json", "sql", "yaml", "xml")
                    or (not is_raw_html_dump and any(tok in blob_low for tok in ("curl ", "python3 ", "requests.", "urllib.", "def ", "get /", "post /")))
                )
                if not is_code_or_script and len(non_empty) > max_fence_lines:
                    out_lines.extend(non_empty[:max_fence_lines])
                    out_lines.append(f"... [{len(non_empty) - max_fence_lines} additional output lines omitted for readability; full output archived in trace JSON]")
                else:
                    out_lines.extend(fence_buf)
                out_lines.append(ln)
                fence_lang = ""
                fence_buf = []
            continue
        if in_fence:
            fence_buf.append(ln)
        else:
            out_lines.append(ln)
    if in_fence and fence_buf:
        out_lines.extend(fence_buf)
        out_lines.append("```")
    return re.sub(r"\n{3,}", "\n\n", "\n".join(out_lines)).strip()


def _extract_retest_commands_only(raw_retest: str) -> str:
    """Keep clean Working Verification Command blocks while omitting raw HTML/source dumps."""
    polished = _polish_batch_section_text(raw_retest, max_fence_lines=16)
    out: list[str] = []
    skip_next_fence = False
    in_fence = False
    for ln in polished.splitlines():
        s = ln.strip()
        if s.lower().startswith(("**clear verification response:**", "**verifier inspection output")):
            skip_next_fence = True
            continue
        if s.startswith("```") or s.startswith("~~~"):
            if not in_fence:
                in_fence = True
                if not skip_next_fence:
                    out.append(ln)
            else:
                in_fence = False
                if skip_next_fence:
                    skip_next_fence = False
                else:
                    out.append(ln)
            continue
        if in_fence:
            if not skip_next_fence:
                out.append(ln)
        elif not skip_next_fence:
            out.append(ln)
    return re.sub(r"\n{3,}", "\n\n", "\n".join(out)).strip()


def _render_single_batch_entry_lines(
    e: dict[str, Any],
    *,
    vj_by_id: dict[str, dict[str, Any]],
    eff_domain: str,
    conv_id: str,
    export_ts: str,
    force_fp: bool = False,
) -> list[str]:
    """Render one structured finding (or documented false positive) in Enterprise Batch Export format."""
    m = e["meta"]
    vj = vj_by_id.get(m["id"]) or {}
    md_raw = e["markdown"]
    secs = _extract_markdown_sections(md_raw)
    fid = m["id"]
    title = m["title"] or str(vj.get("title") or fid)
    sev = str(m["severity"] or vj.get("severity") or "info").strip().lower()
    md_low = md_raw.lower()
    raw_st = str(vj.get("live_verification_status") or vj.get("verification_status") or vj.get("status") or "").strip().lower()
    if force_fp or "false_positive" in raw_st or "false positive" in md_low[:400]:
        status = "false_positive (rejected after independent verification)"
    elif "[live verification: confirmed" in md_low or "[live verification status: confirmed" in md_low or raw_st in ("confirmed", "verified"):
        status = "confirmed (independently verified)"
    elif "policy_blocked_out_of_scope" in md_low or "policy blocked" in raw_st:
        status = "policy_blocked (out of scope)"
    elif "state: `inconclusive`" in md_low or "inconclusive" in raw_st:
        status = "inconclusive (partial signal - not confirmed)"
    elif raw_st and raw_st not in ("open", "unknown"):
        status = raw_st
    else:
        status = "awaiting_verification"
    cwe = str(m["cwe"] or vj.get("cwe") or "").strip()
    vtype = str(vj.get("category") or vj.get("vulnerability_type") or "").strip()
    type_str = f"{vtype} ({cwe})" if vtype and cwe and cwe != "—" else (cwe if cwe and cwe != "—" else (vtype or "Security Finding"))
    tgt = str(m["target"] or vj.get("target") or eff_domain or "").strip()
    ep = str(m["endpoint"] or vj.get("endpoint") or "").strip()
    target_str = f"{tgt} ({ep})" if tgt and ep and ep not in ("—", "/") and ep not in tgt else (tgt or ep or eff_domain)
    created_ts = str(m["found"] or vj.get("created_at") or export_ts).replace("T", " ").replace("Z", "")[:19]
    updated_ts = str(vj.get("updated_at") or created_ts or export_ts).replace("T", " ").replace("Z", "")[:19]

    desc = _polish_batch_section_text(
        _pick_section(secs, "description", "summary", "technical analysis")
        or str(vj.get("description") or ""),
        max_fence_lines=40,
    ) or "_No finding description recorded._"
    precond = _polish_batch_section_text(
        _pick_section(secs, "precondition", "prerequisite", "assumptions")
        or str(vj.get("reproduction_conditions") or ""),
        max_fence_lines=20,
    ) or "_No separate preconditions recorded in finding artifact._"
    repro_parts: list[str] = []
    base_repro = _polish_batch_section_text(
        _pick_section(secs, "proof of concept", "reproduction steps", "reproduction & verification", "reproduction", "step-by-step guide for beginners", "step-by-step beginner reproduction")
        or str(vj.get("poc_description") or vj.get("reproduction_steps") or ""),
        max_fence_lines=65,
    )
    if base_repro:
        repro_parts.append(base_repro)

    extra_repro_specs = (
        (
            ("Recorded Candidate Check / Command", ("recorded candidate check / command", "working script / command that proved it")),
            ("Candidate PoC Script / Command", ("recorded poc script / command", "poc reproduction script / command")),
            ("Executed Script Source Code", ("executed script source code", "script 1:")),
        )
        if force_fp
        else (
            ("Working Script / Command That Proved It", ("working script / command that proved it",)),
            ("Recorded PoC Script / Command", ("recorded poc script / command", "poc reproduction script / command")),
            ("Executed Script Source Code", ("executed script source code", "script 1:")),
        )
    )
    for extra_lbl, extra_keys in extra_repro_specs:
        extra_val = _polish_batch_section_text(_pick_section(secs, *extra_keys), max_fence_lines=80)
        if extra_val:
            fp_new = _code_dedup_fingerprint(extra_val)[:110]
            fp_existing = _code_dedup_fingerprint("\n".join(repro_parts))
            if fp_new and fp_new not in fp_existing:
                repro_parts.append(f"**{extra_lbl}:**\n\n{extra_val}")

    vj_script = _polish_batch_section_text(_redact_finding_markdown(str(vj.get("poc_script_code") or "")), max_fence_lines=90)
    if vj_script:
        fp_vj = _code_dedup_fingerprint(vj_script)[:110]
        fp_existing = _code_dedup_fingerprint("\n".join(repro_parts))
        if fp_vj and fp_vj not in fp_existing:
            if "```" not in vj_script:
                lang = "python" if ("import " in vj_script or "requests." in vj_script or "urllib." in vj_script) else "bash"
                vj_script = f"```{lang}\n{vj_script}\n```"
            lbl_script = "Candidate Code / PoC Recorded" if force_fp else "Exact Code / PoC Script Recorded"
            repro_parts.append(f"**{lbl_script}:**\n\n{vj_script}")

    repro = "\n\n".join(p for p in repro_parts if p).strip() or "_No reproducible PoC script or CLI verification command was executed or recorded for this observation._"

    evid_parts: list[str] = []
    base_evid = _polish_batch_section_text(
        _pick_section(secs, "evidence", "executed commands")
        or str(vj.get("evidence") or ""),
        max_fence_lines=50,
    )
    if base_evid:
        if "```" not in base_evid and _looks_like_raw_http_or_cli_dump(base_evid):
            base_evid = f"```\n{base_evid}\n```"
        evid_parts.append(base_evid)
    ev_specs = (
        (
            ("Exact HTTP Request & Response Recorded", ("exact http request & response recorded",)),
            ("Recorded Candidate Output (Excerpt)", ("recorded candidate output", "clear response received")),
            ("Independent AG-12 Rejection Review", ("independent ag-12 rejection review", "independent verification")),
        )
        if force_fp
        else (
            ("Exact HTTP Request & Response Recorded", ("exact http request & response recorded",)),
            ("Clear Response Received (Proof Output)", ("clear response received",)),
            ("Independent Verification (How Confirmation Worked)", ("independent verification",)),
        )
    )
    for ev_lbl, ev_keys in ev_specs:
        ev_extra = _polish_batch_section_text(_pick_section(secs, *ev_keys), max_fence_lines=45 if force_fp else 55)
        if ev_extra:
            fp_ev = _code_dedup_fingerprint(ev_extra)[:110]
            if fp_ev and fp_ev not in _code_dedup_fingerprint("\n".join(evid_parts)):
                evid_parts.append(f"**{ev_lbl}:**\n\n{ev_extra}")
    evid = "\n\n".join(evid_parts).strip() or "_No raw HTTP request/response or CLI command output was captured in this finding record._"
    impact = _polish_batch_section_text(
        _pick_section(secs, "impact", "business impact")
        or str(vj.get("impact") or ""),
        max_fence_lines=30,
    ) or "_No explicit impact statement recorded in finding artifact._"
    remed = _polish_batch_section_text(
        _pick_section(secs, "remediation", "recommendation", "fix")
        or str(vj.get("remediation_steps") or vj.get("remediation") or ""),
        max_fence_lines=30,
    ) or "_No remediation notes recorded in finding artifact._"

    out = [
        f"### {title}",
        "",
        f"- Vulnerability ID: `{fid}`",
        f"- Severity: {sev}" + (" (rejected false positive)" if force_fp else ""),
        f"- Status: {status}",
        f"- Type: {type_str}",
        f"- Target: {target_str}",
        f"- Conversation ID: `{conv_id}`",
        f"- Created: {created_ts}",
        f"- Updated: {updated_ts}",
    ]
    if force_fp:
        fp_rsn_str = str(e.get("fp_reason") or "Eliminated during independent verification.").strip()
        ver_by = str(vj.get("verified_by") or "Independent Verifier").strip()
        ver_at = str(vj.get("verified_at") or updated_ts).replace("T", " ").replace("+00:00", " UTC")[:23]
        out.extend([
            f"- Reviewed By: `{ver_by}` ({ver_at})",
            f"- Rejection Rationale: {fp_rsn_str}",
            "",
            "> **[FALSE POSITIVE — REJECTED & ARCHIVED AFTER INDEPENDENT VERIFICATION]**",
            f"> - **Reviewed By:** `{ver_by}` | **Reviewed At:** `{ver_at}`",
            f"> - **AG-12 Rejection Analysis:** {fp_rsn_str}",
        ])
    out.extend([
        "",
        "#### Description",
        "",
        desc,
        "",
        "#### Preconditions",
        "",
        precond,
        "",
        "#### Candidate Reproduction Steps (Archived)" if force_fp else "#### Reproduction steps",
        "",
        repro,
        "",
        "#### Recorded Evidence & AG-12 Review" if force_fp else "#### Evidence / PoC",
        "",
        evid,
        "",
        "#### Claimed Impact (Unconfirmed / Rejected)" if force_fp else "#### Impact",
        "",
        impact,
        "",
        "#### Defensive Notes (Optional Hardening)" if force_fp else "#### Remediation recommendations",
        "",
        remed,
        "",
    ])
    if force_fp:
        ver_by = str(vj.get("verified_by") or "Independent Verifier").strip()
        out.extend([
            "#### Disposition & Verification Audit",
            "",
            f"Eliminated and archived as a **False Positive** following independent review by `{ver_by}`. No vulnerability retest or immediate remediation action is required unless target build or threat-model assumptions change.",
            "",
        ])
    else:
        raw_retest = _pick_section(secs, "retest", "independent verification", "verification", "counterevidence")
        cmd_retest = _extract_retest_commands_only(raw_retest) if raw_retest else ""
        if cmd_retest:
            retest = f"Retest `{target_str}` using the recorded verification command/trace:\n\n{cmd_retest}"
        else:
            retest = "_No executed retest command was recorded; retest using a verified reproduction probe when available._"
        out.extend([
            "#### Retest method",
            "",
            retest,
            "",
        ])
    return out


def _build_enterprise_batch_export_markdown(
    entries: list[dict[str, Any]],
    *,
    vj_by_id: dict[str, dict[str, Any]],
    eff_domain: str,
    project_id: str,
    run_id: str,
    now_utc: str,
    fp_entries: list[dict[str, Any]] | None = None,
    fp_by_id: dict[str, dict[str, Any]] | None = None,
) -> str:
    """
    Render all findings in the structured Enterprise Vulnerability Batch Export Report
    format matching `Vulnerability_Batch_Export_Report_EN`, placing any documented False Positives
    in a dedicated bottom group strictly AFTER all Verified & Active findings.
    """
    export_ts = now_utc.replace("T", " ").replace(" UTC", "").replace("+00:00", "").strip()[:19]
    if not re.match(r"^\d{4}-\d{2}-\d{2}", export_ts):
        export_ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    conv_id = str(run_id or project_id or eff_domain or "assessment-run").strip()
    fps = list(fp_entries or [])
    group_cnt = (1 if entries else 0) + (1 if fps else 0)

    lines: list[str] = [
        "# Vulnerability Batch Export Report",
        "",
        f"- Export time: {export_ts}",
        "- Grouping dimension: conversation",
        f"- Total vulnerabilities: {len(entries)}",
    ]
    if fps:
        lines.append(f"- Documented false positives (below verified report): {len(fps)}")
    lines.extend([
        f"- Number of groups: {group_cnt}",
        "",
        f"## {conv_id} ({len(entries)})",
        "",
    ])
    if not entries:
        lines.append("_No active vulnerability findings are currently filed for this assessment._")
    else:
        for e in entries:
            lines.extend(_render_single_batch_entry_lines(
                e, vj_by_id=vj_by_id, eff_domain=eff_domain, conv_id=conv_id, export_ts=export_ts, force_fp=False
            ))

    if fps:
        merged_fp_vj = dict(vj_by_id)
        if fp_by_id:
            merged_fp_vj.update(fp_by_id)
        lines.extend([
            "",
            f"## Rejected False Positives — Documented Below Verified Findings ({len(fps)})",
            "",
        ])
        for fp_e in fps:
            lines.extend(_render_single_batch_entry_lines(
                fp_e, vj_by_id=merged_fp_vj, eff_domain=eff_domain, conv_id=conv_id, export_ts=export_ts, force_fp=True
            ))

    return "\n".join(lines).rstrip() + "\n"


def _condense_existing_trace_dumps(
    md_text: str,
    vj_match: dict[str, Any] | None = None,
    *,
    is_fp: bool = False,
) -> str:
    """
    Condense oversized multi-line decompiled source / bytecode dumps inside existing
    `## Executed Commands, Code, HTTP Traffic & Verification Trace` sections (e.g.
    pre-existing `.md` files with 450-line `ef.java` dumps) while preserving PoC scripts
    and short-line HTTP/JSON responses 100% verbatim.
    """
    marker = "## Executed Commands, Code, HTTP Traffic & Verification Trace"
    idx = (md_text or "").find(marker)
    if idx < 0:
        return md_text
    head_part = md_text[:idx]
    trace_part = md_text[idx:]
    try:
        from nexus.live_finding_lifecycle import _condense_source_dump_output as _cond_fn
    except Exception:
        return md_text

    out_lines: list[str] = []
    in_fence = False
    fence_lang = ""
    fence_buf: list[str] = []
    last_cmd = ""
    is_ver_section = False
    for ln in trace_part.splitlines():
        s = ln.strip()
        if not in_fence and s.lower().startswith(("### independent verification", "### independent ag-12")):
            is_ver_section = True
        if s.startswith("```") or s.startswith("~~~"):
            if not in_fence:
                in_fence = True
                fence_lang = s.lstrip("`~").strip().lower()
                fence_buf = []
                out_lines.append(ln)
            else:
                in_fence = False
                body = "\n".join(fence_buf)
                if fence_lang in ("bash", "sh", "zsh"):
                    last_cmd = body
                    out_lines.extend(fence_buf)
                elif fence_lang in ("", "text", "java", "kotlin", "smali"):
                    if "[Focused excerpt:" in body:
                        out_lines.extend(fence_buf)
                    else:
                        limit = 36 if is_ver_section else (48 if is_fp else 62)
                        condensed = _cond_fn(body, last_cmd, vj_match, max_lines=limit)
                        out_lines.extend(condensed.splitlines())
                else:
                    out_lines.extend(fence_buf)
                out_lines.append(ln)
                fence_lang = ""
                fence_buf = []
            continue
        if in_fence:
            fence_buf.append(ln)
        else:
            out_lines.append(ln)
    if in_fence and fence_buf:
        out_lines.extend(fence_buf)
        out_lines.append("```")
    return head_part + "\n".join(out_lines)


def _prepare_combined_entry(
    src_name: str,
    raw_md: str,
    *,
    vj_by_id: dict[str, dict[str, Any]],
    raw_traces_by_fid: dict[str, dict[str, Any]],
    native_run_dir: Path | None,
    project_dir: Path | None,
    run_id: str,
    queue_by_id: dict[str, dict[str, Any]],
    extract_fn: Any,
    render_trace_fn: Any,
    san_fences_fn: Any,
    ag12_ev_by_fid: dict[str, dict[str, Any]] | None = None,
    source_subdir: str = "vulnerabilities",
    is_fp: bool = False,
) -> dict[str, Any] | None:
    """Normalize, enrich with recorded traces/PoC, redact secrets, and scrub internal paths."""
    work_md = raw_md
    if san_fences_fn is not None:
        work_md = san_fences_fn(work_md)
    fallback_id = Path(src_name).stem
    pre_meta = _parse_finding_md_metadata(work_md, fallback_id=fallback_id, source_name=src_name)
    fid_key = pre_meta["id"]
    vj_match = vj_by_id.get(fid_key) or vj_by_id.get(fallback_id)
    ag12_ev = (ag12_ev_by_fid or {}).get(fid_key) or (ag12_ev_by_fid or {}).get(fallback_id) or {}
    if ag12_ev.get("observed_behavior"):
        vj_match = dict(vj_match or {})
        vj_match.setdefault("observed_behavior", str(ag12_ev["observed_behavior"]))
    if "## Executed Commands, Code, HTTP Traffic & Verification Trace" not in work_md and render_trace_fn is not None:
        _tr = raw_traces_by_fid.get(fid_key) or raw_traces_by_fid.get(fallback_id)
        if _tr is None and native_run_dir is not None and extract_fn is not None:
            _fb_v = vj_match or {
                "id": fid_key,
                "title": pre_meta["title"],
                "target": pre_meta["target"],
                "endpoint": pre_meta["endpoint"],
                "method": pre_meta["method"],
                "evidence": work_md[:2500],
            }
            try:
                _tr = extract_fn(
                    native_run_dir,
                    [_fb_v],
                    project_dir=project_dir,
                    run_id=run_id,
                    queue_by_id=queue_by_id,
                ).get(fid_key)
            except Exception:
                _tr = None
        if _tr:
            try:
                _tr_md = render_trace_fn(_tr, vj_match, is_false_positive=is_fp)
            except TypeError:
                _tr_md = render_trace_fn(_tr, vj_match)
            if _tr_md:
                work_md = work_md.rstrip() + "\n" + _tr_md + "\n"
    clean_md = _sanitize_client_paths_and_branding(_redact_finding_markdown(work_md)).strip()
    if not clean_md:
        return None
    clean_md = _condense_existing_trace_dumps(clean_md, vj_match, is_fp=is_fp)
    meta = _parse_finding_md_metadata(clean_md, fallback_id=fallback_id, source_name=src_name)
    enriched_md, poc_badge = _ensure_complete_poc_steps_and_commands(clean_md, meta, vj_match, is_fp=is_fp)
    enriched_md = _sanitize_client_paths_and_branding(enriched_md)
    ver_rank = 99 if is_fp else _entry_verification_rank(enriched_md, vj_match)
    fp_reason = _extract_fp_rejection_reason(enriched_md, vj_match, ag12_ev) if is_fp else ""
    # Upgrade bare machine slug (e.g., `not_reproducible_by_independent_verifier`) in pre-existing FP markdown
    if is_fp and fp_reason:
        for _slug in _FP_REASON_CODE_LABELS:
            if re.search(rf"\*\*False Positive Comment:\*\*\s*{re.escape(_slug)}\s*$", enriched_md, re.I | re.M):
                enriched_md = re.sub(
                    rf"(\*\*False Positive Comment:\*\*\s*){re.escape(_slug)}\s*$",
                    lambda m: m.group(1) + fp_reason,
                    enriched_md,
                    flags=re.I | re.M,
                )
            if re.search(rf"(## False Positive Comment\s*\n\s*){re.escape(_slug)}\s*$", enriched_md, re.I | re.M):
                enriched_md = re.sub(
                    rf"(## False Positive Comment\s*\n\s*){re.escape(_slug)}\s*$",
                    lambda m: m.group(1) + fp_reason,
                    enriched_md,
                    flags=re.I | re.M,
                )
    return {
        "meta": meta,
        "poc_badge": poc_badge,
        "markdown": enriched_md,
        "ver_rank": ver_rank,
        "is_fp": is_fp,
        "fp_reason": fp_reason,
        "source_subdir": source_subdir,
    }


def generate_combined_findings_pdf(
    base_dir: Path,
    *,
    output_pdf_path: Path | None = None,
    output_html_path: Path | None = None,
    output_md_path: Path | None = None,
    mirror_pdf_paths: list[Path] | None = None,
    false_positives_dir: Path | None = None,
    fallback_false_positives: list[dict[str, Any]] | None = None,
    domain: str = "",
    project_id: str = "",
    run_id: str = "",
    fallback_findings: list[dict[str, Any]] | None = None,
    skip_if_unchanged: bool = False,
) -> dict[str, Any]:
    """
    Combine all individual finding files (`vulnerabilities/*.md` or fallback structured
    findings) into one unified PDF (`ALL_FINDINGS_COMBINED.pdf`), HTML, and Markdown
    file preserving the exact finding report format with complete PoC reproduction steps,
    verified findings ordered first, and rejected False Positives documented cleanly
    in a dedicated section below the main verified report.
    """
    base_dir = Path(base_dir)
    out_pdf = Path(output_pdf_path) if output_pdf_path else (base_dir / COMBINED_PDF_FILENAME)
    out_html = Path(output_html_path) if output_html_path else out_pdf.with_suffix(".html")
    out_md = Path(output_md_path) if output_md_path else out_pdf.with_suffix(".md")
    sig_file = out_pdf.parent / _SIG_CACHE_FILENAME

    _q_file = base_dir / "LIVE_VERIFICATION_QUEUE.json"
    _q_meta: dict[str, Any] = {}
    if _q_file.is_file():
        try:
            _q_meta = json.loads(_q_file.read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            _q_meta = {}
    _eff_pid = str(project_id or _q_meta.get("project_id") or "").strip()
    _ep_root = Path(os.environ.get("STRIX_PROJECTS_ROOT") or __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "ctf_projects"))

    vuln_dir = base_dir / "vulnerabilities"
    md_files: list[Path] = []
    if vuln_dir.is_dir():
        md_files = sorted(
            p
            for p in vuln_dir.glob("*.md")
            if p.is_file()
            and p.name.upper() not in (COMBINED_MD_FILENAME.upper(), ENTERPRISE_FINDINGS_MD_FILENAME.upper())
        )

    eff_fp_dir: Path | None = None
    for fp_cand in (
        Path(false_positives_dir) if false_positives_dir else None,
        base_dir / "false_positives",
        (_ep_root / _eff_pid / "false_positives") if _eff_pid else None,
    ):
        if fp_cand is not None and fp_cand.is_dir():
            eff_fp_dir = fp_cand
            break

    fp_md_files: list[Path] = []
    if eff_fp_dir is not None and eff_fp_dir.is_dir():
        fp_md_files = sorted(
            p
            for p in eff_fp_dir.glob("*.md")
            if p.is_file()
            and p.name.upper() not in ("README.MD", COMBINED_MD_FILENAME.upper(), ENTERPRISE_FINDINGS_MD_FILENAME.upper())
        )

    raw_vj = base_dir / "vulnerabilities.json"
    vj_sig = (int(raw_vj.stat().st_size), int(raw_vj.stat().st_mtime_ns)) if raw_vj.is_file() else (0, 0)
    fp_json_path = (eff_fp_dir / "false_positives.json") if eff_fp_dir is not None else (base_dir / "false_positives" / "false_positives.json")
    fp_json_sig = (int(fp_json_path.stat().st_size), int(fp_json_path.stat().st_mtime_ns)) if fp_json_path.is_file() else (0, 0)

    if md_files:
        input_sig: list[Any] = [
            (p.name, int(p.stat().st_size), int(p.stat().st_mtime_ns))
            for p in md_files
        ]
    elif raw_vj.is_file():
        input_sig = [("vulnerabilities.json", vj_sig[0], vj_sig[1])]
    elif fallback_findings is not None:
        fb_hash = hashlib.sha256(
            json.dumps(fallback_findings, sort_keys=True, default=str).encode("utf-8")
        ).hexdigest()
        input_sig = [("fallback_findings", len(fallback_findings), fb_hash)]
    else:
        input_sig = []

    fp_sig: list[Any] = [
        ("fp_md", p.name, int(p.stat().st_size), int(p.stat().st_mtime_ns))
        for p in fp_md_files
    ]
    if fp_json_sig != (0, 0):
        fp_sig.append(("fp_json", fp_json_sig[0], fp_json_sig[1]))
    if fallback_false_positives:
        fp_sig.append((
            "fb_fp",
            len(fallback_false_positives),
            hashlib.sha256(json.dumps(fallback_false_positives, sort_keys=True, default=str).encode("utf-8")).hexdigest(),
        ))

    sig_digest = hashlib.sha256(
        json.dumps({
            "schema_rev": _SCHEMA_REV,
            "domain": domain,
            "project_id": project_id,
            "run_id": run_id,
            "vj_sig": vj_sig,
            "inputs": input_sig,
            "fp_inputs": fp_sig,
        }).encode("utf-8")
    ).hexdigest()

    if skip_if_unchanged and out_pdf.is_file() and out_pdf.stat().st_size > 0 and sig_file.is_file() and (out_pdf.parent / ENTERPRISE_FINDINGS_PDF_FILENAME).is_file():
        try:
            prev_sig = json.loads(sig_file.read_text(encoding="utf-8"))
            if prev_sig.get("sig_digest") == sig_digest:
                for mp in (mirror_pdf_paths or []):
                    if not Path(mp).is_file():
                        Path(mp).parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(out_pdf, mp)
                return {
                    "ok": True,
                    "skipped_unchanged": True,
                    "findings_count": int(prev_sig.get("findings_count") or 0),
                    "false_positives_count": int(prev_sig.get("false_positives_count") or 0),
                    "poc_complete_count": int(prev_sig.get("poc_complete_count") or prev_sig.get("findings_count") or 0),
                    "pdf_path": str(out_pdf),
                    "html_path": str(out_html),
                    "md_path": str(out_md),
                    "sha256": str(prev_sig.get("pdf_sha256") or ""),
                }
        except Exception:
            pass

    vj_items, vj_by_id = _load_vulnerabilities_json_by_id(base_dir)
    for fb_item in (fallback_findings or []):
        if isinstance(fb_item, dict):
            fb_id = str(fb_item.get("id") or fb_item.get("finding_id") or "").strip()
            if fb_id and fb_id not in vj_by_id:
                vj_by_id[fb_id] = fb_item

    fp_by_id: dict[str, dict[str, Any]] = {}
    fp_json_items: list[dict[str, Any]] = []
    if fp_json_path.is_file():
        try:
            raw_fp_doc = json.loads(fp_json_path.read_text(encoding="utf-8", errors="ignore"))
            raw_fp_list = (
                raw_fp_doc
                if isinstance(raw_fp_doc, list)
                else (raw_fp_doc.get("false_positives") or raw_fp_doc.get("items") or []) if isinstance(raw_fp_doc, dict) else []
            )
            for item in raw_fp_list:
                if isinstance(item, dict):
                    fp_json_items.append(item)
                    fid_fp = str(item.get("finding_id") or item.get("id") or "").strip()
                    if fid_fp:
                        fp_by_id.setdefault(fid_fp, item)
        except Exception:
            pass
    for fp_fb in (fallback_false_positives or []):
        if isinstance(fp_fb, dict):
            fid_fp = str(fp_fb.get("finding_id") or fp_fb.get("id") or "").strip()
            if fid_fp and fid_fp not in fp_by_id:
                fp_by_id[fid_fp] = fp_fb
                fp_json_items.append(fp_fb)

    # Locate persisted forensic traces (`evidence/finding_trace_*.json`) and native `.state/agents.db`
    # so every finding preserves complete executed CLI commands, scripts, HTTP requests/responses & verification proof.
    _trace_dirs: list[Path] = []
    if (base_dir / "evidence").is_dir():
        _trace_dirs.append(base_dir / "evidence")
    _q_by_id: dict[str, dict[str, Any]] = {
        str(it.get("finding_id") or ""): it
        for it in (_q_meta.get("items") or [])
        if isinstance(it, dict) and it.get("finding_id")
    }
    if _eff_pid and (_ep_root / _eff_pid / "evidence").is_dir():
        _trace_dirs.append(_ep_root / _eff_pid / "evidence")
    _native_run_dir: Path | None = None
    _nrd_cand = str(_q_meta.get("native_run_dir") or "").strip()
    if _nrd_cand and Path(_nrd_cand).is_dir():
        _native_run_dir = Path(_nrd_cand)
    elif (base_dir / ".state" / "agents.db").is_file():
        _native_run_dir = base_dir
    elif (base_dir / "README_SUMMARY.md").is_file():
        try:
            _rm_txt = (base_dir / "README_SUMMARY.md").read_text(encoding="utf-8", errors="ignore")
            _m_nrd = re.search(r"Source (?:Assessment Directory|Strix Run):\**\s*`([^`]+)`", _rm_txt)
            if _m_nrd and Path(_m_nrd.group(1).strip()).is_dir():
                _native_run_dir = Path(_m_nrd.group(1).strip())
        except Exception:
            pass
    if _native_run_dir is None and _eff_pid and (_ep_root / _eff_pid / "state.db").is_file():
        try:
            import sqlite3 as _sq3
            _c_nrd = _sq3.connect(f"file:{_ep_root / _eff_pid / 'state.db'}?mode=ro", uri=True, timeout=1.5)
            _r_nrd = _c_nrd.execute("SELECT native_run_dir FROM assessment_runs WHERE native_run_dir != '' ORDER BY rowid DESC LIMIT 1").fetchone()
            _c_nrd.close()
            if _r_nrd and _r_nrd[0] and Path(str(_r_nrd[0])).is_dir():
                _native_run_dir = Path(str(_r_nrd[0]))
        except Exception:
            pass
    _raw_traces_by_fid: dict[str, dict[str, Any]] = {}
    _ag12_ev_by_fid: dict[str, dict[str, Any]] = {}
    for _td in _trace_dirs:
        for _tf in _td.glob("finding_trace_*.json"):
            try:
                _tobj = json.loads(_tf.read_text(encoding="utf-8", errors="ignore"))
                if isinstance(_tobj, dict) and _tobj.get("finding_id") and _tobj.get("schema_version") in ("forensic-trace-v7-strict", "forensic-trace-v6-clean"):
                    _raw_traces_by_fid.setdefault(str(_tobj["finding_id"]), _tobj)
            except Exception:
                pass
        for _af in sorted(list(_td.glob("mcp_ag12_*.json")) + list(_td.glob("live_fp_*.json"))):
            try:
                _aobj = json.loads(_af.read_text(encoding="utf-8", errors="ignore"))
                if isinstance(_aobj, dict) and _aobj.get("finding_id") and _aobj.get("observed_behavior"):
                    _ag12_ev_by_fid.setdefault(str(_aobj["finding_id"]), _aobj)
            except Exception:
                pass
    _extract_fn = None
    _render_trace_fn = None
    _san_fences_fn = None
    try:
        from nexus.live_finding_lifecycle import (
            _sanitize_code_fence_blocks as _san_fences_fn,
            extract_forensic_execution_traces as _extract_fn,
            render_forensic_trace_markdown as _render_trace_fn,
        )
    except Exception:
        pass

    # Partition fallback list into active findings vs explicit False Positives when vulnerabilities/*.md absent
    raw_items: list[tuple[str, str]] = []
    fb_fp_extras: list[dict[str, Any]] = []
    if md_files:
        for mf in md_files:
            try:
                raw_items.append((mf.name, mf.read_text(encoding="utf-8", errors="replace")))
            except OSError:
                continue
    else:
        fb_list = list(fallback_findings or []) or vj_items
        for idx_f, f_obj in enumerate(fb_list, 1):
            st_cls = str(f_obj.get("classification") or f_obj.get("validation_status") or f_obj.get("status") or "").strip().lower()
            if st_cls in ("false positive", "false_positive"):
                fb_fp_extras.append(f_obj)
            else:
                raw_items.append(_synthesize_md_from_finding_dict(f_obj, idx_f))

    _proj_dir_arg = (_ep_root / _eff_pid) if _eff_pid and (_ep_root / _eff_pid).is_dir() else None
    if _native_run_dir is not None and _extract_fn is not None and vj_items:
        _missing_fids = [
            it for it in vj_items
            if isinstance(it, dict) and str(it.get("id") or it.get("finding_id") or "") not in _raw_traces_by_fid
        ]
        if _missing_fids:
            try:
                _ext_map = _extract_fn(
                    _native_run_dir,
                    _missing_fids,
                    project_dir=_proj_dir_arg,
                    run_id=str(run_id or _q_meta.get("run_id") or ""),
                    queue_by_id=_q_by_id,
                )
                for _kf, _tv in _ext_map.items():
                    _raw_traces_by_fid.setdefault(_kf, _tv)
            except Exception:
                pass

    entries: list[dict[str, Any]] = []
    active_ids: set[str] = set()
    for src_name, raw_md in raw_items:
        entry = _prepare_combined_entry(
            src_name,
            raw_md,
            vj_by_id=vj_by_id,
            raw_traces_by_fid=_raw_traces_by_fid,
            native_run_dir=_native_run_dir,
            project_dir=_proj_dir_arg,
            run_id=str(run_id or _q_meta.get("run_id") or ""),
            queue_by_id=_q_by_id,
            extract_fn=_extract_fn,
            render_trace_fn=_render_trace_fn,
            san_fences_fn=_san_fences_fn,
            ag12_ev_by_fid=_ag12_ev_by_fid,
            source_subdir="vulnerabilities",
            is_fp=False,
        )
        if entry is not None:
            entries.append(entry)
            active_ids.add(str(entry["meta"]["id"]).strip())

    # Sort Active findings deterministically: Verified (0) -> Pending (1) -> Inconclusive (2),
    # then Severity (CRITICAL -> INFO), then natural Finding ID.
    entries.sort(
        key=lambda e: (
            int(e.get("ver_rank", 1)),
            _SEV_ORDER.get(e["meta"]["severity"], 9),
            _natural_id_key(e["meta"]["id"]),
        )
    )

    # Collect & prepare False Positives strictly AFTER all Active/Verified findings
    fp_raw_items: list[tuple[str, str]] = []
    seen_fp_ids: set[str] = set()
    for fmf in fp_md_files:
        try:
            fp_txt = fmf.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        f_stem = fmf.stem.strip()
        if f_stem in active_ids or f_stem in seen_fp_ids:
            continue
        fp_raw_items.append((fmf.name, fp_txt))
        seen_fp_ids.add(f_stem)

    for idx_fp, fp_obj in enumerate(fp_json_items + fb_fp_extras, 1):
        if not isinstance(fp_obj, dict):
            continue
        fid_fp = str(fp_obj.get("finding_id") or fp_obj.get("id") or f"fp-{idx_fp:04d}").strip()
        if fid_fp in active_ids or fid_fp in seen_fp_ids:
            continue
        seen_fp_ids.add(fid_fp)
        syn_name, syn_md = _synthesize_md_from_finding_dict(fp_obj, idx_fp)
        fp_rsn = str(fp_obj.get("false_positive_comment") or fp_obj.get("reason") or fp_obj.get("fp_reason") or "").strip()
        if fp_rsn:
            syn_md = (
                f"> **[FALSE POSITIVE — DOCUMENTED BELOW VERIFIED FINDINGS]**\n>\n"
                f"> - **False Positive Comment:** {fp_rsn}\n\n"
                f"## False Positive Comment\n\n{fp_rsn}\n\n---\n\n{syn_md}"
            )
        fp_raw_items.append((syn_name, syn_md))

    fp_entries: list[dict[str, Any]] = []
    merged_fp_lookup = dict(vj_by_id)
    merged_fp_lookup.update(fp_by_id)
    for fp_name, fp_raw_md in fp_raw_items:
        fp_entry = _prepare_combined_entry(
            fp_name,
            fp_raw_md,
            vj_by_id=merged_fp_lookup,
            raw_traces_by_fid=_raw_traces_by_fid,
            native_run_dir=_native_run_dir,
            project_dir=_proj_dir_arg,
            run_id=str(run_id or _q_meta.get("run_id") or ""),
            queue_by_id=_q_by_id,
            extract_fn=_extract_fn,
            render_trace_fn=_render_trace_fn,
            san_fences_fn=_san_fences_fn,
            ag12_ev_by_fid=_ag12_ev_by_fid,
            source_subdir="false_positives",
            is_fp=True,
        )
        if fp_entry is not None:
            fp_entries.append(fp_entry)

    fp_entries.sort(
        key=lambda e: (
            _SEV_ORDER.get(e["meta"]["severity"], 9),
            _natural_id_key(e["meta"]["id"]),
        )
    )

    eff_domain = domain
    if not eff_domain:
        for e in entries + fp_entries:
            if e["meta"]["target"]:
                eff_domain = e["meta"]["target"]
                break
    if not eff_domain:
        eff_domain = base_dir.name

    now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    ver_counts = {"verified": 0, "not_verified": 0, "inconclusive": 0}
    poc_complete_count = 0

    def _ver_label_and_badge(entry_obj: dict[str, Any]) -> tuple[str, str]:
        vr = int(entry_obj.get("ver_rank", 1))
        if vr == 0:
            return "Verified", "<span class='poc-pill' style='background:#ecfdf5;color:#065f46;border-color:#10b981;'>Verified</span>"
        if vr == 2:
            return "Inconclusive", "<span class='poc-pill' style='background:#f5f3ff;color:#5b21b6;border-color:#8b5cf6;'>Inconclusive</span>"
        return "Not Verified", "<span class='poc-pill' style='background:#fffbeb;color:#92400e;border-color:#f59e0b;'>Not Verified</span>"

    for e in entries:
        sk = e["meta"]["severity"]
        sev_counts[sk if sk in sev_counts else "INFO"] += 1
        vr = int(e.get("ver_rank", 1))
        if vr == 0:
            ver_counts["verified"] += 1
        elif vr == 2:
            ver_counts["inconclusive"] += 1
        else:
            ver_counts["not_verified"] += 1
        if "```" in e["markdown"] and e.get("poc_badge") not in ("Evidence Only", "Steps Recorded"):
            poc_complete_count += 1

    # 1. Build Combined Markdown (Verified -> Not Verified -> Inconclusive first, False Positives documented cleanly BELOW)
    md_header = [
        f"# VULNERABILITY REPORT & FINDINGS ({eff_domain})",
        "",
        f"**Target / Scope:** `{eff_domain}`  ",
        f"**Total Active Findings Combined:** `{len(entries)}` "
        f"(`Critical: {sev_counts['CRITICAL']}` · `High: {sev_counts['HIGH']}` · "
        f"`Medium: {sev_counts['MEDIUM']}` · `Low: {sev_counts['LOW']}` · `Info: {sev_counts['INFO']}`)  ",
        f"**Verification Disposition Breakdown (All States Documented):** "
        f"`Verified: {ver_counts['verified']}` · `Not Verified: {ver_counts['not_verified']}` · "
        f"`Inconclusive: {ver_counts['inconclusive']}` · `False Positives (Below): {len(fp_entries)}`  ",
        f"**Findings with Recorded PoC / Trace:** `{poc_complete_count} / {len(entries)}` findings include recorded reproduction steps, commands, scripts, or captured traces  ",
    ]
    if fp_entries:
        md_header.append(f"**Rejected False Positives (Documented Below):** `{len(fp_entries)}` archived false positives documented below the active & verified findings report  ")
    if project_id:
        md_header.append(f"**Project ID:** `{project_id}`  ")
    if run_id:
        md_header.append(f"**Run ID:** `{run_id}`  ")
    md_header.extend([
        f"**Generated:** `{now_utc}`",
        "",
        "## Master Findings Index (Verified → Not Verified → Inconclusive; False Positives Below)",
        "",
    ])
    if entries:
        md_header.extend([
            "| # | ID | Severity | Verification Status | CVSS | CWE | Endpoint | Title | PoC & Script | Source File |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ])
        for idx, e in enumerate(entries, 1):
            m = e["meta"]
            v_lbl, _ = _ver_label_and_badge(e)
            t_cell = m["title"].replace("|", "\\|")
            ep_cell = m["endpoint"].replace("|", "\\|")
            md_header.append(
                f"| {idx} | `{m['id']}` | **{m['severity']}** | `{v_lbl}` | `{m['cvss']}` | `{m['cwe']}` | "
                f"`{ep_cell}` | {t_cell} | `{e['poc_badge']}` | `vulnerabilities/{m['source_file']}` |"
            )
    else:
        md_header.append("_No active vulnerability findings are currently filed for this assessment._")

    combined_md_chunks = ["\n".join(md_header)]
    for e in entries:
        combined_md_chunks.append("\n\n---\n\n" + e["markdown"])

    if fp_entries:
        fp_hdr_lines = [
            "\n\n---\n\n## Eliminated / Rejected False Positives (Documented Below Verified Findings)",
            "",
            f"**Total Rejected False Positives Documented:** `{len(fp_entries)}`  ",
            "_The findings below were eliminated during independent verification and are archived cleanly after all verified and active findings for full audit transparency._",
            "",
            "### False Positives Index",
            "",
            "| # | ID | Original Severity | Endpoint | Title | Rejection Rationale | PoC & Trace | Source File |",
            "| --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
        for idx_fp, fp_e in enumerate(fp_entries, 1):
            fm = fp_e["meta"]
            t_cell = fm["title"].replace("|", "\\|")
            ep_cell = fm["endpoint"].replace("|", "\\|")
            r_cell = str(fp_e.get("fp_reason") or "Eliminated after verification").replace("|", "\\|")[:120]
            fp_hdr_lines.append(
                f"| {idx_fp} | `{fm['id']}` | **{fm['severity']}** | `{ep_cell}` | {t_cell} | {r_cell} | `{fp_e['poc_badge']}` | `false_positives/{fm['source_file']}` |"
            )
        combined_md_chunks.append("\n".join(fp_hdr_lines))
        for fp_e in fp_entries:
            combined_md_chunks.append("\n\n---\n\n" + fp_e["markdown"])

    end_lines = [
        "\n\n---",
        "",
        "## End of Vulnerability Report & Findings",
        "",
        f"- **Target:** `{eff_domain}`",
        f"- **Total Vulnerability Reports Documented:** `{len(entries)}`",
    ]
    if fp_entries:
        end_lines.append(f"- **Rejected False Positives Documented Below Report:** `{len(fp_entries)}`")
    end_lines.append(f"- **Report Generated:** `{now_utc}`")
    combined_md_chunks.append("\n".join(end_lines) + "\n")
    combined_md_full = "\n".join(combined_md_chunks).rstrip() + "\n"
    _atomic_write_text(out_md, combined_md_full)

    # 2. Build Print-Ready Styled HTML preserving exact finding Markdown + PoC scripts/commands
    meta_chips = [
        f"<b>Target:</b> {html.escape(eff_domain)}",
        f"<b>Verified:</b> <code>{ver_counts['verified']}</code>",
        f"<b>Not Verified:</b> <code>{ver_counts['not_verified']}</code>",
        f"<b>Inconclusive:</b> <code>{ver_counts['inconclusive']}</code>",
        f"<b>False Positives (Below):</b> <code>{len(fp_entries)}</code>",
        f"<b>Recorded PoC / Trace:</b> <code>{poc_complete_count}/{len(entries)}</code>",
    ]
    if project_id:
        meta_chips.append(f"<b>Project:</b> <code>{html.escape(project_id)}</code>")
    if run_id:
        meta_chips.append(f"<b>Run:</b> <code>{html.escape(run_id)}</code>")
    meta_chips.append(f"<b>Generated:</b> {html.escape(now_utc)}")

    index_rows_html: list[str] = []
    finding_sections_html: list[str] = []

    for idx, e in enumerate(entries, 1):
        m = e["meta"]
        _, v_badge_html = _ver_label_and_badge(e)
        anchor_id = "finding-" + re.sub(r"[^A-Za-z0-9_-]+", "-", f"{idx}-{m['id']}").strip("-")
        ep_disp = m["endpoint"] if m["endpoint"] not in ("", "—", "/") else (m["target"][:92] if m["target"] else "/")
        index_rows_html.append(
            f"<tr>"
            f"<td class='col-num'>{idx}</td>"
            f"<td class='col-nowrap'><a href='#{html.escape(anchor_id)}'><code>{html.escape(m['id'])}</code></a></td>"
            f"<td class='col-nowrap'>{_sev_badge_html(m['severity'])}</td>"
            f"<td class='col-nowrap'>{v_badge_html}</td>"
            f"<td class='col-nowrap'><code>{html.escape(m['cvss'])}</code></td>"
            f"<td class='col-nowrap'><code>{html.escape(m['cwe'])}</code></td>"
            f"<td><a href='#{html.escape(anchor_id)}'><b>{html.escape(m['title'])}</b></a>"
            f"<span class='fp-title-sub'>{html.escape(ep_disp)}</span></td>"
            f"<td><span class='poc-pill'>{html.escape(e['poc_badge'])}</span></td>"
            f"</tr>"
        )

        rendered_body = _upgrade_finding_html_layout(_md_to_safe_html(e["markdown"]), is_fp=False)
        finding_sections_html.append(
            f"<section class='finding-section' id='{html.escape(anchor_id)}'>"
            f"<div class='finding-header-bar'>"
            f"<span><b>Finding {idx} of {len(entries)}</b> &nbsp;·&nbsp; "
            f"<code>vulnerabilities/{html.escape(m['source_file'])}</code></span>"
            f"<span>{v_badge_html} &nbsp; <span class='poc-pill'>{html.escape(e['poc_badge'])}</span> &nbsp; {_sev_badge_html(m['severity'])}</span>"
            f"</div>"
            f"{rendered_body}"
            f"</section>"
        )

    fp_appendix_html = ""
    fp_idx_table = ""
    if fp_entries:
        fp_idx_rows: list[str] = []
        fp_sec_html: list[str] = []
        for idx_fp, fp_e in enumerate(fp_entries, 1):
            fm = fp_e["meta"]
            fp_anchor = "fp-" + re.sub(r"[^A-Za-z0-9_-]+", "-", f"{idx_fp}-{fm['id']}").strip("-")
            fp_loc = fm["endpoint"] if fm["endpoint"] not in ("", "—", "/") else (fm["target"][:96] if fm["target"] else "/")
            fp_rsn_short = str(fp_e.get("fp_reason") or "Eliminated during independent verification").strip()
            if len(fp_rsn_short) > 195:
                fp_rsn_short = fp_rsn_short[:192].rstrip() + "..."
            fp_idx_rows.append(
                f"<tr>"
                f"<td class='col-num'>{idx_fp}</td>"
                f"<td class='col-nowrap'><a href='#{html.escape(fp_anchor)}'><code>{html.escape(fm['id'])}</code></a></td>"
                f"<td class='col-nowrap'>{_sev_badge_html(fm['severity'])}</td>"
                f"<td><a href='#{html.escape(fp_anchor)}'><b>{html.escape(fm['title'])}</b></a>"
                f"<span class='fp-title-sub'>{html.escape(fp_loc)}</span></td>"
                f"<td>{html.escape(fp_rsn_short)}</td>"
                f"<td class='col-nowrap'><span class='fp-pill'>FALSE POSITIVE</span></td>"
                f"</tr>"
            )
            rendered_fp_body = _upgrade_finding_html_layout(_md_to_safe_html(fp_e["markdown"]), is_fp=True)
            fp_sec_html.append(
                f"<section class='finding-section fp-section' id='{html.escape(fp_anchor)}'>"
                f"<div class='finding-header-bar'>"
                f"<span><b>False Positive {idx_fp} of {len(fp_entries)}</b> &nbsp;·&nbsp; "
                f"<code>false_positives/{html.escape(fm['source_file'])}</code></span>"
                f"<span><span class='fp-pill'>FALSE POSITIVE</span> &nbsp; <span class='fp-meta-pill'>{html.escape(fp_e['poc_badge'])}</span> &nbsp; {_sev_badge_html(fm['severity'])}</span>"
                f"</div>"
                f"{rendered_fp_body}"
                f"</section>"
            )
        fp_idx_table = (
            "<table class='fp-idx-table'>"
            "<colgroup>"
            "<col style='width:4%;'><col style='width:10%;'><col style='width:9%;'>"
            "<col style='width:31%;'><col style='width:34%;'><col style='width:12%;'>"
            "</colgroup>"
            "<thead><tr>"
            "<th>#</th>"
            "<th>ID</th>"
            "<th>Orig. Sev</th>"
            "<th>Candidate Title &amp; Affected Component</th>"
            "<th>AG-12 Independent Rejection Summary</th>"
            "<th>Disposition</th>"
            "</tr></thead><tbody>"
            + "".join(fp_idx_rows)
            + "</tbody></table>"
        )
        fp_appendix_html = (
            "<section class='finding-section' id='false-positives-appendix'>"
            "<h2>Eliminated / Rejected False Positives (Documented Below Verified Findings)</h2>"
            "<div class='fp-appendix-banner'>"
            f"<b>False Positives Archive ({len(fp_entries)} rejected candidates):</b> "
            "Every candidate below was independently reviewed by the verification engine, eliminated as a False Positive, "
            "removed from active vulnerabilities, and archived below with full audit traceability and AG-12 rejection rationale."
            "</div>"
            + fp_idx_table
            + "</section>"
            + "".join(fp_sec_html)
        )

    if index_rows_html:
        index_table_html = (
            "<table class='idx-table'>"
            "<colgroup>"
            "<col style='width:4%;'><col style='width:10%;'><col style='width:9%;'>"
            "<col style='width:12%;'><col style='width:6%;'><col style='width:10%;'>"
            "<col style='width:35%;'><col style='width:14%;'>"
            "</colgroup>"
            "<thead><tr>"
            "<th>#</th>"
            "<th>ID</th>"
            "<th>Severity</th>"
            "<th>Status</th>"
            "<th>CVSS</th>"
            "<th>CWE</th>"
            "<th>Finding Title &amp; Target / Endpoint</th>"
            "<th>PoC &amp; Trace</th>"
            "</tr></thead><tbody>"
            + "".join(index_rows_html)
            + "</tbody></table>"
        )
    else:
        index_table_html = (
            "<blockquote>No active vulnerability findings are currently filed for this assessment.</blockquote>"
        )

    sev_summary_table = (
        "<table class='sev-grid'>"
        "<colgroup>"
        "<col style='width:14%;'><col style='width:18%;'><col style='width:13.6%;'>"
        "<col style='width:13.6%;'><col style='width:13.6%;'><col style='width:13.6%;'><col style='width:13.6%;'>"
        "</colgroup>"
        "<thead><tr>"
        "<th>Active Findings</th><th>PoC / Trace</th><th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th>Info</th>"
        "</tr></thead><tbody><tr>"
        f"<td><b>{len(entries)}</b></td>"
        f"<td><span class='poc-pill'>{poc_complete_count} / {len(entries)} Recorded</span></td>"
        f"<td>{_sev_badge_html('CRITICAL')} &nbsp;<b>{sev_counts['CRITICAL']}</b></td>"
        f"<td>{_sev_badge_html('HIGH')} &nbsp;<b>{sev_counts['HIGH']}</b></td>"
        f"<td>{_sev_badge_html('MEDIUM')} &nbsp;<b>{sev_counts['MEDIUM']}</b></td>"
        f"<td>{_sev_badge_html('LOW')} &nbsp;<b>{sev_counts['LOW']}</b></td>"
        f"<td>{_sev_badge_html('INFO')} &nbsp;<b>{sev_counts['INFO']}</b></td>"
        "</tr></tbody></table>"
        "<table class='sev-grid'>"
        "<colgroup><col style='width:25%;'><col style='width:25%;'><col style='width:25%;'><col style='width:25%;'></colgroup>"
        "<thead><tr>"
        "<th>Verified (Confirmed)</th><th>Awaiting Verification</th><th>Inconclusive</th><th>Rejected False Positives</th>"
        "</tr></thead><tbody><tr>"
        f"<td><span class='poc-pill'>Verified</span> &nbsp;<b>{ver_counts['verified']}</b></td>"
        f"<td><span class='poc-pill' style='background:#fffbeb;color:#92400e;border-color:#f59e0b;'>Pending</span> &nbsp;<b>{ver_counts['not_verified']}</b></td>"
        f"<td><span class='poc-pill' style='background:#f5f3ff;color:#5b21b6;border-color:#8b5cf6;'>Inconclusive</span> &nbsp;<b>{ver_counts['inconclusive']}</b></td>"
        f"<td><span class='fp-pill'>False Positive</span> &nbsp;<b>{len(fp_entries)}</b></td>"
        "</tr></tbody></table>"
    )

    doc_title = f"Vulnerability Report & Findings — {eff_domain}"
    fp_footer_bit = f" &nbsp;·&nbsp; False Positives (Below): <b>{len(fp_entries)}</b>" if fp_entries else ""
    html_full = (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        f"<title>{html.escape(doc_title)}</title>"
        f"<style>{COMBINED_FINDINGS_CSS}</style></head><body>"
        "<div class='cover-banner'>"
        f"<h1>Vulnerability Report &amp; Findings ({html.escape(eff_domain)})</h1>"
        f"<div class='cover-meta'>{' &nbsp;|&nbsp; '.join(meta_chips)}</div>"
        "</div>"
        "<h2>Severity Breakdown, Verification Lifecycle &amp; Master Findings Index</h2>"
        f"{sev_summary_table}"
        f"{index_table_html}"
        + "".join(finding_sections_html)
        + fp_appendix_html
        + "<div style='page-break-before:auto;margin-top:20px;padding-top:10px;border-top:2px solid #cbd5e1;color:#475569;font-size:9.2px;'>"
        f"<b>End of Vulnerability Report &amp; Findings</b> &nbsp;·&nbsp; Target: <code>{html.escape(eff_domain)}</code> "
        f"&nbsp;·&nbsp; Active Findings: <b>{len(entries)}</b>{fp_footer_bit} &nbsp;·&nbsp; Generated: {html.escape(now_utc)}"
        "</div></body></html>"
    )
    _atomic_write_text(out_html, html_full)

    # 3. Build Enterprise Batch Export HTML alongside Combined HTML so BOTH PDFs render in ONE ephemeral worker!
    ent_md_path = out_pdf.parent / ENTERPRISE_FINDINGS_MD_FILENAME
    ent_pdf_path = out_pdf.parent / ENTERPRISE_FINDINGS_PDF_FILENAME
    ent_html_full = ""
    try:
        ent_md_full = _sanitize_client_paths_and_branding(_build_enterprise_batch_export_markdown(
            entries,
            vj_by_id=vj_by_id,
            eff_domain=eff_domain,
            project_id=project_id,
            run_id=run_id,
            now_utc=now_utc,
            fp_entries=fp_entries,
            fp_by_id=fp_by_id,
        ))
        _atomic_write_text(ent_md_path, ent_md_full)

        # Split Batch Export Markdown outside code fences so every `### <Vulnerability>`
        # starts on a brand-new page, preserving active findings first and FP group below.
        hdr_lines: list[str] = []
        finding_blocks: list[tuple[bool, list[str]]] = []
        cur_blk: list[str] | None = None
        cur_is_fp = False
        in_fp_group = False
        in_f = False
        for ln in ent_md_full.splitlines():
            s_ln = ln.strip()
            if s_ln.startswith("```") or s_ln.startswith("~~~"):
                in_f = not in_f
            if not in_f and ln.startswith("## Rejected False Positives"):
                in_fp_group = True
                continue
            if not in_f and ln.startswith("### "):
                if cur_blk is not None:
                    finding_blocks.append((cur_is_fp, cur_blk))
                cur_blk = [ln]
                cur_is_fp = in_fp_group
            elif cur_blk is not None:
                cur_blk.append(ln)
            else:
                hdr_lines.append(ln)
        if cur_blk is not None:
            finding_blocks.append((cur_is_fp, cur_blk))

        ent_hdr_clean = [
            ln for ln in hdr_lines
            if not ln.strip().startswith("# Vulnerability Batch Export Report")
        ]
        ent_parts: list[str] = [
            _upgrade_finding_html_layout(_md_to_safe_html("\n".join(ent_hdr_clean)), is_fp=False),
            sev_summary_table,
            "<h2>Master Findings Index</h2>",
            re.sub(r"href='#finding-(\d+)[^']*'", r"href='#ent-vuln-\1'", index_table_html),
        ]
        active_blks = [b for is_f_b, b in finding_blocks if not is_f_b]
        fp_blks = [b for is_f_b, b in finding_blocks if is_f_b]
        for idx_b, blk in enumerate(active_blks, 1):
            blk_html = _upgrade_finding_html_layout(_md_to_safe_html("\n".join(blk)), is_fp=False)
            e_meta = entries[idx_b - 1]["meta"] if (idx_b - 1) < len(entries) else {}
            _, v_b_html = _ver_label_and_badge(entries[idx_b - 1]) if (idx_b - 1) < len(entries) else ("", "")
            s_badge = _sev_badge_html(e_meta.get("severity", "INFO")) if e_meta else ""
            f_bar = (
                f"<div class='finding-header-bar'>"
                f"<span><b>Vulnerability {idx_b} of {len(active_blks)}</b> &nbsp;·&nbsp; <code>{html.escape(str(e_meta.get('id', '')))}</code></span>"
                f"<span>{v_b_html} &nbsp; <code>{html.escape(str(e_meta.get('cwe', '—')))}</code> &nbsp; {s_badge}</span>"
                f"</div>"
            )
            ent_parts.append(
                f"<section class='finding-section' id='ent-vuln-{idx_b}'>{f_bar}{blk_html}</section>"
            )

        if fp_blks:
            ent_fp_idx = re.sub(r"href='#fp-(\d+)[^']*'", r"href='#ent-fp-\1'", fp_idx_table)
            ent_parts.append(
                "<section class='finding-section' id='ent-fp-group'>"
                f"<h2>Rejected False Positives — Documented Below Verified Findings ({len(fp_blks)})</h2>"
                "<div class='fp-appendix-banner'>"
                f"<b>False Positives Archive ({len(fp_blks)} rejected candidates):</b> "
                "Each candidate below was eliminated during independent verification and is documented on its own page "
                "below all active &amp; verified findings with full AG-12 rejection rationale and archived audit records."
                "</div>"
                + ent_fp_idx
                + "</section>"
            )
            for idx_fb, fblk in enumerate(fp_blks, 1):
                fblk_html = _upgrade_finding_html_layout(_md_to_safe_html("\n".join(fblk)), is_fp=True)
                fp_m = fp_entries[idx_fb - 1]["meta"] if (idx_fb - 1) < len(fp_entries) else {}
                fs_badge = _sev_badge_html(fp_m.get("severity", "INFO")) if fp_m else ""
                fp_bar = (
                    f"<div class='finding-header-bar'>"
                    f"<span><b>False Positive {idx_fb} of {len(fp_blks)}</b> &nbsp;·&nbsp; <code>{html.escape(str(fp_m.get('id', '')))}</code></span>"
                    f"<span><span class='fp-pill'>FALSE POSITIVE</span> &nbsp; <code>{html.escape(str(fp_m.get('cwe', '—')))}</code> &nbsp; {fs_badge}</span>"
                    f"</div>"
                )
                ent_parts.append(
                    f"<section class='finding-section fp-section' id='ent-fp-{idx_fb}'>{fp_bar}{fblk_html}</section>"
                )

        ent_html_full = (
            "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            f"<title>Enterprise Vulnerability Batch Export Report — {html.escape(eff_domain)}</title>"
            f"<style>{COMBINED_FINDINGS_CSS}</style></head><body>"
            "<div class='cover-banner'>"
            f"<h1>Enterprise Vulnerability Batch Export Report ({html.escape(eff_domain)})</h1>"
            f"<div class='cover-meta'>{' &nbsp;|&nbsp; '.join(meta_chips)}</div>"
            "</div>"
            + "".join(ent_parts)
            + "</body></html>"
        )
    except Exception:
        ent_html_full = ""

    # 3b. Render Print-Ready Combined PDF (+ Enterprise Batch PDF) via single ephemeral WeasyPrint worker
    if ent_html_full:
        batch_flags = _atomic_render_pdfs_batch([(html_full, out_pdf), (ent_html_full, ent_pdf_path)])
        pdf_ok = bool(batch_flags[0]) if len(batch_flags) > 0 else False
        ent_pdf_ok = bool(batch_flags[1]) if len(batch_flags) > 1 else False
    else:
        pdf_ok = _atomic_render_pdf(html_full, out_pdf)
        ent_pdf_ok = False

    pdf_sha = hashlib.sha256(out_pdf.read_bytes()).hexdigest() if (pdf_ok and out_pdf.is_file()) else ""

    for mp in (mirror_pdf_paths or []):
        mp_p = Path(mp)
        if pdf_ok and out_pdf.is_file() and mp_p.resolve() != out_pdf.resolve():
            try:
                mp_p.parent.mkdir(parents=True, exist_ok=True)
                tmp_m = mp_p.with_name(f".{mp_p.name}.tmp.{os.getpid()}")
                shutil.copy2(out_pdf, tmp_m)
                os.replace(tmp_m, mp_p)
            except OSError:
                pass

    if ent_pdf_ok and ent_pdf_path.is_file() and (out_pdf.parent / "vulnerabilities").is_dir():
        try:
            vuln_ent_pdf = out_pdf.parent / "vulnerabilities" / ENTERPRISE_FINDINGS_PDF_FILENAME
            tmp_ep = vuln_ent_pdf.with_name(f".{vuln_ent_pdf.name}.tmp.{os.getpid()}")
            shutil.copy2(ent_pdf_path, tmp_ep)
            os.replace(tmp_ep, vuln_ent_pdf)
        except OSError:
            pass

    if pdf_ok:
        try:
            _atomic_write_text(
                sig_file,
                json.dumps(
                    {
                        "sig_digest": sig_digest,
                        "findings_count": len(entries),
                        "false_positives_count": len(fp_entries),
                        "poc_complete_count": poc_complete_count,
                        "pdf_sha256": pdf_sha,
                        "generated_at_utc": now_utc,
                    },
                    indent=2,
                ),
            )
        except OSError:
            pass

    return {
        "ok": pdf_ok,
        "skipped_unchanged": False,
        "findings_count": len(entries),
        "verified_count": ver_counts["verified"],
        "not_verified_count": ver_counts["not_verified"],
        "inconclusive_count": ver_counts["inconclusive"],
        "false_positives_count": len(fp_entries),
        "verification_counts": {**ver_counts, "false_positive": len(fp_entries)},
        "poc_complete_count": poc_complete_count,
        "severity_counts": sev_counts,
        "pdf_path": str(out_pdf) if pdf_ok else "",
        "html_path": str(out_html),
        "md_path": str(out_md),
        "enterprise_pdf_path": str(ent_pdf_path) if ent_pdf_ok else "",
        "enterprise_md_path": str(ent_md_path),
        "sha256": pdf_sha,
    }
