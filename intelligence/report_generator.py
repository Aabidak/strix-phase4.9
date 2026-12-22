#!/usr/bin/env python3
"""
Structured Educational Report Generator & Secret Redaction Guard (`intelligence/report_generator.py`).

Generates Markdown, HTML, and JSON educational challenge writeups and competition
summary reports with strict API-key, token, cookie, and raw CTF-flag redaction.
Every output passes through `assert_zero_live_secrets()` before returning/saving.
"""
from __future__ import annotations

import datetime
import html
import json
import re
from pathlib import Path
from typing import Any, Mapping, Sequence

# Secret / API-key / live-flag detection patterns
_API_KEY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("groq_key", re.compile(r"\bgsk_[A-Za-z0-9_-]{8,}")),
    ("gemini_key", re.compile(r"\bAIza[0-9A-Za-z_-]{12,}")),
    ("nvidia_key", re.compile(r"\bnvapi-[A-Za-z0-9_-]{8,}")),
    ("openrouter_key", re.compile(r"\bsk-or-v1-[A-Za-z0-9_-]{8,}")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{8,}")),
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}")),
    ("huggingface_key", re.compile(r"\bhf_[A-Za-z0-9_-]{8,}")),
    ("fireworks_key", re.compile(r"\bfw_[A-Za-z0-9_-]{8,}")),
    ("cerebras_key", re.compile(r"\bcsk-[A-Za-z0-9_-]{8,}")),
    ("github_token", re.compile(r"\bgh[po]_[A-Za-z0-9_-]{12,}")),
    ("xai_key", re.compile(r"\bxai-[A-Za-z0-9_-]{12,}")),
)

_LIVE_HEX_FLAG_RE = re.compile(r"CTF\{[a-z0-9_]+_[0-9a-f]{12,}\}", re.I)

_RAW_FLAG_RE = re.compile(
    r"\b(?:flag|CTF|FLAG|picoCTF|HTB|THM|DUCTF|CSAW|UIUCTF|SECCON)\{([^}\r\n]{2,128})\}"
)

_BEARER_RE = re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._\-+/=]{8,}")
_COOKIE_KV_RE = re.compile(r"(?i)(cookie\s*[:=]\s*)([^\r\n;\"']{8,})")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$", re.I)

_DEFENSIVE_TAKEAWAYS: dict[str, str] = {
    "web_exploitation": "Enforce server-side authorization, avoid exposing secrets in client bundles/debug headers, and verify JWT signatures and algorithms strictly.",
    "web_security": "Enforce server-side authorization, avoid exposing secrets in client bundles/debug headers, and validate untrusted inputs with parameterized APIs.",
    "api_security": "Authenticate every API endpoint, restrict introspection/schema exposure in production, and enforce object-level authorization.",
    "cryptography": "Use modern authenticated encryption (AES-GCM, ChaCha20-Poly1305) and RSA >= 2048-bit with OAEP rather than weak exponents, reused keys, or custom ciphers.",
    "digital_forensics": "Strip metadata and staging archives (`.git`, backups, temp files) before publishing artifacts and validate true file signatures.",
    "steganography": "Sanitize uploaded media metadata/chunks and re-encode untrusted image/audio files where covert channels pose a risk.",
    "reverse_engineering": "Never embed secrets or keys in binaries, bytecode, WASM data segments, or client JS — obfuscation is not access control.",
    "binary_analysis": "Compile binaries with Full RELRO, NX, PIE, and stack canaries, and avoid unbounded buffer or format-string sinks.",
    "binary_exploitation": "Compile binaries with Full RELRO, NX, PIE, and stack canaries, and replace unsafe C functions with bounds-checked APIs.",
    "network_analysis": "Protect traffic in transit with TLS 1.3 and never transmit credentials or tokens inside cleartext HTTP headers, URLs, or DNS labels.",
    "network_forensics": "Protect traffic in transit with TLS 1.3 and monitor egress logs for anomalous DNS label lengths or cleartext tokens.",
    "osint": "Audit public documents, photos, and datasets for EXIF GPS tags, author metadata, and accidental sensitive entity leakage.",
    "cloud_security": "Enforce least-privilege IAM policies (no wildcard `*` actions on `*` resources) and disable overly permissive workload metadata access.",
    "container_security": "Run containers non-root without privileged mode, pin base image digests, and inject secrets at runtime rather than Dockerfile ENV/ARG.",
    "ai_security": "Treat untrusted user/document input strictly as data separated from system instructions and validate model outputs before acting.",
    "programming_algorithmic": "Bound interpreter/parser loop iterations, memory sizes, and input complexity deterministically.",
    "miscellaneous": "Apply defense-in-depth across encoding, artifact publishing, and verification pipelines.",
}


def _mask_flag_match(match: re.Match[str]) -> str:
    full = match.group(0)
    inner = match.group(1)
    # Preserve already-masked flags (`ab***cd`)
    if "***" in inner or inner.upper().startswith("REDACTED"):
        return full
    prefix = full.split("{", 1)[0]
    if len(inner) <= 6:
        return f"{prefix}{{[REDACTED_FLAG]}}"
    return f"{prefix}{{{inner[:2]}***{inner[-2:]}}}"


def redact_sensitive_text(
    text: Any,
    *,
    extra_secrets: Sequence[str] = (),
    redact_flags: bool = True,
) -> str:
    """
    Redact API keys, bearer tokens, session cookies, explicit extra secrets, and
    optionally raw CTF flag values while preserving structure and SHA-256 digests.
    """
    s = str(text if text is not None else "")
    if not s:
        return ""
    for _name, rx in _API_KEY_PATTERNS:
        s = rx.sub("[REDACTED_API_KEY]", s)
    s = _BEARER_RE.sub(r"\1[REDACTED_TOKEN]", s)
    s = _COOKIE_KV_RE.sub(r"\1[REDACTED_COOKIE]", s)
    for sec in extra_secrets:
        if sec and isinstance(sec, str) and len(sec) >= 6:
            s = s.replace(sec, "[REDACTED_SECRET]")
    if redact_flags:
        s = _LIVE_HEX_FLAG_RE.sub("[REDACTED_FLAG]", s)
        s = _RAW_FLAG_RE.sub(_mask_flag_match, s)
    return s


def redact_structure(
    obj: Any,
    *,
    extra_secrets: Sequence[str] = (),
    redact_flags: bool = True,
) -> Any:
    """Recursively redact sensitive strings inside dicts/lists while keeping numbers & SHA-256s."""
    if isinstance(obj, str):
        if _SHA256_RE.fullmatch(obj.strip()):
            return obj.strip()
        return redact_sensitive_text(obj, extra_secrets=extra_secrets, redact_flags=redact_flags)
    if isinstance(obj, Mapping):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in ("api_key", "secret", "password", "session_cookie", "raw_flag", "expected_flag", "plaintext_flag"):
                out[str(k)] = "[REDACTED]"
            elif kl.endswith("_sha256") and isinstance(v, str) and _SHA256_RE.fullmatch(v.strip()):
                out[str(k)] = v.strip()
            else:
                out[str(k)] = redact_structure(v, extra_secrets=extra_secrets, redact_flags=redact_flags)
        return out
    if isinstance(obj, list):
        return [redact_structure(x, extra_secrets=extra_secrets, redact_flags=redact_flags) for x in obj]
    if isinstance(obj, tuple):
        return [redact_structure(x, extra_secrets=extra_secrets, redact_flags=redact_flags) for x in obj]
    return obj


def scan_for_live_secrets(text: str) -> list[dict[str, Any]]:
    """
    Scan text for unredacted API-key prefixes or live hex CTF flag literals.
    Returns findings containing rule name, offset, and masked preview only.
    """
    src = str(text or "")
    findings: list[dict[str, Any]] = []
    for name, rx in _API_KEY_PATTERNS:
        for m in rx.finditer(src):
            val = m.group(0)
            preview = f"{val[:4]}...{val[-2:]}" if len(val) > 8 else "[REDACTED]"
            findings.append({"rule": name, "offset": m.start(), "preview": preview})
    for m in _LIVE_HEX_FLAG_RE.finditer(src):
        val = m.group(0)
        findings.append(
            {
                "rule": "live_hex_ctf_flag",
                "offset": m.start(),
                "preview": f"{val[:6]}***{val[-3:]}",
            }
        )
    return findings


def assert_zero_live_secrets(text: str, *, context: str = "report") -> None:
    """Raise `ValueError` if any unredacted API key or live hex CTF flag appears."""
    findings = scan_for_live_secrets(text)
    if findings:
        rules = ", ".join(sorted({f["rule"] for f in findings}))
        raise ValueError(
            f"Secret-redaction guard blocked {context}: detected {len(findings)} potential live secret/flag match(es) [{rules}]."
        )


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _render_simple_html(title: str, body_markdown: str) -> str:
    """Render clean dark-theme standalone HTML with strict escaping."""
    escaped_title = html.escape(title)
    rows_html: list[str] = []
    in_table = False
    in_code = False
    code_buf: list[str] = []

    for line in body_markdown.splitlines():
        if line.startswith("```"):
            if in_code:
                rows_html.append(f"<pre><code>{html.escape(chr(10).join(code_buf))}</code></pre>")
                code_buf.clear()
                in_code = False
            else:
                if in_table:
                    rows_html.append("</tbody></table>")
                    in_table = False
                in_code = True
            continue
        if in_code:
            code_buf.append(line)
            continue
        if line.startswith("|") and line.endswith("|"):
            cells = [c.strip() for c in line.strip("|").split("|")]
            if all(re.fullmatch(r":?-+:?", c) for c in cells):
                continue
            if not in_table:
                rows_html.append("<table><thead><tr>" + "".join(f"<th>{html.escape(c)}</th>" for c in cells) + "</tr></thead><tbody>")
                in_table = True
            else:
                rows_html.append("<tr>" + "".join(f"<td>{html.escape(c)}</td>" for c in cells) + "</tr>")
            continue
        if in_table:
            rows_html.append("</tbody></table>")
            in_table = False
        if line.startswith("# "):
            rows_html.append(f"<h1>{html.escape(line[2:])}</h1>")
        elif line.startswith("## "):
            rows_html.append(f"<h2>{html.escape(line[3:])}</h2>")
        elif line.startswith("### "):
            rows_html.append(f"<h3>{html.escape(line[4:])}</h3>")
        elif line.startswith("- "):
            rows_html.append(f"<p class='li'>• {html.escape(line[2:])}</p>")
        elif line.strip():
            rows_html.append(f"<p>{html.escape(line)}</p>")

    if in_table:
        rows_html.append("</tbody></table>")
    if in_code and code_buf:
        rows_html.append(f"<pre><code>{html.escape(chr(10).join(code_buf))}</code></pre>")

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{escaped_title}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #0d1117; color: #e6edf3; margin: 24px; line-height: 1.5; }}
  h1, h2, h3 {{ color: #22d3ee; }}
  table {{ width: 100%; border-collapse: collapse; margin: 12px 0; font-size: 13px; }}
  th, td {{ border: 1px solid #263042; padding: 8px 10px; text-align: left; vertical-align: top; }}
  th {{ background: #161e2e; color: #67e8f9; }}
  tr:nth-child(even) {{ background: #111827; }}
  pre {{ background: #0b0f17; border: 1px solid #263042; padding: 12px; border-radius: 6px; overflow-x: auto; }}
  .li {{ margin: 4px 0 4px 12px; }}
</style>
</head>
<body>
{chr(10).join(rows_html)}
</body>
</html>
"""
    assert_zero_live_secrets(doc, context="html_report")
    return doc


def generate_challenge_writeup(
    result: Mapping[str, Any],
    *,
    format: str = "markdown",
    extra_secrets: Sequence[str] = (),
) -> str:
    """
    Generate a redacted educational challenge writeup in `markdown`, `html`, or `json`.
    Never exposes raw flags or API keys.
    """
    fmt = str(format or "markdown").strip().lower()
    safe = redact_structure(dict(result or {}), extra_secrets=extra_secrets, redact_flags=True)

    cid = str(safe.get("challenge_id") or "UNKNOWN")
    title = str(safe.get("title") or "Untitled CTF Challenge")
    cat = str(safe.get("category") or "miscellaneous")
    status = str(safe.get("status") or safe.get("verdict") or "NOT_TESTED")
    spec = str(safe.get("primary_specialist_id") or "CTF-00")
    elapsed = safe.get("elapsed_sec", 0.0)
    sha_fp = str(safe.get("verified_flag_sha256") or safe.get("flag_sha256") or "n/a")
    takeaway = _DEFENSIVE_TAKEAWAYS.get(cat.lower(), _DEFENSIVE_TAKEAWAYS["miscellaneous"])

    evidence_rows = safe.get("evidence") or safe.get("observations") or []
    methods = safe.get("working_methods") or safe.get("strategies_executed") or []
    valid_flags = safe.get("valid_flags") or []
    cand_flags = safe.get("candidate_flags") or []

    if fmt == "json":
        payload = {
            "report_type": "strix_ctf_challenge_writeup",
            "generated_at": _utc_now(),
            "challenge_id": cid,
            "title": title,
            "category": cat,
            "specialist_id": spec,
            "status": status,
            "elapsed_sec": elapsed,
            "verified_flag_sha256": sha_fp,
            "valid_flags_redacted": valid_flags,
            "candidate_flags_redacted": cand_flags,
            "methods": methods,
            "evidence_count": len(evidence_rows) if isinstance(evidence_rows, list) else 0,
            "defensive_takeaway": takeaway,
        }
        out = json.dumps(payload, indent=2) + "\n"
        assert_zero_live_secrets(out, context="challenge_writeup_json")
        return out

    lines = [
        f"# STRIX CTF Writeup — {title}",
        "",
        "## Overview",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Challenge ID | {cid} |",
        f"| Category | {cat} |",
        f"| Specialist | {spec} |",
        f"| Verification Status | {status} |",
        f"| Elapsed (s) | {elapsed} |",
        f"| Flag Fingerprint (SHA-256) | {sha_fp} |",
        f"| Generated | {_utc_now()} |",
        "",
        "## Verification Summary (Redacted)",
        "",
        "| Kind | Count | Masked Preview / Fingerprint |",
        "|---|---|---|",
        f"| Verified | {len(valid_flags)} | {sha_fp[:16] + '...' if len(sha_fp) >= 16 else sha_fp} |",
        f"| Candidates | {len(cand_flags)} | [MASKED_IN_WRITEUP] |",
        "",
        "## Methodology & Observations",
        "",
    ]
    if methods:
        for idx, m in enumerate(methods[:20], 1):
            desc = m.get("strategy", m) if isinstance(m, Mapping) else str(m)
            lines.append(f"- Step {idx}: {desc}")
    else:
        lines.append("- No solver steps recorded.")
    lines.extend(["", "## Defensive Learning Takeaway", "", takeaway, ""])
    md = redact_sensitive_text("\n".join(lines), extra_secrets=extra_secrets, redact_flags=True)
    assert_zero_live_secrets(md, context="challenge_writeup_markdown")

    if fmt == "html":
        return _render_simple_html(f"STRIX CTF Writeup — {title}", md)
    return md


def save_challenge_writeup(
    result: Mapping[str, Any],
    out_dir: str | Path,
    *,
    stem: str = "",
    extra_secrets: Sequence[str] = (),
) -> dict[str, str]:
    """Save redacted Markdown, HTML, and JSON writeup bundle."""
    target_dir = Path(out_dir).expanduser().resolve()
    target_dir.mkdir(parents=True, exist_ok=True)
    raw_stem = stem or str(result.get("challenge_id") or "challenge")
    safe_stem = re.sub(r"[^A-Za-z0-9._-]+", "_", raw_stem).strip("._-") or "challenge"
    paths: dict[str, str] = {}
    for fmt, ext in (("markdown", ".md"), ("html", ".html"), ("json", ".json")):
        content = generate_challenge_writeup(result, format=fmt, extra_secrets=extra_secrets)
        p = target_dir / f"{safe_stem}{ext}"
        p.write_text(content, encoding="utf-8")
        paths[fmt] = str(p)
    return paths


def generate_competition_summary(
    competition_data: Mapping[str, Any],
    *,
    format: str = "markdown",
    extra_secrets: Sequence[str] = (),
) -> str:
    """
    Generate a redacted competition/benchmark summary report in `markdown`, `html`, or `json`.
    """
    fmt = str(format or "markdown").strip().lower()
    safe = redact_structure(dict(competition_data or {}), extra_secrets=extra_secrets, redact_flags=True)
    comp_id = str(safe.get("competition_id") or safe.get("suite_name") or "STRIX-CTF-RUN")
    summary = safe.get("summary") if isinstance(safe.get("summary"), Mapping) else safe
    by_cat = safe.get("by_category") or summary.get("by_category") or {}
    by_diff = safe.get("by_difficulty") or summary.get("by_difficulty") or {}
    challenges = safe.get("challenges") or safe.get("results") or []

    if fmt == "json":
        payload = {
            "report_type": "strix_ctf_competition_summary",
            "generated_at": _utc_now(),
            "competition_id": comp_id,
            "summary": summary,
            "by_category": by_cat,
            "by_difficulty": by_diff,
            "challenge_count": len(challenges) if isinstance(challenges, list) else 0,
        }
        out = json.dumps(payload, indent=2) + "\n"
        assert_zero_live_secrets(out, context="competition_summary_json")
        return out

    lines = [
        f"# STRIX CTF Competition Summary — {comp_id}",
        "",
        "## Headline Metrics",
        "",
        "| Metric | Value |",
        "|---|---|",
    ]
    for k in ("attempted", "total_cases", "verified", "passed", "candidate", "unresolved", "failed", "false_positive_verified", "elapsed_sec", "throughput_per_min"):
        if k in summary and summary[k] is not None:
            lines.append(f"| {k} | {summary[k]} |")
    lines.extend(["", "## Breakdown by Category", "", "| Category | Total | Verified | Failed / Unresolved |", "|---|---|---|---|"])
    if isinstance(by_cat, Mapping) and by_cat:
        for cat, stats in sorted(by_cat.items()):
            if isinstance(stats, Mapping):
                tot = stats.get("total", stats.get("attempted", 0))
                ver = stats.get("verified", stats.get("passed", 0))
                unr = stats.get("unresolved", 0) + stats.get("failed", 0)
                lines.append(f"| {cat} | {tot} | {ver} | {unr} |")
    else:
        lines.append("| n/a | 0 | 0 | 0 |")
    if isinstance(by_diff, Mapping) and by_diff:
        lines.extend(["", "## Breakdown by Difficulty", "", "| Difficulty | Total | Verified |", "|---|---|---|"])
        for diff, stats in sorted(by_diff.items()):
            if isinstance(stats, Mapping):
                tot = stats.get("total", stats.get("attempted", 0))
                ver = stats.get("verified", stats.get("passed", 0))
                lines.append(f"| {diff} | {tot} | {ver} |")

    lines.extend(["", f"_Generated by STRIX CTF report_generator at {_utc_now()}. All secrets and raw flags redacted._", ""])
    md = redact_sensitive_text("\n".join(lines), extra_secrets=extra_secrets, redact_flags=True)
    assert_zero_live_secrets(md, context="competition_summary_markdown")

    if fmt == "html":
        return _render_simple_html(f"STRIX CTF Competition Summary — {comp_id}", md)
    return md


def save_competition_summary(
    competition_data: Mapping[str, Any],
    out_dir: str | Path,
    *,
    stem: str = "competition_summary",
    extra_secrets: Sequence[str] = (),
) -> dict[str, str]:
    target_dir = Path(out_dir).expanduser().resolve()
    target_dir.mkdir(parents=True, exist_ok=True)
    safe_stem = re.sub(r"[^A-Za-z0-9._-]+", "_", stem).strip("._-") or "competition_summary"
    paths: dict[str, str] = {}
    for fmt, ext in (("markdown", ".md"), ("html", ".html"), ("json", ".json")):
        content = generate_competition_summary(competition_data, format=fmt, extra_secrets=extra_secrets)
        p = target_dir / f"{safe_stem}{ext}"
        p.write_text(content, encoding="utf-8")
        paths[fmt] = str(p)
    return paths


__all__ = [
    "assert_zero_live_secrets",
    "generate_challenge_writeup",
    "generate_competition_summary",
    "redact_sensitive_text",
    "redact_structure",
    "save_challenge_writeup",
    "save_competition_summary",
    "scan_for_live_secrets",
]
