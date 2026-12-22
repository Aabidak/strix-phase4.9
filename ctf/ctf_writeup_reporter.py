#!/usr/bin/env python3
"""
STRIX Phase 4.9 — Structured CTF Writeup & Evidence Reporter (`ctf/ctf_writeup_reporter.py`).

Generates cleanly formatted, aligned Markdown (.md), JSON (.json), and HTML (.html)
CTF challenge writeups recording:
  - Challenge overview, category, specialist, and artifact SHA-256 fingerprints
  - Complete strategy & tool execution log
  - Exact working method / transformation chain / reproducible script or command
  - Verified flag proof table
  - Defensive learning takeaway for students
"""
from __future__ import annotations

import datetime
import hashlib
import html
import json
from pathlib import Path
from typing import Any

_DEFENSIVE_TAKEAWAYS: dict[str, str] = {
    "web_exploitation": "Never expose debug headers, source comments, backup files, or sensitive secrets in client-side JS/HTML; validate JWT signatures & algorithms strictly server-side.",
    "cryptography": "Avoid classical ciphers, homegrown XOR schemes, small RSA public exponents without OAEP padding, or closely spaced primes; always use vetted modern algorithms (AES-GCM, ChaCha20-Poly1305, RSA-OAEP >= 2048-bit).",
    "digital_forensics": "Sanitize file metadata, remove staging/backup archives and `.git` directories before publishing artifacts, and validate file magic bytes server-side.",
    "steganography": "Strip EXIF/PNG text chunks and re-encode untrusted uploaded media through a safe image pipeline when metadata or covert channels pose a risk.",
    "reverse_engineering": "Never embed hardcoded credentials, API keys, or secrets inside compiled binaries, bytecode, or client-side scripts — obfuscation is not encryption.",
    "binary_exploitation": "Always compile production binaries with Full RELRO, Stack Canaries, NX, and PIE enabled, and replace unsafe C functions (`gets`, `strcpy`, `sprintf`) with bounds-checked alternatives.",
    "network_analysis": "Encrypt all sensitive application traffic in transit with TLS 1.3 and avoid leaking tokens, credentials, or secrets in URLs, cleartext HTTP headers, or DNS labels.",
    "osint": "Audit public documents, images, and repositories for embedded author tags, GPS EXIF coordinates, and accidental credential commits before release.",
    "linux_system": "Apply least privilege on scripts, cron jobs, SUID binaries, and configuration files; audit file permissions regularly.",
    "programming_algorithmic": "Validate input boundaries, prevent algorithmic complexity abuse, and use deterministic parsing.",
    "miscellaneous": "Apply defense-in-depth across encoding, configuration, and artifact publication pipelines.",
}


def _file_sha256(path_str: str) -> str:
    try:
        p = Path(path_str)
        if p.is_file():
            return hashlib.sha256(p.read_bytes()).hexdigest()
    except Exception:
        pass
    return "n/a"


def render_ctf_writeup_markdown(result: dict[str, Any]) -> str:
    """Render a clean, aligned Markdown CTF writeup from a solve_challenge() result."""
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    cid = result.get("challenge_id", "UNKNOWN")
    title = result.get("title", "Untitled CTF Challenge")
    cat = result.get("category", "miscellaneous")
    spec = result.get("primary_specialist_id", "CTF-00")
    status = result.get("status", "UNKNOWN")
    stage = result.get("stage", "UNKNOWN")
    elapsed = result.get("elapsed_sec", 0.0)

    valid_flags = result.get("valid_flags") or []
    candidate_flags = result.get("candidate_flags") or []
    strategies = result.get("strategies_executed") or result.get("hypotheses") or []
    artifacts = result.get("artifact_paths") or []
    working_methods = result.get("working_methods") or []

    lines: list[str] = [
        f"# STRIX Phase 4.9 — CTF Challenge Writeup: {title}",
        "",
        "## 1. Challenge Summary",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| **Challenge ID** | `{cid}` |",
        f"| **Category** | `{cat}` |",
        f"| **Assigned Specialist** | `{spec}` |",
        f"| **Final Status** | `{status}` (`{stage}`) |",
        f"| **Elapsed Time** | `{elapsed}s` |",
        f"| **Generated At** | `{ts}` |",
        "",
    ]

    if artifacts:
        lines.extend([
            "## 2. Analyzed Artifacts",
            "",
            "| Artifact | SHA-256 |",
            "|---|---|",
        ])
        for a in artifacts:
            lines.append(f"| `{Path(a).name}` | `{_file_sha256(a)}` |")
        lines.append("")

    lines.extend([
        "## 3. Verified & Candidate Flags",
        "",
    ])
    if valid_flags or candidate_flags:
        lines.extend([
            "| Flag | Validation State | Source Strategy / Method |",
            "|---|---|---|",
        ])
        for f in valid_flags:
            val = f.get("value", f) if isinstance(f, dict) else str(f)
            src = f.get("source", f.get("strategy", "verified")) if isinstance(f, dict) else "verified"
            lines.append(f"| `{val}` | **VALID** | `{src}` |")
        for f in candidate_flags:
            val = f.get("value", f) if isinstance(f, dict) else str(f)
            state = f.get("state", "CANDIDATE") if isinstance(f, dict) else "CANDIDATE"
            src = f.get("source", f.get("strategy", "detected")) if isinstance(f, dict) else "detected"
            lines.append(f"| `{val}` | `{state}` | `{src}` |")
        lines.append("")
    else:
        lines.append("_No verified or candidate flags recovered within the configured budget._\n")

    lines.extend([
        "## 4. Exact Working Method & Reproducible Steps",
        "",
    ])
    if working_methods:
        for idx, wm in enumerate(working_methods, 1):
            lines.append(f"### Step {idx}: `{wm.get('strategy', 'solver')}`")
            lines.append("")
            lines.append(f"- **Method:** `{wm.get('method', 'automated analysis')}`")
            if wm.get("repro_command"):
                lines.append("- **Exact Reproducible Command / Script:**")
                lines.append("```bash")
                lines.append(str(wm["repro_command"]))
                lines.append("```")
            if wm.get("output_excerpt"):
                lines.append("- **Recovered Evidence Excerpt:**")
                lines.append("```text")
                lines.append(str(wm["output_excerpt"])[:800])
                lines.append("```")
            lines.append("")
    else:
        lines.append("Strategies executed during analysis:")
        lines.append("")
        for idx, st in enumerate(strategies, 1):
            if isinstance(st, dict):
                sname = st.get("strategy") or st.get("name") or f"step_{idx}"
                summary = st.get("summary") or st.get("status") or ""
                lines.append(f"{idx}. **`{sname}`** — {summary}")
            else:
                lines.append(f"{idx}. `{st}`")
        lines.append("")

    takeaway = _DEFENSIVE_TAKEAWAYS.get(cat, _DEFENSIVE_TAKEAWAYS["miscellaneous"])
    todo_list = result.get("todo_list") or []
    kb_matches = result.get("knowledge_matches") or []

    if todo_list:
        lines.extend([
            "## 5. Investigation TODO & Specialist Audit Trail",
            "",
            "| Task | Specialist | State | Description | Observation |",
            "|---|---|---|---|---|",
        ])
        for td in todo_list:
            obs = "; ".join(td.get("observations") or [])[:120].replace("|", "\\|")
            t_title = str(td.get("title") or "").replace("|", "\\|")
            lines.append(f"| `{td.get('task_id', '')}` | `{td.get('specialist_id', 'CTF-00')}` | **`{td.get('state', 'PENDING')}`** | {t_title} | {obs} |")
        lines.append("")

    if kb_matches:
        lines.extend([
            "## 6. Knowledge Base References Consulted",
            "",
        ])
        for km in kb_matches[:6]:
            lines.append(f"- **{km.get('title', 'Reference')}** (`{km.get('repo', km.get('source', 'KB'))}`)")
        lines.append("")

    sec_num = 7 if (todo_list and kb_matches) else (6 if (todo_list or kb_matches) else 5)
    lines.extend([
        f"## {sec_num}. Defensive Takeaway (For Students)",
        "",
        f"> {takeaway}",
        "",
        "---",
        "_Generated by **STRIX Phase 4.9.2 — Portable CTF Edition** (authorized educational use only)._",
        "",
    ])
    return "\n".join(lines)


def render_ctf_writeup_html(markdown_text: str, title: str = "STRIX Phase 4.9 CTF Writeup") -> str:
    """Wrap the Markdown writeup into a clean, self-contained dark-mode HTML report."""
    body_html = ""
    try:
        import markdown as md_lib
        body_html = md_lib.markdown(markdown_text, extensions=["tables", "fenced_code"])
    except Exception:
        body_html = f"<pre>{html.escape(markdown_text)}</pre>"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>{html.escape(title)}</title>
<style>
  body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: #0d1117; color: #e6edf3; max-width: 960px; margin: 2rem auto; padding: 0 1.5rem; line-height: 1.6; }}
  h1, h2, h3 {{ color: #58a6ff; border-bottom: 1px solid #21262d; padding-bottom: 0.3rem; }}
  table {{ border-collapse: collapse; width: 100%; margin: 1rem 0; }}
  th, td {{ border: 1px solid #30363d; padding: 0.55rem 0.8rem; text-align: left; }}
  th {{ background: #161b22; color: #79c0ff; }}
  code {{ background: #161b22; padding: 0.15rem 0.35rem; border-radius: 4px; color: #a5d6ff; }}
  pre {{ background: #161b22; border: 1px solid #30363d; padding: 1rem; border-radius: 6px; overflow-x: auto; }}
  blockquote {{ border-left: 4px solid #3fb950; margin: 1rem 0; padding: 0.5rem 1rem; background: #122117; color: #aff5b4; }}
</style>
</head>
<body>
{body_html}
</body>
</html>
"""


def save_ctf_writeup(result: dict[str, Any], out_dir: Path, stem: str | None = None) -> dict[str, str]:
    """Save aligned .md, .json, and .html CTF writeups into out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    safe_stem = stem or str(result.get("challenge_id") or "ctf_writeup")
    md_text = render_ctf_writeup_markdown(result)
    html_text = render_ctf_writeup_html(md_text, title=str(result.get("title") or safe_stem))

    md_path = out_dir / f"{safe_stem}_writeup.md"
    json_path = out_dir / f"{safe_stem}_result.json"
    html_path = out_dir / f"{safe_stem}_writeup.html"

    md_path.write_text(md_text, encoding="utf-8")
    json_path.write_text(json.dumps(result, indent=2, default=str) + "\n", encoding="utf-8")
    html_path.write_text(html_text, encoding="utf-8")
    return {"markdown": str(md_path), "json": str(json_path), "html": str(html_path)}
