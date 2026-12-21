#!/usr/bin/env python3
"""
PROJECT STRIX — Bug Bounty Submission Quality, Duplicate Detection & Report Engine
(~/.strix/bugbounty/submission_engine.py)

Enforces a strict 7-gate quality review before recommending any bug bounty report:
  1. Reproducible (clear steps, non-destructive verification, counterevidence checked)
  2. Strictly in scope (validated against official ProgramProfile)
  3. Accepted vulnerability category (checked against program rules + Bugcrowd VRT)
  4. Clear demonstrated impact (no theoretical/scanner-only noise)
  5. Sufficient & sanitized evidence (auto-redacts raw secrets/tokens/PII)
  6. Duplicate check (compares normalized endpoint + CWE + parameter + semantic overlap)
  7. Program submission requirement compliance

HARD SAFETY LOCK: Never submits reports automatically — human approval is mandatory.
"""

from __future__ import annotations
import os

import datetime
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

STRIX_DIR = Path(os.environ.get("STRIX_HOME") or (Path(__file__).resolve().parent.parent if Path(__file__).resolve().parent.name in ("ctf","nexus","enterprise","bugbounty","bin","sandbox") else Path(__file__).resolve().parent))
SUBMISSIONS_DIR = STRIX_DIR / "bugbounty" / "submissions"
if str(STRIX_DIR) not in sys.path:
    sys.path.insert(0, str(STRIX_DIR))

from bugbounty.program_profile import ProgramProfile, lookup_vrt, slugify


SENSITIVE_REDACT_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("BEARER_TOKEN", re.compile(r"(Authorization\s*:\s*Bearer\s+)([A-Za-z0-9._~+/=-]{12,})", re.IGNORECASE)),
    ("COOKIE_VALUE", re.compile(r"(Cookie\s*:\s*[^;\r\n=]+=)([^;\r\n]{10,})", re.IGNORECASE)),
    ("AWS_KEY", re.compile(r"()\b(AKIA[0-9A-Z]{16})\b")),
    ("STRIPE_SECRET", re.compile(r"()\b(sk_(?:live|test)_[0-9a-zA-Z]{16,})\b")),
    ("JWT", re.compile(r"()\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b")),
    ("API_KEY_PARAM", re.compile(r"((?:api_key|apikey|token|secret|password)=)([^&\s'\"]{8,})", re.IGNORECASE)),
]


def sanitize_evidence(text: str) -> tuple[str, int]:
    """Redact credentials, tokens, cookies, and raw keys from report evidence."""
    cleaned = text or ""
    redactions = 0
    for label, rx in SENSITIVE_REDACT_PATTERNS:
        def _repl(m: re.Match[str]) -> str:
            nonlocal redactions
            redactions += 1
            return f"{m.group(1)}<REDACTED_{label}>"
        cleaned = rx.sub(_repl, cleaned)
    return cleaned, redactions


def normalize_endpoint(url_or_path: str) -> str:
    """Normalize dynamic IDs/UUIDs/numbers in URLs for accurate duplicate detection."""
    raw = (url_or_path or "").strip()
    if "://" in raw:
        p = urlparse(raw)
        base = f"{(p.hostname or '').lower()}{p.path or '/'}"
    else:
        base = raw.split("?", 1)[0].lower()
    # Replace UUIDs and numeric path segments with placeholders
    base = re.sub(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "{uuid}", base)
    base = re.sub(r"/\d+(?=/|$)", "/{id}", base)
    return base.rstrip("/") or "/"


def finding_fingerprint(finding: dict[str, Any]) -> str:
    norm_ep = normalize_endpoint(str(finding.get("endpoint") or finding.get("target") or ""))
    cwe = str(finding.get("cwe") or "").upper().strip()
    param = str(finding.get("parameter") or "").lower().strip()
    cat = str(finding.get("category") or "").lower().strip()
    raw = f"{norm_ep}|{cwe}|{param}|{cat}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _token_set(text: str) -> set[str]:
    return {t for t in re.findall(r"[a-z0-9]{3,}", (text or "").lower()) if t not in {"the", "and", "for", "with", "via", "from", "into"}}


def check_duplicates(finding: dict[str, Any], program_slug: str = "") -> dict[str, Any]:
    """Check candidate finding against previously stored submissions & Strix findings."""
    fp = finding_fingerprint(finding)
    norm_ep = normalize_endpoint(str(finding.get("endpoint") or finding.get("target") or ""))
    cand_cwe = str(finding.get("cwe") or "").upper().strip()
    cand_tokens = _token_set(f"{finding.get('title', '')} {finding.get('category', '')} {norm_ep}")

    matches: list[dict[str, Any]] = []
    search_dirs: list[Path] = []
    if program_slug:
        search_dirs.append(SUBMISSIONS_DIR / slugify(program_slug))
    elif SUBMISSIONS_DIR.is_dir():
        search_dirs.extend([p for p in SUBMISSIONS_DIR.iterdir() if p.is_dir()])

    for sdir in search_dirs:
        if not sdir.is_dir():
            continue
        for jf in sorted(sdir.glob("*.json")):
            try:
                prev = json.loads(jf.read_text(encoding="utf-8"))
            except Exception:
                continue
            prev_f = prev.get("finding") or prev
            prev_fp = prev.get("fingerprint") or finding_fingerprint(prev_f)
            if prev_fp == fp:
                matches.append({
                    "existing_file": str(jf),
                    "existing_title": prev_f.get("title", ""),
                    "similarity": 1.0,
                    "reason": "Exact structural fingerprint match (same normalized endpoint + CWE + parameter + category).",
                })
                continue
            prev_ep = normalize_endpoint(str(prev_f.get("endpoint") or prev_f.get("target") or ""))
            prev_cwe = str(prev_f.get("cwe") or "").upper().strip()
            prev_tokens = _token_set(f"{prev_f.get('title', '')} {prev_f.get('category', '')} {prev_ep}")
            if cand_tokens and prev_tokens:
                jacc = len(cand_tokens & prev_tokens) / max(1, len(cand_tokens | prev_tokens))
            else:
                jacc = 0.0
            if (prev_ep == norm_ep and prev_cwe and prev_cwe == cand_cwe) or jacc >= 0.72:
                matches.append({
                    "existing_file": str(jf),
                    "existing_title": prev_f.get("title", ""),
                    "similarity": round(jacc, 2),
                    "reason": "High semantic/endpoint overlap with an existing recorded submission.",
                })

    return {
        "fingerprint": fp,
        "normalized_endpoint": norm_ep,
        "is_duplicate": len(matches) > 0,
        "matches": matches,
    }


def evaluate_submission_quality(finding: dict[str, Any], program: ProgramProfile) -> dict[str, Any]:
    """Run all 7 submission-readiness quality gates before recommending submission."""
    target = str(finding.get("target") or finding.get("endpoint") or "").strip()
    category = str(finding.get("category") or finding.get("title") or "").strip()
    steps = finding.get("reproduction_steps") or []
    impact = str(finding.get("impact") or "").strip()
    evidence = str(finding.get("evidence") or "").strip()
    remediation = str(finding.get("remediation") or "").strip()
    verified_runs = int(finding.get("verified_repro_count") or 0)
    counterevidence_checked = bool(finding.get("counterevidence_checked", False))

    # Gate 1: Reproducible
    g1_ok = bool(len(steps) >= 2 and verified_runs >= 2 and counterevidence_checked)
    g1_detail = (
        f"Verified {verified_runs}x with {len(steps)} steps and counterevidence check."
        if g1_ok
        else "Requires >=2 independent reproducible runs, >=2 clear steps, and counterevidence validation."
    )

    # Gate 2: Strictly In Scope
    scope_res = program.validate_asset(target)
    g2_ok = bool(scope_res["in_scope"])

    # Gate 3: Accepted Category + Bugcrowd VRT mapping
    cat_res = program.validate_category(category)
    vrt_matches = lookup_vrt(f"{category} {finding.get('cwe', '')}", limit=3)
    top_vrt = vrt_matches[0] if vrt_matches else None
    g3_ok = bool(cat_res["accepted"])

    # Gate 4: Clear Demonstrated Impact (not theoretical/scanner-only)
    theoretical_flags = ("theoretical", "may allow", "could potentially", "scanner flagged", "unverified")
    g4_ok = len(impact) >= 40 and not any(fl in impact.lower() for fl in theoretical_flags)
    g4_detail = (
        "Concrete security impact clearly articulated."
        if g4_ok
        else "Impact statement is too brief or sounds theoretical; demonstrate verified real-world security impact."
    )

    # Gate 5: Sufficient & Sanitized Evidence
    sanitized_ev, redactions = sanitize_evidence(evidence)
    g5_ok = len(sanitized_ev.strip()) >= 30
    g5_detail = (
        f"Evidence present ({len(sanitized_ev)} chars; {redactions} sensitive token(s) auto-redacted)."
        if g5_ok
        else "Insufficient reproducible HTTP/log/PoC evidence (minimum 30+ chars of sanitized technical evidence)."
    )

    # Gate 6: Duplicate Detection
    dup_res = check_duplicates(finding, program.slug)
    g6_ok = not dup_res["is_duplicate"]

    # Gate 7: Program Submission Requirements
    req = program.reporting_requirements or {}
    missing_req: list[str] = []
    if req.get("requires_poc", True) and not steps:
        missing_req.append("reproduction_steps")
    if req.get("requires_impact", True) and not impact:
        missing_req.append("impact")
    if req.get("requires_remediation", True) and not remediation:
        missing_req.append("remediation")
    if not str(finding.get("title") or "").strip():
        missing_req.append("title")
    if not str(finding.get("severity") or "").strip():
        missing_req.append("severity")
    g7_ok = len(missing_req) == 0

    gates = {
        "1_reproducible": {"passed": g1_ok, "detail": g1_detail},
        "2_in_scope": {"passed": g2_ok, "detail": scope_res["reason"], "decision": scope_res["decision"]},
        "3_accepted_category": {"passed": g3_ok, "detail": cat_res["reason"], "vrt_match": top_vrt},
        "4_impact_demonstrated": {"passed": g4_ok, "detail": g4_detail},
        "5_evidence_sanitized": {"passed": g5_ok, "detail": g5_detail, "redactions_applied": redactions},
        "6_not_duplicate": {"passed": g6_ok, "detail": "No duplicate found." if g6_ok else f"Matched {len(dup_res['matches'])} existing submission(s).", "duplicate_info": dup_res},
        "7_program_requirements": {"passed": g7_ok, "detail": "All required fields satisfied." if g7_ok else f"Missing: {', '.join(missing_req)}"},
    }

    passed_count = sum(1 for g in gates.values() if g["passed"])
    if not g2_ok or not g3_ok:
        verdict = "REJECTED_OUT_OF_SCOPE"
    elif not g6_ok:
        verdict = "HOLD_POSSIBLE_DUPLICATE"
    elif passed_count == 7:
        verdict = "READY_FOR_HUMAN_REVIEW_AND_MANUAL_SUBMISSION"
    else:
        verdict = "NEEDS_REVISION"

    return {
        "verdict": verdict,
        "auto_submit_allowed": False,
        "human_approval_required": True,
        "score": f"{passed_count}/7",
        "passed_all_gates": passed_count == 7,
        "program": program.program_name,
        "program_slug": program.slug,
        "vrt_classification": top_vrt,
        "sanitized_evidence": sanitized_ev,
        "fingerprint": dup_res["fingerprint"],
        "gates": gates,
    }


def render_submission_markdown(finding: dict[str, Any], program: ProgramProfile, evaluation: dict[str, Any]) -> str:
    vrt = evaluation.get("vrt_classification") or {}
    steps = finding.get("reproduction_steps") or []
    steps_md = "\n".join(f"{i}. {s}" for i, s in enumerate(steps, 1)) or "1. *(Provide exact step-by-step reproduction)*"

    lines = [
        f"# Bug Bounty Submission Draft: {finding.get('title', 'Untitled Finding')}",
        "",
        "> **APPROVAL STATUS:** `MANUAL_REVIEW_REQUIRED` — Auto-submission is permanently disabled. Review every section before submitting manually.",
        f"> **Quality Gate Verdict:** `{evaluation['verdict']}` (`{evaluation['score']}` gates passed)",
        "",
        "## 1. Program & Classification Metadata",
        f"- **Program:** {program.program_name} ({program.official_url})",
        f"- **Platform:** `{program.platform}`",
        f"- **Affected Asset / Endpoint:** `{finding.get('endpoint') or finding.get('target')}`",
        f"- **Scope Verification:** `{evaluation['gates']['2_in_scope']['decision']}` ({evaluation['gates']['2_in_scope']['detail']})",
        f"- **Severity:** `{finding.get('severity', 'TBD')}` | **CVSS v3.1:** `{finding.get('cvss_vector', 'TBD')} ({finding.get('cvss_score', 'TBD')})`",
        f"- **Bugcrowd VRT Mapping:** `{vrt.get('vrt_id', 'N/A')}` — {vrt.get('name', 'N/A')} (**{vrt.get('priority', 'N/A')}**)",
        f"- **CWE:** `{finding.get('cwe') or ', '.join(vrt.get('cwe') or ['TBD'])}`",
        f"- **Deduplication Fingerprint:** `{evaluation['fingerprint']}`",
        "",
        "## 2. Executive Summary",
        str(finding.get("summary") or finding.get("description") or "").strip(),
        "",
        "## 3. Step-by-Step Reproduction",
        steps_md,
        "",
        "## 4. Sanitized Technical Evidence",
        "```http",
        evaluation["sanitized_evidence"].strip(),
        "```",
        "",
        "## 5. Demonstrated Security Impact",
        str(finding.get("impact") or "").strip(),
        "",
        "## 6. Recommended Remediation",
        str(finding.get("remediation") or "").strip(),
        "",
        "## 7. Submission Quality Checklist (7 Gates)",
    ]
    for gname, ginfo in evaluation["gates"].items():
        mark = "x" if ginfo["passed"] else " "
        lines.append(f"- [{mark}] `{gname}`: {ginfo['detail']}")
    return "\n".join(lines) + "\n"


def save_submission_draft(finding: dict[str, Any], program: ProgramProfile) -> dict[str, Any]:
    """Evaluate, sanitize, render, and save a submission draft locally (NEVER auto-submits)."""
    evaluation = evaluate_submission_quality(finding, program)
    out_dir = SUBMISSIONS_DIR / program.slug
    out_dir.mkdir(parents=True, exist_ok=True)

    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S")
    base = f"{stamp}-{slugify(str(finding.get('title', 'finding'))[:40])}-{evaluation['fingerprint'][:6]}"
    md_path = out_dir / f"{base}.md"
    json_path = out_dir / f"{base}.json"

    md_text = render_submission_markdown(finding, program, evaluation)
    md_path.write_text(md_text, encoding="utf-8")

    # Store sanitized copy only
    sanitized_finding = dict(finding)
    sanitized_finding["evidence"] = evaluation["sanitized_evidence"]
    record = {
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "auto_submit_allowed": False,
        "verdict": evaluation["verdict"],
        "score": evaluation["score"],
        "fingerprint": evaluation["fingerprint"],
        "finding": sanitized_finding,
        "evaluation": {k: v for k, v in evaluation.items() if k != "sanitized_evidence"},
        "markdown_report": str(md_path),
    }
    json_path.write_text(json.dumps(record, indent=2), encoding="utf-8")
    return {"markdown_path": str(md_path), "json_path": str(json_path), "evaluation": evaluation}
