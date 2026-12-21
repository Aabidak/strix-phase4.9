#!/usr/bin/env python3
"""
PROJECT STRIX — Professional Bug Bounty Submission Generator (~/.strix/bounty_reporter.py)

Generates structured, sanitized bug bounty reports with all 12 required fields:
  Title, Summary, Affected Asset, Affected Endpoint, Vulnerability Category (+ VRT),
  Severity (+ CVSS), CWE, Reproduction Steps, Sanitized Evidence, Actual Impact,
  Technical Explanation, and Remediation.

Hard safety & quality gates:
  - Verifies target asset is strictly IN SCOPE via bounty_scope.verify_target_in_scope()
  - Verifies vulnerability category is ACCEPTED via bounty_scope.check_category_in_scope()
  - Verifies finding is marked reproducible (reproducible=True)
  - Automatically redacts tokens/JWTs/cookies/API keys/PII via enterprise/safety.py
  - NEVER auto-submits reports — strictly requires human review and manual submission
"""

from __future__ import annotations
import os

import datetime
import json
import re
import sys
from pathlib import Path
from typing import Any

STRIX_DIR = Path(os.environ.get("STRIX_HOME") or (Path(__file__).resolve().parent.parent if Path(__file__).resolve().parent.name in ("ctf","nexus","enterprise","bugbounty","bin","sandbox") else Path(__file__).resolve().parent))
PROGRAMS_DIR = STRIX_DIR / "bounty-programs"

sys.path.insert(0, str(STRIX_DIR))
import bounty_memory as bm  # noqa: E402
import bounty_scope as bs  # noqa: E402
import knowledge_base as kb  # noqa: E402
from enterprise import safety  # noqa: E402


def sanitize_evidence(raw_text: str) -> str:
    """Apply all enterprise/safety.py redaction patterns before storing or rendering evidence."""
    cleaned = raw_text or ""
    for rx, repl in safety.REDACT_PATTERNS:
        cleaned = rx.sub(repl, cleaned)
    return cleaned


def generate_bounty_report(
    program_id: str,
    *,
    title: str,
    summary: str,
    affected_asset: str,
    affected_endpoint: str,
    vulnerability_category: str,
    severity: str,
    cwe: str,
    reproduction_steps: list[str],
    raw_evidence: str,
    actual_impact: str,
    technical_explanation: str,
    remediation: str,
    cvss_score: str = "",
    cvss_vector: str = "",
    reproducible: bool = True,
) -> dict[str, Any]:
    manifest = bs.load_manifest(program_id)

    # Mandatory Pre-Submission Scope, Category & Reproducibility Checks
    in_scope, scope_msg = bs.verify_target_in_scope(manifest, affected_asset)
    cat_ok, cat_msg = bs.check_category_in_scope(manifest, vulnerability_category)

    # Apply Defensive Triage, Counterevidence Severity/CWE Calibration & RFC 6265 Remediation Repair
    triage_notes: list[str] = []
    bounty_advice = ""
    try:
        from nexus.finding_accuracy import calibrate_finding_triage_and_remediation
        cal = calibrate_finding_triage_and_remediation({
            "title": title,
            "description": summary,
            "technical_analysis": technical_explanation,
            "evidence": raw_evidence,
            "impact": actual_impact,
            "endpoint": affected_endpoint,
            "remediation": remediation,
            "severity": severity,
            "cwe": cwe,
            "cvss": cvss_score,
            "cvss_vector": cvss_vector,
        })
        if cal.get("triage_calibration_applied"):
            triage_notes = list(cal["triage_calibration_applied"])
            severity = str(cal.get("severity") or severity)
            cwe = str(cal.get("cwe") or cwe)
            remediation = str(cal.get("remediation") or remediation)
            if cal.get("cvss") is not None:
                cvss_score = str(cal["cvss"])
            if cal.get("cvss_vector"):
                cvss_vector = str(cal["cvss_vector"])
            bounty_advice = str(cal.get("bounty_submission_recommendation") or "")
    except Exception:
        pass

    is_info_do_not_submit = bounty_advice.startswith("DO_NOT_SUBMIT")
    eligible = bool(in_scope and cat_ok and reproducible and not is_info_do_not_submit)

    # Enrich with Bugcrowd VRT & MITRE CWE from local Knowledge Base / Memory
    vrt_matches = bm.lookup_vrt(vulnerability_category.replace("_", " "), limit=2)
    if not vrt_matches and cwe:
        vrt_matches = bm.lookup_vrt(cwe, limit=2)
    vrt_rec = vrt_matches[0] if vrt_matches else {}
    vrt_id = vrt_rec.get("vrt_id", "unmapped")
    vrt_prio = vrt_rec.get("priority", "N/A")

    cwe_docs = kb.lookup_external_id(cwe) if cwe else []
    cwe_ref = cwe_docs[0] if cwe_docs else {}
    cwe_url = cwe_ref.get("source_url", "")
    cwe_title = cwe_ref.get("title", cwe)

    sanitized_ev = sanitize_evidence(raw_evidence)
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    slug = re.sub(r"[^a-z0-9]+", "_", title.lower()).strip("_")[:50] or "finding"

    recommendation = (
        "READY_FOR_HUMAN_REVIEW (DO NOT AUTO-SUBMIT — manual researcher approval required)"
        if eligible
        else (
            f"{bounty_advice} (calibrated={','.join(triage_notes)})"
            if is_info_do_not_submit
            else f"DO_NOT_SUBMIT (in_scope={in_scope}, cat_ok={cat_ok}, reproducible={reproducible})"
        )
    )

    report_obj: dict[str, Any] = {
        "program_id": program_id,
        "generated_at": now_iso,
        "auto_submit": False,
        "human_approval_required": True,
        "submission_recommendation": recommendation,
        "triage_calibration_applied": triage_notes,
        "preflight_checks": {
            "in_scope": in_scope,
            "scope_detail": scope_msg,
            "category_accepted": cat_ok,
            "category_detail": cat_msg,
            "reproducible": reproducible,
        },
        "title": title,
        "summary": summary,
        "affected_asset": affected_asset,
        "affected_endpoint": affected_endpoint,
        "vulnerability_category": vulnerability_category,
        "bugcrowd_vrt": {"vrt_id": vrt_id, "priority": vrt_prio, "name": vrt_rec.get("name", "")},
        "severity": severity.upper(),
        "cvss_score": cvss_score,
        "cvss_vector": cvss_vector,
        "cwe": cwe_title,
        "cwe_url": cwe_url,
        "reproduction_steps": reproduction_steps,
        "sanitized_evidence": sanitized_ev,
        "actual_impact": actual_impact,
        "technical_explanation": technical_explanation,
        "remediation": remediation,
    }

    steps_md = "\n".join(f"{i}. {st}" for i, st in enumerate(reproduction_steps, 1))
    md_text = f"""# {title}

> **Program:** `{manifest.program_name}` (`{program_id}`)  
> **Submission Status:** `{recommendation}`  
> **Scope Verification:** `{scope_msg}`  
> **Category Check:** `{cat_msg}`  
> **Reproducible:** `{reproducible}`  
> **Human Approval Gate:** Automatic submission is permanently **DISABLED**. Review and submit manually only after researcher approval.

---

## Summary
{summary}

## Affected Asset & Endpoint
- **Affected Asset:** `{affected_asset}`
- **Affected Endpoint:** `{affected_endpoint}`

## Classification & Severity
- **Vulnerability Category:** `{vulnerability_category}`
- **Bugcrowd VRT Mapping:** `{vrt_id}` (`{vrt_prio}`)
- **Severity:** **{severity.upper()}**{f" (CVSS {cvss_score} — `{cvss_vector}`)" if cvss_score else ""}
- **CWE:** `{cwe_title}`{f" ({cwe_url})" if cwe_url else ""}

## Reproduction Steps
{steps_md}

## Sanitized Evidence
```http
{sanitized_ev}
```

## Actual Impact
{actual_impact}

## Technical Explanation
{technical_explanation}

## Remediation
{remediation}
"""

    rep_dir = PROGRAMS_DIR / program_id / "reports"
    rep_dir.mkdir(parents=True, exist_ok=True)
    md_path = rep_dir / f"{slug}.md"
    json_path = rep_dir / f"{slug}.json"
    md_path.write_text(md_text, encoding="utf-8")
    json_path.write_text(json.dumps(report_obj, indent=2), encoding="utf-8")

    # Store in isolated program memory (never mixed across clients)
    bm.record_program_finding(
        program_id=program_id,
        finding_key=slug,
        title=title,
        endpoint=affected_endpoint,
        category=vulnerability_category,
        vrt_id=vrt_id,
        severity=severity.upper(),
        cwe=cwe,
        verdict="CONFIRMED_IN_SCOPE" if eligible else "NOT_ELIGIBLE",
        evidence_summary=sanitized_ev[:400],
    )

    report_obj["markdown_path"] = str(md_path)
    report_obj["json_path"] = str(json_path)
    return report_obj
