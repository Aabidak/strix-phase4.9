#!/usr/bin/env python3
"""
STRIX Defensive Run Triage, Severity Calibration & Submission-Ready Report Builder.

Applies `nexus.finding_accuracy.calibrate_finding_triage_and_remediation` + secret redaction
to a native STRIX assessment run directory (`vulnerabilities.json`, `vulnerabilities.csv`,
`vulnerabilities/vuln-*.md`, `penetration_test_report.md`) and writes standalone,
submission-ready engineering / responsible-disclosure reports under
`<run_dir>/triaged_submission_ready/` while preserving original raw values inside JSON metadata.
"""

from __future__ import annotations

import csv
import datetime
import json
import re
import sys
from pathlib import Path
from typing import Any

STRIX_ROOT = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))
if str(STRIX_ROOT) not in sys.path:
    sys.path.insert(0, str(STRIX_ROOT))

from enterprise.safety import redact_sensitive  # noqa: E402
from nexus.finding_accuracy import calibrate_finding_triage_and_remediation  # noqa: E402
from nexus.phase49_defensive_integrations import scan_and_redact_sensitive_data  # noqa: E402

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _code_lang(code: str) -> str:
    s = code.lstrip()
    if s.startswith(("(function", "const ", "let ", "fetch(", "//", "token = document.cookie")) or "document.cookie" in s:
        return "javascript"
    if re.match(r"^(GET|POST|PUT|DELETE|HEAD|OPTIONS)\s+", s):
        return "http"
    return "python"


def _scrub(text: str) -> str:
    s = redact_sensitive(str(text or ""))
    try:
        res = scan_and_redact_sensitive_data(s)
        if isinstance(res, dict) and isinstance(res.get("redacted_text"), str):
            return res["redacted_text"]
    except Exception:
        pass
    return s


def _render_calibrated_vuln_md(v: dict[str, Any]) -> str:
    vid = str(v.get("id") or "vuln-0000")
    title = _scrub(str(v.get("title") or vid))
    sev = str(v.get("severity") or "info").upper()
    orig_sev = str(v.get("original_severity") or "").upper()
    cvss = v.get("cvss", 0.0)
    orig_cvss = v.get("original_cvss")
    vec = str(v.get("cvss_vector") or v.get("cvss_breakdown") or "")
    cwe = str(v.get("cwe") or "CWE-200")
    orig_cwe = str(v.get("original_cwe") or "")
    tier = str(v.get("triage_tier") or "Verified Observation")
    advice = str(v.get("bounty_submission_recommendation") or "REVIEW_MANUALLY")
    cal_reason = _scrub(str(v.get("severity_calibration_reason") or ""))
    target = _scrub(str(v.get("target") or ""))
    ep = _scrub(str(v.get("endpoint") or "/"))
    ts = str(v.get("timestamp") or "")
    conf = str(v.get("confidence") or "High")
    effort = str(v.get("fix_effort") or "Low")

    sev_line = f"**Severity:** {sev}" + (f" *(calibrated from {orig_sev})*" if orig_sev and orig_sev != sev else "")
    cvss_line = f"**CVSS v3.1:** {cvss}" + (f" (`{vec}`)" if vec else "") + (
        f" *(calibrated from {orig_cvss})*" if orig_cvss is not None and orig_cvss != cvss else ""
    )
    cwe_line = f"**CWE:** {cwe}" + (f" *(calibrated from {orig_cwe})*" if orig_cwe and orig_cwe != cwe else "")

    poc_code = _scrub(str(v.get("poc_script_code") or "").strip())
    code_block = f"\n```{_code_lang(poc_code)}\n{poc_code}\n```\n" if poc_code else ""

    cal_section = ""
    if cal_reason:
        cal_section = (
            f"\n## Defensive Triage Calibration\n\n"
            f"- **Triage Classification:** `{tier}`\n"
            f"- **Submission Guidance:** `{advice}`\n"
            f"- **Calibration Rationale:** {cal_reason}\n"
        )

    return (
        f"# {title}\n\n"
        f"**ID:** {vid}\n"
        f"{sev_line}\n"
        f"**Found:** {ts}\n"
        f"**Target:** {target}\n"
        f"**Endpoint:** {ep}\n"
        f"{cwe_line}\n"
        f"{cvss_line}\n"
        f"**Confidence:** {conf}\n"
        f"**Fix Effort:** {effort}\n"
        f"{cal_section}\n"
        f"## Summary & Root Cause\n\n"
        f"{_scrub(str(v.get('description') or ''))}\n\n"
        f"## Sanitized Evidence\n\n"
        f"{_scrub(str(v.get('evidence') or ''))}\n\n"
        f"## Compensating Controls & Counterevidence\n\n"
        f"{_scrub(str(v.get('counterevidence') or 'None recorded.'))}\n\n"
        f"## Realistic Business & Security Impact\n\n"
        f"{_scrub(str(v.get('impact') or ''))}\n\n"
        f"## Technical Analysis\n\n"
        f"{_scrub(str(v.get('technical_analysis') or ''))}\n\n"
        f"## Minimal Safe Verification Steps\n\n"
        f"{_scrub(str(v.get('poc_description') or ''))}\n"
        f"{code_block}\n"
        f"## Recommended Remediation\n\n"
        f"{_scrub(str(v.get('remediation_steps') or v.get('remediation') or ''))}\n\n"
        f"## Assumptions & Scope Boundaries\n\n"
        f"{_scrub(str(v.get('assumptions') or ''))}\n"
    )


def _render_submission_ticket(v: dict[str, Any]) -> str:
    vid = str(v.get("id") or "vuln-0000")
    sev = str(v.get("severity") or "low").upper()
    cwe = str(v.get("cwe") or "CWE-200")
    cvss = v.get("cvss", 0.0)
    vec = str(v.get("cvss_vector") or v.get("cvss_breakdown") or "")
    title = _scrub(str(v.get("title") or vid))
    tier = str(v.get("triage_tier") or "Actionable Finding")
    advice = str(v.get("bounty_submission_recommendation") or "READY_FOR_HUMAN_REVIEW")
    poc_code = _scrub(str(v.get("poc_script_code") or "").strip())
    code_fence = f"\n```{_code_lang(poc_code)}\n{poc_code}\n```\n" if poc_code else ""

    return (
        f"# [{sev}] {title} ({vid})\n\n"
        f"> **Triage Tier:** `{tier}`  \n"
        f"> **Submission Disposition:** `{advice}`  \n"
        f"> **Human Review Gate:** Manual researcher verification required before external disclosure.\n\n"
        f"---\n\n"
        f"## 1. Summary & Severity\n"
        f"- **Severity:** **{sev}** (CVSS v3.1: **{cvss}** — `{vec}`)\n"
        f"- **Primary CWE:** `{cwe}`\n"
        f"- **Summary:** {_scrub(str(v.get('description') or ''))}\n\n"
        f"## 2. Affected Component & Endpoint\n"
        f"- **Target Asset:** `{_scrub(str(v.get('target') or ''))}`\n"
        f"- **Endpoint / Surface:** `{_scrub(str(v.get('endpoint') or '/'))}`\n\n"
        f"## 3. Root Cause & Verified Compensating Controls\n"
        f"- **Technical Root Cause:** {_scrub(str(v.get('technical_analysis') or ''))}\n"
        f"- **Compensating Controls Accounted For:** {_scrub(str(v.get('counterevidence') or ''))}\n"
        f"- **Calibration Note:** {_scrub(str(v.get('severity_calibration_reason') or 'Direct root-cause alignment.'))}\n\n"
        f"## 4. Minimal Safe Reproduction / Verification Steps\n"
        f"{_scrub(str(v.get('poc_description') or ''))}\n\n"
        f"**Observed Evidence:**\n"
        f"{_scrub(str(v.get('evidence') or ''))}\n"
        f"{code_fence}\n"
        f"## 5. Business & Security Impact\n"
        f"{_scrub(str(v.get('impact') or ''))}\n\n"
        f"## 6. Recommended Remediation & Regression Check\n"
        f"{_scrub(str(v.get('remediation_steps') or v.get('remediation') or ''))}\n\n"
        f"- **Post-Fix Regression Verification:** Re-run the minimal verification steps above in a staging/authorized check and confirm the control enforces the expected boundary without breaking legitimate user authentication flows.\n"
    )


def calibrate_native_run_reports(run_dir: str | Path) -> dict[str, Any]:
    """
    Calibrate `vulnerabilities.json`, `vulnerabilities.csv`, `vulnerabilities/vuln-*.md`,
    and `penetration_test_report.md` in `run_dir`, and emit standalone submission-ready
    tickets under `<run_dir>/triaged_submission_ready/`.
    """
    rdir = Path(run_dir).expanduser().resolve()
    vj_path = rdir / "vulnerabilities.json"
    if not vj_path.is_file():
        raise FileNotFoundError(f"Missing vulnerabilities.json in {rdir}")

    raw_loaded = json.loads(vj_path.read_text(encoding="utf-8"))
    is_list = isinstance(raw_loaded, list)
    items = raw_loaded if is_list else list(raw_loaded.get("vulnerabilities") or [])

    calibrated_items: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        cal = calibrate_finding_triage_and_remediation(item)
        calibrated_items.append(cal)

    calibrated_items.sort(key=lambda x: (_SEV_ORDER.get(str(x.get("severity") or "info").lower(), 9), str(x.get("id") or "")))

    # 1. Write calibrated vulnerabilities.json (original_* fields preserved inside each object)
    if is_list:
        vj_path.write_text(json.dumps(calibrated_items, indent=2) + "\n", encoding="utf-8")
    else:
        updated_root = dict(raw_loaded)
        updated_root["vulnerabilities"] = calibrated_items
        vj_path.write_text(json.dumps(updated_root, indent=2) + "\n", encoding="utf-8")

    # 2. Write calibrated vulnerabilities.csv
    csv_path = rdir / "vulnerabilities.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as cf:
        writer = csv.writer(cf)
        writer.writerow(["id", "title", "severity", "cvss", "cwe", "triage_tier", "timestamp", "file"])
        for c in calibrated_items:
            vid = str(c.get("id") or "")
            writer.writerow([
                vid,
                str(c.get("title") or ""),
                str(c.get("severity") or "info").upper(),
                c.get("cvss", 0.0),
                str(c.get("cwe") or ""),
                str(c.get("triage_tier") or ""),
                str(c.get("timestamp") or ""),
                f"vulnerabilities/{vid}.md",
            ])

    # 3. Update individual vulnerabilities/vuln-*.md files
    vdir = rdir / "vulnerabilities"
    vdir.mkdir(parents=True, exist_ok=True)
    for c in calibrated_items:
        vid = str(c.get("id") or "")
        if vid:
            (vdir / f"{vid}.md").write_text(_render_calibrated_vuln_md(c), encoding="utf-8")

    # 4. Build standalone submission-ready bundle under triaged_submission_ready/
    tdir = rdir / "triaged_submission_ready"
    tdir.mkdir(parents=True, exist_ok=True)

    actionable = [c for c in calibrated_items if str(c.get("severity") or "info").lower() in ("critical", "high", "medium", "low")]
    informational = [c for c in calibrated_items if str(c.get("severity") or "info").lower() == "info"]

    written_tickets: list[str] = []
    for idx, c in enumerate(actionable, 1):
        vid = str(c.get("id") or f"vuln-{idx:04d}")
        sev = str(c.get("severity") or "low").upper()
        cwe = str(c.get("cwe") or "CWE").replace("-", "")
        prefix = "SUBMISSION" if sev in ("CRITICAL", "HIGH", "MEDIUM") else "HARDENING_OR_FOLLOWUP"
        fname = f"{idx:02d}_{prefix}_{vid}_{sev}_{cwe}.md"
        fpath = tdir / fname
        fpath.write_text(_render_submission_ticket(c), encoding="utf-8")
        written_tickets.append(str(fpath))

    info_lines = [
        "# Informational & Compensated Hardening Observations — Do Not Submit Standalone",
        "",
        "These items were verified on the authorized target surface, but active compensating controls "
        "(hard-disabled login + allowlisted `server` parameter, empty RFC 8555 ACME directory, passive client "
        "version constants, or browser Same-Origin Policy + CORS preflight + `SameSite=Strict`) reduce standalone "
        "security impact to **Informational (`CVSS 0.0`)**. Include them only in internal defense-in-depth "
        "hardening tickets, **not** as standalone bug-bounty vulnerability submissions.",
        "",
    ]
    for c in informational:
        info_lines.extend([
            f"---",
            "",
            f"## {c.get('id')} — {_scrub(str(c.get('title') or ''))} (`{c.get('cwe')}`, CVSS `0.0`)",
            f"- **Endpoint:** `{_scrub(str(c.get('endpoint') or '/'))}` (`{_scrub(str(c.get('target') or ''))}`)",
            f"- **Original Raw Rating:** `{str(c.get('original_severity') or 'medium').upper()}` (`CVSS {c.get('original_cvss', 'N/A')}`)",
            f"- **Why Downgraded to Informational:** {_scrub(str(c.get('severity_calibration_reason') or ''))}",
            f"- **Verified Counterevidence:** {_scrub(str(c.get('counterevidence') or ''))}",
            f"- **Optional Internal Hardening:** {_scrub(str(c.get('remediation_steps') or c.get('remediation') or ''))}",
            "",
        ])
    info_bundle_path = tdir / "99_INFORMATIONAL_HARDENING_DO_NOT_SUBMIT.md"
    info_bundle_path.write_text("\n".join(info_lines), encoding="utf-8")

    # 5. Write 00_TRIAGE_SUMMARY_AND_SUBMISSION_GUIDE.md and calibrated penetration_test_report.md
    sev_counts = {k: sum(1 for c in calibrated_items if str(c.get("severity") or "").lower() == k) for k in ("critical", "high", "medium", "low", "info")}
    now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    # Preserve withdrawn table & open proof gaps from original penetration_test_report.md if present
    ptr_path = rdir / "penetration_test_report.md"
    orig_ptr = ptr_path.read_text(encoding="utf-8", errors="ignore") if ptr_path.is_file() else ""
    withdrawn_block = ""
    m_wd = re.search(r"(## Reports Withdrawn.*?)(?=\n## Overall Risk Posture|\n# |\Z)", orig_ptr, flags=re.S)
    if m_wd:
        withdrawn_block = m_wd.group(1).strip()
    gaps_block = ""
    m_gp = re.search(r"(## Open Proof Gaps.*?)(?=\n# |\Z)", orig_ptr, flags=re.S)
    if m_gp:
        gaps_block = m_gp.group(1).strip()

    table_rows = []
    for c in calibrated_items:
        orig_tag = (
            f"{str(c.get('original_severity') or '').upper()} ({c.get('original_cvss')})"
            if c.get("original_severity")
            else f"{str(c.get('severity') or '').upper()} ({c.get('cvss')})"
        )
        table_rows.append(
            f"| `{c.get('id')}` | **{str(c.get('severity') or '').upper()}** (`{c.get('cvss')}`) | `{orig_tag}` | "
            f"`{c.get('cwe')}` | {_scrub(str(c.get('title') or ''))} | `{c.get('bounty_submission_recommendation', '')}` |"
        )

    master_md = [
        "# Calibrated Security Assessment & Triage Report",
        "",
        f"**Calibrated At:** {now_utc}  ",
        f"**Run Directory:** `{rdir.name}`  ",
        f"**Calibrated Severity Totals:** `{sev_counts['critical']} Critical` | `{sev_counts['high']} High` | "
        f"`{sev_counts['medium']} Medium` | `{sev_counts['low']} Low` | `{sev_counts['info']} Informational`",
        "",
        "## 1. Executive Triage Summary",
        "",
        "| ID | Calibrated Severity (CVSS v3.1) | Raw Scanner Rating | Calibrated CWE | Finding | Submission / Engineering Disposition |",
        "|---|---|---|---|---|---|",
        *table_rows,
        "",
        "## 2. Actionable & Defense-in-Depth Findings (`Medium` / `Low`)",
        "",
    ]
    for c in actionable:
        master_md.extend([
            f"### {c.get('id')} [{str(c.get('severity') or '').upper()} — CVSS {c.get('cvss')}, `{c.get('cwe')}`] — {_scrub(str(c.get('title') or ''))}",
            f"- **Target / Endpoint:** `{_scrub(str(c.get('target') or ''))}` — `{_scrub(str(c.get('endpoint') or '/'))}`",
            f"- **Triage Classification:** `{c.get('triage_tier', '')}`",
            f"- **Disposition:** `{c.get('bounty_submission_recommendation', '')}`",
            f"- **Calibration & Counterevidence:** {_scrub(str(c.get('severity_calibration_reason') or ''))}",
            f"- **Evidence Summary:** {_scrub(str(c.get('evidence') or ''))}",
            f"- **Corrected Remediation:** {_scrub(str(c.get('remediation_steps') or c.get('remediation') or ''))}",
            "",
        ])

    master_md.extend([
        "## 3. Informational Hardening Observations (`CVSS 0.0` — Do Not Submit Standalone)",
        "",
    ])
    for c in informational:
        master_md.extend([
            f"- **`{c.get('id')}` (`{c.get('cwe')}`) — {_scrub(str(c.get('title') or ''))}:** "
            f"{_scrub(str(c.get('severity_calibration_reason') or ''))}",
        ])
    master_md.append("")

    if withdrawn_block:
        master_md.extend([withdrawn_block, ""])
    if gaps_block:
        master_md.extend([gaps_block, ""])

    rendered_master = "\n".join(master_md).strip() + "\n"
    (tdir / "00_TRIAGE_SUMMARY_AND_SUBMISSION_GUIDE.md").write_text(rendered_master, encoding="utf-8")
    ptr_path.write_text(rendered_master, encoding="utf-8")

    return {
        "ok": True,
        "run_dir": str(rdir),
        "total_findings": len(calibrated_items),
        "severity_counts": sev_counts,
        "actionable_tickets": written_tickets,
        "informational_bundle": str(info_bundle_path),
        "summary_guide": str(tdir / "00_TRIAGE_SUMMARY_AND_SUBMISSION_GUIDE.md"),
        "penetration_test_report": str(ptr_path),
    }


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: triage_run_calibrator.py <strix_run_dir>", file=sys.stderr)
        sys.exit(2)
    out = calibrate_native_run_reports(sys.argv[1])
    print(json.dumps(out, indent=2))
