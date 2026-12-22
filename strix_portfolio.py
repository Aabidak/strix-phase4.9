#!/usr/bin/env python3
"""
Strix Whole-Enterprise Portfolio Rollup & Multi-Domain Batch Scaler (~/.strix/strix_portfolio.py)

Capabilities:
  1. rollup   — Aggregates EVERY assessed domain under ~/Desktop/Strix-Reports/*/ into an
                organization-wide CISO Executive Portfolio Dashboard:
                  - ~/Desktop/Strix-Reports/ENTERPRISE_PORTFOLIO_DASHBOARD.html
                  - ~/Desktop/Strix-Reports/ENTERPRISE_PORTFOLIO_REPORT.md
                Also automatically invoked by desktop_sync.py after every domain sync.
  2. batch    — Scales authorized multi-domain assessments from a target list file
                (e.g. `strix batch targets.txt --parallel 2`), refreshing the live
                Portfolio Dashboard after each completed domain.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime
import html
import json
import os
import subprocess
import sys
import threading
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import desktop_sync as ds  # noqa: E402

DESKTOP_BASE = Path.home() / "Desktop" / "Strix-Reports"
_PORTFOLIO_LOCK = threading.Lock()


def _analyze_domain_dir(domain_dir: Path) -> dict | None:
    """Extract normalized 4-tier, grade, compliance, and telemetry metrics from one synced domain folder."""
    run_meta = ds._load_json_safe(domain_dir / "run.json", {})
    raw_v = ds._load_json_safe(domain_dir / "vulnerabilities.json", [])
    if not isinstance(run_meta, dict) and not raw_v:
        return None
    if not isinstance(run_meta, dict):
        run_meta = {}
    if isinstance(raw_v, dict):
        vulns = [v for v in (raw_v.get("vulnerabilities") or raw_v.get("findings") or []) if isinstance(v, dict)]
    elif isinstance(raw_v, list):
        vulns = [v for v in raw_v if isinstance(v, dict)]
    else:
        vulns = []

    state_dir = domain_dir / "raw_state"
    if not state_dir.is_dir():
        state_dir = domain_dir / ".state"
    notes_raw = ds._load_json_safe(state_dir / "notes.json", {})
    notes = [n for n in notes_raw.values() if isinstance(n, dict)] if isinstance(notes_raw, dict) else []

    tier1: list[tuple[dict, str]] = []
    tier2_cnt = 0
    tier3_cnt = 0
    tier4_cnt = 0
    fp_cnt = 0

    for v in vulns:
        sev = str(v.get("severity") or "info").lower()
        sev_key = "info" if sev.startswith("info") else sev
        badge, fp_warn = ds._assess_fp_qa_badge(v)
        desc_up = str(v.get("description") or "").upper()
        conf = str(v.get("confidence") or "").lower()
        if "VERDICT: POSSIBLE" in desc_up or fp_warn or conf == "low":
            tier2_cnt += 1
        elif sev_key == "info":
            tier4_cnt += 1
        else:
            tier1.append((v, badge))

    for n in notes:
        t_up = str(n.get("title") or "").upper()
        c_up = str(n.get("content") or "")[:500].upper()
        cat = str(n.get("category") or "").lower()
        if "[FALSE POSITIVE ELIMINATED]" in t_up or "[EXHAUSTED" in t_up or "FALSE POSITIVE ELIMINATED" in c_up:
            fp_cnt += 1
        elif "[TIER 2" in t_up or "VERDICT: POSSIBLE" in c_up or cat == "finding_tier2":
            tier2_cnt += 1
        elif "[TIER 3" in t_up or "VERDICT: MAYBE" in c_up or "VERDICT: UNCONFIRMED" in c_up or cat == "finding_tier3":
            tier3_cnt += 1
        elif "[TIER 4" in t_up or "VERDICT: INFO" in c_up or cat in ("finding_tier4", "recon", "hardening", "info"):
            tier4_cnt += 1

    sevs = [str(v.get("severity") or "info").lower() for v, _ in tier1]
    crit = sum(1 for s in sevs if s == "critical")
    high = sum(1 for s in sevs if s == "high")
    med = sum(1 for s in sevs if s == "medium")
    low = sum(1 for s in sevs if s == "low")
    score, grade = ds._compute_posture_grade(tier1, [{}] * tier2_cnt)

    llm = run_meta.get("llm_usage") if isinstance(run_meta.get("llm_usage"), dict) else {}
    tot_tok = int(llm.get("total_tokens") or (int(llm.get("input_tokens") or 0) + int(llm.get("output_tokens") or 0)))
    reqs = int(llm.get("requests") or 0)

    p0_items = []
    compliance_hits: list[dict] = []
    for v, badge in tier1:
        cm = ds._map_compliance_controls(v)
        compliance_hits.append(cm)
        if str(v.get("severity") or "").lower() in ("critical", "high"):
            p0_items.append({
                "domain": domain_dir.name,
                "id": str(v.get("id") or "vuln"),
                "severity": str(v.get("severity") or "").upper(),
                "cvss": str(v.get("cvss") or v.get("cvss_score") or "—"),
                "title": str(v.get("title") or "Untitled"),
                "endpoint": str(v.get("endpoint") or v.get("target") or domain_dir.name),
                "badge": badge,
            })

    return {
        "domain": domain_dir.name,
        "status": str(run_meta.get("status") or "synced"),
        "run_name": str(run_meta.get("run_name") or ""),
        "score": score,
        "grade": grade,
        "tier1_total": len(tier1),
        "crit": crit,
        "high": high,
        "med": med,
        "low": low,
        "tier2": tier2_cnt,
        "tier3": tier3_cnt,
        "tier4": tier4_cnt,
        "fp": fp_cnt,
        "tokens": tot_tok,
        "requests": reqs,
        "has_dashboard": (domain_dir / "ENTERPRISE_DASHBOARD.html").is_file(),
        "has_summary": (domain_dir / "ENTERPRISE_ASSESSMENT_SUMMARY.md").is_file(),
        "has_purple": (domain_dir / "PURPLE_TEAM_DEFENSE_AND_DETECTION.md").is_file(),
        "has_compliance": (domain_dir / "COMPLIANCE_AND_RISK_MATRIX.md").is_file(),
        "has_xlsx": (domain_dir / "VULNERABILITIES_REPORT.xlsx").is_file(),
        "tier1_items": [(v, badge) for v, badge in tier1],
        "p0_items": p0_items,
        "compliance_hits": compliance_hits,
    }


def generate_portfolio(base_dir: Path = DESKTOP_BASE) -> dict:
    with _PORTFOLIO_LOCK:
        return _generate_portfolio_locked(base_dir)


def _generate_portfolio_locked(base_dir: Path = DESKTOP_BASE) -> dict:
    base_dir.mkdir(parents=True, exist_ok=True)
    domains: list[dict] = []
    seen_dirs: set[Path] = set()
    cat_names = set(getattr(ds, "REPORT_CATEGORY_DIRS", ("Web-Testing", "CTF-Findings", "Mobile-iOS-Testing")))

    def _scan_dir_children(parent: Path, category_label: str = "") -> None:
        if not parent.is_dir():
            return
        for child in sorted(parent.iterdir()):
            if not child.is_dir() or child.name.startswith("."):
                continue
            if not category_label and child.name in cat_names:
                _scan_dir_children(child, category_label=child.name)
                continue
            if not ((child / "run.json").is_file() or (child / "vulnerabilities.json").is_file()):
                continue
            r_child = child.resolve()
            if r_child in seen_dirs:
                continue
            seen_dirs.add(r_child)
            rec = _analyze_domain_dir(child)
            if rec:
                rec["category"] = category_label or "Uncategorized"
                rec["rel_path"] = f"{category_label}/{child.name}" if category_label else child.name
                domains.append(rec)

    _scan_dir_children(base_dir)

    domains.sort(key=lambda d: (d["score"], -d["crit"], -d["high"], d["domain"]))
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    tot_crit = sum(d["crit"] for d in domains)
    tot_high = sum(d["high"] for d in domains)
    tot_med = sum(d["med"] for d in domains)
    tot_low = sum(d["low"] for d in domains)
    tot_t1 = sum(d["tier1_total"] for d in domains)
    tot_t2 = sum(d["tier2"] for d in domains)
    tot_t3 = sum(d["tier3"] for d in domains)
    tot_t4 = sum(d["tier4"] for d in domains)
    tot_fp = sum(d["fp"] for d in domains)
    tot_tok = sum(d["tokens"] for d in domains)
    tot_req = sum(d["requests"] for d in domains)

    avg_score = int(round(sum(d["score"] for d in domains) / len(domains))) if domains else 100
    if tot_crit > 0:
        org_risk = "CRITICAL"
    elif tot_high > 0:
        org_risk = "HIGH"
    elif tot_med > 0:
        org_risk = "MEDIUM"
    elif tot_low > 0:
        org_risk = "LOW"
    else:
        org_risk = "CLEAN / INFORMATIONAL"

    org_grade = "A+" if avg_score >= 97 else ("A" if avg_score >= 90 else ("B" if avg_score >= 80 else ("C" if avg_score >= 65 else ("D" if avg_score >= 45 else "F"))))

    all_p0 = [item for d in domains for item in d["p0_items"]]
    all_p0.sort(key=lambda x: (0 if x["severity"] == "CRITICAL" else 1, x["domain"], x["id"]))

    owasp_counts = Counter(c["owasp_web"] for d in domains for c in d["compliance_hits"])
    api_counts = Counter(c["owasp_api"] for d in domains for c in d["compliance_hits"])
    soc2_counts = Counter(c["soc2"] for d in domains for c in d["compliance_hits"])
    iso_counts = Counter(c["iso27001"] for d in domains for c in d["compliance_hits"])
    pci_counts = Counter(c["pci_dss"] for d in domains for c in d["compliance_hits"])

    # 1. Markdown Executive Portfolio Report
    md = [
        "# Whole-Enterprise Security Portfolio Report",
        "",
        f"> **Enterprise Posture Grade:** **`{org_grade}` (`{avg_score}/100` avg)** | **Overall Risk:** **`{org_risk}`**  ",
        f"> **Assessed Domains / Assets:** `{len(domains)}` | **Updated:** `{now_str}`  ",
        f"> **Total Tier 1 Confirmed:** `{tot_t1}` (`Critical: {tot_crit}`, `High: {tot_high}`, `Medium: {tot_med}`, `Low: {tot_low}`)  ",
        f"> **Tier 2 Possible / QA:** `{tot_t2}` | **Tier 3 Maybe:** `{tot_t3}` | **Tier 4 Info:** `{tot_t4}` | **Eliminated FPs:** `{tot_fp}`  ",
        f"> **Portfolio AI Telemetry:** `{tot_req}` requests · `{ds._fmt_tok_compact(tot_tok)}` total tokens",
        "",
        "---",
        "",
        "## 1. Domain Risk Leaderboard (Highest Risk First)",
        "",
        "| Grade | Score | Domain | Status | Crit | High | Med | Low | Tier 2 | FP Dropped | Reports |",
        "| :---: | :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |",
    ]
    for d in domains:
        rp = d.get("rel_path") or d["domain"]
        links = []
        if d["has_dashboard"]:
            links.append(f"[Dashboard]({rp}/ENTERPRISE_DASHBOARD.html)")
        if d["has_summary"]:
            links.append(f"[Summary]({rp}/ENTERPRISE_ASSESSMENT_SUMMARY.md)")
        if d["has_purple"]:
            links.append(f"[Purple]({rp}/PURPLE_TEAM_DEFENSE_AND_DETECTION.md)")
        if d["has_compliance"]:
            links.append(f"[Compliance]({rp}/COMPLIANCE_AND_RISK_MATRIX.md)")
        md.append(
            f"| **{d['grade']}** | `{d['score']}` | `{d['domain']}` | `{d['status']}` | **{d['crit']}** | **{d['high']}** | {d['med']} | {d['low']} | {d['tier2']} | {d['fp']} | {' · '.join(links) or rp} |"
        )

    md.extend(["", "---", "", f"## 2. Enterprise P0 Immediate Remediation Queue (24–72h) · `{len(all_p0)}` item(s)", ""])
    if all_p0:
        md.append("| Domain | Severity | CVSS | ID | Endpoint | Title |")
        md.append("| :--- | :---: | :---: | :--- | :--- | :--- |")
        for item in all_p0:
            md.append(
                f"| `{item['domain']}` | **{item['severity']}** | `{item['cvss']}` | `{item['id']}` | `{ds._snippet(item['endpoint'], 38)}` | {ds._snippet(item['title'], 65)} |"
            )
    else:
        md.append("_No confirmed Critical or High findings across the portfolio._")

    md.extend(["", "---", "", "## 3. Cross-Enterprise Compliance & OWASP Exposure Hotspots", ""])
    if owasp_counts:
        md.append("- **Top OWASP Web Categories:** " + ", ".join(f"`{k}` ({v})" for k, v in owasp_counts.most_common(6)))
        md.append("- **Top OWASP API Categories:** " + ", ".join(f"`{k}` ({v})" for k, v in api_counts.most_common(6)))
        md.append("- **Impacted SOC 2 Controls:** " + ", ".join(f"`{k}` ({v})" for k, v in soc2_counts.most_common(6)))
        md.append("- **Impacted ISO 27001:2022 Controls:** " + ", ".join(f"`{k}` ({v})" for k, v in iso_counts.most_common(6)))
        md.append("- **Impacted PCI-DSS v4.0 Reqs:** " + ", ".join(f"`{k}` ({v})" for k, v in pci_counts.most_common(6)))
    else:
        md.append("_No confirmed compliance exposures recorded across the portfolio._")

    (base_dir / "ENTERPRISE_PORTFOLIO_REPORT.md").write_text("\n".join(md) + "\n", encoding="utf-8")

    # 2. Offline Interactive CISO Portfolio HTML Dashboard
    e = html.escape
    risk_col = {"CRITICAL": "#ff4d6d", "HIGH": "#ff8c42", "MEDIUM": "#ffd166", "LOW": "#06d6a0"}.get(org_risk.split()[0], "#38bdf8")

    dom_rows = []
    for d in domains:
        rp = d.get("rel_path") or d["domain"]
        cat_lbl = d.get("category") or ""
        gcol = "#06d6a0" if d["score"] >= 80 else ("#ffd166" if d["score"] >= 60 else "#ff4d6d")
        dash_href = f"{rp}/ENTERPRISE_DASHBOARD.html" if d["has_dashboard"] else f"{rp}/README_SUMMARY.md"
        dom_rows.append(
            f"<tr>"
            f"<td><span class='grade' style='border-color:{gcol};color:{gcol}'>{e(d['grade'])}</span></td>"
            f"<td><code>{d['score']}/100</code></td>"
            f"<td><b><a href='{e(dash_href)}'>{e(d['domain'])}</a></b> <span class='tag'>{e(cat_lbl)}</span><div class='muted'>{e(d['run_name'])}</div></td>"
            f"<td><span class='tag'>{e(d['status'])}</span></td>"
            f"<td class='num crit'>{d['crit']}</td>"
            f"<td class='num high'>{d['high']}</td>"
            f"<td class='num med'>{d['med']}</td>"
            f"<td class='num low'>{d['low']}</td>"
            f"<td class='num'>{d['tier2']}</td>"
            f"<td class='num fp'>{d['fp']}</td>"
            f"<td class='num'>{e(ds._fmt_tok_compact(d['tokens']))}</td>"
            f"<td><a class='btn-link' href='{e(dash_href)}'>Open Dashboard &rarr;</a></td>"
            f"</tr>"
        )

    p0_rows = []
    for item in all_p0:
        sev_cls = "crit" if item["severity"] == "CRITICAL" else "high"
        p0_rows.append(
            f"<tr>"
            f"<td><a href='{e(item['domain'])}/ENTERPRISE_DASHBOARD.html'><code>{e(item['domain'])}</code></a></td>"
            f"<td class='{sev_cls}'><b>{e(item['severity'])}</b></td>"
            f"<td><code>{e(item['cvss'])}</code></td>"
            f"<td><code>{e(item['id'])}</code></td>"
            f"<td><code>{e(item['endpoint'][:46])}</code></td>"
            f"<td>{e(item['title'])}</td>"
            f"</tr>"
        )

    comp_cards = ""
    for label, counter in (
        ("OWASP Top 10 (Web)", owasp_counts),
        ("OWASP API Top 10", api_counts),
        ("SOC 2 / ISO 27001 / PCI-DSS", Counter({f"SOC2 {k}": v for k, v in soc2_counts.items()} | {f"ISO {k}": v for k, v in iso_counts.items()} | {f"PCI {k}": v for k, v in pci_counts.items()})),
    ):
        items_li = "".join(f"<li><code>{e(k)}</code> — <b>{v}</b> finding(s)</li>" for k, v in counter.most_common(6)) or "<li class='muted'>Clean baseline</li>"
        comp_cards += f"<div class='card'><h3>{e(label)}</h3><ul>{items_li}</ul></div>"

    # Load Advanced Skill Ecosystem summary for Skill Management section
    skill_panel_html = ""
    reg_file = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent))) / "skill-registry" / "registry.json"
    if reg_file.is_file():
        try:
            reg_data = json.loads(reg_file.read_text(encoding="utf-8", errors="ignore"))
            sk_list = reg_data.get("skills", [])
            ext_cnt = sum(1 for s in sk_list if s.get("source_type") == "external_curated")
            en_cnt = sum(1 for s in sk_list if s.get("enabled", True))
            tst_cnt = sum(1 for s in sk_list if s.get("test_status") == "Tested")
            sk_rows = []
            for s in sk_list:
                if s.get("source_type") != "external_curated":
                    continue
                sk_rows.append(
                    f"<tr><td><code>{e(s.get('skill_id',''))}</code></td>"
                    f"<td>{e(s.get('category',''))}</td>"
                    f"<td>{e(s.get('associated_agent',''))}</td>"
                    f"<td>{e(s.get('repository',''))} <code>{e(s.get('version',''))}</code></td>"
                    f"<td>{e(s.get('integration_status',''))} / {e(s.get('test_status',''))}</td>"
                    f"<td>{'Enabled' if s.get('enabled', True) else 'Disabled'}</td></tr>"
                )
            skill_panel_html = (
                f'<div class="panel" style="margin-top:16px">'
                f'<div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:10px">'
                f'<h2 style="margin:0">Skill Management &amp; Knowledge Base ({len(sk_list)} Total · {ext_cnt} Curated Upstream · {en_cnt} Enabled · {tst_cnt} Verified)</h2>'
                f'<a href="http://127.0.0.1:9095" target="_blank" style="color:#38bdf8;font-size:12.5px;text-decoration:none;border:1px solid var(--border);padding:5px 10px;border-radius:6px">Open Live Skill Admin Console (127.0.0.1:9095) →</a>'
                f'</div>'
                f'<div style="max-height:340px;overflow:auto"><table>'
                f'<thead><tr><th>Skill ID</th><th>Category</th><th>Associated Agent</th><th>Source Repo &amp; Version</th><th>Status</th><th>State</th></tr></thead>'
                f'<tbody>{"".join(sk_rows)}</tbody></table></div></div>'
            )
        except Exception:
            skill_panel_html = ""

    html_doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Strix Whole-Enterprise Security Portfolio</title>
<style>
:root {{ --bg:#0b1020; --panel:#121933; --panel2:#182242; --border:#27345e; --text:#e6ecf8; --muted:#94a3b8; --accent:#38bdf8; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); }}
.wrap {{ max-width:1400px; margin:0 auto; padding:24px; }}
.hero {{ display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:16px; background:linear-gradient(135deg,#131d3d,#0f172a); border:1px solid var(--border); border-radius:14px; padding:22px 26px; }}
.hero h1 {{ margin:0 0 6px; font-size:23px; }}
.sub {{ color:var(--muted); font-size:13px; }}
.badge {{ padding:10px 18px; border-radius:10px; font-weight:800; font-size:15px; border:2px solid {risk_col}; color:{risk_col}; background:rgba(255,255,255,0.05); }}
.kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr)); gap:14px; margin:18px 0; }}
.kpi {{ background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:16px; }}
.kpi .lbl {{ font-size:11.5px; color:var(--muted); text-transform:uppercase; letter-spacing:0.6px; }}
.kpi .val {{ font-size:28px; font-weight:800; margin:6px 0 4px; }}
.kpi .det {{ font-size:12px; color:var(--muted); }}
.panel {{ background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:18px; margin-bottom:18px; overflow-x:auto; }}
.panel h2 {{ margin:0 0 12px; font-size:16px; color:var(--accent); }}
table {{ width:100%; border-collapse:collapse; font-size:13px; }}
th,td {{ padding:9px 10px; border-bottom:1px solid #1e2a4a; text-align:left; }}
th {{ color:var(--muted); font-size:11.5px; text-transform:uppercase; }}
.num {{ text-align:right; font-variant-numeric:tabular-nums; font-weight:700; }}
.crit {{ color:#ff5c7c; }} .high {{ color:#ff9f43; }} .med {{ color:#ffd166; }} .low {{ color:#06d6a0; }} .fp {{ color:#38bdf8; }}
.grade {{ display:inline-block; padding:3px 9px; border-radius:8px; border:1.5px solid; font-weight:800; font-size:13px; }}
.tag {{ font-size:11px; padding:2px 8px; border-radius:999px; background:#1e293b; color:#cbd5e1; }}
a {{ color:#7dd3fc; text-decoration:none; }} a:hover {{ text-decoration:underline; }}
.btn-link {{ display:inline-block; padding:5px 10px; border-radius:7px; background:#172554; border:1px solid #2563eb; color:#bfdbfe; font-size:12px; font-weight:600; }}
.grid3 {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(300px,1fr)); gap:14px; }}
.card {{ background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:16px; }}
.card h3 {{ margin:0 0 10px; font-size:14px; color:var(--accent); }}
.card ul {{ margin:0; padding-left:18px; font-size:13px; }}
.card li {{ margin-bottom:5px; }}
.muted {{ color:var(--muted); font-size:11.5px; }}
code {{ font-family:ui-monospace,monospace; font-size:12px; color:#93c5fd; }}
.search {{ background:var(--panel2); color:var(--text); border:1px solid var(--border); border-radius:8px; padding:7px 12px; min-width:260px; font-size:13px; margin-bottom:12px; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hero">
    <div>
      <h1>Strix Whole-Enterprise Security Portfolio Command Center</h1>
      <div class="sub">Assessed Domains: <b>{len(domains)}</b> &nbsp;|&nbsp; Updated: {e(now_str)} &nbsp;|&nbsp; Location: <code>~/Desktop/Strix-Reports/</code></div>
    </div>
    <div class="badge">PORTFOLIO GRADE: {e(org_grade)} ({avg_score}/100) &nbsp;|&nbsp; RISK: {e(org_risk)}</div>
  </div>

  <div class="kpis">
    <div class="kpi"><div class="lbl">Assessed Domains</div><div class="val" style="color:#38bdf8">{len(domains)}</div><div class="det">Multi-domain enterprise footprint</div></div>
    <div class="kpi"><div class="lbl">Tier 1 · Confirmed</div><div class="val" style="color:#ff5c7c">{tot_t1}</div><div class="det">Crit: {tot_crit} · High: {tot_high} · Med: {tot_med} · Low: {tot_low}</div></div>
    <div class="kpi"><div class="lbl">Tier 2 · Possible / QA</div><div class="val" style="color:#ffd166">{tot_t2}</div><div class="det">Tier 3 Maybe: {tot_t3} · Tier 4 Info: {tot_t4}</div></div>
    <div class="kpi"><div class="lbl">False Positives Eliminated</div><div class="val" style="color:#06d6a0">{tot_fp}</div><div class="det">4-Gate Anti-FP + Exhaustion QA</div></div>
    <div class="kpi"><div class="lbl">Portfolio AI Telemetry</div><div class="val" style="color:#c4b5fd">{e(ds._fmt_tok_compact(tot_tok))}</div><div class="det">{tot_req:,} exact router requests</div></div>
  </div>

  <div class="panel">
    <h2>Domain Risk Leaderboard</h2>
    <input class="search" id="q" placeholder="Filter domains..." oninput="filterTbl()">
    <table id="domTbl">
      <thead><tr><th>Grade</th><th>Score</th><th>Domain</th><th>Status</th><th class="num">Crit</th><th class="num">High</th><th class="num">Med</th><th class="num">Low</th><th class="num">Tier 2</th><th class="num">FP</th><th class="num">Tokens</th><th>Action</th></tr></thead>
      <tbody>{''.join(dom_rows) if dom_rows else '<tr><td colspan="12" class="muted">No synced domain assessments yet.</td></tr>'}</tbody>
    </table>
  </div>

  <div class="panel">
    <h2>Organization-Wide P0 Remediation Queue (24–72 Hours · {len(all_p0)} Critical/High)</h2>
    <table>
      <thead><tr><th>Domain</th><th>Severity</th><th>CVSS</th><th>ID</th><th>Endpoint</th><th>Title</th></tr></thead>
      <tbody>{''.join(p0_rows) if p0_rows else '<tr><td colspan="6" class="muted">No confirmed Critical/High vulnerabilities across portfolio.</td></tr>'}</tbody>
    </table>
  </div>

  <div class="grid3">{comp_cards}</div>
  {skill_panel_html}
</div>
<script>
function filterTbl(){{
  const q=(document.getElementById('q').value||'').toLowerCase();
  document.querySelectorAll('#domTbl tbody tr').forEach(tr=>{{
    tr.style.display = (!q || tr.textContent.toLowerCase().includes(q)) ? '' : 'none';
  }});
}}
</script>
</body>
</html>
"""
    (base_dir / "ENTERPRISE_PORTFOLIO_DASHBOARD.html").write_text(html_doc, encoding="utf-8")

    xlsx_path = _write_portfolio_xlsx(
        base_dir=base_dir,
        now_str=now_str,
        org_grade=org_grade,
        avg_score=avg_score,
        org_risk=org_risk,
        domains=domains,
        owasp_counts=owasp_counts,
        api_counts=api_counts,
        soc2_counts=soc2_counts,
        iso_counts=iso_counts,
        pci_counts=pci_counts,
    )

    return {
        "domains": len(domains),
        "org_grade": org_grade,
        "avg_score": avg_score,
        "org_risk": org_risk,
        "tier1_total": tot_t1,
        "critical": tot_crit,
        "high": tot_high,
        "dashboard": str(base_dir / "ENTERPRISE_PORTFOLIO_DASHBOARD.html"),
        "xlsx": str(xlsx_path) if xlsx_path else "",
    }


def _write_portfolio_xlsx(
    *,
    base_dir: Path,
    now_str: str,
    org_grade: str,
    avg_score: int,
    org_risk: str,
    domains: list[dict],
    owasp_counts: Counter,
    api_counts: Counter,
    soc2_counts: Counter,
    iso_counts: Counter,
    pci_counts: Counter,
) -> Path | None:
    """Write consolidated 3-sheet Organization-Wide Excel Workbook (ENTERPRISE_PORTFOLIO_VULNERABILITIES.xlsx)."""
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
        from openpyxl.utils import get_column_letter
    except Exception:
        return None

    wb = Workbook()
    navy = PatternFill("solid", fgColor="1E293B")
    zebra = PatternFill("solid", fgColor="F8FAFC")
    white = PatternFill("solid", fgColor="FFFFFF")
    sev_fills = {
        "CRITICAL": PatternFill("solid", fgColor="FEE2E2"),
        "HIGH": PatternFill("solid", fgColor="FFEDD5"),
        "MEDIUM": PatternFill("solid", fgColor="FEF9C3"),
        "LOW": PatternFill("solid", fgColor="DCFCE7"),
    }
    sev_fonts = {
        "CRITICAL": Font(name="Calibri", size=10, bold=True, color="991B1B"),
        "HIGH": Font(name="Calibri", size=10, bold=True, color="9A3412"),
        "MEDIUM": Font(name="Calibri", size=10, bold=True, color="854D0E"),
        "LOW": Font(name="Calibri", size=10, bold=True, color="166534"),
    }
    hdr_font = Font(name="Calibri", size=10, bold=True, color="FFFFFF")
    body_font = Font(name="Calibri", size=10, color="0F172A")
    bold_font = Font(name="Calibri", size=10, bold=True, color="0F172A")
    thin = Side(style="thin", color="CBD5E1")
    bdr = Border(left=thin, right=thin, top=thin, bottom=thin)
    wrap_top = Alignment(vertical="top", wrap_text=True)
    ctr = Alignment(horizontal="center", vertical="center", wrap_text=True)

    def _hdr(ws, headers: list[str], widths: list[int], row: int = 1) -> None:
        ws.freeze_panes = f"A{row + 1}"
        for i, h in enumerate(headers, 1):
            c = ws.cell(row=row, column=i, value=h)
            c.fill = navy
            c.font = hdr_font
            c.alignment = ctr
            c.border = bdr
            ws.column_dimensions[get_column_letter(i)].width = widths[i - 1]
        ws.row_dimensions[row].height = 24

    # Sheet 1: Portfolio Overview
    ws1 = wb.active
    ws1.title = "Portfolio Overview"
    ws1.merge_cells("A1:K1")
    ws1["A1"].value = ds._xlsx_safe(f"Strix Enterprise Security Portfolio — Grade: {org_grade} ({avg_score}/100) | Risk: {org_risk} | Updated: {now_str}")
    ws1["A1"].fill = navy
    ws1["A1"].font = Font(name="Calibri", size=13, bold=True, color="FFFFFF")
    ws1["A1"].alignment = Alignment(horizontal="left", vertical="center", indent=1)
    ws1.row_dimensions[1].height = 28

    h1 = ["Grade", "Score", "Domain", "Status", "Critical", "High", "Medium", "Low", "Tier 2 Possible", "FP Eliminated", "Tokens Used"]
    _hdr(ws1, h1, [10, 10, 32, 14, 11, 11, 11, 11, 16, 15, 16], row=3)
    for idx, d in enumerate(domains, 4):
        vals = [d["grade"], d["score"], d["domain"], d["status"], d["crit"], d["high"], d["med"], d["low"], d["tier2"], d["fp"], ds._fmt_tok_compact(d["tokens"])]
        fl = zebra if idx % 2 == 0 else white
        for ci, rv in enumerate(vals, 1):
            cell = ws1.cell(row=idx, column=ci, value=ds._xlsx_safe(rv))
            cell.fill = fl
            cell.font = bold_font if ci in (1, 3) else body_font
            cell.border = bdr
            cell.alignment = wrap_top if ci == 3 else ctr
        ws1.row_dimensions[idx].height = 22
    ws1.auto_filter.ref = f"A3:K{max(4, len(domains) + 3)}"

    # Sheet 2: All Confirmed Findings
    ws2 = wb.create_sheet("All Confirmed Findings")
    h2 = [
        "Domain", "ID", "Severity", "CVSS", "SLA", "Title", "Method", "Endpoint",
        "Anti-FP QA", "MITRE ATT&CK", "OWASP Web", "OWASP API", "SOC 2", "ISO 27001", "PCI-DSS v4.0",
        "Description", "Step-by-Step PoC", "PoC Script", "Remediation", "Status",
    ]
    w2 = [26, 13, 12, 8, 13, 38, 9, 32, 32, 34, 28, 28, 16, 16, 18, 48, 52, 48, 48, 12]
    _hdr(ws2, h2, w2, row=1)
    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    all_rows = []
    for d in domains:
        for v, badge in d.get("tier1_items") or []:
            sev = str(v.get("severity") or "info").upper()
            all_rows.append((sev_rank.get(sev, 9), d["domain"], v, badge))
    all_rows.sort(key=lambda x: (x[0], x[1], str(x[2].get("id") or "")))

    for r_i, (_, dom, v, badge) in enumerate(all_rows, 2):
        sev = str(v.get("severity") or "info").upper()
        sla = "P0 (24-72h)" if sev in ("CRITICAL", "HIGH") else ("P1 (7-14d)" if sev == "MEDIUM" else "P2 (30d)")
        pt = ds._map_purple_team_defense(v)
        cm = ds._map_compliance_controls(v)
        vals = [
            dom, str(v.get("id") or ""), sev, v.get("cvss") or v.get("cvss_score") or "", sla,
            str(v.get("title") or ""), str(v.get("method") or "HTTP").upper(),
            str(v.get("endpoint") or v.get("target") or dom), badge, pt["technique"],
            cm["owasp_web"], cm["owasp_api"], cm["soc2"], cm["iso27001"], cm["pci_dss"],
            str(v.get("description") or ""), str(v.get("poc_description") or ""),
            str(v.get("poc_script_code") or ""), str(v.get("remediation_steps") or ""), "Open",
        ]
        fl = zebra if r_i % 2 == 0 else white
        for ci, rv in enumerate(vals, 1):
            cell = ws2.cell(row=r_i, column=ci, value=ds._xlsx_safe(rv))
            cell.border = bdr
            cell.alignment = ctr if ci in (2, 3, 4, 5, 7, 20) else wrap_top
            if ci == 3 and sev in sev_fills:
                cell.fill = sev_fills[sev]
                cell.font = sev_fonts[sev]
            else:
                cell.fill = fl
                cell.font = bold_font if ci in (1, 6) else body_font
        ws2.row_dimensions[r_i].height = 64
    ws2.auto_filter.ref = f"A1:{get_column_letter(len(h2))}{max(2, len(all_rows) + 1)}"

    # Sheet 3: Compliance Hotspots
    ws3 = wb.create_sheet("Compliance Hotspots")
    _hdr(ws3, ["Framework", "Control / Category", "Impacted Confirmed Findings"], [26, 48, 28], row=1)
    c_rows = []
    for fw, ctr_obj in (
        ("OWASP Top 10 (Web)", owasp_counts),
        ("OWASP API Top 10", api_counts),
        ("SOC 2", soc2_counts),
        ("ISO/IEC 27001:2022", iso_counts),
        ("PCI-DSS v4.0", pci_counts),
    ):
        for k, cnt in ctr_obj.most_common():
            c_rows.append((fw, k, cnt))
    for r_i, (fw, k, cnt) in enumerate(c_rows, 2):
        fl = zebra if r_i % 2 == 0 else white
        for ci, rv in enumerate((fw, k, cnt), 1):
            cell = ws3.cell(row=r_i, column=ci, value=ds._xlsx_safe(rv))
            cell.fill = fl
            cell.font = bold_font if ci == 1 else body_font
            cell.border = bdr
            cell.alignment = ctr if ci == 3 else wrap_top
        ws3.row_dimensions[r_i].height = 22
    ws3.auto_filter.ref = f"A1:C{max(2, len(c_rows) + 1)}"

    out_p = base_dir / "ENTERPRISE_PORTFOLIO_VULNERABILITIES.xlsx"
    tmp_p = base_dir / ".ENTERPRISE_PORTFOLIO_VULNERABILITIES.tmp.xlsx"
    try:
        wb.save(str(tmp_p))
        os.replace(tmp_p, out_p)
        return out_p
    except Exception:
        try:
            if tmp_p.exists():
                tmp_p.unlink()
        except OSError:
            pass
        return None


def run_batch(targets_file: str, parallel: int, instruction: str) -> int:
    p = Path(targets_file).expanduser()
    if not p.is_file():
        print(f"[Strix Batch] Targets file not found: {p}", file=sys.stderr)
        return 2
    targets = [
        ln.strip()
        for ln in p.read_text(encoding="utf-8", errors="ignore").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    if not targets:
        print("[Strix Batch] No targets found in file.", file=sys.stderr)
        return 2

    workers = max(1, min(3, parallel))
    print(f"[Strix Batch] Launching authorized enterprise assessment across {len(targets)} target(s) (parallel={workers})...", flush=True)

    def _run_one(tgt: str) -> tuple[str, int]:
        cmd = [__import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "bin/strix"), "-n", "-t", tgt]
        if instruction.strip():
            cmd.extend(["--instruction", instruction.strip()])
        print(f"[Strix Batch] START -> {tgt}", flush=True)
        env = dict(os.environ)
        env["STRIX_NO_HUD"] = "1"
        rc = subprocess.call(cmd, env=env)
        if workers <= 1:
            summary = generate_portfolio(DESKTOP_BASE)
            print(f"[Strix Batch] DONE  -> {tgt} (rc={rc}) | Portfolio Grade: {summary['org_grade']} ({summary['avg_score']}/100)", flush=True)
        else:
            print(f"[Strix Batch] DONE  -> {tgt} (rc={rc})", flush=True)
        return tgt, rc

    failures = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        for _tgt, rc in ex.map(_run_one, targets):
            if rc != 0:
                failures += 1

    final = generate_portfolio(DESKTOP_BASE)
    print(f"[Strix Batch] COMPLETE -> {final['dashboard']} ({final['domains']} domains, Grade {final['org_grade']})", flush=True)
    return 0 if failures == 0 else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="Strix Enterprise Portfolio Rollup & Multi-Domain Batch Scaler")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_roll = sub.add_parser("rollup", help="Rebuild ~/Desktop/Strix-Reports/ENTERPRISE_PORTFOLIO_DASHBOARD.html")
    p_roll.add_argument("--base-dir", default=str(DESKTOP_BASE))

    p_batch = sub.add_parser("batch", help="Run authorized multi-domain batch assessment from targets file")
    p_batch.add_argument("targets_file")
    p_batch.add_argument("--parallel", type=int, default=1, help="Concurrent targets (1-3, default 1)")
    p_batch.add_argument("--instruction", default="", help="Optional custom assessment objective")

    args = ap.parse_args()
    if args.cmd == "rollup":
        res = generate_portfolio(Path(args.base_dir))
        print(json.dumps(res, indent=2))
        return 0
    return run_batch(args.targets_file, args.parallel, args.instruction)


if __name__ == "__main__":
    raise SystemExit(main())
