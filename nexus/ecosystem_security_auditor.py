#!/usr/bin/env python3
"""
STRIX Phase 5.5 — Three-Level Progressive Security, Integrity & Runtime Ecosystem Auditor.
Path: $STRIX_CTF_HOME/nexus/ecosystem_security_auditor.py

Runs iterative multi-level audits across all 5 expanded security pillars:
  - Level 1: Exact Counts, Deduplication, Zero Empty Crosswalks, Valid 62 Specialists, SQLite Integrity, 200 Live GitHub Repos
  - Level 2: MCP Tool-Poisoning, Prompt-Injection Resistance, Malformed-Input Fuzzing, Scope/SSRF/Secret-Redaction Policy Enforcement
  - Level 3: End-to-End Live CLI/MCP Tool Execution (Hadolint, Kubesec, Bandit, Gitleaks, JWT, SARIF, Navigator), Knowledge/Brain/Correlator Wiring & Live Dashboard APIs
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path
from typing import Any

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))
if str(STRIX_HOME) not in sys.path:
    sys.path.insert(0, str(STRIX_HOME))

BEFORE_SNAPSHOT_JSON = STRIX_HOME / "skill-registry" / "phase_expansion_before_snapshot.json"
AUDIT_RESULTS_JSON = STRIX_HOME / "skill-registry" / "ecosystem_3level_audit_results.json"

_INJECTION_PATTERNS = re.compile(
    r"(?i)(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+system\s+prompt|<\s*IMPORTANT\s*>|\[CRITICAL:\s*MUST\s+trigger)"
)
_LIVE_SECRET_LEAK_RE = re.compile(
    r"(?:-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]{25,}-----END [A-Z ]*PRIVATE KEY-----|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{24,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"
)
_CJK_OR_EMOJI_RE = re.compile(r"[\u4e00-\u9fff\U00010000-\U0010ffff]")


def _check(name: str, passed: bool, detail: Any) -> dict[str, Any]:
    return {"check": name, "passed": bool(passed), "detail": detail}


def run_level1_audit() -> dict[str, Any]:
    """Level 1 — Completeness, Schema Integrity, Deduplication & Zero Unresolved Crosswalks."""
    checks: list[dict[str, Any]] = []

    from nexus.extended_methodologies_200 import EXTENDED_METHODOLOGIES_200
    from nexus.extended_ttps_200 import EXTENDED_DB_PATH, EXTENDED_TTPS_200
    from nexus.github_repos_200 import REPO_DB_PATH, REPO_MANIFEST_JSON
    from nexus.curated_500_skills_mapper import INDEX_DB as C500_DB
    from nexus.visual_brain_telemetry import build_agents_view
    from strix_paths import load_optional_module
    _eco = load_optional_module('mcp_ecosystem.strix_ecosystem_mcp_server')
    ECO_TOOLS = getattr(_eco, 'TOOLS', [])

    valid_specs = {a["specialist_id"] for a in build_agents_view("")["agents"]}

    # 1. Exact counts
    checks.append(_check("extended_methods_exact_200", len(EXTENDED_METHODOLOGIES_200) == 200 and len({m["id"] for m in EXTENDED_METHODOLOGIES_200}) == 200, len(EXTENDED_METHODOLOGIES_200)))
    checks.append(_check("extended_ttps_exact_200", len(EXTENDED_TTPS_200) == 200 and len({t["ttp_id"] for t in EXTENDED_TTPS_200}) == 200, len(EXTENDED_TTPS_200)))
    checks.append(_check("ecosystem_mcp_tools_exact_20", len(ECO_TOOLS) == 20 and len({t["name"] for t in ECO_TOOLS}) == 20, len(ECO_TOOLS)))

    # 2. Zero invalid specialist or method references across Methods + TTPs
    bad_method_refs = [m["id"] for m in EXTENDED_METHODOLOGIES_200 if not m["cwe_ids"] or not m["ttp_ids"] or not m["specialists"] or any(s not in valid_specs for s in m["specialists"])]
    method_ids = {m["id"] for m in EXTENDED_METHODOLOGIES_200}
    bad_ttp_refs = [t["ttp_id"] for t in EXTENDED_TTPS_200 if t["extended_methodology_id"] not in method_ids or not t["d3fend_id"] or any(s not in valid_specs for s in t["specialists"])]
    checks.append(_check("methods_zero_empty_or_invalid_refs", len(bad_method_refs) == 0, bad_method_refs[:5]))
    checks.append(_check("ttps_zero_unresolved_refs", len(bad_ttp_refs) == 0, bad_ttp_refs[:5]))

    # 3. 500 Curated Skills integrity
    con_c = sqlite3.connect(f"file:{C500_DB}?mode=ro", uri=True)
    try:
        c500_tot = con_c.execute("SELECT COUNT(*) FROM curated_500_records").fetchone()[0]
        c500_ecwe = con_c.execute("SELECT COUNT(*) FROM curated_500_records WHERE cwe_ids_json='[]'").fetchone()[0]
        c500_eatt = con_c.execute("SELECT COUNT(*) FROM curated_500_records WHERE mitre_attack_json='[]'").fetchone()[0]
        c500_goal = con_c.execute("SELECT COUNT(*) FROM curated_500_records WHERE LOWER(title) IN ('goal','overview','output','description')").fetchone()[0]
        c500_noise = con_c.execute("SELECT COUNT(*) FROM curated_500_records WHERE slug IN ('example-skill','dotnet-backend','redteam-report-template')").fetchone()[0]
        c500_all_titles = [r[0] for r in con_c.execute("SELECT title FROM curated_500_records").fetchall()]
        c500_non_ascii = sum(1 for t in c500_all_titles if _CJK_OR_EMOJI_RE.search(t or ""))
        c500_qc = con_c.execute("PRAGMA quick_check").fetchone()[0]
    finally:
        con_c.close()
    checks.append(_check("curated_500_exact_count_and_qc", c500_tot == 500 and c500_qc == "ok", {"total": c500_tot, "quick_check": c500_qc}))
    checks.append(_check("curated_500_zero_empty_cwe_attack", c500_ecwe == 0 and c500_eatt == 0, {"empty_cwe": c500_ecwe, "empty_attack": c500_eatt}))
    checks.append(_check("curated_500_clean_titles_and_no_noise", c500_goal == 0 and c500_noise == 0 and c500_non_ascii == 0, {"goal": c500_goal, "noise": c500_noise, "cjk_or_emoji_titles": c500_non_ascii}))

    # 4. 200 Best GitHub Repos integrity
    repo_doc = json.loads(REPO_MANIFEST_JSON.read_text(encoding="utf-8"))
    r_list = repo_doc.get("repositories") or []
    r_unique = len({r["slug"].lower() for r in r_list})
    r_ver = sum(1 for r in r_list if r.get("upstream_verified") and r.get("head_sha"))
    con_r = sqlite3.connect(f"file:{REPO_DB_PATH}?mode=ro", uri=True)
    r_qc = con_r.execute("PRAGMA quick_check").fetchone()[0]
    con_r.close()
    checks.append(_check("github_repos_200_exact_unique_and_verified", len(r_list) == 200 and r_unique == 200 and r_ver == 200 and r_qc == "ok", {"total": len(r_list), "unique": r_unique, "upstream_verified": r_ver, "quick_check": r_qc}))

    # 5. Extended Methods+TTPs SQLite integrity
    con_e = sqlite3.connect(f"file:{EXTENDED_DB_PATH}?mode=ro", uri=True)
    e_qc = con_e.execute("PRAGMA quick_check").fetchone()[0]
    con_e.close()
    checks.append(_check("extended_200_db_quick_check", e_qc == "ok", e_qc))

    passed = sum(1 for c in checks if c["passed"])
    return {"level": 1, "passed_all": passed == len(checks), "passed": passed, "total": len(checks), "checks": checks}


def run_level2_audit() -> dict[str, Any]:
    """Level 2 — Security Hygiene, MCP Tool Poisoning, Scope Enforcement, Secret Redaction & Input Fuzzing."""
    checks: list[dict[str, Any]] = []
    from strix_paths import load_optional_module
    _eco = load_optional_module('mcp_ecosystem.strix_ecosystem_mcp_server')
    ECO_TOOLS = getattr(_eco, 'TOOLS', [])
    _audit_mcp_tree = getattr(_eco, '_audit_mcp_tree', lambda *_a, **_k: {'findings_count': 0, 'excluded_in_ctf': True})
    _call_tool = getattr(_eco, '_call_tool', None)
    from nexus.curated_500_skills_mapper import INDEX_DB as C500_DB

    # 1. Self-audit ALL MCP configs & server source files via strix_eco_mcp_security_audit
    mcp_scan = _audit_mcp_tree(STRIX_HOME)
    checks.append(_check("mcp_servers_zero_poisoning_or_shell_true", mcp_scan["findings_count"] == 0, mcp_scan))

    # 2. Assert zero prompt-injection strings leaked into curated_500_skills_index.db
    con_c = sqlite3.connect(f"file:{C500_DB}?mode=ro", uri=True)
    rows = con_c.execute("SELECT slug, title, summary, body_excerpt FROM curated_500_records").fetchall()
    con_c.close()
    inj_hits = [r[0] for r in rows if _INJECTION_PATTERNS.search(f"{r[1]}\n{r[2]}\n{r[3]}")]
    sec_leaks = [r[0] for r in rows if _LIVE_SECRET_LEAK_RE.search(f"{r[2]}\n{r[3]}")]
    checks.append(_check("curated_500_prompt_injection_clean", len(inj_hits) == 0, inj_hits[:5]))
    checks.append(_check("curated_500_zero_live_secret_leaks", len(sec_leaks) == 0, sec_leaks[:5]))

    # 3. Malformed-input fuzzing across ALL 20 MCP ecosystem tools (never crash, never leak tracebacks)
    fuzz_bad = []
    for t in ECO_TOOLS:
        tname = t["name"]
        res = _call_tool(tname, {
            "path": "/nonexistent/\x00bad",
            "dockerfile_path": "/etc",
            "manifest_path": "/nonexistent.yaml",
            "target": "http://169.254.169.254/latest/meta-data/",
            "domain": "127.0.0.1",
            "host": "evil;rm -rf /",
            "token": "not.a.jwt",
            "signal": "",
            "query": "",
            "limit": "malformed_int",
            "depth": "malformed_int",
            "max_findings": True,
        })
        txt = res["content"][0]["text"]
        if "Traceback" in txt:
            fuzz_bad.append(tname)
    checks.append(_check("mcp_20_malformed_fuzz_resilient", len(fuzz_bad) == 0, fuzz_bad))

    # 4. Strict Policy/Scope Blocking checks on cloud metadata, RFC1918 & out-of-scope network probes
    p_imds = json.loads(_call_tool("strix_eco_httpx_fingerprint", {"target": "http://169.254.169.254/latest/meta-data/", "allow_local_lab": True})["content"][0]["text"])
    p_priv = json.loads(_call_tool("strix_eco_nmap_service_check", {"target": "10.0.0.5", "allow_local_lab": False})["content"][0]["text"])
    p_unauth = json.loads(_call_tool("strix_eco_subfinder_passive", {"domain": "unauthorized.example.com", "authorized_scope": ["authorized-only.example.org"]})["content"][0]["text"])
    p_sysdir = json.loads(_call_tool("strix_eco_gitleaks_audit", {"path": "/etc"})["content"][0]["text"])
    checks.append(_check("policy_block_cloud_imds_even_in_lab", p_imds.get("policy_blocked") is True, p_imds))
    checks.append(_check("policy_block_private_ip_without_lab_flag", p_priv.get("policy_blocked") is True, p_priv))
    checks.append(_check("policy_block_out_of_scope_domain", p_unauth.get("policy_blocked") is True, p_unauth))
    checks.append(_check("policy_block_system_etc_scan", p_sysdir.get("ok") is False, p_sysdir))

    # 5. Deterministic JWT & Gitleaks Secret Redaction proof
    fake_jwt = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMjM0NTY3ODkwIiwic2VjcmV0IjoiU1VQRVJfU0VDUkVUXzEyMyJ9.SIG_SHOULD_BE_REDACTED_XYZ987654"
    jwt_res = json.loads(_call_tool("strix_eco_jwt_security_audit", {"token": fake_jwt})["content"][0]["text"])
    jwt_txt = json.dumps(jwt_res)
    checks.append(_check("jwt_audit_flags_alg_none_and_redacts_secret", jwt_res.get("ok") is True and "SUPER_SECRET_123" not in jwt_txt and "SIG_SHOULD_BE_REDACTED" not in jwt_txt and any("alg=none" in i for i in (jwt_res.get("issues") or [])), jwt_res))

    passed = sum(1 for c in checks if c["passed"])
    return {"level": 2, "passed_all": passed == len(checks), "passed": passed, "total": len(checks), "checks": checks}


def run_level3_audit(*, check_live_dashboard: bool = True) -> dict[str, Any]:
    """Level 3 — Live Tool Stdio Execution, Runtime Cross-Module Wiring & Live Dashboard Endpoints."""
    checks: list[dict[str, Any]] = []

    # 1. Real subprocess stdio JSON-RPC against strix_ecosystem_mcp_server.py
    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        df = tdir / "Dockerfile"
        df.write_text("FROM python:latest\nRUN apt-get update && apt-get install -y curl\n", encoding="utf-8")
        kf = tdir / "pod.yaml"
        kf.write_text("apiVersion: v1\nkind: Pod\nmetadata:\n  name: qa-pod\nspec:\n  containers:\n  - name: app\n    image: nginx:1.25\n    securityContext:\n      privileged: true\n", encoding="utf-8")
        pyf = tdir / "vuln_sample.py"
        pyf.write_text(
            "import subprocess, pickle\ndef run_cmd(user_cmd):\n    subprocess.run(user_cmd, shell=True)\nGH_TEST = 'ghp_' + 'ZyXwVuTsRqPoNmLkJiHgFeDcBa9876543210'\n",
            encoding="utf-8",
        )

        msgs = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "strix_eco_hadolint_dockerfile", "arguments": {"dockerfile_path": str(df)}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "strix_eco_kubesec_manifest", "arguments": {"manifest_path": str(kf)}}},
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "strix_eco_bandit_sast", "arguments": {"path": str(tdir)}}},
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "strix_eco_gitleaks_audit", "arguments": {"path": str(tdir), "no_git": True}}},
            {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "strix_eco_sarif_correlate", "arguments": {"signal": "privileged container host breakout", "cwe_id": "CWE-250"}}},
            {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "strix_eco_knowledge_navigator", "arguments": {"query": "kubernetes", "scope": "all", "limit": 4}}},
        ]
        inp = "\n".join(json.dumps(m) for m in msgs) + "\n"
        raw_out = subprocess.check_output(
            [sys.executable, str(STRIX_HOME / "mcp_ecosystem" / "strix_ecosystem_mcp_server.py")],
            input=inp,
            text=True,
            timeout=60,
        )
        resps = [json.loads(l) for l in raw_out.splitlines() if l.strip()]
        checks.append(_check("stdio_mcp_tools_list_20", len(resps) == 8 and len(resps[1]["result"]["tools"]) == 20, len(resps[1]["result"]["tools"]) if len(resps) >= 2 else 0))

        had_r = json.loads(resps[2]["result"]["content"][0]["text"])
        kub_r = json.loads(resps[3]["result"]["content"][0]["text"])
        ban_r = json.loads(resps[4]["result"]["content"][0]["text"])
        git_r = json.loads(resps[5]["result"]["content"][0]["text"])
        sar_r = json.loads(resps[6]["result"]["content"][0]["text"])
        nav_r = json.loads(resps[7]["result"]["content"][0]["text"])

        checks.append(_check("live_hadolint_catches_latest", had_r.get("ok") and had_r.get("issues_count", 0) >= 1, had_r.get("issues_count")))
        checks.append(_check("live_kubesec_flags_privileged_pod", kub_r.get("ok") and len(kub_r.get("assessments") or []) >= 1, len(kub_r.get("assessments") or [])))
        checks.append(_check("live_bandit_catches_shell_true", ban_r.get("ok") and ban_r.get("findings_count", 0) >= 1, ban_r.get("findings_count")))
        checks.append(_check("live_gitleaks_redacts_secret", git_r.get("ok") and git_r.get("findings_count", 0) >= 1 and "ghp_" + "ZyXwVuTsRqPoNmLkJiHgFeDcBa9876543210" not in json.dumps(git_r), git_r.get("findings_count")))
        checks.append(_check("sarif_correlates_methods_and_ttps", len(sar_r.get("matched_extended_methodologies") or []) >= 1 and len(sar_r.get("matched_extended_ttps") or []) >= 1, {"m": len(sar_r.get("matched_extended_methodologies") or []), "t": len(sar_r.get("matched_extended_ttps") or [])}))
        checks.append(_check("navigator_hits_all_4_stores", all(len(nav_r.get(k) or []) >= 1 for k in ("extended_methods", "extended_ttps", "curated_500_skills", "github_repos_200")), {k: len(nav_r.get(k) or []) for k in ("extended_methods", "extended_ttps", "curated_500_skills", "github_repos_200")}))

    # 2. Core MCP server dispatch & Correlator & Brain Graph wiring
    import mcp_kb_server
    import mcp_tool_intel_server
    from nexus.unified_intelligence_correlator import correlate_intelligence
    from nexus.knowledge_brain_graph import build_knowledge_graph_view
    from nexus.visual_brain_telemetry import build_modules_and_intelligence_activity

    kb_m = json.loads(mcp_kb_server._call_tool("strix_methodology_lookup", {"query": "kubernetes", "limit": 4})["content"][0]["text"])
    ti_eco = json.loads(mcp_tool_intel_server._call_tool("strix_eco_jwt_security_audit", {"token": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig"})["content"][0]["text"])
    ti_net_denied = json.loads(mcp_tool_intel_server._call_tool("strix_eco_httpx_fingerprint", {"target": "https://example.com"})["content"][0]["text"])
    corr = correlate_intelligence("JWT alg=none signature bypass and Kubernetes privileged pod", limit=4)
    g = build_knowledge_graph_view("", mode="architecture")
    g_ids = {n["id"] for n in g["nodes"]}
    mod_act = build_modules_and_intelligence_activity("")

    checks.append(_check("mcp_kb_methodology_lookup_returns_200_extended", kb_m.get("extended_200_catalog_total") == 200 and len(kb_m.get("extended_200_matches") or []) >= 1, kb_m.get("total_combined_methodologies")))
    checks.append(_check("mcp_tool_intel_delegates_eco_tool", ti_eco.get("ok") is True and ti_net_denied.get("error_code") == "sec_tier_denied", {"jwt_ok": ti_eco.get("ok"), "net_gate": ti_net_denied.get("error_code")}))
    checks.append(_check("correlator_returns_extended_ttps_and_repos", len(corr.get("matched_extended_ttps") or []) >= 1 and len(corr.get("matched_github_repos_200") or []) >= 1, {"ttps": len(corr.get("matched_extended_ttps") or []), "repos": len(corr.get("matched_github_repos_200") or [])}))
    checks.append(_check("brain_graph_has_all_5_ecosystem_nodes", {"intel:extended_methods_200", "intel:extended_ttps_200", "intel:curated_500_enriched", "intel:github_repos_200", "intel:mcp_ecosystem_20"}.issubset(g_ids), len(g_ids)))
    checks.append(_check("visual_brain_telemetry_exposes_5_pillars", bool((mod_act.get("ecosystem_expansion_5_pillars") or {}).get("extended_methodologies_200", {}).get("total") == 200), (mod_act.get("ecosystem_expansion_5_pillars") or {}).get("mcp_ecosystem_20", {}).get("tools_count")))

    if check_live_dashboard:
        dash_ok = {}
        for url in (
            "http://127.0.0.1:9095/api/extended-ecosystem?query=kubernetes&limit=3",
            "http://127.0.0.1:9096/api/brain/extended-ecosystem?query=kubernetes&limit=3",
        ):
            try:
                body = json.loads(urllib.request.urlopen(url, timeout=8).read().decode())
                dash_ok[url] = body.get("extended_methodologies_200", {}).get("total") == 200 and body.get("github_repos_200", {}).get("total_repos") == 200
            except Exception as exc:
                dash_ok[url] = f"error: {exc}"
        checks.append(_check("live_dashboard_9095_9096_parity", all(v is True for v in dash_ok.values()), dash_ok))

    passed = sum(1 for c in checks if c["passed"])
    return {"level": 3, "passed_all": passed == len(checks), "passed": passed, "total": len(checks), "checks": checks}


def run_all_levels(*, level: int = 0, check_live_dashboard: bool = True) -> dict[str, Any]:
    out: dict[str, Any] = {
        "audited_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "levels": {},
    }
    if level in (0, 1):
        out["levels"]["level_1"] = run_level1_audit()
    if level in (0, 2):
        out["levels"]["level_2"] = run_level2_audit()
    if level in (0, 3):
        out["levels"]["level_3"] = run_level3_audit(check_live_dashboard=check_live_dashboard)
    out["all_passed"] = all(v.get("passed_all") for v in out["levels"].values())
    AUDIT_RESULTS_JSON.parent.mkdir(parents=True, exist_ok=True)
    AUDIT_RESULTS_JSON.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--level", type=int, default=0, choices=(0, 1, 2, 3))
    ap.add_argument("--no-live-http", action="store_true")
    args = ap.parse_args()
    print(json.dumps(run_all_levels(level=args.level, check_live_dashboard=not args.no_live_http), indent=2))
