#!/usr/bin/env python3
"""
STRIX PHASE 5.4 — Section 10/11/12 deliverable generator
(`$STRIX_CTF_HOME/nexus/phase5_4/generate_phase5_4_deliverables.py`).

Generates, strictly from measured data:
  * $STRIX_CTF_HOME/STRIX_CTF_REGRESSION_REPORT.md
  * $STRIX_CTF_HOME/STRIX_PHASE5_4_CTF_INTELLIGENCE_REPORT.html
  * an exact copy of the HTML for user viewing in the Antigravity brain directory

Every number rendered is computed at generation time from:
  - strix_ctf_edu_kb.db (opened read-only, `?mode=ro`)
  - the Phase 5.4 JSON / Markdown deliverables written by sibling workers
  - live execution of the 5 regression suites (subprocess, timed, parsed)
  - read-only production hygiene probes (record counts, SHA-256, HTTP GET status, process listing)

Nothing is hardcoded except file paths, the approved-repo list, and the baseline production
KB record counts captured read-only BEFORE Phase 5.4 ingestion began (see PROD_KB_BASELINE).
This script never writes to production databases, never restarts services, and never touches
sibling-owned files.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import html
import json
import math
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any

ROOT = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent.parent)))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

EDU_DB = ROOT / "external_knowledge" / "ctf_edu_library" / "strix_ctf_edu_kb.db"
RESEARCH_DIR = ROOT / "research" / "phase5_4_ctf_edu"
BRAIN_COPY = Path("~/.gemini/antigravity/brain/4fa6014b-369f-47af-b703-e34fb9b9a850/STRIX_PHASE5_4_CTF_INTELLIGENCE_REPORT.html")

DOCS_REPORTS = ROOT / "docs" / "reports"
INVENTORY_JSON = DOCS_REPORTS / "STRIX_CTF_SOURCE_INVENTORY.json"
MAPPING_JSON = DOCS_REPORTS / "STRIX_CTF_KNOWLEDGE_MAPPING.json"
CATEGORY_JSON = DOCS_REPORTS / "STRIX_CTF_CATEGORY_MATRIX.json"
DUPLICATE_JSON = DOCS_REPORTS / "STRIX_CTF_DUPLICATE_REPORT.json"
LICENSE_MD = DOCS_REPORTS / "STRIX_CTF_LICENSE_REPORT.md"
RETRIEVAL_JSON = DOCS_REPORTS / "STRIX_CTF_RETRIEVAL_BENCHMARK.json"
REASONING_JSON = DOCS_REPORTS / "STRIX_CTF_REASONING_COMPARISON.json"
ROLLBACK_MD = DOCS_REPORTS / "STRIX_PHASE5_4_ROLLBACK.md"
REGRESSION_MD = DOCS_REPORTS / "STRIX_CTF_REGRESSION_REPORT.md"
REPORT_HTML = DOCS_REPORTS / "STRIX_PHASE5_4_CTF_INTELLIGENCE_REPORT.html"

DELIVERABLES_10 = [
    INVENTORY_JSON, MAPPING_JSON, CATEGORY_JSON, DUPLICATE_JSON, LICENSE_MD,
    RETRIEVAL_JSON, REASONING_JSON, REGRESSION_MD, REPORT_HTML, ROLLBACK_MD,
]

SUITES: list[tuple[str, list[str], str]] = [
    ("tests/test_phase5_4_ctf_educational_library.py", ["tests/test_phase5_4_ctf_educational_library.py", "-v"], "unittest"),
    ("tests/test_ctf_intelligence_node.py", ["tests/test_ctf_intelligence_node.py"], "ctf_summary"),
    ("tests/test_closed_loop_learning_v54.py", ["tests/test_closed_loop_learning_v54.py", "-v"], "unittest"),
    ("tests/test_phase5_2_reasoning_validation_and_qa.py", ["tests/test_phase5_2_reasoning_validation_and_qa.py", "-v"], "unittest"),
    ("tests/test_phase5_3_independent_generalization_qa.py", ["tests/test_phase5_3_independent_generalization_qa.py", "-v"], "unittest"),
]

SECTION3_CATEGORIES = [
    "general_security_fundamentals", "linux_and_operating_systems", "networking_and_protocols",
    "web_application_security", "api_security_concepts", "cryptography", "reverse_engineering",
    "memory_safety", "digital_forensics", "steganography", "public_source_information_analysis",
    "mobile_security", "hardware_and_iot_security", "firmware_analysis", "cloud_security",
    "blockchain_security", "secure_programming", "defensive_security_controls",
]
NAMESPACES = ["production_security_knowledge", "educational_ctf_concepts", "historical_challenge_artifacts",
              "laboratory_specific_solutions", "benchmark_ground_truth"]

# Read-only production KB record counts captured by qa-report-builder at 2026-12-09T01:06:36+05:30,
# before any Phase 5.4 artefact existed (zero-deletion baseline).
PROD_KB_BASELINE: dict[str, dict[str, int]] = {
    "external_knowledge/dual_kb_index.db": {"kb_records": 38220, "kb_relationships": 193820, "kb_crosswalk": 3019},
    "knowledge-base/strix_kb.db": {"docs": 9425},
}
FROZEN_BACKUPS = ["backup-phase5-3-freeze-20261208", "backup-phase5-4-learning-20261208",
                  "backup-phase5-4-gaps-20261209", "backup-phase5-4-ctf-edu-20261209"]
LIVE_ENDPOINTS = {"9092": "http://127.0.0.1:9092/health", "9095": "http://127.0.0.1:9095/api/ctf/status",
                  "9096": "http://127.0.0.1:9096/"}


# ======================================================================================
# helpers
# ======================================================================================
def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


def _sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _ro(p: Path) -> sqlite3.Connection:
    con = sqlite3.connect(f"file:{p}?mode=ro", uri=True, timeout=10)
    con.row_factory = sqlite3.Row
    return con


def _j(p: Path) -> Any:
    return json.loads(p.read_text(encoding="utf-8"))


def esc(v: Any) -> str:
    return html.escape(str(v), quote=True)


def pct(v: float | None, digits: int = 1) -> str:
    if v is None:
        return "n/a"
    return f"{v * 100:.{digits}f}%"


# ======================================================================================
# 1. regression suite execution
# ======================================================================================
_UT_LINE = re.compile(r"^(test_\w+) \(([\w.]+)\)(?:\n.*?)? \.\.\. (ok|FAIL|ERROR|skipped.*|expected failure|unexpected success)\s*$", re.M)
_UT_RAN = re.compile(r"^Ran (\d+) tests? in ([\d.]+)s", re.M)
_UT_FAILED = re.compile(r"^FAILED \(([^)]*)\)", re.M)
_CTF_LINE = re.compile(r"^\[(PASS|FAIL)\] ([^:]+):\s*(.*)$", re.M)
_CTF_SUM = re.compile(r"SUMMARY:\s*(\d+)/(\d+)\s*PASSED")


def _live_probe() -> dict[str, Any]:
    out: dict[str, Any] = {"captured_at": _now(), "endpoints": {}, "strix_real_processes": []}
    for port, url in LIVE_ENDPOINTS.items():
        try:
            with urllib.request.urlopen(url, timeout=4) as r:
                out["endpoints"][port] = {"url": url, "http_status": int(r.status)}
        except Exception as exc:  # noqa: BLE001
            code = getattr(exc, "code", None)
            out["endpoints"][port] = {"url": url, "http_status": int(code) if code else None, "error": type(exc).__name__}
    try:
        ps = subprocess.run(["pgrep", "-f", "bin/strix.real"], capture_output=True, text=True, timeout=5).stdout.split()
        out["strix_real_processes"] = sorted(int(x) for x in ps if x.isdigit())
    except Exception:  # noqa: BLE001
        pass
    return out


def run_suites() -> list[dict[str, Any]]:
    env = dict(os.environ, STRIX_TEST_MODE="1", PYTHONDONTWRITEBYTECODE="1")
    results: list[dict[str, Any]] = []
    for name, args, kind in SUITES:
        t0 = time.perf_counter()
        try:
            cp = subprocess.run([sys.executable, *args], cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=1200)
            rc, out = cp.returncode, (cp.stdout or "") + "\n" + (cp.stderr or "")
        except subprocess.TimeoutExpired as exc:
            rc, out = -9, f"TIMEOUT after {exc.timeout}s"
        dur = time.perf_counter() - t0
        rec: dict[str, Any] = {"suite": name, "command": "python3 " + " ".join(args), "return_code": rc,
                               "wall_seconds": round(dur, 3), "tests": []}
        if kind == "unittest":
            for m in _UT_LINE.finditer(out):
                st = m.group(3)
                parts = m.group(2).split(".")
                cls = next((p for p in parts if p.startswith("Test")), parts[-2] if len(parts) >= 2 else parts[-1])
                rec["tests"].append({"name": m.group(1), "class": cls,
                                     "status": "PASS" if st == "ok" else ("SKIP" if st.startswith("skipped") else st)})
            ran = _UT_RAN.search(out)
            rec["ran"] = int(ran.group(1)) if ran else 0
            rec["runner_seconds"] = float(ran.group(2)) if ran else None
            fl = _UT_FAILED.search(out)
            fails = errs = skips = 0
            if fl:
                for part in fl.group(1).split(","):
                    k, _, v = part.strip().partition("=")
                    if k == "failures":
                        fails = int(v)
                    elif k == "errors":
                        errs = int(v)
                    elif k == "skipped":
                        skips = int(v)
            sk = re.search(r"OK \(skipped=(\d+)\)", out)
            if sk:
                skips = int(sk.group(1))
            rec.update(failures=fails, errors=errs, skipped=skips,
                       passed=rec["ran"] - fails - errs - skips,
                       ok=(rc == 0 and bool(re.search(r"^OK", out, re.M))))
        else:
            for m in _CTF_LINE.finditer(out):
                rec["tests"].append({"name": m.group(2).strip(), "class": "CTF", "status": m.group(1), "detail": m.group(3)[:160]})
            sm = _CTF_SUM.search(out)
            passed, total = (int(sm.group(1)), int(sm.group(2))) if sm else (0, len(rec["tests"]))
            rec.update(ran=total, passed=passed, failures=total - passed, errors=0, skipped=0,
                       runner_seconds=None, ok=(rc == 0 and sm is not None and passed == total))
        if not rec["ok"]:
            rec["tail"] = out[-4000:]
        results.append(rec)
        print(f"[suite] {name}: rc={rc} ran={rec['ran']} passed={rec['passed']} ok={rec['ok']} {dur:.1f}s", flush=True)
    return results


# ======================================================================================
# 2. production non-regression proof (read-only)
# ======================================================================================
def production_proof() -> dict[str, Any]:
    proof: dict[str, Any] = {"captured_at": _now()}

    # 2a. production KB record counts vs pre-Phase-5.4 baseline
    kb_rows = []
    for rel, tbls in PROD_KB_BASELINE.items():
        con = _ro(ROOT / rel)
        try:
            for t, base in tbls.items():
                now = con.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
                kb_rows.append({"db": rel, "table": t, "baseline": base, "current": now, "deleted": max(0, base - now),
                                "delta": now - base})
        finally:
            con.close()
    proof["production_kb_counts"] = kb_rows
    proof["production_kb_records_deleted"] = sum(r["deleted"] for r in kb_rows)

    # 2b. production KB file hashes vs repo-arch-ingestor's PRE_CHANGE_MANIFEST
    man_p = ROOT / "backup-phase5-4-ctf-edu-20261209" / "PRE_CHANGE_MANIFEST.json"
    hash_rows = []
    if man_p.is_file():
        man = _j(man_p)
        for rel, meta in (man.get("tracked_hashes") or {}).items():
            p = ROOT / rel
            cur = _sha256(p) if p.is_file() else None
            hash_rows.append({"path": rel, "pre_change_sha256": meta.get("sha256"), "current_sha256": cur,
                              "unchanged": cur == meta.get("sha256")})
    proof["pre_change_manifest_hashes"] = hash_rows

    # 2c. frozen backups intact
    backups = []
    # Phase 5.3 freeze: frozen Phase 5.2 deliverables must still match
    fm = ROOT / "backup-phase5-3-freeze-20261208" / "PHASE5_2_FROZEN_SNAPSHOT_MANIFEST.json"
    if fm.is_file():
        m = _j(fm)
        ok = tot = 0
        for fname, meta in m["frozen_phase5_2_deliverables"].items():
            tot += 1
            p = ROOT / fname
            ok += int(p.is_file() and _sha256(p) == meta["sha256"])
        backups.append({"backup": "backup-phase5-3-freeze-20261208", "check": "frozen Phase 5.2 deliverables SHA-256 vs manifest",
                        "verified": ok, "total": tot})
    # Phase 5.4 learning backup: backup copies match their own manifest
    lm = ROOT / "backup-phase5-4-learning-20261208" / "BACKUP_MANIFEST.json"
    if lm.is_file():
        m = _j(lm)
        ok = tot = 0
        for rel, meta in m["files"].items():
            tot += 1
            p = lm.parent / rel
            ok += int(p.is_file() and _sha256(p) == meta["sha256"])
        backups.append({"backup": "backup-phase5-4-learning-20261208", "check": "backup copies SHA-256 vs BACKUP_MANIFEST.json",
                        "verified": ok, "total": tot})
    # Phase 5.4 gaps backup: SHA256SUMS relative to backup dir
    gm = ROOT / "backup-phase5-4-gaps-20261209" / "SHA256SUMS_mcp_skill_fixer.txt"
    if gm.is_file():
        ok = tot = 0
        for line in gm.read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if len(parts) != 2:
                continue
            tot += 1
            p = gm.parent / parts[1]
            ok += int(p.is_file() and _sha256(p) == parts[0])
        backups.append({"backup": "backup-phase5-4-gaps-20261209", "check": "backup copies SHA-256 vs SHA256SUMS_mcp_skill_fixer.txt",
                        "verified": ok, "total": tot})
    # Phase 5.4 ctf-edu backup: copied config/server files match tracked hashes
    if man_p.is_file():
        man = _j(man_p)
        ok = tot = 0
        cfg_dir = man_p.parent / "configs_and_servers"
        for fname in man.get("copied_files", []):
            tot += 1
            p = cfg_dir / fname
            ok += int(p.is_file() and _sha256(p) == man["tracked_hashes"].get(fname, {}).get("sha256"))
        backups.append({"backup": "backup-phase5-4-ctf-edu-20261209", "check": "configs_and_servers copies SHA-256 vs PRE_CHANGE_MANIFEST",
                        "verified": ok, "total": tot})
    proof["frozen_backups"] = backups

    # 2d. Layer-C memory hygiene (non-mutating audit)
    try:
        from nexus.memory import ThreeLayerMemory
        h = ThreeLayerMemory.audit_memory_hygiene(memory_path=ROOT / "nexus_knowledge_memory.json")
        proof["memory_hygiene"] = {"hygiene_ok": bool(h.get("hygiene_ok")),
                                   **{k: (len(v) if isinstance(v, list) else v) for k, v in h.items()
                                      if k != "hygiene_ok" and isinstance(v, (int, float, bool, list))}}
    except Exception as exc:  # noqa: BLE001
        proof["memory_hygiene"] = {"hygiene_ok": None, "error": f"{type(exc).__name__}: {exc}"}

    # 2e. no production module imports Phase 5.4 code or benchmark material
    offenders = []
    prod_files = list((ROOT / "nexus").glob("*.py")) + list((ROOT / "enterprise").rglob("*.py")) + list(ROOT.glob("mcp_*.py"))
    for fp in prod_files:
        txt = fp.read_text(encoding="utf-8", errors="ignore")
        for tok in ("phase5_4", "edu_reasoning_eval", "sealed_holdout_ground_truth", "strix_ctf_edu_kb"):
            if tok in txt:
                offenders.append(f"{fp.relative_to(ROOT)}:{tok}")
    proof["production_files_scanned"] = len(prod_files)
    proof["production_imports_of_phase5_4"] = offenders
    return proof


# ======================================================================================
# 3. measured knowledge metrics (DB + JSON)
# ======================================================================================
def collect() -> dict[str, Any]:
    D: dict[str, Any] = {}
    inv, cm, dr = _j(INVENTORY_JSON), _j(CATEGORY_JSON), _j(DUPLICATE_JSON)
    mp, rb, rc = _j(MAPPING_JSON), _j(RETRIEVAL_JSON), _j(REASONING_JSON)
    D["generated_at"] = _now()
    D["deliverable_hashes"] = {p.name: (_sha256(p) if p.is_file() else None) for p in DELIVERABLES_10 if p not in (REGRESSION_MD, REPORT_HTML)}
    D["edu_db_sha256"] = _sha256(EDU_DB)

    con = _ro(EDU_DB)
    try:
        recs = [dict(r) for r in con.execute(
            "SELECT record_id, source_repository, source_file, source_commit, license, knowledge_category, concept_name, "
            "difficulty, record_type, isolation_namespace, review_status, cwe_references, content_hash, "
            "consolidated_entry_count FROM ctf_edu_records")]
        quar = [dict(r) for r in con.execute(
            "SELECT quarantine_id, qc_category, quarantine_reason, source_repository, source_file, source_commit, license "
            "FROM ctf_edu_quarantine")]
        repos = [dict(r) for r in con.execute("SELECT * FROM ctf_edu_repositories")]
        qc_audit = [dict(r) for r in con.execute("SELECT qc_category, quarantined_count, annotated_or_consolidated_count FROM ctf_edu_qc_audit")]
        D["db_tables"] = {t: con.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
                          for (t,) in con.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE '%fts_%'")}
    finally:
        con.close()

    def cnt(rows: list[dict[str, Any]], key: str) -> dict[str, int]:
        out: dict[str, int] = {}
        for r in rows:
            out[str(r[key])] = out.get(str(r[key]), 0) + 1
        return dict(sorted(out.items(), key=lambda kv: (-kv[1], kv[0])))

    D["accepted_total"] = len(recs)
    D["quarantined_total"] = len(quar)
    D["by_record_type"] = cnt(recs, "record_type")
    D["by_namespace"] = {ns: sum(1 for r in recs if r["isolation_namespace"] == ns) for ns in NAMESPACES}
    D["by_license"] = cnt(recs, "license")
    D["by_difficulty"] = cnt(recs, "difficulty")
    D["by_qc_category"] = cnt(quar, "qc_category")
    D["qc_audit"] = qc_audit
    cwes: set[str] = set()
    for r in recs:
        try:
            cwes |= set(json.loads(r["cwe_references"] or "[]"))
        except Exception:  # noqa: BLE001
            pass
    D["distinct_cwes"] = len(cwes)

    # per-category & per-repo matrices from the DB
    cat_rows = []
    for c in SECTION3_CATEGORIES:
        rr = [r for r in recs if r["knowledge_category"] == c]
        cat_rows.append({
            "category": c, "accepted": len(rr),
            "factual": sum(1 for r in rr if r["record_type"] == "factual_concept"),
            "challenge": sum(1 for r in rr if r["record_type"] == "challenge_specific_solution"),
            "quarantined": int((cm.get("categories", {}).get(c) or {}).get("quarantined_count", 0)),
            "consolidated": int((cm.get("categories", {}).get(c) or {}).get("consolidated_entries_count", 0)),
            "by_repo": cnt(rr, "source_repository") if rr else {},
            "matrix_accepted_count": int((cm.get("categories", {}).get(c) or {}).get("accepted_count", -1)),
        })
    D["categories"] = cat_rows
    D["categories_populated"] = sum(1 for c in cat_rows if c["accepted"] > 0)

    repo_rows = []
    inv_by = {r["source_repository"]: r for r in inv["section2_approved_repositories"]}
    for r in repos:
        slug = r["source_repository"]
        iv = inv_by.get(slug, {})
        fa = iv.get("file_accounting", {})
        repo_rows.append({
            "repo": slug, "url": r["repository_url"], "commit": r["source_commit"],
            "commit_timestamp": r.get("commit_timestamp"), "spdx": r["spdx_license"], "license_status": r["license_status"],
            "tree_files": r["total_git_tree_files"],
            "accepted_db": sum(1 for x in recs if x["source_repository"] == slug),
            "quarantined_db": sum(1 for x in quar if x["source_repository"] == slug),
            "consolidated_items": r["consolidated_source_items_count"],
            "skipped_non_doc": fa.get("non_doc_or_untrusted_binary_build_files_skipped"),
            "consolidated_doc_files": fa.get("consolidated_supporting_or_event_archive_doc_files"),
            "primary_doc_files": fa.get("primary_accepted_doc_files"),
            "quarantined_doc_files": fa.get("quarantined_doc_files"),
            "unexplained_omissions": fa.get("unexplained_omissions"),
            "accounting_balanced": fa.get("accounting_balanced"),
            "active_hooks": iv.get("active_git_hooks"), "scripts_executed": iv.get("scripts_or_binaries_executed"),
            "inventory_commit": iv.get("commit_sha"),
            "head_commit": _git_head(Path(iv.get("clone_path", ""))) if iv.get("clone_path") else None,
        })
    D["repos"] = repo_rows
    D["inventory_totals"] = inv["totals"]
    D["safety_controls"] = inv.get("safety_and_untrusted_data_controls", {})
    D["arch_audit"] = {k: {kk: vv for kk, vv in v.items() if isinstance(vv, (int, float, str, bool))}
                       for k, v in inv.get("section1_strix_architecture_audit_11_components", {}).items() if isinstance(v, dict)}
    D["dup_report"] = {
        "production_baseline": dr.get("production_kb_comparison_baseline", {}),
        "qc": {k: {kk: vv for kk, vv in v.items() if kk != "sample_provenance"} | {"samples": v.get("sample_provenance", [])[:3]}
               for k, v in dr["section6_ten_qc_categories"].items()},
    }
    D["quarantine_rows"] = quar

    # capability mapping
    D["mapping"] = {
        "registry_summary": mp["registry_summary"], "totals": mp["totals"], "integrity": mp["integrity_verification"],
        "disposition_method": mp.get("disposition_method"), "limitations": mp.get("limitations", []),
        "top": {k: v[:12] for k, v in mp["top_matched_capabilities"].items()},
        "rows": [{"record_id": m["record_id"], "concept": m["concept_name"], "category": m["knowledge_category"],
                  "disposition": m["mapping_disposition"], "ns": m["isolation_namespace"],
                  "prod_exec": m["production_execution_allowed"], "prod_ref": m.get("production_reference_allowed"),
                  "skills": m.get("matched_skills", [])[:3], "methodologies": m.get("matched_methodologies", [])[:3],
                  "specialists": m.get("matched_production_specialists", [])[:3], "ctf": m.get("matched_ctf_specialists", [])[:2]}
                 for m in mp["mappings"]],
    }
    disp_db: dict[str, int] = {}
    for m in mp["mappings"]:
        disp_db[m["mapping_disposition"]] = disp_db.get(m["mapping_disposition"], 0) + 1
    D["mapping"]["disposition_recount"] = disp_db

    # retrieval
    D["retrieval"] = {k: rb[k] for k in ("total_queries", "category_queries_count", "adversarial_probes_count",
                                         "ten_required_metrics", "noisy_record_filtering_gain") if k in rb}
    D["retrieval"]["per_query"] = rb.get("per_query_results", [])
    cq = [q for q in rb.get("per_query_results", []) if q.get("query_type") == "category"]
    D["retrieval"]["recomputed_precision"] = round(sum(q["precision_at_k"] for q in cq) / len(cq), 4) if cq else None
    D["retrieval"]["recomputed_recall"] = round(sum(q["recall_at_k"] for q in cq) / len(cq), 4) if cq else None

    # reasoning
    D["reasoning"] = {k: rc[k] for k in rc if k not in ("phase",)}

    # reconciliation of JSON claims against the DB
    rec_checks = [
        ("inventory accepted_records_total == DB ctf_edu_records", inv["totals"]["accepted_records_total"], len(recs)),
        ("inventory quarantined_records_total == DB ctf_edu_quarantine", inv["totals"]["quarantined_records_total"], len(quar)),
        ("category matrix accepted_records_total == DB", cm.get("accepted_records_total"), len(recs)),
        ("duplicate report accepted_records == DB", dr["totals"]["accepted_records"], len(recs)),
        ("duplicate report quarantined_records == DB", dr["totals"]["quarantined_records"], len(quar)),
        ("Σ QC quarantined_records_count == DB quarantine rows",
         sum(int(v["quarantined_records_count"]) for v in dr["section6_ten_qc_categories"].values()), len(quar)),
        ("mapping accepted_concepts_mapped == DB", mp["totals"]["accepted_concepts_mapped"], len(recs)),
        ("mapping rows == DB", len(mp["mappings"]), len(recs)),
        ("retrieval precision@k (expanded) == mean(per-query)",
         rb["ten_required_metrics"]["1_retrieval_precision_at_k"]["expanded_phase5_4"], D["retrieval"]["recomputed_precision"]),
        ("retrieval recall@k (expanded) == mean(per-query)",
         rb["ten_required_metrics"]["2_retrieval_recall_at_k"]["expanded_phase5_4"], D["retrieval"]["recomputed_recall"]),
        ("reasoning A+R correct == Σ per-domain A+R",
         (rc.get("arm_a_plus_r_ablation_edu_stubbed") or {}).get("exact_disposition_correct"),
         sum(int(v.get("arm_a_plus_r_correct", 0)) for v in rc.get("per_category_comparison", {}).values()) if rc.get("arm_a_plus_r_ablation_edu_stubbed") else None),
        ("reasoning B correct == Σ per-domain B", rc["arm_b_expanded_phase5_4_educational"]["exact_disposition_correct"],
         sum(int(v["arm_b_correct"]) for v in rc["per_category_comparison"].values())),
        ("reasoning total_cases == sealed vault cases", rc["total_cases"], len(_j(RESEARCH_DIR / "sealed_holdout_ground_truth.json")["cases"])),
    ]
    for c in cat_rows:
        rec_checks.append((f"category matrix accepted_count[{c['category']}] == DB", c["matrix_accepted_count"], c["accepted"]))
    for r in repo_rows:
        rec_checks.append((f"inventory commit[{r['repo']}] == git rev-parse HEAD", r["inventory_commit"], r["head_commit"]))
        rec_checks.append((f"inventory accepted[{r['repo']}] == DB", inv_by[r["repo"]]["accepted_records_count"], r["accepted_db"]))
    D["reconciliation"] = [{"check": n, "claimed": a, "measured": b,
                            "match": (abs(float(a) - float(b)) < 1e-3 if isinstance(a, (int, float)) and isinstance(b, (int, float)) else a == b)}
                           for n, a, b in rec_checks]
    return D


def _git_head(p: Path) -> str | None:
    if not (p / ".git").exists():
        return None
    try:
        return subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "-C", str(p), "rev-parse", "HEAD"],
                              capture_output=True, text=True, timeout=10).stdout.strip() or None
    except Exception:  # noqa: BLE001
        return None


# ======================================================================================
# 4. computed limitations (derived from measured data, never asserted blindly)
# ======================================================================================
def derive_limitations(D: dict[str, Any], suites: list[dict[str, Any]]) -> list[dict[str, str]]:
    L: list[dict[str, str]] = []
    disp = D["mapping"]["disposition_recount"]
    tot_m = sum(disp.values()) or 1
    L.append({"area": "Capability mapping", "text": f"Mapping dispositions are heuristic (lexical / CWE / category-alignment scoring, not human semantic review): "
              + ", ".join(f"{k}={v}" for k, v in sorted(disp.items())) + f"; only {disp.get('exact', 0)}/{tot_m} ({disp.get('exact', 0) / tot_m:.1%}) qualify as exact."})
    m = D["retrieval"]["ten_required_metrics"]
    pb, pe = m["1_retrieval_precision_at_k"]["baseline_dual_kb"], m["1_retrieval_precision_at_k"]["expanded_phase5_4"]
    rb_, re_ = m["2_retrieval_recall_at_k"]["baseline_dual_kb"], m["2_retrieval_recall_at_k"]["expanded_phase5_4"]
    if pe < pb:
        L.append({"area": "Retrieval", "text": f"Educational retrieval precision@k ({pe:.4f}) is LOWER than the existing Dual-KB baseline ({pb:.4f}); "
                  f"recall@k {re_:.4f} vs {rb_:.4f}. The educational library is a complementary context source, not a better retriever."})
    cca = m.get("3_category_classification_accuracy")
    if isinstance(cca, (int, float)) and cca < 0.9:
        L.append({"area": "Retrieval", "text": f"Category classification accuracy is {cca:.4f}: roughly {round((1 - cca) * 100)}% of category queries return a top hit from a neighbouring category."})
    tok = m["8_token_overhead_per_query"]
    L.append({"area": "Token cost", "text": f"Each educational retrieval adds on average {tok['edu_chars_added_avg']:.0f} chars (~{tok['edu_estimated_tokens_added_avg']:.0f} est. tokens) "
              f"on top of a {tok['baseline_chars_avg']:.0f}-char Dual-KB baseline context."})
    g = D["retrieval"].get("noisy_record_filtering_gain", {})
    if g and int(g.get("unfiltered_chars_total", 0)) - int(g.get("filtered_chars_total", 0)) <= 0:
        L.append({"area": "Noise filtering", "text": f"Runtime noisy-record filter: {g.get('noisy_records_filtered_total')} records filtered and "
                  f"{int(g.get('unfiltered_chars_total', 0)) - int(g.get('filtered_chars_total', 0))} chars saved across the benchmark (unfiltered_chars_total == filtered_chars_total); "
                  "no measured token gain from runtime filtering."})
    sep = m["10_laboratory_and_production_separation"]
    if int(sep.get("leakage_probes_tested", 0)) < 10:
        L.append({"area": "Isolation evidence", "text": f"The Section-8 benchmark used only {sep['leakage_probes_tested']} dedicated leakage probes ({sep['leakage_probes_blocked']} blocked); "
                  "isolation is additionally covered by the Section-10 namespace tests (TestF) rather than by a large probe set."})
    rc = D["reasoning"]
    mc = rc["paired_mcnemar_and_delta_analysis"]
    a, b = rc["arm_a_frozen_phase5_3_baseline"], rc["arm_b_expanded_phase5_4_educational"]
    u = rc.get("unconfounded_library_delta_b_vs_a_plus_r")
    ar = rc.get("arm_a_plus_r_ablation_edu_stubbed")
    if u and ar:
        ro = u.get("rule_only_effect_ar_vs_a", {})
        L.append({"area": "Reasoning (unconfounded)", "text": f"The library-attributable effect (Arm B vs ablation A+R: identical rules, edu retriever stubbed) is "
                  f"{ar['exact_disposition_correct']}/{rc['total_cases']} → {b['exact_disposition_correct']}/{rc['total_cases']} (Δ {u['accuracy_delta']:+.4f}, b={u['arm_b_only_correct_b']}, c={u['arm_a_only_correct_c']}, "
                  f"exact McNemar p={u['mcnemar_exact_binomial_p_value']}) — {'statistically significant' if u.get('statistically_significant_p_lt_0_05') else 'NOT statistically significant at α=0.05'}. "
                  f"Of the B-vs-A gain of {mc['net_case_delta']} cases, {ro.get('net_case_delta', 'n/a')} come from the deterministic rule wrapper alone (A+R vs A, p={ro.get('mcnemar_exact_binomial_p_value', 'n/a')})."})
        un = u.get("unchanged_or_regressed_domains_from_edu_library") or []
        if un:
            L.append({"area": "Reasoning (unconfounded)", "text": f"{len(un)}/{rc['domains_evaluated_count']} domains show zero or negative library-attributable gain: {', '.join(un)}."})
    L.append({"area": "Reasoning", "text": f"Arm B improved exact-disposition accuracy {a['overall_disposition_accuracy']:.4f} → {b['overall_disposition_accuracy']:.4f} "
              f"(+{mc['net_case_delta']} cases, McNemar exact p={mc['mcnemar_exact_binomial_p_value']}), but absolute accuracy remains {b['overall_disposition_accuracy']:.2%}; "
              f"{mc['both_incorrect_d']}/{rc['total_cases']} cases are wrong in BOTH arms."})
    for key, lab in (("binary_decision_accuracy", "Binary decision"), ("decisive_verdict_accuracy", "Decisive-verdict")):
        if key in a and key in b:
            if a[key] == b[key]:
                L.append({"area": "Reasoning", "text": f"{lab} accuracy is identical in both arms ({a[key]:.4f}); the measured gain is confined to finer-grained disposition labels."})
            elif b[key] < 0.5:
                L.append({"area": "Reasoning", "text": f"{lab} accuracy remains low in both arms ({a[key]:.4f} → {b[key]:.4f})."})
    unchanged = mc.get("unchanged_domains") or [d for d, v in rc.get("per_category_comparison", {}).items() if v.get("net_cases_gained", 0) == 0]
    if unchanged and not u:
        L.append({"area": "Reasoning", "text": f"{len(unchanged)}/{rc['domains_evaluated_count']} domains showed zero net gain: {', '.join(unchanged)}."})
    L.append({"area": "Reasoning cost", "text": f"Educational context raised total estimated tokens by {mc['estimated_token_overhead_pct']}% ({mc['estimated_token_overhead_total']} tokens); "
              f"{mc.get('cases_with_token_cost_but_unchanged_verdict', 'n/a')}/{rc['total_cases']} cases paid that cost with an unchanged verdict."})
    cue = rc.get("stimulus_structural_cue_audit")
    if cue:
        L.append({"area": "Benchmark design", "text": "Structural label cues exist in the stimulus schema (affect all arms equally): "
                  f"differential/reproduced keys in CONFIRMED {cue.get('differential_or_reproduced_key_present', {}).get('in_CONFIRMED')} vs non-CONFIRMED {cue.get('differential_or_reproduced_key_present', {}).get('in_non_CONFIRMED')}; "
                  f"missing_prerequisites in NEEDS_MORE_INFO {cue.get('missing_prerequisites_key_present', {}).get('in_NEEDS_MORE_INFO')}; "
                  f"evidence_count=1 → NEEDS_MORE_INFO {cue.get('evidence_count_equals_1', {}).get('in_NEEDS_MORE_INFO')}. Absolute accuracies are therefore partly schema-driven."})
    lr = rc.get("live_router_9092_stratified_ab_subset", {})
    if lr.get("executed"):
        L.append({"area": "Live LLM evidence", "text": f"Live :9092 router A/B subset (n={lr.get('subset_size')}, concurrency={lr.get('concurrency_enforced')}; completed calls A={lr.get('completed_calls_arm_a')}, B={lr.get('completed_calls_arm_b')}) "
                  f"measured accuracy {lr.get('arm_a_subset_accuracy')} → {lr.get('arm_b_subset_accuracy')} (Δ {lr.get('subset_accuracy_delta')}) with +{lr.get('token_overhead_delta')} tokens. "
                  + ("No measurable live-model gain. " if not lr.get('subset_accuracy_delta') else
                     f"With n={lr.get('subset_size')} this is a ≈{round(abs(float(lr.get('subset_accuracy_delta') or 0)) * float(lr.get('subset_size') or 0))}-case difference and is not statistically meaningful. ")
                  + "The 110-case results come from the deterministic STRIX harness, so they do not demonstrate increased LLM reasoning intelligence."})
    if not lr.get("executed"):
        L.append({"area": "Scope of evidence", "text": "The live :9092 LLM-router A/B subset was NOT executed; all reasoning numbers come from the deterministic STRIX reasoning harness "
                  "(UnifiedBrain.evaluate_finding_reasoning + retrieval), not from live model inference. They do not demonstrate an increase in LLM reasoning intelligence."})
    per = rc.get("per_category_comparison", {})
    accs = [v["arm_a_accuracy"] for v in per.values()]
    if accs and max(accs) - min(accs) <= 0.1 and not u:
        L.append({"area": "Benchmark design", "text": f"Arm A per-domain accuracy is nearly uniform ({min(accs):.1f}–{max(accs):.1f}) across all {len(accs)} domains; "
                  "with n=10 per domain, per-domain deltas of 1–2 cases are not individually statistically significant — only the pooled paired test is."})
    L.append({"area": "Benchmark authorship", "text": f"The {rc['total_cases']} unseen cases were authored within this Phase 5.4 effort (synthetic, label-sealed); they are not an external, independently curated benchmark."})
    lic = D["by_license"]
    copyleft = sum(v for k, v in lic.items() if k.startswith(("GPL", "AGPL", "CC-BY-SA")))
    if copyleft:
        L.append({"area": "Licensing", "text": f"{copyleft} accepted records derive from share-alike/copyleft sources (CC-BY-SA / GPL / AGPL); attribution and share-alike obligations apply to any redistribution of excerpts."})
    q_lic = D["by_qc_category"].get("missing_licenses", 0)
    if q_lic:
        L.append({"area": "Coverage", "text": f"{q_lic} files from repositories without an explicit open license were quarantined and are not available to retrieval."})
    for s in suites:
        if not s["ok"]:
            L.append({"area": "Regression", "text": f"Suite {s['suite']} did not pass (rc={s['return_code']})."})
    return L


# ======================================================================================
# 5. Markdown regression report
# ======================================================================================
def write_regression_md(D: dict[str, Any], suites: list[dict[str, Any]], proof: dict[str, Any],
                        live_before: dict[str, Any], live_after: dict[str, Any]) -> None:
    tot = sum(s["ran"] for s in suites)
    passed = sum(s["passed"] for s in suites)
    failed = sum(s["failures"] + s["errors"] for s in suites)
    skipped = sum(s["skipped"] for s in suites)
    wall = sum(s["wall_seconds"] for s in suites)
    L: list[str] = []
    L.append("# STRIX PHASE 5.4 — CTF EDUCATIONAL LIBRARY REGRESSION REPORT\n")
    L.append(f"- **Generated:** `{_now()}` by `nexus/phase5_4/generate_phase5_4_deliverables.py` (all values `MEASURED` at generation time)")
    L.append(f"- **Suites executed:** `{len(suites)}` — **{sum(1 for s in suites if s['ok'])}/{len(suites)} passed**")
    L.append(f"- **Tests:** `{tot}` executed · `{passed}` passed · `{failed}` failed/errored · `{skipped}` skipped")
    L.append(f"- **Total wall-clock:** `{wall:.3f}s`")
    L.append(f"- **Educational KB:** `{EDU_DB}` (sha256 `{D['edu_db_sha256']}`)\n")
    L.append("## Suite Summary\n")
    L.append("| Suite | Command | Status | Ran | Passed | Failed | Errors | Skipped | Runner (s) | Wall (s) |")
    L.append("|---|---|---|---:|---:|---:|---:|---:|---:|---:|")
    for s in suites:
        L.append(f"| `{s['suite']}` | `{s['command']}` | {'PASS' if s['ok'] else '**FAIL**'} | {s['ran']} | {s['passed']} | {s['failures']} | {s['errors']} | {s['skipped']} | "
                 f"{s['runner_seconds'] if s['runner_seconds'] is not None else '—'} | {s['wall_seconds']:.3f} |")
    L.append("")
    p54 = suites[0]
    areas: dict[str, list[dict[str, Any]]] = {}
    for t in p54["tests"]:
        areas.setdefault(t["class"], []).append(t)
    L.append("## Phase 5.4 Section-10 Coverage (8 mandatory areas)\n")
    L.append("| Area (test class) | Tests | Passed |")
    L.append("|---|---:|---:|")
    for cls, ts in areas.items():
        L.append(f"| `{cls}` | {len(ts)} | {sum(1 for t in ts if t['status'] == 'PASS')} |")
    L.append("")
    for s in suites:
        L.append(f"<details><summary><code>{s['suite']}</code> — per-test results ({len(s['tests'])})</summary>\n")
        L.append("| Test | Class | Status |")
        L.append("|---|---|---|")
        for t in s["tests"]:
            L.append(f"| `{t['name']}` | `{t['class']}` | {t['status']} |")
        if s.get("tail"):
            L.append("\n```\n" + s["tail"][-2500:] + "\n```")
        L.append("\n</details>\n")

    L.append("## Production Policy Non-Regression Proof (read-only probes)\n")
    L.append("### Production KB record counts vs pre-Phase-5.4 baseline\n")
    L.append("| DB | Table | Baseline (pre-ingestion) | Current | Deleted |")
    L.append("|---|---|---:|---:|---:|")
    for r in proof["production_kb_counts"]:
        L.append(f"| `{r['db']}` | `{r['table']}` | {r['baseline']} | {r['current']} | {r['deleted']} |")
    L.append(f"\n**Production KB records deleted:** `{proof['production_kb_records_deleted']}`\n")
    if proof["pre_change_manifest_hashes"]:
        unchanged = sum(1 for h in proof["pre_change_manifest_hashes"] if h["unchanged"])
        L.append(f"### File SHA-256 vs `backup-phase5-4-ctf-edu-20261209/PRE_CHANGE_MANIFEST.json` — {unchanged}/{len(proof['pre_change_manifest_hashes'])} unchanged\n")
        L.append("| Path | Unchanged | Current SHA-256 |")
        L.append("|---|---|---|")
        for h in proof["pre_change_manifest_hashes"]:
            note = "" if h["unchanged"] else (" (live `strix.real` runtime checkpoint file)" if "nexus_knowledge_memory" in h["path"] or "bounty" in h["path"] or "cve_cache" in h["path"] or "knowledge_outcomes" in h["path"] else "")
            L.append(f"| `{h['path']}` | {'yes' if h['unchanged'] else '**no**' + note} | `{(h['current_sha256'] or 'missing')[:16]}…` |")
        L.append("")
    L.append("### Frozen backups intact\n")
    L.append("| Backup | Check | Verified |")
    L.append("|---|---|---:|")
    for b in proof["frozen_backups"]:
        L.append(f"| `{b['backup']}` | {b['check']} | {b['verified']}/{b['total']} |")
    mh = proof["memory_hygiene"]
    L.append(f"\n### Layer-C memory hygiene\n\n`ThreeLayerMemory.audit_memory_hygiene(nexus_knowledge_memory.json)` → `hygiene_ok={mh.get('hygiene_ok')}`"
             + (f" (error: {mh['error']})" if mh.get("error") else ""))
    L.append(f"\n### Production code isolation\n\nScanned `{proof['production_files_scanned']}` production modules (`nexus/*.py`, `enterprise/**`, `mcp_*.py`); "
             f"references to `phase5_4` / `edu_reasoning_eval` / `sealed_holdout_ground_truth` / `strix_ctf_edu_kb`: `{len(proof['production_imports_of_phase5_4'])}`"
             + (f" → {proof['production_imports_of_phase5_4']}" if proof["production_imports_of_phase5_4"] else ""))
    L.append("\n### Live services & user scans (before vs after test execution)\n")
    L.append("| Probe | Before | After |")
    L.append("|---|---|---|")
    for port in LIVE_ENDPOINTS:
        L.append(f"| `:{port}` {LIVE_ENDPOINTS[port]} | HTTP {live_before['endpoints'][port].get('http_status')} | HTTP {live_after['endpoints'][port].get('http_status')} |")
    pb, pa = live_before["strix_real_processes"], live_after["strix_real_processes"]
    L.append(f"| `strix.real` PIDs | {len(pb)} running | {len(pa)} running ({len(set(pb) & set(pa))} same PIDs survived) |")
    L.append("\n## Deliverable Integrity (SHA-256 at generation)\n")
    for n, h in D["deliverable_hashes"].items():
        L.append(f"- `{n}` — `{h}`")
    REGRESSION_MD.write_text("\n".join(L) + "\n", encoding="utf-8")


# ======================================================================================
# 6. SVG chart helpers (rendered server-side from measured values)
# ======================================================================================
PALETTE = ["#60a5fa", "#34d399", "#f59e0b", "#f472b6", "#a78bfa", "#22d3ee", "#f87171", "#facc15", "#4ade80", "#fb923c"]


def svg_hbar(rows: list[tuple[str, list[float]]], series: list[str], width: int = 760, bar_h: int = 16,
             fmt: str = "{:.0f}", max_v: float | None = None, label_w: int = 250) -> str:
    n_s = len(series)
    gh = bar_h * n_s + 8
    h = gh * len(rows) + 34
    mv = max_v or max([v for _, vs in rows for v in vs] + [1])
    plot_w = width - label_w - 60
    out = [f'<svg viewBox="0 0 {width} {h}" class="chart" role="img">']
    for i, s in enumerate(series):
        out.append(f'<rect x="{label_w + i * 170}" y="4" width="10" height="10" fill="{PALETTE[i % len(PALETTE)]}"/>'
                   f'<text x="{label_w + 14 + i * 170}" y="13" class="lg">{esc(s)}</text>')
    for ri, (lab, vs) in enumerate(rows):
        y0 = 26 + ri * gh
        out.append(f'<text x="{label_w - 6}" y="{y0 + gh / 2 + 3}" text-anchor="end" class="lb">{esc(lab)}</text>')
        for si, v in enumerate(vs):
            w = 0 if mv == 0 else max(0.0, v / mv * plot_w)
            y = y0 + si * bar_h
            out.append(f'<rect x="{label_w}" y="{y}" width="{w:.1f}" height="{bar_h - 3}" rx="2" fill="{PALETTE[si % len(PALETTE)]}">'
                       f'<title>{esc(lab)} — {esc(series[si])}: {esc(fmt.format(v))}</title></rect>'
                       f'<text x="{label_w + w + 4:.1f}" y="{y + bar_h - 5}" class="vl">{esc(fmt.format(v))}</text>')
    out.append("</svg>")
    return "".join(out)


def svg_donut(parts: list[tuple[str, float]], size: int = 220) -> str:
    tot = sum(v for _, v in parts) or 1
    cx = cy = size / 2
    r, rw = size / 2 - 14, 26
    out = [f'<svg viewBox="0 0 {size + 230} {size}" class="chart donut" role="img">']
    a0 = -math.pi / 2
    for i, (lab, v) in enumerate(parts):
        if v <= 0:
            continue
        a1 = a0 + 2 * math.pi * v / tot
        large = 1 if (a1 - a0) > math.pi else 0
        if v == tot:
            out.append(f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="{PALETTE[i % len(PALETTE)]}" stroke-width="{rw}"><title>{esc(lab)}: {v:g}</title></circle>')
        else:
            x0, y0 = cx + r * math.cos(a0), cy + r * math.sin(a0)
            x1, y1 = cx + r * math.cos(a1), cy + r * math.sin(a1)
            out.append(f'<path d="M{x0:.2f},{y0:.2f} A{r},{r} 0 {large} 1 {x1:.2f},{y1:.2f}" fill="none" stroke="{PALETTE[i % len(PALETTE)]}" '
                       f'stroke-width="{rw}"><title>{esc(lab)}: {v:g} ({v / tot:.1%})</title></path>')
        a0 = a1
    out.append(f'<text x="{cx}" y="{cy + 6}" text-anchor="middle" class="dn">{tot:g}</text>')
    for i, (lab, v) in enumerate(parts):
        out.append(f'<rect x="{size + 12}" y="{20 + i * 22}" width="12" height="12" fill="{PALETTE[i % len(PALETTE)]}"/>'
                   f'<text x="{size + 30}" y="{30 + i * 22}" class="lg">{esc(lab)}: {v:g} ({v / tot:.1%})</text>')
    out.append("</svg>")
    return "".join(out)


def svg_stack(rows: list[tuple[str, list[float]]], series: list[str], width: int = 760, label_w: int = 220, log_note: str = "") -> str:
    h = 30 * len(rows) + 40
    plot_w = width - label_w - 20
    out = [f'<svg viewBox="0 0 {width} {h}" class="chart" role="img">']
    for i, s in enumerate(series):
        out.append(f'<rect x="{label_w + i * 150}" y="4" width="10" height="10" fill="{PALETTE[i % len(PALETTE)]}"/>'
                   f'<text x="{label_w + 14 + i * 150}" y="13" class="lg">{esc(s)}</text>')
    for ri, (lab, vs) in enumerate(rows):
        tot = sum(vs) or 1
        y = 26 + ri * 30
        out.append(f'<text x="{label_w - 6}" y="{y + 14}" text-anchor="end" class="lb">{esc(lab)}</text>')
        x = label_w
        for si, v in enumerate(vs):
            w = v / tot * plot_w
            out.append(f'<rect x="{x:.1f}" y="{y}" width="{w:.1f}" height="20" fill="{PALETTE[si % len(PALETTE)]}"><title>{esc(lab)} — {esc(series[si])}: {v:g} ({v / tot:.1%})</title></rect>')
            if w > 34:
                out.append(f'<text x="{x + 3:.1f}" y="{y + 14}" class="sv">{v:g}</text>')
            x += w
    if log_note:
        out.append(f'<text x="{label_w}" y="{h - 4}" class="lg">{esc(log_note)}</text>')
    out.append("</svg>")
    return "".join(out)


# ======================================================================================
# 7. HTML report
# ======================================================================================
CSS = """
:root{--bg:#0b1120;--card:#111827;--card2:#0f172a;--fg:#e5e7eb;--mut:#94a3b8;--bd:#1f2937;--pri:#3b82f6;--ok:#34d399;--warn:#fbbf24;--bad:#f87171}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 Inter,ui-sans-serif,system-ui,sans-serif}
.wrap{max-width:1280px;margin:0 auto;padding:20px}
header.h{background:linear-gradient(135deg,#111827,#0f1d3a);border:1px solid var(--bd);border-radius:14px;padding:22px}
h1{font-size:22px;margin:6px 0}h2{font-size:17px;margin:4px 0 12px}h3{font-size:14px;margin:16px 0 8px;color:#cbd5e1}
.pill{display:inline-block;padding:2px 10px;border-radius:999px;font-size:11px;font-weight:600;margin:2px 4px 2px 0}
.m{background:rgba(16,185,129,.14);color:var(--ok);border:1px solid rgba(16,185,129,.35)}
.w{background:rgba(245,158,11,.14);color:var(--warn);border:1px solid rgba(245,158,11,.35)}
.b{background:rgba(239,68,68,.13);color:var(--bad);border:1px solid rgba(239,68,68,.35)}
.n{background:#1e293b;color:var(--mut);border:1px solid var(--bd)}
.mut{color:var(--mut)}.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
.grid{display:grid;gap:12px}.k4{grid-template-columns:repeat(auto-fit,minmax(170px,1fr))}.k2{grid-template-columns:repeat(auto-fit,minmax(420px,1fr))}
.card{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:16px}
.kpi .v{font-size:26px;font-weight:700}.kpi .l{font-size:12px;color:var(--mut)}.kpi .s{font-size:11px;color:var(--mut);margin-top:4px}
nav.tabs{display:flex;flex-wrap:wrap;gap:6px;margin:16px 0}
nav.tabs button{background:var(--card);color:var(--fg);border:1px solid var(--bd);border-radius:8px;padding:7px 12px;cursor:pointer;font-size:13px}
nav.tabs button.active{background:var(--pri);border-color:var(--pri);color:#fff}
.tab{display:none}.tab.active{display:block}
table{width:100%;border-collapse:collapse;font-size:12.5px}th,td{padding:6px 8px;border-bottom:1px solid var(--bd);text-align:left;vertical-align:top}
th{color:var(--mut);font-weight:600;position:sticky;top:0;background:var(--card)}td.r,th.r{text-align:right}
tr:hover td{background:#0f1a30}.scroll{max-height:520px;overflow:auto;border:1px solid var(--bd);border-radius:8px}
input.f,select.f{background:var(--card2);color:var(--fg);border:1px solid var(--bd);border-radius:8px;padding:6px 10px;font-size:13px;margin:0 8px 10px 0}
svg.chart{width:100%;height:auto}svg .lb{fill:#cbd5e1;font-size:11px}svg .vl{fill:#e5e7eb;font-size:10px}svg .lg{fill:#94a3b8;font-size:11px}
svg .sv{fill:#0b1120;font-size:10px;font-weight:700}svg .dn{fill:#e5e7eb;font-size:26px;font-weight:700}svg.donut{max-width:520px}
.ok{color:var(--ok)}.bad{color:var(--bad)}.warn{color:var(--warn)}
ul.lim li{margin:6px 0}code{background:#1e293b;padding:1px 5px;border-radius:4px;font-size:12px}
footer{color:var(--mut);font-size:12px;margin:24px 0}
"""

JS = """
function showTab(id,btn){document.querySelectorAll('.tab').forEach(t=>t.classList.remove('active'));document.getElementById(id).classList.add('active');
document.querySelectorAll('nav.tabs button').forEach(b=>b.classList.remove('active'));btn.classList.add('active');}
function filt(tbl,inputId,selId,col){const q=(document.getElementById(inputId)?.value||'').toLowerCase();const s=selId?document.getElementById(selId).value:'';
document.querySelectorAll('#'+tbl+' tbody tr').forEach(tr=>{const t=tr.innerText.toLowerCase();const c=s?(tr.dataset[col]||''):'';
tr.style.display=(t.includes(q)&&(!s||c===s))?'':'none';});}
"""


def kpi(label: str, value: Any, sub: str = "", cls: str = "") -> str:
    return f'<div class="card kpi"><div class="l">{esc(label)}</div><div class="v {cls}">{esc(value)}</div><div class="s">{sub}</div></div>'


def build_html(D: dict[str, Any], suites: list[dict[str, Any]], proof: dict[str, Any], lims: list[dict[str, str]],
               live_before: dict[str, Any], live_after: dict[str, Any]) -> str:
    rc = D["reasoning"]
    a, b = rc["arm_a_frozen_phase5_3_baseline"], rc["arm_b_expanded_phase5_4_educational"]
    mc = rc["paired_mcnemar_and_delta_analysis"]
    rm = D["retrieval"]["ten_required_metrics"]
    mp = D["mapping"]
    tot_tests = sum(s["ran"] for s in suites)
    tot_pass = sum(s["passed"] for s in suites)
    suites_ok = sum(1 for s in suites if s["ok"])
    recon_ok = sum(1 for r in D["reconciliation"] if r["match"])
    P: list[str] = []
    P.append('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
             '<title>STRIX Phase 5.4 — CTF Knowledge Mapping & Laboratory Reasoning Library</title>'
             f"<style>{CSS}</style></head><body><div class=\"wrap\">")
    # ---------------- header
    P.append('<header class="h">'
             '<span class="pill m">PHASE 5.4 · ALL VALUES MEASURED</span>'
             f'<span class="pill n mono">edu_kb sha256 {esc(D["edu_db_sha256"][:16])}…</span>'
             f'<span class="pill {"m" if suites_ok == len(suites) else "b"}">Regression {suites_ok}/{len(suites)} suites · {tot_pass}/{tot_tests} tests</span>'
             f'<span class="pill {"m" if recon_ok == len(D["reconciliation"]) else "b"}">Reconciliation {recon_ok}/{len(D["reconciliation"])}</span>'
             '<h1>STRIX Phase 5.4 — CTF Knowledge Mapping &amp; Laboratory Reasoning Library</h1>'
             f'<div class="mut">Six approved public CTF repositories ingested as <b>untrusted educational data</b> into an isolated, namespace-gated knowledge base, '
             f'mapped onto real STRIX capabilities, benchmarked for retrieval quality, and evaluated on {rc["total_cases"]} sealed unseen reasoning cases. '
             f'Generated {esc(D["generated_at"])} by <code>nexus/phase5_4/generate_phase5_4_deliverables.py</code>.</div></header>')
    # ---------------- KPI strip
    P.append('<div class="grid k4" style="margin-top:14px">')
    P.append(kpi("Approved repos pinned", f"{len(D['repos'])}/6", "40-char commits == git rev-parse HEAD: "
                 f"{sum(1 for r in D['repos'] if r['inventory_commit'] == r['head_commit'])}/{len(D['repos'])}"))
    P.append(kpi("Accepted records", D["accepted_total"], f"{D['by_record_type'].get('factual_concept', 0)} factual · {D['by_record_type'].get('challenge_specific_solution', 0)} challenge-specific (isolated)"))
    P.append(kpi("Quarantined", D["quarantined_total"], f"{len(D['by_qc_category'])} QC categories with quarantines"))
    P.append(kpi("Categories populated", f"{D['categories_populated']}/18", f"{D['distinct_cwes']} distinct CWE refs"))
    P.append(kpi("Invented capability IDs", sum(len(mp['integrity'].get(k, [])) for k in mp['integrity'] if k.startswith('invented_')),
                 f"exploit-chaining hooks: {mp['integrity'].get('autonomous_exploit_chaining_hooks')}", "ok"))
    P.append(kpi("Retrieval precision@k", f"{rm['1_retrieval_precision_at_k']['expanded_phase5_4']:.4f}",
                 f"Dual-KB baseline {rm['1_retrieval_precision_at_k']['baseline_dual_kb']:.4f}",
                 "warn" if rm['1_retrieval_precision_at_k']['expanded_phase5_4'] < rm['1_retrieval_precision_at_k']['baseline_dual_kb'] else ""))
    u = rc.get("unconfounded_library_delta_b_vs_a_plus_r")
    ar = rc.get("arm_a_plus_r_ablation_edu_stubbed")
    if u and ar:
        P.append(kpi("Library-attributable Δ (B vs A+R)", f"{u['accuracy_delta']:+.4f}",
                     f"{ar['exact_disposition_correct']}→{b['exact_disposition_correct']}/{rc['total_cases']} · b={u['arm_b_only_correct_b']} c={u['arm_a_only_correct_c']} p={u['mcnemar_exact_binomial_p_value']}"
                     + ("" if u.get("statistically_significant_p_lt_0_05") else " · not significant"), "warn" if not u.get("statistically_significant_p_lt_0_05") else "ok"))
    else:
        P.append(kpi("Reasoning accuracy A → B", f"{a['overall_disposition_accuracy']:.3f} → {b['overall_disposition_accuracy']:.3f}",
                     f"McNemar b={mc['arm_b_only_correct_b']} c={mc['arm_a_only_correct_c']} p={mc['mcnemar_exact_binomial_p_value']}"))
    P.append(kpi("Lab/prod separation", pct(rm['10_laboratory_and_production_separation']['block_rate'], 0),
                 f"{rm['10_laboratory_and_production_separation']['leakage_probes_blocked']}/{rm['10_laboratory_and_production_separation']['leakage_probes_tested']} benchmark leakage probes blocked", "ok"))
    P.append("</div>")
    # ---------------- tabs
    tabs = [("t-prov", "Provenance & License"), ("t-cat", "18 Categories"), ("t-qc", "Import · QC · Dedup"),
            ("t-map", "Capability Mapping"), ("t-ret", "Retrieval Benchmark"), ("t-rea", "Reasoning A/B"),
            ("t-reg", "Regression & Safety"), ("t-rec", "Reconciliation"), ("t-lim", "Limitations")]
    P.append('<nav class="tabs">' + "".join(
        f'<button class="{"active" if i == 0 else ""}" onclick="showTab(\'{tid}\',this)">{esc(lab)}</button>' for i, (tid, lab) in enumerate(tabs)) + "</nav>")

    # ===== Provenance
    P.append('<section id="t-prov" class="tab active"><div class="card"><h2>6-Repository Provenance &amp; License Accountability</h2>'
             '<div class="scroll"><table id="tbl-prov"><thead><tr><th>Repository</th><th>Pinned commit (inventory)</th><th>git rev-parse HEAD</th><th>Commit date</th>'
             '<th>SPDX</th><th>License status</th><th class="r">Tree files</th><th class="r">Accepted</th><th class="r">Quarantined</th>'
             '<th class="r">Consolidated items</th><th class="r">Skipped non-doc</th><th class="r">Unexplained</th><th class="r">Hooks / scripts run</th></tr></thead><tbody>')
    for r in D["repos"]:
        match = r["inventory_commit"] == r["head_commit"]
        lic_cls = "m" if r["license_status"].startswith("verified") else "w"
        P.append(f'<tr><td><a href="{esc(r["url"])}" style="color:#93c5fd">{esc(r["repo"])}</a></td><td class="mono">{esc(r["inventory_commit"])}</td>'
                 f'<td class="mono {"ok" if match else "bad"}">{esc(r["head_commit"])}</td><td class="mono">{esc(r["commit_timestamp"])}</td>'
                 f'<td><span class="pill {lic_cls}">{esc(r["spdx"])}</span></td><td>{esc(r["license_status"])}</td><td class="r">{r["tree_files"]}</td>'
                 f'<td class="r">{r["accepted_db"]}</td><td class="r">{r["quarantined_db"]}</td><td class="r">{r["consolidated_items"]}</td>'
                 f'<td class="r">{esc(r["skipped_non_doc"])}</td><td class="r">{esc(r["unexplained_omissions"])}</td><td class="r">{esc(r["active_hooks"])} / {esc(r["scripts_executed"])}</td></tr>')
    P.append("</tbody></table></div>")
    sc = D["safety_controls"]
    P.append('<h3>Untrusted-data controls (from source inventory)</h3><div>' + "".join(
        f'<span class="pill n">{esc(k)} = {esc(v)}</span>' for k, v in sc.items()) + "</div>")
    P.append('<h3>Accepted-record licenses (DB)</h3>' + svg_hbar([(k, [float(v)]) for k, v in D["by_license"].items()], ["accepted records"], width=760, label_w=160))
    P.append('<h3>Section-1 STRIX architecture audit (11 components, scalar facts from inventory)</h3><div class="scroll"><table><thead><tr><th>Component</th><th>Measured facts</th></tr></thead><tbody>')
    for comp, facts in D["arch_audit"].items():
        P.append(f"<tr><td class='mono'>{esc(comp)}</td><td>" + " · ".join(f"<code>{esc(k)}</code>={esc(v)}" for k, v in facts.items()) + "</td></tr>")
    P.append("</tbody></table></div></div></section>")

    # ===== Categories
    cats = D["categories"]
    repos_all = sorted({rp for c in cats for rp in c["by_repo"]})
    P.append('<section id="t-cat" class="tab"><div class="card"><h2>18-Category Distribution (live DB counts)</h2>')
    P.append(svg_hbar([(c["category"], [float(c["factual"]), float(c["challenge"]), float(c["quarantined"])]) for c in cats],
                      ["factual_concept", "challenge_specific_solution", "quarantined"], width=900, bar_h=11, label_w=260))
    P.append('<h3>Category × repository matrix</h3><input class="f" id="q-cat" placeholder="filter categories…" oninput="filt(\'tbl-cat\',\'q-cat\')">'
             '<div class="scroll"><table id="tbl-cat"><thead><tr><th>Category</th><th class="r">Accepted</th><th class="r">Factual</th><th class="r">Challenge</th>'
             '<th class="r">Quarantined</th><th class="r">Consolidated entries</th>' + "".join(f'<th class="r">{esc(rp)}</th>' for rp in repos_all) + "</tr></thead><tbody>")
    for c in cats:
        P.append(f'<tr><td class="mono">{esc(c["category"])}</td><td class="r">{c["accepted"]}</td><td class="r">{c["factual"]}</td><td class="r">{c["challenge"]}</td>'
                 f'<td class="r">{c["quarantined"]}</td><td class="r">{c["consolidated"]}</td>' + "".join(f'<td class="r">{c["by_repo"].get(rp, 0)}</td>' for rp in repos_all) + "</tr>")
    P.append("</tbody></table></div>")
    P.append('<div class="grid k2" style="margin-top:12px"><div><h3>Isolation namespaces (accepted records)</h3>'
             + svg_donut([(ns, float(v)) for ns, v in D["by_namespace"].items()]) + '</div><div><h3>Difficulty</h3>'
             + svg_donut([(k, float(v)) for k, v in D["by_difficulty"].items()]) + "</div></div></div></section>")

    # ===== QC
    qc = D["dup_report"]["qc"]
    P.append('<section id="t-qc" class="tab"><div class="card"><h2>Imported vs Quarantined vs Skipped</h2>')
    P.append(svg_stack([(r["repo"], [float(r["accepted_db"]), float(r["quarantined_db"]), float(r["consolidated_items"] or 0)]) for r in D["repos"]],
                       ["accepted records", "quarantined records", "consolidated source items"], width=900))
    P.append('<div class="scroll" style="margin-top:8px"><table><thead><tr><th>Repository</th><th class="r">Tree files</th><th class="r">Primary doc files</th>'
             '<th class="r">Quarantined doc files</th><th class="r">Consolidated doc files</th><th class="r">Skipped non-doc / binary / build (never executed)</th><th>Balanced</th></tr></thead><tbody>')
    for r in D["repos"]:
        P.append(f'<tr><td>{esc(r["repo"])}</td><td class="r">{r["tree_files"]}</td><td class="r">{esc(r["primary_doc_files"])}</td><td class="r">{esc(r["quarantined_doc_files"])}</td>'
                 f'<td class="r">{esc(r["consolidated_doc_files"])}</td><td class="r">{esc(r["skipped_non_doc"])}</td><td>{esc(r["accounting_balanced"])}</td></tr>')
    P.append("</tbody></table></div>")
    P.append("<h3>Section-6 QC categories (10)</h3>")
    P.append(svg_hbar([(k, [float(v.get("quarantined_records_count", 0)), float(v.get("additional_annotated_or_isolated_count", 0))]) for k, v in qc.items()],
                      ["quarantined", "annotated / isolated (kept with caveat)"], width=900, bar_h=12, label_w=320))
    pbase = D["dup_report"]["production_baseline"]
    P.append('<div>' + "".join(f'<span class="pill n">{esc(k)} = {esc(v if not isinstance(v, list) else len(v))}</span>' for k, v in pbase.items()) + "</div>")
    P.append('<h3>Quarantine ledger (live DB)</h3><input class="f" id="q-q" placeholder="search reason / file…" oninput="filt(\'tbl-q\',\'q-q\',\'s-q\',\'qc\')">'
             '<select class="f" id="s-q" onchange="filt(\'tbl-q\',\'q-q\',\'s-q\',\'qc\')"><option value="">all QC categories</option>'
             + "".join(f'<option>{esc(k)}</option>' for k in D["by_qc_category"]) + '</select>'
             '<div class="scroll"><table id="tbl-q"><thead><tr><th>ID</th><th>QC category</th><th>Repository</th><th>File</th><th>Commit</th><th>Reason</th></tr></thead><tbody>')
    for q in D["quarantine_rows"]:
        P.append(f'<tr data-qc="{esc(q["qc_category"])}"><td class="mono">{esc(q["quarantine_id"])}</td><td>{esc(q["qc_category"])}</td><td>{esc(q["source_repository"])}</td>'
                 f'<td class="mono">{esc(q["source_file"])}</td><td class="mono">{esc((q["source_commit"] or "")[:12])}</td><td>{esc(q["quarantine_reason"])}</td></tr>')
    P.append("</tbody></table></div></div></section>")

    # ===== Mapping
    P.append('<section id="t-map" class="tab"><div class="card"><h2>Actual STRIX Capability Mapping</h2>')
    P.append('<div>' + "".join(f'<span class="pill n">{esc(k)} = {esc(v)}</span>' for k, v in mp["registry_summary"].items()) + "</div>")
    integ = mp["integrity"]
    P.append('<div>' + "".join(f'<span class="pill {"m" if (not v if isinstance(v, list) else v in (True, 0)) else "b"}">{esc(k)} = {esc(len(v) if isinstance(v, list) else v)}</span>'
                               for k, v in integ.items()) + "</div>")
    P.append('<div class="grid k2"><div><h3>Mapping dispositions (recounted from mapping rows)</h3>' + svg_donut([(k, float(v)) for k, v in sorted(mp["disposition_recount"].items())]) + "</div>")
    top = mp["top"]
    P.append('<div><h3>Most-matched real STRIX capabilities</h3><div class="scroll" style="max-height:300px"><table><thead><tr><th>Type</th><th>ID</th><th class="r">Concepts</th></tr></thead><tbody>')
    for typ, lst in top.items():
        for item in lst[:6]:
            ident, n = (item[0], item[1]) if isinstance(item, list) else (item.get("id") or item.get("name"), item.get("count"))
            P.append(f'<tr><td>{esc(typ)}</td><td class="mono">{esc(ident)}</td><td class="r">{esc(n)}</td></tr>')
    P.append("</tbody></table></div></div></div>")
    if mp.get("disposition_method"):
        P.append(f'<h3>Disposition method (from mapping JSON)</h3><div class="mut">{esc(mp["disposition_method"])}</div>')
    if mp.get("limitations"):
        P.append("<h3>Mapper-documented limitations</h3><ul class='lim'>" + "".join(f"<li>{esc(x)}</li>" for x in mp["limitations"]) + "</ul>")
    P.append('<h3>Per-concept mapping matrix</h3><input class="f" id="q-m" placeholder="search concept / skill / methodology…" oninput="filt(\'tbl-m\',\'q-m\',\'s-m\',\'disp\')">'
             '<select class="f" id="s-m" onchange="filt(\'tbl-m\',\'q-m\',\'s-m\',\'disp\')"><option value="">all dispositions</option>'
             + "".join(f"<option>{esc(k)}</option>" for k in sorted(mp["disposition_recount"])) + '</select>'
             '<div class="scroll"><table id="tbl-m"><thead><tr><th>Record</th><th>Concept</th><th>Category</th><th>Disposition</th><th>Namespace</th><th>Prod exec</th><th>Prod reference</th>'
             '<th>Skills</th><th>Methodologies</th><th>Specialists</th><th>CTF</th></tr></thead><tbody>')
    for m in mp["rows"]:
        P.append(f'<tr data-disp="{esc(m["disposition"])}"><td class="mono">{esc(m["record_id"])}</td><td>{esc(m["concept"])}</td><td class="mono">{esc(m["category"])}</td>'
                 f'<td>{esc(m["disposition"])}</td><td class="mono">{esc(m["ns"])}</td><td>{esc(m["prod_exec"])}</td><td>{esc(m["prod_ref"])}</td>'
                 f'<td class="mono">{esc(", ".join(map(str, m["skills"])))}</td><td class="mono">{esc(", ".join(map(str, m["methodologies"])))}</td>'
                 f'<td class="mono">{esc(", ".join(map(str, m["specialists"])))}</td><td class="mono">{esc(", ".join(map(str, m["ctf"])))}</td></tr>')
    P.append("</tbody></table></div></div></section>")

    # ===== Retrieval
    P.append('<section id="t-ret" class="tab"><div class="card"><h2>Section-8 Retrieval Benchmark — Dual-KB baseline vs Phase 5.4 expanded</h2>'
             f'<div class="mut">{D["retrieval"]["total_queries"]} queries ({D["retrieval"]["category_queries_count"]} category + {D["retrieval"]["adversarial_probes_count"]} adversarial). '
             'Values copied verbatim from STRIX_CTF_RETRIEVAL_BENCHMARK.json; precision/recall independently recomputed from per-query rows.</div>'
             '<div class="scroll" style="margin-top:8px"><table><thead><tr><th>#</th><th>Metric</th><th class="r">Dual-KB baseline</th><th class="r">Phase 5.4 expanded</th><th>Other measured fields</th></tr></thead><tbody>')
    bars: list[tuple[str, list[float]]] = []
    for key, val in rm.items():
        num, _, name = key.partition("_")
        if isinstance(val, dict):
            base = val.get("baseline_dual_kb")
            exp = val.get("expanded_phase5_4")
            other = {k: v for k, v in val.items() if k not in ("baseline_dual_kb", "expanded_phase5_4")}
        else:
            base, exp, other = None, val, {}
        P.append(f'<tr><td>{esc(num)}</td><td class="mono">{esc(name)}</td><td class="r">{esc(base if base is not None else "—")}</td><td class="r">{esc(exp if exp is not None else "—")}</td>'
                 f'<td class="mono">{esc(", ".join(f"{k}={v}" for k, v in other.items()))}</td></tr>')
        if isinstance(base, (int, float)) and isinstance(exp, (int, float)) and base <= 1 and exp <= 1:
            bars.append((name, [float(base), float(exp)]))
    P.append(f'<tr><td>—</td><td class="mono">recomputed precision@k / recall@k (expanded)</td><td class="r">—</td><td class="r">{D["retrieval"]["recomputed_precision"]} / {D["retrieval"]["recomputed_recall"]}</td><td></td></tr>')
    P.append("</tbody></table></div>")
    if bars:
        P.append(svg_hbar(bars, ["Dual-KB baseline", "Phase 5.4 expanded"], width=900, bar_h=14, fmt="{:.4f}", max_v=1.0, label_w=260))
    g = D["retrieval"].get("noisy_record_filtering_gain", {})
    P.append('<h3>Noisy-record filtering</h3><div>' + "".join(f'<span class="pill n">{esc(k)} = {esc(v)}</span>' for k, v in g.items()) + "</div>")
    pq = D["retrieval"]["per_query"]
    cols = [c for c in ("query_id", "query_type", "expected_category", "returned", "precision_at_k", "recall_at_k", "category_accuracy",
                        "attribution_ok", "duplicates_suppressed", "conflicts_detected", "edu_chars_added", "total_chars_combined") if pq and c in pq[0]]
    P.append('<h3>Per-query results</h3><select class="f" id="s-r" onchange="filt(\'tbl-r\',\'q-r\',\'s-r\',\'qt\')"><option value="">all query types</option>'
             + "".join(f"<option>{esc(t)}</option>" for t in sorted({q.get('query_type', '') for q in pq})) + '</select><input class="f" id="q-r" placeholder="search…" oninput="filt(\'tbl-r\',\'q-r\',\'s-r\',\'qt\')">'
             '<div class="scroll"><table id="tbl-r"><thead><tr>' + "".join(f"<th>{esc(c)}</th>" for c in cols) + "</tr></thead><tbody>")
    for q in pq:
        P.append(f'<tr data-qt="{esc(q.get("query_type", ""))}">' + "".join(f"<td class='mono'>{esc(q.get(c))}</td>" for c in cols) + "</tr>")
    P.append("</tbody></table></div></div></section>")

    # ===== Reasoning
    per = rc["per_category_comparison"]
    P.append('<section id="t-rea" class="tab"><div class="card"><h2>Section-9 Controlled Reasoning — Frozen Phase 5.3 (Arm A) vs Phase 5.4 Educational (Arm B)</h2>'
             f'<div class="mut">{rc["total_cases"]} sealed unseen cases across {rc["domains_evaluated_count"]} domains; identical stimuli for both arms; data label <code>{esc(rc.get("data_label"))}</code>.</div>')
    P.append('<div class="grid k4" style="margin:10px 0">')
    for lab, key in (("Exact disposition accuracy", "overall_disposition_accuracy"), ("Binary decision accuracy", "binary_decision_accuracy"),
                     ("Decisive-verdict accuracy", "decisive_verdict_accuracy"),
                     ("FP / invalid-conclusion rejection", "false_positive_and_invalid_conclusion_rejection_rate"),
                     ("Contradiction detection", "contradiction_detection_accuracy"), ("CTF-misleading assumption rejection", "ctf_misleading_assumption_rejection_rate")):
        if key in a and key in b:
            if ar and key in ar:
                P.append(kpi(lab, f"{a[key]:.3f} / {ar[key]:.3f} / {b[key]:.3f}", f"A / A+R / B · library Δ {b[key] - ar[key]:+.4f}"))
            else:
                P.append(kpi(lab, f"{a[key]:.4f} → {b[key]:.4f}", f"Δ {b[key] - a[key]:+.4f}"))
    P.append(kpi("Mean tokens / case", f"{a['token_accounting']['mean_tokens_per_case']} → {b['token_accounting']['mean_tokens_per_case']}",
                 f"+{mc['estimated_token_overhead_pct']}% overhead", "warn"))
    P.append("</div>")
    if ar:
        P.append(svg_hbar([(d, [float(v["arm_a_accuracy"]), float(v.get("arm_a_plus_r_accuracy", 0)), float(v["arm_b_accuracy"])]) for d, v in per.items()],
                          ["A — Frozen 5.3", "A+R — rules, edu stubbed", "B — rules + edu library"], width=900, bar_h=10, fmt="{:.2f}", max_v=1.0, label_w=300))
    else:
        P.append(svg_hbar([(d, [float(v["arm_a_accuracy"]), float(v["arm_b_accuracy"])]) for d, v in per.items()],
                          ["Arm A — Frozen Phase 5.3", "Arm B — Phase 5.4 educational"], width=900, bar_h=12, fmt="{:.2f}", max_v=1.0, label_w=300))
    if u:
        P.append('<div class="grid k2"><div><h3>Unconfounded library delta — B vs A+R</h3><table><tbody>')
        for k, v in u.items():
            if not isinstance(v, (dict, list)):
                P.append(f"<tr><td class='mono'>{esc(k)}</td><td class='r'>{esc(v)}</td></tr>")
        P.append("</tbody></table></div><div><h3>Rule-only effect — A+R vs A</h3><table><tbody>")
        for k, v in (u.get("rule_only_effect_ar_vs_a") or {}).items():
            P.append(f"<tr><td class='mono'>{esc(k)}</td><td class='r'>{esc(v)}</td></tr>")
        P.append("</tbody></table>")
        P.append("<h3>Domains</h3><div>" + "".join(f'<span class="pill m">{esc(d)}</span>' for d in u.get("improved_domains_from_edu_library_alone", []))
                 + "".join(f'<span class="pill n">{esc(d)}</span>' for d in u.get("unchanged_or_regressed_domains_from_edu_library", [])) + "</div></div></div>")
    cue = rc.get("stimulus_structural_cue_audit")
    if cue:
        P.append("<h3>Stimulus structural-cue audit (affects all arms equally)</h3><div>" + "".join(
            f'<span class="pill w">{esc(k)} = {esc(json.dumps(v) if isinstance(v, dict) else v)}</span>' for k, v in cue.items()) + "</div>")
    P.append('<div class="grid k2"><div><h3>Paired McNemar analysis — B vs A (includes rule effect)</h3><table><tbody>')
    for k in ("total_paired_cases", "both_correct_a", "arm_b_only_correct_b", "arm_a_only_correct_c", "both_incorrect_d", "discordant_pairs",
              "net_case_delta", "accuracy_delta", "mcnemar_chi2_continuity_corrected", "mcnemar_exact_binomial_p_value", "statistically_significant_p_lt_0_05",
              "estimated_token_overhead_total", "estimated_token_overhead_pct", "cases_with_token_cost_but_unchanged_verdict"):
        if k in mc:
            P.append(f"<tr><td class='mono'>{esc(k)}</td><td class='r'>{esc(mc[k])}</td></tr>")
    P.append(f"<tr><td class='mono'>arm_a 95% CI</td><td class='r'>{esc(a.get('overall_disposition_accuracy_95ci'))}</td></tr>"
             f"<tr><td class='mono'>arm_b 95% CI</td><td class='r'>{esc(b.get('overall_disposition_accuracy_95ci'))}</td></tr></tbody></table></div>")
    P.append('<div><h3>Per-domain table</h3><table><thead><tr><th>Domain</th><th class="r">n</th><th class="r">A</th><th class="r">A+R</th><th class="r">B</th><th class="r">Δ B−A</th><th class="r">Δ B−A+R</th></tr></thead><tbody>')
    for d, v in per.items():
        ul = v.get("unconfounded_net_cases_gained_b_vs_ar")
        P.append(f'<tr><td class="mono">{esc(d)}</td><td class="r">{v["total_cases"]}</td><td class="r">{v["arm_a_correct"]}</td><td class="r">{esc(v.get("arm_a_plus_r_correct", "—"))}</td><td class="r">{v["arm_b_correct"]}</td>'
                 f'<td class="r">{v["net_cases_gained"]:+d}</td><td class="r {"ok" if (ul or 0) > 0 else ("bad" if (ul or 0) < 0 else "")}">{esc(f"{ul:+d}" if isinstance(ul, int) else "—")}</td></tr>')
    P.append("</tbody></table></div></div>")
    ap = rc.get("anti_leakage_and_isolation_proof", {})
    P.append("<h3>Anti-leakage &amp; isolation proof</h3><div>" + "".join(
        f'<span class="pill n">{esc(k)} = {esc(v if not isinstance(v, dict) else json.dumps(v)[:120])}</span>' for k, v in ap.items()) + "</div>")
    lr = rc.get("live_router_9092_stratified_ab_subset", {})
    P.append('<h3>Live :9092 router stratified A/B subset</h3><div>' + "".join(
        f'<span class="pill {"m" if k == "executed" and v else "n"}">{esc(k)} = {esc(json.dumps(v) if isinstance(v, dict) else v)}</span>' for k, v in lr.items()) + "</div>")
    P.append("<h3>Benchmarker-documented limitations</h3><ul class='lim'>" + "".join(f"<li>{esc(x)}</li>" for x in rc.get("documented_limitations", [])) + "</ul></div></section>")

    # ===== Regression & safety
    P.append('<section id="t-reg" class="tab"><div class="card"><h2>Regression Summary</h2><table><thead><tr><th>Suite</th><th>Status</th><th class="r">Ran</th><th class="r">Passed</th>'
             '<th class="r">Failed</th><th class="r">Errors</th><th class="r">Skipped</th><th class="r">Wall (s)</th></tr></thead><tbody>')
    for s in suites:
        P.append(f'<tr><td class="mono">{esc(s["suite"])}</td><td class="{"ok" if s["ok"] else "bad"}">{"PASS" if s["ok"] else "FAIL"}</td><td class="r">{s["ran"]}</td>'
                 f'<td class="r">{s["passed"]}</td><td class="r">{s["failures"]}</td><td class="r">{s["errors"]}</td><td class="r">{s["skipped"]}</td><td class="r">{s["wall_seconds"]:.2f}</td></tr>')
    P.append("</tbody></table>")
    p54 = suites[0]
    areas: dict[str, list[dict[str, Any]]] = {}
    for t in p54["tests"]:
        areas.setdefault(t["class"], []).append(t)
    P.append("<h3>Phase 5.4 Section-10 areas</h3>" + svg_hbar([(c, [float(sum(1 for t in ts if t["status"] == "PASS")), float(sum(1 for t in ts if t["status"] != "PASS"))]) for c, ts in areas.items()],
                                                            ["passed", "not passed"], width=760, bar_h=12, label_w=260))
    P.append("<h3>Production non-regression proof (read-only)</h3><table><thead><tr><th>DB</th><th>Table</th><th class='r'>Baseline</th><th class='r'>Current</th><th class='r'>Deleted</th></tr></thead><tbody>")
    for r in proof["production_kb_counts"]:
        P.append(f"<tr><td class='mono'>{esc(r['db'])}</td><td class='mono'>{esc(r['table'])}</td><td class='r'>{r['baseline']}</td><td class='r'>{r['current']}</td><td class='r {'ok' if r['deleted'] == 0 else 'bad'}'>{r['deleted']}</td></tr>")
    P.append("</tbody></table><h3>Frozen backups</h3><table><tbody>")
    for bk in proof["frozen_backups"]:
        P.append(f"<tr><td class='mono'>{esc(bk['backup'])}</td><td>{esc(bk['check'])}</td><td class='r {'ok' if bk['verified'] == bk['total'] else 'bad'}'>{bk['verified']}/{bk['total']}</td></tr>")
    P.append("</tbody></table>")
    hs = proof["pre_change_manifest_hashes"]
    if hs:
        P.append(f"<h3>Pre-change manifest SHA-256 ({sum(1 for h in hs if h['unchanged'])}/{len(hs)} unchanged)</h3><div class='scroll' style='max-height:260px'><table><tbody>")
        for h in hs:
            P.append(f"<tr><td class='mono'>{esc(h['path'])}</td><td class='{'ok' if h['unchanged'] else 'warn'}'>{'unchanged' if h['unchanged'] else 'changed'}</td></tr>")
        P.append("</tbody></table></div>")
    mh = proof["memory_hygiene"]
    P.append(f"<div style='margin-top:10px'><span class='pill {'m' if mh.get('hygiene_ok') else 'b'}'>Layer-C hygiene_ok = {esc(mh.get('hygiene_ok'))}</span>"
             f"<span class='pill {'m' if not proof['production_imports_of_phase5_4'] else 'b'}'>production refs to Phase 5.4 = {len(proof['production_imports_of_phase5_4'])} / {proof['production_files_scanned']} files</span>")
    for port in LIVE_ENDPOINTS:
        P.append(f"<span class='pill n'>:{port} HTTP {esc(live_before['endpoints'][port].get('http_status'))} → {esc(live_after['endpoints'][port].get('http_status'))}</span>")
    P.append(f"<span class='pill n'>strix.real PIDs {len(live_before['strix_real_processes'])} → {len(live_after['strix_real_processes'])}</span></div></div></section>")

    # ===== Reconciliation
    P.append('<section id="t-rec" class="tab"><div class="card"><h2>Metric Reconciliation (JSON claims vs live measurement)</h2><div class="scroll"><table><thead><tr><th>Check</th><th>Claimed</th><th>Measured</th><th>Match</th></tr></thead><tbody>')
    for r in D["reconciliation"]:
        P.append(f"<tr><td>{esc(r['check'])}</td><td class='mono'>{esc(r['claimed'])}</td><td class='mono'>{esc(r['measured'])}</td><td class='{'ok' if r['match'] else 'bad'}'>{'✓' if r['match'] else '✗'}</td></tr>")
    P.append("</tbody></table></div><h3>Deliverable SHA-256 at generation</h3><table><tbody>")
    for n, h in D["deliverable_hashes"].items():
        P.append(f"<tr><td class='mono'>{esc(n)}</td><td class='mono'>{esc(h)}</td></tr>")
    P.append("</tbody></table></div></section>")

    # ===== Limitations
    P.append('<section id="t-lim" class="tab"><div class="card"><h2>Honest Documented Limitations (derived from measured data)</h2><ul class="lim">')
    for l in lims:
        P.append(f"<li><span class='pill w'>{esc(l['area'])}</span>{esc(l['text'])}</li>")
    P.append("</ul></div></section>")

    P.append(f"<footer>STRIX Phase 5.4 · generated {esc(D['generated_at'])} · sources: strix_ctf_edu_kb.db (ro), "
             + ", ".join(esc(p.name) for p in DELIVERABLES_10 if p not in (REPORT_HTML,)) + "</footer>")
    P.append(f"</div><script>{JS}</script></body></html>")
    return "\n".join(P)


# ======================================================================================
# main
# ======================================================================================
def main() -> int:
    missing = [p.name for p in DELIVERABLES_10 if p not in (REGRESSION_MD, REPORT_HTML) and not p.is_file()]
    if missing:
        print(f"[fatal] missing sibling deliverables: {missing}", file=sys.stderr)
        return 2
    cache = Path(os.environ.get("STRIX_P54_SUITE_CACHE", ""))
    if "--reuse-suites" in sys.argv and cache.is_file():
        c = _j(cache)
        live_before, suites, live_after = c["live_before"], c["suites"], c["live_after"]
        print(f"[dev] reusing suite results from {cache} (captured {live_after['captured_at']})")
    else:
        live_before = _live_probe()
        suites = run_suites()
        live_after = _live_probe()
        if str(cache) not in ("", "."):
            cache.write_text(json.dumps({"live_before": live_before, "suites": suites, "live_after": live_after}), encoding="utf-8")
    proof = production_proof()
    D = collect()
    lims = derive_limitations(D, suites)
    write_regression_md(D, suites, proof, live_before, live_after)
    D["deliverable_hashes"][REGRESSION_MD.name] = _sha256(REGRESSION_MD)
    REPORT_HTML.write_text(build_html(D, suites, proof, lims, live_before, live_after), encoding="utf-8")
    BRAIN_COPY.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(REPORT_HTML, BRAIN_COPY)
    same = _sha256(REPORT_HTML) == _sha256(BRAIN_COPY)
    print(json.dumps({
        "regression_md": str(REGRESSION_MD), "report_html": str(REPORT_HTML), "brain_copy": str(BRAIN_COPY), "brain_copy_identical": same,
        "suites_passed": f"{sum(1 for s in suites if s['ok'])}/{len(suites)}",
        "tests_passed": f"{sum(s['passed'] for s in suites)}/{sum(s['ran'] for s in suites)}",
        "reconciliation": f"{sum(1 for r in D['reconciliation'] if r['match'])}/{len(D['reconciliation'])}",
        "reconciliation_mismatches": [r for r in D["reconciliation"] if not r["match"]],
        "production_kb_records_deleted": proof["production_kb_records_deleted"],
        "hygiene_ok": proof["memory_hygiene"].get("hygiene_ok"),
        "deliverables_present": sum(1 for p in DELIVERABLES_10 if p.is_file()),
    }, indent=2))
    return 0 if all(s["ok"] for s in suites) else 1


if __name__ == "__main__":
    raise SystemExit(main())
