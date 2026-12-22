#!/usr/bin/env python3
"""
CLI Runner for STRIX CTF Quality Assurance, Retrieval Optimization & Functional Audit
(`benchmarks/run_quality_and_retrieval_eval.py`).

Usage:
    .venv/bin/python benchmarks/run_quality_and_retrieval_eval.py --out logs/quality_and_retrieval_audit.json

Runs all 7 audits from `intelligence.quality_assurance_auditor`, validates zero
live secrets via `assert_zero_live_secrets()`, validates zero host home-path leaks,
and writes the structured JSON report.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from intelligence.quality_assurance_auditor import run_all_qa_audits
from intelligence.report_generator import assert_zero_live_secrets
from strix_paths import STRIX_HOME

_HOST_HOME_MARKER = "/home/" + "kali"


def _resolve_output_path(raw_out: str) -> Path:
    p = Path(raw_out)
    if p.is_absolute():
        return p
    return STRIX_HOME / p


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run STRIX CTF 7-part quality, retrieval, KB, catalogue, repo, and 56-MCP audit."
    )
    parser.add_argument(
        "--out",
        default="logs/quality_and_retrieval_audit.json",
        help="Output JSON path (relative to $STRIX_CTF_HOME or absolute).",
    )
    args = parser.parse_args(argv)

    report = run_all_qa_audits()
    serialized = json.dumps(report, indent=2, sort_keys=False)

    # Hard safety gates before persisting any audit output
    assert_zero_live_secrets(serialized, context="quality_and_retrieval_audit_json")
    if _HOST_HOME_MARKER in serialized:
        raise ValueError("Host-path portability guard blocked output: found literal host home prefix.")

    out_path = _resolve_output_path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(serialized + "\n", encoding="utf-8")

    audits = report["audits"]
    sp = audits["specialists_324"]
    va = audits["verification_authority"]
    kb = audits["dual_knowledge_base"]
    rt = audits["retrieval_60_queries"]
    tx = audits["taxonomy_and_skills"]
    rp = audits["github_repos_1050"]
    mc = audits["mcp_56_tools_functional"]

    leg = rt["modes"]["legacy_naive_baseline"]
    opt_c = rt["modes"]["optimized_catalog_only"]
    opt_h = rt["modes"]["optimized_hybrid_dual_kb"]

    print(f"Wrote audit report -> {out_path} ({len(serialized):,} bytes)")
    print(f"Overall: {report['audits_passed']}/{report['audits_total']} audits passed in {report['total_elapsed_ms']:.1f} ms")
    print(
        f"[1] Specialists: {sp['registered_specialists']} reg / {sp['currently_executing']} exec | "
        f"45-case top1={sp['selection_benchmark_45']['top1_accuracy']:.1%} top3={sp['selection_benchmark_45']['top3_accuracy']:.1%} | passed={sp['passed']}"
    )
    print(
        f"[2] Verification: {va['total_verifiers']} verifiers / {va['total_strategies']} strategies | "
        f"36-case={va['benchmark_36']['passed']}/{va['benchmark_36']['total_cases']} FP={va['benchmark_36']['confusion_metrics']['FP']} | passed={va['passed']}"
    )
    print(
        f"[3] Dual KB (ro): {kb['total_records']} docs | mutations={not kb['zero_mutations_verified']} | "
        f"live_flags={kb['total_live_flag_contamination']} host_paths={kb['total_host_path_hits']} | passed={kb['passed']}"
    )
    print(
        f"[4] Retrieval (60q): KB-01..06 {rt['kb_01_06_regression']['legacy_hits']}/{rt['kb_01_06_regression']['total']} -> "
        f"{rt['kb_01_06_regression']['optimized_hits']}/{rt['kb_01_06_regression']['total']} | "
        f"legacy(P@3={leg['precision_at_3']}, MRR={leg['mrr']}, NDCG@5={leg['ndcg_at_5']}) -> "
        f"opt_cat(P@3={opt_c['precision_at_3']}, MRR={opt_c['mrr']}, NDCG@5={opt_c['ndcg_at_5']}) | "
        f"opt_hybrid(P@3={opt_h['precision_at_3']}, MRR={opt_h['mrr']}, NDCG@5={opt_h['ndcg_at_5']}) | passed={rt['passed']}"
    )
    print(
        f"[5] Taxonomy: skills={tx['skills']['count']} ttps={tx['ttps']['count']} techs={tx['techniques']['count']} "
        f"mth={tx['methodologies']['count']} pb={tx['playbooks']['count']} | "
        f"tool_res={tx['tool_resolution']['resolution_rate']:.1%} | passed={tx['passed']}"
    )
    print(
        f"[6] Repos: {rp['total_repos']} | invalid_urls={rp['invalid_github_url_count']} unsafe_cmd={len(rp['unsafe_install_command_hits'])} | "
        f"buckets={rp['four_bucket_separation']} | passed={rp['passed']}"
    )
    print(
        f"[7] MCP 56 Tools: {mc['passed_count']}/{mc['tools_invoked']} passed | det={mc['determinism_2run']['passed']}/{mc['determinism_2run']['checked']} | "
        f"failed={[f['tool'] for f in mc['failed_tools']]} | passed={mc['passed']}"
    )
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
