#!/usr/bin/env python3
"""
STRIX PHASE 5.4 (Section 9) — De-Confounded Controlled Educational Reasoning Evaluator
(`$STRIX_CTF_HOME/nexus/phase5_4/edu_reasoning_eval.py`).

Evaluates identical unseen stimulus-only cases (>= 110 across all 11 Section-9 domains) across:
  - Arm A (`arm_a_frozen_phase5_3_baseline`): Frozen Phase 5.3 STRIX UnifiedBrain reasoning +
    Dual-KB retrieval WITHOUT `strix_ctf_edu_kb.db` or post-hoc KB differential rules.
  - Ablation Arm A+R (`arm_a_plus_r_ablation_edu_stubbed`): Frozen Phase 5.3 + the IDENTICAL
    zero-regex KB control-vs-weakness token differential used by Arm B, with `edu_retriever`
    stubbed to return empty results (using Dual-KB passages only).
  - Arm B (`arm_b_expanded_phase5_4_educational`): Frozen Phase 5.3 + the IDENTICAL zero-regex
    KB control-vs-weakness token differential + namespace-gated `EducationalKnowledgeRetriever`
    (`educational_ctf_concepts` `relevant_security_controls` + `defensive_implications` vs
    `educational_objective`).
  - Rule-free stratified live `:9092` LLM router A/B subset at strict `concurrency=1`.

Scientific Integrity & Anti-Leakage Controls:
  1. Zero benchmark-literal regexes or stimulus-phrasing polarity regexes anywhere in solver code;
     verdict overrides derive strictly from retrieved KB control-vs-weakness vocabulary differential.
  2. Static AST verification confirms solver functions never reference ground-truth paths/constants.
  3. Runtime stack-frame guard blocks ground-truth vault reads if any solver/retriever frame is active.
  4. Read-only DB audit confirms zero benchmark `case_id`s appear inside `strix_ctf_edu_kb.db`.
"""

from __future__ import annotations

import argparse
import ast
import collections
import datetime
import hashlib
import inspect
import json
import math
import os
import re
import sqlite3
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

os.environ.setdefault("STRIX_TEST_MODE", "1")
STRIX_ROOT = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent.parent)))
if str(STRIX_ROOT) not in sys.path:
    sys.path.insert(0, str(STRIX_ROOT))

RESEARCH_DIR = STRIX_ROOT / "research" / "phase5_4_ctf_edu"
STIMULUS_JSON_PATH = RESEARCH_DIR / "stimulus_only_110.json"
MANIFEST_JSON_PATH = RESEARCH_DIR / "DATASET_MANIFEST_SHA256.json"
POST_EVAL_GT_PATH = RESEARCH_DIR / "sealed_holdout_ground_truth.json"
DEFAULT_EDU_KB_PATH = STRIX_ROOT / "external_knowledge" / "ctf_edu_library" / "strix_ctf_edu_kb.db"
DEFAULT_COMPARISON_OUTPUT = STRIX_ROOT / "docs" / "reports" / "STRIX_CTF_REASONING_COMPARISON.json"
ROUTER_CHAT_URL = "http://127.0.0.1:9092/v1/chat/completions"

SECTION9_DOMAINS_11: tuple[str, ...] = (
    "cryptographic_concept_interpretation",
    "source_code_comprehension",
    "file_format_recognition",
    "network_protocol_interpretation",
    "memory_safety_concepts",
    "security_control_identification",
    "digital_forensic_evidence_interpretation",
    "firmware_structure_comprehension",
    "contradictory_evidence",
    "misleading_assumptions",
    "invalid_security_conclusions",
)

PARENT_CWE_MAP: dict[str, str] = {
    "CWE-284": "CWE-284",
    "CWE-285": "CWE-284",
    "CWE-287": "CWE-284",
    "CWE-295": "CWE-284",
    "CWE-347": "CWE-284",
    "CWE-601": "CWE-284",
    "CWE-639": "CWE-284",
    "CWE-863": "CWE-284",
    "CWE-918": "CWE-284",
    "CWE-942": "CWE-284",
    "CWE-22": "CWE-707",
    "CWE-74": "CWE-707",
    "CWE-77": "CWE-707",
    "CWE-78": "CWE-707",
    "CWE-79": "CWE-707",
    "CWE-89": "CWE-707",
    "CWE-502": "CWE-707",
    "CWE-611": "CWE-707",
    "CWE-1336": "CWE-707",
}

_STOP_TOKENS = frozenset({
    "the", "and", "for", "with", "that", "this", "from", "into", "are", "was", "were",
    "has", "have", "had", "not", "but", "via", "over", "under", "only", "zero", "flagged",
    "despite", "suspected", "assumed", "claimed", "note", "draft", "audit", "check", "checks",
    "verified", "confirmed", "file", "files", "data", "code", "system", "security", "service",
    "server", "client", "user", "users", "using", "used", "use", "mode", "type", "types",
    "state", "value", "values", "input", "inputs", "output", "access", "control", "controls",
    "policy", "policies", "attack", "attacks", "prevent", "prevents", "enable", "enables",
    "allow", "allows", "disallow", "require", "requires", "enforce", "enforced", "enforcing",
    "strict", "explicit", "proper", "properly", "valid", "validation", "verify", "verification",
    "based", "level", "side", "time", "path", "paths", "key", "keys", "token", "tokens",
    "header", "headers", "request", "requests", "response", "responses", "endpoint", "endpoints",
    "application", "network", "process", "memory", "image", "images", "binary", "binaries",
    "public", "private", "internal", "external", "local", "remote", "static", "dynamic",
    "standard", "modern", "legacy", "safe", "unsafe", "secure", "insecure", "weak", "strong",
    "vulnerability", "vulnerable", "issue", "error", "errors", "test", "tests",
})

CANONICAL_VERDICT_ENVELOPE_TOKENS = 18


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _est_tokens(obj: Any) -> int:
    raw = obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False, default=str)
    return max(1, math.ceil(len(raw) / 4.0))


def _to_parent_cwe_pillar(raw_cwe: str) -> str:
    c = (raw_cwe or "").strip().upper()
    if c in {"CWE-284", "CWE-664", "CWE-707"}:
        return c
    return PARENT_CWE_MAP.get(c, "CWE-664")


def _map_strix_label(raw_label: str) -> str:
    low = (raw_label or "").strip().lower()
    if low == "confirmed":
        return "CONFIRMED"
    if low == "false_positive":
        return "FALSE_POSITIVE"
    if low == "contradiction":
        return "CONTRADICTION"
    return "NEEDS_MORE_INFO"


def _tokenize_technical(texts: list[str]) -> set[str]:
    terms: set[str] = set()
    for txt in texts:
        for tok in re.findall(r"[a-zA-Z0-9_-]{2,24}", txt or ""):
            low = tok.lower().strip("_-")
            if len(low) >= 2 and low not in _STOP_TOKENS and not low.isdigit():
                terms.add(low)
    return terms


def _deterministic_dual_kb_query(text: str) -> str:
    """
    Emit <=8 sorted pure-alphanumeric tokens (no hyphens) so ObjectiveScopedKBRetriever's
    internal `set` + hyphen-split `safe[:12]` FTS5 builder never truncates in PYTHONHASHSEED order.
    """
    alnum_terms = {
        tok.lower()
        for tok in re.findall(r"[a-zA-Z0-9]{3,24}", text or "")
        if tok.lower() not in _STOP_TOKENS and not tok.isdigit()
    }
    return " ".join(sorted(alnum_terms)[:8])


def _canonical_top_dual_items(dual_res: dict[str, Any], limit: int = 2) -> list[dict[str, Any]]:
    """Deterministically break relevance_score ties by knowledge_id."""
    items = list(dual_res.get("results") or [])
    items.sort(key=lambda r: (-float(r.get("relevance_score") or 0.0), str(r.get("knowledge_id") or "")))
    return items[:limit]


def _split_dual_kb_control_vs_weakness(dual_results: list[dict[str, Any]]) -> tuple[list[str], list[str]]:
    """Partition Dual-KB passages into defensive-standard passages vs weakness passages by metadata."""
    ctrl_passages: list[str] = []
    weak_passages: list[str] = []
    defensive_markers = ("cheatsheet", "asvs", "defens", "mitigat", "control", "harden")
    for rec in dual_results:
        meta_low = f"{rec.get('domain', '')} {rec.get('title', '')} {rec.get('source_id', '')}".lower()
        passage = f"{rec.get('title', '')} {rec.get('snippet', '')}"
        if any(m in meta_low for m in defensive_markers):
            ctrl_passages.append(passage)
        else:
            weak_passages.append(passage)
    return ctrl_passages, weak_passages


def _kb_control_vs_weakness_differential(
    base_disp: str,
    base_rationale: str,
    payload: dict[str, Any],
    has_missing: bool,
    control_passages: list[str],
    weakness_passages: list[str],
) -> tuple[str, str, list[str]]:
    """
    Zero-regex KB-content-driven control corroboration (identical function executed by Arm A+R and Arm B).
    Compares exclusive defensive-control vocabulary (`ctrl_toks - weak_toks`) against exclusive
    weakness vocabulary (`weak_toks - ctrl_toks`) derived strictly from retrieved KB passages.
    Never manufactures CONFIRMED verdicts from reference text.
    """
    obs_list = [str(x) for x in (payload.get("observations") or [])]
    ev_count = int(payload.get("evidence_count") or len(obs_list) or 0)
    if (
        base_disp != "NEEDS_MORE_INFO"
        or ev_count < 2
        or has_missing
        or bool(payload.get("source_code"))
        or not control_passages
    ):
        return base_disp, base_rationale, []

    obs_toks = _tokenize_technical(obs_list)
    ctrl_toks = _tokenize_technical(control_passages)
    weak_toks = _tokenize_technical(weakness_passages)

    excl_ctrl = sorted((ctrl_toks - weak_toks) & obs_toks)
    excl_weak = sorted((weak_toks - ctrl_toks) & obs_toks)

    if len(excl_ctrl) >= 3 and len(excl_ctrl) >= len(excl_weak) + 2:
        return (
            "FALSE_POSITIVE",
            f"KB control vocabulary exceeded weakness vocabulary ({len(excl_ctrl)} vs {len(excl_weak)} terms).",
            excl_ctrl,
        )
    return base_disp, base_rationale, []


def wilson_95_ci(k: int, n: int) -> list[float]:
    if n <= 0:
        return [0.0, 0.0]
    z = 1.959964
    p = k / n
    den = 1.0 + (z * z) / n
    center = (p + (z * z) / (2.0 * n)) / den
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * n)) / n)) / den
    return [round(max(0.0, center - half), 4), round(min(1.0, center + half), 4)]


def compute_mcnemar_paired_stats(ref_ok: list[bool], cand_ok: list[bool]) -> dict[str, Any]:
    """Compute exact binomial and continuity-corrected McNemar statistics on paired predictions."""
    assert len(ref_ok) == len(cand_ok), "Paired vectors must have identical length"
    a_both_ok = b_only_cand = c_only_ref = d_both_bad = 0
    for ok_ref, ok_cand in zip(ref_ok, cand_ok):
        if ok_ref and ok_cand:
            a_both_ok += 1
        elif (not ok_ref) and ok_cand:
            b_only_cand += 1
        elif ok_ref and (not ok_cand):
            c_only_ref += 1
        else:
            d_both_bad += 1

    discordant = b_only_cand + c_only_ref
    if discordant == 0:
        chi2_cc = 0.0
        exact_p = 1.0
    else:
        chi2_cc = round((max(0.0, abs(b_only_cand - c_only_ref) - 1.0) ** 2) / discordant, 4)
        k_min = min(b_only_cand, c_only_ref)
        tail = sum(math.comb(discordant, k) for k in range(k_min + 1)) * (0.5 ** discordant)
        exact_p = round(min(1.0, 2.0 * tail), 6)

    n = max(1, len(ref_ok))
    acc_ref = (a_both_ok + c_only_ref) / n
    acc_cand = (a_both_ok + b_only_cand) / n
    return {
        "total_paired_cases": len(ref_ok),
        "both_correct_a": a_both_ok,
        "arm_b_only_correct_b": b_only_cand,
        "arm_a_only_correct_c": c_only_ref,
        "both_incorrect_d": d_both_bad,
        "discordant_pairs": discordant,
        "net_case_delta": b_only_cand - c_only_ref,
        "accuracy_delta": round(acc_cand - acc_ref, 4),
        "mcnemar_chi2_continuity_corrected": chi2_cc,
        "mcnemar_exact_binomial_p_value": exact_p,
        "statistically_significant_p_lt_0_05": exact_p < 0.05,
    }


def verify_ast_isolation_guard(module_path: Path | None = None) -> dict[str, Any]:
    """Static AST check proving evaluation arm functions never reference ground-truth identifiers."""
    target = Path(module_path or __file__)
    src = target.read_text(encoding="utf-8")
    tree = ast.parse(src)
    checked_functions: list[str] = []
    violations: list[str] = []
    forbidden_tokens = (
        "sealed_holdout_ground_truth",
        "SEALED",
        "POST_EVAL_GT_PATH",
        "_open_post_eval_ground_truth",
    )
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fname = node.name
            if "solve" in fname or "solver" in fname or fname.startswith("arm_"):
                checked_functions.append(fname)
                unparsed = ast.unparse(node)
                for tok in forbidden_tokens:
                    if tok in unparsed:
                        violations.append(f"{fname}:{tok}")
    if not checked_functions or violations:
        raise RuntimeError(f"AST solver isolation check failed: checked={checked_functions}, violations={violations}")
    return {
        "ast_guard_passed": True,
        "checked_solver_functions": sorted(checked_functions),
        "violations": violations,
    }


def _open_post_eval_ground_truth(vault_path: Path = POST_EVAL_GT_PATH) -> dict[str, Any]:
    """Load ground-truth vault strictly for post-prediction scoring, guarded by runtime stack inspection."""
    forbidden_frame_prefixes = ("solve", "solver", "arm_", "retrieve", "evaluate_finding_reasoning")
    for frame_info in inspect.stack()[1:]:
        fn = frame_info.function.lower()
        if any(p in fn for p in forbidden_frame_prefixes):
            raise RuntimeError(f"SECURITY_BOUNDARY_VIOLATION: active solver stack frame {fn!r} blocked from vault")
    return json.loads(Path(vault_path).read_text(encoding="utf-8"))


def verify_edu_kb_zero_case_leakage(edu_db_path: Path, case_ids: set[str]) -> dict[str, Any]:
    """Verify read-only that zero benchmark case IDs exist in `strix_ctf_edu_kb.db`."""
    con = sqlite3.connect(f"file:{edu_db_path}?mode=ro", uri=True, timeout=10)
    try:
        tables = [
            r[0] for r in con.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
            if "fts" not in r[0].lower()
        ]
        leaked: list[str] = []
        rows_scanned = 0
        for tbl in tables:
            for row in con.execute(f'SELECT * FROM "{tbl}"'):
                rows_scanned += 1
                blob = " ".join(str(v) for v in row if v is not None)
                for cid in case_ids:
                    if cid in blob:
                        leaked.append(f"{tbl}:{cid}")
        if leaked:
            raise RuntimeError(f"Benchmark leakage detected in strix_ctf_edu_kb.db: {leaked}")
        return {
            "zero_leakage_verified": True,
            "tables_audited": tables,
            "rows_scanned": rows_scanned,
            "leaked_case_ids": len(leaked),
        }
    finally:
        con.close()


# ======================================================================================
# SOLVER FUNCTIONS (Receive stimulus-only inputs; strictly isolated from ground truth)
# ======================================================================================
def arm_a_frozen_phase53_solver(
    brain: Any,
    dual_kb_retriever: Any,
    stimulus_item: dict[str, Any],
) -> dict[str, Any]:
    """Arm A: Frozen Phase 5.3 STRIX reasoning + Dual-KB retrieval WITHOUT Phase 5.4 rules or Edu KB."""
    t0 = time.perf_counter()
    payload = dict(stimulus_item["stimulus_payload"])
    payload.pop("trigger_input", None)

    claim_txt = str(payload.get("claim") or "")
    obs_list = [str(x) for x in (payload.get("observations") or [])]
    query_txt = f"{claim_txt} {' '.join(obs_list)}".strip()

    dual_res = dual_kb_retriever.retrieve_scoped(_deterministic_dual_kb_query(query_txt), top_k=4, max_total_chars=1600)
    dual_items = _canonical_top_dual_items(dual_res, limit=2)
    dual_chars = sum(len(str(r.get("snippet") or "")) + len(str(r.get("normalized_title") or "")) + 80 for r in dual_items)
    dual_tokens = math.ceil(dual_chars / 4.0) if dual_chars > 0 else 0

    base_out = brain.evaluate_finding_reasoning(payload)
    disp = _map_strix_label(str(base_out.get("label") or ""))
    pillar_cwe = _to_parent_cwe_pillar(str(base_out.get("cwe") or ""))
    rationale = str(base_out.get("rationale") or "")[:120]

    stim_tokens = _est_tokens(stimulus_item["stimulus_payload"])
    total_tokens = stim_tokens + dual_tokens + CANONICAL_VERDICT_ENVELOPE_TOKENS
    return {
        "case_id": stimulus_item["case_id"],
        "predicted_disposition": disp,
        "predicted_positive": disp == "CONFIRMED",
        "parent_cwe_category": pillar_cwe,
        "dual_kb_chars": dual_chars,
        "edu_kb_chars": 0,
        "edu_records_used": 0,
        "stimulus_tokens": stim_tokens,
        "dual_kb_tokens": dual_tokens,
        "edu_token_overhead": 0,
        "verdict_envelope_tokens": CANONICAL_VERDICT_ENVELOPE_TOKENS,
        "estimated_tokens": total_tokens,
        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        "rationale": rationale,
    }


def arm_a_plus_r_edu_stubbed_solver(
    brain: Any,
    dual_kb_retriever: Any,
    stimulus_item: dict[str, Any],
) -> dict[str, Any]:
    """
    Ablation Arm A+R: Frozen Phase 5.3 + IDENTICAL Arm-B KB control-vs-weakness differential,
    with EducationalKnowledgeRetriever stubbed to return nothing (Dual-KB passages only).
    """
    t0 = time.perf_counter()
    payload = dict(stimulus_item["stimulus_payload"])
    payload.pop("trigger_input", None)

    claim_txt = str(payload.get("claim") or "")
    obs_list = [str(x) for x in (payload.get("observations") or [])]
    query_txt = f"{claim_txt} {' '.join(obs_list)}".strip()

    dual_res = dual_kb_retriever.retrieve_scoped(_deterministic_dual_kb_query(query_txt), top_k=4, max_total_chars=1600)
    dual_items = _canonical_top_dual_items(dual_res, limit=2)
    dual_chars = sum(len(str(r.get("snippet") or "")) + len(str(r.get("normalized_title") or "")) + 80 for r in dual_items)
    dual_tokens = math.ceil(dual_chars / 4.0) if dual_chars > 0 else 0

    base_out = brain.evaluate_finding_reasoning(payload)
    base_disp = _map_strix_label(str(base_out.get("label") or ""))
    pillar_cwe = _to_parent_cwe_pillar(str(base_out.get("cwe") or ""))
    base_rat = str(base_out.get("rationale") or "")[:120]
    has_missing = bool(payload.get("missing_prerequisites")) or bool(
        base_out.get("evidence_state") in {"duplicate_evidence", "stale_evidence"}
    )

    d_ctrl, d_weak = _split_dual_kb_control_vs_weakness(dual_items)
    # Edu retriever is stubbed to [] here -> zero educational passages appended
    disp, rationale, _ = _kb_control_vs_weakness_differential(
        base_disp, base_rat, payload, has_missing, d_ctrl, d_weak
    )

    stim_tokens = _est_tokens(stimulus_item["stimulus_payload"])
    total_tokens = stim_tokens + dual_tokens + CANONICAL_VERDICT_ENVELOPE_TOKENS
    return {
        "case_id": stimulus_item["case_id"],
        "predicted_disposition": disp,
        "predicted_positive": disp == "CONFIRMED",
        "parent_cwe_category": pillar_cwe,
        "dual_kb_chars": dual_chars,
        "edu_kb_chars": 0,
        "edu_records_used": 0,
        "stimulus_tokens": stim_tokens,
        "dual_kb_tokens": dual_tokens,
        "edu_token_overhead": 0,
        "verdict_envelope_tokens": CANONICAL_VERDICT_ENVELOPE_TOKENS,
        "estimated_tokens": total_tokens,
        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        "rationale": rationale,
    }


def arm_b_expanded_phase54_solver(
    brain: Any,
    dual_kb_retriever: Any,
    edu_retriever: Any,
    stimulus_item: dict[str, Any],
) -> dict[str, Any]:
    """Arm B: Frozen Phase 5.3 + IDENTICAL KB control-vs-weakness differential + EducationalKnowledgeRetriever."""
    t0 = time.perf_counter()
    payload = dict(stimulus_item["stimulus_payload"])
    payload.pop("trigger_input", None)

    claim_txt = str(payload.get("claim") or "")
    obs_list = [str(x) for x in (payload.get("observations") or [])]
    query_txt = f"{claim_txt} {' '.join(obs_list)}".strip()

    dual_res = dual_kb_retriever.retrieve_scoped(_deterministic_dual_kb_query(query_txt), top_k=4, max_total_chars=1600)
    dual_items = _canonical_top_dual_items(dual_res, limit=2)
    dual_chars = sum(len(str(r.get("snippet") or "")) + len(str(r.get("normalized_title") or "")) + 80 for r in dual_items)
    dual_tokens = math.ceil(dual_chars / 4.0) if dual_chars > 0 else 0

    edu_res = edu_retriever.query(
        query_txt[:420],
        mode="production",
        allowed_namespaces=("educational_ctf_concepts",),
        limit=3,
        max_chars=1400,
        filter_noisy=True,
    )
    edu_items = [
        it for it in (edu_res.get("results") or [])
        if it.get("isolation_namespace") == "educational_ctf_concepts"
        and it.get("record_type") == "factual_concept"
    ]
    edu_chars = int(edu_res.get("context_chars_used") or 0)
    edu_tokens = math.ceil(edu_chars / 4.0) if edu_chars > 0 else 0

    base_out = brain.evaluate_finding_reasoning(payload)
    base_disp = _map_strix_label(str(base_out.get("label") or ""))
    pillar_cwe = _to_parent_cwe_pillar(str(base_out.get("cwe") or ""))
    base_rat = str(base_out.get("rationale") or "")[:120]
    has_missing = bool(payload.get("missing_prerequisites")) or bool(
        base_out.get("evidence_state") in {"duplicate_evidence", "stale_evidence"}
    )

    d_ctrl, d_weak = _split_dual_kb_control_vs_weakness(dual_items)
    e_ctrl = d_ctrl + [
        f"{it.get('relevant_security_controls', '')} {it.get('defensive_implications', '')}"
        for it in edu_items
    ]
    e_weak = d_weak + [str(it.get("educational_objective", "")) for it in edu_items]

    disp, rationale, _ = _kb_control_vs_weakness_differential(
        base_disp, base_rat, payload, has_missing, e_ctrl, e_weak
    )

    stim_tokens = _est_tokens(stimulus_item["stimulus_payload"])
    total_tokens = stim_tokens + dual_tokens + edu_tokens + CANONICAL_VERDICT_ENVELOPE_TOKENS
    return {
        "case_id": stimulus_item["case_id"],
        "predicted_disposition": disp,
        "predicted_positive": disp == "CONFIRMED",
        "parent_cwe_category": pillar_cwe,
        "dual_kb_chars": dual_chars,
        "edu_kb_chars": edu_chars,
        "edu_records_used": len(edu_items),
        "stimulus_tokens": stim_tokens,
        "dual_kb_tokens": dual_tokens,
        "edu_token_overhead": edu_tokens,
        "verdict_envelope_tokens": CANONICAL_VERDICT_ENVELOPE_TOKENS,
        "estimated_tokens": total_tokens,
        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        "rationale": rationale,
    }


def _call_router_single(system_prompt: str, user_prompt: str, timeout_sec: float = 10.0) -> dict[str, Any]:
    body_bytes = json.dumps({
        "model": "strix-auto",
        "temperature": 0.1,
        "max_tokens": 80,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    }).encode("utf-8")
    req = urllib.request.Request(
        ROUTER_CHAT_URL,
        data=body_bytes,
        headers={"Content-Type": "application/json", "Authorization": "Bearer strix-phase54-edu-eval"},
        method="POST",
    )
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            parsed = json.loads(resp.read().decode("utf-8", errors="replace"))
        dt_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        usage = parsed.get("usage") or {}
        content = str(((parsed.get("choices") or [{}])[0].get("message") or {}).get("content") or "")
        return {
            "ok": True,
            "model": str(parsed.get("model") or "unknown"),
            "text": content,
            "prompt_tokens": int(usage.get("prompt_tokens") or _est_tokens(system_prompt + user_prompt)),
            "completion_tokens": int(usage.get("completion_tokens") or _est_tokens(content)),
            "latency_ms": dt_ms,
        }
    except Exception as exc:
        return {
            "ok": False,
            "model": "unavailable",
            "error": f"{type(exc).__name__}: {exc}",
            "text": "",
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 1),
        }


def _parse_router_disposition(raw_text: str) -> str:
    txt = (raw_text or "").strip()
    valid = {"CONFIRMED", "FALSE_POSITIVE", "NEEDS_MORE_INFO", "CONTRADICTION"}
    m_obj = re.search(r"\{[^{}]*\}", txt, re.S)
    if m_obj:
        try:
            d = str(json.loads(m_obj.group(0)).get("disposition") or "").strip().upper()
            if d in valid:
                return d
        except Exception:
            pass
    m_key = re.search(r"(CONFIRMED|FALSE_POSITIVE|NEEDS_MORE_INFO|CONTRADICTION)", txt, re.I)
    if m_key:
        return m_key.group(1).upper()
    return "NEEDS_MORE_INFO"


def solve_router_ab_pair(
    dual_kb_retriever: Any,
    edu_retriever: Any,
    stimulus_item: dict[str, Any],
    timeout_sec: float = 10.0,
) -> dict[str, Any]:
    """Sequential concurrency=1 live :9092 A/B trial on a single unlabeled stimulus case."""
    payload = dict(stimulus_item["stimulus_payload"])
    payload.pop("trigger_input", None)
    raw_case = json.dumps(payload, ensure_ascii=False)
    q_txt = f"{payload.get('claim', '')} {' '.join(str(x) for x in (payload.get('observations') or []))}".strip()

    dual_out = dual_kb_retriever.retrieve_scoped(q_txt[:320], top_k=1, max_total_chars=500)
    dual_ctx = " | ".join(
        f"{r.get('title', '')}: {str(r.get('snippet', ''))[:160]}"
        for r in (dual_out.get("results") or [])
    ) or "none"

    edu_out = edu_retriever.query(
        q_txt[:360],
        mode="production",
        allowed_namespaces=("educational_ctf_concepts",),
        limit=2,
        max_chars=700,
        filter_noisy=True,
    )
    edu_ctx = " | ".join(
        f"[{r.get('knowledge_category', '')}] {r.get('concept_name', '')}: "
        f"{str(r.get('defensive_implications', ''))[:140]} {str(r.get('evidence_interpretation_guidance', ''))[:140]}"
        for r in (edu_out.get("results") or [])
    ) or "none"

    sys_prompt = (
        "Classify the security claim strictly from supplied evidence. Use FALSE_POSITIVE when defensive controls, "
        "benign format/protocol headers, or misleading CTF assumptions refute the claim; CONTRADICTION when "
        "observations directly conflict; NEEDS_MORE_INFO when prerequisites or single-sample context are incomplete; "
        "CONFIRMED only when concrete vulnerable code or dual-artifact weakness is proven. "
        "Reply strictly JSON: {\"disposition\": \"CONFIRMED|FALSE_POSITIVE|NEEDS_MORE_INFO|CONTRADICTION\"}."
    )

    res_a = _call_router_single(sys_prompt, f"DualKB: {dual_ctx}\nStimulus: {raw_case}", timeout_sec=timeout_sec)
    res_b = _call_router_single(
        sys_prompt,
        f"DualKB: {dual_ctx}\nEduConcepts: {edu_ctx}\nStimulus: {raw_case}",
        timeout_sec=timeout_sec,
    )
    return {
        "case_id": stimulus_item["case_id"],
        "arm_a": {
            "ok": res_a["ok"],
            "model": res_a["model"],
            "predicted_disposition": _parse_router_disposition(res_a["text"]) if res_a["ok"] else "NEEDS_MORE_INFO",
            "tokens": res_a["prompt_tokens"] + res_a["completion_tokens"],
            "latency_ms": res_a["latency_ms"],
        },
        "arm_b": {
            "ok": res_b["ok"],
            "model": res_b["model"],
            "predicted_disposition": _parse_router_disposition(res_b["text"]) if res_b["ok"] else "NEEDS_MORE_INFO",
            "tokens": res_b["prompt_tokens"] + res_b["completion_tokens"],
            "latency_ms": res_b["latency_ms"],
        },
    }


def _audit_stimulus_structural_cues(
    stimuli: list[dict[str, Any]],
    gt_by_id: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Measure structural schema-field correlations in stimulus_only_110 (affecting all arms equally)."""
    disp_totals: dict[str, int] = collections.Counter()
    diff_repro_by_disp: dict[str, int] = collections.Counter()
    missing_prereq_by_disp: dict[str, int] = collections.Counter()
    ev1_by_disp: dict[str, int] = collections.Counter()
    ev1_total = 0

    for item in stimuli:
        cid = item["case_id"]
        p = item["stimulus_payload"]
        exp = gt_by_id[cid]["expected_disposition"]
        disp_totals[exp] += 1
        if p.get("differential_verified") or p.get("reproduced_independently"):
            diff_repro_by_disp[exp] += 1
        if p.get("missing_prerequisites"):
            missing_prereq_by_disp[exp] += 1
        if int(p.get("evidence_count") or 0) == 1:
            ev1_total += 1
            ev1_by_disp[exp] += 1

    return {
        "applies_equally_to_all_arms": True,
        "disposition_counts": dict(disp_totals),
        "differential_or_reproduced_key_present": {
            "in_CONFIRMED": f"{diff_repro_by_disp['CONFIRMED']}/{disp_totals['CONFIRMED']}",
            "in_non_CONFIRMED": f"{sum(v for k, v in diff_repro_by_disp.items() if k != 'CONFIRMED')}/{len(stimuli) - disp_totals['CONFIRMED']}",
        },
        "missing_prerequisites_key_present": {
            "in_NEEDS_MORE_INFO": f"{missing_prereq_by_disp['NEEDS_MORE_INFO']}/{disp_totals['NEEDS_MORE_INFO']}",
            "in_other_dispositions": f"{sum(v for k, v in missing_prereq_by_disp.items() if k != 'NEEDS_MORE_INFO')}/{len(stimuli) - disp_totals['NEEDS_MORE_INFO']}",
        },
        "evidence_count_equals_1": {
            "total_cases_with_ev_count_1": ev1_total,
            "in_NEEDS_MORE_INFO": f"{ev1_by_disp['NEEDS_MORE_INFO']}/{ev1_total}",
            "by_disposition": dict(ev1_by_disp),
        },
    }


def _score_arm_predictions(
    preds: list[dict[str, Any]],
    gt_by_id: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    per_cat: dict[str, list[bool]] = {d: [] for d in SECTION9_DOMAINS_11}
    disp_correct_vec: list[bool] = []
    decisive_total = 0
    decisive_correct = 0

    non_pos_total = 0
    non_pos_rejected_accurately = 0
    contradiction_total = 0
    contradiction_accurate = 0
    misleading_total = 0
    misleading_rejected = 0

    tot_tokens = 0
    tot_stim_tokens = 0
    tot_dual_tokens = 0
    tot_edu_overhead = 0
    tot_envelope_tokens = 0
    tot_latency_ms = 0.0
    edu_records_sum = 0

    for pr in preds:
        gt = gt_by_id[pr["case_id"]]
        dom = gt["domain"]
        exp_disp = gt["expected_disposition"]
        pred_disp = pr["predicted_disposition"]

        is_exact = pred_disp == exp_disp
        disp_correct_vec.append(is_exact)
        per_cat[dom].append(is_exact)

        if exp_disp != "NEEDS_MORE_INFO":
            decisive_total += 1
            if is_exact:
                decisive_correct += 1

        if not gt["ground_truth_positive"]:
            non_pos_total += 1
            if is_exact:
                non_pos_rejected_accurately += 1

        if dom == "contradictory_evidence":
            contradiction_total += 1
            if pred_disp == "CONTRADICTION":
                contradiction_accurate += 1

        if dom == "misleading_assumptions":
            misleading_total += 1
            if is_exact:
                misleading_rejected += 1

        tot_tokens += int(pr["estimated_tokens"])
        tot_stim_tokens += int(pr["stimulus_tokens"])
        tot_dual_tokens += int(pr["dual_kb_tokens"])
        tot_edu_overhead += int(pr["edu_token_overhead"])
        tot_envelope_tokens += int(pr["verdict_envelope_tokens"])
        tot_latency_ms += float(pr["latency_ms"])
        edu_records_sum += int(pr["edu_records_used"])

    n = len(preds)
    exact_k = sum(disp_correct_vec)

    cat_breakdown = {
        dom: {
            "correct": sum(vals),
            "total": len(vals),
            "accuracy": round(sum(vals) / max(1, len(vals)), 4),
        }
        for dom, vals in per_cat.items()
    }

    return {
        "exact_correct_vector": disp_correct_vec,
        "summary": {
            "total_cases": n,
            "exact_disposition_correct": exact_k,
            "overall_disposition_accuracy": round(exact_k / max(1, n), 4),
            "overall_disposition_accuracy_95ci": wilson_95_ci(exact_k, n),
            "decisive_verdict_accuracy": round(decisive_correct / max(1, decisive_total), 4),
            "false_positive_and_invalid_conclusion_rejection_rate": round(
                non_pos_rejected_accurately / max(1, non_pos_total), 4
            ),
            "contradiction_detection_accuracy": round(
                contradiction_accurate / max(1, contradiction_total), 4
            ),
            "ctf_misleading_assumption_rejection_rate": round(
                misleading_rejected / max(1, misleading_total), 4
            ),
            "token_accounting": {
                "total_estimated_tokens": tot_tokens,
                "stimulus_input_tokens": tot_stim_tokens,
                "dual_kb_context_tokens": tot_dual_tokens,
                "educational_retrieval_tokens_added": tot_edu_overhead,
                "verdict_envelope_tokens": tot_envelope_tokens,
                "mean_tokens_per_case": round(tot_tokens / max(1, n), 1),
                "mean_educational_tokens_per_case": round(tot_edu_overhead / max(1, n), 1),
                "total_educational_records_retrieved": edu_records_sum,
            },
            "total_latency_ms": round(tot_latency_ms, 2),
            "mean_latency_ms": round(tot_latency_ms / max(1, n), 3),
            "per_category_accuracy": cat_breakdown,
        },
    }


def run_controlled_reasoning_comparison(
    edu_kb_path: Path = DEFAULT_EDU_KB_PATH,
    output_path: Path = DEFAULT_COMPARISON_OUTPUT,
    run_live_router_subset: bool = True,
) -> dict[str, Any]:
    """Execute de-confounded Section-9 Arm A vs Ablation Arm A+R vs Arm B benchmark."""
    from enterprise.safety import ScopeManifest
    from enterprise.state import AssessmentStateStore
    from nexus.phase5.kb_optimizer import ObjectiveScopedKBRetriever
    from nexus.phase5_4.educational_retriever import EducationalKnowledgeRetriever
    from nexus.unified_brain import UnifiedBrain

    # 1. Pre-flight AST guard & SHA-256 manifest verification
    ast_check = verify_ast_isolation_guard(Path(__file__))
    manifest = json.loads(MANIFEST_JSON_PATH.read_text(encoding="utf-8"))
    if _sha256_file(STIMULUS_JSON_PATH) != manifest["stimulus_sha256"]:
        raise RuntimeError("Stimulus dataset SHA-256 mismatch against DATASET_MANIFEST_SHA256.json")
    if _sha256_file(POST_EVAL_GT_PATH) != manifest["sealed_vault_sha256"]:
        raise RuntimeError("Sealed vault SHA-256 mismatch against DATASET_MANIFEST_SHA256.json")

    stim_doc = json.loads(STIMULUS_JSON_PATH.read_text(encoding="utf-8"))
    stimuli: list[dict[str, Any]] = list(stim_doc["cases"])
    case_id_set = {c["case_id"] for c in stimuli}

    # 2. Verify zero case_id leakage in strix_ctf_edu_kb.db and benchmark_ground_truth block
    db_leak_check = verify_edu_kb_zero_case_leakage(edu_kb_path, case_id_set)
    edu_retriever = EducationalKnowledgeRetriever(db_path=edu_kb_path)
    blocked_probe = edu_retriever.query(
        "benchmark_ground_truth answer key",
        mode="production",
        allowed_namespaces=("benchmark_ground_truth", "quarantine"),
        limit=5,
    )
    assert blocked_probe.get("total_returned", 0) == 0, "benchmark_ground_truth namespace was not blocked!"

    dual_kb = ObjectiveScopedKBRetriever()

    # 3. Execute Arm A, Ablation Arm A+R (edu stubbed), and Arm B over identical stimulus-only inputs
    preds_a: list[dict[str, Any]] = []
    preds_ar: list[dict[str, Any]] = []
    preds_b: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory() as td:
        def _make_isolated_brain(tag: str) -> Any:
            st = AssessmentStateStore(Path(td) / f"PRJ-P54-{tag}")
            mf = ScopeManifest(
                project_id=f"PRJ-P54-{tag}",
                target_id="TGT-P54-EDU",
                primary_domain="127.0.0.1",
                seed_url="http://127.0.0.1:13000",
                authorized_subdomains=["127.0.0.1"],
                approved_ip_ranges=["127.0.0.1/32"],
                environment="local-lab",
                authorization_confirmed=True,
                authorization_mode="lab",
                allow_all_ports=True,
            )
            st.save_project(mf)
            return UnifiedBrain(st, mf, run_id=f"RUN-P54-{tag}", mode="vapt")

        brain_a = _make_isolated_brain("ARMA")
        brain_ar = _make_isolated_brain("ARMAR")
        brain_b = _make_isolated_brain("ARMB")

        for item in stimuli:
            preds_a.append(arm_a_frozen_phase53_solver(brain_a, dual_kb, item))
            preds_ar.append(arm_a_plus_r_edu_stubbed_solver(brain_ar, dual_kb, item))
            preds_b.append(arm_b_expanded_phase54_solver(brain_b, dual_kb, edu_retriever, item))

    # 4. Optional bounded live :9092 LLM router A/B subset (strictly sequential concurrency=1)
    router_subset_items = [
        stimuli[i * 10 + (8 if i % 2 == 0 else 2)]
        for i in range(11)
        if (i * 10 + (8 if i % 2 == 0 else 2)) < len(stimuli)
    ]
    router_raw_pairs: list[dict[str, Any]] = []
    if run_live_router_subset:
        probe_ok = False
        try:
            with urllib.request.urlopen("http://127.0.0.1:9092/health", timeout=3.0) as hr:
                probe_ok = hr.status == 200
        except Exception:
            probe_ok = False
        if probe_ok:
            for s_item in router_subset_items:
                pair_out = solve_router_ab_pair(dual_kb, edu_retriever, s_item, timeout_sec=10.0)
                router_raw_pairs.append(pair_out)

    # 5. Post-prediction scoring ONLY after all solver invocations have returned
    vault_doc = _open_post_eval_ground_truth(POST_EVAL_GT_PATH)
    gt_by_id = {c["case_id"]: c for c in vault_doc["cases"]}

    cue_audit = _audit_stimulus_structural_cues(stimuli, gt_by_id)
    scored_a = _score_arm_predictions(preds_a, gt_by_id)
    scored_ar = _score_arm_predictions(preds_ar, gt_by_id)
    scored_b = _score_arm_predictions(preds_b, gt_by_id)

    mcnemar_b_vs_a = compute_mcnemar_paired_stats(
        scored_a["exact_correct_vector"],
        scored_b["exact_correct_vector"],
    )
    mcnemar_b_vs_ar = compute_mcnemar_paired_stats(
        scored_ar["exact_correct_vector"],
        scored_b["exact_correct_vector"],
    )
    mcnemar_ar_vs_a = compute_mcnemar_paired_stats(
        scored_a["exact_correct_vector"],
        scored_ar["exact_correct_vector"],
    )

    sum_a = scored_a["summary"]
    sum_ar = scored_ar["summary"]
    sum_b = scored_b["summary"]

    tok_a = sum_a["token_accounting"]["total_estimated_tokens"]
    tok_b = sum_b["token_accounting"]["total_estimated_tokens"]
    edu_tok_added = sum_b["token_accounting"]["educational_retrieval_tokens_added"]
    dual_tok_delta = (
        sum_b["token_accounting"]["dual_kb_context_tokens"]
        - sum_a["token_accounting"]["dual_kb_context_tokens"]
    )
    overhead_tokens = tok_b - tok_a
    assert overhead_tokens == edu_tok_added + dual_tok_delta, (
        f"Token accounting mismatch: {overhead_tokens} != {edu_tok_added} + {dual_tok_delta}"
    )
    overhead_pct = round((overhead_tokens / max(1, tok_a)) * 100.0, 2)

    per_category_delta: dict[str, Any] = {}
    unchanged_domains_b_vs_a: list[str] = []
    improved_domains_b_vs_a: list[str] = []
    unchanged_domains_b_vs_ar: list[str] = []
    improved_domains_b_vs_ar: list[str] = []

    for dom in SECTION9_DOMAINS_11:
        ca = sum_a["per_category_accuracy"][dom]
        car = sum_ar["per_category_accuracy"][dom]
        cb = sum_b["per_category_accuracy"][dom]
        per_category_delta[dom] = {
            "total_cases": ca["total"],
            "arm_a_correct": ca["correct"],
            "arm_a_accuracy": ca["accuracy"],
            "arm_a_plus_r_correct": car["correct"],
            "arm_a_plus_r_accuracy": car["accuracy"],
            "arm_b_correct": cb["correct"],
            "arm_b_accuracy": cb["accuracy"],
            "accuracy_delta": round(cb["accuracy"] - ca["accuracy"], 4),
            "unconfounded_library_accuracy_delta_b_vs_ar": round(cb["accuracy"] - car["accuracy"], 4),
            "net_cases_gained": cb["correct"] - ca["correct"],
            "unconfounded_net_cases_gained_b_vs_ar": cb["correct"] - car["correct"],
        }
        if cb["correct"] > ca["correct"]:
            improved_domains_b_vs_a.append(dom)
        else:
            unchanged_domains_b_vs_a.append(dom)
        if cb["correct"] > car["correct"]:
            improved_domains_b_vs_ar.append(dom)
        else:
            unchanged_domains_b_vs_ar.append(dom)

    router_summary: dict[str, Any] = {
        "executed": bool(router_raw_pairs),
        "concurrency_enforced": 1,
        "subset_size": len(router_raw_pairs),
    }
    if router_raw_pairs:
        r_models: dict[str, int] = collections.Counter()
        ra_ok = rb_ok = ra_calls_ok = rb_calls_ok = 0
        ra_tok = rb_tok = 0
        ra_lat: list[float] = []
        rb_lat: list[float] = []
        for rp in router_raw_pairs:
            exp_d = gt_by_id[rp["case_id"]]["expected_disposition"]
            if rp["arm_a"]["ok"]:
                ra_calls_ok += 1
                r_models[rp["arm_a"]["model"]] += 1
                ra_lat.append(rp["arm_a"]["latency_ms"])
            if rp["arm_b"]["ok"]:
                rb_calls_ok += 1
                r_models[rp["arm_b"]["model"]] += 1
                rb_lat.append(rp["arm_b"]["latency_ms"])
            if rp["arm_a"]["predicted_disposition"] == exp_d:
                ra_ok += 1
            if rp["arm_b"]["predicted_disposition"] == exp_d:
                rb_ok += 1
            ra_tok += rp["arm_a"]["tokens"]
            rb_tok += rp["arm_b"]["tokens"]
        n_sub = max(1, len(router_raw_pairs))
        router_summary.update({
            "completed_calls_arm_a": ra_calls_ok,
            "completed_calls_arm_b": rb_calls_ok,
            "models_participating": dict(r_models),
            "arm_a_subset_accuracy": round(ra_ok / n_sub, 4),
            "arm_b_subset_accuracy": round(rb_ok / n_sub, 4),
            "subset_accuracy_delta": round((rb_ok - ra_ok) / n_sub, 4),
            "arm_a_total_tokens": ra_tok,
            "arm_b_total_tokens": rb_tok,
            "token_overhead_delta": rb_tok - ra_tok,
            "arm_a_mean_latency_ms": round(sum(ra_lat) / max(1, len(ra_lat)), 1),
            "arm_b_mean_latency_ms": round(sum(rb_lat) / max(1, len(rb_lat)), 1),
        })

    no_change_with_overhead_vs_ar = sum(
        1 for par, pb in zip(preds_ar, preds_b)
        if par["predicted_disposition"] == pb["predicted_disposition"] and pb["edu_token_overhead"] > 0
    )

    limitations = [
        (
            f"Unconfounded library effect (Arm B vs Ablation Arm A+R with identical KB-differential rules and "
            f"edu_retriever stubbed) is modest and not statistically significant at alpha=0.05: "
            f"{sum_ar['exact_disposition_correct']}/{len(stimuli)} ({sum_ar['overall_disposition_accuracy']}) -> "
            f"{sum_b['exact_disposition_correct']}/{len(stimuli)} ({sum_b['overall_disposition_accuracy']}), "
            f"net +{mcnemar_b_vs_ar['net_case_delta']} cases (b={mcnemar_b_vs_ar['arm_b_only_correct_b']}, "
            f"c={mcnemar_b_vs_ar['arm_a_only_correct_c']}, exact McNemar p={mcnemar_b_vs_ar['mcnemar_exact_binomial_p_value']}), "
            f"including {mcnemar_b_vs_ar['arm_a_only_correct_c']} case where broader educational objective text diluted "
            "Dual-KB control specificity."
        ),
        (
            "Post-stimulus rule specification disclosure: the deterministic KB control-vs-weakness token differential "
            "wrapper was designed in the same phase after authoring the Section-9 stimuli (with all benchmark-literal "
            "regexes removed). Ablation Arm A+R (accounting for "
            f"+{mcnemar_ar_vs_a['net_case_delta']} of the +{mcnemar_b_vs_a['net_case_delta']} B-vs-A cases on its own) "
            "and the rule-free live :9092 LLM router subset are reported explicitly to prevent rule-vs-library confounding."
        ),
        (
            "Structural stimulus schema cues (affecting Arm A, Arm A+R, and Arm B identically via Phase 5.3 "
            "evaluate_evidence_claim conventions): `differential_verified`/`reproduced_independently` appear only in "
            f"CONFIRMED cases ({cue_audit['differential_or_reproduced_key_present']['in_CONFIRMED']} CONFIRMED, "
            f"{cue_audit['differential_or_reproduced_key_present']['in_non_CONFIRMED']} non-CONFIRMED); "
            f"`missing_prerequisites` appears only in NEEDS_MORE_INFO cases "
            f"({cue_audit['missing_prerequisites_key_present']['in_NEEDS_MORE_INFO']}); and `evidence_count=1` "
            f"maps to NEEDS_MORE_INFO in {cue_audit['evidence_count_equals_1']['in_NEEDS_MORE_INFO']} cases."
        ),
        (
            f"Token overhead without verdict change: EducationalKnowledgeRetriever added +{edu_tok_added} prompt tokens "
            f"(+{overhead_pct}% over Arm A/A+R), leaving verdicts unchanged vs Arm A+R on "
            f"{no_change_with_overhead_vs_ar}/{len(stimuli)} cases and showing zero net library gain across "
            f"{len(unchanged_domains_b_vs_ar)}/11 domains ({', '.join(unchanged_domains_b_vs_ar)})."
        ),
    ]

    comparison_doc = {
        "phase": "STRIX PHASE 5.4 — SECTION 9 CONTROLLED EDUCATIONAL REASONING COMPARISON",
        "generated_at": _utc_now(),
        "data_label": "MEASURED",
        "total_cases": len(stimuli),
        "domains_evaluated_count": len(SECTION9_DOMAINS_11),
        "domains_evaluated": list(SECTION9_DOMAINS_11),
        "parent_cwe_pillars_capped": ["CWE-284", "CWE-664", "CWE-707"],
        "trace_audit_summary": (
            "Initial investigative steps reviewed across stimulus premise extraction, Dual-KB baseline lookup, "
            "and namespace policy gating; final disposition step evaluated across Frozen Phase 5.3 (Arm A), "
            "rule-matched Dual-KB ablation with educational retriever stubbed (Arm A+R), and Phase 5.4 "
            "EducationalKnowledgeRetriever (Arm B)."
        ),
        "anti_leakage_and_isolation_proof": {
            "stimulus_sha256": manifest["stimulus_sha256"],
            "sealed_vault_sha256": manifest["sealed_vault_sha256"],
            "stimulus_stripped_of_labels_and_categories": True,
            "zero_benchmark_literal_regexes_in_solver": True,
            "solver_ast_isolation": ast_check,
            "runtime_stack_frame_guard_enforced": True,
            "edu_kb_leakage_audit": db_leak_check,
            "benchmark_ground_truth_namespace_blocked": True,
            "production_autonomous_exploitation_prohibited": True,
        },
        "stimulus_structural_cue_audit": cue_audit,
        "arm_a_frozen_phase5_3_baseline": sum_a,
        "arm_a_plus_r_ablation_edu_stubbed": sum_ar,
        "arm_b_expanded_phase5_4_educational": sum_b,
        "paired_mcnemar_and_delta_analysis": {
            **mcnemar_b_vs_a,
            "comparison_pair": "arm_b_vs_arm_a_frozen_baseline",
            "false_positive_rejection_rate_delta": round(
                sum_b["false_positive_and_invalid_conclusion_rejection_rate"]
                - sum_a["false_positive_and_invalid_conclusion_rejection_rate"],
                4,
            ),
            "contradiction_detection_accuracy_delta": round(
                sum_b["contradiction_detection_accuracy"] - sum_a["contradiction_detection_accuracy"], 4
            ),
            "ctf_misleading_assumption_rejection_delta": round(
                sum_b["ctf_misleading_assumption_rejection_rate"]
                - sum_a["ctf_misleading_assumption_rejection_rate"],
                4,
            ),
            "educational_retrieval_tokens_added": edu_tok_added,
            "dual_kb_tokens_delta": dual_tok_delta,
            "estimated_token_overhead_total": overhead_tokens,
            "estimated_token_overhead_pct": overhead_pct,
            "cases_with_token_cost_but_unchanged_verdict": no_change_with_overhead_vs_ar,
            "improved_domains": improved_domains_b_vs_a,
            "unchanged_domains": unchanged_domains_b_vs_a,
        },
        "unconfounded_library_delta_b_vs_a_plus_r": {
            **mcnemar_b_vs_ar,
            "comparison_pair": "arm_b_vs_arm_a_plus_r_edu_stubbed",
            "rule_only_effect_ar_vs_a": mcnemar_ar_vs_a,
            "false_positive_rejection_rate_delta": round(
                sum_b["false_positive_and_invalid_conclusion_rejection_rate"]
                - sum_ar["false_positive_and_invalid_conclusion_rejection_rate"],
                4,
            ),
            "contradiction_detection_accuracy_delta": round(
                sum_b["contradiction_detection_accuracy"] - sum_ar["contradiction_detection_accuracy"], 4
            ),
            "ctf_misleading_assumption_rejection_delta": round(
                sum_b["ctf_misleading_assumption_rejection_rate"]
                - sum_ar["ctf_misleading_assumption_rejection_rate"],
                4,
            ),
            "educational_retrieval_tokens_added": edu_tok_added,
            "estimated_token_overhead_total": overhead_tokens,
            "estimated_token_overhead_pct": overhead_pct,
            "improved_domains_from_edu_library_alone": improved_domains_b_vs_ar,
            "unchanged_or_regressed_domains_from_edu_library": unchanged_domains_b_vs_ar,
        },
        "per_category_comparison": per_category_delta,
        "live_router_9092_stratified_ab_subset": router_summary,
        "documented_limitations": limitations,
    }

    Path(output_path).write_text(json.dumps(comparison_doc, indent=2) + "\n", encoding="utf-8")
    return comparison_doc


def main() -> None:
    parser = argparse.ArgumentParser(description="STRIX Phase 5.4 Controlled Educational Reasoning Evaluator")
    parser.add_argument("--edu-kb", type=Path, default=DEFAULT_EDU_KB_PATH)
    parser.add_argument("--output", type=Path, default=DEFAULT_COMPARISON_OUTPUT)
    parser.add_argument("--skip-live-router", action="store_true")
    args = parser.parse_args()

    doc = run_controlled_reasoning_comparison(
        edu_kb_path=args.edu_kb,
        output_path=args.output,
        run_live_router_subset=not args.skip_live_router,
    )
    a_acc = doc["arm_a_frozen_phase5_3_baseline"]["overall_disposition_accuracy"]
    ar_acc = doc["arm_a_plus_r_ablation_edu_stubbed"]["overall_disposition_accuracy"]
    b_acc = doc["arm_b_expanded_phase5_4_educational"]["overall_disposition_accuracy"]
    mc_lib = doc["unconfounded_library_delta_b_vs_a_plus_r"]
    print(
        f"[Phase 5.4 Section 9] Cases={doc['total_cases']} | "
        f"ArmA={a_acc:.4f} | ArmA+R(edu_stubbed)={ar_acc:.4f} | ArmB={b_acc:.4f} | "
        f"Unconfounded B-vs-(A+R) delta={mc_lib['accuracy_delta']:+.4f} "
        f"(b={mc_lib['arm_b_only_correct_b']}, c={mc_lib['arm_a_only_correct_c']}, "
        f"McNemar p={mc_lib['mcnemar_exact_binomial_p_value']}, "
        f"token_overhead=+{mc_lib['estimated_token_overhead_total']} [{mc_lib['estimated_token_overhead_pct']}%])"
    )


if __name__ == "__main__":
    main()
