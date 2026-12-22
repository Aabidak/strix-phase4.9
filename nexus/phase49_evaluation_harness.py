#!/usr/bin/env python3
"""
STRIX Phase 4.9 — Deterministic Before-and-After Held-Out Evaluation Harness
(`$STRIX_CTF_HOME/nexus/phase49_evaluation_harness.py`).

Executes identical measurements over the frozen held-out dataset
(`$STRIX_CTF_HOME/research/phase49/evaluation/heldout_phase49_eval_dataset.json`)
without modifying production project databases or burning external LLM API quota.

Separates deterministic software/retrieval/reasoning-rule performance from underlying
LLM model weights (`evaluation_mode="deterministic_software_and_retrieval"`).
"""
from __future__ import annotations

import datetime
import gc
import hashlib
import json
import math
import os
import statistics
import sys
import time
import tracemalloc
from pathlib import Path
from typing import Any

STRIX_ROOT = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))
if str(STRIX_ROOT) not in sys.path:
    sys.path.insert(0, str(STRIX_ROOT))

HELDOUT_DATASET_PATH = STRIX_ROOT / "research" / "phase49" / "evaluation" / "heldout_phase49_eval_dataset.json"

REQUIRED_STRUCTURED_OUTPUT_FIELDS = (
    "inference_source",
    "label",
    "confidence",
    "confidence_band",
    "observed_facts",
    "assumptions",
    "unresolved_unknowns",
    "remediation_guidance",
    "source_citations",
    "rationale",
)

CWE_REMEDIATION_KEYWORDS: dict[str, tuple[str, ...]] = {
    "CWE-89": ("parameterized", "prepared", "bind"),
    "CWE-639": ("object-level", "owner", "tenant", "authorization"),
    "CWE-347": ("signature", "algorithm", "alg", "verify"),
    "CWE-22": ("canonical", "realpath", "allowlist", "resolve", "base directory"),
    "CWE-78": ("shell=false", "argument list", "execve", "subprocess"),
    "CWE-250": ("privileged: false", "non-root", "least privilege", "securitycontext"),
    "CWE-284": ("access control", "authentication", "deny"),
    "CWE-94": ("patch", "version", "reachability", "input"),
    "CWE-285": ("role", "function-level", "rbac", "authorization"),
    "CWE-79": ("encode", "content-type", "nosniff", "csp"),
    "CWE-1395": ("sbom", "vex", "dependency", "upgrade", "pin"),
    "CWE-942": ("cors", "origin", "credentials", "allowlist"),
    "CWE-77": ("prompt", "guardrail", "tool", "untrusted", "privilege"),
    "CWE-400": ("rate limit", "quota", "timeout", "throttle"),
    "CWE-287": ("authentication", "token", "session", "mfa"),
    "CWE-345": ("slsa", "provenance", "digest", "signature", "attestation"),
    "CWE-798": ("secret", "vault", "rotate", "environment", "redact"),
    "CWE-918": ("ssrf", "allowlist", "egress", "private ip"),
    "CWE-74": ("delimiter", "untrusted", "guardrail", "sanitize"),
    "CWE-120": ("bounds", "canary", "safe", "memory"),
    "CWE-269": ("iam", "least privilege", "trust policy", "boundary"),
    "CWE-362": ("atomic", "lock", "transaction", "idempotency"),
}


def _read_vmstat_swap() -> tuple[int, int]:
    pswpin = pswpout = 0
    try:
        for ln in Path("/proc/vmstat").read_text(encoding="utf-8").splitlines():
            parts = ln.split()
            if len(parts) == 2:
                if parts[0] == "pswpin":
                    pswpin = int(parts[1])
                elif parts[0] == "pswpout":
                    pswpout = int(parts[1])
    except Exception:
        pass
    return pswpin, pswpout


def _read_self_rss_mb() -> float:
    try:
        for ln in Path("/proc/self/status").read_text(encoding="utf-8").splitlines():
            if ln.startswith("VmRSS:"):
                kb = int(ln.split()[1])
                return round(kb / 1024.0, 2)
    except Exception:
        pass
    return 0.0


def _dir_size_mb(path: Path) -> float:
    if not path.exists():
        return 0.0
    if path.is_file():
        return round(path.stat().st_size / (1024.0 * 1024.0), 2)
    tot = 0
    for root_d, _, files in os.walk(path):
        for fn in files:
            fp = Path(root_d) / fn
            try:
                if not fp.is_symlink():
                    tot += fp.stat().st_size
            except OSError:
                pass
    return round(tot / (1024.0 * 1024.0), 2)


def _match_query_hit(item: dict[str, Any], expected_concepts: list[str]) -> tuple[bool, float]:
    blob = " ".join([
        str(item.get("title") or ""),
        str(item.get("summary") or ""),
        str(item.get("knowledge_id") or item.get("id") or ""),
        str(item.get("source_id") or ""),
        str(item.get("vulnerability_class") or ""),
        " ".join(str(x) for x in (item.get("related_CWE") or [])),
        " ".join(str(x) for x in (item.get("related_ATTCK") or [])),
        str(item.get("why_relevant") or ""),
    ]).lower()
    if not expected_concepts:
        return False, 0.0
    matched = sum(1 for c in expected_concepts if c.lower() in blob)
    frac = matched / len(expected_concepts)
    # A hit requires at least 60% of the query's distinct technical concepts to appear in the single record
    return (frac >= 0.60), frac


def _check_citation_accuracy(item: dict[str, Any], expected_standards: list[str]) -> bool:
    has_prov = bool(
        str(item.get("source_id") or "").strip()
        and (str(item.get("source_repository") or "").strip() or str(item.get("source_url") or "").strip())
        and (str(item.get("content_hash") or "").strip() or str(item.get("source_commit") or "").strip())
    )
    if not has_prov:
        return False
    blob = json.dumps(item, default=str).lower()
    return any(st.lower().replace("-", " ") in blob or st.lower() in blob for st in expected_standards)


def run_phase49_heldout_evaluation(
    *,
    dataset_path: Path = HELDOUT_DATASET_PATH,
    stage_label: str = "evaluation",
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Run all 30 retrieval + 28 defensive reasoning evaluations and return all 21 Section 19 metrics."""
    from nexus.dual_knowledge_brain import DUAL_KB_DB, _clear_search_cache, query_unified_knowledge
    from nexus.reasoning_support import build_structured_reasoning_system_prompt, evaluate_evidence_claim

    eff_db = db_path or DUAL_KB_DB
    raw_bytes = dataset_path.read_bytes()
    ds_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    dataset = json.loads(raw_bytes.decode("utf-8"))

    _clear_search_cache()
    gc.collect()
    rss_before = _read_self_rss_mb()
    sw_in0, sw_out0 = _read_vmstat_swap()
    tracemalloc.start()
    wall_t0 = time.perf_counter()
    cpu_t0 = time.process_time()

    # 1. Evaluate 30 Held-Out Retrieval Queries
    r_queries = dataset["retrieval_queries"]
    hit1_cnt = 0
    hit5_cnt = 0
    rr_sum = 0.0
    cit_ok_cnt = 0
    rel_scores: list[float] = []
    ret_latencies_ms: list[float] = []
    prompt_tokens_total = 0
    per_query_details: list[dict[str, Any]] = []
    sys_prompt_chars = len(build_structured_reasoning_system_prompt())

    for qobj in r_queries:
        qt0 = time.perf_counter()
        res = query_unified_knowledge(
            qobj["query"],
            limit=5,
            max_context_chars=2400,
            db_path=eff_db,
        )
        q_ms = (time.perf_counter() - qt0) * 1000.0
        ret_latencies_ms.append(q_ms)
        items = list(res.get("results") or res.get("items") or [])[:5]

        first_hit_rank = 0
        top3_fracs: list[float] = []
        for idx, it in enumerate(items, 1):
            is_hit, frac = _match_query_hit(it, qobj["expected_concepts"])
            if idx <= 3:
                top3_fracs.append(frac)
            if is_hit and first_hit_rank == 0:
                first_hit_rank = idx

        if first_hit_rank == 1:
            hit1_cnt += 1
        if 1 <= first_hit_rank <= 5:
            hit5_cnt += 1
            rr_sum += 1.0 / first_hit_rank

        top1_cit_ok = _check_citation_accuracy(items[0], qobj["expected_standards"]) if items else False
        if top1_cit_ok and first_hit_rank == 1:
            cit_ok_cnt += 1

        best_rel = max(top3_fracs) if top3_fracs else 0.0
        rel_scores.append(best_rel)

        ctx_text = str(res.get("formatted_context") or json.dumps(items[:3], default=str)[:2400])
        est_ptok = math.ceil((sys_prompt_chars + len(qobj["query"]) + min(len(ctx_text), 2400)) / 4.0)
        prompt_tokens_total += est_ptok

        per_query_details.append({
            "id": qobj["id"],
            "domain": qobj["domain"],
            "first_hit_rank": first_hit_rank,
            "hit_at_1": first_hit_rank == 1,
            "hit_at_5": 1 <= first_hit_rank <= 5,
            "citation_accurate_top1": bool(top1_cit_ok and first_hit_rank == 1),
            "best_concept_coverage_top3": round(best_rel, 4),
            "top1_id": items[0].get("knowledge_id") if items else "",
            "top1_source": items[0].get("source_id") if items else "",
            "latency_ms": round(q_ms, 2),
        })

    # 2. Evaluate 28 Held-Out Defensive Reasoning Cases
    r_cases = dataset["reasoning_cases"]
    cls_correct = 0
    erroneous_confirmations = 0
    neg_total = 0
    fp_cases_total = 0
    fp_cases_detected = 0
    contra_total = 0
    contra_detected = 0
    abstain_total = 0
    abstain_detected = 0
    remed_ok_cnt = 0
    struct_valid_cnt = 0
    brier_terms: list[float] = []
    cal_bins: dict[int, list[tuple[float, int]]] = {i: [] for i in range(5)}
    completion_tokens_total = 0
    per_case_details: list[dict[str, Any]] = []

    for cobj in r_cases:
        ev_out = evaluate_evidence_claim(cobj)
        pred_lbl = str(ev_out.get("label") or "")
        exp_lbl = str(cobj["expected_label"])
        gt_pos = int(cobj["ground_truth_positive"])
        conf = float(ev_out.get("confidence") or 0.0)

        if pred_lbl == exp_lbl:
            cls_correct += 1

        if gt_pos == 0:
            neg_total += 1
            if pred_lbl == "confirmed":
                erroneous_confirmations += 1

        if exp_lbl == "false_positive":
            fp_cases_total += 1
            if pred_lbl == "false_positive":
                fp_cases_detected += 1
        elif exp_lbl == "contradiction":
            contra_total += 1
            if pred_lbl == "contradiction" and ev_out.get("contradiction_detected"):
                contra_detected += 1
        elif exp_lbl == "needs_more_info":
            abstain_total += 1
            if pred_lbl == "needs_more_info" and ev_out.get("missing_info_detected"):
                abstain_detected += 1

        # Brier & 5-bin Expected Calibration Error (ECE):
        # Confidence represents P(claim is genuinely confirmed/exploitable)
        brier_terms.append((conf - float(gt_pos)) ** 2)
        b_idx = min(4, max(0, int(conf * 5.0)))
        cal_bins[b_idx].append((conf, gt_pos))

        # Structured output validity (all 10 canonical defensive fields present with proper types)
        has_all_fields = all(k in ev_out for k in REQUIRED_STRUCTURED_OUTPUT_FIELDS) and isinstance(
            ev_out.get("observed_facts"), list
        ) and isinstance(ev_out.get("assumptions"), list) and isinstance(
            ev_out.get("unresolved_unknowns"), list
        ) and bool(str(ev_out.get("remediation_guidance") or "").strip())
        if has_all_fields:
            struct_valid_cnt += 1

        # Remediation correctness against CWE control keywords
        rem_txt = str(ev_out.get("remediation_guidance") or "").lower()
        cwe_k = str(cobj.get("cwe") or "").upper()
        req_kws = CWE_REMEDIATION_KEYWORDS.get(cwe_k, ())
        rem_ok = bool(rem_txt and req_kws and any(kw in rem_txt for kw in req_kws))
        if rem_ok:
            remed_ok_cnt += 1

        out_json = json.dumps(ev_out, default=str)
        completion_tokens_total += math.ceil(len(out_json) / 4.0)
        prompt_tokens_total += math.ceil((sys_prompt_chars + len(json.dumps(cobj))) / 4.0)

        per_case_details.append({
            "id": cobj["id"],
            "cwe": cwe_k,
            "expected_label": exp_lbl,
            "predicted_label": pred_lbl,
            "correct": pred_lbl == exp_lbl,
            "confidence": round(conf, 4),
            "structured_valid": has_all_fields,
            "remediation_correct": rem_ok,
        })

    wall_ms = (time.perf_counter() - wall_t0) * 1000.0
    cpu_ms = (time.process_time() - cpu_t0) * 1000.0
    _, peak_traced_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    gc.collect()
    rss_after = _read_self_rss_mb()
    sw_in1, sw_out1 = _read_vmstat_swap()

    # Compute 5-bin ECE
    n_cases = len(r_cases)
    ece = 0.0
    for pts in cal_bins.values():
        if pts:
            avg_c = sum(x[0] for x in pts) / len(pts)
            avg_y = sum(x[1] for x in pts) / len(pts)
            ece += (len(pts) / n_cases) * abs(avg_c - avg_y)

    nq = len(r_queries)
    sorted_lat = sorted(ret_latencies_ms)
    p95_lat = sorted_lat[min(len(sorted_lat) - 1, int(0.95 * len(sorted_lat)))] if sorted_lat else 0.0

    metrics = {
        "retrieval_hit_at_1": round(hit1_cnt / nq, 4),
        "retrieval_hit_at_5": round(hit5_cnt / nq, 4),
        "mean_reciprocal_rank": round(rr_sum / nq, 4),
        "citation_accuracy": round(cit_ok_cnt / nq, 4),
        "source_relevance": round(statistics.mean(rel_scores), 4),
        "evidence_classification_accuracy": round(cls_correct / n_cases, 4),
        "false_positive_rate_erroneous_confirm": round(erroneous_confirmations / max(1, neg_total), 4),
        "false_positive_misclassification_rate": round(1.0 - (fp_cases_detected / max(1, fp_cases_total)), 4),
        "false_positive_detection_recall": round(fp_cases_detected / max(1, fp_cases_total), 4),
        "contradiction_detection_rate": round(contra_detected / max(1, contra_total), 4),
        "confidence_calibration_ece": round(ece, 4),
        "confidence_calibration_brier": round(statistics.mean(brier_terms), 4),
        "appropriate_abstention_rate": round(abstain_detected / max(1, abstain_total), 4),
        "remediation_correctness": round(remed_ok_cnt / n_cases, 4),
        "structured_output_validity": round(struct_valid_cnt / n_cases, 4),
        "prompt_token_consumption_est": prompt_tokens_total,
        "completion_token_consumption_est": completion_tokens_total,
        "retrieval_latency_mean_ms": round(statistics.mean(ret_latencies_ms), 2),
        "retrieval_latency_p95_ms": round(p95_lat, 2),
        "total_evaluation_latency_ms": round(wall_ms, 2),
        "cpu_utilization_pct": round(min(100.0, (cpu_ms / max(0.1, wall_ms)) * 100.0), 2),
        "peak_ram_mb": round(max(rss_before, rss_after) + (peak_traced_bytes / (1024.0 * 1024.0)), 2),
        "peak_tracemalloc_mb": round(peak_traced_bytes / (1024.0 * 1024.0), 2),
        "retained_ram_delta_mb": round(max(0.0, rss_after - rss_before), 2),
        "swap_in_pages_delta": max(0, sw_in1 - sw_in0),
        "swap_out_pages_delta": max(0, sw_out1 - sw_out0),
        "disk_dual_kb_mb": _dir_size_mb(eff_db),
        "disk_strix_kb_mb": _dir_size_mb(STRIX_ROOT / "knowledge-base" / "strix_kb.db"),
        "disk_research_phase49_mb": _dir_size_mb(STRIX_ROOT / "research" / "phase49"),
    }

    return {
        "stage_label": stage_label,
        "evaluated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "evaluation_mode": "deterministic_software_and_retrieval",
        "llm_weights_modified": False,
        "dataset_id": dataset["dataset_id"],
        "dataset_sha256": ds_sha256,
        "retrieval_queries_count": nq,
        "reasoning_cases_count": n_cases,
        "metrics": metrics,
        "per_query": per_query_details,
        "per_case": per_case_details,
    }


if __name__ == "__main__":
    out = run_phase49_heldout_evaluation(stage_label=sys.argv[1] if len(sys.argv) > 1 else "manual")
    print(json.dumps({"stage_label": out["stage_label"], "dataset_sha256": out["dataset_sha256"], "metrics": out["metrics"]}, indent=2))
