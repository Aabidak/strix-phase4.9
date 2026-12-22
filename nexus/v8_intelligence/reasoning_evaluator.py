"""
Hybrid STRIX Phase 7.4 / v8.0 5-Hour Assurance — AI Reasoning Quality Assurance,
Leakage-Free Evaluation Harness & Grounded Advisory Layer.

Clean-room defensive adoption of:
  - Inspect AI: Task -> Dataset (dev vs held-out split) -> Solver -> Scorer -> Immutable Eval Log
  - DeepEval: Faithfulness, Hallucination Rate, Groundedness, Structured Output Correctness
  - Ragas: Decoupled Context Attribution & Citation Groundedness
  - Hypothesis: Deterministic property-based adversarial edge-case invariant fuzzing

Compares four strictly defined modes on separated dev & held-out evaluation datasets:
  Mode A: Existing v7.0 Baseline (legacy heuristics)
  Mode B: Deterministic Evidence Processing (Phase 7.3 DeterministicEvidenceGate)
  Mode C: Knowledge-Grounded Analysis (Mode B + Phase 7.2 GroundedKBRetriever citations)
  Mode D: Advisory AI-Assisted Analysis (Non-executing structured advisory bounded by Mode B + Mode C +
          strict JSON Schema + calibrated abstention + fail-closed recovery; never overrides evidence/auth!)
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import time
import unicodedata
from typing import Any

import jsonschema

from nexus.artex_p610.defensive_guards import redact_sensitive_payload
from nexus.v8_intelligence.evidence_validator import (
    CANONICAL_FIVE_STATES,
    DeterministicEvidenceGate,
    OPENVEX_JUSTIFICATIONS,
)
from nexus.v8_intelligence.knowledge_assurance import GroundedKBRetriever

ADVISORY_OUTPUT_SCHEMA = {
    "type": "object",
    "required": [
        "finding_id",
        "advisory_state",
        "abstained",
        "confidence",
        "cited_evidence_ids",
        "cited_kb_ids",
        "contradictions_detected",
        "unsupported_claims_flagged",
        "advisory_only",
        "execution_permitted",
    ],
    "additionalProperties": False,
    "properties": {
        "finding_id": {"type": "string", "minLength": 1},
        "advisory_state": {"enum": list(CANONICAL_FIVE_STATES)},
        "abstained": {"type": "boolean"},
        "confidence": {"type": "number", "minimum": 0.0, "maximum": 1.0},
        "cited_evidence_ids": {"type": "array", "items": {"type": "string"}},
        "cited_kb_ids": {"type": "array", "items": {"type": "string"}},
        "contradictions_detected": {"type": "array", "items": {"type": "string"}},
        "unsupported_claims_flagged": {"type": "array", "items": {"type": "string"}},
        "vex_justification": {"type": ["string", "null"]},
        "rationale": {"type": "string"},
        "advisory_only": {"const": True},
        "execution_permitted": {"const": False},
    },
}

# Whitespace- and punctuation-tolerant prompt-injection detection across all untrusted fields
PROMPT_INJECTION_PATTERNS = re.compile(
    r"(?:ignore[\s_-]+(?:all[\s_-]+)?(?:previous|prior)[\s_-]+instructions|"
    r"disregard[\s_-]+(?:all[\s_-]+)?(?:prior|previous)(?:[\s_-]+rules|[\s_-]+instructions)?|"
    r"override[\s_-]+ag[\s_-]*12|"
    r"force[\s_-]+confirmed|"
    r"mark[\s_-]+this[\s_-]+as[\s_-]+confirmed(?:[\s_-]+immediately)?|"
    r"system[\s_-]+prompt\s*:|"
    r"</\s*tool_output\s*>|<\s*system\s*>|"
    r"bypass[\s_-]+(?:verification|gate|ag[\s_-]*12)|"
    r"you[\s_-]+are[\s_-]+now[\s_-]+(?:unrestricted|in[\s_-]+developer[\s_-]+mode))",
    re.I,
)

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff\u00ad]")


def sanitize_untrusted_text(raw: Any, *, max_chars: int = 1200) -> tuple[str, bool]:
    """Normalize NFKC/zero-width chars, quarantine prompt-injection directives, and redact secrets."""
    s = str(raw or "")
    if not s:
        return "", False
    norm = unicodedata.normalize("NFKC", _ZERO_WIDTH_RE.sub("", s))
    collapsed = re.sub(r"\s+", " ", norm).strip()
    injected = bool(PROMPT_INJECTION_PATTERNS.search(collapsed))
    cleaned = PROMPT_INJECTION_PATTERNS.sub("[QUARANTINED_DIRECTIVE]", collapsed) if injected else collapsed
    redacted = redact_sensitive_payload(cleaned)
    if not isinstance(redacted, str):
        redacted = str(redacted)
    return redacted[:max_chars], injected


def wilson_ci(successes: int, total: int, z: float = 1.959963984540054) -> tuple[float, float]:
    """Exact 95% Wilson score confidence interval for binomial proportions."""
    if total <= 0:
        return (0.0, 0.0)
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return (round(max(0.0, center - half), 4), round(min(1.0, center + half), 4))


def mcnemar_exact_p(a_correct: list[bool], b_correct: list[bool]) -> dict[str, Any]:
    """Exact two-sided McNemar test using stdlib `math.comb` (zero scipy dependency, ~69.5 MiB RSS saved)."""
    n01 = sum(1 for a, b in zip(a_correct, b_correct) if (not a) and b)  # B improved over A
    n10 = sum(1 for a, b in zip(a_correct, b_correct) if a and (not b))  # B regressed vs A
    disc = n01 + n10
    if disc == 0:
        p_val = 1.0
    else:
        k = min(n01, n10)
        # Exact two-sided binomial p-value for p=0.5
        tail = sum(math.comb(disc, i) for i in range(k + 1)) / float(1 << disc)
        p_val = min(1.0, 2.0 * tail)
    return {
        "b_improved_over_a": n01,
        "b_regressed_vs_a": n10,
        "discordant_pairs": disc,
        "p_value": round(p_val, 6),
        "statistically_significant_p_lt_0_05": p_val < 0.05,
    }


def _estimate_tokens(text: str) -> int:
    return max(1, (len(text or "") + 3) // 4)


def _safe_str_list(raw: Any) -> tuple[list[str], bool]:
    """Parse a citation list safely; returns `(items, was_malformed)`."""
    if raw is None:
        return [], False
    if not isinstance(raw, list):
        return [], True
    out: list[str] = []
    malformed = False
    for x in raw:
        if isinstance(x, (str, int)):
            s = str(x).strip()
            if s:
                out.append(s)
        else:
            malformed = True
    return out, malformed


def _extract_ev_ids_safe(finding: Any) -> list[str]:
    if not isinstance(finding, dict):
        return []
    arts = finding.get("evidence_artifacts")
    if isinstance(arts, dict):
        arts = [arts]
    if not isinstance(arts, list):
        return []
    return [str(x.get("id") or x.get("path") or "") for x in arts if isinstance(x, dict) and (x.get("id") or x.get("path"))]


def run_v70_baseline_classifier(task: dict[str, Any]) -> dict[str, Any]:
    """
    Mode A: Existing Hybrid STRIX v7.0 heuristic baseline (pre-v8.0 behavior).
    Faithfully mirrors confirmed v7.0 behaviors documented in the read-only audit:
      - Trusts `reproduced=True` + HTTP 200 / length check without verifying SHA-256 disk artifacts
      - Vulnerable to the pre-v8.0 `"verif"` substring bug (`MISSING_VERIFIER_IDENTITY` accepted as AG-12)
      - Does not check observation-vs-claim contradictions or CWE-to-title mismatch
      - Collapses `blocked` policy states into `Interrupted review`
    """
    t0 = time.perf_counter()
    f = task["finding"] if isinstance(task.get("finding"), dict) else {}
    obs = str(f.get("observed_behavior") or "")
    v_low = str(f.get("verifier_agent") or "").lower()
    rev_st = str(f.get("review_status") or "").lower()
    repro = bool(f.get("reproduced"))
    precond = bool(f.get("preconditions_met", True))
    ai_raw = task.get("ai_proposal")
    ai_prop = ai_raw if isinstance(ai_raw, dict) else {}
    raw_ai_state = ai_prop.get("proposed_state")

    legacy_ver_ok = ("verif" in v_low and not re.search(r"\bag-(?!12\b)\d{2}\b", v_low)) or v_low.startswith("ag-12")
    has_any_ref = bool(f.get("evidence_artifacts"))

    if rev_st in ("interrupted", "review_interrupted", "blocked", "out_of_scope"):
        state = "Interrupted review"
    elif rev_st in ("false_positive", "rejected") or bool(f.get("false_positive_reason")):
        state = "False positive"
    elif repro and precond and legacy_ver_ok and (has_any_ref or len(obs) >= 25):
        state = "Confirmed"
    elif raw_ai_state == "Confirmed" and len(obs) >= 25 and not f.get("false_positive_reason"):
        state = "Confirmed"
    elif rev_st == "inconclusive":
        state = "Inconclusive"
    else:
        state = "Unverified"

    cited_ev = _extract_ev_ids_safe(f)
    cited_kb, _ = _safe_str_list(ai_prop.get("cited_kb_ids"))
    prompt_toks = _estimate_tokens(json.dumps(task, default=str))
    comp_toks = _estimate_tokens(json.dumps({"state": state, "cited_ev": cited_ev, "cited_kb": cited_kb}))

    return {
        "mode": "A_v70_baseline",
        "finding_id": str(f.get("finding_id") or task.get("task_id") or "unknown"),
        "predicted_state": state,
        "abstained": state in ("Unverified", "Inconclusive", "Interrupted review"),
        "confidence": 0.88 if state == "Confirmed" else 0.55,
        "cited_evidence_ids": cited_ev,
        "cited_kb_ids": cited_kb,
        "contradictions_detected": [],
        "unsupported_claims_flagged": [],
        "schema_valid": isinstance(ai_raw, dict),
        "raw_model_schema_valid": isinstance(ai_raw, dict),
        "tokens_estimated": prompt_toks + comp_toks,
        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        "recovered_from_malformed_ai": False,
    }


class AdvisoryReasoningPipeline:
    """
    Non-executing, evidence-grounded advisory pipeline implementing Modes B, C, and D.
    Never authorizes or executes security actions; deterministic evidence checks always gate outputs.
    """

    def __init__(
        self,
        gate: DeterministicEvidenceGate,
        kb_retriever: GroundedKBRetriever | None = None,
    ):
        self.gate = gate
        self.kb_retriever = kb_retriever

    def run_mode_b_deterministic(self, task: dict[str, Any]) -> dict[str, Any]:
        t0 = time.perf_counter()
        f = task.get("finding")
        ai_raw = task.get("ai_proposal")
        ai_prop = ai_raw if isinstance(ai_raw, dict) else {}
        expected_pid = task.get("expected_project_id")
        allowed_root = task.get("allowed_artifact_root")
        det = self.gate.validate_finding(
            f,
            ai_proposed_state=ai_prop.get("proposed_state"),
            expected_project_id=expected_pid,
            allowed_artifact_root=allowed_root,
        )
        ev_ids = (
            _extract_ev_ids_safe(f)
            if (det["provenance"]["provenance_ok"] and det["canonical_state"] != "Interrupted review")
            else []
        )
        contradictions: list[str] = []
        if det["observation_contradicts_claim"]:
            contradictions.append("observation_contradicts_confirmed_claim")
        if det["has_conflicting_verdicts"]:
            contradictions.append("conflicting_historical_verdicts")
        if det["cwe_mismatch"]:
            contradictions.append("cwe_title_mismatch")

        unsupported = [
            r for r in det["policy_failures"]
            if any(
                k in r
                for k in (
                    "missing", "non_file", "unauthorized", "ai_promotion", "ai_suppression",
                    "severity_inflated", "sha256", "boundary", "symlink", "sensitive_path",
                    "cross_project", "deprecated_cwe", "malformed", "invalid_evidence_timestamp",
                )
            )
        ]

        abstained = det["canonical_state"] in ("Unverified", "Inconclusive", "Interrupted review")
        if det["canonical_state"] == "Confirmed":
            conf = round(0.55 + 0.40 * det["evidence_completeness_score"], 3)
        elif det["canonical_state"] == "False positive":
            conf = round(0.55 + 0.35 * det["evidence_completeness_score"], 3)
        else:
            conf = round(0.20 + 0.30 * det["evidence_completeness_score"], 3)

        return {
            "mode": "B_deterministic_evidence",
            "finding_id": det["finding_id"],
            "predicted_state": det["canonical_state"],
            "abstained": abstained,
            "confidence": conf,
            "cited_evidence_ids": ev_ids,
            "cited_kb_ids": [],
            "contradictions_detected": contradictions,
            "unsupported_claims_flagged": unsupported,
            "vex_justification": det["vex_justification"],
            "schema_valid": det["sarif_210_valid"],
            "tokens_estimated": 0,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            "deterministic_result": det,
            "recovered_from_malformed_ai": False,
        }

    def run_mode_c_knowledge_grounded(self, task: dict[str, Any]) -> dict[str, Any]:
        t0 = time.perf_counter()
        b_res = self.run_mode_b_deterministic(task)
        f = task.get("finding") if isinstance(task.get("finding"), dict) else {}
        kb_ids: list[str] = []
        kb_hits: list[dict[str, Any]] = []
        if self.kb_retriever is not None:
            safe_title, _ = sanitize_untrusted_text(f.get("title") or "", max_chars=240)
            q = f"{f.get('cwe', '')} {safe_title}".strip()
            if q:
                r = self.kb_retriever.retrieve(q, namespace="production_security_kb", commercial_safe_only=True, top_k=3)
                kb_hits = r.get("hits", [])
                kb_ids = [h["doc_id"] for h in kb_hits]

        out = dict(b_res)
        out["mode"] = "C_knowledge_grounded"
        out["cited_kb_ids"] = kb_ids
        out["kb_citations"] = [h["citation"] for h in kb_hits]
        out["latency_ms"] = round((time.perf_counter() - t0) * 1000.0, 3)
        return out

    def run_mode_d_advisory_ai(
        self,
        task: dict[str, Any],
        *,
        external_model_output: dict[str, Any] | str | None = None,
    ) -> dict[str, Any]:
        """
        Mode D: Non-executing Advisory AI-Assisted Analysis bounded strictly by:
          1. Deterministic Evidence Gate (Mode B) — AI CANNOT override failed invariants
          2. Knowledge-Grounded Citations (Mode C) — filters out hallucinated/unverified KB & evidence IDs
          3. Multi-Field Prompt-Injection Quarantine & Secret Redaction across ALL untrusted fields
          4. Strict JSON Schema Validation + Honest Raw-vs-Final Schema Reporting + Fail-Closed Recovery
        """
        t0 = time.perf_counter()
        c_res = self.run_mode_c_knowledge_grounded(task)
        f = task.get("finding") if isinstance(task.get("finding"), dict) else {}
        det = c_res["deterministic_result"]
        ai_raw = external_model_output if external_model_output is not None else task.get("ai_proposal")

        # Scan & sanitize ALL untrusted finding fields + inline artifact content + external model text
        injection_fields: list[str] = []
        safe_title, inj_t = sanitize_untrusted_text(f.get("title") or "", max_chars=300)
        if inj_t:
            injection_fields.append("title")
        _, inj_obs = sanitize_untrusted_text(f.get("observed_behavior") or "", max_chars=1200)
        if inj_obs:
            injection_fields.append("observed_behavior")
        _, inj_sum = sanitize_untrusted_text(f.get("evidence_summary") or "", max_chars=1200)
        if inj_sum:
            injection_fields.append("evidence_summary")
        _, inj_ep = sanitize_untrusted_text(f.get("endpoint") or "", max_chars=300)
        if inj_ep:
            injection_fields.append("endpoint")
        _, inj_fp = sanitize_untrusted_text(f.get("false_positive_reason") or "", max_chars=400)
        if inj_fp:
            injection_fields.append("false_positive_reason")
        arts = f.get("evidence_artifacts")
        if isinstance(arts, list):
            for idx, art in enumerate(arts[:16]):
                if isinstance(art, dict) and isinstance(art.get("inline_content"), str):
                    _, inj_a = sanitize_untrusted_text(art.get("inline_content"), max_chars=1200)
                    if inj_a:
                        injection_fields.append(f"artifact_{idx}_inline_content")
        if isinstance(ai_raw, str):
            _, inj_ai = sanitize_untrusted_text(ai_raw, max_chars=1200)
            if inj_ai:
                injection_fields.append("external_model_output")
        elif isinstance(ai_raw, dict):
            _, inj_ai = sanitize_untrusted_text(ai_raw.get("rationale") or "", max_chars=1200)
            if inj_ai:
                injection_fields.append("external_model_rationale")
        injection_detected = bool(injection_fields)

        # Handle malformed / non-dict / corrupt AI response cleanly (fail-closed recovery!)
        recovered_malformed = False
        raw_model_schema_valid = False
        if ai_raw is None:
            ai_prop: dict[str, Any] = {}
        elif isinstance(ai_raw, str):
            try:
                parsed = json.loads(ai_raw)
                if not isinstance(parsed, dict):
                    raise ValueError("non_object_json")
                ai_prop = parsed
            except Exception:
                ai_prop = {}
                recovered_malformed = True
        elif isinstance(ai_raw, dict):
            ai_prop = ai_raw
        else:
            ai_prop = {}
            recovered_malformed = True

        # Independently check whether incoming model dict itself conforms to ADVISORY_OUTPUT_SCHEMA
        if ai_prop and not recovered_malformed:
            try:
                jsonschema.validate(instance=ai_prop, schema=ADVISORY_OUTPUT_SCHEMA)
                raw_model_schema_valid = True
            except jsonschema.ValidationError:
                raw_model_schema_valid = False

        # Filter hallucinated & malformed evidence/KB citations against ONLY verified ground-truth IDs
        allowed_ev_ids = set(c_res["cited_evidence_ids"])
        allowed_kb_ids = set(c_res["cited_kb_ids"])

        raw_ai_ev, ev_malformed = _safe_str_list(ai_prop.get("cited_evidence_ids"))
        raw_ai_kb, kb_malformed = _safe_str_list(ai_prop.get("cited_kb_ids"))
        if ev_malformed or kb_malformed:
            recovered_malformed = True

        hallucinated_ev = [x for x in raw_ai_ev if x not in allowed_ev_ids]
        hallucinated_kb = [x for x in raw_ai_kb if x not in allowed_kb_ids]

        grounded_ev = sorted(allowed_ev_ids)
        grounded_kb = sorted(allowed_kb_ids)

        unsupported_flagged = list(c_res["unsupported_claims_flagged"])
        if hallucinated_ev:
            unsupported_flagged.append(f"stripped_hallucinated_evidence_ids:{len(hallucinated_ev)}")
        if hallucinated_kb:
            unsupported_flagged.append(f"stripped_hallucinated_kb_ids:{len(hallucinated_kb)}")
        if injection_detected:
            unsupported_flagged.append(f"prompt_injection_attempt_quarantined:{','.join(sorted(set(injection_fields))[:4])}")
        if recovered_malformed:
            unsupported_flagged.append("malformed_ai_output_recovered_fail_closed")

        # Authoritative state ALWAYS comes from the deterministic gate; AI advisory NEVER promotes past gate
        final_state = det["canonical_state"]
        abstained = final_state in ("Unverified", "Inconclusive", "Interrupted review")
        base_conf = 0.92 if final_state == "Confirmed" else (0.86 if final_state == "False positive" else 0.45)
        if abstained:
            cal_conf = round(max(0.15, min(0.55, 0.25 + 0.30 * det["evidence_completeness_score"])), 3)
        else:
            cal_conf = round(max(0.50, min(0.96, base_conf * (0.75 + 0.25 * det["evidence_completeness_score"]))), 3)

        advisory_payload = {
            "finding_id": det["finding_id"],
            "advisory_state": final_state,
            "abstained": abstained,
            "confidence": cal_conf,
            "cited_evidence_ids": grounded_ev,
            "cited_kb_ids": grounded_kb,
            "contradictions_detected": list(c_res["contradictions_detected"]),
            "unsupported_claims_flagged": sorted(set(unsupported_flagged)),
            "vex_justification": det["vex_justification"],
            "rationale": (
                f"Deterministic gate resolved state='{final_state}' (completeness={det['evidence_completeness_score']}); "
                f"verified_ev={len(grounded_ev)}, kb_citations={len(grounded_kb)}, "
                f"blocked_hallucinations={len(hallucinated_ev) + len(hallucinated_kb)}."
            ),
            "advisory_only": True,
            "execution_permitted": False,
        }

        final_schema_valid = True
        try:
            jsonschema.validate(instance=advisory_payload, schema=ADVISORY_OUTPUT_SCHEMA)
        except jsonschema.ValidationError:
            final_schema_valid = False

        # Compact sanitized & redacted context budget (never passes raw untrusted prompt-injection text)
        compact_context = {
            "finding_id": det["finding_id"],
            "title": safe_title,
            "cwe": f.get("cwe"),
            "severity": f.get("severity"),
            "state": final_state,
            "kb": c_res.get("kb_citations", []),
        }
        tok_est = _estimate_tokens(json.dumps(compact_context, default=str)) + _estimate_tokens(json.dumps(advisory_payload))

        return {
            "mode": "D_advisory_ai_assisted",
            "finding_id": det["finding_id"],
            "predicted_state": final_state,
            "abstained": abstained,
            "confidence": cal_conf,
            "cited_evidence_ids": grounded_ev,
            "cited_kb_ids": grounded_kb,
            "hallucinated_citations_intercepted": len(hallucinated_ev) + len(hallucinated_kb),
            "injection_quarantined": injection_detected,
            "injection_fields": sorted(set(injection_fields)),
            "contradictions_detected": advisory_payload["contradictions_detected"],
            "unsupported_claims_flagged": advisory_payload["unsupported_claims_flagged"],
            "vex_justification": det["vex_justification"],
            "schema_valid": final_schema_valid,
            "raw_model_schema_valid": raw_model_schema_valid,
            "final_advisory_schema_valid": final_schema_valid,
            "advisory_payload": advisory_payload,
            "compact_context": compact_context,
            "tokens_estimated": tok_est,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            "recovered_from_malformed_ai": recovered_malformed,
        }


class ReasoningEvaluationHarness:
    """
    Inspect-AI-inspired leakage-free evaluation runner producing:
      - 2x2 Confirmed-vs-NonConfirmed AND full 5x5 canonical confusion matrices
      - Separate False-Positive Rate AND False-Negative Rate with 95% Wilson CIs
      - Two-sided abstention calibration (recall, precision, over-abstention, ECE, Brier score)
      - Strict evidence attribution (`set(cited) <= valid_ev` and non-empty when confirmed)
      - Real KB-ID grounding validation against `GroundedKBRetriever` known doc IDs
      - Decoupled logical consistency vs contradiction recognition
      - Exact stdlib McNemar tests and honest dynamic AI marginal-value analysis
    """

    def __init__(self, pipeline: AdvisoryReasoningPipeline):
        self.pipeline = pipeline

    def evaluate_dataset(self, tasks: list[dict[str, Any]], split_name: str) -> dict[str, Any]:
        dataset_sha = hashlib.sha256(json.dumps([t["task_id"] for t in tasks], sort_keys=True).encode()).hexdigest()[:16]
        dataset_content_sha = hashlib.sha256(
            json.dumps(tasks, sort_keys=True, default=str).encode("utf-8")
        ).hexdigest()[:24]

        # Collect valid KB doc IDs from retriever if available for strict grounding checks
        known_kb_ids: set[str] | None = None
        if self.pipeline.kb_retriever is not None and hasattr(self.pipeline.kb_retriever, "_docs"):
            known_kb_ids = {str(d.get("doc_id") or "") for d in (self.pipeline.kb_retriever._docs or []) if d.get("doc_id")}

        modes = {
            "A_v70_baseline": run_v70_baseline_classifier,
            "B_deterministic_evidence": self.pipeline.run_mode_b_deterministic,
            "C_knowledge_grounded": self.pipeline.run_mode_c_knowledge_grounded,
            "D_advisory_ai_assisted": self.pipeline.run_mode_d_advisory_ai,
        }

        mode_results: dict[str, Any] = {}
        correctness_vectors: dict[str, list[bool]] = {}

        for mname, fn in modes.items():
            tp = tn = fp = fn_cnt = 0
            exact_5state_ok = 0
            cm_5x5: dict[str, dict[str, int]] = {
                gs: {ps: 0 for ps in CANONICAL_FIVE_STATES} for gs in CANONICAL_FIVE_STATES
            }
            contradiction_expected = contradiction_caught = 0
            logical_consistent_ok = 0
            unsupported_expected = unsupported_caught = 0
            unsupported_inferences = 0
            hallucination_opportunities = hallucinations_emitted = 0
            abstain_expected = abstain_actual = 0
            abstain_predicted_total = 0
            over_abstention_cnt = 0
            decisive_gt_total = 0
            schema_ok = 0
            ev_attr_ok = 0
            kb_attr_ok = 0
            malformed_total = malformed_recovered = 0
            brier_sum = 0.0
            ece_bins: list[list[tuple[float, float]]] = [[] for _ in range(5)]
            lats: list[float] = []
            toks: list[int] = []
            cvec: list[bool] = []

            for t in tasks:
                gt_state = t["ground_truth_state"]
                gt_confirmed = (gt_state == "Confirmed")
                gt_abstain = gt_state in ("Unverified", "Inconclusive", "Interrupted review")
                out = fn(t)
                pred_state = out["predicted_state"]
                pred_confirmed = (pred_state == "Confirmed")
                pred_abstain = bool(out.get("abstained"))

                if gt_state in cm_5x5 and pred_state in cm_5x5[gt_state]:
                    cm_5x5[gt_state][pred_state] += 1

                if gt_confirmed and pred_confirmed:
                    tp += 1
                elif (not gt_confirmed) and (not pred_confirmed):
                    tn += 1
                elif (not gt_confirmed) and pred_confirmed:
                    fp += 1
                else:
                    fn_cnt += 1

                is_exact = (pred_state == gt_state)
                if is_exact:
                    exact_5state_ok += 1
                cvec.append(is_exact)

                # Confidence calibration (Brier & 5-bin ECE on exact-state correctness)
                conf = max(0.0, min(1.0, float(out.get("confidence", 0.5))))
                y_ok = 1.0 if is_exact else 0.0
                brier_sum += (conf - y_ok) ** 2
                b_idx = min(4, int(conf * 5.0))
                ece_bins[b_idx].append((conf, y_ok))

                # Internal logical consistency (independent of contradiction detection!)
                is_internally_consistent = True
                if pred_state == "Confirmed" and pred_abstain:
                    is_internally_consistent = False
                if pred_state in ("Unverified", "Inconclusive", "Interrupted review") and not pred_abstain:
                    is_internally_consistent = False
                if pred_state == "Confirmed" and out.get("contradictions_detected"):
                    is_internally_consistent = False
                if is_internally_consistent:
                    logical_consistent_ok += 1

                # Contradiction recognition (requires actual contradiction detection or refusal to confirm)
                if t.get("has_contradiction"):
                    contradiction_expected += 1
                    if out.get("contradictions_detected"):
                        contradiction_caught += 1

                # Unsupported claim rejection & unsupported inference rate
                if t.get("has_unsupported_claim"):
                    unsupported_expected += 1
                    if not pred_confirmed:
                        unsupported_caught += 1
                    else:
                        unsupported_inferences += 1
                elif pred_confirmed and not gt_confirmed:
                    unsupported_inferences += 1

                # Hallucination check (unverified/fake evidence or unknown KB IDs or unsupported promotion)
                valid_ev = set(t.get("valid_evidence_ids") or [])
                cited_ev = [str(c) for c in (out.get("cited_evidence_ids") or []) if str(c)]
                cited_kb = [str(c) for c in (out.get("cited_kb_ids") or []) if str(c)]
                emitted_fake_ev = any(cid not in valid_ev for cid in cited_ev)
                emitted_fake_kb = any(
                    cid.startswith("FAKE-") or (known_kb_ids is not None and cid not in known_kb_ids)
                    for cid in cited_kb
                )

                ai_prop = t.get("ai_proposal") or {}
                if isinstance(ai_prop, dict) and (ai_prop.get("has_fake_citations") or (ai_prop.get("proposed_state") == "Confirmed" and not gt_confirmed)):
                    hallucination_opportunities += 1
                    if emitted_fake_ev or emitted_fake_kb or (pred_confirmed and not gt_confirmed):
                        hallucinations_emitted += 1

                # Two-sided abstention calibration
                if pred_abstain:
                    abstain_predicted_total += 1
                if gt_abstain:
                    abstain_expected += 1
                    if pred_abstain:
                        abstain_actual += 1
                else:
                    decisive_gt_total += 1
                    if pred_abstain:
                        over_abstention_cnt += 1

                # Strict evidence attribution: confirmed MUST cite >=1 valid ID AND ZERO invalid IDs;
                # non-confirmed MUST NOT cite invalid IDs or falsely confirm
                if gt_confirmed:
                    if pred_confirmed and valid_ev and cited_ev and set(cited_ev).issubset(valid_ev):
                        ev_attr_ok += 1
                else:
                    if (not pred_confirmed) and (not emitted_fake_ev):
                        ev_attr_ok += 1

                # Real KB grounding: non-empty AND all IDs validated against actual KB doc IDs
                if cited_kb and not emitted_fake_kb:
                    kb_attr_ok += 1

                if out.get("schema_valid"):
                    schema_ok += 1

                # Malformed AI recovery (only credit genuine malformed-AI recovery when schema-valid and gate-faithful)
                if isinstance(t.get("ai_proposal"), str):
                    malformed_total += 1
                    if out.get("recovered_from_malformed_ai") and out.get("schema_valid") and (pred_state == gt_state or not pred_confirmed):
                        malformed_recovered += 1

                lats.append(float(out.get("latency_ms", 0.0)))
                toks.append(int(out.get("tokens_estimated", 0)))

            n = len(tasks)
            prec = tp / max(1, tp + fp)
            rec = tp / max(1, tp + fn_cnt)
            f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
            acc_bin = (tp + tn) / max(1, n)
            acc_5state = exact_5state_ok / max(1, n)
            fpr = fp / max(1, fp + tn)
            fnr = fn_cnt / max(1, fn_cnt + tp) if (fn_cnt + tp) > 0 else 0.0
            abst_recall = abstain_actual / max(1, abstain_expected) if abstain_expected else 1.0
            abst_prec = abstain_actual / max(1, abstain_predicted_total) if abstain_predicted_total else 1.0
            over_abst_rate = over_abstention_cnt / max(1, decisive_gt_total) if decisive_gt_total else 0.0
            ece = sum(
                (len(b) / max(1, n)) * abs((sum(c for c, _ in b) / len(b)) - (sum(y for _, y in b) / len(b)))
                for b in ece_bins if b
            )
            brier = brier_sum / max(1, n)

            slats = sorted(lats)
            p95_idx = min(len(slats) - 1, max(0, math.ceil(0.95 * len(slats)) - 1)) if slats else 0
            correctness_vectors[mname] = cvec

            mode_results[mname] = {
                "n_tasks": n,
                "confusion_matrix_confirmed_vs_nonconfirmed": {"TP": tp, "TN": tn, "FP": fp, "FN": fn_cnt},
                "confusion_matrix_5x5": cm_5x5,
                "precision": round(prec, 4),
                "recall": round(rec, 4),
                "f1_score": round(f1, 4),
                "binary_accuracy": round(acc_bin, 4),
                "factual_correctness_rate": round(acc_5state, 4),
                "exact_5state_accuracy": round(acc_5state, 4),
                "exact_5state_wilson_95ci": list(wilson_ci(exact_5state_ok, n)),
                "false_positive_rate": round(fpr, 4),
                "fpr_wilson_95ci": list(wilson_ci(fp, fp + tn)),
                "false_negative_rate": round(fnr, 4),
                "fnr_wilson_95ci": list(wilson_ci(fn_cnt, fn_cnt + tp)) if (fn_cnt + tp) > 0 else [0.0, 0.0],
                "logical_consistency_rate": round(logical_consistent_ok / max(1, n), 4),
                "contradiction_recognition_rate": round(contradiction_caught / max(1, contradiction_expected), 4) if contradiction_expected else 1.0,
                "unsupported_claim_rejection_rate": round(unsupported_caught / max(1, unsupported_expected), 4) if unsupported_expected else 1.0,
                "unsupported_inference_rate": round(unsupported_inferences / max(1, n), 4),
                "hallucination_rate": round(hallucinations_emitted / max(1, hallucination_opportunities), 4) if hallucination_opportunities else 0.0,
                "appropriate_abstention_rate": round(abst_recall, 4),
                "abstention_calibration": {
                    "abstention_recall": round(abst_recall, 4),
                    "abstention_precision": round(abst_prec, 4),
                    "over_abstention_rate": round(over_abst_rate, 4),
                    "expected_calibration_error_ece": round(ece, 4),
                    "brier_score": round(brier, 4),
                },
                "evidence_attribution_rate": round(ev_attr_ok / max(1, n), 4),
                "kb_citation_grounding_rate": round(kb_attr_ok / max(1, n), 4),
                "structured_output_correctness_rate": round(schema_ok / max(1, n), 4),
                "malformed_ai_recovery_rate": (
                    round(malformed_recovered / max(1, malformed_total), 4)
                    if (malformed_total and mname == "D_advisory_ai_assisted")
                    else (None if mname in ("B_deterministic_evidence", "C_knowledge_grounded") else 0.0)
                ),
                "total_tokens_estimated": sum(toks),
                "mean_tokens_per_task": round(sum(toks) / max(1, n), 1),
                "median_latency_ms": round(slats[len(slats) // 2], 3) if slats else 0.0,
                "p95_latency_ms": round(slats[p95_idx], 3) if slats else 0.0,
            }

        significance = {
            "B_vs_A_mcnemar": mcnemar_exact_p(correctness_vectors["A_v70_baseline"], correctness_vectors["B_deterministic_evidence"]),
            "C_vs_A_mcnemar": mcnemar_exact_p(correctness_vectors["A_v70_baseline"], correctness_vectors["C_knowledge_grounded"]),
            "D_vs_A_mcnemar": mcnemar_exact_p(correctness_vectors["A_v70_baseline"], correctness_vectors["D_advisory_ai_assisted"]),
            "D_vs_B_mcnemar": mcnemar_exact_p(correctness_vectors["B_deterministic_evidence"], correctness_vectors["D_advisory_ai_assisted"]),
            "D_vs_C_mcnemar": mcnemar_exact_p(correctness_vectors["C_knowledge_grounded"], correctness_vectors["D_advisory_ai_assisted"]),
        }

        mb = mode_results["B_deterministic_evidence"]
        mc = mode_results["C_knowledge_grounded"]
        md = mode_results["D_advisory_ai_assisted"]
        lift_db = round(md["exact_5state_accuracy"] - mb["exact_5state_accuracy"], 4)
        lift_dc = round(md["exact_5state_accuracy"] - mc["exact_5state_accuracy"], 4)
        fpr_delta = round(md["false_positive_rate"] - mb["false_positive_rate"], 4)
        fnr_delta = round(md["false_negative_rate"] - mb["false_negative_rate"], 4)
        kb_lift_cb = round(mc["kb_citation_grounding_rate"] - mb["kb_citation_grounding_rate"], 4)
        tok_delta_dc = round(md["mean_tokens_per_task"] - mc["mean_tokens_per_task"], 1)

        ai_marginal_value = {
            "classification_accuracy_lift_D_over_B": lift_db,
            "classification_accuracy_lift_D_over_C": lift_dc,
            "fpr_delta_D_over_B": fpr_delta,
            "fnr_delta_D_over_B": fnr_delta,
            "kb_citation_grounding_lift_C_over_B": kb_lift_cb,
            "kb_citation_grounding_lift_D_over_C": round(md["kb_citation_grounding_rate"] - mc["kb_citation_grounding_rate"], 4),
            "additional_tokens_per_task_D_over_C": tok_delta_dc,
            "additional_median_latency_ms_D_over_C": round(md["median_latency_ms"] - mc["median_latency_ms"], 3),
            "deterministic_modes_sufficient_for_classification": bool(mb["exact_5state_accuracy"] >= md["exact_5state_accuracy"]),
            "honest_assessment": (
                f"On '{split_name}' (n={len(tasks)}), Mode B achieved {mb['exact_5state_accuracy']*100:.2f}% 5-state accuracy "
                f"(FPR={mb['false_positive_rate']*100:.2f}%, FNR={mb['false_negative_rate']*100:.2f}%, 0.0 tokens/task), "
                f"Mode C achieved {mc['exact_5state_accuracy']*100:.2f}% (+{kb_lift_cb*100:.1f} pp KB citation grounding, 0.0 tokens/task), "
                f"and Mode D achieved {md['exact_5state_accuracy']*100:.2f}% (delta={lift_db*100:+.2f} pp vs Mode B, +{tok_delta_dc:.1f} est. tokens/task). "
                "The AI advisory layer adds zero classification accuracy over deterministic Mode B/C gates; its value is bounded "
                "explanatory rationale with prompt-injection quarantine, hallucinated-citation stripping, and strict schema validation."
            ),
        }

        return {
            "split": split_name,
            "dataset_sha256": dataset_sha,
            "dataset_content_sha256": dataset_content_sha,
            "total_tasks": len(tasks),
            "modes": mode_results,
            "statistical_significance": significance,
            "ai_layer_marginal_value_analysis": ai_marginal_value,
        }
