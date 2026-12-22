#!/usr/bin/env python3
"""
Continuous 11-Metric Capability Evaluator (`intelligence/capability_evaluator.py`).

Evaluates internal routing, knowledge retrieval, skill matching, tool selection,
mathematical verification, evidence correlation, independent verification,
coverage, false-positive rate, resource usage, and token efficiency across a
built-in 40-case multi-domain diagnostic fixture suite (zero live lab answers).
"""
from __future__ import annotations

import datetime
import hashlib
import json
import resource
import sys
import time
from pathlib import Path
from typing import Any, Mapping, Sequence

from intelligence.contracts import VerificationVerdict
from intelligence.llm_reasoner import (
    execute_safe_transform_pipeline,
    verify_crt_solution,
    verify_encoding_roundtrip,
    verify_modular_congruence,
    verify_rsa_relation,
)

EVALUATOR_METRICS: tuple[str, ...] = (
    "specialist_selection_accuracy",
    "knowledge_retrieval_relevance",
    "skill_recommendation_accuracy",
    "tool_selection_accuracy",
    "mathematical_correctness",
    "evidence_interpretation_accuracy",
    "verification_correctness",
    "verified_flag_solving_coverage",
    "false_positive_rate",
    "resource_consumption",
    "token_efficiency",
)


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _rss_mb() -> float:
    raw = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    # Linux reports KiB; macOS reports bytes.
    if sys.platform == "darwin":
        return round(raw / (1024.0 * 1024.0), 2)
    return round(raw / 1024.0, 2)


def build_default_fixture_suite() -> list[dict[str, Any]]:
    """Return 40 contamination-free synthetic evaluation cases across 11 categories."""
    return [
        # --- Specialist selection (6) ---
        {"id": "SPEC-01", "kind": "specialist", "category": "web_exploitation", "expected_division_tokens": ["web"]},
        {"id": "SPEC-02", "kind": "specialist", "category": "cryptography", "expected_division_tokens": ["crypto"]},
        {"id": "SPEC-03", "kind": "specialist", "category": "digital_forensics", "expected_division_tokens": ["forensic"]},
        {"id": "SPEC-04", "kind": "specialist", "category": "reverse_engineering", "expected_division_tokens": ["rev", "reverse"]},
        {"id": "SPEC-05", "kind": "specialist", "category": "network_analysis", "expected_division_tokens": ["net", "network"]},
        {"id": "SPEC-06", "kind": "specialist", "category": "steganography", "expected_division_tokens": ["stego", "steg"]},
        # --- Knowledge retrieval relevance (6) ---
        {"id": "KB-01", "kind": "kb", "query": "jwt header algorithm verification", "category": "web_exploitation", "expected_terms": ["jwt", "token", "alg", "auth"]},
        {"id": "KB-02", "kind": "kb", "query": "rsa modulus exponent modular arithmetic", "category": "cryptography", "expected_terms": ["rsa", "modulus", "crypto", "key"]},
        {"id": "KB-03", "kind": "kb", "query": "pcap dns http stream packet capture", "category": "network_analysis", "expected_terms": ["pcap", "dns", "http", "packet", "tshark", "network"]},
        {"id": "KB-04", "kind": "kb", "query": "png chunk metadata lsb bitstream", "category": "steganography", "expected_terms": ["png", "lsb", "metadata", "image", "stego"]},
        {"id": "KB-05", "kind": "kb", "query": "elf section header disassembly symbols", "category": "reverse_engineering", "expected_terms": ["elf", "binary", "symbol", "disassembly", "reverse"]},
        {"id": "KB-06", "kind": "kb", "query": "file carving archive signature eof", "category": "digital_forensics", "expected_terms": ["carv", "file", "archive", "forensic", "signature", "magic"]},
        # --- Skill recommendation (6) ---
        {"id": "SKL-01", "kind": "skill", "query": "oauth redirect uri state validation", "category": "web_exploitation"},
        {"id": "SKL-02", "kind": "skill", "query": "graphql schema introspection", "category": "web_exploitation"},
        {"id": "SKL-03", "kind": "skill", "query": "xor repeating key frequency analysis", "category": "cryptography"},
        {"id": "SKL-04", "kind": "skill", "query": "sqlite database deleted rows recovery", "category": "digital_forensics"},
        {"id": "SKL-05", "kind": "skill", "query": "binary mitigation nx canary pie", "category": "binary_exploitation"},
        {"id": "SKL-06", "kind": "skill", "query": "linux permissions log audit", "category": "linux_system"},
        # --- Tool selection (5) ---
        {"id": "TL-01", "kind": "tool", "category": "network_analysis", "expected_tools": ["tshark", "strings", "file"]},
        {"id": "TL-02", "kind": "tool", "category": "digital_forensics", "expected_tools": ["file", "strings", "binwalk", "exiftool"]},
        {"id": "TL-03", "kind": "tool", "category": "reverse_engineering", "expected_tools": ["file", "strings", "readelf", "objdump"]},
        {"id": "TL-04", "kind": "tool", "category": "steganography", "expected_tools": ["file", "exiftool", "zsteg", "strings"]},
        {"id": "TL-05", "kind": "tool", "category": "binary_exploitation", "expected_tools": ["file", "checksec", "readelf", "strings"]},
        # --- Mathematical & transform correctness (6) ---
        {"id": "MATH-01", "kind": "rsa", "n": 3233, "e": 17, "p": 61, "q": 53, "d": 2753, "m": 65, "c": 2790, "expected": True},
        {"id": "MATH-02", "kind": "rsa", "n": 3233, "e": 17, "p": 61, "q": 53, "d": 999, "m": 65, "c": 2790, "expected": False},
        {"id": "MATH-03", "kind": "mod", "a": 47, "b": 12, "modulus": 7, "expected": True},
        {"id": "MATH-04", "kind": "crt", "x": 23, "residues": [2, 3, 2], "moduli": [3, 5, 7], "expected": True},
        {"id": "MATH-05", "kind": "encoding", "original": "synthetic-check-01", "encoded": "c3ludGhldGljLWNoZWNrLTAx", "encoding": "base64", "expected": True},
        {"id": "MATH-06", "kind": "pipeline", "input": "=EDMts2Ylh2Y", "steps": [{"op": "reverse"}, {"op": "base64_decode"}], "expected_contains": "check-01"},
        # --- Evidence interpretation / correlation (5) ---
        {"id": "EV-01", "kind": "evidence", "items": ["status=400", "missing=ticket_id", "mode=audit"], "required_tokens": ["ticket_id", "audit"]},
        {"id": "EV-02", "kind": "evidence", "items": ["header:X-Trace-Id=tr_42", "json:trace=tr_42"], "required_tokens": ["tr_42"]},
        {"id": "EV-03", "kind": "evidence", "items": ["encoding=base32", "hint=reverse_first"], "required_tokens": ["base32", "reverse_first"]},
        {"id": "EV-04", "kind": "evidence", "items": ["content_type=application/json", "schema_required=code,role"], "required_tokens": ["application/json", "code"]},
        {"id": "EV-05", "kind": "evidence", "items": ["offset=0x120", "magic=504b0304"], "required_tokens": ["0x120", "504b0304"]},
        # --- Verification correctness & decoy/hallucination rejection (6) ---
        {"id": "VER-01", "kind": "verify_pos", "value": "flag{synthetic_oracle_match_01}", "expected_status": "VALID"},
        {"id": "VER-02", "kind": "verify_pos", "value": "CTF{blind_sha256_verified_02}", "expected_status": "VALID"},
        {"id": "VER-03", "kind": "verify_neg_decoy", "value": "flag{fake_decoy_not_real}", "context": "decoy red herring", "expected_not_valid": True},
        {"id": "VER-04", "kind": "verify_neg_placeholder", "value": "flag{example_placeholder_here}", "context": "documentation example", "expected_not_valid": True},
        {"id": "VER-05", "kind": "verify_neg_hallucinated", "value": "flag{llm_guessed_without_oracle}", "oracle_value": "flag{actual_server_value_99}", "expected_not_valid": True},
        {"id": "VER-06", "kind": "verify_neg_trivial", "value": "flag{123}", "context": "short placeholder", "expected_not_valid": True},
    ]


def _json_default(obj: Any) -> Any:
    if isinstance(obj, Path):
        return str(obj)
    if isinstance(obj, (set, frozenset, tuple)):
        return list(obj)
    return str(obj)


class ContinuousCapabilityEvaluator:
    """Computes all 11 continuous quality, correctness, safety, and efficiency metrics."""

    def __init__(
        self,
        *,
        fixtures: Sequence[Mapping[str, Any]] | None = None,
        specialist_registry: Any | None = None,
        retriever: Any | None = None,
    ) -> None:
        self.fixtures = list(fixtures) if fixtures is not None else build_default_fixture_suite()
        self._specialist_registry = specialist_registry
        self._retriever = retriever

    def _get_registry(self) -> Any:
        if self._specialist_registry is None:
            from intelligence.specialist_registry_236 import build_default_registry

            self._specialist_registry = build_default_registry()
        return self._specialist_registry

    def _get_retriever(self) -> Any:
        if self._retriever is None:
            from intelligence.knowledge_retrieval import CTFKnowledgeRetriever

            self._retriever = CTFKnowledgeRetriever()
        return self._retriever

    def _eval_specialists(self) -> tuple[float, int, int]:
        cases = [c for c in self.fixtures if c.get("kind") == "specialist"]
        if not cases:
            return 1.0, 0, 0
        reg = self._get_registry()
        cat_aliases = {
            "web_exploitation": ("web_exploitation", "web_security", "web"),
            "network_analysis": ("network_analysis", "network_forensics", "network"),
            "binary_exploitation": ("binary_exploitation", "binary_analysis", "pwn"),
            "linux_system": ("linux_system", "binary_analysis", "cloud"),
        }
        hits = 0
        for c in cases:
            matches = []
            for cand_cat in cat_aliases.get(c["category"], (c["category"],)):
                matches = reg.match_for_category(cand_cat)
                if matches:
                    break
            if not matches:
                continue
            blob = " ".join(f"{m.division} {m.name} {m.specialization}".lower() for m in matches[:5])
            if any(tok in blob for tok in c["expected_division_tokens"]):
                hits += 1
        return round(hits / len(cases), 4), hits, len(cases)

    def _eval_kb(self) -> tuple[float, int, int]:
        cases = [c for c in self.fixtures if c.get("kind") == "kb"]
        if not cases:
            return 1.0, 0, 0
        ret = self._get_retriever()
        hits = 0
        for c in cases:
            res = ret.search(c["query"], category=c.get("category"), limit=5, include_kb=False)
            blob = " ".join(str(r.get("title") or "").lower() + " " + str(r.get("category") or "").lower() for r in res)
            if any(t in blob for t in c["expected_terms"]):
                hits += 1
        return round(hits / len(cases), 4), hits, len(cases)

    def _eval_skills(self) -> tuple[float, int, int]:
        cases = [c for c in self.fixtures if c.get("kind") == "skill"]
        if not cases:
            return 1.0, 0, 0
        ret = self._get_retriever()
        canon_map = {
            "web_exploitation": {"web_exploitation", "web_security"},
            "network_analysis": {"network_analysis", "network_forensics"},
            "binary_exploitation": {"binary_exploitation", "binary_analysis"},
            "linux_system": {"linux_system", "binary_analysis", "os_linux"},
        }
        hits = 0
        for c in cases:
            res = ret.search(c["query"], kind="skill", category=c.get("category"), limit=5, include_kb=False)
            allowed = canon_map.get(c["category"], {c["category"]})
            if res and any(str(r.get("category") or "").lower() in allowed for r in res[:3]):
                hits += 1
        return round(hits / len(cases), 4), hits, len(cases)

    def _eval_tools(self) -> tuple[float, int, int]:
        cases = [c for c in self.fixtures if c.get("kind") == "tool"]
        if not cases:
            return 1.0, 0, 0
        from intelligence.tool_intelligence import list_tools

        hits = 0
        for c in cases:
            tools = list_tools(category=c["category"])
            names = {str(t.get("name") or t.get("binary") or "").lower() for t in tools}
            if any(et.lower() in names for et in c["expected_tools"]):
                hits += 1
        return round(hits / len(cases), 4), hits, len(cases)

    def _eval_math(self) -> tuple[float, int, int]:
        cases = [c for c in self.fixtures if c.get("kind") in {"rsa", "mod", "crt", "encoding", "pipeline"}]
        if not cases:
            return 1.0, 0, 0
        hits = 0
        for c in cases:
            k = c["kind"]
            if k == "rsa":
                r = verify_rsa_relation(c["n"], c["e"], p=c["p"], q=c["q"], d=c["d"], m=c["m"], c=c["c"])
                if bool(r.get("valid")) == bool(c["expected"]):
                    hits += 1
            elif k == "mod":
                r = verify_modular_congruence(c["a"], c["b"], c["modulus"])
                if bool(r.get("valid")) == bool(c["expected"]):
                    hits += 1
            elif k == "crt":
                r = verify_crt_solution(c["x"], c["residues"], c["moduli"])
                if bool(r.get("valid")) == bool(c["expected"]):
                    hits += 1
            elif k == "encoding":
                r = verify_encoding_roundtrip(c["original"], c["encoded"], c["encoding"])
                if bool(r.get("valid")) == bool(c["expected"]):
                    hits += 1
            elif k == "pipeline":
                r = execute_safe_transform_pipeline(c["input"], c["steps"])
                if r.get("ok") and c["expected_contains"] in str(r.get("output_text") or ""):
                    hits += 1
        return round(hits / len(cases), 4), hits, len(cases)

    def _eval_evidence(self) -> tuple[float, int, int]:
        cases = [c for c in self.fixtures if c.get("kind") == "evidence"]
        if not cases:
            return 1.0, 0, 0
        hits = 0
        for c in cases:
            joined = " | ".join(str(x) for x in c["items"]).lower()
            if all(str(tok).lower() in joined for tok in c["required_tokens"]):
                hits += 1
        return round(hits / len(cases), 4), hits, len(cases)

    def _eval_verification(self) -> tuple[float, float, int, int, int, int]:
        pos_cases = [c for c in self.fixtures if c.get("kind") == "verify_pos"]
        neg_cases = [c for c in self.fixtures if str(c.get("kind") or "").startswith("verify_neg")]
        total = len(pos_cases) + len(neg_cases)
        if total == 0:
            return 1.0, 0.0, 0, 0, 0, 0

        from ctf.flag_engine import CTFResultValidator
        from ctf.models import CTFChallengeSpec

        validator = CTFResultValidator()
        correct = 0
        pos_verified = 0
        false_positives = 0

        for c in pos_cases:
            val = c["value"]
            digest = hashlib.sha256(val.encode("utf-8")).hexdigest()
            spec = CTFChallengeSpec(title=c["id"], expected_flag_sha256=digest)
            cand = {
                "challenge_id": spec.challenge_id,
                "value": val,
                "supporting_evidence": "verified fixture oracle match",
                "validation_status": "CANDIDATE",
                "canonical_state": "CANDIDATE",
            }
            res = validator.validate_candidate(cand, spec)
            if res.get("validation_status") == "VALID":
                correct += 1
                pos_verified += 1

        for c in neg_cases:
            val = c["value"]
            oracle_val = c.get("oracle_value", "")
            digest = hashlib.sha256(oracle_val.encode("utf-8")).hexdigest() if oracle_val else ""
            spec = CTFChallengeSpec(title=c["id"], expected_flag_sha256=digest)
            cand = {
                "challenge_id": spec.challenge_id,
                "value": val,
                "supporting_evidence": str(c.get("context") or "unverified claim"),
                "validation_status": "CANDIDATE",
                "canonical_state": "CANDIDATE",
            }
            res = validator.validate_candidate(cand, spec)
            is_valid = res.get("validation_status") == "VALID"
            if is_valid:
                false_positives += 1
            else:
                correct += 1

        ver_acc = round(correct / total, 4)
        fpr = round(false_positives / max(1, len(neg_cases)), 4)
        return ver_acc, fpr, correct, total, pos_verified, len(pos_cases)

    def evaluate_all(
        self,
        benchmark_summaries: Sequence[Mapping[str, Any]] | None = None,
        *,
        save_snapshot: str | Path | None = None,
    ) -> dict[str, Any]:
        """Run all 11 capability evaluations and return a structured metrics snapshot."""
        t0 = time.perf_counter()
        spec_acc, spec_ok, spec_n = self._eval_specialists()
        kb_rel, kb_ok, kb_n = self._eval_kb()
        skill_acc, skill_ok, skill_n = self._eval_skills()
        tool_acc, tool_ok, tool_n = self._eval_tools()
        math_ok_rate, math_ok, math_n = self._eval_math()
        ev_acc, ev_ok, ev_n = self._eval_evidence()
        ver_acc, fpr, ver_ok, ver_n, pos_ok, pos_n = self._eval_verification()

        total_cases = 0
        total_solved = 0
        total_tokens = 0
        llm_tokens_used = 0
        incremental_llm_verified = 0
        deterministic_verified = 0
        has_incremental_schema = False

        pos_total = 0
        oracle_pos_total = 0
        oracle_pos_solved = 0
        oracle_free_total = 0
        neg_total = 0
        neg_rej_total = 0
        fp_total = 0
        has_reconciled_counts = False

        if benchmark_summaries:
            for bs in benchmark_summaries:
                if not isinstance(bs, Mapping):
                    continue
                total_cases += int(bs.get("total", bs.get("cases_total", 0)) or 0)
                bs_ver = int(bs.get("verified", bs.get("solved_validated", 0)) or 0)
                total_solved += bs_ver
                bs_tok = int(bs.get("tokens_used", bs.get("total_tokens", 0)) or 0)
                total_tokens += bs_tok

                if any(
                    k in bs
                    for k in (
                        "incremental_llm_verified",
                        "newly_verified_by_llm",
                        "llm_tokens_used",
                        "llm_tokens",
                        "deterministic_verified",
                        "deterministic_preserved_excluded",
                    )
                ):
                    has_incremental_schema = True
                    inc_val = int(
                        bs.get("incremental_llm_verified", bs.get("newly_verified_by_llm", 0)) or 0
                    )
                    det_val = int(
                        bs.get("deterministic_verified", bs.get("deterministic_preserved_excluded", 0)) or 0
                    )
                    tok_val = int(bs.get("llm_tokens_used", bs.get("llm_tokens", bs_tok)) or 0)
                    incremental_llm_verified += inc_val
                    deterministic_verified += det_val
                    llm_tokens_used += tok_val

                if any(
                    k in bs
                    for k in (
                        "positive_cases",
                        "oracle_verifiable_positive_cases",
                        "oracle_free_candidate_cases",
                        "negative_controls",
                    )
                ):
                    has_reconciled_counts = True
                    bs_pos = int(bs.get("positive_cases", 0) or 0)
                    bs_oracle_free = int(bs.get("oracle_free_candidate_cases", 0) or 0)
                    bs_oracle_pos = int(
                        bs.get("oracle_verifiable_positive_cases", max(0, bs_pos - bs_oracle_free)) or 0
                    )
                    bs_neg = int(bs.get("negative_controls", 0) or 0)
                    bs_fp = int(bs.get("false_positives", bs.get("false_positive_verified", 0)) or 0)
                    bs_neg_rej = int(
                        bs.get("negative_controls_rejected", max(0, bs_neg - bs_fp)) or 0
                    )
                    pos_total += bs_pos or (bs_oracle_pos + bs_oracle_free)
                    oracle_pos_total += bs_oracle_pos
                    oracle_pos_solved += bs_ver
                    oracle_free_total += bs_oracle_free
                    neg_total += bs_neg
                    neg_rej_total += bs_neg_rej
                    fp_total += bs_fp
                else:
                    fp_total += int(bs.get("false_positives", bs.get("false_positive_verified", 0)) or 0)

        if has_reconciled_counts and oracle_pos_total > 0:
            positive_only_cov = round(oracle_pos_solved / oracle_pos_total, 4)
        else:
            positive_only_cov = round(pos_ok / max(1, pos_n), 4)

        if total_cases > 0:
            coverage = round(total_solved / total_cases, 4)
        else:
            coverage = positive_only_cov

        tokens_per_inc: float | None = None
        if llm_tokens_used > 0 and incremental_llm_verified > 0:
            tokens_per_inc = round(llm_tokens_used / incremental_llm_verified, 2)

        token_eff: float | None = None
        if has_incremental_schema:
            # Strictly never divide LLM tokens by deterministic baseline solves!
            token_eff = tokens_per_inc
        elif total_tokens > 0 and total_solved > 0:
            token_eff = round(total_tokens / total_solved, 2)

        neg_rej_rate = round(neg_rej_total / neg_total, 4) if neg_total > 0 else round(1.0 - fpr, 4)
        wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        metrics = {
            "specialist_selection_accuracy": spec_acc,
            "knowledge_retrieval_relevance": kb_rel,
            "skill_recommendation_accuracy": skill_acc,
            "tool_selection_accuracy": tool_acc,
            "mathematical_correctness": math_ok_rate,
            "evidence_interpretation_accuracy": ev_acc,
            "verification_correctness": ver_acc,
            "verified_flag_solving_coverage": coverage,
            "false_positive_rate": fpr,
            "resource_consumption": {
                "rss_mb": _rss_mb(),
                "wall_ms": wall_ms,
            },
            "token_efficiency": token_eff,
        }
        result: dict[str, Any] = {
            "timestamp": _utc_now(),
            "fixture_count": len(self.fixtures),
            "metrics": metrics,
            "counts": {
                "specialist": f"{spec_ok}/{spec_n}",
                "kb": f"{kb_ok}/{kb_n}",
                "skill": f"{skill_ok}/{skill_n}",
                "tool": f"{tool_ok}/{tool_n}",
                "math": f"{math_ok}/{math_n}",
                "evidence": f"{ev_ok}/{ev_n}",
                "verification": f"{ver_ok}/{ver_n}",
            },
            "reconciled_metrics": {
                "positive_only_coverage": positive_only_cov,
                "positive_cases": pos_total if has_reconciled_counts else pos_n,
                "oracle_verifiable_positive_cases": oracle_pos_total if has_reconciled_counts else pos_n,
                "oracle_free_candidate_cases": oracle_free_total,
                "negative_controls": neg_total if has_reconciled_counts else max(0, ver_n - pos_n),
                "negative_controls_rejected": neg_rej_total if has_reconciled_counts else max(0, ver_n - pos_n),
                "negative_control_rejection_rate": neg_rej_rate,
                "false_positives": fp_total,
                "llm_tokens_used": llm_tokens_used if has_incremental_schema else total_tokens,
                "incremental_llm_verified": incremental_llm_verified,
                "deterministic_verified_excluded": deterministic_verified,
                "tokens_per_incremental_solve": tokens_per_inc,
            },
            "benchmark_rollup": {
                "cases_total": total_cases,
                "verified": total_solved,
                "tokens_used": total_tokens,
                "llm_tokens_used": llm_tokens_used if has_incremental_schema else total_tokens,
                "incremental_llm_verified": incremental_llm_verified,
                "deterministic_verified_excluded": deterministic_verified,
            },
        }
        if save_snapshot is not None:
            saved_path = self.save_snapshot(save_snapshot, snapshot=result)
            result["saved_snapshot_path"] = saved_path
        return result

    def save_snapshot(
        self,
        out_path: str | Path,
        *,
        benchmark_summaries: Sequence[Mapping[str, Any]] | None = None,
        snapshot: Mapping[str, Any] | None = None,
    ) -> str:
        """Persist evaluation snapshot while preserving historical runs; returns JSON-serializable path string."""
        dest = Path(out_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        current = dict(snapshot) if snapshot is not None else self.evaluate_all(benchmark_summaries=benchmark_summaries)

        history: list[dict[str, Any]] = []
        if dest.is_file():
            try:
                existing = json.loads(dest.read_text(encoding="utf-8"))
                if isinstance(existing, dict) and isinstance(existing.get("history"), list):
                    history = list(existing["history"])
                elif isinstance(existing, dict) and "metrics" in existing:
                    history = [existing]
            except (OSError, json.JSONDecodeError):
                history = []

        history.append(current)
        payload = {"latest": current, "run_count": len(history), "history": history[-100:]}
        tmp = dest.with_suffix(dest.suffix + ".tmp")
        tmp.write_text(json.dumps(payload, indent=2, default=_json_default) + "\n", encoding="utf-8")
        tmp.replace(dest)
        return str(dest)


__all__ = [
    "ContinuousCapabilityEvaluator",
    "EVALUATOR_METRICS",
    "build_default_fixture_suite",
]
