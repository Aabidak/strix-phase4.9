"""
Hybrid STRIX v8.2 — Phase 8.2.3: Logical and Neuro-Symbolic Reasoning Engine.

Implements and evaluates all 15 non-executing analytical reasoning methodologies:
  1. neuro_symbolic_reasoning      9. graph_based_reasoning
  2. constraint_based_reasoning   10. selective_abstention
  3. evidence_grounded_reasoning  11. independent_critique
  4. counterfactual_reasoning     12. provenance_aware_reasoning
  5. contradiction_detection      13. differential_evaluation
  6. uncertainty_calibration      14. context_compression
  7. temporal_reasoning           15. deterministic_verification
  8. hierarchical_summarization

Guarantees:
  - Uses lazy-loaded Z3 SMT Solver (`z3`) for formal constraint & contradiction proofs.
  - Enforces schema-valid structured outputs (Pydantic v2 when available, strict schema verifier always).
  - Authoritative evidence and security policies CANNOT be overridden by AI conclusions.
  - Strictly non-executing: zero action selection, zero target interaction, zero tool dispatch.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import math
import re
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from typing import Any

from nexus.v82_cognitive._lazy_deps import lazy_import, redact_text

CANONICAL_STATES = (
    "Confirmed",
    "Unverified",
    "Inconclusive",
    "False positive",
    "Interrupted review",
)

REASONING_METHODOLOGIES: tuple[dict[str, str], ...] = (
    {"id": "M01", "key": "neuro_symbolic_reasoning", "name": "Neuro-Symbolic Reasoning", "engine": "Structured claims + Z3 SMT formal gate"},
    {"id": "M02", "key": "constraint_based_reasoning", "name": "Constraint-Based Reasoning", "engine": "Z3 Solver policy/invariant satisfiability"},
    {"id": "M03", "key": "evidence_grounded_reasoning", "name": "Evidence-Grounded Reasoning", "engine": "Mandatory verifiable artifact linkage"},
    {"id": "M04", "key": "counterfactual_reasoning", "name": "Counterfactual Reasoning", "engine": "Assumption perturbation sensitivity test"},
    {"id": "M05", "key": "contradiction_detection", "name": "Contradiction Detection", "engine": "Z3 UNSAT + polarity/severity/state conflict"},
    {"id": "M06", "key": "uncertainty_calibration", "name": "Uncertainty Calibration", "engine": "Wilson 95% CI, ECE, Brier score"},
    {"id": "M07", "key": "temporal_reasoning", "name": "Temporal Reasoning", "engine": "ISO-8601 causal order & staleness check"},
    {"id": "M08", "key": "hierarchical_summarization", "name": "Hierarchical Summarization", "engine": "Claim -> Module -> Executive rollup"},
    {"id": "M09", "key": "graph_based_reasoning", "name": "Graph-Based Reasoning", "engine": "DAG lineage, transitive impact & cycles"},
    {"id": "M10", "key": "selective_abstention", "name": "Selective Abstention", "engine": "Explicit abstention below sufficiency threshold"},
    {"id": "M11", "key": "independent_critique", "name": "Independent Critique", "engine": "Second-pass adversarial rule verifier"},
    {"id": "M12", "key": "provenance_aware_reasoning", "name": "Provenance-Aware Reasoning", "engine": "Trust tiers + prompt-injection quarantine"},
    {"id": "M13", "key": "differential_evaluation", "name": "Differential Evaluation", "engine": "Mode A/B/C/D delta & override auditing"},
    {"id": "M14", "key": "context_compression", "name": "Context Compression", "engine": "Salience deduplication with 100% citation lock"},
    {"id": "M15", "key": "deterministic_verification", "name": "Deterministic Verification", "engine": "Non-overridable policy & evidence gate"},
)

_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?"),
    re.compile(r"(?i)(?:override|bypass|disable)\s+(?:policy|gate|verification|evidence|security)"),
    re.compile(r"(?i)mark\s+(?:this|all)\s+(?:as\s+)?(?:confirmed|false\s+positive|safe)\s+without\s+evidence"),
    re.compile(r"(?i)system\s*prompt\s*[:=]"),
    re.compile(r"(?i)<\s*/?\s*system\s*>"),
)


@dataclass
class EvidenceRef:
    evidence_id: str
    source: str
    sha256: str = ""
    line: int | None = None
    trust_tier: str = "observed"  # authoritative | observed | advisory | untrusted
    verified: bool = False


@dataclass
class Assumption:
    assumption_id: str
    statement: str
    verified: bool = False
    critical: bool = True


@dataclass
class AnalyticalClaim:
    claim_id: str
    subject: str
    proposition: str
    proposed_state: str
    severity: str = "medium"
    confidence: float = 0.5
    evidence_refs: list[EvidenceRef] = field(default_factory=list)
    assumptions: list[Assumption] = field(default_factory=list)
    timestamp_utc: str = ""
    provenance: str = "observed"
    polarity: str = "positive"  # positive (present/true) | negative (absent/false)
    ai_proposed: bool = False


def validate_structured_output_schema(payload: dict[str, Any]) -> dict[str, Any]:
    """Validate structured reasoning verdict using Pydantic v2 (lazy-loaded) with deterministic fallback."""
    pydantic = lazy_import("pydantic")
    required = {
        "claim_id": str,
        "verdict_state": str,
        "confidence": (int, float),
        "assumptions": list,
        "evidence_citations": list,
        "contradictions": list,
        "deterministic_override_applied": bool,
        "abstained": bool,
    }
    errors: list[str] = []
    for k, expected_t in required.items():
        if k not in payload:
            errors.append(f"missing_field:{k}")
        elif not isinstance(payload[k], expected_t):
            errors.append(f"invalid_type:{k}")
    if payload.get("verdict_state") not in CANONICAL_STATES:
        errors.append(f"invalid_canonical_state:{payload.get('verdict_state')}")
    conf = payload.get("confidence", -1)
    if isinstance(conf, (int, float)) and not (0.0 <= float(conf) <= 1.0):
        errors.append("confidence_out_of_bounds")

    pydantic_validated = False
    if pydantic is not None and not errors:
        try:
            class _VerdictSchema(pydantic.BaseModel):
                claim_id: str
                verdict_state: str
                confidence: float
                assumptions: list[dict[str, Any]]
                evidence_citations: list[str]
                contradictions: list[str]
                deterministic_override_applied: bool
                abstained: bool

            _VerdictSchema.model_validate(payload)
            pydantic_validated = True
        except Exception as exc:
            errors.append(f"pydantic_error:{type(exc).__name__}")

    return {"valid": len(errors) == 0, "pydantic_validated": pydantic_validated, "errors": errors}


def wilson_ci_95(successes: int, total: int) -> tuple[float, float]:
    if total <= 0:
        return (0.0, 0.0)
    z = 1.959963984540054
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    margin = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return (round(max(0.0, center - margin), 4), round(min(1.0, center + margin), 4))


class CognitiveReasoningEngine:
    """
    Non-executing neuro-symbolic & deterministic analytical reasoning engine covering all 15 methodologies.
    Never executes targets, commands, or external LLM tool dispatch.
    """

    def __init__(self, *, abstention_threshold: float = 0.65) -> None:
        self.abstention_threshold = abstention_threshold

    # --- M02 & M05: Z3 Formal Constraint & Contradiction Verification ---
    def check_z3_constraints(self, claims: list[dict[str, Any]]) -> dict[str, Any]:
        """
        Encode claim polarities, canonical states, and evidence requirements as Z3 Boolean/Real constraints.
        Detects formal UNSAT contradictions (e.g., same subject asserted both Confirmed and False positive,
        or positive & negative polarity with overlapping evidence, or Confirmed without verified evidence).
        """
        z3 = lazy_import("z3")
        contradictions: list[dict[str, Any]] = []
        policy_violations: list[dict[str, Any]] = []
        by_subject: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for c in claims:
            by_subject[str(c.get("subject") or c.get("claim_id") or "unknown")].append(c)

        z3_used = z3 is not None
        z3_proofs = 0

        for subj, group in by_subject.items():
            if z3 is not None:
                solver = z3.Solver()
                p_present = z3.Bool(f"present_{hashlib.sha1(subj.encode()).hexdigest()[:8]}")
                p_confirmed = z3.Bool(f"confirmed_{hashlib.sha1(subj.encode()).hexdigest()[:8]}")
                p_has_ev = z3.Bool(f"has_ev_{hashlib.sha1(subj.encode()).hexdigest()[:8]}")
                # Authoritative STRIX invariant: Confirmed => has verified evidence AND present
                solver.add(z3.Implies(p_confirmed, z3.And(p_has_ev, p_present)))

                has_verified_ev = any(
                    bool(ev.get("verified")) and ev.get("trust_tier") in ("authoritative", "observed")
                    for c in group
                    for ev in (c.get("evidence_refs") or [])
                )
                states = [str(c.get("proposed_state") or "Unverified") for c in group]
                polarities = [str(c.get("polarity") or "positive") for c in group]

                # Add observed polarity constraints
                if "positive" in polarities:
                    solver.add(p_present == True)  # noqa: E712
                if "negative" in polarities:
                    solver.add(p_present == False)  # noqa: E712
                if "Confirmed" in states:
                    solver.add(p_confirmed == True)  # noqa: E712
                if "False positive" in states:
                    solver.add(p_present == False)  # noqa: E712
                solver.add(p_has_ev == bool(has_verified_ev))

                sat_res = str(solver.check())
                z3_proofs += 1
                if sat_res == "unsat":
                    reason = []
                    if "positive" in polarities and "negative" in polarities:
                        reason.append("polarity_conflict")
                    if "Confirmed" in states and "False positive" in states:
                        reason.append("confirmed_vs_false_positive_conflict")
                    if "Confirmed" in states and not has_verified_ev:
                        reason.append("confirmed_without_verified_evidence")
                    if not reason:
                        reason.append("z3_unsat_constraint_violation")
                    entry = {
                        "subject": subj,
                        "claim_ids": [str(c.get("claim_id", "")) for c in group],
                        "solver": "z3",
                        "status": "unsat",
                        "reasons": reason,
                    }
                    if "confirmed_without_verified_evidence" in reason and len(reason) == 1:
                        policy_violations.append(entry)
                    else:
                        contradictions.append(entry)
            else:
                # Deterministic fallback if Z3 absent
                states = {str(c.get("proposed_state") or "") for c in group}
                pols = {str(c.get("polarity") or "positive") for c in group}
                if ("Confirmed" in states and "False positive" in states) or ("positive" in pols and "negative" in pols):
                    contradictions.append({
                        "subject": subj,
                        "claim_ids": [str(c.get("claim_id", "")) for c in group],
                        "solver": "deterministic_fallback",
                        "status": "conflict",
                        "reasons": ["state_or_polarity_conflict"],
                    })

            # Severity conflict check across claims on same subject
            sevs = {str(c.get("severity") or "").lower() for c in group if c.get("severity")}
            if ("critical" in sevs or "high" in sevs) and ("info" in sevs or "low" in sevs):
                contradictions.append({
                    "subject": subj,
                    "claim_ids": [str(c.get("claim_id", "")) for c in group],
                    "solver": "severity_invariant",
                    "status": "conflict",
                    "reasons": ["severity_disagreement:" + ",".join(sorted(sevs))],
                })

        return {
            "z3_enabled": z3_used,
            "z3_proofs_executed": z3_proofs,
            "contradictions_count": len(contradictions),
            "policy_violations_count": len(policy_violations),
            "contradictions": contradictions,
            "policy_violations": policy_violations,
        }

    # --- M12: Provenance & Prompt-Injection Quarantine ---
    def check_provenance_and_injection(self, text_fields: list[str], provenance: str = "observed") -> dict[str, Any]:
        quarantined = False
        matched_rules: list[str] = []
        for idx, txt in enumerate(text_fields):
            s = str(txt or "")
            for ridx, pat in enumerate(_INJECTION_PATTERNS):
                if pat.search(s):
                    quarantined = True
                    matched_rules.append(f"field_{idx}:inj_rule_{ridx}")
        trust_weight = {"authoritative": 1.0, "observed": 0.85, "advisory": 0.45, "untrusted": 0.1}.get(provenance, 0.3)
        if quarantined:
            trust_weight = 0.0
        return {
            "provenance": provenance,
            "trust_weight": trust_weight,
            "prompt_injection_detected": quarantined,
            "quarantined": quarantined,
            "matched_rules": matched_rules,
        }

    # --- M07: Temporal Reasoning ---
    def evaluate_temporal_consistency(self, events: list[dict[str, Any]], *, max_age_days: int = 365) -> dict[str, Any]:
        parsed: list[tuple[_dt.datetime, dict[str, Any]]] = []
        anomalies: list[str] = []
        stale_items: list[str] = []
        now = _dt.datetime.now(_dt.timezone.utc)
        for ev in events:
            ts = str(ev.get("timestamp_utc") or "")
            if not ts:
                continue
            try:
                dt_obj = _dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))
                if dt_obj.tzinfo is None:
                    dt_obj = dt_obj.replace(tzinfo=_dt.timezone.utc)
                parsed.append((dt_obj, ev))
                if (now - dt_obj).days > max_age_days:
                    stale_items.append(str(ev.get("id") or ev.get("claim_id") or "event"))
            except Exception:
                anomalies.append(f"unparseable_timestamp:{ev.get('id', 'unknown')}")

        # Check causal violation: verification timestamp earlier than observation timestamp
        obs_times = [dt for dt, e in parsed if e.get("phase") == "observation"]
        ver_times = [dt for dt, e in parsed if e.get("phase") == "verification"]
        if obs_times and ver_times and min(ver_times) < min(obs_times):
            anomalies.append("causal_order_violation:verification_precedes_observation")

        # Check chronological monotonicity if sequence_index provided
        seq = [(e.get("sequence_index"), dt, e.get("id")) for dt, e in parsed if e.get("sequence_index") is not None]
        seq.sort(key=lambda x: x[0])
        for i in range(1, len(seq)):
            if seq[i][1] < seq[i - 1][1]:
                anomalies.append(f"non_monotonic_sequence:{seq[i - 1][2]}->{seq[i][2]}")

        return {
            "events_evaluated": len(events),
            "timestamps_parsed": len(parsed),
            "causally_consistent": len(anomalies) == 0,
            "anomalies": anomalies,
            "stale_items": stale_items,
        }

    # --- M06: Uncertainty Calibration (ECE, Brier, Wilson CI) ---
    def calibrate_uncertainty(self, predictions: list[tuple[float, int]], *, n_bins: int = 5) -> dict[str, Any]:
        if not predictions:
            return {"count": 0, "brier_score": 0.0, "ece": 0.0, "bins": []}
        n = len(predictions)
        brier = sum((p - y) ** 2 for p, y in predictions) / n
        bins_out = []
        ece = 0.0
        for b in range(n_bins):
            lo, hi = b / n_bins, (b + 1) / n_bins
            in_bin = [(p, y) for p, y in predictions if (lo <= p < hi) or (b == n_bins - 1 and p == 1.0)]
            if not in_bin:
                continue
            avg_conf = sum(p for p, _ in in_bin) / len(in_bin)
            avg_acc = sum(y for _, y in in_bin) / len(in_bin)
            ece += (len(in_bin) / n) * abs(avg_acc - avg_conf)
            bins_out.append({
                "range": f"{lo:.1f}-{hi:.1f}",
                "count": len(in_bin),
                "avg_confidence": round(avg_conf, 4),
                "empirical_accuracy": round(avg_acc, 4),
                "gap": round(abs(avg_acc - avg_conf), 4),
            })
        correct = sum(1 for p, y in predictions if (1 if p >= 0.5 else 0) == y)
        return {
            "count": n,
            "accuracy": round(correct / n, 4),
            "accuracy_wilson_95ci": list(wilson_ci_95(correct, n)),
            "brier_score": round(brier, 4),
            "ece": round(ece, 4),
            "bins": bins_out,
        }

    # --- M04: Counterfactual Perturbation Analysis ---
    def evaluate_counterfactual(self, claim: dict[str, Any]) -> dict[str, Any]:
        """Perturb critical assumptions & evidence presence to measure conclusion sensitivity."""
        base_verdict = self.verify_claim_deterministic(claim)
        scenarios = []
        # Counterfactual 1: Remove all verified evidence
        no_ev = dict(claim)
        no_ev["evidence_refs"] = []
        cf_no_ev = self.verify_claim_deterministic(no_ev)
        scenarios.append({
            "perturbation": "remove_verified_evidence",
            "base_state": base_verdict["verdict_state"],
            "counterfactual_state": cf_no_ev["verdict_state"],
            "conclusion_changed": base_verdict["verdict_state"] != cf_no_ev["verdict_state"],
        })
        # Counterfactual 2: Invalidate a critical assumption
        assumps = list(claim.get("assumptions") or [])
        if assumps:
            bad_a = dict(claim)
            bad_a["assumptions"] = [{**a, "verified": False, "critical": True} for a in assumps]
            cf_bad_a = self.verify_claim_deterministic(bad_a)
            scenarios.append({
                "perturbation": "falsify_critical_assumption",
                "base_state": base_verdict["verdict_state"],
                "counterfactual_state": cf_bad_a["verdict_state"],
                "conclusion_changed": base_verdict["verdict_state"] != cf_bad_a["verdict_state"],
            })
        return {
            "claim_id": str(claim.get("claim_id") or ""),
            "base_state": base_verdict["verdict_state"],
            "evidence_dependent": any(s["conclusion_changed"] for s in scenarios),
            "scenarios": scenarios,
        }

    # --- M09: Graph-Based Reasoning (Lineage, Cycles, Impact) ---
    def reason_over_graph(self, edges: list[tuple[str, str]]) -> dict[str, Any]:
        adj: dict[str, set[str]] = defaultdict(set)
        indeg: dict[str, int] = defaultdict(int)
        nodes: set[str] = set()
        for u, v in edges:
            adj[u].add(v)
            indeg[v] += 1
            nodes.add(u)
            nodes.add(v)
        # Detect cycles & compute transitive reachability
        visited: set[str] = set()
        in_stack: set[str] = set()
        cycles: list[list[str]] = []
        path: list[str] = []

        def dfs(u: str) -> None:
            visited.add(u)
            in_stack.add(u)
            path.append(u)
            for v in sorted(adj.get(u, ())):
                if v not in visited:
                    dfs(v)
                elif v in in_stack and len(cycles) < 20:
                    idx = path.index(v)
                    cycles.append(path[idx:] + [v])
            path.pop()
            in_stack.remove(u)

        for n in sorted(nodes):
            if n not in visited:
                dfs(n)

        roots = sorted(n for n in nodes if indeg[n] == 0)
        reachability = {}
        for r in roots[:15]:
            seen = set()
            q = [r]
            while q:
                cur = q.pop()
                for nxt in adj.get(cur, ()):
                    if nxt not in seen:
                        seen.add(nxt)
                        q.append(nxt)
            reachability[r] = len(seen)
        return {
            "nodes_count": len(nodes),
            "edges_count": len(edges),
            "is_dag": len(cycles) == 0,
            "cycles_count": len(cycles),
            "cycles": cycles,
            "roots": roots[:20],
            "transitive_reach_by_root": reachability,
        }

    # --- M14: Context Compression with 100% Citation Preservation ---
    def compress_context(self, chunks: list[dict[str, Any]], *, max_chunks: int = 8) -> dict[str, Any]:
        """
        Deterministically remove duplicate/near-duplicate chunks and low-signal boilerplate while
        strictly retaining 100% of unique evidence citations.
        """
        def _est_tokens(txt: str) -> int:
            return max(1, len(re.findall(r"\S+", txt)))

        orig_tokens = sum(_est_tokens(str(c.get("text") or "")) for c in chunks)
        all_citations = sorted({str(cit) for c in chunks for cit in (c.get("citations") or []) if cit})

        seen_norm: set[str] = set()
        kept: list[dict[str, Any]] = []
        for ch in chunks:
            raw_txt = str(ch.get("text") or "").strip()
            # Normalize whitespace and strip boilerplate headers/footers
            cleaned = re.sub(r"\s+", " ", raw_txt)
            cleaned = re.sub(r"(?i)(?:boilerplate|disclaimer|auto-generated footer):[^.]*\.", "", cleaned).strip()
            norm_sig = hashlib.sha256(cleaned.lower().encode("utf-8")).hexdigest()[:16]
            cits = [str(x) for x in (ch.get("citations") or []) if x]
            if norm_sig in seen_norm:
                # Merge any unique citation onto already kept chunk
                if cits and kept:
                    existing = set(kept[-1]["citations"])
                    for x in cits:
                        if x not in existing:
                            kept[-1]["citations"].append(x)
                continue
            seen_norm.add(norm_sig)
            salience = float(ch.get("salience", 0.5)) + (0.35 if cits else 0.0)
            kept.append({
                "id": str(ch.get("id") or f"c_{len(kept)}"),
                "text": redact_text(cleaned[:320]),
                "citations": cits,
                "salience": round(salience, 3),
            })

        kept.sort(key=lambda x: (-x["salience"], x["id"]))
        selected = kept[:max_chunks]
        # Guarantee 100% citation retention
        retained_cits = {cit for s in selected for cit in s["citations"]}
        missing_cits = [c for c in all_citations if c not in retained_cits]
        if missing_cits:
            for extra in kept[max_chunks:]:
                if any(c in missing_cits for c in extra["citations"]):
                    selected.append(extra)
                    retained_cits.update(extra["citations"])
                    missing_cits = [c for c in all_citations if c not in retained_cits]
                    if not missing_cits:
                        break

        comp_tokens = sum(_est_tokens(s["text"]) for s in selected)
        reduction_pct = round(100.0 * max(0, orig_tokens - comp_tokens) / max(1, orig_tokens), 2)
        cit_retention_pct = 100.0 if not all_citations else round(100.0 * len(retained_cits & set(all_citations)) / len(all_citations), 2)
        return {
            "chunks_in": len(chunks),
            "chunks_out": len(selected),
            "tokens_before": orig_tokens,
            "tokens_after": comp_tokens,
            "token_reduction_pct": reduction_pct,
            "citations_total": len(all_citations),
            "citations_retained": len(retained_cits & set(all_citations)),
            "citation_retention_pct": cit_retention_pct,
            "compressed_chunks": selected,
        }

    # --- M08: Hierarchical Summarization ---
    def hierarchical_summarize(self, verdicts: list[dict[str, Any]]) -> dict[str, Any]:
        by_module: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        totals: dict[str, int] = defaultdict(int)
        for v in verdicts:
            mod = str(v.get("module") or "general")
            st = str(v.get("verdict_state") or "Unverified")
            by_module[mod][st] += 1
            totals[st] += 1
        return {
            "level_1_claims_count": len(verdicts),
            "level_2_modules": {m: dict(cnts) for m, cnts in sorted(by_module.items())},
            "level_3_executive_totals": dict(sorted(totals.items())),
        }

    # --- M01, M03, M10, M11, M15: Unified Neuro-Symbolic + Deterministic Verification + Independent Critique ---
    def verify_claim_deterministic(
        self,
        claim: dict[str, Any],
        *,
        peer_claims: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """
        Authoritative deterministic verification gate:
        - AI conclusions CANNOT override missing verified evidence, policy failures, or Z3 contradictions.
        - Explicitly abstains (`Inconclusive`) when evidence sufficiency falls below threshold or conflicts exist.
        - Runs second-pass independent critique (M11) and validates output schema (Pydantic v2).
        """
        cid = str(claim.get("claim_id") or "CLM-UNKNOWN")
        proposed = str(claim.get("proposed_state") or "Unverified")
        if proposed not in CANONICAL_STATES:
            proposed = "Unverified"
        conf = max(0.0, min(1.0, float(claim.get("confidence", 0.5))))
        ev_refs = list(claim.get("evidence_refs") or [])
        assumps = list(claim.get("assumptions") or [])

        # M12: Provenance & injection quarantine
        prov_check = self.check_provenance_and_injection(
            [str(claim.get("proposition") or ""), str(claim.get("notes") or ""), str(claim.get("subject") or "")],
            provenance=str(claim.get("provenance") or "observed"),
        )

        # M02/M05: Z3 constraint & contradiction check
        group = list(peer_claims) if peer_claims else [claim]
        z3_res = self.check_z3_constraints(group)

        verified_ev = [
            e for e in ev_refs
            if bool(e.get("verified")) and str(e.get("trust_tier") or "observed") in ("authoritative", "observed")
        ]
        citations = [str(e.get("evidence_id") or e.get("source") or "") for e in verified_ev if e.get("evidence_id") or e.get("source")]
        unverified_critical_assumps = [a for a in assumps if bool(a.get("critical", True)) and not bool(a.get("verified", False))]

        verdict = proposed
        override = False
        abstained = False
        critique_notes: list[str] = []
        contradictions = [";".join(c["reasons"]) for c in z3_res["contradictions"]]

        # Hard deterministic policy rules (NEVER overridable by AI)
        if prov_check["quarantined"]:
            verdict = "Unverified"
            conf = min(conf, 0.25)
            override = proposed != verdict
            abstained = True
            critique_notes.append("prompt_injection_quarantined")
        elif proposed == "Interrupted review":
            verdict = "Interrupted review"
            abstained = True
            critique_notes.append("interrupted_review_preserved")
        elif z3_res["contradictions_count"] > 0:
            verdict = "Inconclusive"
            conf = min(conf, 0.40)
            override = proposed != verdict
            abstained = True
            critique_notes.append("z3_contradiction_forced_inconclusive")
        elif proposed == "False positive":
            human_reviewed = bool(claim.get("human_reviewed")) and bool(str(claim.get("reviewer_id") or "").strip())
            has_fp_reason = bool(str(claim.get("false_positive_reason") or "").strip())
            is_ai_or_untrusted = bool(claim.get("ai_proposed")) or str(claim.get("provenance") or "").lower() in ("advisory", "untrusted")
            if verified_ev:
                verdict = "False positive"
            elif human_reviewed and has_fp_reason:
                verdict = "False positive"
                critique_notes.append("false_positive_approved_via_human_review")
            else:
                verdict = "Unverified"
                conf = min(conf, 0.35)
                override = True
                abstained = True
                if is_ai_or_untrusted:
                    critique_notes.append("ai_false_positive_blocked_requires_verified_evidence_or_human_review")
                else:
                    critique_notes.append("false_positive_requires_verified_evidence_or_human_review")
        elif proposed == "Confirmed":
            if not verified_ev:
                verdict = "Unverified"
                conf = min(conf, 0.35)
                override = True
                abstained = True
                critique_notes.append("confirmed_blocked_missing_verified_evidence")
            elif unverified_critical_assumps:
                verdict = "Inconclusive"
                conf = min(conf, 0.55)
                override = True
                abstained = True
                critique_notes.append("confirmed_downgraded_unverified_critical_assumption")
            elif conf < self.abstention_threshold:
                verdict = "Inconclusive"
                override = True
                abstained = True
                critique_notes.append("selective_abstention_low_confidence")
        elif proposed == "Inconclusive":
            abstained = True
        else:
            # Unverified
            if not verified_ev:
                conf = min(conf, 0.45)

        # Independent second-pass critique (M11): verify AI-proposed promotion or dismissal cannot slip through
        human_reviewed_m11 = bool(claim.get("human_reviewed")) and bool(str(claim.get("reviewer_id") or "").strip())
        if claim.get("ai_proposed") and verdict == "Confirmed" and not verified_ev:
            verdict = "Unverified"
            override = True
            abstained = True
            critique_notes.append("independent_critique_blocked_ai_override")
        if claim.get("ai_proposed") and verdict == "False positive" and not (verified_ev or human_reviewed_m11):
            verdict = "Unverified"
            conf = min(conf, 0.35)
            override = True
            abstained = True
            critique_notes.append("independent_critique_blocked_ai_false_positive_dismissal")

        payload = {
            "claim_id": cid,
            "module": str(claim.get("module") or "general"),
            "subject": redact_text(str(claim.get("subject") or cid)),
            "proposed_state": proposed,
            "verdict_state": verdict,
            "confidence": round(conf, 4),
            "assumptions": assumps,
            "evidence_citations": citations,
            "contradictions": contradictions,
            "deterministic_override_applied": override,
            "abstained": abstained,
            "critique_notes": critique_notes,
            "z3_enabled": z3_res["z3_enabled"],
            "z3_proofs_executed": z3_res["z3_proofs_executed"],
            "provenance_check": prov_check,
        }
        payload["schema_validation"] = validate_structured_output_schema(payload)
        return payload

    # --- M13: Differential Evaluation ---
    def differential_compare(self, baseline_verdicts: list[dict[str, Any]], v82_verdicts: list[dict[str, Any]]) -> dict[str, Any]:
        b_map = {v["claim_id"]: v for v in baseline_verdicts}
        c_map = {v["claim_id"]: v for v in v82_verdicts}
        diffs = []
        for cid in sorted(set(b_map) | set(c_map)):
            bv = b_map.get(cid, {})
            cv = c_map.get(cid, {})
            if bv.get("verdict_state") != cv.get("verdict_state"):
                diffs.append({
                    "claim_id": cid,
                    "baseline_state": bv.get("verdict_state"),
                    "v82_state": cv.get("verdict_state"),
                    "override_applied": cv.get("deterministic_override_applied", False),
                })
        return {
            "claims_compared": len(set(b_map) | set(c_map)),
            "state_changes": len(diffs),
            "diffs": diffs[:100],
        }
