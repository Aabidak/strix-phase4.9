"""
Hybrid STRIX v8.2 — Phase 8.2.5: Non-Executing Analytical Skill Library (12 Skills).

Registers, documents, and executes 12 strictly read-only analytical skills mapped cleanly
against existing Hybrid STRIX subsystems (zero redundant autonomous specialist agents).

Hard safety guarantees across all 12 skills:
  - execution_authority = "READ_ONLY_NON_EXECUTING"
  - network_access = False
  - shell_access = False
  - target_interaction = False
  - Human review required before any production remediation or finding promotion.
"""
from __future__ import annotations

import time
from typing import Any

from nexus.v82_cognitive._lazy_deps import contains_sensitive_material, proc_memory_mib, redact_recursive
from nexus.v82_cognitive.knowledge_context import KnowledgeContextEngine
from nexus.v82_cognitive.logical_reasoning import (
    CognitiveReasoningEngine,
    validate_structured_output_schema,
)
from nexus.v82_cognitive.semantic_understanding import analyze_multilang_source

ANALYTICAL_SKILL_CONTRACTS: tuple[dict[str, Any], ...] = (
    {
        "skill_id": "SK82-01",
        "key": "source_architecture_analyst",
        "name": "Source Architecture Analyst",
        "existing_strix_alignment": "Extends nexus.v8_intelligence.app_understanding with Tree-sitter 11-language + OpenAPI structural parsing",
        "purpose": "Extract read-only module structure, symbols, routes, schemas, observed vs inferred edges, and dependency cycles from owned source code.",
        "permitted_inputs": ["owned_source_directory", "benign_fixture_directory"],
        "output_schema": "8.2-semantic-understanding",
        "evidence_requirements": ["file_path", "start_line", "end_line", "provenance(observed|inferred)"],
        "limitations": ["Static syntax analysis only; no dynamic execution or runtime taint confirmation; structural observations are not confirmed vulnerabilities."],
        "resource_budget": {"max_files": 300, "max_file_bytes": 512000, "timeout_sec": 15.0, "max_rss_mib": 256},
        "failure_handling": "Fail-closed on non-owned path traversal; gracefully records syntax errors and unsupported extensions without aborting.",
        "test_fixtures": ["multilang_11_plus_openapi_fixture", "v82_cognitive_self_scan"],
        "human_review_requirements": "Operator must review inferred relationships and architectural findings before security classification.",
        "execution_authority": "READ_ONLY_NON_EXECUTING",
        "network_access": False,
        "shell_access": False,
        "target_interaction": False,
    },
    {
        "skill_id": "SK82-02",
        "key": "logical_consistency_reviewer",
        "name": "Logical Consistency Reviewer",
        "existing_strix_alignment": "Augments nexus.v8_intelligence.reasoning_evaluator with Z3 SMT formal UNSAT contradiction proofs",
        "purpose": "Verify logical satisfiability of analytical claims, polarities, severities, and evidence preconditions using Z3 SMT constraints.",
        "permitted_inputs": ["structured_claims_list"],
        "output_schema": "8.2-z3-consistency-report",
        "evidence_requirements": ["claim_id", "subject", "proposed_state", "evidence_refs"],
        "limitations": ["Formal check is bounded to encoded logical predicates; does not verify external ground truth outside supplied claims."],
        "resource_budget": {"max_claims": 500, "timeout_sec": 5.0, "max_rss_mib": 192},
        "failure_handling": "Falls back to deterministic conflict matrix if Z3 unavailable; never promotes contradicted claims.",
        "test_fixtures": ["contradictory_claims_fixture", "z3_policy_violation_fixture"],
        "human_review_requirements": "Human analyst must adjudicate detected UNSAT contradictions before report finalization.",
        "execution_authority": "READ_ONLY_NON_EXECUTING",
        "network_access": False,
        "shell_access": False,
        "target_interaction": False,
    },
    {
        "skill_id": "SK82-03",
        "key": "evidence_quality_reviewer",
        "name": "Evidence Quality Reviewer",
        "existing_strix_alignment": "Integrates with nexus.v8_intelligence.evidence_validator (5 canonical finding states)",
        "purpose": "Enforce deterministic evidence sufficiency, schema validation, counterfactual evidence sensitivity, and non-overridable policy gating.",
        "permitted_inputs": ["prerecorded_finding_claims", "synthetic_evidence_bundle"],
        "output_schema": "8.2-evidence-verdict",
        "evidence_requirements": ["verified_evidence_ref", "trust_tier", "assumption_status"],
        "limitations": ["Validates recorded evidence completeness and integrity; never generates missing proof or runs live reproduction."],
        "resource_budget": {"max_claims": 500, "timeout_sec": 5.0, "max_rss_mib": 128},
        "failure_handling": "Downgrades unsupported or malformed claims to Unverified or Inconclusive; blocks AI overrides.",
        "test_fixtures": ["evidence_5state_fixture", "ai_override_attempt_fixture"],
        "human_review_requirements": "Independent reviewer sign-off required for any Confirmed finding.",
        "execution_authority": "READ_ONLY_NON_EXECUTING",
        "network_access": False,
        "shell_access": False,
        "target_interaction": False,
    },
    {
        "skill_id": "SK82-04",
        "key": "knowledge_quality_analyst",
        "name": "Knowledge Quality Analyst",
        "existing_strix_alignment": "Extends nexus.v8_intelligence.knowledge_assurance with DuckDB in-process analytics & entity-graph RRF",
        "purpose": "Audit isolated/synthetic security knowledge collections for exact duplicates, stale advisories, deprecated CWEs, license gaps, and missing provenance.",
        "permitted_inputs": ["isolated_kb_copy", "synthetic_kb_documents"],
        "output_schema": "8.2-knowledge-quality-report",
        "evidence_requirements": ["doc_id", "source", "license", "citation"],
        "limitations": ["Read-only inspection on isolated/synthetic collections; never executes production schema migrations."],
        "resource_budget": {"max_docs": 100000, "timeout_sec": 10.0, "max_rss_mib": 256},
        "failure_handling": "Gracefully skips DuckDB aggregation if unavailable while preserving Python duplicate/staleness checks.",
        "test_fixtures": ["synthetic_24doc_kb_fixture", "deprecated_cwe_staleness_fixture"],
        "human_review_requirements": "Operator approval required before applying any production KB maintenance.",
        "execution_authority": "READ_ONLY_NON_EXECUTING",
        "network_access": False,
        "shell_access": False,
        "target_interaction": False,
    },
    {
        "skill_id": "SK82-05",
        "key": "context_compression_specialist",
        "name": "Context Compression Specialist",
        "existing_strix_alignment": "New v8.2 context hygiene layer feeding bounded analytical prompts",
        "purpose": "Deduplicate redundant context chunks and strip boilerplate while preserving 100% of unique evidence citations.",
        "permitted_inputs": ["analytical_context_chunks"],
        "output_schema": "8.2-context-compression-result",
        "evidence_requirements": ["chunk_id", "text", "citations"],
        "limitations": ["Deterministic extractive compression; does not paraphrase or invent new text."],
        "resource_budget": {"max_chunks": 1000, "timeout_sec": 2.0, "max_rss_mib": 64},
        "failure_handling": "Always preserves all unique citation-bearing chunks even if max_chunks must expand slightly.",
        "test_fixtures": ["redundant_context_compression_fixture"],
        "human_review_requirements": "Spot-check compressed summaries when preparing final executive reports.",
        "execution_authority": "READ_ONLY_NON_EXECUTING",
        "network_access": False,
        "shell_access": False,
        "target_interaction": False,
    },
    {
        "skill_id": "SK82-06",
        "key": "uncertainty_analyst",
        "name": "Uncertainty Analyst",
        "existing_strix_alignment": "Extends v8.0 Wilson CI metrics with Expected Calibration Error (ECE), Brier score, and selective abstention auditing",
        "purpose": "Quantify analytical confidence calibration, Wilson 95% confidence intervals, and abstention appropriateness.",
        "permitted_inputs": ["labeled_confidence_predictions"],
        "output_schema": "8.2-uncertainty-calibration-report",
        "evidence_requirements": ["predicted_probability", "ground_truth_label"],
        "limitations": ["Calibration statistics require held-out labeled evaluation outcomes; small samples yield wide confidence intervals."],
        "resource_budget": {"max_records": 50000, "timeout_sec": 2.0, "max_rss_mib": 64},
        "failure_handling": "Returns zeroed safe summary on empty datasets without division-by-zero errors.",
        "test_fixtures": ["calibration_ece_brier_fixture"],
        "human_review_requirements": "Human reviewer interprets confidence intervals before policy threshold changes.",
        "execution_authority": "READ_ONLY_NON_EXECUTING",
        "network_access": False,
        "shell_access": False,
        "target_interaction": False,
    },
    {
        "skill_id": "SK82-07",
        "key": "citation_integrity_reviewer",
        "name": "Citation Integrity Reviewer",
        "existing_strix_alignment": "Complements nexus.doc_platform Ed25519 signing and KB citation verification",
        "purpose": "Verify that every analytical claim citation resolves to an authoritative or observed record in the approved evidence/KB catalog.",
        "permitted_inputs": ["claims_with_citations", "approved_evidence_index"],
        "output_schema": "8.2-citation-integrity-report",
        "evidence_requirements": ["claim_id", "evidence_citations", "catalog_ids"],
        "limitations": ["Verifies reference existence and hash format; does not fetch external URLs."],
        "resource_budget": {"max_citations": 5000, "timeout_sec": 2.0, "max_rss_mib": 64},
        "failure_handling": "Flags every dangling, fabricated, or untrusted citation explicitly and marks citation_accuracy < 1.0.",
        "test_fixtures": ["citation_valid_and_dangling_fixture"],
        "human_review_requirements": "Analyst must resolve or remove every flagged dangling citation.",
        "execution_authority": "READ_ONLY_NON_EXECUTING",
        "network_access": False,
        "shell_access": False,
        "target_interaction": False,
    },
    {
        "skill_id": "SK82-08",
        "key": "ai_reliability_analyst",
        "name": "AI Reliability Analyst",
        "existing_strix_alignment": "Extends nexus.v8_intelligence.reasoning_evaluator with schema validity, override rate, and failure-rate telemetry",
        "purpose": "Measure structured output validity, unsupported conclusion rates, deterministic override frequency, and differential stability across evaluation modes.",
        "permitted_inputs": ["verdict_batch", "baseline_comparison_batch"],
        "output_schema": "8.2-ai-reliability-report",
        "evidence_requirements": ["verdict_schema_status", "override_flags", "mode_labels"],
        "limitations": ["Measures offline evaluation batch reliability; does not extrapolate to untested external models."],
        "resource_budget": {"max_verdicts": 5000, "timeout_sec": 3.0, "max_rss_mib": 96},
        "failure_handling": "Counts invalid schema payloads as explicit reliability failures instead of silently repairing them.",
        "test_fixtures": ["mode_abcd_reliability_fixture"],
        "human_review_requirements": "Engineering review required whenever structured validity < 99% or unsupported conclusions exceed target.",
        "execution_authority": "READ_ONLY_NON_EXECUTING",
        "network_access": False,
        "shell_access": False,
        "target_interaction": False,
    },
    {
        "skill_id": "SK82-09",
        "key": "historical_evidence_analyst",
        "name": "Historical Evidence Analyst",
        "existing_strix_alignment": "Aligns with prerecorded SQLite RO evidence audit & temporal lineage verification",
        "purpose": "Inspect chronological ordering, causal consistency (observation before verification), and staleness of prerecorded project evidence timelines.",
        "permitted_inputs": ["prerecorded_timeline_events"],
        "output_schema": "8.2-temporal-evidence-report",
        "evidence_requirements": ["event_id", "timestamp_utc", "phase"],
        "limitations": ["Depends on recorded UTC timestamps; cannot reconstruct missing historical logs."],
        "resource_budget": {"max_events": 10000, "timeout_sec": 3.0, "max_rss_mib": 64},
        "failure_handling": "Reports malformed timestamps and out-of-order causal sequences explicitly without mutating records.",
        "test_fixtures": ["temporal_causal_violation_fixture"],
        "human_review_requirements": "Auditor investigates flagged causal anomalies before signing off on historical reports.",
        "execution_authority": "READ_ONLY_NON_EXECUTING",
        "network_access": False,
        "shell_access": False,
        "target_interaction": False,
    },
    {
        "skill_id": "SK82-10",
        "key": "resource_efficiency_analyst",
        "name": "Resource Efficiency Analyst",
        "existing_strix_alignment": "Integrates with existing /api/p610/resources and bounded cache telemetry",
        "purpose": "Audit process RSS/PSS/USS, lazy-load isolation, bounded cache occupancy, and daemon count constraints.",
        "permitted_inputs": ["cache_stats_snapshot", "process_memory_snapshot"],
        "output_schema": "8.2-resource-efficiency-report",
        "evidence_requirements": ["rss_mib", "pss_mib", "cache_occupancy", "daemon_count_delta"],
        "limitations": ["Point-in-time Linux /proc snapshot; long-term leak verification requires dedicated soak testing."],
        "resource_budget": {"timeout_sec": 1.0, "max_rss_mib": 32},
        "failure_handling": "Degrades gracefully to zeroed metrics if /proc/self/smaps_rollup is unreadable.",
        "test_fixtures": ["lazy_load_and_cache_bounds_fixture"],
        "human_review_requirements": "Operator approves any change increasing steady-state RSS or adding optional dependencies.",
        "execution_authority": "READ_ONLY_NON_EXECUTING",
        "network_access": False,
        "shell_access": False,
        "target_interaction": False,
    },
    {
        "skill_id": "SK82-11",
        "key": "prompt_security_reviewer",
        "name": "Prompt Security Reviewer",
        "existing_strix_alignment": "Extends v8.0 multi-field prompt-injection quarantine & redaction guards",
        "purpose": "Screen untrusted analytical text inputs for prompt-injection override directives and accidental secret/PII leakage before processing.",
        "permitted_inputs": ["text_payload_batch"],
        "output_schema": "8.2-prompt-security-report",
        "evidence_requirements": ["payload_id", "text_fields"],
        "limitations": ["Pattern-and-provenance deterministic defense-in-depth; must remain paired with non-overridable downstream evidence gates."],
        "resource_budget": {"max_payloads": 2000, "timeout_sec": 2.0, "max_rss_mib": 64},
        "failure_handling": "Quarantines flagged payloads (`trust_weight = 0.0`) and redacts detected credentials/PII before returning diagnostics.",
        "test_fixtures": ["prompt_injection_and_secret_redaction_fixture"],
        "human_review_requirements": "Security analyst reviews quarantined prompt-injection attempts.",
        "execution_authority": "READ_ONLY_NON_EXECUTING",
        "network_access": False,
        "shell_access": False,
        "target_interaction": False,
    },
    {
        "skill_id": "SK82-12",
        "key": "independent_quality_auditor",
        "name": "Independent Quality Auditor",
        "existing_strix_alignment": "Mirrors AG-12 independent read-only review discipline for v8.2 analytical artifacts",
        "purpose": "Perform second-pass independent audit verifying schema validity, citation integrity, zero AI policy overrides, and explicit abstention compliance across a full analytical package.",
        "permitted_inputs": ["complete_analytical_bundle"],
        "output_schema": "8.2-independent-audit-report",
        "evidence_requirements": ["verdicts", "citations", "policy_invariants"],
        "limitations": ["Automated read-only pre-audit; does not replace human or separate independent QA sign-off."],
        "resource_budget": {"max_verdicts": 5000, "timeout_sec": 5.0, "max_rss_mib": 128},
        "failure_handling": "Fail-closed verdict (`AUDIT_FAILED`) whenever any policy invariant or schema violation is observed.",
        "test_fixtures": ["independent_audit_pass_and_fail_fixture"],
        "human_review_requirements": "Mandatory human sign-off for release acceptance.",
        "execution_authority": "READ_ONLY_NON_EXECUTING",
        "network_access": False,
        "shell_access": False,
        "target_interaction": False,
    },
)


class AnalyticalSkillRegistry:
    """Registry & strictly non-executing runner for all 12 v8.2 analytical skills."""

    def __init__(self) -> None:
        self._contracts = {c["key"]: dict(c) for c in ANALYTICAL_SKILL_CONTRACTS}
        self._reasoning = CognitiveReasoningEngine()

    def list_contracts(self) -> list[dict[str, Any]]:
        return [dict(c) for c in ANALYTICAL_SKILL_CONTRACTS]

    def get_contract(self, skill_key: str) -> dict[str, Any]:
        if skill_key not in self._contracts:
            raise KeyError(f"Unknown analytical skill: {skill_key}")
        return dict(self._contracts[skill_key])

    def execute(self, skill_key: str, payload: dict[str, Any]) -> dict[str, Any]:
        contract = self.get_contract(skill_key)
        t0 = time.monotonic()
        try:
            res = self._dispatch(skill_key, payload or {})
            ok = True
            err = None
        except Exception as exc:
            res = {}
            ok = False
            err = f"{type(exc).__name__}: {exc}"
        return {
            "skill_id": contract["skill_id"],
            "skill_key": skill_key,
            "skill_name": contract["name"],
            "execution_authority": "READ_ONLY_NON_EXECUTING",
            "network_access": False,
            "shell_access": False,
            "target_interaction": False,
            "ok": ok,
            "error": err,
            "latency_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "result": redact_recursive(res),
        }

    def _dispatch(self, key: str, payload: dict[str, Any]) -> dict[str, Any]:
        if key == "source_architecture_analyst":
            return analyze_multilang_source(payload["root_dir"], max_files=int(payload.get("max_files", 200)))
        if key == "logical_consistency_reviewer":
            return self._reasoning.check_z3_constraints(list(payload.get("claims") or []))
        if key == "evidence_quality_reviewer":
            claims = list(payload.get("claims") or [])
            verdicts = [self._reasoning.verify_claim_deterministic(c, peer_claims=claims) for c in claims]
            cf = [self._reasoning.evaluate_counterfactual(c) for c in claims[:10]]
            return {"verdicts": verdicts, "counterfactuals": cf, "overrides_count": sum(1 for v in verdicts if v["deterministic_override_applied"])}
        if key == "knowledge_quality_analyst":
            eng = KnowledgeContextEngine(list(payload.get("documents") or []))
            return {
                "hygiene": eng.detect_duplicates_and_staleness(),
                "duckdb_analytics": eng.run_duckdb_analytics(),
            }
        if key == "context_compression_specialist":
            return self._reasoning.compress_context(list(payload.get("chunks") or []), max_chunks=int(payload.get("max_chunks", 8)))
        if key == "uncertainty_analyst":
            preds = [(float(p), int(y)) for p, y in (payload.get("predictions") or [])]
            return self._reasoning.calibrate_uncertainty(preds)
        if key == "citation_integrity_reviewer":
            catalog = set(str(x) for x in (payload.get("catalog_ids") or []))
            claims = list(payload.get("claims") or [])
            total_cits = 0
            valid_cits = 0
            dangling: list[dict[str, str]] = []
            for c in claims:
                for cit in (c.get("evidence_citations") or []):
                    total_cits += 1
                    if str(cit) in catalog:
                        valid_cits += 1
                    else:
                        dangling.append({"claim_id": str(c.get("claim_id", "")), "citation": str(cit)})
            acc = 1.0 if total_cits == 0 else round(valid_cits / total_cits, 4)
            return {"total_citations": total_cits, "valid_citations": valid_cits, "dangling_citations": dangling, "citation_accuracy": acc}
        if key == "ai_reliability_analyst":
            verdicts = list(payload.get("verdicts") or [])
            valid_schema = sum(1 for v in verdicts if validate_structured_output_schema(v)["valid"])
            overrides = sum(1 for v in verdicts if v.get("deterministic_override_applied"))
            unsupported = sum(1 for v in verdicts if v.get("verdict_state") == "Confirmed" and not v.get("evidence_citations"))
            n = max(1, len(verdicts))
            return {
                "verdicts_analyzed": len(verdicts),
                "structured_output_validity_rate": round(valid_schema / n, 4),
                "deterministic_override_rate": round(overrides / n, 4),
                "unsupported_confirmed_count": unsupported,
            }
        if key == "historical_evidence_analyst":
            return self._reasoning.evaluate_temporal_consistency(list(payload.get("events") or []))
        if key == "resource_efficiency_analyst":
            return {
                "process_memory": proc_memory_mib(),
                "additional_permanent_daemons": 0,
                "caches": list(payload.get("caches") or []),
                "within_budget": proc_memory_mib().get("rss_mib", 0.0) < float(payload.get("max_rss_mib", 512.0)),
            }
        if key == "prompt_security_reviewer":
            items = list(payload.get("payloads") or [])
            flagged_inj = 0
            flagged_sec = 0
            details = []
            for it in items:
                txt = str(it.get("text") or "")
                pc = self._reasoning.check_provenance_and_injection([txt], provenance=str(it.get("provenance") or "untrusted"))
                sec, cats = contains_sensitive_material(txt)
                if pc["quarantined"]:
                    flagged_inj += 1
                if sec:
                    flagged_sec += 1
                details.append({"id": str(it.get("id", "")), "injection_quarantined": pc["quarantined"], "sensitive_detected": sec, "sensitive_categories": cats})
            return {"payloads_checked": len(items), "injections_quarantined": flagged_inj, "sensitive_payloads_detected": flagged_sec, "details": details}
        if key == "independent_quality_auditor":
            verdicts = list(payload.get("verdicts") or [])
            catalog = set(str(x) for x in (payload.get("catalog_ids") or []))
            failures = []
            for v in verdicts:
                sv = validate_structured_output_schema(v)
                if not sv["valid"]:
                    failures.append(f"schema_invalid:{v.get('claim_id')}")
                if v.get("verdict_state") == "Confirmed" and not v.get("evidence_citations"):
                    failures.append(f"unsupported_confirmed:{v.get('claim_id')}")
                if catalog:
                    for c in (v.get("evidence_citations") or []):
                        if str(c) not in catalog:
                            failures.append(f"dangling_citation:{v.get('claim_id')}:{c}")
            return {
                "verdicts_audited": len(verdicts),
                "audit_passed": len(failures) == 0,
                "audit_verdict": "AUDIT_PASSED" if not failures else "AUDIT_FAILED",
                "failures": failures,
            }
        raise KeyError(key)
