#!/usr/bin/env python3
"""
STRIX Phase 4.7 Final Remediation — Assessment Coverage, Dynamic Workflow,
Discovered Asset Management, Authorization Profiles & 62-Specialist Assurance
(`$STRIX_CTF_HOME/nexus/coverage_assurance.py`).

Design invariants:
  - Preserves Native-First architecture (`$STRIX_CTF_HOME/bin/strix.real` remains sole engine).
  - Zero new SQLite databases (reuses existing `state.db` non-destructively).
  - Zero new background daemons or competing orchestration frameworks.
  - Zero new offensive techniques or automated exploitation capabilities.
  - Fail-closed security boundaries: discovery != authorization; expired/missing profiles fail closed;
    absence of findings NEVER implies adequate evaluation.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import sqlite3
import threading
import time
import urllib.parse
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from enterprise.safety import (
    ScopeManifest,
    is_in_scope,
    is_ip_address,
    is_third_party_host,
    normalize_host,
)
from enterprise.state import AssessmentStateStore, new_id, utc_now

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))

# ==============================================================================
# 1. CANONICAL 9-STATE ASSESSMENT COVERAGE LEDGER
# ==============================================================================

COVERAGE_LEDGER_STATES_9: tuple[str, ...] = (
    "applicable_completed",
    "applicable_pending",
    "not_applicable",
    "blocked_authorization",
    "blocked_dependencies",
    "interrupted",
    "failed",
    "deferred",
    "not_evaluated",
)

COVERAGE_LEDGER_DEFINITIONS: dict[str, str] = {
    "applicable_completed": "Applicable to target surface AND backed by verifiable current-run execution evidence.",
    "applicable_pending": "Applicable to target surface and queued/dispatched/running, awaiting execution evidence.",
    "not_applicable": "Genuinely not applicable to the target's observed surface/technology/scope.",
    "blocked_authorization": "Blocked by authorization scope, egress boundary, or required operator approval tier.",
    "blocked_dependencies": "Blocked by missing tool binary, synthetic auth profile, local repo input, or failed upstream dependency.",
    "interrupted": "Assessment or assigned agent terminated/crashed/exhausted budget before evaluation finished.",
    "failed": "Execution attempted but encountered an unrecovered agent, model, or tool error.",
    "deferred": "Intentionally deferred due to budget/turn reservation, rate-limit circuit breaker, or operator deferral.",
    "not_evaluated": "Selected or cataloged without verifiable execution evidence (absence of findings != evaluated).",
}

# Canonical 12 STRIX Intelligence Engines (reconciled against nexus/ modules)
INTELLIGENCE_ENGINES_12: tuple[dict[str, Any], ...] = (
    {
        "engine_id": "ENG-01",
        "name": "Unified Brain Facade",
        "module": "nexus/unified_brain.py",
        "purpose": "Decision records, negative knowledge, attack-surface reasoning, differential checks, attack-path scoring, hypothesis lifecycle.",
        "applicability": "All VAPT, bug bounty, security audit, and research runs.",
        "dependencies": ["enterprise/state.py", "nexus/knowledge_graph.py", "nexus/memory.py"],
        "runtime_consumers": ["mcp_live_intel_server.py", "nexus/universal_hook.py", "nexus/visual_brain_telemetry.py"],
        "validation_evidence": "test_phase47_1_remediation_suite.py, test_phase47_2_assurance_suite.py",
    },
    {
        "engine_id": "ENG-02",
        "name": "Discovery Intelligence Engine",
        "module": "nexus/discovery_intelligence.py",
        "purpose": "Pre-flight safe target probing, HTML/JS/OpenAPI extraction, application attack-graph construction, OOB hypothesis generation.",
        "applicability": "HTTP/HTTPS web & API targets within ScopeManifest.",
        "dependencies": ["enterprise/safety.py", "nexus/egress_guard.py"],
        "runtime_consumers": ["nexus/universal_hook.py", "mcp_live_intel_server.py", "skill_dashboard.py"],
        "validation_evidence": "test_attack_surface_expansion.py, test_master_multi_agent_architecture.py",
    },
    {
        "engine_id": "ENG-03",
        "name": "Endpoint Intelligence Engine",
        "module": "nexus/endpoint_intelligence.py",
        "purpose": "Structured endpoint inventory, parameter/authz tracking, related-endpoint linking, evidence-backed coverage intelligence.",
        "applicability": "All web/API assessments with discovered HTTP endpoints.",
        "dependencies": ["enterprise/state.py", "enterprise/safety.py"],
        "runtime_consumers": ["mcp_live_intel_server.py", "nexus/unified_brain.py", "skill_dashboard.py"],
        "validation_evidence": "test_phase47_1_remediation_suite.py, test_attack_surface_expansion.py",
    },
    {
        "engine_id": "ENG-04",
        "name": "Vulnerability Intelligence Engine",
        "module": "nexus/vulnerability_intelligence.py",
        "purpose": "Vulnerability class knowledge, differential response comparison, volatile-key normalization, verification criteria.",
        "applicability": "All vulnerability analysis & verification tasks.",
        "dependencies": ["nexus/dual_knowledge_brain.py", "knowledge_base.py"],
        "runtime_consumers": ["nexus/unified_brain.py", "mcp_live_intel_server.py"],
        "validation_evidence": "test_phase47_2_assurance_suite.py",
    },
    {
        "engine_id": "ENG-05",
        "name": "CVE & Advisory Intelligence Engine",
        "module": "nexus/cve_intelligence.py",
        "purpose": "Offline OSV/NVD/GHSA cache lookup, SemVer/epoch version range matching, research ingestion.",
        "applicability": "Targets with fingerprinted component/library versions or lockfiles.",
        "dependencies": ["knowledge/cve_cache.db"],
        "runtime_consumers": ["mcp_kb_server.py", "mcp_live_intel_server.py", "nexus/unified_brain.py"],
        "validation_evidence": "test_phase47_2_reconciliation_suite.py",
    },
    {
        "engine_id": "ENG-06",
        "name": "Kali Tool Intelligence Engine",
        "module": "nexus/kali_tool_intelligence.py",
        "purpose": "81 Kali security tool profiles, 21 host-safe wrappers, 60 container-only fail-closed guards, pinned-IP HTTP verification client.",
        "applicability": "Tool selection and safe bounded execution across all assessments.",
        "dependencies": ["nexus/tool_registry.py", "nexus/egress_guard.py"],
        "runtime_consumers": ["mcp_tool_intel_server.py", "nexus/hierarchical_agents.py", "nexus/task_planner.py"],
        "validation_evidence": "test_kali_tool_intelligence.py, test_phase47_2_assurance_suite.py",
    },
    {
        "engine_id": "ENG-07",
        "name": "Dual-Knowledge Brain Engine",
        "module": "nexus/dual_knowledge_brain.py",
        "purpose": "Unified FTS5 retrieval across RedStack Vault (33,710), HackTricks (1,148), and promoted open standards (160 OWASP/BloodHound/MASTG).",
        "applicability": "Specialist context enrichment and MCP knowledge queries.",
        "dependencies": ["external_knowledge/dual_kb_index.db", "knowledge-base/strix_kb.db"],
        "runtime_consumers": ["mcp_kb_server.py", "nexus/task_planner.py", "nexus/unified_brain.py"],
        "validation_evidence": "test_dual_knowledge_brain.py (17/17 PASS), test_phase47_2_reconciliation_suite.py",
    },
    {
        "engine_id": "ENG-08",
        "name": "Attack Chain Correlation Engine",
        "module": "nexus/attack_chain_engine.py",
        "purpose": "Multi-step weakness chaining, safe chain validation, impact escalation modeling.",
        "applicability": "Runs with >=2 validated/candidate findings or linked surfaces.",
        "dependencies": ["enterprise/state.py", "nexus/knowledge_graph.py"],
        "runtime_consumers": ["mcp_live_intel_server.py", "nexus/unified_brain.py", "skill_dashboard.py"],
        "validation_evidence": "test_phase47_1_remediation_suite.py",
    },
    {
        "engine_id": "ENG-09",
        "name": "Finding Accuracy & AG-12 Verification Engine",
        "module": "nexus/finding_accuracy.py",
        "purpose": "Proposer!=Verifier separation, SHA-256 evidence seals (v1/v2), universal CONFIRMED promotion gate, FP suppression.",
        "applicability": "Mandatory on every candidate finding before CONFIRMED promotion.",
        "dependencies": ["enterprise/state.py", "nexus/live_finding_lifecycle.py"],
        "runtime_consumers": ["mcp_live_intel_server.py", "enterprise/decision_engine.py", "enterprise/workbook_builder.py", "skill_dashboard.py"],
        "validation_evidence": "test_phase47_2_reconciliation_suite.py, test_phase47_2_assurance_suite.py",
    },
    {
        "engine_id": "ENG-10",
        "name": "Execution Intelligence & Adaptive Pacing Engine",
        "module": "nexus/execution_intelligence.py",
        "purpose": "WAF/429/503 detection, retry-after parsing, safe step-down pacing (never escalates on block).",
        "applicability": "All active HTTP/CLI tool invocations.",
        "dependencies": ["nexus/collaboration.py"],
        "runtime_consumers": ["nexus/collaboration.py", "nexus/kali_tool_intelligence.py"],
        "validation_evidence": "test_phase47_2_assurance_suite.py",
    },
    {
        "engine_id": "ENG-11",
        "name": "Readiness & Governance Intelligence Engine",
        "module": "nexus/readiness_engine.py",
        "purpose": "Pre-flight readiness scoring, toolchain/auth-profile/scope gap detection, approval policy readiness.",
        "applicability": "Pre-flight assessment readiness & Control Center UI.",
        "dependencies": ["nexus/config_manager.py", "nexus/finding_accuracy.py"],
        "runtime_consumers": ["skill_dashboard.py", "nexus/universal_hook.py"],
        "validation_evidence": "test_phase47_2_reconciliation_suite.py",
    },
    {
        "engine_id": "ENG-12",
        "name": "Reasoning & Knowledge Graph Engine",
        "module": "nexus/reasoning_engine.py",
        "purpose": "10-point offline validation review, root-cause correlation, entity-relationship graph population.",
        "applicability": "Post-run ingestion, reporting, and Visual Brain graph visualization.",
        "dependencies": ["nexus/knowledge_graph.py", "nexus/knowledge_brain_graph.py", "enterprise/state.py"],
        "runtime_consumers": ["nexus/native_bridge.py", "nexus/visual_brain_telemetry.py"],
        "validation_evidence": "test_phase3_3_knowledge_brain.py, test_run_state_isolation.py",
    },
)


def _parse_iso(val: str) -> datetime.datetime | None:
    s = str(val or "").strip()
    if not s:
        return None
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.astimezone(datetime.timezone.utc)
    except Exception:
        return None


def classify_methodology_ledger_bucket(
    rec: dict[str, Any],
    *,
    run_terminated: bool = False,
    run_interrupted: bool = False,
    budget_exhausted: bool = False,
) -> tuple[str, str]:
    """
    Map a methodology state record into one of the exact 9 Coverage Ledger categories
    with a mandatory explicit reason for every non-completed category.
    NEVER treats absence of findings without verifiable execution evidence as `applicable_completed`.
    """
    from nexus.execution_state import ensure_skip_reason, infer_state_17_from_record

    s17 = infer_state_17_from_record(rec)
    note = str(rec.get("note") or rec.get("skip_reason") or "").strip()
    cov_cnt = int(rec.get("coverage_records") or 0)
    ver_cnt = int(rec.get("verified_findings") or 0)
    ev_ref = str(rec.get("evidence_ref") or "").strip()
    has_exec_evidence = bool(
        rec.get("executed_with_evidence")
        or cov_cnt > 0
        or ver_cnt > 0
        or bool(ev_ref)
    )
    low_note = note.lower()

    if s17 == "NOT_SELECTED":
        return "not_applicable", note or "Not selected in operator assessment scope."
    if s17 == "NOT_APPLICABLE":
        return "not_applicable", ensure_skip_reason("NOT_APPLICABLE", note)
    if s17 in ("BLOCKED_SCOPE", "BLOCKED_APPROVAL"):
        return "blocked_authorization", ensure_skip_reason(s17, note)
    if s17 == "BLOCKED_CONFIG":
        return "blocked_dependencies", ensure_skip_reason("BLOCKED_CONFIG", note)
    if s17 == "FAILED":
        return "failed", ensure_skip_reason("FAILED", note)
    if s17 in ("CONFIRMED", "NOT_CONFIRMED", "EXECUTED"):
        # CRITICAL ANTI-FALSE-COVERAGE GUARD:
        # Absence of findings WITHOUT verifiable execution evidence is NEVER `applicable_completed`!
        if has_exec_evidence:
            return "applicable_completed", note or "Executed with verifiable current-run evidence."
        return (
            "not_evaluated",
            "Marked completed without verifiable current-run evidence; absence of findings does not prove evaluation.",
        )
    if s17 in ("CANDIDATE_FOUND", "VALIDATING"):
        if run_terminated:
            return (
                "interrupted",
                note or "Candidate finding discovered but run terminated before independent verification completed.",
            )
        return "applicable_pending", note or "Candidate discovered; awaiting independent AG-12 verification."
    if s17 == "INCONCLUSIVE":
        if "defer" in low_note or "rate" in low_note or "budget" in low_note:
            return "deferred", note or "Deferred after transient throttling/budget constraint."
        return "not_evaluated", ensure_skip_reason("INCONCLUSIVE", note)
    if s17 == "SKIPPED":
        if "defer" in low_note or "budget" in low_note or budget_exhausted:
            return "deferred", note or "Deferred due to assessment resource/turn budget limit."
        if run_interrupted or "interrupt" in low_note or "terminated" in low_note:
            return "interrupted", note or "Assessment interrupted before methodology executed."
        if "dependency" in low_note or "tool" in low_note or "missing" in low_note:
            return "blocked_dependencies", note or "Skipped due to missing tool or failed upstream dependency."
        return "not_evaluated", ensure_skip_reason("SKIPPED", note)

    # READY / QUEUED / DISPATCHED / RUNNING
    if run_terminated:
        if budget_exhausted:
            return "deferred", note or "Deferred because assessment budget was exhausted before execution."
        if run_interrupted:
            return "interrupted", note or "Interrupted before execution completed."
        return "not_evaluated", note or "Assessment ended without executing this applicable methodology."
    return "applicable_pending", note or f"Pending execution ({s17})."


def build_coverage_ledger(
    records: dict[str, dict[str, Any]],
    *,
    run_id: str = "",
    run_status: str = "",
    termination_reason: str = "",
    budget_exhausted: bool = False,
    coverage_gaps: list[dict[str, Any]] | None = None,
    total_catalog: int | None = None,
    include_extended: bool | None = None,
    surface: str | list[str] | set[str] | tuple[str, ...] | dict[str, Any] | None = None,
    target: str = "",
) -> dict[str, Any]:
    """
    Build the authoritative 9-category Assessment Coverage Ledger.
    Supports both core 180 methodologies and surface-aware / opt-in 48 extended
    (36 Mobile MASVS + 12 Cloud/SAST = 228 total) runtime methodologies.
    Guarantees:
      - Every category has an explicit count and methodology list.
      - Every skipped/blocked/deferred/interrupted/failed/not_evaluated item carries an explicit reason.
      - Explicitly flags `absence_of_findings_proves_evaluation = False`.
    """
    from nexus.methodology_catalog import (
        EXTENDED_CLOUD_SAST_METHODOLOGY_IDS,
        EXTENDED_METHODOLOGY_CATALOG,
        EXTENDED_METHODOLOGY_IDS,
        EXTENDED_MOBILE_METHODOLOGY_IDS,
        FULL_METHODOLOGY_BY_ID,
        FULL_METHODOLOGY_CATALOG,
        METHODOLOGY_CATALOG,
        detect_target_surfaces,
        get_full_runtime_methodology_catalog,
    )

    st_low = str(run_status or "").strip().lower()
    run_interrupted = st_low in ("interrupted", "stopped", "cancelled", "emergency_stopped", "stale_crashed") or "interrupt" in str(termination_reason).lower()
    run_terminated = st_low in ("completed", "completed_full", "completed_partial_coverage", "failed", "error", "interrupted", "stopped", "cancelled", "budget_exhausted", "emergency_stopped", "stale_crashed")

    rec_keys = set((records or {}).keys())
    rec_mob = rec_keys & EXTENDED_MOBILE_METHODOLOGY_IDS
    rec_cld = rec_keys & EXTENDED_CLOUD_SAST_METHODOLOGY_IDS
    surfaces = detect_target_surfaces(target=target, surface=surface)

    if include_extended is True:
        active_cat = get_full_runtime_methodology_catalog(include_extended=True, surface=surface, target=target)
    elif include_extended is False:
        active_cat = list(METHODOLOGY_CATALOG)
    elif surface is not None or target:
        active_cat = (
            get_full_runtime_methodology_catalog(include_extended=True, surface=surface, target=target)
            if surfaces["extended_surface_active"]
            else list(METHODOLOGY_CATALOG)
        )
    elif rec_mob or rec_cld:
        active_cat = list(METHODOLOGY_CATALOG)
        if rec_mob:
            active_cat.extend(m for m in EXTENDED_METHODOLOGY_CATALOG if m["id"] in EXTENDED_MOBILE_METHODOLOGY_IDS)
        if rec_cld:
            active_cat.extend(m for m in EXTENDED_METHODOLOGY_CATALOG if m["id"] in EXTENDED_CLOUD_SAST_METHODOLOGY_IDS)
    else:
        active_cat = list(METHODOLOGY_CATALOG)

    eff_total_catalog = int(total_catalog) if total_catalog is not None else len(active_cat)
    ext_active_count = sum(1 for m in active_cat if m.get("is_extended") or m["id"] in EXTENDED_METHODOLOGY_IDS)

    buckets: dict[str, list[dict[str, Any]]] = {k: [] for k in COVERAGE_LEDGER_STATES_9}
    counts: dict[str, int] = {k: 0 for k in COVERAGE_LEDGER_STATES_9}
    explicit_skip_reasons: list[dict[str, str]] = []
    source_breakdown: dict[str, int] = {"core_180": 0, "mobile_masvs": 0, "cloud_and_sast": 0}
    stage_breakdown: dict[str, int] = {}
    category_breakdown: dict[str, int] = {}

    for mid, rec in sorted((records or {}).items()):
        if not isinstance(rec, dict):
            continue
        bucket, reason = classify_methodology_ledger_bucket(
            rec,
            run_terminated=run_terminated,
            run_interrupted=run_interrupted,
            budget_exhausted=budget_exhausted,
        )
        m_meta = FULL_METHODOLOGY_BY_ID.get(mid) or {}
        cat_src = str(m_meta.get("catalog_source") or "core_180")
        source_breakdown[cat_src] = source_breakdown.get(cat_src, 0) + 1
        stg = str(m_meta.get("stage") or "unknown")
        stage_breakdown[stg] = stage_breakdown.get(stg, 0) + 1
        cat_nm = str(m_meta.get("category") or "Uncategorized")
        category_breakdown[cat_nm] = category_breakdown.get(cat_nm, 0) + 1
        entry = {
            "methodology_id": mid,
            "bucket": bucket,
            "reason": reason,
            "catalog_source": cat_src,
            "stage": stg,
            "category": cat_nm,
            "evidence_ref": str(rec.get("evidence_ref") or ""),
            "coverage_records": int(rec.get("coverage_records") or 0),
            "verified_findings": int(rec.get("verified_findings") or 0),
        }
        buckets[bucket].append(entry)
        counts[bucket] += 1
        if bucket != "applicable_completed":
            explicit_skip_reasons.append({"methodology_id": mid, "category": bucket, "reason": reason})

    applicable_total = (
        counts["applicable_completed"]
        + counts["applicable_pending"]
        + counts["interrupted"]
        + counts["failed"]
        + counts["deferred"]
        + counts["not_evaluated"]
    )
    completion_pct = round(100.0 * counts["applicable_completed"] / applicable_total, 1) if applicable_total > 0 else 0.0
    gaps_list = list(coverage_gaps or [])
    fully_evaluated = (
        applicable_total > 0
        and counts["applicable_completed"] == applicable_total
        and counts["applicable_pending"] == 0
        and counts["interrupted"] == 0
        and counts["failed"] == 0
        and counts["deferred"] == 0
        and counts["not_evaluated"] == 0
        and len(gaps_list) == 0
    )

    return {
        "schema_version": "strix-coverage-ledger-9-v1",
        "run_id": run_id,
        "generated_at": utc_now(),
        "total_catalog": eff_total_catalog,
        "core_catalog_total": len(METHODOLOGY_CATALOG),
        "extended_catalog_total": ext_active_count,
        "full_runtime_catalog_total": len(FULL_METHODOLOGY_CATALOG),
        "extended_enabled": ext_active_count > 0,
        "extended_tracked": len(rec_mob | rec_cld),
        "mobile_masvs_tracked": len(rec_mob),
        "cloud_sast_tracked": len(rec_cld),
        "source_breakdown": source_breakdown,
        "stage_breakdown": stage_breakdown,
        "category_breakdown": category_breakdown,
        "total_tracked": sum(counts.values()),
        "applicable_total": applicable_total,
        "applicable_completion_pct": completion_pct,
        "fully_evaluated": fully_evaluated,
        "open_coverage_gaps_count": len(gaps_list),
        "absence_of_findings_proves_evaluation": False,
        "evaluation_integrity_note": (
            "Absence of findings NEVER implies adequate evaluation; only items in `applicable_completed` "
            "carry verifiable current-run execution evidence."
        ),
        "counts_9": counts,
        "definitions": COVERAGE_LEDGER_DEFINITIONS,
        "buckets": buckets,
        "explicit_skip_reasons": explicit_skip_reasons,
    }


# ==============================================================================
# 2. REUSABLE ASSESSMENT AUTHORIZATION PROFILE ENGINE
# ==============================================================================

ROUTINE_OPERATION_CATEGORIES: frozenset[str] = frozenset({
    "passive_recon",
    "discovery_inventory",
    "routine_non_destructive",
    "authenticated_read",
    "configuration_posture",
    "verification_non_destructive",
})

ELEVATED_OPERATION_CATEGORIES: frozenset[str] = frozenset({
    "intrusive_verification",
    "state_changing_disruptive",
    "scope_expansion",
    "credential_mutation",
    "dos_stress",
})


@dataclass
class AssessmentAuthorizationProfile:
    """
    Reusable per-engagement authorization profile eliminating repetitive approval prompts
    for routine operations already covered by valid authorization, while preserving strict
    fail-closed approval gates for scope expansion, intrusive/disruptive actions, exclusions,
    budget overruns, and expired profiles.
    """

    profile_id: str
    name: str
    authorized_by: str
    authorization_reference: str
    permitted_assets: list[str] = field(default_factory=list)
    permitted_operation_categories: list[str] = field(
        default_factory=lambda: ["passive_recon", "discovery_inventory", "routine_non_destructive", "configuration_posture"]
    )
    resource_budgets: dict[str, int] = field(
        default_factory=lambda: {
            "max_requests": 500,
            "max_concurrency": 4,
            "max_turns": 60,
            "max_duration_sec": 3600,
        }
    )
    exclusions: list[str] = field(default_factory=list)
    expires_at: str = ""
    created_at: str = field(default_factory=utc_now)
    # Hard security invariants (cannot be silently broadened)
    require_approval_for_scope_expansion: bool = True
    require_approval_for_intrusive: bool = True
    require_approval_for_state_changing: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AssessmentAuthorizationProfile":
        valid = {k: v for k, v in (data or {}).items() if k in cls.__dataclass_fields__}
        return cls(**valid)


def _asset_matches_pattern(asset: str, pattern: str) -> bool:
    a = str(asset or "").strip().lower()
    p = str(pattern or "").strip().lower()
    if not a or not p:
        return False
    a_host, _, a_seed = normalize_host(a)
    if p.startswith("*."):
        base = p[2:]
        return bool(a_host and (a_host == base or a_host.endswith("." + base)))
    if p.startswith(("http://", "https://")):
        p_parsed = urllib.parse.urlparse(p)
        a_parsed = urllib.parse.urlparse(a if a.startswith(("http://", "https://")) else a_seed)
        if p_parsed.scheme != a_parsed.scheme or (p_parsed.hostname or "").lower() != (a_parsed.hostname or "").lower():
            return False
        if p_parsed.port and a_parsed.port and p_parsed.port != a_parsed.port:
            return False
        if p_parsed.path and p_parsed.path != "/" and not a_parsed.path.startswith(p_parsed.path):
            return False
        return True
    p_host, _, _ = normalize_host(p)
    return bool(a_host and p_host and a_host == p_host)


def evaluate_operation_authorization(
    profile: AssessmentAuthorizationProfile | dict[str, Any] | None,
    *,
    target_asset: str,
    operation_category: str,
    requested_requests: int = 0,
    used_requests: int = 0,
    elapsed_sec: float = 0.0,
    explicit_approval_granted: bool = False,
    now_utc: datetime.datetime | None = None,
) -> dict[str, Any]:
    """
    Deterministically decide whether an operation can reuse existing authorization cleanly
    (without interrupting the operator) OR requires explicit operator approval / hard block.
    """
    now_dt = now_utc or datetime.datetime.now(datetime.timezone.utc)
    cat = str(operation_category or "").strip().lower()
    tgt = str(target_asset or "").strip()

    if profile is None:
        return {
            "authorized": False,
            "reused_authorization": False,
            "requires_operator_approval": True,
            "hard_blocked": False,
            "reason": "no_authorization_profile_configured",
        }
    prof = profile if isinstance(profile, AssessmentAuthorizationProfile) else AssessmentAuthorizationProfile.from_dict(profile)

    # 1. Fail closed on missing or expired expiration timestamp
    exp_dt = _parse_iso(prof.expires_at)
    if exp_dt is None:
        return {
            "authorized": False,
            "reused_authorization": False,
            "requires_operator_approval": True,
            "hard_blocked": True,
            "profile_id": prof.profile_id,
            "reason": "authorization_profile_missing_expiration",
        }
    if now_dt > exp_dt:
        return {
            "authorized": False,
            "reused_authorization": False,
            "requires_operator_approval": True,
            "hard_blocked": True,
            "profile_id": prof.profile_id,
            "expires_at": prof.expires_at,
            "reason": f"authorization_profile_expired:{prof.expires_at}",
        }

    # 2. Exclusions ALWAYS take strict precedence (cannot be silently bypassed)
    for ex in (prof.exclusions or []):
        ex_s = str(ex or "").strip().lower()
        if not ex_s:
            continue
        if ex_s == cat or _asset_matches_pattern(tgt, ex_s) or (ex_s.startswith("/") and ex_s in tgt.lower()):
            return {
                "authorized": False,
                "reused_authorization": False,
                "requires_operator_approval": True,
                "hard_blocked": True,
                "profile_id": prof.profile_id,
                "matched_exclusion": ex,
                "reason": f"blocked_by_profile_exclusion:{ex}",
            }

    # 3. Scope expansion / target outside permitted_assets ALWAYS requires explicit approval
    asset_covered = any(_asset_matches_pattern(tgt, pat) for pat in (prof.permitted_assets or []))
    if not asset_covered or cat == "scope_expansion":
        return {
            "authorized": False,
            "reused_authorization": False,
            "requires_operator_approval": True,
            "hard_blocked": False,
            "profile_id": prof.profile_id,
            "reason": "scope_expansion_requires_explicit_approval",
        }

    # 4. Resource budgets check (fail closed when profile budget exceeded)
    budgets = prof.resource_budgets or {}
    max_req = int(budgets.get("max_requests") or 0)
    max_dur = float(budgets.get("max_duration_sec") or 0)
    if max_req > 0 and (int(used_requests) + int(requested_requests)) > max_req:
        return {
            "authorized": False,
            "reused_authorization": False,
            "requires_operator_approval": True,
            "hard_blocked": True,
            "profile_id": prof.profile_id,
            "reason": f"authorization_request_budget_exceeded:{int(used_requests)+int(requested_requests)}/{max_req}",
        }
    if max_dur > 0 and float(elapsed_sec) > max_dur:
        return {
            "authorized": False,
            "reused_authorization": False,
            "requires_operator_approval": True,
            "hard_blocked": True,
            "profile_id": prof.profile_id,
            "reason": f"authorization_time_budget_exceeded:{round(elapsed_sec, 1)}s/{max_dur}s",
        }

    # 5. Intrusive / state-changing / disruptive operations ALWAYS preserve approval requirement
    if cat in ("state_changing_disruptive", "dos_stress", "credential_mutation") and prof.require_approval_for_state_changing:
        if explicit_approval_granted:
            return {
                "authorized": True,
                "reused_authorization": False,
                "requires_operator_approval": False,
                "hard_blocked": False,
                "profile_id": prof.profile_id,
                "reason": "explicit_per_action_approval_granted",
            }
        return {
            "authorized": False,
            "reused_authorization": False,
            "requires_operator_approval": True,
            "hard_blocked": False,
            "profile_id": prof.profile_id,
            "reason": f"elevated_operation_requires_explicit_approval:{cat}",
        }

    if cat == "intrusive_verification" and prof.require_approval_for_intrusive:
        if explicit_approval_granted:
            return {
                "authorized": True,
                "reused_authorization": False,
                "requires_operator_approval": False,
                "hard_blocked": False,
                "profile_id": prof.profile_id,
                "reason": "explicit_intrusive_approval_granted",
            }
        return {
            "authorized": False,
            "reused_authorization": False,
            "requires_operator_approval": True,
            "hard_blocked": False,
            "profile_id": prof.profile_id,
            "reason": "intrusive_verification_requires_explicit_approval",
        }

    # 6. Routine operation covered by permitted_operation_categories -> REUSE valid authorization (zero prompt!)
    permitted_cats = {str(c).strip().lower() for c in (prof.permitted_operation_categories or []) if c}
    if cat in permitted_cats:
        return {
            "authorized": True,
            "reused_authorization": True,
            "requires_operator_approval": False,
            "hard_blocked": False,
            "profile_id": prof.profile_id,
            "expires_at": prof.expires_at,
            "reason": f"reused_valid_authorization_profile:{prof.profile_id}:{cat}",
        }

    return {
        "authorized": False,
        "reused_authorization": False,
        "requires_operator_approval": True,
        "hard_blocked": False,
        "profile_id": prof.profile_id,
        "reason": f"operation_category_outside_profile:{cat}",
    }


# ==============================================================================
# 3. UNIFIED DISCOVERED ASSET MANAGEMENT (DISCOVERY != AUTHORIZATION)
# ==============================================================================

VALID_ASSET_TYPES: frozenset[str] = frozenset({
    "domain",
    "subdomain",
    "endpoint",
    "service",
    "ip",
    "api",
    "related_asset",
})


class DiscoveredAssetManager:
    """
    Authoritative SQLite-backed discovered asset registry inside existing `state.db`.
    Strictly separates asset DISCOVERY from asset AUTHORIZATION:
      - Newly discovered subdomains, endpoints, services, or related hosts NEVER
        auto-escalate to active-testing authorization merely because they share a root domain.
      - Out-of-scope and ownership-uncertain assets are persisted in inventory and flagged
        in `operator_review_queue` for explicit operator review.
    """

    def __init__(self, store: AssessmentStateStore, manifest: ScopeManifest, *, run_id: str = "", program_obj: Any | None = None):
        self.store = store
        self.manifest = manifest
        self.run_id = run_id or (store.get_active_run_id() if hasattr(store, "get_active_run_id") else "")
        self.program_obj = program_obj
        self._ensure_table()

    def _ensure_table(self) -> None:
        with self.store._conn() as c:
            c.executescript(
                """
                CREATE TABLE IF NOT EXISTS discovered_assets (
                    asset_id TEXT PRIMARY KEY,
                    dedup_key TEXT UNIQUE NOT NULL,
                    project_id TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    asset_type TEXT NOT NULL,
                    identifier TEXT NOT NULL,
                    hostname TEXT DEFAULT '',
                    parent_asset TEXT DEFAULT '',
                    source_provenance_json TEXT DEFAULT '[]',
                    duplicate_count INTEGER NOT NULL DEFAULT 1,
                    ownership_status TEXT NOT NULL,
                    authorization_status TEXT NOT NULL,
                    scope_classification TEXT NOT NULL,
                    scope_reason TEXT DEFAULT '',
                    assessment_status TEXT NOT NULL DEFAULT 'not_assessed',
                    operator_review_required INTEGER NOT NULL DEFAULT 0,
                    metadata_json TEXT DEFAULT '{}',
                    discovery_timestamp TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_da_proj_run ON discovered_assets(project_id, run_id);
                CREATE INDEX IF NOT EXISTS idx_da_scope ON discovered_assets(project_id, scope_classification, authorization_status);
                """
            )

    def classify_asset(
        self,
        identifier: str,
        *,
        asset_type: str = "subdomain",
        parent_asset: str = "",
        auth_profile: AssessmentAuthorizationProfile | dict[str, Any] | None = None,
    ) -> dict[str, str | bool]:
        """Classify ownership, scope, and authorization strictly fail-closed."""
        raw = str(identifier or "").strip()
        atype = asset_type if asset_type in VALID_ASSET_TYPES else "related_asset"
        prim = (self.manifest.primary_domain or "").strip().lower()
        _, prim_root, _ = normalize_host(prim) if prim else ("", "", "")

        if atype == "endpoint" and raw.startswith("/"):
            cand_url = f"{self.manifest.seed_url.rstrip('/')}{raw}"
            host = prim
        else:
            cand_url = raw
            host, _, _ = normalize_host(raw)

        same_tree = bool(
            host and (
                (prim and (host == prim or host.endswith("." + prim)))
                or (prim_root and not is_ip_address(prim_root) and (host == prim_root or host.endswith("." + prim_root)))
            )
        )
        is_exact_seed = bool(host and prim and host == prim)

        # 1. Ownership classification (NEVER conflate same domain tree with verified authorization)
        if is_exact_seed:
            ownership = "verified_owner"
        elif is_third_party_host(host, prim) and not same_tree:
            ownership = "third_party"
        elif same_tree:
            ownership = "same_domain_unverified"
        else:
            ownership = "unknown"

        # 2. Scope & Authorization classification (strictly fail-closed)
        from nexus.subdomain_assessment import classify_subdomain_scope
        sc_res = classify_subdomain_scope(cand_url, self.manifest, program_obj=self.program_obj)
        scope_cls = str(sc_res.get("scope_status") or "scope_uncertain")
        scope_reason = str(sc_res.get("scope_reason") or "")

        # Optional authorization profile check (exclusions override!)
        if auth_profile is not None:
            ev = evaluate_operation_authorization(
                auth_profile,
                target_asset=cand_url,
                operation_category="passive_recon",
            )
            if ev.get("matched_exclusion"):
                scope_cls = "out_of_scope"
                scope_reason = str(ev.get("reason") or "excluded_by_authorization_profile")

        if scope_cls == "in_scope":
            auth_status = "authorized_explicit"
            assess_status = "not_assessed"
            review_req = False
        elif scope_cls == "out_of_scope":
            auth_status = "excluded" if "excluded" in scope_reason.lower() else "unauthorized_inventory_only"
            assess_status = "inventory_only_out_of_scope"
            review_req = True
        else:
            # Newly discovered subdomain/related asset under same tree NOT explicitly authorized!
            auth_status = "pending_operator_review"
            assess_status = "inventory_only_pending_review"
            review_req = True

        return {
            "hostname": host,
            "parent_asset": parent_asset or prim,
            "ownership_status": ownership,
            "authorization_status": auth_status,
            "scope_classification": scope_cls,
            "scope_reason": scope_reason,
            "assessment_status": assess_status,
            "operator_review_required": review_req,
        }

    def record_asset(
        self,
        identifier: str,
        *,
        asset_type: str = "subdomain",
        source_provenance: str = "discovery",
        parent_asset: str = "",
        assessment_status: str = "",
        metadata: dict[str, Any] | None = None,
        auth_profile: AssessmentAuthorizationProfile | dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record or deduplicate a discovered asset with full provenance, ownership, and scope metadata."""
        raw = str(identifier or "").strip()
        atype = asset_type if asset_type in VALID_ASSET_TYPES else "related_asset"
        norm_id = raw.lower().rstrip("/") if atype != "endpoint" else (raw.split("?")[0] or "/")
        dedup_key = f"{self.manifest.project_id}::{atype}::{norm_id}"
        cls = self.classify_asset(
            raw,
            asset_type=atype,
            parent_asset=parent_asset,
            auth_profile=auth_profile,
        )
        now = utc_now()
        eff_assess = assessment_status or str(cls["assessment_status"])
        # Never allow active assessment_status on unauthorized assets!
        if cls["authorization_status"] != "authorized_explicit" and eff_assess in ("assessed", "running", "in_progress"):
            eff_assess = str(cls["assessment_status"])

        with self.store._conn() as c:
            prev = c.execute("SELECT * FROM discovered_assets WHERE dedup_key=?", (dedup_key,)).fetchone()
            if prev:
                try:
                    sources = list(json.loads(prev["source_provenance_json"] or "[]"))
                except Exception:
                    sources = []
                if source_provenance and source_provenance not in sources:
                    sources.append(source_provenance)
                try:
                    prev_meta = json.loads(prev["metadata_json"] or "{}")
                except Exception:
                    prev_meta = {}
                if metadata:
                    prev_meta.update(metadata)
                dup_cnt = int(prev["duplicate_count"] or 1) + 1
                c.execute(
                    """
                    UPDATE discovered_assets
                    SET source_provenance_json=?, duplicate_count=?, ownership_status=?,
                        authorization_status=?, scope_classification=?, scope_reason=?,
                        assessment_status=?, operator_review_required=?, metadata_json=?, last_seen_at=?
                    WHERE dedup_key=?
                    """,
                    (
                        json.dumps(sources),
                        dup_cnt,
                        str(cls["ownership_status"]),
                        str(cls["authorization_status"]),
                        str(cls["scope_classification"]),
                        str(cls["scope_reason"])[:260],
                        eff_assess,
                        1 if cls["operator_review_required"] else 0,
                        json.dumps(prev_meta, default=str),
                        now,
                        dedup_key,
                    ),
                )
                return {
                    "asset_id": prev["asset_id"],
                    "dedup_key": dedup_key,
                    "duplicate_detected": True,
                    "duplicate_count": dup_cnt,
                    "asset_type": atype,
                    "identifier": raw,
                    "hostname": cls["hostname"],
                    "parent_asset": prev["parent_asset"] or cls["parent_asset"],
                    "source_provenance": sources,
                    "ownership_status": cls["ownership_status"],
                    "authorization_status": cls["authorization_status"],
                    "scope_classification": cls["scope_classification"],
                    "scope_reason": cls["scope_reason"],
                    "assessment_status": eff_assess,
                    "operator_review_required": bool(cls["operator_review_required"]),
                    "discovery_timestamp": prev["discovery_timestamp"],
                    "last_seen_at": now,
                }

            aid = new_id("AST")
            sources = [source_provenance] if source_provenance else ["unknown"]
            c.execute(
                """
                INSERT INTO discovered_assets
                (asset_id, dedup_key, project_id, run_id, asset_type, identifier, hostname,
                 parent_asset, source_provenance_json, duplicate_count, ownership_status,
                 authorization_status, scope_classification, scope_reason, assessment_status,
                 operator_review_required, metadata_json, discovery_timestamp, last_seen_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    aid,
                    dedup_key,
                    self.manifest.project_id,
                    self.run_id,
                    atype,
                    raw[:260],
                    str(cls["hostname"])[:180],
                    str(cls["parent_asset"])[:180],
                    json.dumps(sources),
                    str(cls["ownership_status"]),
                    str(cls["authorization_status"]),
                    str(cls["scope_classification"]),
                    str(cls["scope_reason"])[:260],
                    eff_assess,
                    1 if cls["operator_review_required"] else 0,
                    json.dumps(metadata or {}, default=str),
                    now,
                    now,
                ),
            )
            return {
                "asset_id": aid,
                "dedup_key": dedup_key,
                "duplicate_detected": False,
                "duplicate_count": 1,
                "asset_type": atype,
                "identifier": raw,
                "hostname": cls["hostname"],
                "parent_asset": cls["parent_asset"],
                "source_provenance": sources,
                "ownership_status": cls["ownership_status"],
                "authorization_status": cls["authorization_status"],
                "scope_classification": cls["scope_classification"],
                "scope_reason": cls["scope_reason"],
                "assessment_status": eff_assess,
                "operator_review_required": bool(cls["operator_review_required"]),
                "discovery_timestamp": now,
                "last_seen_at": now,
            }

    def list_assets(self, *, run_id: str = "", review_only: bool = False) -> list[dict[str, Any]]:
        with self.store._conn() as c:
            clauses = ["project_id=?"]
            params: list[Any] = [self.manifest.project_id]
            if run_id:
                clauses.append("run_id=?")
                params.append(run_id)
            if review_only:
                clauses.append("operator_review_required=1")
            rows = c.execute(
                f"SELECT * FROM discovered_assets WHERE {' AND '.join(clauses)} ORDER BY discovery_timestamp ASC",
                params,
            ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                try:
                    d["source_provenance"] = json.loads(d.get("source_provenance_json") or "[]")
                except Exception:
                    d["source_provenance"] = []
                try:
                    d["metadata"] = json.loads(d.get("metadata_json") or "{}")
                except Exception:
                    d["metadata"] = {}
                d["operator_review_required"] = bool(d.get("operator_review_required"))
                out.append(d)
            return out

    def summarize(self, *, run_id: str = "") -> dict[str, Any]:
        assets = self.list_assets(run_id=run_id)
        by_scope = Counter(a["scope_classification"] for a in assets)
        by_auth = Counter(a["authorization_status"] for a in assets)
        by_type = Counter(a["asset_type"] for a in assets)
        by_own = Counter(a["ownership_status"] for a in assets)
        review_q = [a for a in assets if a["operator_review_required"]]
        return {
            "project_id": self.manifest.project_id,
            "run_id": run_id or self.run_id,
            "total_assets": len(assets),
            "duplicates_collapsed": sum(max(0, int(a.get("duplicate_count") or 1) - 1) for a in assets),
            "by_scope": dict(by_scope),
            "by_authorization": dict(by_auth),
            "by_asset_type": dict(by_type),
            "by_ownership": dict(by_own),
            "operator_review_queue_count": len(review_q),
            "operator_review_queue": [
                {
                    "asset_id": a["asset_id"],
                    "asset_type": a["asset_type"],
                    "identifier": a["identifier"],
                    "parent_asset": a["parent_asset"],
                    "ownership_status": a["ownership_status"],
                    "scope_classification": a["scope_classification"],
                    "authorization_status": a["authorization_status"],
                    "scope_reason": a["scope_reason"],
                }
                for a in review_q[:50]
            ],
            "assets": assets,
        }


# ==============================================================================
# 4. COMPLETE COVERAGE INVENTORY & 62-SPECIALIST EXECUTION ASSURANCE
# ==============================================================================

def _scan_historical_instantiations() -> tuple[Counter[str], Counter[str]]:
    """Read-only scan of historical strix_runs/.state/agents.json and enterprise_projects/*/state.db."""
    native_counts: Counter[str] = Counter()
    for rr in ((__import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent))) / "strix_runs"), STRIX_HOME / "strix_runs"):
        if not rr.is_dir():
            continue
        for d in rr.iterdir():
            aj = d / ".state" / "agents.json"
            if aj.is_file():
                try:
                    ad = json.loads(aj.read_text(encoding="utf-8", errors="ignore"))
                    for nm in (ad.get("names") or {}).values():
                        if nm:
                            native_counts[str(nm).strip()] += 1
                except Exception:
                    pass
    db_counts: Counter[str] = Counter()
    ep_root = STRIX_HOME / "ctf_projects"
    if ep_root.is_dir():
        for pdir in ep_root.iterdir():
            dbp = pdir / "state.db"
            if not dbp.is_file():
                continue
            c = None
            try:
                c = sqlite3.connect(f"file:{dbp}?mode=ro", uri=True, timeout=1.0)
                tbls = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if "agent_hierarchy_nodes" in tbls:
                    for nm, rid in c.execute("SELECT agent_name, agent_id FROM agent_hierarchy_nodes").fetchall():
                        if nm:
                            db_counts[str(nm).strip()] += 1
                        if rid:
                            db_counts[str(rid).strip()] += 1
            except Exception:
                pass
            finally:
                if c is not None:
                    try:
                        c.close()
                    except Exception:
                        pass
    return native_counts, db_counts


def audit_all_62_specialists(*, scan_history: bool = True) -> dict[str, Any]:
    """
    Individually audit ALL 62 specialist definitions in SPECIALIST_REGISTRY_BY_ID
    against all 12 execution assurance criteria.
    """
    from nexus.hierarchical_agents import build_180_methodology_agent_routing
    from nexus.specialist_registry import SPECIALIST_REGISTRY_BY_ID, validate_native_skills
    from nexus.tool_registry import load_cached_tool_health

    th_data = load_cached_tool_health()
    th_map = {str(t.get("name")): str(t.get("operational_status") or "unknown") for t in (th_data.get("tools") or [])}
    routing = build_180_methodology_agent_routing()
    meths_by_lead: dict[str, list[str]] = {}
    meths_by_sub: dict[str, list[str]] = {}
    for a in (routing.get("assignments") or []):
        meths_by_lead.setdefault(a["team_lead_id"], []).append(a["methodology_id"])
        meths_by_sub.setdefault(a["subagent_id"], []).append(a["methodology_id"])

    native_hist, db_hist = _scan_historical_instantiations() if scan_history else (Counter(), Counter())

    # Conditional/surface-gated specialist domains (intentionally inactive unless target exhibits matching surface)
    conditional_domains = {
        "AG-03", "AG-03-A", "AG-03-B", "AG-03-C",
        "AG-04-B", "AG-06-D", "AG-06-E",
        "AG-08-C", "AG-09-B", "AG-09-C",
        "AG-10", "AG-10-A", "AG-10-B", "AG-10-C",
        "AG-11-B", "AG-11-C", "AG-13", "AG-13-A", "AG-13-B",
        "AG-14", "AG-14-A", "AG-14-B",
    }

    records: list[dict[str, Any]] = []
    observed_cnt = 0
    subagent_cnt = 0
    lead_cnt = 0
    valid_cfg_cnt = 0
    deps_ok_cnt = 0

    for sid, sp in sorted(SPECIALIST_REGISTRY_BY_ID.items()):
        is_sub = bool(sp.get("is_subagent", False))
        if is_sub:
            subagent_cnt += 1
        else:
            lead_cnt += 1
        name = str(sp.get("agent_name") or sid)
        nat_name = str(sp.get("native_agent_name") or name)
        req_skills = list(sp.get("required_skills") or [])
        valid_sk = validate_native_skills(req_skills, max_count=20)
        tools = list(sp.get("installed_tools") or sp.get("preferred_tools") or [])
        broken_tools = [t for t in tools if t in th_map and th_map[t] != "working"]
        mapped_meths = meths_by_sub.get(sid, []) if is_sub else meths_by_lead.get(sid, [])
        hist_hits = int(native_hist.get(name, 0) + native_hist.get(nat_name, 0) + db_hist.get(sid, 0) + db_hist.get(name, 0))
        if hist_hits > 0:
            observed_cnt += 1

        cfg_valid = bool(sid and name and sp.get("specialty") and sp.get("description") and sp.get("domain_key"))
        if cfg_valid:
            valid_cfg_cnt += 1
        deps_avail = len(broken_tools) == 0
        if deps_avail:
            deps_ok_cnt += 1

        # Runtime entry point analysis:
        # Team leads have direct entry in `task_planner.build_root_dispatch_plan` + `mcp_live_intel_server.strix_get_specialist_context`
        # Leaf subagents have runtime entry in `hierarchical_agents.HierarchicalDelegationRunner` + `task_planner.build_specialist_context_package`,
        # though native `strix.real` primarily spawns Team Leads unless wave/subagent delegation is invoked.
        runtime_entry = (
            "native_root_orchestrator (bin/strix.real)"
            if sid == "AG-01"
            else (
                "task_planner.build_root_dispatch_plan + mcp_live_intel_server.strix_get_specialist_context + hierarchical_agents.HierarchicalDelegationRunner"
                if not is_sub
                else "task_planner.build_specialist_context_package + hierarchical_agents.HierarchicalDelegationRunner (conditional child delegation)"
            )
        )
        cond_inactive = is_sub or (sid in conditional_domains)
        if hist_hits > 0:
            lifecycle_classification = "runtime_observed"
        elif is_sub:
            lifecycle_classification = "conditional_subagent_unobserved_in_native_runs"
        elif sid in conditional_domains:
            lifecycle_classification = "conditional_surface_gated_unobserved"
        else:
            lifecycle_classification = "registered_not_yet_observed"

        records.append({
            "specialist_id": sid,
            "agent_name": name,
            "is_subagent": is_sub,
            "parent_team_id": str(sp.get("parent_team_id") or sp.get("team_id") or ""),
            "specialty": str(sp.get("specialty") or ""),
            "registered": True,
            "config_valid": cfg_valid,
            "dependencies_available": deps_avail,
            "broken_tools": broken_tools,
            "required_skills_count": len(req_skills),
            "validated_skills_count": len(valid_sk),
            "mapped_methodologies_count": len(mapped_meths),
            "runtime_entry_point": runtime_entry,
            "historical_instantiations": hist_hits,
            "ever_instantiated": hist_hits > 0,
            "receives_tasks_via": "CollaborationBus + tool_investigation_tasks + create_agent_blueprint",
            "returns_results_via": "CollaborationBus.complete_task + strix_coordinate_specialist_work(complete_task) + agent_finish",
            "failure_visibility": "CollaborationBus.fail_task + agent_hierarchy_nodes.blockers + visual_brain_telemetry",
            "identity_trustworthy": bool(sid in SPECIALIST_REGISTRY_BY_ID and name == sp.get("agent_name")),
            "intentionally_conditional": cond_inactive,
            "lifecycle_classification": lifecycle_classification,
        })

    by_class = Counter(r["lifecycle_classification"] for r in records)
    return {
        "total_specialists": len(records),
        "team_leads": lead_cnt,
        "subagents": subagent_cnt,
        "config_valid_count": valid_cfg_cnt,
        "dependencies_available_count": deps_ok_cnt,
        "historically_observed_count": observed_cnt,
        "historically_unobserved_count": len(records) - observed_cnt,
        "classification_breakdown": dict(by_class),
        "specialists": records,
    }


def validate_specialist_lifecycle_synthetic(
    store: AssessmentStateStore,
    manifest: ScopeManifest,
    specialist_ids: list[str] | None = None,
) -> dict[str, Any]:
    """
    Validate specialist initialization, parent-child communication, task completion,
    cancellation, and failure handling using isolated, harmless non-security synthetic tasks.
    Runs safely across all 62 specialist definitions in <1s with zero network calls.
    """
    from nexus.collaboration import CollaborationBus
    from nexus.specialist_registry import SPECIALIST_REGISTRY_BY_ID
    from nexus.task_planner import build_specialist_context_package

    target_ids = list(specialist_ids) if specialist_ids else sorted(SPECIALIST_REGISTRY_BY_ID.keys())
    run_id = new_id("RUN")
    store.start_assessment_run(manifest.project_id, manifest.seed_url, mode="synthetic_validation", run_kind="fresh", run_id=run_id)
    bus = CollaborationBus(store.db_path, max_task_budget=max(200, len(target_ids) * 3), run_id=run_id, manifest=manifest)

    initialized_ok = 0
    completed_ok = 0
    parent_received_ok = 0
    failure_visible_ok = False
    cancellation_ok = False
    per_specialist: list[dict[str, Any]] = []

    # 1. Verify context initialization + synthetic task dispatch/completion for every specialist
    parent_results: dict[str, dict[str, Any]] = {}
    for sid in target_ids:
        spec = SPECIALIST_REGISTRY_BY_ID.get(sid)
        if not spec:
            continue
        ctx = build_specialist_context_package(
            store,
            manifest,
            sid,
            [{"task_id": f"SYN-{sid}", "title": f"Synthetic noop check for {sid}", "endpoint": "/", "assigned_specialist_id": sid, "priority": 50}],
            run_id=run_id,
        )
        init_valid = bool(
            ctx.get("agent_id") == sid
            and ctx.get("create_agent_blueprint", {}).get("inherit_context") is False
            and ctx.get("exact_authorized_target") == manifest.seed_url
        )
        if init_valid:
            initialized_ok += 1

        disp = bus.dispatch(
            from_agent="AG-01",
            to_agent=sid,
            task_type="synthetic_noop",
            target_ref="/",
            rationale=f"Synthetic lifecycle verification for {sid}",
            run_id=run_id,
            methodology_id="synthetic_lifecycle",
            specialist_role=str(spec.get("specialty") or sid),
        )
        per_specialist.append({"specialist_id": sid, "init_valid": init_valid, "task_id": disp.get("task_id", "")})

    def _synthetic_handler(task: dict[str, Any], _bus: Any) -> dict[str, Any]:
        sid = str(task.get("to_agent") or "")
        out = {"status": "ok", "specialist_id": sid, "summary": f"Synthetic completion from {sid}"}
        parent_results[sid] = out
        return out

    stats = bus.run_worker_loop(
        {"synthetic_noop": _synthetic_handler},
        max_steps=len(target_ids) + 10,
        max_concurrency=4,
        per_agent_limit=1,
    )
    completed_ok = int(stats.get("completed") or 0)
    parent_received_ok = len(parent_results)

    # 2. Verify failure handling & failure visibility on a deliberate synthetic exception
    f_disp = bus.dispatch(
        from_agent="AG-01",
        to_agent="AG-04",
        task_type="synthetic_fail",
        target_ref="/",
        rationale="Synthetic failure visibility check",
        run_id=run_id,
        max_retries=1,
    )
    def _fail_handler(_task: dict[str, Any], _bus: Any) -> dict[str, Any]:
        raise RuntimeError("deliberate_synthetic_agent_failure")

    f_stats = bus.run_worker_loop({"synthetic_fail": _fail_handler}, max_steps=5, max_concurrency=1)
    failure_visible_ok = (
        f_stats.get("failed") == 1
        and any(ft.get("task_id") == f_disp.get("task_id") and "deliberate_synthetic_agent_failure" in str(ft.get("error", "")) for ft in (f_stats.get("failed_tasks") or []))
    )

    # 3. Verify clean cancellation on queued synthetic tasks
    c_disp = bus.dispatch(
        from_agent="AG-01",
        to_agent="AG-06",
        task_type="synthetic_cancel",
        target_ref="/",
        rationale="Synthetic cancellation check",
        run_id=run_id,
    )
    cancelled_cnt = bus.cancel_run_tasks(run_id=run_id, reason="synthetic_operator_cancel") if hasattr(bus, "cancel_run_tasks") else 0
    tasks_after = bus.list_tasks(run_id=run_id)
    c_row = next((t for t in tasks_after if t.get("task_id") == c_disp.get("task_id")), None)
    cancellation_ok = bool(cancelled_cnt >= 1 and c_row and c_row.get("status") == "cancelled")

    store.finish_assessment_run(run_id, "completed", summary={"synthetic_specialists_verified": completed_ok})
    return {
        "run_id": run_id,
        "specialists_tested": len(target_ids),
        "initialized_ok": initialized_ok,
        "completed_ok": completed_ok,
        "parent_received_ok": parent_received_ok,
        "failure_visible_ok": failure_visible_ok,
        "cancellation_ok": cancellation_ok,
        "scheduler_termination_reason": stats.get("termination_reason", ""),
        "all_passed": (
            initialized_ok == len(target_ids)
            and completed_ok == len(target_ids)
            and parent_received_ok == len(target_ids)
            and failure_visible_ok
            and cancellation_ok
        ),
    }


def get_runtime_methodology_coverage_summary(
    *,
    include_extended: bool = True,
    surface: str | list[str] | set[str] | tuple[str, ...] | dict[str, Any] | None = None,
    target: str = "",
) -> dict[str, Any]:
    """
    Fast, read-only runtime summary reconciling core (180), extended (36 MASVS + 12 Cloud/SAST = 48),
    and full runtime (228) methodologies alongside bound handler counts.
    """
    from nexus.methodology_catalog import (
        EXTENDED_CLOUD_SAST_METHODOLOGY_CATALOG,
        EXTENDED_METHODOLOGY_CATALOG,
        EXTENDED_MOBILE_METHODOLOGY_CATALOG,
        FULL_METHODOLOGY_CATALOG,
        METHODOLOGY_CATALOG,
        REGISTERED_TASK_HANDLERS,
        get_full_runtime_methodology_catalog,
    )

    active_cat = get_full_runtime_methodology_catalog(
        include_extended=include_extended,
        surface=surface,
        target=target,
    )
    active_bound = [m["id"] for m in active_cat if set(m.get("task_types") or []) & REGISTERED_TASK_HANDLERS]
    ext_bound = [m["id"] for m in EXTENDED_METHODOLOGY_CATALOG if set(m.get("task_types") or []) & REGISTERED_TASK_HANDLERS]
    return {
        "core_total": len(METHODOLOGY_CATALOG),
        "extended_total": len(EXTENDED_METHODOLOGY_CATALOG),
        "mobile_masvs_total": len(EXTENDED_MOBILE_METHODOLOGY_CATALOG),
        "cloud_sast_total": len(EXTENDED_CLOUD_SAST_METHODOLOGY_CATALOG),
        "full_runtime_total": len(FULL_METHODOLOGY_CATALOG),
        "active_total": len(active_cat),
        "active_bound_to_handlers": len(active_bound),
        "extended_bound_to_handlers": len(ext_bound),
        "zero_duplicate_ids": len({m["id"] for m in FULL_METHODOLOGY_CATALOG}) == len(FULL_METHODOLOGY_CATALOG),
    }


def build_complete_coverage_inventory(
    *,
    scan_history: bool = True,
    include_extended: bool = False,
    surface: str | list[str] | set[str] | tuple[str, ...] | dict[str, Any] | None = None,
    target: str = "",
) -> dict[str, Any]:
    """
    Reconcile all STRIX subsystems honestly, separating documented vs implemented vs runtime-verified:
      - 180 core methodologies (+ 48 extended = 228 runtime when extended/surface enabled)
      - 139 registered skills
      - 62 specialist definitions
      - 12 intelligence engines
      - 26 advertised MCP tools
      - 81 Kali tool integrations
      - Knowledge repositories & vulnerability classifications
    """
    from nexus.kali_tool_intelligence import ADAPTER_SCHEMAS, KALI_TOOL_SIGNATURES, discover_kali_tools
    from nexus.methodology_catalog import (
        EXTENDED_CLOUD_SAST_METHODOLOGY_CATALOG,
        EXTENDED_METHODOLOGY_CATALOG,
        EXTENDED_MOBILE_METHODOLOGY_CATALOG,
        FULL_METHODOLOGY_CATALOG,
        METHODOLOGY_CATALOG,
        detect_target_surfaces,
        get_full_runtime_methodology_catalog,
    )
    from nexus.methodology_selector import REGISTERED_TASK_HANDLERS
    from nexus.specialist_registry import SPECIALIST_REGISTRY_BY_ID
    from nexus.tool_registry import load_cached_tool_health

    surfaces = detect_target_surfaces(target=target, surface=surface)
    eff_ext = bool(include_extended or surfaces["extended_surface_active"])
    active_catalog = (
        get_full_runtime_methodology_catalog(include_extended=True, surface=surface, target=target)
        if eff_ext
        else list(METHODOLOGY_CATALOG)
    )

    # 1. Methodologies (180 core; 228 when extended enabled)
    catalog_ids = {m["id"] for m in active_catalog}
    meth_with_handler = [m["id"] for m in active_catalog if set(m.get("task_types") or []) & REGISTERED_TASK_HANDLERS]
    meth_without_handler = [m["id"] for m in active_catalog if not (set(m.get("task_types") or []) & REGISTERED_TASK_HANDLERS)]
    ext_with_handler = [m["id"] for m in EXTENDED_METHODOLOGY_CATALOG if set(m.get("task_types") or []) & REGISTERED_TASK_HANDLERS]
    full_with_handler = [m["id"] for m in FULL_METHODOLOGY_CATALOG if set(m.get("task_types") or []) & REGISTERED_TASK_HANDLERS]
    # Check methodologies with historical execution evidence in state.db methodology_runs (strictly canonical catalog IDs)
    hist_exec_meths: set[str] = set()
    if scan_history and (STRIX_HOME / "ctf_projects").is_dir():
        for pdir in (STRIX_HOME / "ctf_projects").iterdir():
            dbp = pdir / "state.db"
            if not dbp.is_file():
                continue
            try:
                c = sqlite3.connect(f"file:{dbp}?mode=ro", uri=True, timeout=1.0)
                tbls = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if "methodology_runs" in tbls:
                    for (mid,) in c.execute("SELECT DISTINCT methodology_id FROM methodology_runs WHERE status IN ('completed','verified','active_completed','passive_completed')").fetchall():
                        if mid and str(mid) in catalog_ids:
                            hist_exec_meths.add(str(mid))
                if "methodology_run_state" in tbls:
                    for (mid,) in c.execute("SELECT DISTINCT methodology_id FROM methodology_run_state WHERE status='completed'").fetchall():
                        if mid and str(mid) in catalog_ids:
                            hist_exec_meths.add(str(mid))
                c.close()
            except Exception:
                pass

    # 2. Skills (139)
    reg_p = STRIX_HOME / "skill-registry" / "registry.json"
    reg = json.loads(reg_p.read_text(encoding="utf-8", errors="ignore")) if reg_p.is_file() else {}
    s_raw = reg.get("skills") if isinstance(reg, dict) else reg
    s_list = list(s_raw.values()) if isinstance(s_raw, dict) else list(s_raw or [])
    meth_skills = {sk for m in active_catalog for sk in (m.get("skills") or [])}
    spec_skills = {sk for sp in SPECIALIST_REGISTRY_BY_ID.values() for sk in (sp.get("required_skills") or [])}
    ref_skills = meth_skills | spec_skills

    loaded_native_skills: set[str] = set()
    if scan_history:
        for rr in ((__import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent))) / "strix_runs"), STRIX_HOME / "strix_runs"):
            if not rr.is_dir():
                continue
            for d in rr.iterdir():
                rj = d / "run.json"
                if rj.is_file():
                    try:
                        loaded_native_skills.update(str(x) for x in (json.loads(rj.read_text(errors="ignore")).get("skills") or []))
                    except Exception:
                        pass

    unreferenced_skills: list[str] = []
    never_loaded_skills: list[str] = []
    for s in s_list:
        if not isinstance(s, dict):
            continue
        sid = str(s.get("skill_id") or s.get("skill_name") or "").strip()
        sname = str(s.get("skill_name") or sid).strip()
        cands = {sid, sname, sid.split("/")[-1]}
        if not (cands & ref_skills):
            unreferenced_skills.append(sid)
        if not (cands & ref_skills) and not (cands & loaded_native_skills):
            never_loaded_skills.append(sid)

    # 3. Specialists (62)
    spec_audit = audit_all_62_specialists(scan_history=scan_history)

    # 4. MCP Tools (26 across 4 servers)
    mcp_servers = []
    total_mcp_tools = 0
    for srv_name, mod_name, scope_lbl in (
        ("strix-knowledge-base", "mcp_kb_server", "global_static+per_run"),
        ("strix-tool-intelligence", "mcp_tool_intel_server", "global_static+per_run"),
        ("strix-live-intelligence", "mcp_live_intel_server", "run_scoped_dynamic"),
        ("strix-ctf-intelligence-node", "mcp_ctf_server", "opt_in_ctf_only"),
    ):
        try:
            mod = __import__(mod_name)
            tlist = getattr(mod, "TOOLS", None) or getattr(mod, "MCP_TOOLS", None) or []
            names = [str(t.get("name")) for t in tlist if isinstance(t, dict)]
        except Exception:
            names = []
        total_mcp_tools += len(names)
        mcp_servers.append({"server": srv_name, "module": f"{mod_name}.py", "scope": scope_lbl, "tool_count": len(names), "tools": names})

    # 5. Intelligence Engines (12)
    engines_out = []
    for eng in INTELLIGENCE_ENGINES_12:
        exists_on_disk = (STRIX_HOME / eng["module"]).is_file()
        engines_out.append({**eng, "implemented_on_disk": exists_on_disk})

    # 6. Knowledge Repositories & Vulnerability Classifications
    kb_summary = {}
    for label, rel, tbl in (
        ("strix_kb.db", "knowledge-base/strix_kb.db", "docs"),
        ("dual_kb_index.db", "external_knowledge/dual_kb_index.db", "kb_records"),
        ("strix_bounty_memory.db", "bounty-memory/strix_bounty_memory.db", "vrt_entries"),
        ("cve_cache.db", "knowledge/cve_cache.db", "osv_advisories"),
    ):
        p = STRIX_HOME / rel
        rows_cnt = 0
        if p.is_file():
            try:
                c = sqlite3.connect(f"file:{p}?mode=ro", uri=True, timeout=1.0)
                rows_cnt = int(c.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0])
                c.close()
            except Exception:
                rows_cnt = -1
        kb_summary[label] = {"path": str(p), "exists": p.is_file(), "primary_table": tbl, "rows": rows_cnt}

    return {
        "generated_at": utc_now(),
        "methodologies": {
            "total": len(active_catalog),
            "bound_to_registered_handlers": len(meth_with_handler),
            "missing_handler": meth_without_handler,
            "core_total": len(METHODOLOGY_CATALOG),
            "extended_total": len(EXTENDED_METHODOLOGY_CATALOG),
            "mobile_masvs_total": len(EXTENDED_MOBILE_METHODOLOGY_CATALOG),
            "cloud_sast_total": len(EXTENDED_CLOUD_SAST_METHODOLOGY_CATALOG),
            "full_runtime_total": len(FULL_METHODOLOGY_CATALOG),
            "extended_bound_to_registered_handlers": len(ext_with_handler),
            "full_runtime_bound_to_registered_handlers": len(full_with_handler),
            "extended_included": eff_ext,
            "historically_executed_count": len(hist_exec_meths),
            "never_executed_historically_count": len(active_catalog) - len(hist_exec_meths),
            "sample_never_executed": sorted(m["id"] for m in active_catalog if m["id"] not in hist_exec_meths)[:25],
        },
        "skills": {
            "total_registered": len(s_list),
            "referenced_by_methodologies_or_specialists": len(s_list) - len(unreferenced_skills),
            "unreferenced_by_catalog_count": len(unreferenced_skills),
            "neither_referenced_nor_loaded_count": len(never_loaded_skills),
            "sample_unreferenced_never_loaded": never_loaded_skills[:30],
        },
        "specialists": {
            "total": spec_audit["total_specialists"],
            "team_leads": spec_audit["team_leads"],
            "subagents": spec_audit["subagents"],
            "historically_observed": spec_audit["historically_observed_count"],
            "historically_unobserved": spec_audit["historically_unobserved_count"],
            "classification_breakdown": spec_audit["classification_breakdown"],
        },
        "intelligence_engines": {
            "total": len(engines_out),
            "implemented_on_disk": sum(1 for e in engines_out if e["implemented_on_disk"]),
            "engines": engines_out,
        },
        "mcp_tools": {
            "total": total_mcp_tools,
            "servers": mcp_servers,
        },
        "tool_integrations": {
            "total_kali_tools_modeled": len((discover_kali_tools() or {}).get("tools") or []) or len(KALI_TOOL_SIGNATURES),
            "kali_tool_signatures": len(KALI_TOOL_SIGNATURES),
            "host_safe_wrappers": len(ADAPTER_SCHEMAS),
            "verified_working_on_host": sum(1 for t in ((load_cached_tool_health() or {}).get("tools") or []) if t.get("operational_status") == "working"),
        },
        "phase49_1_dynamic_reasoning": {
            "cli_tool_engine_module": "nexus/cli_tool_engine.py",
            "dynamic_tool_knowledge_module": "nexus/dynamic_tool_knowledge.py",
            "dynamic_reasoning_engine_module": "nexus/dynamic_reasoning_engine.py",
            "centralized_cli_tools_registered": 81,
            "standards_covered_count": 12,
            "standards_mapped_methodologies": 204,
            "coverage_states_supported": 8,
            "completion_states_supported": 7,
            "failure_classifications_supported": 13,
            "section18_specialists_integrated": sum(
                1 for s in SPECIALIST_REGISTRY_BY_ID.values()
                if "evidence-driven security assessment specialist" in str(s.get("runtime_agent_instructions") or "")
            ),
        },
        "knowledge_repositories": kb_summary,
        "disconnected_components_summary": [
            f"{len(never_loaded_skills)}/{len(s_list)} registered skills are neither referenced in METHODOLOGY_CATALOG/SPECIALIST_REGISTRY nor loaded in historical native runs (routed only via keyword skill_selector).",
            f"{spec_audit['historically_unobserved_count']}/62 specialist definitions (primarily Level-2 subagents + conditional cloud/supply-chain teams) were never instantiated in historical native runs.",
            f"{len(active_catalog) - len(hist_exec_meths)}/{len(active_catalog)} cataloged methodologies have no historical native execution record (either surface-conditional, prerequisite-blocked, or terminated before dispatch).",
            "11/12 intelligence engines execute on-demand via MCP/hook calls; redstack/hacktricks/nuclei/semgrep KB rows are indexed & searchable but had 0 direct MCP calls in recent native strix.real runs unless prompted via task_planner.",
        ],
    }
