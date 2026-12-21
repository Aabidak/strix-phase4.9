#!/usr/bin/env python3
"""
PROJECT STRIX — Local Run-Scoped MCP Live Discovery Intelligence & Specialist Coordination Server
(`$STRIX_HOME/mcp_live_intel_server.py`)

Bridges STRIX's existing intelligence engines directly into native `strix.real` during live
assessments (without creating a competing orchestrator and while keeping all ScopeManifest,
EMERGENCY_STOP, netns/egress-guard, approval-tier, and budget controls strictly enforced):

  - strix_get_domain_intelligence   : Run-scoped live read-only domain profiling & OOB hypotheses
                                      (cached per `(run_id, seed_url)` to avoid redundant probing)
  - strix_investigate_finding       : Live bounded finding-driven follow-up execution via
                                      `DynamicInvestigationOrchestrator` + `DeepInvestigationEngine`
                                      returning SHA-256 evidence, real Kali tool outputs, and newly
                                      discovered candidates directly back to native `strix.real`
  - strix_coordinate_specialist_work: Live `CollaborationBus` + `agent_hierarchy_nodes` task
                                      deduplication, cross-agent discovery sharing & team handoffs
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any

STRIX_DIR = Path(os.environ.get("STRIX_HOME") or (Path(__file__).resolve().parent.parent if Path(__file__).resolve().parent.name in ("ctf","nexus","enterprise","bugbounty","bin","sandbox") else Path(__file__).resolve().parent))
PROJECTS_ROOT = Path(os.environ.get("STRIX_PROJECTS_ROOT") or (STRIX_DIR / "enterprise_projects"))
MCP_TELEMETRY_LOG = STRIX_DIR / "logs" / "mcp_telemetry.jsonl"
if str(STRIX_DIR) not in sys.path:
    sys.path.insert(0, str(STRIX_DIR))

_BOUND_PROJECT_ID = ""
_BOUND_RUN_ID = ""
os.environ.setdefault("STRIX_MCP_STDIO_BUDGET", "1")

from enterprise.safety import ScopeManifest, check_emergency_stop, is_in_scope  # noqa: E402
from enterprise.state import AssessmentStateStore, new_id, utc_now  # noqa: E402
from nexus.collaboration import CollaborationBus  # noqa: E402
from nexus.config_manager import load_config  # noqa: E402
from nexus.deep_investigation import DeepInvestigationEngine  # noqa: E402
from nexus.discovery_intelligence import (  # noqa: E402
    build_domain_intelligence_profile,
    generate_out_of_the_box_hypotheses,
    ingest_live_observation_and_reason,
)
from nexus.hierarchical_agents import SPECIALIST_TEAM_HIERARCHY, build_180_methodology_agent_routing  # noqa: E402
from nexus.kali_tool_intelligence import (  # noqa: E402
    DynamicInvestigationOrchestrator,
    discover_kali_tools,
    plan_finding_investigation,
)
from nexus.specialist_registry import (  # noqa: E402
    SPECIALIST_REGISTRY_BY_ID,
    get_specialist_spec,
    resolve_specialist_id,
    specialists_are_compatible,
)
from nexus.task_planner import (  # noqa: E402
    build_root_dispatch_plan,
    build_specialist_context_package,
    generate_finding_followup_tasks,
    route_signal_to_specialist,
)
from nexus.mcp_observability import record_mcp_invocation, safe_float, safe_int, validate_tool_arguments  # noqa: E402

TOOLS = [
    {
        "name": "strix_get_domain_intelligence",
        "description": (
            "Return live read-only Domain Intelligence for the active CLI target in the current run "
            "(web server, technologies, headers, cookies, API routes, auth surfaces, JS bundles & sinks, "
            "parameters, infrastructure, and out-of-the-box security hypotheses). Reuses run-scoped cache "
            "unless refresh=true; never expands scope or auto-authorizes subdomains."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "refresh": {"type": "boolean", "default": False},
                "target": {"type": "string", "description": "Optional target URL entered interactively in TUI"},
                "instruction": {"type": "string", "description": "Optional operator prompt entered interactively in TUI"},
            },
        },
    },
    {
        "name": "strix_investigate_finding",
        "description": (
            "Execute bounded, scope-locked finding-driven follow-up investigation and read-only verification "
            "using DynamicInvestigationOrchestrator (real installed Kali tools) and DeepInvestigationEngine. "
            "Reuses existing evidence, suppresses duplicates, enforces ScopeManifest/egress/EMERGENCY_STOP/budgets, "
            "archives SHA-256 evidence, and returns newly discovered candidates & verification results to native STRIX."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "title": {"type": "string", "description": "Candidate finding or anomaly title"},
                "target": {"type": "string", "description": "Affected URL within authorized CLI target scope"},
                "endpoint": {"type": "string", "description": "Affected endpoint path (e.g. /api/v1/profile)"},
                "parameter": {"type": "string", "description": "Affected parameter name if applicable"},
                "cwe": {"type": "string", "description": "CWE identifier if known"},
                "evidence": {"type": "string", "description": "Observed discovery evidence"},
                "methodology_id": {"type": "string", "description": "Originating methodology ID"},
                "agent_name": {"type": "string", "description": "Calling native agent or subagent name"},
                "max_executions": {"type": "integer", "default": 4},
                "max_depth": {"type": "integer", "default": 2},
            },
            "required": ["title", "evidence"],
        },
    },
    {
        "name": "strix_coordinate_specialist_work",
        "description": (
            "Coordinate specialist Team Leads and Subagents via CollaborationBus, SQLite agent_hierarchy_nodes, "
            "and tool_investigation_tasks (honest 8-state lifecycle: planned/queued/dispatched/running/completed/failed/timed_out/cancelled). "
            "Actions: 'claim_task' (deduplicated claim + returns pending sibling discoveries & queued tasks), "
            "'share_discovery' (publishes discovery with publisher attribution & queues relevant cross-team handoff task), "
            "'poll_handoffs' (claims unconsumed sibling discoveries & queued investigation tasks atomically -> status='dispatched'/'running' + records consumed_by), "
            "'complete_task' (marks a dispatched/running task completed/failed/timed_out/cancelled after real execution with evidence_ref & outcome), "
            "'list_shared_state' (inspect active hierarchy, shared discoveries with publisher/consumer attribution & task states), "
            "'get_active_scope' (reload live run-scoped manifest with scope_version & passive_discovery_allowed), "
            "'evaluate_operator_instruction' (classify operator chat instruction: passive discovery vs active testing vs specialist assignment vs excluded/third-party/conflicting/ambiguous), "
            "'apply_operator_scope_update' (apply authenticated mid-run scope update using per-run host operator_token without restarting), "
            "'record_discovered_assets' (record newly discovered subdomains/assets with explicit scope_status & authorization_status without auto-authorizing)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "claim_task",
                        "share_discovery",
                        "poll_handoffs",
                        "complete_task",
                        "list_shared_state",
                        "get_active_scope",
                        "evaluate_operator_instruction",
                        "apply_operator_scope_update",
                        "record_discovered_assets",
                    ],
                },
                "agent_name": {"type": "string", "description": "Calling specialist agent or subagent name"},
                "parent_agent": {"type": "string", "description": "Parent agent name or ID (Root or Team Lead)"},
                "team_lead_id": {"type": "string", "description": "Team Lead ID (AG-02..AG-16)"},
                "depth": {"type": "integer", "default": 2},
                "methodology_id": {"type": "string", "description": "Methodology ID being tested"},
                "target": {"type": "string", "description": "Target URL or endpoint"},
                "endpoint": {"type": "string", "description": "Affected endpoint path (e.g. /api/users/1)"},
                "parameter": {"type": "string", "description": "Affected parameter name if applicable"},
                "cwe": {"type": "string", "description": "CWE identifier if known (e.g. CWE-639)"},
                "recipient_specialty": {"type": "string", "description": "For share_discovery: explicit canonical recipient specialist ID or name (e.g. AG-08, AuthZ-IDOR-Team-Lead)"},
                "related_task_id": {"type": "string", "description": "Originating INV-... task ID"},
                "related_finding_id": {"type": "string", "description": "Related finding or candidate ID"},
                "priority": {"type": "integer", "description": "Numeric priority 1-100"},
                "required_next_action": {"type": "string", "description": "Explicit next verification/investigation action for recipient specialist"},
                "discovery_type": {"type": "string", "description": "For share_discovery: endpoint, api_route, object_id_surface, auth_surface, jwt_token, graphql_endpoint, sql_behavior, js_sink, file_upload, secret, candidate_finding"},
                "task_id": {"type": "string", "description": "For complete_task: INV-... task ID previously claimed via poll_handoffs"},
                "task_status": {"type": "string", "enum": ["completed", "failed", "blocked", "timed_out", "cancelled"], "default": "completed"},
                "summary": {"type": "string", "description": "Concise task rationale, discovery summary, or execution outcome"},
                "outcome": {"type": "string", "description": "Alias for summary on complete_task: concrete observed verification outcome"},
                "evidence_ref": {"type": "string", "description": "Evidence ID (EV-TOOL-...) or concrete HTTP/tool output excerpt"},
                "tool_exec_ids": {"type": "array", "items": {"type": "string"}, "description": "Optional TEX-... execution IDs linked to this follow-up"},
                "findings_discovered": {"type": "array", "items": {"type": "string"}, "description": "Optional vuln-... or CAND-... IDs discovered"},
                "tools_used": {"type": "array", "items": {"type": "string"}},
                "discovered": {"type": "array", "items": {"type": "string"}},
                "evidence": {"type": "string"},
                "exec_id": {"type": "string"},
                "followup_recommended": {"type": "boolean"},
                "http_method": {"type": "string"},
                "hypotheses_rejected": {"type": "array", "items": {"type": "string"}},
                "hypotheses_verified": {"type": "array", "items": {"type": "string"}},
                "methodology_ids": {"type": "array", "items": {"type": "string"}},
                "remaining_methodologies": {"type": "array", "items": {"type": "string"}},
                "session_id": {"type": "string"},
                "status": {"type": "string"},
                "tested": {"type": "boolean"},
                "instruction": {"type": "string", "description": "For evaluate_operator_instruction: raw operator chat instruction text"},
                "source_channel": {"type": "string", "default": "operator_chat", "description": "Origin channel (only 'operator_chat' is trusted for evaluation; target responses/retrieved content are rejected)"},
                "operator_token": {"type": "string", "description": "For apply_operator_scope_update: per-run host operator authentication token"},
                "actor": {"type": "string", "description": "Authenticated operator identity for audit log"},
                "reason": {"type": "string", "description": "Auditable justification for mid-run scope update"},
                "add_subdomains": {"type": "array", "items": {"type": "string"}, "description": "Explicit hostnames to add to authorized_subdomains"},
                "remove_subdomains": {"type": "array", "items": {"type": "string"}, "description": "Hostnames to remove from authorized_subdomains"},
                "add_excluded_assets": {"type": "array", "items": {"type": "string"}, "description": "Hostnames/URLs to add to excluded_assets"},
                "discovered_assets": {"type": "array", "items": {"type": "string"}, "description": "For record_discovered_assets: discovered hostnames/subdomains to classify and record without auto-authorizing"},
            },
            "required": ["action"],
        },
    },
    {
        "name": "strix_check_methodology_coverage",
        "description": (
            "Query the authoritative 180-methodology execution ledger before calling finish_scan. "
            "Reconciles genuinely evidenced executions vs unexecuted READY, BLOCKED_CONFIG, BLOCKED_SCOPE, "
            "INCONCLUSIVE, and NOT_APPLICABLE methodologies, unfinished specialist tasks, and uninvestigated "
            "high-priority hypotheses, returning grouped next specialist dispatch waves plus an honest "
            "partial-vs-full completion assessment (never creates a competing orchestrator)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "native_run_dir": {"type": "string", "description": "Optional explicit strix_runs/<run> path to sync before checking"},
                "max_next_ids": {"type": "integer", "default": 24, "description": "Maximum remaining READY methodology IDs to list"},
            },
        },
    },
    {
        "name": "strix_reason_attack_surface",
        "description": (
            "Living Application Knowledge Graph, Hypothesis Reasoning & Unified Dual-Source Brain tool for native agents. "
            "Core actions: 'get_attack_plan', 'ingest_observation', 'update_hypothesis', 'expand_attack_surface', "
            "'select_adaptive_plan', 'run_adaptive_step'. "
            "Phase 4.4/4.5 cognitive & Dual-KB actions: 'vuln_knowledge', 'differential_check', 'prioritize_question', "
            "'score_attack_paths', 'hypothesis_lifecycle', 'ingest_research', 'recursive_discovery', "
            "'dual_kb_investigate' (RedStack Vault + HackTricks unified investigation + canonical 180-methodology & specialist routing), "
            "'dual_kb_attack_chains', 'dual_kb_stats', 'read_knowledge_section' (read-only Layer-A section reader), "
            "'record_knowledge_outcome' (AG-12-gated outcome weighting)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "get_attack_plan",
                        "ingest_observation",
                        "update_hypothesis",
                        "expand_attack_surface",
                        "select_adaptive_plan",
                        "run_adaptive_step",
                        "vuln_knowledge",
                        "differential_check",
                        "prioritize_question",
                        "score_attack_paths",
                        "hypothesis_lifecycle",
                        "ingest_research",
                        "recursive_discovery",
                        "dual_kb_investigate",
                        "dual_kb_attack_chains",
                        "dual_kb_stats",
                        "read_knowledge_section",
                        "record_knowledge_outcome",
                        "run_verification_variant",
                        "run_controlled_validation",
                        "get_specialist_execution_audit",
                    ],
                },
                "agent_name": {"type": "string", "description": "Calling specialist agent name"},
                "endpoint": {"type": "string", "description": "Optional target endpoint for select_adaptive_plan / run_adaptive_step / differential_check / run_verification_variant"},
                "top_k": {"type": "integer", "description": "For select_adaptive_plan: max selected methodologies (default 5)"},
                "allow_intrusive": {"type": "boolean", "description": "Allow intrusive methodologies/tools (default false)"},
                "execute_tool": {"type": "boolean", "description": "For run_adaptive_step: run real bounded Kali tool (default true)"},
                "preferred_tool": {"type": "string", "description": "Optional explicit tool override for run_adaptive_step"},
                "budget_ratio": {"type": "number", "description": "Remaining budget ratio 0.0..1.0 (<=0.25 halts Wave-1 to protect AG-12 reserve)"},
                "time_ratio": {"type": "number", "description": "Remaining time ratio 0.0..1.0"},
                "current_depth": {"type": "integer", "description": "Current investigation depth (default 1)"},
                "max_probes": {"type": "integer", "description": "For expand_attack_surface: bounded non-destructive probe budget (default 12)"},
                "allow_active_probes": {"type": "boolean", "description": "For expand_attack_surface: allow strictly in-scope non-destructive GET/OPTIONS/HEAD probing"},
                "source_dir": {"type": "string", "description": "Optional authorized local source directory for passive route/middleware/ORM extraction"},
                "infra_dir": {"type": "string", "description": "Optional authorized local IaC/proxy/container config directory for passive infra intelligence"},
                "client_dir": {"type": "string", "description": "Optional authorized local mobile/client artifact directory for passive client-side intelligence"},
                "graphql_schema": {"type": "object", "description": "Optional observed GraphQL introspection payload"},
                "endpoints": {"type": "array", "items": {"type": "string"}, "description": "For ingest_observation / vuln_knowledge / dual_kb_investigate: in-scope routes"},
                "parameters": {"type": "array", "items": {"type": "string"}, "description": "For ingest_observation: newly discovered parameter/field names"},
                "method": {"type": "string", "description": "HTTP method observed (GET/POST/PUT/PATCH/DELETE/OPTIONS/HEAD)"},
                "source_url": {"type": "string", "description": "Source URL where observation was collected"},
                "evidence": {"type": "string", "description": "Concrete observed evidence excerpt"},
                "js_signals": {"type": "array", "items": {"type": "string"}},
                "hypothesis_id": {"type": "string", "description": "For update_hypothesis / differential_check / run_adaptive_step: hypothesis ID"},
                "status": {"type": "string", "enum": ["confirmed", "likely", "inconclusive", "rejected", "hypothesized"]},
                "evidence_ref": {"type": "string", "description": "Concrete supporting evidence reference"},
                "counterevidence": {"type": "string", "description": "Observed counterevidence or rejection rationale"},
                "baseline": {"type": "object", "description": "For differential_check: baseline HTTP response dict (status_code, headers, body, content_type, timing_ms, record_count)"},
                "test_case": {"type": "object", "description": "For differential_check: probe HTTP response dict compared against baseline"},
                "benign_control": {"type": "object", "description": "For differential_check: optional benign-control HTTP response dict for FP suppression"},
                "comparison_type": {
                    "type": "string",
                    "enum": ["unauth_vs_auth", "role_a_vs_role_b", "owner_a_vs_owner_b", "method_diff", "content_type_diff", "state_transition_diff", "param_representation_diff"],
                    "description": "For differential_check: differential comparison mode",
                },
                "vuln_class": {"type": "string", "description": "For differential_check / record_knowledge_outcome: canonical vulnerability class"},
                "candidates": {"type": "array", "items": {"type": "object"}, "description": "For prioritize_question: list of candidate security question dicts"},
                "weakness_links": {"type": "array", "items": {"type": "object"}, "description": "For score_attack_paths / dual_kb_attack_chains: observed weakness node dicts"},
                "signals": {"type": "string", "description": "For vuln_knowledge / dual_kb_investigate: observed application signals or anomaly summary"},
                "technologies": {"type": "array", "items": {"type": "string"}, "description": "For vuln_knowledge / dual_kb_investigate: detected tech stack"},
                "domain": {"type": "string", "description": "For vuln_knowledge / dual_kb_investigate: security domain filter (web/api/cloud/mobile/active_directory/binary_re)"},
                "platform": {"type": "string", "description": "For dual_kb_investigate: optional platform filter (linux/windows/android/ios/aws/azure)"},
                "specialist_id": {"type": "string", "description": "For dual_kb_investigate: calling specialist ID (AG-01..AG-16)"},
                "limit": {"type": "integer", "description": "Result cap for vuln_knowledge / dual_kb_investigate"},
                "topic": {"type": "string", "description": "For dual_kb_attack_chains: attack-chain topic query"},
                "query": {"type": "string", "description": "Query string for dual_kb_investigate / read_knowledge_section"},
                "knowledge_id": {"type": "string", "description": "For read_knowledge_section / record_knowledge_outcome: Dual-KB knowledge record ID"},
                "source": {"type": "string", "description": "Source filter or name (e.g. NVD, owasp_wstg, redstack_vault, hacktricks)"},
                "source_id": {"type": "string", "description": "For record_knowledge_outcome: knowledge source identifier"},
                "source_file": {"type": "string", "description": "For read_knowledge_section: relative source file path"},
                "section_query": {"type": "string", "description": "For read_knowledge_section: heading or keyword within source section"},
                "max_chars": {"type": "integer", "description": "For read_knowledge_section: bounded output character budget (400..3600)"},
                "outcome_type": {"type": "string", "description": "For record_knowledge_outcome: verified_positive | false_positive | inconclusive"},
                "ag12_verified": {"type": "boolean", "description": "For record_knowledge_outcome: whether AG-12 independently verified the outcome"},
                "methodology_id": {"type": "string", "description": "Canonical methodology ID from the 180-methodology catalog"},
                "notes": {"type": "string", "description": "Structured rationale or audit notes"},
                "lifecycle_action": {
                    "type": "string",
                    "enum": ["merge", "expire_stale", "resurrect", "evaluate_alternatives"],
                    "description": "For hypothesis_lifecycle: lifecycle operation",
                },
                "hypotheses": {"type": "array", "items": {"type": "object"}, "description": "For hypothesis_lifecycle: optional explicit hypotheses list"},
                "target_id": {"type": "string", "description": "For hypothesis_lifecycle(resurrect): target hypothesis ID"},
                "new_evidence": {"type": "string", "description": "For hypothesis_lifecycle(resurrect): new concrete evidence reference"},
                "max_age_hours": {"type": "number", "description": "For hypothesis_lifecycle(expire_stale): staleness threshold in hours"},
                "research_item": {"type": "object", "description": "For ingest_research: advisory/research item dict"},
                "discovered_items": {"type": "array", "items": {"type": "object"}, "description": "For recursive_discovery: newly discovered endpoint/asset dicts"},
                "seen_urls": {"type": "array", "items": {"type": "string"}, "description": "For recursive_discovery: already-visited URLs"},
                "variant_spec": {"type": "object", "description": "For run_verification_variant: reviewed bounded HTTP/API verification test spec"},
                "validation_spec": {"type": "object", "description": "For run_controlled_validation: controlled local security validation test spec (topic, target_url, hypothesis_class, method, params, body, headers, baseline_url, marker, evidence_indicators, contradiction_indicators, specialist_id, methodology_id, expected_secure_behavior, cwe, severity)"},
                "commercial_safe_only": {"type": "boolean", "description": "Restrict knowledge retrieval to redistributable/commercial-safe licenses only"},
                "auth_sessions": {"type": "object", "description": "Optional synthetic test-role header maps for run_verification_variant (e.g. {'user_a': {'Authorization': '...'}, 'user_b': {...}})"},
                "forms": {"type": "array", "items": {"type": "object"}, "description": "For ingest_observation: discovered HTML/API form definitions"},
                "headers": {"type": "object", "description": "For ingest_observation / verification: observed HTTP header map"},
            },
            "required": ["action"],
        },
    },
    {
        "name": "strix_get_specialist_dispatch_plan",
        "description": (
            "Return the authoritative, intelligence-driven Specialist Dispatch Plan for the current run: "
            "applicable specialists, priority-ranked INV-* tasks, exact ready-to-execute native "
            "`create_agent(name=..., skills=..., inherit_context=False, task=...)` blueprints with "
            "compact tailored contexts (~2 KB each, never 378 KB parent dumps), non-applicable domains "
            "with reasons, and active agent/depth/request budgets."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "refresh": {"type": "boolean", "default": False, "description": "Re-evaluate dispatch plan from latest domain intel & discoveries"},
                "wave": {"type": "string", "enum": ["all", "wave1", "wave2"], "default": "all"},
                "target": {"type": "string", "description": "Optional target URL entered interactively in TUI (auto-binds run context when launched without -t)"},
                "instruction": {"type": "string", "description": "Optional operator prompt entered interactively in TUI"},
            },
        },
    },
    {
        "name": "strix_get_specialist_context",
        "description": (
            "Build and return a compact, specialty-filtered intelligence context package (~2 KB) and "
            "`create_agent(..., inherit_context=False)` payload for a single canonical specialist "
            "(e.g. AG-06, AG-07, AG-08, AG-11, AG-12, API-Team-Lead, AuthZ-IDOR-Team-Lead)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "specialist_id": {"type": "string", "description": "Canonical specialist ID or name (e.g. AG-07, AG-08, API-Team-Lead)"},
            },
            "required": ["specialist_id"],
        },
    },
    {
        "name": "strix_manage_attack_chains",
        "description": (
            "Phase 3 Attack-Chain Intelligence coordinator. Actions: 'analyze' (correlates findings, "
            "shared discoveries, and linked endpoints into candidate multi-step chains without assuming "
            "exploitability), 'list' (returns current chains and states), 'validate_safe' (runs safe, "
            "non-destructive, scope-enforced precondition comparison checks; caps at PARTIALLY_VALIDATED "
            "until AG-12 verification), 'verify_independently' (AG-12 independent chain reproduction "
            "verdict transitioning chain to CONFIRMED, REJECTED, or INCONCLUSIVE with SHA-256 seal)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["analyze", "list", "validate_safe", "advance_lifecycle", "verify_independently"]},
                "chain_id": {"type": "string", "description": "Target CHAIN-... ID for validate_safe or verify_independently"},
                "allow_live_probes": {"type": "boolean", "default": False, "description": "Run safe non-destructive scoped GET comparison probes"},
                "verifier_agent": {"type": "string", "default": "Verification-Team-Lead"},
                "reproduced": {"type": "boolean", "default": False},
                "preconditions_met": {"type": "boolean", "default": False},
                "independent_evidence_refs": {"type": "array", "items": {"type": "string"}},
                "verified_endpoints": {"type": "array", "items": {"type": "string"}, "description": "Endpoints verified independently during chain validation"},
                "original_agent": {"type": "string", "description": "Original proposer agent ID/name for independence verification"},
                "verdict": {"type": "string", "enum": ["ACCEPTED", "REJECTED", "INCONCLUSIVE", ""]},
                "notes": {"type": "string"},
            },
            "required": ["action"],
        },
    },
    {
        "name": "strix_verify_finding_independently",
        "description": (
            "Phase 3 AG-12 Independent Finding Verification Guard. Enforces verifier != original_agent, "
            "independent evidence provenance (never copying original conclusion), precondition & expected-vs-observed "
            "comparison, automatic downgrade of CONFIRMED if not reproducible, and tamper-evident SHA-256 sealing."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "finding_id": {"type": "string"},
                "original_agent": {"type": "string"},
                "verifier_agent": {"type": "string", "default": "Verification-Team-Lead"},
                "reproduced": {"type": "boolean"},
                "preconditions_met": {"type": "boolean", "default": True},
                "expected_secure_behavior": {"type": "string"},
                "observed_behavior": {"type": "string"},
                "independent_evidence_refs": {"type": "array", "items": {"type": "string"}},
                "original_evidence_refs": {"type": "array", "items": {"type": "string"}},
                "previous_state": {"type": "string", "default": "UNDER_INVESTIGATION"},
                "false_positive_reason": {"type": "string"},
                "endpoint": {"type": "string", "default": "/"},
                "cwe": {"type": "string", "default": ""},
                "severity": {"type": "string", "default": "medium"},
                "methodology_id": {"type": "string", "default": ""},
                "title": {"type": "string", "default": ""},
                "action": {"type": "string", "default": "verify"},
                "notes": {"type": "string"},
            },
            "required": ["finding_id", "reproduced", "expected_secure_behavior", "observed_behavior"],
        },
    },
    {
        "name": "strix_manage_endpoint_inventory",
        "description": (
            "Phase 3 Structured 15-Field Endpoint Intelligence Inventory. Actions: 'upsert' (records "
            "endpoint method, path, params, content types, auth/authz observations, response patterns, "
            "and testing status), 'link' (links workflow peer endpoints), 'list' (returns prioritized inventory), "
            "'analyze' / 'coverage_intelligence' (returns attack-surface & coverage gaps)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["upsert", "link", "list", "analyze", "coverage_intelligence"]},
                "http_method": {"type": "string", "default": "GET"},
                "url_path": {"type": "string"},
                "query_parameters": {"type": "array", "items": {"type": "string"}},
                "input_fields": {"type": "array", "items": {"type": "string"}},
                "request_content_type": {"type": "string"},
                "response_content_type": {"type": "string"},
                "auth_requirements": {"type": "string"},
                "authz_observations": {"type": "array", "items": {"type": "string"}},
                "response_patterns": {"type": "array", "items": {"type": "string"}},
                "testing_status": {"type": "string"},
                "associated_finding_ids": {"type": "array", "items": {"type": "string"}},
                "discovery_source": {"type": "string"},
            },
            "required": ["action"],
        },
    },
    {
        "name": "strix_check_budget_and_depth",
        "description": (
            "Phase 3 Live Cost, Budget, Emergency-Stop & Level 0-4 Investigation Depth Gate. "
            "Checks global scan budget, per-agent budget, follow-up cap, HTTP request cap, cancellation, "
            "emergency stop, and returns dynamic Level 0-4 investigation depth recommendation."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "agent_name": {"type": "string"},
                "requested_depth": {"type": "integer", "default": 1},
                "evidence_strength": {"type": "number", "default": 0.5},
                "risk_severity": {"type": "string", "default": "medium"},
                "has_related_endpoints": {"type": "boolean", "default": False},
                "has_chain_candidate": {"type": "boolean", "default": False},
                "record_http_requests": {"type": "integer", "default": 0},
                "record_duplicate_requests": {"type": "integer", "default": 0},
                "record_tool_exec_sec": {"type": "number", "default": 0.0},
            },
        },
    },
]


def _effective_bound_ids() -> tuple[str, str]:
    pid = (_BOUND_PROJECT_ID or os.environ.get("STRIX_ACTIVE_PROJECT_ID", "")).strip()
    rid = (_BOUND_RUN_ID or os.environ.get("STRIX_ACTIVE_RUN_ID", "")).strip()
    if not pid and os.environ.get("STRIX_INTERACTIVE_SESSION_FILE"):
        try:
            from nexus.interactive_session_bridge import resolve_interactive_ids
            s_pid, s_rid, _ = resolve_interactive_ids()
            pid = pid or s_pid
            rid = rid or s_rid
        except Exception:
            pass
    return pid, rid


def _resolve_active_context(
    *,
    target_hint: str = "",
    instruction_hint: str = "",
) -> tuple[AssessmentStateStore | None, ScopeManifest | None, str, str]:
    pid = (_BOUND_PROJECT_ID or os.environ.get("STRIX_ACTIVE_PROJECT_ID", "")).strip()
    rid = (_BOUND_RUN_ID or os.environ.get("STRIX_ACTIVE_RUN_ID", "")).strip()
    if not pid and os.environ.get("STRIX_INTERACTIVE_SESSION_FILE"):
        try:
            from nexus.interactive_session_bridge import ensure_interactive_session_bound, resolve_interactive_ids
            s_pid, s_rid, _ = resolve_interactive_ids()
            if not s_pid or target_hint:
                st = ensure_interactive_session_bound(target_hint=target_hint, instruction_hint=instruction_hint)
                s_pid = str(st.get("project_id") or s_pid or "").strip()
                s_rid = str(st.get("run_id") or s_rid or "").strip()
            pid = s_pid
            rid = s_rid
        except Exception:
            pass
    if not pid:
        return None, None, "", ""
    pdir = PROJECTS_ROOT / pid
    if not pdir.is_dir():
        return None, None, pid, rid
    store = AssessmentStateStore(pdir)
    eff_rid = rid or (store.get_active_run_id() if hasattr(store, "get_active_run_id") else "")

    # Prefer run-scoped manifest on disk FIRST so authenticated mid-run scope updates propagate immediately!
    manifest: ScopeManifest | None = None
    if eff_rid:
        try:
            from enterprise.safety import load_run_scoped_manifest
            manifest = load_run_scoped_manifest(pdir, eff_rid)
        except Exception:
            manifest = None

    if manifest is None:
        proj = store.load_project() or {}
        m_dict = proj.get("manifest") or {}
        if not m_dict:
            sf = pdir / "scope_manifest.json"
            if sf.is_file():
                try:
                    raw = json.loads(sf.read_text(encoding="utf-8", errors="ignore"))
                    m_dict = raw.get("manifest") if isinstance(raw.get("manifest"), dict) else raw
                except Exception:
                    m_dict = {}
        if not m_dict or not m_dict.get("primary_domain"):
            return store, None, pid, eff_rid
        manifest = ScopeManifest.from_dict(m_dict)
    return store, manifest, pid, eff_rid


def _is_ag12_caller(agent_name: str, specialist_id: str = "") -> bool:
    sid = str(specialist_id or "").upper().strip()
    low = str(agent_name or "").lower().strip()
    return sid == "AG-12" or "ag-12" in low or "verification" in low or "verifier" in low


def _build_runtime_directive(
    store: AssessmentStateStore | None,
    pid: str,
    rid: str,
) -> dict[str, Any]:
    """Central wall-clock, budget & Wave-1 -> AG-12 handoff enforcement state."""
    total_sec = max(60, int(float(os.environ.get("STRIX_SCAN_TIMEOUT_SEC") or 420)))
    reserve_pct = max(0.15, min(0.45, float(os.environ.get("STRIX_VERIFICATION_RESERVE_PCT") or 0.25)))
    reserved_sec = max(45, int(round(total_sec * reserve_pct)))
    wave1_deadline_sec = max(30, total_sec - reserved_sec)

    elapsed_sec = 0.0
    started_at_str = ""
    if store is not None and rid and hasattr(store, "get_assessment_run"):
        try:
            rrec = store.get_assessment_run(rid) or {}
            started_at_str = str(rrec.get("started_at") or "")
            if started_at_str:
                s_iso = started_at_str[:-1] + "+00:00" if started_at_str.endswith("Z") else started_at_str
                dt = datetime.datetime.fromisoformat(s_iso)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=datetime.timezone.utc)
                elapsed_sec = max(0.0, (datetime.datetime.now(datetime.timezone.utc) - dt.astimezone(datetime.timezone.utc)).total_seconds())
        except Exception:
            elapsed_sec = 0.0

    # Optional deterministic clock override for isolated verification tests (never alters production defaults)
    if os.environ.get("STRIX_TEST_ELAPSED_SEC"):
        try:
            elapsed_sec = max(0.0, float(os.environ["STRIX_TEST_ELAPSED_SEC"]))
        except Exception:
            pass

    remaining_sec = max(0.0, float(total_sec) - elapsed_sec)
    remaining_time_ratio = round(remaining_sec / max(1.0, float(total_sec)), 3)
    verification_reserve_active = bool(elapsed_sec >= wave1_deadline_sec or remaining_sec <= reserved_sec)

    findings_count = 0
    unfinished_tasks_count = 0
    ag12_pending = False
    remaining_budget_ratio = 1.0
    if store is not None:
        try:
            if rid and hasattr(store, "get_run_findings"):
                findings_count = len(store.get_run_findings(rid) or [])
            if hasattr(store, "get_finding_events"):
                findings_count = max(findings_count, len(store.get_finding_events(project_id=pid, run_id=rid, limit=50) or []))
            if hasattr(store, "get_tool_investigation_tasks"):
                all_t = store.get_tool_investigation_tasks(project_id=pid, run_id=rid, limit=150) or []
                for t in all_t:
                    st = str(t.get("status") or "").lower()
                    if st in ("queued", "assigned", "dispatched", "running"):
                        unfinished_tasks_count += 1
                        if str(t.get("assigned_specialist_id") or "") == "AG-12":
                            ag12_pending = True
            from nexus.execution_trace import CostPerformanceTracker
            bg = CostPerformanceTracker(store, run_id=rid).check_budget_gate()
            remaining_budget_ratio = round(float(bg.get("remaining_budget_ratio", 1.0 if bg.get("allowed", True) else 0.0)), 3)
        except Exception:
            pass

    ag12_required = bool(findings_count > 0 or ag12_pending)
    if verification_reserve_active:
        req_action = "STOP_NEW_PROBES_COMPLETE_TASK_AND_FINISH_FOR_AG12"
    elif remaining_budget_ratio <= 0.15:
        req_action = "CONSERVE_BUDGET_VERIFY_EXISTING_CANDIDATES"
    else:
        req_action = "CONTINUE_FOCUSED_INVESTIGATION"

    return {
        "started_at": started_at_str,
        "elapsed_sec": round(elapsed_sec, 2),
        "total_budget_sec": total_sec,
        "wave1_deadline_sec": wave1_deadline_sec,
        "reserved_verification_sec": reserved_sec,
        "remaining_sec": round(remaining_sec, 2),
        "remaining_time_ratio": remaining_time_ratio,
        "remaining_budget_ratio": remaining_budget_ratio,
        "verification_reserve_active": verification_reserve_active,
        "ag12_required": ag12_required,
        "findings_count": findings_count,
        "unfinished_tasks_count": unfinished_tasks_count,
        "required_completion_action": req_action,
    }


_LIVE_TOOL_SCHEMAS: dict[str, dict[str, Any]] = {
    str(t.get("name") or ""): dict(t.get("inputSchema") or {})
    for t in TOOLS
    if isinstance(t, dict) and t.get("name")
}


def _log_telemetry(
    tool_name: str,
    args: dict[str, Any],
    result_count: int,
    *,
    status: str = "ok",
    duration_ms: float = 0.0,
    error: str = "",
    result_preview: str = "",
    validation_ok: bool = True,
) -> None:
    safe_a = args if isinstance(args, dict) else {}
    eff_pid, eff_rid = _effective_bound_ids()
    record_mcp_invocation(
        server="strix-live-intelligence",
        tool_name=tool_name,
        args=safe_a,
        duration_ms=duration_ms,
        status=status,
        result_count=result_count,
        error=str(error)[:160] if error else "",
        validation_ok=validation_ok,
        project_id=str(eff_pid),
        run_id=str(eff_rid),
        action=str(safe_a.get("action") or "")[:64],
        query=str(safe_a.get("title") or safe_a.get("action") or safe_a.get("target") or "")[:120],
        result_preview=str(result_preview)[:200] if result_preview else "",
        log_path=MCP_TELEMETRY_LOG,
    )


def _interactive_block_response() -> dict[str, Any] | None:
    if not os.environ.get("STRIX_INTERACTIVE_SESSION_FILE"):
        return None
    try:
        from nexus.interactive_session_bridge import read_session_state
        st = read_session_state()
        if st.get("blocked"):
            return {
                "blocked": True,
                "reason": str(st.get("block_reason") or "authorization_or_scope_blocked"),
                "target": str(st.get("target_url") or ""),
            }
    except Exception:
        pass
    return None


def _handle_get_domain_intelligence(args: dict[str, Any]) -> dict[str, Any]:
    store, manifest, pid, rid = _resolve_active_context(
        target_hint=str(args.get("target") or ""),
        instruction_hint=str(args.get("instruction") or ""),
    )
    if store is None or manifest is None:
        blk = _interactive_block_response()
        if blk:
            return blk
        return {"error": "no_active_run_context", "project_id": pid, "run_id": rid}
    if check_emergency_stop(store.project_dir):
        return {"blocked": True, "reason": "emergency_stop_active", "project_id": pid, "run_id": rid}

    profile = build_domain_intelligence_profile(
        store,
        manifest,
        probe_live=True,
        probe_discovery_files=True,
        run_id=rid,
        force_refresh=bool(args.get("refresh", False)),
    )
    hyps = generate_out_of_the_box_hypotheses(store, profile)
    app_m = profile.get("application_model") or {}
    return {
        "project_id": pid,
        "run_id": rid,
        "authoritative_cli_target": manifest.seed_url,
        "live_probed": bool(profile.get("live_probed")),
        "probe_count": int(profile.get("probe_count") or 0),
        "live_http_status": profile.get("live_http_status", 0),
        "web_server": profile.get("web_server", ""),
        "technologies": profile.get("technologies") or [],
        "cdn_waf_proxy": profile.get("cdn_waf_proxy") or [],
        "live_headers": profile.get("live_headers") or {},
        "cookies": profile.get("cookies") or [],
        "api_routes": profile.get("api_routes") or [],
        "auth_surfaces": profile.get("auth_surfaces") or [],
        "js_bundles": profile.get("js_bundles") or [],
        "js_signals": profile.get("js_signals") or [],
        "parameters": profile.get("parameters") or [],
        "discovered_paths": (profile.get("discovered_paths") or [])[:40],
        "infrastructure": profile.get("infrastructure") or {},
        "functionality_detected": profile.get("functionality_detected") or [],
        "attack_surface_graph": profile.get("attack_surface_graph") or {},
        "application_model": {
            "workflows_detected": app_m.get("workflows_detected") or [],
            "object_id_surfaces": (app_m.get("object_id_surfaces") or [])[:15],
            "forms": (app_m.get("forms") or [])[:10],
            "openapi_operations_count": len(app_m.get("openapi_operations") or []),
            "openapi_operations_sample": (app_m.get("openapi_operations") or [])[:15],
            "js_route_calls_sample": (app_m.get("js_route_calls") or [])[:15],
            "exposed_sourcemaps": app_m.get("exposed_sourcemaps") or [],
            "security_posture": app_m.get("security_posture") or {},
            "relationships_sample": (app_m.get("relationships") or [])[:20],
        },
        "out_of_the_box_hypotheses": [
            {
                "id": h.get("hypothesis_id"),
                "priority_score": h.get("priority_score", 70),
                "domain": h.get("domain", ""),
                "component": h.get("component"),
                "agent": h.get("perspective_agent"),
                "title": h.get("title"),
                "affected_endpoints": h.get("affected_endpoints") or [],
                "affected_parameters": h.get("affected_parameters") or [],
                "vulnerability_classes": h.get("vulnerability_classes") or [],
                "methodologies": h.get("recommended_methodologies") or [],
                "tools": h.get("recommended_tools") or [],
                "safe_verification_steps": h.get("safe_verification_steps", ""),
                "status": h.get("status", "hypothesized"),
            }
            for h in hyps[:12]
        ],
    }


def _handle_investigate_finding(args: dict[str, Any]) -> dict[str, Any]:
    store, manifest, pid, rid = _resolve_active_context()
    if store is None or manifest is None:
        return {"error": "no_active_run_context", "project_id": pid, "run_id": rid}
    if check_emergency_stop(store.project_dir):
        return {"blocked": True, "reason": "emergency_stop_active", "project_id": pid, "run_id": rid}

    target_url = str(args.get("target") or manifest.seed_url or "").strip()
    in_sc, sc_why = is_in_scope(target_url, manifest)
    if not in_sc:
        return {
            "blocked": True,
            "reason": f"scope_blocked:{sc_why}",
            "preserved_status": "UNVERIFIED_BLOCKED",
            "authoritative_cli_target": manifest.seed_url,
        }

    cfg = load_config()
    di_cfg = dict(cfg.get("deep_investigation") or {})
    max_execs = safe_int(args.get("max_executions", 4), 4, 1, min(safe_int(di_cfg.get("max_followups_per_finding", 6), 6, 1, 8), 8))
    max_depth = safe_int(args.get("max_depth", 2), 2, 1, min(safe_int(di_cfg.get("max_depth", 3), 3, 1, 3), 3))

    finding = {
        "id": new_id("CAND"),
        "title": str(args.get("title") or "Candidate Finding"),
        "target": target_url,
        "affected_url": target_url,
        "endpoint": str(args.get("endpoint") or "/"),
        "parameter": str(args.get("parameter") or ""),
        "cwe": str(args.get("cwe") or ""),
        "evidence": str(args.get("evidence") or ""),
        "methodology_id": str(args.get("methodology_id") or ""),
        "validation_status": "Candidate",
        "discovered_by_agent": str(args.get("agent_name") or "native_strix"),
    }

    inv = discover_kali_tools(use_cache_max_age_sec=300)
    _eff_intr_inv = bool(
        getattr(manifest, "allow_intrusive_testing", False)
        or os.environ.get("STRIX_ALLOW_INTRUSIVE", "").strip() == "1"
        or os.environ.get("STRIX_ALLOW_ALL", "").strip() == "1"
    )
    orch = DynamicInvestigationOrchestrator(
        store,
        manifest,
        run_id=rid,
        allow_intrusive=_eff_intr_inv,
        max_depth=max_depth,
        max_followups_per_finding=max_execs,
        max_total_executions=max_execs,
        time_budget_sec=30,
        inventory=inv,
    )
    plan = plan_finding_investigation(finding, inventory=inv, allow_intrusive=_eff_intr_inv, depth=1)
    inv_res = orch.investigate_findings_dynamically([finding])
    orch.build_snapshot(persist=True)

    # Also execute bounded live DeepInvestigationEngine playbook against this candidate (within netns/egress guard!)
    deep_inv_summary: dict[str, Any] = {}
    try:
        die = DeepInvestigationEngine(
            store,
            manifest,
            run_id=rid,
            config_override={"max_total_requests": max(4, max_execs * 2), "time_budget_sec": 20, "max_depth": max_depth},
        )
        deep_inv_summary = die.run_recursive_investigation(
            initial_findings=[finding],
            run_live_validation=True,
        ) or {}
    except Exception as _die_exc:
        deep_inv_summary = {"skipped_or_error": str(_die_exc)[:160]}

    # Trigger live finding-driven specialist follow-up tasks + mandatory AG-12 independent verification task!
    followup_pack = generate_finding_followup_tasks(
        store,
        manifest,
        finding,
        run_id=rid,
        event_type="finding_created",
        kali_inventory=inv,
        current_round=1,
        cfg=cfg,
    )

    # Automatically ingest observed endpoint/parameter into living KnowledgeGraph & ApplicationModel
    try:
        ingest_live_observation_and_reason(
            store,
            manifest,
            {
                "endpoints": [finding["endpoint"]] + list(orch.known_endpoints[:6]),
                "parameters": [finding["parameter"]] if finding.get("parameter") else [],
                "source_url": target_url,
                "evidence": finding["evidence"][:300],
            },
            run_id=rid,
        )
    except Exception:
        pass

    # Return newly discovered candidates & real tool executions honestly (raw alerts remain Candidate/Unverified)
    exec_summaries = []
    for e in orch.executions:
        ev_env = ((e.get("parsed") or {}).get("execution_env") or {})
        exec_summaries.append({
            "exec_id": e.get("exec_id", ""),
            "tool_name": e.get("tool_name", ""),
            "target": e.get("target", ""),
            "status": e.get("execution_status", ""),
            "exit_code": e.get("exit_code", 0),
            "evidence_id": e.get("evidence_id", ""),
            "evidence_sha256": str(e.get("evidence_sha256") or "")[:16],
            "findings_count": len(e.get("findings_produced") or []),
            "execution_environment": ev_env.get("execution_environment", ""),
            "netns_verified": bool(ev_env.get("netns_verified", False)),
            "child_netns_inode": ev_env.get("child_netns_inode", ""),
            "child_interfaces": ev_env.get("child_interfaces", ""),
        })
    # Also surface any unconsumed sibling discoveries in the same run so agents can immediately act on them
    caller_ag = str(args.get("agent_name") or "native_strix")
    shared_all = (
        store.load_run_dataset(rid, "nexus_shared_discoveries", [])
        if (rid and hasattr(store, "load_run_dataset"))
        else store.load_dataset("nexus_shared_discoveries", [])
    ) or []
    pending_sibling = [
        {
            "discovery_id": d.get("discovery_id"),
            "published_by": d.get("published_by") or d.get("agent_name"),
            "discovery_type": d.get("discovery_type"),
            "target": d.get("target"),
            "summary": d.get("summary"),
            "followup_task_ids": d.get("followup_task_ids") or [],
        }
        for d in shared_all
        if (d.get("published_by") or d.get("agent_name")) != caller_ag and caller_ag not in (d.get("consumed_by") or [])
    ][:5]
    new_cands = [
        {
            "id": nf.get("id", ""),
            "title": nf.get("title", ""),
            "severity": nf.get("severity", "info"),
            "endpoint": nf.get("endpoint", "/"),
            "cwe": nf.get("cwe", ""),
            "validation_status": "Candidate (requires independent 2x verification before Confirmed)",
            "evidence_preview": str(nf.get("evidence") or "")[:240],
            "parent_finding_id": nf.get("parent_finding_id", finding["id"]),
            "depth": nf.get("investigation_depth", 1),
        }
        for nf in orch.discovered_findings
        if nf.get("id") != finding["id"]
    ]
    return {
        "project_id": pid,
        "run_id": rid,
        "parent_candidate_id": finding["id"],
        "original_evidence_preserved": True,
        "hypotheses": plan.get("hypotheses") or [],
        "recommended_methodologies": plan.get("recommended_methodologies") or [],
        "executions_run": len(exec_summaries),
        "executions": exec_summaries,
        "deep_investigation_summary": {
            "status": deep_inv_summary.get("status", "executed"),
            "requests_made": deep_inv_summary.get("requests_made", 0),
            "new_findings_count": len(deep_inv_summary.get("discovered_findings") or []),
            "followup_tasks_count": len(deep_inv_summary.get("followup_tasks") or []),
        },
        "finding_event_id": followup_pack.get("event_id", ""),
        "triggered_followup_task_ids": followup_pack.get("followup_task_ids") or [],
        "native_specialist_dispatch_blueprints": followup_pack.get("dispatch_blueprints") or [],
        "newly_discovered_candidates": new_cands,
        "pending_sibling_discoveries": pending_sibling,
        "discovered_endpoints": orch.known_endpoints[:20],
        "discovered_js_files": orch.known_js_files[:10],
        "remaining_opportunities": orch.remaining_opportunities[:6],
        "next_step_guidance": (
            "Spawn the returned native_specialist_dispatch_blueprints via create_agent(..., inherit_context=False) "
            "for follow-up and mandatory AG-12 independent 2x verification before calling create_vulnerability_report."
        ),
    }


def _recommend_handoff_teams(
    discovery_type: str,
    summary: str,
    *,
    endpoint: str = "",
    parameter: str = "",
    cwe: str = "",
    methodology_id: str = "",
    explicit_recipient: str = "",
) -> list[str]:
    """Resolve canonical recipient specialist IDs using structured metadata routing (never blind substring alone)."""
    teams: list[str] = []
    if explicit_recipient:
        ex_sid = resolve_specialist_id(explicit_recipient)
        if ex_sid and ex_sid != "AG-01":
            teams.append(ex_sid)
    prim_sid, _ = route_signal_to_specialist(
        methodology_id=methodology_id,
        cwe=cwe,
        discovery_type=discovery_type,
        endpoint=endpoint,
        parameter=parameter,
        summary=summary,
        default="AG-12",
    )
    if prim_sid and prim_sid not in teams:
        teams.append(prim_sid)
    if discovery_type.lower() in ("candidate_finding", "vulnerability") and "AG-12" not in teams:
        teams.append("AG-12")
    return [
        f"{sid} ({(SPECIALIST_REGISTRY_BY_ID.get(sid) or {}).get('agent_name', sid)})"
        for sid in teams[:4]
    ]


def _handle_coordinate_specialist_work(args: dict[str, Any]) -> dict[str, Any]:
    store, manifest, pid, rid = _resolve_active_context()
    if store is None or manifest is None:
        return {"error": "no_active_run_context", "project_id": pid, "run_id": rid}
    if check_emergency_stop(store.project_dir):
        return {"blocked": True, "reason": "emergency_stop_active", "project_id": pid, "run_id": rid}

    action = str(args.get("action") or "list_shared_state").strip().lower()
    cfg = load_config()
    ah = dict(cfg.get("agent_hierarchy") or {})
    max_depth = int(ah.get("max_hierarchy_depth", 3))
    max_tasks = int(ah.get("max_total_task_budget", 180))
    bus = CollaborationBus(store.db_path, max_task_budget=max_tasks, run_id=rid)

    agent_name = str(args.get("agent_name") or "native_agent").strip()
    parent_agent = str(args.get("parent_agent") or "AG-01").strip()
    team_lead_id = str(args.get("team_lead_id") or "").strip()
    depth = safe_int(args.get("depth", 2), 2, 0, 10)
    meth_id = str(args.get("methodology_id") or "").strip()
    target = str(args.get("target") or manifest.seed_url).strip()
    summary = str(args.get("summary") or "").strip()
    tools_used = [str(t) for t in (args.get("tools_used") or []) if str(t).strip()]

    shared_key = "nexus_shared_discoveries"
    shared_list = (
        store.load_run_dataset(rid, shared_key, [])
        if (rid and hasattr(store, "load_run_dataset"))
        else store.load_dataset(shared_key, [])
    ) or []

    def _save_shared(items: list[dict[str, Any]]) -> None:
        trimmed = items[-80:]
        if rid and hasattr(store, "save_run_dataset"):
            store.save_run_dataset(rid, shared_key, trimmed)
        store.save_dataset(shared_key, trimmed)

    caller_spec_id = resolve_specialist_id(team_lead_id or agent_name, default="")

    def _pending_for(caller: str, caller_sid: str = "") -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        eff_sid = caller_sid or resolve_specialist_id(caller, default="")
        unconsumed = []
        for d in shared_list:
            if (d.get("published_by") or d.get("agent_name")) == caller:
                continue
            if caller in (d.get("consumed_by") or []):
                continue
            rec_spec = str(d.get("intended_recipient_specialty") or "")
            rec_list = list(d.get("intended_recipient_specialties") or [])
            if eff_sid and (rec_spec or rec_list):
                if not any(specialists_are_compatible(eff_sid, rs) for rs in ([rec_spec] + rec_list) if rs):
                    continue
            unconsumed.append(d)
        all_t = store.get_tool_investigation_tasks(project_id=pid, run_id=rid, limit=150) if hasattr(store, "get_tool_investigation_tasks") else []
        # Strictly dispatch live queued/assigned tasks matching caller specialty — NEVER dispatch post-run planned ideas or unrelated specialties!
        compat_t = []
        for t in all_t:
            if str(t.get("status") or "").lower() not in ("queued", "assigned"):
                continue
            t_spec = str(t.get("assigned_specialist_id") or t.get("agent") or "")
            if eff_sid and t_spec and t_spec.lower() not in ("unassigned", "native_strix"):
                if not specialists_are_compatible(eff_sid, t_spec):
                    continue
            compat_t.append(t)
        compat_t.sort(key=lambda x: (-int(x.get("priority") or 50), int(x.get("depth") or 1)))
        return unconsumed[-10:], compat_t[:25]

    rt_directive = _build_runtime_directive(store, pid, rid)
    is_ag12 = _is_ag12_caller(agent_name, caller_spec_id)

    if action == "get_active_scope":
        return {
            "project_id": pid,
            "run_id": rid,
            "scope_version": int(getattr(manifest, "scope_version", 1)),
            "manifest_sha256": manifest.manifest_sha256,
            "primary_domain": manifest.primary_domain,
            "seed_url": manifest.seed_url,
            "authorized_subdomains": list(manifest.authorized_subdomains or []),
            "excluded_assets": list(manifest.excluded_assets or []),
            "passive_discovery_allowed": bool(getattr(manifest, "passive_discovery_allowed", True)),
            "allow_third_party": bool(manifest.allow_third_party),
            "max_requests_per_sec": manifest.max_requests_per_sec,
            "max_concurrency": manifest.max_concurrency,
            "scope_update_history": list(getattr(manifest, "scope_update_history", []) or [])[-10:],
        }

    if action == "evaluate_operator_instruction":
        from enterprise.safety import evaluate_operator_instruction, verify_operator_scope_token
        instr = str(args.get("instruction") or summary or "").strip()
        s_chan = str(args.get("source_channel") or "operator_chat").strip()
        op_tok = str(args.get("operator_token") or "").strip()
        tok_ok = bool(op_tok and rid and verify_operator_scope_token(store.project_dir, rid, op_tok))
        prog_obj = None
        if manifest.program_slug:
            try:
                from bugbounty.program_profile import ProgramProfile
                prog_obj = ProgramProfile.load(manifest.program_slug)
            except Exception:
                prog_obj = None
        ev = evaluate_operator_instruction(
            instr,
            manifest,
            source_channel=s_chan,
            has_valid_operator_token=tok_ok,
            program_obj=prog_obj,
        )
        ev["project_id"] = pid
        ev["run_id"] = rid
        ev["scope_version"] = int(getattr(manifest, "scope_version", 1))
        return ev

    if action == "apply_operator_scope_update":
        from enterprise.safety import apply_authenticated_scope_update
        res = apply_authenticated_scope_update(
            store.project_dir,
            rid,
            actor=str(args.get("actor") or "Authenticated Operator").strip(),
            reason=str(args.get("reason") or summary or "").strip(),
            add_subdomains=[str(x) for x in (args.get("add_subdomains") or []) if str(x).strip()],
            remove_subdomains=[str(x) for x in (args.get("remove_subdomains") or []) if str(x).strip()],
            add_excluded_assets=[str(x) for x in (args.get("add_excluded_assets") or []) if str(x).strip()],
            operator_token=str(args.get("operator_token") or "").strip(),
            authenticated_host_channel=False,  # MCP callers MUST present valid per-run host token
            source_channel=str(args.get("source_channel") or "operator_chat").strip(),
        )
        if res.get("ok") and hasattr(store, "save_run_dataset"):
            store.save_run_dataset(rid, "scope_update_audit", list((res.get("manifest") or {}).get("scope_update_history") or []))
        return res

    if action == "record_discovered_assets":
        from enterprise.safety import classify_operation_scope
        raw_assets = list(args.get("discovered_assets") or args.get("discovered") or [])
        if not raw_assets and target and target != manifest.seed_url:
            raw_assets = [target]
        prog_obj = None
        if manifest.program_slug:
            try:
                from bugbounty.program_profile import ProgramProfile
                prog_obj = ProgramProfile.load(manifest.program_slug)
            except Exception:
                prog_obj = None
        existing_inv = (
            store.load_run_dataset(rid, "discovered_assets_inventory", [])
            if (rid and hasattr(store, "load_run_dataset"))
            else store.load_dataset("discovered_assets_inventory", [])
        ) or []
        by_host = {str(x.get("host") or "").lower(): x for x in existing_inv if isinstance(x, dict) and x.get("host")}
        classified_out: list[dict[str, Any]] = []
        for a in raw_assets[:100]:
            cls_act = classify_operation_scope(str(a), manifest, operation_type="active_testing", program_obj=prog_obj)
            h = str(cls_act.get("host") or "").lower()
            if not h:
                continue
            rec = {
                "host": h,
                "raw_asset": str(a).strip(),
                "scope_status": cls_act["asset_class"],
                "authorization_status": cls_act["authorization_status"],
                "active_testing_allowed": bool(cls_act["allowed"]),
                "requires_scope_update_for_active": bool(cls_act["requires_scope_update"]),
                "scope_reason": cls_act["reason"],
                "discovered_by": agent_name,
                "discovery_source": str(args.get("discovery_type") or "passive_subdomain_discovery"),
                "recorded_at": utc_now(),
                "scope_version": int(getattr(manifest, "scope_version", 1)),
            }
            by_host[h] = rec
            classified_out.append(rec)
        merged = list(by_host.values())
        if rid and hasattr(store, "save_run_dataset"):
            store.save_run_dataset(rid, "discovered_assets_inventory", merged)
        store.save_dataset("discovered_assets_inventory", merged)
        return {
            "recorded_count": len(classified_out),
            "total_inventory_count": len(merged),
            "auto_authorized_count": 0,
            "policy_note": "Newly discovered assets are NEVER auto-authorized for active security testing.",
            "assets": classified_out,
        }

    if action == "claim_task":
        # Central wall-clock enforcement: once Wave-1 deadline is reached, reserve window strictly for AG-12!
        if rt_directive.get("verification_reserve_active") and not is_ag12:
            return {
                "claimed": False,
                "blocked": True,
                "wave1_deadline_enforced": True,
                "reason": "wave1_deadline_reached_reserved_for_ag12_verification",
                "required_completion_action": rt_directive["required_completion_action"],
                "_runtime_directive": rt_directive,
            }
        # Phase 3 live budget, cancellation & emergency-stop gate
        try:
            from nexus.execution_trace import CostPerformanceTracker
            _bg = CostPerformanceTracker(store, run_id=rid).check_budget_gate(agent_name=agent_name, requested_depth=depth)
            if not _bg.get("allowed"):
                return {"claimed": False, "blocked": True, "budget_exceeded": True, "reason": _bg.get("reason", "budget_blocked"), "_runtime_directive": rt_directive}
        except Exception:
            pass
        if depth > max_depth:
            return {"claimed": False, "blocked": True, "reason": f"max_hierarchy_depth_exceeded ({depth} > {max_depth})", "_runtime_directive": rt_directive}
        max_total_agents = int(ah.get("max_total_agent_budget", 24))
        existing_nodes = store.get_agent_hierarchy_nodes(project_id=pid, run_id=rid) if hasattr(store, "get_agent_hierarchy_nodes") else []
        known_agent_names = {str(n.get("agent_name") or "") for n in existing_nodes}
        if agent_name not in known_agent_names and len(existing_nodes) >= max_total_agents:
            return {"claimed": False, "blocked": True, "reason": f"max_total_agent_budget_exceeded ({len(existing_nodes)} >= {max_total_agents})", "_runtime_directive": rt_directive}
        if target.startswith(("http://", "https://")):
            ok_sc, sc_why = is_in_scope(target, manifest)
            if not ok_sc:
                return {"claimed": False, "blocked": True, "reason": f"scope_blocked:{sc_why}", "_runtime_directive": rt_directive}
        task_rec = bus.dispatch(
            from_agent=parent_agent,
            to_agent=agent_name,
            task_type=f"native:{meth_id or 'specialist_task'}",
            target_ref=target,
            rationale=summary or f"Specialist task {meth_id} on {target}",
            methodology_id=meth_id,
            specialist_role=caller_spec_id or team_lead_id or agent_name,
            stage_name=f"depth_{depth}",
        )
        deduped = bool(task_rec.get("deduplicated"))
        budget_hit = bool(task_rec.get("budget_exceeded"))
        inv_session_id = ""
        overlap_warnings: list[dict[str, Any]] = []
        if not deduped and not budget_hit:
            try:
                from nexus.deep_investigation import InvestigationLifecycleCoordinator
                _ep_claim = str(args.get("endpoint") or "").strip() or (
                    urllib.parse.urlparse(target).path if target.startswith(("http://", "https://")) else "/"
                ) or "/"
                _sess = InvestigationLifecycleCoordinator(store, run_id=rid).start_session(
                    endpoint=_ep_claim,
                    assigned_specialist_id=caller_spec_id or agent_name,
                    depth_level=depth,
                    max_depth_level=max_depth,
                    related_task_ids=[str(task_rec.get("task_id") or "")] if task_rec.get("task_id") else [],
                )
                inv_session_id = str(_sess.get("session_id") or "")
            except Exception:
                inv_session_id = ""
            try:
                overlap_warnings = bus.detect_overlapping_investigations(run_id=rid)
            except Exception:
                overlap_warnings = []
        if not deduped and not budget_hit and hasattr(store, "upsert_agent_hierarchy_node"):
            store.upsert_agent_hierarchy_node({
                "node_id": f"{rid}:{agent_name}",
                "project_id": pid,
                "run_id": rid,
                "agent_id": agent_name,
                "agent_name": agent_name,
                "parent_agent_id": parent_agent,
                "depth": depth,
                "team_lead_id": caller_spec_id or team_lead_id or parent_agent,
                "role": summary[:120] or f"Specialist subagent ({meth_id or caller_spec_id})",
                "source": "native_mcp_coordinated",
                "status": "active",
                "assigned_methodologies": [meth_id] if meth_id else [],
                "tools_executed": tools_used,
                "started_at": utc_now(),
            })
        pend_disc, pend_tasks = _pending_for(agent_name, caller_spec_id)
        return {
            "claimed": (not deduped and not budget_hit),
            "duplicate_suppressed": deduped,
            "budget_exceeded": budget_hit,
            "caller_specialist_id": caller_spec_id,
            "task_id": task_rec.get("task_id", ""),
            "investigation_session_id": inv_session_id,
            "overlap_warnings": overlap_warnings[:5],
            "existing_shared_discoveries_count": len(shared_list),
            "pending_sibling_discoveries": pend_disc,
            "pending_queued_tasks": [
                {
                    "task_id": t.get("task_id"),
                    "assigned_specialist_id": t.get("assigned_specialist_id"),
                    "priority": t.get("priority", 50),
                    "title": t.get("title"),
                    "target": t.get("target"),
                    "endpoint": t.get("endpoint"),
                    "status": t.get("status"),
                }
                for t in pend_tasks
            ],
            "limits": {"max_hierarchy_depth": max_depth, "max_total_task_budget": max_tasks, "max_total_agent_budget": max_total_agents},
            "_runtime_directive": rt_directive,
        }

    if action == "share_discovery":
        # Phase 3 prompt-injection sanitization of untrusted target text + live budget gate
        try:
            from nexus.execution_trace import CostPerformanceTracker, sanitize_untrusted_target_text
            summary = sanitize_untrusted_target_text(summary, max_len=400)
            _bg_sd = CostPerformanceTracker(store, run_id=rid).check_budget_gate(agent_name=agent_name, requested_depth=depth, is_followup=True)
            if not _bg_sd.get("allowed"):
                return {"shared": False, "blocked": True, "budget_exceeded": True, "reason": _bg_sd.get("reason", "budget_blocked")}
        except Exception:
            pass
        dtype = str(args.get("discovery_type") or "candidate_finding").strip()
        ev_ref = str(args.get("evidence_ref") or "").strip()
        try:
            from nexus.execution_trace import sanitize_untrusted_target_text as _san_ev
            ev_ref = _san_ev(ev_ref, max_len=240)
        except Exception:
            pass
        ep_val = str(args.get("endpoint") or "").strip()
        if not ep_val and target.startswith(("http://", "https://")):
            import urllib.parse as _up_sd
            ep_val = _up_sd.urlparse(target).path or "/"
        ep_val = ep_val or "/"
        param_val = str(args.get("parameter") or "").strip()
        cwe_val = str(args.get("cwe") or "").strip()
        explicit_recip = str(args.get("recipient_specialty") or "").strip()
        rel_tid = str(args.get("related_task_id") or "").strip()
        rel_fid = str(args.get("related_finding_id") or "").strip()
        prio_val = safe_int(args.get("priority"), 88, 1, 100)
        next_act = str(args.get("required_next_action") or f"Investigate and independently verify {dtype} on {ep_val}").strip()

        # Structured specialty routing (NEVER blind substring alone)
        if explicit_recip:
            rec_sid = resolve_specialist_id(explicit_recip, default="AG-12")
            route_reason = f"Explicit recipient_specialty '{explicit_recip}' -> {rec_sid}"
        else:
            rec_sid, route_reason = route_signal_to_specialist(
                methodology_id=meth_id,
                cwe=cwe_val,
                discovery_type=dtype,
                endpoint=ep_val,
                parameter=param_val,
                summary=summary,
                default="AG-12",
            )
        rec_spec = get_specialist_spec(rec_sid) or SPECIALIST_REGISTRY_BY_ID["AG-12"]
        handoffs = _recommend_handoff_teams(
            dtype,
            summary,
            endpoint=ep_val,
            parameter=param_val,
            cwe=cwe_val,
            methodology_id=meth_id,
            explicit_recipient=rec_sid,
        )
        rec_sids = [resolve_specialist_id(h, default=rec_sid) for h in handoffs]
        disc_id = new_id("DISC")
        max_rounds = int(ah.get("max_investigation_rounds", 3))
        next_round = min(max_rounds, max(1, depth))

        # Phase 3 Circular Delegation Prevention (block A -> B -> A cycles on same endpoint)
        circular_blocked = False
        if caller_spec_id and rec_sid and caller_spec_id != "AG-12":
            for prev_d in shared_list[-30:]:
                if (
                    str(prev_d.get("source_specialist_id") or "") == rec_sid
                    and str(prev_d.get("intended_recipient_specialty") or "") == caller_spec_id
                    and str(prev_d.get("endpoint") or "/").lower() == ep_val.lower()
                ):
                    circular_blocked = True
                    break
        if circular_blocked:
            return {
                "shared": False,
                "blocked": True,
                "reason": f"circular_delegation_prevented:{caller_spec_id}->{rec_sid} on {ep_val}",
                "total_shared_discoveries": len(shared_list),
            }

        # Phase 3 Conflict Resolution (if another specialist reported conflicting verdict on same endpoint, escalate to AG-12)
        conflict_detected = False
        low_sum = summary.lower()
        is_neg = any(k in low_sum for k in ("not vulnerable", "enforced", "rejected", "false positive", "403", "401"))
        is_pos = (not is_neg) and any(k in low_sum for k in ("confirmed", "bypass", "exposed", "vulnerable", "unauthenticated"))
        if is_neg or is_pos:
            for prev_d in shared_list[-30:]:
                if str(prev_d.get("endpoint") or "/").lower() == ep_val.lower() and str(prev_d.get("published_by") or "") != agent_name:
                    p_low = str(prev_d.get("summary") or "").lower()
                    p_neg = any(k in p_low for k in ("not vulnerable", "enforced", "rejected", "false positive", "403", "401"))
                    p_pos = (not p_neg) and any(k in p_low for k in ("confirmed", "bypass", "exposed", "vulnerable", "unauthenticated"))
                    if (is_neg and p_pos) or (is_pos and p_neg):
                        conflict_detected = True
                        rec_sid = "AG-12"
                        rec_spec = SPECIALIST_REGISTRY_BY_ID["AG-12"]
                        route_reason = f"Conflict detected on {ep_val} between {prev_d.get('published_by')} and {agent_name} -> escalated to AG-12"
                        break

        # Phase 3 Endpoint Intelligence Inventory live update
        try:
            from nexus.endpoint_intelligence import EndpointIntelligenceManager
            EndpointIntelligenceManager(store, manifest, run_id=rid).upsert_endpoint({
                "url_path": ep_val,
                "http_method": str(args.get("http_method") or "GET").upper(),
                "query_parameters": [param_val] if param_val else [],
                "authz_observations": [f"{agent_name}: {dtype} - {summary[:120]}"],
                "discovery_source": f"agent:{agent_name}",
                "testing_status": "tested",
                "last_tested_at": utc_now(),
                "associated_finding_ids": [rel_fid] if rel_fid else [],
            })
        except Exception:
            pass

        # Automatically ingest live discovery into ApplicationModel & KnowledgeGraph!
        try:
            ingest_live_observation_and_reason(
                store,
                manifest,
                {
                    "endpoints": [ep_val] if ep_val else [],
                    "parameters": [param_val] if param_val else [],
                    "source_url": target,
                    "evidence": f"[{agent_name} {dtype}] {summary[:220]} {ev_ref[:120]}",
                },
                run_id=rid,
            )
        except Exception:
            pass

        # Automatically queue a deduplicated, specialty-assigned follow-up task (with loop guard)
        followup_task_ids: list[str] = []
        dispatch_blueprint: dict[str, Any] | None = None
        if summary and hasattr(store, "upsert_tool_investigation_task"):
            import hashlib as _hl_sh
            f_dedup = _hl_sh.sha256(f"{pid}|{rid}|handoff|{rec_sid}|{dtype}|{ep_val.lower()}|{summary[:72].lower()}".encode()).hexdigest()[:24]
            existing_all = store.get_tool_investigation_tasks(project_id=pid, run_id=rid, limit=150)
            # Loop guard: do not re-create a handoff back to the exact same sender+endpoint
            already_exists = any(str(t.get("dedup_key") or "") == f_dedup for t in existing_all)
            if not already_exists and next_round <= max_rounds:
                ftid = new_id("INV")
                h_name = rec_spec["agent_name"]
                t_created = store.upsert_tool_investigation_task({
                    "task_id": ftid,
                    "project_id": pid,
                    "run_id": rid,
                    "parent_task_id": rel_tid,
                    "parent_finding_id": rel_fid or disc_id,
                    "assigned_specialist_id": rec_sid,
                    "agent": h_name,
                    "task_type": "handoff",
                    "depth": min(depth + 1, max_depth),
                    "title": f"Specialist Handoff ({dtype} -> {rec_sid}): {summary[:75]}",
                    "hypothesis": f"{next_act} | Published by {agent_name}: {summary[:280]}",
                    "target": target,
                    "target_origin": manifest.seed_url,
                    "authorized_scope_reference": f"ScopeManifest:{pid}:{rid}",
                    "subdomain": manifest.primary_domain,
                    "endpoint": ep_val,
                    "parameter": param_val,
                    "relevant_parameters": [param_val] if param_val else [],
                    "selected_tools": list(rec_spec.get("available_tools") or ["curl"])[:4],
                    "permitted_tools": list(rec_spec.get("available_tools") or ["curl"])[:4],
                    "methodology_id": meth_id or (rec_spec.get("relevant_methodology_ids") or ["independent_verification"])[0],
                    "methodology_ids": ([meth_id] if meth_id else []) + list(rec_spec.get("relevant_methodology_ids") or [])[:4],
                    "relevant_skills": list(rec_spec.get("required_skills") or [])[:4],
                    "priority": prio_val,
                    "related_finding_ids": [x for x in (rel_fid, disc_id) if x],
                    "intelligence_references": [f"discovery:{disc_id}"],
                    "status": "assigned",
                    "outcome": f"Assigned to {rec_sid} ({h_name}) from discovery {disc_id} by {agent_name}; awaiting specialty-matched poll_handoffs.",
                    "assignment_reason": route_reason,
                    "investigation_round": next_round,
                    "handoff_from_agent": agent_name,
                    "handoff_discovery_id": disc_id,
                    "dedup_key": f_dedup,
                })
                followup_task_ids.append(ftid)
                bus_target_ref = f"{target.rstrip('/')}{ep_val}" if ep_val and ep_val.startswith("/") else (ep_val or target)
                bus.dispatch(
                    from_agent=agent_name,
                    to_agent=rec_sid,
                    task_type=f"handoff:{dtype}",
                    target_ref=bus_target_ref,
                    priority=1 if prio_val >= 85 else 2,
                    rationale=f"Follow up on {disc_id} ({ftid}): {summary[:160]}",
                    methodology_id=meth_id or "independent_verification",
                    specialist_role=h_name,
                    stage_name="handoff",
                )
                ctx_pkg = build_specialist_context_package(
                    store,
                    manifest,
                    rec_sid,
                    [t_created],
                    run_id=rid,
                )
                dispatch_blueprint = {
                    "specialist_id": rec_sid,
                    "agent_name": h_name,
                    "task_id": ftid,
                    "create_agent_call": ctx_pkg["create_agent_blueprint"],
                }
        entry = {
            "discovery_id": disc_id,
            "timestamp": utc_now(),
            "run_id": rid,
            "published_by": agent_name,
            "agent_name": agent_name,
            "source_specialist_id": caller_spec_id,
            "parent_agent": parent_agent,
            "team_lead_id": caller_spec_id or team_lead_id,
            "intended_recipient_specialty": rec_sid,
            "intended_recipient_name": rec_spec["agent_name"],
            "intended_recipient_specialties": rec_sids,
            "related_task_id": rel_tid,
            "related_finding_id": rel_fid,
            "discovery_type": dtype,
            "methodology_id": meth_id,
            "target": target,
            "endpoint": ep_val,
            "parameter": param_val,
            "summary": summary[:400],
            "evidence_ref": ev_ref[:200],
            "reason_for_handoff": route_reason,
            "priority": prio_val,
            "required_next_action": next_act,
            "scope_constraints": f"Authorized origin only: {manifest.seed_url} (host={manifest.primary_domain})",
            "tools_used": tools_used,
            "recommended_handoff_teams": handoffs,
            "consumed_by": [],
            "consumed_events": [],
            "followup_task_ids": followup_task_ids,
            "followup_outcomes": [],
        }
        shared_list.append(entry)
        _save_shared(shared_list)
        if hasattr(store, "upsert_agent_hierarchy_node"):
            store.upsert_agent_hierarchy_node({
                "node_id": f"{rid}:{agent_name}",
                "project_id": pid,
                "run_id": rid,
                "agent_id": agent_name,
                "agent_name": agent_name,
                "parent_agent_id": parent_agent,
                "depth": depth,
                "team_lead_id": caller_spec_id or team_lead_id or parent_agent,
                "role": f"Shared {dtype} -> {rec_sid}",
                "source": "native_mcp_coordinated",
                "status": "active",
                "executed_methodologies": [meth_id] if meth_id else [],
                "tools_executed": tools_used,
                "evidence_refs": [ev_ref] if ev_ref else [],
                "summary": summary[:200],
            })
        pend_disc, _ = _pending_for(agent_name, caller_spec_id)
        conflicts_list: list[dict[str, Any]] = []
        try:
            conflicts_list = bus.detect_conflicting_conclusions([
                {
                    "endpoint": d.get("endpoint") or "/",
                    "agent": d.get("published_by") or d.get("agent_name") or "",
                    "summary": d.get("summary") or "",
                    "status": "rejected" if any(k in str(d.get("summary") or "").lower() for k in ("not vulnerable", "false positive", "rejected", "enforced")) else "confirmed",
                }
                for d in shared_list[-30:]
            ])
        except Exception:
            conflicts_list = []
        return {
            "shared": True,
            "discovery_id": disc_id,
            "published_by": agent_name,
            "intended_recipient_specialty": rec_sid,
            "intended_recipient_name": rec_spec["agent_name"],
            "reason_for_handoff": route_reason,
            "recommended_handoff_teams": handoffs,
            "queued_followup_task_ids": followup_task_ids,
            "dispatch_blueprint": dispatch_blueprint,
            "pending_sibling_discoveries": pend_disc,
            "conflict_detected": conflict_detected or bool(conflicts_list),
            "conflicts": conflicts_list[:5],
            "total_shared_discoveries": len(shared_list),
            "_runtime_directive": rt_directive,
        }

    if action == "poll_handoffs":
        eff_caller_sid = caller_spec_id or resolve_specialist_id(agent_name, default="")
        if rt_directive.get("verification_reserve_active") and not _is_ag12_caller(agent_name, eff_caller_sid):
            return {
                "agent_name": agent_name,
                "caller_specialist_id": eff_caller_sid,
                "consumed_discoveries": [],
                "dispatched_tasks": [],
                "skipped_incompatible_discoveries": 0,
                "wave1_deadline_enforced": True,
                "required_completion_action": rt_directive["required_completion_action"],
                "instructions": "Wave-1 deadline reached; finish any open task with complete_task and yield immediately so AG-12 can verify candidates.",
                "_runtime_directive": rt_directive,
            }
        consumed_records: list[dict[str, Any]] = []
        rejected_incompatible_count = 0
        now_ts = utc_now()

        # STRICT SPECIALTY-AWARE DISCOVERY CONSUMPTION (never let unrelated specialist steal a handoff!)
        claimed_task_ids: set[str] = set()
        for d in shared_list:
            pub = d.get("published_by") or d.get("agent_name")
            if pub == agent_name or agent_name in (d.get("consumed_by") or []):
                continue
            rec_spec = str(d.get("intended_recipient_specialty") or "")
            rec_list = list(d.get("intended_recipient_specialties") or [])
            if eff_caller_sid and (rec_spec or rec_list):
                if not any(specialists_are_compatible(eff_caller_sid, rs) for rs in ([rec_spec] + rec_list) if rs):
                    rejected_incompatible_count += 1
                    continue
            d.setdefault("consumed_by", []).append(agent_name)
            d.setdefault("consumed_events", []).append({
                "consumed_by": agent_name,
                "consumer_specialist_id": eff_caller_sid,
                "consumed_at": now_ts,
                "followup_task_ids": list(d.get("followup_task_ids") or []),
            })
            consumed_records.append({
                "discovery_id": d.get("discovery_id"),
                "published_by": pub,
                "intended_recipient_specialty": rec_spec,
                "discovery_type": d.get("discovery_type"),
                "target": d.get("target"),
                "endpoint": d.get("endpoint", "/"),
                "summary": d.get("summary"),
                "evidence_ref": d.get("evidence_ref"),
                "required_next_action": d.get("required_next_action", ""),
                "priority": d.get("priority", 80),
                "followup_task_ids": d.get("followup_task_ids") or [],
            })
            for ftid in (d.get("followup_task_ids") or []):
                claimed_task_ids.add(str(ftid))
            if len(consumed_records) >= 3:
                break
        if consumed_records:
            _save_shared(shared_list)

        # ATOMIC SPECIALTY-MATCHED TASK CLAIMING (SQLite BEGIN IMMEDIATE — zero double-claims, zero cross-specialty theft!)
        claimed_rows = (
            store.claim_specialist_task_atomic(
                project_id=pid,
                run_id=rid,
                caller_agent_name=agent_name,
                caller_specialist_id=eff_caller_sid or agent_name,
                compatibility_fn=specialists_are_compatible,
                preferred_task_ids=claimed_task_ids,
                max_tasks=3,
            )
            if hasattr(store, "claim_specialist_task_atomic")
            else []
        )
        dispatched_tasks = [
            {
                "task_id": t.get("task_id"),
                "assigned_specialist_id": t.get("assigned_specialist_id"),
                "priority": t.get("priority", 50),
                "parent_finding_id": t.get("parent_finding_id"),
                "title": t.get("title"),
                "hypothesis": t.get("hypothesis"),
                "target": t.get("target"),
                "endpoint": t.get("endpoint"),
                "http_method": t.get("http_method", "GET"),
                "relevant_parameters": t.get("relevant_parameters") or [],
                "methodology_ids": t.get("methodology_ids") or ([t["methodology_id"]] if t.get("methodology_id") else []),
                "selected_tools": t.get("selected_tools") or [],
                "assignment_reason": t.get("assignment_reason", ""),
                "status": "running",
            }
            for t in claimed_rows
        ]
        return {
            "agent_name": agent_name,
            "caller_specialist_id": eff_caller_sid,
            "consumed_discoveries": consumed_records,
            "dispatched_tasks": dispatched_tasks,
            "skipped_incompatible_discoveries": rejected_incompatible_count,
            "instructions": (
                "Execute each dispatched task inside your sandbox using permitted tools, then call "
                "strix_coordinate_specialist_work(action='complete_task', agent_name=..., task_id='INV-...', "
                "task_status='completed'|'failed', summary=..., evidence_ref=..., tools_used=[...], findings_discovered=[...])."
            ),
            "_runtime_directive": rt_directive,
        }

    if action == "complete_task":
        tid_done = str(args.get("task_id") or "").strip()
        final_st = str(args.get("task_status") or args.get("status") or "completed").strip().lower()
        if final_st not in ("completed", "failed", "blocked", "timed_out", "cancelled"):
            final_st = "completed"
        eff_summary = str(args.get("summary") or args.get("outcome") or summary or "").strip()
        ev_ref = str(args.get("evidence_ref") or args.get("evidence") or "").strip()
        raw_tids = args.get("tool_exec_ids")
        if isinstance(raw_tids, list):
            tool_exec_ids = [str(x).strip() for x in raw_tids if str(x).strip()]
        elif args.get("exec_id"):
            tool_exec_ids = [str(args["exec_id"]).strip()]
        else:
            tool_exec_ids = []
        raw_fids = args.get("findings_discovered")
        findings_disc = [str(x).strip() for x in raw_fids if str(x).strip()] if isinstance(raw_fids, list) else []
        tools_used_done = [str(x).strip() for x in (args.get("tools_used") or []) if str(x).strip()] if isinstance(args.get("tools_used"), list) else []
        # Never count merely consumed tasks as executed with evidence unless concrete evidence/exec ref or tool+outcome exists
        executed_with_evidence = bool(ev_ref or tool_exec_ids or (tools_used_done and len(eff_summary) >= 12))

        all_t = store.get_tool_investigation_tasks(project_id=pid, run_id=rid, limit=150) if hasattr(store, "get_tool_investigation_tasks") else []
        matched_t = next((t for t in all_t if str(t.get("task_id") or "") == tid_done), None) if tid_done else None
        if not matched_t:
            # Safe fallback: if specialist omitted task_id, resolve to their own active running/assigned task
            eff_csid = resolve_specialist_id(team_lead_id or agent_name, default="")
            ep_hint = str(args.get("endpoint") or "").strip().lower()
            own_active = [
                t for t in all_t
                if str(t.get("status") or "").lower() in ("running", "assigned", "queued")
                and (
                    (eff_csid and str(t.get("assigned_specialist_id") or "") == eff_csid)
                    or (agent_name and str(t.get("agent") or "").lower() == agent_name.lower())
                )
            ]
            if ep_hint:
                matched_t = next((t for t in own_active if str(t.get("endpoint") or "").lower() == ep_hint), None)
            if not matched_t and own_active:
                own_active.sort(key=lambda x: (0 if str(x.get("status") or "").lower() == "running" else 1, -int(x.get("priority") or 50)))
                matched_t = own_active[0]
            if matched_t:
                tid_done = str(matched_t.get("task_id") or "")
        if not matched_t:
            return {"updated": False, "error": f"task_id '{tid_done}' not found in run {rid}"}
        upd = dict(matched_t)
        upd["agent"] = agent_name or upd.get("agent", "")
        upd["status"] = final_st
        if tools_used_done:
            upd["selected_tools"] = tools_used_done
            upd["permitted_tools"] = tools_used_done
        if findings_disc:
            upd["findings_discovered"] = findings_disc
            upd["related_finding_ids"] = list(dict.fromkeys(list(upd.get("related_finding_ids") or []) + findings_disc))
        if tool_exec_ids:
            upd["parent_exec_id"] = tool_exec_ids[0]
        if ev_ref:
            upd["evidence_references"] = list(dict.fromkeys(list(upd.get("evidence_references") or []) + [ev_ref[:200]]))
        _extra_mids_arg = [str(x).strip() for x in (args.get("methodology_ids") or []) if str(x).strip()] if isinstance(args.get("methodology_ids"), list) else []
        if _extra_mids_arg:
            upd["methodology_ids"] = list(dict.fromkeys(list(upd.get("methodology_ids") or []) + _extra_mids_arg))[:12]
        ev_suffix = f" (evidence: {ev_ref[:140]})" if ev_ref else ""
        exec_suffix = f" [execs: {','.join(tool_exec_ids[:3])}]" if tool_exec_ids else ""
        upd["result_summary"] = eff_summary[:400]
        upd["outcome"] = f"[{final_st.upper()} by {agent_name}] {eff_summary[:300]}{ev_suffix}{exec_suffix}"
        upd["completed_at"] = utc_now()
        store.upsert_tool_investigation_task(upd)

        # Synchronize any matching CollaborationBus (nexus_agent_tasks) rows so bus tasks never stay stuck in queued!
        try:
            for bt in bus.list_tasks(run_id=rid):
                if str(bt.get("status") or "").lower() in ("queued", "running") and (
                    tid_done in str(bt.get("rationale") or "")
                    or (matched_t.get("handoff_discovery_id") and str(matched_t["handoff_discovery_id"]) in str(bt.get("rationale") or ""))
                ):
                    if final_st == "failed":
                        bus.fail_task(bt["task_id"], error_text=eff_summary[:200])
                    else:
                        bus.complete_task(bt["task_id"], result_summary=upd["outcome"][:240], result_data={"inv_task_id": tid_done, "evidence_ref": ev_ref[:160]})
        except Exception:
            pass

        # Update methodology_run_state ONLY when genuine execution evidence exists (NEVER without evidence!)
        mids_recorded: list[str] = []
        if final_st == "completed" and executed_with_evidence and rid and hasattr(store, "upsert_run_methodology_state"):
            mids_to_mark = list(matched_t.get("methodology_ids") or [])
            if matched_t.get("methodology_id") and matched_t["methodology_id"] not in mids_to_mark:
                mids_to_mark.insert(0, matched_t["methodology_id"])
            for extra_m in (args.get("methodology_ids") or []):
                em_s = str(extra_m or "").strip()
                if em_s and em_s not in mids_to_mark:
                    mids_to_mark.append(em_s)
            for mid_x in mids_to_mark[:45]:
                try:
                    store.upsert_run_methodology_state(
                        project_id=pid,
                        run_id=rid,
                        methodology_id=mid_x,
                        status="completed",
                        truth_state="Verification completed" if matched_t.get("task_type") == "verification" else "Active assessment completed",
                        execution_stage="VERIFIED" if matched_t.get("task_type") == "verification" else "EXECUTED",
                        native_agent_id=caller_spec_id or agent_name,
                        native_agents=[agent_name],
                        evidence_ref=f"{tid_done}: {ev_ref[:140]}" if ev_ref else f"{tid_done}: {','.join(tools_used_done)}",
                        coverage_records=1,
                        verified_findings=len(findings_disc),
                        note=f"Executed by {agent_name} ({caller_spec_id or 'specialist'}): {eff_summary[:180]}",
                        completed_at=upd["completed_at"],
                        target=str(matched_t.get("target") or manifest.seed_url),
                    )
                    mids_recorded.append(mid_x)
                except Exception:
                    pass

        # Phase 1.7 Endpoint-to-Task Traceability: update endpoint_inventory with specialist, status, evidence & findings
        try:
            from nexus.endpoint_intelligence import EndpointIntelligenceManager as _EpMgrP17
            ep_mgr = _EpMgrP17(store, manifest, run_id=rid)
            ep_mgr.upsert_endpoint({
                "url_path": str(matched_t.get("endpoint") or "/"),
                "http_method": str(matched_t.get("http_method") or "GET"),
                "testing_status": "verified" if (final_st == "completed" and matched_t.get("task_type") == "verification") else ("tested" if final_st == "completed" else final_st),
                "last_tested_at": upd["completed_at"],
                "associated_finding_ids": findings_disc,
                "authz_observations": [f"task:{tid_done} ({agent_name}/{caller_spec_id}): {eff_summary[:120]}"],
                "response_patterns": [f"evidence:{ev_ref[:100]}"] if ev_ref else [],
                "discovery_source": f"task:{tid_done}",
            })
        except Exception:
            pass

        # If task produced findings, trigger finding-driven follow-up tasks + AG-12 verification live!
        triggered_followups: list[str] = []
        triggered_blueprints: list[dict[str, Any]] = []
        if findings_disc and str(matched_t.get("assigned_specialist_id") or "") != "AG-12":
            cur_rd = int(matched_t.get("investigation_round") or 1)
            f_pack = generate_finding_followup_tasks(
                store,
                manifest,
                {
                    "id": findings_disc[0],
                    "title": eff_summary[:140] or matched_t.get("title", ""),
                    "target": matched_t.get("target", manifest.seed_url),
                    "endpoint": matched_t.get("endpoint", "/"),
                    "parameter": matched_t.get("parameter", ""),
                    "evidence": ev_ref or eff_summary,
                    "discovered_by_agent": agent_name,
                },
                run_id=rid,
                event_type="finding_created",
                current_round=cur_rd,
                cfg=cfg,
            )
            triggered_followups = f_pack.get("followup_task_ids") or []
            triggered_blueprints = f_pack.get("dispatch_blueprints") or []

        # Also link follow-up outcome, summary, tool executions & evidence back onto the originating shared discovery
        pfid = str(matched_t.get("parent_finding_id") or "")
        changed_sh = False
        outcome_rec = {
            "task_id": tid_done,
            "executed_by": agent_name,
            "status": final_st,
            "summary": eff_summary[:300],
            "outcome": eff_summary[:300],
            "evidence_ref": ev_ref[:200],
            "tool_exec_ids": tool_exec_ids[:6],
            "tools_used": tools_used_done[:6],
            "findings_discovered": findings_disc[:8],
            "discovered": [str(x)[:160] for x in (args.get("discovered") or [])[:8]] if isinstance(args.get("discovered"), list) else [],
            "tested": [str(x)[:160] for x in (args.get("tested") or [])[:8]] if isinstance(args.get("tested"), list) else [],
            "hypotheses_verified": [str(x)[:80] for x in (args.get("hypotheses_verified") or [])[:6]] if isinstance(args.get("hypotheses_verified"), list) else [],
            "hypotheses_rejected": [str(x)[:80] for x in (args.get("hypotheses_rejected") or [])[:6]] if isinstance(args.get("hypotheses_rejected"), list) else [],
            "followup_recommended": [str(x)[:160] for x in (args.get("followup_recommended") or [])[:6]] if isinstance(args.get("followup_recommended"), list) else [],
            "remaining_methodologies": [str(x)[:80] for x in (args.get("remaining_methodologies") or [])[:8]] if isinstance(args.get("remaining_methodologies"), list) else [],
            "executed_with_evidence": executed_with_evidence,
            "completed_at": upd["completed_at"],
        }
        for d in shared_list:
            if d.get("discovery_id") == pfid or tid_done in (d.get("followup_task_ids") or []):
                d.setdefault("followup_outcomes", []).append(outcome_rec)
                changed_sh = True
        if changed_sh:
            _save_shared(shared_list)
        # Live Stage 6 integration: update InvestigationLifecycleCoordinator + compute adaptive next step
        next_step_plan: dict[str, Any] = {}
        try:
            from nexus.deep_investigation import InvestigationLifecycleCoordinator, plan_next_investigation_step
            _ilc = InvestigationLifecycleCoordinator(store, run_id=rid)
            _sess_id = str(args.get("session_id") or "").strip()
            if not _sess_id:
                _s_obj = _ilc.start_session(
                    endpoint=str(matched_t.get("endpoint") or "/"),
                    assigned_specialist_id=caller_spec_id or agent_name,
                    finding_id=findings_disc[0] if findings_disc else "",
                    depth_level=int(matched_t.get("depth") or depth),
                    related_task_ids=[tid_done],
                )
                _sess_id = str(_s_obj.get("session_id") or "")
            if _sess_id:
                _ilc.record_stage(
                    _sess_id,
                    "verification" if is_ag12 else "execution",
                    agent=agent_name,
                    status=final_st,
                    summary=eff_summary[:200],
                    evidence_refs=[ev_ref[:160]] if ev_ref else [],
                    finding_id=findings_disc[0] if findings_disc else "",
                )
                _ilc.stop_session(
                    _sess_id,
                    stopped_reason="task_completed_with_evidence" if executed_with_evidence else f"task_{final_st}",
                    final_status="completed" if final_st == "completed" else final_st,
                    summary=eff_summary[:200],
                )
            next_step_plan = plan_next_investigation_step(
                endpoint=str(matched_t.get("endpoint") or "/"),
                vulnerability_hint=str(matched_t.get("methodology_id") or eff_summary[:80]),
                evidence_strength=0.85 if findings_disc else (0.55 if executed_with_evidence else 0.25),
                risk_severity="high" if findings_disc else "medium",
                has_related_endpoints=bool(triggered_followups),
                has_chain_candidate=bool(findings_disc),
                independent_verified=bool(is_ag12 and final_st == "completed"),
                remaining_budget_ratio=float(rt_directive.get("remaining_budget_ratio", 1.0)),
                remaining_time_ratio=float(rt_directive.get("remaining_time_ratio", 1.0)),
                in_scope=True,
                current_depth=int(matched_t.get("depth") or 1),
                available_evidence_refs=[ev_ref[:140]] if ev_ref else [],
            )
        except Exception:
            next_step_plan = {}
        # Phase 4.1 UnifiedBrain coordinator ingestion: record DecisionRecord & Negative Knowledge
        ub_ingest: dict[str, Any] = {}
        try:
            from nexus.unified_brain import UnifiedBrain
            _ub = UnifiedBrain(store, manifest, run_id=rid)
            ub_ingest = _ub.ingest_specialist_result(
                task_id=tid_done,
                agent_name=agent_name,
                specialist_id=caller_spec_id or agent_name,
                status=final_st,
                summary=eff_summary,
                endpoint=str(matched_t.get("endpoint") or "/"),
                evidence_ref=ev_ref,
                findings_discovered=findings_disc,
                hypotheses_verified=outcome_rec["hypotheses_verified"],
                hypotheses_rejected=outcome_rec["hypotheses_rejected"],
                tool_exec_ids=tool_exec_ids,
                methodology_id=str(matched_t.get("methodology_id") or ""),
            )
        except Exception:
            ub_ingest = {}
        return {
            "updated": True,
            "task_id": tid_done,
            "status": final_st,
            "executed_by": agent_name,
            "summary": eff_summary[:300],
            "evidence_ref": ev_ref[:200],
            "tool_exec_ids": tool_exec_ids[:6],
            "executed_with_evidence": executed_with_evidence,
            "methodologies_recorded_executed": mids_recorded,
            "triggered_followup_task_ids": triggered_followups,
            "triggered_dispatch_blueprints": triggered_blueprints,
            "linked_discovery": pfid if changed_sh else "",
            "next_investigation_step": next_step_plan,
            "unified_brain_decision": ub_ingest.get("decision_record"),
            "negative_knowledge_recorded": ub_ingest.get("negative_knowledge_recorded") or [],
            "_runtime_directive": rt_directive,
        }

    # list_shared_state
    nodes = store.get_agent_hierarchy_nodes(project_id=pid, run_id=rid) if hasattr(store, "get_agent_hierarchy_nodes") else []
    inv_tasks = store.get_tool_investigation_tasks(project_id=pid, run_id=rid, limit=60) if hasattr(store, "get_tool_investigation_tasks") else []
    canonical_states = ("planned", "queued", "dispatched", "running", "completed", "failed", "blocked", "cancelled", "timed_out")
    t_counts: dict[str, int] = {k: 0 for k in canonical_states}
    completed_with_ev = 0
    for t in inv_tasks:
        st_k = str(t.get("status") or "planned").lower()
        t_counts[st_k] = t_counts.get(st_k, 0) + 1
        if st_k == "completed" and (
            t.get("parent_exec_id")
            or "evidence:" in str(t.get("outcome") or "").lower()
            or "executed follow-up" in str(t.get("outcome") or "").lower()
        ):
            completed_with_ev += 1
    consumed_only = sum(
        1 for d in shared_list
        if (d.get("consumed_by") or []) and not any(o.get("executed_with_evidence") for o in (d.get("followup_outcomes") or []))
    )
    overlap_w: list[dict[str, Any]] = []
    conflict_w: list[dict[str, Any]] = []
    try:
        overlap_w = bus.detect_overlapping_investigations(run_id=rid)
        conflict_w = bus.detect_conflicting_conclusions([
            {
                "endpoint": d.get("endpoint") or "/",
                "agent": d.get("published_by") or d.get("agent_name") or "",
                "summary": d.get("summary") or "",
                "status": "rejected" if any(k in str(d.get("summary") or "").lower() for k in ("not vulnerable", "false positive", "rejected", "enforced")) else "confirmed",
            }
            for d in shared_list[-30:]
        ])
    except Exception:
        pass
    compressed_shared = shared_list[-20:]
    try:
        from nexus.execution_trace import compress_context_payload
        compressed_shared = compress_context_payload(shared_list[-20:], max_items=20, max_field_chars=240).get("items") or shared_list[-20:]
    except Exception:
        pass
    return {
        "project_id": pid,
        "run_id": rid,
        "authoritative_cli_target": manifest.seed_url,
        "active_hierarchy_nodes": [
            {
                "agent_id": n.get("agent_id"),
                "parent": n.get("parent_agent_id"),
                "depth": n.get("depth"),
                "status": n.get("status"),
                "tools": n.get("tools_executed") or [],
            }
            for n in nodes[:25]
        ],
        "shared_discoveries": compressed_shared,
        "overlap_warnings": overlap_w[:8],
        "conflicts": conflict_w[:8],
        "investigation_task_status_counts": t_counts,
        "task_status_counts": t_counts,
        "completed_with_evidence_count": completed_with_ev,
        "consumed_without_execution_count": consumed_only,
        "investigation_tasks_count": len(inv_tasks),
        "specialist_teams_available": sorted(SPECIALIST_TEAM_HIERARCHY.keys()),
        "_runtime_directive": rt_directive,
    }


def _handle_check_methodology_coverage(args: dict[str, Any]) -> dict[str, Any]:
    store, manifest, pid, rid = _resolve_active_context()
    if store is None:
        return {"error": "No active STRIX project context bound for methodology coverage check."}
    max_next = safe_int(args.get("max_next_ids"), 24, 5, 60)
    native_rdir = str(args.get("native_run_dir") or "").strip()
    if native_rdir and Path(native_rdir).is_dir():
        try:
            from nexus.native_bridge import sync_native_run_telemetry
            sync_native_run_telemetry(store, Path(native_rdir), run_id=rid, is_resume=True)
        except Exception:
            pass
    elif rid and hasattr(store, "get_assessment_run"):
        try:
            rrec = store.get_assessment_run(rid) or {}
            cand_dir = str(rrec.get("native_run_dir") or "").strip()
            if cand_dir and Path(cand_dir).is_dir():
                from nexus.native_bridge import sync_native_run_telemetry
                sync_native_run_telemetry(store, Path(cand_dir), run_id=rid, is_resume=True)
        except Exception:
            pass

    from nexus.execution_state import compute_counters_14, infer_state_17_from_record
    from nexus.methodology_utilization_audit import build_specialist_dispatch_waves

    states = store.get_run_methodology_states(rid) if (rid and hasattr(store, "get_run_methodology_states")) else (store.load_dataset("methodology_progress", {}) or {})
    c_pack = compute_counters_14(states)
    c14 = c_pack["counters_14"]
    s17 = c_pack["state_17_counts"]

    remaining_ready: list[str] = []
    blocked_config: list[str] = []
    blocked_scope: list[str] = []
    inconclusive_ids: list[str] = []
    for mid, rec in sorted(states.items()):
        st = infer_state_17_from_record(rec)
        if st in ("READY", "QUEUED", "DISPATCHED", "SKIPPED"):
            remaining_ready.append(mid)
        elif st == "BLOCKED_CONFIG":
            blocked_config.append(mid)
        elif st == "BLOCKED_SCOPE":
            blocked_scope.append(mid)
        elif st == "INCONCLUSIVE":
            inconclusive_ids.append(mid)

    next_waves = []
    if remaining_ready:
        try:
            for w in build_specialist_dispatch_waves(remaining_ready):
                if int(w.get("methodology_count") or 0) > 0:
                    next_waves.append({
                        "wave_id": w.get("wave_id"),
                        "native_agent_name": w.get("native_agent_name"),
                        "count": w.get("methodology_count"),
                        "sample_ids": list(w.get("methodology_ids") or [])[:6],
                    })
        except Exception:
            next_waves = []

    # Track unfinished specialist tasks (including `assigned`), unverified candidates & uninvestigated hypotheses
    inv_tasks_cov = store.get_tool_investigation_tasks(project_id=pid, run_id=rid, limit=150) if hasattr(store, "get_tool_investigation_tasks") else []
    unfinished_tasks = [
        {
            "task_id": t.get("task_id"),
            "assigned_specialist_id": t.get("assigned_specialist_id") or resolve_specialist_id(str(t.get("agent") or "")),
            "priority": t.get("priority", 50),
            "status": t.get("status"),
            "title": str(t.get("title") or "")[:120],
            "endpoint": t.get("endpoint") or "/",
            "methodology_id": t.get("methodology_id") or "",
            "agent": t.get("agent") or "unassigned",
        }
        for t in inv_tasks_cov
        if str(t.get("status") or "").lower() in ("queued", "assigned", "dispatched", "running")
    ]
    genuine_specialists = sorted({
        str(t.get("agent") or "")
        for t in inv_tasks_cov
        if str(t.get("status") or "").lower() in ("completed", "verified")
        and str(t.get("agent") or "") not in ("", "unassigned")
        and (t.get("parent_exec_id") or t.get("evidence_references") or "evidence:" in str(t.get("outcome") or "").lower())
    })
    hyps_cur = store.load_dataset("nexus_oob_hypotheses", []) or []
    uninvestigated_hyps = [
        {
            "hypothesis_id": h.get("hypothesis_id"),
            "priority_score": h.get("priority_score", 70),
            "domain": h.get("domain", ""),
            "title": h.get("title", ""),
            "affected_endpoints": h.get("affected_endpoints") or [],
            "recommended_methodologies": h.get("recommended_methodologies") or [],
        }
        for h in hyps_cur
        if str(h.get("status") or "hypothesized").lower() in ("hypothesized", "unresolved")
    ][:10]

    shared_cov = (
        store.load_run_dataset(rid, "nexus_shared_discoveries", [])
        if (rid and hasattr(store, "load_run_dataset"))
        else store.load_dataset("nexus_shared_discoveries", [])
    ) or []
    unconsumed_discoveries = [
        {
            "discovery_id": d.get("discovery_id"),
            "published_by": d.get("published_by") or d.get("agent_name"),
            "intended_recipient_specialty": d.get("intended_recipient_specialty") or "",
            "discovery_type": d.get("discovery_type"),
            "target": d.get("target"),
            "summary": str(d.get("summary") or "")[:140],
        }
        for d in shared_cov
        if not (d.get("consumed_by") or [])
        or not any(o.get("executed_with_evidence") for o in (d.get("followup_outcomes") or []))
    ]

    # Build ready-to-execute create_agent blueprints for remaining unfinished specialists!
    next_dispatch_blueprints: list[dict[str, Any]] = []
    if manifest is not None and unfinished_tasks:
        try:
            di_cur = (
                store.load_run_dataset(rid, "nexus_domain_intelligence", None)
                if (rid and hasattr(store, "load_run_dataset"))
                else None
            ) or store.load_dataset("nexus_domain_intelligence", {}) or {}
            by_spec: dict[str, list[dict[str, Any]]] = {}
            for ut in inv_tasks_cov:
                if str(ut.get("status") or "").lower() in ("queued", "assigned", "dispatched"):
                    sp = str(ut.get("assigned_specialist_id") or resolve_specialist_id(str(ut.get("agent") or ""), default="AG-04"))
                    by_spec.setdefault(sp, []).append(ut)
            for sp, stasks in list(by_spec.items())[:4]:
                ctx = build_specialist_context_package(store, manifest, sp, stasks, domain_intel=di_cur, shared_discoveries=shared_cov, run_id=rid)
                next_dispatch_blueprints.append({
                    "specialist_id": sp,
                    "agent_name": ctx["agent_name"],
                    "task_ids": [t["task_id"] for t in stasks[:4]],
                    "create_agent_call": ctx["create_agent_blueprint"],
                })
        except Exception:
            pass

    native_tel_cov = (
        store.load_run_dataset(rid, "native_run_telemetry", {})
        if (rid and hasattr(store, "load_run_dataset"))
        else {}
    ) or store.load_dataset("native_run_telemetry", {}) or {}
    open_cov_gaps = list(native_tel_cov.get("coverage_gaps") or [])

    from nexus.coverage_assurance import build_coverage_ledger as _build_cov_ledger_9
    cov_ledger_9 = _build_cov_ledger_9(
        states,
        run_id=rid,
        run_status=str(native_tel_cov.get("run_status") or "running"),
        coverage_gaps=open_cov_gaps,
        total_catalog=c14["implemented"],
    )

    # Compute truthful workflow state breakdown & verify explicit operator objectives (`--instruction`)
    task_state_breakdown = {
        "pending": 0,
        "deferred": 0,
        "interrupted": 0,
        "failed": 0,
        "authorization_blocked": 0,
        "completed": 0,
    }
    unfinished_op_objectives: list[dict[str, Any]] = []
    for t in inv_tasks_cov:
        st_l = str(t.get("status") or "queued").lower()
        out_l = str(t.get("outcome") or "").lower()
        if st_l in ("queued", "assigned", "dispatched", "running", "planned"):
            task_state_breakdown["pending"] += 1
        elif st_l in ("skipped", "deferred", "inconclusive"):
            task_state_breakdown["deferred"] += 1
        elif st_l in ("cancelled", "timed_out", "interrupted"):
            task_state_breakdown["interrupted"] += 1
        elif st_l == "failed":
            task_state_breakdown["failed"] += 1
        elif st_l == "blocked" or "scope_blocked" in out_l or "authorization" in out_l:
            task_state_breakdown["authorization_blocked"] += 1
        elif st_l in ("completed", "verified"):
            task_state_breakdown["completed"] += 1

        if str(t.get("task_type") or "") == "operator_objective":
            title_l = str(t.get("title") or "").lower()
            wants_header_only = any(k in title_l for k in ("header", "csp", "hsts", "x-frame"))
            only_generic_headers = (
                not wants_header_only
                and any(k in out_l for k in ("missing csp", "missing header", "cwe-693", "x-frame-options", "strict-transport-security"))
                and not any(k in out_l for k in ("flag", "subdomain", "endpoint", "idor", "sqli", "xss", "ssrf", "bypass", "200", "verified"))
            )
            if st_l not in ("completed", "verified") or only_generic_headers:
                unfinished_op_objectives.append({
                    "task_id": t.get("task_id"),
                    "title": t.get("title"),
                    "status": "unrelated_informational_only" if only_generic_headers else st_l,
                    "outcome": str(t.get("outcome") or "")[:160],
                })

    can_declare_full = (
        len(remaining_ready) == 0
        and len(unfinished_tasks) == 0
        and len(unfinished_op_objectives) == 0
        and len(unconsumed_discoveries) == 0
        and len(open_cov_gaps) == 0
        and s17["RUNNING"] == 0
        and s17["INCONCLUSIVE"] == 0
        and c14["failed"] == 0
        and c14["executed"] > 0
    )
    completion_gate_blocked = (
        len(unfinished_tasks) > 0
        or len(unfinished_op_objectives) > 0
        or len(unconsumed_discoveries) > 0
        or len(open_cov_gaps) > 0
        or len(remaining_ready) > 0
    )
    termination_reason = (
        "all_applicable_methodologies_verified"
        if can_declare_full
        else (
            "operator_objective_unfinished"
            if unfinished_op_objectives
            else (
                "open_coverage_gaps_and_unfinished_tasks_remain"
                if (open_cov_gaps and unfinished_tasks)
                else ("open_coverage_gaps_unresolved" if open_cov_gaps else "unfinished_specialist_tasks_or_ready_methodologies")
            )
        )
    )
    guidance = (
        "All applicable READY methodologies, shared discovery handoffs, open coverage gaps, and specialist follow-up tasks have verifiable execution evidence; safe to call finish_scan."
        if can_declare_full
        else (
            f"COMPLETION GATE: {len(unfinished_tasks)} unfinished specialist tasks, {len(open_cov_gaps)} open coverage gaps, "
            f"{len(unconsumed_discoveries)} unexecuted shared discoveries, {len(remaining_ready)} remaining READY methodologies, "
            f"and {len(uninvestigated_hyps)} uninvestigated hypotheses remain "
            f"(executed_with_evidence={c14['executed']}/{c14['ready']} ready, distinct_specialists_executed={len(genuine_specialists)}, "
            f"blocked_config={len(blocked_config)}, blocked_scope={len(blocked_scope)}, inconclusive={len(inconclusive_ids)}). "
            "DO NOT silently finish while unfinished_specialist_tasks or open_coverage_gaps remain — spawn the returned next_dispatch_blueprints via create_agent(..., inherit_context=False) "
            "(including Verification-Team-Lead AG-12 for any candidates) while budget permits; "
            "if scope, prerequisites, or budget prevent continuing, explicitly report COMPLETED_PARTIAL_COVERAGE (NEVER COMPLETED_FULL) and the exact skipped/blocked reasons in finish_scan."
        )
    )
    from nexus.native_bridge import compute_methodology_denominator_summary as _cmd_sum
    from nexus.task_planner import compute_verification_budget_reservation as _cv_res
    denom_summary = _cmd_sum(states, total_catalog=c14["implemented"])
    _live_rf = _collect_live_native_findings(store, rid)
    _run_fnds_cnt = len(_live_rf)
    _fev_cnt = len(store.get_finding_events(project_id=pid, run_id=rid, limit=50) or []) if hasattr(store, "get_finding_events") else 0
    verif_budget_res = _cv_res(findings_count=max(_run_fnds_cnt, _fev_cnt), has_primary_tasks=bool(unfinished_tasks))
    ag12_ver_bp = None
    blinded_ag12_pkg = None
    if max(_run_fnds_cnt, _fev_cnt) > 0 or any(str(t.get("assigned_specialist_id") or "") == "AG-12" for t in unfinished_tasks):
        try:
            from nexus.task_planner import build_blinded_ag12_verification_package, build_concise_ag12_verification_package
            ag12_ver_bp = build_concise_ag12_verification_package(store, manifest, findings=_live_rf, run_id=rid)["create_agent_blueprint"]
            blinded_ag12_pkg = {
                "blinded": True,
                "project_id": pid,
                "run_id": rid,
                "target_origin": manifest.seed_url if manifest else "",
                "candidates": [
                    build_blinded_ag12_verification_package(f, target_origin=manifest.seed_url if manifest else "")
                    for f in _live_rf[:20]
                    if isinstance(f, dict)
                ],
            }
        except Exception:
            ag12_ver_bp = None
            blinded_ag12_pkg = None

    rt_cov = _build_runtime_directive(store, pid, rid)
    return {
        "project_id": pid,
        "run_id": rid,
        "total_methodologies": c14["implemented"],
        "counters_14": c14,
        "state_17_counts": s17,
        "coverage_ledger_9": cov_ledger_9["counts_9"],
        "open_coverage_gaps_count": len(open_cov_gaps),
        "termination_reason": termination_reason,
        "absence_of_findings_proves_evaluation": False,
        "methodology_denominator_summary": denom_summary,
        "verification_budget_reservation": verif_budget_res,
        "spawn_ag12_immediately": bool(ag12_ver_bp),
        "blinded_ag12_verification_package": blinded_ag12_pkg,
        "_runtime_directive": rt_cov,
        "ag12_verification_blueprint": ag12_ver_bp,
        "executed_with_evidence_count": c14["executed"],
        "remaining_ready_count": len(remaining_ready),
        "remaining_ready_sample": remaining_ready[:max_next],
        "blocked_config_ids": blocked_config,
        "blocked_scope_ids": blocked_scope,
        "inconclusive_ids": inconclusive_ids,
        "unfinished_specialist_tasks": unfinished_tasks[:12],
        "unfinished_operator_objectives": unfinished_op_objectives,
        "task_state_breakdown": task_state_breakdown,
        "unconsumed_shared_discoveries": unconsumed_discoveries[:10],
        "uninvestigated_hypotheses": uninvestigated_hyps,
        "genuine_specialist_contributions": genuine_specialists,
        "distinct_specialists_executed_count": len(genuine_specialists),
        "next_dispatch_waves": next_waves[:6],
        "next_dispatch_blueprints": next_dispatch_blueprints,
        "completion_gate_blocked": completion_gate_blocked,
        "can_declare_full_completion": can_declare_full,
        "recommended_overall_status": "COMPLETED_FULL" if can_declare_full else "COMPLETED_PARTIAL_COVERAGE",
        "completion_guidance": guidance,
    }


def _handle_reason_attack_surface(args: dict[str, Any]) -> dict[str, Any]:
    store, manifest, pid, rid = _resolve_active_context()
    if store is None or manifest is None:
        return {"error": "no_active_run_context", "project_id": pid, "run_id": rid}
    if check_emergency_stop(store.project_dir):
        return {"blocked": True, "reason": "emergency_stop_active", "project_id": pid, "run_id": rid}

    action = str(args.get("action") or "get_attack_plan").strip().lower()
    agent_name = str(args.get("agent_name") or "native_strix").strip()

    if action == "vuln_knowledge":
        from nexus.unified_brain import UnifiedBrain
        ub = UnifiedBrain(store, manifest, run_id=rid)
        return {
            "ok": True,
            "action": "vuln_knowledge",
            **ub.enrich_with_vulnerability_intelligence(
                signals=args.get("signals") or "",
                domain=str(args.get("domain") or ""),
                technologies=list(args.get("technologies") or []),
                endpoints=list(args.get("endpoints") or []),
                limit=safe_int(args.get("limit"), 8, 1, 50),
            ),
        }

    if action == "differential_check":
        from nexus.unified_brain import UnifiedBrain
        ub = UnifiedBrain(store, manifest, run_id=rid)
        return {
            "ok": True,
            "action": "differential_check",
            **ub.run_differential_investigation(
                endpoint=str(args.get("endpoint") or "/"),
                vuln_class=str(args.get("vuln_class") or "broken_access_control"),
                baseline=dict(args.get("baseline") or {}),
                test_case=dict(args.get("test_case") or {}),
                comparison_type=str(args.get("comparison_type") or "unauth_vs_auth"),
                benign_control=args.get("benign_control") if isinstance(args.get("benign_control"), dict) else None,
                hypothesis_id=str(args.get("hypothesis_id") or ""),
            ),
        }

    if action == "prioritize_question":
        from nexus.unified_brain import UnifiedBrain
        ub = UnifiedBrain(store, manifest, run_id=rid)
        return {
            "ok": True,
            "action": "prioritize_question",
            **ub.prioritize_security_questions(
                candidates=list(args.get("candidates") or []),
                budget_ratio=safe_float(args.get("budget_ratio"), 1.0, 0.0, 1.0),
            ),
        }

    if action == "score_attack_paths":
        from nexus.unified_brain import UnifiedBrain
        ub = UnifiedBrain(store, manifest, run_id=rid)
        return {
            "ok": True,
            "action": "score_attack_paths",
            **ub.synthesize_and_score_attack_paths(weakness_links=list(args.get("weakness_links") or [])),
        }

    if action == "hypothesis_lifecycle":
        from nexus.unified_brain import UnifiedBrain
        ub = UnifiedBrain(store, manifest, run_id=rid)
        return {
            "ok": True,
            "action": "hypothesis_lifecycle",
            **ub.manage_hypothesis_lifecycle(
                str(args.get("lifecycle_action") or "evaluate_alternatives"),
                hypotheses=args.get("hypotheses") if isinstance(args.get("hypotheses"), list) else None,
                target_id=str(args.get("target_id") or ""),
                new_evidence=str(args.get("new_evidence") or ""),
                max_age_hours=safe_float(args.get("max_age_hours"), 24.0, 0.1, 720.0),
            ),
        }

    if action == "ingest_research":
        from nexus.cve_intelligence import ingest_security_research_item
        return {
            "ok": True,
            "action": "ingest_research",
            "ingested": ingest_security_research_item(
                dict(args.get("research_item") or {}),
                source=str(args.get("source") or "NVD"),
            ),
        }

    if action == "recursive_discovery":
        from nexus.unified_brain import UnifiedBrain
        ub = UnifiedBrain(store, manifest, run_id=rid)
        return {
            "ok": True,
            "action": "recursive_discovery",
            **ub.recursive_scope_aware_discovery(
                list(args.get("discovered_items") or []),
                seen_urls=set(args.get("seen_urls") or []),
            ),
        }

    if action == "dual_kb_investigate":
        from nexus.unified_brain import UnifiedBrain
        ub = UnifiedBrain(store, manifest, run_id=rid)
        return {
            "ok": True,
            "action": "dual_kb_investigate",
            **ub.investigate_with_dual_knowledge(
                signals=str(args.get("signals") or args.get("query") or ""),
                endpoints=list(args.get("endpoints") or []),
                technologies=list(args.get("technologies") or []),
                domain=str(args.get("domain") or ""),
                platform=str(args.get("platform") or ""),
                specialist_id=str(args.get("specialist_id") or ""),
                limit_per_source=safe_int(args.get("limit"), 3, 1, 8),
                commercial_safe_only=bool(args.get("commercial_safe_only", False)),
            ),
        }

    if action == "dual_kb_attack_chains":
        from nexus.unified_brain import UnifiedBrain
        ub = UnifiedBrain(store, manifest, run_id=rid)
        return {
            "ok": True,
            "action": "dual_kb_attack_chains",
            **ub.propose_knowledge_backed_attack_chains(
                topic=str(args.get("topic") or args.get("query") or "authorization escalation"),
                observed_weaknesses=list(args.get("weakness_links") or []),
            ),
        }

    if action == "dual_kb_stats":
        from nexus.dual_knowledge_brain import get_dual_knowledge_stats
        return {"ok": True, "action": "dual_kb_stats", **get_dual_knowledge_stats()}

    if action == "read_knowledge_section":
        from nexus.dual_knowledge_brain import read_local_source_section
        return {
            "action": "read_knowledge_section",
            **read_local_source_section(
                knowledge_id=str(args.get("knowledge_id") or ""),
                source_id=str(args.get("source") or ""),
                source_file=str(args.get("source_file") or ""),
                section_query=str(args.get("section_query") or args.get("query") or ""),
                max_chars=safe_int(args.get("max_chars"), 1800, 400, 3600),
            ),
        }

    if action == "record_knowledge_outcome":
        from nexus.unified_brain import UnifiedBrain
        ub = UnifiedBrain(store, manifest, run_id=rid)
        return {
            "ok": True,
            "action": "record_knowledge_outcome",
            **ub.record_dual_knowledge_outcome(
                knowledge_id=str(args.get("knowledge_id") or ""),
                outcome_type=str(args.get("outcome_type") or ""),
                ag12_verified=bool(args.get("ag12_verified", False)),
                source_id=str(args.get("source_id") or ""),
                vuln_class=str(args.get("vuln_class") or ""),
                methodology_id=str(args.get("methodology_id") or ""),
                notes=str(args.get("notes") or ""),
            ),
        }

    if action == "expand_attack_surface":
        from nexus.unified_brain import UnifiedBrain
        ub = UnifiedBrain(store, manifest, run_id=rid)
        exp = ub.expand_attack_surface_iteratively(
            max_probes=safe_int(args.get("max_probes"), 12, 1, 50),
            allow_active_probes=bool(args.get("allow_active_probes", False)),
            source_dir=str(args.get("source_dir") or "").strip(),
            infra_dir=str(args.get("infra_dir") or "").strip(),
            client_dir=str(args.get("client_dir") or "").strip(),
            graphql_schema=args.get("graphql_schema") if isinstance(args.get("graphql_schema"), dict) else None,
        )
        return {"ok": not bool(exp.get("blocked")), "action": "expand_attack_surface", "agent_name": agent_name, **exp}

    if action == "select_adaptive_plan":
        from nexus.unified_brain import UnifiedBrain
        ub = UnifiedBrain(store, manifest, run_id=rid)
        ep_arg = str(args.get("endpoint") or "").strip()
        allow_intr = bool(args.get("allow_intrusive", False))
        br = safe_float(args.get("budget_ratio"), 1.0, 0.0, 1.0)
        meth_res = ub.select_adaptive_methodologies(
            endpoint=ep_arg,
            top_k=safe_int(args.get("top_k"), 5, 1, 20),
            allow_intrusive=allow_intr,
            budget_ratio=br,
            record_decision=True,
        )
        orch_res = ub.orchestrate_differentiated_specialists(
            meth_res.get("selected_methodologies") or [],
            max_specialists=min(5, safe_int(args.get("top_k"), 4, 1, 5)),
            allow_intrusive=allow_intr,
            record_decision=True,
        )
        return {
            "ok": True,
            "action": "select_adaptive_plan",
            "agent_name": agent_name,
            "methodology_selection": meth_res,
            "specialist_orchestration": orch_res,
        }

    if action == "run_adaptive_step":
        from nexus.unified_brain import UnifiedBrain
        ub = UnifiedBrain(store, manifest, run_id=rid)
        step_res = ub.run_adaptive_investigation_step(
            hypothesis_id=str(args.get("hypothesis_id") or "").strip(),
            endpoint=str(args.get("endpoint") or "").strip(),
            allow_intrusive=bool(args.get("allow_intrusive", False)),
            execute_tool=bool(args.get("execute_tool", True)),
            preferred_tool=str(args.get("preferred_tool") or "").strip(),
            budget_ratio=safe_float(args.get("budget_ratio"), 1.0, 0.0, 1.0),
            time_ratio=safe_float(args.get("time_ratio"), 1.0, 0.0, 1.0),
            current_depth=safe_int(args.get("current_depth"), 1, 1, 10),
        )
        return {"action": "run_adaptive_step", "agent_name": agent_name, **step_res}

    if action == "run_verification_variant":
        from nexus.unified_brain import UnifiedBrain
        vspec = args.get("variant_spec")
        if not isinstance(vspec, dict) or not vspec:
            return {"ok": False, "action": "run_verification_variant", "error": "variant_spec object is required"}
        eff_auth_sessions: dict[str, dict[str, str]] | None = None
        raw_as = args.get("auth_sessions")
        if isinstance(raw_as, dict) and raw_as:
            eff_auth_sessions = {
                str(rk): {str(hk): str(hv) for hk, hv in rv.items()}
                for rk, rv in raw_as.items()
                if isinstance(rv, dict)
            }
        elif os.environ.get("STRIX_AUTH_PROFILE", "").strip() or (Path(store.project_dir) / "auth_profile.json").is_file():
            try:
                from nexus.auth_sessions import AuthSessionManager
                _prof_p = os.environ.get("STRIX_AUTH_PROFILE", "").strip() or str(Path(store.project_dir) / "auth_profile.json")
                _asm = AuthSessionManager(manifest, profile_path=_prof_p)
                _asm.authenticate_all()
                _loaded = _asm.get_session_headers_map()
                if _loaded:
                    eff_auth_sessions = _loaded
            except Exception:
                pass
        ub = UnifiedBrain(store, manifest, run_id=rid)
        vres = ub.execute_reviewed_verification_variant(
            vspec,
            baseline_spec=args.get("baseline") if isinstance(args.get("baseline"), dict) else None,
            comparison_type=str(args.get("comparison_type") or "unauth_vs_auth"),
            auth_sessions=eff_auth_sessions,
            hypothesis_id=str(args.get("hypothesis_id") or "").strip(),
            agent_name=agent_name,
        )
        return {"action": "run_verification_variant", "agent_name": agent_name, **vres}

    if action == "run_controlled_validation":
        from nexus.unified_brain import UnifiedBrain
        vspec = args.get("validation_spec")
        if not isinstance(vspec, dict) or not vspec.get("target_url"):
            return {"ok": False, "action": "run_controlled_validation", "error": "validation_spec object with target_url is required"}
        ub = UnifiedBrain(store, manifest, run_id=rid)
        allowed_hosts = sorted(getattr(manifest, "allowed_hosts", set()) or set())
        res = ub.execute_controlled_security_validation(
            topic=str(vspec.get("topic") or args.get("topic") or "Controlled security validation"),
            target_url=str(vspec["target_url"]),
            hypothesis_class=str(vspec.get("hypothesis_class") or args.get("vuln_class") or "general"),
            method=str(vspec.get("method") or args.get("method") or "GET"),
            headers=vspec.get("headers") if isinstance(vspec.get("headers"), dict) else None,
            params=vspec.get("params") if isinstance(vspec.get("params"), dict) else None,
            body=vspec.get("body"),
            baseline_url=str(vspec.get("baseline_url") or ""),
            baseline_method=str(vspec.get("baseline_method") or "GET"),
            baseline_headers=vspec.get("baseline_headers") if isinstance(vspec.get("baseline_headers"), dict) else None,
            baseline_params=vspec.get("baseline_params") if isinstance(vspec.get("baseline_params"), dict) else None,
            baseline_body=vspec.get("baseline_body"),
            expected_secure_behavior=str(vspec.get("expected_secure_behavior") or ""),
            marker=str(vspec.get("marker") or ""),
            evidence_indicators=list(vspec.get("evidence_indicators") or []),
            contradiction_indicators=list(vspec.get("contradiction_indicators") or []),
            specialist_id=str(vspec.get("specialist_id") or args.get("specialist_id") or ""),
            methodology_id=str(vspec.get("methodology_id") or args.get("methodology_id") or ""),
            required_tool=str(vspec.get("required_tool") or "http_client"),
            allowed_hosts=allowed_hosts or None,
            allow_local_fixture_only=not bool(allowed_hosts),
            untrusted_reference_content=str(vspec.get("untrusted_reference_content") or ""),
            auto_execute_reference=bool(vspec.get("auto_execute_reference", False)),
            run_independent_verification=bool(vspec.get("run_independent_verification", True)),
            cwe=str(vspec.get("cwe") or ""),
            severity=str(vspec.get("severity") or "medium"),
            security_impact=str(vspec.get("security_impact") or ""),
            reproduction_instructions=str(vspec.get("reproduction_instructions") or ""),
            new_evidence_available=bool(vspec.get("new_evidence_available", False)),
        )
        return {"ok": True, "action": "run_controlled_validation", "agent_name": agent_name, **res}

    if action == "get_specialist_execution_audit":
        from nexus.unified_brain import UnifiedBrain
        ub = UnifiedBrain(store, manifest, run_id=rid)
        return {"ok": True, "action": "get_specialist_execution_audit", "agent_name": agent_name, **ub.get_specialist_execution_audit()}

    if action == "ingest_observation":
        obs = {
            "endpoints": args.get("endpoints") or [],
            "parameters": args.get("parameters") or [],
            "method": args.get("method") or "GET",
            "source_url": args.get("source_url") or manifest.seed_url,
            "evidence": args.get("evidence") or "",
            "js_signals": args.get("js_signals") or [],
            "forms": args.get("forms") or [],
            "headers": args.get("headers") or {},
        }
        res = ingest_live_observation_and_reason(store, manifest, obs, run_id=rid)
        return {"ok": True, "action": "ingest_observation", "agent_name": agent_name, **res}

    if action == "update_hypothesis":
        hid = str(args.get("hypothesis_id") or "").strip()
        new_st = str(args.get("status") or "inconclusive").strip().lower()
        ev_ref = str(args.get("evidence_ref") or args.get("evidence") or "").strip()
        counter = str(args.get("counterevidence") or "").strip()
        if not hid:
            return {"ok": False, "error": "hypothesis_id is required for update_hypothesis"}
        hyps = store.load_dataset("nexus_oob_hypotheses", []) or []
        updated_h = None
        for h in hyps:
            if str(h.get("hypothesis_id") or "") == hid:
                h["status"] = new_st
                h["verified_by"] = agent_name
                h["updated_at"] = utc_now()
                if ev_ref:
                    h["verification_evidence"] = ev_ref[:400]
                if counter:
                    h["counterevidence_observed"] = counter[:400]
                updated_h = h
                break
        if updated_h is None and hid.startswith(("PROP-HYP-", "PIVOT-HYP-")):
            as_m = (store.load_run_dataset(rid, "unified_attack_surface_model", {}) if (rid and hasattr(store, "load_run_dataset")) else {}) or store.load_dataset("unified_attack_surface_model", {}) or {}
            pivs = (store.load_run_dataset(rid, "unified_pivot_hypotheses", []) if (rid and hasattr(store, "load_run_dataset")) else []) or store.load_dataset("unified_pivot_hypotheses", []) or []
            for cand in list(as_m.get("property_driven_hypotheses") or []) + list(pivs):
                if isinstance(cand, dict) and str(cand.get("hypothesis_id") or "") == hid:
                    updated_h = {
                        "hypothesis_id": hid,
                        "title": cand.get("title", hid),
                        "affected_endpoints": list(cand.get("endpoints") or ["/"]),
                        "recommended_methodologies": [cand.get("recommended_methodology")] if cand.get("recommended_methodology") else [],
                        "vulnerability_classes": [cand.get("security_property")] if cand.get("security_property") else [],
                        "supporting_evidence": "; ".join(cand.get("supporting_observations") or [])[:240],
                    }
                    break
        if updated_h is None:
            return {"ok": False, "error": f"hypothesis_id '{hid}' not found"}
        if any(str(h.get("hypothesis_id") or "") == hid for h in hyps):
            store.save_dataset("nexus_oob_hypotheses", hyps)
        try:
            from nexus.knowledge_graph import KnowledgeGraph
            kg = KnowledgeGraph(store.db_path)
            kg_st = {"confirmed": "Confirmed", "likely": "Likely", "rejected": "Rejected", "inconclusive": "Inconclusive"}.get(new_st, "Unresolved")
            kg.upsert_hypothesis({
                "hypothesis_id": hid,
                "title": updated_h.get("title", hid),
                "security_concept": ", ".join(updated_h.get("vulnerability_classes") or [])[:180],
                "endpoint": (updated_h.get("affected_endpoints") or ["/"])[0],
                "trust_boundary": updated_h.get("cross_feature_interactions", "")[:180],
                "supporting": [updated_h.get("supporting_evidence", ""), *([ev_ref] if ev_ref else [])],
                "contradicting": [counter] if counter else [],
                "confidence": "High" if new_st == "confirmed" else "Medium",
                "potential_impact": updated_h.get("assumption_failure_modes", "")[:240],
                "prerequisites": updated_h.get("prerequisites", ""),
                "safe_validation_method": updated_h.get("safe_verification_steps", ""),
                "required_accounts": updated_h.get("prerequisites", ""),
                "fp_criteria": updated_h.get("counterevidence_criteria", ""),
                "remediation_hint": "",
                "status": kg_st,
            })
        except Exception:
            pass
        # Phase 4.1 UnifiedBrain hypothesis evaluation: record auditable DecisionRecord & Negative Knowledge
        ub_hyp_out: dict[str, Any] = {}
        try:
            from nexus.unified_brain import UnifiedBrain
            _ub_h = UnifiedBrain(store, manifest, run_id=rid)
            ub_hyp_out = _ub_h.record_hypothesis_outcome(
                hypothesis_id=hid,
                status=new_st,
                agent_name=agent_name,
                evidence_ref=ev_ref,
                counterevidence=counter,
                reason=counter or ev_ref or f"Updated by {agent_name}",
                endpoint=(updated_h.get("affected_endpoints") or ["/"])[0],
                methodology_id=(updated_h.get("recommended_methodologies") or [""])[0],
            )
        except Exception:
            ub_hyp_out = {}
        return {
            "ok": True,
            "action": "update_hypothesis",
            "hypothesis_id": hid,
            "status": new_st,
            "confidence_state": ub_hyp_out.get("confidence_state"),
            "verified_by": agent_name,
            "evidence_ref": ev_ref[:200],
            "counterevidence": counter[:200],
            "decision_record": ub_hyp_out.get("decision_record"),
            "negative_knowledge_recorded": ub_hyp_out.get("negative_knowledge_recorded"),
            "alternative_hypotheses_generated": ub_hyp_out.get("alternative_hypotheses_generated") or [],
        }

    # Default: get_attack_plan
    di = (
        store.load_run_dataset(rid, "nexus_domain_intelligence", None)
        if (rid and hasattr(store, "load_run_dataset"))
        else None
    ) or store.load_dataset("nexus_domain_intelligence", {}) or {}
    hyps = store.load_dataset("nexus_oob_hypotheses", []) or []
    app_m = di.get("application_model") or {}
    inv_tasks = store.get_tool_investigation_tasks(project_id=pid, run_id=rid, limit=100) if hasattr(store, "get_tool_investigation_tasks") else []
    already_tested = sorted({
        str(t.get("endpoint") or "")
        for t in inv_tasks
        if str(t.get("status") or "").lower() == "completed" and t.get("endpoint")
    })
    pending_hyps = [
        {
            "hypothesis_id": h.get("hypothesis_id"),
            "priority_score": h.get("priority_score", 70),
            "domain": h.get("domain", ""),
            "title": h.get("title", ""),
            "perspective_agent": h.get("perspective_agent", ""),
            "affected_endpoints": h.get("affected_endpoints") or [],
            "affected_parameters": h.get("affected_parameters") or [],
            "vulnerability_classes": h.get("vulnerability_classes") or [],
            "recommended_methodologies": h.get("recommended_methodologies") or [],
            "recommended_tools": h.get("recommended_tools") or [],
            "safe_verification_steps": h.get("safe_verification_steps", ""),
            "status": h.get("status", "hypothesized"),
        }
        for h in hyps
        if str(h.get("status") or "hypothesized").lower() in ("hypothesized", "unresolved", "inconclusive")
    ]
    resolved_hyps = [
        {"hypothesis_id": h.get("hypothesis_id"), "status": h.get("status"), "title": h.get("title")}
        for h in hyps
        if str(h.get("status") or "").lower() in ("confirmed", "likely", "rejected")
    ]
    # Phase 4.2 UnifiedBrain deep attack-surface & security-property model
    as_intel: dict[str, Any] = {}
    try:
        from nexus.unified_brain import UnifiedBrain
        as_intel = UnifiedBrain(store, manifest, run_id=rid).analyze_attack_surface(
            ingest_domain_intel=True,
            record_decision=True,
        )
    except Exception:
        as_intel = {}
    return {
        "ok": True,
        "action": "get_attack_plan",
        "project_id": pid,
        "run_id": rid,
        "authoritative_cli_target": manifest.seed_url,
        "attack_surface_graph": di.get("attack_surface_graph") or {},
        "workflows_detected": app_m.get("workflows_detected") or [],
        "object_id_surfaces": (app_m.get("object_id_surfaces") or [])[:15],
        "forms": (app_m.get("forms") or [])[:10],
        "already_tested_endpoints": already_tested,
        "prioritized_hypotheses": pending_hyps[:12],
        "resolved_hypotheses": resolved_hyps,
        "attack_surface_intelligence": {
            "components": as_intel.get("components") or [],
            "workflows": as_intel.get("workflows") or {},
            "structured_workflows": as_intel.get("structured_workflows") or [],
            "resource_families": as_intel.get("resource_families") or {},
            "surface_taxonomy": as_intel.get("surface_taxonomy") or {},
            "protocol_taxonomy": as_intel.get("protocol_taxonomy") or {},
            "trust_boundaries": as_intel.get("trust_boundaries") or [],
            "auth_posture_summary": as_intel.get("auth_posture_summary") or {},
            "ownership_surfaces": (as_intel.get("ownership_surfaces") or [])[:15],
            "state_transition_surfaces": (as_intel.get("state_transition_surfaces") or [])[:15],
            "producer_consumer_flows": (as_intel.get("producer_consumer_flows") or [])[:15],
            "parameter_aliases": (as_intel.get("parameter_aliases") or [])[:15],
            "error_metadata_leaks": (as_intel.get("error_metadata_leaks") or [])[:10],
            "graphql_relationships": as_intel.get("graphql_relationships") or {},
            "cross_endpoint_inconsistencies": as_intel.get("cross_endpoint_inconsistencies") or [],
            "property_driven_hypotheses": (as_intel.get("property_driven_hypotheses") or [])[:24],
            "alternative_pivot_hypotheses": (as_intel.get("alternative_pivot_hypotheses") or [])[:10],
            "adaptive_discovery_candidates": (as_intel.get("adaptive_discovery_candidates") or [])[:15],
            "source_runtime_reconciliation": as_intel.get("source_runtime_reconciliation") or {},
            "identity_authorization_graph": as_intel.get("identity_authorization_graph") or {},
            "infrastructure_intelligence": as_intel.get("infrastructure_intelligence") or {},
            "mobile_client_intelligence": as_intel.get("mobile_client_intelligence") or {},
            "distributed_async_workflows": as_intel.get("distributed_async_workflows") or {},
            "multi_step_attack_paths": (as_intel.get("multi_step_attack_paths") or [])[:12],
            "completeness_and_blind_spots": as_intel.get("completeness_and_blind_spots") or {},
            "suppressed_by_negative_knowledge": as_intel.get("suppressed_by_negative_knowledge") or [],
        },
        "decision_record": as_intel.get("decision_record"),
    }


def _handle_get_specialist_dispatch_plan(args: dict[str, Any]) -> dict[str, Any]:
    store, manifest, pid, rid = _resolve_active_context(
        target_hint=str(args.get("target") or ""),
        instruction_hint=str(args.get("instruction") or ""),
    )
    if store is None or manifest is None:
        blk = _interactive_block_response()
        if blk:
            return blk
        return {"error": "no_active_run_context", "project_id": pid, "run_id": rid}
    if check_emergency_stop(store.project_dir):
        return {"blocked": True, "reason": "emergency_stop_active", "project_id": pid, "run_id": rid}

    refresh = bool(args.get("refresh", False))
    wave_filter = str(args.get("wave") or "all").strip().lower()
    instr_arg = str(args.get("instruction") or "").strip()
    from nexus.unified_brain import UnifiedBrain
    ub = UnifiedBrain(store, manifest, run_id=rid)
    ub_pack = ub.plan_investigation_dispatch(refresh=refresh, wave_filter=wave_filter, operator_instruction=instr_arg, cfg=load_config())
    if ub_pack.get("blocked"):
        return ub_pack
    plan = ub_pack["plan"]
    w2_summary = [
        {
            "specialist_id": w.get("specialist_id"),
            "agent_name": w.get("agent_name"),
            "specialty": w.get("specialty"),
            "priority": w.get("priority"),
            "task_ids": w.get("task_ids") or [],
            "blueprint_source": "Call strix_manage_attack_chains(action='validate_safe', allow_live_probes=True) after Wave-1 completes to obtain the live ag12_verification_blueprint with concrete vuln-* and CHAIN-* IDs.",
        }
        for w in (plan["wave2_verification_and_closure"] if wave_filter in ("all", "wave2") else [])
    ]
    out = {
        "project_id": pid,
        "run_id": rid,
        "authoritative_cli_target": manifest.seed_url,
        "operator_instruction": plan.get("operator_instruction") or instr_arg or getattr(manifest, "operator_instruction", ""),
        "authorization_mode": getattr(manifest, "authorization_mode", "operator"),
        "unified_brain_active": True,
        "decision_record": ub_pack.get("decision_record"),
        "suppressed_by_negative_knowledge": ub_pack.get("suppressed_by_negative_knowledge") or [],
        "limits": plan["limits"],
        "budget_allocation": plan.get("budget_allocation") or {},
        "caido_session_state": plan.get("caido_session_state") or {},
        "applicable_specialist_count": plan["applicable_specialist_count"],
        "wave1_primary_specialists": plan["wave1_primary_specialists"] if wave_filter in ("all", "wave1") else [],
        "wave2_verification_and_closure": w2_summary,
        "not_applicable_domains": plan["not_applicable_domains"],
        "duplicates_prevented": plan["duplicates_prevented"],
        "_runtime_directive": _build_runtime_directive(store, pid, rid),
        "dispatch_instructions": (
            "1) Spawn applicable Wave-1 specialists in wave1_primary_specialists concurrently via create_agent(..., inherit_context=False) "
            "using their create_agent_call blueprints, then wait with wait_for_agents. "
            "2) Inspect specialist discoveries, newly uncovered endpoints/subdomains/parameters, and operator objectives: spawn follow-up "
            "canonical specialists or focused native subagents in iterative waves until active investigations and operator objectives are genuinely resolved. "
            "3) Call strix_manage_attack_chains(action='validate_safe', allow_live_probes=True) and strix_check_methodology_coverage({}) "
            "to review remaining work and obtain ag12_verification_blueprint. "
            "4) Spawn Verification-Team-Lead (AG-12, inherit_context=False) to independently verify candidate findings/chains before calling finish_scan; "
            "report pending, deferred, blocked, or failed items honestly."
        ),
    }
    return out


def _handle_get_specialist_context(args: dict[str, Any]) -> dict[str, Any]:
    store, manifest, pid, rid = _resolve_active_context()
    if store is None or manifest is None:
        return {"error": "no_active_run_context", "project_id": pid, "run_id": rid}
    if check_emergency_stop(store.project_dir):
        return {"blocked": True, "reason": "emergency_stop_active", "project_id": pid, "run_id": rid}

    raw_sid = str(args.get("specialist_id") or "").strip()
    sid = resolve_specialist_id(raw_sid)
    if not sid or sid not in SPECIALIST_REGISTRY_BY_ID:
        return {"error": f"Unknown specialist_id '{raw_sid}'", "valid_team_ids": sorted(SPECIALIST_TEAM_HIERARCHY.keys())}

    from nexus.unified_brain import UnifiedBrain
    ub = UnifiedBrain(store, manifest, run_id=rid)
    tasks = store.get_tool_investigation_tasks(project_id=pid, run_id=rid, limit=150) if hasattr(store, "get_tool_investigation_tasks") else []
    shared = (
        store.load_run_dataset(rid, "nexus_shared_discoveries", [])
        if (rid and hasattr(store, "load_run_dataset"))
        else store.load_dataset("nexus_shared_discoveries", [])
    ) or []
    return ub.get_specialist_context(sid, tasks=tasks, shared_discoveries=shared)


def _collect_live_native_findings(store: Any, rid: str) -> list[dict[str, Any]]:
    """
    Read-only mid-run sync of native `strix_runs/<run>/vulnerabilities.json` into the active run's
    findings view so `strix_manage_attack_chains` and `strix_check_methodology_coverage` see Wave-1
    `vuln-0001..N` findings IMMEDIATELY before `strix.real` exits (never modifies native run files!).
    """
    merged: dict[str, dict[str, Any]] = {}
    if hasattr(store, "get_run_findings") and rid:
        for f in (store.get_run_findings(rid) or []):
            if isinstance(f, dict):
                fid = str(f.get("id") or f.get("finding_id") or "")
                if fid:
                    merged[fid] = dict(f)
    try:
        from nexus.live_finding_lifecycle import _load_native_vulns, find_active_native_run_dir_for_project
        rdir = find_active_native_run_dir_for_project(store.project_dir, run_id=rid)
        if rdir is not None:
            new_native: list[dict[str, Any]] = []
            for nv in _load_native_vulns(rdir):
                fid = str(nv.get("id") or nv.get("finding_id") or "").strip()
                if not fid:
                    continue
                if fid not in merged:
                    item = dict(nv)
                    item.setdefault("finding_id", fid)
                    item.setdefault("id", fid)
                    item.setdefault("classification", "Unverified")
                    item.setdefault("verification_state", "AWAITING_VERIFICATION")
                    item.setdefault("evidence_references", [f"native_vuln:{fid}"])
                    merged[fid] = item
                    new_native.append(item)
            if new_native and rid and hasattr(store, "record_run_findings"):
                proj = store.load_project() or {}
                pid = str(proj.get("project_id") or "")
                if pid:
                    try:
                        store.record_run_findings(pid, rid, new_native)
                    except Exception:
                        pass
    except Exception:
        pass
    return list(merged.values())


def _handle_manage_attack_chains(args: dict[str, Any]) -> dict[str, Any]:
    store, manifest, pid, rid = _resolve_active_context()
    if store is None or manifest is None:
        return {"error": "no_active_run_context", "project_id": pid, "run_id": rid}
    if check_emergency_stop(store.project_dir):
        return {"blocked": True, "reason": "emergency_stop_active", "project_id": pid, "run_id": rid}

    from nexus.attack_chain_engine import AttackChainEngine
    from nexus.endpoint_intelligence import EndpointIntelligenceManager

    action = str(args.get("action") or "list").strip().lower()
    engine = AttackChainEngine(store, manifest, run_id=rid)

    if action == "list":
        return engine.get_snapshot()

    if action in ("analyze", "validate_safe"):
        findings: list[dict[str, Any]] = _collect_live_native_findings(store, rid)
        if not findings:
            p08 = (store.load_run_dataset(rid, "p08_validated_findings", {}) if rid else {}) or store.load_dataset("p08_validated_findings", {}) or {}
            findings = list(p08.get("all_findings") or [])
        shared = (
            store.load_run_dataset(rid, "nexus_shared_discoveries", [])
            if (rid and hasattr(store, "load_run_dataset"))
            else store.load_dataset("nexus_shared_discoveries", [])
        ) or []
        eps = EndpointIntelligenceManager(store, manifest, run_id=rid).get_snapshot().get("endpoints") or []
        allow_live = (action == "validate_safe") or bool(args.get("allow_live_probes", False))
        target_cid = str(args.get("chain_id") or "").strip()
        chains = engine.discover_and_evaluate(
            findings=findings,
            endpoints=eps,
            discoveries=shared,
            allow_live_probes=allow_live,
            chain_id=target_cid if action == "validate_safe" else "",
            time_budget_sec=3.2 if allow_live else None,
            probe_timeout=2.2 if allow_live else 8.0,
        )
        # Queue AG-12 independent verification task for PARTIALLY_VALIDATED chains
        ver_tasks: list[str] = []
        for ch in chains:
            if ch.get("validation_state") == "PARTIALLY_VALIDATED" and ch.get("independent_verification_state") in ("PENDING", "AWAITING_VERIFICATION"):
                if hasattr(store, "upsert_tool_investigation_task"):
                    ftid = f"INV-CH-{ch['chain_id'][-6:]}"
                    store.upsert_tool_investigation_task({
                        "task_id": ftid,
                        "project_id": pid,
                        "run_id": rid,
                        "agent": "Verification-Team-Lead",
                        "assigned_specialist_id": "AG-12",
                        "task_type": "verification",
                        "title": f"Independently verify attack chain {ch['chain_id']}: {ch['title'][:100]}",
                        "hypothesis": ch.get("business_impact", ""),
                        "target": manifest.seed_url,
                        "target_origin": manifest.seed_url,
                        "authorized_scope_reference": f"ScopeManifest:{pid}:{rid}",
                        "endpoint": (ch.get("endpoints") or ["/"])[0],
                        "methodology_id": "independent_verification",
                        "methodology_ids": ["independent_verification"],
                        "priority": 97,
                        "related_finding_ids": list(ch.get("related_finding_ids") or []),
                        "status": "assigned",
                        "assignment_reason": f"Phase 3 attack chain {ch['chain_id']} reached PARTIALLY_VALIDATED -> AWAITING_VERIFICATION; AG-12 independent reproduction required before CONFIRMED.",
                        "dedup_key": f"chain_ver:{pid}:{rid}:{ch['chain_id']}",
                    })
                    ver_tasks.append(ftid)
        snap = engine.get_snapshot()
        snap["verification_tasks_queued"] = ver_tasks
        if action == "validate_safe" and (any(c.get("validation_state") == "PARTIALLY_VALIDATED" for c in chains) or findings):
            try:
                from nexus.task_planner import build_concise_ag12_verification_package
                snap["spawn_ag12_immediately"] = True
                snap["ag12_verification_blueprint"] = build_concise_ag12_verification_package(
                    store, manifest, findings=findings, chains=chains, run_id=rid
                )["create_agent_blueprint"]
            except Exception:
                pass
        elif action == "analyze" and (chains or findings):
            snap["next_required_step"] = (
                "Call strix_manage_attack_chains(action='validate_safe', allow_live_probes=True) next to safely validate "
                "preconditions (UNDER_INVESTIGATION -> PARTIALLY_VALIDATED -> AWAITING_VERIFICATION) and obtain ag12_verification_blueprint."
            )
        return snap

    if action == "advance_lifecycle":
        cid = str(args.get("chain_id") or "").strip()
        allow_live = bool(args.get("allow_live_probes", True))
        if cid:
            res_adv = engine.advance_chain_lifecycle(
                cid,
                allow_live_probes=allow_live,
                time_budget_sec=3.2 if allow_live else None,
                probe_timeout=2.2 if allow_live else 8.0,
            )
            if res_adv.get("ag12_verification_package"):
                try:
                    from nexus.task_planner import build_concise_ag12_verification_package
                    res_adv["spawn_ag12_immediately"] = True
                    res_adv["ag12_verification_blueprint"] = build_concise_ag12_verification_package(
                        store, manifest, chains=[res_adv["chain"]], run_id=rid
                    )["create_agent_blueprint"]
                except Exception:
                    pass
            return res_adv
        # Advance all open chains if no specific chain_id supplied
        open_ch = [
            c for c in engine.get_snapshot().get("chains", [])
            if str(c.get("validation_state") or "") in ("DISCOVERED", "UNDER_INVESTIGATION")
        ]
        adv_deadline = time.monotonic() + 3.2
        advanced = []
        for c in open_ch[:10]:
            rem = max(0.3, adv_deadline - time.monotonic())
            if allow_live and rem <= 0.35:
                break
            advanced.append(
                engine.advance_chain_lifecycle(
                    c["chain_id"],
                    allow_live_probes=allow_live,
                    time_budget_sec=rem if allow_live else None,
                    probe_timeout=min(2.2, rem) if allow_live else 8.0,
                )
            )
        snap = engine.get_snapshot()
        snap["advanced_count"] = len(advanced)
        pv = [c for c in snap.get("chains", []) if c.get("validation_state") == "PARTIALLY_VALIDATED"]
        if pv:
            try:
                from nexus.task_planner import build_concise_ag12_verification_package
                snap["spawn_ag12_immediately"] = True
                snap["ag12_verification_blueprint"] = build_concise_ag12_verification_package(
                    store, manifest, chains=pv, run_id=rid
                )["create_agent_blueprint"]
            except Exception:
                pass
        return snap

    if action == "verify_independently":
        cid = str(args.get("chain_id") or "").strip()
        if not cid:
            return {"error": "chain_id is required for verify_independently"}
        v_eps = args.get("verified_endpoints")
        return engine.apply_independent_verification(
            cid,
            verifier_agent=str(args.get("verifier_agent") or "Verification-Team-Lead"),
            original_agent=str(args.get("original_agent") or ""),
            reproduced=bool(args.get("reproduced", False)),
            preconditions_met=bool(args.get("preconditions_met", False)),
            independent_evidence_refs=list(args.get("independent_evidence_refs") or []),
            verified_endpoints=list(v_eps) if isinstance(v_eps, list) else None,
            notes=str(args.get("notes") or ""),
            verdict=str(args.get("verdict") or ""),
        )

    return {"error": f"Unknown action '{action}'"}


def _handle_verify_finding_independently(args: dict[str, Any]) -> dict[str, Any]:
    store, manifest, pid, rid = _resolve_active_context()
    if store is None or manifest is None:
        return {"error": "no_active_run_context", "project_id": pid, "run_id": rid}
    if check_emergency_stop(store.project_dir):
        return {"blocked": True, "reason": "emergency_stop_active", "project_id": pid, "run_id": rid}

    rt_ver = _build_runtime_directive(store, pid, rid)
    if str(args.get("action") or "").strip().lower() == "get_blinded_package":
        from nexus.task_planner import build_blinded_ag12_verification_package
        _rf = (store.get_run_findings(rid) or []) if (rid and hasattr(store, "get_run_findings")) else []
        pkg = {
            "blinded": True,
            "project_id": pid,
            "run_id": rid,
            "target_origin": manifest.seed_url,
            "candidates": [
                build_blinded_ag12_verification_package(f, target_origin=manifest.seed_url)
                for f in _rf[:20]
                if isinstance(f, dict)
            ],
            "_runtime_directive": rt_ver,
        }
        return pkg

    from nexus.finding_accuracy import FindingAccuracyEngine, IndependentVerificationGuard

    req_fid = str(args.get("finding_id") or "").strip()
    caller_orig_agent = str(args.get("original_agent") or "").strip()
    caller_verifier_agent = str(args.get("verifier_agent") or "").strip()

    # Phase 4.7.3 AG-12 Trust Boundary Hardening:
    # 1. Resolve authoritative proposer identity from persisted run_findings when available so
    #    a caller cannot omit or spoof `original_agent=""` to bypass self-verification detection.
    persisted_orig_agent = ""
    if req_fid and hasattr(store, "get_run_findings"):
        try:
            for _rf_row in (store.get_run_findings(rid) or []):
                if not isinstance(_rf_row, dict):
                    continue
                _rf_raw = _rf_row.get("raw") if isinstance(_rf_row.get("raw"), dict) else {}
                if str(_rf_row.get("finding_id") or _rf_row.get("id") or _rf_raw.get("id") or "").strip() == req_fid:
                    persisted_orig_agent = str(
                        _rf_row.get("discovered_by_agent")
                        or _rf_row.get("original_agent")
                        or _rf_row.get("agent_name")
                        or _rf_raw.get("discovered_by_agent")
                        or _rf_raw.get("original_agent")
                        or _rf_raw.get("agent_name")
                        or ""
                    ).strip()
                    if persisted_orig_agent:
                        break
        except Exception:
            persisted_orig_agent = ""

    proposer_spoof_detected = bool(
        persisted_orig_agent
        and caller_orig_agent
        and persisted_orig_agent.lower() != caller_orig_agent.lower()
    )
    effective_orig_agent = persisted_orig_agent or caller_orig_agent
    # Do not silently fabricate "Verification-Team-Lead" if the caller omitted `verifier_agent`
    effective_verifier_agent = caller_verifier_agent

    # 2. Cross-check native session state (.state/agents.json) when correlated to this run:
    #    record honestly whether a native AG-12 session was observed, while keeping MCP role
    #    claims explicitly flagged as unauthenticated (`verifier_identity_authenticated=False`).
    native_ag12_session_observed = False
    try:
        for _sr_root in (Path("$HOME/strix_runs"), STRIX_DIR / "strix_runs"):
            if not _sr_root.is_dir():
                continue
            for _aj in sorted(_sr_root.glob("*/.state/agents.json"), key=lambda p: p.stat().st_mtime, reverse=True)[:10]:
                _ad = json.loads(_aj.read_text(encoding="utf-8", errors="ignore") or "{}")
                _ags = (_ad.get("agents") if isinstance(_ad, dict) else None) or {}
                for _av in (_ags.values() if isinstance(_ags, dict) else []):
                    _anm = str((_av or {}).get("name") or "").lower()
                    if "ag-12" in _anm or "verification" in _anm or "verifier" in _anm:
                        native_ag12_session_observed = True
                        break
                if native_ag12_session_observed:
                    break
            if native_ag12_session_observed:
                break
    except Exception:
        native_ag12_session_observed = False

    if proposer_spoof_detected:
        return {
            "verdict": "REJECTED",
            "resulting_state": "AWAITING_VERIFICATION",
            "self_verification_blocked": True,
            "proposer_spoof_blocked": True,
            "persisted_original_agent": persisted_orig_agent,
            "claimed_original_agent": caller_orig_agent,
            "verifier_identity_authenticated": False,
            "verifier_identity_mode": "unauthenticated_mcp_role_claim",
            "error": f"Caller original_agent '{caller_orig_agent}' contradicts persisted proposer '{persisted_orig_agent}'.",
        }

    guard = IndependentVerificationGuard(store, run_id=rid)
    res = guard.verify_finding(
        finding_id=req_fid,
        original_agent=effective_orig_agent,
        verifier_agent=effective_verifier_agent,
        reproduced=bool(args.get("reproduced", False)),
        preconditions_met=bool(args.get("preconditions_met", True)),
        expected_secure_behavior=str(args.get("expected_secure_behavior") or ""),
        observed_behavior=str(args.get("observed_behavior") or ""),
        independent_evidence_refs=list(args.get("independent_evidence_refs") or []),
        original_evidence_refs=list(args.get("original_evidence_refs") or []),
        previous_state=str(args.get("previous_state") or "UNDER_INVESTIGATION"),
        false_positive_reason=str(args.get("false_positive_reason") or ""),
        notes=str(args.get("notes") or ""),
        endpoint=str(args.get("endpoint") or "/"),
        cwe=str(args.get("cwe") or ""),
        severity=str(args.get("severity") or "medium"),
    )
    res["verifier_identity_authenticated"] = False
    res["verifier_identity_mode"] = "unauthenticated_mcp_role_claim"
    res["integrity_mechanism"] = "unkeyed_sha256_content_digest"
    res["authoritative_original_agent"] = effective_orig_agent
    res["native_ag12_session_observed"] = native_ag12_session_observed
    # Unify verification pipeline: cross-check with FindingAccuracyEngine (auth context & FP rules)
    try:
        acc_eval = FindingAccuracyEngine().evaluate_finding({
            "id": str(args.get("finding_id") or ""),
            "title": str(args.get("title") or args.get("observed_behavior") or "Candidate Finding")[:140],
            "endpoint": str(args.get("endpoint") or "/"),
            "cwe": str(args.get("cwe") or ""),
            "severity": str(args.get("severity") or "medium"),
            "evidence": str(args.get("observed_behavior") or ""),
            "reproduced": bool(args.get("reproduced", False)),
            "independent_verification_state": str(res.get("resulting_state") or ""),
            "independent_evidence_refs": list(args.get("independent_evidence_refs") or []),
            "discovered_by_agent": str(args.get("original_agent") or ""),
            "verified_by_agent": str(args.get("verifier_agent") or "Verification-Team-Lead"),
        })
        res["accuracy_evaluation"] = {
            "state": acc_eval.get("state") or acc_eval.get("validation_status"),
            "confidence": acc_eval.get("confidence"),
            "false_positive_reasons": acc_eval.get("false_positive_reasons") or [],
            "root_cause_key": acc_eval.get("root_cause_key") or "",
        }
    except Exception:
        pass
    # Phase 4.1 UnifiedBrain: record auditable AG-12 DecisionRecord & Negative Knowledge on rejection
    try:
        from nexus.unified_brain import UnifiedBrain
        _ub_v = UnifiedBrain(store, manifest, run_id=rid)
        _verdict_v = str(res.get("verdict") or "UNKNOWN").upper()
        if _verdict_v == "REJECTED":
            res["negative_knowledge_recorded"] = _ub_v.record_negative_knowledge(
                kind="ag12_rejected_finding",
                subject_id=str(args.get("finding_id") or ""),
                endpoint=str(args.get("endpoint") or "/"),
                reason=str(args.get("false_positive_reason") or args.get("notes") or f"Rejected by AG-12 ({args.get('verifier_agent') or 'Verification-Team-Lead'})"),
                agent_name=str(args.get("verifier_agent") or "Verification-Team-Lead"),
                counterevidence_refs=list(args.get("independent_evidence_refs") or []),
                methodology_id=str(args.get("methodology_id") or args.get("cwe") or "verification"),
            )
            try:
                from nexus.memory import ThreeLayerMemory
                ThreeLayerMemory.record_technique_outcome(
                    technique=str(args.get("methodology_id") or args.get("cwe") or "verification"),
                    false_positive=True,
                    failure_reason=str(args.get("false_positive_reason") or "ag12_rejected"),
                )
            except Exception:
                pass
        res["decision_record"] = _ub_v.record_decision(
            stage="INDEPENDENT_VERIFICATION",
            question=f"Does independent AG-12 verification confirm or reject candidate {args.get('finding_id') or ''} on {args.get('endpoint') or '/'}?",
            known_facts=[
                f"Proposer={args.get('original_agent') or ''}, Verifier={args.get('verifier_agent') or 'Verification-Team-Lead'}",
                f"Reproduced={bool(args.get('reproduced', False))}, PreconditionsMet={bool(args.get('preconditions_met', True))}",
            ],
            unknowns=[] if _verdict_v in ("ACCEPTED", "REJECTED") else ["Additional independent reproduction required"],
            hypotheses=[str(args.get("finding_id") or "")],
            selected_action=f"AG-12 Verdict: {_verdict_v} (resulting_state={res.get('resulting_state')})",
            reason_for_selection=str(args.get("notes") or args.get("false_positive_reason") or args.get("observed_behavior") or f"AG-12 verdict {_verdict_v}"),
            expected_evidence=["Independent SHA-256 sealed verification record"],
            risk_assessment="LOW — independent verification within protected 25% AG-12 reserve",
            result=_verdict_v,
            next_action="Include in confirmed findings" if _verdict_v == "ACCEPTED" else "Exclude rejected candidate & suppress duplicate testing via negative knowledge",
            agent_name=str(args.get("verifier_agent") or "Verification-Team-Lead"),
            evidence_refs=list(args.get("independent_evidence_refs") or []),
        )
    except Exception:
        pass
    # Live finding lifecycle update: keep REAL findings in active Findings; immediately remove
    # FALSE POSITIVES from active Findings and archive as formatted documents with FP comment.
    try:
        from nexus.live_finding_lifecycle import (
            find_active_native_run_dir_for_project,
            reconcile_live_findings_to_dest,
        )
        _res_st = str(res.get("resulting_state") or "").strip().lower()
        _fp_cmt = str(args.get("false_positive_reason") or args.get("notes") or "").strip()
        if _res_st in ("rejected", "false_positive", "false positive"):
            _rf_cls = "False Positive"
        elif _res_st in ("confirmed", "verified"):
            _rf_cls = "Confirmed"
        else:
            _rf_cls = str(res.get("resulting_state") or "Inconclusive")
        _fid_live = str(args.get("finding_id") or "").strip()
        if _fid_live and hasattr(store, "record_run_findings") and rid:
            store.record_run_findings(
                pid,
                rid,
                [{
                    "finding_id": _fid_live,
                    "severity": str(args.get("severity") or "medium").upper(),
                    "title": str(args.get("title") or _fid_live),
                    "endpoint": str(args.get("endpoint") or "/"),
                    "classification": _rf_cls,
                    "discovered_by_agent": effective_orig_agent,
                    "validation_method": str(effective_verifier_agent or "AG-12 Verification-Team-Lead"),
                    "evidence_ref": _fp_cmt or str(args.get("observed_behavior") or "")[:300],
                }],
            )
        _native_rd = find_active_native_run_dir_for_project(Path(store.project_dir), rid)
        _extra_f = [{
            "id": _fid_live,
            "title": str(args.get("title") or _fid_live),
            "severity": str(args.get("severity") or "medium"),
            "endpoint": str(args.get("endpoint") or "/"),
            "cwe": str(args.get("cwe") or ""),
            "evidence": str(args.get("observed_behavior") or ""),
        }] if _fid_live else []
        _dom = str(getattr(manifest, "primary_domain", "") or "").strip()
        _desktop_dom = Path.home() / "Desktop" / "Strix-Reports" / _dom if _dom else None
        if _desktop_dom and _desktop_dom.is_dir():
            res["live_findings_reconciliation"] = reconcile_live_findings_to_dest(
                _native_rd, _desktop_dom, project_dir=Path(store.project_dir), run_id=rid, extra_findings=_extra_f
            )
        else:
            res["live_findings_reconciliation"] = reconcile_live_findings_to_dest(
                _native_rd, Path(store.project_dir), project_dir=Path(store.project_dir), run_id=rid, extra_findings=_extra_f
            )
    except Exception:
        pass
    res["_runtime_directive"] = rt_ver
    return res


def _handle_manage_endpoint_inventory(args: dict[str, Any]) -> dict[str, Any]:
    store, manifest, pid, rid = _resolve_active_context()
    if store is None or manifest is None:
        return {"error": "no_active_run_context", "project_id": pid, "run_id": rid}
    if check_emergency_stop(store.project_dir):
        return {"blocked": True, "reason": "emergency_stop_active", "project_id": pid, "run_id": rid}

    from nexus.endpoint_intelligence import EndpointIntelligenceManager, compute_evidence_coverage_intelligence

    action = str(args.get("action") or "list").strip().lower()
    if action == "coverage_intelligence":
        return compute_evidence_coverage_intelligence(store, manifest, run_id=rid)
    mgr = EndpointIntelligenceManager(store, manifest, run_id=rid)
    if action == "upsert":
        ep = mgr.upsert_endpoint(args)
        if ep is None:
            return {"updated": False, "blocked": True, "reason": "out_of_scope_endpoint"}
        mgr.link_related_endpoints()
        as_summary: dict[str, Any] = {}
        try:
            from nexus.unified_brain import UnifiedBrain
            as_m = UnifiedBrain(store, manifest, run_id=rid).analyze_attack_surface(
                ingest_domain_intel=False,
                record_decision=False,
            )
            as_summary = {
                "cross_endpoint_inconsistencies": len(as_m.get("cross_endpoint_inconsistencies") or []),
                "ownership_surfaces": len(as_m.get("ownership_surfaces") or []),
                "property_driven_hypotheses": len(as_m.get("property_driven_hypotheses") or []),
            }
        except Exception:
            pass
        return {"updated": True, "endpoint": ep, "attack_surface_summary": as_summary}
    if action == "analyze":
        from nexus.unified_brain import UnifiedBrain
        return UnifiedBrain(store, manifest, run_id=rid).analyze_attack_surface(
            ingest_domain_intel=True,
            record_decision=True,
        )
    if action == "link":
        return mgr.link_related_endpoints()
    return mgr.get_snapshot()


def _handle_check_budget_and_depth(args: dict[str, Any]) -> dict[str, Any]:
    store, manifest, pid, rid = _resolve_active_context()
    if store is None or manifest is None:
        return {"error": "no_active_run_context", "project_id": pid, "run_id": rid}

    from nexus.deep_investigation import select_investigation_depth
    from nexus.execution_trace import CostPerformanceTracker

    tracker = CostPerformanceTracker(store, run_id=rid)
    agent_name = str(args.get("agent_name") or "").strip()
    req_http = safe_int(args.get("record_http_requests"), 0, 0, 10000)
    dup_http = safe_int(args.get("record_duplicate_requests"), 0, 0, 10000)
    tool_sec = safe_float(args.get("record_tool_exec_sec"), 0.0, 0.0, 3600.0)
    req_depth = safe_int(args.get("requested_depth"), 1, 1, 10)
    if req_http or dup_http or tool_sec:
        tracker.record_usage(
            agent_name=agent_name,
            event_type="live_mcp_usage",
            http_requests=req_http,
            duplicate_requests=dup_http,
            tool_exec_sec=tool_sec,
            is_verification=("verif" in agent_name.lower() or "ag-12" in agent_name.lower()),
            depth_level=req_depth,
        )
    gate = tracker.check_budget_gate(agent_name=agent_name, requested_depth=req_depth)
    depth_rec = select_investigation_depth(
        evidence_strength=safe_float(args.get("evidence_strength"), 0.5, 0.0, 1.0),
        risk_severity=str(args.get("risk_severity") or "medium"),
        in_scope=True,
        remaining_budget_ratio=float(gate.get("remaining_budget_ratio", 0.0 if not gate.get("allowed") else 1.0)),
        has_related_endpoints=bool(args.get("has_related_endpoints", False)),
        has_chain_candidate=bool(args.get("has_chain_candidate", False)),
        max_configured_depth=int(tracker.limits.get("max_investigation_depth", 4)),
    )
    return {
        "budget_gate": gate,
        "recommended_depth": depth_rec,
    }


def _call_tool(name: str, args: Any) -> dict[str, Any]:
    t0 = time.monotonic()
    corr_id = f"MCP-{int(time.time() * 1000) % 1000000:06d}-{hashlib.sha256(f'{name}:{t0}'.encode()).hexdigest()[:6].upper()}"
    # Phase 4.7 GAP-04: Defensive argument deserialization & strict validation envelope
    if isinstance(args, str):
        try:
            parsed = json.loads(args) if args.strip() else {}
            args = parsed if isinstance(parsed, dict) else {}
        except Exception:
            err_env = {"ok": False, "error": "invalid_json_arguments", "tool": name, "corr_id": corr_id}
            _log_telemetry(name, {}, 0, status="error", duration_ms=(time.monotonic() - t0) * 1000, error=f"{corr_id}:invalid_json_arguments")
            return {"isError": True, "content": [{"type": "text", "text": json.dumps(err_env, indent=2)}]}
    if not isinstance(args, dict):
        err_env = {"ok": False, "error": f"arguments_must_be_object_got_{type(args).__name__}", "tool": name, "corr_id": corr_id}
        _log_telemetry(name, {}, 0, status="error", duration_ms=(time.monotonic() - t0) * 1000, error=f"{corr_id}:non_dict_arguments", validation_ok=False)
        return {"isError": True, "content": [{"type": "text", "text": json.dumps(err_env, indent=2)}]}
    _tschema = _LIVE_TOOL_SCHEMAS.get(name)
    _val_ok, _val_errs = validate_tool_arguments(_tschema, args) if _tschema else (True, [])
    _hard_errs = [
        e for e in _val_errs
        if e.startswith("invalid_type:") and len(e.split(":")) >= 2 and isinstance(args.get(e.split(":")[1]), (list, dict))
        and str(((_tschema or {}).get("properties") or {}).get(e.split(":")[1], {}).get("type") or "") not in ("array", "object")
    ]
    if _hard_errs:
        err_env = {"ok": False, "error": "schema_validation_failed", "validation_errors": _hard_errs, "tool": name, "corr_id": corr_id}
        _log_telemetry(name, args, 0, status="error", duration_ms=(time.monotonic() - t0) * 1000, error=f"{corr_id}:schema_validation_failed", validation_ok=False)
        return {"isError": True, "content": [{"type": "text", "text": json.dumps(err_env, indent=2)}]}
    try:
        if name == "strix_get_domain_intelligence":
            out = _handle_get_domain_intelligence(args)
            cnt = len(out.get("discovered_paths") or []) + len(out.get("out_of_the_box_hypotheses") or [])
            _log_telemetry(name, args, cnt, duration_ms=(time.monotonic() - t0) * 1000, result_preview=f"live_probed={out.get('live_probed')}, paths={len(out.get('discovered_paths') or [])}")
            return {"content": [{"type": "text", "text": json.dumps(out, indent=2)}]}

        if name == "strix_investigate_finding":
            out = _handle_investigate_finding(args)
            cnt = int(out.get("executions_run") or 0) + len(out.get("newly_discovered_candidates") or []) + len(out.get("triggered_followup_task_ids") or [])
            _log_telemetry(name, args, cnt, duration_ms=(time.monotonic() - t0) * 1000, result_preview=f"execs={out.get('executions_run', 0)}, followups={len(out.get('triggered_followup_task_ids') or [])}")
            return {"content": [{"type": "text", "text": json.dumps(out, indent=2)}]}

        if name == "strix_coordinate_specialist_work":
            out = _handle_coordinate_specialist_work(args)
            cnt = int(out.get("total_shared_discoveries") or len(out.get("shared_discoveries") or []) or len(out.get("dispatched_tasks") or []) or (1 if out.get("claimed") else 0))
            _log_telemetry(name, args, cnt, duration_ms=(time.monotonic() - t0) * 1000, result_preview=f"action={args.get('action')}, agent={args.get('agent_name', '')}")
            return {"content": [{"type": "text", "text": json.dumps(out, indent=2)}]}

        if name == "strix_check_methodology_coverage":
            out = _handle_check_methodology_coverage(args)
            cnt = int(out.get("executed_with_evidence_count") or 0)
            _log_telemetry(name, args, cnt, duration_ms=(time.monotonic() - t0) * 1000, result_preview=f"exec={cnt}, rem_ready={out.get('remaining_ready_count', 0)}, full={out.get('can_declare_full_completion')}")
            return {"content": [{"type": "text", "text": json.dumps(out, indent=2)}]}

        if name == "strix_reason_attack_surface":
            out = _handle_reason_attack_surface(args)
            cnt = len(out.get("prioritized_hypotheses") or out.get("newly_unlocked_hypotheses") or [])
            _log_telemetry(name, args, cnt, duration_ms=(time.monotonic() - t0) * 1000, result_preview=f"action={args.get('action', 'get_attack_plan')}, hyps={cnt}")
            return {"content": [{"type": "text", "text": json.dumps(out, indent=2)}]}

        if name == "strix_get_specialist_dispatch_plan":
            out = _handle_get_specialist_dispatch_plan(args)
            cnt = int(out.get("applicable_specialist_count") or 0)
            _log_telemetry(name, args, cnt, duration_ms=(time.monotonic() - t0) * 1000, result_preview=f"applicable_specialists={cnt}, wave1={len(out.get('wave1_primary_specialists') or [])}")
            return {"content": [{"type": "text", "text": json.dumps(out, indent=2)}]}

        if name == "strix_get_specialist_context":
            out = _handle_get_specialist_context(args)
            cnt = len(out.get("assigned_tasks") or [])
            _log_telemetry(name, args, cnt, duration_ms=(time.monotonic() - t0) * 1000, result_preview=f"specialist={out.get('agent_id', '')}, tasks={cnt}, chars={out.get('prompt_char_length', 0)}")
            return {"content": [{"type": "text", "text": json.dumps(out, indent=2)}]}

        if name == "strix_manage_attack_chains":
            out = _handle_manage_attack_chains(args)
            cnt = int(out.get("total_chains") or (1 if out.get("updated") else 0))
            _log_telemetry(name, args, cnt, duration_ms=(time.monotonic() - t0) * 1000, result_preview=f"action={args.get('action')}, chains={cnt}")
            return {"content": [{"type": "text", "text": json.dumps(out, indent=2)}]}

        if name == "strix_verify_finding_independently":
            out = _handle_verify_finding_independently(args)
            cnt = 1 if out.get("verification_id") else 0
            _log_telemetry(name, args, cnt, duration_ms=(time.monotonic() - t0) * 1000, result_preview=f"finding={args.get('finding_id')}, verdict={out.get('verdict')}, state={out.get('resulting_state')}")
            return {"content": [{"type": "text", "text": json.dumps(out, indent=2)}]}

        if name == "strix_manage_endpoint_inventory":
            out = _handle_manage_endpoint_inventory(args)
            cnt = int(out.get("total_endpoints") or (1 if out.get("updated") else 0))
            _log_telemetry(name, args, cnt, duration_ms=(time.monotonic() - t0) * 1000, result_preview=f"action={args.get('action')}, endpoints={cnt}")
            return {"content": [{"type": "text", "text": json.dumps(out, indent=2)}]}

        if name == "strix_check_budget_and_depth":
            out = _handle_check_budget_and_depth(args)
            cnt = 1 if (out.get("budget_gate") or {}).get("allowed") else 0
            _log_telemetry(name, args, cnt, duration_ms=(time.monotonic() - t0) * 1000, result_preview=f"allowed={(out.get('budget_gate') or {}).get('allowed')}, depth={(out.get('recommended_depth') or {}).get('depth_level')}")
            return {"content": [{"type": "text", "text": json.dumps(out, indent=2)}]}

        _log_telemetry(name, args, 0, status="error", duration_ms=(time.monotonic() - t0) * 1000, error=f"{corr_id}:unknown_tool")
        return {"isError": True, "content": [{"type": "text", "text": json.dumps({"ok": False, "error": f"unknown_tool:{name}", "corr_id": corr_id}, indent=2)}]}
    except Exception as exc:
        _log_telemetry(name, args, 0, status="error", duration_ms=(time.monotonic() - t0) * 1000, error=f"{corr_id}:{type(exc).__name__}:{exc}")
        return {"isError": True, "content": [{"type": "text", "text": json.dumps({"ok": False, "error": str(exc), "error_type": type(exc).__name__, "tool": name, "corr_id": corr_id}, indent=2)}]}


_CACHED_TOOLS_LIST_RESULT: dict[str, Any] = {"tools": TOOLS}
_CACHED_INIT_RESULT: dict[str, Any] = {
    "protocolVersion": "2024-11-05",
    "capabilities": {"tools": {}},
    "serverInfo": {"name": "strix-live-intelligence", "version": "1.1.0"},
}


def handle_request(req: dict[str, Any]) -> dict[str, Any] | None:
    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}

    if method == "initialize":
        _log_telemetry("mcp:initialize", {}, len(TOOLS), status="ok", result_preview="cached_init")
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": _CACHED_INIT_RESULT,
        }
    if method == "notifications/initialized":
        return None
    if method == "tools/list":
        _log_telemetry("mcp:tools/list", {}, len(TOOLS), status="ok", result_preview="cached_tools_list")
        return {"jsonrpc": "2.0", "id": req_id, "result": _CACHED_TOOLS_LIST_RESULT}
    if method == "tools/call":
        res = _call_tool(str(params.get("name", "")), params.get("arguments") or {})
        return {"jsonrpc": "2.0", "id": req_id, "result": res}
    if req_id is not None:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}
    return None


def _parse_bound_cli_args(argv: list[str]) -> None:
    global _BOUND_PROJECT_ID, _BOUND_RUN_ID
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--project-id" and i + 1 < len(argv):
            _BOUND_PROJECT_ID = str(argv[i + 1]).strip()
            i += 2
            continue
        if a.startswith("--project-id="):
            _BOUND_PROJECT_ID = a.split("=", 1)[1].strip()
        elif a == "--run-id" and i + 1 < len(argv):
            _BOUND_RUN_ID = str(argv[i + 1]).strip()
            i += 2
            continue
        elif a.startswith("--run-id="):
            _BOUND_RUN_ID = a.split("=", 1)[1].strip()
        i += 1


def main() -> None:
    _parse_bound_cli_args(sys.argv[1:])
    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        try:
            req = json.loads(raw)
        except Exception:
            continue
        resp = handle_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
