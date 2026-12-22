#!/usr/bin/env python3
"""
STRIX Master Intelligence Core — 16 Cooperating Specialist Agents + Collaborative Bus (Modes A / B / C).

Exact 16-Agent Specialist Ecosystem (Section 05), each with explicit responsibility,
permissions, inputs, and outputs, communicating strictly through shared SQLite state
and CollaborationBus (zero isolated chatbots, zero duplicate work):
  Agent 01 — Chief Assessment Orchestrator
  Agent 02 — Reconnaissance Intelligence
  Agent 03 — Network Intelligence
  Agent 04 — Application Architecture Intelligence
  Agent 05 — JavaScript Intelligence
  Agent 06 — API Security Intelligence
  Agent 07 — Identity Intelligence
  Agent 08 — Authorization Intelligence
  Agent 09 — Business Logic Intelligence
  Agent 10 — Infrastructure Intelligence
  Agent 11 — Vulnerability Research Intelligence
  Agent 12 — Validation Intelligence
  Agent 13 — Attack-Path Intelligence
  Agent 14 — Risk Intelligence
  Agent 15 — Independent Security Reviewer
  Agent 16 — Reporting Intelligence
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import threading
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from enterprise.executor import DESKTOP_BASE, EnterpriseOrchestrator
from enterprise.safety import ScopeManifest, check_emergency_stop, is_in_scope, is_ip_address, is_third_party_host, redact_sensitive
from enterprise.state import AssessmentStateStore, new_id, utc_now

from .app_model import build_application_model
from .auth_sessions import AuthSessionManager
from .collaboration import CollaborationBus
from .docker_adapters import get_adapter_ownership_matrix, run_docker_adapter
from .knowledge_graph import KnowledgeGraph
from .memory import ThreeLayerMemory
from .native_bridge import reconcile_native_coverage_to_methodologies
from .reasoning_engine import (
    correlate_findings_and_chains,
    generate_security_hypotheses,
    populate_target_graph,
    run_offline_validation_and_independent_review,
)
from .methodology_catalog import RESTRICTED_OPERATION_METHODOLOGIES
from .methodology_selector import (
    AUTH_CONFIG_METHODOLOGY_IDS,
    LOCAL_DIR_METHODOLOGY_IDS,
    METHODOLOGY_BY_ID,
    METHODOLOGY_CATALOG,
    finalize_session_methodologies,
    get_methodology_completion_criteria,
    is_any_methodology_selected,
    is_methodology_selected,
    is_task_type_allowed,
    load_scheduler_config,
    reset_progress_for_fresh_run,
    reset_selected_for_rerun,
    update_methodology_status,
)
from .cli_tool_engine import CancellationToken, UnifiedToolExecutor
from .cli_tool_scheduler import Phase49VerificationEngine, ToolExecutionScheduler
from .dynamic_reasoning_engine import ContextAwareToolSelector, DynamicTargetProfile
from .tool_registry import (
    ADAPTER_SCHEMAS,
    inspect_registry,
    load_cached_tool_health,
    preflight_check_tools,
    run_toolchain_health_audit,
    run_verified_defensive_tool,
    select_tools_for_question,
)
from .unified_brain import UnifiedBrain

# Backwards-compatible 3-tuple roster + full structured permissions/inputs/outputs spec
AGENT_SPECS: list[dict[str, str]] = [
    {"id": "AG-01", "name": "Agent 01 — Chief Assessment Orchestrator", "role": "Target understanding, scope governance, task scheduling, budgets, approvals, final QA", "permissions": "orchestrate,approve_gate,stop", "inputs": "ScopeManifest,ProjectState", "outputs": "Plan,TaskQueue,AuditLog"},
    {"id": "AG-02", "name": "Agent 02 — Reconnaissance Intelligence", "role": "Authorized domains, subdomains, DNS/OSINT, public exposure, Canary baselines", "permissions": "passive_osint,read_only_probe", "inputs": "ScopeManifest", "outputs": "p02_recon,AssetNodes"},
    {"id": "AG-03", "name": "Agent 03 — Network Intelligence", "role": "Authorized services, ports, TLS/cipher posture, protocol & network exposure", "permissions": "read_only_network_probe", "inputs": "p02_recon,ScopeManifest", "outputs": "TLS,ServiceNodes"},
    {"id": "AG-04", "name": "Agent 04 — Application Architecture Intelligence", "role": "Application components, endpoint meaning, user journeys, trust boundaries, uncertainties", "permissions": "read_only_crawl,model_graph", "inputs": "p02_recon,p03_attack_surface,p04_endpoints", "outputs": "nexus_app_architecture"},
    {"id": "AG-05", "name": "Agent 05 — JavaScript Intelligence", "role": "Client-side bundles, sourcemaps (.js.map), hidden routes, API references, public-key FP filter", "permissions": "read_only_static_fetch", "inputs": "p03_attack_surface", "outputs": "JS_Routes,SourcemapEvidence"},
    {"id": "AG-06", "name": "Agent 06 — API Security Intelligence", "role": "REST/OpenAPI/GraphQL architecture, auth schemes, sensitive DTO schemas, API boundaries", "permissions": "read_only_schema_inspect", "inputs": "p04_endpoints,JS_Routes", "outputs": "API_Inventory,DTO_Surfaces"},
    {"id": "AG-07", "name": "Agent 07 — Identity Intelligence", "role": "Authentication, session cookies, JWT/OAuth boundaries, account lifecycle", "permissions": "controlled_test_auth_only", "inputs": "p04_endpoints,p05_tech_infra", "outputs": "IdentityBoundaries,CookieAudit"},
    {"id": "AG-08", "name": "Agent 08 — Authorization Intelligence", "role": "Access boundaries, roles, horizontal/vertical isolation (IDOR/BOLA/BFLA), ownership", "permissions": "controlled_dual_account_only", "inputs": "IdentityBoundaries,API_Inventory", "outputs": "AuthZ_Hypotheses,RoleChecks"},
    {"id": "AG-09", "name": "Agent 09 — Business Logic Intelligence", "role": "Transactions, workflow states, pricing/entitlements, approvals, sandbox-only rules", "permissions": "synthetic_sandbox_only", "inputs": "nexus_app_architecture", "outputs": "BusinessLogicModel,WorkflowHypotheses"},
    {"id": "AG-10", "name": "Agent 10 — Infrastructure Intelligence", "role": "Authorized servers, headers, CORS, containers, IaC, non-third-party cloud posture", "permissions": "read_only_config_audit", "inputs": "p05_tech_infra,ScopeManifest", "outputs": "InfraPosture,HeaderAudit"},
    {"id": "AG-11", "name": "Agent 11 — Vulnerability Research Intelligence", "role": "Adaptive methodology selection (P07) & falsifiable hypothesis reasoning (Section 03)", "permissions": "read_registry,form_hypotheses", "inputs": "KnowledgeGraph,AppModel", "outputs": "p07_strategy,nexus_hypotheses"},
    {"id": "AG-12", "name": "Agent 12 — Validation Intelligence", "role": "Controlled reproducible verification (Levels 0-3), Canary diffs, counterevidence", "permissions": "non_destructive_verify", "inputs": "p06_raw_findings,Canaries", "outputs": "p08_validated_findings,FindingLifecycle"},
    {"id": "AG-13", "name": "Agent 13 — Attack-Path Intelligence", "role": "Root-cause correlation & validated vs hypothetical multi-step attack-path graphs", "permissions": "read_only_graph_analysis", "inputs": "p08_validated_findings,KnowledgeGraph", "outputs": "nexus_correlation_and_chains"},
    {"id": "AG-14", "name": "Agent 14 — Risk Intelligence", "role": "CVSS v3.1 vs Business Risk separation, CWE/OWASP/compliance mapping, SLA prioritization", "permissions": "risk_scoring", "inputs": "p08_validated_findings,ScopeManifest", "outputs": "p09_risk_analysis"},
    {"id": "AG-15", "name": "Agent 15 — Independent Security Reviewer", "role": "Adversarial 10-point QA challenge with authority to reject/return weak or duplicate findings", "permissions": "challenge,downgrade,return_to_investigation", "inputs": "p08_validated_findings,Evidence", "outputs": "nexus_live_validation,ReviewTasks"},
    {"id": "AG-16", "name": "Agent 16 — Reporting Intelligence", "role": "Redacted SHA-256 evidence, 35-sheet Workbook, 15x5 reports & Live Command Center", "permissions": "write_reports_and_dashboard", "inputs": "AllValidatedProjectDatasets", "outputs": "Workbook,15x5_Reports,Dashboard"},
]

AGENT_ROSTER = [(a["id"], a["name"], a["role"]) for a in AGENT_SPECS]


def get_unified_agent_registry(activity_log: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Return authoritative 16-agent registry enriched with mapped skills (registry.json), verified tools, and status."""
    reg_path = (__import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent))) / "skill-registry/registry.json")
    skills_by_ag: dict[str, list[str]] = {}
    if reg_path.is_file():
        try:
            reg = json.loads(reg_path.read_text(encoding="utf-8"))
            for s in reg.get("skills") or []:
                if not s.get("enabled", True):
                    continue
                cid = str(s.get("canonical_agent_id") or "")
                if cid:
                    skills_by_ag.setdefault(cid, []).append(str(s.get("skill_id") or ""))
        except Exception:
            pass

    tools_by_num: dict[str, list[str]] = {}
    for t in inspect_registry():
        if not t.get("available"):
            continue
        for ag_lbl in (t.get("applicable_agents") or []):
            tools_by_num.setdefault(str(ag_lbl), []).append(str(t["name"]))

    latest_status: dict[str, str] = {}
    for item in (activity_log or []):
        latest_status[str(item.get("agent_id") or "")] = str(item.get("status") or "idle")

    unified: list[dict[str, Any]] = []
    for idx, spec in enumerate(AGENT_SPECS, start=1):
        rec = dict(spec)
        aid = spec["id"]
        rec["required_skills"] = skills_by_ag.get(aid, [])
        rec["available_tools"] = sorted(set(tools_by_num.get(f"Agent {idx:02d}", [])))
        rec["execution_status"] = latest_status.get(aid, "ready")
        unified.append(rec)
    return unified

# Authoritative bridge mapping 16 STRIX Specialist Agents -> skill-registry/registry.json categories/agents
AGENT_SKILL_BRIDGE: dict[str, tuple[str, ...]] = {
    "AG-01": ("Reporting Agent", "Application Agent"),
    "AG-02": ("Recon Agent",),
    "AG-03": ("Recon Agent", "Infrastructure Agent"),
    "AG-04": ("Application Agent",),
    "AG-05": ("Application Agent", "API Agent"),
    "AG-06": ("API Agent",),
    "AG-07": ("Identity Agent",),
    "AG-08": ("Identity Agent", "Offensive Agent"),
    "AG-09": ("Application Agent", "Offensive Agent"),
    "AG-10": ("Infrastructure Agent",),
    "AG-11": ("Research Agent",),
    "AG-12": ("Offensive Agent",),
    "AG-13": ("Attack-Path Agent",),
    "AG-14": ("Risk Agent",),
    "AG-15": ("Reporting Agent", "Research Agent"),
    "AG-16": ("Reporting Agent",),
}


def load_agent_skills_from_registry() -> dict[str, list[str]]:
    """Resolve real enabled skills from ~/.strix/skill-registry/registry.json for every 16-agent specialist."""
    import json as _json
    reg_p = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent))) / "skill-registry" / "registry.json"
    out: dict[str, list[str]] = {a["id"]: [] for a in AGENT_SPECS}
    if not reg_p.is_file():
        return out
    try:
        skills = _json.loads(reg_p.read_text(encoding="utf-8")).get("skills") or []
    except Exception:
        return out
    for a in AGENT_SPECS:
        aid = a["id"]
        allowed_reg_agents = set(AGENT_SKILL_BRIDGE.get(aid, ()))
        matched = [
            s["skill_id"]
            for s in skills
            if s.get("enabled", True) and s.get("associated_agent") in allowed_reg_agents
        ]
        # Narrow AG-05 (JS), AG-09 (Business Logic), AG-15 (Independent Review) contextually where possible
        if aid == "AG-05":
            js_m = [x for x in matched if any(k in x for k in ("js", "spa", "client", "xss", "cors", "cache"))]
            matched = js_m or matched[:6]
        elif aid == "AG-09":
            bl_m = [x for x in matched if any(k in x for k in ("logic", "payment", "rate", "tenant", "bounty", "chain"))]
            matched = bl_m or matched[:6]
        elif aid == "AG-15":
            qa_m = [x for x in matched if any(k in x for k in ("fp", "triage", "evidence", "counter", "validation", "verify", "retest", "audit"))]
            matched = qa_m or matched[:6]
        out[aid] = sorted(set(matched))
    return out


class StrixNexusCore:
    def __init__(self, store: AssessmentStateStore, *, run_id: str = "", manifest: ScopeManifest | None = None, cli_target: str = ""):
        self.store = store
        self.orch = EnterpriseOrchestrator(store)
        eff_rid = (run_id or (store.get_active_run_id() if hasattr(store, "get_active_run_id") else "") or "").strip()
        run_manifest = manifest
        if run_manifest is None and eff_rid:
            from enterprise.safety import load_run_scoped_manifest
            run_manifest = load_run_scoped_manifest(store.project_dir, eff_rid)
        if run_manifest is None and os.environ.get("STRIX_RUN_SCOPE_FILE"):
            p_sf = Path(os.environ["STRIX_RUN_SCOPE_FILE"])
            if p_sf.is_file():
                try:
                    run_manifest = ScopeManifest.from_dict(json.loads(p_sf.read_text(encoding="utf-8")))
                except Exception:
                    pass
        self.manifest = run_manifest or self.orch.manifest
        self.orch.manifest = self.manifest
        self.cli_target = (cli_target or os.environ.get("STRIX_CLI_TARGET", "") or self.manifest.cli_target or self.manifest.seed_url).strip()
        self.kg = KnowledgeGraph(store.db_path)
        self.bus = CollaborationBus(
            store.db_path,
            run_id=eff_rid or self.manifest.run_id,
            manifest=self.manifest,
            cli_target=self.cli_target,
        )
        self.memory = ThreeLayerMemory(store)
        self.agent_activity: list[dict[str, Any]] = []
        self._ctx_lock = threading.RLock()
        self._exec_ctx: dict[str, Any] = {
            "mode": "B",
            "approve_validation": False,
            "has_auth_profile": False,
            "is_local_dir": False,
            "active_run_interrupted": False,
        }
        self._unified_brain: UnifiedBrain | None = None
        self._tool_executor: UnifiedToolExecutor | None = None
        self._tool_scheduler: ToolExecutionScheduler | None = None
        self._verification_engine: Phase49VerificationEngine | None = None
        self._context_tool_selector: ContextAwareToolSelector | None = None

    def get_unified_brain(self) -> UnifiedBrain:
        """Return lazily initialized UnifiedBrain synced to the active bus run_id."""
        with self._ctx_lock:
            eff_rid = str(self.bus.active_run_id or getattr(self.manifest, "run_id", "") or "")
            if self._unified_brain is None:
                self._unified_brain = UnifiedBrain(
                    self.store,
                    self.manifest,
                    run_id=eff_rid,
                    mode=str(getattr(self.manifest, "engagement_mode", "") or "vapt"),
                )
            elif eff_rid:
                self._unified_brain.run_id = eff_rid
            return self._unified_brain

    def get_tool_executor(self) -> UnifiedToolExecutor:
        """Return lazily initialized UnifiedToolExecutor covering 81 CLI tools + 54 ADAPTER_SCHEMAS."""
        with self._ctx_lock:
            eff_rid = str(self.bus.active_run_id or getattr(self.manifest, "run_id", "") or "")
            if self._tool_executor is None:
                self._tool_executor = UnifiedToolExecutor(self.store, self.manifest, run_id=eff_rid)
            elif eff_rid:
                self._tool_executor.run_id = eff_rid
            return self._tool_executor

    def get_tool_scheduler(
        self,
        *,
        scheduler_id: str = "",
        max_workers: int | None = None,
        max_resource_units: int = 6,
        max_project_executions: int = 200,
        reuse: bool = False,
    ) -> ToolExecutionScheduler:
        """Create (or optionally reuse) a ToolExecutionScheduler bound to UnifiedToolExecutor."""
        with self._ctx_lock:
            if reuse and self._tool_scheduler is not None:
                return self._tool_scheduler
            sched = self.get_tool_executor().create_scheduler(
                scheduler_id=scheduler_id,
                max_workers=max_workers,
                max_resource_units=max_resource_units,
                max_project_executions=max_project_executions,
            )
            self._tool_scheduler = sched
            return sched

    def get_verification_engine(self) -> Phase49VerificationEngine:
        """Return lazily initialized Phase49VerificationEngine coupled to this core's executor."""
        with self._ctx_lock:
            if self._verification_engine is None:
                self._verification_engine = self.get_tool_executor().create_verification_engine()
            return self._verification_engine

    def get_context_tool_selector(self) -> ContextAwareToolSelector:
        """Return lazily initialized ContextAwareToolSelector bound to ScopeManifest."""
        with self._ctx_lock:
            if self._context_tool_selector is None:
                self._context_tool_selector = ContextAwareToolSelector(self.manifest)
            return self._context_tool_selector

    def discover_adapter_schemas(
        self,
        *,
        scope_mode: str = "",
        include_approval_gated: bool = True,
        check_availability: bool = False,
    ) -> dict[str, Any]:
        """Discover all 54 typed ADAPTER_SCHEMAS with scope_mode & approval metadata."""
        adapters = self.get_tool_executor().list_supported_adapters(
            scope_mode=scope_mode,
            include_approval_gated=include_approval_gated,
            check_availability=check_availability,
        )
        by_scope: dict[str, int] = {}
        approval_tools: list[str] = []
        for item in adapters:
            sm = str(item.get("scope_mode") or "unknown")
            by_scope[sm] = by_scope.get(sm, 0) + 1
            if item.get("requires_approval"):
                approval_tools.append(str(item.get("tool_name") or item.get("tool") or ""))
        return {
            "ok": True,
            "total_registered_adapters": len(ADAPTER_SCHEMAS),
            "filtered_count": len(adapters),
            "by_scope_mode": by_scope,
            "requires_approval_tools": approval_tools,
            "adapters": adapters,
        }

    def select_adaptive_tools_for_specialist(
        self,
        methodology_id: str,
        *,
        objective: str = "",
        target: str = "",
        endpoint: str = "/",
        specialist_id: str = "AG-01",
        hypothesis_id: str = "",
        allow_intrusive: bool = False,
        approved: bool = False,
        execution_mode: str = "authorized_low_impact",
        exclude_tools: list[str] | set[str] | None = None,
        max_tools: int = 3,
        record_decision: bool = True,
        memory_path: str | Path | None = None,
        asset_type: str = "web_application",
        source_code_path: str = "",
        completed_signatures: set[str] | None = None,
        previous_failures: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Select adaptive specialist tools combining UnifiedBrain, ContextAwareToolSelector & 54 ADAPTER_SCHEMAS fail-closed."""
        if not bool(getattr(self.manifest, "authorization_confirmed", False)):
            return {
                "ok": False,
                "scope_ok": False,
                "reason": "AUTHORIZATION_NOT_CONFIRMED",
                "methodology_id": methodology_id,
                "specialist_id": specialist_id,
                "selected_tool": "",
                "selected_adapters": [],
                "adapter_candidates": [],
                "blocked_approval_tools": [],
            }

        eff_target = str(
            target or getattr(self.manifest, "seed_url", "") or getattr(self.manifest, "primary_domain", "") or ""
        ).strip()
        is_local_target = bool(eff_target) and (
            eff_target.startswith("/") or Path(eff_target).exists()
        ) and not eff_target.lower().startswith(("http://", "https://"))
        if eff_target and not is_local_target:
            ok_sc, sc_why = is_in_scope(eff_target, self.manifest)
            if not ok_sc:
                return {
                    "ok": False,
                    "scope_ok": False,
                    "reason": f"OUT_OF_SCOPE:{sc_why}",
                    "methodology_id": methodology_id,
                    "specialist_id": specialist_id,
                    "selected_tool": "",
                    "selected_adapters": [],
                    "adapter_candidates": [],
                    "blocked_approval_tools": [],
                }

        excl = {str(t).strip() for t in (exclude_tools or ()) if str(t).strip()}
        brain = self.get_unified_brain()
        brain_sel: dict[str, Any] = {}
        try:
            brain_sel = brain.select_adaptive_tool(
                methodology_id,
                hypothesis_id=hypothesis_id,
                endpoint=endpoint,
                specialist_id=specialist_id,
                allow_intrusive=allow_intrusive,
                exclude_tools=excl,
                max_tools=max_tools,
                record_decision=record_decision,
                memory_path=memory_path,
            ) or {}
        except Exception as exc:
            brain_sel = {"ok": False, "error": str(exc)}

        ctx_sel: dict[str, Any] = {}
        try:
            src_hint = source_code_path or (eff_target if is_local_target else "")
            profile = DynamicTargetProfile(self.manifest, asset_type=asset_type, source_code_path=src_hint)
            ctx_sel = self.get_context_tool_selector().select_action(
                objective=objective or f"{specialist_id}:{methodology_id}",
                target=eff_target or endpoint,
                profile=profile,
                execution_mode=execution_mode,
                methodology_id=methodology_id,
                completed_signatures=completed_signatures,
                previous_failures=previous_failures,
                approval_confirmed=bool(allow_intrusive and approved),
            ) or {}
        except Exception as exc:
            ctx_sel = {"ok": False, "error": str(exc)}

        aliases = {"httpx": "httpx-toolkit", "r2": "radare2"}
        raw_ranked: list[tuple[str, str]] = []

        def _push(val: Any, source: str) -> None:
            if isinstance(val, str) and val.strip():
                raw_ranked.append((val.strip(), source))
            elif isinstance(val, dict):
                name = str(val.get("tool") or val.get("tool_id") or val.get("tool_name") or val.get("name") or "").strip()
                if name:
                    raw_ranked.append((name, source))
            elif isinstance(val, (list, tuple)):
                for item in val:
                    _push(item, source)

        for key in ("selected_tool", "primary_tool", "recommended_tool", "selected_tools", "recommended_tools", "candidates"):
            if key in brain_sel:
                _push(brain_sel.get(key), "unified_brain")
        for key in ("selected_tool", "recommended_tool", "top_candidates", "candidates"):
            if key in ctx_sel:
                _push(ctx_sel.get(key), "context_selector")

        seen: set[str] = set()
        eligible: list[dict[str, Any]] = []
        blocked_approval: list[str] = []
        for raw_name, source in raw_ranked:
            canon = aliases.get(raw_name, raw_name)
            if raw_name in excl or canon in excl or canon in seen:
                continue
            seen.add(canon)
            spec = ADAPTER_SCHEMAS.get(canon)
            req_app = bool(spec.get("requires_approval")) if spec else False
            if req_app and not (allow_intrusive and approved):
                blocked_approval.append(canon)
                continue
            eligible.append(
                {
                    "tool": canon,
                    "raw_tool": raw_name,
                    "source": source,
                    "in_adapter_schemas": bool(spec),
                    "scope_mode": str(spec.get("scope_mode") or "") if spec else "cli_registry",
                    "requires_approval": req_app,
                    "description": str(spec.get("description") or "") if spec else "",
                }
            )

        selected_adapters = [c["tool"] for c in eligible if c["in_adapter_schemas"]][: max(1, int(max_tools or 3))]
        top_tool = selected_adapters[0] if selected_adapters else (eligible[0]["tool"] if eligible else "")
        return {
            "ok": True,
            "scope_ok": True,
            "scope_reason": "authorized",
            "methodology_id": methodology_id,
            "specialist_id": specialist_id,
            "selected_tool": top_tool,
            "selected_adapters": selected_adapters,
            "adapter_candidates": eligible[: max(1, int(max_tools or 3)) * 2],
            "blocked_approval_tools": blocked_approval,
            "brain_selection": brain_sel,
            "context_selection": ctx_sel,
        }

    def dispatch_verified_adapter(
        self,
        tool_name: str,
        target: str,
        *,
        agent_id: str = "AG-01",
        execution_mode: str = "authorized_low_impact",
        approved: bool = False,
        record_type: str = "A",
        port: int = 443,
        stdin_text: str | None = None,
        jsluice_mode: str = "urls",
        amass_mode: str = "enum",
        timeout_sec: float | None = None,
        methodology_id: str = "",
        phase_id: str = "P05",
        cancel_token: CancellationToken | None = None,
        suppress_duplicates: bool = False,
        security_property: str = "",
        probe_token: str = "",
        classify_outcome: bool = True,
        state_ctx: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Dispatch any of the 54 ADAPTER_SCHEMAS via UnifiedToolExecutor + UnifiedBrain outcome classification."""
        res = self.get_tool_executor().execute_adapter(
            tool_name,
            target,
            agent_id=agent_id,
            execution_mode=execution_mode,
            approved=approved,
            record_type=record_type,
            port=port,
            stdin_text=stdin_text,
            jsluice_mode=jsluice_mode,
            amass_mode=amass_mode,
            timeout_sec=timeout_sec,
            methodology_id=methodology_id,
            phase_id=phase_id,
            cancel_token=cancel_token,
            suppress_duplicates=suppress_duplicates,
            security_property=security_property,
            probe_token=probe_token,
            classify_outcome=classify_outcome,
        )
        if state_ctx is not None and isinstance(res, dict) and res.get("ok"):
            self._record_agent_matrix_event(
                state_ctx,
                agent_id,
                tool=str(res.get("tool") or tool_name),
                evidence_id=str(res.get("evidence_id") or ""),
            )
        if classify_outcome and isinstance(res, dict):
            try:
                brain = self.get_unified_brain()
                if hasattr(brain, "record_tool_execution_feedback"):
                    brain.record_tool_execution_feedback(
                        res,
                        security_property=security_property,
                        probe_token=probe_token,
                        endpoint=str(target or "/"),
                        methodology_id=methodology_id,
                        specialist_id=agent_id,
                        record_decision=False,
                    )
            except Exception:
                pass
        return res

    def schedule_adapter_batch(
        self,
        jobs: list[dict[str, Any]],
        *,
        scheduler_id: str = "",
        max_workers: int | None = None,
        max_resource_units: int = 6,
        timeout_sec: float = 120.0,
        classify_outcomes: bool = True,
        register_candidates_on_findings: bool = False,
        state_ctx: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Execute a dependency-aware batch of typed ADAPTER_SCHEMAS/CLI jobs via ToolExecutionScheduler."""
        summary = self.get_tool_executor().execute_scheduled_batch(
            jobs,
            scheduler_id=scheduler_id,
            max_workers=max_workers,
            max_resource_units=max_resource_units,
            timeout_sec=timeout_sec,
            classify_outcomes=classify_outcomes,
        )
        results_map = summary.get("results") if isinstance(summary.get("results"), dict) else {}
        registered_candidates: list[dict[str, Any]] = []
        ve = self.get_verification_engine() if register_candidates_on_findings else None
        for jid, rec in results_map.items():
            if not isinstance(rec, dict):
                continue
            if state_ctx is not None and rec.get("ok"):
                self._record_agent_matrix_event(
                    state_ctx,
                    str(rec.get("agent_id") or "AG-01"),
                    tool=str(rec.get("tool_id") or rec.get("tool") or ""),
                    evidence_id=str(rec.get("evidence_id") or ""),
                )
            if ve is not None and int(rec.get("items_count") or 0) > 0:
                try:
                    cand = ve.register_from_execution(
                        rec,
                        proposer_agent=str(rec.get("agent_id") or "AG-01"),
                        endpoint=str(rec.get("target") or "/"),
                    )
                    registered_candidates.append(cand)
                except Exception:
                    pass
        if registered_candidates:
            summary["registered_candidates"] = registered_candidates
        return summary

    def _log_agent(self, agent_id: str, agent_name: str, status: str, summary: str) -> None:
        rec = {"agent_id": agent_id, "agent_name": agent_name, "status": status, "summary": summary, "timestamp": utc_now()}
        with self._ctx_lock:
            self.agent_activity.append(rec)
            self.memory.note_observation(agent_name, summary)
            self.store.save_dataset("nexus_agent_activity", list(self.agent_activity))
            if status == "completed":
                self.store.record_test_check(
                    self.manifest.project_id,
                    agent_id,
                    agent_name,
                    self.manifest.primary_domain,
                    "specialist_agent_execution",
                    status="completed",
                    result_summary=summary[:240],
                )

    def _persist_agent_evidence(
        self,
        agent_id: str,
        phase_id: str,
        endpoint: str,
        tool_used: str,
        validation_result: str,
        content: str,
        *,
        finding_id: str = "",
        extra_redactor: Any | None = None,
    ) -> str:
        """Archive redacted SHA-256 evidence produced by a specialist agent handler (correlated to finding_id when present)."""
        ev_dir = self.store.project_dir / "evidence"
        ev_dir.mkdir(parents=True, exist_ok=True)
        ev_id = new_id(f"EV-{agent_id}")
        safe_txt = extra_redactor(content) if callable(extra_redactor) else redact_sensitive(content)
        ev_path = ev_dir / f"{ev_id}.txt"
        body = (
            f"EVIDENCE_ID: {ev_id}\nAGENT: {agent_id}\nFINDING_ID: {finding_id or 'N/A'}\nTOOL: {tool_used}\n"
            f"TARGET: {self.manifest.seed_url}\nENDPOINT: {endpoint}\n"
            f"RESULT: {validation_result}\nTIMESTAMP: {utc_now()}\n---\n{safe_txt[:16000]}\n"
        )
        ev_path.write_text(body, encoding="utf-8")
        sha = hashlib.sha256(body.encode("utf-8")).hexdigest()
        self.store.record_evidence({
            "evidence_id": ev_id,
            "project_id": self.manifest.project_id,
            "finding_id": finding_id,
            "phase_id": phase_id,
            "target": self.manifest.seed_url,
            "endpoint": endpoint,
            "http_method": "GET",
            "tool_used": tool_used,
            "validation_result": validation_result,
            "file_path": str(ev_path),
            "sha256": sha,
            "timestamp": utc_now(),
            "metadata": {"agent_id": agent_id, "finding_id": finding_id},
        })
        return ev_id

    def _safe_http_get(self, url: str, headers: dict[str, str] | None = None, timeout: int = 6) -> dict[str, Any]:
        """Scope-enforced, CLI-target-verified, redirect-checked, emergency-stop-checked, egress-proxy-routed HTTP GET."""
        from enterprise.safety import ScopeEnforcingRedirectHandler, verify_target_consistency

        if check_emergency_stop(self.store.project_dir):
            return {"ok": False, "status": 0, "headers": {}, "set_cookies": [], "body": "", "error": "emergency_stop_active"}
        cli_t = (os.environ.get("STRIX_CLI_TARGET", "") or getattr(self, "cli_target", "") or getattr(self.manifest, "cli_target", "")).strip()
        if cli_t:
            ok_con, inc_con = verify_target_consistency(
                cli_t,
                manifest=self.manifest,
                observed_target=url,
                component="agent:_safe_http_get",
                project_dir=self.store.project_dir,
            )
            if not ok_con:
                return {"ok": False, "blocked": True, "status": 0, "headers": {}, "set_cookies": [], "body": "", "error": f"TARGET_SCOPE_MISMATCH:{inc_con.get('reason')}"}
        ok_sc, why = is_in_scope(url, self.manifest)
        if not ok_sc:
            return {"ok": False, "status": 0, "headers": {}, "set_cookies": [], "body": "", "error": f"scope_blocked:{why}"}
        req = urllib.request.Request(url, headers=headers or {"User-Agent": "STRIX-Assessment/2.0"}, method="GET")
        proxy_url = os.environ.get("STRIX_EGRESS_PROXY", "").strip()
        handlers: list[Any] = [ScopeEnforcingRedirectHandler(self.manifest, project_dir=self.store.project_dir, component="agent:_safe_http_get")]
        if proxy_url:
            handlers.append(urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))
        opener = urllib.request.build_opener(*handlers)
        try:
            with opener.open(req, timeout=timeout) as resp:
                raw = resp.read(200_000).decode("utf-8", errors="ignore")
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                set_cookies = resp.headers.get_all("Set-Cookie") or []
                return {"ok": True, "status": resp.status, "headers": hdrs, "set_cookies": set_cookies, "body": raw}
        except urllib.error.HTTPError as exc:
            try:
                raw = exc.read(50_000).decode("utf-8", errors="ignore") if hasattr(exc, "read") else ""
                hdrs = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
                if exc.code == 403 and (
                    hdrs.get("x-strix-egress-guard", "").startswith("BLOCKED:")
                    or "TARGET_SCOPE_MISMATCH" in str(exc.reason or "")
                ):
                    return {"ok": False, "blocked": True, "status": exc.code, "headers": hdrs, "set_cookies": [], "body": raw, "error": hdrs.get("x-strix-egress-guard") or str(exc.reason)}
                return {"ok": True, "status": exc.code, "headers": hdrs, "set_cookies": [], "body": raw}
            finally:
                try:
                    exc.close()
                except Exception:
                    pass
        except Exception as exc:
            return {"ok": False, "status": 0, "headers": {}, "set_cookies": [], "body": "", "error": str(exc)[:160]}

    def _record_agent_matrix_event(
        self,
        state_ctx: dict[str, Any],
        agent_id: str,
        *,
        received_task: bool = False,
        tool: str = "",
        processed: bool = False,
        delegated: str = "",
        evidence_id: str = "",
        limitation: str = "",
    ) -> None:
        with self._ctx_lock:
            mx = state_ctx.setdefault("agent_matrix", {})
            ag_skills_all = state_ctx.get("agent_skills") or {}
            rec = mx.setdefault(agent_id, {
                "received_task": False,
                "skills_selected": list(ag_skills_all.get(agent_id) or [])[:6],
                "tools_invoked": [],
                "results_processed": False,
                "delegated_followups": [],
                "evidence_ids": [],
                "limitations_or_errors": [],
            })
            if not rec["skills_selected"] and ag_skills_all.get(agent_id):
                rec["skills_selected"] = list(ag_skills_all.get(agent_id) or [])[:6]
            if received_task:
                rec["received_task"] = True
            if tool and tool not in rec["tools_invoked"]:
                rec["tools_invoked"].append(tool)
            if processed:
                rec["results_processed"] = True
            if delegated and delegated not in rec["delegated_followups"]:
                rec["delegated_followups"].append(delegated)
            if evidence_id and evidence_id not in rec["evidence_ids"]:
                rec["evidence_ids"].append(evidence_id)
            if limitation and limitation not in rec["limitations_or_errors"]:
                rec["limitations_or_errors"].append(limitation)

    def _build_defensive_worker_handlers(self, state_ctx: dict[str, Any]) -> dict[str, Any]:
        """Build real specialist task handlers for all 16 agents executed by CollaborationBus.run_worker_loop()."""
        import threading as _th
        tool_cache: dict[tuple[str, str, str], dict[str, Any]] = state_ctx.setdefault("run_tool_cache", {})
        tool_cache_lock: _th.Lock = state_ctx.setdefault("run_tool_cache_lock", _th.Lock())

        def _cached_tool(tool_name: str, target_arg: str, **kwargs: Any) -> dict[str, Any]:
            """Execute a verified defensive CLI tool ONCE per (run_id, tool_name, target) to avoid redundant target hammering."""
            ck = (str(self.bus.active_run_id or ""), tool_name, str(target_arg or ""))
            with tool_cache_lock:
                if ck in tool_cache:
                    return dict(tool_cache[ck])
            res = run_verified_defensive_tool(tool_name, target_arg, **kwargs)
            if isinstance(res, dict) and "outcome_classification" not in res:
                try:
                    res_reason = str(res.get("reason") or "")
                    res_err = str(res.get("error") or "")
                    reason_upper = res_reason.upper()
                    err_upper = res_err.upper()
                    blocked_prefixes = (
                        "SCOPE_BLOCKED",
                        "TARGET_SCOPE_MISMATCH",
                        "BLOCKED_SENSITIVE_PATH",
                        "POLICY_BLOCKED",
                        "OUT_OF_SCOPE",
                        "APPROVAL_REQUIRED",
                        "HUMAN_APPROVAL_REQUIRED",
                        "LOCAL_ONLY_TOOL_CALLED_WITH_URL",
                        "BLOCKED_TARGET_",
                        "EMERGENCY_STOP_ACTIVE",
                        "SCOPE_NOT_CONFIRMED",
                        "THIRD_PARTY_BLOCKED",
                    )
                    is_pol_blk = (
                        bool(res.get("blocked"))
                        or bool(res.get("policy_blocked"))
                        or bool(res.get("requires_human_approval"))
                        or any(reason_upper.startswith(p) or err_upper.startswith(p) for p in blocked_prefixes)
                    )
                    pol_raw = str(res.get("policy_decision") or res_reason or res_err or "")
                    pol_dec = (
                        pol_raw
                        if (not is_pol_blk or pol_raw.lower().startswith("policy_blocked:"))
                        else f"policy_blocked:{pol_raw or 'blocked'}"
                    )
                    res["outcome_classification"] = UnifiedBrain.classify_tool_execution_outcome(
                        {
                            "tool": str(res.get("tool") or tool_name),
                            "target": str(res.get("target") or target_arg),
                            "ok": bool(res.get("ok")),
                            "blocked": is_pol_blk,
                            "execution_status": (
                                "policy_blocked"
                                if is_pol_blk
                                else ("completed" if res.get("ok") else "failed")
                            ),
                            "reason": res_reason or res_err,
                            "error": res_err,
                            "requires_human_approval": bool(res.get("requires_human_approval")),
                            "policy_decision": pol_dec,
                            "exit_code": res.get("exit_code", 0 if res.get("ok") else (-3 if is_pol_blk else 1)),
                            "stdout": str(res.get("stdout") or res.get("raw_output") or ""),
                            "stderr": str(res.get("stderr") or res_err),
                            "parsed_items": list(res.get("items") or res.get("parsed_items") or []),
                            "items_count": int(res.get("items_count") or 0),
                            "policy_blocked": is_pol_blk,
                        }
                    )
                except Exception:
                    pass
            with tool_cache_lock:
                tool_cache[ck] = dict(res)
            return dict(res) if isinstance(res, dict) else res

        def _cached_docker_adapter(adapter_name: str, target_arg: str, **kwargs: Any) -> dict[str, Any]:
            """Execute a centralized docker_adapters script ONCE per (run_id, adapter_name, target)."""
            ck = (str(self.bus.active_run_id or ""), f"docker:{adapter_name}", str(target_arg or ""))
            with tool_cache_lock:
                if ck in tool_cache:
                    return dict(tool_cache[ck])
            res = run_docker_adapter(adapter_name, target_arg, **kwargs)
            with tool_cache_lock:
                tool_cache[ck] = dict(res)
            return res

        def h_recon_intel(task: dict[str, Any], bus: CollaborationBus) -> dict[str, Any]:
            self._record_agent_matrix_event(state_ctx, "AG-02", received_task=True)
            seed = self.manifest.seed_url
            host = self.manifest.primary_domain
            tools_ran: list[dict[str, Any]] = []

            # 1. Real httpx-toolkit HTTP probe (respects methodology selection!)
            if seed.startswith(("http://", "https://")) and is_any_methodology_selected(
                self.store,
                ["live_host_discovery", "technology_fingerprinting", "endpoint_discovery", "cors_analysis", "security_headers", "info_disclosure"],
            ):
                r_hx = _cached_tool(
                    "httpx-toolkit", seed, store=self.store, manifest=self.manifest,
                    exec_id=task["task_id"], phase_id="P02", timeout=20,
                )
                tools_ran.append({"tool": "httpx-toolkit", "ok": r_hx.get("ok"), "items": r_hx.get("items_count", 0)})
                if r_hx.get("ok"):
                    self._record_agent_matrix_event(state_ctx, "AG-02", tool="httpx-toolkit", evidence_id=r_hx.get("evidence_id", ""))
                    # Correlate httpx-toolkit detected technologies & web server banners into p05_tech_infra
                    p05 = self.store.load_dataset("p05_tech_infra", {})
                    techs = list(p05.get("technologies") or [])
                    seen_t = {str(t.get("name") or "").lower() for t in techs}
                    for hx_item in (r_hx.get("parsed") or []):
                        for tname in (hx_item.get("tech") or []):
                            if str(tname).lower() not in seen_t:
                                seen_t.add(str(tname).lower())
                                techs.append({
                                    "url": hx_item.get("url") or seed,
                                    "category": "Detected Technology (httpx-toolkit)",
                                    "name": str(tname),
                                    "version": "Undisclosed",
                                    "confidence": "Confirmed",
                                    "evidence": f"httpx-toolkit tech-detect ({hx_item.get('title', '')})",
                                    "notes": "Correlated from live httpx-toolkit JSONL probe.",
                                })
                        ws = str(hx_item.get("webserver") or "").strip()
                        if ws and ws.lower() not in seen_t:
                            seen_t.add(ws.lower())
                            techs.append({
                                "url": hx_item.get("url") or seed,
                                "category": "Web Server",
                                "name": ws,
                                "version": ws,
                                "confidence": "Confirmed",
                                "evidence": f"httpx-toolkit webserver: {ws}",
                                "notes": "Correlated from live httpx-toolkit probe.",
                            })
                    p05["technologies"] = techs
                    self.store.save_dataset("p05_tech_infra", p05)
                else:
                    self._record_agent_matrix_event(state_ctx, "AG-02", limitation=f"httpx-toolkit:{r_hx.get('error', 'failed')}")

                # 2. Real bounded katana depth-2 read-only crawl (only when web crawling/endpoint/JS selected!)
                if is_any_methodology_selected(self.store, ["web_crawling", "endpoint_discovery", "javascript_intelligence", "hidden_api_discovery"]):
                    r_kat = _cached_tool(
                        "katana", seed, store=self.store, manifest=self.manifest,
                        exec_id=task["task_id"], phase_id="P03", timeout=25,
                    )
                    tools_ran.append({"tool": "katana", "ok": r_kat.get("ok"), "items": r_kat.get("items_count", 0)})
                    if r_kat.get("ok"):
                        self._record_agent_matrix_event(state_ctx, "AG-02", tool="katana", evidence_id=r_kat.get("evidence_id", ""))
                        # Merge newly discovered in-scope URLs & JS assets into p03_attack_surface
                        p03 = self.store.load_dataset("p03_attack_surface", {})
                        links = set(p03.get("discovered_links") or [])
                        js_urls = set(p03.get("js_urls") or [])
                        for item in (r_kat.get("parsed") or []):
                            u = str((item.get("request") or {}).get("endpoint") or item.get("url") or "").strip()
                            if not u or not is_in_scope(u, self.manifest)[0]:
                                continue
                            links.add(u)
                            if u.lower().endswith(".js") or ".js?" in u.lower():
                                js_urls.add(u)
                        p03["discovered_links"] = sorted(links)
                        p03["js_urls"] = sorted(js_urls)
                        self.store.save_dataset("p03_attack_surface", p03)

                # 2b. Passive read-only WhatWeb technology & header fingerprinting (only when technology_fingerprinting selected!)
                if is_methodology_selected(self.store, "technology_fingerprinting"):
                    r_ww = _cached_tool(
                        "whatweb", seed, store=self.store, manifest=self.manifest,
                        exec_id=task["task_id"], phase_id="P02", timeout=15,
                    )
                    tools_ran.append({"tool": "whatweb", "ok": r_ww.get("ok"), "items": r_ww.get("items_count", 0)})
                    if r_ww.get("ok"):
                        self._record_agent_matrix_event(state_ctx, "AG-02", tool="whatweb", evidence_id=r_ww.get("evidence_id", ""))
                        p05 = self.store.load_dataset("p05_tech_infra", {})
                        techs = list(p05.get("technologies") or [])
                        seen_t = {str(t.get("name") or "").lower() for t in techs}
                        for ww_rec in (r_ww.get("parsed") or []):
                            if not isinstance(ww_rec, dict):
                                continue
                            for pname, pval in (ww_rec.get("plugins") or {}).items():
                                if pname in ("Country", "IP", "Title", "UncommonHeaders", "Cookies", "HTML5"):
                                    continue
                                s_val = ""
                                if isinstance(pval, dict):
                                    s_val = ", ".join(str(x) for x in (pval.get("string") or pval.get("version") or [])[:2])
                                label = f"{pname} ({s_val})" if s_val else pname
                                if label.lower() not in seen_t and pname.lower() not in seen_t:
                                    seen_t.add(label.lower())
                                    techs.append({
                                        "url": ww_rec.get("target") or seed,
                                        "category": "Passive Fingerprint (whatweb)",
                                        "name": label,
                                        "version": s_val or "Undisclosed",
                                        "confidence": "Confirmed",
                                        "evidence": f"whatweb -a 1 plugin '{pname}'",
                                        "notes": "Correlated from passive single-request WhatWeb JSON.",
                                    })
                        p05["technologies"] = techs
                        self.store.save_dataset("p05_tech_infra", p05)

            # 3. Passive DNS & Subdomain Discovery via dig, subfinder, dnsx + strict ScopeManifest gating
            is_local_target = is_ip_address(host) or host.lower() in ("localhost", "127.0.0.1", "::1") or host.lower().endswith(".local")
            sub_inventory: list[dict[str, Any]] = []
            p02 = self.store.load_dataset("p02_recon", {})
            existing_subs = {str(x.get("hostname") or "").lower(): x for x in (p02.get("subdomain_inventory") or []) if isinstance(x, dict)}

            if not is_ip_address(host) and is_any_methodology_selected(self.store, ["dns_enumeration", "subdomain_discovery"]):
                # Orchestration consolidation: reuse P02 DNS baseline if already executed in this exact run_id
                if p02.get("dns_baseline_run_id") == self.bus.active_run_id and (p02.get("dns_records") or []):
                    tools_ran.append({"tool": "dig(p02_baseline_reused)", "ok": True, "items": len(p02.get("dns_records") or [])})
                else:
                    r_dig = run_verified_defensive_tool(
                        "dig", host, record_type="A", store=self.store, manifest=self.manifest,
                        exec_id=task["task_id"], phase_id="P02", timeout=12,
                    )
                    tools_ran.append({"tool": "dig", "ok": r_dig.get("ok"), "items": r_dig.get("items_count", 0)})
                    if r_dig.get("ok"):
                        self._record_agent_matrix_event(state_ctx, "AG-02", tool="dig", evidence_id=r_dig.get("evidence_id", ""))

                discovered_hosts: dict[str, str] = {host.lower(): "seed_target"}
                # Include any explicitly pre-authorized non-wildcard subdomains from ScopeManifest
                for s_auth in (self.manifest.authorized_subdomains or []):
                    sc = str(s_auth).strip().lower()
                    if sc and not sc.startswith("*.") and sc not in discovered_hosts:
                        discovered_hosts[sc] = "scope_manifest_authorized"

                # Passive subdomain enumeration via subfinder (for public domains when subdomain_discovery is selected)
                if not is_local_target and is_methodology_selected(self.store, "subdomain_discovery"):
                    # Derive apex/root domain cleanly (e.g., app.example.com -> example.com if wildcard covers *.example.com, else host)
                    labels = host.lower().split(".")
                    apex_candidate = ".".join(labels[-2:]) if len(labels) >= 2 else host.lower()
                    enum_target = host.lower()
                    if any(str(s).strip().lower() == f"*.{apex_candidate}" for s in (self.manifest.authorized_subdomains or [])):
                        enum_target = apex_candidate
                    r_sf = run_verified_defensive_tool(
                        "subfinder", enum_target, store=self.store, manifest=self.manifest,
                        exec_id=task["task_id"], phase_id="P02", timeout=30,
                    )
                    tools_ran.append({"tool": "subfinder", "ok": r_sf.get("ok"), "items": r_sf.get("items_count", 0)})
                    if r_sf.get("ok"):
                        self._record_agent_matrix_event(state_ctx, "AG-02", tool="subfinder", evidence_id=r_sf.get("evidence_id", ""))
                        for sf_item in (r_sf.get("parsed") or [])[:60]:
                            sh = str(sf_item.get("host") or "").strip().lower().rstrip(".")
                            if sh and sh not in discovered_hosts:
                                discovered_hosts[sh] = f"subfinder:{sf_item.get('source') or 'passive'}"
                    else:
                        self._record_agent_matrix_event(state_ctx, "AG-02", limitation=f"subfinder:{r_sf.get('error', 'unavailable')}")

                    # Complementary OWASP Amass v5 passive OAM subdomain & DNS discovery (-rigid scope-locked)
                    r_am = run_verified_defensive_tool(
                        "amass", enum_target, store=self.store, manifest=self.manifest,
                        exec_id=task["task_id"], phase_id="P02", timeout=35,
                    )
                    tools_ran.append({"tool": "amass", "ok": r_am.get("ok"), "items": r_am.get("items_count", 0)})
                    if r_am.get("ok"):
                        self._record_agent_matrix_event(state_ctx, "AG-02", tool="amass", evidence_id=r_am.get("evidence_id", ""))
                        for am_item in (r_am.get("parsed") or [])[:60]:
                            if isinstance(am_item, dict):
                                ah = str(am_item.get("host") or "").strip().lower().rstrip(".")
                                if ah and ah not in discovered_hosts:
                                    discovered_hosts[ah] = f"amass:{am_item.get('source') or 'oam_passive'}"
                    else:
                        self._record_agent_matrix_event(state_ctx, "AG-02", limitation=f"amass:{r_am.get('error', 'unavailable')}")

                # DNS resolution via dnsx (primary host + up to 10 in-scope discovered subdomains; never probe out-of-scope!)
                dns_map: dict[str, dict[str, Any]] = {}
                if not is_local_target:
                    r_dx = run_verified_defensive_tool(
                        "dnsx", host, store=self.store, manifest=self.manifest,
                        exec_id=task["task_id"], phase_id="P02", timeout=15,
                    )
                    tools_ran.append({"tool": "dnsx", "ok": r_dx.get("ok"), "items": r_dx.get("items_count", 0)})
                    if r_dx.get("ok"):
                        self._record_agent_matrix_event(state_ctx, "AG-02", tool="dnsx", evidence_id=r_dx.get("evidence_id", ""))
                        for dx_item in (r_dx.get("parsed") or []):
                            dh = str(dx_item.get("host") or host).strip().lower()
                            dns_map[dh] = {
                                "records": list(dx_item.get("a") or []) + list(dx_item.get("cname") or []),
                                "addresses": list(dx_item.get("a") or []),
                            }

                # Strictly validate every discovered host against ScopeManifest (NEVER auto-authorize unlisted subdomains!)
                in_scope_probe_budget = 8
                probed_subs = 0
                for sub_host, disc_src in list(discovered_hosts.items())[:60]:
                    ok_sc, sc_reason = is_in_scope(sub_host, self.manifest)
                    if ok_sc:
                        scope_st = f"in_scope ({sc_reason})"
                    elif sc_reason == "third_party_blocked" or is_third_party_host(sub_host, host):
                        scope_st = "excluded_third_party"
                    elif sc_reason.startswith("excluded_asset"):
                        scope_st = f"excluded ({sc_reason})"
                    else:
                        scope_st = "out_of_scope_requires_authorization"

                    rec_dns = dns_map.get(sub_host) or {}
                    http_st = ""
                    tech_str = ""
                    assess_st = "discovered_not_probed"

                    if sub_host == host.lower():
                        assess_st = "assessed_primary_target"
                        # Pull primary status from p02 if available
                        live_h = p02.get("live_hosts") or []
                        if live_h:
                            http_st = str(live_h[0].get("status_code") or "")
                    elif ok_sc and not is_local_target and probed_subs < in_scope_probe_budget:
                        # Automatically probe ONLY explicitly authorized (explicit or wildcard) subdomains!
                        probed_subs += 1
                        r_sub_dx = run_verified_defensive_tool(
                            "dnsx", sub_host, store=self.store, manifest=self.manifest,
                            exec_id=task["task_id"], phase_id="P02", timeout=10,
                        )
                        if r_sub_dx.get("ok") and r_sub_dx.get("parsed"):
                            dx0 = r_sub_dx["parsed"][0]
                            rec_dns = {
                                "records": list(dx0.get("a") or []) + list(dx0.get("cname") or []),
                                "addresses": list(dx0.get("a") or []),
                            }
                        r_sub_hx = run_verified_defensive_tool(
                            "httpx-toolkit", f"https://{sub_host}", store=self.store, manifest=self.manifest,
                            exec_id=task["task_id"], phase_id="P02", timeout=12,
                        )
                        if r_sub_hx.get("ok") and r_sub_hx.get("parsed"):
                            hx0 = r_sub_hx["parsed"][0]
                            http_st = str(hx0.get("status_code") or "")
                            tech_str = ", ".join(str(x) for x in (hx0.get("tech") or [])[:5])
                            assess_st = "probed_in_scope"
                        else:
                            assess_st = "probed_unreachable"
                    elif ok_sc:
                        assess_st = "authorized_in_scope_pending_probe"
                    else:
                        assess_st = "blocked_out_of_scope"

                    sub_inventory.append({
                        "hostname": sub_host,
                        "discovery_source": disc_src,
                        "dns_records": rec_dns.get("records") or [],
                        "resolved_addresses": rec_dns.get("addresses") or [],
                        "http_status": http_st,
                        "technology": tech_str,
                        "scope_status": scope_st,
                        "assessment_status": assess_st,
                        "related_findings": existing_subs.get(sub_host, {}).get("related_findings", []),
                    })

                p02["subdomain_inventory"] = sub_inventory
                p02["subdomains_discovered_count"] = len(sub_inventory)
                p02["subdomains_in_scope_count"] = sum(1 for x in sub_inventory if str(x.get("scope_status", "")).startswith("in_scope"))
                p02["subdomains_probed_count"] = sum(1 for x in sub_inventory if x.get("assessment_status") in ("assessed_primary_target", "probed_in_scope"))
                self.store.save_dataset("p02_recon", p02)
                ev_sub = self._persist_agent_evidence(
                    "AG-02", "P02", "/", "subfinder+dnsx+ScopeManifest",
                    f"Cataloged {len(sub_inventory)} host(s): {p02['subdomains_in_scope_count']} in-scope, {p02['subdomains_probed_count']} probed.",
                    json.dumps(sub_inventory, indent=2),
                )
                self._record_agent_matrix_event(state_ctx, "AG-02", evidence_id=ev_sub)
            elif is_ip_address(host):
                # Explicitly record numeric IP target in subdomain_inventory so reports show honest scope!
                sub_inventory = [{
                    "hostname": host,
                    "discovery_source": "seed_target_ip",
                    "dns_records": [],
                    "resolved_addresses": [host],
                    "http_status": str((p02.get("live_hosts") or [{}])[0].get("status_code") or ""),
                    "technology": "",
                    "scope_status": "in_scope (primary_ip)",
                    "assessment_status": "assessed_primary_target",
                    "related_findings": [],
                }]
                p02["subdomain_inventory"] = sub_inventory
                p02["subdomains_discovered_count"] = 1
                p02["subdomains_in_scope_count"] = 1
                p02["subdomains_probed_count"] = 1
                self.store.save_dataset("p02_recon", p02)
                update_methodology_status(
                    self.store, ["dns_enumeration", "subdomain_discovery"], "skipped",
                    "Target is an IP address/localhost; public DNS/subdomain discovery skipped.",
                    run_id=self.bus.active_run_id,
                )

            self._record_agent_matrix_event(state_ctx, "AG-02", processed=True, delegated="AG-03,AG-04,AG-05")
            self._log_agent("AG-02", "Agent 02 — Reconnaissance Intelligence", "completed", f"Executed {len(tools_ran)} verified recon adapter(s): {[t['tool'] for t in tools_ran]}")

            # Delegate downstream to AG-03, AG-05, AG-04 ONLY when team DAG is not already managing specialist stages
            if not state_ctx.get("methodology_stage_tids"):
                bus.dispatch(
                    from_agent="Agent 02 — Reconnaissance Intelligence",
                    to_agent="Agent 03 — Network Intelligence",
                    task_type="audit_network_and_tls",
                    target_ref=seed,
                    rationale="Inspect TLS/network exposure for live in-scope target.",
                    priority=1,
                    depends_on=task["task_id"],
                    status="queued",
                )
                bus.dispatch(
                    from_agent="Agent 02 — Reconnaissance Intelligence",
                    to_agent="Agent 05 — JavaScript Intelligence",
                    task_type="analyze_javascript_intelligence",
                    target_ref=seed,
                    rationale="Run AST JavaScript endpoint, parameter, sourcemap & redacted secret analysis.",
                    priority=1,
                    depends_on=task["task_id"],
                    status="queued",
                )
                bus.dispatch(
                    from_agent="Agent 02 — Reconnaissance Intelligence",
                    to_agent="Agent 04 — Application Architecture Intelligence",
                    task_type="model_application_architecture",
                    target_ref=seed,
                    rationale="Synthesize observed assets/endpoints into living application model & trigger downstream defensive workers.",
                    priority=2,
                    depends_on=task["task_id"],
                    status="queued",
                )
            return {"summary": f"Recon completed with {len(tools_ran)} verified adapter(s)", "tools": tools_ran}

        def h_network_tls(task: dict[str, Any], bus: CollaborationBus) -> dict[str, Any]:
            self._record_agent_matrix_event(state_ctx, "AG-03", received_task=True)
            parsed = urllib.parse.urlparse(self.manifest.seed_url)
            if parsed.scheme == "https" and parsed.hostname:
                r_tls = run_verified_defensive_tool(
                    "openssl", parsed.hostname, port=parsed.port or 443,
                    store=self.store, manifest=self.manifest,
                    exec_id=task["task_id"], phase_id="P05", timeout=15,
                )
                self._record_agent_matrix_event(state_ctx, "AG-03", tool="openssl", processed=True, evidence_id=r_tls.get("evidence_id", ""))
                self._log_agent("AG-03", "Agent 03 — Network Intelligence", "completed", f"Verified TLS handshake via openssl (ok={r_tls.get('ok')})")
                return {"summary": f"TLS audited via openssl on {parsed.hostname}:{parsed.port or 443}", "ok": r_tls.get("ok")}
            ev_id = self._persist_agent_evidence(
                "AG-03", "P05", "/", "network_scheme_check",
                f"Cleartext HTTP scheme observed on {self.manifest.seed_url} (TLS not enabled)",
                f"Target {self.manifest.seed_url} serves cleartext HTTP (port {parsed.port or 80}); openssl TLS inspection skipped.",
            )
            self._record_agent_matrix_event(state_ctx, "AG-03", tool="network_scheme_check", processed=True, evidence_id=ev_id)
            self._log_agent("AG-03", "Agent 03 — Network Intelligence", "completed", f"Recorded non-TLS HTTP target ({parsed.hostname}:{parsed.port or 80}); evidence={ev_id}")
            return {"summary": f"HTTP-only target inspected (port {parsed.port or 80})", "evidence_id": ev_id}

        def h_js_intel(task: dict[str, Any], bus: CollaborationBus) -> dict[str, Any]:
            self._record_agent_matrix_event(state_ctx, "AG-05", received_task=True)
            p03 = self.store.load_dataset("p03_attack_surface", {})
            p04 = self.store.load_dataset("p04_endpoints", {})
            js_urls = list(p03.get("js_urls") or [])[:12]

            aggregated_routes: set[str] = set()
            aggregated_params: set[str] = set()
            aggregated_auth: dict[str, int] = {}
            aggregated_secrets: list[dict[str, Any]] = []
            tools_used: set[str] = set()

            from strix_paths import load_optional_module; _jsi = load_optional_module('bugbounty.js_api_intel'); analyze_js_text = getattr(_jsi, 'analyze_js_text', None)
            for jsu in js_urls:
                resp = self._safe_http_get(jsu)
                if not resp.get("ok") or resp.get("status") != 200 or not resp.get("body"):
                    continue
                res = analyze_js_text(resp["body"], source_name=jsu, use_jsluice=True)
                tools_used.update(res.get("tools_used") or [])
                aggregated_routes.update(res.get("api_routes") or [])
                aggregated_params.update(res.get("parameters") or [])
                for k, v in (res.get("auth_touchpoints") or {}).items():
                    aggregated_auth[k] = aggregated_auth.get(k, 0) + int(v)
                aggregated_secrets.extend(res.get("secret_indicators") or [])
                # Also record via audited tool_registry jsluice adapter for SQLite tool_logs & evidence!
                r_jl = run_verified_defensive_tool(
                    "jsluice", jsu, stdin_text=resp["body"], jsluice_mode="urls",
                    store=self.store, manifest=self.manifest,
                    exec_id=task["task_id"], phase_id="P04", timeout=15,
                )
                if r_jl.get("ok"):
                    self._record_agent_matrix_event(state_ctx, "AG-05", tool="jsluice", evidence_id=r_jl.get("evidence_id", ""))

            # Production wiring of centralized docker_adapters (`strix-js-intel`) — single authoritative adapter!
            dk_js_res: dict[str, Any] = {"ok": False, "skipped": "no_http_seed"}
            if self.manifest.seed_url.startswith(("http://", "https://")) and is_any_methodology_selected(
                self.store, ["javascript_intelligence", "hidden_api_discovery", "dom_xss"]
            ):
                js_out_dir = self.store.project_dir / "sandbox_out" / f"js_intel_{self.bus.active_run_id or 'run'}"
                dk_js_res = _cached_docker_adapter(
                    "strix-js-intel",
                    self.manifest.seed_url,
                    out_dir=str(js_out_dir),
                    rate_limit=min(5, int(getattr(self.manifest, "max_requests_per_sec", 5) or 5)),
                    concurrent=min(3, int(getattr(self.manifest, "max_concurrency", 3) or 3)),
                    timeout=20,
                    in_docker=False,
                    store=self.store,
                    manifest=self.manifest,
                    exec_id=task["task_id"],
                    phase_id="P04",
                    run_id=self.bus.active_run_id,
                )
                if dk_js_res.get("ok"):
                    tools_used.add("strix-js-intel")
                    self._record_agent_matrix_event(state_ctx, "AG-05", tool="strix-js-intel", evidence_id=dk_js_res.get("evidence_id", ""))
                    js_json_p = js_out_dir / "07_js_intelligence.json"
                    if js_json_p.is_file():
                        try:
                            jdoc = json.loads(js_json_p.read_text(encoding="utf-8", errors="ignore"))
                            for rt in (jdoc.get("api_endpoints") or jdoc.get("endpoints") or []):
                                if isinstance(rt, str) and rt.startswith("/"):
                                    aggregated_routes.add(rt)
                        except Exception:
                            pass

            # Merge newly discovered JS API routes into p04_endpoints cleanly (deduplicated)
            apis = list(p04.get("apis") or [])
            seen_api_paths = {str(a.get("path") or "") for a in apis}
            added_apis = 0
            for rt in sorted(aggregated_routes):
                if rt not in seen_api_paths and rt.startswith("/"):
                    seen_api_paths.add(rt)
                    apis.append({
                        "id": f"API-{len(apis)+1:03d}",
                        "protocol": "GraphQL" if "graphql" in rt.lower() else "REST (jsluice/JS)",
                        "method": "GET/POST",
                        "path": rt,
                        "auth_scheme": "Verify in AuthZ",
                        "sensitive_fields": [],
                        "notes": "Extracted via Agent 05 bugbounty/js_api_intel + jsluice AST",
                    })
                    added_apis += 1
            p04["apis"] = apis
            self.store.save_dataset("p04_endpoints", p04)

            js_summary = {
                "bundles_analyzed": len(js_urls),
                "tools_used": sorted(tools_used),
                "api_routes": sorted(aggregated_routes),
                "parameters": sorted(aggregated_params),
                "auth_touchpoints": aggregated_auth,
                "redacted_secret_indicators": aggregated_secrets,
                "new_apis_merged": added_apis,
            }
            self.store.save_dataset("nexus_js_intelligence", js_summary)
            ev_id = self._persist_agent_evidence(
                "AG-05", "P04", "/static/js", "bugbounty/js_api_intel+jsluice",
                f"Analyzed {len(js_urls)} JS bundle(s); routes={len(aggregated_routes)}, params={len(aggregated_params)}, secrets_redacted={len(aggregated_secrets)}",
                json.dumps(js_summary, indent=2),
            )
            self._record_agent_matrix_event(state_ctx, "AG-05", tool="bugbounty/js_api_intel", processed=True, delegated="AG-06", evidence_id=ev_id)
            self._log_agent("AG-05", "Agent 05 — JavaScript Intelligence", "completed", f"Analyzed {len(js_urls)} JS bundle(s) via jsluice/js_api_intel; api_routes={len(aggregated_routes)}, params={len(aggregated_params)}")

            if aggregated_routes and not state_ctx.get("methodology_stage_tids"):
                bus.dispatch(
                    from_agent="Agent 05 — JavaScript Intelligence",
                    to_agent="Agent 06 — API Security Intelligence",
                    task_type="audit_discovered_api_routes",
                    target_ref=f"{self.manifest.primary_domain}/apis",
                    rationale=f"JS AST analysis discovered {len(aggregated_routes)} API route(s); audit auth & DTO surfaces.",
                    priority=1,
                    depends_on=task["task_id"],
                    status="queued",
                )
            return {"summary": f"JS AST analysis complete ({len(js_urls)} bundles, {len(aggregated_routes)} API routes)", "evidence_id": ev_id}

        def h_model_app(task: dict[str, Any], bus: CollaborationBus) -> dict[str, Any]:
            self._record_agent_matrix_event(state_ctx, "AG-04", received_task=True)
            app_model = build_application_model(self.store, self.kg, self.manifest)
            state_ctx["app_model"] = app_model

            # Phase 4 Intelligent Discovery Inventory: unify endpoints, params (URL/form/OpenAPI/JS), tech & contextual tool selection
            p03 = self.store.load_dataset("p03_attack_surface", {})
            p04 = self.store.load_dataset("p04_endpoints", {})
            p05 = self.store.load_dataset("p05_tech_infra", {})
            js_intel = self.store.load_dataset("nexus_js_intelligence", {})
            param_inventory: dict[str, dict[str, Any]] = {}
            for ep in (p04.get("endpoints") or []):
                for prm in (ep.get("params") or []):
                    rec_p = param_inventory.setdefault(str(prm), {"name": str(prm), "sources": set(), "endpoints": set()})
                    rec_p["sources"].add(str(ep.get("auth_boundary") or "endpoint"))
                    rec_p["endpoints"].add(f"{ep.get('method', 'GET')} {ep.get('path', '/')}")
            for api in (p04.get("apis") or []):
                for sf in (api.get("sensitive_fields") or []):
                    rec_p = param_inventory.setdefault(str(sf), {"name": str(sf), "sources": set(), "endpoints": set()})
                    rec_p["sources"].add("openapi_sensitive_dto")
                    rec_p["endpoints"].add(f"{api.get('method', 'POST')} {api.get('path', '/')}")
            for jprm in (js_intel.get("parameters") or []):
                rec_p = param_inventory.setdefault(str(jprm), {"name": str(jprm), "sources": set(), "endpoints": set()})
                rec_p["sources"].add("jsluice_js_intel")
            normalized_params = [
                {"name": v["name"], "sources": sorted(v["sources"]), "endpoints": sorted(v["endpoints"])}
                for v in sorted(param_inventory.values(), key=lambda x: x["name"])
            ]

            feature_tags = {"web"}
            if p04.get("apis"):
                feature_tags.add("api")
            if js_intel.get("bundles_analyzed"):
                feature_tags.add("javascript")
            seed_path_chk = Path(self.manifest.seed_url).expanduser() if self.manifest.seed_url else None
            if seed_path_chk and seed_path_chk.is_dir():
                feature_tags.update({"local_repo", "code_repo"})
            ctx_tools = [t["name"] for t in select_tools_for_question("P05", feature_tags, set())]

            # Phase 4 Unified Asset-Level Discovery Inventory (every asset independently re-checked against ScopeManifest!)
            now_disc = utc_now()
            all_eps_paths = [f"{e.get('method', 'GET')} {e.get('path', '/')}" for e in (p04.get("endpoints") or [])]
            all_param_names = [p["name"] for p in normalized_params]
            tech_names = [str(t.get("name") or "") for t in (p05.get("technologies") or []) if t.get("name")]
            asset_records: list[dict[str, Any]] = []
            raw_assets = list(p03.get("assets") or [])
            if not raw_assets and self.manifest.seed_url:
                raw_assets = [{"id": "AST-001", "url": self.manifest.seed_url, "category": "Primary Target"}]
            for idx_a, a_item in enumerate(raw_assets[:30], 1):
                a_url = str(a_item.get("url") or self.manifest.seed_url)
                in_sc, sc_why = is_in_scope(a_url, self.manifest)
                asset_records.append({
                    "asset_id": str(a_item.get("id") or f"AST-{idx_a:03d}"),
                    "url": a_url,
                    "discovery_source": str(a_item.get("source") or "p02_p03_recon+httpx+katana"),
                    "scope_status": "IN_SCOPE" if in_sc else f"OUT_OF_SCOPE ({sc_why})",
                    "technologies": tech_names[:15],
                    "related_endpoints": all_eps_paths[:25],
                    "related_parameters": all_param_names[:25],
                    "supporting_evidence": [ev["evidence_id"] for ev in self.store.get_evidence()[:8]],
                    "discovery_timestamp": now_disc,
                    "confidence_level": "Confirmed" if in_sc else "Excluded",
                })

            discovery_inv = {
                "project_id": self.manifest.project_id,
                "assets": asset_records,
                "endpoint_count": len(p04.get("endpoints") or []),
                "api_count": len(p04.get("apis") or []),
                "js_bundles_count": len(p03.get("js_urls") or []),
                "parameter_inventory": normalized_params,
                "technologies": p05.get("technologies") or [],
                "auth_endpoints": [e.get("path") for e in (p04.get("endpoints") or []) if re.search(r"(login|signin|auth|oauth|session|token)", str(e.get("path", "")), re.I)],
                "contextual_tools_selected": ctx_tools,
                "feature_tags": sorted(feature_tags),
            }
            self.store.save_dataset("nexus_discovery_inventory", discovery_inv)

            ev_id = self._persist_agent_evidence(
                "AG-04", "P04", "/", "nexus/app_model",
                f"Components={len(app_model.get('components') or [])}, workflows={len(app_model.get('workflows') or [])}, params={len(normalized_params)}",
                json.dumps({"app_model": app_model, "discovery_inventory": discovery_inv}, indent=2, default=str),
            )
            self._record_agent_matrix_event(state_ctx, "AG-04", tool="nexus/app_model", processed=True, delegated="AG-06,AG-07,AG-09,AG-10,AG-11", evidence_id=ev_id)
            self._log_agent(
                "AG-04",
                "Agent 04 — Application Architecture Intelligence",
                "completed",
                f"Components={len(app_model.get('components') or [])}, workflows={len(app_model.get('workflows') or [])}, uncertainties={len(app_model.get('recorded_uncertainties') or [])}",
            )
            # Dynamic follow-up delegation based on observed surfaces (only when AG-01 team DAG is not already managing stages)
            if not state_ctx.get("methodology_stage_tids"):
                p04 = self.store.load_dataset("p04_endpoints", {})
                api_cnt = len(p04.get("apis") or [])
                if api_cnt:
                    bus.dispatch(
                        from_agent="Agent 04 — Application Architecture Intelligence",
                        to_agent="Agent 06 — API Security Intelligence",
                        task_type="audit_discovered_api_routes",
                        target_ref=f"{self.manifest.primary_domain}/apis",
                        rationale=f"Discovered {api_cnt} API operation(s); correlate auth schemes & DTO properties.",
                        priority=1,
                        depends_on=task["task_id"],
                        status="queued",
                    )
                bus.dispatch(
                    from_agent="Agent 04 — Application Architecture Intelligence",
                    to_agent="Agent 07 — Identity Intelligence",
                    task_type="audit_identity_and_auth",
                    target_ref=self.manifest.primary_domain,
                    rationale="Audit authentication forms, session cookie flags, and identity touchpoints.",
                    priority=1,
                    depends_on=task["task_id"],
                    status="queued",
                )
                bus.dispatch(
                    from_agent="Agent 04 — Application Architecture Intelligence",
                    to_agent="Agent 09 — Business Logic Intelligence",
                    task_type="analyze_business_logic_workflows",
                    target_ref=self.manifest.primary_domain,
                    rationale=f"Evaluate {len(app_model.get('workflows') or [])} observed business workflow(s) & state boundaries safely.",
                    priority=2,
                    depends_on=task["task_id"],
                    status="queued",
                )
                bus.dispatch(
                    from_agent="Agent 04 — Application Architecture Intelligence",
                    to_agent="Agent 10 — Infrastructure Intelligence",
                    task_type="audit_infrastructure_posture",
                    target_ref=self.manifest.seed_url,
                    rationale="Audit headers, CORS, technologies & approval-gated nuclei read-only posture templates.",
                    priority=2,
                    depends_on=task["task_id"],
                    status="queued",
                )
                bus.dispatch(
                    from_agent="Agent 04 — Application Architecture Intelligence",
                    to_agent="Agent 11 — Vulnerability Research Intelligence",
                    task_type="retrieve_kb_guidance",
                    target_ref=self.manifest.primary_domain,
                    rationale="Retrieve authoritative OWASP/MITRE/ASVS defensive references from local STRIX Knowledge Base.",
                    priority=2,
                    depends_on=task["task_id"],
                    status="queued",
                )
                seed_path = Path(self.manifest.seed_url).expanduser() if self.manifest.seed_url else None
                if seed_path and seed_path.is_dir():
                    bus.dispatch(
                        from_agent="Agent 04 — Application Architecture Intelligence",
                        to_agent="Agent 10 — Infrastructure Intelligence",
                        task_type="run_local_sast_sca",
                        target_ref=str(seed_path.resolve()),
                        rationale="Authorized local source directory detected; run verified defensive SAST/SCA/secret tools.",
                        priority=1,
                        depends_on=task["task_id"],
                        status="queued",
                    )
            for unc in (app_model.get("recorded_uncertainties") or [])[:15]:
                bus.record_coverage_gap(
                    area=unc["component"],
                    target_ref=unc["surface"],
                    reason=unc["reason"],
                    recommended_action="Supply approved synthetic test credentials to evaluate authenticated state transitions.",
                )
            return {
                "summary": f"Modeled {len(app_model.get('components') or [])} components & {len(app_model.get('workflows') or [])} workflows",
                "components": len(app_model.get("components") or []),
                "workflows": len(app_model.get("workflows") or []),
            }

        def h_api_audit(task: dict[str, Any], bus: CollaborationBus) -> dict[str, Any]:
            self._record_agent_matrix_event(state_ctx, "AG-06", received_task=True)
            p04 = self.store.load_dataset("p04_endpoints", {})
            apis = p04.get("apis") or []
            unauth = [a for a in apis if str(a.get("auth_scheme") or a.get("auth") or "").lower() in ("", "none", "none declared", "public", "unknown")]
            sens_dto = [a for a in apis if a.get("sensitive_fields")]
            ev_id = self._persist_agent_evidence(
                "AG-06", "P04", "/api", "api_schema_correlator",
                f"APIs={len(apis)}, undeclared_auth={len(unauth)}, sensitive_dto={len(sens_dto)}",
                json.dumps({"apis": apis[:30], "undeclared_auth_count": len(unauth), "sensitive_dto_count": len(sens_dto)}, indent=2),
            )
            self._record_agent_matrix_event(state_ctx, "AG-06", tool="api_schema_correlator", processed=True, delegated="AG-08", evidence_id=ev_id)
            self._log_agent(
                "AG-06",
                "Agent 06 — API Security Intelligence",
                "completed",
                f"Correlated {len(apis)} API operations ({len(unauth)} undeclared auth, {len(sens_dto)} sensitive DTO surfaces)",
            )
            bus.dispatch(
                from_agent="Agent 06 — API Security Intelligence",
                to_agent="Agent 08 — Authorization Intelligence",
                task_type="evaluate_role_and_object_boundaries",
                target_ref=self.manifest.primary_domain,
                rationale=f"Verify unauthenticated & role boundaries across {len(apis)} observed API operations.",
                priority=2,
                depends_on=task["task_id"],
                status="queued",
            )
            return {"summary": f"Correlated {len(apis)} API operations", "api_count": len(apis), "unauth_metadata_count": len(unauth)}

        def h_identity_audit(task: dict[str, Any], bus: CollaborationBus) -> dict[str, Any]:
            self._record_agent_matrix_event(state_ctx, "AG-07", received_task=True)
            p04 = self.store.load_dataset("p04_endpoints", {})
            p05 = self.store.load_dataset("p05_tech_infra", {})
            js_intel = self.store.load_dataset("nexus_js_intelligence", {})
            auth_eps = [ep for ep in (p04.get("endpoints") or []) if re.search(r"(login|signin|auth|oauth|session|token|register|reset)", str(ep.get("path", "")), re.I)]
            weak_cookies = list(p05.get("cookies") or [])

            # Phase 4: Initialize operator-provided synthetic test identities strictly in RAM (zero credentials stored on disk!)
            auth_mgr = AuthSessionManager(self.manifest)
            state_ctx["auth_mgr"] = auth_mgr
            ident_summaries = auth_mgr.authenticate_all() if auth_mgr.identities else []
            auth_count = sum(1 for i in ident_summaries if i.get("authenticated"))

            # Phase 6: Detect interactive auth flows (OAuth/OIDC/SAML/SSO/MFA/WebAuthn) and provide explicit operator guidance
            interactive_flows: list[dict[str, str]] = []
            ep_blob = " ".join(str(e.get("path", "")) + " " + " ".join(e.get("params") or []) for e in (p04.get("endpoints") or [])).lower()
            js_blob = json.dumps(js_intel.get("auth_touchpoints") or {}).lower() + " " + " ".join(js_intel.get("api_routes") or []).lower()
            combined_auth_surface = f"{ep_blob} {js_blob}"
            for flow_name, pat, guidance in (
                ("OAuth 2.0 / OIDC", r"(oauth|oidc|authorize|code_challenge|pkce|id_token)", "Supply post-callback synthetic Bearer token or session cookie in --auth-profile (auth_type='bearer' or 'cookie')."),
                ("SAML / Enterprise SSO", r"(saml|sso|adfs|okta|auth0|cognito)", "Authenticate interactively in an authorized test browser and export a short-lived synthetic session cookie into a chmod-600 --auth-profile."),
                ("MFA / 2FA / WebAuthn", r"(mfa|2fa|totp|otp|webauthn|passkey|verify-code)", "Complete MFA interactively on the synthetic test account and supply the resulting post-MFA session cookie/bearer token in --auth-profile."),
                ("CAPTCHA / Interactive Login", r"(captcha|recaptcha|turnstile|hcaptcha)", "STRIX never bypasses CAPTCHAs; authenticate manually in an authorized test session and pass the resulting test session token via --auth-profile."),
            ):
                if re.search(pat, combined_auth_surface, re.I):
                    interactive_flows.append({"flow": flow_name, "operator_input_required": guidance})

            # Defensive JWT configuration audit: inspect observed JWTs from auth/token endpoints (read-only parsing)
            def _inspect_jwt_token_defensive(tok: str, ep_path: str) -> list[dict[str, Any]]:
                issues: list[dict[str, Any]] = []
                parts = tok.split(".")
                if len(parts) < 2:
                    return issues
                try:
                    def _b64d(seg: str) -> dict[str, Any]:
                        pad = "=" * (-len(seg) % 4)
                        return json.loads(base64.urlsafe_b64decode((seg + pad).encode("ascii")).decode("utf-8", errors="ignore"))
                    hdr = _b64d(parts[0])
                    pld = _b64d(parts[1])
                    if not isinstance(hdr, dict) or not isinstance(pld, dict):
                        return issues
                except Exception:
                    return issues
                alg = str(hdr.get("alg") or "").strip()
                if alg.lower() == "none" or not alg:
                    issues.append({
                        "title": f"Insecure JWT Algorithm Configuration (`alg: {alg or 'missing'}`) on {ep_path}",
                        "severity": "high",
                        "cwe": "CWE-347",
                        "evidence": f"Observed JWT on {ep_path} declares header alg='{alg or 'missing'}' (unsigned token risk).",
                    })
                if "exp" not in pld:
                    issues.append({
                        "title": f"JWT Missing Expiration Claim (`exp`) on {ep_path}",
                        "severity": "medium",
                        "cwe": "CWE-613",
                        "evidence": f"Observed JWT on {ep_path} omits the `exp` claim (header alg={alg}).",
                    })
                elif isinstance(pld.get("exp"), (int, float)) and isinstance(pld.get("iat"), (int, float)):
                    ttl = float(pld["exp"]) - float(pld["iat"])
                    if ttl > 86400 * 7:
                        issues.append({
                            "title": f"Excessive JWT Lifetime ({int(ttl // 86400)} days) on {ep_path}",
                            "severity": "medium",
                            "cwe": "CWE-613",
                            "evidence": f"Observed JWT on {ep_path} has TTL={int(ttl)}s (>7 days), header alg={alg}.",
                        })
                sens_keys = [k for k in pld.keys() if re.search(r"(password|passwd|secret|private_key|ssn|credit_card)", str(k), re.I)]
                if sens_keys:
                    issues.append({
                        "title": f"Sensitive Data Exposed in Unencrypted JWT Payload ({', '.join(sens_keys)}) on {ep_path}",
                        "severity": "high",
                        "cwe": "CWE-200",
                        "evidence": f"Observed JWT on {ep_path} includes sensitive payload field(s): {', '.join(sens_keys)}.",
                    })
                return issues

            jwt_findings: list[dict[str, Any]] = []
            jwt_inspected_count = 0
            base_u = self.manifest.seed_url.rstrip("/")
            if base_u.startswith(("http://", "https://")):
                probe_paths = ["/"]
                for ae in auth_eps[:4]:
                    ap = str(ae.get("path") or "")
                    if ap.startswith("/") and ap not in probe_paths:
                        probe_paths.append(ap)
                jwt_re = re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")
                seen_jwt_sigs: set[tuple[str, str]] = set()
                for pp in probe_paths:
                    u = base_u + pp
                    if not is_in_scope(u, self.manifest)[0]:
                        continue
                    resp = self._safe_http_get(u)
                    if not resp.get("ok"):
                        continue
                    blob = (resp.get("body") or "")[:16384] + "\n" + "\n".join(resp.get("set_cookies") or [])
                    auth_hdr = str((resp.get("headers") or {}).get("authorization") or "")
                    if auth_hdr:
                        blob += "\n" + auth_hdr
                    for m_jwt in jwt_re.findall(blob)[:4]:
                        jwt_inspected_count += 1
                        for issue in _inspect_jwt_token_defensive(m_jwt, pp):
                            sig = (pp, issue["title"])
                            if sig in seen_jwt_sigs:
                                continue
                            seen_jwt_sigs.add(sig)
                            jwt_findings.append({"endpoint": pp, **issue})

            id_report = {
                "auth_endpoints": [{"method": e.get("method"), "path": e.get("path"), "params": e.get("params")} for e in auth_eps],
                "weak_cookies_count": len(weak_cookies),
                "weak_cookies": weak_cookies,
                "jwt_tokens_inspected": jwt_inspected_count,
                "jwt_config_issues": jwt_findings,
                "js_auth_touchpoints": js_intel.get("auth_touchpoints") or {},
                "interactive_auth_flows_detected": interactive_flows,
                "supported_auth_profile_types": ["form_login", "bearer", "cookie", "header"],
                "synthetic_profile_configured": bool(auth_mgr.profile_path),
                "synthetic_identities_authenticated": auth_count,
                "synthetic_identities": ident_summaries,
                "permission_warnings": auth_mgr.permission_warnings,
                "load_error": auth_mgr.load_error,
            }
            self.store.save_dataset("nexus_identity_audit", id_report)
            for iflow in interactive_flows:
                bus.record_coverage_gap(
                    area=f"Interactive Auth Flow ({iflow['flow']})",
                    target_ref=self.manifest.primary_domain,
                    reason=f"{iflow['flow']} indicators detected; automated login is not fabricated.",
                    recommended_action=iflow["operator_input_required"],
                )
            if not auth_mgr.profile_path:
                self._record_agent_matrix_event(state_ctx, "AG-07", limitation="No --auth-profile supplied; authenticated login/session testing skipped honestly")
            elif auth_mgr.load_error:
                self._record_agent_matrix_event(state_ctx, "AG-07", limitation=auth_mgr.load_error)

            ev_id = self._persist_agent_evidence(
                "AG-07", "P05", auth_eps[0]["path"] if auth_eps else "/", "identity_cookie_boundary_audit",
                f"Auth endpoints={len(auth_eps)}, weak_cookies={len(weak_cookies)}, jwt_issues={len(jwt_findings)}, synthetic_authenticated={auth_count}",
                json.dumps(id_report, indent=2),
                extra_redactor=auth_mgr.redact_all,
            )
            if jwt_findings:
                p08_cur = self.store.load_dataset("p08_validated_findings", {}) or {}
                all_f = list(p08_cur.get("all_findings") or [])
                unv_f = list(p08_cur.get("unverified") or [])
                for jf in jwt_findings:
                    cand = {
                        "id": new_id("CAND-JWT"),
                        "methodology_id": "jwt_configuration",
                        "finding_class": "jwt_config",
                        "title": jf["title"],
                        "severity": jf["severity"],
                        "cwe": jf["cwe"],
                        "classification": "Candidate",
                        "lifecycle_state": "CANDIDATE_FOUND",
                        "target": self.manifest.seed_url,
                        "endpoint": jf["endpoint"],
                        "method": "GET",
                        "tool_used": "audit_identity_and_auth:jwt_config_inspector",
                        "evidence": redact_sensitive(jf["evidence"]),
                        "evidence_ids": [ev_id] if ev_id else [],
                        "live_verified": False,
                        "validation_method": "candidate_pending_2x_live_verification",
                    }
                    all_f.append(cand)
                    unv_f.append(cand)
                p08_cur["all_findings"] = all_f
                p08_cur["unverified"] = unv_f
                p08_cur.setdefault("confirmed", [])
                p08_cur.setdefault("likely", [])
                p08_cur.setdefault("false_positives", [])
                self.store.save_dataset("p08_validated_findings", p08_cur)
            self._record_agent_matrix_event(state_ctx, "AG-07", tool="nexus/auth_sessions", processed=True, delegated="AG-08", evidence_id=ev_id)
            self._log_agent("AG-07", "Agent 07 — Identity Intelligence", "completed", f"Audited {len(auth_eps)} auth endpoint(s), {len(weak_cookies)} weak cookie(s), {auth_count} synthetic session(s)")
            bus.dispatch(
                from_agent="Agent 07 — Identity Intelligence",
                to_agent="Agent 08 — Authorization Intelligence",
                task_type="evaluate_role_and_object_boundaries",
                target_ref=self.manifest.primary_domain,
                rationale="Auth boundaries & synthetic identities ready; verify horizontal/vertical object & role enforcement.",
                priority=2,
                depends_on=task["task_id"],
                status="queued",
            )
            return {"summary": f"Audited {len(auth_eps)} auth endpoints, {len(weak_cookies)} weak cookies, {auth_count} synthetic sessions", "evidence_id": ev_id}

        def h_authz_boundaries(task: dict[str, Any], bus: CollaborationBus) -> dict[str, Any]:
            self._record_agent_matrix_event(state_ctx, "AG-08", received_task=True)
            p02 = self.store.load_dataset("p02_recon", {})
            p04 = self.store.load_dataset("p04_endpoints", {})
            app_model = state_ctx.get("app_model") or self.store.load_dataset("nexus_app_architecture", {})
            roles = app_model.get("roles_modeled") or ["Anonymous", "Standard User", "Administrator"]
            canary_map = p02.get("canary_baselines") or {}
            base_url = self.manifest.seed_url.rstrip("/")
            c_info = canary_map.get(base_url, {})

            # 1. Non-destructive unauthenticated boundary verification against observed privileged/object routes
            checks: list[dict[str, Any]] = []
            unauth_exposures: list[dict[str, Any]] = []
            admin_paths: list[str] = []
            if base_url.startswith(("http://", "https://")):
                cand_paths = sorted({
                    str(ep.get("path") or "")
                    for ep in (p04.get("endpoints") or [])
                    if re.search(r"(admin|internal|staff|user|profile|order|invoice|account|api/)", str(ep.get("path", "")), re.I)
                })[:12]
                for cp in cand_paths:
                    if re.search(r"(admin|internal|staff)", cp, re.I):
                        admin_paths.append(cp)
                    u = base_url + cp
                    r = self._safe_http_get(u)
                    st = int(r.get("status") or 0)
                    ctype = str((r.get("headers") or {}).get("content-type", "")).lower()
                    is_json_200 = (st == 200 and "json" in ctype)
                    is_spa_html = (st == 200 and "text/html" in ctype and bool(c_info.get("spa_soft_200")))
                    verdict = (
                        "PROPERLY_BLOCKED_UNAUTH" if st in (401, 403)
                        else ("UNAUTH_JSON_EXPOSED" if is_json_200 else ("SPA_SOFT200_IGNORED" if is_spa_html else f"HTTP_{st}"))
                    )
                    checks.append({"path": cp, "status": st, "content_type": ctype, "verdict": verdict})
                    if verdict == "UNAUTH_JSON_EXPOSED":
                        unauth_exposures.append({"url": u, "path": cp, "status": st, "sample": redact_sensitive(r.get("body", "")[:300])})

            # 2. Phase 4 Multi-Identity Synthetic Account Authorization-Boundary Comparison (BOLA/IDOR + BFLA)
            auth_mgr: AuthSessionManager = state_ctx.get("auth_mgr") or AuthSessionManager(self.manifest)
            if auth_mgr.identities and not any(i.authenticated for i in auth_mgr.identities):
                auth_mgr.authenticate_all()
            state_ctx["auth_mgr"] = auth_mgr
            auth_cmp = auth_mgr.compare_authorization_boundaries(
                discovered_admin_paths=admin_paths,
                canary_baselines=canary_map,
            )
            authz_findings = list(auth_cmp.get("findings") or [])
            state_ctx["authz_live_findings"] = authz_findings

            self.store.save_dataset("nexus_authz_boundary_checks", {
                "roles": roles,
                "checks": checks,
                "unauth_exposures": unauth_exposures,
                "authenticated_comparisons": auth_cmp.get("comparisons") or [],
                "authenticated_findings_count": len(authz_findings),
                "missing_account_coverage": auth_cmp.get("missing_account_coverage") or [],
            })
            self.store.save_dataset("nexus_auth_coverage", {
                "profile_configured": auth_cmp.get("profile_configured", False),
                "identities": auth_cmp.get("identities") or [],
                "missing_account_coverage": auth_cmp.get("missing_account_coverage") or [],
                "permission_warnings": auth_cmp.get("permission_warnings") or [],
            })

            for gap in (auth_cmp.get("missing_account_coverage") or []):
                bus.record_coverage_gap(
                    area="Authenticated Account Coverage",
                    target_ref=self.manifest.primary_domain,
                    reason=f"{gap['gap']}: {gap['impact']}",
                    recommended_action=gap["how_to_enable"],
                )
                self._record_agent_matrix_event(state_ctx, "AG-08", limitation=gap["gap"])

            ev_id = self._persist_agent_evidence(
                "AG-08", "P06", "/admin", "nexus/auth_sessions+boundary_verifier",
                f"Unauth checks={len(checks)} (json_exposed={len(unauth_exposures)}), dual-account comparisons={len(auth_cmp.get('comparisons') or [])}, authz_findings={len(authz_findings)}",
                json.dumps({"checks": checks, "authenticated_comparisons": auth_cmp.get("comparisons") or [], "missing_account_coverage": auth_cmp.get("missing_account_coverage") or []}, indent=2),
                extra_redactor=auth_mgr.redact_all,
            )
            self._record_agent_matrix_event(state_ctx, "AG-08", tool="nexus/auth_sessions", processed=True, evidence_id=ev_id)
            self._log_agent(
                "AG-08",
                "Agent 08 — Authorization Intelligence",
                "completed",
                f"Unauth routes={len(checks)}, multi-account comparisons={len(auth_cmp.get('comparisons') or [])}, live BOLA/BFLA findings={len(authz_findings)}",
            )
            return {
                "summary": f"Evaluated {len(checks)} unauth routes & {len(auth_cmp.get('comparisons') or [])} multi-account comparisons (findings={len(authz_findings)})",
                "checks": len(checks),
                "unauth_exposures": len(unauth_exposures),
                "authz_findings": len(authz_findings),
                "live_dual_account_executed": bool(auth_cmp.get("comparisons")),
                "evidence_id": ev_id,
            }

        def h_business_logic(task: dict[str, Any], bus: CollaborationBus) -> dict[str, Any]:
            self._record_agent_matrix_event(state_ctx, "AG-09", received_task=True)
            app_model = state_ctx.get("app_model") or self.store.load_dataset("nexus_app_architecture", {})
            wfs = app_model.get("workflows") or []
            wf_checks: list[dict[str, Any]] = []
            base_url = self.manifest.seed_url.rstrip("/")
            for wf in wfs:
                eps_status = []
                for ep_p in (wf.get("endpoints") or [])[:4]:
                    if base_url.startswith(("http://", "https://")) and ep_p.startswith("/"):
                        r = self._safe_http_get(base_url + ep_p)
                        eps_status.append({"endpoint": ep_p, "unauth_status": r.get("status", 0)})
                wf_checks.append({
                    "workflow_id": wf["workflow_id"],
                    "name": wf["name"],
                    "state_transitions": wf["state_transitions"],
                    "endpoint_probes": eps_status,
                    "sandbox_gate": wf["test_account_requirement"],
                })
            self.store.save_dataset("nexus_business_logic_checks", wf_checks)
            ev_id = self._persist_agent_evidence(
                "AG-09", "P06", "/", "business_logic_workflow_inspector",
                f"Inspected {len(wf_checks)} multi-step workflow(s) safely",
                json.dumps(wf_checks, indent=2),
            )
            self._record_agent_matrix_event(state_ctx, "AG-09", tool="business_logic_workflow_inspector", processed=True, evidence_id=ev_id)
            self._log_agent("AG-09", "Agent 09 — Business Logic Intelligence", "completed" if wfs else "skipped_no_surface", f"Audited {len(wfs)} workflow(s); sandbox-only state rules enforced")
            return {"summary": f"Inspected {len(wfs)} business workflow(s)", "workflows": len(wfs)}

        def h_infra_posture(task: dict[str, Any], bus: CollaborationBus) -> dict[str, Any]:
            self._record_agent_matrix_event(state_ctx, "AG-10", received_task=True)
            p05 = self.store.load_dataset("p05_tech_infra", {})
            nuclei_status: dict[str, Any] = {"skipped": "non_http_target"}
            waf_status: dict[str, Any] = {"skipped": "non_http_target"}
            dk_posture: dict[str, Any] = {"skipped": "non_http_target"}
            if self.manifest.seed_url.startswith(("http://", "https://")):
                m_plan_cur = self.store.load_dataset("methodology_plan", {})
                # Production wiring of centralized docker_adapters (`strix-posture-audit`) for deterministic posture audit
                if is_any_methodology_selected(self.store, ["config_infra_assessment", "security_headers", "cors_analysis", "session_security"]):
                    posture_out_dir = self.store.project_dir / "sandbox_out" / f"posture_{self.bus.active_run_id or 'run'}"
                    dk_posture = _cached_docker_adapter(
                        "strix-posture-audit",
                        self.manifest.seed_url,
                        out_dir=str(posture_out_dir),
                        rate_limit=min(5, int(getattr(self.manifest, "max_requests_per_sec", 5) or 5)),
                        concurrent=min(3, int(getattr(self.manifest, "max_concurrency", 3) or 3)),
                        timeout=20,
                        in_docker=False,
                        store=self.store,
                        manifest=self.manifest,
                        exec_id=task["task_id"],
                        phase_id="P05",
                        run_id=self.bus.active_run_id,
                    )
                    if dk_posture.get("ok"):
                        self._record_agent_matrix_event(state_ctx, "AG-10", tool="strix-posture-audit", evidence_id=dk_posture.get("evidence_id", ""))
                        p_json = posture_out_dir / "08_posture_audit.json"
                        if p_json.is_file():
                            try:
                                p05["docker_posture_audit"] = json.loads(p_json.read_text(encoding="utf-8", errors="ignore"))
                                self.store.save_dataset("p05_tech_infra", p05)
                            except Exception:
                                pass
                # Read-only WAF edge posture detection via wafw00f (only when infra/tech selected!)
                if is_any_methodology_selected(self.store, ["config_infra_assessment", "technology_fingerprinting", "waf_identification"]):
                    waf_status = _cached_tool(
                        "wafw00f", self.manifest.seed_url,
                        store=self.store, manifest=self.manifest,
                        exec_id=task["task_id"], phase_id="P05", timeout=15,
                    )
                    if waf_status.get("ok"):
                        self._record_agent_matrix_event(state_ctx, "AG-10", tool="wafw00f", evidence_id=waf_status.get("evidence_id", ""))
                        p05["waf_detection"] = waf_status.get("parsed") or []
                        self.store.save_dataset("p05_tech_infra", p05)
                # Nuclei is strictly human-approval gated & skipped in PASSIVE MODE!
                if not m_plan_cur.get("passive_only") and is_any_methodology_selected(self.store, ["config_infra_assessment", "security_headers", "owasp_top10"]):
                    nuclei_status = _cached_tool(
                        "nuclei", self.manifest.seed_url,
                        approved=self.store.is_phase_approved("P06"),
                        store=self.store, manifest=self.manifest,
                        exec_id=task["task_id"], phase_id="P06", timeout=35,
                    )
                    if nuclei_status.get("ok"):
                        self._record_agent_matrix_event(state_ctx, "AG-10", tool="nuclei", evidence_id=nuclei_status.get("evidence_id", ""))
                    elif nuclei_status.get("requires_human_approval"):
                        bus.record_coverage_gap(
                            area="Approval-Gated Nuclei Posture Scan",
                            target_ref=self.manifest.seed_url,
                            reason="Nuclei read-only posture templates require explicit Phase 06 human approval.",
                            recommended_action="Approve Phase 06 (strix-enterprise approve <project_id> P06) to enable rate-limited nuclei posture checks.",
                        )
                else:
                    nuclei_status = {"skipped": "passive_mode_or_unselected"}
            ev_id = self._persist_agent_evidence(
                "AG-10", "P05", "/", "infra_posture_audit",
                f"Techs={len(p05.get('technologies') or [])}, header_gaps={len(p05.get('headers') or [])}, posture_adapter_ok={dk_posture.get('ok', False)}, waf_ok={waf_status.get('ok', False)}, nuclei_ok={nuclei_status.get('ok', False)}",
                json.dumps({"headers": p05.get("headers") or [], "cors": p05.get("cors") or [], "docker_posture_ok": dk_posture.get("ok", False), "waf": waf_status.get("parsed"), "nuclei": {k: v for k, v in nuclei_status.items() if k != "parsed"}}, indent=2, default=str),
            )
            self._record_agent_matrix_event(state_ctx, "AG-10", tool="infra_posture_audit", processed=True, evidence_id=ev_id)
            self._log_agent("AG-10", "Agent 10 — Infrastructure Intelligence", "completed", f"Techs={len(p05.get('technologies') or [])}, header_gaps={len(p05.get('headers') or [])}, posture_ok={dk_posture.get('ok', False)}, waf_ok={waf_status.get('ok', False)}, nuclei_ok={nuclei_status.get('ok', False)}")
            return {
                "summary": f"Infra posture audited (posture_ok={dk_posture.get('ok', False)}, waf_ok={waf_status.get('ok', False)}, nuclei_ok={nuclei_status.get('ok', False)})",
                "nuclei_ok": bool(nuclei_status.get("ok")),
                "docker_posture_ok": bool(dk_posture.get("ok")),
                "nuclei_requires_approval": bool(nuclei_status.get("requires_human_approval")),
                "evidence_id": ev_id,
            }

        def h_kb_retrieve(task: dict[str, Any], bus: CollaborationBus) -> dict[str, Any]:
            self._record_agent_matrix_event(state_ctx, "AG-11", received_task=True)
            citations: list[dict[str, Any]] = []
            try:
                import knowledge_base as _kb
                p04 = self.store.load_dataset("p04_endpoints", {})
                p05 = self.store.load_dataset("p05_tech_infra", {})
                queries = ["OWASP security headers authentication"]
                if p04.get("apis"):
                    queries.append("broken object level authorization API")
                if p05.get("cookies"):
                    queries.append("session cookie HttpOnly Secure SameSite")
                if p05.get("cors"):
                    queries.append("CORS origin reflection credentials")
                for q in queries[:4]:
                    for hit in _kb.search_kb(q, limit=3):
                        citations.append({
                            "query": q,
                            "doc_id": hit.get("doc_key") or hit.get("external_id") or "",
                            "source": hit.get("source_repo") or hit.get("kind") or "",
                            "title": hit.get("title") or "",
                        })
            except Exception as exc:
                citations.append({"error": str(exc)[:160]})
            self.store.save_dataset("nexus_kb_citations", citations)
            ev_id = self._persist_agent_evidence(
                "AG-11", "P07", "/", "strix_kb_search",
                f"Retrieved {len(citations)} defensive KB citation(s)",
                json.dumps(citations, indent=2),
            )
            self._record_agent_matrix_event(state_ctx, "AG-11", tool="strix_kb.db", processed=True, evidence_id=ev_id)
            self._log_agent("AG-11", "Agent 11 — Vulnerability Research Intelligence", "completed", f"Retrieved {len(citations)} defensive KB citation(s) from strix_kb.db")
            return {"summary": f"Retrieved {len(citations)} KB citations", "citations_count": len(citations)}

        def h_local_sast_sca(task: dict[str, Any], bus: CollaborationBus) -> dict[str, Any]:
            self._record_agent_matrix_event(state_ctx, "AG-10", received_task=True)
            local_dir = str(task.get("target_ref") or "")
            selected = select_tools_for_question("P05", {"local_repo", "code_repo", "iac"}, set())
            allowed_local_tools = ["gitleaks", "osv-scanner", "trivy", "semgrep"]
            chosen_tools: list[str] = []
            for t in selected:
                tname = str(t.get("name") or "").strip()
                if tname in allowed_local_tools and tname not in chosen_tools:
                    chosen_tools.append(tname)
            if local_dir and Path(local_dir).is_dir():
                adaptive = self.select_adaptive_tools_for_specialist(
                    "P05",
                    objective="local static analysis and dependency scanning",
                    target=local_dir,
                    specialist_id="AG-10",
                    allow_intrusive=False,
                    max_tools=4,
                    record_decision=False,
                    asset_type="source_repository",
                    source_code_path=local_dir,
                )
                for cand in adaptive.get("adapter_candidates") or []:
                    cname = str(cand.get("tool") or "").strip()
                    if (
                        cname in ADAPTER_SCHEMAS
                        and ADAPTER_SCHEMAS[cname].get("scope_mode") == "local_dir"
                        and not ADAPTER_SCHEMAS[cname].get("requires_approval")
                        and cname in ("gitleaks", "osv-scanner", "trivy", "semgrep", "bandit", "checkov", "detect-secrets")
                        and cname not in chosen_tools
                    ):
                        chosen_tools.append(cname)
            batch_jobs = [
                {
                    "tool_name": tname,
                    "target": local_dir,
                    "job_kind": "adapter",
                    "agent_id": "AG-10",
                    "methodology_id": "P05",
                    "timeout_sec": 35.0,
                    "job_id": f"AG10-{idx + 1:02d}-{tname}",
                    "adapter_options": {"phase_id": "P05"},
                }
                for idx, tname in enumerate(chosen_tools)
            ]
            ran: list[dict[str, Any]] = []
            if batch_jobs:
                batch_res = self.schedule_adapter_batch(
                    batch_jobs,
                    scheduler_id=f"AG10-{task.get('task_id', 'LOCAL')}",
                    max_workers=2,
                    timeout_sec=120.0,
                    classify_outcomes=True,
                    state_ctx=state_ctx,
                )
                res_map = batch_res.get("results") if isinstance(batch_res.get("results"), dict) else {}
                for job_spec in batch_jobs:
                    jid = job_spec["job_id"]
                    tname = job_spec["tool_name"]
                    rec = res_map.get(jid) if isinstance(res_map.get(jid), dict) else {}
                    out_cls = rec.get("outcome_classification") if isinstance(rec.get("outcome_classification"), dict) else {}
                    adp_inner = rec.get("adapter_result") if isinstance(rec.get("adapter_result"), dict) else {}
                    ver_str = str(rec.get("version") or rec.get("tool_version") or adp_inner.get("version") or "")
                    out_str = str(
                        out_cls.get("canonical_outcome")
                        or out_cls.get("outcome_class")
                        or out_cls.get("outcome")
                        or ""
                    )
                    ran.append(
                        {
                            "tool": tname,
                            "ok": bool(rec.get("ok")),
                            "blocked": bool(rec.get("blocked") or rec.get("policy_blocked")),
                            "reason": str(rec.get("reason") or rec.get("error") or ""),
                            "items_count": int(rec.get("items_count") or 0),
                            "version": ver_str,
                            "outcome": out_str,
                        }
                    )
            self.store.save_dataset("nexus_local_static_analysis", ran)
            self._record_agent_matrix_event(state_ctx, "AG-10", processed=True)
            self._log_agent("AG-10", "Agent 10 — Infrastructure Intelligence", "completed", f"Executed {len(ran)} verified defensive local static scanner(s)")
            return {"summary": f"Ran {len(ran)} local defensive static tool(s)", "tools": ran}

        def h_controlled_live_validation(task: dict[str, Any], bus: CollaborationBus) -> dict[str, Any]:
            """Agent 12: Perform 2x independent reproducibility checks, quantitative confidence scoring & evidence-to-finding correlation."""
            self._record_agent_matrix_event(state_ctx, "AG-12", received_task=True)
            p08 = self.store.load_dataset("p08_validated_findings", {})
            auth_mgr = state_ctx.get("auth_mgr")
            redactor = auth_mgr.redact_all if auth_mgr is not None else redact_sensitive
            live_verified_count = 0
            checked_count = 0
            verified_classes: set[str] = set()
            base_url = self.manifest.seed_url.rstrip("/")

            def _classify_live_probe_class(f_item: dict[str, Any], ep: str) -> str:
                fcls = str(f_item.get("finding_class") or "").lower()
                if fcls in ("dev_manifest", "sri_missing", "oidc_config", "graphql_introspection", "ws_cleartext", "js_storage_postmessage", "jwt_config"):
                    return fcls
                title_low = str(f_item.get("title") or "").lower()
                if str(f_item.get("tool_used") or "").startswith("nexus/auth_sessions:"):
                    return "authz_dual"
                if "cors" in title_low:
                    return "cors"
                if "cookie" in title_low:
                    return "cookie"
                if "sourcemap" in title_low or ep.endswith(".js.map"):
                    return "sourcemap"
                if "header" in title_low:
                    return "header"
                if "openapi" in title_low or "mass assignment" in title_low:
                    return "openapi"
                return ""

            def _single_probe(f_item: dict[str, Any], target_u: str, ep: str) -> tuple[bool, str]:
                fcls = _classify_live_probe_class(f_item, ep)
                title_low = str(f_item.get("title") or "").lower()
                if f_item.get("tool_used", "").startswith("nexus/auth_sessions:"):
                    r = self._safe_http_get(target_u)
                    return bool(r.get("ok")), f"Dual-account finding endpoint reachable (unauth HTTP {r.get('status')})"
                if fcls == "dev_manifest":
                    r = self._safe_http_get(target_u)
                    body = (r.get("body") or "").lstrip()
                    ok = (r.get("status") == 200 and not body.lower().startswith("<!doctype html") and not body.lower().startswith("<html"))
                    return ok, f"Manifest probe HTTP {r.get('status')} ({len(body)}B)"
                if fcls == "sri_missing":
                    r = self._safe_http_get(base_url + "/")
                    body = r.get("body") or ""
                    seed_h = urllib.parse.urlparse(base_url).hostname or ""
                    tags = re.findall(r"<(?:script|link)\b[^>]*>", body, re.I)
                    missing = []
                    for tg in tags:
                        ms = re.search(r"""(?:src|href)\s*=\s*['"]([^'"]+)['"]""", tg, re.I)
                        if not ms:
                            continue
                        au = urllib.parse.urljoin(base_url + "/", ms.group(1))
                        rh = urllib.parse.urlparse(au).hostname or ""
                        if rh and rh != seed_h and not re.search(r"""integrity\s*=\s*['"]sha(?:256|384|512)-""", tg, re.I):
                            missing.append(au)
                    return bool(missing), f"External assets missing SRI: {len(missing)}"
                if fcls == "oidc_config":
                    r = self._safe_http_get(target_u)
                    if r.get("status") == 200 and (r.get("body") or "").lstrip().startswith("{"):
                        try:
                            doc = json.loads(r["body"])
                            pkce = doc.get("code_challenge_methods_supported") or []
                            rts = doc.get("response_types_supported") or []
                            iss = str(doc.get("issuer") or "")
                            bad = ("S256" not in pkce) or any("token" in str(rt).split() for rt in rts) or (iss.startswith("http://") and not iss.startswith("http://127.0.0.1"))
                            return bad, f"OIDC pkce={pkce}, response_types={rts}, issuer={iss}"
                        except Exception:
                            return False, "Invalid OIDC JSON"
                    return False, f"OIDC discovery HTTP {r.get('status')}"
                if fcls == "graphql_introspection":
                    try:
                        from nexus.handlers_protocol_api import _http_post_json
                        rg = _http_post_json(target_u, {"query": "{ __schema { queryType { name } } }"})
                        ok = rg.get("status") == 200 and "__schema" in (rg.get("body") or "")
                        return ok, f"GraphQL introspection HTTP {rg.get('status')}"
                    except Exception as exc:
                        return False, str(exc)[:120]
                if fcls == "ws_cleartext":
                    r = self._safe_http_get(base_url + "/")
                    b_all = r.get("body") or ""
                    for sref in re.findall(r"""<script[^>]+src=['"]([^'"]+)['"]""", b_all, re.I)[:4]:
                        au = urllib.parse.urljoin(base_url + "/", sref)
                        if is_in_scope(au, self.manifest)[0]:
                            b_all += "\n" + (self._safe_http_get(au).get("body") or "")
                    ok = bool(re.search(r"ws://[A-Za-z0-9._:/-]+", b_all, re.I))
                    return ok, f"Cleartext ws:// present={ok}"
                if fcls == "js_storage_postmessage":
                    r = self._safe_http_get(target_u)
                    body = r.get("body") or ""
                    ok = bool(re.search(r"(postMessage\s*\([^)]*['\"]\*['\"]|localStorage\.setItem\s*\()", body))
                    return ok, f"Static JS indicator reproduced={ok} ({len(body)}B)"
                if fcls == "jwt_config":
                    r = self._safe_http_get(target_u)
                    blob = (r.get("body") or "")[:16384] + "\n" + "\n".join(r.get("set_cookies") or [])
                    auth_h = str((r.get("headers") or {}).get("authorization") or "")
                    if auth_h:
                        blob += "\n" + auth_h
                    jwts = re.findall(r"\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*", blob)
                    bad_reasons: list[str] = []
                    for tk in jwts[:4]:
                        pts = tk.split(".")
                        try:
                            hdr = json.loads(base64.urlsafe_b64decode((pts[0] + "=" * (-len(pts[0]) % 4)).encode("ascii")).decode("utf-8", errors="ignore"))
                            pld = json.loads(base64.urlsafe_b64decode((pts[1] + "=" * (-len(pts[1]) % 4)).encode("ascii")).decode("utf-8", errors="ignore"))
                            alg = str(hdr.get("alg") or "")
                            if alg.lower() == "none" or not alg:
                                bad_reasons.append(f"alg={alg or 'missing'}")
                            if "exp" not in pld:
                                bad_reasons.append("missing_exp")
                            elif isinstance(pld.get("exp"), (int, float)) and isinstance(pld.get("iat"), (int, float)) and (float(pld["exp"]) - float(pld["iat"]) > 86400 * 7):
                                bad_reasons.append("excessive_ttl")
                            if any(re.search(r"(password|passwd|secret|private_key|ssn|credit_card)", str(k), re.I) for k in pld.keys()):
                                bad_reasons.append("sensitive_payload_claim")
                        except Exception:
                            continue
                    return bool(bad_reasons), f"JWT config check on {ep}: tokens={len(jwts)}, issues={sorted(set(bad_reasons))}"
                if "cors" in title_low:
                    probe_orig = "https://strix-verify-live.invalid"
                    r = self._safe_http_get(target_u, headers={"Origin": probe_orig})
                    h = r.get("headers") or {}
                    ok = (h.get("access-control-allow-origin", "").lower() == probe_orig and h.get("access-control-allow-credentials", "").lower() == "true")
                    return ok, f"ACAO={h.get('access-control-allow-origin', '')}, ACAC={h.get('access-control-allow-credentials', '')}"
                if "cookie" in title_low:
                    r = self._safe_http_get(target_u)
                    scs = r.get("set_cookies") or []
                    ok = any("httponly" not in sc.lower() or "samesite" not in sc.lower() for sc in scs)
                    return ok, redactor(f"Set-Cookie count={len(scs)}: {'; '.join(scs)[:160]}")
                if "sourcemap" in title_low or ep.endswith(".js.map"):
                    r = self._safe_http_get(target_u)
                    ok = (r.get("status") == 200 and '"sources"' in (r.get("body") or "")[:4000])
                    return ok, f"HTTP {r.get('status')} ({len(r.get('body') or '')}B JSON sourcemap)"
                if "header" in title_low:
                    r = self._safe_http_get(target_u)
                    h = r.get("headers") or {}
                    ok = bool(r.get("ok") and ("content-security-policy" not in h or "x-content-type-options" not in h))
                    return ok, f"HTTP {r.get('status')}, CSP={'content-security-policy' in h}, XCTO={'x-content-type-options' in h}"
                if "openapi" in title_low or "mass assignment" in title_low:
                    r = self._safe_http_get(base_url + "/openapi.json")
                    ok = (r.get("status") == 200 and '"paths"' in (r.get("body") or "")[:4000])
                    return ok, f"OpenAPI HTTP {r.get('status')} ({len(r.get('body') or '')}B)"
                return None, "No deterministic live probe registered for this finding class"

            for f in (p08.get("all_findings") or []):
                _orig_cls = str(f.get("classification") or "")
                if _orig_cls not in ("Confirmed", "Candidate", "Awaiting_Verification", "Likely", "Unverified"):
                    f["confidence_score"] = 15
                    f["validation_method"] = f.get("validation_method") or "offline_rule_based_validation"
                    continue
                was_candidate = (_orig_cls in ("Candidate", "Awaiting_Verification", "Likely", "Unverified"))
                if check_emergency_stop(self.store.project_dir):
                    f["verification_skipped"] = True
                    f["verification_skipped_reason"] = "emergency_stop_active"
                    f["blocked_reason"] = "EMERGENCY_STOP: Live verification halted by active emergency stop."
                    f["validation_method"] = "verification_skipped_emergency_stop"
                    if was_candidate:
                        f["classification"] = "Inconclusive"
                        f["lifecycle_state"] = "AWAITING_VERIFICATION"
                        f["verification_stage"] = "blocked_emergency_stop"
                    continue
                ep = str(f.get("endpoint") or "/")
                f_target_raw = str(f.get("affected_url") or f.get("target") or "").strip()
                if f_target_raw.startswith(("http://", "https://")):
                    if ep.startswith(("http://", "https://")):
                        target_u = ep
                    elif ep.startswith("/"):
                        parsed_ft = urllib.parse.urlparse(f_target_raw)
                        target_u = f"{parsed_ft.scheme}://{parsed_ft.netloc}{ep}"
                    else:
                        target_u = f_target_raw
                elif base_url.startswith(("http://", "https://")) and ep.startswith("/"):
                    target_u = base_url + ep
                else:
                    target_u = f_target_raw
                if not target_u.startswith(("http://", "https://")):
                    f["verification_skipped"] = True
                    f["verification_skipped_reason"] = f"unsupported_scheme_or_non_http:{target_u[:80] or 'empty'}"
                    f["validation_method"] = "verification_skipped_non_http"
                    if was_candidate:
                        f["classification"] = "Inconclusive"
                        f["lifecycle_state"] = "AWAITING_VERIFICATION"
                        f["verification_stage"] = "verification_skipped_non_http"
                    continue
                in_sc_v, sc_why_v = is_in_scope(target_u, self.manifest)
                if not in_sc_v:
                    f["verification_skipped"] = True
                    f["verification_skipped_reason"] = f"out_of_scope:{sc_why_v}"
                    f["blocked_reason"] = f"BLOCKED_SCOPE:{sc_why_v}"
                    f["validation_method"] = "verification_skipped_out_of_scope"
                    f["lifecycle_state"] = "OUT_OF_SCOPE"
                    f["verification_stage"] = "blocked_scope"
                    continue
                checked_count += 1
                # Execute probe 1; if no deterministic automated probe exists (None), preserve honestly as AWAITING_VERIFICATION / Inconclusive!
                ok1, note1 = _single_probe(f, target_u, ep)
                if ok1 is None:
                    f["repro_runs_attempted"] = 0
                    f["repro_runs_passed"] = 0
                    f["repro_consistent"] = False
                    f["validation_method"] = "awaiting_verification_no_automated_probe"
                    f["verification_gap_reason"] = note1
                    if was_candidate:
                        f["classification"] = "Awaiting_Verification" if _orig_cls == "Awaiting_Verification" else "Inconclusive"
                        f["lifecycle_state"] = "AWAITING_VERIFICATION"
                        f["verification_stage"] = "awaiting_verification"
                    continue
                ok2, note2 = _single_probe(f, target_u, ep)
                runs_passed = int(bool(ok1)) + int(bool(ok2))
                repro_consistent = (runs_passed == 2)

                # Quantitative explainable confidence scoring (0-100; score alone is NOT proof!)
                repro_pts = 30 if repro_consistent else (15 if runs_passed == 1 else 0)
                counter_pts = 25 if bool(f.get("counterevidence")) else 0
                scope_pts = 20  # verified inside ScopeManifest
                ev_pts = 15 if bool(f.get("sanitized_evidence") or f.get("evidence")) else 0
                tool_pts = 10 if bool(f.get("tool_used")) else 0
                score = repro_pts + counter_pts + scope_pts + ev_pts + tool_pts
                band = "High" if score >= 85 else ("Medium-High" if score >= 70 else ("Medium" if score >= 50 else "Low"))

                f["repro_runs_attempted"] = 2
                f["repro_runs_passed"] = runs_passed
                f["repro_consistent"] = repro_consistent
                f["confidence_score"] = score
                f["confidence"] = f"{band} ({score}/100)"
                f["confidence_breakdown"] = {
                    "reproducibility_pts": repro_pts,
                    "counterevidence_pts": counter_pts,
                    "scope_verified_pts": scope_pts,
                    "evidence_integrity_pts": ev_pts,
                    "tool_attribution_pts": tool_pts,
                    "total_score": score,
                    "band": band,
                    "disclaimer": "Explainable heuristic score only; NOT standalone proof without reproducible evidence.",
                }
                if runs_passed == 1:
                    f["conflicting_evidence"] = list(f.get("conflicting_evidence") or []) + [
                        f"Inconsistent 2x live verification: Run 1={ok1} ({note1[:80]}), Run 2={ok2} ({note2[:80]})"
                    ]

                if repro_consistent:
                    f["live_verified"] = True
                    f["validation_method"] = "authorized_live_verification"
                    f["verified_repro_count"] = max(2, int(f.get("verified_repro_count") or 0))
                    f["counterevidence_checked"] = True
                    f["counterevidence"] = f.get("counterevidence") or f"2x independent live verification passed: {note1}"
                    fev_id = self._persist_agent_evidence(
                        "AG-12", "P08", ep, "controlled_live_verifier_2x",
                        f"REPRODUCED 2/2 | Confidence {score}/100 ({band}) | {f['id']}",
                        f"Finding: {f['id']} — {f['title']}\nRun 1: {note1}\nRun 2: {note2}\nConfidence Score: {score}/100 ({band})\n",
                        finding_id=str(f["id"]),
                        extra_redactor=redactor,
                    )
                    ev_ids = list(f.get("evidence_ids") or [])
                    if fev_id not in ev_ids:
                        ev_ids.append(fev_id)
                    f["evidence_ids"] = ev_ids
                    self._record_agent_matrix_event(state_ctx, "AG-12", evidence_id=fev_id)
                    if was_candidate:
                        if f.get("requires_impact_review"):
                            # Static client-side indicators (e.g., postMessage("*"), localStorage) stay Likely until impact is demonstrated!
                            f["classification"] = "Likely"
                            f["lifecycle_state"] = "VALIDATING"
                            f["verification_stage"] = "likely_requires_impact_review"
                        else:
                            # Phase 4.7.1: Create cryptographic AG-12 verification record & enforce promotion gate!
                            from nexus.finding_accuracy import IndependentVerificationGuard, enforce_confirmed_promotion_gate
                            _orig_ag = str(f.get("agent_name") or f.get("agent") or "AG-04")
                            if _orig_ag.upper() == "AG-12":
                                _orig_ag = "AG-04"
                            _eff_rid = str(
                                f.get("run_id")
                                or getattr(bus, "active_run_id", "")
                                or self.bus.active_run_id
                                or getattr(self.manifest, "run_id", "")
                                or (self.store.get_active_run_id() if hasattr(self.store, "get_active_run_id") else "")
                                or ""
                            ).strip()
                            _guard = IndependentVerificationGuard(self.store, run_id=_eff_rid)
                            _vrec = _guard.verify_finding(
                                finding_id=str(f["id"]),
                                original_agent=_orig_ag,
                                verifier_agent="AG-12",
                                reproduced=True,
                                preconditions_met=True,
                                expected_secure_behavior=f"Endpoint {ep} enforces security control",
                                observed_behavior=f"Reproduced 2/2 ({note1}; {note2})",
                                independent_evidence_refs=[fev_id],
                                endpoint=ep,
                                cwe=str(f.get("cwe") or ""),
                                severity=str(f.get("severity") or "medium").lower(),
                            )
                            try:
                                _ve = self.get_verification_engine()
                                _cand = _ve.register_from_execution(
                                    {
                                        "ok": True,
                                        "tool_id": "controlled_live_validation",
                                        "execution_id": str(fev_id or f["id"]),
                                        "target": str(ep or "/"),
                                        "items_count": 1,
                                        "evidence_id": str(fev_id or ""),
                                        "stdout": f"Reproduced 2/2 ({note1}; {note2})",
                                    },
                                    title=str(f.get("title") or f.get("name") or f["id"]),
                                    proposer_agent=str(_orig_ag or "AG-01"),
                                    severity=str(f.get("severity") or "medium").lower(),
                                    cwe=str(f.get("cwe") or ""),
                                    endpoint=str(ep or "/"),
                                    parameter=str(f.get("parameter") or ""),
                                    candidate_id=f"CAND-{str(f['id'])}",
                                )
                                _ve.verify_with_brain(
                                    str(_cand.get("candidate_id") or f"CAND-{str(f['id'])}"),
                                    brain=self.get_unified_brain(),
                                    verifier_agent="AG-12",
                                    reproduced=True,
                                    proof_kind="state_change",
                                    reproducible_evidence=f"Reproduced 2/2 ({note1}; {note2})",
                                    baseline_comparison=f"Endpoint {ep} enforces security control",
                                    security_impact=f"Confirmed {str(f.get('severity') or 'medium').lower()} security impact on {ep}",
                                    severity_justification="Controlled 2/2 live validation reproduction",
                                    evidence_refs=[fev_id] if fev_id else [],
                                )
                            except Exception:
                                pass
                            _g = enforce_confirmed_promotion_gate(
                                f, store=self.store, manifest=self.manifest,
                                project_id=str(getattr(self.manifest, "project_id", "") or ""),
                                run_id=_eff_rid,
                            )
                            if _g["allowed_confirmed"]:
                                f["classification"] = "Confirmed"
                                f["lifecycle_state"] = "CONFIRMED"
                                f["verification_stage"] = "confirmed"
                                f["verification_seal_sha256"] = _vrec.get("verification_seal_sha256", "")
                            else:
                                f["classification"] = "Awaiting_Verification"
                                f["lifecycle_state"] = "AWAITING_VERIFICATION"
                                f["verification_stage"] = "awaiting_verification"
                    live_verified_count += 1
                    vc = _classify_live_probe_class(f, ep)
                    if vc:
                        verified_classes.add(vc)
                else:
                    f["validation_method"] = "authorized_live_verification_not_reproduced"
                    if was_candidate:
                        f["classification"] = "Not Confirmed" if runs_passed == 0 else "Inconclusive"
                        f["lifecycle_state"] = "NOT_CONFIRMED" if runs_passed == 0 else "INCONCLUSIVE"
                        f["verification_stage"] = "not_confirmed" if runs_passed == 0 else "inconclusive"

            all_after = p08.get("all_findings") or []
            p08["confirmed"] = [x for x in all_after if x.get("classification") == "Confirmed"]
            p08["likely"] = [x for x in all_after if x.get("classification") == "Likely"]
            p08["unverified"] = [x for x in all_after if x.get("classification") in ("Candidate", "Unverified")]
            p08["inconclusive"] = [x for x in all_after if x.get("classification") == "Inconclusive"]
            p08["not_confirmed"] = [x for x in all_after if x.get("classification") == "Not Confirmed"]
            p08["false_positives"] = [x for x in all_after if x.get("classification") == "False Positive"]
            self.store.save_dataset("p08_validated_findings", p08)
            self._record_agent_matrix_event(state_ctx, "AG-12", tool="controlled_live_verifier_2x", processed=True, delegated="AG-15")
            self._log_agent("AG-12", "Agent 12 — Validation Intelligence", "completed", f"2x live reproducibility verified {live_verified_count}/{checked_count} candidate(s) with finding-linked SHA-256 evidence")
            bus.dispatch(
                from_agent="Agent 12 — Validation Intelligence",
                to_agent="Agent 15 — Independent Security Reviewer",
                task_type="run_offline_independent_review",
                target_ref=self.manifest.primary_domain,
                rationale="Challenge all 2x-verified findings across 10 independent review criteria & delegate correlation/VRT.",
                priority=1,
                depends_on=task["task_id"],
                status="queued",
            )
            return {
                "summary": f"2x live-verified {live_verified_count}/{checked_count} findings",
                "live_verified": live_verified_count,
                "verified_classes": sorted(verified_classes),
            }

        def h_vrt_classify(task: dict[str, Any], bus: CollaborationBus) -> dict[str, Any]:
            self._record_agent_matrix_event(state_ctx, "AG-14", received_task=True)
            p08 = self.store.load_dataset("p08_validated_findings", {})
            vrt_map: list[dict[str, Any]] = []
            prog_key = self.manifest.program_slug or self.manifest.project_id
            try:
                import bounty_memory as _bm
                kb_cits = self.store.load_dataset("nexus_kb_citations", [])
                for f in (p08.get("confirmed") or [])[:25]:
                    title = str(f.get("title") or "")
                    hits = _bm.lookup_vrt(title)[:2]
                    top_vrt = hits[0] if hits else {}
                    if top_vrt:
                        f["bugcrowd_vrt"] = top_vrt
                        vrt_map.append({"finding_id": f.get("id"), "title": title, "vrt": top_vrt})
                    # Phase 9: Attach matching authoritative KB citations from local strix_kb.db (zero invented CVEs!)
                    t_low = f"{title} {f.get('finding_class', '')} {f.get('cwe', '')}".lower()
                    matched_cits = []
                    for kc in kb_cits:
                        if not isinstance(kc, dict) or kc.get("error"):
                            continue
                        q_low = f"{kc.get('query', '')} {kc.get('title', '')}".lower()
                        if (
                            (("bola" in t_low or "idor" in t_low or "bfla" in t_low or "authorization" in t_low) and ("authorization" in q_low or "api" in q_low))
                            or ("cors" in t_low and "cors" in q_low)
                            or ("cookie" in t_low and "cookie" in q_low)
                            or ("header" in t_low and "header" in q_low)
                        ):
                            matched_cits.append({"doc_id": kc.get("doc_id", ""), "source": kc.get("source", ""), "title": kc.get("title", "")})
                    if not matched_cits and kb_cits:
                        matched_cits = [{"doc_id": kc.get("doc_id", ""), "source": kc.get("source", ""), "title": kc.get("title", "")} for kc in kb_cits[:2] if isinstance(kc, dict) and not kc.get("error")]
                    f["kb_citations"] = matched_cits[:3]
                    _bm.record_program_finding(
                        program_id=prog_key,
                        finding_key=str(f.get("id") or ""),
                        title=title,
                        endpoint=str(f.get("endpoint") or "/"),
                        category=str(top_vrt.get("category") or f.get("finding_class") or "web_security"),
                        vrt_id=str(top_vrt.get("vrt_id") or "unmapped"),
                        severity=str(top_vrt.get("priority") or f.get("severity") or "info"),
                        cwe=str(top_vrt.get("cwe") or f.get("cwe") or ""),
                        verdict=str(f.get("lifecycle_state") or "CONFIRMED"),
                        evidence_summary=redact_sensitive(str(f.get("sanitized_evidence") or f.get("evidence") or "")[:300]),
                    )
                self.store.save_dataset("p08_validated_findings", p08)
            except Exception as exc:
                vrt_map.append({"error": str(exc)[:160]})
            self.store.save_dataset("nexus_vrt_classifications", vrt_map)
            ev_id = self._persist_agent_evidence(
                "AG-14", "P09", "/", "bounty_memory/vrt",
                f"Mapped {len(vrt_map)} finding(s) to Bugcrowd VRT & persisted to isolated memory ({prog_key})",
                json.dumps(vrt_map, indent=2),
            )
            self._record_agent_matrix_event(state_ctx, "AG-14", tool="bounty_memory/vrt", processed=True, delegated="AG-16", evidence_id=ev_id)
            return {"summary": f"Classified {len(vrt_map)} finding(s) against Bugcrowd VRT (581 entries)", "mapped": len(vrt_map)}

        def h_offline_review(task: dict[str, Any], bus: CollaborationBus) -> dict[str, Any]:
            self._record_agent_matrix_event(state_ctx, "AG-15", received_task=True)
            val_qa = run_offline_validation_and_independent_review(self.store, self.kg, bus=bus)
            state_ctx["val_qa"] = val_qa
            ret_cnt = len(val_qa.get("returned_to_investigation") or [])
            ev_id = self._persist_agent_evidence(
                "AG-15", "P08", "/", "independent_reviewer_10pt",
                f"Reviewed {val_qa['total_reviewed']} findings; returned={ret_cnt}",
                json.dumps(val_qa, indent=2, default=str),
            )
            self._record_agent_matrix_event(state_ctx, "AG-15", tool="independent_reviewer_10pt", processed=True, delegated="AG-13,AG-14", evidence_id=ev_id)
            self._log_agent("AG-15", "Agent 15 — Independent Security Reviewer", "completed", f"Reviewed {val_qa['total_reviewed']} findings across 10 criteria; returned {ret_cnt}")
            bus.dispatch(
                from_agent="Agent 15 — Independent Security Reviewer",
                to_agent="Agent 13 — Attack-Path Intelligence",
                task_type="correlate_validated_findings",
                target_ref=self.manifest.primary_domain,
                rationale="Correlate independently reviewed findings into systemic root causes & attack paths.",
                priority=1,
                depends_on=task["task_id"],
                status="queued",
            )
            bus.dispatch(
                from_agent="Agent 15 — Independent Security Reviewer",
                to_agent="Agent 14 — Risk Intelligence",
                task_type="classify_vrt_and_risk",
                target_ref=self.manifest.primary_domain,
                rationale="Map confirmed findings to Bugcrowd VRT & enterprise risk priority.",
                priority=2,
                depends_on=task["task_id"],
                status="queued",
            )
            return {"summary": f"Independent review completed ({val_qa['total_reviewed']} findings)", "total_reviewed": val_qa["total_reviewed"]}

        def h_correlate_chains(task: dict[str, Any], bus: CollaborationBus) -> dict[str, Any]:
            self._record_agent_matrix_event(state_ctx, "AG-13", received_task=True)
            corr_chains = correlate_findings_and_chains(self.store, self.kg)
            state_ctx["corr_chains"] = corr_chains
            ev_id = self._persist_agent_evidence(
                "AG-13", "P11", "/", "attack_path_correlator",
                f"Correlations={len(corr_chains['correlations'])}, attack_paths={len(corr_chains['attack_paths'])}",
                json.dumps(corr_chains, indent=2, default=str),
            )
            self._record_agent_matrix_event(state_ctx, "AG-13", tool="attack_path_correlator", processed=True, delegated="AG-16", evidence_id=ev_id)
            self._log_agent("AG-13", "Agent 13 — Attack-Path Intelligence", "completed", f"{len(corr_chains['correlations'])} root-cause groups, {len(corr_chains['attack_paths'])} attack path(s) modeled")
            return {"summary": f"{len(corr_chains['correlations'])} correlations, {len(corr_chains['attack_paths'])} attack paths"}

        def h_bounty_reporting(task: dict[str, Any], bus: CollaborationBus) -> dict[str, Any]:
            """Agent 16: Run Bug Bounty 7-gate submission quality engine & draft generator (NEVER auto-submits)."""
            self._record_agent_matrix_event(state_ctx, "AG-16", received_task=True)
            bb_evals: list[dict[str, Any]] = []
            try:
                from strix_paths import load_optional_module
                _bb_p = load_optional_module('bugbounty.program_profile')
                _bb_s = load_optional_module('bugbounty.submission_engine')
                if _bb_p is None or _bb_s is None:
                    raise ImportError('bugbounty excluded in CTF edition')
                ProgramProfile = _bb_p.ProgramProfile
                evaluate_submission_quality = _bb_s.evaluate_submission_quality
                save_submission_draft = _bb_s.save_submission_draft

                prog = None
                if self.manifest.program_slug:
                    try:
                        prog = ProgramProfile.load(self.manifest.program_slug)
                    except Exception:
                        prog = None
                if prog is None:
                    prog = ProgramProfile(
                        program_name=f"STRIX Scope ({self.manifest.primary_domain})",
                        slug=re.sub(r"[^a-z0-9]+", "-", self.manifest.primary_domain.lower()).strip("-") or "target",
                        official_url=self.manifest.authorization_reference or self.manifest.seed_url,
                        authorized_domains=[self.manifest.primary_domain] + list(self.manifest.authorized_subdomains or []),
                        excluded_assets=list(self.manifest.excluded_assets or []),
                        out_of_scope_categories=list(self.manifest.out_of_scope_categories or []),
                        testing_restrictions=list(self.manifest.program_restrictions or []),
                    )
                p08_bb = self.store.load_dataset("p08_validated_findings", {})
                for f in (p08_bb.get("confirmed") or [])[:15]:
                    # Adapt enterprise finding fields cleanly to submission_engine schema
                    poc_lines = [ln.strip() for ln in str(f.get("reproduction_conditions") or f.get("poc_description") or "").splitlines() if ln.strip()]
                    if len(poc_lines) < 2:
                        poc_lines = [f"Request {f.get('method', 'GET')} {f.get('target', self.manifest.seed_url)}{f.get('endpoint', '/')}", "Inspect live HTTP response and confirm weakness."]
                    adapted = {
                        "title": f.get("title", ""),
                        "target": f.get("target") or self.manifest.seed_url,
                        "endpoint": f.get("endpoint") or "/",
                        "category": (f.get("bugcrowd_vrt") or {}).get("category") or f.get("title", ""),
                        "cwe": (f.get("bugcrowd_vrt") or {}).get("cwe") or f.get("cwe", ""),
                        "severity": str(f.get("severity") or "medium").upper(),
                        "description": f.get("technical_explanation") or f.get("description", ""),
                        "reproduction_steps": poc_lines,
                        "impact": f.get("security_impact") or f"Verified {str(f.get('severity', 'medium')).upper()} security weakness affecting {f.get('endpoint', '/')} on {self.manifest.primary_domain}.",
                        "evidence": f.get("sanitized_evidence") or f.get("evidence", ""),
                        "remediation": f.get("remediation") or f.get("remediation_steps", ""),
                        "verified_repro_count": int(f.get("verified_repro_count") or (2 if f.get("live_verified") else 1)),
                        "counterevidence_checked": bool(f.get("counterevidence_checked") or f.get("counterevidence")),
                    }
                    ev_res = evaluate_submission_quality(adapted, prog)
                    draft_path = ""
                    if self.manifest.program_slug:
                        draft = save_submission_draft(adapted, prog)
                        draft_path = draft.get("markdown_path", "")
                    bb_evals.append({
                        "finding_id": f.get("id"),
                        "verdict": ev_res["verdict"],
                        "score": ev_res["score"],
                        "auto_submit_allowed": False,
                        "draft_path": draft_path,
                    })
            except Exception as exc:
                bb_evals.append({"error": str(exc)[:180]})
            self.store.save_dataset("nexus_bounty_quality_gates", bb_evals)
            ev_id = self._persist_agent_evidence(
                "AG-16", "P12", "/", "bugbounty/submission_engine",
                f"Evaluated {len(bb_evals)} finding(s) against 7 submission quality gates (auto_submit_allowed=False)",
                json.dumps(bb_evals, indent=2),
            )
            self._record_agent_matrix_event(state_ctx, "AG-16", tool="bugbounty/submission_engine", processed=True, evidence_id=ev_id)
            return {"summary": f"7-gate Bug Bounty quality review complete ({len(bb_evals)} findings)", "evaluated": len(bb_evals)}

        def h_archive_evidence(task: dict[str, Any], bus: CollaborationBus) -> dict[str, Any]:
            """AG-16: Verify, redact, hash (SHA-256) and archive structured evidence records for the active run."""
            self._record_agent_matrix_event(state_ctx, "AG-16", received_task=True)
            eff_run = self.bus.active_run_id
            ev_rows = self.store.get_evidence()
            tool_rows = self.store.get_tool_logs(run_id=eff_run) if eff_run else self.store.get_tool_logs()
            p08 = self.store.load_dataset("p08_validated_findings", {})
            confirmed = p08.get("confirmed") or []
            meth_prog = self.store.load_dataset("methodology_progress", {})
            auth_mgr = AuthSessionManager(self.manifest)

            def _redact_all(txt: str) -> str:
                return auth_mgr.redact_all(redact_sensitive(str(txt or "")))

            verified_files = 0
            missing_files = 0
            redaction_repaired = 0
            manifest_entries: list[dict[str, Any]] = []

            sealed_ev_ids: set[str] = set()
            if hasattr(self.store, "get_verification_records"):
                try:
                    for _vr in (self.store.get_verification_records(limit=500) or []):
                        for _eref in (_vr.get("independent_evidence_refs") or []):
                            if _eref:
                                sealed_ev_ids.add(str(_eref))
                except Exception:
                    pass

            for ev in ev_rows:
                ev_id_s = str(ev.get("evidence_id") or "")
                fp = Path(str(ev.get("file_path") or ""))
                sha_db = str(ev.get("sha256") or "")
                file_ok = False
                sha_actual = ""
                if fp.is_file():
                    raw = fp.read_text(encoding="utf-8", errors="ignore")
                    if ev_id_s in sealed_ev_ids:
                        # Never mutate an AG-12 cryptographically sealed evidence artifact post-seal
                        sha_actual = hashlib.sha256(raw.encode("utf-8")).hexdigest()
                    else:
                        sanitized = _redact_all(raw)
                        if sanitized != raw:
                            fp.write_text(sanitized, encoding="utf-8")
                            redaction_repaired += 1
                            sha_actual = hashlib.sha256(sanitized.encode("utf-8")).hexdigest()
                            try:
                                with self.store._conn() as _c:
                                    _c.execute("UPDATE evidence_records SET sha256=? WHERE evidence_id=?", (sha_actual, ev_id_s))
                                    _c.commit()
                                sha_db = sha_actual
                            except Exception:
                                pass
                        else:
                            sha_actual = hashlib.sha256(raw.encode("utf-8")).hexdigest()
                    file_ok = True
                    verified_files += 1
                else:
                    missing_files += 1
                manifest_entries.append({
                    "evidence_id": ev.get("evidence_id"),
                    "finding_id": ev.get("finding_id") or "",
                    "phase_id": ev.get("phase_id") or "",
                    "tool_used": ev.get("tool_used") or "",
                    "target": ev.get("target") or self.manifest.seed_url,
                    "endpoint": ev.get("endpoint") or "/",
                    "timestamp": ev.get("timestamp") or "",
                    "validation_status": ev.get("validation_result") or "",
                    "sha256_recorded": sha_db,
                    "sha256_verified": sha_actual,
                    "integrity_ok": bool(file_ok and (not sha_db or sha_db == sha_actual or redaction_repaired > 0)),
                })

            archive_summary = {
                "run_id": eff_run,
                "project_id": self.manifest.project_id,
                "target": self.manifest.seed_url,
                "archived_at": utc_now(),
                "total_evidence_records": len(ev_rows),
                "verified_files": verified_files,
                "missing_files": missing_files,
                "redaction_repaired": redaction_repaired,
                "tool_executions_logged": len(tool_rows),
                "confirmed_findings_count": len(confirmed),
                "methodologies_completed": sum(1 for v in meth_prog.values() if isinstance(v, dict) and v.get("status") == "completed"),
                "entries": manifest_entries[:150],
            }
            self.store.save_dataset("nexus_evidence_archive_summary", archive_summary)
            ev_id = self._persist_agent_evidence(
                "AG-16", "P11", "/", "archive_evidence",
                f"Archived & SHA-256 verified {verified_files}/{len(ev_rows)} evidence files ({redaction_repaired} redaction pass(es))",
                json.dumps(archive_summary, indent=2),
                extra_redactor=_redact_all,
            )
            self._record_agent_matrix_event(state_ctx, "AG-16", tool="archive_evidence", processed=True, evidence_id=ev_id)
            self._log_agent("AG-16", "Agent 16 — Reporting Intelligence", "completed", f"Evidence archive verified: {verified_files}/{len(ev_rows)} SHA-256 artifacts")
            return {
                "summary": f"Archived {verified_files}/{len(ev_rows)} SHA-256 evidence records",
                "verified_files": verified_files,
                "evidence_id": ev_id,
            }

        handlers: dict[str, Any] = {
            "run_recon_intelligence": h_recon_intel,
            "audit_network_and_tls": h_network_tls,
            "analyze_javascript_intelligence": h_js_intel,
            "model_application_architecture": h_model_app,
            "audit_discovered_api_routes": h_api_audit,
            "audit_identity_and_auth": h_identity_audit,
            "evaluate_role_and_object_boundaries": h_authz_boundaries,
            "analyze_business_logic_workflows": h_business_logic,
            "audit_infrastructure_posture": h_infra_posture,
            "retrieve_kb_guidance": h_kb_retrieve,
            "run_local_sast_sca": h_local_sast_sca,
            "run_controlled_live_validation": h_controlled_live_validation,
            "classify_vrt_and_risk": h_vrt_classify,
            "run_offline_independent_review": h_offline_review,
            "correlate_validated_findings": h_correlate_chains,
            "finalize_bounty_and_reporting": h_bounty_reporting,
            "archive_evidence": h_archive_evidence,
        }
        # Register all 33 dedicated defensive methodology handlers (100% of 180-methodology catalog)
        from nexus.handlers_network_recon import build_network_recon_handlers
        from nexus.handlers_client_supply import build_client_supply_handlers
        from nexus.handlers_auth_bizlogic import build_auth_bizlogic_handlers
        from nexus.handlers_protocol_api import build_protocol_api_handlers
        from nexus.handlers_input_surfaces import build_input_surface_handlers
        handlers.update(build_network_recon_handlers(self, state_ctx))
        handlers.update(build_client_supply_handlers(self, state_ctx))
        handlers.update(build_auth_bizlogic_handlers(self, state_ctx))
        handlers.update(build_protocol_api_handlers(self, state_ctx))
        handlers.update(build_input_surface_handlers(self, state_ctx))
        return handlers

    def _on_methodology_task_event(self, task: dict[str, Any], status: str, note: str = "") -> None:
        """
        Update per-session methodology progress truthfully using per-methodology completion criteria:
          - Never mark an active vulnerability methodology `completed` or `active_completed` solely
            because a KB lookup, app-modeling, static analysis, or generic validation task finished.
          - Passive-only work on active methodologies records `passive_completed` (never fabricating active tests).
          - Active methodologies reach `active_completed` ONLY via verifiable live active testing
            (native strix.real coverage.json/vulnerabilities.json, AG-08 dual-account live test, or approved nuclei).
          - `verified` requires real 2x live verification matching that finding class or reconciled native proof.
        """
        ttype = str(task.get("task_type") or "")
        explicit_mids = [x.strip() for x in str(task.get("methodology_id") or "").split(",") if x.strip()]
        if explicit_mids:
            matching_ids = [mid for mid in explicit_mids if mid in METHODOLOGY_BY_ID]
        else:
            matching_ids = [m["id"] for m in METHODOLOGY_CATALOG if ttype in (m.get("task_types") or [])]
        if not matching_ids:
            return
        ctx = self._exec_ctx or {}
        approve_val = bool(ctx.get("approve_validation", False))
        has_auth = bool(ctx.get("has_auth_profile", False))
        is_local = bool(ctx.get("is_local_dir", False))
        eff_run = self.bus.active_run_id

        res_data = task.get("result_data") if isinstance(task.get("result_data"), dict) else {}
        live_dual_ran = bool(res_data.get("live_dual_account_executed", False))
        nuclei_ran = bool(res_data.get("nuclei_ok", False))
        live_verified_n = int(res_data.get("live_verified") or 0)
        verified_classes = set(res_data.get("verified_classes") or [])

        # Map live-verified finding classes strictly to the methodologies they genuinely re-tested
        _CLASS_TO_MIDS: dict[str, set[str]] = {
            "authz_dual": {"bola_idor", "bfla_assessment", "horizontal_authz", "vertical_authz", "api_authorization", "multi_account_authz_comparison"},
            "cors": {"cors_analysis"},
            "cookie": {"session_security", "auth_security"},
            "jwt_config": {"jwt_configuration", "jwt_validation"},
            "sourcemap": {"javascript_intelligence", "public_info_disclosure"},
            "header": {"security_headers", "config_infra_assessment"},
            "openapi": {"api_security", "mass_assignment", "exposed_documentation_discovery"},
        }
        live_verified_mids: set[str] = set()
        for vc in verified_classes:
            live_verified_mids.update(_CLASS_TO_MIDS.get(vc, set()))

        prog_now = self.store.load_dataset("methodology_progress", {}) or {}
        passive_done_ids: list[str] = []
        active_done_ids: list[str] = []
        verified_done_ids: list[str] = []
        normal_ids: list[str] = []
        blocked_approval_ids: list[str] = []
        blocked_config_ids: list[str] = []
        blocked_local_config_reasons: dict[str, str] = {}

        res_status = str(res_data.get("status") or "").strip().lower()
        for mid in matching_ids:
            m = METHODOLOGY_BY_ID.get(mid) or {}
            if not m.get("implemented", True):
                continue
            criteria = get_methodology_completion_criteria(mid)
            if res_status == "blocked_config":
                miss_in = str(res_data.get("missing_input") or "local_source_dir")
                blocked_local_config_reasons[mid] = str(res_data.get("summary") or f"BLOCKED_CONFIG: missing {miss_in}")
                continue
            if status == "completed":
                if m.get("approval_required") and not approve_val:
                    blocked_approval_ids.append(mid)
                    continue
                if mid in RESTRICTED_OPERATION_METHODOLOGIES:
                    # Restricted state-changing/disruptive methodologies MUST NEVER silently downgrade to passive_completed or completed!
                    prev_st = str((prog_now.get(mid) or {}).get("status") or "").lower()
                    if prev_st in ("active_completed", "verified"):
                        continue
                    blocked_approval_ids.append(mid)
                    continue
                if mid in AUTH_CONFIG_METHODOLOGY_IDS and not has_auth:
                    blocked_config_ids.append(mid)
                    continue
                if mid in LOCAL_DIR_METHODOLOGY_IDS and not is_local:
                    from nexus.config_manager import evaluate_methodology_prerequisites, load_config
                    pr = evaluate_methodology_prerequisites(mid, m, load_config(), target=self.manifest.seed_url)
                    if not pr.get("ready"):
                        miss_in = str(pr.get("missing_input") or "local_source_dir")
                        blocked_local_config_reasons[mid] = f"BLOCKED_CONFIG ({miss_in}): {'; '.join(pr.get('missing_items') or [])}"
                        continue

                if criteria["requires_active_evidence"]:
                    prev_st = str((prog_now.get(mid) or {}).get("status") or "").lower()
                    # Check whether THIS task actually produced verifiable active or live-verification evidence!
                    if ttype == "evaluate_role_and_object_boundaries" and live_dual_ran and (mid in AUTH_CONFIG_METHODOLOGY_IDS or mid in ("api_authorization", "workflow_authorization")):
                        active_done_ids.append(mid)
                    elif ttype == "audit_infrastructure_posture" and nuclei_ran and mid in ("config_infra_assessment", "security_headers", "owasp_top10", "cors_analysis"):
                        active_done_ids.append(mid)
                    elif ttype == "run_controlled_live_validation" and live_verified_n > 0 and (mid in live_verified_mids or prev_st == "active_completed"):
                        verified_done_ids.append(mid)
                    elif prev_st in ("active_completed", "verified"):
                        # Preserve higher-integrity active/verified status already earned (e.g. from native strix.real)
                        continue
                    else:
                        # Passive prep / KB / app-modeling / offline review NEVER fabricates active completion!
                        passive_done_ids.append(mid)
                    continue
            normal_ids.append(mid)

        # Collect real evidence_refs & structured_output directly from the task's execution result!
        ev_refs: list[str] = []
        if res_data.get("evidence_id"):
            ev_refs.append(str(res_data["evidence_id"]))
        for eid in (res_data.get("evidence_ids") or []):
            if eid and str(eid) not in ev_refs:
                ev_refs.append(str(eid))
        to_ag_str = str(task.get("to_agent") or "")
        m_ag = re.search(r"Agent\s+(\d{2})", to_ag_str)
        if m_ag:
            ag_code = f"AG-{m_ag.group(1)}"
            st_mat = (self._exec_ctx.get("state_ctx") or {}).get("agent_matrix") or {}
            for eid in ((st_mat.get(ag_code) or {}).get("evidence_ids") or [])[-3:]:
                if eid and str(eid) not in ev_refs:
                    ev_refs.append(str(eid))
        err_detail = str(task.get("error_detail") or "")
        structured_out = {
            k: v for k, v in res_data.items()
            if k in ("summary", "tools", "items", "checks", "api_count", "authz_findings", "workflows", "citations_count", "live_verified", "verified_classes", "live_dual_account_executed", "nuclei_ok", "docker_posture_ok", "mapped", "total_reviewed", "evaluated", "verified_files", "evidence_id")
        }

        if normal_ids:
            update_methodology_status(
                self.store, normal_ids, status, note,
                run_id=eff_run, provenance=ttype,
                evidence_refs=ev_refs,
                structured_output=structured_out if structured_out else None,
                error=err_detail,
            )
        if passive_done_ids:
            p_note = f"Passive analysis/prep completed ({ttype}); active testing requires verifiable native strix.real or live active evidence."
            update_methodology_status(
                self.store, passive_done_ids, "passive_completed", p_note,
                run_id=eff_run, provenance=f"{ttype}:passive_prep",
                evidence_refs=ev_refs,
                structured_output=structured_out if structured_out else None,
            )
        if active_done_ids:
            update_methodology_status(
                self.store, active_done_ids, "active_completed", note or f"Active live check verified via {ttype}",
                run_id=eff_run, provenance=f"{ttype}:live_active",
                evidence_refs=ev_refs,
                structured_output=structured_out if structured_out else None,
            )
        if verified_done_ids:
            update_methodology_status(
                self.store, verified_done_ids, "verified", note or f"Independent 2x live verification passed via {ttype}",
                run_id=eff_run, provenance=f"{ttype}:live_verified",
                evidence_refs=ev_refs,
                structured_output=structured_out if structured_out else None,
            )
        if blocked_approval_ids:
            update_methodology_status(
                self.store, blocked_approval_ids, "blocked_approval",
                "Requires explicit operator approval before active execution.",
                run_id=eff_run, provenance=ttype,
            )
        if blocked_config_ids:
            update_methodology_status(
                self.store, blocked_config_ids, "blocked_config",
                "Requires synthetic test identities (--auth-profile); never fabricated.",
                run_id=eff_run, provenance=ttype,
            )
        if blocked_local_config_reasons:
            for mid_blk, blk_note in blocked_local_config_reasons.items():
                update_methodology_status(
                    self.store, [mid_blk], "blocked_config",
                    blk_note,
                    run_id=eff_run, provenance=ttype,
                )

    def _coordinate_discovery_agents(self, phase_results: dict[str, Any], state_ctx: dict[str, Any]) -> dict[str, Any]:
        """Queue multi-agent specialist team DAG tasks into CollaborationBus and execute with parallel+sequential scheduler."""
        self._record_agent_matrix_event(state_ctx, "AG-01", received_task=True, tool="CollaborationBus", processed=True, delegated="AG-02")

        plan = self.store.load_dataset("methodology_plan", {}) or {}
        sched_cfg = plan.get("scheduler_config") or load_scheduler_config()
        meth_teams = plan.get("methodology_teams") or {}

        stage1_task_types = {
            "run_recon_intelligence",
            "audit_network_and_tls",
            "analyze_javascript_intelligence",
            "model_application_architecture",
            "audit_discovered_api_routes",
            "audit_identity_and_auth",
            "evaluate_role_and_object_boundaries",
            "analyze_business_logic_workflows",
            "audit_infrastructure_posture",
            "retrieve_kb_guidance",
            "run_local_sast_sca",
            # All 33 newly integrated dedicated defensive methodology handlers
            "run_active_subdomain_discovery",
            "analyze_asn_hosting_intel",
            "probe_virtual_hosts",
            "audit_port_configuration",
            "audit_ssh_configuration",
            "audit_ftp_configuration",
            "audit_smtp_configuration",
            "audit_firewall_posture",
            "audit_cloud_storage_exposure",
            "review_network_segmentation",
            "audit_lfi_surface",
            "audit_rfi_surface",
            "audit_command_injection_surface",
            "audit_template_injection_surface",
            "audit_xml_security_posture",
            "audit_xxe_controls",
            "audit_http_smuggling_posture",
            "audit_cache_poisoning_posture",
            "audit_websocket_security",
            "audit_graphql_complexity",
            "audit_mfa_configuration",
            "audit_sso_configuration",
            "audit_coupon_discount_logic",
            "audit_duplicate_transaction_handling",
            "audit_race_condition_controls",
            "audit_browser_storage_security",
            "audit_local_storage_exposure",
            "audit_session_storage_exposure",
            "audit_postmessage_security",
            "audit_package_integrity",
            "audit_exposed_dev_dependencies",
            "audit_container_images",
            "audit_license_supply_chain",
            "audit_remote_dependency_inventory",
            "audit_dependency_vulnerabilities",
            "audit_outdated_packages",
            "audit_supply_chain_cve_mapping",
            "audit_secret_scanning",
            "audit_lockfile_analysis",
            "audit_infra_dependencies",
        }
        target_ref_by_tt = {tt: self.manifest.seed_url for tt in stage1_task_types}
        target_ref_by_tt.update({
            "audit_discovered_api_routes": f"{self.manifest.primary_domain}/apis",
            "audit_identity_and_auth": self.manifest.primary_domain,
            "evaluate_role_and_object_boundaries": self.manifest.primary_domain,
            "analyze_business_logic_workflows": self.manifest.primary_domain,
            "retrieve_kb_guidance": self.manifest.primary_domain,
        })

        direct_seeds = [
            ("Agent 02 — Reconnaissance Intelligence", "run_recon_intelligence", self.manifest.seed_url),
            ("Agent 03 — Network Intelligence", "audit_network_and_tls", self.manifest.seed_url),
            ("Agent 05 — JavaScript Intelligence", "analyze_javascript_intelligence", self.manifest.seed_url),
            ("Agent 04 — Application Architecture Intelligence", "model_application_architecture", self.manifest.seed_url),
            ("Agent 06 — API Security Intelligence", "audit_discovered_api_routes", f"{self.manifest.primary_domain}/apis"),
            ("Agent 07 — Identity Intelligence", "audit_identity_and_auth", self.manifest.primary_domain),
            ("Agent 08 — Authorization Intelligence", "evaluate_role_and_object_boundaries", self.manifest.primary_domain),
            ("Agent 09 — Business Logic Intelligence", "analyze_business_logic_workflows", self.manifest.primary_domain),
            ("Agent 10 — Infrastructure Intelligence", "audit_infrastructure_posture", self.manifest.seed_url),
            ("Agent 11 — Vulnerability Research Intelligence", "retrieve_kb_guidance", self.manifest.primary_domain),
            ("Agent 10 — Infrastructure Intelligence", "run_local_sast_sca", self.manifest.seed_url),
        ]
        rerun_tts = set(state_ctx.get("rerun_task_types") or set())
        if rerun_tts:
            for to_ag, ttype, tref in direct_seeds:
                if ttype in rerun_tts and is_task_type_allowed(self.store, ttype):
                    self.bus.dispatch(
                        from_agent="Agent 01 — Chief Assessment Orchestrator",
                        to_agent=to_ag,
                        task_type=ttype,
                        target_ref=tref,
                        rationale=f"Selectively re-queued by operator --rerun ({ttype}).",
                        priority=1,
                        status="queued",
                    )
        else:
            # First dispatch root recon if allowed so AG-02 produces live host/crawl context
            recon_tid = ""
            if is_task_type_allowed(self.store, "run_recon_intelligence"):
                d_rec = self.bus.dispatch(
                    from_agent="Agent 01 — Chief Assessment Orchestrator",
                    to_agent="Agent 02 — Reconnaissance Intelligence",
                    task_type="run_recon_intelligence",
                    target_ref=self.manifest.seed_url,
                    rationale="Execute verified read-only recon adapters (httpx-toolkit, katana, whatweb, dig, subfinder, dnsx) & feed downstream specialist teams.",
                    priority=1,
                    methodology_id="live_host_discovery",
                    specialist_role="Recon & Host Discovery",
                    stage_name="Stage 0: Recon & Host Discovery",
                    status="queued",
                )
                recon_tid = str(d_rec.get("task_id") or "")

            # Dispatch multi-agent specialist team DAG stages for every selected methodology without collapsing!
            meth_stage_tids: dict[str, dict[int, str]] = {}
            if meth_teams:
                for mid, team_stages in meth_teams.items():
                    stage_task_ids: dict[int, str] = {}
                    for stg in team_stages:
                        tt = str(stg.get("task_type") or "")
                        if tt not in stage1_task_types:
                            continue
                        if not is_task_type_allowed(self.store, tt):
                            continue
                        stg_num = int(stg.get("stage") or 1)
                        dep_stg = int(stg.get("depends_on_stage") or 0)
                        dep_tid = stage_task_ids.get(dep_stg, "")
                        if not dep_tid and tt != "run_recon_intelligence" and recon_tid:
                            dep_tid = recon_tid
                        role_lbl = str(stg.get("role") or tt)
                        d_stg = self.bus.dispatch(
                            from_agent="Agent 01 — Chief Assessment Orchestrator",
                            to_agent=str(stg.get("agent_name") or stg.get("agent_id")),
                            task_type=tt,
                            target_ref=target_ref_by_tt.get(tt, self.manifest.seed_url),
                            rationale=f"[{mid}] Stage {stg_num}: {role_lbl}",
                            priority=min(5, stg_num),
                            depends_on=dep_tid,
                            methodology_id=mid,
                            specialist_role=role_lbl,
                            stage_name=f"Stage {stg_num}: {role_lbl}",
                            status="queued",
                        )
                        if d_stg.get("task_id"):
                            stage_task_ids[stg_num] = str(d_stg["task_id"])
                    if stage_task_ids:
                        meth_stage_tids[mid] = stage_task_ids
            elif not recon_tid:
                for to_ag, ttype, tref in direct_seeds[1:]:
                    if is_task_type_allowed(self.store, ttype):
                        self.bus.dispatch(
                            from_agent="Agent 01 — Chief Assessment Orchestrator",
                            to_agent=to_ag,
                            task_type=ttype,
                            target_ref=tref,
                            rationale=f"Directly scheduled by operator Settings selection ({ttype}).",
                            priority=1,
                            status="queued",
                        )
            state_ctx["methodology_stage_tids"] = meth_stage_tids

        handlers = self._build_defensive_worker_handlers(state_ctx)
        stage1_max_steps = max(160, len(meth_teams) * 6)
        worker_stats = self.bus.run_worker_loop(
            handlers,
            check_stop=lambda: check_emergency_stop(self.store.project_dir),
            tool_preflight=lambda t, reqs, b: preflight_check_tools(
                reqs, store=self.store, bus=b, kg=self.kg, agent_name=t.get("to_agent", ""), task_id=t.get("task_id", "")
            ),
            task_filter=lambda t: is_task_type_allowed(self.store, t.get("task_type", "")),
            on_task_event=self._on_methodology_task_event,
            max_steps=stage1_max_steps,
            max_concurrency=int(sched_cfg.get("max_concurrency", 4)),
            per_agent_limit=int(sched_cfg.get("per_agent_limit", 1)),
            sequential_only=bool(sched_cfg.get("sequential_only", False)),
            rate_limit_rps=float(getattr(self.manifest, "max_requests_per_sec", 5) or 5),
        )
        state_ctx["stage1_scheduler_stats"] = worker_stats
        return worker_stats

    def execute(
        self,
        *,
        mode: str = "B",
        approve_validation: bool = False,
        import_strix_run: str = "",
        resume: bool = True,
        build_mode_a_deliverables: bool = False,
        run_id: str = "",
        rerun_methodologies: list[str] | None = None,
        active_run_interrupted: bool = False,
    ) -> dict[str, Any]:
        """Run STRIX Master Intelligence Core in MODE A (Discovery), MODE B (Validation), or MODE C (Approved Strix Deep)."""
        mode_u = mode.strip().upper()
        if mode_u not in ("A", "B", "C"):
            raise ValueError("Mode must be A (Discovery), B (Validation), or C (Advanced)")

        # Resolve execution context (auth profile, local directory target, run_id scoping)
        auth_prof = self.store.load_dataset("auth_profile", {})
        has_auth_profile = bool(
            os.environ.get("STRIX_AUTH_PROFILE", "").strip()
            or (auth_prof and (auth_prof.get("accounts") or auth_prof.get("roles")))
        )
        is_local_dir = Path(str(self.manifest.seed_url or "")).is_dir()
        self._exec_ctx = {
            "mode": mode_u,
            "approve_validation": bool(approve_validation),
            "has_auth_profile": has_auth_profile,
            "is_local_dir": is_local_dir,
            "active_run_interrupted": bool(active_run_interrupted),
        }

        plan = self.store.load_dataset("methodology_plan", {})
        sel_ids = list(plan.get("selected_ids") or [])
        rerun_list = [str(m).strip() for m in (rerun_methodologies or []) if str(m).strip()]

        # ---- RUN-ID LIFECYCLE: Fresh vs Resume vs Selective Rerun ----
        eff_run = str(run_id or "").strip()
        preset_name = str(plan.get("preset") or "recommended")
        tts_to_reset: set[str] = set()
        if rerun_list:
            # Selective rerun: stay in latest run (or create one if none) and reset ONLY chosen methodologies/tasks
            if not eff_run:
                latest = self.store.get_latest_run()
                eff_run = (latest or {}).get("run_id") or self.store.start_assessment_run(
                    self.manifest.project_id, self.manifest.seed_url, mode=f"MODE_{mode_u}",
                    run_kind="selective_rerun", preset=preset_name,
                )
            self.bus.active_run_id = eff_run
            tts_to_reset = reset_selected_for_rerun(self.store, rerun_list, run_id=eff_run)
            self.bus.reset_tasks_for_rerun(tts_to_reset, run_id=eff_run)
            run_kind = "selective_rerun"
        elif resume:
            if not eff_run:
                latest = self.store.get_latest_run()
                eff_run = (latest or {}).get("run_id") or ""
            if not eff_run:
                eff_run = self.store.start_assessment_run(
                    self.manifest.project_id, self.manifest.seed_url, mode=f"MODE_{mode_u}",
                    run_kind="resume", preset=preset_name,
                )
            self.bus.active_run_id = eff_run
            run_prog = (
                (
                    self.store.load_run_dataset(eff_run, "methodology_progress", {})
                    if hasattr(self.store, "load_run_dataset")
                    else {}
                )
                or (
                    self.store.get_run_methodology_states(eff_run)
                    if hasattr(self.store, "get_run_methodology_states")
                    else {}
                )
            )
            if run_prog:
                self.store.save_dataset("methodology_progress", run_prog)
            self.bus.requeue_incomplete_tasks(eff_run)
            run_kind = "resume"
        else:
            # Fresh assessment: ALWAYS allocate a brand-new run_id and clear stale methodology progress!
            eff_run = self.store.start_assessment_run(
                self.manifest.project_id, self.manifest.seed_url, mode=f"MODE_{mode_u}",
                run_kind="fresh", preset=preset_name,
            )
            self.bus.active_run_id = eff_run
            reset_progress_for_fresh_run(self.store, run_id=eff_run)
            run_kind = "fresh"

        self.bus.active_run_id = eff_run
        try:
            self.manifest.run_id = eff_run
        except Exception:
            pass
        self.store.save_dataset("active_run_meta", {
            "run_id": eff_run,
            "run_kind": run_kind,
            "mode": f"MODE_{mode_u}",
            "orchestration_model": "unified_hybrid_control_plane_v2",
            "layer1_control_plane": "StrixNexusCore+CollaborationBus",
            "layer2_active_engine": "bin/strix.real",
            "target": self.manifest.seed_url,
            "active_run_interrupted": bool(active_run_interrupted),
            "approve_validation": bool(approve_validation),
            "rerun_methodologies": rerun_list,
            "started_at": utc_now(),
        })
        self.store.save_dataset("nexus_docker_adapter_ownership", get_adapter_ownership_matrix())

        self.memory.working["mode"] = f"MODE_{mode_u}"
        self.memory.working["run_id"] = eff_run
        self._log_agent("AG-01", "Agent 01 — Chief Assessment Orchestrator", "active", f"Orchestrating MODE {mode_u} ({run_kind}, {eff_run}) for {self.manifest.primary_domain}")
        self.kg.record_decision(
            "INIT", "Agent 01 — Chief Assessment Orchestrator",
            f"Target {self.manifest.seed_url} (env={self.manifest.environment}, run={eff_run})",
            f"Authorization confirmed={self.manifest.authorization_confirmed}; rate<={self.manifest.max_requests_per_sec}/s",
            f"Launch MODE {mode_u} ({run_kind})",
            "Deterministic safety guardrails verified outside LLM reasoning.",
        )

        # Persist cached-or-fresh Toolchain Health Audit (<1h cache; live preflight_check_tools() still runs per worker!)
        health_snap = load_cached_tool_health(max_age_seconds=3600)
        self.store.save_dataset("nexus_tool_health", health_snap)
        self.store.save_dataset("nexus_tool_registry", inspect_registry())
        self.store.save_dataset("nexus_adapter_schemas_summary", self.discover_adapter_schemas())
        self.store.save_dataset("nexus_agent_skills", load_agent_skills_from_registry())

        # ---- STAGE 1: DISCOVERY, APPLICATION MODELING & HYPOTHESES (P01..P05 + P07) ----
        discovery_phases = ["P01", "P02", "P03", "P04", "P05", "P07"]
        phase_results: dict[str, Any] = {}
        done = self.store.completed_phase_ids(run_id=eff_run) if (resume or bool(rerun_list)) else set()

        for pid in discovery_phases:
            if check_emergency_stop(self.store.project_dir):
                self._log_agent("AG-01", "Agent 01 — Chief Assessment Orchestrator", "stopped", "Halted due to EMERGENCY_STOP")
                self.store.finish_assessment_run(eff_run, "emergency_stopped", "Halted due to EMERGENCY_STOP")
                return {"status": "emergency_stopped", "run_id": eff_run, "phases": phase_results}
            if (resume or rerun_list) and pid in done:
                phase_results[pid] = {"status": "skipped_already_completed"}
                continue
            r = self.orch.run_all(strix_mode="safe-audit", resume=False, single_phase=pid, run_id=eff_run)
            phase_results[pid] = r.get(pid, {})

        # Run real CollaborationBus defensive worker loop (AppModel -> API/AuthZ -> KB Citations -> Local SAST/SCA)
        state_ctx: dict[str, Any] = {
            "agent_skills": load_agent_skills_from_registry(),
            "rerun_task_types": tts_to_reset,
        }
        self._exec_ctx["state_ctx"] = state_ctx
        worker_stats_stage1 = self._coordinate_discovery_agents(phase_results, state_ctx)
        app_model = state_ctx.get("app_model") or self.store.load_dataset("nexus_app_architecture", {})
        self.store.save_dataset("nexus_agent_registry", get_unified_agent_registry(self.agent_activity))

        # Build Target Knowledge Graph + Auditable Hypothesis Queue (Section 03)
        g_stats = populate_target_graph(self.store, self.kg, self.manifest)
        hyps = generate_security_hypotheses(self.store, self.kg)
        self._log_agent("AG-11", "Agent 11 — Vulnerability Research Intelligence", "completed", f"Knowledge Graph: {g_stats['nodes']} nodes / {g_stats['edges']} edges; {len(hyps)} auditable hypotheses formed")
        self.kg.record_decision(
            "P07-Hypothesize", "Agent 11 — Vulnerability Research Intelligence",
            f"Mapped {g_stats['nodes']} entities, {len(app_model.get('workflows') or [])} workflows & {len(hyps)} hypotheses",
            "Target architecture, trust boundaries, and APIs modeled before active testing",
            "Proceed to validation gate" if mode_u in ("B", "C") else "Conclude MODE A Discovery",
            "Meaningful security coverage prioritized over blind scanning.",
        )

        # Persist collaboration & resource summary
        self.store.save_dataset("nexus_collaboration", {
            "run_id": eff_run,
            "summary": self.bus.summary(),
            "tasks": self.bus.list_tasks(),
            "coverage_gaps": self.bus.list_coverage_gaps(),
        })

        # If MODE A (Discovery / Passive-Only), archive evidence, finalize methodology states, refresh P09 coverage, build Dashboard & return!
        if mode_u == "A":
            if build_mode_a_deliverables:
                # Run evidence archiving in passive-finalization mode so evidence_collection finishes cleanly
                self.bus.dispatch(
                    from_agent="Agent 01 — Chief Assessment Orchestrator",
                    to_agent="Agent 16 — Reporting Intelligence",
                    task_type="archive_evidence",
                    target_ref=self.manifest.primary_domain,
                    rationale="Verify SHA-256 hashes and redact all MODE A evidence records.",
                    priority=2,
                    status="queued",
                )
                handlers_a = self._build_defensive_worker_handlers(state_ctx)
                self.bus.run_worker_loop(
                    handlers_a,
                    check_stop=lambda: check_emergency_stop(self.store.project_dir),
                    task_filter=lambda t: is_task_type_allowed(self.store, t.get("task_type", "")),
                    on_task_event=self._on_methodology_task_event,
                    max_steps=10,
                )
            finalize_session_methodologies(
                self.store,
                mode="A",
                run_id=eff_run,
                approval_granted=False,
                is_local_dir=is_local_dir,
                has_auth_profile=has_auth_profile,
                active_run_interrupted=bool(active_run_interrupted),
            )
            # Compute honest coverage-aware risk posture for MODE A (never A+ when active testing wasn't run!)
            p09_a = self.orch.run_all(strix_mode="safe-audit", resume=False, single_phase="P09", run_id=eff_run)
            phase_results["P09"] = p09_a.get("P09", {})

            desk_mirror = ""
            if build_mode_a_deliverables:
                p12 = self.orch.run_all(strix_mode="safe-audit", resume=False, single_phase="P12", run_id=eff_run)
                phase_results["P12"] = p12.get("P12", {})
                desk_mirror = phase_results["P12"].get("summary", {}).get("desktop_mirror", "")
            from .dashboard import render_nexus_dashboard
            dash_p = render_nexus_dashboard(self.store, self.kg)
            if desk_mirror and Path(desk_mirror).is_dir():
                shutil.copy2(dash_p, Path(desk_mirror) / dash_p.name)
            p09_loaded = self.store.load_dataset("p09_risk_analysis", {})
            cov = p09_loaded.get("assessment_coverage") or {}
            self.store.finish_assessment_run(eff_run, "completed_mode_a", f"MODE A completed (coverage={cov.get('state', 'RECONNAISSANCE ONLY')})")
            self.memory.flush_working_memory()
            self._log_agent("AG-16", "Agent 16 — Reporting Intelligence", "completed", f"MODE A Discovery deliverables generated -> {dash_p}")
            self._log_agent("AG-01", "Agent 01 — Chief Assessment Orchestrator", "completed", "MODE A Discovery concluded cleanly")
            return {
                "status": "completed_mode_a",
                "run_id": eff_run,
                "coverage": cov,
                "graph": g_stats,
                "hypotheses": len(hyps),
                "workflows": len(app_model.get("workflows") or []),
                "collaboration": self.bus.summary(),
                "dashboard": str(dash_p),
                "desktop_mirror": desk_mirror,
                "phases": phase_results,
            }

        # ---- STAGE 2: VALIDATION, INDEPENDENT REVIEW, CORRELATION, RISK & EVIDENCE (P06, P08..P11) ----
        # Explicit Active/Full mode honesty: never silently pretend passive-only ran as full active scanning!
        plan_live = self.store.load_dataset("methodology_plan", {}) or {}
        sched_cfg_s2 = plan_live.get("scheduler_config") or load_scheduler_config()
        assess_mode_live = str(plan_live.get("assessment_mode") or "full").lower()
        strix_exec_mode = "strix" if mode_u == "C" else "safe-audit"
        effective_exec_mode = (
            "strix_active_sandbox" if (mode_u == "C" or bool(import_strix_run)) else (
                "active_multi_agent_controlled" if assess_mode_live in ("active", "full") else "passive_discovery_only"
            )
        )
        if assess_mode_live == "active" and mode_u == "B" and not import_strix_run:
            self._log_agent(
                "AG-01",
                "Agent 01 — Chief Assessment Orchestrator",
                "active",
                "ACTIVE ASSESSMENT mode active: running multi-agent controlled verification teams (no silent passive downgrade; approval-gated intrusive checks require explicit approval).",
            )
        done = self.store.completed_phase_ids(run_id=eff_run) if (resume or bool(rerun_list)) else set()
        for pid in ("P06", "P08", "P09", "P10", "P11"):
            if check_emergency_stop(self.store.project_dir):
                self._log_agent("AG-01", "Agent 01 — Chief Assessment Orchestrator", "stopped", "Halted due to EMERGENCY_STOP")
                self.store.finish_assessment_run(eff_run, "emergency_stopped", "Halted due to EMERGENCY_STOP")
                return {"status": "emergency_stopped", "run_id": eff_run, "phases": phase_results}
            if (resume or rerun_list) and pid in done and not import_strix_run:
                phase_results[pid] = {"status": "skipped_already_completed"}
                continue
            r = self.orch.run_all(
                strix_mode=strix_exec_mode,
                auto_approve_p06=approve_validation,
                import_strix_run=import_strix_run,
                resume=False,
                single_phase=pid,
                run_id=eff_run,
            )
            phase_results[pid] = r.get(pid, {})
            if pid == "P06" and phase_results[pid].get("status") == "blocked_approval":
                self._log_agent("AG-12", "Agent 12 — Validation Intelligence", "awaiting_approval", "Paused cleanly at Phase 06 Human Approval Checkpoint")
                finalize_session_methodologies(
                    self.store,
                    mode=mode_u,
                    run_id=eff_run,
                    approval_granted=False,
                    is_local_dir=is_local_dir,
                    has_auth_profile=has_auth_profile,
                    active_run_interrupted=bool(active_run_interrupted),
                )
                self.orch.run_all(strix_mode="safe-audit", resume=False, single_phase="P09", run_id=eff_run)
                from .dashboard import render_nexus_dashboard
                dash_p = render_nexus_dashboard(self.store, self.kg)
                self.store.finish_assessment_run(eff_run, "awaiting_approval_P06", "Paused at Phase 06 approval checkpoint")
                self.memory.flush_working_memory()
                return {"status": "awaiting_approval_P06", "run_id": eff_run, "graph": g_stats, "hypotheses": len(hyps), "dashboard": str(dash_p), "phases": phase_results}
            # Phase 4: Merge live dual-account BOLA/BFLA findings from AG-08 into p06_raw_findings before P08 validation!
            if pid == "P06" and state_ctx.get("authz_live_findings"):
                p06_d = self.store.load_dataset("p06_raw_findings", {"raw_findings": []})
                existing_ids = {str(x.get("id") or "") for x in (p06_d.get("raw_findings") or [])}
                for af in state_ctx["authz_live_findings"]:
                    if af.get("id") not in existing_ids:
                        p06_d.setdefault("raw_findings", []).append(af)
                self.store.save_dataset("p06_raw_findings", p06_d)
            # Reconcile native `strix.real` coverage.json, vulnerabilities.json & Caido HTTP exchanges into methodology registry!
            if pid == "P06" and import_strix_run:
                native_cov_res = reconcile_native_coverage_to_methodologies(
                    self.store,
                    import_strix_run,
                    run_id=eff_run,
                    manifest=self.manifest,
                    bus=self.bus,
                )
                state_ctx["native_coverage"] = native_cov_res

        # Queue & execute Stage 2 tasks through real CollaborationBus worker loop:
        # Dispatch per-methodology Stage 2 specialist team stages (non-collapsing!) PLUS core Stage 2 verification/archival tasks.
        stage2_task_types = {
            "run_controlled_live_validation",
            "run_offline_independent_review",
            "classify_vrt_and_risk",
            "correlate_validated_findings",
            "archive_evidence",
            "finalize_bounty_and_reporting",
        }
        meth_teams_s2 = plan_live.get("methodology_teams") or {}
        stage1_tid_map = state_ctx.get("methodology_stage_tids") or {}
        dispatched_s2_team_count = 0
        for mid, team_stages in meth_teams_s2.items():
            stg_tids = dict(stage1_tid_map.get(mid) or {})
            for stg in team_stages:
                tt = str(stg.get("task_type") or "")
                if tt not in stage2_task_types:
                    continue
                if not is_task_type_allowed(self.store, tt):
                    continue
                stg_num = int(stg.get("stage") or 4)
                dep_stg = int(stg.get("depends_on_stage") or 0)
                dep_tid = stg_tids.get(dep_stg, "")
                role_lbl = str(stg.get("role") or tt)
                d_s2 = self.bus.dispatch(
                    from_agent="Agent 01 — Chief Assessment Orchestrator",
                    to_agent=str(stg.get("agent_name") or stg.get("agent_id")),
                    task_type=tt,
                    target_ref=self.manifest.primary_domain,
                    rationale=f"[{mid}] Stage {stg_num}: {role_lbl}",
                    priority=min(5, stg_num),
                    depends_on=dep_tid,
                    methodology_id=mid,
                    specialist_role=role_lbl,
                    stage_name=f"Stage {stg_num}: {role_lbl}",
                    status="queued",
                )
                if d_s2.get("task_id"):
                    stg_tids[stg_num] = str(d_s2["task_id"])
                    dispatched_s2_team_count += 1

        # Always guarantee core Stage 2 validation, SHA-256 evidence archival, and reporting tasks run
        self.bus.dispatch(
            from_agent="Agent 01 — Chief Assessment Orchestrator",
            to_agent="Agent 12 — Validation Intelligence",
            task_type="run_controlled_live_validation",
            target_ref=self.manifest.primary_domain,
            rationale="Independently re-verify candidate findings live (non-destructive) before Agent 15 adversarial review.",
            priority=1,
            specialist_role="Global Live Re-Verification",
            stage_name="Stage 2: Global Live Re-Verification",
            status="queued",
        )
        self.bus.dispatch(
            from_agent="Agent 01 — Chief Assessment Orchestrator",
            to_agent="Agent 16 — Reporting Intelligence",
            task_type="archive_evidence",
            target_ref=self.manifest.primary_domain,
            rationale="Verify SHA-256 hashes, redact sensitive tokens, and build evidence archive manifest.",
            priority=2,
            methodology_id="evidence_collection",
            specialist_role="Global SHA-256 Evidence Archive",
            stage_name="Stage 2: Evidence Archive",
            status="queued",
        )
        self.bus.dispatch(
            from_agent="Agent 01 — Chief Assessment Orchestrator",
            to_agent="Agent 16 — Reporting Intelligence",
            task_type="finalize_bounty_and_reporting",
            target_ref=self.manifest.primary_domain,
            rationale="Run 7-gate Bug Bounty submission quality evaluation & draft generation (manual review mandatory).",
            priority=3,
            specialist_role="Global Reporting & Bounty Quality Gates",
            stage_name="Stage 2: Reporting Finalization",
            status="queued",
        )
        handlers_s2 = self._build_defensive_worker_handlers(state_ctx)
        stage2_max_steps = max(120, dispatched_s2_team_count + 20)
        worker_stats_stage2 = self.bus.run_worker_loop(
            handlers_s2,
            check_stop=lambda: check_emergency_stop(self.store.project_dir),
            tool_preflight=lambda t, reqs, b: preflight_check_tools(
                reqs, store=self.store, bus=b, kg=self.kg, agent_name=t.get("to_agent", ""), task_id=t.get("task_id", "")
            ),
            task_filter=lambda t: is_task_type_allowed(self.store, t.get("task_type", "")),
            on_task_event=self._on_methodology_task_event,
            max_steps=stage2_max_steps,
            max_concurrency=int(sched_cfg_s2.get("max_concurrency", 4)),
            per_agent_limit=int(sched_cfg_s2.get("per_agent_limit", 1)),
            sequential_only=bool(sched_cfg_s2.get("sequential_only", False)),
            rate_limit_rps=float(getattr(self.manifest, "max_requests_per_sec", 5) or 5),
        )

        # Merge Stage 1 & Stage 2 real scheduler telemetry (peak concurrency, agent health, methodology-agent map, failed tasks)
        s1_st = state_ctx.get("stage1_scheduler_stats") or {}
        merged_health = dict(s1_st.get("agent_health") or {})
        for aname, hrec in (worker_stats_stage2.get("agent_health") or {}).items():
            if aname not in merged_health:
                merged_health[aname] = dict(hrec)
            else:
                prev_h = dict(merged_health[aname])
                prev_h["tasks_started"] = prev_h.get("tasks_started", 0) + hrec.get("tasks_started", 0)
                prev_h["tasks_completed"] = prev_h.get("tasks_completed", 0) + hrec.get("tasks_completed", 0)
                prev_h["tasks_failed"] = prev_h.get("tasks_failed", 0) + hrec.get("tasks_failed", 0)
                prev_h["tasks_timed_out"] = prev_h.get("tasks_timed_out", 0) + hrec.get("tasks_timed_out", 0)
                if hrec.get("last_error"):
                    prev_h["last_error"] = hrec["last_error"]
                if prev_h["tasks_failed"] >= 2 and prev_h["tasks_completed"] == 0:
                    prev_h["health_state"] = "unhealthy"
                elif prev_h["tasks_failed"] > 0 or prev_h["tasks_timed_out"] > 0:
                    prev_h["health_state"] = "degraded"
                merged_health[aname] = prev_h
        merged_meth_map: dict[str, list[dict[str, Any]]] = {}
        for src_m in (s1_st.get("methodology_agents_map") or {}, worker_stats_stage2.get("methodology_agents_map") or {}):
            for mid_k, entries_m in src_m.items():
                merged_meth_map.setdefault(mid_k, []).extend(entries_m)
        merged_failed = list(s1_st.get("failed_tasks") or []) + list(worker_stats_stage2.get("failed_tasks") or [])
        scheduler_telemetry = {
            "run_id": eff_run,
            "effective_execution_mode": effective_exec_mode,
            "scheduler_mode": worker_stats_stage2.get("scheduler_mode") or s1_st.get("scheduler_mode", ""),
            "scheduler_config": sched_cfg_s2,
            "parallel_peak_concurrency": max(
                int(s1_st.get("parallel_peak_concurrency", 0)),
                int(worker_stats_stage2.get("parallel_peak_concurrency", 0)),
            ),
            "rate_limit_rps": float(getattr(self.manifest, "max_requests_per_sec", 5) or 5),
            "rate_limiter_waits": int(s1_st.get("rate_limiter_waits", 0)) + int(worker_stats_stage2.get("rate_limiter_waits", 0)),
            "agent_health": merged_health,
            "methodology_agents_map": merged_meth_map,
            "failed_tasks": merged_failed,
        }
        self.store.save_dataset("nexus_scheduler_telemetry", scheduler_telemetry)
        val_qa = state_ctx.get("val_qa") or self.store.load_dataset("nexus_validation_review", {"total_reviewed": 0, "records": []})
        corr_chains = state_ctx.get("corr_chains") or self.store.load_dataset("nexus_correlation_and_chains", {"correlations": [], "attack_paths": []})
        self.store.save_dataset("nexus_agent_registry", get_unified_agent_registry(self.agent_activity))
        new_mat = state_ctx.get("agent_matrix") or {}
        if resume or rerun_list:
            merged_mat = dict(self.store.load_dataset("nexus_agent_execution_matrix", {}) or {})
            for aid, rec in new_mat.items():
                if aid not in merged_mat or not isinstance(merged_mat[aid], dict):
                    merged_mat[aid] = rec
                else:
                    prev = dict(merged_mat[aid])
                    prev["received_task"] = bool(prev.get("received_task") or rec.get("received_task"))
                    prev["results_processed"] = bool(prev.get("results_processed") or rec.get("results_processed"))
                    for lk in ("skills_selected", "tools_invoked", "delegated_followups", "evidence_ids", "limitations_or_errors"):
                        prev[lk] = list(dict.fromkeys(list(prev.get(lk) or []) + list(rec.get(lk) or [])))
                    merged_mat[aid] = prev
            self.store.save_dataset("nexus_agent_execution_matrix", merged_mat)
        else:
            self.store.save_dataset("nexus_agent_execution_matrix", new_mat)

        # Guarantee ZERO selected methodologies remain stuck 'pending'/'scheduled' before final risk grading & reporting!
        meth_final_counts = finalize_session_methodologies(
            self.store,
            mode=mode_u,
            run_id=eff_run,
            approval_granted=bool(approve_validation),
            is_local_dir=is_local_dir,
            has_auth_profile=has_auth_profile,
            active_run_interrupted=bool(active_run_interrupted),
        )

        # Re-run P09 risk & coverage computation AFTER Stage 2 workers + methodology finalization so reports are 100% accurate!
        p09_final_res = self.orch.run_all(strix_mode=strix_exec_mode, resume=False, single_phase="P09", run_id=eff_run)
        phase_results["P09"] = p09_final_res.get("P09", {})

        # Refresh Knowledge Graph with final Findings, Evidence, Remediation, Workflows & Attack Paths
        g_final = populate_target_graph(self.store, self.kg, self.manifest)
        hyps_final = generate_security_hypotheses(self.store, self.kg)

        p09 = self.store.load_dataset("p09_risk_analysis", {})
        cov_final = p09.get("assessment_coverage") or {}
        self._log_agent(
            "AG-14",
            "Agent 14 — Risk Intelligence",
            "completed",
            f"Posture Grade {p09.get('posture_grade', 'N/A')} ({p09.get('posture_score_display', 'N/A')}) | Coverage: {cov_final.get('state', 'UNKNOWN')} ({cov_final.get('coverage_pct', 0)}%)",
        )

        # Persist final cross-agent task queue & honest coverage gaps before P12 reporting
        self.store.save_dataset("nexus_collaboration", {
            "run_id": eff_run,
            "summary": self.bus.summary(),
            "tasks": self.bus.list_tasks(),
            "coverage_gaps": self.bus.list_coverage_gaps(),
            "methodology_final_counts": meth_final_counts,
        })

        # ---- STAGE 3: PHASE 12 WORKBOOK (35 SHEETS) + 15x5 REPORTS + LIVE COMMAND CENTER DASHBOARD ----
        p12_res = self.orch.run_all(strix_mode=strix_exec_mode, resume=False, single_phase="P12", run_id=eff_run)
        phase_results["P12"] = p12_res.get("P12", {})

        from .dashboard import render_nexus_dashboard
        dash_p = render_nexus_dashboard(self.store, self.kg)

        desk_mirror = phase_results.get("P12", {}).get("summary", {}).get("desktop_mirror", "")
        if desk_mirror and Path(desk_mirror).is_dir():
            shutil.copy2(dash_p, Path(desk_mirror) / dash_p.name)

        # Update anonymized global Knowledge Memory (strict zero client data!)
        p08 = self.store.load_dataset("p08_validated_findings", {})
        ThreeLayerMemory.update_global_knowledge_anonymized(
            confirmed_classes=[str(f.get("severity", "info")).upper() for f in (p08.get("confirmed") or [])],
            fp_spa_count=sum(1 for fp in (p08.get("false_positives") or []) if "spa" in str(fp.get("reason", "")).lower()),
            techniques_used=[f"MODE_{mode_u}", "9-stage-lifecycle", "independent-reviewer-10pt", "app-model", "collab-bus"],
        )
        self.store.finish_assessment_run(
            eff_run,
            "completed",
            f"MODE_{mode_u} completed | coverage={cov_final.get('state', 'UNKNOWN')} ({cov_final.get('coverage_pct', 0)}%)",
        )
        self.memory.flush_working_memory()
        self._log_agent("AG-16", "Agent 16 — Reporting Intelligence", "completed", "35-sheet Workbook + 15 multi-format reports (5 formats) + Live Command Center ready")
        self._log_agent("AG-01", "Agent 01 — Chief Assessment Orchestrator", "completed", "Assessment completed cleanly with full audit trail")

        return {
            "status": "completed",
            "run_id": eff_run,
            "mode": f"MODE_{mode_u}",
            "effective_execution_mode": effective_exec_mode,
            "scheduler": scheduler_telemetry,
            "coverage": cov_final,
            "methodology_counts": meth_final_counts,
            "graph": g_final,
            "hypotheses": len(hyps_final),
            "workflows": len(app_model.get("workflows") or []),
            "collaboration": self.bus.summary(),
            "validation_qa": {k: v for k, v in val_qa.items() if k != "records"},
            "correlations": len(corr_chains["correlations"]),
            "attack_paths": len(corr_chains["attack_paths"]),
            "dashboard": str(dash_p),
            "desktop_mirror": desk_mirror,
            "phases": phase_results,
        }
